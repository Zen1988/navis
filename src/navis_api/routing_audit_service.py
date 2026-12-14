"""Routing control-plane audit service backed by PostgreSQL graph build datasets."""
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator
from navis_common.auth import Principal
from navis_common.routing_audit import audit_routing, resolve_policy


class RoutingAuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    graph_build_id: UUID | None = None
    topology_name: str | None = Field(default=None, min_length=1, max_length=255)
    namespace: str | None = Field(default=None, min_length=1, max_length=255)
    profile: Literal["enterprise_default", "dc_fabric", "wan_edge"] = "enterprise_default"
    thresholds: dict[str, float] | None = None

    @model_validator(mode="after")
    def target_required(self):
        if self.graph_build_id is None and self.topology_name is None:
            raise ValueError("graph_build_id or topology_name is required")
        if self.thresholds is not None:
            resolve_policy(self.profile, self.thresholds)
        return self


class UnavailableRoutingAuditService:
    def run(self, request: RoutingAuditRequest, principal: Principal) -> dict[str, Any]:
        raise NotImplementedError("Routing audit service is not configured")

    def get(self, audit_id: UUID, principal: Principal) -> dict[str, Any]:
        raise NotImplementedError("Routing audit service is not configured")

    def latest_for_build(self, build_id: UUID, principal: Principal) -> dict[str, Any]:
        raise NotImplementedError("Routing audit service is not configured")


def _consumer_and_authorize(cur, principal: Principal, build_id: UUID, scope: str):
    from psycopg.types.json import Jsonb

    if not principal.issuer:
        raise PermissionError("Issuer is required")
    cur.execute(
        "SELECT id FROM navis.api_consumer WHERE issuer=%s AND subject_or_client_id=%s AND status='active'",
        (principal.issuer, principal.subject),
    )
    consumer = cur.fetchone()
    if consumer is None:
        raise PermissionError("Consumer access denied")
    consumer_id = consumer[0]
    cur.execute("SELECT dataset_id, status FROM navis.graph_build WHERE id=%s", (build_id,))
    build = cur.fetchone()
    if build is None:
        raise LookupError("Graph build not found")
    dataset_id = build[0]
    cur.execute(
        """SELECT DISTINCT b.source_system_id
           FROM navis.graph_dataset_snapshot ds
           JOIN navis.device_snapshot s ON s.id=ds.snapshot_id
           JOIN navis.import_batch b ON b.id=s.import_batch_id
           WHERE ds.dataset_id=%s""",
        (dataset_id,),
    )
    sources = [row[0] for row in cur.fetchall()]
    if sources:
        cur.execute(
            """SELECT COUNT(DISTINCT source_system_id) FROM navis.consumer_data_scope
               WHERE api_consumer_id=%s AND source_system_id=ANY(%s) AND permissions @> %s::jsonb""",
            (consumer_id, sources, Jsonb([scope])),
        )
        if cur.fetchone()[0] != len(sources):
            raise PermissionError("Build source access denied")
    return consumer_id, dataset_id


def _load_snapshot_for_dataset(cur, dataset_id: UUID) -> dict[str, Any]:
    """Assemble a vendor-neutral routing audit snapshot from authoritative relational tables."""
    devices: dict[str, dict[str, Any]] = {}
    cur.execute(
        """SELECT DISTINCT d.id, d.display_name, d.vendor, d.platform, d.model
           FROM navis.graph_dataset_snapshot ds
           JOIN navis.device d ON d.id=ds.device_id
           WHERE ds.dataset_id=%s ORDER BY d.id""",
        (dataset_id,),
    )
    for dev_id, name, vendor, platform, model in cur.fetchall():
        key = str(dev_id)
        devices[key] = {
            "name": name or key,
            "vendor": vendor,
            "platform": platform,
            "model": model,
            "route_table_kind": "unknown",
            "interfaces": [],
            "routes": [],
            "routing_protocols": [],
            "bfd_sessions": [],
        }

    # Route table_kind coverage metadata
    cur.execute(
        """SELECT ds.device_id, c.details
           FROM navis.graph_dataset_snapshot ds
           JOIN navis.snapshot_coverage c ON c.snapshot_id=ds.snapshot_id AND c.data_type='route'
           WHERE ds.dataset_id=%s AND ds.data_type='route'""",
        (dataset_id,),
    )
    for dev_id, details in cur.fetchall():
        key = str(dev_id)
        if key in devices and isinstance(details, dict) and details.get("table_kind"):
            devices[key]["route_table_kind"] = details["table_kind"]

    # Interfaces and addresses
    iface_by_id: dict[str, tuple[str, str]] = {}
    cur.execute(
        """SELECT i.id, s.device_id, i.native_id, i.name, i.kind, rc.native_id,
                  i.operational_state, i.details, p.native_id
           FROM navis.graph_dataset_snapshot ds
           JOIN navis.device_snapshot s ON s.id=ds.snapshot_id
           JOIN navis.interface i ON i.snapshot_id=s.id
           LEFT JOIN navis.routing_context rc ON rc.id=i.routing_context_id
           LEFT JOIN navis.interface p ON p.id=i.parent_interface_id
           WHERE ds.dataset_id=%s AND ds.data_type='interface'
           ORDER BY i.id""",
        (dataset_id,),
    )
    iface_records: dict[str, dict[str, Any]] = {}
    for iid, dev_id, native_id, name, kind, vrf, state, details, parent_native in cur.fetchall():
        dev_key = str(dev_id)
        if dev_key not in devices:
            continue
        details = details if isinstance(details, dict) else {}
        rec = {
            "native_id": native_id,
            "name": name,
            "kind": kind,
            "vrf": vrf,
            "parent": parent_native,
            "operational_state": state,
            "addresses": [],
            "vlans": details.get("vlans") or [],
            "config": details.get("config") or {},
        }
        devices[dev_key]["interfaces"].append(rec)
        iface_records[str(iid)] = rec
        iface_by_id[str(iid)] = (dev_key, native_id)

    if iface_records:
        cur.execute(
            """SELECT a.interface_id, a.address::text
               FROM navis.interface_address a
               WHERE a.interface_id = ANY(%s) ORDER BY a.id""",
            ([UUID(k) for k in iface_records],),
        )
        for iid, addr in cur.fetchall():
            rec = iface_records.get(str(iid))
            if rec is not None:
                rec["addresses"].append(addr)

    # Routes (with protocol, preference, metric, installed, tag, tracking, protocol_attributes)
    cur.execute(
        """SELECT r.id, s.device_id, rc.native_id, r.destination::text, r.route_type,
                  r.protocol, r.preference, r.metric, r.installed, r.tag, r.details,
                  nh.next_hop_address::text, nh_if.native_id, rpa.attributes
           FROM navis.graph_dataset_snapshot ds
           JOIN navis.device_snapshot s ON s.id=ds.snapshot_id
           JOIN navis.route r ON r.snapshot_id=s.id
           JOIN navis.routing_context rc ON rc.id=r.routing_context_id
           LEFT JOIN navis.route_next_hop nh ON nh.route_id=r.id
           LEFT JOIN navis.interface nh_if ON nh_if.id=nh.interface_id
           LEFT JOIN navis.route_protocol_attributes rpa ON rpa.route_id=r.id
           WHERE ds.dataset_id=%s AND ds.data_type='route'
           ORDER BY r.id""",
        (dataset_id,),
    )
    for _, dev_id, vrf, dest, rtype, proto, pref, metric, installed, tag, details, nh_ip, nh_if, attrs in cur.fetchall():
        dev_key = str(dev_id)
        if dev_key not in devices:
            continue
        details = details if isinstance(details, dict) else {}
        entry = {
            "vrf": vrf,
            "destination": dest,
            "route_type": rtype,
            "next_hop": nh_ip.split("/")[0] if nh_ip else None,
            "interface": nh_if,
            "protocol": proto,
            "preference": pref,
            "metric": metric,
            "installed": installed,
            "tag": tag,
            "tracking": details.get("tracking"),
            "protocol_attributes": attrs if isinstance(attrs, dict) else {},
            "details": details,
        }
        devices[dev_key]["routes"].append(entry)

    # Routing protocol instances, peers, and OSPF interface configs
    cur.execute(
        """SELECT pi.id, s.device_id, rc.native_id, pi.protocol, pi.native_id,
                  pi.local_asn, pi.router_id::text, pi.details
           FROM navis.graph_dataset_snapshot ds
           JOIN navis.device_snapshot s ON s.id=ds.snapshot_id
           JOIN navis.routing_protocol_instance pi ON pi.snapshot_id=s.id
           JOIN navis.routing_context rc ON rc.id=pi.routing_context_id
           WHERE ds.dataset_id=%s AND ds.data_type='routing_protocol'
           ORDER BY pi.id""",
        (dataset_id,),
    )
    inst_records: dict[str, dict[str, Any]] = {}
    for pid, dev_id, vrf, proto, native_id, local_asn, router_id, details in cur.fetchall():
        dev_key = str(dev_id)
        if dev_key not in devices:
            continue
        details = details if isinstance(details, dict) else {}
        inst = {
            "vrf": vrf,
            "protocol": proto,
            "instance_id": native_id,
            "local_asn": local_asn,
            "router_id": router_id.split("/")[0] if router_id else None,
            "ecmp_max_paths": details.get("ecmp_max_paths"),
            "admin_distances": details.get("admin_distances"),
            "default_timers": details.get("default_timers"),
            "graceful_restart": details.get("graceful_restart"),
            "redistribution": details.get("redistribution") or [],
            "peers": [],
            "ospf_interfaces": [],
            "details": details.get("extra") or {},
        }
        devices[dev_key]["routing_protocols"].append(inst)
        inst_records[str(pid)] = inst

    if inst_records:
        inst_ids = [UUID(k) for k in inst_records]
        cur.execute(
            """SELECT p.routing_protocol_instance_id, p.peer_address::text, p.local_address::text,
                      i.native_id, p.remote_asn, p.peer_type, p.admin_state, p.state, p.details
               FROM navis.routing_peer p
               LEFT JOIN navis.interface i ON i.id=p.interface_id
               WHERE p.routing_protocol_instance_id = ANY(%s) ORDER BY p.id""",
            (inst_ids,),
        )
        for pid, peer_ip, local_ip, if_native, remote_asn, ptype, admin_st, state, details in cur.fetchall():
            inst = inst_records.get(str(pid))
            if inst is None:
                continue
            details = details if isinstance(details, dict) else {}
            inst["peers"].append({
                "peer_address": peer_ip.split("/")[0],
                "local_address": local_ip.split("/")[0] if local_ip else None,
                "interface": if_native,
                "remote_asn": remote_asn,
                "peer_type": ptype,
                "route_reflector_client": details.get("route_reflector_client"),
                "admin_state": admin_st,
                "session_state": state,
                "timers": details.get("timers"),
                "graceful_restart": details.get("graceful_restart"),
                "bfd": details.get("bfd"),
                "auth": details.get("auth"),
                "prefix_limits": details.get("prefix_limits"),
                "policy_refs": details.get("policy_refs"),
                "details": details.get("extra") or {},
            })

        cur.execute(
            """SELECT o.routing_protocol_instance_id, i.native_id, o.area, o.cost,
                      o.hello_sec, o.dead_sec, o.network_type, o.passive, o.mtu_ignore,
                      o.bfd_enabled, o.details
               FROM navis.ospf_interface_config o
               JOIN navis.interface i ON i.id=o.interface_id
               WHERE o.routing_protocol_instance_id = ANY(%s) ORDER BY o.id""",
            (inst_ids,),
        )
        for pid, if_native, area, cost, hello, dead, nw_type, passive, mtu_ign, bfd_en, details in cur.fetchall():
            inst = inst_records.get(str(pid))
            if inst is None:
                continue
            details = details if isinstance(details, dict) else {}
            inst["ospf_interfaces"].append({
                "interface": if_native,
                "area": area,
                "cost": cost,
                "hello_sec": hello,
                "dead_sec": dead,
                "network_type": nw_type,
                "passive": passive,
                "mtu_ignore": mtu_ign,
                "bfd_enabled": bfd_en,
                "auth": details.get("auth"),
                "details": details.get("extra") or {},
            })

    # BFD sessions
    cur.execute(
        """SELECT s.device_id, rc.native_id, i.native_id, b.local_address::text, b.peer_address::text,
                  b.session_state, b.configured_min_tx_ms, b.configured_min_rx_ms, b.configured_multiplier,
                  b.negotiated_tx_ms, b.negotiated_rx_ms, b.negotiated_multiplier, b.effective_detect_ms,
                  b.echo_mode, b.c_bit_independent, b.clients, b.details
           FROM navis.graph_dataset_snapshot ds
           JOIN navis.device_snapshot s ON s.id=ds.snapshot_id
           JOIN navis.bfd_session b ON b.snapshot_id=s.id
           JOIN navis.routing_context rc ON rc.id=b.routing_context_id
           LEFT JOIN navis.interface i ON i.id=b.interface_id
           WHERE ds.dataset_id=%s AND ds.data_type='bfd'
           ORDER BY b.id""",
        (dataset_id,),
    )
    for (
        dev_id, vrf, if_native, local_ip, peer_ip, state,
        cfg_tx, cfg_rx, cfg_mult, neg_tx, neg_rx, neg_mult, eff_ms,
        echo, c_bit, clients, details,
    ) in cur.fetchall():
        dev_key = str(dev_id)
        if dev_key not in devices:
            continue
        devices[dev_key]["bfd_sessions"].append({
            "vrf": vrf,
            "interface": if_native,
            "local_address": local_ip.split("/")[0] if local_ip else None,
            "peer_address": peer_ip.split("/")[0],
            "session_state": state,
            "configured_min_tx_ms": cfg_tx,
            "configured_min_rx_ms": cfg_rx,
            "configured_multiplier": cfg_mult,
            "negotiated_tx_ms": neg_tx,
            "negotiated_rx_ms": neg_rx,
            "negotiated_multiplier": neg_mult,
            "effective_detect_ms": eff_ms,
            "echo_mode": echo,
            "c_bit_independent": c_bit,
            "clients": list(clients) if clients else [],
            "details": details if isinstance(details, dict) else {},
        })

    # L2 topology links connecting devices in this dataset
    links = []
    cur.execute(
        """SELECT l.origin, sa.device_id, ia.native_id, sb.device_id, ib.native_id
           FROM navis.topology_link l
           JOIN navis.topology_link_endpoint a ON a.link_id=l.id AND a.endpoint_number=1
           JOIN navis.topology_link_endpoint b ON b.link_id=l.id AND b.endpoint_number=2
           JOIN navis.interface ia ON ia.id=a.interface_id
           JOIN navis.device_snapshot sa ON sa.id=ia.snapshot_id
           JOIN navis.interface ib ON ib.id=b.interface_id
           JOIN navis.device_snapshot sb ON sb.id=ib.snapshot_id
           WHERE (l.valid_until IS NULL OR l.valid_until > now())
             AND (l.valid_from IS NULL OR l.valid_from <= now())"""
    )
    for origin, dev_a, if_a, dev_b, if_b in cur.fetchall():
        da, db = str(dev_a), str(dev_b)
        if da in devices and db in devices:
            links.append({"origin": origin, "device_a": da, "interface_a": if_a, "device_b": db, "interface_b": if_b})

    return {"devices": devices, "links": links}


class PostgresRoutingAuditService:
    def __init__(self, connection_factory):
        self.connection_factory = connection_factory

    def _resolve_build_id(self, cur, request: RoutingAuditRequest, principal: Principal) -> UUID:
        if request.graph_build_id is not None:
            return request.graph_build_id
        cur.execute(
            """SELECT d.latest_build_id FROM navis.topology_definition d
               JOIN navis.api_consumer c ON c.id=d.consumer_id
               JOIN navis.source_system s ON s.id=d.source_system_id
               WHERE c.issuer=%s AND c.subject_or_client_id=%s AND c.status='active'
                 AND d.name=%s AND (%s::text IS NULL OR s.namespace=%s)
               ORDER BY d.updated_at DESC LIMIT 1""",
            (principal.issuer, principal.subject, request.topology_name, request.namespace, request.namespace),
        )
        row = cur.fetchone()
        if row is None or row[0] is None:
            raise LookupError("Topology build not found")
        return row[0]

    def run(self, request: RoutingAuditRequest, principal: Principal) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        audit_id = uuid4()
        with self.connection_factory() as conn, conn.cursor() as cur:
            build_id = self._resolve_build_id(cur, request, principal)
            consumer_id, dataset_id = _consumer_and_authorize(cur, principal, build_id, "analysis:run")
            snapshot = _load_snapshot_for_dataset(cur, dataset_id)
            report = audit_routing(snapshot, profile=request.profile, thresholds=request.thresholds)
            cur.execute(
                """INSERT INTO navis.routing_audit_run
                   (id, graph_build_id, consumer_id, profile, thresholds, summary, peer_pairs)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (
                    audit_id, build_id, consumer_id, report["profile"],
                    Jsonb(report["thresholds"]), Jsonb(report["summary"]), Jsonb(report["peer_pairs"]),
                ),
            )
            for item in report["findings"]:
                dev_uuids = []
                for d in item["devices"]:
                    try:
                        dev_uuids.append(UUID(str(d)))
                    except ValueError:
                        pass
                cur.execute(
                    """INSERT INTO navis.routing_audit_finding
                       (id, audit_run_id, code, severity, confidence, device_ids, message, recommendation, evidence)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (
                        uuid4(), audit_id, item["code"], item["severity"], item["confidence"],
                        dev_uuids or None, item["message"], item["recommendation"], Jsonb(item.get("evidence") or {}),
                    ),
                )
        return {"audit_id": str(audit_id), "graph_build_id": str(build_id), **report}

    def _read_run(self, cur, row) -> dict[str, Any]:
        audit_id, build_id, profile, thresholds, summary, peer_pairs, created_at = row
        cur.execute(
            """SELECT code, severity, confidence, device_ids, message, recommendation, evidence
               FROM navis.routing_audit_finding WHERE audit_run_id=%s ORDER BY id""",
            (audit_id,),
        )
        findings = [
            {
                "code": code,
                "severity": sev,
                "confidence": conf,
                "devices": [str(d) for d in (devs or [])],
                "message": msg,
                "recommendation": rec,
                "evidence": ev or {},
            }
            for code, sev, conf, devs, msg, rec, ev in cur.fetchall()
        ]
        return {
            "audit_id": str(audit_id),
            "graph_build_id": str(build_id),
            "created_at": created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at),
            "profile": profile,
            "thresholds": thresholds,
            "summary": summary,
            "peer_pairs": peer_pairs,
            "findings": findings,
        }

    def get(self, audit_id: UUID, principal: Principal) -> dict[str, Any]:
        with self.connection_factory() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT id, graph_build_id, profile, thresholds, summary, peer_pairs, created_at
                   FROM navis.routing_audit_run WHERE id=%s""",
                (audit_id,),
            )
            row = cur.fetchone()
            if row is None:
                raise LookupError("Routing audit not found")
            _consumer_and_authorize(cur, principal, row[1], "analysis:read")
            return self._read_run(cur, row)

    def latest_for_build(self, build_id: UUID, principal: Principal) -> dict[str, Any]:
        with self.connection_factory() as conn, conn.cursor() as cur:
            _consumer_and_authorize(cur, principal, build_id, "analysis:read")
            cur.execute(
                """SELECT id, graph_build_id, profile, thresholds, summary, peer_pairs, created_at
                   FROM navis.routing_audit_run WHERE graph_build_id=%s
                   ORDER BY created_at DESC LIMIT 1""",
                (build_id,),
            )
            row = cur.fetchone()
            if row is None:
                raise LookupError("No routing audit found for graph build")
            return self._read_run(cur, row)
