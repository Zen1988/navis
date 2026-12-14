"""Transactional processor for the built-in normalized and vendor adapters."""
import hashlib
import logging
from pathlib import Path
from uuid import uuid4

from . import normalized_adapter
from . import vendor_adapters


def _write_selectors(cur, snapshot, point_id, rule_id, selectors, policy):
    """Persist selectors in typed rows; unsupported kinds fail during validation."""
    from navis_common.address import parse_address_selector
    from psycopg.types.json import Jsonb
    table = "policy_selector" if policy else "nat_selector"
    rule_column = "policy_rule_id" if policy else "nat_rule_id"
    for selector in selectors:
        kind, value = selector["kind"], selector["value"]
        address_id = service_id = zone_id = interface_id = None
        if kind == "address":
            address_id = uuid4()
            parsed = parse_address_selector(value)
            cidrs = parsed.to_cidrs()
            if len(cidrs) == 1:
                cur.execute(
                    "INSERT INTO navis.address_object(id,snapshot_id,kind,prefix,details) VALUES (%s,%s,'prefix',%s,%s)",
                    (address_id, snapshot, str(cidrs[0]), Jsonb({"original": value})),
                )
            else:
                cur.execute(
                    "INSERT INTO navis.address_object(id,snapshot_id,kind,range_start,range_end,details) VALUES (%s,%s,'range',%s,%s,%s)",
                    (address_id, snapshot, str(parsed.start), str(parsed.end), Jsonb({"original": value})),
                )
        elif kind == "service":
            service_id = uuid4()
            cur.execute(
                "INSERT INTO navis.service_object(id,snapshot_id,protocol,destination_port_start,destination_port_end,source_port_start,source_port_end,details) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    service_id, snapshot, value["protocol"],
                    value["destination_port_start"], value["destination_port_end"],
                    value.get("source_port_start"), value.get("source_port_end"),
                    Jsonb({key: value[key] for key in ("tcp_flags_all", "tcp_flags_any") if key in value}),
                ),
            )
        elif kind == "zone":
            cur.execute("SELECT id FROM navis.security_zone WHERE enforcement_point_id=%s AND native_id=%s", (point_id, value))
            found = cur.fetchone()
            zone_id = found[0] if found else uuid4()
            if not found:
                cur.execute("INSERT INTO navis.security_zone(id,enforcement_point_id,native_id,name) VALUES (%s,%s,%s,%s)", (zone_id, point_id, value, value))
        elif kind == "interface":
            cur.execute("SELECT id FROM navis.interface WHERE snapshot_id=%s AND native_id=%s", (snapshot, value))
            found = cur.fetchone()
            interface_id = found[0] if found else uuid4()
            if not found:
                cur.execute("INSERT INTO navis.interface(id,snapshot_id,native_id,name,kind) VALUES (%s,%s,%s,%s,'unknown')", (interface_id, snapshot, value, value))
        cur.execute(
            f"INSERT INTO navis.{table}(id,{rule_column},role,address_object_id,service_object_id,security_zone_id,interface_id,negated,matches_any) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
            (uuid4(), rule_id, selector["role"], address_id, service_id, zone_id, interface_id, selector["negated"], kind == "any"),
        )


def _write_section(cur, snapshot, run, kind, entries, collected, completeness, payload_meta, interfaces, contexts, points, rulesets):
    """Write one normalized data_type section into relational tables."""
    from psycopg.types.json import Jsonb

    coverage_details = None
    if kind == "route":
        explicit_table_kind = payload_meta.get("table_kind")
        if explicit_table_kind is None:
            entry_kinds = {(e.get("details") or {}).get("table_kind") for e in entries if (e.get("details") or {}).get("table_kind")}
            if len(entry_kinds) == 1:
                explicit_table_kind = next(iter(entry_kinds))
            elif not entry_kinds and completeness == "complete":
                explicit_table_kind = "installed"
        if explicit_table_kind:
            coverage_details = Jsonb({"table_kind": explicit_table_kind})
    cur.execute(
        "INSERT INTO navis.snapshot_coverage(id,snapshot_id,data_type,coverage,details) VALUES (%s,%s,%s,%s,%s)",
        (uuid4(), snapshot, kind, completeness, coverage_details),
    )

    if kind == "interface":
        for entry in entries:
            native_id = entry.get("native_id") or entry["name"]
            if native_id in interfaces:
                raise ValueError("duplicate interface native ID")
            interfaces[native_id] = uuid4()
        for entry in entries:
            native_id = entry.get("native_id") or entry["name"]
            vrf = entry.get("vrf")
            if vrf and vrf not in contexts:
                contexts[vrf] = uuid4()
                cur.execute(
                    "INSERT INTO navis.routing_context(id,snapshot_id,normalization_run_id,native_id,name) VALUES (%s,%s,%s,%s,%s)",
                    (contexts[vrf], snapshot, run, vrf, vrf),
                )
            cur.execute(
                "INSERT INTO navis.interface(id,snapshot_id,normalization_run_id,native_id,name,kind,routing_context_id,operational_state,details) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    interfaces[native_id], snapshot, run, native_id, entry["name"], entry["kind"],
                    contexts.get(vrf), entry.get("operational_state"),
                    Jsonb({"config": entry.get("config", {}), "vlans": entry.get("vlans", [])}),
                ),
            )
        for entry in entries:
            native_id = entry.get("native_id") or entry["name"]
            parent = entry.get("parent")
            if parent:
                if parent not in interfaces or parent == native_id:
                    raise ValueError("invalid parent interface")
                cur.execute("UPDATE navis.interface SET parent_interface_id=%s WHERE id=%s", (interfaces[parent], interfaces[native_id]))
            for address in entry["addresses"]:
                cur.execute("INSERT INTO navis.interface_address(id,interface_id,address) VALUES (%s,%s,%s)", (uuid4(), interfaces[native_id], address))
        return

    for entry in entries:
        if kind == "security_zone":
            point = entry["enforcement_point"]
            if point not in points:
                points[point] = uuid4()
                cur.execute("INSERT INTO navis.enforcement_point(id,snapshot_id,native_id,kind) VALUES (%s,%s,%s,'unknown')", (points[point], snapshot, point))
            cur.execute("SELECT id FROM navis.security_zone WHERE enforcement_point_id=%s AND native_id=%s", (points[point], entry["zone"]))
            existing_zone = cur.fetchone()
            zone = existing_zone[0] if existing_zone else uuid4()
            if not existing_zone:
                cur.execute("INSERT INTO navis.security_zone(id,enforcement_point_id,native_id,name) VALUES (%s,%s,%s,%s)", (zone, points[point], entry["zone"], entry["zone"]))
            for name in entry["interfaces"]:
                if name not in interfaces:
                    interfaces[name] = uuid4()
                    cur.execute(
                        "INSERT INTO navis.interface(id,snapshot_id,normalization_run_id,native_id,name,kind) VALUES (%s,%s,%s,%s,%s,'unknown')",
                        (interfaces[name], snapshot, run, name, name),
                    )
                cur.execute("INSERT INTO navis.security_zone_member(security_zone_id,interface_id) VALUES (%s,%s) ON CONFLICT DO NOTHING", (zone, interfaces[name]))
            continue
        if kind in ("mac", "route", "neighbor"):
            name = entry["interface"]
            if name is not None and name not in interfaces:
                interfaces[name] = uuid4()
                cur.execute(
                    "INSERT INTO navis.interface(id,snapshot_id,normalization_run_id,native_id,name,kind) VALUES (%s,%s,%s,%s,%s,'unknown')",
                    (interfaces[name], snapshot, run, name, name),
                )
        if kind == "mac":
            cur.execute(
                "INSERT INTO navis.mac_entry(id,snapshot_id,interface_id,mac_address,vlan_id,observed_at) VALUES (%s,%s,%s,%s,%s,%s)",
                (uuid4(), snapshot, interfaces[name], entry["mac"], entry["vlan"], collected),
            )
        elif kind in ("route", "neighbor"):
            vrf = entry["vrf"]
            if vrf not in contexts:
                contexts[vrf] = uuid4()
                cur.execute(
                    "INSERT INTO navis.routing_context(id,snapshot_id,normalization_run_id,native_id,name) VALUES (%s,%s,%s,%s,%s)",
                    (contexts[vrf], snapshot, run, vrf, vrf),
                )
            if kind == "route":
                route = uuid4()
                route_details = dict(entry.get("details") or {})
                if "tracking" in entry:
                    route_details["tracking"] = entry["tracking"]
                if entry.get("installed") is not None or entry.get("tag") is not None:
                    cur.execute(
                        "INSERT INTO navis.route(id,snapshot_id,normalization_run_id,routing_context_id,destination,route_type,protocol,preference,metric,installed,tag,details) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (
                            route, snapshot, run, contexts[vrf], entry["destination"], entry.get("route_type", "forward"),
                            entry.get("protocol"), entry.get("preference"), entry.get("metric"),
                            entry.get("installed"), entry.get("tag"), Jsonb(route_details),
                        ),
                    )
                else:
                    cur.execute(
                        "INSERT INTO navis.route(id,snapshot_id,normalization_run_id,routing_context_id,destination,route_type,protocol,preference,metric,details) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                        (
                            route, snapshot, run, contexts[vrf], entry["destination"], entry.get("route_type", "forward"),
                            entry.get("protocol"), entry.get("preference"), entry.get("metric"), Jsonb(route_details),
                        ),
                    )
                if entry["next_hop"] is not None or name is not None:
                    cur.execute(
                        "INSERT INTO navis.route_next_hop(id,snapshot_id,route_id,next_hop_address,interface_id) VALUES (%s,%s,%s,%s,%s)",
                        (uuid4(), snapshot, route, entry["next_hop"], interfaces.get(name)),
                    )
                if entry.get("protocol_attributes"):
                    cur.execute(
                        "INSERT INTO navis.route_protocol_attributes(route_id,attributes) VALUES (%s,%s)",
                        (route, Jsonb(entry["protocol_attributes"])),
                    )
            else:
                cur.execute(
                    "INSERT INTO navis.neighbor_entry(id,snapshot_id,routing_context_id,interface_id,ip_address,mac_address,state,observed_at) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                    (uuid4(), snapshot, contexts[vrf], interfaces[name], entry["ip"], entry["mac"], entry["state"], collected),
                )
        elif kind == "routing_protocol":
            vrf = entry["vrf"]
            if vrf not in contexts:
                contexts[vrf] = uuid4()
                cur.execute(
                    "INSERT INTO navis.routing_context(id,snapshot_id,normalization_run_id,native_id,name) VALUES (%s,%s,%s,%s,%s)",
                    (contexts[vrf], snapshot, run, vrf, vrf),
                )
            inst_id = uuid4()
            inst_details = {
                "ecmp_max_paths": entry.get("ecmp_max_paths"),
                "admin_distances": entry.get("admin_distances"),
                "default_timers": entry.get("default_timers"),
                "graceful_restart": entry.get("graceful_restart"),
                "redistribution": entry.get("redistribution") or [],
                "extra": entry.get("details") or {},
            }
            cur.execute(
                """INSERT INTO navis.routing_protocol_instance
                   (id, snapshot_id, normalization_run_id, routing_context_id, protocol, native_id, local_asn, router_id, details)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    inst_id, snapshot, run, contexts[vrf], entry["protocol"],
                    entry.get("instance_id"), entry.get("local_asn"), entry.get("router_id"),
                    Jsonb(inst_details),
                ),
            )
            for peer in entry.get("peers") or []:
                p_iface = peer.get("interface")
                if p_iface is not None and p_iface not in interfaces:
                    interfaces[p_iface] = uuid4()
                    cur.execute(
                        "INSERT INTO navis.interface(id,snapshot_id,normalization_run_id,native_id,name,kind) VALUES (%s,%s,%s,%s,%s,'unknown')",
                        (interfaces[p_iface], snapshot, run, p_iface, p_iface),
                    )
                peer_details = {
                    "route_reflector_client": peer.get("route_reflector_client"),
                    "timers": peer.get("timers"),
                    "graceful_restart": peer.get("graceful_restart"),
                    "bfd": peer.get("bfd"),
                    "auth": peer.get("auth"),
                    "prefix_limits": peer.get("prefix_limits"),
                    "policy_refs": peer.get("policy_refs"),
                    "extra": peer.get("details") or {},
                }
                cur.execute(
                    """INSERT INTO navis.routing_peer
                       (id, snapshot_id, routing_protocol_instance_id, interface_id, local_address,
                        peer_address, remote_asn, peer_type, admin_state, state, details)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (
                        uuid4(), snapshot, inst_id, interfaces.get(p_iface), peer.get("local_address"),
                        peer["peer_address"], peer.get("remote_asn"), peer.get("peer_type"),
                        peer.get("admin_state"), peer.get("session_state"), Jsonb(peer_details),
                    ),
                )
            for oif in entry.get("ospf_interfaces") or []:
                o_name = oif["interface"]
                if o_name not in interfaces:
                    interfaces[o_name] = uuid4()
                    cur.execute(
                        "INSERT INTO navis.interface(id,snapshot_id,normalization_run_id,native_id,name,kind) VALUES (%s,%s,%s,%s,%s,'unknown')",
                        (interfaces[o_name], snapshot, run, o_name, o_name),
                    )
                oif_details = {"auth": oif.get("auth"), "extra": oif.get("details") or {}}
                cur.execute(
                    """INSERT INTO navis.ospf_interface_config
                       (id, snapshot_id, routing_protocol_instance_id, interface_id, area, cost,
                        hello_sec, dead_sec, network_type, passive, mtu_ignore, bfd_enabled, details)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (
                        uuid4(), snapshot, inst_id, interfaces[o_name], oif.get("area"), oif.get("cost"),
                        oif.get("hello_sec"), oif.get("dead_sec"), oif.get("network_type"),
                        oif.get("passive"), oif.get("mtu_ignore"), oif.get("bfd_enabled"),
                        Jsonb(oif_details),
                    ),
                )
        elif kind == "bfd":
            vrf = entry["vrf"]
            if vrf not in contexts:
                contexts[vrf] = uuid4()
                cur.execute(
                    "INSERT INTO navis.routing_context(id,snapshot_id,normalization_run_id,native_id,name) VALUES (%s,%s,%s,%s,%s)",
                    (contexts[vrf], snapshot, run, vrf, vrf),
                )
            b_iface = entry.get("interface")
            if b_iface is not None and b_iface not in interfaces:
                interfaces[b_iface] = uuid4()
                cur.execute(
                    "INSERT INTO navis.interface(id,snapshot_id,normalization_run_id,native_id,name,kind) VALUES (%s,%s,%s,%s,%s,'unknown')",
                    (interfaces[b_iface], snapshot, run, b_iface, b_iface),
                )
            cur.execute(
                """INSERT INTO navis.bfd_session
                   (id, snapshot_id, normalization_run_id, routing_context_id, interface_id,
                    local_address, peer_address, session_state, configured_min_tx_ms, configured_min_rx_ms,
                    configured_multiplier, negotiated_tx_ms, negotiated_rx_ms, negotiated_multiplier,
                    effective_detect_ms, echo_mode, c_bit_independent, clients, details)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    uuid4(), snapshot, run, contexts[vrf], interfaces.get(b_iface),
                    entry.get("local_address"), entry["peer_address"], entry.get("session_state"),
                    entry.get("configured_min_tx_ms"), entry.get("configured_min_rx_ms"),
                    entry.get("configured_multiplier"), entry.get("negotiated_tx_ms"),
                    entry.get("negotiated_rx_ms"), entry.get("negotiated_multiplier"),
                    entry.get("effective_detect_ms"), entry.get("echo_mode"),
                    entry.get("c_bit_independent"), entry.get("clients"),
                    Jsonb(entry.get("details") or {}),
                ),
            )
        else:
            point, rule_set = entry["enforcement_point"], entry["rule_set"]
            if point not in points:
                points[point] = uuid4()
                cur.execute("INSERT INTO navis.enforcement_point(id,snapshot_id,native_id,kind) VALUES (%s,%s,%s,'unknown')", (points[point], snapshot, point))
            key = (kind, point, rule_set)
            raw_details = dict(entry.get("details") or {})
            if "selectors_complete" in raw_details:
                selectors_complete = bool(raw_details["selectors_complete"])
            else:
                roles_present = {s["role"] for s in entry.get("selectors", [])}
                selectors_complete = {"source", "destination", "service"} <= roles_present
            details = {**raw_details, "selectors_complete": selectors_complete}
            if kind == "nat":
                if key not in rulesets:
                    rulesets[key] = (uuid4(), entry["processing_stage"])
                    cur.execute(
                        "INSERT INTO navis.nat_rule_set(id,enforcement_point_id,native_id,processing_stage,evaluation_order) VALUES (%s,%s,%s,%s,'first_match')",
                        (rulesets[key][0], points[point], rule_set, entry["processing_stage"]),
                    )
                if rulesets[key][1] != entry["processing_stage"]:
                    raise ValueError("conflicting NAT processing stages")
                nat_id = uuid4()
                cur.execute(
                    "INSERT INTO navis.nat_rule(id,nat_rule_set_id,native_rule_id,position,enabled,details) VALUES (%s,%s,%s,%s,%s,%s)",
                    (nat_id, rulesets[key][0], entry["rule_id"], entry["position"], entry["enabled"], Jsonb(details)),
                )
                cur.execute(
                    "INSERT INTO navis.nat_translation(id,nat_rule_id,kind,specification) VALUES (%s,%s,%s,%s)",
                    (uuid4(), nat_id, entry["translation_kind"], Jsonb(entry["translation"])),
                )
                _write_selectors(cur, snapshot, points[point], nat_id, entry["selectors"], False)
                continue
            statefulness = details.get("statefulness", "unknown")
            if statefulness not in ("stateless", "stateful", "unknown"):
                raise ValueError("invalid policy statefulness")
            if key not in rulesets:
                rulesets[key] = (uuid4(), entry["default_action"], statefulness)
                cur.execute(
                    "INSERT INTO navis.policy_rule_set(id,enforcement_point_id,native_id,evaluation_order,default_action,statefulness) VALUES (%s,%s,%s,'first_match',%s,%s)",
                    (rulesets[key][0], points[point], rule_set, entry["default_action"], statefulness),
                )
            if rulesets[key][1] != entry["default_action"]:
                raise ValueError("conflicting rule set defaults")
            if rulesets[key][2] != statefulness:
                raise ValueError("conflicting rule set statefulness")
            policy_id = uuid4()
            cur.execute(
                "INSERT INTO navis.policy_rule(id,rule_set_id,native_rule_id,position,action,enabled,details) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (policy_id, rulesets[key][0], entry["rule_id"], entry["position"], entry["action"], entry["enabled"], Jsonb(details)),
            )
            _write_selectors(cur, snapshot, points[point], policy_id, entry["selectors"], True)

    if kind == "policy":
        applicability_items = payload_meta.get("policy_applicability")
        if isinstance(applicability_items, list):
            for app_item in applicability_items:
                if not isinstance(app_item, dict):
                    raise ValueError("policy_applicability entries must be objects")
                direction = app_item.get("direction", "device")
                state = app_item.get("state", "not_applicable")
                mechanism = app_item.get("mechanism", "explicit")
                iface_name = app_item.get("interface")
                iface_id = interfaces.get(iface_name) if iface_name else None
                cur.execute(
                    "INSERT INTO navis.policy_applicability(id,snapshot_id,interface_id,direction,mechanism,state,evidence) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (uuid4(), snapshot, iface_id, direction, mechanism, state, Jsonb(app_item.get("evidence") or {})),
                )
        elif completeness == "complete":
            if entries:
                cur.execute(
                    "INSERT INTO navis.policy_applicability(id,snapshot_id,direction,mechanism,state,evidence) VALUES (%s,%s,'device','policy_rule_set','enforced',%s)",
                    (uuid4(), snapshot, Jsonb({"reason": "complete policy submission"})),
                )
            else:
                cur.execute(
                    "INSERT INTO navis.policy_applicability(id,snapshot_id,direction,mechanism,state,evidence) VALUES (%s,%s,'device','none_configured','not_applicable',%s)",
                    (uuid4(), snapshot, Jsonb({"reason": "complete empty policy submission"})),
                )


def _write_topology_links(cur, source, collected, links):
    """Persist explicit topology links submitted via data_type='topology'."""
    from psycopg.types.json import Jsonb

    def resolve_latest_interface(external_id, iface_native_id, obj_class="device"):
        cur.execute(
            """SELECT i.id FROM navis.device_identity_mapping m
               JOIN navis.device_snapshot s ON s.device_id=m.device_id
               JOIN navis.import_batch b ON b.id=s.import_batch_id
               JOIN navis.snapshot_coverage c ON c.snapshot_id=s.id AND c.data_type='interface'
               JOIN navis.interface i ON i.snapshot_id=s.id AND i.native_id=%s
               WHERE m.source_system_id=%s AND m.external_id=%s AND m.object_class=%s
                 AND m.valid_from<=%s AND (m.valid_until IS NULL OR m.valid_until>%s)
                 AND b.source_system_id=%s
               ORDER BY s.collected_at DESC, s.received_at DESC, s.id DESC LIMIT 1""",
            (iface_native_id, source, external_id, obj_class, collected, collected, source),
        )
        row = cur.fetchone()
        if row is None:
            raise ValueError(f"topology link endpoint interface not found: {external_id}:{iface_native_id}")
        return row[0]

    count = 0
    for link in links:
        if not isinstance(link, dict):
            raise ValueError("topology link entries must be objects")
        left_dev = link.get("source_device") or link.get("left_device")
        left_if = link.get("source_interface") or link.get("left_interface")
        right_dev = link.get("target_device") or link.get("right_device")
        right_if = link.get("target_interface") or link.get("right_interface")
        if not all(isinstance(v, str) and v.strip() for v in (left_dev, left_if, right_dev, right_if)):
            raise ValueError("topology link requires source_device, source_interface, target_device, target_interface")
        origin = link.get("origin", "manual")
        if origin not in ("manual", "discovered", "lldp", "cdp"):
            raise ValueError("invalid topology link origin")
        left_id = resolve_latest_interface(left_dev, left_if, link.get("source_object_class", "device"))
        right_id = resolve_latest_interface(right_dev, right_if, link.get("target_object_class", "device"))
        link_id = uuid4()
        cur.execute(
            "INSERT INTO navis.topology_link(id,origin,source_system_id,observed_at,valid_from,details) VALUES (%s,%s,%s,%s,%s,%s)",
            (link_id, origin, source, collected, collected, Jsonb(link.get("details") or {})),
        )
        cur.execute(
            "INSERT INTO navis.topology_link_endpoint(link_id,endpoint_number,interface_id) VALUES (%s,1,%s),(%s,2,%s)",
            (link_id, left_id, link_id, right_id),
        )
        count += 1
    return count


def process_submission(connection_factory, submission_id):
    """Persist failure diagnostics separately after atomic normalization rolls back."""
    try:
        return _process_submission(connection_factory, submission_id)
    except Exception as exc:
        from psycopg.types.json import Jsonb
        expected = isinstance(exc, (ValueError, PermissionError, LookupError))
        error = {
            "code": "VALIDATION_OR_IDENTITY_FAILED" if expected else "WORKER_ERROR",
            "message": str(exc)[:1000] if expected else "Database or worker error; inspect service logs and retry.",
            "normalization_committed": False,
        }
        try:
            with connection_factory() as conn, conn.cursor() as cur:
                cur.execute(
                    """UPDATE navis.ingestion_submission SET processing_error=%s,
                       processing_attempts=processing_attempts+1,last_attempt_at=now(),updated_at=now()
                       WHERE id=%s AND status NOT IN ('processed','raw_only')""",
                    (Jsonb(error), submission_id),
                )
        except Exception:
            logging.getLogger(__name__).exception("Could not persist processing failure for ingestion %s", submission_id)
        raise


def _process_submission(connection_factory, submission_id):
    """Process one staged submission; failures roll back all database writes.

    Invoke only from a trusted worker with restricted database permissions.
    Identity mappings must be unique and valid at collection time.
    """
    from psycopg.types.json import Jsonb
    with connection_factory() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT source_system_id, external_device_id, claimed_device_id, adapter_name, input_format, format_version, data_type, collected_at, completeness, payload, status, object_class FROM navis.ingestion_submission WHERE id=%s FOR UPDATE",
                (submission_id,),
            )
            row = cur.fetchone()
            if row is None:
                raise LookupError("submission not found")
            source, external, claimed, adapter, fmt, version, kind, collected, completeness, payload, status, object_class = row
            if status in ("processed", "raw_only"):
                raise ValueError("submission already processed")

            vendor = vendor_adapters.canonical_vendor(adapter)
            is_normalized = (adapter, fmt, version) == ("navis", "normalized-json", "1")
            if not is_normalized and vendor is None:
                raise ValueError("unsupported adapter")

            digest = hashlib.sha256(Path(normalized_adapter.__file__).read_bytes()).digest()
            cur.execute(
                "SELECT 1 FROM navis.adapter_artifact WHERE product=%s AND version=%s AND artifact_name=%s AND digest_algorithm='sha256' AND digest=%s AND status='approved'",
                ("navis", "1", "normalized_adapter.py", digest),
            )
            if cur.fetchone() is None:
                raise PermissionError("adapter artifact is not approved")

            cur.execute(
                "SELECT DISTINCT device_id FROM navis.device_identity_mapping WHERE source_system_id=%s AND external_id=%s AND object_class=%s AND valid_from<=%s AND (valid_until IS NULL OR valid_until>%s)",
                (source, external, object_class, collected, collected),
            )
            devices = [r[0] for r in cur.fetchall()]
            if len(devices) != 1 or (claimed is not None and claimed != devices[0]):
                raise ValueError("device identity requires confirmation")

            sections: dict[str, list[dict]] = {}
            payload_meta: dict[str, dict] = {}
            supported = False
            if vendor is not None:
                raw_sections = vendor_adapters.adapt_vendor_payload(adapter, kind, collected, payload)
                for sec_kind, sec_entries in raw_sections.items():
                    sec_payload = {"entries": sec_entries}
                    if sec_kind == "route" and isinstance(payload, dict) and payload.get("table_kind"):
                        sec_payload["table_kind"] = payload["table_kind"]
                    sections[sec_kind] = normalized_adapter.normalize(sec_kind, sec_payload)
                    payload_meta[sec_kind] = sec_payload
                supported = bool(sections)
            elif kind in ("mac", "route", "policy", "interface", "neighbor", "nat", "security_zone", "routing_protocol", "bfd"):
                sections[kind] = normalized_adapter.normalize(kind, payload)
                payload_meta[kind] = payload
                supported = True

            batch, snapshot, run = uuid4(), uuid4(), uuid4()
            cur.execute("INSERT INTO navis.import_batch(id,source_system_id,status) VALUES (%s,%s,'processed')", (batch, source))
            cur.execute("INSERT INTO navis.device_snapshot(id,device_id,import_batch_id,collected_at) VALUES (%s,%s,%s,%s)", (snapshot, devices[0], batch, collected))
            cur.execute(
                "INSERT INTO navis.raw_payload(id,snapshot_id,data_type,format,format_version,payload) VALUES (%s,%s,%s,%s,%s,%s)",
                (uuid4(), snapshot, kind, fmt, version, Jsonb(payload)),
            )

            processed_count = 0
            if supported:
                cur.execute(
                    "INSERT INTO navis.normalization_run(id,snapshot_id,adapter_name,adapter_version,started_at,status) VALUES (%s,%s,%s,%s,now(),'completed')",
                    (run, snapshot, adapter, version),
                )
                interfaces, contexts, points, rulesets = {}, {}, {}, {}
                # Write interfaces first so zones/routes/policies/protocols in the same bundle share interface IDs.
                ordered_kinds = [k for k in ("interface", "security_zone", "route", "routing_protocol", "bfd", "neighbor", "mac", "policy", "nat") if k in sections]
                for sec_kind in ordered_kinds:
                    sec_entries = sections[sec_kind]
                    _write_section(
                        cur, snapshot, run, sec_kind, sec_entries, collected, completeness,
                        payload_meta.get(sec_kind, {}), interfaces, contexts, points, rulesets,
                    )
                    processed_count += len(sec_entries)
            elif kind == "topology" and isinstance(payload, dict) and isinstance(payload.get("links"), list):
                cur.execute("INSERT INTO navis.snapshot_coverage(id,snapshot_id,data_type,coverage) VALUES (%s,%s,%s,%s)", (uuid4(), snapshot, kind, completeness))
                processed_count = _write_topology_links(cur, source, collected, payload["links"])
                supported = True
            else:
                cur.execute("INSERT INTO navis.snapshot_coverage(id,snapshot_id,data_type,coverage) VALUES (%s,%s,%s,%s)", (uuid4(), snapshot, kind, completeness))

            cur.execute(
                """UPDATE navis.ingestion_submission SET status=%s,snapshot_id=%s,updated_at=now(),
                   processed_items=%s,processing_attempts=processing_attempts+1,last_attempt_at=now(),processing_error=NULL WHERE id=%s""",
                ("processed" if supported else "raw_only", snapshot, processed_count if supported else 0, submission_id),
            )
    return snapshot
