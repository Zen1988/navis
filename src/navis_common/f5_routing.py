"""Translate F5 BIG-IP Advanced Routing (ZebOS / imish + tmsh) into Navis control-plane models.

Parses ZebOS BGP/iBGP, OSPF, BFD sessions, RIB routes, and TMOS VLAN/Self-IP MTU
scoped to a BIG-IP partition and route domain (vrf = 'f5:<partition>:<route_domain>').
Never emits password/key material.
"""
from ipaddress import ip_address, ip_interface, ip_network
import re

from .ios_routing import _parse_bgp_config, _parse_bgp_neighbors_op, _parse_ospf_interfaces_op


F5_DEFAULT_ADS = {"static": 1, "ebgp": 20, "ospf": 110, "ibgp": 200}
_SENSITIVE = re.compile(r"\b(password|secret|key-string|authentication-key|md5)\b", re.I)


def _redact(text):
    return "\n".join(
        "! navis-redacted-sensitive-line" if _SENSITIVE.search(line) else line
        for line in (text or "").splitlines()
    )


def _outputs(export):
    if not isinstance(export, dict) or not export.get("device_id") or not export.get("collected_at"):
        raise ValueError("device_id and collected_at are required")
    result = {}
    for row in export.get("results") or []:
        cmd = row.get("name") or row.get("command")
        if not cmd or row.get("failed"):
            continue
        stdout = row.get("stdout", "")
        if isinstance(stdout, list):
            stdout = "\n".join(str(x) for x in stdout)
        result[cmd] = _redact(stdout)
    return result


def _parse_tmsh_vlans_and_self_ips(vlan_text, self_text, vrf):
    vlan_mtu = {}
    vlan_tag = {}
    cur_vlan = None
    for raw in (vlan_text or "").splitlines():
        line = raw.strip()
        m_v = re.match(r"^net vlan (\S+)\s*\{", line)
        if m_v:
            cur_vlan = m_v.group(1)
            continue
        if cur_vlan:
            m_m = re.match(r"^mtu (\d+)$", line)
            if m_m:
                vlan_mtu[cur_vlan] = int(m_m.group(1))
            m_t = re.match(r"^tag (\d+)$", line)
            if m_t:
                vlan_tag[cur_vlan] = int(m_t.group(1))
            if line == "}":
                cur_vlan = None

    interfaces = []
    cur_self = None
    cur_data = None
    for raw in (self_text or "").splitlines():
        line = raw.strip()
        m_s = re.match(r"^net self (\S+)\s*\{", line)
        if m_s:
            cur_self = m_s.group(1)
            cur_data = {"name": cur_self, "vlan": None, "address": None, "traffic_group": None}
            continue
        if cur_self and cur_data is not None:
            m_a = re.match(r"^address (\S+)$", line)
            if m_a:
                cur_data["address"] = m_a.group(1)
            m_v = re.match(r"^vlan (\S+)$", line)
            if m_v:
                cur_data["vlan"] = m_v.group(1)
            m_tg = re.match(r"^traffic-group (\S+)$", line)
            if m_tg:
                cur_data["traffic_group"] = m_tg.group(1)
            if line == "}":
                vlan_name = cur_data["vlan"] or cur_self
                short_vlan = vlan_name.rsplit("/", 1)[-1]
                mtu = vlan_mtu.get(vlan_name) or vlan_mtu.get(short_vlan)
                tag = vlan_tag.get(vlan_name) or vlan_tag.get(short_vlan)
                addr_raw = cur_data["address"]
                addrs = []
                if addr_raw:
                    host_part, _, mask = addr_raw.partition("/")
                    host_clean = host_part.split("%", 1)[0]
                    addrs.append(str(ip_interface(f"{host_clean}/{mask}" if mask else host_clean)))
                cfg = {"origin": "f5_self_ip", "vlan": vlan_name, "traffic_group": cur_data["traffic_group"]}
                if mtu:
                    cfg["ip_mtu"] = mtu
                iface = {
                    "name": short_vlan,
                    "native_id": short_vlan,
                    "kind": "vlan",
                    "vrf": vrf,
                    "operational_state": "up",
                    "addresses": addrs,
                    "config": cfg,
                }
                if tag and 1 <= tag <= 4094:
                    iface["vlans"] = [tag]
                interfaces.append(iface)
                cur_self, cur_data = None, None
    return interfaces


def _extract_imish_section(running_cfg, header_prefix):
    lines = []
    in_block = False
    for raw in (running_cfg or "").splitlines():
        if raw.startswith(header_prefix):
            in_block = True
            lines.append(raw)
        elif in_block:
            if raw.startswith(" ") or raw.startswith("\t") or not raw.strip():
                lines.append(raw)
            else:
                in_block = False
    return "\n".join(lines)


def _parse_imish_ospf(running_cfg, op_if_text, vrf):
    ospf_cfg = _extract_imish_section(running_cfg, "router ospf")
    op_ifs = _parse_ospf_interfaces_op(op_if_text)
    if not ospf_cfg and not op_ifs:
        return None
    rid = None
    gr = {"enabled": False, "helper_mode": True, "restart_time_sec": 120}
    redist = []
    passive_ifaces = set()
    for raw in ospf_cfg.splitlines():
        line = raw.strip()
        m_r = re.match(r"^(?:ospf )?router-id (\S+)$", line)
        if m_r:
            rid = str(ip_address(m_r.group(1)))
        elif "graceful-restart" in line or "nsf" in line:
            gr["enabled"] = True
        elif line.startswith("passive-interface "):
            passive_ifaces.add(line.split()[1])
        elif line.startswith("redistribute "):
            parts = line.split()
            src = parts[1].lower()
            m_rm = re.search(r"route-map (\S+)", line)
            redist.append({"source_protocol": src, "filtered": bool(m_rm), "policy_name": m_rm.group(1) if m_rm else None})

    # Also inspect interface blocks in imish running-config for OSPF / BFD lines
    if_cfg = {}
    cur_if = None
    for raw in (running_cfg or "").splitlines():
        if raw.startswith("interface "):
            cur_if = raw.split(None, 1)[1].strip()
            if_cfg.setdefault(cur_if, {})
        elif cur_if and raw.startswith(" "):
            ln = raw.strip()
            if ln.startswith("ip ospf cost ") and ln.split()[-1].isdigit():
                if_cfg[cur_if]["cost"] = int(ln.split()[-1])
            elif ln.startswith("ip ospf hello-interval ") and ln.split()[-1].isdigit():
                if_cfg[cur_if]["hello_sec"] = int(ln.split()[-1])
            elif ln.startswith("ip ospf dead-interval ") and ln.split()[-1].isdigit():
                if_cfg[cur_if]["dead_sec"] = int(ln.split()[-1])
            elif ln.startswith("ip ospf network "):
                nt = ln.split()[-1].lower()
                if_cfg[cur_if]["network_type"] = "point_to_point" if "point" in nt else "broadcast" if "broadcast" in nt else nt
            elif ln == "ip ospf mtu-ignore":
                if_cfg[cur_if]["mtu_ignore"] = True
            elif ln.startswith("ip ospf bfd") or ln.startswith("bfd interval"):
                if_cfg[cur_if]["bfd_enabled"] = True
        else:
            cur_if = None

    ospf_interfaces = []
    for name in sorted(set(op_ifs) | {k for k, v in if_cfg.items() if any(x in v for x in ("cost", "hello_sec", "dead_sec", "network_type"))}):
        op = op_ifs.get(name, {})
        cfg = if_cfg.get(name, {})
        hello = cfg.get("hello_sec", op.get("hello_sec", 10))
        dead = cfg.get("dead_sec", op.get("dead_sec", hello * 4))
        ospf_interfaces.append({
            "interface": name,
            "area": op.get("area") or "0.0.0.0",
            "cost": cfg.get("cost", op.get("cost", 10)),
            "hello_sec": hello,
            "dead_sec": dead,
            "network_type": cfg.get("network_type", op.get("network_type", "broadcast")),
            "passive": op.get("passive", name in passive_ifaces),
            "mtu_ignore": bool(cfg.get("mtu_ignore", False)),
            "bfd_enabled": bool(cfg.get("bfd_enabled", op.get("bfd_enabled", False))),
            "auth": {"enabled": False, "mode": None},
        })

    return {
        "vrf": vrf,
        "protocol": "ospf",
        "instance_id": "default",
        "router_id": rid,
        "admin_distances": dict(F5_DEFAULT_ADS),
        "graceful_restart": gr,
        "redistribution": redist,
        "peers": [],
        "ospf_interfaces": ospf_interfaces,
    }


def _parse_imish_bfd(running_cfg, bfd_text, vrf):
    # Parse `bfd interval <tx> min_rx <rx> multiplier <m>` defaults from interface blocks
    if_timers = {}
    cur_if = None
    for raw in (running_cfg or "").splitlines():
        if raw.startswith("interface "):
            cur_if = raw.split(None, 1)[1].strip()
        elif cur_if and raw.startswith(" "):
            m = re.match(r"bfd interval (\d+) min_rx (\d+) multiplier (\d+)", raw.strip())
            if m:
                if_timers[cur_if] = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        else:
            cur_if = None

    sessions = []
    current = None
    for raw in (bfd_text or "").splitlines():
        line = raw.strip()
        # Tabular or detailed ZebOS `show bfd session`
        m_row = re.match(r"^([0-9a-fA-F:.]+)\s+\S+\s+(Up|Down|Init|AdminDown)\s+(\S+)", line)
        if m_row:
            p_ip = str(ip_address(m_row.group(1)))
            st = m_row.group(2).lower()
            st = "admin_down" if st == "admindown" else st
            iface = m_row.group(3)
            tx, rx, mult = if_timers.get(iface, (None, None, None))
            current = {
                "vrf": vrf,
                "interface": iface,
                "peer_address": p_ip,
                "session_state": st,
                "configured_min_tx_ms": tx,
                "configured_min_rx_ms": rx,
                "configured_multiplier": mult,
                "effective_detect_ms": (rx * mult) if (rx and mult) else None,
                "clients": [],
            }
            sessions.append(current)
            continue
        if not current:
            continue
        m_t = re.search(r"MinTx(?:Int)?:\s*(\d+).*MinRx(?:Int)?:\s*(\d+).*Mult(?:iplier)?:\s*(\d+)", line)
        if m_t:
            tx, rx, mult = int(m_t.group(1)), int(m_t.group(2)), int(m_t.group(3))
            if tx >= 10000:
                tx //= 1000
            if rx >= 10000:
                rx //= 1000
            current["configured_min_tx_ms"] = tx
            current["configured_min_rx_ms"] = rx
            current["configured_multiplier"] = mult
            current["negotiated_tx_ms"] = tx
            current["negotiated_rx_ms"] = rx
            current["negotiated_multiplier"] = mult
            current["effective_detect_ms"] = rx * mult
        m_cl = re.search(r"Clients?:\s*(.+)$", line, re.I)
        if m_cl:
            current["clients"] = [c.strip().lower() for c in re.split(r"[\s,]+", m_cl.group(1)) if c.strip()]
    return sessions


def _parse_imish_routes(route_text, vrf):
    routes = []
    for raw in (route_text or "").splitlines():
        line = raw.strip()
        # ZebOS `show ip route` style: "O>* 10.50.0.0/16 [110/10] via 10.0.0.1, external, 00:10:00"
        # or non-selected candidate: "B   10.50.0.0/16 [200/0] via 10.0.0.1, external, 00:10:00"
        m = re.match(r"^([CSOBK](?:\s+(?:E1|E2|IA))?[>* ]*)\s+([0-9a-fA-F:.]+/\d+)\s+(.+)$", line)
        if not m:
            continue
        code_raw, dest_raw, rest = m.group(1).strip(), m.group(2), m.group(3)
        installed = ">" in code_raw or "*" in code_raw
        code = re.sub(r"[>*]", "", code_raw).strip()
        dest = str(ip_network(dest_raw, strict=False))
        m_ad = re.search(r"\[(\d+)/(\d+)\]", rest)
        ad = int(m_ad.group(1)) if m_ad else None
        metric = int(m_ad.group(2)) if m_ad else None
        if code.startswith("C"):
            proto = "connected"
        elif code.startswith("S") or code.startswith("K"):
            proto = "static"
        elif code.startswith("B"):
            proto = "ibgp" if ad == 200 else "ebgp" if ad == 20 else "bgp"
        elif code.startswith("O"):
            proto = "ospf_ext2" if "E2" in code else "ospf_ext1" if "E1" in code else "ospf_inter" if "IA" in code else "ospf"
        else:
            proto = "unknown"
        direct = "is directly connected" in rest
        m_via = re.search(r"\bvia\s+([0-9a-fA-F:.]+)", rest)
        nh = str(ip_address(m_via.group(1))) if (m_via and not direct) else None
        fields = [f.strip() for f in rest.split(",")]
        iface = fields[1] if len(fields) >= 2 and re.fullmatch(r"[A-Za-z0-9_./:-]+", fields[1]) else None
        entry = {
            "vrf": vrf,
            "destination": dest,
            "next_hop": nh,
            "interface": iface,
            "route_type": "connected" if direct else "forward",
            "protocol": proto,
            "preference": ad,
            "metric": metric,
            "installed": installed,
            "details": {"origin": "f5_imish_rib", "native": raw},
        }
        if proto == "static":
            entry["tracking"] = {"enabled": False, "kind": None, "state": None, "target": None}
        if entry["route_type"] == "forward" and nh is None and iface is None:
            continue
        routes.append(entry)
    return routes


def _detect_raw_f5_bgp_auth_peers(export):
    auth_peers = set()
    for row in export.get("results") or []:
        if (row.get("name") or row.get("command")) != "imish-running-config" or row.get("failed"):
            continue
        stdout = row.get("stdout", "")
        if isinstance(stdout, list):
            stdout = "\n".join(str(x) for x in stdout)
        for raw in (stdout or "").splitlines():
            m = re.match(r"^\s*neighbor\s+([0-9a-fA-F:.]+)\s+password\b", raw, re.I)
            if m:
                try:
                    auth_peers.add(str(ip_address(m.group(1))))
                except ValueError:
                    pass
    return auth_peers


def translate_f5_control_plane(export, *, partition="Common", route_domain=0):
    """Extract normalized interfaces, routes, routing_protocols, and bfd_sessions from F5 tmsh/imish export."""
    auth_peers = _detect_raw_f5_bgp_auth_peers(export)
    out = _outputs(export)
    vrf = f"f5:{partition}:{route_domain}"
    interfaces = _parse_tmsh_vlans_and_self_ips(out.get("vlans", ""), out.get("self-ips", ""), vrf)
    running = out.get("imish-running-config", "")
    bgp_cfg = _extract_imish_section(running, "router bgp")
    op_bgp = _parse_bgp_neighbors_op(out.get("imish-bgp-neighbors", ""))
    bgp_insts = _parse_bgp_config(bgp_cfg, op_bgp)
    for inst in bgp_insts:
        inst["vrf"] = vrf
        inst["admin_distances"] = dict(F5_DEFAULT_ADS)
        for peer in inst.get("peers") or []:
            if peer["peer_address"] in auth_peers:
                peer["auth"] = {"enabled": True, "mode": "md5"}
    ospf_inst = _parse_imish_ospf(running, out.get("imish-ospf-interface", ""), vrf)
    protos = bgp_insts + ([ospf_inst] if ospf_inst else [])
    bfds = _parse_imish_bfd(running, out.get("imish-bfd-session", ""), vrf)
    routes = _parse_imish_routes(out.get("imish-ip-route", ""), vrf)
    return {
        "device_id": export["device_id"],
        "interfaces": interfaces,
        "routes": routes,
        "routing_protocols": protos,
        "bfd_sessions": bfds,
    }
