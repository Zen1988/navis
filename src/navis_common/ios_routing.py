"""Translate Cisco IOS / IOS-XE BGP/iBGP, OSPF, and BFD evidence into Navis control-plane models.

Never emits password/key material; redacted or present authentication lines reduce to {enabled, mode}.
"""
from collections import defaultdict
from ipaddress import ip_address
import re

from .ios_adapter import CONFIG_COMMANDS, command_outputs, parse_interfaces


IOS_DEFAULT_ADS = {"static": 1, "ebgp": 20, "ospf": 110, "ibgp": 200}


def _parse_bgp_neighbors_op(text):
    """Parse `show ip bgp all neighbors` blocks into per-peer operational dicts."""
    peers = {}
    current_ip = None
    for raw in (text or "").splitlines():
        m_hdr = re.match(r"^BGP neighbor is ([0-9a-fA-F:.]+),", raw.strip())
        if m_hdr:
            try:
                current_ip = str(ip_address(m_hdr.group(1)))
            except ValueError:
                current_ip = None
                continue
            peers[current_ip] = {"peer_address": current_ip}
            m_as = re.search(r"remote AS (\d+),\s*(internal|external)\s+link", raw)
            if m_as:
                peers[current_ip]["remote_asn"] = int(m_as.group(1))
                peers[current_ip]["peer_type"] = "ibgp" if m_as.group(2) == "internal" else "ebgp"
            continue
        if not current_ip:
            continue
        cur = peers[current_ip]
        line = raw.strip()
        m_st = re.search(r"BGP state = ([A-Za-z]+)", line)
        if m_st:
            cur["session_state"] = m_st.group(1).lower()
        m_neg = re.search(r"hold time is (\d+),\s*keepalive interval is (\d+)", line)
        if m_neg:
            cur["negotiated_hold_sec"] = int(m_neg.group(1))
            cur["negotiated_keepalive_sec"] = int(m_neg.group(2))
        m_cfg = re.search(r"Configured hold time is (\d+),\s*keepalive interval is (\d+)", line)
        if m_cfg:
            cur["configured_hold_sec"] = int(m_cfg.group(1))
            cur["configured_keepalive_sec"] = int(m_cfg.group(2))
        m_min = re.search(r"Minimum holdtime from neighbor is (\d+)", line)
        if m_min:
            cur["min_hold_sec"] = int(m_min.group(1))
        if "Graceful Restart Capability:" in line:
            cur["gr_negotiated"] = "advertised and received" in line.lower()
        m_gr_rt = re.search(r"Restart time advertised to peer is (\d+)", line)
        if m_gr_rt:
            cur["gr_restart_time_sec"] = int(m_gr_rt.group(1))
        if "BFD" in line and "enabled" in line.lower():
            cur["bfd_enabled"] = True
        m_pfx = re.search(r"Prefixes Current:\s+\d+\s+(\d+)", line)
        if m_pfx:
            cur["received_prefixes"] = int(m_pfx.group(1))
        m_loc = re.search(r"Local host:\s*([0-9a-fA-F:.]+)", line)
        if m_loc:
            try:
                cur["local_address"] = str(ip_address(m_loc.group(1)))
            except ValueError:
                pass
    return peers


def _parse_bgp_config(text, op_peers):
    """Parse `show running-config | section ^router bgp` into normalized routing_protocol entries."""
    instances = []
    current_asn = None
    current_vrf = "default"
    by_vrf = {}

    def ensure_vrf(vrf):
        if vrf not in by_vrf:
            by_vrf[vrf] = {
                "vrf": vrf,
                "protocol": "bgp",
                "instance_id": str(current_asn) if current_asn is not None else "default",
                "local_asn": current_asn,
                "router_id": None,
                "admin_distances": dict(IOS_DEFAULT_ADS),
                "default_timers": {"keepalive_sec": 60, "hold_sec": 180},
                "graceful_restart": {"enabled": False, "helper_mode": False, "restart_time_sec": 120, "stale_path_time_sec": 360},
                "redistribution": [],
                "peers_map": {},
                "ospf_interfaces": [],
            }
        return by_vrf[vrf]

    def ensure_peer(vrf_obj, peer_ip):
        pmap = vrf_obj["peers_map"]
        if peer_ip not in pmap:
            pmap[peer_ip] = {
                "peer_address": peer_ip,
                "local_address": None,
                "interface": None,
                "remote_asn": None,
                "peer_type": "unknown",
                "route_reflector_client": False,
                "admin_state": "enabled",
                "session_state": "unknown",
                "timers": {},
                "graceful_restart": {},
                "bfd": {"enabled": False},
                "auth": {"enabled": False, "mode": None},
                "prefix_limits": {},
                "policy_refs": {"ebgp_multihop_ttl": 1, "next_hop_self": False},
            }
        return pmap[peer_ip]

    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line == "!":
            continue
        m_rtr = re.match(r"^router bgp (\d+)$", line)
        if m_rtr:
            current_asn = int(m_rtr.group(1))
            current_vrf = "default"
            ensure_vrf("default")
            continue
        if current_asn is None:
            continue
        m_af = re.match(r"^address-family ipv[46](?: unicast)?(?: vrf (\S+))?$", line)
        if m_af:
            current_vrf = m_af.group(1) or "default"
            ensure_vrf(current_vrf)
            continue
        if line == "exit-address-family":
            current_vrf = "default"
            continue

        vobj = ensure_vrf(current_vrf)
        m_rid = re.match(r"^bgp router-id (\S+)$", line)
        if m_rid:
            try:
                vobj["router_id"] = str(ip_address(m_rid.group(1)))
            except ValueError:
                pass
            continue
        if line.startswith("bgp graceful-restart"):
            vobj["graceful_restart"]["enabled"] = True
            vobj["graceful_restart"]["helper_mode"] = True
            m_rt = re.search(r"restart-time (\d+)", line)
            if m_rt:
                vobj["graceful_restart"]["restart_time_sec"] = int(m_rt.group(1))
            m_st = re.search(r"stalepath-time (\d+)", line)
            if m_st:
                vobj["graceful_restart"]["stale_path_time_sec"] = int(m_st.group(1))
            continue
        m_tm = re.match(r"^timers bgp (\d+) (\d+)(?: (\d+))?$", line)
        if m_tm:
            vobj["default_timers"] = {"keepalive_sec": int(m_tm.group(1)), "hold_sec": int(m_tm.group(2))}
            if m_tm.group(3):
                vobj["default_timers"]["min_hold_sec"] = int(m_tm.group(3))
            continue
        m_red = re.match(r"^redistribute (\S+)(.*)$", line)
        if m_red:
            src = m_red.group(1).lower()
            rest = m_red.group(2)
            m_rm = re.search(r"route-map (\S+)", rest)
            vobj["redistribution"].append({
                "source_protocol": src,
                "filtered": bool(m_rm),
                "policy_name": m_rm.group(1) if m_rm else None,
            })
            continue
        m_nb = re.match(r"^neighbor ([0-9a-fA-F:.]+) (.+)$", line)
        if m_nb:
            try:
                p_ip = str(ip_address(m_nb.group(1)))
            except ValueError:
                continue
            pobj = ensure_peer(vobj, p_ip)
            cmd = m_nb.group(2).strip()
            if cmd.startswith("remote-as "):
                rasn = int(cmd.split()[1])
                pobj["remote_asn"] = rasn
                pobj["peer_type"] = "ibgp" if rasn == current_asn else "ebgp"
            elif cmd.startswith("timers "):
                parts = cmd.split()
                if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
                    pobj["timers"]["configured_keepalive_sec"] = int(parts[1])
                    pobj["timers"]["configured_hold_sec"] = int(parts[2])
                    if len(parts) >= 4 and parts[3].isdigit():
                        pobj["timers"]["min_hold_sec"] = int(parts[3])
            elif "fall-over bfd" in cmd:
                pobj["bfd"] = {"enabled": True}
            elif cmd == "next-hop-self":
                pobj["policy_refs"]["next_hop_self"] = True
            elif cmd == "route-reflector-client":
                pobj["route_reflector_client"] = True
            elif cmd.startswith("ebgp-multihop"):
                parts = cmd.split()
                pobj["policy_refs"]["ebgp_multihop_ttl"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 255
            elif cmd.startswith("maximum-prefix "):
                parts = cmd.split()
                if parts[1].isdigit():
                    pobj["prefix_limits"]["max_prefix"] = int(parts[1])
            elif cmd.startswith("route-map "):
                parts = cmd.split()
                if len(parts) >= 3:
                    key = "import_policy" if parts[2] == "in" else "export_policy" if parts[2] == "out" else None
                    if key:
                        pobj["policy_refs"][key] = parts[1]
            elif cmd.startswith("update-source "):
                pobj["interface"] = cmd.split()[1]
            elif cmd == "shutdown":
                pobj["admin_state"] = "shutdown"
            elif "password" in cmd or "navis-redacted" in cmd:
                pobj["auth"] = {"enabled": True, "mode": "md5"}

    # Merge operational BGP neighbor state and defaults
    for vobj in by_vrf.values():
        peers_list = []
        for p_ip, pobj in sorted(vobj["peers_map"].items()):
            op = op_peers.get(p_ip, {})
            if op.get("remote_asn") is not None and pobj["remote_asn"] is None:
                pobj["remote_asn"] = op["remote_asn"]
            if op.get("peer_type") and pobj["peer_type"] == "unknown":
                pobj["peer_type"] = op["peer_type"]
            if op.get("session_state"):
                pobj["session_state"] = op["session_state"]
            if op.get("local_address") and not pobj["local_address"]:
                pobj["local_address"] = op["local_address"]
            if op.get("bfd_enabled"):
                pobj["bfd"]["enabled"] = True
            pobj["timers"].setdefault("configured_keepalive_sec", op.get("configured_keepalive_sec") or vobj["default_timers"]["keepalive_sec"])
            pobj["timers"].setdefault("configured_hold_sec", op.get("configured_hold_sec") or vobj["default_timers"]["hold_sec"])
            if op.get("negotiated_keepalive_sec") is not None:
                pobj["timers"]["negotiated_keepalive_sec"] = op["negotiated_keepalive_sec"]
            if op.get("negotiated_hold_sec") is not None:
                pobj["timers"]["negotiated_hold_sec"] = op["negotiated_hold_sec"]
            if op.get("min_hold_sec") is not None:
                pobj["timers"]["min_hold_sec"] = op["min_hold_sec"]
            if vobj["default_timers"].get("min_hold_sec") is not None:
                pobj["timers"].setdefault("min_hold_sec", vobj["default_timers"]["min_hold_sec"])
            gr = dict(vobj["graceful_restart"])
            if op.get("gr_negotiated") is not None:
                gr["negotiated"] = op["gr_negotiated"]
            if op.get("gr_restart_time_sec") is not None:
                gr["restart_time_sec"] = op["gr_restart_time_sec"]
            pobj["graceful_restart"] = gr
            if op.get("received_prefixes") is not None:
                pobj["prefix_limits"]["received_prefixes"] = op["received_prefixes"]
            peers_list.append(pobj)
        del vobj["peers_map"]
        vobj["peers"] = peers_list
        instances.append(vobj)
    return instances


def _parse_ospf_interfaces_op(text):
    """Parse `show ip ospf interface` operational output per interface name."""
    result = {}
    current = None
    for raw in (text or "").splitlines():
        m_hdr = re.match(r"^(\S+) is (?:up|down), line protocol is", raw.strip())
        if m_hdr:
            current = m_hdr.group(1)
            result[current] = {"interface": current}
            continue
        if not current:
            continue
        cur = result[current]
        line = raw.strip()
        m_area = re.search(r"Area (\S+)", line)
        if m_area:
            cur["area"] = m_area.group(1).rstrip(",")
        m_cost = re.search(r"Network Type (\S+),\s*Cost:\s*(\d+)", line)
        if m_cost:
            nt = m_cost.group(1).lower()
            cur["network_type"] = "point_to_point" if "point" in nt else "broadcast" if "broadcast" in nt else "nbma" if "nbma" in nt else "unknown"
            cur["cost"] = int(m_cost.group(2))
        m_tm = re.search(r"Hello (\d+),\s*Dead (\d+)", line)
        if m_tm:
            cur["hello_sec"] = int(m_tm.group(1))
            cur["dead_sec"] = int(m_tm.group(2))
        if "No Hellos (Passive interface)" in line:
            cur["passive"] = True
        if "BFD enabled" in line:
            cur["bfd_enabled"] = True
    return result


def _parse_ospf_config(text, interfaces, op_ospf_ifaces):
    """Parse `show running-config | section ^router ospf` + interface OSPF settings."""
    instances = []
    current = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line == "!":
            continue
        m_rtr = re.match(r"^router ospf (\d+)(?: vrf (\S+))?$", line)
        if m_rtr:
            current = {
                "vrf": m_rtr.group(2) or "default",
                "protocol": "ospf",
                "instance_id": m_rtr.group(1),
                "router_id": None,
                "admin_distances": dict(IOS_DEFAULT_ADS),
                "graceful_restart": {"enabled": False, "helper_mode": True, "restart_time_sec": 120},
                "redistribution": [],
                "peers": [],
                "ospf_interfaces": [],
                "_passive_default": False,
                "_passive_ifaces": set(),
                "_no_passive_ifaces": set(),
                "_bfd_all": False,
            }
            instances.append(current)
            continue
        if current is None:
            continue
        m_rid = re.match(r"^router-id (\S+)$", line)
        if m_rid:
            try:
                current["router_id"] = str(ip_address(m_rid.group(1)))
            except ValueError:
                pass
        elif line.startswith("nsf"):
            current["graceful_restart"]["enabled"] = True
        elif line == "bfd all-interfaces":
            current["_bfd_all"] = True
        elif line == "passive-interface default":
            current["_passive_default"] = True
        elif line.startswith("passive-interface "):
            current["_passive_ifaces"].add(line.split()[1])
        elif line.startswith("no passive-interface "):
            current["_no_passive_ifaces"].add(line.split()[2])
        elif line.startswith("redistribute "):
            parts = line.split()
            src = parts[1].lower()
            m_rm = re.search(r"route-map (\S+)", line)
            m_tag = re.search(r"tag (\d+)", line)
            current["redistribution"].append({
                "source_protocol": src,
                "filtered": bool(m_rm),
                "policy_name": m_rm.group(1) if m_rm else None,
                "tag": int(m_tag.group(1)) if m_tag else None,
            })

    # Correlate interface-level OSPF config + operational show ip ospf interface
    for inst in instances:
        pid = inst["instance_id"]
        vrf = inst["vrf"]
        for iface in interfaces:
            if iface.get("vrf", "default") != vrf:
                continue
            name = iface["name"]
            lines = (iface.get("config") or {}).get("native_lines") or []
            op = op_ospf_ifaces.get(name, {})
            matched_pid = False
            area = op.get("area")
            cost = op.get("cost")
            hello = op.get("hello_sec")
            dead = op.get("dead_sec")
            nw_type = op.get("network_type")
            mtu_ignore = False
            bfd_en = inst["_bfd_all"] or op.get("bfd_enabled", False)
            auth_en = False
            for ln in lines:
                m_a = re.match(r"^ip ospf (\d+) area (\S+)$", ln)
                if m_a and m_a.group(1) == pid:
                    matched_pid = True
                    area = m_a.group(2)
                elif ln.startswith("ip ospf cost ") and ln.split()[-1].isdigit():
                    cost = int(ln.split()[-1])
                elif ln.startswith("ip ospf hello-interval ") and ln.split()[-1].isdigit():
                    hello = int(ln.split()[-1])
                elif ln.startswith("ip ospf dead-interval ") and ln.split()[-1].isdigit():
                    dead = int(ln.split()[-1])
                elif ln.startswith("ip ospf network "):
                    nt = ln.split()[-1].lower()
                    nw_type = "point_to_point" if "point" in nt else "broadcast" if "broadcast" in nt else nt
                elif ln == "ip ospf mtu-ignore":
                    mtu_ignore = True
                elif ln == "ip ospf bfd":
                    bfd_en = True
                elif ln.startswith("ip ospf authentication") or "message-digest" in ln:
                    auth_en = True
            if matched_pid or op:
                passive = op.get("passive")
                if passive is None:
                    passive = (name in inst["_passive_ifaces"]) or (inst["_passive_default"] and name not in inst["_no_passive_ifaces"])
                inst["ospf_interfaces"].append({
                    "interface": name,
                    "area": area or "0.0.0.0",
                    "cost": cost if cost is not None else 10,
                    "hello_sec": hello if hello is not None else 10,
                    "dead_sec": dead if dead is not None else (hello * 4 if hello else 40),
                    "network_type": nw_type or "broadcast",
                    "passive": bool(passive),
                    "mtu_ignore": mtu_ignore,
                    "bfd_enabled": bool(bfd_en),
                    "auth": {"enabled": auth_en, "mode": "md5" if auth_en else None},
                })
        for priv in ("_passive_default", "_passive_ifaces", "_no_passive_ifaces", "_bfd_all"):
            del inst[priv]
    return instances


def _parse_bfd_neighbors_op(text, interfaces):
    """Parse `show bfd neighbors details` into normalized bfd entries."""
    vrf_by_if = {i["name"]: i.get("vrf", "default") for i in interfaces}
    sessions = []
    current = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        m_row = re.match(r"^([0-9a-fA-F:.]+)\s+\d+/\d+\s+\S+\s+(Up|Down|Init|AdminDown)\s+(\S+)$", line)
        if m_row:
            try:
                peer_ip = str(ip_address(m_row.group(1)))
            except ValueError:
                continue
            state_raw = m_row.group(2).lower()
            state = "admin_down" if state_raw == "admindown" else state_raw
            iface = m_row.group(3)
            current = {
                "vrf": vrf_by_if.get(iface, "default"),
                "interface": iface,
                "peer_address": peer_ip,
                "session_state": state,
                "clients": [],
            }
            sessions.append(current)
            continue
        if not current:
            continue
        m_tx = re.search(r"MinTxInt:\s*(\d+),\s*MinRxInt:\s*(\d+),\s*Multiplier:\s*(\d+)", line)
        if m_tx:
            # IOS displays BFD intervals in microseconds (e.g., 500000 = 500ms) when >= 10000
            tx, rx, mult = int(m_tx.group(1)), int(m_tx.group(2)), int(m_tx.group(3))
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
        m_reg = re.search(r"Registered protocols:\s*(.+)$", line)
        if m_reg:
            current["clients"] = [c.strip().lower() for c in re.split(r"[\s,]+", m_reg.group(1)) if c.strip()]
        if "Control plane independent" in line or "C bit" in line:
            current["c_bit_independent"] = "1" in line or "yes" in line.lower() or "true" in line.lower()
    return sessions


def _detect_raw_bgp_auth_peers(export):
    """Identify peer IPs that have BGP password configured without retaining any secret value."""
    auth_peers = set()
    for result in export.get("results") or []:
        if result.get("command", result.get("item")) != "show running-config | section ^router bgp":
            continue
        stdout = result.get("stdout", [])
        text = stdout if isinstance(stdout, str) else "\n".join(str(x) for x in stdout) if isinstance(stdout, list) else ""
        for raw in text.splitlines():
            m = re.match(r"^\s*neighbor\s+([0-9a-fA-F:.]+)\s+password\b", raw, re.I)
            if m:
                try:
                    auth_peers.add(str(ip_address(m.group(1))))
                except ValueError:
                    pass
    return auth_peers


def translate_ios_control_plane(export):
    """Extract normalized routing_protocol and bfd entries from a Cisco IOS Ansible export."""
    auth_peers = _detect_raw_bgp_auth_peers(export)
    outputs, _ = command_outputs(export)
    interfaces = parse_interfaces(outputs.get(CONFIG_COMMANDS["interfaces"], ""))
    op_bgp = _parse_bgp_neighbors_op(outputs.get("show ip bgp all neighbors", ""))
    bgp_instances = _parse_bgp_config(outputs.get("show running-config | section ^router bgp", ""), op_bgp)
    for inst in bgp_instances:
        for peer in inst.get("peers") or []:
            if peer["peer_address"] in auth_peers:
                peer["auth"] = {"enabled": True, "mode": "md5"}
    op_ospf_if = _parse_ospf_interfaces_op(outputs.get("show ip ospf interface", ""))
    ospf_instances = _parse_ospf_config(outputs.get("show running-config | section ^router ospf", ""), interfaces, op_ospf_if)
    bfd_sessions = _parse_bfd_neighbors_op(outputs.get("show bfd neighbors details", ""), interfaces)
    return bgp_instances + ospf_instances, bfd_sessions
