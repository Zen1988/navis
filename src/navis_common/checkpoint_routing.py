"""Translate Check Point Gaia gateway routing evidence (clish) into Navis normalized models.

Preserves Check Point Gaia's native route Ranks (Administrative Distances):
OSPF intra/inter = 10, Static = 60, OSPF ASE = 150, BGP = 170 (unless overridden).
Never emits secret key material.
"""
from ipaddress import ip_address, ip_interface, ip_network
import re


GAIA_DEFAULT_ADS = {"ospf": 10, "static": 60, "ospf_ext": 150, "ebgp": 170, "ibgp": 170}
_SENSITIVE = re.compile(r"\b(secret|password|md5|simple-password|auth-key|key-string)\b", re.I)


def _redact(text):
    return "\n".join(
        "# navis-redacted-sensitive-line" if _SENSITIVE.search(line) else line
        for line in (text or "").splitlines()
    )


def _outputs(export):
    if not isinstance(export, dict) or not export.get("device_id") or not export.get("collected_at"):
        raise ValueError("device_id and collected_at are required")
    result = {}
    for row in export.get("results") or []:
        cmd = row.get("command")
        if not cmd or row.get("failed"):
            continue
        stdout = row.get("stdout", "")
        if isinstance(stdout, list):
            stdout = "\n".join(str(x) for x in stdout)
        result[cmd] = _redact(stdout)
    return result


def _parse_gaia_interfaces(cfg_text, op_text, vrf):
    by_name = {}

    def ensure(name):
        if name not in by_name:
            kind = "vlan" if "." in name else "virtual" if name.startswith(("lo", "bond", "tun")) else "physical"
            by_name[name] = {
                "name": name,
                "native_id": name,
                "kind": kind,
                "vrf": vrf,
                "operational_state": "unknown",
                "addresses": [],
                "config": {"origin": "checkpoint_gaia", "device_role": "stateful_firewall"},
            }
            if "." in name:
                parent, _, vid = name.rpartition(".")
                by_name[name]["parent"] = parent
                if vid.isdigit() and 1 <= int(vid) <= 4094:
                    by_name[name]["vlans"] = [int(vid)]
        return by_name[name]

    for raw in (cfg_text or "").splitlines():
        line = raw.strip()
        m_ip = re.match(r"^set interface (\S+) ipv4-address (\S+) mask-length (\d+)$", line)
        if m_ip:
            iface = ensure(m_ip.group(1))
            addr = str(ip_interface(f"{m_ip.group(2)}/{m_ip.group(3)}"))
            if addr not in iface["addresses"]:
                iface["addresses"].append(addr)
            continue
        m_mtu = re.match(r"^set interface (\S+) mtu (\d+)$", line)
        if m_mtu:
            ensure(m_mtu.group(1))["config"]["ip_mtu"] = int(m_mtu.group(2))
            continue
        m_st = re.match(r"^set interface (\S+) state (on|off)$", line)
        if m_st:
            ensure(m_st.group(1))["operational_state"] = "up" if m_st.group(2) == "on" else "down"

    current = None
    for raw in (op_text or "").splitlines():
        line = raw.strip()
        m_hdr = re.match(r"^Interface (\S+)$", line)
        if m_hdr:
            current = ensure(m_hdr.group(1))
            continue
        if not current:
            continue
        m_st = re.match(r"^link-state\s+(up|down)$", line, re.I)
        if m_st:
            current["operational_state"] = m_st.group(1).lower()
        m_mtu = re.match(r"^mtu\s+(\d+)$", line, re.I)
        if m_mtu:
            current["config"]["ip_mtu"] = int(m_mtu.group(1))
        m_addr = re.match(r"^ipv4-address\s+([0-9.]+/\d+)$", line, re.I)
        if m_addr:
            addr = str(ip_interface(m_addr.group(1)))
            if addr not in current["addresses"]:
                current["addresses"].append(addr)
    return list(by_name.values())


def _parse_gaia_bgp_op(text):
    peers = {}
    current = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        m_peer = re.match(r"^Peer\s+([0-9a-fA-F:.]+)", line)
        if m_peer:
            try:
                p_ip = str(ip_address(m_peer.group(1)))
            except ValueError:
                current = None
                continue
            current = peers.setdefault(p_ip, {"peer_address": p_ip})
            continue
        if not current:
            continue
        m_st = re.search(r"State:\s*([A-Za-z]+)", line)
        if m_st:
            current["session_state"] = m_st.group(1).lower()
        m_as = re.search(r"Remote AS:\s*(\d+)", line)
        if m_as:
            current["remote_asn"] = int(m_as.group(1))
        m_loc = re.search(r"Local Address:\s*([0-9a-fA-F:.]+)", line)
        if m_loc:
            try:
                current["local_address"] = str(ip_address(m_loc.group(1)))
            except ValueError:
                pass
        m_ka = re.search(r"Keepalive:\s*(\d+)", line)
        if m_ka:
            current["negotiated_keepalive_sec"] = int(m_ka.group(1))
        m_ht = re.search(r"Holdtime:\s*(\d+)", line)
        if m_ht:
            current["negotiated_hold_sec"] = int(m_ht.group(1))
        m_gr = re.search(r"Graceful Restart:\s*(enabled|disabled|yes|no|negotiated)", line, re.I)
        if m_gr:
            current["gr_negotiated"] = m_gr.group(1).lower() in ("enabled", "yes", "negotiated")
        m_pfx = re.search(r"Received Routes:\s*(\d+)", line)
        if m_pfx:
            current["received_prefixes"] = int(m_pfx.group(1))
    return peers


def _parse_gaia_bgp(cfg_text, op_peers, redist_text, vrf):
    local_asn = None
    router_id = None
    ads = dict(GAIA_DEFAULT_ADS)
    gr = {"enabled": False, "helper_mode": False, "restart_time_sec": 120, "stale_path_time_sec": 180}
    peers_map = {}
    has_bgp = False

    def ensure_peer(p_ip, remote_asn=None, kind=None):
        if p_ip not in peers_map:
            peers_map[p_ip] = {
                "peer_address": p_ip,
                "local_address": None,
                "interface": None,
                "remote_asn": remote_asn,
                "peer_type": "ibgp" if kind == "internal" else "ebgp" if kind == "external" else "unknown",
                "admin_state": "enabled",
                "session_state": "unknown",
                "timers": {"configured_keepalive_sec": 30, "configured_hold_sec": 90},
                "graceful_restart": {},
                "bfd": {"enabled": False},
                "auth": {"enabled": False, "mode": None},
                "prefix_limits": {},
                "policy_refs": {"ebgp_multihop_ttl": 1, "next_hop_self": False},
            }
        if remote_asn is not None:
            peers_map[p_ip]["remote_asn"] = remote_asn
        if kind == "internal":
            peers_map[p_ip]["peer_type"] = "ibgp"
        elif kind == "external":
            peers_map[p_ip]["peer_type"] = "ebgp"
        return peers_map[p_ip]

    for raw in (cfg_text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        m_as = re.match(r"^set as (\d+)$", line)
        if m_as:
            local_asn = int(m_as.group(1))
            has_bgp = True
            continue
        m_rid = re.match(r"^set router-id (\S+)$", line)
        if m_rid:
            try:
                router_id = str(ip_address(m_rid.group(1)))
            except ValueError:
                pass
            continue
        m_rank = re.match(r"^set bgp (internal|external) rank (\d+)$", line)
        if m_rank:
            ads["ibgp" if m_rank.group(1) == "internal" else "ebgp"] = int(m_rank.group(2))
            continue
        if line.startswith("set bgp graceful-restart"):
            has_bgp = True
            if " on" in line or line.endswith("on"):
                gr["enabled"] = True
                gr["helper_mode"] = True
            m_rt = re.search(r"restart-time (\d+)", line)
            if m_rt:
                gr["restart_time_sec"] = int(m_rt.group(1))
            m_st = re.search(r"stale-path-time (\d+)", line)
            if m_st:
                gr["stale_path_time_sec"] = int(m_st.group(1))
            continue
        m_peer = re.match(r"^set bgp (internal|external) remote-as (\d+) peer ([0-9a-fA-F:.]+) (.+)$", line)
        if m_peer:
            has_bgp = True
            kind, rasn, p_ip, rest = m_peer.group(1), int(m_peer.group(2)), str(ip_address(m_peer.group(3))), m_peer.group(4).strip()
            pobj = ensure_peer(p_ip, rasn, kind)
            if rest == "on":
                pobj["admin_state"] = "enabled"
            elif rest == "off":
                pobj["admin_state"] = "shutdown"
            elif rest.startswith("keepalive ") and rest.split()[1].isdigit():
                pobj["timers"]["configured_keepalive_sec"] = int(rest.split()[1])
            elif rest.startswith("holdtime ") and rest.split()[1].isdigit():
                pobj["timers"]["configured_hold_sec"] = int(rest.split()[1])
            elif rest == "bfd on":
                pobj["bfd"] = {"enabled": True}
            elif rest == "bfd off":
                pobj["bfd"] = {"enabled": False}
            elif rest == "nexthop-self on":
                pobj["policy_refs"]["next_hop_self"] = True
            elif rest == "nexthop-self off":
                pobj["policy_refs"]["next_hop_self"] = False
            elif rest.startswith("local-address "):
                try:
                    pobj["local_address"] = str(ip_address(rest.split()[1]))
                except ValueError:
                    pass
            elif rest.startswith("multihop on"):
                pobj["policy_refs"]["ebgp_multihop_ttl"] = 255
            elif rest.startswith("export-routemap "):
                pobj["policy_refs"]["export_policy"] = rest.split()[1]
            elif rest.startswith("import-routemap "):
                pobj["policy_refs"]["import_policy"] = rest.split()[1]
            elif rest.startswith("max-prefixes ") and rest.split()[1].isdigit():
                pobj["prefix_limits"]["max_prefix"] = int(rest.split()[1])
            elif "auth" in rest:
                pobj["auth"] = {"enabled": True, "mode": "md5"}
            continue
        # Catch internal peer syntax without remote-as: `set bgp internal peer <ip> ...`
        m_ipeer = re.match(r"^set bgp internal peer ([0-9a-fA-F:.]+) (.+)$", line)
        if m_ipeer:
            has_bgp = True
            p_ip, rest = str(ip_address(m_ipeer.group(1))), m_ipeer.group(2).strip()
            pobj = ensure_peer(p_ip, local_asn, "internal")
            if rest == "bfd on":
                pobj["bfd"] = {"enabled": True}
            elif rest == "nexthop-self on":
                pobj["policy_refs"]["next_hop_self"] = True
            elif rest.startswith("keepalive ") and rest.split()[1].isdigit():
                pobj["timers"]["configured_keepalive_sec"] = int(rest.split()[1])
            elif rest.startswith("holdtime ") and rest.split()[1].isdigit():
                pobj["timers"]["configured_hold_sec"] = int(rest.split()[1])

    # Parse Gaia BGP redistribution rules
    redist = []
    for raw in (redist_text or "").splitlines():
        m_red = re.match(r"^set route-redistribution to bgp-as (\d+) from (\S+)(.*)$", raw.strip())
        if m_red:
            src = m_red.group(2).lower()
            if src.startswith("ospf"):
                src = "ospf"
            elif src == "static-route":
                src = "static"
            rest = m_red.group(3)
            redist.append({"source_protocol": src, "filtered": "routemap" in rest or "prefix" in rest})

    if not has_bgp and not op_peers:
        return None

    peers_out = []
    for p_ip in sorted(set(peers_map) | set(op_peers)):
        pobj = peers_map.get(p_ip) or ensure_peer(p_ip)
        op = op_peers.get(p_ip, {})
        if op.get("remote_asn") is not None and pobj["remote_asn"] is None:
            pobj["remote_asn"] = op["remote_asn"]
        if pobj["peer_type"] == "unknown" and local_asn is not None and pobj["remote_asn"] is not None:
            pobj["peer_type"] = "ibgp" if pobj["remote_asn"] == local_asn else "ebgp"
        if op.get("session_state"):
            pobj["session_state"] = op["session_state"]
        if op.get("local_address") and not pobj["local_address"]:
            pobj["local_address"] = op["local_address"]
        if op.get("negotiated_keepalive_sec") is not None:
            pobj["timers"]["negotiated_keepalive_sec"] = op["negotiated_keepalive_sec"]
        if op.get("negotiated_hold_sec") is not None:
            pobj["timers"]["negotiated_hold_sec"] = op["negotiated_hold_sec"]
        pgr = dict(gr)
        if op.get("gr_negotiated") is not None:
            pgr["negotiated"] = op["gr_negotiated"]
        pobj["graceful_restart"] = pgr
        if op.get("received_prefixes") is not None:
            pobj["prefix_limits"]["received_prefixes"] = op["received_prefixes"]
        peers_out.append(pobj)

    return {
        "vrf": vrf,
        "protocol": "bgp",
        "instance_id": str(local_asn) if local_asn is not None else "default",
        "local_asn": local_asn,
        "router_id": router_id,
        "admin_distances": ads,
        "default_timers": {"keepalive_sec": 30, "hold_sec": 90},
        "graceful_restart": gr,
        "redistribution": redist,
        "peers": peers_out,
        "ospf_interfaces": [],
    }


def _parse_gaia_ospf(cfg_text, op_if_text, redist_text, vrf):
    ifaces = {}
    gr = {"enabled": False, "helper_mode": True, "restart_time_sec": 120}

    def ensure_if(name, area="0.0.0.0"):
        if name not in ifaces:
            ifaces[name] = {
                "interface": name,
                "area": area,
                "cost": 1,
                "hello_sec": 10,
                "dead_sec": 40,
                "network_type": "broadcast",
                "passive": False,
                "mtu_ignore": False,
                "bfd_enabled": False,
                "auth": {"enabled": False, "mode": None},
            }
        return ifaces[name]

    for raw in (cfg_text or "").splitlines():
        line = raw.strip()
        if "ospf" not in line:
            continue
        if "graceful-restart" in line and "on" in line:
            gr["enabled"] = True
            continue
        m_if = re.match(r"^set ospf (?:instance \S+ )?interface (\S+) area (\S+) (.+)$", line)
        if m_if:
            name, area, rest = m_if.group(1), m_if.group(2), m_if.group(3).strip()
            obj = ensure_if(name, "0.0.0.0" if area == "backbone" else area)
            if rest.startswith("hello-interval ") and rest.split()[1].isdigit():
                obj["hello_sec"] = int(rest.split()[1])
            elif rest.startswith("dead-interval ") and rest.split()[1].isdigit():
                obj["dead_sec"] = int(rest.split()[1])
            elif rest.startswith("cost ") and rest.split()[1].isdigit():
                obj["cost"] = int(rest.split()[1])
            elif rest == "bfd on":
                obj["bfd_enabled"] = True
            elif rest == "passive on":
                obj["passive"] = True
            elif rest.startswith("network-type "):
                nt = rest.split()[1].lower()
                obj["network_type"] = "point_to_point" if "p2p" in nt or "point" in nt else "broadcast" if "broadcast" in nt else nt

    # Merge operational `show ospf interfaces detailed`
    cur = None
    for raw in (op_if_text or "").splitlines():
        line = raw.strip()
        m_h = re.match(r"^Interface:\s*(\S+)", line)
        if m_h:
            cur = ensure_if(m_h.group(1))
            continue
        if not cur:
            continue
        m_a = re.search(r"Area:\s*(\S+)", line)
        if m_a:
            cur["area"] = "0.0.0.0" if m_a.group(1) == "backbone" else m_a.group(1)
        m_c = re.search(r"Cost:\s*(\d+)", line)
        if m_c:
            cur["cost"] = int(m_c.group(1))
        m_hi = re.search(r"Hello Interval:\s*(\d+)", line)
        if m_hi:
            cur["hello_sec"] = int(m_hi.group(1))
        m_di = re.search(r"Dead Interval:\s*(\d+)", line)
        if m_di:
            cur["dead_sec"] = int(m_di.group(1))

    redist = []
    for raw in (redist_text or "").splitlines():
        m_red = re.match(r"^set route-redistribution to ospf\S* from (\S+)(.*)$", raw.strip())
        if m_red:
            src = m_red.group(1).lower()
            if src.startswith("bgp"):
                src = "bgp"
            redist.append({"source_protocol": src, "filtered": "routemap" in m_red.group(2)})

    if not ifaces:
        return None
    return {
        "vrf": vrf,
        "protocol": "ospf",
        "instance_id": "default",
        "admin_distances": dict(GAIA_DEFAULT_ADS),
        "graceful_restart": gr,
        "redistribution": redist,
        "peers": [],
        "ospf_interfaces": list(ifaces.values()),
    }


def _parse_gaia_bfd(cfg_text, op_text, vrf):
    sessions = {}
    default_tx, default_rx, default_mult = 300, 300, 3
    for raw in (cfg_text or "").splitlines():
        line = raw.strip()
        m_tx = re.search(r"min-tx-interval (\d+)", line)
        if m_tx:
            default_tx = int(m_tx.group(1))
        m_rx = re.search(r"min-rx-interval (\d+)", line)
        if m_rx:
            default_rx = int(m_rx.group(1))
        m_m = re.search(r"multiplier (\d+)", line)
        if m_m:
            default_mult = int(m_m.group(1))

    current = None
    for raw in (op_text or "").splitlines():
        line = raw.strip()
        m_p = re.match(r"^Peer(?: Address)?:\s*([0-9a-fA-F:.]+)", line)
        if m_p:
            p_ip = str(ip_address(m_p.group(1)))
            current = sessions.setdefault(p_ip, {
                "vrf": vrf,
                "peer_address": p_ip,
                "session_state": "unknown",
                "configured_min_tx_ms": default_tx,
                "configured_min_rx_ms": default_rx,
                "configured_multiplier": default_mult,
                "effective_detect_ms": default_rx * default_mult,
                "clients": [],
            })
            continue
        if not current:
            continue
        m_st = re.search(r"State:\s*(Up|Down|Init|AdminDown)", line, re.I)
        if m_st:
            s = m_st.group(1).lower()
            current["session_state"] = "admin_down" if s == "admindown" else s
        m_if = re.search(r"Interface:\s*(\S+)", line)
        if m_if:
            current["interface"] = m_if.group(1)
        m_loc = re.search(r"Local(?: Address)?:\s*([0-9a-fA-F:.]+)", line)
        if m_loc:
            current["local_address"] = str(ip_address(m_loc.group(1)))
        m_tx = re.search(r"Min Tx:\s*(\d+)", line, re.I)
        if m_tx:
            current["configured_min_tx_ms"] = int(m_tx.group(1))
            current["negotiated_tx_ms"] = int(m_tx.group(1))
        m_rx = re.search(r"Min Rx:\s*(\d+)", line, re.I)
        if m_rx:
            current["configured_min_rx_ms"] = int(m_rx.group(1))
            current["negotiated_rx_ms"] = int(m_rx.group(1))
        m_m = re.search(r"Multiplier:\s*(\d+)", line, re.I)
        if m_m:
            current["configured_multiplier"] = int(m_m.group(1))
            current["negotiated_multiplier"] = int(m_m.group(1))
        if current.get("configured_min_rx_ms") and current.get("configured_multiplier"):
            current["effective_detect_ms"] = current["configured_min_rx_ms"] * current["configured_multiplier"]
        m_cl = re.search(r"Clients?:\s*(.+)$", line, re.I)
        if m_cl:
            current["clients"] = [c.strip().lower() for c in re.split(r"[\s,]+", m_cl.group(1)) if c.strip()]
    return list(sessions.values())


def _parse_gaia_routes(route_all_text, static_cfg_text, vrf):
    routes = []
    # Track static routes with ping/BFD monitor in config
    tracked_statics = {}
    for raw in (static_cfg_text or "").splitlines():
        line = raw.strip()
        m_tr = re.match(r"^set static-route ([0-9a-fA-F:.]+/\d+) nexthop gateway address (\S+) monitored-circuit|^set static-route ([0-9a-fA-F:.]+/\d+) ping on", line)
        if m_tr:
            pfx = str(ip_network(m_tr.group(1) or m_tr.group(3), strict=False))
            tracked_statics[pfx] = True

    proto_map = {
        "C": "connected", "S": "static", "O": "ospf", "O E1": "ospf_ext1", "O E2": "ospf_ext2",
        "B": "bgp", "B i": "ibgp", "B e": "ebgp",
    }
    for raw in (route_all_text or "").splitlines():
        line = raw.strip()
        # Gaia `show route all` style: "O         10.50.0.0/16        via 10.0.0.1, eth1.100, cost 10, age 100"
        # or with inactive marker / rank "[10/10]" or "(active)" / "(inactive)"
        m = re.match(r"^([CSOB](?:\s+(?:E1|E2|i|e))?)\s+(\*?)\s*([0-9a-fA-F:.]+/\d+)\s+(.+)$", line)
        if not m:
            continue
        code, star, pfx_raw, rest = m.group(1).strip(), m.group(2), m.group(3), m.group(4)
        dest = str(ip_network(pfx_raw, strict=False))
        proto = proto_map.get(code, "unknown")
        direct = "is directly connected" in rest
        m_via = re.search(r"\bvia\s+([0-9a-fA-F:.]+)", rest)
        nh = str(ip_address(m_via.group(1))) if (m_via and not direct) else None
        m_if = re.search(r",\s*([A-Za-z][A-Za-z0-9_./:-]*)", rest)
        iface = m_if.group(1) if m_if else None
        m_rank = re.search(r"rank\s+(\d+)", rest, re.I)
        m_cost = re.search(r"cost\s+(\d+)", rest, re.I)
        ad = int(m_rank.group(1)) if m_rank else GAIA_DEFAULT_ADS.get(proto)
        metric = int(m_cost.group(1)) if m_cost else 0
        installed = False if "inactive" in rest.lower() else True
        if proto == "bgp" and ad == 170 and "ibgp" in rest.lower():
            proto = "ibgp"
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
            "details": {"origin": "checkpoint_gaia_rib", "native": raw},
        }
        if proto == "static":
            entry["tracking"] = {"enabled": bool(tracked_statics.get(dest)), "kind": "path_monitor" if tracked_statics.get(dest) else None, "state": "unknown" if tracked_statics.get(dest) else None, "target": None}
        if entry["route_type"] == "forward" and nh is None and iface is None:
            continue
        routes.append(entry)
    return routes


def _detect_raw_gaia_bgp_auth_peers(export):
    auth_peers = set()
    for row in export.get("results") or []:
        if row.get("command") != "show configuration bgp" or row.get("failed"):
            continue
        stdout = row.get("stdout", "")
        if isinstance(stdout, list):
            stdout = "\n".join(str(x) for x in stdout)
        for raw in (stdout or "").splitlines():
            m = re.match(r"^\s*set bgp (?:internal|external)(?: remote-as \d+)? peer ([0-9a-fA-F:.]+) (?:secret|auth\S*)\b", raw, re.I)
            if m:
                try:
                    auth_peers.add(str(ip_address(m.group(1))))
                except ValueError:
                    pass
    return auth_peers


def translate_checkpoint_gateway_routing(export):
    """Extract normalized interfaces, routes, routing_protocols, and bfd_sessions from Gaia clish export."""
    auth_peers = _detect_raw_gaia_bgp_auth_peers(export)
    out = _outputs(export)
    vrf = export.get("vrf") or "default"
    interfaces = _parse_gaia_interfaces(out.get("show configuration interface", ""), out.get("show interfaces all", ""), vrf)
    op_bgp = _parse_gaia_bgp_op(out.get("show bgp peers detailed", ""))
    redist_text = out.get("show configuration route-redistribution", "")
    bgp_inst = _parse_gaia_bgp(out.get("show configuration bgp", ""), op_bgp, redist_text, vrf)
    if bgp_inst is not None:
        for peer in bgp_inst.get("peers") or []:
            if peer["peer_address"] in auth_peers:
                peer["auth"] = {"enabled": True, "mode": "md5"}
    ospf_inst = _parse_gaia_ospf(out.get("show configuration ospf", ""), out.get("show ospf interfaces detailed", ""), redist_text, vrf)
    protos = [p for p in (bgp_inst, ospf_inst) if p is not None]
    bfds = _parse_gaia_bfd(out.get("show configuration bfd", ""), out.get("show bfd peers detailed", ""), vrf)
    routes = _parse_gaia_routes(out.get("show route all", ""), out.get("show configuration static-route", ""), vrf)
    return {
        "device_id": export["device_id"],
        "interfaces": interfaces,
        "routes": routes,
        "routing_protocols": protos,
        "bfd_sessions": bfds,
    }
