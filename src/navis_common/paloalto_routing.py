"""Translate scoped interfaces, configured static routes and active RIB evidence."""
from ipaddress import ip_address, ip_interface, ip_network
import xml.etree.ElementTree as ET

from .paloalto_xml import result_element


def translate_routing(device, scope, zones, *, routes_xml=None):
    owned = {n.text.strip() for n in scope.findall("import/network/interface/member") if n.text}
    owned.update(i for zone in zones for i in zone["interfaces"])
    routers = {}
    for router in device.findall("network/virtual-router/entry"):
        name = router.get("name")
        members = {n.text.strip() for n in router.findall("interface/member") if n.text}
        if members & owned:
            if not name or name in routers:
                raise ValueError("duplicate/missing virtual router")
            routers[name] = router
    interface_routers = {name: [vr for vr, router in routers.items()
        if any(n.text == name for n in router.findall("interface/member"))] for name in owned}
    interfaces, findings, candidates = [], [], []
    network = device.find("network/interface")
    if network is not None:
        def collect(node, family=None, parent=None):
            if node.tag in ("ethernet", "aggregate-ethernet", "loopback", "tunnel", "vlan"):
                family = node.tag
            name = node.get("name") if node.tag == "entry" else None
            current_parent = parent
            if name in owned:
                values = []
                for path in ("layer3/ip/entry", "ip/entry", "ipv6/address/entry", "layer3/ipv6/address/entry"):
                    for address in node.findall(path):
                        try:
                            values.append(str(ip_interface(address.get("name"))))
                        except (ValueError, TypeError):
                            findings.append({"interface": name, "reason": "address object, DHCP or invalid interface address requires resolution"})
                mtu_text = node.findtext("mtu") or node.findtext("layer3/mtu")
                config_meta = {"origin": "paloalto_config", "evidence": "configured_unverified"}
                if mtu_text and mtu_text.isdigit() and int(mtu_text) > 0:
                    config_meta["ip_mtu"] = int(mtu_text)
                vrs = interface_routers.get(name, [])
                item = {"name": name, "native_id": name, "kind": "subinterface" if parent else family or "unknown",
                        "addresses": sorted(set(values)), "config": config_meta}
                if len(vrs) == 1:
                    item["vrf"] = vrs[0]
                else:
                    findings.append({"interface": name, "reason": "virtual-router association missing or ambiguous"})
                if parent in owned:
                    item["parent"] = parent
                tag = node.findtext("tag")
                if tag and tag.isdigit() and 1 <= int(tag) <= 4094:
                    item["vlans"] = [int(tag)]
                interfaces.append(item)
                current_parent = name
            elif name:
                current_parent = name
            for child in node:
                collect(child, family, current_parent)
        collect(network)
    seen_interfaces = [i["native_id"] for i in interfaces]
    if len(set(seen_interfaces)) != len(seen_interfaces):
        raise ValueError("duplicate configured interface")

    def _pan_route_protocol(flags_text, evidence_kind):
        if evidence_kind == "configured_static":
            return "static"
        flags = flags_text or ""
        if "C" in flags or "H" in flags:
            return "connected"
        if "S" in flags:
            return "static"
        if "B" in flags:
            return "ibgp" if "i" in flags else "ebgp" if "e" in flags else "bgp"
        if "O" in flags:
            return "ospf_ext2" if "E2" in flags else "ospf_ext1" if "E1" in flags else "ospf"
        return "unknown"

    def route_entry(vr, entry, evidence):
        record = {"vrf": vr, "native_id": entry.get("name"), "native_xml": ET.tostring(entry, encoding="unicode"),
                  "evidence": evidence, "unresolved": []}
        try:
            destination = str(ip_network(entry.findtext("destination"), strict=False))
            interface = entry.findtext("interface") or None
            hop_node = entry.find("nexthop")
            discard = hop_node is not None and hop_node.find("discard") is not None
            next_hop = entry.findtext("nexthop/ip-address") or entry.findtext("nexthop/ipv6-address")
            flags = entry.findtext("flags", "")
            if evidence == "active_rib":
                next_hop = entry.findtext("nexthop") or entry.findtext("next-hop")
                if next_hop in ("0.0.0.0", "::", "0.0.0.0/0"):
                    next_hop = None
                kind = "connected" if "C" in flags or "H" in flags else "forward"
            else:
                kind = "discard" if discard else "forward"
                if entry.find("path-monitor") is not None:
                    record["unresolved"].append("static-route path monitoring requires operational state")
            if next_hop:
                next_hop = str(ip_address(next_hop))
                if ip_address(next_hop).version != ip_network(destination).version:
                    raise ValueError("next-hop address family mismatch")
            if interface is not None and interface not in owned:
                raise ValueError("route egress belongs outside selected VSYS")
            if kind == "forward" and next_hop is None and interface is None:
                raise ValueError("recursive next-VR or missing route egress")
            if evidence == "configured_static" and hop_node is not None and any(c.tag not in ("ip-address", "ipv6-address", "discard", "none") for c in hop_node):
                raise ValueError("unsupported next-hop type")
            normalized_entry = {"vrf": vr, "destination": destination, "next_hop": next_hop,
                "interface": interface, "route_type": kind,
                "details": {"origin": "paloalto_route", "native_id": entry.get("name"), "evidence": evidence,
                            "flags": entry.findtext("flags"), "native_xml": record["native_xml"]}}
            proto = _pan_route_protocol(flags, evidence)
            if proto != "unknown":
                normalized_entry["protocol"] = proto
            ad_text = entry.findtext("admin-dist") or entry.findtext("metric")
            if entry.findtext("admin-dist") and entry.findtext("admin-dist").isdigit():
                normalized_entry["preference"] = int(entry.findtext("admin-dist"))
            if entry.findtext("metric") and entry.findtext("metric").isdigit():
                normalized_entry["metric"] = int(entry.findtext("metric"))
            if evidence == "active_rib":
                normalized_entry["installed"] = "A" in flags
            if evidence == "configured_static":
                bfd_prof = entry.findtext("bfd/profile")
                pm = entry.find("path-monitor")
                if bfd_prof and bfd_prof.lower() != "none":
                    normalized_entry["tracking"] = {"enabled": True, "kind": "bfd", "state": "unknown", "target": bfd_prof}
                elif pm is not None and (pm.findtext("enable") or "yes").lower() == "yes":
                    normalized_entry["tracking"] = {"enabled": True, "kind": "path_monitor", "state": "unknown", "target": None}
                else:
                    normalized_entry["tracking"] = {"enabled": False, "kind": None, "state": None, "target": None}
            record["normalized"] = normalized_entry
        except (ValueError, TypeError) as error:
            record["unresolved"].append(str(error))
        candidates.append(record)
    for vr, router in routers.items():
        for family in ("ip", "ipv6"):
            for entry in router.findall("routing-table/" + family + "/static-route/entry"):
                route_entry(vr, entry, "configured_static")
    static_count = len(candidates)
    if routes_xml is not None:
        result = result_element(routes_xml, "")
        def operational(node, vr=None, parent=None):
            if node.tag == "entry" and parent == "virtual-router":
                vr = node.get("name")
            vr = node.findtext("virtual-router") or vr
            if node.find("destination") is not None:
                flags = node.findtext("flags", "")
                if not flags.startswith("A"):
                    return
                if vr not in routers:
                    findings.append({"route": node.findtext("destination"), "reason": "active route virtual router missing or outside selected VSYS"})
                else:
                    route_entry(vr, node, "active_rib")
                return
            for child in node:
                operational(child, vr, node.tag)
        operational(result)
    selected = candidates[static_count:] if routes_xml is not None else candidates
    # Configuration and active RIB are useful evidence but are not proof of an
    # installed FIB. Partial submission coverage prevents that promotion.
    routes = [r["normalized"] for r in selected if "normalized" in r and not r["unresolved"]]
    findings.extend({"route": r["native_id"], "reason": reason} for r in candidates for reason in r["unresolved"])
    return interfaces, routes, candidates, findings


PANOS_DEFAULT_ADS = {"static": 10, "ebgp": 20, "ospf": 30, "ospf_ext": 110, "ibgp": 200}


def _int_text(node, path, default=None):
    val = node.findtext(path) if node is not None else None
    if val is None or not str(val).strip().isdigit():
        return default
    return int(str(val).strip())


def _bool_yes(node, path, default=None):
    val = node.findtext(path) if node is not None else None
    if val is None:
        return default
    text = val.strip().lower()
    if text in ("yes", "true", "1"):
        return True
    if text in ("no", "false", "0"):
        return False
    return default


def translate_control_plane(device, scope, zones, *, bgp_peer_xml=None, ospf_neighbor_xml=None,
                            ospf_interface_xml=None, bfd_session_xml=None):
    """Extract normalized routing_protocol (BGP/iBGP, OSPF) and bfd entries from PAN-OS XML."""
    owned = {n.text.strip() for n in scope.findall("import/network/interface/member") if n.text}
    owned.update(i for zone in zones for i in zone["interfaces"])

    # Index BFD profiles from device network/profiles/bfd-profile/entry
    bfd_profiles = {}
    for prof in device.findall("network/profiles/bfd-profile/entry"):
        name = prof.get("name")
        if not name:
            continue
        tx = _int_text(prof, "min-tx-interval", 500)
        rx = _int_text(prof, "min-rx-interval", 500)
        mult = _int_text(prof, "detection-multiplier", 3)
        bfd_profiles[name] = {
            "min_tx_ms": tx,
            "min_rx_ms": rx,
            "multiplier": mult,
            "detect_ms": rx * mult if (rx and mult) else None,
        }

    # Index operational BGP peers by (vr, peer_ip)
    op_bgp = {}
    if bgp_peer_xml is not None:
        root = result_element(bgp_peer_xml, "")
        for entry in root.findall(".//entry"):
            peer_addr = entry.findtext("peer-address")
            if not peer_addr:
                continue
            try:
                ip_norm = str(ip_address(peer_addr.split(":")[0]))
            except ValueError:
                continue
            vr_name = entry.findtext("virtual-router") or ""
            op_bgp[(vr_name, ip_norm)] = entry

    # Index operational BFD sessions by (vr, peer_ip)
    op_bfd = {}
    if bfd_session_xml is not None:
        root = result_element(bfd_session_xml, "")
        for entry in root.findall(".//entry"):
            peer_addr = entry.findtext("remote-ip") or entry.findtext("peer-address")
            if not peer_addr:
                continue
            try:
                ip_norm = str(ip_address(peer_addr))
            except ValueError:
                continue
            vr_name = entry.findtext("virtual-router") or ""
            op_bfd[(vr_name, ip_norm)] = entry

    routing_protocols = []
    bfd_sessions = []
    seen_bfd_keys = set()

    for router in device.findall("network/virtual-router/entry"):
        vr = router.get("name")
        members = {n.text.strip() for n in router.findall("interface/member") if n.text}
        if not vr or not (members & owned):
            continue

        ads = dict(PANOS_DEFAULT_ADS)
        ad_node = router.find("admin-dists")
        if ad_node is not None:
            for xml_key, canon in (("static", "static"), ("ebgp", "ebgp"), ("ibgp", "ibgp"), ("ospf-int", "ospf"), ("ospf-ext", "ospf_ext")):
                val = _int_text(ad_node, xml_key)
                if val is not None:
                    ads[canon] = val

        # 1. BGP instance
        bgp_node = router.find("protocol/bgp")
        if bgp_node is not None and _bool_yes(bgp_node, "enable", False):
            local_asn = _int_text(bgp_node, "local-as")
            router_id = bgp_node.findtext("router-id")
            gr_node = bgp_node.find("routing-options/graceful-restart")
            gr_enabled = _bool_yes(gr_node, "enable", True)
            gr_stale = _int_text(gr_node, "stale-route-time", 120)
            gr_restart = _int_text(gr_node, "local-restart-time", 120)

            redist = []
            for r_entry in bgp_node.findall("redist-rules/entry"):
                if _bool_yes(r_entry, "enable", True):
                    name = r_entry.get("name") or ""
                    src = "ospf" if "ospf" in name.lower() else "static" if "static" in name.lower() else name.lower() or "unknown"
                    redist.append({"source_protocol": src, "filtered": bool(r_entry.find("address-family-identifier") is not None or r_entry.find("metric") is not None), "policy_name": name or None})

            peers = []
            for pg in bgp_node.findall("peer-group/entry"):
                if not _bool_yes(pg, "enable", True):
                    continue
                pg_type_node = pg.find("type")
                pg_type = "ibgp" if (pg_type_node is not None and pg_type_node.find("ibgp") is not None) else "ebgp" if (pg_type_node is not None and pg_type_node.find("ebgp") is not None) else "unknown"
                pg_nhs = None
                if pg_type_node is not None:
                    nh_text = pg_type_node.findtext("ibgp/export-nexthop") or pg_type_node.findtext("ebgp/export-nexthop")
                    if nh_text == "use-self":
                        pg_nhs = True
                    elif nh_text == "resolve":
                        pg_nhs = False
                for peer_node in pg.findall("peer/entry"):
                    raw_peer = peer_node.findtext("peer-address/ip")
                    if not raw_peer:
                        continue
                    peer_ip = str(ip_address(raw_peer))
                    local_ip_raw = peer_node.findtext("local-address/ip")
                    local_ip = str(ip_address(local_ip_raw.split("/")[0])) if local_ip_raw else None
                    local_if = peer_node.findtext("local-address/interface")
                    remote_asn = _int_text(peer_node, "peer-as")
                    if pg_type == "unknown" and local_asn is not None and remote_asn is not None:
                        p_type = "ibgp" if remote_asn == local_asn else "ebgp"
                    else:
                        p_type = pg_type
                    conn = peer_node.find("connection-options")
                    cfg_ka = _int_text(conn, "keep-alive-interval", 30)
                    cfg_hold = _int_text(conn, "hold-time", 90)
                    auth_prof = conn.findtext("authentication") if conn is not None else None
                    bfd_prof_name = peer_node.findtext("bfd/profile")
                    bfd_enabled = bool(bfd_prof_name and bfd_prof_name.lower() != "none")
                    bfd_prof = bfd_profiles.get(bfd_prof_name or "", {})

                    op = op_bgp.get((vr, peer_ip))
                    if op is None:
                        op = op_bgp.get(("", peer_ip))
                    state = (op.findtext("status") or "unknown").lower() if op is not None else "unknown"
                    neg_ka = _int_text(op, "keepalive")
                    neg_hold = _int_text(op, "holdtime")
                    gr_neg = _bool_yes(op, "graceful-restart")

                    peers.append({
                        "peer_address": peer_ip,
                        "local_address": local_ip,
                        "interface": local_if,
                        "remote_asn": remote_asn,
                        "peer_type": p_type,
                        "admin_state": "enabled" if _bool_yes(peer_node, "enable", True) else "shutdown",
                        "session_state": state,
                        "timers": {
                            "configured_keepalive_sec": cfg_ka,
                            "configured_hold_sec": cfg_hold,
                            "negotiated_keepalive_sec": neg_ka,
                            "negotiated_hold_sec": neg_hold,
                        },
                        "graceful_restart": {
                            "enabled": gr_enabled,
                            "helper_mode": gr_enabled,
                            "restart_time_sec": gr_restart,
                            "stale_path_time_sec": gr_stale,
                            "negotiated": gr_neg,
                        },
                        "bfd": {"enabled": bfd_enabled, "profile": bfd_prof_name if bfd_enabled else None, "detect_ms": bfd_prof.get("detect_ms")},
                        "auth": {"enabled": bool(auth_prof), "mode": "md5" if auth_prof else None},
                        "prefix_limits": {"max_prefix": _int_text(peer_node, "max-prefixes")},
                        "policy_refs": {
                            "ebgp_multihop_ttl": _int_text(conn, "multihop", 1),
                            "next_hop_self": pg_nhs,
                        },
                        "details": {"peer_group": pg.get("name"), "peer_name": peer_node.get("name")},
                    })

                    if bfd_enabled:
                        op_b = op_bfd.get((vr, peer_ip))
                        if op_b is None:
                            op_b = op_bfd.get(("", peer_ip))
                        b_state = (op_b.findtext("state") or "unknown").lower() if op_b is not None else "unknown"
                        if b_state not in ("up", "down", "init", "admin_down"):
                            b_state = "unknown"
                        neg_rx = _int_text(op_b, "min-rx")
                        neg_mult = _int_text(op_b, "multiplier")
                        seen_bfd_keys.add((vr, peer_ip))
                        bfd_sessions.append({
                            "vrf": vr,
                            "interface": local_if,
                            "local_address": local_ip,
                            "peer_address": peer_ip,
                            "session_state": b_state,
                            "configured_min_tx_ms": bfd_prof.get("min_tx_ms"),
                            "configured_min_rx_ms": bfd_prof.get("min_rx_ms"),
                            "configured_multiplier": bfd_prof.get("multiplier"),
                            "negotiated_rx_ms": neg_rx,
                            "negotiated_multiplier": neg_mult,
                            "effective_detect_ms": (neg_rx * neg_mult) if (neg_rx and neg_mult) else bfd_prof.get("detect_ms"),
                            "clients": ["bgp"],
                            "details": {"profile": bfd_prof_name},
                        })

            routing_protocols.append({
                "vrf": vr,
                "protocol": "bgp",
                "instance_id": str(local_asn) if local_asn is not None else vr,
                "local_asn": local_asn,
                "router_id": str(ip_address(router_id)) if router_id else None,
                "admin_distances": ads,
                "default_timers": {"keepalive_sec": 30, "hold_sec": 90},
                "graceful_restart": {
                    "enabled": gr_enabled,
                    "helper_mode": gr_enabled,
                    "restart_time_sec": gr_restart,
                    "stale_path_time_sec": gr_stale,
                },
                "redistribution": redist,
                "peers": peers,
                "ospf_interfaces": [],
            })

        # 2. OSPF instance
        ospf_node = router.find("protocol/ospf")
        if ospf_node is not None and _bool_yes(ospf_node, "enable", False):
            ospf_rid = ospf_node.findtext("router-id")
            ospf_gr = ospf_node.find("graceful-restart")
            ospf_ifaces = []
            for area_node in ospf_node.findall("area/entry"):
                area_id = area_node.get("name") or "0.0.0.0"
                for if_node in area_node.findall("interface/entry"):
                    if_name = if_node.get("name")
                    if not if_name or not _bool_yes(if_node, "enable", True):
                        continue
                    hello = _int_text(if_node, "timing/hello-interval", 10)
                    dead_counts = _int_text(if_node, "timing/dead-counts", 4)
                    dead = hello * dead_counts if (hello and dead_counts) else 40
                    lt = if_node.find("link-type")
                    nw_type = "point_to_point" if (lt is not None and lt.find("p2p") is not None) else "broadcast" if (lt is not None and lt.find("broadcast") is not None) else "unknown"
                    bfd_p = if_node.findtext("bfd/profile")
                    auth_p = if_node.findtext("authentication")
                    ospf_ifaces.append({
                        "interface": if_name,
                        "area": area_id,
                        "cost": _int_text(if_node, "metric", 10),
                        "hello_sec": hello,
                        "dead_sec": dead,
                        "network_type": nw_type,
                        "passive": _bool_yes(if_node, "passive", False),
                        "mtu_ignore": False,
                        "bfd_enabled": bool(bfd_p and bfd_p.lower() != "none"),
                        "auth": {"enabled": bool(auth_p), "mode": "md5" if auth_p else None},
                    })
            ospf_redist = []
            for r_entry in ospf_node.findall("export-rules/entry"):
                name = r_entry.get("name") or ""
                src = "bgp" if "bgp" in name.lower() else "static" if "static" in name.lower() else name.lower() or "unknown"
                ospf_redist.append({"source_protocol": src, "filtered": bool(r_entry.find("new-tag") is not None), "policy_name": name or None, "tag": _int_text(r_entry, "new-tag")})

            routing_protocols.append({
                "vrf": vr,
                "protocol": "ospf",
                "instance_id": vr,
                "router_id": str(ip_address(ospf_rid)) if ospf_rid else None,
                "admin_distances": ads,
                "graceful_restart": {
                    "enabled": _bool_yes(ospf_gr, "enable", False),
                    "helper_mode": _bool_yes(ospf_gr, "helper-enable", True),
                    "restart_time_sec": _int_text(ospf_gr, "grace-period", 120),
                },
                "redistribution": ospf_redist,
                "peers": [],
                "ospf_interfaces": ospf_ifaces,
            })

    return routing_protocols, bfd_sessions

