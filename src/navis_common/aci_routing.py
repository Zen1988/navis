"""Translate Cisco ACI APIC BGP/iBGP, OSPF, BFD, and URIB objects into Navis control-plane models.

Never emits password/key material; authentication is reduced to {enabled, mode}.
"""
from collections import defaultdict
from ipaddress import ip_address, ip_network
import re


_NODE_RE = re.compile(r"^(topology/pod-[^/]+/node-[^/]+)")
_DOM_RE = re.compile(r"/dom-\[([^\]]+)\]")
_PEER_RE = re.compile(r"/peer-\[([^\]]+)\]")
_IF_RE = re.compile(r"/if-\[([^\]]+)\]")
_ROUTE_RE = re.compile(r"/rt-\[([^\]]+)\]")

ACI_DEFAULT_ADS = {"static": 1, "ebgp": 20, "ospf": 110, "ibgp": 200}


def _int_or_none(value):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _ctrl_flags(value):
    if not value:
        return set()
    return {part.strip().lower() for part in str(value).split(",") if part.strip()}


def _node_dn(dn):
    match = _NODE_RE.match(dn or "")
    return match.group(1) if match else None


def _extract(regex, dn):
    match = regex.search(dn or "")
    return match.group(1) if match else None


def _map_urib_protocol(raw):
    text = (raw or "").strip().lower()
    if text in ("direct", "local"):
        return "connected"
    if text == "static":
        return "static"
    if "ibgp" in text or text == "bgp-int":
        return "ibgp"
    if "ebgp" in text or text == "bgp-ext":
        return "ebgp"
    if text.startswith("bgp"):
        return "bgp"
    if text.startswith("ospf"):
        return "ospf"
    if text.startswith("isis"):
        return "isis"
    if text.startswith("eigrp"):
        return "eigrp"
    return "unknown"


def _map_ospf_nw_type(raw):
    text = (raw or "").strip().lower()
    if text in ("p2p", "point-to-point", "point_to_point"):
        return "point_to_point"
    if text in ("bcast", "broadcast"):
        return "broadcast"
    if text == "nbma":
        return "nbma"
    return "unknown"


def translate_aci_control_plane(inventory):
    """Extract per-node normalized routing_protocol, bfd, and route evidence from an ACI inventory."""
    objects = inventory.get("objects") or []
    by_class = defaultdict(list)
    for obj in objects:
        by_class[obj["class"]].append(obj)

    # Index fabric-wide policies (bgpCtxPol, ospfIfPol, bfdIfPol, bgpPeerPfxPol)
    bgp_ctx_pols = {o["attributes"].get("name"): o["attributes"] for o in by_class["bgpCtxPol"] if o["attributes"].get("name")}
    ospf_if_pols = {o["attributes"].get("name"): o["attributes"] for o in by_class["ospfIfPol"] if o["attributes"].get("name")}
    bfd_if_pols = {o["attributes"].get("name"): o["attributes"] for o in by_class["bfdIfPol"] if o["attributes"].get("name")}

    # Index configured bgpPeerP -> remote ASN (bgpAsP child) and local ASN override (bgpLocalAsnP)
    peer_cfg_by_addr = {}
    peer_asn_by_dn = {}
    for asp in by_class["bgpAsP"]:
        parent_dn = asp["dn"].rsplit("/", 1)[0]
        peer_asn_by_dn[parent_dn] = _int_or_none(asp["attributes"].get("asn"))
    for peer_p in by_class["bgpPeerP"]:
        attrs = peer_p["attributes"]
        raw_addr = (attrs.get("addr") or "").split("/")[0]
        if not raw_addr:
            continue
        try:
            addr = str(ip_address(raw_addr))
        except ValueError:
            continue
        peer_cfg_by_addr[addr] = {
            "dn": peer_p["dn"],
            "ctrl": _ctrl_flags(attrs.get("ctrl")),
            "peer_ctrl": _ctrl_flags(attrs.get("peerCtrl")),
            "ttl": _int_or_none(attrs.get("ttl")),
            "has_password": bool(attrs.get("password") or attrs.get("passwordSet") == "yes"),
            "remote_asn": peer_asn_by_dn.get(peer_p["dn"]),
            "admin_state": "shutdown" if attrs.get("adminSt") == "disabled" else "enabled",
        }

    # Index operational bgpInst -> local ASN per node
    node_local_asn = {}
    for inst in by_class["bgpInst"]:
        node = _node_dn(inst["dn"])
        if node:
            node_local_asn[node] = _int_or_none(inst["attributes"].get("asn"))

    # Index operational bgpDom -> router_id, timers, GR per (node, vrf)
    bgp_doms = {}
    for dom in by_class["bgpDom"]:
        node = _node_dn(dom["dn"])
        vrf = dom["attributes"].get("name") or _extract(_DOM_RE, dom["dn"])
        if node and vrf:
            bgp_doms[(node, vrf)] = dom["attributes"]

    # Index operational bgpPeer & bgpPeerEntry per (node, vrf, peer_addr)
    bgp_peers_op = defaultdict(dict)
    for cls in ("bgpPeer", "bgpPeerEntry"):
        for obj in by_class[cls]:
            node = _node_dn(obj["dn"])
            vrf = _extract(_DOM_RE, obj["dn"])
            raw_peer = obj["attributes"].get("addr") or _extract(_PEER_RE, obj["dn"])
            if not (node and vrf and raw_peer):
                continue
            try:
                peer_ip = str(ip_address(raw_peer.split("/")[0]))
            except ValueError:
                continue
            bgp_peers_op[(node, vrf, peer_ip)].update(obj["attributes"])

    # Per-node output buckets
    nodes = defaultdict(lambda: {"routing_protocols": [], "bfd_sessions": [], "routes": []})

    # 1. Assemble BGP instances per (node, vrf)
    bgp_keys = set(bgp_doms) | {(n, v) for n, v, _ in bgp_peers_op}
    for node, vrf in sorted(bgp_keys):
        dom = bgp_doms.get((node, vrf), {})
        local_asn = _int_or_none(dom.get("asn")) or node_local_asn.get(node)
        ctx_pol = bgp_ctx_pols.get(dom.get("ctxPolName") or "default", {})
        ka_def = _int_or_none(dom.get("kaIntvl")) or _int_or_none(ctx_pol.get("kaIntvl")) or 60
        hold_def = _int_or_none(dom.get("holdIntvl")) or _int_or_none(ctx_pol.get("holdIntvl")) or 180
        stale_def = _int_or_none(dom.get("staleIntvl")) or _int_or_none(ctx_pol.get("staleIntvl")) or 300
        gr_flags = _ctrl_flags(dom.get("grCtrl") or ctx_pol.get("grCtrl"))
        gr_enabled = "helper" in gr_flags or "enabled" in gr_flags or bool(gr_flags - {"none"})

        peers_out = []
        for (pn, pv, peer_ip), op in sorted(bgp_peers_op.items()):
            if (pn, pv) != (node, vrf):
                continue
            cfg = peer_cfg_by_addr.get(peer_ip, {})
            ctrl = cfg.get("ctrl", set()) | _ctrl_flags(op.get("ctrl"))
            peer_ctrl = cfg.get("peer_ctrl", set()) | _ctrl_flags(op.get("peerCtrl"))
            remote_asn = _int_or_none(op.get("asn")) or cfg.get("remote_asn")
            p_type = "ibgp" if (local_asn is not None and remote_asn == local_asn) else "ebgp" if remote_asn is not None else "unknown"
            cfg_ka = _int_or_none(op.get("cfgKaIntvl")) or _int_or_none(op.get("kaIntvl")) or ka_def
            cfg_hold = _int_or_none(op.get("cfgHoldIntvl")) or _int_or_none(op.get("holdIntvl")) or hold_def
            neg_ka = _int_or_none(op.get("operKaIntvl"))
            neg_hold = _int_or_none(op.get("operHoldIntvl"))
            bfd_en = ("bfd" in peer_ctrl) or ("bfd" in ctrl) or (op.get("bfd") == "enabled")
            nh_self = ("nh-self" in ctrl) or (op.get("nhSelf") == "yes")
            rr_client = ("rr-client" in ctrl)
            auth_en = bool(cfg.get("has_password") or op.get("passwordSet") == "yes")
            restart_t = _int_or_none(op.get("restartTime")) or 120
            stale_t = _int_or_none(op.get("staleTime")) or stale_def
            oper_st = (op.get("operSt") or "unknown").lower()

            peer_entry = {
                "peer_address": peer_ip,
                "local_address": str(ip_address(op["srcIfIp"].split("/")[0])) if op.get("srcIfIp") else None,
                "interface": op.get("srcIf") or None,
                "remote_asn": remote_asn,
                "peer_type": p_type,
                "route_reflector_client": rr_client,
                "admin_state": cfg.get("admin_state") or ("shutdown" if op.get("adminSt") == "disabled" else "enabled"),
                "session_state": oper_st,
                "timers": {
                    "configured_keepalive_sec": cfg_ka,
                    "configured_hold_sec": cfg_hold,
                    "negotiated_keepalive_sec": neg_ka,
                    "negotiated_hold_sec": neg_hold,
                },
                "graceful_restart": {
                    "enabled": gr_enabled,
                    "helper_mode": "helper" in gr_flags or gr_enabled,
                    "restart_time_sec": restart_t,
                    "stale_path_time_sec": stale_t,
                    "negotiated": op.get("grNegotiated") == "yes" if op.get("grNegotiated") is not None else None,
                },
                "bfd": {"enabled": bfd_en},
                "auth": {"enabled": auth_en, "mode": "md5" if auth_en else None},
                "prefix_limits": {
                    "max_prefix": _int_or_none(op.get("maxPfx")),
                    "received_prefixes": _int_or_none(op.get("rcvPfx")),
                },
                "policy_refs": {
                    "ebgp_multihop_ttl": cfg.get("ttl") or _int_or_none(op.get("ttl")) or 1,
                    "next_hop_self": nh_self,
                },
                "details": {"aci_node": node},
            }
            peers_out.append(peer_entry)

        inst_entry = {
            "vrf": vrf,
            "protocol": "bgp",
            "instance_id": str(local_asn) if local_asn is not None else "default",
            "local_asn": local_asn,
            "router_id": dom.get("rtrId") if dom.get("rtrId") and dom.get("rtrId") != "0.0.0.0" else None,
            "admin_distances": dict(ACI_DEFAULT_ADS),
            "default_timers": {"keepalive_sec": ka_def, "hold_sec": hold_def},
            "graceful_restart": {
                "enabled": gr_enabled,
                "helper_mode": "helper" in gr_flags or gr_enabled,
                "restart_time_sec": 120,
                "stale_path_time_sec": stale_def,
            },
            "peers": peers_out,
            "ospf_interfaces": [],
            "details": {"aci_node": node},
        }
        nodes[node]["routing_protocols"].append(inst_entry)

    # 2. Assemble OSPF instances & interfaces per (node, vrf)
    ospf_ifs_by_nv = defaultdict(list)
    for obj in by_class["ospfIf"]:
        node = _node_dn(obj["dn"])
        vrf = _extract(_DOM_RE, obj["dn"])
        attrs = obj["attributes"]
        if_name = attrs.get("id") or _extract(_IF_RE, obj["dn"])
        if not (node and vrf and if_name):
            continue
        pol = ospf_if_pols.get(attrs.get("ifPolName") or "", {})
        ctrl = _ctrl_flags(attrs.get("ctrl")) | _ctrl_flags(pol.get("ctrl"))
        ospf_ifs_by_nv[(node, vrf)].append({
            "interface": if_name,
            "area": attrs.get("area") or "0.0.0.0",
            "cost": _int_or_none(attrs.get("cost")) or _int_or_none(pol.get("cost")),
            "hello_sec": _int_or_none(attrs.get("helloIntvl")) or _int_or_none(pol.get("helloIntvl")) or 10,
            "dead_sec": _int_or_none(attrs.get("deadIntvl")) or _int_or_none(pol.get("deadIntvl")) or 40,
            "network_type": _map_ospf_nw_type(attrs.get("nwT") or pol.get("nwT")),
            "passive": "passive" in ctrl,
            "mtu_ignore": "mtu-ignore" in ctrl,
            "bfd_enabled": "bfd" in ctrl,
            "auth": {"enabled": attrs.get("authType") not in (None, "", "none"), "mode": attrs.get("authType") if attrs.get("authType") not in (None, "", "none") else None},
        })

    ospf_adj_by_nv = defaultdict(list)
    for obj in by_class["ospfAdjEp"]:
        node = _node_dn(obj["dn"])
        vrf = _extract(_DOM_RE, obj["dn"])
        attrs = obj["attributes"]
        raw_ip = (attrs.get("peerIp") or attrs.get("id") or "").split("/")[0]
        if not (node and vrf and raw_ip):
            continue
        try:
            peer_ip = str(ip_address(raw_ip))
        except ValueError:
            continue
        ospf_adj_by_nv[(node, vrf)].append({
            "peer_address": peer_ip,
            "interface": _extract(_IF_RE, obj["dn"]),
            "peer_type": "ospf",
            "admin_state": "enabled",
            "session_state": (attrs.get("operSt") or "unknown").lower(),
        })

    for node, vrf in sorted(set(ospf_ifs_by_nv) | set(ospf_adj_by_nv)):
        nodes[node]["routing_protocols"].append({
            "vrf": vrf,
            "protocol": "ospf",
            "instance_id": "default",
            "admin_distances": dict(ACI_DEFAULT_ADS),
            "peers": ospf_adj_by_nv.get((node, vrf), []),
            "ospf_interfaces": ospf_ifs_by_nv.get((node, vrf), []),
            "details": {"aci_node": node},
        })

    # 3. Assemble BFD sessions per node
    default_bfd = bfd_if_pols.get("default", {})
    for obj in by_class["bfdSess"]:
        node = _node_dn(obj["dn"])
        attrs = obj["attributes"]
        raw_peer = (attrs.get("destAddr") or "").split("/")[0]
        if not (node and raw_peer):
            continue
        try:
            peer_ip = str(ip_address(raw_peer))
        except ValueError:
            continue
        vrf = attrs.get("vrfName") or _extract(_DOM_RE, obj["dn"]) or "default"
        cfg_tx = _int_or_none(attrs.get("minTxIntvl")) or _int_or_none(default_bfd.get("minTxIntvl"))
        cfg_rx = _int_or_none(attrs.get("minRxIntvl")) or _int_or_none(default_bfd.get("minRxIntvl"))
        cfg_mult = _int_or_none(attrs.get("detectMult")) or _int_or_none(default_bfd.get("detectMult"))
        neg_rx = _int_or_none(attrs.get("operRxIntvl"))
        neg_mult = _int_or_none(attrs.get("operDetectMult"))
        state = (attrs.get("operSt") or "unknown").lower()
        if state not in ("up", "down", "init", "admin_down"):
            state = "unknown"
        eff_ms = (neg_rx * neg_mult) if (neg_rx and neg_mult) else (cfg_rx * cfg_mult) if (cfg_rx and cfg_mult) else None
        clients = [c.strip().lower() for c in str(attrs.get("clients") or "").split(",") if c.strip()]
        nodes[node]["bfd_sessions"].append({
            "vrf": vrf,
            "interface": attrs.get("ifId") or None,
            "local_address": str(ip_address(attrs["srcAddr"].split("/")[0])) if attrs.get("srcAddr") else None,
            "peer_address": peer_ip,
            "session_state": state,
            "configured_min_tx_ms": cfg_tx,
            "configured_min_rx_ms": cfg_rx,
            "configured_multiplier": cfg_mult,
            "negotiated_rx_ms": neg_rx,
            "negotiated_multiplier": neg_mult,
            "effective_detect_ms": eff_ms,
            "c_bit_independent": attrs.get("ctrlPlaneIndep") == "yes" if attrs.get("ctrlPlaneIndep") is not None else None,
            "clients": clients,
            "details": {"aci_node": node},
        })

    # 4. Assemble URIB routes with protocol, preference (AD), metric, and installed flag
    nh_by_route = defaultdict(list)
    for cls in ("uribv4Nexthop", "uribv6Nexthop"):
        for obj in by_class[cls]:
            dn = obj["dn"]
            parent = dn.rsplit("/nh-", 1)[0] if "/nh-" in dn else dn.rsplit("/", 1)[0]
            nh_by_route[parent].append(obj["attributes"])
    for cls in ("uribv4Route", "uribv6Route"):
        for obj in by_class[cls]:
            node = _node_dn(obj["dn"])
            vrf = _extract(_DOM_RE, obj["dn"]) or "default"
            prefix = obj["attributes"].get("prefix") or _extract(_ROUTE_RE, obj["dn"])
            if not (node and prefix):
                continue
            try:
                dest = str(ip_network(prefix, strict=False))
            except ValueError:
                continue
            for nh in nh_by_route.get(obj["dn"], []):
                proto = _map_urib_protocol(nh.get("routeType") or nh.get("owner"))
                nh_raw = (nh.get("addr") or "").split("/")[0]
                nh_ip = None
                if nh_raw and nh_raw not in ("0.0.0.0", "::"):
                    try:
                        nh_ip = str(ip_address(nh_raw))
                    except ValueError:
                        nh_ip = None
                iface = nh.get("if") or None
                if proto == "connected":
                    rtype = "connected"
                elif iface and iface.lower().startswith("null"):
                    rtype, iface, nh_ip = "discard", None, None
                else:
                    rtype = "forward"
                if rtype == "forward" and nh_ip is None and iface is None:
                    continue
                nodes[node]["routes"].append({
                    "vrf": vrf,
                    "destination": dest,
                    "next_hop": nh_ip,
                    "interface": iface,
                    "route_type": rtype,
                    "protocol": proto,
                    "preference": _int_or_none(nh.get("pref")),
                    "metric": _int_or_none(nh.get("metric")),
                    "installed": nh.get("active") == "yes" if nh.get("active") is not None else True,
                    "tag": _int_or_none(nh.get("tag")),
                    "details": {"origin": "aci_urib", "aci_node": node},
                })

    return dict(nodes)
