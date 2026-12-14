"""Translate Fortinet FortiGate (FortiOS REST API v2) BGP/iBGP, OSPF, and BFD evidence.

Correlates VDOM-scoped router/bgp, router/ospf, router/bfd, system/interface BFD timers,
and monitor/router/* operational endpoints into Navis normalized control-plane models.
Never emits secret key material; authentication reduces to {enabled, mode}.
"""
from ipaddress import ip_address

from .fortigate_adapter import responses


FORTIGATE_DEFAULT_ADS = {"static": 10, "ebgp": 20, "ospf": 110, "ibgp": 200}


def _int_or_none(value, default=None):
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _enabled(value, default=False):
    if value is None:
        return default
    return str(value).strip().lower() in ("enable", "enabled", "yes", "true", "1")


def _single(entries):
    if isinstance(entries, list):
        return entries[0] if entries and isinstance(entries[0], dict) else {}
    return entries if isinstance(entries, dict) else {}


def _map_ospf_nw_type(raw):
    text = (raw or "").strip().lower()
    if "point-to-point" in text or text == "p2p":
        return "point_to_point"
    if "broadcast" in text and "non" not in text:
        return "broadcast"
    if "non-broadcast" in text or text == "nbma":
        return "nbma"
    return "unknown"


def _detect_raw_bgp_auth_peers(export):
    """Detect BGP neighbors with password configured before redaction, never retaining secrets."""
    auth_peers = set()
    body = (export.get("responses") or {}).get("cmdb/router/bgp")
    if not isinstance(body, dict) or body.get("status") != "success":
        return auth_peers
    cfg = _single(body.get("results"))
    for nb in cfg.get("neighbor") or []:
        if not isinstance(nb, dict):
            continue
        pw = nb.get("password")
        if pw not in (None, "", "ENC"):
            try:
                auth_peers.add(str(ip_address(nb["ip"])))
            except (KeyError, ValueError):
                pass
    return auth_peers


def translate_fortigate_control_plane(export):
    """Extract normalized routing_protocol (BGP/iBGP, OSPF) and bfd entries from FortiOS export."""
    auth_peers = _detect_raw_bgp_auth_peers(export)
    results, _ = responses(export)
    vdom = export["vdom"]

    # Index interface-level BFD timers & VRF from cmdb/system/interface
    # In FortiOS, BFD desired-min-tx / required-min-rx / detect-mult are configured per interface.
    if_meta = {}
    for item in results.get("cmdb/system/interface") or []:
        if item.get("vdom") != vdom or not item.get("name"):
            continue
        if_meta[item["name"]] = {
            "vrf": str(item.get("vrf", 0)),
            "bfd": _enabled(item.get("bfd")),
            "min_tx_ms": _int_or_none(item.get("bfd-desired-min-tx"), 250),
            "min_rx_ms": _int_or_none(item.get("bfd-required-min-rx"), 250),
            "multiplier": _int_or_none(item.get("bfd-detect-mult"), 3),
        }

    # Index operational BGP neighbors by IP
    op_bgp = {}
    for row in results.get("monitor/router/bgp/neighbors") or []:
        raw_ip = row.get("neighbor_ip") or row.get("ip")
        if not raw_ip:
            continue
        try:
            op_bgp[str(ip_address(raw_ip))] = row
        except ValueError:
            continue

    # Index operational BFD sessions by IP
    op_bfd = {}
    for row in results.get("monitor/router/bfd/sessions") or []:
        raw_ip = row.get("peer_ip") or row.get("ip") or row.get("remote_ip")
        if not raw_ip:
            continue
        try:
            op_bfd[str(ip_address(raw_ip))] = row
        except ValueError:
            continue

    routing_protocols = []
    bfd_sessions = []
    seen_bfd = set()

    # 1. BGP instance
    bgp_cfg = _single(results.get("cmdb/router/bgp"))
    local_asn = _int_or_none(bgp_cfg.get("as"))
    if local_asn and local_asn > 0:
        ads = dict(FORTIGATE_DEFAULT_ADS)
        if _int_or_none(bgp_cfg.get("distance-external")) is not None:
            ads["ebgp"] = _int_or_none(bgp_cfg.get("distance-external"))
        if _int_or_none(bgp_cfg.get("distance-internal")) is not None:
            ads["ibgp"] = _int_or_none(bgp_cfg.get("distance-internal"))
        ka_def = _int_or_none(bgp_cfg.get("keepalive-timer"), 60)
        hold_def = _int_or_none(bgp_cfg.get("holdtime-timer"), 180)
        gr_en = _enabled(bgp_cfg.get("graceful-restart"))
        gr_rt = _int_or_none(bgp_cfg.get("graceful-restart-time"), 120)
        gr_st = _int_or_none(bgp_cfg.get("graceful-stalepath-time"), 360)

        redist = []
        for red in bgp_cfg.get("redistribute") or []:
            if isinstance(red, dict) and _enabled(red.get("status")):
                src = (red.get("name") or "unknown").lower()
                rm = red.get("route-map") or None
                redist.append({"source_protocol": src, "filtered": bool(rm), "policy_name": rm})

        peers = []
        vrf_for_bgp = "0"
        for nb in bgp_cfg.get("neighbor") or []:
            if not isinstance(nb, dict) or not nb.get("ip"):
                continue
            try:
                p_ip = str(ip_address(nb["ip"]))
            except ValueError:
                continue
            iface = nb.get("interface") or None
            if iface and iface in if_meta:
                vrf_for_bgp = if_meta[iface]["vrf"]
            remote_asn = _int_or_none(nb.get("remote-as"))
            p_type = "ibgp" if (remote_asn == local_asn) else "ebgp" if remote_asn is not None else "unknown"
            cfg_ka = _int_or_none(nb.get("keep-alive-timer"))
            if not cfg_ka or cfg_ka == 65535:
                cfg_ka = ka_def
            cfg_hold = _int_or_none(nb.get("holdtime-timer"))
            if not cfg_hold or cfg_hold == 65535:
                cfg_hold = hold_def
            bfd_en = _enabled(nb.get("bfd"))
            nhs = _enabled(nb.get("next-hop-self"))
            rr_client = _enabled(nb.get("route-reflector-client"))
            op = op_bgp.get(p_ip, {})
            state = (op.get("state") or "unknown").lower()
            neg_ka = _int_or_none(op.get("keepalive"))
            neg_hold = _int_or_none(op.get("holdtime"))
            gr_neg = op.get("graceful_restart") if isinstance(op.get("graceful_restart"), bool) else None

            im = if_meta.get(iface or "", {})
            bfd_detect = (im["min_rx_ms"] * im["multiplier"]) if (bfd_en and im) else None

            peers.append({
                "peer_address": p_ip,
                "local_address": str(ip_address(nb["update-source"])) if nb.get("update-source") and "." in str(nb["update-source"]) else None,
                "interface": iface,
                "remote_asn": remote_asn,
                "peer_type": p_type,
                "route_reflector_client": rr_client,
                "admin_state": "shutdown" if _enabled(nb.get("shutdown")) else "enabled",
                "session_state": state,
                "timers": {
                    "configured_keepalive_sec": cfg_ka,
                    "configured_hold_sec": cfg_hold,
                    "negotiated_keepalive_sec": neg_ka,
                    "negotiated_hold_sec": neg_hold,
                },
                "graceful_restart": {
                    "enabled": gr_en,
                    "helper_mode": gr_en,
                    "restart_time_sec": gr_rt,
                    "stale_path_time_sec": gr_st,
                    "negotiated": gr_neg,
                },
                "bfd": {"enabled": bfd_en, "detect_ms": bfd_detect},
                "auth": {"enabled": p_ip in auth_peers, "mode": "md5" if p_ip in auth_peers else None},
                "prefix_limits": {
                    "max_prefix": _int_or_none(nb.get("maximum-prefix")) or None,
                    "received_prefixes": _int_or_none(op.get("prefixes_received")),
                },
                "policy_refs": {
                    "import_policy": nb.get("route-map-in") or None,
                    "export_policy": nb.get("route-map-out") or None,
                    "ebgp_multihop_ttl": 255 if _enabled(nb.get("ebgp-enforce-multihop")) else 1,
                    "next_hop_self": nhs,
                },
                "details": {"vdom": vdom},
            })

            if bfd_en:
                ob = op_bfd.get(p_ip, {})
                b_st = (ob.get("state") or "unknown").lower()
                if b_st not in ("up", "down", "init", "admin_down"):
                    b_st = "unknown"
                tx = _int_or_none(ob.get("min_tx")) or im.get("min_tx_ms", 250)
                rx = _int_or_none(ob.get("min_rx")) or im.get("min_rx_ms", 250)
                mult = _int_or_none(ob.get("multiplier")) or im.get("multiplier", 3)
                seen_bfd.add(p_ip)
                bfd_sessions.append({
                    "vrf": if_meta.get(iface or "", {}).get("vrf", vrf_for_bgp),
                    "interface": iface,
                    "peer_address": p_ip,
                    "session_state": b_st,
                    "configured_min_tx_ms": im.get("min_tx_ms", tx),
                    "configured_min_rx_ms": im.get("min_rx_ms", rx),
                    "configured_multiplier": im.get("multiplier", mult),
                    "negotiated_tx_ms": _int_or_none(ob.get("min_tx")),
                    "negotiated_rx_ms": _int_or_none(ob.get("min_rx")),
                    "negotiated_multiplier": _int_or_none(ob.get("multiplier")),
                    "effective_detect_ms": rx * mult if (rx and mult) else None,
                    "clients": ["bgp"],
                    "details": {"vdom": vdom},
                })

        rid_raw = bgp_cfg.get("router-id")
        routing_protocols.append({
            "vrf": vrf_for_bgp,
            "protocol": "bgp",
            "instance_id": str(local_asn),
            "local_asn": local_asn,
            "router_id": str(ip_address(rid_raw)) if rid_raw and rid_raw != "0.0.0.0" else None,
            "admin_distances": ads,
            "default_timers": {"keepalive_sec": ka_def, "hold_sec": hold_def},
            "graceful_restart": {"enabled": gr_en, "helper_mode": gr_en, "restart_time_sec": gr_rt, "stale_path_time_sec": gr_st},
            "redistribution": redist,
            "peers": peers,
            "ospf_interfaces": [],
            "details": {"vdom": vdom},
        })

    # 2. OSPF instance
    ospf_cfg = _single(results.get("cmdb/router/ospf"))
    ospf_if_entries = ospf_cfg.get("ospf-interface") or []
    ospf_areas = ospf_cfg.get("area") or []
    if ospf_if_entries or ospf_areas:
        ads = dict(FORTIGATE_DEFAULT_ADS)
        if _int_or_none(ospf_cfg.get("distance")) is not None:
            ads["ospf"] = _int_or_none(ospf_cfg.get("distance"))
        passive_set = {p.get("name") for p in (ospf_cfg.get("passive-interface") or []) if isinstance(p, dict) and p.get("name")}
        global_bfd = _enabled(ospf_cfg.get("bfd"))
        ospf_ifaces = []
        vrf_for_ospf = "0"
        for oif in ospf_if_entries:
            if not isinstance(oif, dict) or not oif.get("interface"):
                continue
            if_name = oif["interface"]
            if if_name in if_meta:
                vrf_for_ospf = if_meta[if_name]["vrf"]
            hello = _int_or_none(oif.get("hello-interval"), 10)
            dead = _int_or_none(oif.get("dead-interval"), hello * 4)
            bfd_val = oif.get("bfd", "global")
            bfd_en = global_bfd if bfd_val == "global" else _enabled(bfd_val)
            auth_mode = (oif.get("authentication") or "none").lower()
            ospf_ifaces.append({
                "interface": if_name,
                "area": oif.get("area") or "0.0.0.0",
                "cost": _int_or_none(oif.get("cost"), 10),
                "hello_sec": hello,
                "dead_sec": dead,
                "network_type": _map_ospf_nw_type(oif.get("network-type") or "broadcast"),
                "passive": if_name in passive_set,
                "mtu_ignore": _enabled(oif.get("mtu-ignore")),
                "bfd_enabled": bfd_en,
                "auth": {"enabled": auth_mode != "none", "mode": auth_mode if auth_mode != "none" else None},
            })
        ospf_redist = []
        for red in ospf_cfg.get("redistribute") or []:
            if isinstance(red, dict) and _enabled(red.get("status")):
                src = (red.get("name") or "unknown").lower()
                rm = red.get("routemap") or red.get("route-map") or None
                ospf_redist.append({"source_protocol": src, "filtered": bool(rm), "policy_name": rm, "tag": _int_or_none(red.get("tag"))})
        rid_raw = ospf_cfg.get("router-id")
        routing_protocols.append({
            "vrf": vrf_for_ospf,
            "protocol": "ospf",
            "instance_id": vdom,
            "router_id": str(ip_address(rid_raw)) if rid_raw and rid_raw != "0.0.0.0" else None,
            "admin_distances": ads,
            "graceful_restart": {
                "enabled": (ospf_cfg.get("restart-mode") or "none").lower() == "graceful-restart",
                "helper_mode": True,
                "restart_time_sec": _int_or_none(ospf_cfg.get("restart-period"), 120),
            },
            "redistribution": ospf_redist,
            "peers": [],
            "ospf_interfaces": ospf_ifaces,
            "details": {"vdom": vdom},
        })

    # 3. Any additional BFD neighbors from cmdb/router/bfd or monitor/router/bfd/sessions
    bfd_cfg = _single(results.get("cmdb/router/bfd"))
    for nb in bfd_cfg.get("neighbor") or []:
        if not isinstance(nb, dict) or not nb.get("ip"):
            continue
        p_ip = str(ip_address(nb["ip"]))
        if p_ip in seen_bfd:
            continue
        iface = nb.get("interface") or None
        im = if_meta.get(iface or "", {})
        ob = op_bfd.get(p_ip, {})
        b_st = (ob.get("state") or "unknown").lower()
        if b_st not in ("up", "down", "init", "admin_down"):
            b_st = "unknown"
        tx = _int_or_none(ob.get("min_tx")) or im.get("min_tx_ms", 250)
        rx = _int_or_none(ob.get("min_rx")) or im.get("min_rx_ms", 250)
        mult = _int_or_none(ob.get("multiplier")) or im.get("multiplier", 3)
        bfd_sessions.append({
            "vrf": im.get("vrf", "0"),
            "interface": iface,
            "peer_address": p_ip,
            "session_state": b_st,
            "configured_min_tx_ms": im.get("min_tx_ms", tx),
            "configured_min_rx_ms": im.get("min_rx_ms", rx),
            "configured_multiplier": im.get("multiplier", mult),
            "effective_detect_ms": rx * mult if (rx and mult) else None,
            "clients": [c.lower() for c in (ob.get("clients") or ["static"])],
            "details": {"vdom": vdom},
        })

    return routing_protocols, bfd_sessions
