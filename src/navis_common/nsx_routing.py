"""Translate VMware NSX-T Tier-0 Gateway Policy API routing data into Navis normalized models.

Extracts Tier-0 interfaces (MTU, VLAN, subnets, HA mode), BGP/iBGP config & neighbor status,
OSPF config/areas/interfaces, route redistribution, BFD profiles/sessions, and static + RIB routes.
Never emits secret key material; BGP passwords reduce to {enabled, mode}.
"""
from ipaddress import ip_address, ip_interface, ip_network


NSX_DEFAULT_ADS = {"static": 1, "ebgp": 20, "ospf": 110, "ibgp": 200}


def _int_or_none(value, default=None):
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _results(node):
    if isinstance(node, list):
        return node
    if isinstance(node, dict):
        if isinstance(node.get("results"), list):
            return node["results"]
        return [node] if node else []
    return []


def _map_nsx_route_protocol(raw, ad=None):
    text = (raw or "").strip().lower()
    if text in ("c", "connected", "t0c", "t1c", "nat"):
        return "connected"
    if text in ("s", "static", "t0s", "t1s"):
        return "static"
    if text in ("b", "bgp"):
        if ad == 200:
            return "ibgp"
        if ad == 20:
            return "ebgp"
        return "bgp"
    if text == "ibgp":
        return "ibgp"
    if text == "ebgp":
        return "ebgp"
    if text in ("o", "ospf", "ospf_intra", "ospf_inter"):
        return "ospf_inter" if "inter" in text else "ospf"
    if text in ("o_e1", "ospf_e1", "ospf_ext1"):
        return "ospf_ext1"
    if text in ("o_e2", "ospf_e2", "ospf_ext2"):
        return "ospf_ext2"
    return "unknown"


def _map_ospf_nw_type(raw):
    text = (raw or "").strip().upper()
    if text in ("P2P", "POINT_TO_POINT"):
        return "point_to_point"
    if text == "BROADCAST":
        return "broadcast"
    if text == "NBMA":
        return "nbma"
    return "unknown"


def _map_gr_mode(mode_text):
    mode = (mode_text or "HELPER_ONLY").strip().upper()
    if mode == "DISABLE" or mode == "DISABLED":
        return False, False
    if mode == "HELPER_ONLY":
        return False, True
    if mode == "GR_AND_HELPER":
        return True, True
    return None, None


def translate_nsx_tier0_routing(export, *, tier0_id=None):
    """Extract per-Tier-0 normalized interfaces, routes, routing_protocols, and bfd_sessions."""
    if not isinstance(export, dict) or not export.get("collected_at"):
        raise ValueError("NSX Tier-0 export requires collected_at")

    # Index BFD profiles by path and id
    bfd_profiles = {}
    for prof in _results(export.get("bfd_profiles")):
        if not isinstance(prof, dict):
            continue
        interval = _int_or_none(prof.get("interval"), 500)
        mult = _int_or_none(prof.get("multiple"), 3)
        entry = {"min_tx_ms": interval, "min_rx_ms": interval, "multiplier": mult, "detect_ms": interval * mult}
        if prof.get("path"):
            bfd_profiles[prof["path"]] = entry
        if prof.get("id"):
            bfd_profiles[prof["id"]] = entry

    tier0s = _results(export.get("tier0s"))
    if tier0_id is not None:
        tier0s = [t for t in tier0s if t.get("id") == tier0_id]
        if not tier0s:
            raise ValueError("requested NSX Tier-0 not found: " + str(tier0_id))

    output = {}
    for t0 in tier0s:
        tid = t0.get("id")
        if not tid:
            continue
        vrf = tid
        ha_raw = (t0.get("ha_mode") or "ACTIVE_ACTIVE").upper()
        ha_mode = "active_passive" if ha_raw == "ACTIVE_STANDBY" else "active_active"
        t0_data = (export.get("tier0_details") or {}).get(tid) or t0

        interfaces = []
        iface_name_by_path = {}
        for iface in _results(t0_data.get("interfaces")):
            if not isinstance(iface, dict) or not iface.get("id"):
                continue
            name = iface["id"]
            addrs = []
            for sub in iface.get("subnets") or []:
                plen = sub.get("prefix_len")
                for ip_val in sub.get("ip_addresses") or []:
                    addrs.append(str(ip_interface(f"{ip_val}/{plen}" if plen is not None else ip_val)))
            cfg = {"origin": "nsx_tier0_interface", "ha_mode": ha_mode}
            mtu = _int_or_none(iface.get("mtu"))
            if mtu and mtu > 0:
                cfg["ip_mtu"] = mtu
            vlan = _int_or_none(iface.get("access_vlan_id"))
            rec = {
                "name": name,
                "native_id": name,
                "kind": "vlan" if vlan else "virtual",
                "vrf": vrf,
                "operational_state": "up",
                "addresses": addrs,
                "config": cfg,
            }
            if vlan and 1 <= vlan <= 4094:
                rec["vlans"] = [vlan]
            interfaces.append(rec)
            if iface.get("path"):
                iface_name_by_path[iface["path"]] = name
            iface_name_by_path[name] = name

        # Redistribution rules from locale-service
        bgp_redist, ospf_redist = [], []
        for ls in _results(t0_data.get("locale_services")):
            rc = (ls.get("route_redistribution_config") or {}) if isinstance(ls, dict) else {}
            for rule in rc.get("redistribution_rules") or []:
                if not isinstance(rule, dict):
                    continue
                dest = (rule.get("route_redistribution_types") or [])
                rm = rule.get("route_map_path") or None
                for src_type in dest:
                    st = str(src_type).upper()
                    src_proto = "static" if "STATIC" in st else "connected" if "CONNECTED" in st else "ospf" if "OSPF" in st else "bgp" if "BGP" in st else st.lower()
                    if rc.get("bgp_enabled"):
                        bgp_redist.append({"source_protocol": src_proto, "filtered": bool(rm), "policy_name": rm})
                    if rc.get("ospf_enabled"):
                        ospf_redist.append({"source_protocol": src_proto, "filtered": bool(rm), "policy_name": rm})

        # Index operational BGP neighbor statuses
        op_bgp = {}
        for row in _results(t0_data.get("bgp_neighbor_status")):
            raw_ip = row.get("neighbor_address")
            if not raw_ip:
                continue
            try:
                op_bgp[str(ip_address(raw_ip))] = row
            except ValueError:
                continue

        routing_protocols = []
        bfd_sessions = []

        # 1. BGP instance
        bgp_cfg = t0_data.get("bgp")
        if isinstance(bgp_cfg, dict) and bgp_cfg.get("enabled"):
            local_asn = _int_or_none(bgp_cfg.get("local_as_num"))
            gr_cfg = bgp_cfg.get("graceful_restart_config") or {}
            gr_timer = gr_cfg.get("timer") or {}
            gr_en, gr_helper = _map_gr_mode(gr_cfg.get("mode"))
            gr_restart = _int_or_none(gr_timer.get("restart_timer"), 180)
            gr_stale = _int_or_none(gr_timer.get("stale_route_timer"), 600)

            peers = []
            for nb in _results(t0_data.get("bgp_neighbors")):
                if not isinstance(nb, dict) or not nb.get("neighbor_address"):
                    continue
                p_ip = str(ip_address(nb["neighbor_address"]))
                remote_asn = _int_or_none(nb.get("remote_as_num"))
                p_type = "ibgp" if (local_asn is not None and remote_asn == local_asn) else "ebgp" if remote_asn is not None else "unknown"
                cfg_ka = _int_or_none(nb.get("keep_alive_time"), 60)
                cfg_hold = _int_or_none(nb.get("hold_down_time"), 180)
                src_addrs = nb.get("source_addresses") or []
                local_ip = str(ip_address(src_addrs[0])) if src_addrs else None

                p_gr_mode = nb.get("graceful_restart_mode")
                if p_gr_mode:
                    p_gr_en, p_gr_helper = _map_gr_mode(p_gr_mode)
                else:
                    p_gr_en, p_gr_helper = gr_en, gr_helper

                bfd_cfg = nb.get("bfd") or {}
                bfd_en = bool(bfd_cfg.get("enabled"))
                bfd_int = _int_or_none(bfd_cfg.get("interval"), 500)
                bfd_mult = _int_or_none(bfd_cfg.get("multiple"), 3)
                bfd_detect = (bfd_int * bfd_mult) if bfd_en else None

                pw = nb.get("password")
                auth_en = pw not in (None, "")
                rf = nb.get("route_filtering") or []
                imp_pol = next((r.get("in_route_filters", [None])[0] for r in rf if r.get("in_route_filters")), None)
                exp_pol = next((r.get("out_route_filters", [None])[0] for r in rf if r.get("out_route_filters")), None)
                max_pfx = next((_int_or_none(r.get("maximum_routes")) for r in rf if r.get("maximum_routes") is not None), None)

                op = op_bgp.get(p_ip, {})
                state = (op.get("connection_state") or "unknown").lower()
                neg_ka = _int_or_none(op.get("negotiated_keep_alive_time") or op.get("keep_alive_interval"))
                neg_hold = _int_or_none(op.get("negotiated_hold_down_time") or op.get("hold_time"))
                gr_neg = op.get("graceful_restart_negotiated") if isinstance(op.get("graceful_restart_negotiated"), bool) else None

                peers.append({
                    "peer_address": p_ip,
                    "local_address": local_ip,
                    "remote_asn": remote_asn,
                    "peer_type": p_type,
                    "admin_state": "enabled" if nb.get("enabled", True) else "shutdown",
                    "session_state": state,
                    "timers": {
                        "configured_keepalive_sec": cfg_ka,
                        "configured_hold_sec": cfg_hold,
                        "negotiated_keepalive_sec": neg_ka,
                        "negotiated_hold_sec": neg_hold,
                    },
                    "graceful_restart": {
                        "enabled": p_gr_en,
                        "helper_mode": p_gr_helper,
                        "restart_time_sec": gr_restart,
                        "stale_path_time_sec": gr_stale,
                        "negotiated": gr_neg,
                    },
                    "bfd": {"enabled": bfd_en, "detect_ms": bfd_detect},
                    "auth": {"enabled": auth_en, "mode": "md5" if auth_en else None},
                    "prefix_limits": {
                        "max_prefix": max_pfx,
                        "received_prefixes": _int_or_none(op.get("in_prefixes_count")),
                    },
                    "policy_refs": {
                        "import_policy": imp_pol,
                        "export_policy": exp_pol,
                        "ebgp_multihop_ttl": _int_or_none(nb.get("maximum_hop_limit"), 1),
                        "next_hop_self": True,
                    },
                    "details": {"tier0_id": tid, "ha_mode": ha_mode},
                })

                if bfd_en:
                    b_st = (op.get("bfd_state") or ("up" if state == "established" else "unknown")).lower()
                    if b_st not in ("up", "down", "init", "admin_down"):
                        b_st = "unknown"
                    bfd_sessions.append({
                        "vrf": vrf,
                        "local_address": local_ip,
                        "peer_address": p_ip,
                        "session_state": b_st,
                        "configured_min_tx_ms": bfd_int,
                        "configured_min_rx_ms": bfd_int,
                        "configured_multiplier": bfd_mult,
                        "effective_detect_ms": bfd_detect,
                        "clients": ["bgp"],
                        "details": {"tier0_id": tid},
                    })

            routing_protocols.append({
                "vrf": vrf,
                "protocol": "bgp",
                "instance_id": str(local_asn) if local_asn is not None else tid,
                "local_asn": local_asn,
                "ecmp_max_paths": 8 if bgp_cfg.get("ecmp", True) else 1,
                "admin_distances": dict(NSX_DEFAULT_ADS),
                "default_timers": {"keepalive_sec": 60, "hold_sec": 180},
                "graceful_restart": {
                    "enabled": gr_en,
                    "helper_mode": gr_helper,
                    "restart_time_sec": gr_restart,
                    "stale_path_time_sec": gr_stale,
                },
                "redistribution": bgp_redist,
                "peers": peers,
                "ospf_interfaces": [],
                "details": {"tier0_id": tid, "inter_sr_ibgp": bgp_cfg.get("inter_sr_ibgp")},
            })

        # 2. OSPF instance
        ospf_cfg = t0_data.get("ospf")
        if isinstance(ospf_cfg, dict) and ospf_cfg.get("enabled"):
            areas_by_path = {}
            for area in _results(t0_data.get("ospf_areas")):
                if isinstance(area, dict):
                    aid = str(area.get("area_id") or "0.0.0.0")
                    if area.get("path"):
                        areas_by_path[area["path"]] = aid
                    if area.get("id"):
                        areas_by_path[area["id"]] = aid

            o_gr_en, o_gr_helper = _map_gr_mode(ospf_cfg.get("graceful_restart_mode"))
            ospf_ifaces = []
            for oif in _results(t0_data.get("ospf_interfaces")):
                if not isinstance(oif, dict) or not oif.get("enabled", True):
                    continue
                if_path = oif.get("interface_path") or oif.get("id")
                if_name = iface_name_by_path.get(if_path, str(if_path).rsplit("/", 1)[-1])
                area_path = oif.get("area_path") or ""
                area_id = areas_by_path.get(area_path, area_path.rsplit("/", 1)[-1] or "0.0.0.0")
                bfd_c = oif.get("bfd_config") or {}
                bfd_en = bool(bfd_c.get("enabled"))
                ospf_ifaces.append({
                    "interface": if_name,
                    "area": area_id,
                    "cost": _int_or_none(oif.get("cost"), 1),
                    "hello_sec": _int_or_none(oif.get("hello_interval"), 10),
                    "dead_sec": _int_or_none(oif.get("dead_interval"), 40),
                    "network_type": _map_ospf_nw_type(oif.get("network_type")),
                    "passive": False,
                    "mtu_ignore": False,
                    "bfd_enabled": bfd_en,
                    "auth": {"enabled": bool(oif.get("authentication_mode") and oif.get("authentication_mode") != "NONE"), "mode": (oif.get("authentication_mode") or "").lower() or None},
                })
            routing_protocols.append({
                "vrf": vrf,
                "protocol": "ospf",
                "instance_id": tid,
                "admin_distances": dict(NSX_DEFAULT_ADS),
                "graceful_restart": {"enabled": o_gr_en, "helper_mode": o_gr_helper, "restart_time_sec": 120},
                "redistribution": ospf_redist,
                "peers": [],
                "ospf_interfaces": ospf_ifaces,
                "details": {"tier0_id": tid},
            })

        # 3. Routes: operational routing-table + static-routes
        routes = []
        for rt in _results(t0_data.get("routing_table")):
            if not isinstance(rt, dict) or not rt.get("network"):
                continue
            dest = str(ip_network(rt["network"], strict=False))
            ad = _int_or_none(rt.get("admin_distance"))
            proto = _map_nsx_route_protocol(rt.get("route_type"), ad)
            nh_raw = rt.get("next_hop")
            nh = str(ip_address(nh_raw)) if nh_raw and nh_raw not in ("0.0.0.0", "::") else None
            iface = iface_name_by_path.get(rt.get("interface"), rt.get("interface"))
            installed = rt.get("installed") if isinstance(rt.get("installed"), bool) else True
            rtype = "connected" if proto == "connected" else "forward"
            if rtype == "forward" and nh is None and iface is None:
                continue
            entry = {
                "vrf": vrf,
                "destination": dest,
                "next_hop": None if rtype == "connected" else nh,
                "interface": iface,
                "route_type": rtype,
                "protocol": proto,
                "preference": ad,
                "metric": _int_or_none(rt.get("metric"), 0),
                "installed": installed,
                "details": {"origin": "nsx_tier0_routing_table", "tier0_id": tid},
            }
            if proto == "static":
                entry["tracking"] = {"enabled": False, "kind": None, "state": None, "target": None}
            routes.append(entry)

        if not routes:
            for sr in _results(t0_data.get("static_routes")):
                if not isinstance(sr, dict) or not sr.get("network"):
                    continue
                dest = str(ip_network(sr["network"], strict=False))
                for hop in sr.get("next_hops") or []:
                    nh_raw = hop.get("ip_address")
                    ad = _int_or_none(hop.get("admin_distance"), 1)
                    if not nh_raw:
                        continue
                    routes.append({
                        "vrf": vrf,
                        "destination": dest,
                        "next_hop": str(ip_address(nh_raw)),
                        "interface": None,
                        "route_type": "forward",
                        "protocol": "static",
                        "preference": ad,
                        "installed": True,
                        "tracking": {"enabled": False, "kind": None, "state": None, "target": None},
                        "details": {"origin": "nsx_tier0_static", "tier0_id": tid},
                    })

        output[tid] = {
            "device_id": tid,
            "ha_mode": ha_mode,
            "interfaces": interfaces,
            "routes": routes,
            "routing_protocols": routing_protocols,
            "bfd_sessions": bfd_sessions,
        }

    return output
