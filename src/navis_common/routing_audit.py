"""Vendor-neutral routing control-plane correlation and best-practice audit engine.

Correlates L2/L3 topology, routing protocol instances (BGP/iBGP, OSPF), BFD sessions,
Graceful Restart settings, and RIB/static routes across devices to surface latent
convergence mismatches, protocol conflicts (such as iBGP vs. OSPF), static shadowing,
and path asymmetry without inventing missing evidence.
"""
from collections import defaultdict, deque
from ipaddress import ip_address, ip_interface, ip_network


PROFILES = {
    "enterprise_default": {
        "detect_ratio_high": 3.0,
        "detect_diff_ms_high": 5000,
        "detect_ratio_critical": 10.0,
        "detect_diff_ms_critical": 60000,
        "bgp_hold_ratio_medium": 2.0,
        "bgp_hold_ratio_high": 5.0,
        "indirect_l2_max_detect_ms": 10000,
        "bfd_ratio_medium": 3.0,
        "ha_firewall_min_bfd_ms": 300,
        "gr_max_restart_sec": 120,
        "gr_max_stale_sec": 240,
        "gr_timer_ratio_medium": 2.0,
    },
    "dc_fabric": {
        "detect_ratio_high": 2.0,
        "detect_diff_ms_high": 2000,
        "detect_ratio_critical": 5.0,
        "detect_diff_ms_critical": 30000,
        "bgp_hold_ratio_medium": 1.5,
        "bgp_hold_ratio_high": 3.0,
        "indirect_l2_max_detect_ms": 3000,
        "bfd_ratio_medium": 2.0,
        "ha_firewall_min_bfd_ms": 300,
        "gr_max_restart_sec": 90,
        "gr_max_stale_sec": 180,
        "gr_timer_ratio_medium": 1.5,
    },
    "wan_edge": {
        "detect_ratio_high": 4.0,
        "detect_diff_ms_high": 10000,
        "detect_ratio_critical": 10.0,
        "detect_diff_ms_critical": 90000,
        "bgp_hold_ratio_medium": 2.0,
        "bgp_hold_ratio_high": 5.0,
        "indirect_l2_max_detect_ms": 15000,
        "bfd_ratio_medium": 3.0,
        "ha_firewall_min_bfd_ms": 500,
        "gr_max_restart_sec": 180,
        "gr_max_stale_sec": 360,
        "gr_timer_ratio_medium": 2.0,
    },
}

SEVERITY_ORDER = ("critical", "high", "medium", "low", "warning", "info")
DYNAMIC_ROUTE_PROTOCOLS = frozenset({"bgp", "ebgp", "ibgp", "ospf", "ospf_inter", "ospf_ext1", "ospf_ext2", "isis", "eigrp", "rip"})
OSPF_ROUTE_PROTOCOLS = frozenset({"ospf", "ospf_inter", "ospf_ext1", "ospf_ext2"})
BGP_ROUTE_PROTOCOLS = frozenset({"bgp", "ebgp", "ibgp"})
HEALTHY_BGP_STATES = frozenset({"established"})
HEALTHY_OSPF_STATES = frozenset({"full", "2way"})


def resolve_policy(profile="enterprise_default", thresholds=None):
    if profile not in PROFILES:
        raise ValueError("unknown routing audit profile: " + str(profile))
    config = dict(PROFILES[profile])
    if thresholds:
        if not isinstance(thresholds, dict):
            raise ValueError("thresholds must be an object")
        unknown = set(thresholds) - set(config)
        if unknown:
            raise ValueError("unsupported threshold keys: " + ", ".join(sorted(unknown)))
        for key, value in thresholds.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError("threshold must be a positive number: " + key)
            config[key] = value
    return config


def _norm_ip(value):
    return str(ip_address(value)) if value else None


def _is_loopback_or_transit_prefix(cidr_text):
    net = ip_network(cidr_text, strict=False)
    if net.version == 4:
        return net.prefixlen >= 30
    return net.prefixlen >= 126


def _prefixes_overlap(cidr_a, cidr_b):
    net_a = ip_network(cidr_a, strict=False)
    net_b = ip_network(cidr_b, strict=False)
    return net_a.version == net_b.version and net_a.overlaps(net_b)


def _is_stateful_firewall(device):
    role = (device.get("role") or "").lower()
    platform = (device.get("platform") or "").lower()
    vendor = (device.get("vendor") or "").lower()
    return (
        "firewall" in role
        or any(tag in platform for tag in ("pan", "palo", "forti", "checkpoint", "asa", "ftd", "srx"))
        or any(tag in vendor for tag in ("palo", "fortinet", "checkpoint"))
    )


def _is_ha_firewall(device):
    if not _is_stateful_firewall(device):
        return False
    ha = (device.get("ha_mode") or "").lower()
    if ha in ("active_passive", "active_active", "ha", "cluster"):
        return True
    for iface in device.get("interfaces", []):
        cfg = iface.get("config") or {}
        if str(cfg.get("ha_mode") or "").lower() in ("active_passive", "active_active", "ha", "cluster"):
            return True
    return False


def _is_border_leaf(device):
    role = (device.get("role") or "").lower()
    platform = (device.get("platform") or "").lower()
    return "border" in role or "leaf" in role or "aci" in platform


def _find_interface(device, name):
    if not name:
        return None
    for iface in device.get("interfaces", []):
        if iface.get("native_id") == name or iface.get("name") == name:
            return iface
    return None


def _interface_ip_mtu(iface):
    if not iface:
        return None
    cfg = iface.get("config") or {}
    for key in ("ip_mtu", "mtu"):
        val = cfg.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            return val
    return None


def _find_interface_by_ip(device, ip_str, vrf=None):
    if not ip_str:
        return None
    target = _norm_ip(ip_str)
    fallback = None
    for iface in device.get("interfaces", []):
        for raw in iface.get("addresses", []):
            try:
                host = str(ip_interface(raw).ip)
            except ValueError:
                continue
            if host == target:
                if vrf is None or iface.get("vrf") == vrf:
                    return iface
                fallback = fallback or iface
    return fallback


def _find_interface_for_subnet(device, peer_ip, vrf=None):
    if not peer_ip:
        return None
    peer = ip_address(peer_ip)
    fallback = None
    for iface in device.get("interfaces", []):
        for raw in iface.get("addresses", []):
            try:
                net = ip_interface(raw).network
            except ValueError:
                continue
            if net.version == peer.version and peer in net:
                if vrf is None or iface.get("vrf") == vrf:
                    return iface
                fallback = fallback or iface
    return fallback


def _bfd_detect_ms(session):
    if not session:
        return None, None
    neg_rx = session.get("negotiated_rx_ms")
    neg_mult = session.get("negotiated_multiplier")
    cfg_rx = session.get("configured_min_rx_ms")
    cfg_mult = session.get("configured_multiplier")
    explicit = session.get("effective_detect_ms")
    configured = (cfg_rx * cfg_mult) if (cfg_rx and cfg_mult) else explicit
    operational = (neg_rx * neg_mult) if (neg_rx and neg_mult) else (explicit if session.get("session_state") == "up" else None)
    return operational, configured


def _find_bfd_session(device, peer_ip, vrf=None, client=None):
    target = _norm_ip(peer_ip)
    candidates = []
    for sess in device.get("bfd_sessions", []):
        if _norm_ip(sess.get("peer_address")) != target:
            continue
        if vrf and sess.get("vrf") and sess.get("vrf") != vrf:
            continue
        clients = [c.lower() for c in (sess.get("clients") or [])]
        if client and clients and client.lower() not in clients:
            continue
        candidates.append(sess)
    return candidates[0] if candidates else None


def _compute_bgp_detect(instance, peer, bfd_session):
    timers = peer.get("timers") or {}
    defaults = instance.get("default_timers") or {}
    cfg_hold = timers.get("configured_hold_sec")
    if cfg_hold is None:
        cfg_hold = defaults.get("hold_sec")
    neg_hold = timers.get("negotiated_hold_sec")
    bfd_cfg = peer.get("bfd") or {}
    bfd_enabled = bfd_cfg.get("enabled")
    if bfd_enabled is None and bfd_session is not None:
        bfd_enabled = True
    bfd_op_ms, bfd_cfg_ms = _bfd_detect_ms(bfd_session)
    if bfd_cfg_ms is None and bfd_cfg.get("detect_ms"):
        bfd_cfg_ms = bfd_cfg["detect_ms"]

    # Operational/active detection window:
    if bfd_session and bfd_session.get("session_state") == "up" and (bfd_op_ms or bfd_cfg_ms):
        active_ms = bfd_op_ms or bfd_cfg_ms
        active_basis = "bfd_operational"
    elif neg_hold is not None:
        active_ms = int(neg_hold) * 1000
        active_basis = "bgp_negotiated_hold"
    elif cfg_hold is not None:
        active_ms = int(cfg_hold) * 1000
        active_basis = "bgp_configured_hold"
    else:
        active_ms = None
        active_basis = "unknown"

    # Configured/intended detection window (reflects operator intent even if peer lacks BFD):
    if bfd_enabled and bfd_cfg_ms:
        configured_ms = bfd_cfg_ms
        configured_basis = "bfd_configured"
    elif cfg_hold is not None:
        configured_ms = int(cfg_hold) * 1000
        configured_basis = "bgp_configured_hold"
    else:
        configured_ms = active_ms
        configured_basis = active_basis

    return {
        "effective_detect_ms": active_ms,
        "effective_basis": active_basis,
        "configured_detect_ms": configured_ms,
        "configured_basis": configured_basis,
        "bfd_enabled": bfd_enabled,
        "bfd_session_state": bfd_session.get("session_state") if bfd_session else None,
        "bfd_configured_detect_ms": bfd_cfg_ms,
        "bfd_operational_detect_ms": bfd_op_ms,
        "configured_hold_sec": cfg_hold,
        "negotiated_hold_sec": neg_hold,
        "configured_keepalive_sec": timers.get("configured_keepalive_sec") if timers.get("configured_keepalive_sec") is not None else defaults.get("keepalive_sec"),
        "negotiated_keepalive_sec": timers.get("negotiated_keepalive_sec"),
        "min_hold_sec": timers.get("min_hold_sec"),
    }


def _compute_ospf_detect(ospf_iface, bfd_session):
    dead = ospf_iface.get("dead_sec") if ospf_iface else None
    bfd_enabled = ospf_iface.get("bfd_enabled") if ospf_iface else None
    if bfd_enabled is None and bfd_session is not None:
        bfd_enabled = True
    bfd_op_ms, bfd_cfg_ms = _bfd_detect_ms(bfd_session)
    if bfd_session and bfd_session.get("session_state") == "up" and (bfd_op_ms or bfd_cfg_ms):
        active_ms = bfd_op_ms or bfd_cfg_ms
        active_basis = "bfd_operational"
    elif dead is not None:
        active_ms = int(dead) * 1000
        active_basis = "ospf_dead_interval"
    else:
        active_ms = None
        active_basis = "unknown"

    if bfd_enabled and bfd_cfg_ms:
        configured_ms = bfd_cfg_ms
        configured_basis = "bfd_configured"
    elif dead is not None:
        configured_ms = int(dead) * 1000
        configured_basis = "ospf_dead_interval"
    else:
        configured_ms = active_ms
        configured_basis = active_basis

    return {
        "effective_detect_ms": active_ms,
        "effective_basis": active_basis,
        "configured_detect_ms": configured_ms,
        "configured_basis": configured_basis,
        "bfd_enabled": bfd_enabled,
        "bfd_session_state": bfd_session.get("session_state") if bfd_session else None,
        "bfd_configured_detect_ms": bfd_cfg_ms,
        "bfd_operational_detect_ms": bfd_op_ms,
    }


def _classify_l2_transport(devices, links, dev_a, iface_a, dev_b, iface_b, multihop_ttl=None):
    if multihop_ttl is not None and multihop_ttl > 1:
        return "routed_multihop"
    if not links:
        # Infer indirect L2 if either side is a VLAN/SVI without direct physical link evidence.
        if (iface_a and (iface_a.get("kind") == "vlan" or iface_a.get("vlans"))) or (
            iface_b and (iface_b.get("kind") == "vlan" or iface_b.get("vlans"))
        ):
            return "unknown"
        return "unknown"

    def _iface_names(iface):
        if not iface:
            return set()
        return {x for x in (iface.get("native_id"), iface.get("name"), iface.get("parent")) if x}

    names_a = _iface_names(iface_a)
    names_b = _iface_names(iface_b)

    adj = defaultdict(set)
    for link in links:
        da, ia = link.get("device_a"), link.get("interface_a")
        db, ib = link.get("device_b"), link.get("interface_b")
        if not da or not db:
            continue
        adj[da].add(db)
        adj[db].add(da)
        direct_match = (
            (da == dev_a and db == dev_b and (not names_a or ia in names_a) and (not names_b or ib in names_b))
            or (da == dev_b and db == dev_a and (not names_b or ia in names_b) and (not names_a or ib in names_a))
        )
        if direct_match:
            return "direct_l1_l2"

    # Check if there is a direct link between dev_a and dev_b (when subinterface/SVI lacks explicit parent)
    if dev_b in adj.get(dev_a, ()):
        # If either side is a VLAN SVI, check whether an intermediate switch also exists.
        if not ((iface_a and iface_a.get("kind") == "vlan") or (iface_b and iface_b.get("kind") == "vlan")):
            return "direct_l1_l2"

    # BFS for multi-hop L2 transit path
    visited = {dev_a}
    queue = deque([(dev_a, 0)])
    while queue:
        cur, dist = queue.popleft()
        if dist >= 6:
            continue
        for nxt in adj.get(cur, ()):
            if nxt == dev_b:
                return "direct_l1_l2" if dist == 0 else "indirect_l2_transit"
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, dist + 1))

    return "unknown"


def _effective_gr(instance, peer):
    inst_gr = instance.get("graceful_restart") or {}
    peer_gr = peer.get("graceful_restart") or {}
    merged = {}
    for key in ("enabled", "helper_mode", "restart_time_sec", "stale_path_time_sec", "negotiated"):
        if peer_gr.get(key) is not None:
            merged[key] = peer_gr[key]
        elif inst_gr.get(key) is not None:
            merged[key] = inst_gr[key]
    return merged


def _make_finding(code, severity, confidence, devices, message, recommendation, evidence=None):
    return {
        "code": code,
        "severity": severity,
        "confidence": confidence,
        "devices": list(devices),
        "message": message,
        "recommendation": recommendation,
        "evidence": evidence or {},
    }


def _device_label(devices, dev_id):
    return (devices.get(dev_id) or {}).get("name") or dev_id


def _compare_detect_windows(findings, devices, dev_a, dev_b, label_proto, pair_desc, det_a, det_b, policy):
    # Compare both operational/effective windows and configured/intended windows so
    # negotiated BGP hold or one-sided BFD never hides a 200s vs 2s configuration skew.
    comparisons = []
    if det_a["effective_detect_ms"] and det_b["effective_detect_ms"]:
        comparisons.append(("effective", det_a["effective_detect_ms"], det_b["effective_detect_ms"], det_a["effective_basis"], det_b["effective_basis"]))
    if det_a["configured_detect_ms"] and det_b["configured_detect_ms"]:
        comparisons.append(("configured", det_a["configured_detect_ms"], det_b["configured_detect_ms"], det_a["configured_basis"], det_b["configured_basis"]))

    worst = None
    for scope, ms_a, ms_b, basis_a, basis_b in comparisons:
        low, high = min(ms_a, ms_b), max(ms_a, ms_b)
        diff = high - low
        ratio = high / low if low > 0 else float("inf")
        sev = None
        if ratio >= policy["detect_ratio_critical"] and diff >= policy["detect_diff_ms_critical"]:
            sev = "critical"
        elif ratio >= policy["detect_ratio_high"] and diff >= policy["detect_diff_ms_high"]:
            sev = "high"
        if sev:
            rank = 2 if sev == "critical" else 1
            if worst is None or (rank, ratio, diff) > (worst[0], worst[1], worst[2]):
                worst = (rank, ratio, diff, sev, scope, ms_a, ms_b, basis_a, basis_b)

    if worst:
        _, ratio, diff, sev, scope, ms_a, ms_b, basis_a, basis_b = worst
        name_a, name_b = _device_label(devices, dev_a), _device_label(devices, dev_b)
        findings.append(
            _make_finding(
                "RT_EFFECTIVE_DETECT_ASYMMETRY",
                sev,
                "high",
                [dev_a, dev_b],
                (
                    f"Failure-detection window mismatch ({scope}) on {label_proto} peering {pair_desc}: "
                    f"{name_a} = {ms_a / 1000:g}s ({basis_a}) vs {name_b} = {ms_b / 1000:g}s ({basis_b}; ratio {ratio:.1f}x)."
                ),
                "Align BFD timers on both peers or standardize protocol hold/dead timers to prevent asymmetric blackholing during failover.",
                {
                    "scope": scope,
                    "ratio": round(ratio, 2),
                    "diff_ms": diff,
                    "side_a": {"device": name_a, "detect_ms": ms_a, "basis": basis_a},
                    "side_b": {"device": name_b, "detect_ms": ms_b, "basis": basis_b},
                },
            )
        )


def _audit_bfd_pair(findings, devices, dev_a, dev_b, pair_desc, det_a, det_b, l2_transport, policy):
    name_a, name_b = _device_label(devices, dev_a), _device_label(devices, dev_b)
    bfd_a, bfd_b = det_a.get("bfd_enabled"), det_b.get("bfd_enabled")
    if bfd_a is True and bfd_b is False:
        findings.append(
            _make_finding(
                "RT_BFD_ONE_SIDED",
                "high",
                "high",
                [dev_a, dev_b],
                f"BFD is enabled on {name_a} (session state: {det_a.get('bfd_session_state') or 'unknown'}) but disabled on {name_b} for {pair_desc}.",
                f"Enable matching BFD on {name_b} or disable BFD consistently so failure detection is symmetric.",
                {"enabled_device": name_a, "disabled_device": name_b, "session_state": det_a.get("bfd_session_state")},
            )
        )
    elif bfd_b is True and bfd_a is False:
        findings.append(
            _make_finding(
                "RT_BFD_ONE_SIDED",
                "high",
                "high",
                [dev_a, dev_b],
                f"BFD is enabled on {name_b} (session state: {det_b.get('bfd_session_state') or 'unknown'}) but disabled on {name_a} for {pair_desc}.",
                f"Enable matching BFD on {name_a} or disable BFD consistently so failure detection is symmetric.",
                {"enabled_device": name_b, "disabled_device": name_a, "session_state": det_b.get("bfd_session_state")},
            )
        )
    elif bfd_a is True and bfd_b is True:
        ms_a = det_a.get("bfd_configured_detect_ms") or det_a.get("bfd_operational_detect_ms")
        ms_b = det_b.get("bfd_configured_detect_ms") or det_b.get("bfd_operational_detect_ms")
        if ms_a and ms_b:
            ratio = max(ms_a, ms_b) / min(ms_a, ms_b)
            if ratio >= policy["bfd_ratio_medium"]:
                findings.append(
                    _make_finding(
                        "RT_BFD_TIMER_SKEW",
                        "medium",
                        "high",
                        [dev_a, dev_b],
                        f"Configured BFD detection intervals diverge by {ratio:.1f}x on {pair_desc}: {name_a} = {ms_a}ms vs {name_b} = {ms_b}ms.",
                        "Standardize BFD min-tx, min-rx, and detection multiplier on both peers.",
                        {"ratio": round(ratio, 2), "side_a_ms": ms_a, "side_b_ms": ms_b},
                    )
                )
        ha_peer = _is_ha_firewall(devices[dev_a]) or _is_ha_firewall(devices[dev_b])
        min_bfd = min([x for x in (ms_a, ms_b) if x], default=None)
        if ha_peer and min_bfd is not None and min_bfd < policy["ha_firewall_min_bfd_ms"]:
            findings.append(
                _make_finding(
                    "RT_BFD_TIMER_SKEW",
                    "medium",
                    "high",
                    [dev_a, dev_b],
                    f"BFD detect interval ({min_bfd}ms) on HA firewall peering {pair_desc} is below the HA-safe floor ({policy['ha_firewall_min_bfd_ms']}ms).",
                    f"Raise BFD detect interval to at least {policy['ha_firewall_min_bfd_ms']}ms (e.g., 300-500ms x 3-4) to avoid false routing flaps during firewall HA failover.",
                    {"min_bfd_ms": min_bfd, "ha_safe_floor_ms": policy["ha_firewall_min_bfd_ms"]},
                )
            )

    # Indirect L2 transit without active BFD
    active_bfd = det_a.get("bfd_session_state") == "up" and det_b.get("bfd_session_state") == "up"
    max_detect = max([x for x in (det_a.get("effective_detect_ms"), det_b.get("effective_detect_ms")) if x], default=0)
    if l2_transport == "indirect_l2_transit" and not active_bfd and max_detect > policy["indirect_l2_max_detect_ms"]:
        findings.append(
            _make_finding(
                "RT_BFD_MISSING_ON_INDIRECT_L2",
                "high",
                "high",
                [dev_a, dev_b],
                f"Peering {pair_desc} traverses an intermediate L2 domain without active BFD (effective detection up to {max_detect / 1000:g}s); physical link-down will not propagate to the remote peer.",
                "Enable end-to-end BFD across the L2 transit segment so failover does not wait for full protocol hold/dead timers.",
                {"l2_transport": l2_transport, "max_effective_detect_ms": max_detect},
            )
        )


def _audit_gr_pair(findings, devices, dev_a, dev_b, pair_desc, gr_a, gr_b, bfd_sess_a, bfd_sess_b, policy):
    name_a, name_b = _device_label(devices, dev_a), _device_label(devices, dev_b)
    en_a, en_b = gr_a.get("enabled"), gr_b.get("enabled")
    help_a = gr_a.get("helper_mode") if gr_a.get("helper_mode") is not None else en_a
    help_b = gr_b.get("helper_mode") if gr_b.get("helper_mode") is not None else en_b
    ha_edge = _is_ha_firewall(devices[dev_a]) or _is_ha_firewall(devices[dev_b])

    if (en_a is True and help_b is False) or (en_b is True and help_a is False) or (
        en_a is True and en_b is True and (gr_a.get("negotiated") is False or gr_b.get("negotiated") is False)
    ):
        findings.append(
            _make_finding(
                "RT_GR_CAPABILITY_ASYMMETRY",
                "high" if ha_edge else "medium",
                "high",
                [dev_a, dev_b],
                f"Graceful Restart capability/negotiation mismatch on {pair_desc}: {name_a}={gr_a} vs {name_b}={gr_b}.",
                "Enable compatible Graceful Restart / Helper mode on both peers and verify GR capability negotiation.",
                {"side_a": gr_a, "side_b": gr_b},
            )
        )

    for label, key, limit in (
        ("restart", "restart_time_sec", policy["gr_max_restart_sec"]),
        ("stale-path", "stale_path_time_sec", policy["gr_max_stale_sec"]),
    ):
        va, vb = gr_a.get(key), gr_b.get(key)
        excessive = [x for x in (va, vb) if x is not None and x > limit]
        ratio = (max(va, vb) / min(va, vb)) if (va and vb and min(va, vb) > 0) else 1.0
        if excessive or ratio >= policy["gr_timer_ratio_medium"]:
            findings.append(
                _make_finding(
                    "RT_GR_STALE_TIMER_EXCESSIVE",
                    "medium",
                    "high",
                    [dev_a, dev_b],
                    f"Graceful Restart {label} timer exceeds ceiling or diverges on {pair_desc}: {name_a}={va}s vs {name_b}={vb}s (ceiling {limit}s).",
                    f"Align GR {label} timers on both peers at or below {limit}s to prevent prolonged stale forwarding on hard crashes.",
                    {"timer": key, "side_a_sec": va, "side_b_sec": vb, "ceiling_sec": limit, "ratio": round(ratio, 2)},
                )
            )

    for dev_id, gr, sess in ((dev_a, gr_a, bfd_sess_a), (dev_b, gr_b, bfd_sess_b)):
        if gr.get("enabled") is True and sess and sess.get("session_state") == "up" and sess.get("c_bit_independent") is False:
            findings.append(
                _make_finding(
                    "RT_GR_BFD_CONFLICT",
                    "medium",
                    "high",
                    [dev_id],
                    f"{_device_label(devices, dev_id)} enables Graceful Restart alongside non-control-plane-independent BFD (C-bit=0) on {pair_desc}.",
                    "Enable control-plane-independent BFD (C-bit=1) or coordinate GR and BFD behavior so planned restarts are not torn down immediately by BFD.",
                    {"device": _device_label(devices, dev_id), "c_bit_independent": False},
                )
            )


def _audit_mtu(findings, devices, dev_a, iface_a, dev_b, iface_b, pair_desc, mtu_ignore=False):
    mtu_a, mtu_b = _interface_ip_mtu(iface_a), _interface_ip_mtu(iface_b)
    if mtu_a and mtu_b and mtu_a != mtu_b:
        name_a, name_b = _device_label(devices, dev_a), _device_label(devices, dev_b)
        mask_note = " (masked by ospf mtu-ignore)" if mtu_ignore else ""
        findings.append(
            _make_finding(
                "RT_INTERFACE_MTU_MISMATCH",
                "high",
                "high",
                [dev_a, dev_b],
                f"IP MTU mismatch on {pair_desc}{mask_note}: {name_a} ({iface_a.get('name')}) = {mtu_a} vs {name_b} ({iface_b.get('name')}) = {mtu_b}.",
                "Align IP MTU on both ends of the L3 link and remove mtu-ignore workarounds.",
                {"side_a_mtu": mtu_a, "side_b_mtu": mtu_b, "mtu_ignore_detected": mtu_ignore},
            )
        )


def _audit_device_routes_and_protocols(findings, devices, peer_devices_by_ip, policy):
    """Per-device VRF checks: iBGP vs OSPF conflicts, redistribution loops, and static route shadowing."""
    for dev_id, device in sorted(devices.items()):
        name = _device_label(devices, dev_id)
        table_kind = device.get("route_table_kind") or "unknown"
        routes = device.get("routes") or []
        protocols = device.get("routing_protocols") or []

        if routes and table_kind not in ("full_rib",):
            findings.append(
                _make_finding(
                    "RT_CONTROL_PLANE_PARTIAL",
                    "info",
                    "high",
                    [dev_id],
                    f"{name} route snapshot is '{table_kind}' (not 'full_rib'); non-selected RIB candidates cannot be verified for static shadowing or iBGP/OSPF overlap.",
                    "Collect full RIB candidates (e.g., BGP Loc-RIB + OSPF + static config) so route-overwrite checks are conclusive.",
                    {"route_table_kind": table_kind, "inconclusive_rules": ["RT_STATIC_SHADOWS_DYNAMIC", "RT_IBGP_OVERRIDDEN_BY_OSPF"]},
                )
            )

        routes_by_vrf = defaultdict(list)
        for route in routes:
            routes_by_vrf[route.get("vrf") or "default"].append(route)

        protos_by_vrf = defaultdict(list)
        for inst in protocols:
            protos_by_vrf[inst.get("vrf") or "default"].append(inst)

        # 1. Redistribution loop checks (OSPF <-> BGP)
        for vrf, insts in sorted(protos_by_vrf.items()):
            bgp_from_ospf = False
            ospf_from_bgp = False
            for inst in insts:
                proto = inst.get("protocol")
                for red in inst.get("redistribution") or []:
                    src = (red.get("source_protocol") or "").lower()
                    filtered = red.get("filtered")
                    tag = red.get("tag")
                    if proto == "bgp" and src.startswith("ospf"):
                        bgp_from_ospf = True
                    if proto in ("ospf", "ospfv3") and src in ("bgp", "ebgp", "ibgp"):
                        ospf_from_bgp = True
                    if filtered is False or (filtered is None and tag is None and src in ("ospf", "bgp", "ibgp", "ebgp")):
                        findings.append(
                            _make_finding(
                                "RT_REDISTRIBUTION_LOOP_RISK",
                                "high",
                                "high",
                                [dev_id],
                                f"{name} (VRF {vrf}) redistributes {src} into {proto} without explicit filtering or route tag.",
                                "Apply strict prefix-lists/route-maps and route tags to prevent OSPF<->BGP AD feedback loops.",
                                {"vrf": vrf, "into": proto, "source": src, "filtered": filtered, "tag": tag},
                            )
                        )
            if bgp_from_ospf and ospf_from_bgp:
                findings.append(
                    _make_finding(
                        "RT_REDISTRIBUTION_LOOP_RISK",
                        "critical",
                        "high",
                        [dev_id],
                        f"{name} (VRF {vrf}) performs mutual redistribution between BGP and OSPF; OSPF AD beats iBGP AD (200) and risks routing loops.",
                        "Eliminate mutual BGP<->OSPF redistribution or enforce strict bidirectional route-tag filtering.",
                        {"vrf": vrf, "mutual_redistribution": True},
                    )
                )

        # 2. Per-VRF RIB checks: iBGP overridden by OSPF, static shadowing dynamic, inverted floating static
        for vrf, vrf_routes in sorted(routes_by_vrf.items()):
            ospf_routes = [r for r in vrf_routes if r.get("protocol") in OSPF_ROUTE_PROTOCOLS]
            ibgp_routes = [r for r in vrf_routes if r.get("protocol") == "ibgp"]
            dynamic_routes = [r for r in vrf_routes if r.get("protocol") in DYNAMIC_ROUTE_PROTOCOLS]
            static_routes = [r for r in vrf_routes if r.get("protocol") == "static"]

            # iBGP overridden by OSPF on non-loopback/non-transit prefixes
            seen_overlap = set()
            for o_route in ospf_routes:
                dest_o = o_route["destination"]
                if _is_loopback_or_transit_prefix(dest_o):
                    continue
                for b_route in ibgp_routes:
                    dest_b = b_route["destination"]
                    if dest_o == dest_b or _prefixes_overlap(dest_o, dest_b):
                        key = (vrf, dest_o, dest_b)
                        if key in seen_overlap:
                            continue
                        seen_overlap.add(key)
                        findings.append(
                            _make_finding(
                                "RT_IBGP_OVERRIDDEN_BY_OSPF",
                                "critical",
                                "high",
                                [dev_id],
                                (
                                    f"On {name} (VRF {vrf}), prefix {dest_o} is learned via both OSPF (AD {o_route.get('preference')}) "
                                    f"and iBGP (AD {b_route.get('preference')}, prefix {dest_b}); OSPF silently overrides iBGP."
                                ),
                                "Remove overlapping application prefixes from OSPF (restrict OSPF to /32 loopback underlay only) or consolidate onto a single routing protocol.",
                                {
                                    "vrf": vrf,
                                    "ospf_prefix": dest_o,
                                    "ospf_ad": o_route.get("preference"),
                                    "ibgp_prefix": dest_b,
                                    "ibgp_ad": b_route.get("preference"),
                                },
                            )
                        )

            # Static route shadowing dynamic route & inverted floating static AD
            for s_route in static_routes:
                s_dest = s_route["destination"]
                s_net = ip_network(s_dest, strict=False)
                s_pref = s_route.get("preference")
                tracking = s_route.get("tracking") or {}
                tracked = tracking.get("enabled") is True
                installed = s_route.get("installed")
                matched_dyn = []
                for d_route in dynamic_routes:
                    d_net = ip_network(d_route["destination"], strict=False)
                    if s_net.version != d_net.version:
                        continue
                    if s_net == d_net or (s_net.prefixlen > d_net.prefixlen and s_net.subnet_of(d_net)):
                        matched_dyn.append(d_route)
                if matched_dyn:
                    if not tracked and installed is not False:
                        findings.append(
                            _make_finding(
                                "RT_STATIC_SHADOWS_DYNAMIC",
                                "high",
                                "high",
                                [dev_id],
                                (
                                    f"On {name} (VRF {vrf}), untracked static route {s_dest} (AD {s_pref}, next-hop {s_route.get('next_hop')}) "
                                    f"shadows dynamic route(s) {[r['protocol'] + ':' + r['destination'] for r in matched_dyn]}."
                                ),
                                "Remove the redundant static route, raise its AD above dynamic routing as a floating backup, or attach BFD/IP-SLA/path-monitor tracking.",
                                {"vrf": vrf, "static_prefix": s_dest, "static_ad": s_pref, "tracking": tracking, "shadowed": [r["destination"] for r in matched_dyn]},
                            )
                        )
                    for d_route in matched_dyn:
                        d_pref = d_route.get("preference")
                        if (
                            s_dest == d_route["destination"]
                            and s_pref is not None
                            and d_pref is not None
                            and s_pref < d_pref
                            and s_route.get("next_hop")
                            and d_route.get("next_hop")
                            and s_route.get("next_hop") != d_route.get("next_hop")
                        ):
                            findings.append(
                                _make_finding(
                                    "RT_FLOATING_STATIC_AD_INVERTED",
                                    "high",
                                    "high",
                                    [dev_id],
                                    (
                                        f"On {name} (VRF {vrf}), static route {s_dest} (AD {s_pref} -> {s_route.get('next_hop')}) "
                                        f"has lower AD than {d_route.get('protocol')} (AD {d_pref} -> {d_route.get('next_hop')}) on a different next hop."
                                    ),
                                    "If this static route is meant as a backup, set its Administrative Distance higher than the dynamic protocol.",
                                    {"vrf": vrf, "prefix": s_dest, "static_ad": s_pref, "dynamic_protocol": d_route.get("protocol"), "dynamic_ad": d_pref},
                                )
                            )

                # Untracked static pointing to a dynamic-routing neighbor device
                nh = _norm_ip(s_route.get("next_hop"))
                if not tracked and nh and nh in peer_devices_by_ip:
                    remote_devs = peer_devices_by_ip[nh]
                    if len(remote_devs) == 1:
                        remote_id, _ = remote_devs[0]
                        if remote_id != dev_id and (devices[remote_id].get("routing_protocols") or []):
                            findings.append(
                                _make_finding(
                                    "RT_UNTRACKED_STATIC_VS_DYNAMIC_PEER",
                                    "high",
                                    "medium",
                                    [dev_id, remote_id],
                                    f"{name} routes {s_dest} via an untracked static route to {_device_label(devices, remote_id)} ({nh}), which runs dynamic routing.",
                                    "Replace the static route with dynamic routing or attach BFD/path-monitor tracking so failover matches the peer.",
                                    {"vrf": vrf, "prefix": s_dest, "next_hop": nh},
                                )
                            )


def _audit_same_link_protocol_conflicts(findings, devices, bgp_pairs, ospf_pairs):
    """Detect when both BGP (especially iBGP) and OSPF are active on the same link/device pair."""
    ospf_links = {}
    for pair in ospf_pairs:
        key = tuple(sorted([pair["side_a"]["device_id"], pair["side_b"]["device_id"]]))
        ospf_links.setdefault(key, []).append(pair)

    for bgp_pair in bgp_pairs:
        dev_a = bgp_pair["side_a"]["device_id"]
        dev_b = bgp_pair["side_b"]["device_id"]
        key = tuple(sorted([dev_a, dev_b]))
        if key not in ospf_links:
            continue
        # Check whether full_rib on BOTH sides proves OSPF is strictly loopback/transit underlay only
        underlay_verified = True
        for dev_id in (dev_a, dev_b):
            dev = devices[dev_id]
            if dev.get("route_table_kind") != "full_rib":
                underlay_verified = False
                break
            ospf_non_underlay = [
                r for r in (dev.get("routes") or [])
                if r.get("protocol") in OSPF_ROUTE_PROTOCOLS and not _is_loopback_or_transit_prefix(r["destination"])
            ]
            if ospf_non_underlay:
                underlay_verified = False
                break

        name_a, name_b = _device_label(devices, dev_a), _device_label(devices, dev_b)
        peer_type = bgp_pair["side_a"].get("peer_type") or bgp_pair["side_b"].get("peer_type") or "bgp"
        if underlay_verified:
            findings.append(
                _make_finding(
                    "RT_PROTOCOL_CONFLICT_SAME_LINK",
                    "info",
                    "high",
                    [dev_a, dev_b],
                    f"Both {peer_type.upper()} and OSPF run between {name_a} and {name_b}, but full RIB confirms OSPF carries only /32 loopback/transit underlay prefixes (underlay_only_verified).",
                    "Maintain strict prefix filtering so application routes never leak into OSPF.",
                    {"status": "underlay_only_verified", "bgp_peer_type": peer_type},
                )
            )
        else:
            findings.append(
                _make_finding(
                    "RT_PROTOCOL_CONFLICT_SAME_LINK",
                    "high",
                    "high",
                    [dev_a, dev_b],
                    f"Both {peer_type.upper()} and OSPF are active between {name_a} and {name_b} without verified loopback-only underlay isolation.",
                    "Consolidate onto a single routing protocol on this L3Out/link, or restrict OSPF strictly to /32 loopback underlay reachability with no prefix overlap.",
                    {"status": "conflict_unisolated", "bgp_peer_type": peer_type},
                )
            )


def _audit_border_leaf_drift(findings, devices, bgp_pairs):
    """Detect control-plane drift across redundant Border Leafs peering to the same firewall."""
    by_target = defaultdict(list)
    for pair in bgp_pairs:
        a, b = pair["side_a"], pair["side_b"]
        if _is_border_leaf(devices[a["device_id"]]) and _is_stateful_firewall(devices[b["device_id"]]):
            by_target[b["device_id"]].append((a, b))
        elif _is_border_leaf(devices[b["device_id"]]) and _is_stateful_firewall(devices[a["device_id"]]):
            by_target[a["device_id"]].append((b, a))

    for fw_id, entries in by_target.items():
        if len(entries) < 2:
            continue
        signatures = {}
        for leaf_side, _ in entries:
            sig = (
                leaf_side.get("configured_hold_sec"),
                leaf_side.get("bfd_enabled"),
                leaf_side.get("bfd_configured_detect_ms"),
                (leaf_side.get("graceful_restart") or {}).get("enabled"),
                (leaf_side.get("graceful_restart") or {}).get("stale_path_time_sec"),
                leaf_side.get("next_hop_self"),
                leaf_side.get("route_reflector_client"),
            )
            signatures[leaf_side["device_id"]] = sig
        if len(set(signatures.values())) > 1:
            leaf_ids = sorted(signatures)
            leaf_names = [_device_label(devices, lid) for lid in leaf_ids]
            findings.append(
                _make_finding(
                    "RT_BORDER_LEAF_CONFIG_DRIFT",
                    "high",
                    "high",
                    leaf_ids + [fw_id],
                    f"Redundant border leafs ({', '.join(leaf_names)}) peering to {_device_label(devices, fw_id)} have divergent BGP/BFD/GR control-plane settings.",
                    "Standardize BGP timers, BFD policy, Graceful Restart, and next-hop-self across all redundant border leafs.",
                    {"firewall": _device_label(devices, fw_id), "leaf_signatures": {_device_label(devices, k): list(v) for k, v in signatures.items()}},
                )
            )


def _audit_edge_asymmetry(findings, devices, ospf_pairs):
    """Flag OSPF cost asymmetry on links and multi-homed firewall paths."""
    for pair in ospf_pairs:
        a, b = pair["side_a"], pair["side_b"]
        ca, cb = a.get("cost"), b.get("cost")
        if ca is not None and cb is not None and ca != cb:
            fw_path = _is_stateful_firewall(devices[a["device_id"]]) or _is_stateful_firewall(devices[b["device_id"]])
            findings.append(
                _make_finding(
                    "RT_OSPF_COST_ASYMMETRY",
                    "high" if fw_path else "medium",
                    "high",
                    [a["device_id"], b["device_id"]],
                    f"OSPF interface cost asymmetry on {a['device']} ({a['interface']}: cost {ca}) <-> {b['device']} ({b['interface']}: cost {cb}).",
                    "Match OSPF costs on both ends of the link to avoid asymmetric routing across stateful firewalls.",
                    {"side_a_cost": ca, "side_b_cost": cb, "stateful_firewall_on_path": fw_path},
                )
            )

    # Check BGP Local-Pref / MED asymmetry across dual firewalls if route attributes exist
    fw_devs = [did for did, d in devices.items() if _is_stateful_firewall(d)]
    if len(fw_devs) >= 2:
        # Compare preferred exit per prefix across non-firewall devices vs firewall return routes
        for dev_id, dev in devices.items():
            if _is_stateful_firewall(dev):
                continue
            by_prefix = defaultdict(list)
            for route in dev.get("routes") or []:
                attrs = route.get("protocol_attributes") or {}
                if route.get("protocol") in BGP_ROUTE_PROTOCOLS and attrs.get("local_pref") is not None:
                    by_prefix[route["destination"]].append((attrs["local_pref"], route.get("next_hop")))
            for dest, opts in by_prefix.items():
                lps = {lp for lp, _ in opts}
                if len(lps) > 1:
                    # Check if a firewall prefers a different path back (simple cross-check on MED/cost)
                    for fw_id in fw_devs:
                        for fw_route in devices[fw_id].get("routes") or []:
                            attrs = fw_route.get("protocol_attributes") or {}
                            if fw_route.get("protocol") in BGP_ROUTE_PROTOCOLS and attrs.get("med") is not None and attrs["med"] > 0:
                                findings.append(
                                    _make_finding(
                                        "RT_EDGE_PATH_ASYMMETRY_RISK",
                                        "high",
                                        "medium",
                                        [dev_id, fw_id],
                                        f"Divergent BGP Local-Pref ({sorted(lps)}) on {_device_label(devices, dev_id)} for {dest} alongside non-zero MED ({attrs['med']}) on firewall {_device_label(devices, fw_id)} risks asymmetric return traffic.",
                                        "Verify symmetric active/standby firewall preference in both directions (Local-Pref outbound aligned with MED/AS-prepend inbound).",
                                        {"prefix": dest, "local_prefs": sorted(lps), "firewall_med": attrs["med"]},
                                    )
                                )
                                break


def audit_routing(snapshot, *, profile="enterprise_default", thresholds=None):
    """Run L2/L3-correlated routing control-plane best-practice checks."""
    policy = resolve_policy(profile, thresholds)
    devices = snapshot.get("devices") or {}
    links = snapshot.get("links") or []

    # Build IP -> [(device_id, interface)] map across all managed devices
    ip_owners = defaultdict(list)
    subnet_owners = defaultdict(list)
    for dev_id, device in sorted(devices.items()):
        for iface in device.get("interfaces") or []:
            for raw in iface.get("addresses") or []:
                try:
                    ifobj = ip_interface(raw)
                except ValueError:
                    continue
                ip_owners[str(ifobj.ip)].append((dev_id, iface))
                subnet_owners[(str(ifobj.network), iface.get("vrf"))].append((dev_id, iface, str(ifobj.ip)))

    findings = []
    peer_pairs = []
    bgp_pairs = []
    ospf_pairs = []
    incomplete_pairs = 0

    # Index BGP peers per (device_id, peer_ip) -> (instance, peer)
    bgp_index = {}
    for dev_id, device in sorted(devices.items()):
        for inst in device.get("routing_protocols") or []:
            if inst.get("protocol") != "bgp":
                continue
            for peer in inst.get("peers") or []:
                p_ip = _norm_ip(peer.get("peer_address"))
                if p_ip:
                    bgp_index[(dev_id, p_ip)] = (inst, peer)

    # 1. Evaluate BGP peer pairs
    visited_bgp = set()
    for (dev_a, peer_ip_b), (inst_a, peer_a) in sorted(bgp_index.items()):
        if (dev_a, peer_ip_b) in visited_bgp:
            continue
        dev_a_obj = devices[dev_a]
        name_a = _device_label(devices, dev_a)
        vrf_a = inst_a.get("vrf")
        iface_a = (
            _find_interface(dev_a_obj, peer_a.get("interface"))
            or _find_interface_by_ip(dev_a_obj, peer_a.get("local_address"), vrf_a)
            or _find_interface_for_subnet(dev_a_obj, peer_ip_b, vrf_a)
        )
        local_ip_a = _norm_ip(peer_a.get("local_address"))
        if not local_ip_a and iface_a and iface_a.get("addresses"):
            local_ip_a = str(ip_interface(iface_a["addresses"][0]).ip)

        # Single-side session health & hygiene checks (even if remote is unmanaged)
        bfd_sess_a = _find_bfd_session(dev_a_obj, peer_ip_b, vrf_a, client="bgp")
        if peer_a.get("admin_state", "enabled") == "enabled":
            st_a = (peer_a.get("session_state") or "").lower()
            if st_a and st_a not in HEALTHY_BGP_STATES and st_a != "unknown":
                findings.append(
                    _make_finding(
                        "RT_PEER_SESSION_DEGRADED",
                        "high",
                        "high",
                        [dev_a],
                        f"BGP peer {peer_ip_b} on {name_a} (VRF {vrf_a}) is admin-enabled but session state is '{peer_a.get('session_state')}'.",
                        "Investigate BGP connectivity, ASN, authentication, and timer compatibility on both peers.",
                        {"device": name_a, "vrf": vrf_a, "peer_address": peer_ip_b, "session_state": peer_a.get("session_state")},
                    )
                )
            if bfd_sess_a and bfd_sess_a.get("session_state") == "down":
                findings.append(
                    _make_finding(
                        "RT_PEER_SESSION_DEGRADED",
                        "high",
                        "high",
                        [dev_a],
                        f"BFD session to {peer_ip_b} on {name_a} (VRF {vrf_a}) is configured but state is 'down'.",
                        "Verify BFD is enabled on the remote peer and UDP ports 3784/4784 are permitted.",
                        {"device": name_a, "vrf": vrf_a, "peer_address": peer_ip_b, "bfd_state": "down"},
                    )
                )

        # Hygiene check (max_prefix / policy)
        pfx = peer_a.get("prefix_limits") or {}
        pol = peer_a.get("policy_refs") or {}
        p_type_a = peer_a.get("peer_type") or (
            "ibgp" if (inst_a.get("local_asn") and peer_a.get("remote_asn") == inst_a.get("local_asn")) else "ebgp" if peer_a.get("remote_asn") else "unknown"
        )
        if p_type_a == "ebgp" and (pfx.get("max_prefix") is None or not pol.get("import_policy") or not pol.get("export_policy")):
            findings.append(
                _make_finding(
                    "RT_BGP_HYGIENE_GAP",
                    "low",
                    "high",
                    [dev_a],
                    f"eBGP peer {peer_ip_b} on {name_a} is missing max-prefix limit or explicit import/export route policy.",
                    "Configure max-prefix protection and explicit import/export route-maps (RFC 8212).",
                    {"device": name_a, "peer_address": peer_ip_b, "max_prefix": pfx.get("max_prefix"), "import_policy": pol.get("import_policy"), "export_policy": pol.get("export_policy")},
                )
            )

        # Resolve remote device B
        owners = [(d, i) for d, i in ip_owners.get(peer_ip_b, []) if d != dev_a]
        if not owners:
            incomplete_pairs += 1
            findings.append(
                _make_finding(
                    "RT_PEER_EVIDENCE_MISSING",
                    "info",
                    "high",
                    [dev_a],
                    f"BGP peer {peer_ip_b} configured on {name_a} is not present in managed inventory; cross-peer comparison skipped.",
                    "Collect the remote peer device snapshot to enable two-sided convergence and policy verification.",
                    {"local_device": name_a, "peer_address": peer_ip_b},
                )
            )
            visited_bgp.add((dev_a, peer_ip_b))
            continue
        if len({d for d, _ in owners}) > 1:
            incomplete_pairs += 1
            findings.append(
                _make_finding(
                    "RT_PEER_AMBIGUOUS",
                    "warning",
                    "high",
                    [dev_a] + sorted({d for d, _ in owners}),
                    f"BGP peer IP {peer_ip_b} from {name_a} matches multiple managed devices; skipping ambiguous comparison.",
                    "Supply explicit L2 topology links or distinct namespace/VRF scoping to disambiguate overlapping IPs.",
                    {"peer_address": peer_ip_b, "candidate_devices": sorted({d for d, _ in owners})},
                )
            )
            visited_bgp.add((dev_a, peer_ip_b))
            continue

        dev_b, iface_b = owners[0]
        dev_b_obj = devices[dev_b]
        name_b = _device_label(devices, dev_b)

        # Locate reciprocal peer on dev_b
        rec = bgp_index.get((dev_b, local_ip_a)) if local_ip_a else None
        if rec is None:
            # Try matching any local IP of dev_a
            for (d_cand, p_cand), val in bgp_index.items():
                if d_cand == dev_b and any(owner_d == dev_a for owner_d, _ in ip_owners.get(p_cand, [])):
                    rec = val
                    local_ip_a = p_cand
                    break
        if rec is None:
            incomplete_pairs += 1
            findings.append(
                _make_finding(
                    "RT_PEER_EVIDENCE_MISSING",
                    "info",
                    "high",
                    [dev_a, dev_b],
                    f"Device {name_b} ({peer_ip_b}) has no matching BGP peer entry pointing back to {name_a} ({local_ip_a or 'unknown'}).",
                    f"Verify BGP collection on {name_b} or check for one-sided / stale BGP neighbor configuration on {name_a}.",
                    {"side_a": name_a, "side_b": name_b, "peer_address": peer_ip_b},
                )
            )
            visited_bgp.add((dev_a, peer_ip_b))
            continue

        inst_b, peer_b = rec
        vrf_b = inst_b.get("vrf")
        visited_bgp.add((dev_a, peer_ip_b))
        visited_bgp.add((dev_b, local_ip_a))

        # Check peer_b session health too since we mark it visited
        bfd_sess_b = _find_bfd_session(dev_b_obj, local_ip_a, vrf_b, client="bgp")
        if peer_b.get("admin_state", "enabled") == "enabled":
            st_b = (peer_b.get("session_state") or "").lower()
            if st_b and st_b not in HEALTHY_BGP_STATES and st_b != "unknown":
                findings.append(
                    _make_finding(
                        "RT_PEER_SESSION_DEGRADED",
                        "high",
                        "high",
                        [dev_b],
                        f"BGP peer {local_ip_a} on {name_b} (VRF {vrf_b}) is admin-enabled but session state is '{peer_b.get('session_state')}'.",
                        "Investigate BGP connectivity, ASN, authentication, and timer compatibility on both peers.",
                        {"device": name_b, "vrf": vrf_b, "peer_address": local_ip_a, "session_state": peer_b.get("session_state")},
                    )
                )
            if bfd_sess_b and bfd_sess_b.get("session_state") == "down":
                findings.append(
                    _make_finding(
                        "RT_PEER_SESSION_DEGRADED",
                        "high",
                        "high",
                        [dev_b],
                        f"BFD session to {local_ip_a} on {name_b} (VRF {vrf_b}) is configured but state is 'down'.",
                        "Verify BFD is enabled on the remote peer and UDP ports 3784/4784 are permitted.",
                        {"device": name_b, "vrf": vrf_b, "peer_address": local_ip_a, "bfd_state": "down"},
                    )
                )

        det_a = _compute_bgp_detect(inst_a, peer_a, bfd_sess_a)
        det_b = _compute_bgp_detect(inst_b, peer_b, bfd_sess_b)
        gr_a = _effective_gr(inst_a, peer_a)
        gr_b = _effective_gr(inst_b, peer_b)
        multihop = max(
            (peer_a.get("policy_refs") or {}).get("ebgp_multihop_ttl") or 1,
            (peer_b.get("policy_refs") or {}).get("ebgp_multihop_ttl") or 1,
        )
        l2_transport = _classify_l2_transport(devices, links, dev_a, iface_a, dev_b, iface_b, multihop_ttl=multihop)
        pair_desc = f"{local_ip_a or '?'} <-> {peer_ip_b}"
        p_type_b = peer_b.get("peer_type") or (
            "ibgp" if (inst_b.get("local_asn") and peer_b.get("remote_asn") == inst_b.get("local_asn")) else "ebgp" if peer_b.get("remote_asn") else "unknown"
        )

        pair_record = {
            "protocol": "bgp",
            "peer_type": p_type_a if p_type_a == p_type_b else "mixed",
            "l2_transport": l2_transport,
            "side_a": {
                "device_id": dev_a,
                "device": name_a,
                "vrf": vrf_a,
                "interface": iface_a.get("name") if iface_a else peer_a.get("interface"),
                "ip": local_ip_a,
                "asn": inst_a.get("local_asn"),
                "peer_type": p_type_a,
                "next_hop_self": (peer_a.get("policy_refs") or {}).get("next_hop_self"),
                "route_reflector_client": peer_a.get("route_reflector_client"),
                "graceful_restart": gr_a,
                **det_a,
            },
            "side_b": {
                "device_id": dev_b,
                "device": name_b,
                "vrf": vrf_b,
                "interface": iface_b.get("name") if iface_b else peer_b.get("interface"),
                "ip": peer_ip_b,
                "asn": inst_b.get("local_asn"),
                "peer_type": p_type_b,
                "next_hop_self": (peer_b.get("policy_refs") or {}).get("next_hop_self"),
                "route_reflector_client": peer_b.get("route_reflector_client"),
                "graceful_restart": gr_b,
                **det_b,
            },
        }
        peer_pairs.append(pair_record)
        bgp_pairs.append(pair_record)

        # Category A: Effective detection asymmetry, BGP hold skew, BFD checks
        _compare_detect_windows(findings, devices, dev_a, dev_b, p_type_a.upper(), pair_desc, det_a, det_b, policy)

        ha, hb = det_a["configured_hold_sec"], det_b["configured_hold_sec"]
        ka, kb = det_a["configured_keepalive_sec"], det_b["configured_keepalive_sec"]
        hold_issues = []
        hold_sev = None
        if ha and hb:
            ratio = max(ha, hb) / min(ha, hb)
            if ratio >= policy["bgp_hold_ratio_high"]:
                hold_sev = "high"
                hold_issues.append(f"configured hold timers diverge by {ratio:.1f}x ({ha}s vs {hb}s)")
            elif ratio >= policy["bgp_hold_ratio_medium"]:
                hold_sev = "medium"
                hold_issues.append(f"configured hold timers diverge by {ratio:.1f}x ({ha}s vs {hb}s)")
        if (ha and det_b.get("min_hold_sec") and ha < det_b["min_hold_sec"]) or (hb and det_a.get("min_hold_sec") and hb < det_a["min_hold_sec"]):
            hold_sev = "high"
            hold_issues.append("configured hold violates remote peer min_hold_sec")
        for dn, h_val, k_val in ((name_a, ha, ka), (name_b, hb, kb)):
            if h_val and k_val and abs(h_val - 3 * k_val) > max(3, int(0.1 * h_val)):
                hold_sev = hold_sev or "medium"
                hold_issues.append(f"{dn} keepalive/hold ({k_val}s/{h_val}s) departs from 1:3 ratio")
        if hold_sev:
            findings.append(
                _make_finding(
                    "RT_BGP_HOLD_TIMER_SKEW",
                    hold_sev,
                    "high",
                    [dev_a, dev_b],
                    f"BGP timer skew on {pair_desc} ({name_a} <-> {name_b}): {'; '.join(hold_issues)}.",
                    "Standardize BGP keepalive/hold timers on both peers (using a 1:3 ratio, e.g., 10s/30s or 5s/15s).",
                    {"side_a_keepalive": ka, "side_a_hold": ha, "side_b_keepalive": kb, "side_b_hold": hb},
                )
            )

        _audit_bfd_pair(findings, devices, dev_a, dev_b, pair_desc, det_a, det_b, l2_transport, policy)
        _audit_gr_pair(findings, devices, dev_a, dev_b, pair_desc, gr_a, gr_b, bfd_sess_a, bfd_sess_b, policy)
        _audit_mtu(findings, devices, dev_a, iface_a, dev_b, iface_b, pair_desc)

        # Category F: ASN & Auth mismatch
        asn_a, r_asn_a = inst_a.get("local_asn"), peer_a.get("remote_asn")
        asn_b, r_asn_b = inst_b.get("local_asn"), peer_b.get("remote_asn")
        if (r_asn_a is not None and asn_b is not None and r_asn_a != asn_b) or (r_asn_b is not None and asn_a is not None and r_asn_b != asn_a):
            findings.append(
                _make_finding(
                    "RT_BGP_ASN_OR_AUTH_MISMATCH",
                    "critical",
                    "high",
                    [dev_a, dev_b],
                    f"BGP ASN mismatch on {pair_desc}: {name_a} (local {asn_a}, expects remote {r_asn_a}) vs {name_b} (local {asn_b}, expects remote {r_asn_b}).",
                    "Correct the configured remote-as / local-as on the mismatched peer.",
                    {"side_a_local_asn": asn_a, "side_a_remote_asn": r_asn_a, "side_b_local_asn": asn_b, "side_b_remote_asn": r_asn_b},
                )
            )
        auth_a = (peer_a.get("auth") or {}).get("enabled")
        auth_b = (peer_b.get("auth") or {}).get("enabled")
        if auth_a is not None and auth_b is not None and auth_a != auth_b:
            findings.append(
                _make_finding(
                    "RT_BGP_ASN_OR_AUTH_MISMATCH",
                    "critical",
                    "high",
                    [dev_a, dev_b],
                    f"BGP authentication mismatch on {pair_desc}: {name_a} auth_enabled={auth_a} vs {name_b} auth_enabled={auth_b}.",
                    "Enable matching BGP MD5/TCP-AO authentication on both peers.",
                    {"side_a_auth": peer_a.get("auth"), "side_b_auth": peer_b.get("auth")},
                )
            )

        # Category B: iBGP edge-specific rules (next-hop-self, split-horizon/RR, cross-vendor AD trap)
        if p_type_a == "ibgp" or p_type_b == "ibgp":
            for cur_dev, cur_name, cur_peer, other_dev in (
                (dev_a, name_a, peer_a, dev_b),
                (dev_b, name_b, peer_b, dev_a),
            ):
                nhs = (cur_peer.get("policy_refs") or {}).get("next_hop_self")
                if nhs is False and (_is_border_leaf(devices[cur_dev]) or _is_stateful_firewall(devices[cur_dev])):
                    findings.append(
                        _make_finding(
                            "RT_IBGP_NEXT_HOP_SELF_MISSING",
                            "high",
                            "high",
                            [cur_dev, other_dev],
                            f"iBGP peer on {cur_name} toward {_device_label(devices, other_dev)} ({pair_desc}) has next-hop-self disabled.",
                            "Enable next-hop-self on edge/border-leaf iBGP peers (e.g., ACI bgpPeerP ctrl=nh-self and Palo Alto export rule) so external prefixes resolve cleanly without IGP leakage.",
                            {"device": cur_name, "next_hop_self": False},
                        )
                    )
            if _is_border_leaf(dev_a_obj) or _is_border_leaf(dev_b_obj):
                leaf_dev, leaf_peer, fw_dev = (dev_a, peer_a, dev_b) if _is_border_leaf(dev_a_obj) else (dev_b, peer_b, dev_a)
                if leaf_peer.get("route_reflector_client") is False and (leaf_peer.get("details") or {}).get("spine_rr_verified") is not True:
                    findings.append(
                        _make_finding(
                            "RT_IBGP_SPLIT_HORIZON_OR_RR_RISK",
                            "high",
                            "medium",
                            [leaf_dev, fw_dev],
                            f"iBGP peering on border leaf {_device_label(devices, leaf_dev)} toward {_device_label(devices, fw_dev)} has route_reflector_client=false without verified Spine RR alignment.",
                            "Verify ACI iBGP L3Out Route Reflector / fabric MP-BGP propagation so iBGP routes are not dropped by iBGP split-horizon.",
                            {"border_leaf": _device_label(devices, leaf_dev), "route_reflector_client": False},
                        )
                    )

        # Cross-vendor AD trap check
        ad_a = inst_a.get("admin_distances") or {}
        ad_b = inst_b.get("admin_distances") or {}
        if ad_a and ad_b:
            diffs = {k: (ad_a[k], ad_b[k]) for k in set(ad_a) & set(ad_b) if ad_a[k] != ad_b[k]}
            if diffs and any(
                inst.get("protocol") in ("ospf", "ospfv3")
                for d_obj in (dev_a_obj, dev_b_obj)
                for inst in (d_obj.get("routing_protocols") or [])
            ):
                findings.append(
                    _make_finding(
                        "RT_CROSS_VENDOR_AD_TRAP",
                        "medium",
                        "high",
                        [dev_a, dev_b],
                        f"Cross-vendor Administrative Distance differences across multi-protocol peers {name_a} <-> {name_b}: {diffs}.",
                        "Keep a single dynamic routing protocol per VRF/prefix or normalize Administrative Distances across vendors.",
                        {"admin_distance_diffs": diffs},
                    )
                )

    # 2. Evaluate OSPF interface pairs across shared subnets
    ospf_if_by_subnet = defaultdict(list)
    for dev_id, device in sorted(devices.items()):
        for inst in device.get("routing_protocols") or []:
            if inst.get("protocol") not in ("ospf", "ospfv3"):
                continue
            vrf = inst.get("vrf")
            for oif in inst.get("ospf_interfaces") or []:
                iface = _find_interface(device, oif.get("interface"))
                if not iface:
                    continue
                for raw in iface.get("addresses") or []:
                    try:
                        net = str(ip_interface(raw).network)
                        host = str(ip_interface(raw).ip)
                    except ValueError:
                        continue
                    ospf_if_by_subnet[net].append((dev_id, inst, oif, iface, host, vrf))

    for subnet, members in sorted(ospf_if_by_subnet.items()):
        if len(members) < 2:
            continue
        for idx in range(len(members)):
            for jdx in range(idx + 1, len(members)):
                dev_a, inst_a, oif_a, iface_a, ip_a, vrf_a = members[idx]
                dev_b, inst_b, oif_b, iface_b, ip_b, vrf_b = members[jdx]
                if dev_a == dev_b:
                    continue
                name_a, name_b = _device_label(devices, dev_a), _device_label(devices, dev_b)
                pair_desc = f"{ip_a} <-> {ip_b} ({subnet})"
                bfd_a = _find_bfd_session(devices[dev_a], ip_b, vrf_a, client="ospf")
                bfd_b = _find_bfd_session(devices[dev_b], ip_a, vrf_b, client="ospf")
                det_a = _compute_ospf_detect(oif_a, bfd_a)
                det_b = _compute_ospf_detect(oif_b, bfd_b)
                l2_transport = _classify_l2_transport(devices, links, dev_a, iface_a, dev_b, iface_b)

                pair_record = {
                    "protocol": inst_a.get("protocol"),
                    "l2_transport": l2_transport,
                    "subnet": subnet,
                    "side_a": {
                        "device_id": dev_a,
                        "device": name_a,
                        "vrf": vrf_a,
                        "interface": iface_a.get("name"),
                        "ip": ip_a,
                        "area": oif_a.get("area"),
                        "cost": oif_a.get("cost"),
                        "hello_sec": oif_a.get("hello_sec"),
                        "dead_sec": oif_a.get("dead_sec"),
                        "network_type": oif_a.get("network_type"),
                        "passive": oif_a.get("passive"),
                        **det_a,
                    },
                    "side_b": {
                        "device_id": dev_b,
                        "device": name_b,
                        "vrf": vrf_b,
                        "interface": iface_b.get("name"),
                        "ip": ip_b,
                        "area": oif_b.get("area"),
                        "cost": oif_b.get("cost"),
                        "hello_sec": oif_b.get("hello_sec"),
                        "dead_sec": oif_b.get("dead_sec"),
                        "network_type": oif_b.get("network_type"),
                        "passive": oif_b.get("passive"),
                        **det_b,
                    },
                }
                peer_pairs.append(pair_record)
                ospf_pairs.append(pair_record)

                # OSPF exact timer mismatch
                if (
                    (oif_a.get("hello_sec") is not None and oif_b.get("hello_sec") is not None and oif_a["hello_sec"] != oif_b["hello_sec"])
                    or (oif_a.get("dead_sec") is not None and oif_b.get("dead_sec") is not None and oif_a["dead_sec"] != oif_b["dead_sec"])
                ):
                    findings.append(
                        _make_finding(
                            "RT_OSPF_TIMER_MISMATCH",
                            "critical",
                            "high",
                            [dev_a, dev_b],
                            f"OSPF hello/dead interval mismatch on {pair_desc}: {name_a} ({oif_a.get('hello_sec')}s/{oif_a.get('dead_sec')}s) vs {name_b} ({oif_b.get('hello_sec')}s/{oif_b.get('dead_sec')}s).",
                            "Configure identical OSPF hello and dead intervals on both ends of the link.",
                            {"side_a": {"hello_sec": oif_a.get("hello_sec"), "dead_sec": oif_a.get("dead_sec")}, "side_b": {"hello_sec": oif_b.get("hello_sec"), "dead_sec": oif_b.get("dead_sec")}},
                        )
                    )

                # OSPF area / network_type / passive mismatch
                mismatches = []
                if oif_a.get("area") and oif_b.get("area") and oif_a["area"] != oif_b["area"]:
                    mismatches.append(f"area ({oif_a['area']} vs {oif_b['area']})")
                if oif_a.get("network_type") and oif_b.get("network_type") and oif_a["network_type"] != oif_b["network_type"]:
                    mismatches.append(f"network_type ({oif_a['network_type']} vs {oif_b['network_type']})")
                if oif_a.get("passive") is not None and oif_b.get("passive") is not None and oif_a["passive"] != oif_b["passive"]:
                    mismatches.append(f"passive ({oif_a['passive']} vs {oif_b['passive']})")
                if mismatches:
                    findings.append(
                        _make_finding(
                            "RT_OSPF_PARAM_MISMATCH",
                            "critical",
                            "high",
                            [dev_a, dev_b],
                            f"OSPF parameter mismatch on {pair_desc}: {', '.join(mismatches)}.",
                            "Align OSPF area, network type, and passive-interface settings across both neighbors.",
                            {"mismatches": mismatches},
                        )
                    )

                _compare_detect_windows(findings, devices, dev_a, dev_b, "OSPF", pair_desc, det_a, det_b, policy)
                _audit_bfd_pair(findings, devices, dev_a, dev_b, pair_desc, det_a, det_b, l2_transport, policy)
                _audit_gr_pair(
                    findings, devices, dev_a, dev_b, pair_desc,
                    inst_a.get("graceful_restart") or {}, inst_b.get("graceful_restart") or {},
                    bfd_a, bfd_b, policy,
                )
                _audit_mtu(
                    findings, devices, dev_a, iface_a, dev_b, iface_b, pair_desc,
                    mtu_ignore=bool(oif_a.get("mtu_ignore") or oif_b.get("mtu_ignore")),
                )

    # 3. Per-device RIB / protocol conflict / static shadowing checks
    _audit_device_routes_and_protocols(findings, devices, ip_owners, policy)

    # 4. Cross-protocol same-link conflicts (e.g., iBGP + OSPF between ACI Border Leaf and Palo Alto)
    _audit_same_link_protocol_conflicts(findings, devices, bgp_pairs, ospf_pairs)

    # 5. Redundant Border Leaf drift & edge path asymmetry
    _audit_border_leaf_drift(findings, devices, bgp_pairs)
    _audit_edge_asymmetry(findings, devices, ospf_pairs)

    # Sort findings deterministically by severity then code
    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 99), f["code"], tuple(f["devices"]), f["message"]))

    counts = {s: 0 for s in ("critical", "high", "medium", "low", "warning", "info")}
    for item in findings:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1

    return {
        "profile": profile,
        "thresholds": policy,
        "summary": {
            "devices_evaluated": len(devices),
            "peer_pairs_evaluated": len(peer_pairs),
            "peer_pairs_incomplete": incomplete_pairs,
            "total_findings": len(findings),
            "findings_by_severity": counts,
        },
        "peer_pairs": peer_pairs,
        "findings": findings,
    }
