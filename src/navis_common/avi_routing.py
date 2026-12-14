"""Translate VMware Avi Load Balancer (NSX ALB) VRFContext BGP & BFD config/runtime into Navis models.

Extracts vrfcontext.bgp_profile (eBGP/iBGP peers, timers, BFD, multihop, VIP/SNAT RHI metadata),
vrfcontext.bfd_profile (mintx, minrx, multi), and optional operational runtime state.
Never emits secret key material; md5_secret reduces to {enabled, mode}.
"""
from ipaddress import ip_address

from .avi_adapter import list_objects, reference


AVI_DEFAULT_ADS = {"static": 1, "ebgp": 20, "ibgp": 200}


def _int_or_none(value, default=None):
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _extract_ip(obj):
    if isinstance(obj, str) and obj.strip():
        return str(ip_address(obj.strip()))
    if isinstance(obj, dict) and obj.get("addr"):
        return str(ip_address(obj["addr"]))
    return None


def translate_avi_control_plane(metadata, collection, *, vrf_uuid, runtime_data=None):
    """Extract normalized routing_protocol (BGP/iBGP) and bfd entries for one Avi VRFContext."""
    required = ("controller_id", "controller_url", "tenant_uuid", "collected_at", "api_version")
    if not isinstance(metadata, dict) or any(not isinstance(metadata.get(k), str) or not metadata[k].strip() for k in required):
        raise ValueError("Controller identity/URL, tenant UUID, API version and collection time required")
    origin = metadata["controller_url"]
    vrfs = list_objects(collection.get("vrfcontext"), "vrfcontext", origin)
    if vrf_uuid not in vrfs:
        raise ValueError("selected VRF UUID not collected")
    vrf = vrfs[vrf_uuid]
    if reference(vrf.get("tenant_ref"), "tenant", origin) != metadata["tenant_uuid"]:
        raise ValueError("VRF tenant association not established")

    bgp_prof = vrf.get("bgp_profile")
    if not isinstance(bgp_prof, dict) or not bgp_prof:
        return [], []

    local_asn = _int_or_none(bgp_prof.get("local_as"))
    is_ibgp = bool(bgp_prof.get("ibgp"))
    ka_def = _int_or_none(bgp_prof.get("keepalive_interval"), 60)
    hold_def = _int_or_none(bgp_prof.get("hold_time"), 180)
    global_shutdown = bool(bgp_prof.get("shutdown"))

    # Avi VRFContext BFD profile defaults: mintx=1000ms, minrx=1000ms, multi=3 (3000ms detect)
    bfd_prof = vrf.get("bfd_profile") or {}
    bfd_tx = _int_or_none(bfd_prof.get("mintx"), 1000)
    bfd_rx = _int_or_none(bfd_prof.get("minrx"), 1000)
    bfd_mult = _int_or_none(bfd_prof.get("multi"), 3)
    bfd_detect = (bfd_rx * bfd_mult) if (bfd_rx and bfd_mult) else None

    # Index optional operational runtime BGP/BFD status by peer IP
    op_by_ip = {}
    if isinstance(runtime_data, dict):
        for row in (runtime_data.get("bgp_peers") or runtime_data.get("se_bgp_peers") or []):
            if not isinstance(row, dict):
                continue
            p_ip = _extract_ip(row.get("peer_ip") or row.get("peer_address"))
            if p_ip:
                op_by_ip[p_ip] = row

    peers_out = []
    bfd_sessions = []
    for peer in bgp_prof.get("peers") or []:
        if not isinstance(peer, dict):
            continue
        p_ip = _extract_ip(peer.get("peer_ip") or peer.get("peer_ip6"))
        if not p_ip:
            continue
        remote_asn = _int_or_none(peer.get("remote_as"))
        if remote_asn is None and is_ibgp:
            remote_asn = local_asn
        if is_ibgp or (local_asn is not None and remote_asn == local_asn):
            p_type = "ibgp"
        elif remote_asn is not None:
            p_type = "ebgp"
        else:
            p_type = "unknown"

        cfg_ka = _int_or_none(peer.get("keepalive_interval"), ka_def)
        cfg_hold = _int_or_none(peer.get("hold_time"), hold_def)
        bfd_en = bool(peer.get("bfd"))
        multihop = _int_or_none(peer.get("ebgp_multihop"), 1)
        if multihop is not None and multihop < 1:
            multihop = 1
        md5_val = peer.get("md5_secret")
        auth_en = md5_val not in (None, "")
        admin_state = "shutdown" if (global_shutdown or peer.get("shutdown")) else "enabled"

        op = op_by_ip.get(p_ip, {})
        state = (op.get("state") or op.get("bgp_state") or "unknown").lower()
        neg_ka = _int_or_none(op.get("negotiated_keepalive_sec") or op.get("keepalive"))
        neg_hold = _int_or_none(op.get("negotiated_hold_sec") or op.get("hold_time"))
        local_ip = _extract_ip(op.get("local_ip") or op.get("local_address"))

        peers_out.append({
            "peer_address": p_ip,
            "local_address": local_ip,
            "remote_asn": remote_asn,
            "peer_type": p_type,
            "admin_state": admin_state,
            "session_state": state,
            "timers": {
                "configured_keepalive_sec": cfg_ka,
                "configured_hold_sec": cfg_hold,
                "negotiated_keepalive_sec": neg_ka,
                "negotiated_hold_sec": neg_hold,
            },
            "graceful_restart": {
                "enabled": False,
                "helper_mode": False,
            },
            "bfd": {"enabled": bfd_en, "detect_ms": bfd_detect if bfd_en else None},
            "auth": {"enabled": auth_en, "mode": "md5" if auth_en else None},
            "prefix_limits": {
                "max_prefix": _int_or_none(peer.get("max_prefixes")),
                "received_prefixes": _int_or_none(op.get("received_prefixes")),
            },
            "policy_refs": {
                "ebgp_multihop_ttl": multihop,
                "next_hop_self": True,
            },
            "details": {
                "vrf_name": vrf.get("name"),
                "advertise_vip": bool(peer.get("advertise_vip", True)),
                "advertise_snat_ip": bool(peer.get("advertise_snat_ip", True)),
                "label": peer.get("label"),
            },
        })

        if bfd_en:
            b_state = (op.get("bfd_state") or ("up" if state == "established" else "unknown")).lower()
            if b_state not in ("up", "down", "init", "admin_down"):
                b_state = "unknown"
            bfd_sessions.append({
                "vrf": vrf_uuid,
                "local_address": local_ip,
                "peer_address": p_ip,
                "session_state": b_state,
                "configured_min_tx_ms": bfd_tx,
                "configured_min_rx_ms": bfd_rx,
                "configured_multiplier": bfd_mult,
                "effective_detect_ms": bfd_detect,
                "clients": ["bgp"],
                "details": {"vrf_name": vrf.get("name")},
            })

    if not peers_out and local_asn is None:
        return [], []

    routing_protocols = [{
        "vrf": vrf_uuid,
        "protocol": "bgp",
        "instance_id": str(local_asn) if local_asn is not None else vrf_uuid,
        "local_asn": local_asn,
        "admin_distances": dict(AVI_DEFAULT_ADS),
        "default_timers": {"keepalive_sec": ka_def, "hold_sec": hold_def},
        "graceful_restart": {"enabled": False, "helper_mode": False},
        "peers": peers_out,
        "ospf_interfaces": [],
        "details": {"vrf_name": vrf.get("name"), "ibgp": is_ibgp, "controller_id": metadata["controller_id"]},
    }]
    return routing_protocols, bfd_sessions
