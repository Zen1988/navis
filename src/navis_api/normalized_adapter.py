"""Built-in, deliberately narrow Navis normalized JSON v1 adapter.

This module does not accept native vendor configuration. A collector must
provide already interpreted values and retain the native input separately.
"""
from ipaddress import ip_address, ip_network
from navis_common.mac import normalize_mac


def validate_policy_details(details, _depth=0):
    if 'interface_condition' in details:
        condition = details['interface_condition']
        if not isinstance(condition, dict) or set(condition) != {'native_id', 'direction', 'ip_version'} or not isinstance(condition['native_id'], str) or not condition['native_id'].strip() or condition['direction'] not in ('in','out') or type(condition['ip_version']) is not int or condition['ip_version'] not in (4,6):
            raise ValueError('invalid interface ACL attachment condition')
    if _depth >= 32:
        raise ValueError("inline policy depth limit exceeded")
    if "workload_condition" in details:
        condition = details["workload_condition"]
        if not isinstance(condition, dict) or set(condition) != {"vif_external_id", "direction", "ip_protocol", "complete"}:
            raise ValueError("invalid workload condition")
        if not isinstance(condition["vif_external_id"], str) or not condition["vif_external_id"] or not isinstance(condition["complete"], bool):
            raise ValueError("invalid workload identity/completeness")
        if condition["direction"] not in ("IN", "OUT", "IN_OUT", "UNKNOWN") or condition["ip_protocol"] not in ("IPV4", "IPV6", "IPV4_IPV6", "UNKNOWN"):
            raise ValueError("invalid workload direction/IP family")
    if "inline_rules" in details:
        if not isinstance(details["inline_rules"], list) or details.get("inline_default", "unknown") not in ("allow", "deny", "unknown") or not isinstance(details.get("inline_complete", False), bool):
            raise ValueError("invalid inline policy")
        for rule in details["inline_rules"]:
            if not isinstance(rule, dict) or not isinstance(rule.get("rule_id"), str) or not isinstance(rule.get("enabled"), bool) or rule.get("action") not in ("allow", "deny", "unknown"):
                raise ValueError("invalid inline rule")
            validate_selectors(rule.get("selectors"), allow_empty=True)
            child_details = rule.get("details", {})
            if not isinstance(child_details, dict):
                raise ValueError("invalid inline rule details")
            validate_policy_details(child_details, _depth + 1)
    if "zone_relation" in details and details["zone_relation"] not in ("universal", "intrazone", "interzone", "unknown"):
        raise ValueError("invalid policy zone relation")
    condition = details.get("application_condition")
    if condition is None:
        return
    required = {"applications", "any_application", "application_default", "default_services", "complete"}
    if not isinstance(condition, dict) or not required <= set(condition) or set(condition) - (required | {"incomplete_applications"}):
        raise ValueError("invalid application condition")
    if any(not isinstance(condition[k], bool) for k in ("any_application", "application_default", "complete")):
        raise ValueError("invalid application condition flags")
    for key in ("applications", "incomplete_applications"):
        names = condition.get(key)
        if key == "applications" and names is None:
            continue
        if names is not None and (not isinstance(names, list) or any(not isinstance(n, str) or not n.strip() for n in names)):
            raise ValueError("invalid application names")
    if not isinstance(condition["default_services"], list):
        raise ValueError("invalid application default services")
    for service in condition["default_services"]:
        if not isinstance(service, dict) or set(service) != {"application", "protocol", "start", "end"}:
            raise ValueError("invalid application default service")
        if not isinstance(service["application"], str) or not service["application"].strip() or service["protocol"] not in ("tcp", "udp"):
            raise ValueError("invalid application default identity/protocol")
        start, end = service["start"], service["end"]
        if any(not isinstance(x, int) or isinstance(x, bool) for x in (start, end)) or not 0 <= start <= end <= 65535:
            raise ValueError("invalid application default ports")


def _expand_group_selectors(selectors, address_groups, service_groups):
    """Expand unified address/endpoint/service group references into standard selectors."""
    if not isinstance(selectors, list):
        return selectors
    expanded = []

    def resolve_address_group(name, seen):
        if name in seen:
            raise ValueError("cyclic address group reference: " + name)
        if name not in address_groups:
            raise ValueError("unknown address or endpoint group: " + name)
        members = address_groups[name]
        if not isinstance(members, list) or not members:
            raise ValueError("address or endpoint group must be a nonempty list: " + name)
        values = []
        for member in members:
            if not isinstance(member, str) or not member.strip():
                raise ValueError("invalid address group member in: " + name)
            item = member.strip()
            if item in address_groups:
                values.extend(resolve_address_group(item, seen | {name}))
            else:
                values.append(item)
        return values

    def resolve_service_group(name, seen):
        if name in seen:
            raise ValueError("cyclic service group reference: " + name)
        if name not in service_groups:
            raise ValueError("unknown service group: " + name)
        members = service_groups[name]
        if not isinstance(members, list) or not members:
            raise ValueError("service group must be a nonempty list: " + name)
        values = []
        for member in members:
            if isinstance(member, str) and member.strip() in service_groups:
                values.extend(resolve_service_group(member.strip(), seen | {name}))
            elif isinstance(member, dict):
                values.append(member)
            else:
                raise ValueError("invalid service group member in: " + name)
        return values

    for selector in selectors:
        if not isinstance(selector, dict):
            expanded.append(selector)
            continue
        kind, role, value = selector.get("kind"), selector.get("role"), selector.get("value")
        negated = selector.get("negated", False)
        if kind in ("address_group", "endpoint_group", "group") and role in ("source", "destination"):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("group selector requires a group name")
            for addr in resolve_address_group(value.strip(), frozenset()):
                if addr.lower() == "any":
                    expanded.append({"role": role, "kind": "any", "value": None, "negated": False})
                else:
                    expanded.append({"role": role, "kind": "address", "value": addr, "negated": negated})
        elif kind == "service_group" and role == "service":
            if not isinstance(value, str) or not value.strip():
                raise ValueError("service_group selector requires a group name")
            for svc in resolve_service_group(value.strip(), frozenset()):
                expanded.append({"role": "service", "kind": "service", "value": svc, "negated": negated})
        else:
            expanded.append(selector)
    return expanded


def validate_selectors(selectors, *, allow_empty=False):
    from navis_common.address import parse_address_selector
    if not isinstance(selectors, list) or (not selectors and not allow_empty):
        raise ValueError("selectors must be a nonempty list; use explicit any selectors")
    roles = {"source", "destination", "service", "source_zone", "destination_zone", "interface"}
    for selector in selectors:
        if not isinstance(selector, dict) or set(selector) != {"role", "kind", "value", "negated"}:
            raise ValueError("selector requires role, kind, value and negated")
        role, kind, value = selector["role"], selector["kind"], selector["value"]
        if role not in roles or not isinstance(selector["negated"], bool):
            raise ValueError("invalid selector role or negation")
        if kind == "any":
            if value is not None or selector["negated"]:
                raise ValueError("any requires null value and cannot be negated")
        elif kind == "address" and role in ("source", "destination"):
            if not isinstance(value, str):
                raise ValueError("address must be a host, CIDR, or IP range")
            parse_address_selector(value)
        elif kind == "service" and role == "service":
            required = {"protocol", "destination_port_start", "destination_port_end"}
            optional = {"source_port_start", "source_port_end", "tcp_flags_all", "tcp_flags_any"}
            if not isinstance(value, dict) or not required <= set(value) or set(value) - (required | optional):
                raise ValueError("invalid service selector")
            start, end = value["destination_port_start"], value["destination_port_end"]
            if not isinstance(value["protocol"], str) or not value["protocol"].strip() or any(not isinstance(x, int) or isinstance(x, bool) for x in (start, end)) or not 0 <= start <= end <= 65535:
                raise ValueError("invalid protocol or port range")
            if ("source_port_start" in value) != ("source_port_end" in value):
                raise ValueError("source port range requires both bounds")
            if "source_port_start" in value:
                start, end = value["source_port_start"], value["source_port_end"]
                if any(not isinstance(x, int) or isinstance(x, bool) for x in (start, end)) or not 0 <= start <= end <= 65535:
                    raise ValueError("invalid source port range")
            for key in ("tcp_flags_all", "tcp_flags_any"):
                if key in value and (value["protocol"].lower() != "tcp" or not isinstance(value[key], list)
                                     or any(flag not in ("syn", "ack", "rst", "fin", "psh", "urg", "ece", "cwr") for flag in value[key])):
                    raise ValueError("invalid TCP flags")
        elif kind == "zone" and role in ("source_zone", "destination_zone") or kind == "interface" and role == "interface":
            if not isinstance(value, str) or not value.strip():
                raise ValueError("zone or interface must be named")
        else:
            raise ValueError("unsupported selector")
    return selectors


ROUTE_PROTOCOLS = frozenset({
    "connected", "static", "bgp", "ebgp", "ibgp",
    "ospf", "ospf_inter", "ospf_ext1", "ospf_ext2",
    "isis", "eigrp", "rip", "kernel", "unknown",
})
ROUTING_INSTANCE_PROTOCOLS = frozenset({"bgp", "ospf", "ospfv3", "isis", "eigrp"})
PEER_TYPES = frozenset({"ebgp", "ibgp", "ospf", "ospfv3", "isis", "eigrp", "unknown"})
ADMIN_STATES = frozenset({"enabled", "shutdown", "unknown"})
BFD_STATES = frozenset({"up", "down", "init", "admin_down", "unknown"})
AUTH_SECRET_KEYS = frozenset({"password", "secret", "key", "key_string", "key-string", "psk", "pre_shared_key", "authentication_key", "md5_key"})


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_auth(auth):
    if auth is None:
        return None
    if not isinstance(auth, dict):
        raise ValueError("auth must be an object")
    if any(str(k).lower() in AUTH_SECRET_KEYS for k in auth):
        raise ValueError("auth must not contain secret key material")
    allowed = {"enabled", "mode"}
    if set(auth) - allowed:
        raise ValueError("auth supports only enabled and mode")
    if "enabled" in auth and auth["enabled"] is not None and not isinstance(auth["enabled"], bool):
        raise ValueError("auth.enabled must be boolean")
    if "mode" in auth and auth["mode"] is not None and (not isinstance(auth["mode"], str) or not auth["mode"].strip()):
        raise ValueError("auth.mode must be a nonblank string")
    return dict(auth)


def _validate_route_tracking(tracking):
    if tracking is None:
        return None
    if not isinstance(tracking, dict):
        raise ValueError("route tracking must be an object")
    allowed = {"enabled", "kind", "state", "target", "detect_ms"}
    if set(tracking) - allowed or not isinstance(tracking.get("enabled"), bool):
        raise ValueError("route tracking requires boolean enabled and supported fields only")
    if tracking.get("kind") is not None and tracking["kind"] not in ("bfd", "ip_sla", "path_monitor", "interface", "unknown"):
        raise ValueError("invalid route tracking kind")
    if tracking.get("state") is not None and tracking["state"] not in ("up", "down", "unknown"):
        raise ValueError("invalid route tracking state")
    if tracking.get("target") is not None and (not isinstance(tracking["target"], str) or not tracking["target"].strip()):
        raise ValueError("invalid route tracking target")
    if tracking.get("detect_ms") is not None and (not _is_int(tracking["detect_ms"]) or tracking["detect_ms"] <= 0):
        raise ValueError("invalid route tracking detect_ms")
    return dict(tracking)


def _validate_routing_protocol_entry(item):
    required = {"vrf", "protocol"}
    allowed = required | {
        "instance_id", "local_asn", "router_id", "ecmp_max_paths",
        "admin_distances", "default_timers", "graceful_restart",
        "redistribution", "peers", "ospf_interfaces", "details",
    }
    if not required <= set(item) or set(item) - allowed:
        raise ValueError("routing_protocol entry requires vrf and protocol and supported fields only")
    if not isinstance(item["vrf"], str) or not item["vrf"].strip():
        raise ValueError("invalid routing_protocol vrf")
    if item["protocol"] not in ROUTING_INSTANCE_PROTOCOLS:
        raise ValueError("unsupported routing_protocol protocol")
    out = dict(item)
    if out.get("instance_id") is not None and (not isinstance(out["instance_id"], str) or not out["instance_id"].strip()):
        raise ValueError("invalid routing_protocol instance_id")
    if out.get("local_asn") is not None:
        if not _is_int(out["local_asn"]) or not 0 <= out["local_asn"] <= 4294967295:
            raise ValueError("invalid routing_protocol local_asn")
    if out.get("router_id") is not None:
        out["router_id"] = str(ip_address(out["router_id"]))
    if out.get("ecmp_max_paths") is not None and (not _is_int(out["ecmp_max_paths"]) or out["ecmp_max_paths"] < 1):
        raise ValueError("invalid routing_protocol ecmp_max_paths")
    if out.get("admin_distances") is not None:
        if not isinstance(out["admin_distances"], dict) or any(
            not isinstance(k, str) or not k.strip() or not _is_int(v) or v < 0
            for k, v in out["admin_distances"].items()
        ):
            raise ValueError("invalid routing_protocol admin_distances")
    for obj_field in ("default_timers", "graceful_restart", "details"):
        if out.get(obj_field) is not None and not isinstance(out[obj_field], dict):
            raise ValueError("routing_protocol " + obj_field + " must be an object")
    if out.get("redistribution") is not None:
        if not isinstance(out["redistribution"], list):
            raise ValueError("routing_protocol redistribution must be a list")
        for red in out["redistribution"]:
            if not isinstance(red, dict) or not isinstance(red.get("source_protocol"), str) or not red["source_protocol"].strip():
                raise ValueError("redistribution entries require source_protocol")
            if "filtered" in red and red["filtered"] is not None and not isinstance(red["filtered"], bool):
                raise ValueError("redistribution filtered must be boolean")
    peers = []
    if out.get("peers") is not None:
        if not isinstance(out["peers"], list):
            raise ValueError("routing_protocol peers must be a list")
        for peer in out["peers"]:
            if not isinstance(peer, dict) or "peer_address" not in peer:
                raise ValueError("routing peer requires peer_address")
            peer_out = dict(peer)
            peer_out["peer_address"] = str(ip_address(peer["peer_address"]))
            if peer_out.get("local_address") is not None:
                peer_out["local_address"] = str(ip_address(peer_out["local_address"]))
            if peer_out.get("interface") is not None and (not isinstance(peer_out["interface"], str) or not peer_out["interface"].strip()):
                raise ValueError("invalid routing peer interface")
            if peer_out.get("remote_asn") is not None and (not _is_int(peer_out["remote_asn"]) or not 0 <= peer_out["remote_asn"] <= 4294967295):
                raise ValueError("invalid routing peer remote_asn")
            if peer_out.get("peer_type") is not None and peer_out["peer_type"] not in PEER_TYPES:
                raise ValueError("invalid routing peer_type")
            if peer_out.get("admin_state") is not None and peer_out["admin_state"] not in ADMIN_STATES:
                raise ValueError("invalid routing peer admin_state")
            if peer_out.get("route_reflector_client") is not None and not isinstance(peer_out["route_reflector_client"], bool):
                raise ValueError("invalid route_reflector_client")
            if "auth" in peer_out:
                peer_out["auth"] = _validate_auth(peer_out["auth"])
            for sub in ("timers", "graceful_restart", "bfd", "prefix_limits", "policy_refs", "details"):
                if peer_out.get(sub) is not None and not isinstance(peer_out[sub], dict):
                    raise ValueError("routing peer " + sub + " must be an object")
            peers.append(peer_out)
    out["peers"] = peers
    ospf_ifaces = []
    if out.get("ospf_interfaces") is not None:
        if not isinstance(out["ospf_interfaces"], list):
            raise ValueError("routing_protocol ospf_interfaces must be a list")
        for iface in out["ospf_interfaces"]:
            if not isinstance(iface, dict) or not isinstance(iface.get("interface"), str) or not iface["interface"].strip():
                raise ValueError("ospf_interface requires nonblank interface name")
            iface_out = dict(iface)
            for int_key in ("cost", "hello_sec", "dead_sec"):
                if iface_out.get(int_key) is not None and (not _is_int(iface_out[int_key]) or iface_out[int_key] < 0):
                    raise ValueError("invalid ospf_interface " + int_key)
            for bool_key in ("passive", "mtu_ignore", "bfd_enabled"):
                if iface_out.get(bool_key) is not None and not isinstance(iface_out[bool_key], bool):
                    raise ValueError("invalid ospf_interface " + bool_key)
            if "auth" in iface_out:
                iface_out["auth"] = _validate_auth(iface_out["auth"])
            if iface_out.get("details") is not None and not isinstance(iface_out["details"], dict):
                raise ValueError("ospf_interface details must be an object")
            ospf_ifaces.append(iface_out)
    out["ospf_interfaces"] = ospf_ifaces
    return out


def _validate_bfd_entry(item):
    required = {"vrf", "peer_address"}
    allowed = required | {
        "interface", "local_address", "session_state",
        "configured_min_tx_ms", "configured_min_rx_ms", "configured_multiplier",
        "negotiated_tx_ms", "negotiated_rx_ms", "negotiated_multiplier",
        "effective_detect_ms", "echo_mode", "c_bit_independent", "clients", "details",
    }
    if not required <= set(item) or set(item) - allowed:
        raise ValueError("bfd entry requires vrf and peer_address and supported fields only")
    if not isinstance(item["vrf"], str) or not item["vrf"].strip():
        raise ValueError("invalid bfd vrf")
    out = dict(item)
    out["peer_address"] = str(ip_address(item["peer_address"]))
    if out.get("local_address") is not None:
        out["local_address"] = str(ip_address(out["local_address"]))
    if out.get("interface") is not None and (not isinstance(out["interface"], str) or not out["interface"].strip()):
        raise ValueError("invalid bfd interface")
    if out.get("session_state") is not None and out["session_state"] not in BFD_STATES:
        raise ValueError("invalid bfd session_state")
    for int_field in (
        "configured_min_tx_ms", "configured_min_rx_ms", "configured_multiplier",
        "negotiated_tx_ms", "negotiated_rx_ms", "negotiated_multiplier", "effective_detect_ms",
    ):
        if out.get(int_field) is not None and (not _is_int(out[int_field]) or out[int_field] <= 0):
            raise ValueError("invalid bfd " + int_field)
    for bool_field in ("echo_mode", "c_bit_independent"):
        if out.get(bool_field) is not None and not isinstance(out[bool_field], bool):
            raise ValueError("invalid bfd " + bool_field)
    if out.get("clients") is not None:
        if not isinstance(out["clients"], list) or any(not isinstance(c, str) or not c.strip() for c in out["clients"]):
            raise ValueError("invalid bfd clients")
    if out.get("details") is not None and not isinstance(out["details"], dict):
        raise ValueError("bfd details must be an object")
    return out


def normalize(data_type, payload):
    if data_type not in ("mac", "route", "policy", "interface", "neighbor", "nat", "security_zone", "routing_protocol", "bfd"):
        raise ValueError("unsupported data type")
    allowed_payload_keys = {"entries"}
    if data_type in ("policy", "nat"):
        allowed_payload_keys |= {"groups", "address_groups", "endpoint_groups", "service_groups"}
    if data_type == "policy":
        allowed_payload_keys |= {"policy_applicability"}
    if data_type == "route":
        allowed_payload_keys |= {"table_kind"}
    if "entries" not in payload or set(payload) - allowed_payload_keys or not isinstance(payload["entries"], list):
        raise ValueError("payload must contain an entries array and supported metadata only")
    address_groups = {}
    for key in ("groups", "address_groups", "endpoint_groups"):
        if key in payload:
            if not isinstance(payload[key], dict):
                raise ValueError(key + " must be an object mapping group names to address lists")
            address_groups.update(payload[key])
    service_groups = {}
    if "service_groups" in payload:
        if not isinstance(payload["service_groups"], dict):
            raise ValueError("service_groups must be an object mapping group names to service lists")
        service_groups.update(payload["service_groups"])
    output = []
    for item in payload["entries"]:
        if not isinstance(item, dict):
            raise ValueError("entries must be objects")
        if data_type == "security_zone":
            if set(item) != {"enforcement_point", "zone", "interfaces"} or not all(isinstance(item[x], str) and item[x].strip() for x in ("enforcement_point", "zone")) or not isinstance(item["interfaces"], list) or any(not isinstance(x, str) or not x.strip() for x in item["interfaces"]):
                raise ValueError("security zone requires enforcement_point, zone and interface IDs")
            output.append(item.copy())
        elif data_type == "interface":
            required = {"name", "kind", "addresses"}
            allowed = required | {"native_id", "parent", "vrf", "operational_state", "vlans", "config"}
            if not required <= set(item) or set(item) - allowed or not isinstance(item["name"], str) or not item["name"].strip() or not isinstance(item["kind"], str) or not item["kind"].strip() or not isinstance(item["addresses"], list):
                raise ValueError("interface requires name, kind and addresses")
            for field in ("native_id", "parent", "vrf", "operational_state"):
                if field in item and item[field] is not None and (not isinstance(item[field], str) or not item[field].strip()):
                    raise ValueError("invalid interface " + field)
            if "config" in item and not isinstance(item["config"], dict):
                raise ValueError("interface config must be an object")
            if "vlans" in item and (not isinstance(item["vlans"], list) or any(not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 4094 for v in item["vlans"])):
                raise ValueError("invalid interface VLANs")
            from ipaddress import ip_interface
            output.append({**item, "addresses": [str(ip_interface(a)) for a in item["addresses"]]})
        elif data_type == "neighbor":
            if set(item) != {"interface", "vrf", "ip", "mac", "state"} or not all(isinstance(item[x], str) and item[x].strip() for x in ("interface", "vrf", "state")):
                raise ValueError("neighbor requires interface, vrf, ip, mac and state")
            output.append({**item, "ip": str(ip_address(item["ip"])), "mac": normalize_mac(item["mac"])})
        elif data_type == "nat":
            required = {"enforcement_point", "rule_set", "processing_stage", "rule_id", "position", "enabled", "translation_kind", "translation", "selectors"}
            if not required <= set(item) or set(item) - (required | {"details"}) or any(not isinstance(item[x], str) or not item[x].strip() for x in ("enforcement_point", "rule_set", "processing_stage", "rule_id", "translation_kind")) or not isinstance(item["translation"], dict) or not isinstance(item["position"], int) or isinstance(item["position"], bool) or item["position"] < 0 or not isinstance(item["enabled"], bool):
                raise ValueError("invalid NAT entry")
            if "details" in item and not isinstance(item["details"], dict):
                raise ValueError("NAT details must be an object")
            selectors = validate_selectors(_expand_group_selectors(item["selectors"], address_groups, service_groups), allow_empty=True)
            output.append({**item, "selectors": selectors})
        elif data_type == "mac":
            if set(item) != {"interface", "mac", "vlan"}:
                raise ValueError("MAC entry requires interface, mac and vlan")
            if not isinstance(item["interface"], str) or not item["interface"].strip():
                raise ValueError("invalid interface")
            if not isinstance(item["vlan"], int) or isinstance(item["vlan"], bool) or not 1 <= item["vlan"] <= 4094:
                raise ValueError("invalid VLAN")
            output.append({**item, "mac": normalize_mac(item["mac"])})
        elif data_type == "route":
            required = {"vrf", "destination", "next_hop", "interface"}
            optional = {"route_type", "details", "protocol", "preference", "metric", "installed", "tag", "tracking", "protocol_attributes"}
            if not required <= set(item) or set(item) - (required | optional):
                raise ValueError("route requires vrf, destination, next_hop and interface")
            if not isinstance(item["vrf"], str) or not item["vrf"].strip() or item["interface"] is not None and (not isinstance(item["interface"], str) or not item["interface"].strip()):
                raise ValueError("invalid route context or interface")
            kind = item.get("route_type", "forward")
            if kind not in ("forward", "connected", "discard") or "details" in item and not isinstance(item["details"], dict):
                raise ValueError("invalid route type or details")
            if kind == "forward" and item["interface"] is None and item["next_hop"] is None:
                raise ValueError("forward route requires interface or next hop")
            if kind == "connected" and item["interface"] is None or kind == "discard" and (item["next_hop"] is not None or item["interface"] is not None):
                raise ValueError("invalid connected/discard route egress")
            if item.get("protocol") is not None and item["protocol"] not in ROUTE_PROTOCOLS:
                raise ValueError("invalid route protocol")
            for int_field in ("preference", "metric", "tag"):
                if item.get(int_field) is not None and (not _is_int(item[int_field]) or item[int_field] < 0):
                    raise ValueError("invalid route " + int_field)
            if item.get("installed") is not None and not isinstance(item["installed"], bool):
                raise ValueError("invalid route installed flag")
            if item.get("protocol_attributes") is not None and not isinstance(item["protocol_attributes"], dict):
                raise ValueError("route protocol_attributes must be an object")
            tracking = _validate_route_tracking(item.get("tracking")) if "tracking" in item else None
            prefix = ip_network(item["destination"], strict=True)
            hop = ip_address(item["next_hop"]) if item["next_hop"] is not None else None
            if hop is not None and prefix.version != hop.version:
                raise ValueError("route and next hop must use the same IP version")
            normalized_route = {**item, "destination": str(prefix), "next_hop": str(hop) if hop is not None else None}
            if "tracking" in item:
                normalized_route["tracking"] = tracking
            output.append(normalized_route)
        elif data_type == "policy":
            required = {"enforcement_point", "rule_set", "default_action", "rule_id", "position", "action", "enabled", "selectors"}
            if not required <= set(item) or set(item) - (required | {"details"}) or any(not isinstance(item[x], str) or not item[x].strip() for x in ("enforcement_point", "rule_set", "rule_id")):
                raise ValueError("invalid policy entry")
            if "details" in item and not isinstance(item["details"], dict):
                raise ValueError("policy details must be an object")
            validate_policy_details(item.get("details", {}))
            if item["default_action"] not in ("allow", "deny", "unknown") or item["action"] not in ("allow", "deny", "unknown"):
                raise ValueError("invalid policy action")
            if not isinstance(item["position"], int) or isinstance(item["position"], bool) or item["position"] < 0 or not isinstance(item["enabled"], bool):
                raise ValueError("invalid policy position or enabled flag")
            selectors = validate_selectors(_expand_group_selectors(item["selectors"], address_groups, service_groups), allow_empty=True)
            output.append({**item, "selectors": selectors})
        elif data_type == "routing_protocol":
            output.append(_validate_routing_protocol_entry(item))
        elif data_type == "bfd":
            output.append(_validate_bfd_entry(item))
        else:
            raise ValueError("unsupported data type")
    return output

