"""Built-in vendor normalizer registry for Navis ingestion worker.

Translates vendor-native ACLs, contracts, endpoint groups (EPGs), security
groups, DFW policies, and firewall rulebases (Cisco ACI, VMware NSX,
Palo Alto PAN-OS, Check Point, FortiGate, Cisco IOS/IOS-XE) into Navis's
unified normalized group/rule/interface/route/zone/NAT model.
"""
from copy import deepcopy
from datetime import datetime, timezone
from ipaddress import ip_interface, ip_network


SUPPORTED_VENDORS = {
    "aci": "aci",
    "cisco-aci": "aci",
    "nsx": "nsx",
    "vmware-nsx": "nsx",
    "paloalto": "paloalto",
    "palo-alto": "paloalto",
    "panos": "paloalto",
    "checkpoint": "checkpoint",
    "check-point": "checkpoint",
    "fortigate": "fortigate",
    "fortios": "fortigate",
    "ios": "ios",
    "cisco-ios": "ios",
    "ios-xe": "ios",
}


def canonical_vendor(adapter_name: str) -> str | None:
    if not isinstance(adapter_name, str):
        return None
    return SUPPORTED_VENDORS.get(adapter_name.strip().lower())


def _iso(collected_at) -> str:
    if isinstance(collected_at, datetime):
        return collected_at.astimezone(timezone.utc).isoformat()
    return str(collected_at)


def _promote_rule(rule: dict, *, complete_key: str = "translated_conditions_complete") -> dict:
    """Enable evaluation on vendor rules whose selectors translated cleanly."""
    out = deepcopy(rule)
    details = dict(out.get("details") or {})
    if "inline_rules" in details and isinstance(details["inline_rules"], list):
        promoted_children = [_promote_rule(child, complete_key=complete_key) for child in details["inline_rules"]]
        details["inline_rules"] = promoted_children
        if details.get("inline_default") in ("allow", "deny") and all(
            (c.get("details") or {}).get("selectors_complete", False) for c in promoted_children
        ):
            details["inline_complete"] = True
    roles = {s.get("role") for s in out.get("selectors", []) if isinstance(s, dict)}
    if details.get(complete_key) is True and {"source", "destination", "service"} <= roles:
        details["selectors_complete"] = True
    out["details"] = details
    return out


def _adapt_aci(payload: dict, collected_at) -> dict[str, list[dict]]:
    from navis_common import aci_adapter

    ts = _iso(collected_at)
    if "inventory" in payload and isinstance(payload["inventory"], dict):
        inventory = deepcopy(payload["inventory"])
        inventory.setdefault("collected_at", ts)
        inventory.setdefault("fabric_id", payload.get("fabric_id", "aci-fabric"))
    elif "class_pages" in payload and isinstance(payload["class_pages"], dict):
        metadata = dict(payload.get("metadata") or {})
        metadata.setdefault("fabric_id", payload.get("fabric_id", "aci-fabric"))
        metadata.setdefault("collected_at", ts)
        inventory = aci_adapter.translate_inventory(metadata, payload["class_pages"])
    else:
        raise ValueError("ACI payload requires 'class_pages' or 'inventory'")

    semantics = aci_adapter.translate_semantics(inventory)
    sub = aci_adapter.normalized_policy_submission(inventory, "aci", inventory["fabric_id"])

    # Map Bridge Domains -> subnet prefixes and build EPG -> prefixes (EPG endpoints/external subnets or BD subnets).
    bd_prefixes: dict[str, list[str]] = {}
    interfaces = []
    routes = []
    for bd in semantics.get("bridge_domains", []):
        bd_dn = bd["native_id"]
        vrf = bd.get("vrf") or "default"
        iface_name = bd.get("name") or bd_dn
        addrs = []
        prefixes = []
        for s in bd.get("subnets", []):
            gw = s.get("gateway")
            if gw:
                addrs.append(str(ip_interface(gw)))
                net = str(ip_network(gw, strict=False))
                prefixes.append(net)
                routes.append({
                    "vrf": vrf,
                    "destination": net,
                    "next_hop": None,
                    "interface": iface_name,
                    "route_type": "connected",
                    "details": {"origin": "aci_bd_subnet", "table_kind": "installed"},
                })
        if prefixes:
            bd_prefixes[bd_dn] = prefixes
        if addrs:
            interfaces.append({
                "name": iface_name,
                "native_id": iface_name,
                "kind": "svi",
                "vrf": vrf,
                "operational_state": "up",
                "addresses": addrs,
            })

    epg_prefixes: dict[str, list[str]] = {
        g["native_id"]: list(g.get("members", [])) for g in semantics.get("address_groups", []) if g.get("members")
    }
    for epg in semantics.get("endpoint_groups", []):
        dn = epg["native_id"]
        if not epg_prefixes.get(dn) and epg.get("bridge_domain") in bd_prefixes:
            epg_prefixes[dn] = list(bd_prefixes[epg["bridge_domain"]])

    policies = []
    for entry in sub["payload"]["entries"]:
        item = deepcopy(entry)
        item["default_action"] = payload.get("default_action", "deny")
        details = dict(item.get("details") or {})
        candidate = details.get("candidate") or {}
        selectors = list(item.get("selectors", []))
        present_roles = {s.get("role") for s in selectors}
        for role, epg_key in (("source", "source_epg"), ("destination", "destination_epg")):
            if role not in present_roles and candidate.get(epg_key) in epg_prefixes:
                for prefix in epg_prefixes[candidate[epg_key]]:
                    selectors.append({"role": role, "kind": "address", "value": prefix, "negated": False})
        item["selectors"] = selectors
        roles = {s.get("role") for s in selectors}
        if item.get("action") in ("allow", "deny") and {"source", "destination", "service"} <= roles:
            details["selectors_complete"] = True
        item["details"] = details
        policies.append(item)

    sections = {"policy": policies}
    if interfaces:
        sections["interface"] = interfaces
    if routes:
        sections["route"] = routes
    return sections


def _nsx_items(value) -> list[dict]:
    """Accept plain lists of NSX objects as well as paginated {'results': [...]} responses."""
    from navis_common.nsx_inventory import list_results
    if value is None:
        return []
    if isinstance(value, list) and all(isinstance(item, dict) and "results" not in item for item in value):
        return value
    return list_results(value)


def _resolve_nsx_ip_group(path: str, groups: dict, seen=frozenset()) -> tuple[list[str], bool]:
    if path.upper() == "ANY":
        return ["ANY"], True
    if path in seen:
        return [], False
    group = groups.get(path)
    if not isinstance(group, dict):
        return [], False
    addrs = []
    complete = True
    for expr in group.get("expression", []):
        if not isinstance(expr, dict):
            complete = False
            continue
        rtype = expr.get("resource_type")
        if rtype == "IPAddressExpression":
            for ip_val in expr.get("ip_addresses", []):
                addrs.append(str(ip_val))
        elif rtype == "PathExpression":
            for child in expr.get("paths", []):
                sub_addrs, sub_ok = _resolve_nsx_ip_group(child, groups, seen | {path})
                addrs.extend(sub_addrs)
                complete = complete and sub_ok
        elif rtype == "ConjunctionOperator":
            continue
        else:
            complete = False
    return addrs, complete and bool(addrs)


def _adapt_nsx_ip_policies(metadata: dict, collection: dict) -> dict[str, list[dict]]:
    """Translate NSX Policy DFW rules with IP-based groups when no specific VM vNIC is targeted."""
    groups = {g["path"]: g for g in _nsx_items(collection.get("groups")) if isinstance(g, dict) and g.get("path")}
    services = {s["path"]: s for s in _nsx_items(collection.get("services")) if isinstance(s, dict) and s.get("path")}
    policies_raw = [p for p in _nsx_items(collection.get("security_policies")) if isinstance(p, dict)]

    category_rank = {"Ethernet": 0, "Emergency": 1, "Infrastructure": 2, "Environment": 3, "Application": 4}
    policies_raw.sort(key=lambda p: (category_rank.get(p.get("category"), 99), p.get("sequence_number", 0), p.get("path", "")))

    point = f"nsx-dfw:{metadata['manager_id']}:{metadata['domain']}"
    rule_set = f"dfw:{metadata['domain']}"
    action_map = {"ALLOW": "allow", "DROP": "deny", "REJECT": "deny"}

    entries = []
    for policy in policies_raw:
        rules = list(policy.get("rules", []))
        rules.sort(key=lambda r: (r.get("sequence_number", 0), r.get("path", "")))
        statefulness = "stateful" if policy.get("stateful", True) else "stateless"
        for rule in rules:
            selectors = []
            complete = True
            for role, field, excl_field in (
                ("source", "source_groups", "sources_excluded"),
                ("destination", "destination_groups", "destinations_excluded"),
            ):
                negated = bool(rule.get(excl_field, False))
                raw_groups = rule.get(field) or ["ANY"]
                for gpath in raw_groups:
                    if str(gpath).upper() == "ANY":
                        if negated:
                            complete = False
                        else:
                            selectors.append({"role": role, "kind": "any", "value": None, "negated": False})
                    else:
                        addrs, ok = _resolve_nsx_ip_group(gpath, groups)
                        complete = complete and ok
                        for addr in addrs:
                            if addr.upper() == "ANY":
                                selectors.append({"role": role, "kind": "any", "value": None, "negated": False})
                            else:
                                selectors.append({"role": role, "kind": "address", "value": addr, "negated": negated})
            raw_services = rule.get("services") or ["ANY"]
            service_entries = list(rule.get("service_entries") or [])
            if raw_services == ["ANY"] and not service_entries:
                selectors.append({"role": "service", "kind": "any", "value": None, "negated": False})
            else:
                for spath in raw_services:
                    if str(spath).upper() == "ANY":
                        selectors.append({"role": "service", "kind": "any", "value": None, "negated": False})
                        continue
                    svc = services.get(spath)
                    if not isinstance(svc, dict):
                        complete = False
                        continue
                    service_entries.extend(svc.get("service_entries") or [])
                for se in service_entries:
                    if not isinstance(se, dict):
                        complete = False
                        continue
                    if se.get("resource_type") == "L4PortSetServiceEntry":
                        proto = str(se.get("l4_protocol", "")).lower()
                        if proto not in ("tcp", "udp"):
                            complete = False
                            continue
                        dst_ports = se.get("destination_ports") or ["0-65535"]
                        for tok in dst_ports:
                            tok = str(tok)
                            if "-" in tok:
                                lo, hi = (int(x) for x in tok.split("-", 1))
                            else:
                                lo = hi = int(tok)
                            selectors.append({
                                "role": "service",
                                "kind": "service",
                                "value": {"protocol": proto, "destination_port_start": lo, "destination_port_end": hi},
                                "negated": False,
                            })
                    elif se.get("resource_type") == "ICMPTypeServiceEntry":
                        proto = "icmpv6" if se.get("protocol") == "ICMPv6" else "icmp"
                        selectors.append({
                            "role": "service",
                            "kind": "service",
                            "value": {"protocol": proto, "destination_port_start": 0, "destination_port_end": 0},
                            "negated": False,
                        })
                    else:
                        complete = False
            action = action_map.get(str(rule.get("action", "")).upper(), "unknown")
            if action == "unknown":
                complete = False
            entries.append({
                "enforcement_point": point,
                "rule_set": rule_set,
                "default_action": "allow",
                "rule_id": rule.get("path") or str(rule.get("id") or f"nsx-rule-{len(entries) + 1}"),
                "position": len(entries) + 1,
                "action": action,
                "enabled": not bool(rule.get("disabled", False)),
                "selectors": selectors,
                "details": {
                    "origin": "nsx_policy_dfw",
                    "manager_id": metadata["manager_id"],
                    "domain": metadata["domain"],
                    "category": policy.get("category"),
                    "statefulness": statefulness,
                    "selectors_complete": complete,
                },
            })
    return {"policy": entries}


def _adapt_nsx(payload: dict, collected_at) -> dict[str, list[dict]]:
    from navis_common import nsx_adapter

    metadata = dict(payload.get("metadata") or {})
    metadata.setdefault("manager_id", payload.get("manager_id", "nsx-mgr"))
    metadata.setdefault("domain", payload.get("domain", "default"))
    metadata.setdefault("collected_at", _iso(collected_at))
    collection = payload.get("collection") if isinstance(payload.get("collection"), dict) else payload
    vm_external_id = payload.get("vm_external_id")
    if vm_external_id:
        semantics = nsx_adapter.translate_vm(
            metadata, collection,
            vm_external_id=vm_external_id,
            vif_external_id=payload.get("vif_external_id"),
        )
        policies = [_promote_rule(r) for r in semantics["policies"]]
        for p in policies:
            if p.get("default_action") == "unknown":
                p["default_action"] = payload.get("default_action", "allow")
        return {"policy": policies, "interface": semantics["interfaces"]}
    return _adapt_nsx_ip_policies(metadata, collection)


def _adapt_paloalto(payload: dict, collected_at) -> dict[str, list[dict]]:
    from navis_common import paloalto_adapter

    xml = payload.get("xml")
    if not isinstance(xml, str) or not xml.strip():
        raise ValueError("Palo Alto payload requires 'xml' configuration text")
    metadata = dict(payload.get("metadata") or {})
    metadata.setdefault("serial", payload.get("serial", "pa-serial"))
    metadata.setdefault("collected_at", _iso(collected_at))
    device_entry = payload.get("device_entry", "localhost.localdomain")
    vsys = payload.get("vsys", "vsys1")
    semantics = paloalto_adapter.translate_config(
        xml, metadata,
        device_entry=device_entry,
        vsys=vsys,
        pushed_xml=payload.get("pushed_xml"),
        panorama_xml=payload.get("panorama_xml"),
        applications_xml=payload.get("applications_xml"),
        routes_xml=payload.get("routes_xml"),
    )
    policies = [_promote_rule(r) for r in semantics["policies"]]
    for p in policies:
        if p.get("default_action") == "unknown":
            p["default_action"] = payload.get("default_action", "deny")
    nats = [_promote_rule(n) for n in semantics["nat"]]
    return {
        "policy": policies,
        "security_zone": semantics["zones"],
        "nat": nats,
        "interface": semantics["interfaces"],
        "route": semantics["routes"],
    }


def _adapt_checkpoint(payload: dict, collected_at) -> dict[str, list[dict]]:
    from navis_common import checkpoint_adapter

    metadata = dict(payload.get("metadata") or {})
    metadata.setdefault("management_id", payload.get("management_id", "cp-mgmt"))
    metadata.setdefault("collected_at", _iso(collected_at))
    collection = payload.get("collection") if isinstance(payload.get("collection"), dict) else payload
    package_uid = payload.get("package_uid")
    gateway_uid = payload.get("gateway_uid")
    if not package_uid or not gateway_uid:
        raise ValueError("Check Point payload requires 'package_uid' and 'gateway_uid'")
    if "domain_uid" not in metadata:
        if payload.get("domain_uid"):
            metadata["domain_uid"] = payload["domain_uid"]
        else:
            pkg_detail = (collection.get("package_details") or {}).get(package_uid)
            if isinstance(pkg_detail, dict) and isinstance(pkg_detail.get("domain"), dict) and pkg_detail["domain"].get("uid"):
                metadata["domain_uid"] = pkg_detail["domain"]["uid"]
            else:
                for page in collection.get("packages") or []:
                    items = (page.get("packages") or page.get("objects") or []) if isinstance(page, dict) else []
                    for pkg in items:
                        if isinstance(pkg, dict) and pkg.get("uid") == package_uid and isinstance(pkg.get("domain"), dict) and pkg["domain"].get("uid"):
                            metadata["domain_uid"] = pkg["domain"]["uid"]
                            break
    semantics = checkpoint_adapter.translate_management(
        metadata, collection, package_uid=package_uid, gateway_uid=gateway_uid,
    )
    policies = [_promote_rule(r) for r in semantics["policies"]]
    nats = [_promote_rule(n) for n in semantics["nat"]]
    sections = {"policy": policies}
    if nats:
        sections["nat"] = nats
    return sections


def _adapt_fortigate(payload: dict, collected_at) -> dict[str, list[dict]]:
    from navis_common import fortigate_adapter

    export = deepcopy(payload)
    export.setdefault("collected_at", _iso(collected_at))
    semantics = fortigate_adapter.translate_export(export)
    return {
        "policy": [_promote_rule(r) for r in semantics["policies"]],
        "security_zone": semantics["zones"],
        "nat": [_promote_rule(n) for n in semantics["nat"]],
        "interface": semantics["interfaces"],
        "route": semantics["routes"],
    }


def _adapt_ios(payload: dict, collected_at) -> dict[str, list[dict]]:
    from navis_common import ios_adapter

    export = deepcopy(payload)
    export.setdefault("collected_at", _iso(collected_at))
    semantics = ios_adapter.translate_export(export)
    return {
        "policy": [_promote_rule(r, complete_key="syntax_parsed") for r in semantics["policies"]],
        "nat": [_promote_rule(n) for n in semantics["nat"]],
        "interface": semantics["interfaces"],
        "route": semantics["routes"],
    }


_DISPATCH = {
    "aci": _adapt_aci,
    "nsx": _adapt_nsx,
    "paloalto": _adapt_paloalto,
    "checkpoint": _adapt_checkpoint,
    "fortigate": _adapt_fortigate,
    "ios": _adapt_ios,
}


def adapt_vendor_payload(adapter_name: str, data_type: str, collected_at, payload: dict) -> dict[str, list[dict]]:
    """Translate a vendor-native payload into normalized per-data_type entry lists.

    When data_type == 'device', returns all populated sections (interface, route,
    security_zone, policy, nat) so a single vendor push can populate a device.
    Otherwise returns {data_type: entries} for the requested data_type.
    """
    vendor = canonical_vendor(adapter_name)
    if vendor is None:
        raise ValueError("unsupported adapter")
    if not isinstance(payload, dict):
        raise ValueError("vendor payload must be a JSON object")
    sections = _DISPATCH[vendor](payload, collected_at)
    if data_type == "device":
        return {k: v for k, v in sections.items() if isinstance(v, list)}
    if data_type not in sections:
        raise ValueError(f"vendor adapter '{vendor}' does not produce data_type '{data_type}' from this payload")
    return {data_type: sections[data_type]}
