"""Translate an NSX-T Tier-0 collect_tier0_routing.yml output directory into Navis envelopes."""
import argparse
import json
from pathlib import Path

from navis_common.nsx_routing import translate_nsx_tier0_routing


def _read_optional(path):
    return json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="Directory produced by examples/ansible/nsx/collect_tier0_routing.yml")
    parser.add_argument("--tier0-id", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--external-device-id", required=True)
    parser.add_argument("--table-kind", default="full_rib", choices=["full_rib", "installed", "candidate_rib"])
    args = parser.parse_args()

    root = args.output_dir
    meta = _read_optional(root / "metadata.json")
    collected_at = meta.get("collected_at")
    if not collected_at:
        parser.error("metadata.json with collected_at is required")

    tier0s = _read_optional(root / "tier-0s.json")
    bfd_profiles = _read_optional(root / "bfd-profiles.json")
    static_routes = _read_optional(root / f"tier0-{args.tier0_id}-static-routes.json")
    locale_services = _read_optional(root / f"tier0-{args.tier0_id}-locale-services.json")

    ls_ids = [ls["id"] for ls in (locale_services.get("results") or []) if isinstance(ls, dict) and ls.get("id")]
    detail = {"static_routes": static_routes, "locale_services": locale_services}
    for key, suffix in (
        ("interfaces", "interfaces"),
        ("bgp", "bgp"),
        ("bgp_neighbors", "bgp_neighbors"),
        ("bgp_neighbor_status", "bgp_neighbors_status"),
        ("ospf", "ospf"),
        ("ospf_areas", "ospf_areas"),
        ("ospf_interfaces", "ospf_interfaces"),
        ("routing_table", "routing-table"),
    ):
        for ls_id in ls_ids:
            path = root / f"tier0-{args.tier0_id}-ls-{ls_id}-{suffix}.json"
            if path.exists():
                detail[key] = _read_optional(path)
                break

    export = {
        "collected_at": collected_at,
        "tier0s": tier0s,
        "bfd_profiles": bfd_profiles,
        "tier0_details": {args.tier0_id: detail},
    }
    data = translate_nsx_tier0_routing(export, tier0_id=args.tier0_id)[args.tier0_id]
    base = {
        "source": {"namespace": args.namespace, "external_device_id": args.external_device_id},
        "adapter": {"name": "navis", "input_format": "normalized-json", "format_version": "1"},
        "collected_at": collected_at,
        "completeness": "partial",
    }
    requests = []
    if data["interfaces"]:
        requests.append({**base, "data_type": "interface", "payload": {"entries": data["interfaces"]}})
    if data["routes"]:
        requests.append({**base, "data_type": "route", "payload": {"table_kind": args.table_kind, "entries": data["routes"]}})
    if data["routing_protocols"]:
        requests.append({**base, "data_type": "routing_protocol", "payload": {"entries": data["routing_protocols"]}})
    if data["bfd_sessions"]:
        requests.append({**base, "data_type": "bfd", "payload": {"entries": data["bfd_sessions"]}})
    print(json.dumps(requests, indent=2))


if __name__ == "__main__":
    main()
