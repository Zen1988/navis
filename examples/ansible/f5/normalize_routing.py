"""Translate an F5 BIG-IP tmsh/imish collect.yml output directory into Navis routing envelopes."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

from navis_common.f5_routing import translate_f5_control_plane


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="Directory produced by examples/ansible/f5/collect.yml")
    parser.add_argument("--device-id", required=True)
    parser.add_argument("--partition", default="Common")
    parser.add_argument("--route-domain", type=int, default=0)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--external-device-id", required=True)
    parser.add_argument("--collected-at", help="ISO-8601 UTC timestamp (defaults to metadata or now)")
    parser.add_argument("--table-kind", default="full_rib", choices=["full_rib", "installed", "candidate_rib"])
    args = parser.parse_args()

    meta_path = args.output_dir / "metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8-sig")) if meta_path.exists() else {}
    collected_at = args.collected_at or meta.get("collected_at") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    results = []
    for name in ("vlans", "self-ips", "active-routes", "imish-running-config", "imish-bgp-neighbors",
                 "imish-ospf-interface", "imish-ospf-neighbor", "imish-bfd-session", "imish-ip-route"):
        path = args.output_dir / f"{name}.json"
        if path.exists():
            item = json.loads(path.read_text(encoding="utf-8-sig"))
            item["name"] = name
            results.append(item)

    export = {"device_id": args.device_id, "collected_at": collected_at, "results": results}
    data = translate_f5_control_plane(export, partition=args.partition, route_domain=args.route_domain)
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
