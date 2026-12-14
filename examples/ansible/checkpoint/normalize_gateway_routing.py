"""Translate a Check Point Gaia gateway routing export into Navis normalized envelopes."""
import argparse
import json
from pathlib import Path

from navis_common.checkpoint_routing import translate_checkpoint_gateway_routing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path, help="JSON file produced by collect_gateway_routing.yml")
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--external-device-id", required=True)
    parser.add_argument("--table-kind", default="full_rib", choices=["full_rib", "installed", "candidate_rib"])
    args = parser.parse_args()
    export = json.loads(args.export.read_text(encoding="utf-8-sig"))
    data = translate_checkpoint_gateway_routing(export)
    base = {
        "source": {"namespace": args.namespace, "external_device_id": args.external_device_id},
        "adapter": {"name": "navis", "input_format": "normalized-json", "format_version": "1"},
        "collected_at": export["collected_at"],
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
