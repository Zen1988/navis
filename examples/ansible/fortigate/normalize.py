"""Translate a FortiOS VDOM export into partial Navis envelopes."""
import argparse
import json
from pathlib import Path
from navis_common.fortigate_adapter import normalized_submissions
from navis_common.fortigate_routing import translate_fortigate_control_plane


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('export', type=Path)
    parser.add_argument('--namespace', required=True)
    parser.add_argument('--external-device-id', required=True)
    args = parser.parse_args()
    export = json.loads(args.export.read_text(encoding='utf-8-sig'))
    requests = normalized_submissions(export, args.namespace, args.external_device_id)
    protos, bfds = translate_fortigate_control_plane(export)
    base = dict(source=dict(namespace=args.namespace, external_device_id=args.external_device_id),
                adapter=dict(name='navis', input_format='normalized-json', format_version='1'),
                collected_at=export['collected_at'], completeness='partial')
    if protos:
        requests.append({**base, 'data_type': 'routing_protocol', 'payload': dict(entries=protos)})
    if bfds:
        requests.append({**base, 'data_type': 'bfd', 'payload': dict(entries=bfds)})
    print(json.dumps(requests, indent=2))


if __name__ == '__main__':
    main()
