# Collector examples

For current implementations and adapter gaps, see [project status](../../docs/STATUS.md). ACI, Palo Alto, Check Point, NSX DFW, [IOS/IOS XE](cisco_ios/README.md), [Avi](avi/README.md), [F5 BIG-IP](f5/README.md) and [FortiGate](fortigate/README.md) include partial collector-side adapters; the general examples below are not a complete inventory of implemented collectors. The F5 and FortiGate collectors are Python using management REST APIs.

These are partial, read-only examples, not production collectors or complete network discovery. Run on an Ansible controller with network access and credentials managed in AWX/Ansible Vault or another external secret store. Navis does not receive device credentials. Verify endpoints, version compatibility, permissions, pagination, certificates and response redaction for your platform. Some outputs may contain sensitive configuration.

`rest_discovery.yml` demonstrates a single GET using an externally supplied URL and bearer token, with TLS verification enabled. Use the documented endpoint examples below as a starting point, then implement platform-specific authentication and pagination. API responses are not the Navis normalized JSON format: translate them through a supported adapter before submitting as `navis/normalized-json/1`. Vendor translation currently runs on the collector side; the ingestion worker consumes the normalized envelopes.

| Product | Partial discovery example | Documentation |
| --- | --- | --- |
| VMware NSX | `GET /policy/api/v1/infra/domains/{domain-id}/security-policies` | [NSX security policies](https://developer.broadcom.com/xapis/nsx-vmc-policy/latest/policy/api/v1/infra/domains/domain-id/security-policies/get/) (check your NSX deployment and API version; follow cursors) |
| Cisco ACI | Query APIC class `fvTenant` | [ACI REST API](https://developer.cisco.com/docs/apic-rest-api-configuration-guide/) |
| Cisco Nexus | Use NX-API or Ansible NX-OS commands to obtain routes and interfaces | [Cisco NX-OS Ansible collection](https://docs.ansible.com/projects/ansible/latest/collections/cisco/nxos/) |
| Palo Alto | Use the PAN-OS API to retrieve policies and operational state | [PAN-OS API](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api) |
| F5 BIG-IP | `GET /mgmt/tm/ltm/virtual` | [iControl REST virtual servers](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual.html) |
| VMware Avi | Retrieve virtual services from the controller API | [Avi API guide](https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/) |
| FortiGate | Use FortiOS REST API through the Fortinet Ansible collection | [FortiOS HTTP API plugin](https://docs.ansible.com/projects/ansible/latest/collections/fortinet/fortios/fortios_httpapi.html) |

Example invocation (provide variables through a protected AWX credential or Vault, not command-line history):

```text
ansible-playbook -i localhost, rest_discovery.yml -e @protected-vars.yml
```

Required variables: `collector_url`, `collector_token`. The token is not printed. The example reports only HTTP status, not the collected payload; a real adapter must sanitize and map the response before sending it to Navis.

`submit_normalized.yml` shows a single interface fixture submission. For real collector outputs across all supported platforms (including `routing_protocol` and `bfd` envelopes), use `submit_envelopes.yml`:

```text
ansible-playbook -i localhost, submit_envelopes.yml \
  -e envelopes_file=./envelopes.json \
  -e navis_run_routing_audit=true \
  -e navis_topology_name=default \
  -e @protected-navis-vars.yml
```

## Routing control-plane collectors & normalize CLIs (v0.1.3+)

| Platform | Collector Playbook / Script | Normalize CLI (emits `interface`, `route`, `routing_protocol`, `bfd`) |
| --- | --- | --- |
| **Cisco ACI Border Leaf** | `aci/collect.yml` | `python examples/ansible/aci/normalize.py ./aci-output --namespace <ns> --identities ids.json --routing` |
| **Palo Alto PAN-OS** | `paloalto/collect.yml` | `python examples/ansible/paloalto/normalize.py ./panorama-output --serial <sn> --vsys vsys1 --device-entry <entry> --namespace <ns> --external-device-id <id>` |
| **Cisco IOS / IOS-XE** | `cisco_ios/collect.yml` | `python examples/ansible/cisco_ios/normalize.py ./ios-output/<host>.json --namespace <ns> --external-device-id <id>` |
| **Check Point Gaia Gateway** | `checkpoint/collect_gateway_routing.yml` | `python examples/ansible/checkpoint/normalize_gateway_routing.py ./checkpoint-gateway-output/<host>.json --namespace <ns> --external-device-id <id>` |
| **F5 BIG-IP (tmsh/imish)** | `f5/collect.yml` | `python examples/ansible/f5/normalize_routing.py ./f5-output --device-id <host> --partition Common --route-domain 0 --namespace <ns> --external-device-id <id>` |
| **Fortinet FortiGate** | `fortigate/collect.py` | `python examples/ansible/fortigate/normalize.py ./fortigate.json --namespace <ns> --external-device-id <id>` |
| **VMware NSX-T Tier-0** | `nsx/collect_tier0_routing.yml` | `python examples/ansible/nsx/normalize_tier0_routing.py ./nsx-tier0-routing-output --tier0-id <t0> --namespace <ns> --external-device-id <id>` |
| **VMware Avi (NSX ALB)** | `avi/collect.yml` | `python examples/ansible/avi/normalize.py ./avi-output --vrf-uuid <vrf> --namespace <ns> --external-device-id <id>` |

Current example CLIs use the default external object class `device`. For a CMDB class such as `NetworkNode`, set `source.object_class` on each generated ingestion envelope before submission; see the [collector identity contract](CONTRACT.md).
