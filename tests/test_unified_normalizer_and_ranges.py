"""Unit tests for subnet/range traces, unified group normalization, router blocks, and built-in vendor adapters."""
import unittest
from pathlib import Path

from navis_api.normalized_adapter import normalize
from navis_api.vendor_adapters import adapt_vendor_payload
from navis_common.policy_selectors import evaluate_policy
from navis_common.routing import select_routes
from navis_common.trace import expand_flows
from navis_common.verdict import derive_verdict


FIXTURES = Path(__file__).resolve().parent / "fixtures"


class SubnetAndRangeTraceTests(unittest.TestCase):
    def test_expand_flows_accepts_single_cidr_and_range(self):
        flows = expand_flows("10.10.1.0/24, 10.10.2.10-10.10.2.20; 10.10.3.5", "10.20.1.0/24", "tcp", 443)
        self.assertEqual([f.source for f in flows], ["10.10.1.0/24", "10.10.2.10-10.10.2.20", "10.10.3.5"])
        self.assertTrue(all(f.destination == "10.20.1.0/24" for f in flows))

    def test_policy_evaluation_supports_cidr_range_and_group_union(self):
        rules = [
            {
                "rule_id": "allow-range",
                "action": "allow",
                "enabled": True,
                "selectors_complete": True,
                "selectors": [
                    {"role": "source", "kind": "address", "value": "10.10.1.0/25", "negated": False},
                    {"role": "source", "kind": "address", "value": "10.10.1.128/25", "negated": False},
                    {"role": "destination", "kind": "address", "value": "10.20.1.10-10.20.1.20", "negated": False},
                    {"role": "service", "kind": "service", "value": {"protocol": "tcp", "start": 443, "end": 443}, "negated": False},
                ],
            }
        ]
        # Entire /24 covered by union of two /25s; range destination matches inside range rule.
        res = evaluate_policy(rules, "deny", "10.10.1.0/24", "10.20.1.12-10.20.1.18", "tcp", 443, complete=True)
        self.assertEqual((res["decision"], res["rule_id"]), ("allow", "allow-range"))
        # Single host inside range selector matches.
        res_host = evaluate_policy(rules, "deny", "10.10.1.200", "10.20.1.15", "tcp", 443, complete=True)
        self.assertEqual(res_host["decision"], "allow")
        # Partial overlap stays safely unknown rather than falsely allowing or denying.
        res_partial = evaluate_policy(rules, "deny", "10.10.1.0/24", "10.20.1.0/24", "tcp", 443, complete=True)
        self.assertEqual(res_partial["decision"], "unknown")

    def test_select_routes_handles_cidr_range_and_detects_splits(self):
        routes = [
            {"prefix": "10.20.0.0/16", "route_type": "forward", "interface": "eth1"},
            {"prefix": "10.20.1.128/25", "route_type": "discard", "interface": None},
        ]
        # Range cleanly within 10.20.1.0/25 uses the /16 forward route.
        res_ok = select_routes("10.20.1.10-10.20.1.20", routes, complete=True, table_kind="installed")
        self.assertEqual(res_ok["status"], "selected")
        self.assertEqual(res_ok["routes"][0]["prefix"], "10.20.0.0/16")
        # Full /24 is split by the more-specific /25 discard route.
        res_split = select_routes("10.20.1.0/24", routes, complete=True, table_kind="installed")
        self.assertEqual(res_split["status"], "unknown")

    def test_derive_verdict_identifies_router_discard_and_no_route_blocks(self):
        discard = derive_verdict([{"device_id": "rtr-1", "route": {"prefix": "10.99.0.0/16", "route_type": "discard"}, "policy_evaluations": []}])
        self.assertEqual((discard["status"], discard["blocking_point"], discard["rule_id"]), ("blocked", "rtr-1", "10.99.0.0/16"))
        no_route = derive_verdict([{"device_id": "rtr-2", "route_assessment": {"status": "no_route"}, "policy_evaluations": []}])
        self.assertEqual((no_route["status"], no_route["blocking_point"]), ("blocked", "rtr-2"))


class UnifiedGroupAndVendorNormalizerTests(unittest.TestCase):
    def test_unified_group_expansion_for_endpoint_and_address_groups(self):
        payload = {
            "endpoint_groups": {"EPG-APP": ["10.10.1.0/24"], "EPG-DB": ["10.20.1.10-10.20.1.20"]},
            "service_groups": {"WEB": [{"protocol": "tcp", "destination_port_start": 443, "destination_port_end": 443}]},
            "entries": [
                {
                    "enforcement_point": "fw-1",
                    "rule_set": "main",
                    "default_action": "deny",
                    "rule_id": "allow-epg",
                    "position": 1,
                    "action": "allow",
                    "enabled": True,
                    "selectors": [
                        {"role": "source", "kind": "endpoint_group", "value": "EPG-APP", "negated": False},
                        {"role": "destination", "kind": "address_group", "value": "EPG-DB", "negated": False},
                        {"role": "service", "kind": "service_group", "value": "WEB", "negated": False},
                    ],
                }
            ],
        }
        rules = normalize("policy", payload)
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["selectors"][0], {"role": "source", "kind": "address", "value": "10.10.1.0/24", "negated": False})
        self.assertEqual(rules[0]["selectors"][1], {"role": "destination", "kind": "address", "value": "10.20.1.10-10.20.1.20", "negated": False})

    def test_aci_vendor_adapter_normalizes_epgs_and_contracts(self):
        payload = {
            "fabric_id": "aci-dc1",
            "class_pages": {
                "fvTenant": [[{"fvTenant": {"attributes": {"dn": "uni/tn-prod", "name": "prod"}}}]],
                "fvCtx": [[{"fvCtx": {"attributes": {"dn": "uni/tn-prod/ctx-main", "name": "main"}}}]],
                "fvBD": [[{"fvBD": {"attributes": {"dn": "uni/tn-prod/BD-web", "name": "BD-web"}}},
                          {"fvBD": {"attributes": {"dn": "uni/tn-prod/BD-app", "name": "BD-app"}}}]],
                "fvRsCtx": [[{"fvRsCtx": {"attributes": {"dn": "uni/tn-prod/BD-web/rsctx", "tDn": "uni/tn-prod/ctx-main"}}},
                             {"fvRsCtx": {"attributes": {"dn": "uni/tn-prod/BD-app/rsctx", "tDn": "uni/tn-prod/ctx-main"}}}]],
                "fvSubnet": [[{"fvSubnet": {"attributes": {"dn": "uni/tn-prod/BD-web/subnet-[10.30.1.1/24]", "ip": "10.30.1.1/24"}}},
                              {"fvSubnet": {"attributes": {"dn": "uni/tn-prod/BD-app/subnet-[10.30.2.1/24]", "ip": "10.30.2.1/24"}}}]],
                "fvAp": [[{"fvAp": {"attributes": {"dn": "uni/tn-prod/ap-core", "name": "core"}}}]],
                "fvAEPg": [[{"fvAEPg": {"attributes": {"dn": "uni/tn-prod/ap-core/epg-web", "name": "epg-web"}}},
                            {"fvAEPg": {"attributes": {"dn": "uni/tn-prod/ap-core/epg-app", "name": "epg-app"}}}]],
                "fvRsBd": [[{"fvRsBd": {"attributes": {"dn": "uni/tn-prod/ap-core/epg-web/rsbd", "tDn": "uni/tn-prod/BD-web"}}},
                            {"fvRsBd": {"attributes": {"dn": "uni/tn-prod/ap-core/epg-app/rsbd", "tDn": "uni/tn-prod/BD-app"}}}]],
                "vzBrCP": [[{"vzBrCP": {"attributes": {"dn": "uni/tn-prod/brc-web-app", "name": "web-app", "scope": "context"}}}]],
                "vzSubj": [[{"vzSubj": {"attributes": {"dn": "uni/tn-prod/brc-web-app/subj-https", "name": "https", "revFltPorts": "no"}}}]],
                "vzRsSubjFiltAtt": [[{"vzRsSubjFiltAtt": {"attributes": {"dn": "uni/tn-prod/brc-web-app/subj-https/rssubjFiltAtt-f8443", "tDn": "uni/tn-prod/flt-f8443", "action": "permit"}}}]],
                "vzFilter": [[{"vzFilter": {"attributes": {"dn": "uni/tn-prod/flt-f8443", "name": "f8443"}}}]],
                "vzEntry": [[{"vzEntry": {"attributes": {"dn": "uni/tn-prod/flt-f8443/e-tcp8443", "name": "tcp8443", "etherT": "ip", "prot": "tcp", "dFromPort": "8443", "dToPort": "8443"}}}]],
                "fvRsCons": [[{"fvRsCons": {"attributes": {"dn": "uni/tn-prod/ap-core/epg-web/rscons-web-app", "tDn": "uni/tn-prod/brc-web-app"}}}]],
                "fvRsProv": [[{"fvRsProv": {"attributes": {"dn": "uni/tn-prod/ap-core/epg-app/rsprov-web-app", "tDn": "uni/tn-prod/brc-web-app"}}}]],
            },
        }
        sections = adapt_vendor_payload("aci", "device", "2026-12-05T00:00:00Z", payload)
        self.assertIn("policy", sections)
        self.assertIn("interface", sections)
        self.assertIn("route", sections)
        rules = [{**r, "selectors_complete": r["details"]["selectors_complete"]} for r in sections["policy"]]
        self.assertTrue(any(r["selectors_complete"] for r in rules))
        allow = evaluate_policy(rules, "deny", "10.30.1.10", "10.30.2.20", "tcp", 8443, complete=True)
        deny = evaluate_policy(rules, "deny", "10.30.1.10", "10.30.2.20", "tcp", 22, complete=True)
        self.assertEqual(allow["decision"], "allow")
        self.assertEqual(deny["decision"], "deny")

    def test_nsx_vendor_adapter_normalizes_groups_and_dfw_rules(self):
        payload = {
            "manager_id": "nsx-01",
            "domain": "default",
            "collection": {
                "groups": [
                    {"path": "/infra/domains/default/groups/web", "expression": [{"resource_type": "IPAddressExpression", "ip_addresses": ["10.40.1.0/24"]}]},
                    {"path": "/infra/domains/default/groups/db", "expression": [{"resource_type": "IPAddressExpression", "ip_addresses": ["10.40.2.10-10.40.2.20"]}]},
                ],
                "services": [
                    {"path": "/infra/services/HTTPS", "service_entries": [{"resource_type": "L4PortSetServiceEntry", "l4_protocol": "TCP", "destination_ports": ["443"]}]},
                    {"path": "/infra/services/RDP", "service_entries": [{"resource_type": "L4PortSetServiceEntry", "l4_protocol": "TCP", "destination_ports": ["3389"]}]},
                ],
                "security_policies": [
                    {
                        "path": "/infra/domains/default/security-policies/app-policy",
                        "category": "Application",
                        "sequence_number": 10,
                        "stateful": True,
                        "rules": [
                            {"path": "/infra/domains/default/security-policies/app-policy/rules/allow-https", "sequence_number": 1, "source_groups": ["/infra/domains/default/groups/web"], "destination_groups": ["/infra/domains/default/groups/db"], "services": ["/infra/services/HTTPS"], "action": "ALLOW"},
                            {"path": "/infra/domains/default/security-policies/app-policy/rules/drop-rdp", "sequence_number": 2, "source_groups": ["/infra/domains/default/groups/web"], "destination_groups": ["/infra/domains/default/groups/db"], "services": ["/infra/services/RDP"], "action": "DROP"},
                        ],
                    }
                ],
            },
        }
        sections = adapt_vendor_payload("nsx", "policy", "2026-12-05T00:00:00Z", payload)
        rules = [{**r, "selectors_complete": r["details"]["selectors_complete"]} for r in sections["policy"]]
        self.assertEqual(evaluate_policy(rules, "deny", "10.40.1.5", "10.40.2.15", "tcp", 443, complete=True)["decision"], "allow")
        blocked = evaluate_policy(rules, "deny", "10.40.1.5", "10.40.2.15", "tcp", 3389, complete=True)
        self.assertEqual(blocked["decision"], "deny")
        self.assertIn("drop-rdp", blocked["rule_id"])

    def test_paloalto_vendor_adapter_normalizes_xml_bundle(self):
        xml = """<config><devices><entry name="localhost.localdomain">
        <network><interface><ethernet>
          <entry name="ethernet1/1"><layer3><ip><entry name="10.50.1.1/24"/></ip></layer3></entry>
          <entry name="ethernet1/2"><layer3><ip><entry name="10.50.2.1/24"/></ip></layer3></entry>
        </ethernet></interface>
        <virtual-router><entry name="default"><interface><member>ethernet1/1</member><member>ethernet1/2</member></interface></entry></virtual-router>
        </network>
        <vsys><entry name="vsys1">
          <zone>
            <entry name="trust"><network><layer3><member>ethernet1/1</member></layer3></network></entry>
            <entry name="dmz"><network><layer3><member>ethernet1/2</member></layer3></network></entry>
          </zone>
          <address>
            <entry name="net-trust"><ip-netmask>10.50.1.0/24</ip-netmask></entry>
            <entry name="net-dmz"><ip-netmask>10.50.2.0/24</ip-netmask></entry>
          </address>
          <service>
            <entry name="tcp-443"><protocol><tcp><port>443</port></tcp></protocol></entry>
            <entry name="tcp-22"><protocol><tcp><port>22</port></tcp></protocol></entry>
          </service>
          <rulebase><security><rules>
            <entry name="allow-https"><from><member>trust</member></from><to><member>dmz</member></to>
              <source><member>net-trust</member></source><destination><member>net-dmz</member></destination>
              <application><member>any</member></application><service><member>tcp-443</member></service><action>allow</action></entry>
            <entry name="deny-ssh"><from><member>trust</member></from><to><member>dmz</member></to>
              <source><member>net-trust</member></source><destination><member>net-dmz</member></destination>
              <application><member>any</member></application><service><member>tcp-22</member></service><action>deny</action></entry>
          </rules></security></rulebase>
        </entry></vsys></entry></devices></config>"""
        sections = adapt_vendor_payload("paloalto", "device", "2026-12-05T00:00:00Z", {"xml": xml, "serial": "PA-01"})
        self.assertEqual(len(sections["security_zone"]), 2)
        rules = [{**r, "selectors_complete": r["details"]["selectors_complete"]} for r in sections["policy"]]
        self.assertEqual(evaluate_policy(rules, "deny", "10.50.1.10", "10.50.2.20", "tcp", 443, complete=True, source_zone="trust", destination_zone="dmz")["decision"], "allow")
        blocked = evaluate_policy(rules, "deny", "10.50.1.10", "10.50.2.20", "tcp", 22, complete=True, source_zone="trust", destination_zone="dmz")
        self.assertEqual((blocked["decision"], blocked["rule_id"]), ("deny", "deny-ssh"))

    def test_checkpoint_vendor_adapter_normalizes_groups_and_layers(self):
        def paged(key, values, **attrs):
            return [{key: values, "from": 1 if values else 0, "to": len(values), "total": len(values), **attrs}]

        domain = {"uid": "dom-1", "name": "Prod"}
        gateway = {"uid": "gw-1", "name": "CP-GW-01", "type": "simple-gateway", "domain": domain}
        package = {"uid": "pkg-1", "name": "Standard", "type": "package", "domain": domain,
                   "access-layers": [{"uid": "layer-1"}], "installation-targets": ["gw-1"]}
        objects = [
            {"uid": "obj-any", "name": "Any", "type": "CpmiAnyObject"},
            {"uid": "obj-src", "name": "Net-App", "type": "network", "subnet4": "10.60.1.0", "mask-length4": 24},
            {"uid": "obj-dst", "name": "Host-DB", "type": "host", "ipv4-address": "10.60.2.10"},
            {"uid": "grp-dst", "name": "Grp-DB", "type": "group", "members": ["obj-dst"]},
            {"uid": "svc-443", "name": "https", "type": "service-tcp", "port": "443"},
            {"uid": "svc-23", "name": "telnet", "type": "service-tcp", "port": "23"},
            {"uid": "act-allow", "name": "Accept", "type": "RulebaseAction"},
            {"uid": "act-drop", "name": "Drop", "type": "RulebaseAction"},
        ]
        rules_raw = [
            {"uid": "rule-allow-https", "name": "allow-https", "type": "access-rule", "enabled": True,
             "source": ["obj-src"], "destination": ["grp-dst"], "service": ["svc-443"], "action": "act-allow",
             "install-on": ["gw-1"], "vpn": ["obj-any"], "time": ["obj-any"], "content": ["obj-any"]},
            {"uid": "rule-drop-telnet", "name": "drop-telnet", "type": "access-rule", "enabled": True,
             "source": ["obj-src"], "destination": ["grp-dst"], "service": ["svc-23"], "action": "act-drop",
             "install-on": ["gw-1"], "vpn": ["obj-any"], "time": ["obj-any"], "content": ["obj-any"]},
        ]
        payload = {
            "management_id": "cp-mgmt-1",
            "package_uid": "pkg-1",
            "gateway_uid": "gw-1",
            "collection": {
                "objects": paged("objects", objects),
                "gateways": paged("objects", [gateway]),
                "packages": paged("packages", [package]),
                "package_details": {"pkg-1": package},
                "layers": [{"uid": "layer-1", "type": "access-layer", "domain": domain, "implicit-cleanup-action": "drop"}],
                "rulebases": {"layer-1": paged("rulebase", rules_raw, uid="layer-1")},
            },
        }
        sections = adapt_vendor_payload("checkpoint", "policy", "2026-12-05T00:00:00Z", payload)
        rules = [{**r, "selectors_complete": r["details"]["selectors_complete"]} for r in sections["policy"]]
        self.assertEqual(evaluate_policy(rules, "deny", "10.60.1.5", "10.60.2.10", "tcp", 443, complete=True)["decision"], "allow")
        blocked = evaluate_policy(rules, "deny", "10.60.1.5", "10.60.2.10", "tcp", 23, complete=True)
        self.assertEqual((blocked["decision"], blocked["rule_id"]), ("deny", "rule-drop-telnet"))


if __name__ == "__main__":
    unittest.main()
