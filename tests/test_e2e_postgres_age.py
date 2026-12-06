"""Live end-to-end tests against PostgreSQL + Apache AGE via HTTP API only.

Skipped unless NAVIS_TEST_DATABASE_URL is set to a migrated PostgreSQL/AGE database.
"""
import hashlib
import os
import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import psycopg
from fastapi.testclient import TestClient

from navis_api import normalized_adapter
from navis_api.main import app


DSN = os.environ.get("NAVIS_TEST_DATABASE_URL")


@unittest.skipUnless(DSN, "Requires a migrated test PostgreSQL+AGE database (NAVIS_TEST_DATABASE_URL)")
class LivePostgresAgeE2ETests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._prev_env = {k: os.environ.get(k) for k in (
            "NAVIS_DATABASE_URL", "NAVIS_AUTH_MODE", "NAVIS_LOCAL_TOKEN",
            "NAVIS_LOCAL_ISSUER", "NAVIS_LOCAL_SUBJECT", "NAVIS_LOCAL_SCOPES",
        )}
        cls.token = "e2e-live-test-token-" + uuid4().hex
        os.environ["NAVIS_DATABASE_URL"] = DSN
        os.environ["NAVIS_AUTH_MODE"] = "local"
        os.environ["NAVIS_LOCAL_TOKEN"] = cls.token
        os.environ["NAVIS_LOCAL_ISSUER"] = "navis-local"
        os.environ["NAVIS_LOCAL_SUBJECT"] = "local-test"
        os.environ["NAVIS_LOCAL_SCOPES"] = "inventory:write graph:read analysis:run analysis:read"
        cls.headers = {"Authorization": f"Bearer {cls.token}"}
        cls._client_cm = TestClient(app)
        cls.client = cls._client_cm.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls._client_cm.__exit__(None, None, None)
        for k, v in cls._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _provision_namespace(self, devices):
        namespace = f"e2e-{uuid4().hex[:8]}"
        source_id = uuid4()
        digest = hashlib.sha256(Path(normalized_adapter.__file__).read_bytes()).digest()
        device_ids = {}
        with psycopg.connect(DSN) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO navis.source_system(id, namespace, kind, name) VALUES (%s, %s, 'collector', 'E2E Test')",
                (source_id, namespace),
            )
            cur.execute(
                "SELECT id FROM navis.api_consumer WHERE issuer='navis-local' AND subject_or_client_id='local-test'"
            )
            row = cur.fetchone()
            if row:
                consumer_id = row[0]
            else:
                consumer_id = uuid4()
                cur.execute(
                    """INSERT INTO navis.api_consumer(id, issuer, subject_or_client_id, name, status, identity_source_system_id)
                       VALUES (%s, 'navis-local', 'local-test', 'E2E Local', 'active', %s)""",
                    (consumer_id, source_id),
                )
            cur.execute(
                """INSERT INTO navis.consumer_data_scope(id, api_consumer_id, source_system_id, permissions)
                   VALUES (%s, %s, %s, '["inventory:write", "graph:read", "analysis:run", "analysis:read"]'::jsonb)""",
                (uuid4(), consumer_id, source_id),
            )
            cur.execute(
                """SELECT 1 FROM navis.adapter_artifact
                   WHERE product='navis' AND version='1' AND artifact_name='normalized_adapter.py' AND digest=%s AND status='approved'""",
                (digest,),
            )
            if not cur.fetchone():
                cur.execute(
                    """INSERT INTO navis.adapter_artifact(id, product, version, artifact_name, digest_algorithm, digest, status, approved_at, approved_by)
                       VALUES (%s, 'navis', '1', 'normalized_adapter.py', 'sha256', %s, 'approved', now(), 'e2e-test')""",
                    (uuid4(), digest),
                )
            for vendor, platform, display_name, ext_id in devices:
                dev_id = uuid4()
                device_ids[ext_id] = str(dev_id)
                cur.execute(
                    """INSERT INTO navis.device(id, vendor, platform, display_name, first_seen_at, last_seen_at)
                       VALUES (%s, %s, %s, %s, now(), now())""",
                    (dev_id, vendor, platform, display_name),
                )
                cur.execute(
                    """INSERT INTO navis.device_identity_mapping(id, device_id, source_system_id, external_id, provenance, object_class, valid_from)
                       VALUES (%s, %s, %s, %s, 'operator', 'device', now() - interval '1 day')""",
                    (uuid4(), dev_id, source_id, ext_id),
                )
        return namespace, device_ids

    def _ingest(self, namespace, external_id, data_type, payload, *, adapter_name="navis", input_format="normalized-json", format_version="1", completeness="complete"):
        body = {
            "source": {"namespace": namespace, "external_device_id": external_id},
            "adapter": {"name": adapter_name, "input_format": input_format, "format_version": format_version},
            "data_type": data_type,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "completeness": completeness,
            "payload": payload,
        }
        resp = self.client.post("/v1/ingestions", json=body, headers=self.headers)
        self.assertEqual(resp.status_code, 202, f"Ingestion failed ({external_id}/{data_type}): {resp.text}")
        return resp.json()

    def _trace(self, namespace, source, destination, protocol, port):
        resp = self.client.post("/v1/traces", json={
            "namespace": namespace,
            "source": source,
            "destination": destination,
            "protocol": protocol,
            "destination_port": port,
        }, headers=self.headers)
        self.assertEqual(resp.status_code, 200, f"Trace failed: {resp.text}")
        return resp.json()["results"][0]

    def test_pure_api_three_hop_subnets_ranges_acl_firewall_and_router_blocks(self):
        ns, ids = self._provision_namespace([
            ("cisco", "ios-xe", "RTR-EDGE-01", "rtr-edge-01"),
            ("paloalto", "pan-os", "FW-DC-01", "fw-dc-01"),
            ("cisco", "ios-xe", "RTR-DB-01", "rtr-db-01"),
        ])

        # RTR-EDGE-01: interfaces, routes (including discard), outbound ACL blocking tcp/23, empty NAT.
        self._ingest(ns, "rtr-edge-01", "interface", {"entries": [
            {"name": "Gi0/0", "native_id": "Gi0/0", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["10.10.1.1/24"]},
            {"name": "Gi0/1", "native_id": "Gi0/1", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["172.16.12.1/30"]},
        ]})
        self._ingest(ns, "rtr-edge-01", "route", {"table_kind": "installed", "entries": [
            {"vrf": "default", "destination": "10.10.1.0/24", "next_hop": None, "interface": "Gi0/0", "route_type": "connected"},
            {"vrf": "default", "destination": "172.16.12.0/30", "next_hop": None, "interface": "Gi0/1", "route_type": "connected"},
            {"vrf": "default", "destination": "10.20.1.0/24", "next_hop": "172.16.12.2", "interface": "Gi0/1", "route_type": "forward"},
            {"vrf": "default", "destination": "10.99.99.0/24", "next_hop": None, "interface": None, "route_type": "discard"},
        ]})
        self._ingest(ns, "rtr-edge-01", "policy", {"entries": [
            {
                "enforcement_point": "ACL-EDGE-OUT", "rule_set": "EDGE-OUT-ACL", "default_action": "allow",
                "rule_id": "acl-deny-telnet", "position": 10, "action": "deny", "enabled": True,
                "details": {"statefulness": "stateless", "interface_condition": {"native_id": "Gi0/1", "direction": "out", "ip_version": 4}},
                "selectors": [
                    {"role": "source", "kind": "address", "value": "10.10.1.0/24", "negated": False},
                    {"role": "destination", "kind": "any", "value": None, "negated": False},
                    {"role": "service", "kind": "service", "value": {"protocol": "tcp", "destination_port_start": 23, "destination_port_end": 23}, "negated": False},
                ],
            },
            {
                "enforcement_point": "ACL-EDGE-OUT", "rule_set": "EDGE-OUT-ACL", "default_action": "allow",
                "rule_id": "acl-permit-all", "position": 20, "action": "allow", "enabled": True,
                "details": {"statefulness": "stateless", "interface_condition": {"native_id": "Gi0/1", "direction": "out", "ip_version": 4}},
                "selectors": [
                    {"role": "source", "kind": "any", "value": None, "negated": False},
                    {"role": "destination", "kind": "any", "value": None, "negated": False},
                    {"role": "service", "kind": "any", "value": None, "negated": False},
                ],
            },
        ]})
        self._ingest(ns, "rtr-edge-01", "nat", {"entries": []})

        # FW-DC-01: interfaces, zones, routes, unified endpoint_groups + IP range policy rules, empty NAT.
        self._ingest(ns, "fw-dc-01", "interface", {"entries": [
            {"name": "ethernet1/1", "native_id": "ethernet1/1", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["172.16.12.2/30"]},
            {"name": "ethernet1/2", "native_id": "ethernet1/2", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["172.16.23.1/30"]},
        ]})
        self._ingest(ns, "fw-dc-01", "security_zone", {"entries": [
            {"enforcement_point": "FW-DC-01-POLICY", "zone": "APP", "interfaces": ["ethernet1/1"]},
            {"enforcement_point": "FW-DC-01-POLICY", "zone": "DB", "interfaces": ["ethernet1/2"]},
        ]})
        self._ingest(ns, "fw-dc-01", "route", {"table_kind": "installed", "entries": [
            {"vrf": "default", "destination": "10.10.1.0/24", "next_hop": "172.16.12.1", "interface": "ethernet1/1", "route_type": "forward"},
            {"vrf": "default", "destination": "10.20.1.0/24", "next_hop": "172.16.23.2", "interface": "ethernet1/2", "route_type": "forward"},
        ]})
        self._ingest(ns, "fw-dc-01", "policy", {
            "endpoint_groups": {"EPG-APP": ["10.10.1.0/24"], "EPG-DB": ["10.20.1.0/24"]},
            "service_groups": {"HTTPS": [{"protocol": "tcp", "destination_port_start": 443, "destination_port_end": 443}]},
            "entries": [
                {
                    "enforcement_point": "FW-DC-01-POLICY", "rule_set": "security-rules", "default_action": "deny",
                    "rule_id": "allow-app-to-db-https", "position": 1, "action": "allow", "enabled": True,
                    "details": {"statefulness": "stateful"},
                    "selectors": [
                        {"role": "source_zone", "kind": "zone", "value": "APP", "negated": False},
                        {"role": "destination_zone", "kind": "zone", "value": "DB", "negated": False},
                        {"role": "source", "kind": "endpoint_group", "value": "EPG-APP", "negated": False},
                        {"role": "destination", "kind": "endpoint_group", "value": "EPG-DB", "negated": False},
                        {"role": "service", "kind": "service_group", "value": "HTTPS", "negated": False},
                    ],
                },
                {
                    "enforcement_point": "FW-DC-01-POLICY", "rule_set": "security-rules", "default_action": "deny",
                    "rule_id": "deny-ssh-to-db", "position": 2, "action": "deny", "enabled": True,
                    "details": {"statefulness": "stateful"},
                    "selectors": [
                        {"role": "source_zone", "kind": "zone", "value": "APP", "negated": False},
                        {"role": "destination_zone", "kind": "zone", "value": "DB", "negated": False},
                        {"role": "source", "kind": "endpoint_group", "value": "EPG-APP", "negated": False},
                        {"role": "destination", "kind": "endpoint_group", "value": "EPG-DB", "negated": False},
                        {"role": "service", "kind": "service", "value": {"protocol": "tcp", "destination_port_start": 22, "destination_port_end": 22}, "negated": False},
                    ],
                },
            ],
        })
        self._ingest(ns, "fw-dc-01", "nat", {"entries": []})

        # RTR-DB-01: interfaces, routes, empty policy (no ACLs), empty NAT.
        self._ingest(ns, "rtr-db-01", "interface", {"entries": [
            {"name": "Gi0/0", "native_id": "Gi0/0", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["172.16.23.2/30"]},
            {"name": "Gi0/1", "native_id": "Gi0/1", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["10.20.1.1/24"]},
        ]})
        self._ingest(ns, "rtr-db-01", "route", {"table_kind": "installed", "entries": [
            {"vrf": "default", "destination": "10.20.1.0/24", "next_hop": None, "interface": "Gi0/1", "route_type": "connected"},
            {"vrf": "default", "destination": "10.10.1.0/24", "next_hop": "172.16.23.1", "interface": "Gi0/0", "route_type": "forward"},
        ]})
        self._ingest(ns, "rtr-db-01", "policy", {"entries": []})
        self._ingest(ns, "rtr-db-01", "nat", {"entries": []})

        # Verified topology links via API (after interfaces exist).
        topo_pre = self.client.post("/v1/topologies", json={"namespace": ns}, headers=self.headers)
        self.assertEqual(topo_pre.status_code, 201, topo_pre.text)
        self._ingest(ns, "fw-dc-01", "topology", {"links": [
            {"source_device": "rtr-edge-01", "source_interface": "Gi0/1", "target_device": "fw-dc-01", "target_interface": "ethernet1/1", "origin": "manual"},
            {"source_device": "fw-dc-01", "source_interface": "ethernet1/2", "target_device": "rtr-db-01", "target_interface": "Gi0/0", "origin": "manual"},
        ]})

        # 1. Host inside connected subnet -> Host inside connected subnet, ALLOWED tcp/443
        allow_host = self._trace(ns, "10.10.1.10", "10.20.1.20", "tcp", 443)
        self.assertEqual(allow_host["status"], "allowed")
        self.assertEqual([h["name"] for h in allow_host["hops"]], ["RTR-EDGE-01", "FW-DC-01", "RTR-DB-01"])

        # 2. CIDR subnet -> CIDR subnet, ALLOWED tcp/443
        allow_cidr = self._trace(ns, "10.10.1.0/24", "10.20.1.0/24", "tcp", 443)
        self.assertEqual(allow_cidr["status"], "allowed")

        # 3. IP range -> IP range, ALLOWED tcp/443
        allow_range = self._trace(ns, "10.10.1.10-10.10.1.20", "10.20.1.10-10.20.1.20", "tcp", 443)
        self.assertEqual(allow_range["status"], "allowed")

        # 4. Explicit Firewall deny rule (tcp/22) for host, subnet, and range
        for src, dst in [("10.10.1.10", "10.20.1.20"), ("10.10.1.0/24", "10.20.1.0/24"), ("10.10.1.10-10.10.1.20", "10.20.1.20")]:
            blocked_fw = self._trace(ns, src, dst, "tcp", 22)
            self.assertEqual(blocked_fw["status"], "blocked")
            self.assertEqual(blocked_fw["verdict"]["blocking_point"], ids["fw-dc-01"])
            self.assertEqual(blocked_fw["verdict"]["rule_id"], "deny-ssh-to-db")
            rec = blocked_fw["hops"][-1]["recommendations"][0]
            self.assertEqual((rec["source_zone"], rec["destination_zone"]), ("APP", "DB"))

        # 5. Firewall default deny (tcp/3306)
        blocked_default = self._trace(ns, "10.10.1.10-10.10.1.20", "10.20.1.20", "tcp", 3306)
        self.assertEqual(blocked_default["status"], "blocked")
        self.assertEqual(blocked_default["verdict"]["blocking_point"], ids["fw-dc-01"])
        self.assertEqual(blocked_default["verdict"]["reason"], "rule set default")

        # 6. Router ACL block on RTR-EDGE-01 (tcp/23) stops BEFORE firewall!
        blocked_acl = self._trace(ns, "10.10.1.10", "10.20.1.20", "tcp", 23)
        self.assertEqual(blocked_acl["status"], "blocked")
        self.assertEqual(blocked_acl["verdict"]["blocking_point"], ids["rtr-edge-01"])
        self.assertEqual(blocked_acl["verdict"]["rule_id"], "acl-deny-telnet")
        self.assertEqual([h["name"] for h in blocked_acl["hops"]], ["RTR-EDGE-01"])

        # 7. Router discard/Null0 route block on RTR-EDGE-01
        blocked_discard = self._trace(ns, "10.10.1.10", "10.99.99.5", "tcp", 443)
        self.assertEqual(blocked_discard["status"], "blocked")
        self.assertEqual(blocked_discard["verdict"]["blocking_point"], ids["rtr-edge-01"])
        self.assertEqual(blocked_discard["verdict"]["rule_id"], "10.99.99.0/24")

        # 8. Router no-route block on RTR-EDGE-01
        blocked_noroute = self._trace(ns, "10.10.1.10", "198.51.100.99", "tcp", 443)
        self.assertEqual(blocked_noroute["status"], "blocked")
        self.assertEqual(blocked_noroute["verdict"]["blocking_point"], ids["rtr-edge-01"])
        self.assertEqual(blocked_noroute["verdict"]["reason"], "no matching installed route on router")

    def test_native_vendor_ingestion_e2e_aci_nsx_paloalto_checkpoint(self):
        # 1. Cisco ACI native APIC class_pages -> EPGs + Contracts -> live trace
        ns_aci, ids_aci = self._provision_namespace([("cisco", "aci", "ACI-FABRIC-1", "aci-fabric-1")])
        self._ingest(ns_aci, "aci-fabric-1", "device", {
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
        }, adapter_name="aci", input_format="apic-json", format_version="1")
        self._ingest(ns_aci, "aci-fabric-1", "nat", {"entries": []})
        aci_ok = self._trace(ns_aci, "10.30.1.10", "10.30.2.20", "tcp", 8443)
        self.assertEqual(aci_ok["status"], "allowed")
        aci_blocked = self._trace(ns_aci, "10.30.1.10", "10.30.2.20", "tcp", 22)
        self.assertEqual(aci_blocked["status"], "blocked")
        self.assertEqual(aci_blocked["verdict"]["blocking_point"], ids_aci["aci-fabric-1"])

        # 2. VMware NSX native Policy DFW groups & rules -> live trace
        ns_nsx, ids_nsx = self._provision_namespace([("vmware", "nsx", "NSX-DFW-01", "nsx-dfw-01")])
        self._ingest(ns_nsx, "nsx-dfw-01", "interface", {"entries": [
            {"name": "seg-web", "native_id": "seg-web", "kind": "virtual", "vrf": "default", "operational_state": "up", "addresses": ["10.40.1.1/24"]},
            {"name": "seg-db", "native_id": "seg-db", "kind": "virtual", "vrf": "default", "operational_state": "up", "addresses": ["10.40.2.1/24"]},
        ]})
        self._ingest(ns_nsx, "nsx-dfw-01", "route", {"table_kind": "installed", "entries": [
            {"vrf": "default", "destination": "10.40.1.0/24", "next_hop": None, "interface": "seg-web", "route_type": "connected"},
            {"vrf": "default", "destination": "10.40.2.0/24", "next_hop": None, "interface": "seg-db", "route_type": "connected"},
        ]})
        self._ingest(ns_nsx, "nsx-dfw-01", "policy", {
            "manager_id": "nsx-01", "domain": "default",
            "collection": {
                "groups": [
                    {"path": "/infra/domains/default/groups/web", "expression": [{"resource_type": "IPAddressExpression", "ip_addresses": ["10.40.1.0/24"]}]},
                    {"path": "/infra/domains/default/groups/db", "expression": [{"resource_type": "IPAddressExpression", "ip_addresses": ["10.40.2.10-10.40.2.20"]}]},
                ],
                "services": [
                    {"path": "/infra/services/RDP", "service_entries": [{"resource_type": "L4PortSetServiceEntry", "l4_protocol": "TCP", "destination_ports": ["3389"]}]},
                ],
                "security_policies": [{
                    "path": "/infra/domains/default/security-policies/app", "category": "Application", "sequence_number": 10, "stateful": True,
                    "rules": [{"path": "/infra/domains/default/security-policies/app/rules/drop-rdp", "sequence_number": 1,
                               "source_groups": ["/infra/domains/default/groups/web"],
                               "destination_groups": ["/infra/domains/default/groups/db"],
                               "services": ["/infra/services/RDP"], "action": "DROP"}],
                }],
            },
        }, adapter_name="nsx", input_format="nsx-policy-json", format_version="1")
        nsx_blocked = self._trace(ns_nsx, "10.40.1.10", "10.40.2.15", "tcp", 3389)
        self.assertEqual(nsx_blocked["status"], "blocked")
        self.assertEqual(nsx_blocked["verdict"]["blocking_point"], ids_nsx["nsx-dfw-01"])
        self.assertIn("drop-rdp", nsx_blocked["verdict"]["rule_id"])

        # 3. Palo Alto PAN-OS native XML single-shot device bundle -> live trace
        ns_pa, ids_pa = self._provision_namespace([("paloalto", "pan-os", "PA-DC-01", "pa-dc-01")])
        pa_xml = """<config><devices><entry name="localhost.localdomain">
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
            <entry name="tcp-22"><protocol><tcp><port>22</port></tcp></protocol></entry>
          </service>
          <rulebase><security><rules>
            <entry name="deny-ssh"><from><member>trust</member></from><to><member>dmz</member></to>
              <source><member>net-trust</member></source><destination><member>net-dmz</member></destination>
              <application><member>any</member></application><service><member>tcp-22</member></service><action>deny</action></entry>
          </rules></security></rulebase>
        </entry></vsys></entry></devices></config>"""
        self._ingest(ns_pa, "pa-dc-01", "device", {"xml": pa_xml, "serial": "PA-DC-01"}, adapter_name="paloalto", input_format="panos-xml", format_version="1")
        pa_blocked = self._trace(ns_pa, "10.50.1.10", "10.50.2.20", "tcp", 22)
        self.assertEqual(pa_blocked["status"], "blocked")
        self.assertEqual(pa_blocked["verdict"]["blocking_point"], ids_pa["pa-dc-01"])
        self.assertEqual(pa_blocked["verdict"]["rule_id"], "deny-ssh")

        # 4. Check Point native Management API collection -> live trace
        ns_cp, ids_cp = self._provision_namespace([("checkpoint", "gaia", "CP-GW-01", "cp-gw-01")])
        self._ingest(ns_cp, "cp-gw-01", "interface", {"entries": [
            {"name": "eth0", "native_id": "eth0", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["10.60.1.1/24"]},
            {"name": "eth1", "native_id": "eth1", "kind": "physical", "vrf": "default", "operational_state": "up", "addresses": ["10.60.2.1/24"]},
        ]})
        self._ingest(ns_cp, "cp-gw-01", "route", {"table_kind": "installed", "entries": [
            {"vrf": "default", "destination": "10.60.1.0/24", "next_hop": None, "interface": "eth0", "route_type": "connected"},
            {"vrf": "default", "destination": "10.60.2.0/24", "next_hop": None, "interface": "eth1", "route_type": "connected"},
        ]})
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
            {"uid": "svc-23", "name": "telnet", "type": "service-tcp", "port": "23"},
            {"uid": "act-drop", "name": "Drop", "type": "RulebaseAction"},
        ]
        rules_raw = [
            {"uid": "rule-drop-telnet", "name": "drop-telnet", "type": "access-rule", "enabled": True,
             "source": ["obj-src"], "destination": ["grp-dst"], "service": ["svc-23"], "action": "act-drop",
             "install-on": ["gw-1"], "vpn": ["obj-any"], "time": ["obj-any"], "content": ["obj-any"]},
        ]
        self._ingest(ns_cp, "cp-gw-01", "policy", {
            "management_id": "cp-mgmt-1", "package_uid": "pkg-1", "gateway_uid": "gw-1",
            "collection": {
                "objects": paged("objects", objects),
                "gateways": paged("objects", [gateway]),
                "packages": paged("packages", [package]),
                "package_details": {"pkg-1": package},
                "layers": [{"uid": "layer-1", "type": "access-layer", "domain": domain, "implicit-cleanup-action": "drop"}],
                "rulebases": {"layer-1": paged("rulebase", rules_raw, uid="layer-1")},
            },
        }, adapter_name="checkpoint", input_format="checkpoint-mgmt-json", format_version="1")
        cp_blocked = self._trace(ns_cp, "10.60.1.5", "10.60.2.10", "tcp", 23)
        self.assertEqual(cp_blocked["status"], "blocked")
        self.assertEqual(cp_blocked["verdict"]["blocking_point"], ids_cp["cp-gw-01"])
        self.assertEqual(cp_blocked["verdict"]["rule_id"], "rule-drop-telnet")


if __name__ == "__main__":
    unittest.main()
