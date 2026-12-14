"""End-to-end adapter -> normalized ingestion -> routing audit -> HTTP API tests
for Cisco ACI Border Leaf (iBGP + OSPF) <-> Palo Alto PAN-OS Firewall.
"""
import unittest
import xml.etree.ElementTree as ET
from uuid import uuid4

from fastapi.testclient import TestClient

from navis_api.main import app
from navis_api.normalized_adapter import normalize
from navis_common.aci_adapter import translate_inventory
from navis_common.aci_routing import translate_aci_control_plane
from navis_common.auth import Principal
from navis_common.paloalto_routing import translate_control_plane, translate_routing
from navis_common.routing_audit import audit_routing


PANOS_CONFIG_XML = """<response status="success"><result><config version="11.1">
  <devices><entry name="localhost.localdomain">
    <network>
      <profiles>
        <bfd-profile>
          <entry name="bfd-2s">
            <min-tx-interval>500</min-tx-interval>
            <min-rx-interval>500</min-rx-interval>
            <detection-multiplier>4</detection-multiplier>
          </entry>
        </bfd-profile>
      </profiles>
      <interface>
        <ethernet>
          <entry name="ethernet1/1">
            <layer3>
              <units>
                <entry name="ethernet1/1.100">
                  <tag>100</tag>
                  <mtu>1500</mtu>
                  <ip><entry name="10.0.0.2/30"/></ip>
                </entry>
              </units>
            </layer3>
          </entry>
        </ethernet>
      </interface>
      <virtual-router>
        <entry name="vr-prod">
          <interface><member>ethernet1/1.100</member></interface>
          <admin-dists><static>10</static><ebgp>20</ebgp><ibgp>200</ibgp><ospf-int>30</ospf-int><ospf-ext>110</ospf-ext></admin-dists>
          <protocol>
            <bgp>
              <enable>yes</enable>
              <local-as>65001</local-as>
              <router-id>192.0.2.2</router-id>
              <routing-options>
                <graceful-restart>
                  <enable>yes</enable>
                  <stale-route-time>120</stale-route-time>
                  <local-restart-time>120</local-restart-time>
                </graceful-restart>
              </routing-options>
              <peer-group>
                <entry name="aci-ibgp">
                  <enable>yes</enable>
                  <type><ibgp><export-nexthop>use-self</export-nexthop></ibgp></type>
                  <peer>
                    <entry name="aci-bl-101">
                      <enable>yes</enable>
                      <peer-as>65001</peer-as>
                      <local-address><interface>ethernet1/1.100</interface><ip>10.0.0.2/30</ip></local-address>
                      <peer-address><ip>10.0.0.1</ip></peer-address>
                      <connection-options>
                        <keep-alive-interval>5</keep-alive-interval>
                        <hold-time>15</hold-time>
                      </connection-options>
                      <bfd><profile>bfd-2s</profile></bfd>
                    </entry>
                  </peer>
                </entry>
              </peer-group>
            </bgp>
            <ospf>
              <enable>yes</enable>
              <router-id>192.0.2.2</router-id>
              <area>
                <entry name="0.0.0.0">
                  <interface>
                    <entry name="ethernet1/1.100">
                      <enable>yes</enable>
                      <metric>10</metric>
                      <timing><hello-interval>10</hello-interval><dead-counts>4</dead-counts></timing>
                      <link-type><p2p/></link-type>
                    </entry>
                  </interface>
                </entry>
              </area>
            </ospf>
          </protocol>
        </entry>
      </virtual-router>
    </network>
    <vsys>
      <entry name="vsys1">
        <import><network><interface><member>ethernet1/1.100</member></interface></network></import>
        <zone><entry name="inside"><network><layer3><member>ethernet1/1.100</member></layer3></network></entry></zone>
      </entry>
    </vsys>
  </entry></devices>
</config></result></response>"""

PANOS_BGP_PEER_XML = """<response status="success"><result>
  <entry>
    <virtual-router>vr-prod</virtual-router>
    <peer-address>10.0.0.1</peer-address>
    <status>Established</status>
    <keepalive>5</keepalive>
    <holdtime>15</holdtime>
    <graceful-restart>no</graceful-restart>
  </entry>
</result></response>"""

PANOS_BFD_SESSION_XML = """<response status="success"><result>
  <entry>
    <virtual-router>vr-prod</virtual-router>
    <remote-ip>10.0.0.1</remote-ip>
    <state>Down</state>
  </entry>
</result></response>"""

PANOS_ROUTES_XML = """<response status="success"><result>
  <entry><virtual-router>vr-prod</virtual-router><destination>10.50.0.0/16</destination><nexthop>10.0.0.1</nexthop><interface>ethernet1/1.100</interface><flags>A O</flags><metric>10</metric></entry>
</result></response>"""


class AciPaloAltoEndToEndTests(unittest.TestCase):
    def test_aci_border_leaf_and_paloalto_adapters_feed_routing_audit(self):
        # 1. Translate Cisco ACI Border Leaf APIC export
        aci_pages = {
            "bgpCtxPol": [[{"bgpCtxPol": {"attributes": {"dn": "uni/tn-prod/bgpCtxP-default", "name": "default", "kaIntvl": "66", "holdIntvl": "200", "staleIntvl": "300", "grCtrl": "helper"}}}]],
            "bgpInst": [[{"bgpInst": {"attributes": {"dn": "topology/pod-1/node-101/sys/bgp/inst", "asn": "65001"}}}]],
            "bgpDom": [[{"bgpDom": {"attributes": {"dn": "topology/pod-1/node-101/sys/bgp/inst/dom-[tn-prod:vrf-prod]", "name": "tn-prod:vrf-prod", "rtrId": "192.0.2.1", "kaIntvl": "66", "holdIntvl": "200", "staleIntvl": "300", "grCtrl": "helper"}}}]],
            "bgpPeer": [[{"bgpPeer": {"attributes": {"dn": "topology/pod-1/node-101/sys/bgp/inst/dom-[tn-prod:vrf-prod]/peer-[10.0.0.2]", "addr": "10.0.0.2", "asn": "65001", "srcIf": "vlan100", "srcIfIp": "10.0.0.1", "cfgKaIntvl": "66", "cfgHoldIntvl": "200", "operKaIntvl": "5", "operHoldIntvl": "15", "operSt": "established", "grNegotiated": "no", "nhSelf": "no"}}}]],
            "ospfIf": [[{"ospfIf": {"attributes": {"dn": "topology/pod-1/node-101/sys/ospf/inst-default/dom-[tn-prod:vrf-prod]/if-[vlan100]", "id": "vlan100", "area": "0.0.0.0", "cost": "10", "helloIntvl": "10", "deadIntvl": "40", "nwT": "p2p"}}}]],
            "uribv4Route": [[{"uribv4Route": {"attributes": {"dn": "topology/pod-1/node-101/sys/uribv4/dom-[tn-prod:vrf-prod]/db-rt/rt-[10.50.0.0/16]", "prefix": "10.50.0.0/16"}}}]],
            "uribv4Nexthop": [[
                {"uribv4Nexthop": {"attributes": {"dn": "topology/pod-1/node-101/sys/uribv4/dom-[tn-prod:vrf-prod]/db-rt/rt-[10.50.0.0/16]/nh-[vlan100]-[10.0.0.2/32]-[tn-prod:vrf-prod]", "addr": "10.0.0.2", "if": "vlan100", "routeType": "ospf", "pref": "110", "metric": "10", "active": "yes"}}},
                {"uribv4Nexthop": {"attributes": {"dn": "topology/pod-1/node-101/sys/uribv4/dom-[tn-prod:vrf-prod]/db-rt/rt-[10.50.0.0/16]/nh-[vlan100]-[10.0.0.2/32]-[ibgp]", "addr": "10.0.0.2", "if": "vlan100", "routeType": "ibgp", "pref": "200", "metric": "0", "active": "no"}}},
            ]],
        }
        aci_inv = translate_inventory({"fabric_id": "fab1", "collected_at": "2026-12-14T00:00:00Z"}, aci_pages)
        aci_cp = translate_aci_control_plane(aci_inv)["topology/pod-1/node-101"]

        # Validate ACI output through normalized_adapter!
        aci_protos = normalize("routing_protocol", {"entries": aci_cp["routing_protocols"]})
        aci_routes = normalize("route", {"table_kind": "full_rib", "entries": aci_cp["routes"]})

        # 2. Translate Palo Alto PAN-OS XML export
        root = ET.fromstring(PANOS_CONFIG_XML)
        device = root.find(".//devices/entry[@name='localhost.localdomain']")
        scope = device.find("vsys/entry[@name='vsys1']")
        zones = [{"name": "inside", "interfaces": ["ethernet1/1.100"]}]
        pa_ifaces, pa_routes_raw, _, _ = translate_routing(device, scope, zones, routes_xml=PANOS_ROUTES_XML)
        pa_protos_raw, pa_bfds_raw = translate_control_plane(
            device, scope, zones, bgp_peer_xml=PANOS_BGP_PEER_XML, bfd_session_xml=PANOS_BFD_SESSION_XML,
        )

        # Validate Palo Alto output through normalized_adapter!
        pa_ifaces_norm = normalize("interface", {"entries": pa_ifaces})
        pa_protos = normalize("routing_protocol", {"entries": pa_protos_raw})
        pa_bfds = normalize("bfd", {"entries": pa_bfds_raw})
        pa_routes = normalize("route", {"table_kind": "full_rib", "entries": pa_routes_raw})

        # 3. Feed both into Navis routing audit engine
        snapshot = {
            "devices": {
                "aci-bl-101": {
                    "name": "aci-bl-101", "vendor": "cisco", "platform": "aci", "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "vlan100", "native_id": "vlan100", "kind": "vlan", "vrf": "tn-prod:vrf-prod", "addresses": ["10.0.0.1/30"], "config": {"ip_mtu": 1500}}],
                    "routes": aci_routes,
                    "routing_protocols": aci_protos,
                    "bfd_sessions": aci_cp["bfd_sessions"],
                },
                "pa-fw-01": {
                    "name": "pa-fw-01", "vendor": "paloalto", "platform": "panos", "role": "stateful_firewall", "ha_mode": "active_passive",
                    "route_table_kind": "full_rib",
                    "interfaces": pa_ifaces_norm,
                    "routes": pa_routes,
                    "routing_protocols": pa_protos,
                    "bfd_sessions": pa_bfds,
                },
            },
            "links": [{"device_a": "aci-bl-101", "interface_a": "vlan100", "device_b": "pa-fw-01", "interface_b": "ethernet1/1.100"}],
        }
        report = audit_routing(snapshot)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("RT_EFFECTIVE_DETECT_ASYMMETRY", codes)
        self.assertIn("RT_BFD_ONE_SIDED", codes)
        self.assertIn("RT_IBGP_OVERRIDDEN_BY_OSPF", codes)
        self.assertIn("RT_PROTOCOL_CONFLICT_SAME_LINK", codes)
        self.assertIn("RT_IBGP_NEXT_HOP_SELF_MISSING", codes)
        self.assertIn("RT_GR_STALE_TIMER_EXCESSIVE", codes)

    def test_routing_audit_http_endpoints(self):
        build_id = str(uuid4())
        audit_id = str(uuid4())
        scopes = {"analysis:run", "analysis:read"}

        class Verifier:
            def verify(self, token):
                return Principal(subject="test", issuer="test", scopes=frozenset(scopes)) if token == "tok" else None

        class FakeAuditService:
            def run(self, req, principal):
                return {"audit_id": audit_id, "graph_build_id": str(req.graph_build_id), "profile": req.profile, "summary": {"total_findings": 0}, "peer_pairs": [], "findings": []}

            def get(self, aid, principal):
                return {"audit_id": str(aid), "graph_build_id": build_id, "profile": "enterprise_default", "summary": {"total_findings": 0}, "peer_pairs": [], "findings": []}

            def latest_for_build(self, bid, principal):
                return {"audit_id": audit_id, "graph_build_id": str(bid), "profile": "enterprise_default", "summary": {"total_findings": 0}, "peer_pairs": [], "findings": []}

        orig_v, orig_a = app.state.token_verifier, app.state.routing_audits
        try:
            app.state.token_verifier = Verifier()
            app.state.routing_audits = FakeAuditService()
            client = TestClient(app)
            headers = {"Authorization": "Bearer tok"}
            self.assertEqual(client.post("/v1/routing-audits", json={"graph_build_id": build_id}).status_code, 401)
            res = client.post("/v1/routing-audits", headers=headers, json={"graph_build_id": build_id, "profile": "enterprise_default"})
            self.assertEqual(res.status_code, 201)
            self.assertEqual(res.json()["audit_id"], audit_id)
            self.assertEqual(client.get(f"/v1/routing-audits/{audit_id}", headers=headers).status_code, 200)
            self.assertEqual(client.get(f"/v1/topologies/{build_id}/routing-audit", headers=headers).status_code, 200)
            self.assertEqual(client.get("/v1/routing-audits/not-a-uuid", headers=headers).status_code, 422)
            self.assertEqual(client.post("/v1/routing-audits", headers=headers, json={"profile": "enterprise_default"}).status_code, 422)
            scopes.remove("analysis:run")
            self.assertEqual(client.post("/v1/routing-audits", headers=headers, json={"graph_build_id": build_id}).status_code, 403)
            client.close()
        finally:
            app.state.token_verifier = orig_v
            app.state.routing_audits = orig_a


if __name__ == "__main__":
    unittest.main()
