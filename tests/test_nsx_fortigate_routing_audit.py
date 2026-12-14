"""End-to-end routing control-plane tests for VMware NSX-T Tier-0 <-> Fortinet FortiGate."""
import unittest

from navis_api.normalized_adapter import normalize
from navis_common.fortigate_adapter import translate_export as translate_fgt_export
from navis_common.fortigate_routing import translate_fortigate_control_plane
from navis_common.nsx_routing import translate_nsx_tier0_routing
from navis_common.routing_audit import audit_routing


def _fgt_ok(results):
    return {"http_method": "GET", "status": "success", "vdom": "root", "serial": "FGT100F0001", "version": "v7.4.3", "results": results}


class NsxFortiGateRoutingAuditTests(unittest.TestCase):
    def test_nsx_tier0_vs_fortigate_ibgp_ospf_bfd_gr_and_static_shadow(self):
        # 1. VMware NSX-T Tier-0 export (180s hold, 600s GR stale timer, no BFD, MTU 9000, OSPF + iBGP + unfiltered redistribution)
        nsx_export = {
            "collected_at": "2026-12-14T00:00:00Z",
            "bfd_profiles": {"results": [{"id": "bfd-default", "path": "/infra/bfd-profiles/bfd-default", "interval": 500, "multiple": 3}]},
            "tier0s": {"results": [{"id": "t0-prod", "ha_mode": "ACTIVE_STANDBY"}]},
            "tier0_details": {
                "t0-prod": {
                    "interfaces": {"results": [{
                        "id": "uplink-fgt", "path": "/infra/tier-0s/t0-prod/locale-services/default/interfaces/uplink-fgt",
                        "subnets": [{"ip_addresses": ["10.30.0.1"], "prefix_len": 30}],
                        "mtu": 9000, "access_vlan_id": 300,
                    }]},
                    "locale_services": {"results": [{
                        "id": "default",
                        "route_redistribution_config": {
                            "bgp_enabled": True,
                            "ospf_enabled": True,
                            "redistribution_rules": [{"route_redistribution_types": ["TIER0_OSPF", "TIER0_BGP"]}],
                        },
                    }]},
                    "bgp": {
                        "enabled": True,
                        "local_as_num": 65001,
                        "ecmp": True,
                        "graceful_restart_config": {
                            "mode": "GR_AND_HELPER",
                            "timer": {"restart_timer": 180, "stale_route_timer": 600},
                        },
                    },
                    "bgp_neighbors": {"results": [{
                        "neighbor_address": "10.30.0.2",
                        "remote_as_num": 65001,
                        "source_addresses": ["10.30.0.1"],
                        "keep_alive_time": 60,
                        "hold_down_time": 180,
                        "bfd": {"enabled": False},
                        "password": "SUPERSECRET_NSX",
                    }]},
                    "bgp_neighbor_status": {"results": [{
                        "neighbor_address": "10.30.0.2",
                        "connection_state": "ESTABLISHED",
                        "negotiated_keep_alive_time": 5,
                        "negotiated_hold_down_time": 15,
                        "graceful_restart_negotiated": False,
                        "in_prefixes_count": 42,
                    }]},
                    "ospf": {"enabled": True, "graceful_restart_mode": "HELPER_ONLY"},
                    "ospf_areas": {"results": [{"id": "area-0", "path": "/infra/tier-0s/t0-prod/locale-services/default/ospf/areas/area-0", "area_id": "0.0.0.0"}]},
                    "ospf_interfaces": {"results": [{
                        "id": "ospf-uplink",
                        "interface_path": "/infra/tier-0s/t0-prod/locale-services/default/interfaces/uplink-fgt",
                        "area_path": "/infra/tier-0s/t0-prod/locale-services/default/ospf/areas/area-0",
                        "enabled": True, "network_type": "P2P", "hello_interval": 10, "dead_interval": 40, "cost": 10,
                    }]},
                    "routing_table": {"results": [
                        {"network": "10.70.0.0/16", "next_hop": "10.30.0.2", "interface": "uplink-fgt", "route_type": "OSPF", "admin_distance": 110, "metric": 10, "installed": True},
                        {"network": "10.70.0.0/16", "next_hop": "10.30.0.2", "interface": "uplink-fgt", "route_type": "BGP", "admin_distance": 200, "metric": 0, "installed": False},
                    ]},
                },
            },
        }
        nsx_t0 = translate_nsx_tier0_routing(nsx_export, tier0_id="t0-prod")["t0-prod"]
        nsx_ifaces = normalize("interface", {"entries": nsx_t0["interfaces"]})
        nsx_routes = normalize("route", {"table_kind": "full_rib", "entries": nsx_t0["routes"]})
        nsx_protos = normalize("routing_protocol", {"entries": nsx_t0["routing_protocols"]})
        nsx_bfds = normalize("bfd", {"entries": nsx_t0["bfd_sessions"]})
        self.assertNotIn("SUPERSECRET_NSX", str(nsx_protos))
        self.assertTrue(nsx_protos[0]["peers"][0]["auth"]["enabled"])

        # 2. Fortinet FortiGate VDOM export (BFD 500ms x 4 = 2s, BGP hold 15s, MTU 1500, OSPF + iBGP + untracked static shadowing BGP)
        fgt_export = {
            "device_id": "fgt-edge-01",
            "serial": "FGT100F0001",
            "version": "v7.4.3",
            "vdom": "root",
            "collected_at": "2026-12-14T00:00:00Z",
            "responses": {
                "cmdb/system/settings": _fgt_ok({"opmode": "nat", "ngfw-mode": "profile-based", "central-nat": "disable"}),
                "cmdb/system/interface": _fgt_ok([{
                    "name": "port1", "vdom": "root", "type": "physical", "mode": "static",
                    "ip": "10.30.0.2 255.255.255.252", "vrf": 0, "mtu": 1500,
                    "bfd": "enable", "bfd-desired-min-tx": 500, "bfd-required-min-rx": 500, "bfd-detect-mult": 4,
                }]),
                "cmdb/system/zone": _fgt_ok([]),
                "cmdb/firewall/address": _fgt_ok([]),
                "cmdb/firewall/addrgrp": _fgt_ok([]),
                "cmdb/firewall.service/custom": _fgt_ok([]),
                "cmdb/firewall.service/group": _fgt_ok([]),
                "cmdb/firewall/policy": _fgt_ok([]),
                "cmdb/firewall/vip": _fgt_ok([]),
                "cmdb/router/static": _fgt_ok([
                    {"seq-num": 1, "status": "enable", "dst": "10.88.0.0 255.255.0.0", "gateway": "10.30.0.1", "device": "port1", "distance": 10, "bfd": "disable"},
                ]),
                "cmdb/router/bgp": _fgt_ok({
                    "as": 65001,
                    "router-id": "192.0.2.50",
                    "keepalive-timer": 5,
                    "holdtime-timer": 15,
                    "graceful-restart": "enable",
                    "graceful-restart-time": 120,
                    "graceful-stalepath-time": 120,
                    "neighbor": [{
                        "ip": "10.30.0.1", "remote-as": 65001, "interface": "port1",
                        "keep-alive-timer": 5, "holdtime-timer": 15, "bfd": "enable",
                        "next-hop-self": "enable", "password": "SUPERSECRET_FGT",
                    }],
                }),
                "cmdb/router/ospf": _fgt_ok({
                    "router-id": "192.0.2.50",
                    "restart-mode": "none",
                    "ospf-interface": [{
                        "name": "ospf-p1", "interface": "port1", "area": "0.0.0.0",
                        "cost": 10, "hello-interval": 10, "dead-interval": 40, "network-type": "point-to-point",
                    }],
                }),
                "monitor/router/ipv4": _fgt_ok([
                    {"ip_version": 4, "type": "ospf", "ip_mask": "10.70.0.0/16", "gateway": "10.30.0.1", "interface": "port1", "distance": 110, "metric": 10, "vrf": 0, "installed": True},
                    {"ip_version": 4, "type": "bgp", "ip_mask": "10.70.0.0/16", "gateway": "10.30.0.1", "interface": "port1", "distance": 200, "metric": 0, "vrf": 0, "installed": False},
                    {"ip_version": 4, "type": "static", "ip_mask": "10.88.0.0/16", "gateway": "10.30.0.1", "interface": "port1", "distance": 10, "metric": 0, "vrf": 0, "installed": True},
                    {"ip_version": 4, "type": "bgp", "ip_mask": "10.88.0.0/16", "gateway": "10.30.0.1", "interface": "port1", "distance": 200, "metric": 0, "vrf": 0, "installed": False},
                ]),
                "monitor/router/bgp/neighbors": _fgt_ok([
                    {"neighbor_ip": "10.30.0.1", "remote_as": 65001, "state": "Established", "keepalive": 5, "holdtime": 15, "graceful_restart": False, "prefixes_received": 50},
                ]),
                "monitor/router/bfd/sessions": _fgt_ok([
                    {"peer_ip": "10.30.0.1", "interface": "port1", "state": "Down", "min_tx": 500, "min_rx": 500, "multiplier": 4, "clients": ["bgp"]},
                ]),
            },
        }
        fgt_sem = translate_fgt_export(fgt_export)
        fgt_protos_raw, fgt_bfds_raw = translate_fortigate_control_plane(fgt_export)
        fgt_ifaces = normalize("interface", {"entries": fgt_sem["interfaces"]})
        fgt_routes = normalize("route", {"table_kind": "full_rib", "entries": fgt_sem["routes"]})
        fgt_protos = normalize("routing_protocol", {"entries": fgt_protos_raw})
        fgt_bfds = normalize("bfd", {"entries": fgt_bfds_raw})
        self.assertNotIn("SUPERSECRET_FGT", str(fgt_protos))
        self.assertTrue(fgt_protos[0]["peers"][0]["auth"]["enabled"])
        self.assertEqual(fgt_ifaces[0]["config"]["ip_mtu"], 1500)

        # 3. Run Navis routing audit across NSX-T Tier-0 <-> FortiGate
        snapshot = {
            "devices": {
                "nsx-t0-prod": {
                    "name": "nsx-t0-prod", "vendor": "vmware", "platform": "nsx-t", "role": "router", "ha_mode": nsx_t0["ha_mode"],
                    "route_table_kind": "full_rib",
                    "interfaces": nsx_ifaces, "routes": nsx_routes,
                    "routing_protocols": nsx_protos, "bfd_sessions": nsx_bfds,
                },
                "fgt-edge-01": {
                    "name": "fgt-edge-01", "vendor": "fortinet", "platform": "fortigate",
                    "role": "stateful_firewall", "ha_mode": "active_passive",
                    "route_table_kind": "full_rib",
                    "interfaces": fgt_ifaces, "routes": fgt_routes,
                    "routing_protocols": fgt_protos, "bfd_sessions": fgt_bfds,
                },
            },
            "links": [{"device_a": "nsx-t0-prod", "interface_a": "uplink-fgt", "device_b": "fgt-edge-01", "interface_b": "port1"}],
        }
        report = audit_routing(snapshot)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("RT_EFFECTIVE_DETECT_ASYMMETRY", codes)
        self.assertIn("RT_BFD_ONE_SIDED", codes)
        self.assertIn("RT_BGP_HOLD_TIMER_SKEW", codes)
        self.assertIn("RT_GR_STALE_TIMER_EXCESSIVE", codes)
        self.assertIn("RT_GR_CAPABILITY_ASYMMETRY", codes)
        self.assertIn("RT_IBGP_OVERRIDDEN_BY_OSPF", codes)
        self.assertIn("RT_PROTOCOL_CONFLICT_SAME_LINK", codes)
        self.assertIn("RT_REDISTRIBUTION_LOOP_RISK", codes)
        self.assertIn("RT_STATIC_SHADOWS_DYNAMIC", codes)
        self.assertIn("RT_INTERFACE_MTU_MISMATCH", codes)


if __name__ == "__main__":
    unittest.main()
