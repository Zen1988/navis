"""Unit tests for normalized routing control-plane contract and audit engine."""
import unittest

from navis_api.normalized_adapter import normalize
from navis_common.routing_audit import audit_routing, resolve_policy


def _codes(report):
    return {f["code"] for f in report["findings"]}


def _by_code(report, code):
    return [f for f in report["findings"] if f["code"] == code]


class NormalizedControlPlaneTests(unittest.TestCase):
    def test_extended_route_and_control_plane_normalization(self):
        routes = normalize("route", {
            "table_kind": "full_rib",
            "entries": [{
                "vrf": "vr-prod",
                "destination": "10.50.0.0/16",
                "next_hop": "10.0.0.1",
                "interface": "ethernet1/1.100",
                "route_type": "forward",
                "protocol": "ibgp",
                "preference": 200,
                "metric": 0,
                "installed": False,
                "tag": 65001,
                "tracking": {"enabled": False, "kind": None, "state": None, "target": None},
                "protocol_attributes": {"as_path": [], "local_pref": 100},
            }],
        })
        self.assertEqual(routes[0]["protocol"], "ibgp")
        self.assertEqual(routes[0]["preference"], 200)
        self.assertFalse(routes[0]["installed"])

        protos = normalize("routing_protocol", {
            "entries": [{
                "vrf": "vr-prod",
                "protocol": "bgp",
                "local_asn": 65001,
                "router_id": "192.0.2.2",
                "peers": [{
                    "peer_address": "10.0.0.1",
                    "remote_asn": 65001,
                    "peer_type": "ibgp",
                    "auth": {"enabled": True, "mode": "md5"},
                }],
            }],
        })
        self.assertEqual(protos[0]["peers"][0]["peer_address"], "10.0.0.1")

        bfds = normalize("bfd", {
            "entries": [{
                "vrf": "vr-prod",
                "interface": "ethernet1/1.100",
                "local_address": "10.0.0.2",
                "peer_address": "10.0.0.1",
                "session_state": "up",
                "configured_min_tx_ms": 500,
                "configured_min_rx_ms": 500,
                "configured_multiplier": 4,
                "effective_detect_ms": 2000,
                "clients": ["bgp"],
            }],
        })
        self.assertEqual(bfds[0]["effective_detect_ms"], 2000)

    def test_rejects_secrets_in_auth_block(self):
        with self.assertRaises(ValueError):
            normalize("routing_protocol", {
                "entries": [{
                    "vrf": "default",
                    "protocol": "bgp",
                    "peers": [{"peer_address": "10.0.0.1", "auth": {"enabled": True, "password": "leaked"}}],
                }],
            })


class RoutingAuditEngineTests(unittest.TestCase):
    def test_aci_border_leaf_200s_vs_paloalto_2s_ibgp_mismatch(self):
        snapshot = {
            "devices": {
                "aci-bl-101": {
                    "name": "aci-bl-101",
                    "vendor": "cisco",
                    "platform": "aci",
                    "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{
                        "name": "vlan100", "native_id": "vlan100", "kind": "vlan", "vrf": "tn-prod:vrf-prod",
                        "addresses": ["10.0.0.1/30"], "vlans": [100], "config": {"ip_mtu": 1500},
                    }],
                    "routes": [],
                    "routing_protocols": [{
                        "vrf": "tn-prod:vrf-prod", "protocol": "bgp", "local_asn": 65001,
                        "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 300},
                        "peers": [{
                            "peer_address": "10.0.0.2", "local_address": "10.0.0.1", "interface": "vlan100",
                            "remote_asn": 65001, "peer_type": "ibgp", "route_reflector_client": False,
                            "admin_state": "enabled", "session_state": "established",
                            "timers": {"configured_keepalive_sec": 66, "configured_hold_sec": 200, "negotiated_keepalive_sec": 5, "negotiated_hold_sec": 15},
                            "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 300, "negotiated": False},
                            "bfd": {"enabled": False},
                            "policy_refs": {"next_hop_self": False},
                        }],
                    }],
                    "bfd_sessions": [],
                },
                "l2-sw-01": {
                    "name": "l2-sw-01", "vendor": "cisco", "platform": "ios", "role": "switch",
                    "interfaces": [], "routes": [], "routing_protocols": [], "bfd_sessions": [],
                },
                "pa-fw-01": {
                    "name": "pa-fw-01",
                    "vendor": "paloalto",
                    "platform": "panos",
                    "role": "stateful_firewall",
                    "ha_mode": "active_passive",
                    "route_table_kind": "full_rib",
                    "interfaces": [{
                        "name": "ethernet1/1.100", "native_id": "ethernet1/1.100", "kind": "subinterface",
                        "parent": "ethernet1/1", "vrf": "vr-prod",
                        "addresses": ["10.0.0.2/30"], "vlans": [100], "config": {"ip_mtu": 1500},
                    }],
                    "routes": [],
                    "routing_protocols": [{
                        "vrf": "vr-prod", "protocol": "bgp", "local_asn": 65001,
                        "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 120},
                        "peers": [{
                            "peer_address": "10.0.0.1", "local_address": "10.0.0.2", "interface": "ethernet1/1.100",
                            "remote_asn": 65001, "peer_type": "ibgp",
                            "admin_state": "enabled", "session_state": "established",
                            "timers": {"configured_keepalive_sec": 5, "configured_hold_sec": 15, "negotiated_keepalive_sec": 5, "negotiated_hold_sec": 15},
                            "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 120, "negotiated": False},
                            "bfd": {"enabled": True},
                            "policy_refs": {"next_hop_self": True},
                        }],
                    }],
                    "bfd_sessions": [{
                        "vrf": "vr-prod", "interface": "ethernet1/1.100",
                        "local_address": "10.0.0.2", "peer_address": "10.0.0.1",
                        "session_state": "down",
                        "configured_min_tx_ms": 500, "configured_min_rx_ms": 500, "configured_multiplier": 4,
                        "effective_detect_ms": 2000, "clients": ["bgp"],
                    }],
                },
            },
            "links": [
                {"device_a": "aci-bl-101", "interface_a": "Eth1/1", "device_b": "l2-sw-01", "interface_b": "Gi1/0/1"},
                {"device_a": "l2-sw-01", "interface_a": "Gi1/0/2", "device_b": "pa-fw-01", "interface_b": "ethernet1/1"},
            ],
        }
        report = audit_routing(snapshot)
        codes = _codes(report)
        self.assertIn("RT_EFFECTIVE_DETECT_ASYMMETRY", codes)
        self.assertEqual(_by_code(report, "RT_EFFECTIVE_DETECT_ASYMMETRY")[0]["severity"], "critical")
        self.assertIn("RT_BFD_ONE_SIDED", codes)
        self.assertIn("RT_BFD_MISSING_ON_INDIRECT_L2", codes)
        self.assertIn("RT_BGP_HOLD_TIMER_SKEW", codes)
        self.assertIn("RT_GR_CAPABILITY_ASYMMETRY", codes)
        self.assertIn("RT_GR_STALE_TIMER_EXCESSIVE", codes)
        self.assertIn("RT_IBGP_NEXT_HOP_SELF_MISSING", codes)
        self.assertIn("RT_IBGP_SPLIT_HORIZON_OR_RR_RISK", codes)
        self.assertIn("RT_PEER_SESSION_DEGRADED", codes)

    def test_ibgp_and_ospf_conflict_and_mutual_redistribution(self):
        snapshot = {
            "devices": {
                "aci-bl-101": {
                    "name": "aci-bl-101", "vendor": "cisco", "platform": "aci", "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "vlan100", "kind": "vlan", "vrf": "vrf-prod", "addresses": ["10.0.0.1/30"], "config": {"ip_mtu": 1500}}],
                    "routes": [
                        {"vrf": "vrf-prod", "destination": "10.50.0.0/16", "next_hop": "10.0.0.2", "interface": "vlan100", "protocol": "ospf", "preference": 110, "installed": True},
                        {"vrf": "vrf-prod", "destination": "10.50.0.0/16", "next_hop": "10.0.0.2", "interface": "vlan100", "protocol": "ibgp", "preference": 200, "installed": False},
                    ],
                    "routing_protocols": [
                        {
                            "vrf": "vrf-prod", "protocol": "bgp", "local_asn": 65001,
                            "admin_distances": {"static": 1, "ospf": 110, "ibgp": 200},
                            "redistribution": [{"source_protocol": "ospf", "filtered": False}],
                            "peers": [{"peer_address": "10.0.0.2", "local_address": "10.0.0.1", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30}, "policy_refs": {"next_hop_self": True}}],
                        },
                        {
                            "vrf": "vrf-prod", "protocol": "ospf",
                            "redistribution": [{"source_protocol": "bgp", "filtered": False}],
                            "ospf_interfaces": [{"interface": "vlan100", "area": "0.0.0.0", "cost": 10, "hello_sec": 10, "dead_sec": 40}],
                        },
                    ],
                    "bfd_sessions": [],
                },
                "pa-fw-01": {
                    "name": "pa-fw-01", "vendor": "paloalto", "platform": "panos", "role": "stateful_firewall",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "ethernet1/1.100", "kind": "subinterface", "vrf": "vr-prod", "addresses": ["10.0.0.2/30"], "config": {"ip_mtu": 1500}}],
                    "routes": [
                        {"vrf": "vr-prod", "destination": "10.50.0.0/16", "next_hop": "10.0.0.1", "interface": "ethernet1/1.100", "protocol": "ospf", "preference": 30, "installed": True},
                        {"vrf": "vr-prod", "destination": "10.50.0.0/16", "next_hop": "10.0.0.1", "interface": "ethernet1/1.100", "protocol": "ibgp", "preference": 200, "installed": False},
                    ],
                    "routing_protocols": [
                        {
                            "vrf": "vr-prod", "protocol": "bgp", "local_asn": 65001,
                            "admin_distances": {"static": 10, "ospf": 30, "ibgp": 200},
                            "peers": [{"peer_address": "10.0.0.1", "local_address": "10.0.0.2", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30}, "policy_refs": {"next_hop_self": True}}],
                        },
                        {
                            "vrf": "vr-prod", "protocol": "ospf",
                            "ospf_interfaces": [{"interface": "ethernet1/1.100", "area": "0.0.0.0", "cost": 10, "hello_sec": 10, "dead_sec": 40}],
                        },
                    ],
                    "bfd_sessions": [],
                },
            },
            "links": [{"device_a": "aci-bl-101", "interface_a": "vlan100", "device_b": "pa-fw-01", "interface_b": "ethernet1/1.100"}],
        }
        report = audit_routing(snapshot)
        codes = _codes(report)
        self.assertIn("RT_IBGP_OVERRIDDEN_BY_OSPF", codes)
        self.assertEqual(_by_code(report, "RT_IBGP_OVERRIDDEN_BY_OSPF")[0]["severity"], "critical")
        self.assertIn("RT_PROTOCOL_CONFLICT_SAME_LINK", codes)
        self.assertEqual(_by_code(report, "RT_PROTOCOL_CONFLICT_SAME_LINK")[0]["severity"], "high")
        self.assertIn("RT_REDISTRIBUTION_LOOP_RISK", codes)
        self.assertTrue(any(f["severity"] == "critical" for f in _by_code(report, "RT_REDISTRIBUTION_LOOP_RISK")))
        self.assertIn("RT_CROSS_VENDOR_AD_TRAP", codes)

    def test_legitimate_loopback_underlay_ospf_plus_ibgp_downgraded_to_info(self):
        snapshot = {
            "devices": {
                "aci-bl-101": {
                    "name": "aci-bl-101", "vendor": "cisco", "platform": "aci", "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "vlan100", "kind": "vlan", "vrf": "vrf-prod", "addresses": ["10.0.0.1/30"]}],
                    "routes": [
                        {"vrf": "vrf-prod", "destination": "192.0.2.2/32", "next_hop": "10.0.0.2", "interface": "vlan100", "protocol": "ospf", "preference": 110, "installed": True},
                        {"vrf": "vrf-prod", "destination": "10.50.0.0/16", "next_hop": "192.0.2.2", "interface": "vlan100", "protocol": "ibgp", "preference": 200, "installed": True},
                    ],
                    "routing_protocols": [
                        {"vrf": "vrf-prod", "protocol": "bgp", "local_asn": 65001, "peers": [{"peer_address": "10.0.0.2", "local_address": "10.0.0.1", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30}, "policy_refs": {"next_hop_self": True}}]},
                        {"vrf": "vrf-prod", "protocol": "ospf", "ospf_interfaces": [{"interface": "vlan100", "area": "0.0.0.0", "cost": 10, "hello_sec": 10, "dead_sec": 40}]},
                    ],
                    "bfd_sessions": [],
                },
                "pa-fw-01": {
                    "name": "pa-fw-01", "vendor": "paloalto", "platform": "panos", "role": "stateful_firewall",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "ethernet1/1.100", "kind": "subinterface", "vrf": "vr-prod", "addresses": ["10.0.0.2/30"]}],
                    "routes": [
                        {"vrf": "vr-prod", "destination": "192.0.2.1/32", "next_hop": "10.0.0.1", "interface": "ethernet1/1.100", "protocol": "ospf", "preference": 30, "installed": True},
                        {"vrf": "vr-prod", "destination": "10.60.0.0/16", "next_hop": "192.0.2.1", "interface": "ethernet1/1.100", "protocol": "ibgp", "preference": 200, "installed": True},
                    ],
                    "routing_protocols": [
                        {"vrf": "vr-prod", "protocol": "bgp", "local_asn": 65001, "peers": [{"peer_address": "10.0.0.1", "local_address": "10.0.0.2", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30}, "policy_refs": {"next_hop_self": True}}]},
                        {"vrf": "vr-prod", "protocol": "ospf", "ospf_interfaces": [{"interface": "ethernet1/1.100", "area": "0.0.0.0", "cost": 10, "hello_sec": 10, "dead_sec": 40}]},
                    ],
                    "bfd_sessions": [],
                },
            },
            "links": [{"device_a": "aci-bl-101", "interface_a": "vlan100", "device_b": "pa-fw-01", "interface_b": "ethernet1/1.100"}],
        }
        report = audit_routing(snapshot)
        self.assertNotIn("RT_IBGP_OVERRIDDEN_BY_OSPF", _codes(report))
        conflict = _by_code(report, "RT_PROTOCOL_CONFLICT_SAME_LINK")
        self.assertEqual(len(conflict), 1)
        self.assertEqual(conflict[0]["severity"], "info")
        self.assertEqual(conflict[0]["evidence"]["status"], "underlay_only_verified")

    def test_static_shadows_dynamic_and_inverted_floating_static(self):
        snapshot = {
            "devices": {
                "sw-01": {
                    "name": "sw-01", "vendor": "cisco", "platform": "ios", "route_table_kind": "full_rib",
                    "interfaces": [{"name": "Gi0/1", "kind": "physical", "vrf": "default", "addresses": ["10.1.0.1/30"]}],
                    "routes": [
                        {"vrf": "default", "destination": "172.16.0.0/16", "next_hop": "10.1.0.2", "interface": "Gi0/1", "protocol": "static", "preference": 1, "installed": True, "tracking": {"enabled": False}},
                        {"vrf": "default", "destination": "172.16.0.0/16", "next_hop": "10.1.0.6", "interface": "Gi0/2", "protocol": "ibgp", "preference": 200, "installed": False},
                    ],
                    "routing_protocols": [], "bfd_sessions": [],
                },
                "fw-01": {
                    "name": "fw-01", "vendor": "paloalto", "platform": "panos", "role": "stateful_firewall",
                    "interfaces": [{"name": "eth1/1", "kind": "physical", "vrf": "default", "addresses": ["10.1.0.2/30"]}],
                    "routes": [],
                    "routing_protocols": [{"vrf": "default", "protocol": "bgp", "local_asn": 65001, "peers": []}],
                    "bfd_sessions": [],
                },
            },
            "links": [],
        }
        report = audit_routing(snapshot)
        codes = _codes(report)
        self.assertIn("RT_STATIC_SHADOWS_DYNAMIC", codes)
        self.assertIn("RT_FLOATING_STATIC_AD_INVERTED", codes)
        self.assertIn("RT_UNTRACKED_STATIC_VS_DYNAMIC_PEER", codes)

    def test_ha_firewall_aggressive_bfd_mtu_ospf_and_border_leaf_drift(self):
        snapshot = {
            "devices": {
                "aci-bl-101": {
                    "name": "aci-bl-101", "vendor": "cisco", "platform": "aci", "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "Eth1/1", "kind": "physical", "vrf": "vrf1", "addresses": ["10.2.0.1/30"], "config": {"ip_mtu": 9000}}],
                    "routes": [],
                    "routing_protocols": [
                        {"vrf": "vrf1", "protocol": "bgp", "local_asn": 65001, "peers": [{"peer_address": "10.2.0.2", "local_address": "10.2.0.1", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30}, "bfd": {"enabled": True}, "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 120}, "policy_refs": {"next_hop_self": True}}]},
                        {"vrf": "vrf1", "protocol": "ospf", "ospf_interfaces": [{"interface": "Eth1/1", "area": "0.0.0.0", "cost": 10, "hello_sec": 10, "dead_sec": 40, "mtu_ignore": True}]},
                    ],
                    "bfd_sessions": [{"vrf": "vrf1", "peer_address": "10.2.0.2", "session_state": "up", "configured_min_tx_ms": 50, "configured_min_rx_ms": 50, "configured_multiplier": 3, "c_bit_independent": False, "clients": ["bgp"]}],
                },
                "aci-bl-102": {
                    "name": "aci-bl-102", "vendor": "cisco", "platform": "aci", "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "Eth1/1", "kind": "physical", "vrf": "vrf1", "addresses": ["10.2.0.5/30"], "config": {"ip_mtu": 1500}}],
                    "routes": [],
                    "routing_protocols": [
                        {"vrf": "vrf1", "protocol": "bgp", "local_asn": 65001, "peers": [{"peer_address": "10.2.0.6", "local_address": "10.2.0.5", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 60, "configured_hold_sec": 180}, "bfd": {"enabled": False}, "policy_refs": {"next_hop_self": True}}]},
                    ],
                    "bfd_sessions": [],
                },
                "pa-fw-01": {
                    "name": "pa-fw-01", "vendor": "paloalto", "platform": "panos", "role": "stateful_firewall", "ha_mode": "active_passive",
                    "route_table_kind": "full_rib",
                    "interfaces": [
                        {"name": "eth1/1", "kind": "physical", "vrf": "vrf1", "addresses": ["10.2.0.2/30"], "config": {"ip_mtu": 1500}},
                        {"name": "eth1/2", "kind": "physical", "vrf": "vrf1", "addresses": ["10.2.0.6/30"], "config": {"ip_mtu": 1500}},
                    ],
                    "routes": [],
                    "routing_protocols": [
                        {"vrf": "vrf1", "protocol": "bgp", "local_asn": 65001, "peers": [
                            {"peer_address": "10.2.0.1", "local_address": "10.2.0.2", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30}, "bfd": {"enabled": True}, "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 120}, "policy_refs": {"next_hop_self": True}},
                            {"peer_address": "10.2.0.5", "local_address": "10.2.0.6", "remote_asn": 65001, "peer_type": "ibgp", "session_state": "established", "timers": {"configured_keepalive_sec": 60, "configured_hold_sec": 180}, "bfd": {"enabled": False}, "policy_refs": {"next_hop_self": True}},
                        ]},
                        {"vrf": "vrf1", "protocol": "ospf", "ospf_interfaces": [{"interface": "eth1/1", "area": "0.0.0.1", "cost": 20, "hello_sec": 5, "dead_sec": 20}]},
                    ],
                    "bfd_sessions": [{"vrf": "vrf1", "peer_address": "10.2.0.1", "session_state": "up", "configured_min_tx_ms": 500, "configured_min_rx_ms": 500, "configured_multiplier": 3, "c_bit_independent": True, "clients": ["bgp"]}],
                },
            },
            "links": [
                {"device_a": "aci-bl-101", "interface_a": "Eth1/1", "device_b": "pa-fw-01", "interface_b": "eth1/1"},
                {"device_a": "aci-bl-102", "interface_a": "Eth1/1", "device_b": "pa-fw-01", "interface_b": "eth1/2"},
            ],
        }
        report = audit_routing(snapshot)
        codes = _codes(report)
        self.assertIn("RT_BFD_TIMER_SKEW", codes)
        self.assertIn("RT_GR_BFD_CONFLICT", codes)
        self.assertIn("RT_INTERFACE_MTU_MISMATCH", codes)
        self.assertIn("RT_OSPF_TIMER_MISMATCH", codes)
        self.assertIn("RT_OSPF_PARAM_MISMATCH", codes)
        self.assertIn("RT_OSPF_COST_ASYMMETRY", codes)
        self.assertIn("RT_BORDER_LEAF_CONFIG_DRIFT", codes)

    def test_evidence_honesty_for_unmanaged_peer_and_partial_rib(self):
        snapshot = {
            "devices": {
                "pa-fw-01": {
                    "name": "pa-fw-01", "vendor": "paloalto", "platform": "panos",
                    "route_table_kind": "installed",
                    "interfaces": [{"name": "eth1/1", "kind": "physical", "vrf": "default", "addresses": ["198.51.100.1/30"]}],
                    "routes": [{"vrf": "default", "destination": "0.0.0.0/0", "next_hop": "198.51.100.2", "interface": "eth1/1", "protocol": "ebgp", "preference": 20, "installed": True}],
                    "routing_protocols": [{"vrf": "default", "protocol": "bgp", "local_asn": 65001, "peers": [{"peer_address": "198.51.100.2", "remote_asn": 65100, "peer_type": "ebgp", "session_state": "established"}]}],
                    "bfd_sessions": [],
                },
            },
            "links": [],
        }
        report = audit_routing(snapshot)
        codes = _codes(report)
        self.assertIn("RT_PEER_EVIDENCE_MISSING", codes)
        self.assertIn("RT_CONTROL_PLANE_PARTIAL", codes)
        self.assertEqual(report["summary"]["peer_pairs_incomplete"], 1)

    def test_clean_symmetric_ibgp_peering_has_no_high_or_critical_findings(self):
        snapshot = {
            "devices": {
                "aci-bl-101": {
                    "name": "aci-bl-101", "vendor": "cisco", "platform": "aci", "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "Eth1/1", "kind": "physical", "vrf": "vrf1", "addresses": ["10.3.0.1/30"], "config": {"ip_mtu": 1500}}],
                    "routes": [{"vrf": "vrf1", "destination": "10.90.0.0/16", "next_hop": "10.3.0.2", "interface": "Eth1/1", "protocol": "ibgp", "preference": 200, "installed": True}],
                    "routing_protocols": [{"vrf": "vrf1", "protocol": "bgp", "local_asn": 65001, "peers": [{
                        "peer_address": "10.3.0.2", "local_address": "10.3.0.1", "remote_asn": 65001, "peer_type": "ibgp",
                        "route_reflector_client": True, "admin_state": "enabled", "session_state": "established",
                        "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30, "negotiated_keepalive_sec": 10, "negotiated_hold_sec": 30},
                        "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 120, "negotiated": True},
                        "bfd": {"enabled": True}, "auth": {"enabled": True, "mode": "md5"},
                        "policy_refs": {"next_hop_self": True},
                    }]}],
                    "bfd_sessions": [{"vrf": "vrf1", "peer_address": "10.3.0.2", "session_state": "up", "configured_min_tx_ms": 500, "configured_min_rx_ms": 500, "configured_multiplier": 4, "negotiated_rx_ms": 500, "negotiated_multiplier": 4, "c_bit_independent": True, "clients": ["bgp"]}],
                },
                "pa-fw-01": {
                    "name": "pa-fw-01", "vendor": "paloalto", "platform": "panos", "role": "stateful_firewall", "ha_mode": "active_passive",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "eth1/1", "kind": "physical", "vrf": "vrf1", "addresses": ["10.3.0.2/30"], "config": {"ip_mtu": 1500}}],
                    "routes": [{"vrf": "vrf1", "destination": "10.80.0.0/16", "next_hop": "10.3.0.1", "interface": "eth1/1", "protocol": "ibgp", "preference": 200, "installed": True}],
                    "routing_protocols": [{"vrf": "vrf1", "protocol": "bgp", "local_asn": 65001, "peers": [{
                        "peer_address": "10.3.0.1", "local_address": "10.3.0.2", "remote_asn": 65001, "peer_type": "ibgp",
                        "admin_state": "enabled", "session_state": "established",
                        "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30, "negotiated_keepalive_sec": 10, "negotiated_hold_sec": 30},
                        "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 120, "negotiated": True},
                        "bfd": {"enabled": True}, "auth": {"enabled": True, "mode": "md5"},
                        "policy_refs": {"next_hop_self": True},
                    }]}],
                    "bfd_sessions": [{"vrf": "vrf1", "peer_address": "10.3.0.1", "session_state": "up", "configured_min_tx_ms": 500, "configured_min_rx_ms": 500, "configured_multiplier": 4, "negotiated_rx_ms": 500, "negotiated_multiplier": 4, "c_bit_independent": True, "clients": ["bgp"]}],
                },
            },
            "links": [{"device_a": "aci-bl-101", "interface_a": "Eth1/1", "device_b": "pa-fw-01", "interface_b": "eth1/1"}],
        }
        report = audit_routing(snapshot)
        self.assertEqual(report["summary"]["total_findings"], 0, report["findings"])

    def test_profile_and_threshold_validation(self):
        cfg = resolve_policy("dc_fabric", {"detect_ratio_high": 2.5})
        self.assertEqual(cfg["detect_ratio_high"], 2.5)
        with self.assertRaises(ValueError):
            resolve_policy("invalid_profile")
        with self.assertRaises(ValueError):
            resolve_policy("enterprise_default", {"unknown_key": 5})


if __name__ == "__main__":
    unittest.main()
