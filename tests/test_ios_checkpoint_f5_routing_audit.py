"""End-to-end routing control-plane tests for Cisco IOS, Check Point Gaia, and F5 BIG-IP."""
import unittest

from navis_api.normalized_adapter import normalize
from navis_common.checkpoint_routing import translate_checkpoint_gateway_routing
from navis_common.f5_routing import translate_f5_control_plane
from navis_common.ios_adapter import CONFIG_COMMANDS, translate_export
from navis_common.ios_routing import translate_ios_control_plane
from navis_common.routing_audit import audit_routing


class IosCheckPointF5RoutingAuditTests(unittest.TestCase):
    def test_cisco_ios_switch_vs_checkpoint_gaia_firewall_ibgp_ospf_and_timers(self):
        # 1. Cisco IOS switch export (200s BGP hold, no BFD, MTU 9000, OSPF + iBGP + mutual redistribution)
        ios_export = {
            "device_id": "ios-core-01",
            "collected_at": "2026-12-14T00:00:00Z",
            "results": [
                {"command": CONFIG_COMMANDS["interfaces"], "stdout": [
                    "interface GigabitEthernet1/0/1\n"
                    " ip address 10.10.0.1 255.255.255.252\n"
                    " ip mtu 9000\n"
                    " ip ospf 1 area 0.0.0.0\n"
                    " ip ospf network point-to-point\n"
                    " ip ospf cost 10\n"
                    "!\n"
                ]},
                {"command": CONFIG_COMMANDS["acls"], "stdout": [""]},
                {"command": CONFIG_COMMANDS["routes"], "stdout": ["ip route 10.99.0.0 255.255.0.0 10.10.0.2 1\n"]},
                {"command": CONFIG_COMMANDS["nat"], "stdout": [""]},
                {"command": CONFIG_COMMANDS["vrfs"], "stdout": [""]},
                {"command": "show ip route", "stdout": [
                    "O        10.50.0.0/16 [110/20] via 10.10.0.2, 01:00:00, GigabitEthernet1/0/1\n"
                    "S        10.99.0.0/16 [1/0] via 10.10.0.2, GigabitEthernet1/0/1\n"
                ]},
                {"command": "show running-config | section ^router bgp", "stdout": [
                    "router bgp 65001\n"
                    " bgp router-id 192.0.2.10\n"
                    " bgp graceful-restart restart-time 120\n"
                    " bgp graceful-restart stalepath-time 360\n"
                    " neighbor 10.10.0.2 remote-as 65001\n"
                    " neighbor 10.10.0.2 timers 66 200\n"
                    " neighbor 10.10.0.2 password 7 SUPERSECRET\n"
                    " redistribute ospf 1\n"
                    "!\n"
                ]},
                {"command": "show ip bgp all neighbors", "stdout": [
                    "BGP neighbor is 10.10.0.2,  remote AS 65001, internal link\n"
                    "  BGP state = Established, up for 01:00:00\n"
                    "  Configured hold time is 200, keepalive interval is 66 seconds\n"
                    "  hold time is 15, keepalive interval is 5 seconds\n"
                    "  Graceful Restart Capability: advertised\n"
                    "  Local host: 10.10.0.1, Local port: 179\n"
                ]},
                {"command": "show running-config | section ^router ospf", "stdout": [
                    "router ospf 1\n"
                    " router-id 192.0.2.10\n"
                    " redistribute bgp 65001 subnets\n"
                    "!\n"
                ]},
                {"command": "show ip ospf interface", "stdout": [
                    "GigabitEthernet1/0/1 is up, line protocol is up\n"
                    "  Internet Address 10.10.0.1/30, Area 0.0.0.0\n"
                    "  Process ID 1, Router ID 192.0.2.10, Network Type POINT_TO_POINT, Cost: 10\n"
                    "  Timer intervals configured, Hello 10, Dead 40, Wait 40, Retransmit 5\n"
                ]},
                {"command": "show bfd neighbors details", "stdout": [""]},
            ],
        }
        ios_sem = translate_export(ios_export)
        ios_protos_raw, ios_bfds_raw = translate_ios_control_plane(ios_export)

        ios_ifaces = normalize("interface", {"entries": ios_sem["interfaces"]})
        ios_routes = normalize("route", {"table_kind": "full_rib", "entries": ios_sem["routes"]})
        ios_protos = normalize("routing_protocol", {"entries": ios_protos_raw})
        ios_bfds = normalize("bfd", {"entries": ios_bfds_raw})

        # Confirm secret was never leaked and MTU + auth boolean were preserved
        self.assertEqual(ios_ifaces[0]["config"]["ip_mtu"], 9000)
        self.assertTrue(ios_protos[0]["peers"][0]["auth"]["enabled"])
        self.assertNotIn("SUPERSECRET", str(ios_protos))

        # 2. Check Point Gaia Firewall export (BFD 500ms x 4 = 2s, BGP hold 15s, OSPF rank 10 overriding iBGP rank 170, MTU 1500)
        cp_export = {
            "device_id": "cp-gw-01",
            "collected_at": "2026-12-14T00:00:00Z",
            "vrf": "default",
            "results": [
                {"command": "show configuration interface", "stdout": (
                    "set interface eth1 ipv4-address 10.10.0.2 mask-length 30\n"
                    "set interface eth1 mtu 1500\n"
                    "set interface eth1 state on\n"
                )},
                {"command": "show configuration bgp", "stdout": (
                    "set as 65001\n"
                    "set router-id 192.0.2.20\n"
                    "set bgp graceful-restart on restart-time 120 stale-path-time 120\n"
                    "set bgp internal remote-as 65001 peer 10.10.0.1 on\n"
                    "set bgp internal remote-as 65001 peer 10.10.0.1 keepalive 5\n"
                    "set bgp internal remote-as 65001 peer 10.10.0.1 holdtime 15\n"
                    "set bgp internal remote-as 65001 peer 10.10.0.1 bfd on\n"
                    "set bgp internal remote-as 65001 peer 10.10.0.1 nexthop-self on\n"
                    "set bgp internal remote-as 65001 peer 10.10.0.1 secret MYSECRETKEY\n"
                )},
                {"command": "show bgp peers detailed", "stdout": (
                    "Peer 10.10.0.1\n"
                    "  State: Established\n"
                    "  Remote AS: 65001\n"
                    "  Local Address: 10.10.0.2\n"
                    "  Keepalive: 5\n"
                    "  Holdtime: 15\n"
                    "  Graceful Restart: disabled\n"
                )},
                {"command": "show configuration ospf", "stdout": (
                    "set ospf interface eth1 area backbone hello-interval 10\n"
                    "set ospf interface eth1 area backbone dead-interval 40\n"
                    "set ospf interface eth1 area backbone cost 10\n"
                    "set ospf interface eth1 area backbone network-type p2p\n"
                )},
                {"command": "show configuration bfd", "stdout": (
                    "set bfd min-tx-interval 500 min-rx-interval 500 multiplier 4\n"
                )},
                {"command": "show bfd peers detailed", "stdout": (
                    "Peer Address: 10.10.0.1\n"
                    "  Local Address: 10.10.0.2\n"
                    "  Interface: eth1\n"
                    "  State: Down\n"
                    "  Min Tx: 500\n"
                    "  Min Rx: 500\n"
                    "  Multiplier: 4\n"
                    "  Clients: bgp\n"
                )},
                {"command": "show route all", "stdout": (
                    "O * 10.50.0.0/16 via 10.10.0.1, eth1, rank 10, cost 10\n"
                    "B i 10.50.0.0/16 via 10.10.0.1, eth1, rank 170, inactive\n"
                )},
            ],
        }
        cp_data = translate_checkpoint_gateway_routing(cp_export)
        cp_ifaces = normalize("interface", {"entries": cp_data["interfaces"]})
        cp_routes = normalize("route", {"table_kind": "full_rib", "entries": cp_data["routes"]})
        cp_protos = normalize("routing_protocol", {"entries": cp_data["routing_protocols"]})
        cp_bfds = normalize("bfd", {"entries": cp_data["bfd_sessions"]})
        self.assertNotIn("MYSECRETKEY", str(cp_protos))

        # 3. Correlate Cisco IOS Switch <-> Check Point Gaia Firewall in audit_routing
        snapshot = {
            "devices": {
                "ios-core-01": {
                    "name": "ios-core-01", "vendor": "cisco", "platform": "ios", "role": "switch",
                    "route_table_kind": "full_rib",
                    "interfaces": ios_ifaces, "routes": ios_routes,
                    "routing_protocols": ios_protos, "bfd_sessions": ios_bfds,
                },
                "cp-gw-01": {
                    "name": "cp-gw-01", "vendor": "checkpoint", "platform": "gaia",
                    "role": "stateful_firewall", "ha_mode": "active_passive",
                    "route_table_kind": "full_rib",
                    "interfaces": cp_ifaces, "routes": cp_routes,
                    "routing_protocols": cp_protos, "bfd_sessions": cp_bfds,
                },
            },
            "links": [{"device_a": "ios-core-01", "interface_a": "GigabitEthernet1/0/1", "device_b": "cp-gw-01", "interface_b": "eth1"}],
        }
        report = audit_routing(snapshot)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("RT_EFFECTIVE_DETECT_ASYMMETRY", codes)
        self.assertIn("RT_BFD_ONE_SIDED", codes)
        self.assertIn("RT_IBGP_OVERRIDDEN_BY_OSPF", codes)
        self.assertIn("RT_PROTOCOL_CONFLICT_SAME_LINK", codes)
        self.assertIn("RT_REDISTRIBUTION_LOOP_RISK", codes)
        self.assertIn("RT_CROSS_VENDOR_AD_TRAP", codes)
        self.assertIn("RT_INTERFACE_MTU_MISMATCH", codes)
        self.assertIn("RT_GR_STALE_TIMER_EXCESSIVE", codes)

    def test_f5_bigip_imish_vs_cisco_ios_routing_audit(self):
        # F5 BIG-IP with tmsh VLAN/Self-IP + ZebOS imish BGP/OSPF/BFD/RIB
        f5_export = {
            "device_id": "f5-lb-01",
            "collected_at": "2026-12-14T00:00:00Z",
            "results": [
                {"name": "vlans", "stdout": [
                    "net vlan external {\n"
                    "    mtu 1500\n"
                    "    tag 200\n"
                    "}\n"
                ]},
                {"name": "self-ips", "stdout": [
                    "net self /Common/self-ext {\n"
                    "    address 10.20.0.2/30\n"
                    "    traffic-group /Common/traffic-group-local-only\n"
                    "    vlan /Common/external\n"
                    "}\n"
                ]},
                {"name": "imish-running-config", "stdout": [
                    "interface external\n"
                    " ip ospf cost 50\n"
                    " ip ospf hello-interval 10\n"
                    " ip ospf dead-interval 40\n"
                    " ip ospf network point-to-point\n"
                    " bfd interval 100 min_rx 100 multiplier 3\n"
                    "!\n"
                    "router bgp 65002\n"
                    " bgp router-id 192.0.2.30\n"
                    " bgp graceful-restart restart-time 120\n"
                    " neighbor 10.20.0.1 remote-as 65001\n"
                    " neighbor 10.20.0.1 timers 10 30\n"
                    " neighbor 10.20.0.1 fall-over bfd\n"
                    "!\n"
                    "router ospf 1\n"
                    " ospf router-id 192.0.2.30\n"
                    "!\n"
                ]},
                {"name": "imish-bgp-neighbors", "stdout": [
                    "BGP neighbor is 10.20.0.1,  remote AS 65001, external link\n"
                    "  BGP state = Established, up for 02:00:00\n"
                    "  Configured hold time is 30, keepalive interval is 10 seconds\n"
                    "  hold time is 30, keepalive interval is 10 seconds\n"
                    "  Graceful Restart Capability: advertised\n"
                    "  Local host: 10.20.0.2\n"
                ]},
                {"name": "imish-ospf-interface", "stdout": [
                    "external is up, line protocol is up\n"
                    "  Internet Address 10.20.0.2/30, Area 0.0.0.0\n"
                    "  Network Type POINT_TO_POINT, Cost: 50\n"
                    "  Hello 10, Dead 40\n"
                ]},
                {"name": "imish-bfd-session", "stdout": [
                    "10.20.0.1   1/2   Up   external\n"
                    "  MinTxInt: 100, MinRxInt: 100, Multiplier: 3\n"
                    "  Clients: bgp\n"
                ]},
                {"name": "imish-ip-route", "stdout": [
                    "S>* 172.20.0.0/16 [1/0] via 10.20.0.1, external, 00:30:00\n"
                    "B   172.20.0.0/16 [20/0] via 10.20.0.1, external, 00:30:00\n"
                ]},
            ],
        }
        f5_data = translate_f5_control_plane(f5_export, partition="Common", route_domain=0)
        f5_ifaces = normalize("interface", {"entries": f5_data["interfaces"]})
        f5_routes = normalize("route", {"table_kind": "full_rib", "entries": f5_data["routes"]})
        f5_protos = normalize("routing_protocol", {"entries": f5_data["routing_protocols"]})
        f5_bfds = normalize("bfd", {"entries": f5_data["bfd_sessions"]})

        # Peer Cisco IOS switch with slow BFD (1000ms x 3 = 3000ms) and OSPF cost 10
        ios_peer = {
            "name": "ios-agg-01", "vendor": "cisco", "platform": "ios", "role": "switch",
            "route_table_kind": "full_rib",
            "interfaces": [{"name": "Vlan200", "kind": "vlan", "vrf": "default", "addresses": ["10.20.0.1/30"], "config": {"ip_mtu": 1500}}],
            "routes": [],
            "routing_protocols": [
                {"vrf": "default", "protocol": "bgp", "local_asn": 65001, "peers": [{
                    "peer_address": "10.20.0.2", "local_address": "10.20.0.1", "remote_asn": 65002, "peer_type": "ebgp",
                    "session_state": "established", "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30},
                    "graceful_restart": {"enabled": False, "helper_mode": False},
                    "bfd": {"enabled": True},
                }]},
                {"vrf": "default", "protocol": "ospf", "ospf_interfaces": [{"interface": "Vlan200", "area": "0.0.0.0", "cost": 10, "hello_sec": 10, "dead_sec": 40, "network_type": "point_to_point"}]},
            ],
            "bfd_sessions": [{"vrf": "default", "peer_address": "10.20.0.2", "session_state": "up", "configured_min_tx_ms": 1000, "configured_min_rx_ms": 1000, "configured_multiplier": 3, "negotiated_rx_ms": 1000, "negotiated_multiplier": 3, "clients": ["bgp"]}],
        }
        snapshot = {
            "devices": {
                "ios-agg-01": ios_peer,
                "f5-lb-01": {
                    "name": "f5-lb-01", "vendor": "f5", "platform": "bigip", "role": "load_balancer",
                    "route_table_kind": "full_rib",
                    "interfaces": f5_ifaces, "routes": f5_routes,
                    "routing_protocols": f5_protos, "bfd_sessions": f5_bfds,
                },
            },
            "links": [{"device_a": "ios-agg-01", "interface_a": "Vlan200", "device_b": "f5-lb-01", "interface_b": "external"}],
        }
        report = audit_routing(snapshot)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("RT_BFD_TIMER_SKEW", codes)
        self.assertIn("RT_GR_CAPABILITY_ASYMMETRY", codes)
        self.assertIn("RT_OSPF_COST_ASYMMETRY", codes)
        self.assertIn("RT_STATIC_SHADOWS_DYNAMIC", codes)
        self.assertIn("RT_PROTOCOL_CONFLICT_SAME_LINK", codes)


if __name__ == "__main__":
    unittest.main()
