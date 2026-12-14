"""End-to-end routing control-plane and CLI tests for VMware Avi Load Balancer (NSX ALB)."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from navis_api.ingestion import Ingestion
from navis_api.normalized_adapter import normalize
from navis_common.avi_routing import translate_avi_control_plane
from navis_common.routing_audit import audit_routing


ROOT = Path(__file__).resolve().parents[1]


class AviRoutingAuditTests(unittest.TestCase):
    def _avi_export(self):
        meta = {
            "controller_id": "avi-ctrl-01",
            "controller_url": "https://avi.example",
            "tenant_uuid": "tenant-prod",
            "collected_at": "2026-12-14T00:00:00Z",
            "api_version": "31.2.1",
        }
        ctx = {"tenant_ref": "/api/tenant/tenant-prod", "cloud_ref": "/api/cloud/cloud-prod"}
        vrf = {
            **ctx,
            "uuid": "vrf-prod",
            "name": "vrf-prod",
            "static_routes": [{
                "route_id": "sr-1",
                "prefix": {"ip_addr": {"addr": "0.0.0.0", "type": "V4"}, "mask": 0},
                "next_hop": {"addr": "10.40.0.1", "type": "V4"},
                "if_name": "eth1",
            }],
            "bfd_profile": {"mintx": 1000, "minrx": 1000, "multi": 3},
            "bgp_profile": {
                "ibgp": True,
                "local_as": 65001,
                "keepalive_interval": 60,
                "hold_time": 180,
                "peers": [{
                    "peer_ip": {"addr": "10.40.0.1", "type": "V4"},
                    "remote_as": 65001,
                    "bfd": True,
                    "md5_secret": "AVI_SUPER_SECRET",
                    "advertise_vip": True,
                    "advertise_snat_ip": True,
                }],
            },
        }
        collection = {
            "virtualservice": [{"count": 0, "results": []}],
            "vsvip": [{"count": 0, "results": []}],
            "pool": [{"count": 0, "results": []}],
            "poolgroup": [{"count": 0, "results": []}],
            "networkprofile": [{"count": 0, "results": []}],
            "vrfcontext": [{"count": 1, "results": [vrf]}],
        }
        runtime = {
            "bgp_peers": [{
                "peer_ip": "10.40.0.1",
                "local_ip": "10.40.0.2",
                "state": "Established",
                "negotiated_keepalive_sec": 10,
                "negotiated_hold_sec": 30,
                "bfd_state": "Up",
            }],
        }
        return meta, collection, runtime

    def test_avi_bgp_bfd_adapter_and_audit_against_aci_border_leaf(self):
        meta, collection, runtime = self._avi_export()
        protos_raw, bfds_raw = translate_avi_control_plane(meta, collection, vrf_uuid="vrf-prod", runtime_data=runtime)
        avi_protos = normalize("routing_protocol", {"entries": protos_raw})
        avi_bfds = normalize("bfd", {"entries": bfds_raw})

        # Secret must never appear in normalized output; auth boolean preserved
        self.assertNotIn("AVI_SUPER_SECRET", str(avi_protos))
        self.assertTrue(avi_protos[0]["peers"][0]["auth"]["enabled"])
        self.assertEqual(avi_bfds[0]["effective_detect_ms"], 3000)

        # Pair Avi (3s BFD, 180s BGP hold, GR off) against ACI Border Leaf (150ms BFD, 30s hold, GR on, untracked static shadowing VIP)
        snapshot = {
            "devices": {
                "aci-bl-101": {
                    "name": "aci-bl-101", "vendor": "cisco", "platform": "aci", "role": "border_leaf",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "vlan400", "kind": "vlan", "vrf": "vrf-prod", "addresses": ["10.40.0.1/30"], "config": {"ip_mtu": 1500}}],
                    "routes": [
                        {"vrf": "vrf-prod", "destination": "198.51.100.5/32", "next_hop": "10.40.0.2", "interface": "vlan400", "protocol": "static", "preference": 1, "installed": True, "tracking": {"enabled": False}},
                        {"vrf": "vrf-prod", "destination": "198.51.100.5/32", "next_hop": "10.40.0.2", "interface": "vlan400", "protocol": "ibgp", "preference": 200, "installed": False},
                    ],
                    "routing_protocols": [{
                        "vrf": "vrf-prod", "protocol": "bgp", "local_asn": 65001,
                        "peers": [{
                            "peer_address": "10.40.0.2", "local_address": "10.40.0.1", "remote_asn": 65001, "peer_type": "ibgp",
                            "route_reflector_client": True, "session_state": "established",
                            "timers": {"configured_keepalive_sec": 10, "configured_hold_sec": 30, "negotiated_keepalive_sec": 10, "negotiated_hold_sec": 30},
                            "graceful_restart": {"enabled": True, "helper_mode": True, "restart_time_sec": 120, "stale_path_time_sec": 120},
                            "bfd": {"enabled": True}, "auth": {"enabled": True, "mode": "md5"},
                            "policy_refs": {"next_hop_self": True},
                        }],
                    }],
                    "bfd_sessions": [{
                        "vrf": "vrf-prod", "peer_address": "10.40.0.2", "session_state": "up",
                        "configured_min_tx_ms": 50, "configured_min_rx_ms": 50, "configured_multiplier": 3,
                        "negotiated_rx_ms": 50, "negotiated_multiplier": 3, "effective_detect_ms": 150, "clients": ["bgp"],
                    }],
                },
                "avi-se-vrf-prod": {
                    "name": "avi-se-vrf-prod", "vendor": "vmware", "platform": "avi", "role": "load_balancer",
                    "route_table_kind": "full_rib",
                    "interfaces": [{"name": "eth1", "kind": "virtual", "vrf": "vrf-prod", "addresses": ["10.40.0.2/30"], "config": {"ip_mtu": 1500}}],
                    "routes": [],
                    "routing_protocols": avi_protos,
                    "bfd_sessions": avi_bfds,
                },
            },
            "links": [{"device_a": "aci-bl-101", "interface_a": "vlan400", "device_b": "avi-se-vrf-prod", "interface_b": "eth1"}],
        }
        report = audit_routing(snapshot)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("RT_BFD_TIMER_SKEW", codes)
        self.assertIn("RT_BGP_HOLD_TIMER_SKEW", codes)
        self.assertIn("RT_GR_CAPABILITY_ASYMMETRY", codes)
        self.assertIn("RT_STATIC_SHADOWS_DYNAMIC", codes)

    def test_avi_normalize_cli_emits_routing_protocol_and_bfd(self):
        meta, collection, runtime = self._avi_export()
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "metadata.json").write_text(json.dumps(meta))
            for kind, pages in collection.items():
                for i, page in enumerate(pages):
                    (d / f"{kind}-{i}.json").write_text(json.dumps(page))
            rt_path = d / "runtime.json"
            rt_path.write_text(json.dumps(runtime))
            proc = subprocess.run(
                [sys.executable, str(ROOT / "examples/ansible/avi/normalize.py"), str(d),
                 "--vrf-uuid", "vrf-prod", "--namespace", "dc1", "--external-device-id", "avi-vrf-prod",
                 "--runtime", str(rt_path)],
                capture_output=True, text=True, check=True, env={"PYTHONPATH": str(ROOT / "src")},
            )
            envelopes = json.loads(proc.stdout)
            types = {e["data_type"] for e in envelopes}
            self.assertTrue({"route", "routing_protocol", "bfd"} <= types)
            for env_item in envelopes:
                model = Ingestion.model_validate(env_item)
                if model.data_type in ("route", "routing_protocol", "bfd"):
                    normalize(model.data_type, model.payload)


if __name__ == "__main__":
    unittest.main()
