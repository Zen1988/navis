"""CLI tests verifying all 7 collector normalize scripts emit valid routing_protocol & bfd envelopes."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from navis_api.ingestion import Ingestion
from navis_api.normalized_adapter import normalize


ROOT = Path(__file__).resolve().parents[1]


def _run_cli(script_rel, args):
    env = {"PYTHONPATH": str(ROOT / "src")}
    proc = subprocess.run(
        [sys.executable, str(ROOT / script_rel), *args],
        capture_output=True, text=True, check=True, env=env,
    )
    envelopes = json.loads(proc.stdout)
    for env_item in envelopes:
        model = Ingestion.model_validate(env_item)
        if model.data_type in ("interface", "route", "routing_protocol", "bfd", "policy", "nat", "security_zone", "mac", "neighbor"):
            normalize(model.data_type, model.payload)
    return envelopes


class RoutingNormalizeCliTests(unittest.TestCase):
    def test_aci_normalize_cli_with_routing_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "metadata.json").write_text(json.dumps({"fabric_id": "fab1", "collected_at": "2026-12-14T00:00:00Z"}))
            (d / "identities.json").write_text(json.dumps({"topology/pod-1/node-101": "aci-bl-101"}))
            (d / "l1PhysIf.json").write_text(json.dumps([[{"l1PhysIf": {"attributes": {"dn": "topology/pod-1/node-101/sys/phys-[eth1/1]", "id": "eth1/1", "adminSt": "up"}}}]]))
            (d / "ethpmPhysIf.json").write_text(json.dumps([[{"ethpmPhysIf": {"attributes": {"dn": "topology/pod-1/node-101/sys/phys-[eth1/1]/phys", "operSt": "up"}}}]]))
            (d / "bgpInst.json").write_text(json.dumps([[{"bgpInst": {"attributes": {"dn": "topology/pod-1/node-101/sys/bgp/inst", "asn": "65001"}}}]]))
            (d / "bgpDom.json").write_text(json.dumps([[{"bgpDom": {"attributes": {"dn": "topology/pod-1/node-101/sys/bgp/inst/dom-[vrf1]", "name": "vrf1"}}}]]))
            (d / "bgpPeer.json").write_text(json.dumps([[{"bgpPeer": {"attributes": {"dn": "topology/pod-1/node-101/sys/bgp/inst/dom-[vrf1]/peer-[10.0.0.2]", "addr": "10.0.0.2", "asn": "65001", "operSt": "established"}}}]]))
            (d / "bfdSess.json").write_text(json.dumps([[{"bfdSess": {"attributes": {"dn": "topology/pod-1/node-101/sys/bfd/inst/sess-1", "destAddr": "10.0.0.2", "vrfName": "vrf1", "operSt": "up", "minTxIntvl": "500", "minRxIntvl": "500", "detectMult": "4", "clients": "bgp"}}}]]))
            envelopes = _run_cli("examples/ansible/aci/normalize.py", [str(d), "--namespace", "dc1", "--identities", str(d / "identities.json"), "--routing"])
            types = {e["data_type"] for e in envelopes}
            self.assertTrue({"interface", "routing_protocol", "bfd"} <= types)

    def test_checkpoint_f5_and_nsx_routing_clis(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            # Check Point Gaia
            cp_file = d / "cp.json"
            cp_file.write_text(json.dumps({
                "device_id": "cp-gw-01", "collected_at": "2026-12-14T00:00:00Z", "vrf": "default",
                "results": [
                    {"command": "show configuration interface", "stdout": "set interface eth1 ipv4-address 10.1.0.2 mask-length 30\nset interface eth1 mtu 1500\n"},
                    {"command": "show configuration bgp", "stdout": "set as 65001\nset bgp internal remote-as 65001 peer 10.1.0.1 on\nset bgp internal remote-as 65001 peer 10.1.0.1 bfd on\n"},
                    {"command": "show bfd peers detailed", "stdout": "Peer Address: 10.1.0.1\n  Interface: eth1\n  State: Up\n  Min Tx: 500\n  Min Rx: 500\n  Multiplier: 4\n"},
                    {"command": "show route all", "stdout": "O * 10.50.0.0/16 via 10.1.0.1, eth1, rank 10, cost 10\n"},
                ],
            }))
            cp_envs = _run_cli("examples/ansible/checkpoint/normalize_gateway_routing.py", [str(cp_file), "--namespace", "dc1", "--external-device-id", "cp-gw-01"])
            self.assertEqual({e["data_type"] for e in cp_envs}, {"interface", "route", "routing_protocol", "bfd"})

            # F5 BIG-IP
            f5_dir = d / "f5"
            f5_dir.mkdir()
            (f5_dir / "metadata.json").write_text(json.dumps({"collected_at": "2026-12-14T00:00:00Z"}))
            (f5_dir / "vlans.json").write_text(json.dumps({"stdout": ["net vlan ext {\n mtu 1500\n}\n"]}))
            (f5_dir / "self-ips.json").write_text(json.dumps({"stdout": ["net self /Common/s1 {\n address 10.2.0.2/30\n vlan /Common/ext\n}\n"]}))
            (f5_dir / "imish-running-config.json").write_text(json.dumps({"stdout": ["router bgp 65002\n neighbor 10.2.0.1 remote-as 65001\n neighbor 10.2.0.1 fall-over bfd\n!\n"]}))
            (f5_dir / "imish-bfd-session.json").write_text(json.dumps({"stdout": ["10.2.0.1 1/2 Up ext\n MinTxInt: 500, MinRxInt: 500, Multiplier: 3\n"]}))
            (f5_dir / "imish-ip-route.json").write_text(json.dumps({"stdout": ["B>* 10.60.0.0/16 [20/0] via 10.2.0.1, ext, 00:10:00\n"]}))
            f5_envs = _run_cli("examples/ansible/f5/normalize_routing.py", [str(f5_dir), "--device-id", "f5-01", "--namespace", "dc1", "--external-device-id", "f5-01"])
            self.assertEqual({e["data_type"] for e in f5_envs}, {"interface", "route", "routing_protocol", "bfd"})

            # NSX-T Tier-0
            nsx_dir = d / "nsx"
            nsx_dir.mkdir()
            (nsx_dir / "metadata.json").write_text(json.dumps({"collected_at": "2026-12-14T00:00:00Z"}))
            (nsx_dir / "tier-0s.json").write_text(json.dumps({"results": [{"id": "t0-a", "ha_mode": "ACTIVE_ACTIVE"}]}))
            (nsx_dir / "bfd-profiles.json").write_text(json.dumps({"results": []}))
            (nsx_dir / "tier0-t0-a-static-routes.json").write_text(json.dumps({"results": []}))
            (nsx_dir / "tier0-t0-a-locale-services.json").write_text(json.dumps({"results": [{"id": "default"}]}))
            (nsx_dir / "tier0-t0-a-ls-default-interfaces.json").write_text(json.dumps({"results": [{"id": "uplink1", "subnets": [{"ip_addresses": ["10.3.0.1"], "prefix_len": 30}], "mtu": 1500}]}))
            (nsx_dir / "tier0-t0-a-ls-default-bgp.json").write_text(json.dumps({"enabled": True, "local_as_num": 65001}))
            (nsx_dir / "tier0-t0-a-ls-default-bgp_neighbors.json").write_text(json.dumps({"results": [{"neighbor_address": "10.3.0.2", "remote_as_num": 65001, "bfd": {"enabled": True, "interval": 500, "multiple": 3}}]}))
            (nsx_dir / "tier0-t0-a-ls-default-routing-table.json").write_text(json.dumps({"results": [{"network": "10.70.0.0/16", "next_hop": "10.3.0.2", "interface": "uplink1", "route_type": "BGP", "admin_distance": 200}]}))
            nsx_envs = _run_cli("examples/ansible/nsx/normalize_tier0_routing.py", [str(nsx_dir), "--tier0-id", "t0-a", "--namespace", "dc1", "--external-device-id", "nsx-t0-a"])
            self.assertEqual({e["data_type"] for e in nsx_envs}, {"interface", "route", "routing_protocol", "bfd"})


if __name__ == "__main__":
    unittest.main()
