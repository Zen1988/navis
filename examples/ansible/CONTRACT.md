# Collector to Navis contract

Discovery, adaptation and submission are separate steps. Collectors gather native vendor data; vendor-specific adapters interpret it and produce the Navis normalized model. Playbooks and their callers are not expected to hand-map vendor semantics. Some examples are still collection-only; the ACI collector-side adapter is implemented partially. `submit_normalized.yml` is a fixture demonstrating the interface ingestion envelope. Credentials for each system remain on the collector.

The configured ingestion service requires a bearer token with `inventory:write`, an active issuer-bound consumer, and `consumer_data_scope` permission for the source namespace. A successful staging response is HTTP 202:

```json
{"ingestion_id":"<uuid>","status":"pending_identity"}
```

Staging is not normalization or graph creation. A matching time-valid device identity and approved adapter are required by the separate worker. The default API verifier and processor reject requests; configure them before running an end-to-end test. An unsuccessful request may return 401, 403, 422 or 503. No status polling endpoint exists yet.

| Data needed | Current normalized input | Gap |
| --- | --- | --- |
| Device and firmware | Staged raw | No normalized device importer or automated identity reconciliation |
| Interfaces | `entries`: `name`, `kind`, `addresses`; optional `native_id`, `parent`, `vrf`, `operational_state`, `vlans`, `config` (including `ip_mtu`) | VLANs are details, not segment membership; separate submissions create separate snapshots |
| Route | `entries`: `vrf`, `destination`, `next_hop`, `interface`; optional `route_type`, `protocol`, `preference` (AD), `metric`, `installed`, `tag`, `tracking`, `protocol_attributes`, `details`; payload `table_kind` (`installed`, `full_rib`, `candidate_rib`, `configured_static`) | One next hop per entry; forwarding trace uses only `installed` evidence while `full_rib` powers routing audits |
| Routing control plane | `data_type: "routing_protocol"` (`vrf`, `protocol`, `local_asn`, `router_id`, `admin_distances`, `default_timers`, `graceful_restart`, `redistribution`, `peers[]`, `ospf_interfaces[]`) | Auth blocks accept only `{enabled, mode}` — secret keys are strictly rejected |
| BFD | `data_type: "bfd"` (`vrf`, `peer_address`, optional `interface`, `local_address`, `session_state`, configured/negotiated timers, `effective_detect_ms`, `c_bit_independent`, `clients`) | Live operational verification varies by collector permissions |
| MAC | `entries`: `interface`, `mac`, `vlan` | Native interface ID must match interface inventory; no multi-VLAN/segment inference |
| Neighbor | `entries`: `interface`, `vrf`, `ip`, `mac`, `state` | No unresolved neighbors without MAC |
| Policy and NAT | Rule metadata and `selectors` as specified in `docs/API.md` | Schedules, runtime App-ID/sessions and complete vendor policy evaluation remain partial |
| Topology, F5/Avi virtual services | `data_type: "topology"` links or raw evidence | Load-balancer runtime placement/selection remains partial |

Use `submit_envelopes.yml` to post the JSON envelope array produced by any vendor `normalize*.py` CLI, poll ingestion status, and optionally trigger `POST /v1/routing-audits`.

Vendor-specific responses must first be transformed into the applicable normalized structure. Never report complete coverage for a partial API query or missing pagination. The schema and ingestion are not yet sufficient to analyze all listed products end to end.

The `fixtures` directory contains illustrative abbreviated vendor-shaped data, six normalized ingestion requests and a staged response. The vendor shapes are invented examples, not captured outputs or guaranteed API schemas; they cannot validate vendor adapters. All normalized fixtures are partial and are validated against the current adapter in `tests/test_fixtures.py`. They are suitable for future integration tests after authentication, source mappings, artifact approval and PostgreSQL are configured; the fixture test does not exercise the API or database.

Collector examples and current normalization CLIs emit source namespace and external device ID, using the API default `object_class = "device"`. To submit another class, add `source.object_class` to each emitted envelope before posting and provision the matching time-valid mapping. Do not put `CMDB:NetworkNode:...` into a bare ID field: send the three components separately. Configure the registered consumer response class independently. See the [identity contract](../../docs/INTEGRATION_API.md#external-device-identity-and-registered-clients).
