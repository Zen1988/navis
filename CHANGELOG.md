# Changelog

## [0.1.2] - 2026-12-05

See the [release notes](docs/releases/v0.1.2.md).

- Support single IPs, CIDR subnets (`10.10.1.0/24`), and inclusive IP ranges (`10.10.1.10-10.10.1.20`) in `POST /v1/traces`, policy evaluation, route selection, and NAT/evidence lookups.
- Add connected-subnet endpoint resolution so host IPs inside a router's LAN subnet resolve to their first-hop/last-hop router interface.
- Add unified group expansion (`groups`, `address_groups`, `endpoint_groups`, `service_groups`) and IP range storage in `normalized_adapter.py` and `worker.py`.
- Integrate built-in offline vendor normalizers (`src/navis_api/vendor_adapters.py`) for Cisco ACI, VMware NSX, Palo Alto PAN-OS, Check Point, FortiGate, and Cisco IOS/IOS-XE directly into the ingestion worker (no direct device access or stored credentials).
- Preserve `selectors_complete`, record `table_kind` and `policy_applicability`, support `topology` link ingestion, fix verified-link `inferred` downgrade in `graph_trace.py`, report router discard/no-route blocking points, and re-derive forward-path `allowed` verdicts.
- Add unit and live PostgreSQL 16 + Apache AGE end-to-end tests (`tests/test_unified_normalizer_and_ranges.py`, `tests/test_e2e_postgres_age.py`).
- Keep database schema compatibility through migration 021 (approve the new `normalized_adapter.py` SHA-256 digest in `navis.adapter_artifact`).

## [0.1.1] - 2026-11-23

- Add Kubernetes maintenance setup and launcher scripts for CloudNativePG.
- Document maintenance ownership and provide AGE backup grants for the catalog and graph schemas.
- Keep database compatibility through migration 021.

## [0.1.0] - 2026-11-17

First tagged development release. See the [release notes](docs/releases/v0.1.0.md).

- Namespace topology orchestration, named applications and server/IP membership.
- Content-based graph version reuse, history/comparison and build/recheck dates.
- Managed inventory evidence labels and unmanaged network visibility gaps.
- Ingestion collection progress, expected/input/processed counts and failure diagnostics.
- Caller-owned trace sessions, lifecycle metadata and explicit audit history.
- 90-day eligible-history archival and one-year audit retention tools.
- Backup/checksum-ledger database upgrades through migration 021.
- Rootless Podman build/upgrade guide and versioned container metadata.

This release remains a prototype with incomplete vendor/network semantics; it
does not establish arbitrary end-to-end reachability or production readiness.

[0.1.0]: https://github.com/Zen1988/navis/releases/tag/v0.1.0
[0.1.1]: https://github.com/Zen1988/navis/releases/tag/v0.1.1
[0.1.2]: https://github.com/Zen1988/navis/releases/tag/v0.1.2
