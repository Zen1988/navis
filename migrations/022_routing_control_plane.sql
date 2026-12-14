-- Routing control-plane evidence (BGP/OSPF/BFD/GR), extended route attributes, and routing audit results.
BEGIN;
SET LOCAL search_path = navis, public;

ALTER TABLE route ADD COLUMN IF NOT EXISTS installed boolean;
ALTER TABLE route ADD COLUMN IF NOT EXISTS tag bigint CHECK(tag >= 0);

ALTER TABLE routing_protocol_instance ADD COLUMN IF NOT EXISTS snapshot_id uuid REFERENCES device_snapshot(id);
ALTER TABLE routing_protocol_instance ADD COLUMN IF NOT EXISTS normalization_run_id uuid;
ALTER TABLE routing_protocol_instance ADD COLUMN IF NOT EXISTS native_id text;
CREATE INDEX IF NOT EXISTS routing_protocol_instance_snapshot_idx ON routing_protocol_instance(snapshot_id, protocol);

ALTER TABLE routing_peer ADD COLUMN IF NOT EXISTS snapshot_id uuid REFERENCES device_snapshot(id);
ALTER TABLE routing_peer ADD COLUMN IF NOT EXISTS interface_id uuid REFERENCES interface(id);
ALTER TABLE routing_peer ADD COLUMN IF NOT EXISTS local_address inet;
ALTER TABLE routing_peer ADD COLUMN IF NOT EXISTS peer_type text;
ALTER TABLE routing_peer ADD COLUMN IF NOT EXISTS admin_state text;
CREATE INDEX IF NOT EXISTS routing_peer_snapshot_idx ON routing_peer(snapshot_id, peer_address);

CREATE TABLE IF NOT EXISTS ospf_interface_config (
 id uuid PRIMARY KEY,
 snapshot_id uuid NOT NULL REFERENCES device_snapshot(id),
 routing_protocol_instance_id uuid NOT NULL REFERENCES routing_protocol_instance(id),
 interface_id uuid NOT NULL REFERENCES interface(id),
 area text,
 cost bigint CHECK(cost >= 0),
 hello_sec integer CHECK(hello_sec >= 0),
 dead_sec integer CHECK(dead_sec >= 0),
 network_type text,
 passive boolean,
 mtu_ignore boolean,
 bfd_enabled boolean,
 details jsonb,
 FOREIGN KEY(interface_id, snapshot_id) REFERENCES interface(id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS ospf_interface_config_snapshot_idx ON ospf_interface_config(snapshot_id, interface_id);

CREATE TABLE IF NOT EXISTS bfd_session (
 id uuid PRIMARY KEY,
 snapshot_id uuid NOT NULL REFERENCES device_snapshot(id),
 normalization_run_id uuid,
 routing_context_id uuid NOT NULL,
 interface_id uuid,
 local_address inet,
 peer_address inet NOT NULL,
 session_state text,
 configured_min_tx_ms integer CHECK(configured_min_tx_ms > 0),
 configured_min_rx_ms integer CHECK(configured_min_rx_ms > 0),
 configured_multiplier integer CHECK(configured_multiplier > 0),
 negotiated_tx_ms integer CHECK(negotiated_tx_ms > 0),
 negotiated_rx_ms integer CHECK(negotiated_rx_ms > 0),
 negotiated_multiplier integer CHECK(negotiated_multiplier > 0),
 effective_detect_ms integer CHECK(effective_detect_ms > 0),
 echo_mode boolean,
 c_bit_independent boolean,
 clients text[],
 details jsonb,
 FOREIGN KEY(routing_context_id, snapshot_id) REFERENCES routing_context(id, snapshot_id),
 FOREIGN KEY(interface_id, snapshot_id) REFERENCES interface(id, snapshot_id),
 FOREIGN KEY(normalization_run_id, snapshot_id) REFERENCES normalization_run(id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS bfd_session_snapshot_idx ON bfd_session(snapshot_id, peer_address);

CREATE TABLE IF NOT EXISTS routing_audit_run (
 id uuid PRIMARY KEY,
 graph_build_id uuid NOT NULL REFERENCES graph_build(id),
 consumer_id uuid REFERENCES api_consumer(id),
 profile text NOT NULL,
 thresholds jsonb NOT NULL,
 summary jsonb NOT NULL,
 peer_pairs jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS routing_audit_run_build_idx ON routing_audit_run(graph_build_id, created_at DESC);

CREATE TABLE IF NOT EXISTS routing_audit_finding (
 id uuid PRIMARY KEY,
 audit_run_id uuid NOT NULL REFERENCES routing_audit_run(id) ON DELETE CASCADE,
 code text NOT NULL,
 severity text NOT NULL CHECK(severity IN ('critical','high','medium','low','warning','info')),
 confidence text NOT NULL,
 device_ids uuid[],
 message text NOT NULL,
 recommendation text NOT NULL,
 evidence jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS routing_audit_finding_run_idx ON routing_audit_finding(audit_run_id, severity, code);

COMMIT;
