-- Node identity and persisted Node Link epochs (NODE_LINK_PROTOCOL_SPEC_EN.md NL-19).
-- One row holds the stable node UUID. Every Node Link process start takes a new
-- epoch from the identity column; an epoch is never reused and fits the u32 header field.
CREATE TABLE node_identity (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    node_id UUID NOT NULL DEFAULT gen_random_uuid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE node_link_epochs (
    epoch BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (epoch BETWEEN 1 AND 4294967295),
    node_id UUID NOT NULL,
    worker TEXT NOT NULL CHECK (length(worker) BETWEEN 1 AND 128),
    started_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- A relay peer session records its events with transport 'node_link'. The peer
-- address is the Node Link channel peer, so peer_ip stays a real INET value.
ALTER TABLE device_connections DROP CONSTRAINT device_connections_transport_check;
ALTER TABLE device_connections ADD CONSTRAINT device_connections_transport_check
    CHECK (transport IN ('tcp', 'udp', 'tcp_rc4', 'udp_rc4', 'http', 'node_link'));
