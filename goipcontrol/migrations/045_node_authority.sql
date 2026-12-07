-- Node Link authority (NODE_LINK_PROTOCOL_SPEC_EN.md NL-05, NL-17, NL-18, NL-27).
-- The operator enrolls each node with the tunnel address it calls from; the
-- authority identifies a caller by that address.
CREATE TABLE node_link_nodes (
    node_id UUID PRIMARY KEY CHECK (node_id <> '00000000-0000-0000-0000-000000000000'),
    tunnel_address INET NOT NULL UNIQUE CHECK (family(tunnel_address) = 4 AND masklen(tunnel_address) = 32),
    epoch BIGINT CHECK (epoch BETWEEN 1 AND 4294967295),
    listen_port INTEGER CHECK (listen_port BETWEEN 1 AND 65535),
    features BIGINT NOT NULL DEFAULT 0 CHECK (features BETWEEN 0 AND 4294967295),
    registered_at TIMESTAMPTZ,
    heartbeat_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);

-- Ed25519 grant keys. The private key is wrapped with the authority wrapping key.
CREATE TABLE node_link_grant_keys (
    key_id BYTEA PRIMARY KEY CHECK (length(key_id) = 8),
    public_key BYTEA NOT NULL UNIQUE CHECK (length(public_key) = 32),
    wrapped_private_key BYTEA NOT NULL,
    not_before TIMESTAMPTZ NOT NULL,
    not_after TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (not_before < not_after)
);

-- Cross-site bindings. The route id is assigned here; the generation only grows,
-- on every OPEN the gateway node asks for and on release.
CREATE TABLE node_link_bindings (
    route_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL CHECK (name ~ '^[A-Za-z0-9._-]{1,64}$'),
    gateway_node UUID NOT NULL REFERENCES node_link_nodes(node_id),
    gateway_line UUID NOT NULL DEFAULT gen_random_uuid(),
    gateway_wire_id BIGINT NOT NULL CHECK (gateway_wire_id BETWEEN 1 AND 4294967295),
    sim_node UUID NOT NULL REFERENCES node_link_nodes(node_id),
    sim_source UUID NOT NULL DEFAULT gen_random_uuid(),
    sim_wire_id BIGINT NOT NULL CHECK (sim_wire_id BETWEEN 1 AND 4294967295),
    source_kind SMALLINT NOT NULL DEFAULT 1 CHECK (source_kind BETWEEN 1 AND 3),
    ghsfvt_long BOOLEAN NOT NULL DEFAULT FALSE,
    require_bank_atr BOOLEAN NOT NULL DEFAULT FALSE,
    generation BIGINT NOT NULL DEFAULT 0 CHECK (generation BETWEEN 0 AND 4294967295),
    released_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    CHECK (gateway_node <> sim_node)
);
CREATE UNIQUE INDEX node_link_bindings_name ON node_link_bindings (gateway_node, name) WHERE released_at IS NULL;
CREATE UNIQUE INDEX node_link_bindings_line ON node_link_bindings (gateway_node, gateway_wire_id) WHERE released_at IS NULL;
CREATE UNIQUE INDEX node_link_bindings_bank ON node_link_bindings (sim_node, sim_wire_id) WHERE released_at IS NULL;
