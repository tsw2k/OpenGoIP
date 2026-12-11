-- Node Link leg records (NODE_LINK_PROTOCOL_SPEC_EN.md NL-37, NL-39). A node keeps one row
-- per leg it held as owner end or as card device end, keyed by the node's epoch and the
-- route's id and generation, which both ends of a leg share. The row is written when the
-- leg opens, when it carries frames and when it ends; nothing is written per frame. A row
-- still open when the node starts again is closed as `restart`: the outcome of an exchange
-- it carried is unknown (`exchange_open` NULL).
CREATE TABLE node_link_legs (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('owner', 'card')),
    epoch BIGINT NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    route_id BIGINT NOT NULL CHECK (route_id >= 1),
    generation BIGINT NOT NULL CHECK (generation BETWEEN 1 AND 4294967295),
    -- The binding's name, known at the owner end only.
    binding TEXT CHECK (binding IS NULL OR length(binding) BETWEEN 1 AND 256),
    -- The node at the other end of this node's channel: the transit node or the other end.
    peer_node UUID NOT NULL,
    gateway_node UUID NOT NULL,
    sim_node UUID NOT NULL,
    transit_node UUID,
    gateway_wire_id BIGINT NOT NULL,
    sim_wire_id BIGINT NOT NULL,
    -- The local device: the GoIP's at the owner end, the bank slot's at the card device end.
    device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
    endpoint INTEGER NOT NULL DEFAULT 0,
    delivery TEXT CHECK (delivery IN ('reported', 'unknown')),
    opened_at TIMESTAMPTZ NOT NULL,
    live_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    closed_by TEXT CHECK (closed_by IN ('local', 'remote', 'channel', 'restart')),
    close_reason TEXT CHECK (length(close_reason) BETWEEN 1 AND 64),
    -- The owner end ended the route as a lost bank slot.
    bank_lost BOOLEAN,
    -- A card exchange was open when the leg ended: its outcome is unknown.
    exchange_open BOOLEAN,
    -- What the bank had acknowledged when the leg ended (owner end, NL-37).
    observed TEXT NOT NULL DEFAULT '' CHECK (length(observed) <= 256),
    path_rtt_us BIGINT CHECK (path_rtt_us >= 0),
    path_rttvar_us BIGINT CHECK (path_rttvar_us >= 0),
    path_samples INTEGER CHECK (path_samples >= 0),
    path_lost INTEGER CHECK (path_lost >= 0),
    CONSTRAINT node_link_legs_leg_key UNIQUE (role, epoch, route_id, generation),
    CONSTRAINT node_link_legs_close_check
        CHECK ((closed_at IS NULL) = (closed_by IS NULL) AND (closed_by IS NULL) = (close_reason IS NULL)),
    CONSTRAINT node_link_legs_owner_check CHECK (role = 'owner' OR (binding IS NULL AND bank_lost IS NULL))
);

CREATE INDEX node_link_legs_recent ON node_link_legs (opened_at DESC, id DESC);
CREATE INDEX node_link_legs_route ON node_link_legs (route_id, generation);
CREATE INDEX node_link_legs_unclosed ON node_link_legs (epoch) WHERE closed_at IS NULL;
