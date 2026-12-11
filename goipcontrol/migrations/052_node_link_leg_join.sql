-- The authority's join of leg records (NODE_LINK_PROTOCOL_SPEC_EN.md NL-27, NL-39, NL-40).
--
-- The authority records each generation it issues: the gateway node's epoch that asked
-- for it, the transit node it chose, and the life of the last grant. Each node reports
-- its leg records (`node_link_legs`) to the authority, which keeps one row per reporting
-- node, role, epoch, route and generation. The two ends of a leg and the issued
-- generation join on the route's id and generation.
CREATE TABLE node_link_generations (
    route_id BIGINT NOT NULL REFERENCES node_link_bindings(route_id),
    generation BIGINT NOT NULL CHECK (generation BETWEEN 1 AND 4294967295),
    gateway_epoch BIGINT NOT NULL CHECK (gateway_epoch BETWEEN 1 AND 4294967295),
    transit_node UUID,
    issued_at TIMESTAMPTZ NOT NULL,
    -- The end of the last grant of this generation, the first or a renewal (NL-22).
    not_after TIMESTAMPTZ NOT NULL,
    renewals INTEGER NOT NULL DEFAULT 0 CHECK (renewals >= 0),
    PRIMARY KEY (route_id, generation)
);

CREATE TABLE node_link_leg_reports (
    node_id UUID NOT NULL REFERENCES node_link_nodes(node_id),
    role TEXT NOT NULL CHECK (role IN ('owner', 'card')),
    epoch BIGINT NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    route_id BIGINT NOT NULL REFERENCES node_link_bindings(route_id),
    generation BIGINT NOT NULL CHECK (generation BETWEEN 1 AND 4294967295),
    peer_node UUID NOT NULL,
    delivery TEXT CHECK (delivery IN ('reported', 'unknown')),
    opened_at TIMESTAMPTZ NOT NULL,
    live_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    closed_by TEXT CHECK (closed_by IN ('local', 'remote', 'channel', 'restart')),
    close_reason TEXT CHECK (length(close_reason) BETWEEN 1 AND 64),
    bank_lost BOOLEAN,
    exchange_open BOOLEAN,
    observed TEXT NOT NULL DEFAULT '' CHECK (length(observed) <= 256),
    path_rtt_us BIGINT CHECK (path_rtt_us >= 0),
    path_rttvar_us BIGINT CHECK (path_rttvar_us >= 0),
    path_samples INTEGER CHECK (path_samples >= 0),
    path_lost INTEGER CHECK (path_lost >= 0),
    reported_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (node_id, role, epoch, route_id, generation),
    CONSTRAINT node_link_leg_reports_close_check
        CHECK ((closed_at IS NULL) = (closed_by IS NULL) AND (closed_by IS NULL) = (close_reason IS NULL)),
    CONSTRAINT node_link_leg_reports_owner_check CHECK (role = 'owner' OR bank_lost IS NULL)
);
CREATE INDEX node_link_leg_reports_route ON node_link_leg_reports (route_id, generation);

-- On the node: each change of a leg record raises its revision; the revision that the
-- authority accepted or refused is `reported_revision`.
ALTER TABLE node_link_legs
    ADD COLUMN revision BIGINT NOT NULL DEFAULT 1 CHECK (revision >= 1),
    ADD COLUMN reported_revision BIGINT NOT NULL DEFAULT 0 CHECK (reported_revision >= 0);
CREATE INDEX node_link_legs_unreported ON node_link_legs (id) WHERE reported_revision < revision;
