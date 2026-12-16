-- Node Link transit selection (NODE_LINK_PROTOCOL_SPEC_EN.md NL-10, NL-23, NL-27). A binding
-- between two NAT nodes lists its transit candidates in the operator's order; at each OPEN
-- the authority chooses one by the channel RTTs that the two ends report, and the binding's
-- `transit_node` names the transit node of its current generation.
CREATE TABLE node_link_binding_transits (
    route_id BIGINT NOT NULL REFERENCES node_link_bindings(route_id),
    node_id UUID NOT NULL REFERENCES node_link_nodes(node_id),
    rank SMALLINT NOT NULL CHECK (rank BETWEEN 0 AND 7),
    PRIMARY KEY (route_id, node_id),
    UNIQUE (route_id, rank)
);
INSERT INTO node_link_binding_transits(route_id, node_id, rank)
    SELECT route_id, transit_node, 0 FROM node_link_bindings WHERE transit_node IS NOT NULL;
ALTER TABLE node_link_bindings
    ADD CONSTRAINT node_link_bindings_transit_candidate
        FOREIGN KEY (route_id, transit_node) REFERENCES node_link_binding_transits(route_id, node_id);

-- The last channel RTT of each active channel, as each node reported it with its heartbeat.
-- A report replaces the node's previous one; a registration clears it.
CREATE TABLE node_link_channel_rtts (
    node_id UUID NOT NULL REFERENCES node_link_nodes(node_id),
    peer_id UUID NOT NULL REFERENCES node_link_nodes(node_id),
    rtt_us BIGINT NOT NULL CHECK (rtt_us BETWEEN 0 AND 60000000),
    reported_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (node_id, peer_id),
    CHECK (node_id <> peer_id)
);
