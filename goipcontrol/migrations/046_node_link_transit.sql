-- Node Link transit (NODE_LINK_PROTOCOL_SPEC_EN.md NL-10, NL-16). A binding between two
-- NAT nodes names a public transit node; the grant signs it as part of the descriptor.
ALTER TABLE node_link_bindings
    ADD COLUMN transit_node UUID REFERENCES node_link_nodes(node_id),
    ADD CONSTRAINT node_link_bindings_transit_check
        CHECK (transit_node IS NULL OR (transit_node <> gateway_node AND transit_node <> sim_node));
