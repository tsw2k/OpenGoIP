-- Node Link WireGuard key rotation (NODE_LINK_PROTOCOL_SPEC_EN.md NL-12, NL-27). The
-- operator schedules a node's next WireGuard public key and the time at which every peer,
-- the authority's host and the node itself switch to it. From that time the next key is
-- the node's key. A next key comes with its switch time, needs a current key, differs from
-- it, and names one node.
ALTER TABLE node_link_nodes
    ADD COLUMN wg_next_key BYTEA,
    ADD COLUMN wg_switch_at TIMESTAMPTZ,
    ADD CONSTRAINT node_link_nodes_wg_next_key_check
        CHECK (wg_next_key IS NULL OR octet_length(wg_next_key) = 32),
    ADD CONSTRAINT node_link_nodes_wg_switch_check
        CHECK ((wg_next_key IS NULL) = (wg_switch_at IS NULL)
               AND (wg_next_key IS NULL OR (wg_public_key IS NOT NULL AND wg_next_key <> wg_public_key))),
    ADD CONSTRAINT node_link_nodes_wg_next_key_key UNIQUE (wg_next_key);
