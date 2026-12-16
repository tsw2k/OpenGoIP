-- Node Link WireGuard peers (NODE_LINK_PROTOCOL_SPEC_EN.md NL-12, NL-27). A node may be
-- enrolled with its WireGuard public key and, when others reach it directly, its underlay
-- endpoint; the peer list carries both, and each node's peer for another allows exactly that
-- node's tunnel address. A key names one node, and an endpoint needs a key.
ALTER TABLE node_link_nodes
    ADD COLUMN wg_public_key BYTEA,
    ADD COLUMN wg_endpoint TEXT,
    ADD CONSTRAINT node_link_nodes_wg_public_key_check
        CHECK (wg_public_key IS NULL OR octet_length(wg_public_key) = 32),
    ADD CONSTRAINT node_link_nodes_wg_endpoint_check
        CHECK (wg_endpoint IS NULL OR (wg_public_key IS NOT NULL AND length(wg_endpoint) <= 261
                                       AND wg_endpoint ~ '^[^[:space:]#]+:[1-9][0-9]{0,4}$')),
    ADD CONSTRAINT node_link_nodes_wg_public_key_key UNIQUE (wg_public_key);
