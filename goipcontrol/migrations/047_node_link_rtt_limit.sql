-- Node Link path admission (NODE_LINK_PROTOCOL_SPEC_EN.md NL-23). A binding may set the
-- highest path RTT of its card leg in milliseconds; the gateway node caps it at the relay's
-- 2000 ms GET RESPONSE repeat gap, which is also the limit of a binding without one.
ALTER TABLE node_link_bindings
    ADD COLUMN rtt_limit_ms INTEGER,
    ADD CONSTRAINT node_link_bindings_rtt_limit_check
        CHECK (rtt_limit_ms IS NULL OR rtt_limit_ms BETWEEN 1 AND 2000);
