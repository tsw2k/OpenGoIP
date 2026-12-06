//! OpenGoIP site agent.
//!
//! This crate holds the parts of the agent that must behave exactly like the Python
//! reference: the native SIM wire (`wire`, `atr`), card exchange tracking
//! (`card_trace`) and the route owner core (`owner`). Conformance is checked against the
//! vectors in `agent/vectors`, which `tools/relay_trace.py` generates from the Python
//! relay (architecture items NODE-28 and NODE-29).

pub mod atr;
pub mod card_trace;
pub mod link;
pub mod node_link;
pub mod owner;
pub mod wire;
