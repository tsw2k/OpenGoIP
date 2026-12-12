//! OpenGoIP site agent.
//!
//! This crate holds the parts of the agent that must behave exactly like the Python
//! reference: the native SIM wire (`wire`, `atr`), card exchange tracking (`card_trace`),
//! the route owner core (`owner`), Node Link (`node_link`, `link`) and the device listener
//! (`transport`, `plain_tcp`, `admission`, `listener`, `datagrams`), the relay (`relay`) and, on Linux,
//! device sockets and the accept loop (`sockets`, `server`) and the Node Link channels
//! (`channel`, with the node epoch in `epoch`). The `opengoip-agent` binary runs them with
//! a configuration file (`config`). The route authority's part (`local`) comes either from
//! that file alone or from a node authority (`authority`, Node Link NL-27), whose signed
//! card-leg grants are checked by `grant` (NL-17), and to which `legs` reports the node's
//! leg records (NL-40). The authority's peer list also gives the
//! node's WireGuard peers, which `wireguard` writes for root to apply with the separate
//! `opengoip-wg` crate and binary (`agent/wireguard`), the only place that knows WireGuard;
//! the agent uses that crate without its root side. Conformance is
//! checked against the vectors in `agent/vectors`, which `tools/agent_vectors.py`
//! generates from the Python reference (architecture items NODE-28 and NODE-29).

pub mod admission;
pub mod atr;
#[cfg(target_os = "linux")]
pub mod authority;
pub mod card_trace;
#[cfg(target_os = "linux")]
pub mod channel;
#[cfg(target_os = "linux")]
pub mod config;
pub mod datagrams;
pub mod epoch;
pub mod grant;
pub mod legs;
pub mod link;
pub mod listener;
#[cfg(target_os = "linux")]
pub mod local;
pub mod node_link;
pub mod owner;
pub mod plain_tcp;
pub mod relay;
#[cfg(target_os = "linux")]
pub mod server;
#[cfg(target_os = "linux")]
pub mod sockets;
pub mod transport;
pub mod wire;
#[cfg(target_os = "linux")]
pub mod wireguard;
