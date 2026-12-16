//! The UDP registration path of the device listener, as `goipcontrol/remote_sim_listener.py`
//! `SimDatagrams` defines it for the `udp` and `udp_rc4` transports.
//!
//! A UDP device only registers: each datagram is admitted on its own against the local
//! credential table, without a connection, and a registration is answered to the sender.
//! Card frames need a TCP transport (`admission::supports_command`). Datagrams wait in a
//! bounded queue (`Inbox`): one of a size outside the signed frame limits, from outside the
//! device networks, or that finds the queue full, is dropped without a record.

use std::collections::VecDeque;

use crate::admission::{Packet, Registry, Store, MAX_PACKET, SIGNED_LENGTH};
use crate::transport::Transport;

/// Datagrams waiting to be served (`asyncio.Queue(maxsize=64)`).
pub const QUEUE_LIMIT: usize = 64;

/// Is a datagram of this size served at all (`datagram_received`)?
pub fn servable(size: usize) -> bool {
    (SIGNED_LENGTH..=MAX_PACKET).contains(&size)
}

/// The bounded queue between the socket and the serving thread.
#[derive(Debug)]
pub struct Inbox<P> {
    queue: VecDeque<(Vec<u8>, P)>,
}

impl<P> Default for Inbox<P> {
    fn default() -> Self {
        Inbox { queue: VecDeque::with_capacity(QUEUE_LIMIT) }
    }
}

impl<P> Inbox<P> {
    /// A datagram arrived from `peer`; `allowed` when the peer is in the device networks.
    /// False when it was dropped.
    pub fn offer(&mut self, packet: &[u8], peer: P, allowed: bool) -> bool {
        if !servable(packet.len()) || !allowed || self.queue.len() >= QUEUE_LIMIT {
            return false;
        }
        self.queue.push_back((packet.to_vec(), peer));
        true
    }

    pub fn take(&mut self) -> Option<(Vec<u8>, P)> {
        self.queue.pop_front()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Serve one queued datagram (`SimDatagrams.run`): a rejection goes to the store, and a
/// registration gives the reply to send back to the sender.
pub fn serve<S: Store>(
    registry: &Registry,
    store: &mut S,
    mode: Transport,
    data: &[u8],
    source: &str,
) -> Option<Vec<u8>> {
    debug_assert!(!mode.tcp(), "TCP transports are served by the connection loop");
    let packet = Packet { data, source, transport: mode, generation: None, connection: None, established: false };
    match registry.register(store, packet) {
        Ok(admitted) => admitted.reply,
        Err(rejected) => {
            store.rejected(rejected.reason, rejected.wire_id, rejected.role, rejected.command);
            None
        }
    }
}
