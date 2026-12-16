//! The agent's WireGuard peers file (NL-12, NL-27).
//!
//! The agent holds no WireGuard key and no capability, and knows WireGuard only through the
//! `opengoip-wg` crate, which it uses without the root side. With `wireguard_peers` set, it
//! writes the peers of the authority's peer list to that file (`PeerWriter`), each with the
//! key in force by this node's clock, and names the public key this node's interface must
//! hold now. Root applies the file with `opengoip-wg apply`, which a systemd path unit runs
//! when the file changes.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use opengoip_wg::{base64_encode, PeerFile, WgPeer};

use crate::authority::{Listed, PeerList};
use crate::config::format_uuid;
use crate::local::log;

/// Why a listed peer has no `[Peer]` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOut {
    /// The operator enrolled the node without a WireGuard key.
    NoKey,
    /// The peer is at this node's or the authority's tunnel address, which the base owns.
    ReservedAddress,
}

impl LeftOut {
    pub fn name(self) -> &'static str {
        match self {
            LeftOut::NoKey => "no_key",
            LeftOut::ReservedAddress => "reserved_address",
        }
    }
}

/// The WireGuard peers of the authority's peer list with their keys in force at `now`, and
/// the nodes left out with why.
pub fn select(listed: &[Listed], reserved: &[Ipv4Addr], now: i64) -> (Vec<WgPeer>, Vec<([u8; 16], LeftOut)>) {
    let (mut peers, mut left_out) = (Vec::new(), Vec::new());
    for item in listed {
        let (node, address) = (item.peer.node, item.peer.address);
        match &item.wireguard {
            None => left_out.push((node, LeftOut::NoKey)),
            Some(_) if reserved.contains(&address) => left_out.push((node, LeftOut::ReservedAddress)),
            Some(wireguard) => peers.push(WgPeer {
                node,
                address,
                public_key: wireguard.keys.at(now),
                endpoint: wireguard.endpoint.clone(),
            }),
        }
    }
    (peers, left_out)
}

/// The peers file and the authority's last peer list.
pub struct PeerWriter {
    file: PeerFile,
    /// This node's and the authority's tunnel addresses, which the base configuration owns.
    reserved: [Ipv4Addr; 2],
    list: Option<PeerList>,
    /// The interface key the file last named.
    named: Option<[u8; 32]>,
}

impl PeerWriter {
    /// A NAT node (`nat`) keeps its peers with an endpoint alive.
    pub fn new(path: PathBuf, nat: bool, reserved: [Ipv4Addr; 2]) -> PeerWriter {
        PeerWriter { file: PeerFile::new(path, nat), reserved, list: None, named: None }
    }

    /// Take the authority's newest peer list.
    pub fn take(&mut self, list: PeerList) {
        self.list = Some(list);
    }

    /// Write the WireGuard peers of the authority's last list, with the keys in force at
    /// `now`, when they changed. A scheduled key switch takes effect here, by this node's
    /// clock (NL-12).
    pub fn write(&mut self, now: i64) {
        let Some(list) = &self.list else { return };
        let (peers, left_out) = select(&list.peers, &self.reserved, now);
        let own = list.own.map(|keys| keys.at(now));
        let path = self.file.path.display().to_string();
        match self.file.update(own.as_ref(), &peers) {
            Ok(false) => {}
            Ok(true) => {
                log("wireguard_peers", &[("path", &path), ("peers", &peers.len())]);
                for (node, reason) in left_out {
                    log("wireguard_peer_left_out", &[("peer", &format_uuid(&node)), ("reason", &reason.name())]);
                }
                if own != self.named {
                    let key = own.map_or("-".into(), |key| base64_encode(&key));
                    log("wireguard_interface_key", &[("key", &key)]);
                    self.named = own;
                }
            }
            Err(error) => log("wireguard_failed", &[("path", &path), ("error", &error)]),
        }
    }
}
