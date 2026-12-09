//! The agent's side of the WireGuard peers: which peers of the authority's list get a
//! `[Peer]` section, each with the key in force by the agent's clock. The peers file itself
//! and the root side are tested in `agent/wireguard`.

#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;

use opengoip_agent::authority::Listed;
use opengoip_agent::channel::Peer;
use opengoip_agent::wireguard::{select, LeftOut};
use opengoip_wg::{Keys, Switch, WgPeer, WireGuard};

fn peer(node: u8, address: [u8; 4], endpoint: Option<&str>) -> WgPeer {
    WgPeer {
        node: [node; 16],
        address: Ipv4Addr::from(address),
        public_key: [node; 32],
        endpoint: endpoint.map(String::from),
    }
}

#[test]
fn a_peer_without_a_key_or_at_a_reserved_address_is_left_out() {
    let listed = |node: u8, address: [u8; 4], key: bool| Listed {
        peer: Peer { node: [node; 16], address: Ipv4Addr::from(address), port: None },
        wireguard: key.then_some(WireGuard { keys: Keys { public_key: [node; 32], next: None }, endpoint: None }),
    };
    let reserved = [Ipv4Addr::new(10, 70, 0, 1), Ipv4Addr::new(10, 70, 0, 254)];
    let list = [
        listed(2, [10, 70, 0, 2], true),
        listed(3, [10, 70, 0, 3], false),
        listed(4, [10, 70, 0, 254], true),
        listed(5, [10, 70, 0, 1], true),
        listed(6, [10, 70, 0, 6], true),
    ];
    let (peers, left_out) = select(&list, &reserved, 0);
    assert_eq!(peers, vec![peer(2, [10, 70, 0, 2], None), peer(6, [10, 70, 0, 6], None)]);
    assert_eq!(
        left_out,
        vec![([3; 16], LeftOut::NoKey), ([4; 16], LeftOut::ReservedAddress), ([5; 16], LeftOut::ReservedAddress)]
    );
    assert_eq!((LeftOut::NoKey.name(), LeftOut::ReservedAddress.name()), ("no_key", "reserved_address"));
}

#[test]
fn the_agent_writes_each_peer_with_its_key_in_force_by_its_own_clock() {
    let keys = Keys { public_key: [1; 32], next: Some(Switch { key: [2; 32], at: 1000 }) };
    let listed = Listed {
        peer: Peer { node: [2; 16], address: Ipv4Addr::new(10, 70, 0, 2), port: None },
        wireguard: Some(WireGuard { keys, endpoint: Some("203.0.113.2:51820".into()) }),
    };
    let reserved = [Ipv4Addr::new(10, 70, 0, 1), Ipv4Addr::new(10, 70, 0, 254)];
    let before = select(std::slice::from_ref(&listed), &reserved, 999).0;
    let after = select(std::slice::from_ref(&listed), &reserved, 1000).0;
    assert_eq!((before[0].public_key, after[0].public_key), ([1; 32], [2; 32]));
    assert_eq!(after[0].endpoint.as_deref(), Some("203.0.113.2:51820"));
}
