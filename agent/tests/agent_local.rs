//! The authority's part played from the configuration (`local`).

#![cfg(target_os = "linux")]

use std::net::SocketAddr;

use opengoip_agent::admission::Store;
use opengoip_agent::config::parse;
use opengoip_agent::local::{LocalAuthority, LocalControl};
use opengoip_agent::node_link::RouteDescriptor;
use opengoip_agent::owner::Check;
use opengoip_agent::relay::Control;
use opengoip_agent::server::Authority;
use opengoip_agent::wire::SignedFrame;

const CONFIG: &str = "node = 11111111111111111111111111111111\nepoch_file = /tmp/e\ndevice_networks = 10.0.0.0/8\n\
tunnel_address = 10.9.0.2\n\
[peer]\nnode = 22222222222222222222222222222222\naddress = 10.9.0.1\nport = 7400\n\
[endpoint]\ngeneration = line-1\ndevice_id = gw\nrole = line\nwire_id = 101\ntransport = tcp\npassword = a\n\
[endpoint]\ngeneration = bank-1\ndevice_id = bank\nrole = bank\nwire_id = 201\ntransport = tcp\npassword = b\nsmbt32 = true\n\
[binding]\nid = local-1\nline_wire = 101\nbank_wire = 201\n\
[card]\ngateway_node = 22222222222222222222222222222222\nbank_wire = 201\ngrant = token\nrequire_bank_atr = true\n";

fn descriptor(gateway: u8, bank_wire: u32) -> RouteDescriptor {
    RouteDescriptor {
        gateway_node: [gateway; 16],
        gateway_line: [0x33; 16],
        gateway_wire_id: 101,
        sim_node: [0x11; 16],
        sim_source: [0x44; 16],
        sim_wire_id: bank_wire,
        source_kind: 1,
        transit_node: None,
    }
}

#[test]
fn only_configured_bindings_and_card_legs_are_authorized() {
    let mut control = LocalControl::new(&parse(CONFIG).unwrap());
    assert_eq!(control.check("local-1"), Check::Ready);
    assert_eq!(control.check("other"), Check::Revoked);
    assert!(control.card_started("local-1") && control.reset_saved("local-1"));
    assert!(control.route_closed("local-1", true, false));
    assert!(!control.route_closed("local-1", false, true));
    let profile = control.leg_profile(&descriptor(0x22, 201), b"token").expect("the [card] section");
    assert!(profile.require_bank_atr && !profile.ghsfvt_long);
    assert!(control.leg_profile(&descriptor(0x23, 201), b"token").is_none(), "another gateway node");
    assert!(control.leg_profile(&descriptor(0x22, 202), b"token").is_none(), "another bank slot");
    assert!(control.leg_profile(&descriptor(0x22, 201), b"forged").is_none(), "another grant");
}

#[test]
fn the_store_keeps_registrations_and_bank_slot_holders() {
    let config = parse(CONFIG).unwrap();
    let authority = LocalAuthority::new(&config);
    assert_eq!(authority.registry().endpoints.len(), 2);
    let peer: SocketAddr = "10.0.0.5:4000".parse().unwrap();
    let mut store = authority.store("conn-a", peer);
    assert!(store.current("line-1"));
    assert!(store.smbt32("bank") && !store.smbt32("gw"));
    assert!(!store.recently_seen("line-1"));
    assert_eq!(store.tcp_connection("line-1"), None);
    store.seen("line-1", 1, Some("conn-a"));
    let other = authority.datagram_store(peer);
    assert!(other.recently_seen("line-1"), "one store for every connection");
    assert_eq!(other.tcp_connection("line-1").as_deref(), Some("conn-a"));

    let bank = config.registry.endpoints[1].clone();
    let frame =
        SignedFrame { wire_id: 201, command: 1, source_role: 1, sequence: 1, digest: [0; 16], payload: Vec::new() };
    assert!(store.bank_record(&bank, &frame, Some("conn-a"), false), "a registration takes the slot");
    assert!(store.bank_record(&bank, &frame, Some("conn-a"), true));
    assert!(store.bank_record(&bank, &frame, Some("conn-b"), false), "a new registration takes it over");
    assert!(!store.bank_record(&bank, &frame, Some("conn-a"), true), "the old connection is stale");
    assert!(store.bank_record(&bank, &frame, Some("conn-b"), true));
    for _ in 0..30 {
        store.rejected("bad_signature", Some(101), Some(2), Some(1));
    }
}
