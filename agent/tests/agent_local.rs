//! The authority's part played from the configuration (`local`).

#![cfg(target_os = "linux")]

use std::net::SocketAddr;

use ed25519_dalek::{Signer, SigningKey};
use opengoip_agent::admission::Store;
use opengoip_agent::config::parse;
use opengoip_agent::grant::{self, PublishedKey};
use opengoip_agent::local::{LocalAuthority, LocalControl, SharedGranted};
use opengoip_agent::node_link::{Direction, RouteDescriptor};
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{Control, GrantCheck, Profile};
use opengoip_agent::server::Authority;
use opengoip_agent::wire::SignedFrame;
use sha2::{Digest, Sha256};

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
    let mut control = LocalControl::new(&parse(CONFIG).unwrap(), None);
    assert_eq!(control.check("local-1"), Check::Ready);
    assert_eq!(control.check("other"), Check::Revoked);
    assert!(control.card_started("local-1") && control.reset_saved("local-1"));
    assert!(control.route_closed("local-1", true, false));
    assert!(!control.route_closed("local-1", false, true));
    let profile = control.leg_profile(1, 1, &descriptor(0x22, 201), b"token").expect("the [card] section");
    assert!(profile.require_bank_atr && !profile.ghsfvt_long);
    assert!(control.leg_profile(1, 1, &descriptor(0x23, 201), b"token").is_none(), "another gateway node");
    assert!(control.leg_profile(1, 1, &descriptor(0x22, 202), b"token").is_none(), "another bank slot");
    assert!(control.leg_profile(1, 1, &descriptor(0x22, 201), b"forged").is_none(), "another grant");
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

/// A grant for route 7 at `generation`, signed with the vector test key A, valid for 600 s.
fn signed(descriptor: &RouteDescriptor, generation: u32, flags: u8) -> Vec<u8> {
    let now = grant::unix_now();
    signed_at(descriptor, generation, flags, now, now + 600)
}

fn signed_at(descriptor: &RouteDescriptor, generation: u32, flags: u8, issued_at: i64, not_after: i64) -> Vec<u8> {
    let key = SigningKey::from_bytes(&Sha256::digest(b"OpenGoIP grant vector key A").into());
    let mut raw = vec![1u8];
    raw.extend_from_slice(&grant::key_id(&key.verifying_key().to_bytes()));
    raw.extend_from_slice(&7u64.to_le_bytes());
    raw.extend_from_slice(&generation.to_le_bytes());
    raw.extend_from_slice(&issued_at.to_le_bytes());
    raw.extend_from_slice(&not_after.to_le_bytes());
    raw.push(flags);
    let mut message = grant::CONTEXT.to_vec();
    message.extend_from_slice(&descriptor.encode());
    message.extend_from_slice(&raw);
    raw.extend_from_slice(&key.sign(&message).to_bytes());
    raw
}

#[test]
fn with_an_authority_bindings_and_card_legs_follow_what_it_published() {
    let shared = SharedGranted::default();
    let mut control = LocalControl::new(&parse(CONFIG).unwrap(), Some(shared.clone()));
    assert_eq!(control.check("local-1"), Check::Ready, "a local binding of the file");
    assert_eq!(control.check("remote-1"), Check::Revoked);
    shared.lock().unwrap().bindings.insert("remote-1".into());
    assert_eq!(control.check("remote-1"), Check::Ready);
    shared.lock().unwrap().bindings.clear();
    assert_eq!(control.check("remote-1"), Check::Revoked, "released at the authority");

    let route = descriptor(0x22, 201);
    let raw = signed(&route, 5, grant::GHSFVT_LONG);
    assert!(control.leg_profile(7, 5, &route, &raw).is_none(), "no keys yet");
    let key = SigningKey::from_bytes(&Sha256::digest(b"OpenGoIP grant vector key A").into()).verifying_key().to_bytes();
    let now = grant::unix_now();
    shared.lock().unwrap().keys = vec![PublishedKey::new(grant::key_id(&key), key, now - 60, now + 60).unwrap()];
    let profile = control.leg_profile(7, 5, &route, &raw).expect("a grant under a published key");
    assert!(profile.ghsfvt_long && !profile.require_bank_atr);
    assert!(control.leg_profile(7, 6, &route, &raw).is_none(), "another generation");
    assert!(control.leg_profile(8, 5, &route, &raw).is_none(), "another route");
    assert!(control.leg_profile(7, 5, &descriptor(0x22, 202), &raw).is_none(), "another bank slot");
    let mut elsewhere = descriptor(0x22, 201);
    elsewhere.sim_node = [0x55; 16];
    let for_elsewhere = signed(&elsewhere, 5, 0);
    assert!(control.leg_profile(7, 5, &elsewhere, &for_elsewhere).is_none(), "a grant for another SIM node");
    // The shared text of a [card] section counts for nothing once there is an authority.
    assert!(control.leg_profile(1, 1, &route, b"token").is_none());
}

fn publish_key_a(shared: &SharedGranted) {
    let key = SigningKey::from_bytes(&Sha256::digest(b"OpenGoIP grant vector key A").into()).verifying_key().to_bytes();
    let now = grant::unix_now();
    shared.lock().unwrap().keys = vec![PublishedKey::new(grant::key_id(&key), key, now - 3600, now + 3600).unwrap()];
}

#[test]
fn a_live_leg_keeps_its_grant_while_it_verifies() {
    let shared = SharedGranted::default();
    let mut control = LocalControl::new(&parse(CONFIG).unwrap(), Some(shared.clone()));
    let route = descriptor(0x22, 201);
    let profile = Profile { ghsfvt_long: true, require_bank_atr: false };
    let now = grant::unix_now();
    let raw = signed(&route, 5, grant::GHSFVT_LONG);
    assert_eq!(control.leg_grant(7, 5, &route, &raw, &profile), GrantCheck::Revoked, "its key is not published");
    publish_key_a(&shared);
    assert_eq!(control.leg_grant(7, 5, &route, &raw, &profile), GrantCheck::Valid);
    let other = Profile { ghsfvt_long: false, require_bank_atr: false };
    assert_eq!(control.leg_grant(7, 5, &route, &raw, &other), GrantCheck::Invalid, "a renewal keeps the profile");
    assert_eq!(control.leg_grant(7, 6, &route, &raw, &profile), GrantCheck::Invalid, "another generation");
    let expired = signed_at(&route, 5, grant::GHSFVT_LONG, now - 700, now - 1);
    assert_eq!(control.leg_grant(7, 5, &route, &expired, &profile), GrantCheck::Expired);
    let ending = signed_at(&route, 5, grant::GHSFVT_LONG, now - 700, now + 2);
    assert_eq!(control.leg_grant(7, 5, &route, &ending, &profile), GrantCheck::Valid, "not_after is still ahead");
    shared.lock().unwrap().keys.clear();
    assert_eq!(control.leg_grant(7, 5, &route, &raw, &profile), GrantCheck::Revoked, "the key was revoked");

    // Without an authority the [card] section's grant never expires.
    let mut control = LocalControl::new(&parse(CONFIG).unwrap(), None);
    let card = Profile { ghsfvt_long: false, require_bank_atr: true };
    assert_eq!(control.leg_grant(1, 1, &route, b"token", &card), GrantCheck::Valid);
    assert_eq!(control.leg_grant(1, 1, &route, b"forged", &card), GrantCheck::Invalid);
    assert_eq!(control.leg_grant(1, 1, &route, b"token", &profile), GrantCheck::Invalid);
}

#[test]
fn a_transit_grant_must_name_this_node_as_its_transit_node() {
    let shared = SharedGranted::default();
    let mut control = LocalControl::new(&parse(CONFIG).unwrap(), Some(shared.clone()));
    publish_key_a(&shared);
    // This node (0x11) carries a route between two other nodes.
    let mut through = descriptor(0x22, 201);
    through.sim_node = [0x55; 16];
    through.transit_node = Some([0x11; 16]);
    let raw = signed(&through, 5, 0);
    assert_eq!(control.transit_grant(7, 5, &through, &raw, Direction::Card), Ok(()));
    assert_eq!(control.transit_grant(7, 6, &through, &raw, Direction::Card), Err("route"));
    // A line leg's grant (NL-31) holds only for an OPEN toward the line, and the other way round.
    let line = signed(&through, 5, grant::LINE_LEG);
    assert_eq!(control.transit_grant(7, 5, &through, &line, Direction::Line), Ok(()));
    assert_eq!(control.transit_grant(7, 5, &through, &line, Direction::Card), Err("leg"));
    assert_eq!(control.transit_grant(7, 5, &through, &raw, Direction::Line), Err("leg"));
    assert!(control.leg_profile(7, 5, &through, &raw).is_none(), "a transit node is no card device end");

    // Its own route through another node: the grant names it as SIM node, not as transit node.
    let mut own = descriptor(0x22, 201);
    own.transit_node = Some([0x55; 16]);
    let own_raw = signed(&own, 5, 0);
    assert_eq!(control.transit_grant(7, 5, &own, &own_raw, Direction::Card), Err("not_transit"));
    assert!(control.leg_profile(7, 5, &own, &own_raw).is_some(), "the card device end of its own route");

    // Without an authority there are no keys to check a transit grant with.
    let mut control = LocalControl::new(&parse(CONFIG).unwrap(), None);
    assert_eq!(control.transit_grant(7, 5, &through, &raw, Direction::Card), Err("no_authority"));
}
