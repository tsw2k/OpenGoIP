//! The crate against the Python reference (`goipcore/node_wireguard.py`): the vectors in
//! `agent/vectors/wireguard.json`, which `tools/agent_vectors.py` writes.

use std::net::Ipv4Addr;

use opengoip_wg::{
    check_peers, parse_key, render, valid_endpoint, Base, Keys, Switch, WgPeer, HEADER, KEEPALIVE_SECONDS,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/wireguard.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes32(value: &Value) -> [u8; 32] {
    let text = value.as_str().unwrap();
    let bytes: Vec<u8> =
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

fn uuid(text: &str) -> [u8; 16] {
    let hex: String = text.chars().filter(|letter| *letter != '-').collect();
    let bytes: Vec<u8> = (0..32).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

#[test]
fn the_format_constants_match_the_reference() {
    let document = vectors();
    assert_eq!(document["format"], 1);
    assert_eq!(document["header"], HEADER);
    assert_eq!(document["keepalive_seconds"], u64::from(KEEPALIVE_SECONDS));
}

#[test]
fn keys_parse_as_the_reference_parses_them() {
    let document = vectors();
    let cases = document["keys"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let expected = (!case["key"].is_null()).then(|| bytes32(&case["key"]));
        assert_eq!(parse_key(text), expected, "{text:?}");
    }
}

#[test]
fn endpoints_are_valid_as_the_reference_finds_them() {
    let document = vectors();
    let cases = document["endpoints"].as_array().unwrap();
    assert!(cases.iter().any(|case| case["valid"] == true) && cases.iter().any(|case| case["valid"] == false));
    for case in cases {
        let text = case["text"].as_str().unwrap();
        assert_eq!(valid_endpoint(text), case["valid"].as_bool().unwrap(), "{text:?}");
    }
}

#[test]
fn a_switch_puts_the_same_key_in_force_at_the_same_moment() {
    let document = vectors();
    for case in document["switches"].as_array().unwrap() {
        let next = case["next"]
            .as_object()
            .map(|next| Switch { key: bytes32(&next["key"]), at: next["at"].as_i64().unwrap() });
        let keys = Keys { public_key: bytes32(&case["public_key"]), next };
        assert_eq!(keys.at(case["now"].as_i64().unwrap()), bytes32(&case["in_force"]), "{case}");
    }
}

#[test]
fn the_peers_file_is_the_reference_byte_for_byte_and_root_accepts_it() {
    let document = vectors();
    let files = document["files"].as_array().unwrap();
    assert!(files.len() >= 5);
    for case in files {
        let name = case["name"].as_str().unwrap();
        let peers: Vec<WgPeer> = case["peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|peer| WgPeer {
                node: uuid(peer["node"].as_str().unwrap()),
                address: peer["address"].as_str().unwrap().parse().unwrap(),
                public_key: bytes32(&peer["public_key"]),
                endpoint: peer["endpoint"].as_str().map(String::from),
            })
            .collect();
        let own = (!case["own"].is_null()).then(|| bytes32(&case["own"]));
        let text = render(own.as_ref(), &peers, case["nat"].as_bool().unwrap());
        assert_eq!(text, case["text"].as_str().unwrap(), "{name}");
        let checked = check_peers(&text, (Ipv4Addr::UNSPECIFIED, 0), &Base::default()).unwrap();
        assert_eq!((checked.interface_key, checked.peers.len()), (own, peers.len()), "{name}");
    }
}
