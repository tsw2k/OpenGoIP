//! The agent checks route grants as the Python reference does (`agent/vectors/grants.json`,
//! from `tools/grant_vectors.py`): the same verdict, the same failed check, the same profile.

use std::path::PathBuf;

use opengoip_agent::grant::{self, Check, PublishedKey};
use opengoip_agent::node_link::{Direction, RouteDescriptor};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap()).collect()
}

fn uuid(text: &str) -> [u8; 16] {
    unhex(&text.replace('-', "")).try_into().unwrap()
}

fn descriptor(raw: &[u8]) -> RouteDescriptor {
    let node = |offset: usize| -> [u8; 16] { raw[offset..offset + 16].try_into().unwrap() };
    let word = |offset: usize| u32::from_le_bytes(raw[offset..offset + 4].try_into().unwrap());
    let transit = node(73);
    let descriptor = RouteDescriptor {
        gateway_node: node(0),
        gateway_line: node(16),
        gateway_wire_id: word(32),
        sim_node: node(36),
        sim_source: node(52),
        sim_wire_id: word(68),
        source_kind: raw[72],
        transit_node: (transit != [0; 16]).then_some(transit),
    };
    assert_eq!(descriptor.encode(), raw, "the descriptor layout of NL-16");
    descriptor
}

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/grants.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn keys(document: &Value) -> Vec<PublishedKey> {
    (document["keys"].as_array().unwrap().iter())
        .map(|key| {
            PublishedKey::new(
                unhex(key["key_id"].as_str().unwrap()).try_into().unwrap(),
                unhex(key["public_key"].as_str().unwrap()).try_into().unwrap(),
                key["not_before"].as_i64().unwrap(),
                key["not_after"].as_i64().unwrap(),
            )
            .unwrap()
        })
        .collect()
}

#[test]
fn grants_get_the_verdict_of_the_reference() {
    let document = vectors();
    assert_eq!(unhex(document["signing"]["context"].as_str().unwrap()), grant::CONTEXT);
    assert_eq!(document["signing"]["size"].as_u64().unwrap() as usize, grant::SIZE);
    let keys = keys(&document);
    let cases = document["cases"].as_array().unwrap();
    assert!(cases.len() >= 35);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let descriptor = descriptor(&unhex(case["descriptor"].as_str().unwrap()));
        let receiver = uuid(case["receiver"].as_str().unwrap());
        let check = Check {
            descriptor: &descriptor,
            route_id: case["route_id"].as_u64().unwrap(),
            generation: case["generation"].as_u64().unwrap() as u32,
            keys: &keys,
            receiver: &receiver,
            now: case["now"].as_i64().unwrap(),
            toward: if case["toward"] == "line" { Direction::Line } else { Direction::Card },
        };
        let outcome = check.verify(&unhex(case["grant"].as_str().unwrap()));
        let expect = &case["expect"];
        match (&outcome, expect.get("ok")) {
            (Ok(grant), Some(ok)) => {
                assert_eq!(grant.ghsfvt_long(), ok["ghsfvt_long"].as_bool().unwrap(), "{name}");
                assert_eq!(grant.require_bank_atr(), ok["require_bank_atr"].as_bool().unwrap(), "{name}");
                assert_eq!(grant.line_leg(), ok["line_leg"].as_bool().unwrap(), "{name}");
                assert_eq!(grant.not_after, ok["not_after"].as_i64().unwrap(), "{name}");
            }
            (Err(reason), None) => assert_eq!(*reason, expect["error"].as_str().unwrap(), "{name}"),
            _ => panic!("{name}: agent {outcome:?}, reference {expect}"),
        }
    }
}

#[test]
fn a_published_key_must_match_its_id_and_window() {
    let document = vectors();
    let [first, second] = &keys(&document)[..] else { panic!("two keys") };
    assert!(PublishedKey::new(second.key_id, first.public_key, first.not_before, first.not_after).is_err());
    assert!(PublishedKey::new(first.key_id, first.public_key, first.not_after, first.not_before).is_err());
    assert_eq!(grant::key_id(&first.public_key), first.key_id);
}

#[test]
fn no_published_key_means_no_grant() {
    let document = vectors();
    let case = &document["cases"][0];
    assert_eq!(case["name"], "valid");
    let descriptor = descriptor(&unhex(case["descriptor"].as_str().unwrap()));
    let receiver = uuid(case["receiver"].as_str().unwrap());
    let check = Check {
        descriptor: &descriptor,
        route_id: 7,
        generation: 3,
        keys: &[],
        receiver: &receiver,
        now: 0,
        toward: Direction::Card,
    };
    assert_eq!(check.verify(&unhex(case["grant"].as_str().unwrap())), Err("unknown_key"));
}
