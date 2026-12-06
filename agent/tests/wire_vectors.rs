//! Decoding results of the Python reference parsers (`tools/agent_vectors.py`).

use std::path::PathBuf;

use opengoip_agent::{atr, wire};
use serde_json::Value;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/wire.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(document["format"], 1);
    document
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

#[test]
fn signed_frames_decode_like_the_reference() {
    let document = vectors();
    let cases = document["signed"].as_array().unwrap();
    for case in cases {
        let raw = unhex(case["hex"].as_str().unwrap());
        let decoded = wire::SignedFrame::decode(&raw);
        assert_eq!(decoded.is_ok(), case["valid"].as_bool().unwrap(), "{}", case["hex"]);
        if let Ok(frame) = decoded {
            assert_eq!(frame.wire_id as u64, case["wire_id"].as_u64().unwrap());
            assert_eq!(frame.command as u64, case["command"].as_u64().unwrap());
            assert_eq!(frame.source_role as u64, case["role"].as_u64().unwrap());
            assert_eq!(frame.sequence as i64, case["sequence"].as_i64().unwrap());
            assert_eq!(hex(&frame.payload), case["payload"].as_str().unwrap());
            assert_eq!(hex(&frame.relay(7)), case["relay_to_7"].as_str().unwrap());
            assert_eq!(frame.encode(), raw);
        }
    }
    assert!(cases.iter().filter(|case| case["valid"] == true).count() >= 20);
}

#[test]
fn controls_encode_like_the_reference() {
    let document = vectors();
    for case in document["controls"].as_array().unwrap() {
        let encoded = wire::control(
            case["recipient"].as_u64().unwrap() as u32,
            case["command"].as_u64().unwrap() as u16,
            case["aux"].as_u64().unwrap() as u16,
        );
        assert_eq!(encoded.ok().map(|raw| hex(&raw)).as_deref(), case["hex"].as_str(), "{case}");
        if let Some(raw) = case["hex"].as_str() {
            assert!(wire::decode_control(&unhex(raw)).is_ok());
        }
    }
}

#[test]
fn atrs_parse_like_the_reference() {
    let document = vectors();
    let cases = document["atr"].as_array().unwrap();
    for case in cases {
        let parsed = atr::parse(&unhex(case["hex"].as_str().unwrap()));
        assert_eq!(parsed.is_some(), case["valid"].as_bool().unwrap(), "{}", case["hex"]);
        if let Some(parsed) = parsed {
            let protocols: Vec<u64> = (0..16).filter(|bit| parsed.protocols & (1 << bit) != 0).collect();
            let expected: Vec<u64> =
                case["protocols"].as_array().unwrap().iter().map(|p| p.as_u64().unwrap()).collect();
            assert_eq!(protocols, expected, "{}", case["hex"]);
        }
    }
    assert!(cases.iter().filter(|case| case["valid"] == true).count() >= 50);
}
