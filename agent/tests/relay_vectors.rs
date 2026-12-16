//! Replays the relay trace vectors generated from the Python relay (`tools/relay_trace.py`).

use std::path::PathBuf;

use opengoip_agent::owner::{Check, Config, Oracle, Output, Owner, Side};
use opengoip_agent::wire::SignedFrame;
use serde_json::{json, Map, Value};

const START: f64 = 1000.0;
const LINE_WIRE: u32 = 101;
const BANK_WIRE: u32 = 202;

#[derive(Clone)]
enum Ack {
    All,
    Unknown,
    Through(u64),
}

struct Scripted {
    check: Check,
    card_started: bool,
    reset_saved: bool,
    notify: bool,
    ack: Ack,
}

impl Scripted {
    fn set(&mut self, key: &str, value: &Value) {
        match key {
            "check" => {
                self.check = match value.as_str() {
                    Some("ready") => Check::Ready,
                    Some("identity_pending") => Check::IdentityPending,
                    None => Check::Revoked,
                    Some(other) => panic!("unknown check {other}"),
                }
            }
            "card_started" => self.card_started = value.as_bool().unwrap(),
            "reset_saved" => self.reset_saved = value.as_bool().unwrap(),
            "notify" => self.notify = value.as_bool().unwrap(),
            other => panic!("unknown oracle key {other}"),
        }
    }
}

impl Oracle for Scripted {
    fn check(&mut self) -> Check {
        self.check
    }

    fn card_started(&mut self) -> bool {
        self.card_started
    }

    fn reset_saved(&mut self) -> bool {
        self.reset_saved
    }

    fn route_closed(&mut self, _notify_bank_loss: bool, _idle_binding: bool) -> bool {
        self.notify
    }

    fn acknowledged(&mut self, _side: Side, end: u64) -> Option<bool> {
        match self.ack {
            Ack::All => Some(true),
            Ack::Unknown => None,
            Ack::Through(acked) => Some(acked >= end),
        }
    }
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn render(outputs: Vec<Output>) -> Value {
    let (mut sent, mut events, mut trace) = (Vec::new(), Vec::new(), Vec::new());
    let mut result = Map::new();
    for output in outputs {
        match output {
            Output::Send(side, frames) => sent.push(json!([side.name(), hex(&frames.concat())])),
            Output::Event { side, command, reason, result } => {
                events.push(json!([side.name(), command, reason, result]))
            }
            Output::Trace(entry) => {
                trace.push(json!([entry.direction, entry.kind, entry.size, entry.code, entry.wire.as_deref().map(hex)]))
            }
            Output::Closed { notify_bank_loss, idle_binding } => {
                result.insert(
                    "closed".into(),
                    json!({"idle_binding": idle_binding, "notify_bank_loss": notify_bank_loss}),
                );
            }
            Output::Aborted { side, reason, reset_acknowledged, card_acknowledged, card_repeat_acknowledged } => {
                result.insert(
                    "aborted".into(),
                    json!({
                        "side": side.name(), "reason": reason, "reset_acknowledged": reset_acknowledged,
                        "card_acknowledged": card_acknowledged, "card_repeat_acknowledged": card_repeat_acknowledged,
                    }),
                );
            }
        }
    }
    for (key, items) in [("sent", sent), ("events", events), ("trace", trace)] {
        if !items.is_empty() {
            result.insert(key.into(), Value::Array(items));
        }
    }
    Value::Object(result)
}

fn replay(scenario: &Value) -> Vec<Value> {
    let route = scenario.get("route").cloned().unwrap_or(json!({}));
    let flag = |key: &str, default: bool| route.get(key).and_then(Value::as_bool).unwrap_or(default);
    let config = Config {
        line_wire: LINE_WIRE,
        bank_wire: BANK_WIRE,
        ghsfvt_long: flag("ghsfvt_long", true),
        require_bank_atr: flag("require_bank_atr", false),
        restart_after_peer: flag("restart_after_peer", false),
        authorized_until: if flag("authorized", true) { START + 10.0 } else { 0.0 },
        remote_bank: false,
    };
    let mut oracle =
        Scripted { check: Check::Ready, card_started: true, reset_saved: true, notify: true, ack: Ack::All };
    if let Some(initial) = scenario.get("oracle").and_then(Value::as_object) {
        for (key, value) in initial {
            oracle.set(key, value);
        }
    }
    let mut owner = Owner::new(&config, START);
    let mut results = Vec::new();
    for step in scenario["steps"].as_array().unwrap() {
        let now = START + step["at"].as_f64().unwrap();
        let outputs = if let Some(side) = step.get("from").and_then(Value::as_str) {
            let side = if side == "line" { Side::Line } else { Side::Bank };
            let frame = SignedFrame::decode(&unhex(step["frame"].as_str().unwrap())).expect("valid vector frame");
            owner.receive(side, &frame, now, &mut oracle)
        } else if step.get("tick").is_some() {
            owner.tick(now, &mut oracle)
        } else if let Some(ack) = step.get("ack") {
            oracle.ack = match ack {
                Value::Null => Ack::Unknown,
                Value::String(all) if all == "all" => Ack::All,
                value => Ack::Through(value.as_u64().unwrap()),
            };
            Vec::new()
        } else if let Some(changes) = step.get("oracle").and_then(Value::as_object) {
            for (key, value) in changes {
                oracle.set(key, value);
            }
            Vec::new()
        } else {
            panic!("unknown step {step}");
        };
        results.push(render(outputs));
    }
    results
}

fn check_file(name: &str) -> usize {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/relay").join(name);
    let document: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(document["format"], 1);
    let scenarios = document["scenarios"].as_array().unwrap();
    let mut failures = Vec::new();
    for scenario in scenarios {
        let expected = scenario["expect"].as_array().unwrap();
        let actual = replay(scenario);
        if let Some(step) = (0..expected.len().max(actual.len())).find(|&i| expected.get(i) != actual.get(i)) {
            failures.push(format!(
                "{} step {step} ({}):\n  expected {}\n  actual   {}",
                scenario["name"],
                scenario["steps"][step],
                expected.get(step).unwrap_or(&Value::Null),
                actual.get(step).unwrap_or(&Value::Null)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} scenarios differ:\n{}",
        failures.len(),
        scenarios.len(),
        failures.join("\n")
    );
    scenarios.len()
}

#[test]
fn handwritten_relay_traces_match_the_python_relay() {
    assert!(check_file("handwritten.json") >= 15);
}

#[test]
fn fuzzed_relay_traces_match_the_python_relay() {
    assert!(check_file("fuzz.json") >= 100);
}
