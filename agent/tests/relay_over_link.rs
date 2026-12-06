//! The relay trace vectors replayed across Node Link: the owner core on node A with its card
//! leg on a route endpoint, the card device end on node B in front of the bank. Each
//! scenario must produce the outputs that the Python relay produced with a local bank.
//!
//! Acknowledgement crosses as DELIVERED, so it can only grow. Scenarios whose scripted
//! acknowledgement shrinks below bytes already written, or becomes unknown, have no
//! Node Link equivalent and are skipped; the test checks that most scenarios run.

use std::path::PathBuf;

use opengoip_agent::link::{Authority, CardLink, Device, LinkOutput, OwnerLink};
use opengoip_agent::node_link::{delivery_mode, RouteDescriptor, RouteTable};
use opengoip_agent::owner::{Check, Config, Output, Owner};
use opengoip_agent::wire::SignedFrame;
use serde_json::{json, Map, Value};

const START: f64 = 1000.0;
const LINE_WIRE: u32 = 101;
const BANK_WIRE: u32 = 202;

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

struct Scripted {
    check: Check,
    card_started: bool,
    reset_saved: bool,
    notify: bool,
}

impl Scripted {
    fn set(&mut self, key: &str, value: &Value) {
        match key {
            "check" => {
                self.check = match value.as_str() {
                    Some("ready") => Check::Ready,
                    Some("identity_pending") => Check::IdentityPending,
                    _ => Check::Revoked,
                }
            }
            "card_started" => self.card_started = value.as_bool().unwrap(),
            "reset_saved" => self.reset_saved = value.as_bool().unwrap(),
            "notify" => self.notify = value.as_bool().unwrap(),
            other => panic!("unknown oracle key {other}"),
        }
    }
}

impl Authority for Scripted {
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

    fn line_acknowledged(&mut self, _end: u64) -> Option<bool> {
        Some(true)
    }
}

/// The bank behind node B: plain TCP, so device offsets equal inner-frame offsets.
struct Bank {
    written: u64,
    acknowledged: Option<u64>,
    received: Vec<Vec<u8>>,
}

impl Device for Bank {
    fn send(&mut self, raw: &[u8]) -> Option<u64> {
        self.written += raw.len() as u64;
        self.received.push(raw.to_vec());
        Some(self.written)
    }

    fn acknowledged(&mut self, end: u64) -> Option<bool> {
        Some(self.acknowledged.map_or(true, |acked| acked >= end))
    }
}

struct Pair {
    owner: OwnerLink,
    card: CardLink,
    bank: Bank,
    authority: Scripted,
    now: f64,
    out: Vec<Value>,
    events: Vec<Value>,
    trace: Vec<Value>,
    end: Map<String, Value>,
}

impl Pair {
    fn carry(&mut self, outputs: Vec<LinkOutput>) {
        for output in outputs {
            match output {
                LinkOutput::Envelope(envelope) => {
                    let (outcome, accepted) = self.card.receive(&envelope, &mut self.bank);
                    assert!(accepted);
                    for raw in self.bank.received.drain(..) {
                        self.out.push(json!(["bank", hex(&raw)]));
                    }
                    if let Some(reply) = outcome.reply {
                        let outputs = self.owner.from_channel(&reply, self.now, &mut self.authority);
                        self.carry(outputs);
                    }
                    self.report();
                }
                LinkOutput::Owner(Output::Send(side, frames)) => {
                    self.out.push(json!([side.name(), hex(&frames.concat())]))
                }
                LinkOutput::Owner(Output::Event { side, command, reason, result }) => {
                    self.events.push(json!([side.name(), command, reason, result]))
                }
                LinkOutput::Owner(Output::Trace(entry)) => self.trace.push(json!([
                    entry.direction,
                    entry.kind,
                    entry.size,
                    entry.code,
                    entry.wire.as_deref().map(hex)
                ])),
                LinkOutput::Owner(Output::Closed { notify_bank_loss, idle_binding }) => {
                    self.end.insert(
                        "closed".into(),
                        json!({"idle_binding": idle_binding, "notify_bank_loss": notify_bank_loss}),
                    );
                }
                LinkOutput::Owner(Output::Aborted {
                    side,
                    reason,
                    reset_acknowledged,
                    card_acknowledged,
                    card_repeat_acknowledged,
                }) => {
                    self.end.insert("aborted".into(), json!({
                        "side": side.name(), "reason": reason, "reset_acknowledged": reset_acknowledged,
                        "card_acknowledged": card_acknowledged, "card_repeat_acknowledged": card_repeat_acknowledged,
                    }));
                }
                LinkOutput::LegClosed(_) | LinkOutput::Rtt(_) => {}
            }
        }
    }

    fn report(&mut self) {
        if let Some(delivered) = self.card.report(&mut self.bank).unwrap() {
            let outputs = self.owner.from_channel(&delivered, self.now, &mut self.authority);
            self.carry(outputs);
        }
    }

    fn take(&mut self) -> Value {
        let mut result = std::mem::take(&mut self.end);
        for (key, items) in [("sent", &mut self.out), ("events", &mut self.events), ("trace", &mut self.trace)] {
            if !items.is_empty() {
                result.insert(key.into(), Value::Array(std::mem::take(items)));
            }
        }
        Value::Object(result)
    }
}

fn connect(scenario: &Value) -> Pair {
    let route = scenario.get("route").cloned().unwrap_or(json!({}));
    let flag = |key: &str, default: bool| route.get(key).and_then(Value::as_bool).unwrap_or(default);
    let config = Config {
        line_wire: LINE_WIRE,
        bank_wire: BANK_WIRE,
        ghsfvt_long: flag("ghsfvt_long", true),
        require_bank_atr: flag("require_bank_atr", false),
        restart_after_peer: flag("restart_after_peer", false),
        authorized_until: if flag("authorized", true) { START + 10.0 } else { 0.0 },
        remote_bank: true,
    };
    let descriptor = RouteDescriptor {
        gateway_node: [1; 16],
        gateway_line: [2; 16],
        gateway_wire_id: LINE_WIRE,
        sim_node: [3; 16],
        sim_source: [4; 16],
        sim_wire_id: BANK_WIRE,
        source_kind: 1,
        transit_node: None,
    };
    let (mut a, mut b) = (RouteTable::new(7), RouteTable::new(9));
    let (opening, _) = a.open(5, 1, &descriptor, b"grant").unwrap();
    let (accepted, _) = b.accept(opening.last().unwrap(), delivery_mode::REPORTED).unwrap();
    a.route_mut(5).unwrap().opened(accepted.last().unwrap()).unwrap();
    let mut authority = Scripted { check: Check::Ready, card_started: true, reset_saved: true, notify: true };
    if let Some(initial) = scenario.get("oracle").and_then(Value::as_object) {
        for (key, value) in initial {
            authority.set(key, value);
        }
    }
    Pair {
        owner: OwnerLink::new(Owner::new(&config, START), a.routes.remove(&5).unwrap()).unwrap(),
        card: CardLink::new(b.routes.remove(&5).unwrap(), &descriptor, BANK_WIRE).unwrap(),
        bank: Bank { written: 0, acknowledged: None, received: Vec::new() },
        authority,
        now: START,
        out: Vec::new(),
        events: Vec::new(),
        trace: Vec::new(),
        end: Map::new(),
    }
}

/// False when the scripted acknowledgement shrinks below written bytes or becomes unknown.
fn link_compatible(scenario: &Value) -> bool {
    let mut written = 0u64;
    let mut acknowledged: Option<u64> = None;
    let effective = |ack: Option<u64>, written: u64| ack.map_or(written, |ack| ack.min(written));
    for (step, expect) in scenario["steps"].as_array().unwrap().iter().zip(scenario["expect"].as_array().unwrap()) {
        if let Some(ack) = step.get("ack") {
            let next = match ack {
                Value::Null => return false,
                Value::String(_) => None,
                value => Some(value.as_u64().unwrap()),
            };
            if effective(next, written) < effective(acknowledged, written) {
                return false;
            }
            acknowledged = next;
        }
        for sent in expect.get("sent").and_then(Value::as_array).into_iter().flatten() {
            if sent[0] == "bank" {
                written += sent[1].as_str().unwrap().len() as u64 / 2;
            }
        }
    }
    true
}

fn replay(scenario: &Value) -> Vec<Value> {
    let mut pair = connect(scenario);
    let mut results = Vec::new();
    for step in scenario["steps"].as_array().unwrap() {
        pair.now = START + step["at"].as_f64().unwrap();
        if let Some(side) = step.get("from").and_then(Value::as_str) {
            let frame = SignedFrame::decode(&unhex(step["frame"].as_str().unwrap())).unwrap();
            if side == "line" {
                let outputs = pair.owner.from_line(&frame, pair.now, &mut pair.authority);
                pair.carry(outputs);
            } else if pair.card.endpoint.live() {
                let envelopes = pair.card.from_device(&frame, &mut pair.bank).unwrap();
                for raw in pair.bank.received.drain(..) {
                    pair.out.push(json!(["bank", hex(&raw)]));
                }
                for envelope in envelopes {
                    let outputs = pair.owner.from_channel(&envelope, pair.now, &mut pair.authority);
                    pair.carry(outputs);
                }
            }
        } else if step.get("tick").is_some() {
            let outputs = pair.owner.tick(pair.now, &mut pair.authority);
            pair.carry(outputs);
        } else if let Some(ack) = step.get("ack") {
            pair.bank.acknowledged = ack.as_u64();
            pair.report();
        } else if let Some(changes) = step.get("oracle").and_then(Value::as_object) {
            for (key, value) in changes {
                pair.authority.set(key, value);
            }
        }
        results.push(pair.take());
    }
    results
}

#[test]
fn relay_traces_hold_across_node_link() {
    let mut checked = 0;
    let mut total = 0;
    let mut failures = Vec::new();
    for name in ["handwritten.json", "fuzz.json"] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/relay").join(name);
        let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for scenario in document["scenarios"].as_array().unwrap() {
            total += 1;
            if !link_compatible(scenario) {
                continue;
            }
            checked += 1;
            let expected = scenario["expect"].as_array().unwrap();
            let actual = replay(scenario);
            if let Some(step) = (0..expected.len()).find(|&i| expected.get(i) != actual.get(i)) {
                failures.push(format!(
                    "{} step {step} ({}):\n  expected {}\n  actual   {}",
                    scenario["name"], scenario["steps"][step], expected[step], actual[step]
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {checked} scenarios differ across Node Link:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(checked >= 130 && total >= 180, "only {checked} of {total} scenarios have a Node Link equivalent");
}
