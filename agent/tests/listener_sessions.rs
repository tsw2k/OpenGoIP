//! Connection loop vectors generated from `goipcontrol/remote_sim_listener.py`
//! `SimConnections.handle`: socket writes, relay calls and store writes in one ordered log.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;

use opengoip_agent::admission::{Endpoint, Registry, Store};
use opengoip_agent::listener::{Connection, Relay, Session, Sink, StartupIdentities};
use opengoip_agent::plain_tcp::{Input, Source};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::SignedFrame;
use serde_json::{json, Value};

type Log = Rc<RefCell<Vec<Value>>>;

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn registry(document: &Value) -> Registry {
    let endpoints = document["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| Endpoint {
            generation: entry["generation"].as_str().unwrap().into(),
            device_id: entry["device_id"].as_str().unwrap().into(),
            ordinal: entry["ordinal"].as_u64().unwrap() as u32,
            role: entry["role"].as_u64().unwrap() as u16,
            wire_id: entry["wire_id"].as_u64().unwrap() as u32,
            transport: Transport::parse(entry["transport"].as_str().unwrap()).unwrap(),
            source_ip: entry["source_ip"].as_str().map(String::from),
            credentials: entry["readable"].as_bool().unwrap().then(|| {
                (
                    entry["password"].as_str().unwrap().as_bytes().to_vec(),
                    entry["cipher"].as_str().unwrap().as_bytes().to_vec(),
                )
            }),
        })
        .collect();
    Registry { endpoints }
}

struct Socket {
    now: f64,
    arrivals: VecDeque<(f64, Option<Vec<u8>>)>,
    buffer: Vec<u8>,
    eof: bool,
    closing: bool,
    log: Log,
    /// The clock as the store sees it.
    clock: Rc<RefCell<f64>>,
}

impl Source for Socket {
    fn now(&self) -> f64 {
        self.now
    }

    fn read(&mut self, max: usize, deadline: Option<f64>) -> Input {
        let input = self.wait(max, deadline);
        *self.clock.borrow_mut() = self.now;
        input
    }
}

impl Socket {
    fn wait(&mut self, max: usize, deadline: Option<f64>) -> Input {
        loop {
            if !self.buffer.is_empty() {
                let size = max.min(self.buffer.len());
                return Input::Data(self.buffer.drain(..size).collect());
            }
            if self.eof {
                return Input::Eof;
            }
            let next = self.arrivals.front().map(|(at, _)| *at);
            match (next, deadline) {
                (Some(at), _) if at <= self.now => {}
                (Some(at), Some(limit)) if limit < at => {
                    self.now = self.now.max(limit);
                    return Input::Timeout;
                }
                (Some(at), _) => self.now = at,
                (None, Some(limit)) => {
                    self.now = self.now.max(limit);
                    return Input::Timeout;
                }
                (None, None) => panic!("the read waits forever"),
            }
            match self.arrivals.pop_front().unwrap().1 {
                Some(data) => self.buffer.extend_from_slice(&data),
                None => self.eof = true,
            }
        }
    }
}

impl Sink for Socket {
    fn write(&mut self, data: &[u8]) {
        self.log.borrow_mut().push(json!(["write", self.now, hex(data)]));
    }

    fn close(&mut self) {
        if !self.closing {
            self.log.borrow_mut().push(json!(["close", self.now]));
        }
        self.closing = true;
    }

    fn is_closing(&self) -> bool {
        self.closing
    }

    fn buffered(&self) -> usize {
        0
    }
}

struct Scripted {
    clock: Rc<RefCell<f64>>,
    disable: Option<(f64, String)>,
    connections: BTreeMap<String, Option<String>>,
    disabled: BTreeSet<String>,
    recent: BTreeSet<String>,
    smbt32: BTreeSet<String>,
    stale_bank: BTreeSet<String>,
    log: Log,
}

fn names(value: &Value) -> BTreeSet<String> {
    value.as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect()
}

impl Store for Scripted {
    fn current(&self, generation: &str) -> bool {
        let disabled_now =
            self.disable.as_ref().is_some_and(|(at, name)| name == generation && *self.clock.borrow() >= *at);
        !self.disabled.contains(generation) && !disabled_now
    }

    fn tcp_connection(&self, generation: &str) -> Option<String> {
        self.connections.get(generation).cloned().flatten()
    }

    fn recently_seen(&self, generation: &str) -> bool {
        self.recent.contains(generation)
    }

    fn smbt32(&self, device_id: &str) -> bool {
        self.smbt32.contains(device_id)
    }

    fn bank_record(
        &mut self,
        endpoint: &Endpoint,
        frame: &SignedFrame,
        _connection: Option<&str>,
        _established: bool,
    ) -> bool {
        self.log.borrow_mut().push(json!(["bank", endpoint.generation, frame.command]));
        !self.stale_bank.contains(&endpoint.generation)
    }

    fn seen(&mut self, generation: &str, command: u16, connection: Option<&str>) {
        self.log.borrow_mut().push(json!(["seen", generation, command, connection]));
        self.connections.insert(generation.to_string(), connection.map(String::from));
        self.recent.insert(generation.to_string());
    }

    fn observe(
        &mut self,
        status: &'static str,
        device_id: &str,
        ordinal: u32,
        reason: Option<&'static str>,
        command: Option<u16>,
    ) {
        self.log.borrow_mut().push(json!(["connection", status, device_id, ordinal, reason, command]));
    }

    fn save_imei(&mut self, endpoint: &Endpoint, value: &str) {
        self.log.borrow_mut().push(json!(["imei", endpoint.device_id, endpoint.ordinal, value]));
    }

    fn rejected(&mut self, reason: &'static str, wire_id: Option<u32>, role: Option<u16>, command: Option<u16>) {
        self.log.borrow_mut().push(json!(["rejected", reason, wire_id, role, command]));
    }

    fn startup_identities(&mut self, generation: &str, identities: &StartupIdentities) {
        let keys: Vec<&str> = [
            ("atr", identities.atr.is_some()),
            ("iccid", identities.iccid.is_some()),
            ("imsi", identities.imsi.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, present)| present.then_some(name))
        .collect();
        self.log.borrow_mut().push(json!(["startup_identities", generation, keys]));
    }
}

/// The stub owner of the Python harness.
struct StubRelay {
    bank_atr: bool,
    read_size: Option<usize>,
    route: bool,
    registered: bool,
    log: Log,
}

impl Relay for StubRelay {
    fn expects_bank_atr(&self, _session: Option<&Session>) -> bool {
        self.bank_atr
    }

    fn get_response_size(&self, _session: Option<&Session>) -> Option<usize> {
        self.read_size
    }

    fn physical_route(&self, _session: &Session) -> bool {
        self.route && self.registered
    }

    fn reset_authorization(&mut self, _session: &Session, now: f64) {
        self.log.borrow_mut().push(json!(["authorization_reset", now]));
    }

    fn keepalive(&mut self, session: &mut Session, frame: &SignedFrame, sink: &mut dyn Sink, now: f64) -> bool {
        self.log.borrow_mut().push(json!(["keepalive", now, hex(&frame.encode())]));
        if session.bank_requires_registration {
            return false;
        }
        session.send(sink, &[&frame.encode()]);
        true
    }

    fn expire(&mut self, _session: &Session, now: f64) {
        self.log.borrow_mut().push(json!(["expire", now]));
    }

    fn note(&mut self, _session: &Session, command: Option<u16>, reason: &'static str) {
        self.log.borrow_mut().push(json!(["note", command, reason, "rejected"]));
    }

    fn register(&mut self, session: &mut Session, _now: f64) {
        self.registered = true;
        session.idle_binding = Some("binding".into());
        self.log.borrow_mut().push(json!([
            "register",
            session.generation,
            session.wire_id,
            session.role,
            session.smbt32,
            session.registered
        ]));
    }

    fn control_event(&mut self, _session: &Session, command: u16, reason: &'static str) {
        self.log.borrow_mut().push(json!(["control", command, reason]));
    }

    fn handle(&mut self, session: &mut Session, frame: &SignedFrame, _sink: &mut dyn Sink, now: f64) {
        self.log.borrow_mut().push(json!([
            "handle",
            now,
            hex(&frame.encode()),
            session.bank_requires_registration,
            session.idle_binding.is_none()
        ]));
        session.idle_binding = Some("binding".into());
    }

    fn disconnect(&mut self, _session: &Session, reason: &str, now: f64) {
        self.log.borrow_mut().push(json!(["disconnect", now, reason]));
    }
}

const TIMED: [&str; 9] =
    ["write", "keepalive", "handle", "expire", "close", "disconnect", "authorization_reset", "end", ""];

fn same(actual: &Value, expected: &Value) -> bool {
    let (Some(actual), Some(expected)) = (actual.as_array(), expected.as_array()) else { return false };
    let timed = TIMED.contains(&expected[0].as_str().unwrap_or(""));
    actual.len() == expected.len()
        && actual.iter().zip(expected).enumerate().all(|(index, (a, e))| {
            if timed && index == 1 {
                (a.as_f64().unwrap() - e.as_f64().unwrap()).abs() < 2e-6
            } else {
                a == e
            }
        })
}

fn replay(registry: &Registry, scenario: &Value) -> Vec<Value> {
    let log: Log = Rc::new(RefCell::new(Vec::new()));
    let mut arrivals: VecDeque<(f64, Option<Vec<u8>>)> = scenario["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|chunk| (chunk[0].as_f64().unwrap(), Some(unhex(&chunk[1]))))
        .collect();
    if let Some(at) = scenario["eof"].as_f64() {
        arrivals.push_back((at, None));
    }
    let clock = Rc::new(RefCell::new(0.0));
    let mut socket = Socket {
        now: 0.0,
        arrivals,
        buffer: Vec::new(),
        eof: false,
        closing: false,
        log: log.clone(),
        clock: clock.clone(),
    };
    let state = &scenario["state"];
    let mut store = Scripted {
        clock,
        disable: scenario["disable"]
            .as_array()
            .map(|item| (item[0].as_f64().unwrap(), item[1].as_str().unwrap().to_string())),
        connections: state["connections"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(key, value)| (key.clone(), value.as_str().map(String::from)))
            .collect(),
        disabled: names(&state["disabled"]),
        recent: names(&state["recent"]),
        smbt32: names(&state["smbt32"]),
        stale_bank: names(&state["stale_bank"]),
        log: log.clone(),
    };
    let mut relay = StubRelay {
        bank_atr: scenario["bank_atr"].as_bool().unwrap(),
        read_size: scenario["read_size"].as_u64().map(|size| size as usize),
        route: scenario["route"].as_bool().unwrap(),
        registered: false,
        log: log.clone(),
    };
    let mode = Transport::parse(scenario["mode"].as_str().unwrap()).unwrap();
    Connection {
        registry,
        store: &mut store,
        relay: &mut relay,
        mode,
        source_ip: "192.0.2.20",
        connection_id: "conn-1",
    }
    .serve(&mut socket);
    log.borrow_mut().push(json!(["end", socket.now]));
    let result = log.borrow().clone();
    result
}

#[test]
fn connection_loop_matches_the_reference() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/listener.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let registry = registry(&document);
    let scenarios = document["sessions"].as_array().unwrap();
    let mut failures = Vec::new();
    for scenario in scenarios {
        let actual = replay(&registry, scenario);
        let expected = scenario["expect"].as_array().unwrap();
        let first = (0..expected.len().max(actual.len())).find(|&i| match (actual.get(i), expected.get(i)) {
            (Some(a), Some(e)) => !same(a, e),
            _ => true,
        });
        if let Some(step) = first {
            failures.push(format!(
                "{} ({}) entry {step}:\n  expected {}\n  actual   {}",
                scenario["name"],
                scenario["mode"],
                expected.get(step).unwrap_or(&Value::Null),
                actual.get(step).unwrap_or(&Value::Null)
            ));
        }
    }
    assert!(failures.is_empty(), "{} of {} sessions differ:\n{}", failures.len(), scenarios.len(), failures.join("\n"));
}
