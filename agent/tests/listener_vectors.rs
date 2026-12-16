//! Device listener vectors generated from `goipcontrol/remote_sim_listener.py`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;

use opengoip_agent::admission::{established_frame, Endpoint, Identity, Packet, Registry, Store};
use opengoip_agent::datagrams::{self, Inbox};
use opengoip_agent::listener::StartupIdentities;
use opengoip_agent::plain_tcp::{Input, PlainTcpPackets, ReadContext, ReadError, Source};
use opengoip_agent::transport::{self, EncryptedFrames, Rc4, Transport};
use opengoip_agent::wire::SignedFrame;
use serde_json::{json, Value};

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/listener.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn mode(value: &Value) -> Transport {
    Transport::parse(value.as_str().unwrap()).unwrap()
}

fn outcome<T, E>(result: Result<T, E>, value: impl Fn(T) -> Value) -> Value {
    match result {
        Ok(item) => value(item),
        Err(_) => json!({"error": "ValueError"}),
    }
}

fn without(case: &Value, keys: &[&str]) -> Value {
    let mut map = case.as_object().unwrap().clone();
    map.retain(|key, _| !keys.contains(&key.as_str()));
    Value::Object(map)
}

#[test]
fn transport_matches_the_reference() {
    let document = vectors();
    let transport = &document["transport"];
    for case in transport["signatures"].as_array().unwrap() {
        let result = transport::signature(
            &unhex(&case["key"]),
            case["sequence"].as_i64().unwrap() as i32,
            case["wire_id"].as_u64().unwrap() as u32,
        );
        assert_eq!(
            outcome(result, |digest| json!({"hex": hex(&digest)})),
            without(case, &["key", "sequence", "wire_id"])
        );
    }
    for case in transport["rc4"].as_array().unwrap() {
        assert_eq!(hex(&Rc4::new(&unhex(&case["key"])).unwrap().update(&unhex(&case["data"]))), case["hex"]);
    }
    for case in transport["encode"].as_array().unwrap() {
        let result = transport::encode_transport(
            &unhex(&case["raw"]),
            mode(&case["transport"]),
            &unhex(&case["key"]),
            case["max_frame"].as_u64().unwrap() as usize,
        );
        assert_eq!(
            outcome(result, |raw| json!({"hex": hex(&raw)})),
            without(case, &["raw", "transport", "key", "max_frame"])
        );
    }
    for case in transport["udp"].as_array().unwrap() {
        let result = transport::udp_frame(&unhex(&case["data"]), mode(&case["transport"]), &unhex(&case["key"]));
        assert_eq!(
            outcome(result, |raw| json!({"hex": hex(&raw)})),
            without(case, &["data", "transport", "key"]),
            "{case}"
        );
    }
    for case in transport["sizes"].as_array().unwrap() {
        let result = transport::encrypted_frame_size(
            &unhex(&case["prefix"]),
            &unhex(&case["key"]),
            case["max_frame"].as_u64().unwrap() as usize,
        );
        assert_eq!(
            outcome(result, |size| json!({"value": size})),
            without(case, &["prefix", "key", "max_frame"]),
            "{case}"
        );
    }
    for case in transport["streams"].as_array().unwrap() {
        let chunks = case["chunks"].as_array().unwrap();
        let mut frames = Vec::new();
        let (error, at) = match EncryptedFrames::new(&unhex(&case["key"]), case["max_frame"].as_u64().unwrap() as usize)
        {
            Err(_) => (json!("ValueError"), Value::Null),
            Ok(mut decoder) => {
                let mut failed = None;
                for (position, chunk) in chunks.iter().enumerate() {
                    match decoder.feed(&unhex(chunk)) {
                        Ok(out) => frames.extend(out.iter().map(|frame| json!(hex(frame)))),
                        Err(_) => {
                            failed = Some((json!("ValueError"), json!(position)));
                            break;
                        }
                    }
                }
                failed.unwrap_or_else(|| match decoder.eof() {
                    Ok(()) => (Value::Null, Value::Null),
                    Err(_) => (json!("ValueError"), json!(chunks.len())),
                })
            }
        };
        assert_eq!(
            (error, at, Value::Array(frames)),
            (case["error"].clone(), case["at"].clone(), case["frames"].clone()),
            "{case}"
        );
    }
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
            transport: mode(&entry["transport"]),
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

/// The bytes of a plain TCP socket arriving at scripted times.
struct Script {
    now: f64,
    arrivals: VecDeque<(f64, Option<Vec<u8>>)>,
    buffer: Vec<u8>,
    eof: bool,
}

impl Source for Script {
    fn now(&self) -> f64 {
        self.now
    }

    fn read(&mut self, max: usize, deadline: Option<f64>) -> Input {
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

const SOURCE: &str = "192.0.2.20";

fn identity(registry: &Registry, wire_id: &Value) -> Option<Identity> {
    let wire_id = wire_id.as_u64()? as u32;
    registry.endpoints.iter().find(|entry| entry.wire_id == wire_id && entry.transport == Transport::Tcp).and_then(
        |entry| {
            let (password, _) = entry.credentials.clone()?;
            Some(Identity { wire_id, role: entry.role, password })
        },
    )
}

fn same_time(actual: f64, expected: &Value) -> bool {
    (actual - expected.as_f64().unwrap()).abs() < 2e-6
}

fn replay_plain(registry: &Registry, scenario: &Value) -> (Vec<Value>, String) {
    let mut arrivals: VecDeque<(f64, Option<Vec<u8>>)> = scenario["chunks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|chunk| (chunk[0].as_f64().unwrap(), Some(unhex(&chunk[1]))))
        .collect();
    if let Some(at) = scenario["eof"].as_f64() {
        arrivals.push_back((at, None));
    }
    let mut source = Script { now: 0.0, arrivals, buffer: Vec::new(), eof: false };
    let mut packets = PlainTcpPackets::new();
    let mut results = Vec::new();
    for context in scenario["reads"].as_array().unwrap() {
        let session = identity(registry, &context["session"]);
        let idle_deadline = source.now + context["idle"].as_f64().unwrap();
        let read = ReadContext {
            established: context["established"].as_bool().unwrap(),
            expecting_bank_atr: &|| context["bank_atr"].as_bool().unwrap(),
            get_response_size: &|| context["read_size"].as_u64().map(|size| size as usize),
            idle_deadline,
        };
        let mut startup = |header: &[u8]| registry.plain_startup_identity(SOURCE, header);
        let result = packets.read(&mut source, session.as_ref(), &mut startup, read);
        let mut entry = match &result {
            Ok(packet) => json!({"packet": hex(packet)}),
            Err(ReadError::Incomplete { partial, expected }) => {
                json!({"error": "incomplete", "partial": hex(partial), "expected": expected})
            }
            Err(ReadError::Timeout { idle }) => json!({"error": "timeout", "idle": idle}),
            Err(ReadError::Invalid) => json!({"error": "invalid"}),
        };
        let map = entry.as_object_mut().unwrap();
        map.insert("at".into(), json!(source.now));
        map.insert("command".into(), json!(packets.command));
        map.insert("bad".into(), json!(packets.bad_header.as_deref().map(hex)));
        let mut stop = result.is_err();
        if packets.bad_header.is_some() && result.is_ok() {
            let recovered = packets.recover_header(&mut source, session.as_ref().unwrap(), idle_deadline);
            map.insert("recovered".into(), json!(recovered));
            map.insert("recovered_at".into(), json!(source.now));
            stop |= !recovered;
        }
        results.push(entry);
        if stop {
            break;
        }
    }
    (results, hex(&packets.pending))
}

fn entry_matches(actual: &Value, expected: &Value) -> bool {
    let (actual, expected) = (actual.as_object().unwrap(), expected.as_object().unwrap());
    actual.len() == expected.len()
        && expected.iter().all(|(key, value)| match key.as_str() {
            "at" | "recovered_at" => same_time(actual[key].as_f64().unwrap(), value),
            _ => actual.get(key) == Some(value),
        })
}

#[test]
fn plain_tcp_reader_matches_the_reference() {
    let document = vectors();
    let registry = registry(&document);
    let mut failures = Vec::new();
    let scenarios = document["plain"].as_array().unwrap();
    for scenario in scenarios {
        let (results, pending) = replay_plain(&registry, scenario);
        let expected = scenario["expect"].as_array().unwrap();
        let first = (0..expected.len().max(results.len())).find(|&i| match (results.get(i), expected.get(i)) {
            (Some(actual), Some(wanted)) => !entry_matches(actual, wanted),
            _ => true,
        });
        if let Some(step) = first {
            failures.push(format!(
                "{} read {step}:\n  expected {}\n  actual   {}",
                scenario["name"],
                expected.get(step).unwrap_or(&Value::Null),
                results.get(step).unwrap_or(&Value::Null)
            ));
        } else if pending != scenario["pending"] {
            failures.push(format!("{} pending {} != {}", scenario["name"], pending, scenario["pending"]));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} plain TCP scenarios differ:\n{}",
        failures.len(),
        scenarios.len(),
        failures.join("\n")
    );
}

#[derive(Default)]
struct Scripted {
    connections: BTreeMap<String, Option<String>>,
    disabled: BTreeSet<String>,
    recent: BTreeSet<String>,
    smbt32: BTreeSet<String>,
    stale_bank: BTreeSet<String>,
    observed: Vec<Value>,
}

fn names(value: &Value) -> BTreeSet<String> {
    value.as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect()
}

impl Scripted {
    fn from(state: &Value) -> Scripted {
        Scripted {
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
            observed: Vec::new(),
        }
    }
}

impl Store for Scripted {
    fn current(&self, generation: &str) -> bool {
        !self.disabled.contains(generation)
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
        self.observed.push(json!(["bank", endpoint.generation, frame.command]));
        !self.stale_bank.contains(&endpoint.generation)
    }

    fn seen(&mut self, generation: &str, command: u16, connection: Option<&str>) {
        self.observed.push(json!(["seen", generation, command, connection]));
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
        self.observed.push(json!(["connection", status, device_id, ordinal, reason, command]));
    }

    fn rejected(&mut self, reason: &'static str, wire_id: Option<u32>, role: Option<u16>, command: Option<u16>) {
        self.observed.push(json!(["rejected", reason, wire_id, role, command]));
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
        self.observed.push(json!(["startup_identities", generation, keys]));
    }

    fn save_imei(&mut self, endpoint: &Endpoint, value: &str) {
        self.observed.push(json!(["imei", endpoint.device_id, endpoint.ordinal, value]));
    }
}

fn rejected_vector(rejected: &opengoip_agent::admission::Rejected) -> Value {
    json!({"rejected": rejected.reason, "wire_id": rejected.wire_id, "role": rejected.role, "command": rejected.command})
}

#[test]
fn admission_matches_the_reference() {
    let document = vectors();
    let registry = registry(&document);
    let admission = &document["admission"];
    let mut failures = Vec::new();
    for case in admission["register"].as_array().unwrap() {
        let mut store = Scripted::from(&case["state"]);
        let data = unhex(&case["packet"]);
        let packet = Packet {
            data: &data,
            source: case["source"].as_str().unwrap(),
            transport: mode(&case["transport"]),
            generation: case["generation"].as_str(),
            connection: case["connection_id"].as_str(),
            established: case["established"].as_bool().unwrap(),
        };
        let actual = match registry.register(&mut store, packet) {
            Ok(admitted) => json!({
                "generation": admitted.generation,
                "reply": admitted.reply.as_deref().map(hex),
                "frame": hex(&admitted.frame.encode()),
                "device_id": admitted.device_id,
                "ordinal": admitted.ordinal,
                "registered": admitted.registered,
                "smbt32": admitted.smbt32,
            }),
            Err(rejected) => rejected_vector(&rejected),
        };
        if actual != case["expect"] || Value::Array(store.observed.clone()) != case["observed"] {
            failures.push(format!(
                "{}:\n  expected {} {}\n  actual   {} {}",
                case["name"],
                case["expect"],
                case["observed"],
                actual,
                Value::Array(store.observed)
            ));
        }
    }
    for case in admission["established"].as_array().unwrap() {
        let session = Identity {
            wire_id: case["wire_id"].as_u64().unwrap() as u32,
            role: case["role"].as_u64().unwrap() as u16,
            password: case["password"].as_str().unwrap().as_bytes().to_vec(),
        };
        let result = established_frame(
            &unhex(&case["packet"]),
            mode(&case["mode"]),
            &session,
            case["cipher"].as_str().unwrap().as_bytes(),
        );
        let actual = match result {
            Ok(frame) => json!({"frame": hex(&frame.encode())}),
            Err(rejected) => rejected_vector(&rejected),
        };
        if actual != case["expect"] {
            failures.push(format!("established {}: expected {} actual {}", case["packet"], case["expect"], actual));
        }
    }
    for case in admission["startup_sizes"].as_array().unwrap() {
        let size = registry.startup_packet_size(case["source"].as_str().unwrap(), &unhex(&case["prefix"]));
        if json!(size) != case["expect"] {
            failures.push(format!("startup size {}: expected {} actual {:?}", case["prefix"], case["expect"], size));
        }
    }
    assert!(failures.is_empty(), "{} admission cases differ:\n{}", failures.len(), failures.join("\n"));
}

#[test]
fn datagrams_match_the_reference() {
    let document = vectors();
    let registry = registry(&document);
    let scenarios = document["datagrams"].as_array().unwrap();
    assert!(scenarios.len() >= 200);
    let mut failures = Vec::new();
    for scenario in scenarios {
        let mode = mode(&scenario["mode"]);
        let mut store = Scripted::from(&scenario["state"]);
        let mut inbox: Inbox<(String, u64)> = Inbox::default();
        for burst in scenario["bursts"].as_array().unwrap() {
            for datagram in burst.as_array().unwrap() {
                let source = datagram[1].as_str().unwrap();
                // The reference's device networks.
                let allowed = source.starts_with("192.0.2.");
                inbox.offer(&unhex(&datagram[0]), (source.to_string(), datagram[2].as_u64().unwrap()), allowed);
            }
            while let Some((packet, (source, port))) = inbox.take() {
                if let Some(reply) = datagrams::serve(&registry, &mut store, mode, &packet, &source) {
                    store.observed.push(json!(["sendto", source, port, hex(&reply)]));
                }
            }
            store.observed.push(json!(["burst_served"]));
        }
        if Value::Array(store.observed.clone()) != scenario["expect"] {
            failures.push(format!(
                "{}:\n  expected {}\n  actual   {}",
                scenario["name"],
                scenario["expect"],
                Value::Array(store.observed)
            ));
        }
    }
    assert!(failures.is_empty(), "{} datagram scenarios differ:\n{}", failures.len(), failures.join("\n"));
}
