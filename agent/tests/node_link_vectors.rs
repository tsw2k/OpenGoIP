//! Replays the Node Link vectors generated from `goipcore/node_link.py` (`tools/node_link_vectors.py`).

use std::path::PathBuf;

use opengoip_agent::node_link::{
    self as nl, DeliveryTracker, Direction, Envelope, EnvelopeReader, NodeLinkError, Outcome, Reason, RouteDescriptor,
    RouteEndpoint, RouteTable, Value as OutcomeValue,
};
use serde_json::{json, Value};

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/node_link.json");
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

fn error(err: NodeLinkError) -> Value {
    json!({"error": [err.code, err.route]})
}

fn reason(value: Option<Reason>) -> Value {
    match value {
        None => Value::Null,
        Some(Reason::Close(code)) => json!(["close", code]),
        Some(Reason::Error(code)) => json!(["error", code]),
    }
}

fn envelope_hex(text: &Value) -> Envelope {
    Envelope::decode(&unhex(text.as_str().unwrap())).expect("a vector envelope decodes")
}

#[test]
fn envelopes_decode_like_the_reference() {
    let document = vectors();
    let cases = document["envelopes"].as_array().unwrap();
    for case in cases {
        let raw = unhex(case["hex"].as_str().unwrap());
        match Envelope::decode(&raw) {
            Err(err) => assert_eq!(error(err)["error"], case["error"], "{}", case["hex"]),
            Ok(envelope) => {
                let fields = &case["envelope"];
                assert!(!fields.is_null(), "accepted an invalid envelope {}", case["hex"]);
                assert_eq!(
                    json!({
                        "type": envelope.kind as u8, "route_id": envelope.route_id, "generation": envelope.generation,
                        "epoch": envelope.epoch, "seq": envelope.seq, "direction": envelope.direction as u8,
                        "hops": envelope.hops, "payload": hex(&envelope.payload),
                    }),
                    *fields
                );
                assert_eq!(envelope.encode(), raw);
                let forwarded = match envelope.forwarded() {
                    Ok(next) => json!(hex(&next.encode())),
                    Err(err) => error(err),
                };
                assert_eq!(forwarded, case["forwarded"], "{}", case["hex"]);
            }
        }
    }
    assert!(cases.iter().filter(|case| case.get("envelope").is_some()).count() >= 30);
}

#[test]
fn readers_split_streams_like_the_reference() {
    let document = vectors();
    for case in document["readers"].as_array().unwrap() {
        let mut reader = EnvelopeReader::default();
        let mut results = Vec::new();
        for chunk in case["chunks"].as_array().unwrap() {
            match reader.feed(&unhex(chunk.as_str().unwrap())) {
                Ok(envelopes) => results.push(json!(envelopes.iter().map(|e| hex(&e.encode())).collect::<Vec<_>>())),
                Err(err) => {
                    results.push(error(err));
                    break;
                }
            }
        }
        assert_eq!(Value::Array(results), case["results"]);
    }
}

#[test]
fn payloads_read_like_the_reference() {
    let document = vectors();
    for case in document["payloads"].as_array().unwrap() {
        let envelope = envelope_hex(&case["envelope"]);
        let result = match case["read"].as_str().unwrap() {
            "read_hello" => nl::read_hello(&envelope).map(|h| {
                json!([hex(&h.node), h.reachability, [h.versions.0, h.versions.1], h.features, hex(&h.nonce)])
            }),
            "read_hello_ack" => nl::read_hello_ack(&envelope).map(|(v, f, n)| json!([v, f, hex(&n)])),
            "read_reason" => nl::read_reason(&envelope).map(|(reason, text)| {
                let code = match reason {
                    Reason::Close(code) | Reason::Error(code) => code,
                };
                json!([code, text])
            }),
            "read_delivered" => nl::read_delivered(&envelope).map(|(mode, offset)| json!([mode, offset])),
            "read_open" => nl::read_open(&envelope).map(|(d, grant)| json!([hex(&d.encode()), hex(&grant)])),
            other => panic!("unknown reader {other}"),
        };
        match result {
            Ok(value) => assert_eq!(value, case["result"], "{case}"),
            Err(err) => assert_eq!(error(err)["error"], case["error"], "{case}"),
        }
    }
    for case in document["builders"].as_array().unwrap() {
        let node: [u8; 16] = unhex(case["node"].as_str().unwrap()).try_into().unwrap();
        let built = nl::hello(
            &node,
            case["reachability"].as_u64().unwrap() as u8,
            &unhex(case["nonce"].as_str().unwrap()),
            case["features"].as_u64().unwrap() as u32,
        );
        match built {
            Ok(envelope) => assert_eq!(json!(hex(&envelope.encode())), case["result"], "{case}"),
            Err(err) => assert_eq!(error(err)["error"], case["error"], "{case}"),
        }
    }
}

#[test]
fn trackers_report_like_the_reference() {
    let document = vectors();
    for case in document["trackers"].as_array().unwrap() {
        let mut tracker = DeliveryTracker::default();
        for step in case.as_array().unwrap() {
            if step["op"] == "delivered" {
                tracker.delivered(step["inner"].as_u64().unwrap(), step["device_end"].as_u64().unwrap());
                continue;
            }
            let acked = step["acknowledged"].as_u64();
            let result = tracker.advance(|end| acked.map(|acked| acked >= end));
            assert_eq!(json!(result), step["result"]);
            assert_eq!(json!(tracker.pending()), step["pending"]);
            assert_eq!(json!(tracker.reported), step["reported"]);
        }
    }
}

struct Handle {
    node: usize,
    route_id: u64,
    generation: u32,
    detached: Option<RouteEndpoint>,
}

struct Nodes {
    tables: [RouteTable; 2],
    handles: Vec<Handle>,
}

fn node_index(name: &Value) -> usize {
    match name.as_str().unwrap() {
        "a" => 0,
        "b" => 1,
        other => panic!("unknown node {other}"),
    }
}

impl Nodes {
    fn endpoint(&mut self, handle: usize) -> &mut RouteEndpoint {
        let item = &mut self.handles[handle];
        if let Some(endpoint) = item.detached.as_mut() {
            return endpoint;
        }
        let endpoint = self.tables[item.node].route_mut(item.route_id).unwrap();
        assert_eq!(endpoint.generation, item.generation);
        endpoint
    }

    fn installed(&mut self, node: usize, result: nl::Result<nl::Installed>, route_id: u64, generation: u32) -> Value {
        let (envelopes, previous) = match result {
            Ok(installed) => installed,
            Err(err) => return error(err),
        };
        if let Some(previous) = previous {
            let old = self
                .handles
                .iter_mut()
                .find(|h| {
                    h.node == node
                        && h.route_id == previous.route_id
                        && h.generation == previous.generation
                        && h.detached.is_none()
                })
                .expect("the replaced endpoint has a handle");
            old.detached = Some(previous);
        }
        self.handles.push(Handle { node, route_id, generation, detached: None });
        json!({"result": {"handle": self.handles.len() - 1, "envelopes": envelopes_hex(&envelopes)}})
    }

    fn state(&mut self) -> Value {
        let endpoints: Vec<Value> = (0..self.handles.len())
            .map(|handle| {
                let e = self.endpoint(handle);
                json!([
                    e.route_id,
                    e.generation,
                    e.side as u8,
                    e.peer_epoch,
                    e.delivery,
                    e.sent_seq,
                    e.received_seq,
                    e.bytes_written,
                    e.bytes_received,
                    e.acknowledged,
                    e.reported,
                    reason(e.closed),
                    e.live(),
                    e.reported_errors.iter().collect::<Vec<_>>(),
                    e.owner
                ])
            })
            .collect();
        let highest = |table: &RouteTable| -> Value {
            json!(table.highest.iter().map(|(route, generation)| json!([route, generation])).collect::<Vec<_>>())
        };
        json!({"endpoints": endpoints, "highest": {"a": highest(&self.tables[0]), "b": highest(&self.tables[1])}})
    }
}

fn envelopes_hex(envelopes: &[Envelope]) -> Vec<String> {
    envelopes.iter().map(|e| hex(&e.encode())).collect()
}

fn outcome(result: Outcome) -> Value {
    let value = match result.value {
        None => Value::Null,
        Some(OutcomeValue::Offset(value) | OutcomeValue::Timestamp(value)) => json!(value),
        Some(OutcomeValue::Grant(grant)) => json!(hex(&grant)),
    };
    json!({"result": {
        "action": result.action.name(), "frame": result.frame.as_deref().map(hex),
        "reply": result.reply.as_ref().map(|e| hex(&e.encode())), "reason": reason(result.reason), "value": value,
    }})
}

fn single(result: nl::Result<Envelope>) -> Value {
    match result {
        Ok(envelope) => json!({"result": hex(&envelope.encode())}),
        Err(err) => error(err),
    }
}

fn run(nodes: &mut Nodes, step: &Value) -> Value {
    let op = step["op"].as_str().unwrap();
    let mut expect = match op {
        "open" => {
            let node = node_index(&step["node"]);
            let (route, generation) = (step["route"].as_u64().unwrap(), step["generation"].as_u64().unwrap() as u32);
            let descriptor = RouteDescriptor::decode(&unhex(step["descriptor"].as_str().unwrap())).unwrap();
            let grant = unhex(step["grant"].as_str().unwrap());
            let result = nodes.tables[node].open_toward(route, generation, &descriptor, &grant, leg(&step["toward"]));
            nodes.installed(node, result, route, generation)
        }
        "accept" => {
            let node = node_index(&step["node"]);
            let envelope = envelope_hex(&step["envelope"]);
            let result =
                nodes.tables[node].accept_as(&envelope, step["delivery"].as_u64().unwrap() as u8, leg(&step["side"]));
            nodes.installed(node, result, envelope.route_id, envelope.generation)
        }
        "dispatch" => outcome(nodes.tables[node_index(&step["node"])].dispatch(&envelope_hex(&step["envelope"]))),
        "receive" => {
            let envelope = envelope_hex(&step["envelope"]);
            outcome(nodes.endpoint(step["handle"].as_u64().unwrap() as usize).receive(&envelope))
        }
        "refusal" => {
            let refused = nodes.tables[node_index(&step["node"])]
                .refusal(&envelope_hex(&step["envelope"]), step["code"].as_u64().unwrap() as u16);
            json!({"result": refused.map(|e| hex(&e.encode()))})
        }
        _ => {
            let endpoint = nodes.endpoint(step["handle"].as_u64().unwrap() as usize);
            match op {
                "opened" => match endpoint.opened(&envelope_hex(&step["envelope"])) {
                    Ok(()) => json!({"result": null}),
                    Err(err) => error(err),
                },
                "send" => {
                    let frames: Vec<Vec<u8>> =
                        step["frames"].as_array().unwrap().iter().map(|f| unhex(f.as_str().unwrap())).collect();
                    let slices: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
                    match endpoint.send(&slices) {
                        Ok(envelopes) => json!({"result": envelopes_hex(&envelopes)}),
                        Err(err) => error(err),
                    }
                }
                "delivered" => single(endpoint.delivered(step["offset"].as_u64())),
                "acknowledged_through" => {
                    json!({"result": endpoint.acknowledged_through(step["end"].as_u64().unwrap())})
                }
                "ping" => single(endpoint.ping(step["now"].as_u64().unwrap())),
                "renew" => single(endpoint.renew(&unhex(step["grant"].as_str().unwrap()))),
                "close" => single(endpoint.close(step["reason"].as_u64().unwrap() as u16)),
                other => panic!("unknown operation {other}"),
            }
        }
    };
    expect.as_object_mut().unwrap().insert("state".into(), nodes.state());
    expect
}

/// A step's `toward` or `side`: the card unless it says `line`.
fn leg(name: &Value) -> Direction {
    if name.as_str() == Some("line") {
        Direction::Line
    } else {
        Direction::Card
    }
}

fn replay_routes(key: &str) -> usize {
    let document = vectors();
    let scenarios = document[key].as_array().unwrap();
    let mut failures = Vec::new();
    for scenario in scenarios {
        let epochs = &scenario["epochs"];
        let mut nodes = Nodes {
            tables: [
                RouteTable::new(epochs["a"].as_u64().unwrap() as u32),
                RouteTable::new(epochs["b"].as_u64().unwrap() as u32),
            ],
            handles: Vec::new(),
        };
        for (index, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            let actual = run(&mut nodes, step);
            if actual != step["expect"] {
                failures.push(format!(
                    "{} step {index} {}:\n  expected {}\n  actual   {}",
                    scenario["name"], step["op"], step["expect"], actual
                ));
                break;
            }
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
fn handwritten_routes_match_the_reference() {
    assert!(replay_routes("routes") >= 7);
}

#[test]
fn fuzzed_routes_match_the_reference() {
    assert!(replay_routes("fuzz_routes") >= 100);
}

#[test]
fn an_endpoint_made_without_a_table_is_the_owner_at_the_line() {
    let line = RouteEndpoint::new(1, 1, 1, Direction::Line, None, 0).unwrap();
    let card = RouteEndpoint::new(1, 1, 1, Direction::Card, None, 0).unwrap();
    assert_eq!((line.owner, card.owner), (true, false));
}

#[test]
fn line_legs_match_the_reference() {
    // Placement (b) (NL-31): handwritten line legs are among the routes; these are fuzzed.
    assert!(replay_routes("line_fuzz_routes") >= 50);
    let document = vectors();
    let names: Vec<&str> = document["routes"].as_array().unwrap().iter().filter_map(|r| r["name"].as_str()).collect();
    assert_eq!(names.iter().filter(|name| name.starts_with("line_leg")).count(), 3);
}
