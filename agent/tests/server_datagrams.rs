//! The UDP registration path over real sockets on Linux.
//!
//! The datagram scenarios of `vectors/listener.json` (`SimDatagrams`) are sent over loopback
//! UDP to `server::Listener`. Device addresses of the reference become loopback addresses
//! (192.0.2.x as 127.0.0.x, other addresses as 127.0.1.x), and the device networks are
//! 127.0.0.0/24, so that sources inside and outside them keep their roles. Each burst is
//! sent, then served before the next. Every client must receive the replies the reference
//! sent to it, and the records must be the reference's, in order. Bursts larger than the
//! queue are left out: over a real socket the serving thread works while they arrive.

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use opengoip_agent::admission::{Endpoint, Registry, Store};
use opengoip_agent::datagrams::{servable, QUEUE_LIMIT};
use opengoip_agent::listener::StartupIdentities;
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{Control, Record, Routes};
use opengoip_agent::server::{Authority, DeviceNetworks, Listener, Settings, Shared};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::SignedFrame;
use serde_json::{json, Value};

fn hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// The loopback address that stands for a reference address.
fn loopback(source: &str) -> Ipv4Addr {
    let last: u8 = source.rsplit('.').next().unwrap().parse().unwrap();
    if source.starts_with("192.0.2.") {
        Ipv4Addr::new(127, 0, 0, last)
    } else {
        Ipv4Addr::new(127, 0, 1, last)
    }
}

fn registry(document: &Value) -> Registry {
    let endpoints = (document["endpoints"].as_array().unwrap().iter())
        .map(|entry| Endpoint {
            generation: entry["generation"].as_str().unwrap().into(),
            device_id: entry["device_id"].as_str().unwrap().into(),
            ordinal: entry["ordinal"].as_u64().unwrap() as u32,
            role: entry["role"].as_u64().unwrap() as u16,
            wire_id: entry["wire_id"].as_u64().unwrap() as u32,
            transport: Transport::parse(entry["transport"].as_str().unwrap()).unwrap(),
            source_ip: entry["source_ip"].as_str().map(|source| loopback(source).to_string()),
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

/// The scripted credential table of the reference, shared by every datagram's store.
#[derive(Default)]
struct State {
    connections: BTreeMap<String, Option<String>>,
    disabled: BTreeSet<String>,
    recent: BTreeSet<String>,
    smbt32: BTreeSet<String>,
    stale_bank: BTreeSet<String>,
    log: Vec<Value>,
}

fn names(value: &Value) -> BTreeSet<String> {
    value.as_array().unwrap().iter().map(|name| name.as_str().unwrap().to_string()).collect()
}

impl State {
    fn from(state: &Value) -> State {
        State {
            connections: (state["connections"].as_object().unwrap().iter())
                .map(|(key, value)| (key.clone(), value.as_str().map(String::from)))
                .collect(),
            disabled: names(&state["disabled"]),
            recent: names(&state["recent"]),
            smbt32: names(&state["smbt32"]),
            stale_bank: names(&state["stale_bank"]),
            log: Vec::new(),
        }
    }
}

struct Lab {
    registry: Arc<Registry>,
    state: Arc<Mutex<State>>,
    /// Datagrams whose store was dropped: served, and any reply sent.
    served: Arc<AtomicUsize>,
}

impl Authority for Lab {
    type Store = Table;

    fn registry(&self) -> Arc<Registry> {
        Arc::clone(&self.registry)
    }

    fn store(&self, _connection_id: &str, _peer: SocketAddr) -> Table {
        panic!("no TCP connections here")
    }

    fn datagram_store(&self, _peer: SocketAddr) -> Table {
        Table { state: Arc::clone(&self.state), served: Arc::clone(&self.served) }
    }
}

struct Table {
    state: Arc<Mutex<State>>,
    served: Arc<AtomicUsize>,
}

impl Drop for Table {
    fn drop(&mut self) {
        self.served.fetch_add(1, Ordering::AcqRel);
    }
}

impl Table {
    fn log(&self, entry: Value) {
        self.state.lock().unwrap().log.push(entry);
    }
}

impl Store for Table {
    fn current(&self, generation: &str) -> bool {
        !self.state.lock().unwrap().disabled.contains(generation)
    }

    fn tcp_connection(&self, generation: &str) -> Option<String> {
        self.state.lock().unwrap().connections.get(generation).cloned().flatten()
    }

    fn recently_seen(&self, generation: &str) -> bool {
        self.state.lock().unwrap().recent.contains(generation)
    }

    fn smbt32(&self, device_id: &str) -> bool {
        self.state.lock().unwrap().smbt32.contains(device_id)
    }

    fn bank_record(&mut self, endpoint: &Endpoint, frame: &SignedFrame, _: Option<&str>, _: bool) -> bool {
        self.log(json!(["bank", endpoint.generation, frame.command]));
        !self.state.lock().unwrap().stale_bank.contains(&endpoint.generation)
    }

    fn seen(&mut self, generation: &str, command: u16, connection: Option<&str>) {
        let mut state = self.state.lock().unwrap();
        state.log.push(json!(["seen", generation, command, connection]));
        state.connections.insert(generation.to_string(), connection.map(String::from));
        state.recent.insert(generation.to_string());
    }

    fn observe(
        &mut self,
        status: &'static str,
        device: &str,
        ordinal: u32,
        reason: Option<&'static str>,
        command: Option<u16>,
    ) {
        self.log(json!(["connection", status, device, ordinal, reason, command]));
    }

    fn save_imei(&mut self, endpoint: &Endpoint, value: &str) {
        self.log(json!(["imei", endpoint.device_id, endpoint.ordinal, value]));
    }

    fn rejected(&mut self, reason: &'static str, wire_id: Option<u32>, role: Option<u16>, command: Option<u16>) {
        self.log(json!(["rejected", reason, wire_id, role, command]));
    }

    fn startup_identities(&mut self, _generation: &str, _identities: &StartupIdentities) {
        panic!("UDP devices report no startup identities")
    }
}

struct Idle;

impl Control for Idle {
    fn check(&mut self, _binding: &str) -> Check {
        Check::Ready
    }

    fn card_started(&mut self, _binding: &str) -> bool {
        true
    }

    fn reset_saved(&mut self, _binding: &str) -> bool {
        true
    }

    fn route_closed(&mut self, _binding: &str, _notify: bool, _idle: bool) -> bool {
        false
    }

    fn record(&mut self, record: Record) {
        panic!("no relay records here: {record:?}")
    }
}

fn playable(scenario: &Value) -> bool {
    (scenario["bursts"].as_array().unwrap().iter()).all(|burst| burst.as_array().unwrap().len() <= QUEUE_LIMIT)
}

/// The differences of one scenario run over loopback UDP.
fn run(registry: &Arc<Registry>, scenario: &Value) -> Vec<String> {
    let mode = Transport::parse(scenario["mode"].as_str().unwrap()).unwrap();
    let mut settings = Settings::new(Ipv4Addr::LOCALHOST, DeviceNetworks::parse("127.0.0.0/24").unwrap());
    settings.ports = vec![(mode, 0)];
    let listener = Listener::bind(&settings).unwrap();
    let server = listener.local_addr(mode).unwrap();
    let state = Arc::new(Mutex::new(State::from(&scenario["state"])));
    let served = Arc::new(AtomicUsize::new(0));
    let lab = Arc::new(Lab { registry: Arc::clone(registry), state: Arc::clone(&state), served: Arc::clone(&served) });
    let running = listener.start(Shared::new(Routes::new(Idle)), lab);

    let mut clients: HashMap<(String, u64), UdpSocket> = HashMap::new();
    let mut expected_count = 0;
    for burst in scenario["bursts"].as_array().unwrap() {
        for datagram in burst.as_array().unwrap() {
            let source = datagram[1].as_str().unwrap();
            let key = (source.to_string(), datagram[2].as_u64().unwrap());
            let client =
                clients.entry(key).or_insert_with(|| UdpSocket::bind(SocketAddr::from((loopback(source), 0))).unwrap());
            let data = unhex(&datagram[0]);
            client.send_to(&data, server).unwrap();
            if servable(data.len()) && source.starts_with("192.0.2.") {
                expected_count += 1;
            }
        }
        let until = Instant::now() + Duration::from_secs(5);
        while served.load(Ordering::Acquire) < expected_count {
            assert!(Instant::now() < until, "{}: a burst was not served", scenario["name"]);
            thread::sleep(Duration::from_millis(1));
        }
        state.lock().unwrap().log.push(json!(["burst_served"]));
    }
    running.stop();

    let mut differences = Vec::new();
    let expected = scenario["expect"].as_array().unwrap();
    let records =
        |entries: &[Value]| -> Vec<Value> { entries.iter().filter(|entry| entry[0] != "sendto").cloned().collect() };
    let actual = state.lock().unwrap().log.clone();
    if records(&actual) != records(expected) {
        differences.push(format!("records: expected {:?}, actual {:?}", records(expected), records(&actual)));
    }
    if served.load(Ordering::Acquire) != expected_count {
        differences.push(format!("{} datagrams served, expected {expected_count}", served.load(Ordering::Acquire)));
    }
    for ((source, port), client) in &clients {
        let wanted: Vec<String> = (expected.iter())
            .filter(|entry| entry[0] == "sendto" && entry[1] == source.as_str() && entry[2] == *port)
            .map(|entry| entry[3].as_str().unwrap().to_string())
            .collect();
        client.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        let mut received = Vec::new();
        let mut buffer = [0u8; 65536];
        while let Ok((size, from)) = client.recv_from(&mut buffer) {
            assert_eq!(from, server);
            received.push(hex(&buffer[..size]));
        }
        if received != wanted {
            differences.push(format!("{source}:{port} received {received:?}, expected {wanted:?}"));
        }
    }
    differences
}

#[test]
fn datagram_scenarios_run_over_real_sockets() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/listener.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let registry = Arc::new(registry(&document));
    let scenarios: Vec<&Value> =
        document["datagrams"].as_array().unwrap().iter().filter(|scenario| playable(scenario)).collect();
    assert!(scenarios.len() >= 190, "{} playable scenarios", scenarios.len());
    // Each scenario has its own listener; they run side by side.
    let runs: Vec<_> = (scenarios.iter())
        .map(|scenario| {
            let (registry, scenario) = (Arc::clone(&registry), (*scenario).clone());
            thread::spawn(move || (scenario["name"].clone(), run(&registry, &scenario)))
        })
        .collect();
    let mut failed = 0;
    for run in runs {
        let (name, differences) = run.join().unwrap();
        if !differences.is_empty() {
            failed += 1;
            eprintln!("{name}: {differences:#?}");
        }
    }
    eprintln!("{} of {} datagram scenarios match over real sockets", scenarios.len() - failed, scenarios.len());
    assert_eq!(failed, 0);
}
