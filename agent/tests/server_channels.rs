//! Two full nodes joined by a Node Link channel over loopback TCP (placement (c), NL-31).
//!
//! The gateway node runs a device listener for the lines and accepts the channel; the SIM
//! node runs a device listener for the bank slots and dials the gateway node, as a NAT
//! site dials its anchor. Every route of `vectors/stack.json` that plays in real time runs
//! across the channel: the authority opens a binding whose card leg goes to the SIM node,
//! and every device must receive the bytes the Python reference wrote to it with a local
//! bank, and be closed by the server where the reference closed it. Records are not
//! compared: the owner end names the card leg, not the bank slot. Last, a channel that
//! goes away under a live route ends the route on both nodes.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use opengoip_agent::admission::{Endpoint, Registry, Store};
use opengoip_agent::channel::{ChannelListener, Channels, Mesh, Peer, Settings as ChannelSettings};
use opengoip_agent::listener::StartupIdentities;
use opengoip_agent::node_link::RouteDescriptor;
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{Binding, Control, Profile, Record, Remote, Routes};
use opengoip_agent::server::{Authority, DeviceNetworks, Listener, Running, Settings, Shared};
use opengoip_agent::sockets;
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::SignedFrame;
use serde_json::{json, Value};

const GATEWAY: [u8; 16] = [0x11; 16];
const SIM: [u8; 16] = [0x22; 16];
const GRANT: &[u8] = b"grant signed by the authority";
/// Scenarios must end within this many seconds, before a route check could matter.
const LONGEST: f64 = 10.0;

type Log = Arc<Mutex<Vec<Value>>>;

fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// The stack vectors' credential table, with every device at the loopback address.
fn registry(document: &Value) -> Registry {
    let endpoints = (document["endpoints"].as_array().unwrap().iter())
        .map(|entry| Endpoint {
            generation: entry["generation"].as_str().unwrap().into(),
            device_id: entry["device_id"].as_str().unwrap().into(),
            ordinal: entry["ordinal"].as_u64().unwrap() as u32,
            role: entry["role"].as_u64().unwrap() as u16,
            wire_id: entry["wire_id"].as_u64().unwrap() as u32,
            transport: Transport::parse(entry["transport"].as_str().unwrap()).unwrap(),
            source_ip: entry["source_ip"].as_str().map(|_| "127.0.0.1".to_string()),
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

/// The credential store both nodes share, as they share the authority's database.
#[derive(Default)]
struct Credentials {
    connections: HashMap<String, Option<String>>,
}

struct Lab {
    registry: Arc<Registry>,
    credentials: Arc<Mutex<Credentials>>,
}

impl Authority for Lab {
    type Store = Table;

    fn registry(&self) -> Arc<Registry> {
        Arc::clone(&self.registry)
    }

    fn store(&self, _connection_id: &str, _peer: SocketAddr) -> Table {
        Table { credentials: Arc::clone(&self.credentials) }
    }

    fn datagram_store(&self, _peer: SocketAddr) -> Table {
        panic!("these listeners bind no UDP socket")
    }
}

struct Table {
    credentials: Arc<Mutex<Credentials>>,
}

impl Store for Table {
    fn current(&self, _generation: &str) -> bool {
        true
    }

    fn tcp_connection(&self, generation: &str) -> Option<String> {
        self.credentials.lock().unwrap().connections.get(generation).cloned().flatten()
    }

    fn recently_seen(&self, generation: &str) -> bool {
        self.credentials.lock().unwrap().connections.contains_key(generation)
    }

    fn smbt32(&self, _device_id: &str) -> bool {
        false
    }

    fn bank_record(&mut self, _: &Endpoint, _: &SignedFrame, _: Option<&str>, _: bool) -> bool {
        true
    }

    fn seen(&mut self, generation: &str, _command: u16, connection: Option<&str>) {
        let mut credentials = self.credentials.lock().unwrap();
        credentials.connections.insert(generation.to_string(), connection.map(String::from));
    }

    fn observe(&mut self, _: &'static str, _: &str, _: u32, _: Option<&'static str>, _: Option<u16>) {}

    fn save_imei(&mut self, _endpoint: &Endpoint, _value: &str) {}

    fn rejected(&mut self, _: &'static str, _: Option<u32>, _: Option<u16>, _: Option<u16>) {}

    fn startup_identities(&mut self, _generation: &str, _identities: &StartupIdentities) {}
}

struct Oracle {
    check: Check,
    card_started: bool,
    reset_saved: bool,
    notify: bool,
}

impl Oracle {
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

struct Scripted {
    oracle: Oracle,
    log: Log,
    /// The card device end's binding profile for the next `OPEN`.
    profile: Option<Profile>,
}

impl Control for Scripted {
    fn check(&mut self, _binding: &str) -> Check {
        self.oracle.check
    }

    fn card_started(&mut self, _binding: &str) -> bool {
        self.oracle.card_started
    }

    fn reset_saved(&mut self, _binding: &str) -> bool {
        self.oracle.reset_saved
    }

    fn route_closed(&mut self, _binding: &str, notify_bank_loss: bool, idle_binding: bool) -> bool {
        self.log.lock().unwrap().push(json!(["closed", notify_bank_loss, idle_binding]));
        notify_bank_loss && self.oracle.notify
    }

    fn leg_profile(
        &mut self,
        _route_id: u64,
        _generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
    ) -> Option<Profile> {
        assert_eq!((descriptor.gateway_node, descriptor.sim_node), (GATEWAY, SIM));
        assert_eq!(grant, GRANT);
        self.profile.clone()
    }

    fn record(&mut self, record: Record) {
        let entry = match record {
            Record::LegOpened { route_id, .. } => json!(["leg_opened", route_id]),
            Record::LegClosed { route_id, reason, .. } => json!(["leg_closed", route_id, reason]),
            _ => return,
        };
        self.log.lock().unwrap().push(entry);
    }
}

/// A node: a device listener and the channels, sharing one relay.
struct Node {
    relay: Shared<Scripted, Mesh>,
    mesh: Mesh,
    log: Log,
    devices: Option<Running>,
    channels: Option<Channels>,
    device_port: SocketAddr,
}

impl Node {
    fn stop_channels(&mut self) {
        if let Some(channels) = self.channels.take() {
            channels.stop();
        }
    }

    fn stop(&mut self) {
        self.stop_channels();
        if let Some(devices) = self.devices.take() {
            devices.stop();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

fn node(channels: ChannelSettings, mode: Transport, lab: Arc<Lab>, oracle: &Value) -> (Node, Option<SocketAddr>) {
    let log = Log::default();
    let mut scripted = Scripted {
        oracle: Oracle { check: Check::Ready, card_started: true, reset_saved: true, notify: true },
        log: Arc::clone(&log),
        profile: None,
    };
    for (key, value) in oracle.as_object().unwrap() {
        scripted.oracle.set(key, value);
    }
    let mesh = Mesh::new(channels.node);
    let relay = Shared::new(Routes::with_link(scripted, mesh.clone(), 1));
    let mut settings = Settings::new(Ipv4Addr::LOCALHOST, DeviceNetworks::parse("127.0.0.1").unwrap());
    settings.ports = vec![(mode, 0)];
    let listener = Listener::bind(&settings).unwrap();
    let device_port = listener.local_addr(mode).unwrap();
    let devices = Some(listener.start(relay.clone(), lab));
    let channel_listener = ChannelListener::bind(channels).unwrap();
    let channel_port = channel_listener.local_addr();
    let channels = Some(channel_listener.start(&mesh, relay.clone()));
    (Node { relay, mesh, log, devices, channels, device_port }, channel_port)
}

fn channel_settings(node: [u8; 16], address: Ipv4Addr, listen: Option<u16>, peer: Peer) -> ChannelSettings {
    let mut settings = ChannelSettings::new(node, address, listen);
    settings.peers = vec![peer];
    settings.redial = 0.1;
    settings
}

/// The gateway node at `base`.1, the SIM node at `base`.2, joined by an up channel.
fn pair(base: [u8; 3], mode: Transport, document: &Value, oracle: &Value) -> (Node, Node) {
    let lab = |credentials: &Arc<Mutex<Credentials>>| {
        Arc::new(Lab { registry: Arc::new(registry(document)), credentials: Arc::clone(credentials) })
    };
    let credentials = Arc::default();
    let gateway_address = Ipv4Addr::new(base[0], base[1], base[2], 1);
    let sim_address = Ipv4Addr::new(base[0], base[1], base[2], 2);
    let sim_peer = Peer { node: SIM, address: sim_address, port: None };
    let (gateway, port) =
        node(channel_settings(GATEWAY, gateway_address, Some(0), sim_peer), mode, lab(&credentials), oracle);
    let anchor = Peer { node: GATEWAY, address: gateway_address, port: Some(port.unwrap().port()) };
    let (sim, _) = node(channel_settings(SIM, sim_address, None, anchor), mode, lab(&credentials), oracle);
    eventually("the channel is up", || gateway.mesh.connected(&SIM) && sim.mesh.connected(&GATEWAY));
    (gateway, sim)
}

fn remote_binding(mode: Transport, config: &Value, route_id: u64) -> Binding {
    let wires = if mode == Transport::Tcp { [101, 202] } else { [401, 501] };
    let flag = |key: &str| config[key].as_bool().unwrap();
    Binding {
        id: "binding-1".into(),
        line_wire: wires[0],
        bank_wire: wires[1],
        ghsfvt_long: flag("ghsfvt_long"),
        require_bank_atr: flag("require_bank_atr"),
        restart_after_peer: flag("restart_after_peer"),
        authorized: flag("authorized"),
        remote: Some(Remote {
            route_id,
            generation: 1,
            descriptor: RouteDescriptor {
                gateway_node: GATEWAY,
                gateway_line: [0x33; 16],
                gateway_wire_id: wires[0],
                sim_node: SIM,
                sim_source: [0x44; 16],
                sim_wire_id: wires[1],
                source_kind: 1,
                transit_node: None,
            },
            grant: GRANT.to_vec(),
        }),
        rtt_limit_ms: None,
    }
}

/// Tell the SIM node the profile of the binding, then open it on the gateway node.
fn open(gateway: &Node, sim: &Node, binding: &Binding) -> bool {
    sim.relay.lock().control.profile =
        Some(Profile { ghsfvt_long: binding.ghsfvt_long, require_bank_atr: binding.require_bank_atr });
    gateway.relay.lock().open(binding, sockets::now())
}

fn end_of(scenario: &Value) -> f64 {
    let mut end: f64 = 0.0;
    for connection in scenario["connections"].as_array().unwrap() {
        end = end.max(connection["eof"].as_f64().unwrap_or(0.0));
        for chunk in connection["chunks"].as_array().unwrap() {
            end = end.max(chunk[0].as_f64().unwrap());
        }
    }
    for entry in scenario["expect"].as_array().unwrap() {
        if matches!(entry[0].as_str(), Some("write" | "close" | "end")) {
            end = end.max(entry[1].as_f64().unwrap());
        }
    }
    end
}

fn playable(scenario: &Value) -> bool {
    let timers = scenario["timers"].as_array().unwrap();
    timers.iter().all(|timer| matches!(timer[1].as_str(), Some("open" | "oracle")))
        && (scenario["connections"].as_array().unwrap().iter()).all(|connection| connection["eof"].is_f64())
        && end_of(scenario) <= LONGEST
}

fn sleep_until(start: Instant, at: f64) {
    let target = start + Duration::from_secs_f64(at);
    let now = Instant::now();
    if target > now {
        thread::sleep(target - now);
    }
}

struct Client {
    name: String,
    received: Vec<u8>,
    closed_by_server: bool,
}

fn device(start: Instant, address: SocketAddr, connection: Value) -> Client {
    let name = connection["name"].as_str().unwrap().to_string();
    sleep_until(start, connection["start"].as_f64().unwrap());
    let stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let mut reader = stream.try_clone().unwrap();
    reader.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    let receiving = thread::spawn(move || {
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(size) if size > 0 => received.extend_from_slice(&buffer[..size]),
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                _ => return (received, Instant::now()),
            }
        }
    });
    let mut writer = stream;
    for chunk in connection["chunks"].as_array().unwrap() {
        sleep_until(start, chunk[0].as_f64().unwrap());
        if writer.write_all(&unhex(&chunk[1])).is_err() {
            break;
        }
    }
    let eof = connection["eof"].as_f64().unwrap();
    sleep_until(start, eof);
    let _ = writer.shutdown(Shutdown::Write);
    let (received, ended) = receiving.join().unwrap();
    let deadline = start + Duration::from_secs_f64(eof) - Duration::from_millis(30);
    Client { name, received, closed_by_server: ended < deadline }
}

fn run(document: &Value, scenario: Value, base: [u8; 3]) -> (String, Vec<String>) {
    let name = scenario["name"].as_str().unwrap().to_string();
    let mode = Transport::parse(scenario["mode"].as_str().unwrap()).unwrap();
    let (mut gateway, mut sim) = pair(base, mode, document, &scenario["oracle"]);
    let start = Instant::now();
    let devices: Vec<_> = (scenario["connections"].as_array().unwrap().iter().cloned())
        .map(|connection| {
            let to_gateway = connection["name"].as_str().unwrap().starts_with("line");
            let address = if to_gateway { gateway.device_port } else { sim.device_port };
            thread::spawn(move || device(start, address, connection))
        })
        .collect();
    let mut legs = 0;
    for timer in scenario["timers"].as_array().unwrap() {
        sleep_until(start, timer[0].as_f64().unwrap());
        match timer[1].as_str().unwrap() {
            "open" => {
                legs += 1;
                open(&gateway, &sim, &remote_binding(mode, &timer[2], legs));
            }
            "oracle" => {
                let mut routes = gateway.relay.lock();
                for (key, value) in timer[2].as_object().unwrap() {
                    routes.control.oracle.set(key, value);
                }
            }
            other => panic!("unplayable timer {other}"),
        }
    }
    let clients: Vec<Client> = devices.into_iter().map(|device| device.join().unwrap()).collect();
    let mut differences = Vec::new();
    let expected = scenario["expect"].as_array().unwrap();
    for client in &clients {
        let wanted: Vec<u8> = (expected.iter())
            .filter(|entry| entry[0] == "write" && entry[2] == client.name.as_str())
            .flat_map(|entry| unhex(&entry[3]))
            .collect();
        if client.received != wanted {
            differences.push(format!(
                "{} received {} bytes, expected {}",
                client.name,
                client.received.len(),
                wanted.len()
            ));
        }
        let eof = (scenario["connections"].as_array().unwrap().iter())
            .find(|connection| connection["name"] == client.name.as_str())
            .unwrap()["eof"]
            .as_f64()
            .unwrap();
        let server_closed = expected.iter().any(|entry| {
            matches!(entry[0].as_str(), Some("close" | "abort"))
                && entry[2] == client.name.as_str()
                && entry[1].as_f64().unwrap() < eof - 0.03
        });
        if client.closed_by_server != server_closed {
            differences.push(format!("{} closed by the server: {}", client.name, client.closed_by_server));
        }
    }
    gateway.stop();
    sim.stop();
    if gateway.relay.lock().routes() != 0 || sim.relay.lock().connections() != 0 {
        differences.push("a route or a connection was left".into());
    }
    (name, differences)
}

#[test]
fn stack_scenarios_run_across_a_real_channel() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Arc<Value> = Arc::new(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap());
    let only = std::env::var("STACK_SCENARIO").ok();
    let scenarios: Vec<Value> = (document["scenarios"].as_array().unwrap().iter())
        .filter(|scenario| playable(scenario))
        .filter(|scenario| only.as_deref().map_or(true, |name| scenario["name"] == name))
        .cloned()
        .collect();
    assert!(only.is_some() || scenarios.len() >= 30, "{} playable scenarios", scenarios.len());
    let runs: Vec<_> = (scenarios.into_iter().enumerate())
        .map(|(index, scenario)| {
            let document = Arc::clone(&document);
            // Each run has its own pair of tunnel addresses.
            let base = [127, 3, index as u8];
            thread::spawn(move || run(&document, scenario, base))
        })
        .collect();
    let outcomes: Vec<(String, Vec<String>)> = runs.into_iter().map(|run| run.join().unwrap()).collect();
    let failed: Vec<&(String, Vec<String>)> =
        outcomes.iter().filter(|(_, differences)| !differences.is_empty()).collect();
    for (name, differences) in &failed {
        eprintln!("{name}: {differences:#?}");
    }
    eprintln!("{} of {} scenarios match across the channel", outcomes.len() - failed.len(), outcomes.len());
    assert!(failed.is_empty());
}

#[test]
fn a_lost_channel_ends_the_route_on_both_nodes() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let scenario = (document["scenarios"].as_array().unwrap().iter())
        .find(|scenario| scenario["name"] == "startup_select_get_response_tcp_rc4")
        .unwrap();
    let (gateway, mut sim) = pair([127, 4, 0], Transport::TcpRc4, &document, &json!({}));
    // Both devices register with their first packet and stay.
    let devices: Vec<TcpStream> = (scenario["connections"].as_array().unwrap().iter())
        .map(|connection| {
            let to_gateway = connection["name"].as_str().unwrap().starts_with("line");
            let address = if to_gateway { gateway.device_port } else { sim.device_port };
            let mut stream = TcpStream::connect(address).unwrap();
            stream.write_all(&unhex(&connection["chunks"][0][1])).unwrap();
            stream
        })
        .collect();
    let config =
        json!({"authorized": true, "ghsfvt_long": true, "require_bank_atr": false, "restart_after_peer": false});
    // An OPEN that reaches the SIM node before its bank slot registered is refused; the
    // gateway node then opens again with the next generation (NL-20).
    let mut generation = 0;
    eventually("the card leg is live", || {
        if gateway.relay.lock().routes() == 0 {
            let mut binding = remote_binding(Transport::TcpRc4, &config, 1);
            generation += 1;
            binding.remote.as_mut().unwrap().generation = generation;
            open(&gateway, &sim, &binding);
        }
        gateway.relay.lock().leg_live(1)
    });
    assert!(sim.log.lock().unwrap().contains(&json!(["leg_opened", 1])));
    assert!(sim.relay.lock().leg_hints(1).is_some());

    // The tunnel between the nodes goes away; the devices stay.
    sim.stop_channels();
    eventually("the SIM node let its bank slot go", || sim.relay.lock().leg_hints(1).is_none());
    assert_eq!(sim.relay.lock().connections(), 1, "the bank slot stays connected");
    eventually("the gateway node ended the route", || gateway.relay.lock().routes() == 0);
    assert!(!gateway.mesh.connected(&SIM));
    let log = gateway.log.lock().unwrap().clone();
    assert!(log.iter().any(|entry| entry[0] == "closed" && entry[1] == true), "closed as a bank loss: {log:?}");
    assert!(!gateway.relay.lock().leg_live(1));
    // Nothing is replayed: the binding needs a new OPEN, which has no channel now.
    assert!(!open(&gateway, &sim, &remote_binding(Transport::TcpRc4, &config, 2)));
    drop(devices);
}
