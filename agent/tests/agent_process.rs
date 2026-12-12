//! The `opengoip-agent` binary, run as real processes.
//!
//! `--check` and the exit statuses; start, epoch and stop on SIGTERM; and a gateway site
//! and a SIM site as two agent processes joined by a Node Link channel on loopback
//! addresses. In the last test the agents take everything from their configuration files:
//! the credential table, the peers, the binding that the gateway site opens and the card
//! leg that the SIM site accepts. Each real-time stack scenario with one route open plays
//! across them. The devices register, the gateway agent opens the route by itself, and the
//! rest of the scenario is timed from the moment the SIM agent attached the bank slot.
//! Every device must receive the bytes the Python reference wrote to it with a local bank.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use opengoip_agent::config::{format_uuid, parse_uuid};
use opengoip_agent::node_link::RouteDescriptor;
use opengoip_agent::sockets;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const AGENT: &str = env!("CARGO_BIN_EXE_opengoip-agent");

/// The root helper of the `opengoip-wg` crate, built beside the agent by
/// `cargo build --workspace`.
fn wg_helper() -> PathBuf {
    let path = Path::new(AGENT).with_file_name("opengoip-wg");
    assert!(path.is_file(), "{} is missing: run cargo build --workspace first", path.display());
    path
}
const GATEWAY: &str = "11111111-1111-1111-1111-111111111111";
const SIM: &str = "22222222-2222-2222-2222-222222222222";
const TRANSIT: &str = "33333333-3333-3333-3333-333333333333";

fn directory(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("agent_process").join(name);
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// A running agent and the lines it wrote to standard error.
struct Agent {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Agent {
    fn start(dir: &Path, name: &str, config: &str) -> Agent {
        let path = dir.join(format!("{name}.conf"));
        std::fs::write(&path, config).unwrap();
        let mut child = Command::new(AGENT)
            .arg("--config")
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let lines: Arc<Mutex<Vec<String>>> = Arc::default();
        let sink = Arc::clone(&lines);
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                sink.lock().unwrap().push(line);
            }
        });
        Agent { child, lines }
    }

    fn logged(&self, prefix: &str) -> bool {
        self.lines.lock().unwrap().iter().any(|line| line.starts_with(prefix))
    }

    fn lines_with(&self, prefix: &str) -> Vec<String> {
        self.lines.lock().unwrap().iter().filter(|line| line.starts_with(prefix)).cloned().collect()
    }

    fn wait_for(&self, prefix: &str, seconds: f64) -> Instant {
        self.wait_for_count(prefix, 1, seconds)
    }

    fn wait_for_count(&self, prefix: &str, count: usize, seconds: f64) -> Instant {
        let deadline = Instant::now() + Duration::from_secs_f64(seconds);
        while self.lines_with(prefix).len() < count {
            assert!(Instant::now() < deadline, "no `{prefix}` line in {:#?}", self.lines.lock().unwrap());
            thread::sleep(Duration::from_millis(2));
        }
        Instant::now()
    }

    /// SIGTERM, then the exit status.
    fn stop(mut self) -> (i32, Vec<String>) {
        let status = Command::new("kill").arg("-TERM").arg(self.child.id().to_string()).status().unwrap();
        assert!(status.success());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                thread::sleep(Duration::from_millis(50));
                return (status.code().unwrap(), self.lines.lock().unwrap().clone());
            }
            assert!(Instant::now() < deadline, "the agent did not stop");
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn check(config: &Path) -> (i32, String, String) {
    let output = Command::new(AGENT).arg("--config").arg(config).arg("--check").output().unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (output.status.code().unwrap(), text(output.stdout), text(output.stderr))
}

#[test]
fn check_reads_the_configuration_and_names_errors() {
    let deploy = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("deploy");
    let (code, out, _) = check(&deploy.join("gateway.conf.example"));
    assert_eq!(code, 0);
    assert!(
        out.contains("node 6f1c2a3e-0b7d-4c55-9a11-2d4e5f607181, 3 endpoints, 1 peers, 2 bindings, 0 card legs"),
        "{out}"
    );
    let dir = directory("check");
    let broken = dir.join("broken.conf");
    std::fs::write(&broken, "node = 1\n").unwrap();
    let (code, _, err) = check(&broken);
    assert_eq!(code, 2);
    assert!(err.contains("line 1: `node` is not a node UUID"), "{err}");
    let (code, _, err) = check(&dir.join("missing.conf"));
    assert_eq!((code, err.contains("cannot read the file")), (2, true));
    let bad = Command::new(AGENT).arg("--colour").output().unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn the_agent_commits_an_epoch_serves_and_stops_on_sigterm() {
    let dir = directory("lifecycle");
    let epoch = dir.join("epoch");
    let config = format!(
        "node = {GATEWAY}\nepoch_file = {}\ndevice_networks = 127.0.0.1\ndevice_host = 127.7.0.1\ntransports = tcp:0\n",
        epoch.display()
    );
    for round in 1..=2 {
        let agent = Agent::start(&dir, "lifecycle", &config);
        agent.wait_for("ready", 5.0);
        assert!(agent.logged(&format!("starting node={GATEWAY} epoch={round}")));
        assert_eq!(std::fs::read_to_string(&epoch).unwrap(), format!("{round}\n"));
        let listening = agent.lines.lock().unwrap().iter().find(|line| line.starts_with("listening")).cloned().unwrap();
        let address: SocketAddr = listening.rsplit("address=").next().unwrap().parse().unwrap();
        // The device sockets serve while the agent runs.
        let mut device = TcpStream::connect(address).unwrap();
        device.write_all(&[0u8; 8]).unwrap();
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
        assert!(lines.iter().any(|line| line == "stopped"), "{lines:#?}");
    }
    // A broken epoch file stops the start with status 1, before any socket.
    std::fs::write(&epoch, "garbage\n").unwrap();
    let mut agent = Agent::start(&dir, "lifecycle", &config);
    let status = agent.child.wait().unwrap();
    thread::sleep(Duration::from_millis(50));
    assert_eq!(status.code(), Some(1));
    assert!(agent.logged("failed error=epoch file"), "{:#?}", agent.lines.lock().unwrap());
}

fn unhex(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// The stack vectors' credential table for one role, as configuration sections.
fn endpoints(document: &Value, role: u64) -> String {
    let mut text = String::new();
    for entry in document["endpoints"].as_array().unwrap() {
        if entry["role"] != role || !entry["readable"].as_bool().unwrap() {
            continue;
        }
        text += &format!(
            "[endpoint]\ngeneration = {}\ndevice_id = {}\nordinal = {}\nrole = {}\nwire_id = {}\ntransport = {}\npassword = {}\n",
            entry["generation"].as_str().unwrap(),
            entry["device_id"].as_str().unwrap(),
            entry["ordinal"],
            if role == 2 { "line" } else { "bank" },
            entry["wire_id"],
            entry["transport"].as_str().unwrap(),
            entry["password"].as_str().unwrap(),
        );
        if !entry["cipher"].as_str().unwrap().is_empty() {
            text += &format!("key = {}\n", entry["cipher"].as_str().unwrap());
        }
        if entry["source_ip"].is_string() {
            text += "source_ip = 127.0.0.1\n";
        }
    }
    text
}

/// One route opened once, with the authority's default answers and two devices.
fn playable(scenario: &Value) -> bool {
    let timers = scenario["timers"].as_array().unwrap();
    let connections = scenario["connections"].as_array().unwrap();
    timers.len() == 1
        && timers[0][1] == "open"
        && scenario["oracle"].as_object().unwrap().is_empty()
        && connections.len() == 2
        && connections.iter().all(|connection| connection["eof"].as_f64().is_some_and(|eof| eof <= 10.0))
}

struct Client {
    name: String,
    received: Vec<u8>,
    closed_by_server: bool,
}

/// A device: chunks before `open_at` at once, the rest timed from the attach.
fn device(address: SocketAddr, connection: Value, open_at: f64, attached: Arc<Mutex<Option<Instant>>>) -> Client {
    let name = connection["name"].as_str().unwrap().to_string();
    let stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    let mut reader = stream.try_clone().unwrap();
    reader.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    let receiving = thread::spawn(move || {
        let (mut received, mut buffer) = (Vec::new(), [0u8; 4096]);
        loop {
            match reader.read(&mut buffer) {
                Ok(size) if size > 0 => received.extend_from_slice(&buffer[..size]),
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                _ => return (received, Instant::now()),
            }
        }
    });
    let start = || loop {
        if let Some(at) = *attached.lock().unwrap() {
            return at - Duration::from_secs_f64(open_at);
        }
        thread::sleep(Duration::from_millis(1));
    };
    let sleep_until = |start: Instant, at: f64| {
        let target = start + Duration::from_secs_f64(at);
        if let Some(left) = target.checked_duration_since(Instant::now()) {
            thread::sleep(left);
        }
    };
    let mut writer = stream;
    for chunk in connection["chunks"].as_array().unwrap() {
        let at = chunk[0].as_f64().unwrap();
        if at >= open_at {
            sleep_until(start(), at);
        }
        if writer.write_all(&unhex(&chunk[1])).is_err() {
            break;
        }
    }
    let eof = connection["eof"].as_f64().unwrap();
    let start = start();
    sleep_until(start, eof);
    let _ = writer.shutdown(Shutdown::Write);
    let (received, ended) = receiving.join().unwrap();
    let closed_by_server = ended < start + Duration::from_secs_f64(eof) - Duration::from_millis(30);
    Client { name, received, closed_by_server }
}

fn run(document: &Value, scenario: &Value, index: usize) -> Result<(), String> {
    let name = scenario["name"].as_str().unwrap();
    let mode = scenario["mode"].as_str().unwrap();
    let (line_wire, bank_wire) = if mode == "tcp" { (101, 202) } else { (401, 501) };
    let timer = &scenario["timers"][0];
    let flags = &timer[2];
    let flag = |key: &str| flags[key].as_bool().unwrap();
    let dir = directory(name);
    let (gateway_address, sim_address) = (format!("127.6.{index}.1"), format!("127.6.{index}.2"));
    let common = |node: &str, address: &str| {
        format!(
            "node = {node}\nepoch_file = {}\ndevice_networks = 127.0.0.1\ndevice_host = {address}\n\
             transports = {mode}:56300\ntunnel_address = {address}\nping_interval = 1\nredial = 0.2\n",
            dir.join(format!("{node}.epoch")).display()
        )
    };
    let gateway_config = format!(
        "{}listen = 7400\n[peer]\nnode = {SIM}\naddress = {sim_address}\n{}\
         [binding]\nid = binding-1\nline_wire = {line_wire}\nbank_wire = {bank_wire}\nghsfvt_long = {}\n\
         require_bank_atr = {}\nrestart_after_peer = {}\nsim_node = {SIM}\nroute_id = 1\ngrant = lab grant\n",
        common(GATEWAY, &gateway_address),
        endpoints(document, 2),
        flag("ghsfvt_long"),
        flag("require_bank_atr"),
        flag("restart_after_peer"),
    );
    let sim_config = format!(
        "{}[peer]\nnode = {GATEWAY}\naddress = {gateway_address}\nport = 7400\n{}\
         [card]\ngateway_node = {GATEWAY}\nbank_wire = {bank_wire}\ngrant = lab grant\nghsfvt_long = {}\nrequire_bank_atr = {}\n",
        common(SIM, &sim_address),
        endpoints(document, 1),
        flag("ghsfvt_long"),
        flag("require_bank_atr"),
    );
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    let sim = Agent::start(&dir, "sim", &sim_config);
    sim.wait_for("channel_up", 10.0);
    gateway.wait_for("channel_up", 10.0);
    let mut differences = play(scenario, &gateway_address, &sim_address, &sim);
    for (agent, label) in [(gateway, "gateway"), (sim, "sim")] {
        let (code, lines) = agent.stop();
        if code != 0 {
            differences.push(format!("{label} exited with {code}: {lines:#?}"));
        }
    }
    if differences.is_empty() {
        Ok(())
    } else {
        Err(format!("{name}: {differences:#?}"))
    }
}

/// Play the scenario's line and bank devices against the device listeners on `line_host`
/// and `bank_host`, timed from the card leg's attach at `sim`; what each device received
/// that the scenario did not expect.
fn play(scenario: &Value, line_host: &str, bank_host: &str, sim: &Agent) -> Vec<String> {
    let open_at = scenario["timers"][0][0].as_f64().unwrap();
    let attached: Arc<Mutex<Option<Instant>>> = Arc::default();
    let devices: Vec<_> = (scenario["connections"].as_array().unwrap().iter().cloned())
        .map(|connection| {
            let host = if connection["name"].as_str().unwrap().starts_with("line") { line_host } else { bank_host };
            let address: SocketAddr = format!("{host}:56300").parse().unwrap();
            let attached = Arc::clone(&attached);
            thread::spawn(move || device(address, connection, open_at, attached))
        })
        .collect();
    *attached.lock().unwrap() = Some(sim.wait_for("leg_opened", 20.0));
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
    differences
}

#[test]
fn stack_scenarios_run_between_two_agent_processes() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Arc<Value> = Arc::new(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap());
    let only = std::env::var("STACK_SCENARIO").ok();
    let scenarios: Vec<Value> = (document["scenarios"].as_array().unwrap().iter())
        .filter(|scenario| playable(scenario))
        .filter(|scenario| only.as_deref().map_or(true, |name| scenario["name"] == name))
        .cloned()
        .collect();
    assert!(only.is_some() || scenarios.len() >= 20, "{} playable scenarios", scenarios.len());
    let runs: Vec<_> = (scenarios.into_iter().enumerate())
        .map(|(index, scenario)| {
            let document = Arc::clone(&document);
            thread::spawn(move || run(&document, &scenario, index))
        })
        .collect();
    let outcomes: Vec<Result<(), String>> = runs.into_iter().map(|run| run.join().unwrap()).collect();
    let failed: Vec<&String> = outcomes.iter().filter_map(|outcome| outcome.as_ref().err()).collect();
    for failure in &failed {
        eprintln!("{failure}");
    }
    eprintln!("{} of {} scenarios match between two agent processes", outcomes.len() - failed.len(), outcomes.len());
    assert!(failed.is_empty());
}

#[test]
fn a_restarted_gateway_opens_the_route_again_with_a_higher_generation() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let scenario = (document["scenarios"].as_array().unwrap().iter())
        .find(|scenario| scenario["name"] == "startup_select_get_response_tcp_rc4")
        .unwrap();
    let registration = |name: &str| {
        let connection =
            (scenario["connections"].as_array().unwrap().iter()).find(|item| item["name"] == name).unwrap();
        unhex(&connection["chunks"][0][1])
    };
    let dir = directory("restart");
    let (gateway_address, sim_address) = ("127.6.250.1", "127.6.250.2");
    let common = |node: &str, address: &str| {
        format!(
            "node = {node}\nepoch_file = {}\ndevice_networks = 127.0.0.1\ndevice_host = {address}\n\
             transports = tcp_rc4:56300\ntunnel_address = {address}\nping_interval = 1\nredial = 0.2\n",
            dir.join(format!("{node}.epoch")).display()
        )
    };
    let gateway_config = format!(
        "{}listen = 7400\n[peer]\nnode = {SIM}\naddress = {sim_address}\n{}\
         [binding]\nid = binding-1\nline_wire = 401\nbank_wire = 501\nghsfvt_long = true\n\
         sim_node = {SIM}\nroute_id = 9\ngrant = lab grant\n",
        common(GATEWAY, gateway_address),
        endpoints(&document, 2),
    );
    let sim_config = format!(
        "{}[peer]\nnode = {GATEWAY}\naddress = {gateway_address}\nport = 7400\n{}\
         [card]\ngateway_node = {GATEWAY}\nbank_wire = 501\ngrant = lab grant\nghsfvt_long = true\n",
        common(SIM, sim_address),
        endpoints(&document, 1),
    );
    let sim = Agent::start(&dir, "sim", &sim_config);
    sim.wait_for("ready", 5.0);
    let mut bank = TcpStream::connect(format!("{sim_address}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    for round in 1..=2u32 {
        let gateway = Agent::start(&dir, "gateway", &gateway_config);
        gateway.wait_for("channel_up", 10.0);
        let mut line = TcpStream::connect(format!("{gateway_address}:56300")).unwrap();
        line.write_all(&registration("line")).unwrap();
        sim.wait_for_count("leg_opened", round as usize, 10.0);
        let generation = (round << 16) | 1;
        let opened = sim.lines_with("leg_opened");
        assert!(
            opened[round as usize - 1].starts_with(&format!("leg_opened route=9 generation={generation} ")),
            "{opened:?}"
        );
        let (code, lines) = gateway.stop();
        assert_eq!(code, 0, "{lines:#?}");
        sim.wait_for_count("channel_down", round as usize, 10.0);
        drop(line);
    }
    // The bank slot stayed connected through both legs, and was never closed.
    assert!(sim.lines_with("session_closed").is_empty(), "{:#?}", sim.lines.lock().unwrap());

    // Within one gateway process, a bank slot that comes back gets a leg of a later generation.
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    gateway.wait_for("channel_up", 10.0);
    let mut line = TcpStream::connect(format!("{gateway_address}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    sim.wait_for_count("leg_opened", 3, 10.0);
    drop(bank);
    sim.wait_for("session_closed", 10.0);
    gateway.wait_for("route_closed", 10.0);
    let mut bank = TcpStream::connect(format!("{sim_address}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    sim.wait_for_count("leg_opened", 4, 10.0);
    let generations: Vec<u32> = (sim.lines_with("leg_opened").iter())
        .map(|line| line.split("generation=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap())
        .collect();
    assert_eq!(generations[..3], [1 << 16 | 1, 2 << 16 | 1, 3 << 16 | 1]);
    assert_eq!(generations[3] >> 16, 3, "{generations:?}");
    assert!(generations[3] & 0xFFFF > 1, "{generations:?}");
    for agent in [gateway, sim] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
    drop((line, bank));
}

/// How the test authority spoils the grants it issues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spoil {
    Nothing,
    /// Signed for another bank slot than the binding's.
    OtherBankSlot,
    /// Signed with a key that is not published.
    UnpublishedKey,
    /// Expired when issued.
    Expired,
}

struct AuthorityState {
    /// Tunnel address to node UUID and registered epoch.
    nodes: HashMap<Ipv4Addr, (String, Option<u32>)>,
    route_id: u64,
    generation: u32,
    released: bool,
    publish_keys: bool,
    /// Unix time of the start; the key window is fixed around it.
    started: i64,
    spoil: Spoil,
    /// Seconds from issue to `not_after` of every grant.
    lifetime: i64,
    /// Renewals are granted (NL-22); otherwise refused with 409.
    renewals: bool,
    /// The listen port each node registered with.
    ports: HashMap<Ipv4Addr, Option<u16>>,
    /// The binding's transit node: that of its current generation (NL-10).
    transit: Option<&'static str>,
    /// The binding's transit candidates, in order; empty for a direct binding.
    candidates: Vec<&'static str>,
    /// The last channel report of each node: peer and RTT in microseconds.
    reports: HashMap<Ipv4Addr, Vec<(String, u64)>>,
    /// A transit node to name in every OPEN reply instead of choosing one.
    forced: Option<&'static str>,
    /// The binding's RTT limit (NL-23).
    rtt_limit: Option<u32>,
    /// A port to name in the peers in place of the one a node registered: a proxy's.
    port_override: HashMap<Ipv4Addr, u16>,
    /// Each node's WireGuard public key and endpoint, as enrolled (NL-27).
    wireguard: HashMap<Ipv4Addr, (String, Option<String>)>,
    /// Each node's scheduled WireGuard key switch: the next key and its time (NL-12).
    switches: HashMap<Ipv4Addr, (String, i64)>,
    /// Entries added to every peer list as they are, such as a peer at the authority's own
    /// tunnel address, which no real authority lists.
    listed_extra: Vec<Value>,
    /// Source address, method and path of every call.
    calls: Vec<(Ipv4Addr, String, String)>,
}

/// An authority on a loopback address that answers one binding as
/// `goipcontrol/node_authority.py` does, and signs with the vector test key.
struct TestAuthority {
    address: SocketAddrV4,
    state: Arc<Mutex<AuthorityState>>,
}

fn vector_key(name: &[u8]) -> SigningKey {
    let mut seed = b"OpenGoIP grant vector key ".to_vec();
    seed.extend_from_slice(name);
    SigningKey::from_bytes(&Sha256::digest(&seed).into())
}

fn authority_descriptor(bank_wire: u32, transit: Option<&str>) -> RouteDescriptor {
    RouteDescriptor {
        gateway_node: parse_uuid(GATEWAY).unwrap(),
        gateway_line: [0xa1; 16],
        gateway_wire_id: 401,
        sim_node: parse_uuid(SIM).unwrap(),
        sim_source: [0xb2; 16],
        sim_wire_id: bank_wire,
        source_kind: 1,
        transit_node: transit.map(|node| parse_uuid(node).unwrap()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

impl TestAuthority {
    fn start(address: SocketAddrV4, nodes: &[(Ipv4Addr, &str)], route_id: u64) -> TestAuthority {
        let listener = TcpListener::bind(address).unwrap();
        let state = Arc::new(Mutex::new(AuthorityState {
            nodes: nodes.iter().map(|(ip, node)| (*ip, (node.to_string(), None))).collect(),
            route_id,
            generation: 0,
            released: false,
            publish_keys: true,
            started: unix_now(),
            spoil: Spoil::Nothing,
            lifetime: 600,
            renewals: true,
            ports: HashMap::new(),
            transit: None,
            candidates: Vec::new(),
            reports: HashMap::new(),
            forced: None,
            rtt_limit: None,
            port_override: HashMap::new(),
            wireguard: HashMap::new(),
            switches: HashMap::new(),
            listed_extra: Vec::new(),
            calls: Vec::new(),
        }));
        let shared = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().map_while(Result::ok) {
                let state = Arc::clone(&shared);
                thread::spawn(move || TestAuthority::serve(stream, &state));
            }
        });
        TestAuthority { address, state }
    }

    fn serve(mut stream: TcpStream, state: &Mutex<AuthorityState>) {
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        let (head, body) = loop {
            let count = stream.read(&mut chunk).unwrap_or(0);
            if count == 0 {
                return;
            }
            request.extend_from_slice(&chunk[..count]);
            if let Some(end) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&request[..end]).to_string();
                let length = (head.lines())
                    .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(str::to_string))
                    .map_or(0, |value| value.trim().parse().unwrap());
                while request.len() < end + 4 + length {
                    let count = stream.read(&mut chunk).unwrap();
                    request.extend_from_slice(&chunk[..count]);
                }
                break (head, request[end + 4..end + 4 + length].to_vec());
            }
        };
        let mut words = head.split(' ');
        let (method, path) = (words.next().unwrap().to_string(), words.next().unwrap().to_string());
        let SocketAddr::V4(peer) = stream.peer_addr().unwrap() else { panic!("IPv4 only") };
        let body: Value = if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap() };
        let (status, reply) = TestAuthority::answer(state, *peer.ip(), &method, &path, &body);
        let text = reply.to_string();
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
            text.len()
        );
        let _ = stream.write_all(response.as_bytes());
    }

    fn answer(state: &Mutex<AuthorityState>, peer: Ipv4Addr, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let mut state = state.lock().unwrap();
        state.calls.push((peer, method.to_string(), path.to_string()));
        let refused = |status: u16, text: &str| (status, json!({"error": text}));
        let Some((node, epoch)) = state.nodes.get(&peer).cloned() else { return refused(403, "not enrolled") };
        let parts: Vec<&str> = path.trim_start_matches("/node-link/v1/").split('/').collect();
        let epoch_in_body = body.get("epoch").and_then(Value::as_u64).map(|value| value as u32);
        match (method, parts.as_slice()) {
            ("POST", ["nodes", name, "register"]) if *name == node => {
                let new = epoch_in_body.unwrap();
                if epoch.is_some_and(|old| new < old) {
                    return refused(409, "older epoch");
                }
                state.nodes.get_mut(&peer).unwrap().1 = Some(new);
                let port = body.get("listen_port").and_then(Value::as_u64).map(|port| port as u16);
                state.ports.insert(peer, port);
                (200, json!({"epoch": new}))
            }
            ("POST", ["nodes", name, "heartbeat"]) if *name == node => match epoch_in_body == epoch {
                true => {
                    let channels = (body["channels"].as_array().unwrap().iter())
                        .map(|item| (item["node"].as_str().unwrap().to_string(), item["rtt_us"].as_u64().unwrap()))
                        .collect();
                    state.reports.insert(peer, channels);
                    (200, json!({"epoch": epoch}))
                }
                false => refused(409, "not the registered epoch"),
            },
            ("GET", ["grant-keys"]) => {
                let key = vector_key(b"A").verifying_key().to_bytes();
                let keys = match state.publish_keys {
                    true => vec![json!({"key_id": hex(&Sha256::digest(key)[..8]), "public_key": hex(&key),
                                        "not_before": state.started - 3600, "not_after": state.started + 3600})],
                    false => vec![],
                };
                (200, json!({"keys": keys}))
            }
            ("GET", ["nodes", name, "bindings"]) if *name == node => {
                let mine = node == GATEWAY && !state.released;
                let descriptor = authority_descriptor(501, state.transit);
                let bindings: Vec<Value> = mine
                    .then(|| {
                        json!({"route_id": state.route_id, "name": "binding-remote",
                               "gateway_line": format_uuid(&descriptor.gateway_line), "gateway_wire_id": 401,
                               "sim_node": SIM, "sim_source": format_uuid(&descriptor.sim_source),
                               "sim_wire_id": 501, "source_kind": 1, "transit_node": state.transit,
                               "transit_candidates": state.candidates,
                               "ghsfvt_long": true, "require_bank_atr": false, "rtt_limit_ms": state.rtt_limit})
                    })
                    .into_iter()
                    .collect();
                (200, json!({"bindings": bindings}))
            }
            ("GET", ["nodes", name, "peers"]) if *name == node => {
                // The nodes of the one binding while it is live: its two ends, or each end
                // with each transit candidate.
                let pairs = match state.candidates.is_empty() {
                    true => vec![(GATEWAY, SIM)],
                    false => {
                        state.candidates.iter().flat_map(|&transit| [(GATEWAY, transit), (SIM, transit)]).collect()
                    }
                };
                let me = node.as_str();
                let linked = |other: &str| pairs.iter().any(|&(a, b)| (a, b) == (me, other) || (b, a) == (me, other));
                // As the authority: the key in force now, and a switch still to come.
                let keys = |address: &Ipv4Addr| {
                    let key = state.wireguard.get(address).map(|(key, _)| key.clone());
                    match state.switches.get(address) {
                        Some((next, at)) if unix_now() >= *at => {
                            json!({"wg_public_key": next, "wg_next_key": null, "wg_switch_at": null})
                        }
                        Some((next, at)) => json!({"wg_public_key": key, "wg_next_key": next, "wg_switch_at": at}),
                        None => json!({"wg_public_key": key, "wg_next_key": null, "wg_switch_at": null}),
                    }
                };
                let with = |mut item: Value, extra: Value| {
                    item.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
                    item
                };
                let mut peers: Vec<Value> = (state.nodes.iter())
                    .filter(|(address, (other, _))| !state.released && **address != peer && linked(other))
                    .map(|(address, (other, _))| {
                        let registered = state.ports.get(address).copied().flatten();
                        let port = registered.map(|port| state.port_override.get(address).copied().unwrap_or(port));
                        let endpoint = state.wireguard.get(address).and_then(|(_, endpoint)| endpoint.clone());
                        let item = json!({"node": other, "address": address.to_string(), "port": port,
                                          "wg_endpoint": endpoint});
                        with(item, keys(address))
                    })
                    .collect();
                peers.extend(state.listed_extra.iter().cloned());
                (200, with(json!({"peers": peers}), keys(&peer)))
            }
            ("POST", ["bindings", route, "open"]) => {
                if node != GATEWAY || route.parse::<u64>() != Ok(state.route_id) {
                    return refused(404, "not a binding of this node");
                }
                if state.released {
                    return refused(409, "released");
                }
                if epoch_in_body != epoch {
                    return refused(409, "not the registered epoch");
                }
                if !state.candidates.is_empty() {
                    match TestAuthority::choose(&state) {
                        Some(transit) => state.transit = Some(transit),
                        None => return refused(409, "no transit node"),
                    }
                }
                state.generation += 1;
                TestAuthority::grant(&state)
            }
            ("POST", ["bindings", route, "grant"]) => {
                if node != GATEWAY || route.parse::<u64>() != Ok(state.route_id) {
                    return refused(404, "not a binding of this node");
                }
                let generation = body.get("generation").and_then(Value::as_u64);
                if state.released || !state.renewals || generation != Some(state.generation as u64) {
                    return refused(409, "not the current generation");
                }
                if epoch_in_body != epoch {
                    return refused(409, "not the registered epoch");
                }
                TestAuthority::grant(&state)
            }
            _ => refused(403, "not this node's call"),
        }
    }

    /// The transit node of the next generation, as the authority chooses it: among the
    /// candidates registered with a port, the lowest sum of the two ends' reported RTTs;
    /// without a measured one, the first registered.
    fn choose(state: &AuthorityState) -> Option<&'static str> {
        if state.forced.is_some() {
            return state.forced;
        }
        let address = |node: &str| state.nodes.iter().find(|(_, (other, _))| other == node).map(|(ip, _)| *ip);
        let reported = |end: &str, transit: &str| {
            let reports = state.reports.get(&address(end)?)?;
            reports.iter().find(|(peer, _)| peer == transit).map(|(_, rtt)| *rtt)
        };
        let public: Vec<&'static str> = (state.candidates.iter().copied())
            .filter(|transit| address(transit).is_some_and(|ip| state.ports.get(&ip).copied().flatten().is_some()))
            .collect();
        let measured = (public.iter().copied())
            .filter_map(|transit| Some((reported(GATEWAY, transit)? + reported(SIM, transit)?, transit)))
            .min();
        measured.map(|(_, transit)| transit).or_else(|| public.first().copied())
    }

    /// A grant of the current generation, signed as the authority does.
    fn grant(state: &AuthorityState) -> (u16, Value) {
        let (issued, mut not_after) = (unix_now(), unix_now() + state.lifetime);
        let (mut key, mut bank_wire) = (vector_key(b"A"), 501);
        match state.spoil {
            Spoil::Nothing => {}
            Spoil::OtherBankSlot => bank_wire = 502,
            Spoil::UnpublishedKey => key = vector_key(b"unpublished"),
            Spoil::Expired => not_after = issued - 1,
        }
        let mut grant = vec![1u8];
        grant.extend_from_slice(&Sha256::digest(key.verifying_key().to_bytes())[..8]);
        grant.extend_from_slice(&state.route_id.to_le_bytes());
        grant.extend_from_slice(&state.generation.to_le_bytes());
        grant.extend_from_slice(&issued.to_le_bytes());
        grant.extend_from_slice(&not_after.to_le_bytes());
        grant.push(1);
        let mut message = b"OpenGoIP Node Link grant 1\0".to_vec();
        message.extend_from_slice(&authority_descriptor(bank_wire, state.transit).encode());
        message.extend_from_slice(&grant);
        grant.extend_from_slice(&key.sign(&message).to_bytes());
        (
            200,
            json!({"route_id": state.route_id, "generation": state.generation, "issued_at": issued,
                     "not_after": not_after, "transit_node": state.transit, "grant": hex(&grant)}),
        )
    }

    fn calls(&self, peer: Ipv4Addr, path_end: &str) -> usize {
        let state = self.state.lock().unwrap();
        state.calls.iter().filter(|(ip, _, path)| *ip == peer && path.ends_with(path_end)).count()
    }
}

/// A gateway and a SIM site with an authority: no peer, binding or card leg in either file.
fn authority_sites(document: &Value, dir: &Path, base: u8, authority: SocketAddrV4) -> (String, String) {
    let common = |node: &str, address: &str| {
        format!(
            "node = {node}\nepoch_file = {}\ndevice_networks = 127.0.0.1\ndevice_host = {address}\n\
             transports = tcp_rc4:56300\ntunnel_address = {address}\nping_interval = 1\nredial = 0.2\n\
             authority = {authority}\nauthority_interval = 1\n",
            dir.join(format!("{node}.epoch")).display()
        )
    };
    let (gateway, sim) = (format!("127.6.{base}.1"), format!("127.6.{base}.2"));
    let gateway_config = format!("{}listen = 7400\n{}", common(GATEWAY, &gateway), endpoints(document, 2));
    let sim_config = format!("{}{}", common(SIM, &sim), endpoints(document, 1));
    (gateway_config, sim_config)
}

fn rc4_scenario() -> (Value, impl Fn(&str) -> Vec<u8>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let scenario = (document["scenarios"].as_array().unwrap().iter())
        .find(|scenario| scenario["name"] == "startup_select_get_response_tcp_rc4")
        .unwrap()
        .clone();
    let registration = move |name: &str| {
        let connection =
            (scenario["connections"].as_array().unwrap().iter()).find(|item| item["name"] == name).unwrap();
        unhex(&connection["chunks"][0][1])
    };
    (document, registration)
}

fn generations(agent: &Agent) -> Vec<u32> {
    (agent.lines_with("leg_opened").iter())
        .map(|line| line.split("generation=").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap())
        .collect()
}

#[test]
fn the_authority_assigns_every_generation_and_signs_the_grant() {
    let (document, registration) = rc4_scenario();
    let dir = directory("authority");
    let (gateway_ip, sim_ip) = (Ipv4Addr::new(127, 6, 240, 1), Ipv4Addr::new(127, 6, 240, 2));
    let authority = TestAuthority::start(
        SocketAddrV4::new(Ipv4Addr::new(127, 6, 240, 9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM)],
        42,
    );
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 240, authority.address);
    let sim = Agent::start(&dir, "sim", &sim_config);
    sim.wait_for("grant_keys", 5.0);
    // Before the gateway registered, the SIM site knows it with no listen port.
    sim.wait_for(&format!("peer_added peer={GATEWAY} address={gateway_ip} port=-"), 5.0);
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    for round in 1..=2usize {
        let gateway = Agent::start(&dir, "gateway", &gateway_config);
        gateway.wait_for("binding_added binding=binding-remote route=42", 5.0);
        // The peers come from the authority: the SIM site is NAT, the gateway public.
        gateway.wait_for(&format!("peer_added peer={SIM} address={sim_ip} port=-"), 5.0);
        sim.wait_for(&format!("peer_changed peer={GATEWAY} address={gateway_ip} port=7400"), 5.0);
        if round == 1 {
            // Without its line device the binding asks for no generation.
            gateway.wait_for("channel_up", 5.0);
            thread::sleep(Duration::from_millis(2500));
            assert_eq!(authority.calls(gateway_ip, "/open"), 0);
        }
        let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
        line.write_all(&registration("line")).unwrap();
        sim.wait_for_count("leg_opened", round, 10.0);
        // The authority's generation, not one derived from the epoch.
        assert_eq!(generations(&sim), (1..=round as u32).collect::<Vec<_>>());
        assert!(sim.lines_with("leg_opened")[round - 1].starts_with("leg_opened route=42 "));
        let (code, lines) = gateway.stop();
        assert_eq!(code, 0, "{lines:#?}");
        sim.wait_for_count("channel_down", round, 10.0);
        drop(line);
    }
    // Both nodes registered from their tunnel addresses, each gateway process once.
    assert_eq!(authority.calls(gateway_ip, "/register"), 2);
    assert_eq!(authority.calls(sim_ip, "/register"), 1);
    assert!(authority.calls(sim_ip, "/heartbeat") >= 1);
    assert_eq!(authority.calls(gateway_ip, "/open"), 2);
    assert_eq!(authority.calls(sim_ip, "/open"), 0);
    assert_eq!(authority.state.lock().unwrap().nodes[&gateway_ip].1, Some(2), "the second gateway epoch");

    // A bank slot that comes back gets a leg of the next generation in the same process.
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    gateway.wait_for("binding_added", 5.0);
    let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    sim.wait_for_count("leg_opened", 3, 10.0);
    drop(bank);
    sim.wait_for("session_closed", 10.0);
    gateway.wait_for("route_closed", 10.0);
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    sim.wait_for_count("leg_opened", 4, 15.0);
    assert_eq!(generations(&sim), vec![1, 2, 3, 4]);

    // Released at the authority: the gateway drops the binding and closes the live route,
    // and neither node keeps the other as a peer.
    authority.state.lock().unwrap().released = true;
    gateway.wait_for("binding_released binding=binding-remote route=42", 5.0);
    gateway.wait_for_count("route_closed", 2, 20.0);
    gateway.wait_for(&format!("peer_removed peer={SIM} address={sim_ip} port=-"), 5.0);
    sim.wait_for(&format!("peer_removed peer={GATEWAY} address={gateway_ip} port=7400"), 5.0);
    sim.wait_for_count("channel_down", 3, 10.0);
    gateway.wait_for("channel_down", 10.0);
    let downs = [gateway.lines_with("channel_down"), sim.lines_with("channel_down")].concat();
    assert!(downs.iter().any(|line| line.ends_with("reason=peer_removed")), "{downs:#?}");
    let opens = authority.calls(gateway_ip, "/open");
    thread::sleep(Duration::from_secs(3));
    assert_eq!(authority.calls(gateway_ip, "/open"), opens, "no OPEN after the release");
    // A new binding of the same line and bank slot: the SIM site freed the slot at the close.
    {
        let mut state = authority.state.lock().unwrap();
        (state.route_id, state.generation, state.released) = (44, 0, false);
    }
    gateway.wait_for("binding_added binding=binding-remote route=44", 5.0);
    sim.wait_for("leg_opened route=44 generation=1 ", 15.0);
    for agent in [gateway, sim] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
    drop((line, bank));
}

#[test]
fn a_card_leg_needs_a_grant_the_authority_signed_for_it() {
    let (document, registration) = rc4_scenario();
    let cases =
        [(Spoil::OtherBankSlot, "signature"), (Spoil::UnpublishedKey, "unknown_key"), (Spoil::Expired, "expired")];
    for (index, (spoil, reason)) in cases.into_iter().enumerate() {
        let base = 241 + index as u8;
        let dir = directory(&format!("authority_{reason}"));
        let (gateway_ip, sim_ip) = (Ipv4Addr::new(127, 6, base, 1), Ipv4Addr::new(127, 6, base, 2));
        let authority = TestAuthority::start(
            SocketAddrV4::new(Ipv4Addr::new(127, 6, base, 9), 7401),
            &[(gateway_ip, GATEWAY), (sim_ip, SIM)],
            42,
        );
        authority.state.lock().unwrap().spoil = spoil;
        let (gateway_config, sim_config) = authority_sites(&document, &dir, base, authority.address);
        let sim = Agent::start(&dir, "sim", &sim_config);
        sim.wait_for("grant_keys", 5.0);
        let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
        bank.write_all(&registration("bank")).unwrap();
        let gateway = Agent::start(&dir, "gateway", &gateway_config);
        gateway.wait_for("binding_added", 5.0);
        let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
        line.write_all(&registration("line")).unwrap();
        sim.wait_for("leg_refused route=42 generation=1 ", 10.0);
        assert!(
            sim.lines_with("leg_refused")[0].ends_with(&format!("reason={reason}")),
            "{:?}",
            sim.lines_with("leg_refused")
        );
        // The gateway keeps asking, each time for a new generation, and is refused each time.
        sim.wait_for("leg_refused route=42 generation=2 ", 10.0);
        assert!(sim.lines_with("leg_opened").is_empty());

        // Once the authority signs properly, the next OPEN brings the leg up.
        authority.state.lock().unwrap().spoil = Spoil::Nothing;
        sim.wait_for("leg_opened route=42 ", 20.0);
        for agent in [gateway, sim] {
            let (code, lines) = agent.stop();
            assert_eq!(code, 0, "{lines:#?}");
        }
        drop((line, bank));
    }
}

#[test]
fn a_sim_site_accepts_no_leg_before_it_has_the_keys() {
    let (document, registration) = rc4_scenario();
    let dir = directory("authority_keys");
    let (gateway_ip, sim_ip) = (Ipv4Addr::new(127, 6, 244, 1), Ipv4Addr::new(127, 6, 244, 2));
    let authority = TestAuthority::start(
        SocketAddrV4::new(Ipv4Addr::new(127, 6, 244, 9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM)],
        43,
    );
    authority.state.lock().unwrap().publish_keys = false;
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 244, authority.address);
    let sim = Agent::start(&dir, "sim", &sim_config);
    sim.wait_for("authority_registered", 5.0);
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    gateway.wait_for("binding_added", 5.0);
    let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    sim.wait_for("leg_refused route=43 generation=1 ", 10.0);
    assert!(sim.lines_with("leg_refused")[0].ends_with("reason=unknown_key"));
    authority.state.lock().unwrap().publish_keys = true;
    sim.wait_for("grant_keys", 5.0);
    sim.wait_for("leg_opened route=43 ", 20.0);
    // An authority that lost the node's registration refuses its heartbeat; the node registers again.
    authority.state.lock().unwrap().nodes.get_mut(&sim_ip).unwrap().1 = None;
    let deadline = Instant::now() + Duration::from_secs(10);
    while sim.lines_with("authority_registered").len() < 2 {
        assert!(Instant::now() < deadline, "no new registration after a refused heartbeat");
        thread::sleep(Duration::from_millis(50));
    }
    assert!(authority.state.lock().unwrap().nodes[&sim_ip].1.is_some());
    for agent in [gateway, sim] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
    drop((line, bank));
}

#[test]
fn a_live_leg_is_renewed_and_closes_when_its_grant_expires() {
    let (document, registration) = rc4_scenario();
    let dir = directory("authority_renewal");
    let (gateway_ip, sim_ip) = (Ipv4Addr::new(127, 6, 246, 1), Ipv4Addr::new(127, 6, 246, 2));
    let authority = TestAuthority::start(
        SocketAddrV4::new(Ipv4Addr::new(127, 6, 246, 9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM)],
        45,
    );
    // 14-second grants: a renewal after 7 seconds; a retry 5 seconds after a refusal would
    // still come before the renewed grant expires. All within the bank's 35-second idle limit.
    authority.state.lock().unwrap().lifetime = 14;
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 246, authority.address);
    let sim = Agent::start(&dir, "sim", &sim_config);
    sim.wait_for("grant_keys", 5.0);
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    gateway.wait_for("binding_added", 5.0);
    let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    let opened = sim.wait_for("leg_opened route=45 generation=1 ", 20.0);

    // Half of the lifetime later the gateway renews the grant, and the SIM site takes it.
    let renewed = gateway.wait_for("grant_renewal route=45 generation=1 ", 15.0);
    sim.wait_for("grant_renewed route=45 generation=1", 5.0);
    assert!(renewed - opened >= Duration::from_secs(6), "not before half of the lifetime");

    // The authority stops renewing: the grant runs out and the SIM site closes the leg.
    authority.state.lock().unwrap().renewals = false;
    gateway.wait_for("grant_renewal_refused route=45 generation=1 ", 15.0);
    let ended = sim.wait_for("leg_ended route=45 generation=1 reason=grant_expired", 20.0);
    assert!(ended - opened > Duration::from_secs(14), "the renewal kept the leg past the first grant");
    assert_eq!(gateway.lines_with("grant_renewal_refused").len(), 1, "a refused generation is not asked for again");
    gateway.wait_for("route_closed binding=binding-remote bank_lost=true", 5.0);
    // The binding is still the gateway's: it opens again with the next generation.
    sim.wait_for("leg_opened route=45 generation=2 ", 20.0);
    for agent in [gateway, sim] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
    drop((line, bank));
}

#[test]
fn a_silent_authority_does_not_hold_up_local_bindings() {
    let (document, registration) = rc4_scenario();
    let dir = directory("authority_silent");
    // An authority that accepts connections and never answers.
    let silent = TcpListener::bind("127.6.245.9:7401").unwrap();
    let held = Arc::new(Mutex::new(Vec::new()));
    let keep = Arc::clone(&held);
    thread::spawn(move || {
        for stream in silent.incoming().map_while(Result::ok) {
            keep.lock().unwrap().push(stream);
        }
    });
    let config = format!(
        "node = {GATEWAY}\nepoch_file = {}\ndevice_networks = 127.0.0.1\ndevice_host = 127.6.245.1\n\
         transports = tcp_rc4:56300\ntunnel_address = 127.6.245.1\nauthority = 127.6.245.9:7401\n{}{}\
         [binding]\nid = local\nline_wire = 401\nbank_wire = 501\nghsfvt_long = true\n",
        dir.join("epoch").display(),
        endpoints(&document, 2),
        endpoints(&document, 1),
    );
    let agent = Agent::start(&dir, "gateway", &config);
    let ready = agent.wait_for("ready", 5.0);
    let mut bank = TcpStream::connect("127.6.245.1:56300").unwrap();
    bank.write_all(&registration("bank")).unwrap();
    let mut line = TcpStream::connect("127.6.245.1:56300").unwrap();
    line.write_all(&registration("line")).unwrap();
    let opened = agent.wait_for("route_opened binding=local", 5.0);
    assert!(opened - ready < Duration::from_secs(3), "{:?}", opened - ready);
    // The authority call times out on its own thread.
    agent.wait_for("authority_failed error=unreachable", 10.0);
    assert!(!held.lock().unwrap().is_empty());
    let (code, lines) = agent.stop();
    assert_eq!(code, 0, "{lines:#?}");
    drop((line, bank));
}

#[test]
fn a_route_between_two_nat_sites_runs_through_the_transit_node() {
    let (document, registration) = rc4_scenario();
    let scenario = (document["scenarios"].as_array().unwrap().iter())
        .find(|scenario| scenario["name"] == "startup_select_get_response_tcp_rc4")
        .unwrap()
        .clone();
    let dir = directory("authority_transit");
    let (gateway_ip, sim_ip, transit_ip) =
        (Ipv4Addr::new(127, 6, 247, 1), Ipv4Addr::new(127, 6, 247, 2), Ipv4Addr::new(127, 6, 247, 3));
    let authority = TestAuthority::start(
        SocketAddrV4::new(Ipv4Addr::new(127, 6, 247, 9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM), (transit_ip, TRANSIT)],
        47,
    );
    {
        let mut state = authority.state.lock().unwrap();
        (state.transit, state.candidates) = (Some(TRANSIT), vec![TRANSIT]);
    }
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 247, authority.address);
    // Both sites are NAT; only the transit node listens, and it has no devices.
    let gateway_config = gateway_config.replace("listen = 7400\n", "");
    let transit_config = format!(
        "node = {TRANSIT}\nepoch_file = {}\ndevice_networks = 127.0.0.1\ndevice_host = {transit_ip}\n\
         transports = tcp_rc4:56300\ntunnel_address = {transit_ip}\nping_interval = 1\nredial = 0.2\n\
         authority = {}\nauthority_interval = 1\nlisten = 7400\n",
        dir.join(format!("{TRANSIT}.epoch")).display(),
        authority.address,
    );
    let transit = Agent::start(&dir, "transit", &transit_config);
    transit.wait_for("authority_registered", 5.0);
    let sim = Agent::start(&dir, "sim", &sim_config);
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    // Each site has the transit node as its one peer; the transit node has both sites.
    gateway.wait_for(&format!("peer_added peer={TRANSIT} address={transit_ip} port=7400"), 5.0);
    sim.wait_for(&format!("peer_added peer={TRANSIT} address={transit_ip} port=7400"), 5.0);
    transit.wait_for(&format!("peer_added peer={GATEWAY} address={gateway_ip} port=-"), 5.0);
    transit.wait_for(&format!("peer_added peer={SIM} address={sim_ip} port=-"), 5.0);
    transit.wait_for_count("channel_up", 2, 10.0);
    for agent in [&gateway, &sim] {
        assert!(
            agent.lines_with("peer_added").iter().all(|line| line.contains(TRANSIT)),
            "{:#?}",
            agent.lines_with("peer_added")
        );
    }

    // A whole card exchange crosses the transit node byte for byte.
    let differences = play(&scenario, &gateway_ip.to_string(), &sim_ip.to_string(), &sim);
    assert!(differences.is_empty(), "{differences:#?}");
    transit.wait_for("transit_opened route=47 generation=1", 5.0);
    assert_eq!(authority.calls(gateway_ip, "/open"), 1);

    // New devices open the next generation through it. Then the SIM site goes away: the
    // transit node closes the route at the gateway, whose channel to it stays up.
    let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    sim.wait_for_count("leg_opened", 2, 15.0);
    assert_eq!(generations(&sim), vec![1, 2]);
    let (code, lines) = sim.stop();
    assert_eq!(code, 0, "{lines:#?}");
    transit.wait_for("transit_closed route=47 generation=2 reason=channel_lost", 10.0);
    gateway.wait_for("route_closed binding=binding-remote bank_lost=true", 10.0);
    assert!(gateway.lines_with("channel_down").is_empty(), "{:#?}", gateway.lines_with("channel_down"));
    // Meanwhile the gateway's OPENs find no channel onward and are refused at the transit node.
    transit.wait_for("transit_refused route=47 ", 15.0);
    assert!(transit.lines_with("transit_refused")[0].ends_with("reason=unreachable"));
    drop(bank);

    // The SIM site comes back with a new epoch, and its bank slot gets the next leg.
    let sim = Agent::start(&dir, "sim", &sim_config);
    sim.wait_for("ready", 5.0);
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    sim.wait_for("leg_opened route=47 ", 30.0);
    let third = generations(&sim)[0];
    assert!(third > 2, "{third}");
    transit.wait_for(&format!("transit_opened route=47 generation={third}"), 5.0);

    // The gateway site goes away: the SIM site hears it from the transit node and keeps
    // its bank slot connected, free for the next OPEN.
    let (code, lines) = gateway.stop();
    assert_eq!(code, 0, "{lines:#?}");
    transit.wait_for(&format!("transit_closed route=47 generation={third} reason=channel_lost"), 10.0);
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    gateway.wait_for("ready", 5.0);
    let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    sim.wait_for_count("leg_opened route=47 ", 2, 20.0);
    assert!(generations(&sim)[1] > third);
    assert!(sim.lines_with("session_closed").is_empty(), "{:#?}", sim.lines.lock().unwrap());
    assert!(sim.lines_with("channel_down").is_empty(), "the SIM site never had a channel to the gateway site");
    for agent in [gateway, sim, transit] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
    drop((line, bank));
}

const NEAR: &str = "44444444-4444-4444-4444-444444444444";
const OUTSIDER: &str = "55555555-5555-5555-5555-555555555555";

/// A public transit node with an authority and no devices of its own.
fn transit_config(node: &str, address: Ipv4Addr, dir: &Path, authority: SocketAddrV4) -> String {
    format!(
        "node = {node}\nepoch_file = {}\ndevice_networks = 127.0.0.1\ndevice_host = {address}\n\
         transports = tcp_rc4:56300\ntunnel_address = {address}\nping_interval = 1\nredial = 0.2\n\
         authority = {authority}\nauthority_interval = 1\nlisten = 7400\n",
        dir.join(format!("{node}.epoch")).display(),
    )
}

#[test]
fn the_authority_chooses_the_transit_node_by_the_reported_channel_rtts() {
    let (document, registration) = rc4_scenario();
    let dir = directory("authority_transit_choice");
    let ip = |last| Ipv4Addr::new(127, 6, 238, last);
    let (gateway_ip, sim_ip, far_ip, near_ip) = (ip(1), ip(2), ip(3), ip(4));
    let authority = TestAuthority::start(
        SocketAddrV4::new(ip(9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM), (far_ip, TRANSIT), (near_ip, NEAR)],
        46,
    );
    // Both sites reach the first candidate through a proxy that holds bytes 40 ms each way.
    let proxy = DelayProxy::start(SocketAddrV4::new(far_ip, 7500), SocketAddrV4::new(far_ip, 7400));
    proxy.set(40);
    {
        let mut state = authority.state.lock().unwrap();
        (state.transit, state.candidates) = (Some(TRANSIT), vec![TRANSIT, NEAR]);
        state.port_override.insert(far_ip, 7500);
        // Slower than the far candidate's channels, faster than the near one's.
        state.rtt_limit = Some(50);
    }
    let far = Agent::start(&dir, "far", &transit_config(TRANSIT, far_ip, &dir, authority.address));
    let near = Agent::start(&dir, "near", &transit_config(NEAR, near_ip, &dir, authority.address));
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 238, authority.address);
    let gateway_config = gateway_config.replace("listen = 7400\n", "");
    let sim = Agent::start(&dir, "sim", &sim_config);
    let gateway = Agent::start(&dir, "gateway", &gateway_config);

    // Each site holds a channel to both candidates, and each candidate to both sites.
    for agent in [&gateway, &sim] {
        agent.wait_for(&format!("peer_added peer={TRANSIT} address={far_ip} port=7500"), 5.0);
        agent.wait_for(&format!("peer_added peer={NEAR} address={near_ip} port=7400"), 5.0);
        agent.wait_for_count("channel_up", 2, 10.0);
    }
    for transit in [&far, &near] {
        transit.wait_for_count("channel_up", 2, 10.0);
    }

    // The heartbeats report the last PING round trip of each channel, in microseconds.
    let deadline = Instant::now() + Duration::from_secs(15);
    let (far_rtt, near_rtt) = loop {
        let state = authority.state.lock().unwrap();
        let rtt = |end: Ipv4Addr, transit: &str| {
            let reports = state.reports.get(&end)?;
            reports.iter().find(|(peer, _)| peer == transit).map(|(_, rtt)| *rtt)
        };
        let found = [gateway_ip, sim_ip].map(|end| (rtt(end, TRANSIT), rtt(end, NEAR)));
        if let [(Some(far_gateway), Some(near_gateway)), (Some(far_sim), Some(near_sim))] = found {
            break (far_gateway.min(far_sim), near_gateway.max(near_sim));
        }
        drop(state);
        assert!(Instant::now() < deadline, "no channel report from both sites");
        thread::sleep(Duration::from_millis(100));
    };
    assert!(far_rtt >= 80_000, "{far_rtt} us through the proxy");
    assert!(near_rtt < 40_000, "{near_rtt} us on loopback");

    // The authority names the near candidate, and the route runs through it although the
    // binding lists it second. The far candidate's channel alone is slower than the
    // binding's limit, which does not refuse the OPEN while the near one is faster.
    let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    sim.wait_for("leg_opened route=46 generation=1 ", 15.0);
    gateway.wait_for(&format!("route_opened binding=binding-remote route=46 generation=1 transit={NEAR}"), 5.0);
    near.wait_for("transit_opened route=46 generation=1", 5.0);
    assert!(far.lines_with("transit_opened").is_empty());
    assert!(gateway.lines_with("route_refused").is_empty(), "{:#?}", gateway.lines_with("route_refused"));

    // The far candidate's path speeds up, and the near one goes away; the route ends. An
    // OPEN reply that names a node outside the candidates is refused, and one that names a
    // candidate without a channel goes unsent. Either way the gateway backs off before it
    // asks again, since the generation is used up.
    proxy.set(0);
    thread::sleep(Duration::from_secs(3));
    authority.state.lock().unwrap().forced = Some(OUTSIDER);
    let (code, lines) = near.stop();
    assert_eq!(code, 0, "{lines:#?}");
    let refused = "route_open_refused binding=binding-remote route=46 error=invalid reply: transit_node";
    gateway.wait_for(refused, 15.0);
    let opens = authority.calls(gateway_ip, "/open");
    thread::sleep(Duration::from_millis(3500));
    assert!(authority.calls(gateway_ip, "/open") <= opens + 1, "no backoff after a refused reply");
    authority.state.lock().unwrap().forced = Some(NEAR);
    gateway.wait_for("route_open_unsent binding=binding-remote route=46 generation=", 20.0);
    assert!(gateway.lines_with("route_open_unsent")[0].ends_with(&format!(" transit={NEAR}")));
    let opens = authority.calls(gateway_ip, "/open");
    thread::sleep(Duration::from_millis(3500));
    assert!(authority.calls(gateway_ip, "/open") <= opens + 1, "no backoff after an unsent OPEN");

    // Chosen again by the reports, the route's next generation runs through the far
    // candidate: the binding's transit node changes without a release.
    authority.state.lock().unwrap().forced = None;
    sim.wait_for_count("leg_opened route=46 ", 2, 40.0);
    let next = generations(&sim)[1];
    far.wait_for(&format!("transit_opened route=46 generation={next}"), 5.0);
    gateway.wait_for(&format!("route_opened binding=binding-remote route=46 generation={next} transit={TRANSIT}"), 5.0);
    assert!(gateway.lines_with("binding_released").is_empty(), "{:#?}", gateway.lines_with("binding_released"));
    assert_eq!(authority.state.lock().unwrap().transit, Some(TRANSIT));

    // Other candidates make another binding: the gateway releases the route's attempt.
    authority.state.lock().unwrap().candidates = vec![TRANSIT];
    gateway.wait_for("binding_released binding=binding-remote route=46", 5.0);
    for agent in [gateway, sim, far] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
    drop((line, bank));
}

/// A TCP proxy that holds every byte for an adjustable delay in each direction. It dials
/// its target from the client's own address, so that the target still sees the client's
/// tunnel address, as a slow network path between two nodes would.
struct DelayProxy {
    delay_ms: Arc<AtomicU64>,
}

impl DelayProxy {
    fn start(listen: SocketAddrV4, target: SocketAddrV4) -> DelayProxy {
        let listener = TcpListener::bind(listen).unwrap();
        let delay_ms = Arc::new(AtomicU64::new(0));
        let shared = Arc::clone(&delay_ms);
        thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                let SocketAddr::V4(peer) = client.peer_addr().unwrap() else { continue };
                let source = SocketAddrV4::new(*peer.ip(), 0);
                let Ok(upstream) = sockets::connect_from(source, target, Duration::from_secs(5)) else { continue };
                for (from, to) in [(client.try_clone().unwrap(), upstream.try_clone().unwrap()), (upstream, client)] {
                    DelayProxy::pump(from, to, Arc::clone(&shared));
                }
            }
        });
        DelayProxy { delay_ms }
    }

    /// Bytes read from `from` reach `to` the delay after they were read, in order.
    fn pump(mut from: TcpStream, mut to: TcpStream, delay_ms: Arc<AtomicU64>) {
        let (queue, held) = mpsc::channel::<(Instant, Vec<u8>)>();
        thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                let count = from.read(&mut chunk).unwrap_or(0);
                let due = Instant::now() + Duration::from_millis(delay_ms.load(Ordering::SeqCst));
                if queue.send((due, chunk[..count].to_vec())).is_err() || count == 0 {
                    return;
                }
            }
        });
        thread::spawn(move || {
            for (due, bytes) in held {
                thread::sleep(due.saturating_duration_since(Instant::now()));
                if bytes.is_empty() || to.write_all(&bytes).is_err() {
                    let _ = to.shutdown(Shutdown::Write);
                    return;
                }
            }
        });
    }

    fn set(&self, delay_ms: u64) {
        self.delay_ms.store(delay_ms, Ordering::SeqCst);
    }
}

#[test]
fn a_route_whose_path_slows_down_is_degraded_and_admitted_again() {
    let (document, registration) = rc4_scenario();
    let dir = directory("authority_path");
    let (gateway_ip, sim_ip) = (Ipv4Addr::new(127, 6, 248, 1), Ipv4Addr::new(127, 6, 248, 2));
    let authority = TestAuthority::start(
        SocketAddrV4::new(Ipv4Addr::new(127, 6, 248, 9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM)],
        48,
    );
    // The SIM site reaches the gateway's channel port through the proxy only.
    let proxy = DelayProxy::start(SocketAddrV4::new(gateway_ip, 7500), SocketAddrV4::new(gateway_ip, 7400));
    {
        let mut state = authority.state.lock().unwrap();
        state.rtt_limit = Some(100);
        state.port_override.insert(gateway_ip, 7500);
    }
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 248, authority.address);
    let sim = Agent::start(&dir, "sim", &sim_config);
    sim.wait_for("grant_keys", 5.0);
    let mut bank = TcpStream::connect(format!("{sim_ip}:56300")).unwrap();
    bank.write_all(&registration("bank")).unwrap();
    let gateway = Agent::start(&dir, "gateway", &gateway_config);
    gateway.wait_for("ready", 5.0);
    let mut line = TcpStream::connect(format!("{gateway_ip}:56300")).unwrap();
    line.write_all(&registration("line")).unwrap();
    sim.wait_for("leg_opened route=48 generation=1 ", 15.0);

    // The gateway measures the route with its own PINGs, under the binding's 100 ms.
    gateway.wait_for("route_path route=48 generation=1 ", 10.0);
    let measured = gateway.lines_with("route_path")[0].clone();
    assert!(measured.contains(" samples=3 lost=0 limit_ms=100.0"), "{measured}");

    // 80 ms each way: no PONG comes back within 100 ms. The gateway closes the leg with
    // CLOSE(path_degraded), and the SIM site lets its bank slot go free.
    proxy.set(80);
    gateway.wait_for("route_degraded route=48 generation=1 cause=unanswered ", 10.0);
    gateway.wait_for("route_closed binding=binding-remote bank_lost=true", 5.0);
    gateway.wait_for("route_refused binding=binding-remote route=48 reason=degraded", 5.0);
    // After the hold the channel's own RTT to the SIM site still refuses the OPEN.
    gateway.wait_for("route_refused binding=binding-remote route=48 reason=channel_rtt", 20.0);
    assert_eq!(authority.calls(gateway_ip, "/open"), 1, "no generation is used up");
    assert_eq!(generations(&sim), vec![1]);

    // The path recovers: the next channel PING admits the route, and it opens again.
    proxy.set(0);
    gateway.wait_for("route_admitted binding=binding-remote route=48", 10.0);
    sim.wait_for("leg_opened route=48 generation=2 ", 10.0);
    assert!(sim.lines_with("session_closed").is_empty(), "the bank slot stayed connected");
    assert!(gateway.lines_with("channel_down").is_empty(), "{:#?}", gateway.lines_with("channel_down"));
    for agent in [gateway, sim] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
    drop((line, bank));
}

#[test]
fn each_site_writes_the_wireguard_peers_the_authority_lists_and_root_applies_them() {
    use opengoip_wg::{apply::public_key, base64_encode};
    use std::os::unix::fs::PermissionsExt;

    let (document, _) = rc4_scenario();
    let dir = directory("authority_wireguard");
    let (gateway_ip, sim_ip) = (Ipv4Addr::new(127, 6, 249, 1), Ipv4Addr::new(127, 6, 249, 2));
    let authority = TestAuthority::start(
        SocketAddrV4::new(Ipv4Addr::new(127, 6, 249, 9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM)],
        49,
    );
    // The SIM site's key is that of the private key in its base configuration below.
    let (gateway_key, sim_key) = (base64_encode(&[0x61; 32]), base64_encode(&public_key(&[0x63; 32])));
    // The gateway is enrolled with a key and the endpoint others dial; the SIM site not yet.
    let endpoint = "198.51.100.1:51820".to_string();
    authority.state.lock().unwrap().wireguard.insert(gateway_ip, (gateway_key.clone(), Some(endpoint.clone())));
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 249, authority.address);
    let with_file = |config: String, name: &str| {
        let line = format!("authority_interval = 1\nwireguard_peers = {}\n", dir.join(name).display());
        config.replacen("authority_interval = 1\n", &line, 1)
    };
    let gateway = Agent::start(&dir, "gateway", &with_file(gateway_config, "gateway-wg.conf"));
    let sim = Agent::start(&dir, "sim", &with_file(sim_config, "sim-wg.conf"));
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();

    // The SIM site has no key yet: the gateway leaves it out and writes no peer.
    gateway.wait_for("wireguard_peers path=", 5.0);
    gateway.wait_for(&format!("wireguard_peer_left_out peer={SIM} reason=no_key"), 5.0);
    assert!(!read("gateway-wg.conf").contains("[Peer]"));
    // The SIM site is NAT: it keeps the gateway's endpoint alive.
    sim.wait_for("wireguard_peers path=", 5.0);
    sim.wait_for_count("wireguard_peers", 1, 5.0);
    let sim_file = read("sim-wg.conf");
    assert!(
        sim_file.contains(&format!(
            "[Peer]\n# node {GATEWAY}\nPublicKey = {gateway_key}\nAllowedIPs = {gateway_ip}/32\n\
             Endpoint = {endpoint}\nPersistentKeepalive = 25\n"
        )),
        "{sim_file}"
    );

    assert!(!sim_file.contains("[Interface]"), "no key of its own yet");
    assert!(sim.lines_with("wireguard_interface_key").is_empty());

    // Enrolled with a key: the gateway adds the SIM site, without an endpoint to dial, and
    // the SIM site's file names the key its interface holds.
    authority.state.lock().unwrap().wireguard.insert(sim_ip, (sim_key.clone(), None));
    gateway.wait_for_count("wireguard_peers path=", 2, 5.0);
    assert!(gateway.lines_with("wireguard_peers").last().unwrap().ends_with("peers=1"));
    let gateway_file = read("gateway-wg.conf");
    assert!(gateway_file.ends_with(&format!("[Peer]\n# node {SIM}\nPublicKey = {sim_key}\nAllowedIPs = {sim_ip}/32\n")));
    sim.wait_for(&format!("wireguard_interface_key key={sim_key}"), 5.0);
    assert!(read("sim-wg.conf")
        .contains(&format!("[Interface]\n# the public key this node's interface holds now\nPublicKey = {sim_key}\n")));
    // The same list again and again: the file is written once per change.
    thread::sleep(Duration::from_millis(2500));
    assert_eq!(gateway.lines_with("wireguard_peers path=").len(), 2);
    assert_eq!(sim.lines_with("wireguard_peers path=").len(), 2);
    // A listed peer at the authority's own tunnel address never reaches the file: the base
    // configuration owns that address. The files do not change.
    let impostor = json!({"node": "77777777-7777-7777-7777-777777777777", "address": "127.6.249.9", "port": null,
                          "wg_public_key": base64_encode(&[0x77; 32]), "wg_endpoint": "203.0.113.77:51820",
                          "wg_next_key": null, "wg_switch_at": null});
    authority.state.lock().unwrap().listed_extra.push(impostor);
    let calls = authority.state.lock().unwrap().calls.len();
    while authority.state.lock().unwrap().calls[calls..].iter().filter(|(_, _, path)| path.ends_with("/peers")).count()
        < 4
    {
        thread::sleep(Duration::from_millis(100));
    }
    thread::sleep(Duration::from_millis(300));
    assert_eq!(gateway.lines_with("wireguard_peers path=").len(), 2);
    assert_eq!(sim.lines_with("wireguard_peers path=").len(), 2);
    assert!(!read("gateway-wg.conf").contains("127.6.249.9") && !read("sim-wg.conf").contains("127.6.249.9"));
    authority.state.lock().unwrap().listed_extra.clear();

    // Root applies the SIM site's file to an interface whose base has the authority's peer.
    let base = format!(
        "[Interface]\nAddress = {sim_ip}/32\nPrivateKey = {}\nTable = off\n\n\
         [Peer]\nPublicKey = {}\nAllowedIPs = 127.6.249.9/32\nEndpoint = 192.0.2.9:51820\n",
        base64_encode(&[0x63; 32]),
        base64_encode(&[0x64; 32])
    );
    std::fs::write(dir.join("base.conf"), base).unwrap();
    let wg = dir.join("wg");
    let script = format!("#!/bin/sh\necho \"$@\" > {0}/wg-args\ncp \"$3\" {0}/wg-seen\n", dir.display());
    std::fs::write(&wg, script).unwrap();
    std::fs::set_permissions(&wg, std::fs::Permissions::from_mode(0o755)).unwrap();
    let apply = |peers: &str| {
        let output = Command::new(wg_helper())
            .args(["apply", "--interface", "wg-ogip", "--network", "127.6.0.0/16"])
            .arg("--base")
            .arg(dir.join("base.conf"))
            .arg("--peers")
            .arg(dir.join(peers))
            .arg("--merged")
            .arg(dir.join("merged.conf"))
            .arg("--wg")
            .arg(&wg)
            .output()
            .unwrap();
        (output.status.code().unwrap(), String::from_utf8(output.stderr).unwrap())
    };
    let (code, log) = apply("sim-wg.conf");
    assert_eq!((code, log.trim_end()), (0, "wireguard_applied interface=wg-ogip peers=1 key=base"), "{log}");
    assert_eq!(read("wg-args").trim(), format!("syncconf wg-ogip {}", dir.join("merged.conf").display()));
    let merged = read("wg-seen");
    assert!(merged.contains("AllowedIPs = 127.6.249.9/32") && !merged.contains("Address"), "{merged}");
    assert!(merged.contains(&format!("PublicKey = {gateway_key}\nAllowedIPs = {gateway_ip}/32\n")), "{merged}");
    // A file that names the authority's address is refused, and wg is not run.
    std::fs::remove_file(dir.join("wg-args")).unwrap();
    std::fs::write(dir.join("forged.conf"), sim_file.replace(&format!("{gateway_ip}/32"), "127.6.249.9/32")).unwrap();
    let (code, log) = apply("forged.conf");
    assert_eq!((code, log.starts_with("wireguard_refused interface=wg-ogip")), (1, true), "{log}");
    assert!(!dir.join("wg-args").exists());
    let (code, log) = apply("absent.conf");
    assert_eq!(
        (code, log.starts_with("wireguard_unchanged interface=wg-ogip reason=no_peers_file")),
        (0, true),
        "{log}"
    );
    let usage = Command::new(wg_helper()).args(["apply", "--interface", "wg0"]).output().unwrap();
    assert_eq!(usage.status.code(), Some(2));
    // The agent itself holds no root side and says where it went.
    let moved = Command::new(AGENT).args(["--wireguard-apply", "--interface", "wg0"]).output().unwrap();
    assert_eq!(moved.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&moved.stderr).contains("opengoip-wg apply"));

    // Released: no peer is listed, and both files lose their peers.
    authority.state.lock().unwrap().released = true;
    gateway.wait_for_count("wireguard_peers path=", 3, 5.0);
    sim.wait_for_count("wireguard_peers path=", 3, 5.0);
    assert!(!read("gateway-wg.conf").contains("[Peer]") && !read("sim-wg.conf").contains("[Peer]"));
    for agent in [gateway, sim] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
}

#[test]
fn every_holder_of_a_key_switches_to_the_next_key_at_its_time_by_its_own_clock() {
    use opengoip_wg::{apply::public_key, base64_encode};
    use std::os::unix::fs::PermissionsExt;

    let (document, _) = rc4_scenario();
    let dir = directory("authority_key_switch");
    let (gateway_ip, sim_ip) = (Ipv4Addr::new(127, 6, 237, 1), Ipv4Addr::new(127, 6, 237, 2));
    let authority = TestAuthority::start(
        SocketAddrV4::new(Ipv4Addr::new(127, 6, 237, 9), 7401),
        &[(gateway_ip, GATEWAY), (sim_ip, SIM)],
        50,
    );
    let (base_private, next_private) = ([0x71; 32], [0x72; 32]);
    let (gateway_key, sim_key, sim_next) = (
        base64_encode(&[0x61; 32]),
        base64_encode(&public_key(&base_private)),
        base64_encode(&public_key(&next_private)),
    );
    let switch_at = unix_now() + 6;
    {
        let mut state = authority.state.lock().unwrap();
        state.wireguard.insert(gateway_ip, (gateway_key.clone(), Some("198.51.100.1:51820".into())));
        state.wireguard.insert(sim_ip, (sim_key.clone(), None));
        state.switches.insert(sim_ip, (sim_next.clone(), switch_at));
    }
    let (gateway_config, sim_config) = authority_sites(&document, &dir, 237, authority.address);
    // One refresh at the start and the next after 60 s: the switch comes from each agent's
    // clock, not from a new list.
    let with_file = |config: String, name: &str| {
        let line = format!("authority_interval = 60\nwireguard_peers = {}\n", dir.join(name).display());
        config.replacen("authority_interval = 1\n", &line, 1)
    };
    let gateway = Agent::start(&dir, "gateway", &with_file(gateway_config, "gateway-wg.conf"));
    let sim = Agent::start(&dir, "sim", &with_file(sim_config, "sim-wg.conf"));
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
    let peer_key = |key: &str| format!("[Peer]\n# node {SIM}\nPublicKey = {key}\nAllowedIPs = {sim_ip}/32\n");
    let interface_key =
        |key: &str| format!("[Interface]\n# the public key this node's interface holds now\nPublicKey = {key}\n");

    // Before the switch the gateway holds the SIM site's current key and the SIM site's
    // interface its base key.
    gateway.wait_for("wireguard_peers path=", 5.0);
    sim.wait_for(&format!("wireguard_interface_key key={sim_key}"), 5.0);
    assert!(unix_now() < switch_at - 1, "the test machine is too slow for this test");
    assert!(read("gateway-wg.conf").contains(&peer_key(&sim_key)));
    assert!(read("sim-wg.conf").contains(&interface_key(&sim_key)));
    let base = format!(
        "[Interface]\nAddress = {sim_ip}/32\nPrivateKey = {}\nTable = off\n\n\
         [Peer]\nPublicKey = {}\nAllowedIPs = 127.6.237.9/32\n",
        base64_encode(&base_private),
        base64_encode(&[0x64; 32])
    );
    std::fs::write(dir.join("base.conf"), base).unwrap();
    std::fs::write(dir.join("wg0.next.key"), base64_encode(&next_private) + "\n").unwrap();
    std::fs::set_permissions(dir.join("wg0.next.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let wg = dir.join("wg");
    std::fs::write(&wg, format!("#!/bin/sh\ncp \"$3\" {0}/wg-seen\n", dir.display())).unwrap();
    std::fs::set_permissions(&wg, std::fs::Permissions::from_mode(0o755)).unwrap();
    let apply = || {
        let output = Command::new(wg_helper())
            .args(["apply", "--interface", "wg-ogip", "--network", "127.6.0.0/16"])
            .args([OsStr::new("--base"), dir.join("base.conf").as_os_str()])
            .args([OsStr::new("--peers"), dir.join("sim-wg.conf").as_os_str()])
            .args([OsStr::new("--merged"), dir.join("merged.conf").as_os_str()])
            .args([OsStr::new("--wg"), wg.as_os_str()])
            .args([OsStr::new("--next-key"), dir.join("wg0.next.key").as_os_str()])
            .output()
            .unwrap();
        (output.status.code().unwrap(), String::from_utf8(output.stderr).unwrap())
    };
    let (code, log) = apply();
    assert_eq!((code, log.trim_end()), (0, "wireguard_applied interface=wg-ogip peers=1 key=base"), "{log}");
    assert!(read("wg-seen").contains(&format!("PrivateKey = {}\n", base64_encode(&base_private))));

    // At the switch time both write the next key without asking the authority again.
    let calls = authority.state.lock().unwrap().calls.len();
    gateway.wait_for_count("wireguard_peers path=", 2, 10.0);
    sim.wait_for(&format!("wireguard_interface_key key={sim_next}"), 10.0);
    assert!(unix_now() >= switch_at);
    assert!(read("gateway-wg.conf").contains(&peer_key(&sim_next)));
    assert!(read("sim-wg.conf").contains(&interface_key(&sim_next)));
    let refreshed = authority.state.lock().unwrap().calls[calls..].iter().any(|(_, _, path)| path.ends_with("/peers"));
    assert!(!refreshed, "no new peer list");
    // The SIM site's own peers are unchanged: only the interface key line moved.
    assert_eq!(sim.lines_with("wireguard_peers path=").len(), 2);
    // Root gives the interface the next private key; the tunnel address stays.
    let (code, log) = apply();
    assert_eq!((code, log.trim_end()), (0, "wireguard_applied interface=wg-ogip peers=1 key=next"), "{log}");
    let merged = read("wg-seen");
    assert!(merged.contains(&format!("PrivateKey = {}\n", base64_encode(&next_private))), "{merged}");
    assert!(!merged.contains(&base64_encode(&base_private)), "{merged}");
    // A next key file that others may read is refused.
    std::fs::set_permissions(dir.join("wg0.next.key"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let (code, log) = apply();
    assert_eq!(code, 1, "{log}");
    assert!(log.starts_with("wireguard_refused interface=wg-ogip") && log.contains("readable by others"), "{log}");
    for agent in [gateway, sim] {
        let (code, lines) = agent.stop();
        assert_eq!(code, 0, "{lines:#?}");
    }
}
