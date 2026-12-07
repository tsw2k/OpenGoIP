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

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

const AGENT: &str = env!("CARGO_BIN_EXE_opengoip-agent");
const GATEWAY: &str = "11111111-1111-1111-1111-111111111111";
const SIM: &str = "22222222-2222-2222-2222-222222222222";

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
    let (open_at, flags) = (timer[0].as_f64().unwrap(), &timer[2]);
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
    let attached: Arc<Mutex<Option<Instant>>> = Arc::default();
    let devices: Vec<_> = (scenario["connections"].as_array().unwrap().iter().cloned())
        .map(|connection| {
            let host =
                if connection["name"].as_str().unwrap().starts_with("line") { &gateway_address } else { &sim_address };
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
