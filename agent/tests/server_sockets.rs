//! Device sockets and the accept loop on Linux, over loopback TCP.
//!
//! The socket tests check read deadlines, the end of the stream and a peer reset, the
//! user-space write buffer and the kernel's acknowledgement, a close from another thread
//! and the reset of an abort. The listener tests check the device networks and the
//! connection limit. Last, full-stack scenarios of `vectors/stack.json` run in real time
//! through `server::Listener`: each device is a TCP client that sends its chunks at their
//! times, the authority opens the route at its timer, and every device must receive the
//! bytes the Python reference wrote to it, with the same store and relay records.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use opengoip_agent::admission::{Endpoint, Registry, Store};
use opengoip_agent::listener::{Sink, StartupIdentities};
use opengoip_agent::owner::Check;
use opengoip_agent::plain_tcp::{Input, Source};
use opengoip_agent::relay::{Binding, Control, Port, Record, Routes};
use opengoip_agent::server::{Authority, DeviceNetworks, Listener, Settings, Shared};
use opengoip_agent::sockets::{self, Socket};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::SignedFrame;
use serde_json::{json, Value};

fn pair() -> (Socket, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    (Socket::new(accepted).unwrap(), peer)
}

fn eventually(what: &str, condition: impl FnMut() -> bool) {
    within(5.0, what, condition);
}

fn within(seconds: f64, what: &str, mut condition: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs_f64(seconds);
    while !condition() {
        assert!(Instant::now() < until, "{what}");
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn reads_wait_for_data_until_the_deadline_and_see_the_end_of_the_stream() {
    let (mut socket, mut peer) = pair();
    let start = sockets::now();
    assert_eq!(socket.read(16, Some(start + 0.05)), Input::Timeout);
    assert!(sockets::now() >= start + 0.05);
    peer.write_all(b"abc").unwrap();
    assert_eq!(socket.read(2, Some(sockets::now() + 1.0)), Input::Data(b"ab".to_vec()));
    assert_eq!(socket.read(16, None), Input::Data(b"c".to_vec()));
    peer.shutdown(Shutdown::Write).unwrap();
    assert_eq!(socket.read(16, None), Input::Eof);
    assert_eq!(socket.failure(), None);
}

#[test]
fn a_peer_reset_is_a_transport_failure() {
    let (mut socket, peer) = pair();
    sockets::reset_on_close(&peer).unwrap();
    drop(peer);
    assert_eq!(socket.read(16, Some(sockets::now() + 2.0)), Input::Eof);
    assert_eq!(socket.failure(), Some("tcp_peer_reset"));
    assert!(socket.is_closing());
    assert_eq!(socket.acknowledged(0), None, "a connection that is not established cannot tell");
}

extern "C" {
    fn getsockopt(fd: i32, level: i32, name: i32, value: *mut i32, size: *mut u32) -> i32;
}

fn option(socket: &Socket, level: i32, name: i32) -> i32 {
    let (mut value, mut size) = (0i32, 4u32);
    // SAFETY: the option is one `int`, written through valid pointers.
    assert_eq!(unsafe { getsockopt(socket.raw_fd(), level, name, &mut value, &mut size) }, 0);
    value
}

#[test]
fn a_device_socket_has_keepalive_and_no_delay() {
    let (socket, _peer) = pair();
    let (sol_socket, so_keepalive, ipproto_tcp, tcp_nodelay) = (1, 9, 6, 1);
    assert_eq!(option(&socket, sol_socket, so_keepalive), 1);
    assert_eq!(option(&socket, ipproto_tcp, tcp_nodelay), 1);
    for (name, value) in sockets::KEEPALIVE {
        assert_eq!(option(&socket, ipproto_tcp, name), value);
    }
}

#[test]
fn writes_wait_in_the_buffer_and_acknowledgement_follows_the_peer() {
    let (socket, mut peer) = pair();
    let mut writer = socket.clone();
    writer.write(b"hello");
    assert_eq!(writer.written(), 5);
    eventually("the peer acknowledges five bytes", || writer.acknowledged(5) == Some(true));
    assert_eq!(writer.acknowledged(6), Some(false));
    let mut received = [0u8; 5];
    peer.read_exact(&mut received).unwrap();

    // The peer stops reading: the kernel's queues fill, then the socket's own buffer.
    let chunk = vec![0x5A; 64 * 1024];
    while writer.buffered() == 0 {
        writer.write(&chunk);
        assert!(writer.written() < 256 * 1024 * 1024, "the kernel takes everything");
    }
    let written = writer.written();
    assert_eq!(writer.acknowledged(written), Some(false));
    // The peer's window is closed: what the kernel holds is not acknowledged either.
    assert_eq!(writer.acknowledged(written - writer.buffered() as u64), Some(false));

    // The reading thread flushes the buffer while it waits for input.
    let mut reader = socket.clone();
    let flusher = thread::spawn(move || reader.read(16, Some(sockets::now() + 10.0)));
    // The reader waits in `poll` before the peer reads: only its wait for `POLLOUT` can
    // move the buffer to the kernel then.
    thread::sleep(Duration::from_millis(100));
    let mut total = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];
    while total < written - 5 {
        total += peer.read(&mut buffer).unwrap() as u64;
    }
    assert_eq!(total, written - 5);
    assert_eq!(writer.buffered(), 0);
    eventually("the peer acknowledges everything", || writer.acknowledged(written) == Some(true));
    peer.write_all(b"!").unwrap();
    assert_eq!(flusher.join().unwrap(), Input::Data(b"!".to_vec()));
}

#[test]
fn a_write_from_another_thread_wakes_the_waiting_reader() {
    let (socket, mut peer) = pair();
    let mut reader = socket.clone();
    let waiting = thread::spawn(move || reader.read(16, Some(sockets::now() + 10.0)));
    thread::sleep(Duration::from_millis(100));
    // The reader waits without `POLLOUT` while the relay fills the socket from this thread.
    let mut writer = socket.clone();
    let chunk = vec![0x3C; 64 * 1024];
    while writer.buffered() == 0 {
        writer.write(&chunk);
    }
    let written = writer.written();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buffer = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    while total < written {
        total += peer.read(&mut buffer).expect("the reader moves the buffer to the kernel") as u64;
    }
    assert_eq!(writer.buffered(), 0);
    peer.write_all(b"?").unwrap();
    assert_eq!(waiting.join().unwrap(), Input::Data(b"?".to_vec()));
}

#[test]
fn a_close_from_another_thread_ends_the_read() {
    let (socket, mut peer) = pair();
    let mut reader = socket.clone();
    let blocked = thread::spawn(move || reader.read(16, None));
    thread::sleep(Duration::from_millis(50));
    let mut writer = socket.clone();
    writer.write(b"last");
    writer.close();
    assert_eq!(blocked.join().unwrap(), Input::Eof);
    assert!(writer.is_closing());
    writer.write(b"more");
    assert_eq!(writer.written(), 4);
    let mut received = Vec::new();
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"last", "the peer gets the written bytes, then the end of the stream");
}

#[test]
fn an_abort_resets_only_while_data_is_unacknowledged() {
    // Everything acknowledged: an ordinary close.
    let (socket, mut peer) = pair();
    let mut writer = socket.clone();
    writer.write(b"done");
    eventually("acknowledged", || writer.acknowledged(4) == Some(true));
    writer.abort();
    drop((socket, writer));
    let mut received = Vec::new();
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"done");

    // Unacknowledged data: the peer sees a reset.
    let (socket, mut peer) = pair();
    let mut writer = socket.clone();
    let chunk = vec![0xA5; 64 * 1024];
    while writer.buffered() == 0 {
        writer.write(&chunk);
    }
    writer.abort();
    assert!(writer.is_closing());
    drop((socket, writer));
    let mut buffer = vec![0u8; 256 * 1024];
    let error = loop {
        match peer.read(&mut buffer) {
            Ok(0) => panic!("an ordinary end of stream"),
            Ok(_) => {}
            Err(error) => break error,
        }
    };
    assert_eq!(error.kind(), ErrorKind::ConnectionReset);
}

#[test]
fn the_listener_serves_all_four_transports_by_default() {
    let settings = Settings::new(Ipv4Addr::UNSPECIFIED, DeviceNetworks::parse("192.0.2.0/24").unwrap());
    let ports: Vec<(&str, u16)> = settings.ports.iter().map(|(mode, port)| (mode.name(), *port)).collect();
    assert_eq!(ports, [("udp", 56011), ("tcp", 56012), ("udp_rc4", 56211), ("tcp_rc4", 56212)]);
}

#[test]
fn device_networks_parse_as_ipv4_networks() {
    let networks = DeviceNetworks::parse("10.0.0.0/8, 192.168.1.5,172.16.0.0/255.255.0.0").unwrap();
    assert!(networks.contains(Ipv4Addr::new(10, 200, 1, 1)));
    assert!(networks.contains(Ipv4Addr::new(192, 168, 1, 5)));
    assert!(!networks.contains(Ipv4Addr::new(192, 168, 1, 6)));
    assert!(networks.contains(Ipv4Addr::new(172, 16, 9, 9)));
    assert!(!networks.contains(Ipv4Addr::new(172, 17, 0, 1)));
    assert!(DeviceNetworks::parse("0.0.0.0/0").unwrap().contains(Ipv4Addr::new(8, 8, 8, 8)));
    for invalid in ["", "10.0.0.1/8", "10.0.0.0/33", "10.0.0.0/255.0.255.0", "host", "10.0.0.0/8,"] {
        assert!(DeviceNetworks::parse(invalid).is_err(), "{invalid}");
    }
}

// ---- The authority of the listener tests ----

type Log = Arc<Mutex<Vec<Value>>>;

#[derive(Default)]
struct Credentials {
    connections: HashMap<String, Option<String>>,
}

struct Names {
    /// Client local ports to device names.
    ports: HashMap<u16, String>,
    /// Connection ids to client ports; a client names its port after it connected, so a
    /// name is looked up when a record is written.
    connections: HashMap<String, u16>,
}

struct Lab {
    registry: Arc<Registry>,
    log: Log,
    credentials: Arc<Mutex<Credentials>>,
    names: Arc<Mutex<Names>>,
}

fn name_of(names: &Mutex<Names>, connection: &str) -> String {
    let names = names.lock().unwrap();
    let port = names.connections.get(connection);
    port.and_then(|port| names.ports.get(port)).cloned().unwrap_or_else(|| connection.to_string())
}

impl Authority for Lab {
    type Store = Table;

    fn registry(&self) -> Arc<Registry> {
        Arc::clone(&self.registry)
    }

    fn store(&self, connection_id: &str, peer: SocketAddr) -> Table {
        self.names.lock().unwrap().connections.insert(connection_id.to_string(), peer.port());
        Table { log: Arc::clone(&self.log), credentials: Arc::clone(&self.credentials), names: Arc::clone(&self.names) }
    }

    fn datagram_store(&self, _peer: SocketAddr) -> Table {
        panic!("these listeners bind no UDP socket")
    }
}

struct Table {
    log: Log,
    credentials: Arc<Mutex<Credentials>>,
    names: Arc<Mutex<Names>>,
}

impl Table {
    fn log(&self, entry: Value) {
        self.log.lock().unwrap().push(entry);
    }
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

    fn bank_record(&mut self, endpoint: &Endpoint, frame: &SignedFrame, _: Option<&str>, _: bool) -> bool {
        self.log(json!(["bank", endpoint.generation, frame.command]));
        true
    }

    fn seen(&mut self, generation: &str, command: u16, connection: Option<&str>) {
        let name = connection.map(|id| format!("{}-conn", name_of(&self.names, id)));
        self.log(json!(["seen", generation, command, name]));
        let mut credentials = self.credentials.lock().unwrap();
        credentials.connections.insert(generation.to_string(), connection.map(String::from));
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

    fn startup_identities(&mut self, generation: &str, identities: &StartupIdentities) {
        let keys: Vec<&str> = [("atr", identities.atr.is_some()), ("iccid", identities.iccid.is_some())]
            .into_iter()
            .chain([("imsi", identities.imsi.is_some())])
            .filter_map(|(name, present)| present.then_some(name))
            .collect();
        self.log(json!(["startup_identities", generation, keys]));
    }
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
    names: Arc<Mutex<Names>>,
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

    fn record(&mut self, record: Record) {
        let entry = match record {
            Record::Event { connection, role, wire_id, command, reason, result } => {
                json!(["event", name_of(&self.names, &connection), command, reason, result, role, wire_id])
            }
            Record::Trace { entry, .. } => json!([
                "trace",
                entry.direction,
                entry.kind,
                entry.size,
                entry.code,
                entry.wire.as_deref().map(|wire| wire.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
            ]),
            Record::Closed { device_id, ordinal, observed, reason, .. } => {
                let mut log = self.log.lock().unwrap();
                for (observation, command) in observed {
                    log.push(json!(["connection", "observed", device_id, ordinal, observation, command]));
                }
                json!(["connection", "closed", device_id, ordinal, reason, null])
            }
            other => panic!("no card legs here: {other:?}"),
        };
        self.log.lock().unwrap().push(entry);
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

fn lab_listener(allowed: &str, limit: usize) -> (Listener, Shared<Scripted, opengoip_agent::relay::NoLink>, Arc<Lab>) {
    let mut settings = Settings::new(Ipv4Addr::LOCALHOST, DeviceNetworks::parse(allowed).unwrap());
    settings.ports = vec![(Transport::Tcp, 0), (Transport::TcpRc4, 0)];
    settings.connection_limit = limit;
    let listener = Listener::bind(&settings).unwrap();
    let log = Log::default();
    let names = Arc::new(Mutex::new(Names { ports: HashMap::new(), connections: HashMap::new() }));
    let oracle = Oracle { check: Check::Ready, card_started: true, reset_saved: true, notify: true };
    let control = Scripted { oracle, log: Arc::clone(&log), names: Arc::clone(&names) };
    let relay = Shared::new(Routes::new(control));
    let lab = Lab { registry: Arc::new(Registry { endpoints: Vec::new() }), log, credentials: Arc::default(), names };
    (listener, relay, Arc::new(lab))
}

/// The server closed the connection without reading anything from it.
fn refused(stream: &mut TcpStream) -> bool {
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut buffer = [0u8; 1];
    match stream.read(&mut buffer) {
        Ok(0) => true,
        Err(error) => error.kind() == ErrorKind::ConnectionReset,
        Ok(_) => false,
    }
}

fn still_open(stream: &mut TcpStream) -> bool {
    stream.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut buffer = [0u8; 1];
    matches!(stream.read(&mut buffer), Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut))
}

#[test]
fn the_listener_admits_device_networks_up_to_the_limit() {
    let (listener, relay, lab) = lab_listener("192.0.2.0/24", 4);
    let address = listener.local_addr(Transport::TcpRc4).unwrap();
    let running = listener.start(relay, lab);
    assert!(refused(&mut TcpStream::connect(address).unwrap()), "loopback is not a device network");
    assert_eq!(running.clients(), 0);
    running.stop();

    let (listener, relay, lab) = lab_listener("127.0.0.0/8", 1);
    let plain = listener.local_addr(Transport::Tcp).unwrap();
    let encrypted = listener.local_addr(Transport::TcpRc4).unwrap();
    let running = listener.start(relay.clone(), lab);
    let mut first = TcpStream::connect(plain).unwrap();
    eventually("the first connection is served", || running.clients() == 1);
    assert!(still_open(&mut first));
    assert!(refused(&mut TcpStream::connect(encrypted).unwrap()), "the limit counts both transports");
    first.shutdown(Shutdown::Write).unwrap();
    assert!(refused(&mut first), "the loop closes a connection that ends before it registers");
    eventually("the first connection ended", || running.clients() == 0);
    let mut second = TcpStream::connect(encrypted).unwrap();
    eventually("a place is free again", || running.clients() == 1);
    assert!(still_open(&mut second));
    drop(second);
    eventually("the second connection ended", || running.clients() == 0);
    assert_eq!(relay.lock().connections(), 0, "every connection was released");
    assert_eq!(relay.lock().routes(), 0);
    running.stop();
}

// ---- Full-stack scenarios in real time ----

/// Scenarios whose timers the listener test can play: route opens and authority answers.
/// Route checks run on the listener's own clock, so a scenario must be over before a
/// route check could matter, and must end within `LONGEST` seconds.
const LONGEST: f64 = 10.0;

struct Client {
    name: String,
    received: Vec<u8>,
    /// The server ended the connection before the device did.
    closed_by_server: bool,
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

/// How a device ends its connection at its `eof` time.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// A FIN, after which the device still reads.
    Close,
    /// A reset.
    Reset,
}

fn device(start: Instant, address: SocketAddr, connection: Value, names: Arc<Mutex<Names>>, ending: Ending) -> Client {
    let name = connection["name"].as_str().unwrap().to_string();
    sleep_until(start, connection["start"].as_f64().unwrap());
    let stream = TcpStream::connect(address).unwrap();
    stream.set_nodelay(true).unwrap();
    names.lock().unwrap().ports.insert(stream.local_addr().unwrap().port(), name.clone());
    let mut reader = stream.try_clone().unwrap();
    reader.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let receiving = thread::spawn(move || {
        let mut received = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match reader.read(&mut buffer) {
                Ok(size) if size > 0 => received.extend_from_slice(&buffer[..size]),
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if stopped.load(Ordering::Acquire) {
                        return (received, None);
                    }
                }
                _ => return (received, Some(Instant::now())),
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
    let (received, ended) = match ending {
        Ending::Close => {
            let _ = writer.shutdown(Shutdown::Write);
            receiving.join().unwrap()
        }
        Ending::Reset => {
            // The reader lets go of its descriptor, so that the last close resets.
            stop.store(true, Ordering::Release);
            let outcome = receiving.join().unwrap();
            sockets::reset_on_close(&writer).unwrap();
            drop(writer);
            outcome
        }
    };
    // The server's own close reaches the device before the device's end of stream.
    let deadline = start + Duration::from_secs_f64(eof) - Duration::from_millis(30);
    let closed_by_server = ended.is_some_and(|ended| ended < deadline);
    Client { name, received, closed_by_server }
}

struct Outcome {
    name: String,
    differences: Vec<String>,
}

fn run(document: &Value, scenario: Value, ending: Ending) -> Outcome {
    let name = scenario["name"].as_str().unwrap().to_string();
    let (listener, relay, mut lab) = lab_listener("127.0.0.1", 256);
    Arc::get_mut(&mut lab).unwrap().registry = Arc::new(registry(document));
    for (key, value) in scenario["oracle"].as_object().unwrap() {
        relay.lock().control.oracle.set(key, value);
    }
    let mode_name = scenario["mode"].as_str().unwrap();
    let mode = Transport::parse(mode_name).unwrap();
    let address = listener.local_addr(mode).unwrap();
    let (log, names) = (Arc::clone(&lab.log), Arc::clone(&lab.names));
    let running = listener.start(relay.clone(), lab);
    let start = Instant::now();
    let devices: Vec<_> = (scenario["connections"].as_array().unwrap().iter().cloned())
        .map(|connection| {
            let names = Arc::clone(&names);
            thread::spawn(move || device(start, address, connection, names, ending))
        })
        .collect();
    for timer in scenario["timers"].as_array().unwrap() {
        sleep_until(start, timer[0].as_f64().unwrap());
        match timer[1].as_str().unwrap() {
            "open" => {
                let wires = if mode_name == "tcp" { [101, 202] } else { [401, 501] };
                let flag = |key: &str| timer[2][key].as_bool().unwrap();
                let binding = Binding {
                    id: "binding-1".into(),
                    line_wire: wires[0],
                    bank_wire: wires[1],
                    ghsfvt_long: flag("ghsfvt_long"),
                    require_bank_atr: flag("require_bank_atr"),
                    restart_after_peer: flag("restart_after_peer"),
                    authorized: flag("authorized"),
                    remote: None,
                    rtt_limit_ms: None,
                };
                let opened = relay.lock().open(&binding, sockets::now());
                log.lock().unwrap().push(json!(["open", opened]));
            }
            "oracle" => {
                let mut routes = relay.lock();
                for (key, value) in timer[2].as_object().unwrap() {
                    routes.control.oracle.set(key, value);
                }
            }
            other => panic!("unplayable timer {other}"),
        }
    }
    let clients: Vec<Client> = devices.into_iter().map(|device| device.join().unwrap()).collect();
    eventually("every connection loop returned", || running.clients() == 0);
    running.stop();
    if relay.lock().connections() != 0 {
        return Outcome { name, differences: vec!["a connection was not released".into()] };
    }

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
            entry[0] == "close" && entry[2] == client.name.as_str() && entry[1].as_f64().unwrap() < eof - 0.03
        });
        if client.closed_by_server != server_closed {
            differences.push(format!("{} closed by the server: {}", client.name, client.closed_by_server));
        }
    }
    let records = |entries: Vec<Value>| -> Vec<String> {
        let mut entries: Vec<String> = (entries.into_iter())
            .filter(|entry| !matches!(entry[0].as_str(), Some("write" | "close" | "end")))
            .map(|entry| entry.to_string())
            .collect();
        entries.sort();
        entries
    };
    let actual = records(log.lock().unwrap().clone());
    let mut expected_records = expected.clone();
    if ending == Ending::Reset {
        // A reset ends the loop at once with this reason, for a line and for a bank slot.
        for entry in expected_records.iter_mut() {
            if entry[0] == "connection" && entry[1] == "closed" {
                entry[4] = json!("tcp_peer_reset");
            }
        }
    }
    let wanted = records(expected_records);
    if actual != wanted {
        let missing: Vec<&String> = wanted.iter().filter(|entry| !actual.contains(entry)).collect();
        let extra: Vec<&String> = actual.iter().filter(|entry| !wanted.contains(entry)).collect();
        differences.push(format!("records differ: missing {missing:?}, extra {extra:?}"));
    }
    Outcome { name, differences }
}

/// The device ends every connection by itself in these scenarios.
fn ended_by_devices(scenario: &Value) -> bool {
    let connections = scenario["connections"].as_array().unwrap();
    (scenario["expect"].as_array().unwrap().iter())
        .filter(|entry| matches!(entry[0].as_str(), Some("close" | "abort")))
        .all(|entry| {
            let eof = connections.iter().find(|item| item["name"] == entry[2]).unwrap()["eof"].as_f64().unwrap();
            entry[1].as_f64().unwrap() >= eof
        })
}

fn run_all(ending: Ending, select: fn(&Value) -> bool, least: usize) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Arc<Value> = Arc::new(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap());
    let only = std::env::var("STACK_SCENARIO").ok();
    let scenarios: Vec<Value> = (document["scenarios"].as_array().unwrap().iter())
        .filter(|scenario| playable(scenario) && select(scenario))
        .filter(|scenario| only.as_deref().map_or(true, |name| scenario["name"] == name))
        .cloned()
        .collect();
    assert!(only.is_some() || scenarios.len() >= least, "{} playable scenarios", scenarios.len());
    let runs: Vec<_> = (scenarios.into_iter())
        .map(|scenario| {
            let document = Arc::clone(&document);
            thread::spawn(move || run(&document, scenario, ending))
        })
        .collect();
    let outcomes: Vec<Outcome> = runs.into_iter().map(|run| run.join().unwrap()).collect();
    let failed: Vec<&Outcome> = outcomes.iter().filter(|outcome| !outcome.differences.is_empty()).collect();
    for outcome in &failed {
        eprintln!("{}: {:#?}", outcome.name, outcome.differences);
    }
    eprintln!("{} of {} scenarios match over real sockets", outcomes.len() - failed.len(), outcomes.len());
    assert!(failed.is_empty());
}

#[test]
fn stack_scenarios_run_over_real_sockets() {
    run_all(Ending::Close, |_| true, 30);
}

#[test]
fn devices_that_reset_close_with_tcp_peer_reset() {
    run_all(Ending::Reset, ended_by_devices, 20);
}

#[test]
fn route_checks_run_on_the_listener_clock() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let scenario = (document["scenarios"].as_array().unwrap().iter())
        .find(|scenario| scenario["name"] == "startup_select_get_response_tcp_rc4")
        .unwrap();
    let (listener, relay, mut lab) = lab_listener("127.0.0.1", 256);
    Arc::get_mut(&mut lab).unwrap().registry = Arc::new(registry(&document));
    let address = listener.local_addr(Transport::TcpRc4).unwrap();
    let log = Arc::clone(&lab.log);
    let running = listener.start(relay.clone(), lab);
    // Both devices register with their first packet and stay.
    let devices: Vec<TcpStream> = (scenario["connections"].as_array().unwrap().iter())
        .map(|connection| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.write_all(&unhex(&connection["chunks"][0][1])).unwrap();
            stream
        })
        .collect();
    let binding = Binding {
        id: "binding-1".into(),
        line_wire: 401,
        bank_wire: 501,
        ghsfvt_long: true,
        require_bank_atr: false,
        restart_after_peer: false,
        authorized: true,
        remote: None,
        rtt_limit_ms: None,
    };
    eventually("the route opens once both devices registered", || relay.lock().open(&binding, sockets::now()));
    relay.lock().control.oracle.check = Check::Revoked;
    // The first check after the revocation learns it, the next one closes the route.
    within(3.0 * 2.0 + 1.0, "a route check closes the revoked route", || relay.lock().routes() == 0);
    assert!(log.lock().unwrap().contains(&json!(["closed", false, false])));
    drop(devices);
    eventually("the devices left", || running.clients() == 0);
    running.stop();
}
