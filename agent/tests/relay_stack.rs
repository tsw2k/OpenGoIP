//! Full-stack route vectors generated from `goipcontrol/remote_sim_listener.py` and
//! `goipcontrol/native_sim_relay.py` (`tools/stack_vectors.py`): a line and a bank slot
//! connection, each served by `listener::Connection` on its own thread.
//!
//! The threads run one at a time on a virtual clock, as tasks of the reference's event
//! loop do: a connection runs until its socket read must wait, then the scheduler moves
//! the clock to the next arrival, read deadline or timer and hands the turn on.
//!
//! Locally, both connections share one `relay::Routes`. Remotely (placement (c), NL-31),
//! the lines connect to a gateway node and the bank slots to a SIM node, and every route
//! has a card leg between the two. Envelopes cross at once and in order: an envelope goes
//! to the other node as soon as that node is not busy, so a zero-latency channel. The
//! records of both nodes go to one log; the owner end's card leg names map to the bank
//! slot's connection, and its leg close joins the bank slot's close record. Both runs
//! must give the Python log of the local relay. Acknowledgement crosses as `DELIVERED`, so
//! it can only grow: a scenario whose scripted acknowledgement shrinks or becomes unknown
//! has no Node Link equivalent, and is skipped when its log differs. When a bank slot goes
//! away by itself, the owner end still knows what it had acknowledged, while the local
//! relay's socket has lost it; those observations are counted, not compared. After every
//! step the reader hints of both ends of each card leg are compared (NL-36); where the owner
//! holds or drops a bank frame that the card device end forwarded, they can differ, and
//! such steps are counted too.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};

use opengoip_agent::admission::{Endpoint, Registry, Store};
use opengoip_agent::legs::Event as LegEvent;
use opengoip_agent::listener::{self, Connection, Session, Sink, StartupIdentities};
use opengoip_agent::node_link::{Envelope, RouteDescriptor};
use opengoip_agent::owner::Check;
use opengoip_agent::plain_tcp::{Input, Source};
use opengoip_agent::relay::{leg_name, Binding, Control, Link, Port, Profile, Record, Remote, Routes};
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

#[derive(Clone, Copy, Default)]
enum Ack {
    #[default]
    All,
    Unknown,
    Through(u64),
}

impl Ack {
    fn parse(value: &Value) -> Ack {
        match value {
            Value::Null => Ack::Unknown,
            Value::String(all) if all == "all" => Ack::All,
            value => Ack::Through(value.as_u64().unwrap()),
        }
    }
}

#[derive(Default)]
struct Wire {
    name: String,
    /// When the connection is accepted; its loop starts then.
    start: f64,
    started: bool,
    ack: Ack,
    arrivals: VecDeque<(f64, Option<Vec<u8>>)>,
    buffer: Vec<u8>,
    eof: bool,
    closing: bool,
    written: u64,
    /// Blocked in a read, with its deadline.
    waiting: Option<Option<f64>>,
    timed_out: bool,
    done: bool,
}

type Observed = Vec<(&'static str, Option<u16>)>;

struct World {
    now: f64,
    /// The connection that runs; None while the scheduler decides.
    turn: Option<usize>,
    wires: Vec<Wire>,
    log: Vec<Value>,
    /// Card leg names of the owner end to bank slot connections.
    legs: HashMap<String, String>,
    /// Leg closes of the owner end that join the bank slot's next close record.
    pending: HashMap<String, (Observed, Option<&'static str>)>,
    /// The scripted acknowledgement shrank or became unknown.
    inexpressible: bool,
}

impl World {
    fn name(&self, connection: &str) -> String {
        let connection = self.legs.get(connection).map_or(connection, String::as_str);
        connection.trim_end_matches("-conn").to_string()
    }
}

type Shared = Arc<(Mutex<World>, Condvar)>;

fn lock(shared: &Shared) -> MutexGuard<'_, World> {
    shared.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One side of a socket: the listener reads and writes it, the relay writes it as a `Port`.
struct End {
    shared: Shared,
    index: usize,
}

impl Source for End {
    fn now(&self) -> f64 {
        lock(&self.shared).now
    }

    fn read(&mut self, max: usize, deadline: Option<f64>) -> Input {
        let mut world = lock(&self.shared);
        loop {
            let wire = &mut world.wires[self.index];
            if !wire.buffer.is_empty() {
                let size = max.min(wire.buffer.len());
                return Input::Data(wire.buffer.drain(..size).collect());
            }
            if wire.eof {
                return Input::Eof;
            }
            if std::mem::take(&mut wire.timed_out) {
                return Input::Timeout;
            }
            wire.waiting = Some(deadline);
            world.turn = None;
            self.shared.1.notify_all();
            world = self.shared.1.wait_while(world, |world| world.turn != Some(self.index)).unwrap();
            world.wires[self.index].waiting = None;
        }
    }
}

impl End {
    fn end(&mut self, kind: &str) {
        let mut world = lock(&self.shared);
        let now = world.now;
        let wire = &mut world.wires[self.index];
        let first = !wire.closing;
        // The transport stops reading; bytes already received stay readable.
        wire.closing = true;
        wire.eof = true;
        if first {
            let name = wire.name.clone();
            world.log.push(json!([kind, now, name]));
        }
    }
}

impl Sink for End {
    fn write(&mut self, data: &[u8]) {
        let mut world = lock(&self.shared);
        let now = world.now;
        let wire = &mut world.wires[self.index];
        wire.written += data.len() as u64;
        let name = wire.name.clone();
        world.log.push(json!(["write", now, name, hex(data)]));
    }

    fn close(&mut self) {
        self.end("close");
    }

    fn abort(&mut self) {
        self.end("abort");
    }

    fn is_closing(&self) -> bool {
        lock(&self.shared).wires[self.index].closing
    }

    fn buffered(&self) -> usize {
        0
    }
}

impl Port for End {
    fn written(&self) -> u64 {
        lock(&self.shared).wires[self.index].written
    }

    fn acknowledged(&self, end: u64) -> Option<bool> {
        match lock(&self.shared).wires[self.index].ack {
            Ack::All => Some(true),
            Ack::Unknown => None,
            Ack::Through(acked) => Some(acked >= end),
        }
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

/// Scripted authority answers; records go to the shared log.
struct Scripted {
    oracle: Oracle,
    shared: Shared,
    /// The binding profile that the SIM node gets for the next OPEN.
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
        lock(&self.shared).log.push(json!(["closed", notify_bank_loss, idle_binding]));
        notify_bank_loss && self.oracle.notify
    }

    fn leg_profile(
        &mut self,
        _route_id: u64,
        _generation: u32,
        _descriptor: &RouteDescriptor,
        grant: &[u8],
    ) -> Option<Profile> {
        assert_eq!(grant, GRANT);
        self.profile.clone()
    }

    fn record(&mut self, record: Record) {
        let mut world = lock(&self.shared);
        match record {
            Record::Event { connection, role, wire_id, command, reason, result } => {
                let name = world.name(&connection);
                world.log.push(json!(["event", name, command, reason, result, role, wire_id]))
            }
            Record::Trace { entry, .. } => world.log.push(json!([
                "trace",
                entry.direction,
                entry.kind,
                entry.size,
                entry.code,
                entry.wire.as_deref().map(hex)
            ])),
            Record::Closed { connection, device_id, ordinal, mut observed, mut reason, .. } => {
                if let Some((leg_observed, leg_reason)) = world.pending.remove(&connection) {
                    assert!(observed.is_empty());
                    if leg_reason.is_none() && reason != "bank_slot_idle_timeout" {
                        // The bank slot went away by itself: the local relay's socket lost what the
                        // owner end still knows from DELIVERED. Kept apart from the comparison.
                        for (observation, command) in leg_observed {
                            world.log.push(json!(["leg_observed", device_id, ordinal, observation, command]));
                        }
                    } else {
                        observed = leg_observed;
                        reason = leg_reason.map_or(reason, String::from);
                    }
                }
                for (observation, command) in observed {
                    world.log.push(json!(["connection", "observed", device_id, ordinal, observation, command]));
                }
                world.log.push(json!(["connection", "closed", device_id, ordinal, reason, null]));
            }
            Record::LegOpened { connection, route_id, generation } => {
                world.legs.insert(leg_name(route_id, generation), connection);
            }
            Record::LegClosed { route_id, generation, observed, reason } => {
                let bank = world.legs[&leg_name(route_id, generation)].clone();
                world.pending.insert(bank, (observed, reason));
            }
            Record::Leg { role, route_id, generation, event } => {
                let (kind, by, reason) = match event {
                    LegEvent::Opened { .. } => ("opened", None, None),
                    LegEvent::Live { .. } => ("live", None, None),
                    LegEvent::Closed(end) => ("closed", Some(end.by), Some(end.reason)),
                };
                world.log.push(json!(["leg_record", role.name(), route_id, generation, kind, by, reason]));
            }
            Record::LegGrant { .. } | Record::LegRefused { .. } | Record::Transit { .. } | Record::Path { .. } => {
                panic!("no grant ends, no path is refused or measured and no route is in transit here: {record:?}")
            }
        }
    }
}

const GRANT: &[u8] = b"scripted grant";
/// The gateway node (lines) and the SIM node (bank slots).
const NODES: [[u8; 16]; 2] = [[0x11; 16], [0x22; 16]];

type Relay = Arc<Mutex<Routes<End, Scripted, Peer>>>;

fn relay_lock(relay: &Relay) -> MutexGuard<'_, Routes<End, Scripted, Peer>> {
    relay.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Both nodes, and the envelopes that wait for a busy node, in channel order.
#[derive(Clone)]
struct Fabric {
    shared: Shared,
    nodes: Arc<OnceLock<Vec<Relay>>>,
    queue: Arc<Mutex<VecDeque<(usize, usize, Envelope)>>>,
    /// Card legs opened so far, numbered from 1.
    legs: Arc<Mutex<u64>>,
}

impl Fabric {
    /// Deliver what waited for a node that was busy, then compare the reader hints of
    /// both ends of every card leg (NL-36).
    fn pump(&self) {
        let nodes = self.nodes.get().unwrap();
        loop {
            let Some((from, to, envelope)) = self.queue.lock().unwrap().pop_front() else { break };
            let now = lock(&self.shared).now;
            relay_lock(&nodes[to]).receive(&NODES[from], &envelope, now);
        }
        if nodes.len() < 2 {
            return;
        }
        let legs = *self.legs.lock().unwrap();
        for leg in 1..=legs {
            let owner = relay_lock(&nodes[0]).leg_hints(leg);
            let card = relay_lock(&nodes[1]).leg_hints(leg);
            if let (Some(owner), Some(card)) = (owner, card) {
                if owner != card {
                    let mut world = lock(&self.shared);
                    let now = world.now;
                    world.log.push(json!(["hints_differ", now, leg, owner, card]));
                }
            }
        }
    }
}

/// The channel of one node to the other.
struct Peer {
    fabric: Fabric,
    me: usize,
}

impl Link for Peer {
    fn submit(&mut self, peer: &[u8; 16], envelope: Envelope) -> bool {
        let to = NODES.iter().position(|node| node == peer).unwrap();
        let mut queue = self.fabric.queue.lock().unwrap();
        // Order is kept: nothing overtakes an envelope that waits.
        if queue.iter().all(|(_, target, _)| *target != to) {
            if let Ok(mut node) = self.fabric.nodes.get().unwrap()[to].try_lock() {
                drop(queue);
                let now = lock(&self.fabric.shared).now;
                node.receive(&NODES[self.me], &envelope, now);
                return true;
            }
        }
        queue.push_back((self.me, to, envelope));
        true
    }
}

/// The relay as one connection loop sees it.
struct Handle {
    relay: Relay,
    fabric: Fabric,
}

impl Handle {
    fn with<T>(&self, call: impl FnOnce(&mut Routes<End, Scripted, Peer>) -> T) -> T {
        let result = call(&mut relay_lock(&self.relay));
        self.fabric.pump();
        result
    }
}

impl listener::Relay for Handle {
    fn expects_bank_atr(&self, session: Option<&Session>) -> bool {
        relay_lock(&self.relay).expects_bank_atr(session)
    }

    fn get_response_size(&self, session: Option<&Session>) -> Option<usize> {
        relay_lock(&self.relay).get_response_size(session)
    }

    fn physical_route(&self, session: &Session) -> bool {
        relay_lock(&self.relay).physical_route(session)
    }

    fn reset_authorization(&mut self, session: &Session, now: f64) {
        self.with(|relay| relay.reset_authorization(session, now))
    }

    fn keepalive(&mut self, session: &mut Session, frame: &SignedFrame, sink: &mut dyn Sink, now: f64) -> bool {
        self.with(|relay| relay.keepalive(session, frame, sink, now))
    }

    fn expire(&mut self, session: &Session, now: f64) {
        self.with(|relay| relay.expire(session, now))
    }

    fn note(&mut self, session: &Session, command: Option<u16>, reason: &'static str) {
        self.with(|relay| relay.note(session, command, reason))
    }

    fn register(&mut self, session: &mut Session, now: f64) {
        self.with(|relay| relay.register(session, now))
    }

    fn control_event(&mut self, session: &Session, command: u16, reason: &'static str) {
        self.with(|relay| relay.control_event(session, command, reason))
    }

    fn handle(&mut self, session: &mut Session, frame: &SignedFrame, sink: &mut dyn Sink, now: f64) {
        self.with(|relay| relay.handle(session, frame, sink, now))
    }

    fn disconnect(&mut self, session: &Session, reason: &str, now: f64) {
        self.with(|relay| relay.disconnect(session, reason, now))
    }
}

#[derive(Default)]
struct Credentials {
    connections: BTreeMap<String, Option<String>>,
    recent: BTreeSet<String>,
}

/// The listener's credential table, shared by both connections.
struct Table {
    credentials: Arc<Mutex<Credentials>>,
    shared: Shared,
}

impl Table {
    fn log(&self, entry: Value) {
        lock(&self.shared).log.push(entry);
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
        self.credentials.lock().unwrap().recent.contains(generation)
    }

    fn smbt32(&self, _device_id: &str) -> bool {
        false
    }

    fn bank_record(
        &mut self,
        endpoint: &Endpoint,
        frame: &SignedFrame,
        _connection: Option<&str>,
        _established: bool,
    ) -> bool {
        self.log(json!(["bank", endpoint.generation, frame.command]));
        true
    }

    fn seen(&mut self, generation: &str, command: u16, connection: Option<&str>) {
        self.log(json!(["seen", generation, command, connection]));
        let mut credentials = self.credentials.lock().unwrap();
        credentials.connections.insert(generation.to_string(), connection.map(String::from));
        credentials.recent.insert(generation.to_string());
    }

    fn observe(
        &mut self,
        status: &'static str,
        device_id: &str,
        ordinal: u32,
        reason: Option<&'static str>,
        command: Option<u16>,
    ) {
        self.log(json!(["connection", status, device_id, ordinal, reason, command]));
    }

    fn save_imei(&mut self, endpoint: &Endpoint, value: &str) {
        self.log(json!(["imei", endpoint.device_id, endpoint.ordinal, value]));
    }

    fn rejected(&mut self, reason: &'static str, wire_id: Option<u32>, role: Option<u16>, command: Option<u16>) {
        self.log(json!(["rejected", reason, wire_id, role, command]));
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
        self.log(json!(["startup_identities", generation, keys]));
    }
}

const DEVICES: [(&str, [u32; 2]); 2] = [("tcp", [101, 202]), ("tcp_rc4", [401, 501])];

/// The authority's binding; `route_id` gives it a card leg to the SIM node.
fn binding(mode: &str, config: &Value, route_id: Option<u64>) -> Binding {
    let wires = DEVICES.iter().find(|(name, _)| *name == mode).unwrap().1;
    let flag = |key: &str| config[key].as_bool().unwrap();
    Binding {
        id: "binding-1".into(),
        line_wire: wires[0],
        bank_wire: wires[1],
        ghsfvt_long: flag("ghsfvt_long"),
        require_bank_atr: flag("require_bank_atr"),
        restart_after_peer: flag("restart_after_peer"),
        authorized: flag("authorized"),
        remote: route_id.map(|route_id| Remote {
            route_id,
            generation: 1,
            descriptor: RouteDescriptor {
                gateway_node: NODES[0],
                gateway_line: [0x33; 16],
                gateway_wire_id: wires[0],
                sim_node: NODES[1],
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

fn serve(
    shared: Shared,
    handle: Handle,
    registry: Arc<Registry>,
    credentials: Arc<Mutex<Credentials>>,
    index: usize,
    mode: Transport,
) {
    {
        let world = lock(&shared);
        drop(shared.1.wait_while(world, |world| world.turn != Some(index)).unwrap());
    }
    let connection = format!("{}-conn", lock(&shared).wires[index].name);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let mut socket = End { shared: shared.clone(), index };
        let mut store = Table { credentials, shared: shared.clone() };
        let relay = handle.relay.clone();
        let mut handle = handle;
        Connection {
            registry: &registry,
            store: &mut store,
            relay: &mut handle,
            mode,
            source_ip: "192.0.2.20",
            connection_id: &connection,
        }
        .serve(&mut socket);
        relay_lock(&relay).release(&connection);
    }));
    let mut world = lock(&shared);
    let now = world.now;
    let name = world.wires[index].name.clone();
    match outcome {
        Ok(()) => world.log.push(json!(["end", now, name])),
        Err(_) => world.log.push(json!(["panic", now, name])),
    }
    world.wires[index].done = true;
    world.wires[index].waiting = None;
    world.turn = None;
    shared.1.notify_all();
}

enum Next {
    Start(usize),
    Run(usize),
    Arrival(usize),
    Deadline(usize),
    Timer,
}

fn next(world: &World, timers: &VecDeque<(f64, String, Value)>) -> Option<(f64, Next)> {
    // A connection whose socket has input or closed runs at the current time.
    for (index, wire) in world.wires.iter().enumerate() {
        if wire.waiting.is_some() && (!wire.buffer.is_empty() || wire.eof) {
            return Some((world.now, Next::Run(index)));
        }
    }
    let mut best: Option<(f64, Next)> = None;
    let mut consider = |at: f64, next: Next| {
        if best.as_ref().map_or(true, |(time, _)| at < *time) {
            best = Some((at, next));
        }
    };
    if let Some((at, _, _)) = timers.front() {
        consider(*at, Next::Timer);
    }
    for (index, wire) in world.wires.iter().enumerate() {
        if wire.done {
            continue;
        }
        if !wire.started {
            consider(wire.start, Next::Start(index));
        }
        if let Some((at, _)) = wire.arrivals.front() {
            consider(*at, Next::Arrival(index));
        }
        if let Some(Some(deadline)) = wire.waiting {
            // Received bytes win a tie with the read deadline.
            if wire.arrivals.front().map_or(true, |(at, _)| deadline < *at) {
                consider(deadline, Next::Deadline(index));
            }
        }
    }
    best
}

/// The log of one run, and whether its acknowledgement shrank across Node Link.
fn replay(registry: &Arc<Registry>, scenario: &Value, remote: bool) -> (Vec<Value>, bool) {
    let mode_name = scenario["mode"].as_str().unwrap();
    let mode = Transport::parse(mode_name).unwrap();
    let wires: Vec<Wire> = scenario["connections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let mut arrivals: VecDeque<(f64, Option<Vec<u8>>)> = item["chunks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|chunk| (chunk[0].as_f64().unwrap(), Some(unhex(&chunk[1]))))
                .collect();
            if let Some(at) = item["eof"].as_f64() {
                let position = arrivals.iter().position(|(time, _)| *time > at).unwrap_or(arrivals.len());
                arrivals.insert(position, (at, None));
            }
            Wire {
                name: item["name"].as_str().unwrap().to_string(),
                start: item["start"].as_f64().unwrap(),
                arrivals,
                ..Wire::default()
            }
        })
        .collect();
    let count = wires.len();
    let names: Vec<String> = wires.iter().map(|wire| wire.name.clone()).collect();
    let world = World {
        now: 0.0,
        turn: None,
        wires,
        log: Vec::new(),
        legs: HashMap::new(),
        pending: HashMap::new(),
        inexpressible: false,
    };
    let shared: Shared = Arc::new((Mutex::new(world), Condvar::new()));
    let fabric = Fabric {
        shared: shared.clone(),
        nodes: Arc::new(OnceLock::new()),
        queue: Arc::default(),
        legs: Arc::default(),
    };
    let node = |me: usize| -> Relay {
        let mut oracle = Oracle { check: Check::Ready, card_started: true, reset_saved: true, notify: true };
        for (key, value) in scenario["oracle"].as_object().unwrap() {
            oracle.set(key, value);
        }
        let control = Scripted { oracle, shared: shared.clone(), profile: None };
        Arc::new(Mutex::new(Routes::with_link(control, Peer { fabric: fabric.clone(), me }, 7 + me as u32)))
    };
    let nodes: Vec<Relay> = if remote { vec![node(0), node(1)] } else { vec![node(0)] };
    let _ = fabric.nodes.set(nodes.clone());
    // Lines connect to the gateway node, bank slots to the SIM node.
    let node_of = |name: &str| usize::from(remote && name.starts_with("bank"));
    let gateway = nodes[0].clone();
    for (index, name) in names.iter().enumerate() {
        relay_lock(&nodes[node_of(name)]).accept(&format!("{name}-conn"), End { shared: shared.clone(), index });
    }
    let mut timers: VecDeque<(f64, String, Value)> = scenario["timers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|timer| (timer[0].as_f64().unwrap(), timer[1].as_str().unwrap().to_string(), timer[2].clone()))
        .collect();
    let credentials = Arc::new(Mutex::new(Credentials::default()));
    let threads: Vec<_> = (0..count)
        .map(|index| {
            let handle = Handle { relay: nodes[node_of(&names[index])].clone(), fabric: fabric.clone() };
            let (shared, registry, credentials) = (shared.clone(), registry.clone(), credentials.clone());
            std::thread::spawn(move || serve(shared, handle, registry, credentials, index, mode))
        })
        .collect();
    // The loops that start at time zero run first, in order.
    for index in 0..count {
        let mut world = lock(&shared);
        if world.wires[index].start != 0.0 {
            continue;
        }
        world.wires[index].started = true;
        world.turn = Some(index);
        shared.1.notify_all();
        drop(shared.1.wait_while(world, |world| world.turn.is_some()).unwrap());
    }
    loop {
        let mut world = shared.1.wait_while(lock(&shared), |world| world.turn.is_some()).unwrap();
        if world.wires.iter().all(|wire| wire.done) {
            break;
        }
        let Some((at, step)) = next(&world, &timers) else {
            let now = world.now;
            world.log.push(json!(["stalled", now]));
            break;
        };
        world.now = at;
        match step {
            Next::Start(index) => {
                world.wires[index].started = true;
                world.turn = Some(index);
            }
            Next::Run(index) => world.turn = Some(index),
            Next::Arrival(index) => {
                let wire = &mut world.wires[index];
                let (_, data) = wire.arrivals.pop_front().unwrap();
                if !wire.eof {
                    match data {
                        Some(data) => wire.buffer.extend_from_slice(&data),
                        None => wire.eof = true,
                    }
                }
                if wire.waiting.is_some() {
                    world.turn = Some(index);
                }
            }
            Next::Deadline(index) => {
                world.wires[index].timed_out = true;
                world.turn = Some(index);
            }
            Next::Timer => {
                let (_, kind, value) = timers.pop_front().unwrap();
                drop(world);
                match kind.as_str() {
                    "open" => {
                        let leg = remote.then(|| {
                            let mut legs = fabric.legs.lock().unwrap();
                            *legs += 1;
                            *legs
                        });
                        let binding = binding(mode_name, &value, leg);
                        if remote {
                            let profile = Profile {
                                ghsfvt_long: binding.ghsfvt_long,
                                require_bank_atr: binding.require_bank_atr,
                            };
                            relay_lock(&nodes[1]).control.profile = Some(profile);
                        }
                        let sent = relay_lock(&gateway).open(&binding, at);
                        fabric.pump();
                        let opened = sent && leg.map_or(true, |leg| relay_lock(&gateway).leg_live(leg));
                        lock(&shared).log.push(json!(["open", opened]));
                    }
                    "tick" => {
                        relay_lock(&gateway).tick(at);
                        fabric.pump();
                    }
                    "ack" => {
                        let mut world = lock(&shared);
                        for (name, rule) in value.as_object().unwrap() {
                            let wire = world.wires.iter_mut().find(|wire| &wire.name == name).unwrap();
                            let rule = Ack::parse(rule);
                            // Bytes already acknowledged cannot become unacknowledged across Node Link.
                            let before = match wire.ack {
                                Ack::All => Some(wire.written),
                                Ack::Through(acked) => Some(acked.min(wire.written)),
                                Ack::Unknown => None,
                            };
                            let shrinks = match rule {
                                Ack::All => false,
                                Ack::Unknown => true,
                                Ack::Through(acked) => before.map_or(true, |before| acked < before),
                            };
                            wire.ack = rule;
                            world.inexpressible |= shrinks;
                        }
                        drop(world);
                        if remote {
                            relay_lock(&nodes[1]).report();
                            fabric.pump();
                        }
                    }
                    "oracle" => {
                        let mut routes = relay_lock(&gateway);
                        for (key, rule) in value.as_object().unwrap() {
                            routes.control.oracle.set(key, rule);
                        }
                    }
                    other => panic!("unknown timer {other}"),
                }
                continue;
            }
        }
        shared.1.notify_all();
    }
    if lock(&shared).wires.iter().any(|wire| !wire.done) {
        // A stalled run: release the threads by closing their sockets.
        let mut world = lock(&shared);
        for wire in world.wires.iter_mut() {
            wire.eof = true;
        }
        drop(world);
        for index in 0..count {
            let mut world = lock(&shared);
            if !world.wires[index].done {
                world.turn = Some(index);
                shared.1.notify_all();
                drop(shared.1.wait_while(world, |world| world.turn.is_some()).unwrap());
            }
        }
    }
    for thread in threads {
        thread.join().unwrap();
    }
    let world = lock(&shared);
    (world.log.clone(), remote && world.inexpressible)
}

const TIMED: [&str; 4] = ["write", "close", "abort", "end"];

/// The leg records of one scenario (NL-39): each leg opens once, goes live at most once and
/// ends at most once, in that order, with a known cause; a card device end's leg is the
/// owner end's leg. The closes of each role.
fn leg_records(entries: &[Value]) -> Result<[usize; 2], String> {
    let mut legs: BTreeMap<(String, u64, u64), Vec<String>> = BTreeMap::new();
    let mut closes = [0, 0];
    for entry in entries.iter().filter(|entry| entry[0] == "leg_record") {
        let role = entry[1].as_str().unwrap().to_string();
        let key = (role.clone(), entry[2].as_u64().unwrap(), entry[3].as_u64().unwrap());
        let kind = entry[4].as_str().unwrap();
        let seen = legs.entry(key.clone()).or_default();
        let fits = match kind {
            "opened" => seen.is_empty(),
            "live" => seen == &["opened"],
            _ => seen.first().is_some_and(|first| first == "opened") && !seen.contains(&"closed".to_string()),
        };
        if !fits {
            return Err(format!("{kind} after {seen:?} for {key:?}"));
        }
        if kind == "closed" {
            let (by, reason) = (entry[5].as_str().unwrap(), entry[6].as_str().unwrap());
            if !["local", "remote", "channel"].contains(&by) || reason.is_empty() || reason == "unknown" {
                return Err(format!("closed by {by} for {reason:?}: {key:?}"));
            }
            closes[usize::from(role == "card")] += 1;
        }
        seen.push(kind.to_string());
    }
    for (role, route, generation) in legs.keys() {
        if role == "card" && !legs.contains_key(&("owner".to_string(), *route, *generation)) {
            return Err(format!("no owner leg for card leg {route}:{generation}"));
        }
    }
    Ok(closes)
}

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

fn compare(remote: bool) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors/stack.json");
    let document: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let registry = Arc::new(registry(&document));
    let scenarios = document["scenarios"].as_array().unwrap();
    let mut failures = Vec::new();
    let (mut skipped, mut extra, mut scenarios_with_extra) = (0, 0, 0);
    let (mut hint_steps, mut scenarios_with_lag) = (0, 0);
    let (mut owner_closes, mut card_closes) = (0, 0);
    let only = std::env::var("STACK_SCENARIO").ok();
    for scenario in scenarios {
        if only.as_deref().is_some_and(|name| scenario["name"] != name) {
            continue;
        }
        let (actual, inexpressible) = replay(&registry, scenario, remote);
        if only.is_some() {
            for entry in &actual {
                println!("{entry}");
            }
        }
        match leg_records(&actual) {
            Ok([owner, card]) => (owner_closes, card_closes) = (owner_closes + owner, card_closes + card),
            Err(error) => failures.push(format!("{} ({}) leg records: {error}", scenario["name"], scenario["mode"])),
        }
        let count = |kind: &str| actual.iter().filter(|entry| entry[0] == kind).count();
        let (kept, lagging) = (count("leg_observed"), count("hints_differ"));
        extra += kept;
        scenarios_with_extra += usize::from(kept > 0);
        hint_steps += lagging;
        scenarios_with_lag += usize::from(lagging > 0);
        let actual: Vec<Value> = actual
            .into_iter()
            .filter(|entry| !["leg_observed", "hints_differ", "leg_record"].contains(&entry[0].as_str().unwrap_or("")))
            .collect();
        let expected = scenario["expect"].as_array().unwrap();
        let first = (0..expected.len().max(actual.len())).find(|&i| match (actual.get(i), expected.get(i)) {
            (Some(a), Some(e)) => !same(a, e),
            _ => true,
        });
        if first.is_some() && inexpressible {
            skipped += 1;
        } else if let Some(step) = first {
            failures.push(format!(
                "{} ({}) entry {step}:\n  before   {}\n  expected {}\n  actual   {}",
                scenario["name"],
                scenario["mode"],
                step.checked_sub(1).and_then(|i| expected.get(i)).unwrap_or(&Value::Null),
                expected.get(step).unwrap_or(&Value::Null),
                actual.get(step).unwrap_or(&Value::Null)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} scenarios differ ({skipped} skipped):\n{}",
        failures.len(),
        scenarios.len(),
        failures.join("\n")
    );
    if only.is_none() {
        println!(
            "{} scenarios match, {skipped} have no Node Link equivalent; {extra} observations in \
             {scenarios_with_extra} scenarios exceed the local relay; reader hints of the card device \
             end lag the owner after {hint_steps} steps in {scenarios_with_lag} scenarios",
            scenarios.len() - skipped
        );
        assert!(scenarios.len() >= 250);
        assert!(skipped * 5 < scenarios.len(), "{skipped} scenarios skipped");
        if remote {
            println!("{owner_closes} owner and {card_closes} card leg records closed");
            assert!(owner_closes >= 300 && card_closes >= 300, "{owner_closes} and {card_closes}");
        } else {
            assert_eq!((owner_closes, card_closes), (0, 0), "local routes have no legs");
        }
    }
}

#[test]
fn routes_match_the_reference_stack() {
    compare(false);
}

#[test]
fn remote_card_legs_match_the_local_reference() {
    compare(true);
}
