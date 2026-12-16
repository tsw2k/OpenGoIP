//! The authority's answers inside the agent.
//!
//! `LocalAuthority` gives the listener the configured credential table and an in-memory
//! store: registrations, the TCP connection that registered each endpoint, the bank slot
//! that each connection holds, and the last registration time for the UDP check.
//! `LocalControl` answers the relay: a configured binding, or one the authority holds for
//! this node, is authorized; the card start and reset fences are kept by the relay alone.
//! A card leg is accepted for its signed grant under the authority's published keys
//! (NL-17), or, without an authority, when a `[card]` section names its gateway node, bank
//! wire id and grant. `Opener` opens the bindings when their devices are registered and
//! free; with an authority it also registers the node, sends heartbeats, refreshes the
//! grant keys and the bindings, asks the authority for the generation and grant of
//! every `OPEN`, and renews the grant of each live card leg when half of its lifetime has
//! passed, sending it to the card device end as `GRANT` (NL-22). Each heartbeat reports the
//! last `PING` round trip of every active channel, by which the authority chooses the
//! transit node of a binding's next generation among its candidates (NL-10). At the card device end
//! `LocalControl` checks each leg's grant again at every route check: past `not_after` it
//! has expired, and a grant whose key the authority no longer publishes is revoked.
//!
//! With an authority, `LocalControl` also keeps the relay's leg records (`legs::LegBook`,
//! NL-39), and the authority thread reports them every `legs::REPORT_SECONDS` (NL-40).
//!
//! Records go to standard error as one line each, `event key=value ...`, for the
//! service manager's journal. Rejected packets are logged at most `REJECTED_PER_MINUTE`
//! times a minute; the rest are counted.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::admission::{Endpoint, Registry, Store};
use crate::authority::{Client, Error as AuthorityError, PeerList, RemoteBinding};
use crate::channel::Mesh;
use crate::config::{format_uuid, CardRule, Config};
use crate::grant::{self, PublishedKey};
use crate::legs::{self, LegBook, SharedLegs, REPORT_SECONDS};
use crate::listener::StartupIdentities;
use crate::node_link::{Direction, RouteDescriptor};
use crate::owner::Check;
use crate::relay::{
    path_limit, Binding, Control, GrantCheck, GrantEvent, PathEstimate, PathEvent, Profile, Record, Remote,
    TransitEvent,
};
use crate::server::{Authority, Shared};
use crate::sockets;
use crate::transport::md5;
use crate::wire::SignedFrame;

/// An endpoint counts as recently seen for the UDP check this long after it registered.
pub const RECENT_SECONDS: f64 = 120.0;
/// Rejected packets logged per minute.
pub const REJECTED_PER_MINUTE: u32 = 20;
/// How often the opener looks at the configured bindings.
pub const OPEN_INTERVAL_SECONDS: f64 = 1.0;
/// The longest pause between `OPEN`s of a remote binding whose leg does not come up.
pub const OPEN_BACKOFF_SECONDS: f64 = 60.0;
/// The pause before the next call after the authority failed, if shorter than the interval.
pub const AUTHORITY_RETRY_SECONDS: f64 = 5.0;

/// Write one record line to standard error.
pub fn log(event: &str, fields: &[(&str, &dyn std::fmt::Display)]) {
    let mut line = String::from(event);
    for (key, value) in fields {
        let _ = write!(line, " {key}={value}");
    }
    eprintln!("{line}");
}

struct Maybe<T>(Option<T>);

impl<T: std::fmt::Display> std::fmt::Display for Maybe<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => value.fmt(formatter),
            None => formatter.write_str("-"),
        }
    }
}

#[derive(Default)]
struct State {
    /// Generation to the TCP connection that registered it, and when.
    seen: HashMap<String, (Option<String>, f64)>,
    /// Bank generation to the connection whose slot record it is.
    banks: HashMap<String, Option<String>>,
    /// Start of the current minute of rejection logs, lines logged, lines suppressed.
    rejected: (f64, u32, u32),
}

/// The listener's credential table and store, from the configuration.
pub struct LocalAuthority {
    registry: Arc<Registry>,
    smbt32: Arc<HashSet<String>>,
    state: Arc<Mutex<State>>,
}

impl LocalAuthority {
    pub fn new(config: &Config) -> LocalAuthority {
        LocalAuthority {
            registry: Arc::new(config.registry.clone()),
            smbt32: Arc::new(config.smbt32.clone()),
            state: Arc::default(),
        }
    }

    fn store(&self, peer: SocketAddr) -> LocalStore {
        LocalStore { smbt32: Arc::clone(&self.smbt32), state: Arc::clone(&self.state), peer }
    }
}

impl Authority for LocalAuthority {
    type Store = LocalStore;

    fn registry(&self) -> Arc<Registry> {
        Arc::clone(&self.registry)
    }

    fn store(&self, _connection_id: &str, peer: SocketAddr) -> LocalStore {
        LocalAuthority::store(self, peer)
    }

    fn datagram_store(&self, peer: SocketAddr) -> LocalStore {
        LocalAuthority::store(self, peer)
    }
}

pub struct LocalStore {
    smbt32: Arc<HashSet<String>>,
    state: Arc<Mutex<State>>,
    peer: SocketAddr,
}

impl LocalStore {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Store for LocalStore {
    fn current(&self, _generation: &str) -> bool {
        // The table does not change while the agent runs.
        true
    }

    fn tcp_connection(&self, generation: &str) -> Option<String> {
        self.lock().seen.get(generation).and_then(|(connection, _)| connection.clone())
    }

    fn recently_seen(&self, generation: &str) -> bool {
        let now = sockets::now();
        self.lock().seen.get(generation).is_some_and(|(_, at)| now - at <= RECENT_SECONDS)
    }

    fn smbt32(&self, device_id: &str) -> bool {
        self.smbt32.contains(device_id)
    }

    fn bank_record(
        &mut self,
        endpoint: &Endpoint,
        _: &SignedFrame,
        connection: Option<&str>,
        established: bool,
    ) -> bool {
        let mut state = self.lock();
        let holder = state.banks.entry(endpoint.generation.clone()).or_insert(None);
        // A registration takes the slot record; a later frame of another connection is stale.
        if !established || holder.is_none() {
            *holder = connection.map(String::from);
            return true;
        }
        holder.as_deref() == connection
    }

    fn seen(&mut self, generation: &str, _command: u16, connection: Option<&str>) {
        let now = sockets::now();
        self.lock().seen.insert(generation.to_string(), (connection.map(String::from), now));
    }

    fn observe(
        &mut self,
        status: &'static str,
        device_id: &str,
        ordinal: u32,
        reason: Option<&'static str>,
        command: Option<u16>,
    ) {
        log(
            "device",
            &[
                ("status", &status),
                ("device", &device_id),
                ("ordinal", &ordinal),
                ("reason", &Maybe(reason)),
                ("command", &Maybe(command)),
                ("peer", &self.peer),
            ],
        );
    }

    fn save_imei(&mut self, endpoint: &Endpoint, value: &str) {
        log(
            "imei",
            &[("device", &endpoint.device_id), ("ordinal", &endpoint.ordinal), ("imei", &value.escape_default())],
        );
    }

    fn rejected(&mut self, reason: &'static str, wire_id: Option<u32>, role: Option<u16>, command: Option<u16>) {
        let now = sockets::now();
        let suppressed = {
            let mut state = self.lock();
            let (start, logged, suppressed) = &mut state.rejected;
            let mut earlier = 0;
            if now - *start >= 60.0 {
                earlier = *suppressed;
                *start = now;
                *logged = 0;
                *suppressed = 0;
            }
            if *logged >= REJECTED_PER_MINUTE {
                *suppressed += 1;
                return;
            }
            *logged += 1;
            earlier
        };
        if suppressed > 0 {
            log("rejected_suppressed", &[("count", &suppressed)]);
        }
        log(
            "rejected",
            &[
                ("reason", &reason),
                ("wire", &Maybe(wire_id)),
                ("role", &Maybe(role)),
                ("command", &Maybe(command)),
                ("peer", &self.peer),
            ],
        );
    }

    fn startup_identities(&mut self, generation: &str, identities: &StartupIdentities) {
        let present: Vec<&str> = [("atr", identities.atr.is_some()), ("iccid", identities.iccid.is_some())]
            .into_iter()
            .chain([("imsi", identities.imsi.is_some())])
            .filter_map(|(name, present)| present.then_some(name))
            .collect();
        log("startup_identities", &[("generation", &generation), ("reported", &present.join(","))]);
    }
}

/// What the authority last published to this node: the grant keys, and the ids of the
/// bindings it holds for this node as gateway node.
#[derive(Debug, Default)]
pub struct Granted {
    pub keys: Vec<PublishedKey>,
    pub bindings: HashSet<String>,
}

pub type SharedGranted = Arc<Mutex<Granted>>;

/// The bindings and the peers of the last good refresh, until the opener takes them.
type Latest = Arc<Mutex<Option<Vec<RemoteBinding>>>>;
type LatestPeers = Arc<Mutex<Option<PeerList>>>;
/// The last `PING` round trip of each active channel in microseconds, for the heartbeat.
type ChannelReport = Arc<Mutex<Vec<([u8; 16], u32)>>>;

fn granted(shared: &SharedGranted) -> MutexGuard<'_, Granted> {
    shared.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The relay's authority answers.
pub struct LocalControl {
    node: [u8; 16],
    bindings: HashSet<String>,
    cards: Vec<CardRule>,
    /// Set when the node has an authority.
    granted: Option<SharedGranted>,
    /// The leg records for the authority, when the node has one.
    legs: Option<SharedLegs>,
}

/// The wall clock in Unix seconds, for leg records.
pub fn unix_seconds() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0.0, |since| since.as_secs_f64())
}

impl LocalControl {
    pub fn new(config: &Config, granted: Option<SharedGranted>) -> LocalControl {
        LocalControl {
            node: config.node,
            bindings: config.bindings.iter().map(|item| item.binding.id.clone()).collect(),
            cards: config.cards.clone(),
            granted,
            legs: None,
        }
    }

    /// Keep the relay's leg records in `legs` (`Opener::legs`).
    pub fn with_legs(mut self, legs: Option<SharedLegs>) -> LocalControl {
        self.legs = legs;
        self
    }

    fn signed_leg(
        &self,
        shared: &SharedGranted,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        raw: &[u8],
        toward: Direction,
    ) -> Result<Profile, &'static str> {
        let keys = granted(shared).keys.clone();
        let check = grant::Check {
            descriptor,
            route_id,
            generation,
            keys: &keys,
            receiver: &self.node,
            now: grant::unix_now(),
            toward,
        };
        let grant = check.verify(raw)?;
        Ok(Profile { ghsfvt_long: grant.ghsfvt_long(), require_bank_atr: grant.require_bank_atr() })
    }

    /// The profile of a card leg's grant: signed, or, without an authority, a `[card]` rule.
    fn leg_grant_profile(
        &self,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
    ) -> Result<Profile, &'static str> {
        match &self.granted {
            // The grant check also accepts the transit node; a card leg is the SIM node's.
            Some(_) if descriptor.sim_node != self.node => Err("not_sim_node"),
            Some(shared) => self.signed_leg(shared, route_id, generation, descriptor, grant, Direction::Card),
            None => (self.cards.iter())
                .find(|card| {
                    card.gateway_node == descriptor.gateway_node
                        && card.bank_wire == descriptor.sim_wire_id
                        && card.grant == grant
                })
                .map(|card| card.profile.clone())
                .ok_or("no_card_rule"),
        }
    }
}

impl Control for LocalControl {
    fn check(&mut self, binding: &str) -> Check {
        let granted = self.granted.as_ref().is_some_and(|shared| granted(shared).bindings.contains(binding));
        if granted || self.bindings.contains(binding) {
            Check::Ready
        } else {
            Check::Revoked
        }
    }

    fn card_started(&mut self, _binding: &str) -> bool {
        true
    }

    fn reset_saved(&mut self, _binding: &str) -> bool {
        true
    }

    fn route_closed(&mut self, binding: &str, notify_bank_loss: bool, idle_binding: bool) -> bool {
        log("route_closed", &[("binding", &binding), ("bank_lost", &notify_bank_loss), ("idle", &idle_binding)]);
        notify_bank_loss
    }

    fn leg_profile(
        &mut self,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
    ) -> Option<Profile> {
        let outcome = self.leg_grant_profile(route_id, generation, descriptor, grant);
        if let Err(reason) = outcome {
            log(
                "leg_refused",
                &[
                    ("route", &route_id),
                    ("generation", &generation),
                    ("gateway", &format_uuid(&descriptor.gateway_node)),
                    ("bank_wire", &descriptor.sim_wire_id),
                    ("reason", &reason),
                ],
            );
        }
        outcome.ok()
    }

    fn leg_grant(
        &mut self,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
        profile: &Profile,
    ) -> GrantCheck {
        match self.leg_grant_profile(route_id, generation, descriptor, grant) {
            Ok(found) if found == *profile => GrantCheck::Valid,
            Ok(_) => GrantCheck::Invalid,
            Err("expired") => GrantCheck::Expired,
            Err("unknown_key") => GrantCheck::Revoked,
            Err(_) => GrantCheck::Invalid,
        }
    }

    fn transit_grant(
        &mut self,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
        toward: Direction,
    ) -> Result<(), &'static str> {
        // Without an authority there are no grant keys to check a transit grant with.
        let Some(shared) = &self.granted else { return Err("no_authority") };
        if descriptor.transit_node != Some(self.node) {
            return Err("not_transit");
        }
        self.signed_leg(shared, route_id, generation, descriptor, grant, toward).map(|_| ())
    }

    fn record(&mut self, record: Record) {
        match record {
            Record::Event { connection, role, wire_id, command, reason, result } => log(
                "relay",
                &[
                    ("reason", &reason),
                    ("result", &result),
                    ("command", &Maybe(command)),
                    ("role", &role),
                    ("wire", &wire_id),
                    ("connection", &connection),
                ],
            ),
            // Card trace entries stay in the relay's bounded diagnostics.
            Record::Trace { .. } => {}
            Record::Closed { connection, device_id, ordinal, role, wire_id, observed, reason, .. } => {
                let observed: Vec<&str> = observed.iter().map(|(name, _)| *name).collect();
                log(
                    "session_closed",
                    &[
                        ("device", &device_id),
                        ("ordinal", &ordinal),
                        ("role", &role),
                        ("wire", &wire_id),
                        ("reason", &reason),
                        ("observed", &observed.join(",")),
                        ("connection", &connection),
                    ],
                );
            }
            Record::LegOpened { connection, route_id, generation } => {
                log("leg_opened", &[("route", &route_id), ("generation", &generation), ("connection", &connection)])
            }
            Record::LegClosed { route_id, generation, observed, reason } => {
                let observed: Vec<&str> = observed.iter().map(|(name, _)| *name).collect();
                log(
                    "leg_closed",
                    &[
                        ("route", &route_id),
                        ("generation", &generation),
                        ("reason", &Maybe(reason)),
                        ("observed", &observed.join(",")),
                    ],
                );
            }
            Record::Leg { role, route_id, generation, event } => {
                if let legs::Event::Closed(end) = &event {
                    log(
                        "leg_finished",
                        &[
                            ("route", &route_id),
                            ("generation", &generation),
                            ("role", &role.name()),
                            ("by", &end.by),
                            ("reason", &end.reason),
                        ],
                    );
                }
                if let Some(book) = &self.legs {
                    legs::lock(book).record(role, route_id, generation, event, unix_seconds());
                }
            }
            Record::LegRefused { route_id, generation, gateway, bank_wire, reason } => log(
                "leg_refused",
                &[
                    ("route", &route_id),
                    ("generation", &generation),
                    ("gateway", &format_uuid(&gateway)),
                    ("bank_wire", &bank_wire),
                    ("reason", &reason),
                ],
            ),
            Record::Transit { route_id, generation, event } => match event {
                TransitEvent::Opened => log("transit_opened", &[("route", &route_id), ("generation", &generation)]),
                TransitEvent::Refused(reason) => {
                    log("transit_refused", &[("route", &route_id), ("generation", &generation), ("reason", &reason)])
                }
                TransitEvent::Closed(reason) => {
                    log("transit_closed", &[("route", &route_id), ("generation", &generation), ("reason", &reason)])
                }
            },
            Record::LegGrant { route_id, generation, event } => match event {
                GrantEvent::Renewed => log("grant_renewed", &[("route", &route_id), ("generation", &generation)]),
                GrantEvent::Draining => log("leg_draining", &[("route", &route_id), ("generation", &generation)]),
                GrantEvent::Ended(reason) => {
                    log("leg_ended", &[("route", &route_id), ("generation", &generation), ("reason", &reason)])
                }
            },
            Record::Path { route_id, generation, event } => {
                let (name, cause, estimate) = match event {
                    PathEvent::Measured(estimate) => ("route_path", None, estimate),
                    PathEvent::Degraded { cause, estimate } => ("route_degraded", Some(cause), estimate),
                };
                let PathEstimate { rtt_us, rttvar_us, samples, lost, limit_us } = estimate;
                let ms = |micros: u64| format!("{:.1}", micros as f64 / 1000.0);
                let (rtt, rttvar, limit) = (ms(rtt_us), ms(rttvar_us), ms(limit_us));
                let mut fields: Vec<(&str, &dyn std::fmt::Display)> =
                    vec![("route", &route_id), ("generation", &generation)];
                if let Some(cause) = &cause {
                    fields.push(("cause", cause));
                }
                fields.extend([
                    ("rtt_ms", &rtt as &dyn std::fmt::Display),
                    ("rttvar_ms", &rttvar),
                    ("samples", &samples),
                    ("lost", &lost),
                    ("limit_ms", &limit),
                ]);
                log(name, &fields);
            }
        }
    }
}

/// A stable non-zero UUID for a part of a binding that the configuration does not name.
fn derived_uuid(binding: &str, part: &str) -> [u8; 16] {
    let mut uuid = md5(format!("{part}:{binding}").as_bytes());
    uuid[0] |= 1;
    uuid
}

/// Where a binding's leg comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Plan {
    /// Line and bank slot on this node.
    Local,
    /// A remote bank slot from the file: shared-text grant, generation from the epoch.
    Static { sim_node: [u8; 16], route_id: u64, grant: Vec<u8> },
    /// A binding the authority holds: it assigns every generation and signs its grant, and
    /// chooses the transit node of each generation among `candidates` (NL-10).
    Authority { route_id: u64, descriptor: RouteDescriptor, candidates: Vec<[u8; 16]> },
}

struct Attempt {
    binding: Binding,
    plan: Plan,
    /// Generations used by this process for a static remote binding.
    count: u32,
    pending: bool,
    delay: f64,
    next: f64,
    exhausted: bool,
    /// The generation of the last authority `OPEN`, and when to renew its grant (Unix time).
    lease: Option<(u32, i64)>,
    /// Why the path admission refuses the next `OPEN`, as last logged.
    refused: Option<&'static str>,
}

impl Attempt {
    fn new(binding: Binding, plan: Plan) -> Attempt {
        let delay = OPEN_INTERVAL_SECONDS;
        let lease = None;
        Attempt { binding, plan, count: 0, pending: false, delay, next: 0.0, exhausted: false, lease, refused: None }
    }
}

/// The last `PING` round trip of each active channel that has one, in microseconds, as the
/// heartbeat reports it (NL-27).
pub fn channel_report(mesh: &Mesh) -> Vec<([u8; 16], u32)> {
    (mesh.channels().into_iter())
        .filter(|channel| channel.active)
        .filter_map(|channel| Some((channel.peer, (channel.rtt? * 1e6).round().min(REPORTED_RTT_MAX_US) as u32)))
        .collect()
}

/// The highest RTT a channel report carries: a minute, in microseconds.
pub const REPORTED_RTT_MAX_US: f64 = 60_000_000.0;

/// When to renew a grant that ends at `not_after`: once half of what is left has passed.
fn renewal_time(not_after: i64) -> i64 {
    let now = grant::unix_now();
    now + (not_after - now).max(0) / 2
}

/// The node's side of the control plane, run on its own thread so that a slow or
/// unreachable authority never holds up the opener or the channel log.
struct Refresh {
    client: Client,
    epoch: u32,
    interval: f64,
    listen: Option<u16>,
    granted: SharedGranted,
    latest: Latest,
    peers: LatestPeers,
    channels: ChannelReport,
    legs: SharedLegs,
    stop: Arc<AtomicBool>,
}

impl Refresh {
    /// Report the leg records the authority has not taken (NL-40) and log what it refused
    /// and what failed. A failed call leaves the records for the next report.
    fn report_legs(&self) {
        let pass = legs::report(&self.legs, |items| {
            self.client.report_legs(self.epoch, items).map(|reported| reported.refused)
        });
        if pass.dropped > 0 {
            log("leg_records_dropped", &[("count", &pass.dropped)]);
        }
        for (item, error) in &pass.refused {
            log(
                "leg_report_refused",
                &[
                    ("route", &item["route_id"]),
                    ("generation", &item["generation"]),
                    ("role", &item["role"].as_str().unwrap_or_default()),
                    ("error", error),
                ],
            );
        }
        if let Some(error) = pass.failed {
            log("leg_report_failed", &[("error", &error)]);
        }
    }

    /// Register or send a heartbeat, then refresh the grant keys, the bindings and the peers.
    fn round(&self, registered: &mut bool) -> Result<(), AuthorityError> {
        if *registered {
            let channels = self.channels.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
            if let Err(error) = self.client.heartbeat(self.epoch, &channels) {
                // 409: the authority has another epoch for this node; register again.
                *registered = !matches!(error, AuthorityError::Refused { status: 409, .. });
                return Err(error);
            }
        } else {
            self.client.register(self.epoch, self.listen, 0)?;
            *registered = true;
            log("authority_registered", &[("epoch", &self.epoch)]);
        }
        let keys = self.client.grant_keys()?;
        let bindings = self.client.bindings()?;
        let peers = self.client.peers()?;
        let mut granted = granted(&self.granted);
        if granted.keys != keys {
            let ids: Vec<String> =
                keys.iter().map(|key| key.key_id.iter().map(|b| format!("{b:02x}")).collect()).collect();
            log("grant_keys", &[("keys", &ids.join(","))]);
            granted.keys = keys;
        }
        drop(granted);
        *self.latest.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(bindings);
        *self.peers.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(peers);
        Ok(())
    }

    fn run(self) {
        let mut registered = false;
        let mut report_at = 0.0;
        while !self.stop.load(Ordering::SeqCst) {
            let pause = match self.round(&mut registered) {
                Ok(()) => self.interval,
                Err(error) => {
                    log("authority_failed", &[("error", &error)]);
                    self.interval.min(AUTHORITY_RETRY_SECONDS)
                }
            };
            let until = sockets::now() + pause;
            while !self.stop.load(Ordering::SeqCst) && sockets::now() < until {
                // The leg records go between the rounds, once the authority has this epoch.
                if registered && sockets::now() >= report_at {
                    report_at = sockets::now() + REPORT_SECONDS;
                    self.report_legs();
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        // What ended since the last report goes before the process does; a leg still open
        // stays open at the authority until this node registers again (NL-40).
        if registered {
            self.report_legs();
        }
    }
}

/// Opens the bindings. A static remote binding's generation is `epoch << 16 | n` for its
/// n-th `OPEN` in this process: strictly increasing within the process, and above every
/// generation of earlier processes, whose epochs were lower. A binding of the authority
/// gets each generation from the authority.
pub struct Opener {
    node: [u8; 16],
    epoch: u32,
    attempts: Vec<Attempt>,
    connected: HashSet<[u8; 16]>,
    /// The control plane: the client for `OPEN`s, and the refresh thread until it starts.
    authority: Option<(Client, SharedGranted, Latest)>,
    peers: LatestPeers,
    channels: ChannelReport,
    sync: Option<Refresh>,
    thread: Option<std::thread::JoinHandle<()>>,
    legs: Option<SharedLegs>,
    stop: Arc<AtomicBool>,
}

impl Opener {
    pub fn new(config: &Config, epoch: u32) -> Result<Opener, String> {
        if epoch > 0xFFFF && config.bindings.iter().any(|item| item.remote.is_some()) {
            return Err(format!("epoch {epoch} leaves no room for static route generations"));
        }
        let attempts = (config.bindings.iter())
            .map(|item| {
                let plan = match &item.remote {
                    None => Plan::Local,
                    Some(remote) => Plan::Static {
                        sim_node: remote.sim_node,
                        route_id: remote.route_id,
                        grant: remote.grant.clone(),
                    },
                };
                Attempt::new(item.binding.clone(), plan)
            })
            .collect();
        let stop = Arc::new(AtomicBool::new(false));
        let (mut authority, mut sync, mut legs, peers) = (None, None, None, LatestPeers::default());
        let channels = ChannelReport::default();
        if let Some(settings) = &config.authority {
            let client = Client::new(settings.address, settings.source, config.node);
            let (granted, latest) = (SharedGranted::default(), Arc::default());
            authority = Some((client.clone(), Arc::clone(&granted), Arc::clone(&latest)));
            let book = LegBook::shared(epoch);
            legs = Some(Arc::clone(&book));
            sync = Some(Refresh {
                client,
                epoch,
                interval: settings.interval,
                listen: config.channels.as_ref().and_then(|channels| channels.listen),
                granted,
                latest,
                peers: Arc::clone(&peers),
                channels: Arc::clone(&channels),
                legs: book,
                stop: Arc::clone(&stop),
            });
        }
        let connected = HashSet::new();
        let thread = None;
        Ok(Opener {
            node: config.node,
            epoch,
            attempts,
            connected,
            authority,
            peers,
            channels,
            sync,
            thread,
            legs,
            stop,
        })
    }

    /// Start the refresh thread of the control plane, if the node has an authority.
    pub fn start(&mut self) -> std::io::Result<()> {
        if let Some(sync) = self.sync.take() {
            self.thread = Some(std::thread::Builder::new().name("authority".into()).spawn(move || sync.run())?);
        }
        Ok(())
    }

    /// End the refresh thread at its next pause, after its last leg report.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// The leg records the authority thread reports, for the relay's `LocalControl`; None
    /// without an authority.
    pub fn legs(&self) -> Option<SharedLegs> {
        self.legs.clone()
    }

    /// What the authority published, for the relay's `LocalControl`; None without an authority.
    pub fn granted(&self) -> Option<SharedGranted> {
        self.authority.as_ref().map(|(_, granted, _)| Arc::clone(granted))
    }

    /// The peers of the last good refresh, once; None without a new refresh or an authority.
    pub fn take_peers(&self) -> Option<PeerList> {
        self.peers.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take()
    }

    fn static_binding(&self, attempt: &Attempt) -> Binding {
        let mut binding = attempt.binding.clone();
        if let Plan::Static { sim_node, route_id, grant } = &attempt.plan {
            binding.remote = Some(Remote {
                route_id: *route_id,
                generation: (self.epoch << 16) | (attempt.count + 1),
                descriptor: RouteDescriptor {
                    gateway_node: self.node,
                    gateway_line: derived_uuid(&binding.id, "line"),
                    gateway_wire_id: binding.line_wire,
                    sim_node: *sim_node,
                    sim_source: derived_uuid(&binding.id, "source"),
                    sim_wire_id: binding.bank_wire,
                    source_kind: 1,
                    transit_node: None,
                },
                grant: grant.clone(),
            });
        }
        binding
    }

    /// One look at the authority's latest bindings, at every binding, and at the channels
    /// for the log.
    pub fn pass<C: Control>(&mut self, relay: &Shared<C, Mesh>, mesh: &Mesh, now: f64) {
        self.log_channels(mesh);
        *self.channels.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = channel_report(mesh);
        let latest = self.authority.as_ref().and_then(|(_, _, latest)| latest.lock().ok()?.take());
        if let Some(bindings) = latest {
            self.reconcile(bindings);
        }
        for index in 0..self.attempts.len() {
            let attempt = &self.attempts[index];
            // The nodes the leg's envelopes may go to: the transit candidates when the binding
            // has any, otherwise the SIM node.
            let (route_id, next_hops) = match &attempt.plan {
                Plan::Local => {
                    // A local route needs no generation; `open` declines while one is open.
                    if relay.lock().open(&attempt.binding, now) {
                        log("route_opened", &[("binding", &attempt.binding.id)]);
                    }
                    continue;
                }
                Plan::Static { route_id, sim_node, .. } => (*route_id, vec![*sim_node]),
                Plan::Authority { route_id, descriptor, candidates } if candidates.is_empty() => {
                    (*route_id, vec![descriptor.sim_node])
                }
                Plan::Authority { route_id, candidates, .. } => (*route_id, candidates.clone()),
            };
            let reachable: Vec<&[u8; 16]> = next_hops.iter().filter(|hop| mesh.connected(hop)).collect();
            if attempt.exhausted || reachable.is_empty() {
                continue;
            }
            let live = relay.lock().leg_live(route_id);
            let attempt = &mut self.attempts[index];
            if live {
                (attempt.pending, attempt.delay) = (false, OPEN_INTERVAL_SECONDS);
                self.renew(index, relay);
                continue;
            }
            if attempt.pending {
                // The last OPEN did not bring the leg up: wait longer before the next one.
                attempt.pending = false;
                attempt.delay = (attempt.delay * 2.0).min(OPEN_BACKOFF_SECONDS);
                attempt.next = now + attempt.delay;
            }
            if now < attempt.next {
                continue;
            }
            if !relay.lock().line_free(attempt.binding.line_wire) {
                // `open` would decline: no generation is asked for or used up.
                continue;
            }
            // Path admission (NL-23): not while the route's last path degraded recently, nor
            // while the channel to every reachable next hop alone is as slow as the binding's
            // limit.
            let limit = path_limit(attempt.binding.rtt_limit_ms);
            let refusal = if relay.lock().path_held(route_id, now) {
                Some("degraded")
            } else if reachable.iter().all(|hop| mesh.rtt(hop).is_some_and(|rtt| rtt >= limit)) {
                Some("channel_rtt")
            } else {
                None
            };
            if refusal != attempt.refused {
                attempt.refused = refusal;
                let binding = &attempt.binding.id;
                match refusal {
                    Some(reason) => {
                        log("route_refused", &[("binding", binding), ("route", &route_id), ("reason", &reason)])
                    }
                    None => log("route_admitted", &[("binding", binding), ("route", &route_id)]),
                }
            }
            if refusal.is_some() {
                continue;
            }
            let binding = match &attempt.plan {
                Plan::Authority { descriptor, candidates, .. } => {
                    let mut descriptor = descriptor.clone();
                    let opened = match self.authority.as_ref().map(|(client, ..)| client.open(route_id, self.epoch)) {
                        Some(Ok(opened)) => opened,
                        Some(Err(error)) => {
                            log(
                                "route_open_refused",
                                &[("binding", &attempt.binding.id), ("route", &route_id), ("error", &error)],
                            );
                            attempt.pending = true;
                            continue;
                        }
                        None => continue,
                    };
                    // The grant signs the transit node of this generation: one of the
                    // candidates, or none for a direct binding.
                    let chosen = match opened.transit_node {
                        None => candidates.is_empty(),
                        Some(node) => candidates.contains(&node),
                    };
                    if !chosen {
                        let error = "invalid reply: transit_node";
                        log(
                            "route_open_refused",
                            &[("binding", &attempt.binding.id), ("route", &route_id), ("error", &error)],
                        );
                        attempt.pending = true;
                        continue;
                    }
                    descriptor.transit_node = opened.transit_node;
                    attempt.lease = Some((opened.generation, renewal_time(opened.not_after)));
                    let mut binding = attempt.binding.clone();
                    binding.remote =
                        Some(Remote { route_id, generation: opened.generation, descriptor, grant: opened.grant });
                    binding
                }
                _ => {
                    if attempt.count == 0xFFFF {
                        attempt.exhausted = true;
                        log("route_generations_exhausted", &[("binding", &attempt.binding.id)]);
                        continue;
                    }
                    self.static_binding(&self.attempts[index])
                }
            };
            let generation = binding.remote.as_ref().map_or(0, |remote| remote.generation);
            let transit = binding.remote.as_ref().and_then(|remote| remote.descriptor.transit_node);
            let attempt = &mut self.attempts[index];
            if relay.lock().open(&binding, now) {
                attempt.pending = true;
                if matches!(attempt.plan, Plan::Static { .. }) {
                    attempt.count += 1;
                }
                let mut fields: Vec<(&str, &dyn std::fmt::Display)> =
                    vec![("binding", &binding.id), ("route", &route_id), ("generation", &generation)];
                let transit = transit.map(|node| format_uuid(&node));
                if let Some(transit) = &transit {
                    fields.push(("transit", transit));
                }
                log("route_opened", &fields);
            } else if matches!(attempt.plan, Plan::Authority { .. }) {
                // The generation is used up although the `OPEN` found no channel to its next
                // hop: wait before asking for another.
                attempt.pending = true;
                let transit = transit.map_or_else(|| "-".to_string(), |node| format_uuid(&node));
                let fields: [(&str, &dyn std::fmt::Display); 4] = [
                    ("binding", &binding.id),
                    ("route", &route_id),
                    ("generation", &generation),
                    ("transit", &transit),
                ];
                log("route_open_unsent", &fields);
            }
        }
    }

    /// Renew the grant of attempt `index`'s live card leg when it is due, and send it as
    /// `GRANT`. A refusal stops the renewals of that generation: the card device end then
    /// lets the grant expire and closes the leg (NL-22).
    fn renew<C: Control>(&mut self, index: usize, relay: &Shared<C, Mesh>) {
        let attempt = &mut self.attempts[index];
        let (Plan::Authority { route_id, .. }, Some((generation, renew_at))) = (&attempt.plan, attempt.lease.as_mut())
        else {
            return;
        };
        let (route_id, generation, now) = (*route_id, *generation, grant::unix_now());
        let Some((client, ..)) = &self.authority else { return };
        if now < *renew_at {
            return;
        }
        match client.renew(route_id, generation, self.epoch) {
            Ok(renewed) => {
                *renew_at = renewal_time(renewed.not_after);
                if relay.lock().renew_leg(route_id, generation, &renewed.grant) {
                    let fields: [(&str, &dyn std::fmt::Display); 3] =
                        [("route", &route_id), ("generation", &generation), ("not_after", &renewed.not_after)];
                    log("grant_renewal", &fields);
                }
            }
            Err(error) => {
                let refused = matches!(error, AuthorityError::Refused { status: 403 | 404 | 409, .. });
                *renew_at = if refused { i64::MAX } else { now + AUTHORITY_RETRY_SECONDS as i64 };
                let event = if refused { "grant_renewal_refused" } else { "grant_renewal_failed" };
                log(event, &[("route", &route_id), ("generation", &generation), ("error", &error)]);
            }
        }
    }

    /// Follow the authority's bindings: add new ones, drop released ones.
    fn reconcile(&mut self, bindings: Vec<RemoteBinding>) {
        let wanted: HashMap<u64, &RemoteBinding> = bindings.iter().map(|item| (item.route_id, item)).collect();
        self.attempts.retain(|attempt| {
            let Plan::Authority { route_id, descriptor, candidates } = &attempt.plan else { return true };
            // The transit node may change with each generation; the candidates may not.
            let keep = wanted.get(route_id).is_some_and(|item| {
                RouteDescriptor { transit_node: None, ..item.descriptor.clone() }
                    == RouteDescriptor { transit_node: None, ..descriptor.clone() }
                    && item.transit_candidates == *candidates
                    && item.name == attempt.binding.id
                    && item.ghsfvt_long == attempt.binding.ghsfvt_long
                    && item.require_bank_atr == attempt.binding.require_bank_atr
                    && item.rtt_limit_ms == attempt.binding.rtt_limit_ms
            });
            if !keep {
                log("binding_released", &[("binding", &attempt.binding.id), ("route", route_id)]);
            }
            keep
        });
        for item in bindings {
            let known = self.attempts.iter().any(|attempt| match &attempt.plan {
                Plan::Authority { route_id, .. } => *route_id == item.route_id,
                _ => false,
            });
            if known {
                continue;
            }
            if self.attempts.iter().any(|attempt| attempt.binding.id == item.name) {
                log("binding_conflict", &[("binding", &item.name), ("route", &item.route_id)]);
                continue;
            }
            log("binding_added", &[("binding", &item.name), ("route", &item.route_id)]);
            let binding = Binding {
                id: item.name,
                line_wire: item.descriptor.gateway_wire_id,
                bank_wire: item.descriptor.sim_wire_id,
                ghsfvt_long: item.ghsfvt_long,
                require_bank_atr: item.require_bank_atr,
                restart_after_peer: false,
                authorized: true,
                remote: None,
                rtt_limit_ms: item.rtt_limit_ms,
            };
            let plan = Plan::Authority {
                route_id: item.route_id,
                descriptor: item.descriptor,
                candidates: item.transit_candidates,
            };
            self.attempts.push(Attempt::new(binding, plan));
        }
        if let Some((_, shared, _)) = &self.authority {
            granted(shared).bindings = (self.attempts.iter())
                .filter(|attempt| matches!(attempt.plan, Plan::Authority { .. }))
                .map(|attempt| attempt.binding.id.clone())
                .collect();
        }
    }

    fn log_channels(&mut self, mesh: &Mesh) {
        let now: HashSet<[u8; 16]> =
            mesh.channels().into_iter().filter(|channel| channel.active).map(|channel| channel.peer).collect();
        for peer in now.difference(&self.connected) {
            log("channel_up", &[("peer", &format_uuid(peer))]);
        }
        for peer in self.connected.difference(&now) {
            let closed = mesh.closed().into_iter().rev().find(|closed| closed.peer == *peer);
            let reason = closed.map_or("unknown", |closed| closed.reason);
            log("channel_down", &[("peer", &format_uuid(peer)), ("reason", &reason)]);
        }
        self.connected = now;
    }
}
