//! The authority's part played from the configuration file, until the agent has its
//! authority client.
//!
//! `LocalAuthority` gives the listener the configured credential table and an in-memory
//! store: registrations, the TCP connection that registered each endpoint, the bank slot
//! that each connection holds, and the last registration time for the UDP check.
//! `LocalControl` answers the relay: a configured binding is authorized; the card start
//! and reset fences are kept by the relay alone; a card leg is accepted when a `[card]`
//! section names its gateway node, bank wire id and grant. `Opener` opens every configured
//! binding when its devices are registered and free.
//!
//! Records go to standard error as one line each, `event key=value ...`, for the
//! service manager's journal. Rejected packets are logged at most `REJECTED_PER_MINUTE`
//! times a minute; the rest are counted.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::admission::{Endpoint, Registry, Store};
use crate::channel::Mesh;
use crate::config::{format_uuid, CardRule, Config, StaticBinding};
use crate::listener::StartupIdentities;
use crate::node_link::RouteDescriptor;
use crate::owner::Check;
use crate::relay::{Binding, Control, Profile, Record, Remote};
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

/// The relay's authority answers, from the configuration.
pub struct LocalControl {
    bindings: HashSet<String>,
    cards: Vec<CardRule>,
}

impl LocalControl {
    pub fn new(config: &Config) -> LocalControl {
        LocalControl {
            bindings: config.bindings.iter().map(|item| item.binding.id.clone()).collect(),
            cards: config.cards.clone(),
        }
    }
}

impl Control for LocalControl {
    fn check(&mut self, binding: &str) -> Check {
        if self.bindings.contains(binding) {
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

    fn leg_profile(&mut self, descriptor: &RouteDescriptor, grant: &[u8]) -> Option<Profile> {
        let rule = self.cards.iter().find(|card| {
            card.gateway_node == descriptor.gateway_node
                && card.bank_wire == descriptor.sim_wire_id
                && card.grant == grant
        });
        if rule.is_none() {
            log(
                "leg_refused",
                &[("gateway", &format_uuid(&descriptor.gateway_node)), ("bank_wire", &descriptor.sim_wire_id)],
            );
        }
        rule.map(|card| card.profile.clone())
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
        }
    }
}

/// A stable non-zero UUID for a part of a binding that the configuration does not name.
fn derived_uuid(binding: &str, part: &str) -> [u8; 16] {
    let mut uuid = md5(format!("{part}:{binding}").as_bytes());
    uuid[0] |= 1;
    uuid
}

struct Attempt {
    item: StaticBinding,
    /// Generations used by this process for a remote binding.
    count: u32,
    pending: bool,
    delay: f64,
    next: f64,
    exhausted: bool,
}

/// Opens the configured bindings. A remote binding's generation is
/// `epoch << 16 | n` for its n-th `OPEN` in this process: strictly increasing within the
/// process, and above every generation of earlier processes, whose epochs were lower.
pub struct Opener {
    node: [u8; 16],
    epoch: u32,
    attempts: Vec<Attempt>,
    connected: HashSet<[u8; 16]>,
}

impl Opener {
    pub fn new(config: &Config, epoch: u32) -> Result<Opener, String> {
        if epoch > 0xFFFF && config.bindings.iter().any(|item| item.remote.is_some()) {
            return Err(format!("epoch {epoch} leaves no room for static route generations"));
        }
        let attempts = (config.bindings.iter().cloned())
            .map(|item| Attempt {
                item,
                count: 0,
                pending: false,
                delay: OPEN_INTERVAL_SECONDS,
                next: 0.0,
                exhausted: false,
            })
            .collect();
        Ok(Opener { node: config.node, epoch, attempts, connected: HashSet::new() })
    }

    fn binding(&self, attempt: &Attempt) -> Binding {
        let mut binding = attempt.item.binding.clone();
        if let Some(remote) = &attempt.item.remote {
            binding.remote = Some(Remote {
                route_id: remote.route_id,
                generation: (self.epoch << 16) | (attempt.count + 1),
                descriptor: RouteDescriptor {
                    gateway_node: self.node,
                    gateway_line: derived_uuid(&binding.id, "line"),
                    gateway_wire_id: binding.line_wire,
                    sim_node: remote.sim_node,
                    sim_source: derived_uuid(&binding.id, "source"),
                    sim_wire_id: binding.bank_wire,
                    source_kind: 1,
                    transit_node: None,
                },
                grant: remote.grant.clone(),
            });
        }
        binding
    }

    /// One look at every binding, and at the channels for the log.
    pub fn pass<C: Control>(&mut self, relay: &Shared<C, Mesh>, mesh: &Mesh, now: f64) {
        self.log_channels(mesh);
        for index in 0..self.attempts.len() {
            let attempt = &self.attempts[index];
            let remote = attempt.item.remote.as_ref().map(|remote| (remote.route_id, remote.sim_node));
            let Some((route_id, sim_node)) = remote else {
                // A local route needs no generation; `open` declines while one is open.
                let binding = self.binding(attempt);
                if relay.lock().open(&binding, now) {
                    log("route_opened", &[("binding", &binding.id)]);
                }
                continue;
            };
            if attempt.exhausted || !mesh.connected(&sim_node) {
                continue;
            }
            let live = relay.lock().leg_live(route_id);
            let attempt = &mut self.attempts[index];
            if live {
                (attempt.pending, attempt.delay) = (false, OPEN_INTERVAL_SECONDS);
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
            if attempt.count == 0xFFFF {
                attempt.exhausted = true;
                log("route_generations_exhausted", &[("binding", &attempt.item.binding.id)]);
                continue;
            }
            let binding = self.binding(&self.attempts[index]);
            if relay.lock().open(&binding, now) {
                let attempt = &mut self.attempts[index];
                attempt.pending = true;
                attempt.count += 1;
                let generation = binding.remote.as_ref().map_or(0, |remote| remote.generation);
                log("route_opened", &[("binding", &binding.id), ("route", &route_id), ("generation", &generation)]);
            }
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
