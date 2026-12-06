//! The route owner as the device listener calls it: `goipcontrol/native_sim_relay.py`
//! `NativeRelay` for routes whose line and bank slot both connect to this node.
//!
//! `Routes` keeps the registered sessions, one per line or bank slot wire id, and the open
//! routes between them. Each route runs the owner core (`owner::Owner`). Routes are opened
//! by the authority (`open`), not planned here; a frame that would start planning in the
//! Python relay becomes a `route_attach_requested` event. Database answers, route closes and
//! observations go through `Control`.
//!
//! Every connection gives the relay its socket's writing half as a `Port` (`accept`), so a
//! frame from the line can be written to the bank slot. The owner core counts the bytes it
//! wrote; TCP acknowledgement is asked of the socket in its own offsets, which also count
//! registration replies and transport encryption, so the relay maps one onto the other.

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::card_trace::Entry;
use crate::listener::{self, Session, Sink};
use crate::owner::{Check, Config, Oracle, Output, Owner, Side, ROUTE_AUTHORIZATION_SECONDS};
use crate::wire::{SignedFrame, BANK, MODULE};

/// Frames that start route planning in the Python relay (`ROUTE_DISCOVERY` with 50 and 200).
const ROUTE_REQUESTS: [u16; 8] = [1, 3, 101, 10, 76, 77, 50, 200];
/// Close reasons a bank slot keeps (`close_bank_slot`).
const BANK_REASONS: [&str; 4] =
    ["tcp_transport_timeout", "tcp_peer_reset", "bank_slot_idle_timeout", "sim_assignment_reconnect"];

/// The writing half of a device socket, shared with the relay.
pub trait Port: Sink {
    /// Bytes written to the socket so far by anyone.
    fn written(&self) -> u64;
    /// Has the peer acknowledged the stream through offset `end`? None when unknown.
    fn acknowledged(&self, end: u64) -> Option<bool>;
}

/// The authority's answers for a binding, and where the relay's records go.
pub trait Control {
    fn check(&mut self, binding: &str) -> Check;
    fn card_started(&mut self, binding: &str) -> bool;
    fn reset_saved(&mut self, binding: &str) -> bool;
    /// The route closed; true when the line should hear that it lost its bank.
    fn route_closed(&mut self, binding: &str, notify_bank_loss: bool, idle_binding: bool) -> bool;
    fn record(&mut self, record: Record);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// A relay event of the session on `connection`, with this role and wire id.
    Event {
        connection: String,
        role: u16,
        wire_id: u32,
        command: Option<u16>,
        reason: &'static str,
        result: &'static str,
    },
    Trace {
        binding: String,
        entry: Entry,
    },
    /// A registered session ended: acknowledgement observations, then the close reason.
    Closed {
        generation: String,
        device_id: String,
        ordinal: u32,
        role: u16,
        wire_id: u32,
        observed: Vec<(&'static str, Option<u16>)>,
        reason: String,
    },
}

/// A route the authority opened between a registered line and bank slot.
#[derive(Debug, Clone)]
pub struct Binding {
    pub id: String,
    pub line_wire: u32,
    pub bank_wire: u32,
    pub ghsfvt_long: bool,
    pub require_bank_atr: bool,
    pub restart_after_peer: bool,
    /// The authority checked the binding just now.
    pub authorized: bool,
}

struct Connection<P> {
    port: P,
    session: Option<Session>,
    route: Option<u64>,
    bank_reset_dispatched: bool,
    response_timeout: Option<&'static str>,
    /// Acknowledgement of the reset, card command and repeated card command at expiry.
    delivery: [Option<bool>; 3],
}

struct Route {
    binding: String,
    owner: Owner,
    line: String,
    bank: String,
    line_wire: u32,
    bank_wire: u32,
    /// Bytes the owner wrote to the bank, and (owner offset, socket offset) after each write.
    bank_written: u64,
    bank_offsets: VecDeque<(u64, u64)>,
}

impl Route {
    fn connection(&self, side: Side) -> &str {
        match side {
            Side::Line => &self.line,
            Side::Bank => &self.bank,
        }
    }
}

struct Adapter<'a, P: Port, C: Control> {
    control: &'a mut C,
    binding: &'a str,
    /// Line and bank connection ids with their wire ids.
    sides: [(&'a str, u32); 2],
    bank: Option<&'a P>,
    offsets: &'a VecDeque<(u64, u64)>,
}

impl<P: Port, C: Control> Oracle for Adapter<'_, P, C> {
    fn check(&mut self) -> Check {
        self.control.check(self.binding)
    }

    fn card_started(&mut self) -> bool {
        self.control.card_started(self.binding)
    }

    fn reset_saved(&mut self) -> bool {
        self.control.reset_saved(self.binding)
    }

    fn route_closed(&mut self, notify_bank_loss: bool, idle_binding: bool) -> bool {
        self.control.route_closed(self.binding, notify_bank_loss, idle_binding)
    }

    /// Events and trace entries reach the authority before the route record closes.
    fn before_close(&mut self, outputs: Vec<Output>) -> Vec<Output> {
        let mut outputs = outputs.into_iter().peekable();
        while let Some(output) = outputs.next_if(|output| matches!(output, Output::Event { .. } | Output::Trace(_))) {
            match output {
                Output::Event { side, command, reason, result } => {
                    let (connection, wire_id) = self.sides[side as usize];
                    self.control.record(event(connection, side, wire_id, command, reason, result));
                }
                Output::Trace(entry) => {
                    self.control.record(Record::Trace { binding: self.binding.to_string(), entry });
                }
                _ => unreachable!(),
            }
        }
        outputs.collect()
    }

    fn acknowledged(&mut self, side: Side, end: u64) -> Option<bool> {
        if side != Side::Bank {
            return None;
        }
        let at = self.offsets.binary_search_by(|(owner, _)| owner.cmp(&end)).ok()?;
        self.bank?.acknowledged(self.offsets[at].1)
    }
}

fn event(
    connection: &str,
    side: Side,
    wire_id: u32,
    command: u16,
    reason: &'static str,
    result: &'static str,
) -> Record {
    Record::Event {
        connection: connection.to_string(),
        role: if side == Side::Line { MODULE } else { BANK },
        wire_id,
        command: Some(command),
        reason,
        result,
    }
}

/// Sessions and routes of the local relay.
pub struct Routes<P: Port, C: Control> {
    pub control: C,
    connections: HashMap<String, Connection<P>>,
    sessions: HashMap<(u16, u32), String>,
    routes: BTreeMap<u64, Route>,
    next_route: u64,
}

fn bank_close_reason(response_timeout: Option<&'static str>, reason: &str) -> String {
    if let Some(timeout) = response_timeout {
        timeout.to_string()
    } else if reason == "gateway_sim_frame_rejected" {
        "bank_slot_frame_rejected".to_string()
    } else if BANK_REASONS.contains(&reason) {
        reason.to_string()
    } else {
        "bank_slot_disconnected".to_string()
    }
}

impl<P: Port, C: Control> Routes<P, C> {
    pub fn new(control: C) -> Self {
        Self { control, connections: HashMap::new(), sessions: HashMap::new(), routes: BTreeMap::new(), next_route: 0 }
    }

    /// A device connected; the relay writes to it through `port`.
    pub fn accept(&mut self, connection_id: &str, port: P) {
        self.connections.insert(
            connection_id.to_string(),
            Connection {
                port,
                session: None,
                route: None,
                bank_reset_dispatched: false,
                response_timeout: None,
                delivery: [None; 3],
            },
        );
    }

    /// The connection loop returned; nothing refers to its socket any more.
    pub fn release(&mut self, connection_id: &str) {
        self.connections.remove(connection_id);
    }

    pub fn routes(&self) -> usize {
        self.routes.len()
    }

    /// Open a route between the registered line and bank slot of `binding`; false when
    /// either is missing or closing, or already has a route.
    pub fn open(&mut self, binding: &Binding, now: f64) -> bool {
        let line = self.sessions.get(&(MODULE, binding.line_wire)).cloned();
        let bank = self.sessions.get(&(BANK, binding.bank_wire)).cloned();
        let (Some(line), Some(bank)) = (line, bank) else { return false };
        let free =
            |id: &str| self.connections.get(id).is_some_and(|item| !item.port.is_closing() && item.route.is_none());
        if !free(&line) || !free(&bank) {
            return false;
        }
        let config = Config {
            line_wire: binding.line_wire,
            bank_wire: binding.bank_wire,
            ghsfvt_long: binding.ghsfvt_long,
            require_bank_atr: binding.require_bank_atr,
            restart_after_peer: binding.restart_after_peer,
            authorized_until: if binding.authorized { now + ROUTE_AUTHORIZATION_SECONDS } else { 0.0 },
            remote_bank: false,
        };
        let mut owner = Owner::new(&config, now);
        let id = self.next_route;
        self.next_route += 1;
        let bank_item = self.connections.get_mut(&bank).unwrap();
        if bank_item.bank_reset_dispatched {
            owner.set_bank_reset_dispatched();
        }
        bank_item.route = Some(id);
        self.connections.get_mut(&line).unwrap().route = Some(id);
        self.routes.insert(
            id,
            Route {
                binding: binding.id.clone(),
                owner,
                line,
                bank,
                line_wire: binding.line_wire,
                bank_wire: binding.bank_wire,
                bank_written: 0,
                bank_offsets: VecDeque::new(),
            },
        );
        true
    }

    /// Route maintenance every `ROUTE_CHECK_INTERVAL_SECONDS`: bank silence and revoked
    /// routes first (`expire_routes`), then authorization renewal.
    pub fn tick(&mut self, now: f64) {
        let ids: Vec<u64> = self.routes.keys().copied().collect();
        for &id in &ids {
            self.drive(id, |owner, oracle| owner.expire_route(now, oracle));
        }
        let ids: Vec<u64> = self.routes.keys().copied().collect();
        for id in ids {
            self.drive(id, |owner, oracle| owner.refresh_route(now, oracle));
        }
    }

    fn current(&self, session: &Session) -> bool {
        self.sessions.get(&(session.role, session.wire_id)) == Some(&session.connection_id)
    }

    fn route_of(&self, session: &Session) -> Option<&Route> {
        let id = self.connections.get(&session.connection_id)?.route?;
        self.routes.get(&id)
    }

    fn side(route: &Route, session: &Session) -> Side {
        if route.line == session.connection_id {
            Side::Line
        } else {
            Side::Bank
        }
    }

    fn event(&mut self, session: &Session, command: Option<u16>, reason: &'static str, result: &'static str) {
        self.control.record(Record::Event {
            connection: session.connection_id.clone(),
            role: session.role,
            wire_id: session.wire_id,
            command,
            reason,
            result,
        });
    }

    /// Run the owner core of route `id` and carry out its outputs.
    fn drive(&mut self, id: u64, call: impl FnOnce(&mut Owner, &mut Adapter<'_, P, C>) -> Vec<Output>) {
        let Some(mut route) = self.routes.remove(&id) else { return };
        for side in [Side::Line, Side::Bank] {
            if self.connections.get(route.connection(side)).map_or(true, |item| item.port.is_closing()) {
                route.owner.connection_lost(side);
            }
        }
        let Route { owner, binding, line, bank, line_wire, bank_wire, bank_offsets, .. } = &mut route;
        let mut adapter = Adapter {
            control: &mut self.control,
            binding,
            sides: [(line.as_str(), *line_wire), (bank.as_str(), *bank_wire)],
            bank: self.connections.get(bank.as_str()).map(|item| &item.port),
            offsets: bank_offsets,
        };
        let outputs = call(owner, &mut adapter);
        self.apply(&mut route, outputs);
        if route.owner.is_open() {
            self.routes.insert(id, route);
            return;
        }
        let dispatched = route.owner.bank_reset_dispatched();
        for side in [Side::Line, Side::Bank] {
            if let Some(item) = self.connections.get_mut(route.connection(side)) {
                item.route = None;
                if side == Side::Bank {
                    item.bank_reset_dispatched |= dispatched;
                }
            }
        }
    }

    fn apply(&mut self, route: &mut Route, outputs: Vec<Output>) {
        for output in outputs {
            match output {
                Output::Send(side, frames) => {
                    let Some(item) = self.connections.get_mut(route.connection(side)) else { continue };
                    let Connection { port, session, .. } = item;
                    if let Some(session) = session.as_mut() {
                        let parts: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
                        session.send(port, &parts);
                    }
                    if side == Side::Bank {
                        route.bank_written += frames.iter().map(|frame| frame.len() as u64).sum::<u64>();
                        route.bank_offsets.push_back((route.bank_written, port.written()));
                    }
                }
                Output::Event { side, command, reason, result } => {
                    let wire_id = if side == Side::Line { route.line_wire } else { route.bank_wire };
                    self.control.record(event(route.connection(side), side, wire_id, command, reason, result));
                }
                Output::Trace(entry) => self.control.record(Record::Trace { binding: route.binding.clone(), entry }),
                // The authority heard of the close and of an idle bank slot through `route_closed`.
                Output::Closed { .. } => {}
                Output::Aborted { reason, reset_acknowledged, card_acknowledged, card_repeat_acknowledged, .. } => {
                    if let Some(item) = self.connections.get_mut(&route.bank) {
                        item.response_timeout = Some(reason);
                        item.delivery = [reset_acknowledged, card_acknowledged, card_repeat_acknowledged];
                        // Unacknowledged data is discarded, not retransmitted after the route expired.
                        item.port.close();
                    }
                }
            }
        }
        match route.owner.tracked_bank_ends().into_iter().flatten().min() {
            None => route.bank_offsets.clear(),
            Some(oldest) => {
                while route.bank_offsets.front().is_some_and(|(end, _)| *end < oldest) {
                    route.bank_offsets.pop_front();
                }
            }
        }
    }

    fn close_route(&mut self, session: &Session, notify_bank_loss: bool, now: f64) {
        let Some(route) = self.route_of(session) else { return };
        let side = Self::side(route, session);
        let id = self.connections[&session.connection_id].route.unwrap();
        self.drive(id, |owner, oracle| owner.close_route(side, notify_bank_loss, now, oracle));
    }

    fn closed_record(&self, session: &Session, reason: &str) -> Record {
        let item = &self.connections[&session.connection_id];
        let mut observed = Vec::new();
        let reason = if session.role == BANK {
            let [reset, card, repeat] = item.delivery;
            if let Some(acked) = reset {
                observed.push((if acked { "bank_reset_tcp_acked" } else { "bank_reset_tcp_unacked" }, None));
            }
            if let Some(acked) = card {
                observed.push((if acked { "bank_card_tcp_acked" } else { "bank_card_tcp_unacked" }, Some(0)));
            }
            if let Some(acked) = repeat {
                observed
                    .push((if acked { "bank_card_repeat_tcp_acked" } else { "bank_card_repeat_tcp_unacked" }, Some(0)));
            }
            bank_close_reason(item.response_timeout, reason)
        } else {
            reason.to_string()
        };
        Record::Closed {
            generation: session.generation.clone(),
            device_id: session.device_id.clone(),
            ordinal: session.ordinal,
            role: session.role,
            wire_id: session.wire_id,
            observed,
            reason,
        }
    }
}

impl<P: Port, C: Control> listener::Relay for Routes<P, C> {
    fn expects_bank_atr(&self, session: Option<&Session>) -> bool {
        let Some(session) = session else { return true };
        match self.route_of(session) {
            None => true,
            Some(route) => route.bank == session.connection_id && !route.owner.bank_data(),
        }
    }

    fn get_response_size(&self, session: Option<&Session>) -> Option<usize> {
        let session = session?;
        let route = self.route_of(session).filter(|route| route.bank == session.connection_id)?;
        route.owner.get_response_size()
    }

    fn physical_route(&self, session: &Session) -> bool {
        self.route_of(session).is_some()
    }

    fn reset_authorization(&mut self, session: &Session, now: f64) {
        let Some(id) = self.connections.get(&session.connection_id).and_then(|item| item.route) else { return };
        if let Some(route) = self.routes.get_mut(&id) {
            route.owner.reset_authorization(now);
        }
    }

    fn keepalive(&mut self, session: &mut Session, frame: &SignedFrame, _sink: &mut dyn Sink, now: f64) -> bool {
        if session.bank_requires_registration {
            return false;
        }
        let current = self.current(session);
        let Some(item) = self.connections.get_mut(&session.connection_id) else { return true };
        if !current || item.port.is_closing() {
            return true;
        }
        if let Some(id) = item.route {
            let side = Self::side(&self.routes[&id], session);
            self.drive(id, |owner, oracle| owner.receive(side, frame, now, oracle));
            return true;
        }
        let Connection { port, session: own, .. } = item;
        let echoed = own.as_mut().is_some_and(|own| own.send(port, &[&frame.encode()]));
        if echoed {
            // The Python relay plans a route after the A1 reply; here the authority does.
            self.event(session, Some(1), "route_attach_requested", "pending");
        }
        true
    }

    fn expire(&mut self, session: &Session, _now: f64) {
        let Some(item) = self.connections.get(&session.connection_id) else { return };
        if item.port.is_closing() {
            return;
        }
        if let Some(id) = item.route.filter(|id| self.routes[id].bank == session.connection_id) {
            let mut delivery = [None; 3];
            self.drive(id, |owner, oracle| {
                delivery = owner.observe_delivery(oracle);
                Vec::new()
            });
            self.connections.get_mut(&session.connection_id).unwrap().delivery = delivery;
        }
        self.connections.get_mut(&session.connection_id).unwrap().port.close();
    }

    fn note(&mut self, session: &Session, command: Option<u16>, reason: &'static str) {
        self.event(session, command, reason, "rejected");
    }

    fn register(&mut self, session: &mut Session, now: f64) {
        let key = (session.role, session.wire_id);
        if let Some(previous) = self.sessions.get(&key).cloned() {
            if let Some(item) = self.connections.get_mut(&previous) {
                item.port.close();
                if let Some(old) = item.session.clone() {
                    self.close_route(&old, false, now);
                }
            }
        }
        let Some(item) = self.connections.get_mut(&session.connection_id) else { return };
        item.session = Some(session.clone());
        self.sessions.insert(key, session.connection_id.clone());
    }

    fn control_event(&mut self, session: &Session, command: u16, reason: &'static str) {
        self.event(session, Some(command), reason, "sent");
    }

    fn handle(&mut self, session: &mut Session, frame: &SignedFrame, _sink: &mut dyn Sink, now: f64) {
        let Some(item) = self.connections.get(&session.connection_id) else { return };
        if let Some(id) = item.route {
            let side = Self::side(&self.routes[&id], session);
            self.drive(id, |owner, oracle| owner.handle_frame(side, frame, now, oracle));
            return;
        }
        if !self.current(session) {
            return;
        }
        let dispatched = self.connections[&session.connection_id].bank_reset_dispatched;
        if session.role == BANK && frame.command == 0 && !dispatched {
            self.event(session, Some(0), "startup_atr_observed", "observed");
            return;
        }
        if ROUTE_REQUESTS.contains(&frame.command) {
            // Planning a route belongs to the authority.
            self.event(session, Some(frame.command), "route_attach_requested", "pending");
        }
    }

    fn disconnect(&mut self, session: &Session, reason: &str, now: f64) {
        let key = (session.role, session.wire_id);
        let current = self.current(session);
        if current {
            self.sessions.remove(&key);
        }
        self.close_route(session, session.role == BANK, now);
        if current && self.connections.contains_key(&session.connection_id) {
            let record = self.closed_record(session, reason);
            self.control.record(record);
        }
        if let Some(item) = self.connections.get_mut(&session.connection_id) {
            item.session = None;
        }
    }
}
