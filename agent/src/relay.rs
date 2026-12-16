//! The route owner as the device listener calls it: `goipcontrol/native_sim_relay.py`
//! `NativeRelay`, for routes whose line and bank slot both connect to this node and, in
//! placement (c) of the Node Link specification (NL-31), for routes whose bank slot is on
//! another node.
//!
//! `Routes` keeps the registered sessions, one per line or bank slot wire id, and the open
//! routes. Each route runs the owner core (`owner::Owner`). Routes are opened by the
//! authority (`open`), not planned here; a frame that would start planning in the Python
//! relay becomes a `route_attach_requested` event. Database answers, route closes and
//! observations go through `Control`.
//!
//! Every connection gives the relay its socket's writing half as a `Port` (`accept`), so a
//! frame from the line can be written to the bank slot. The owner core counts the bytes it
//! wrote; TCP acknowledgement is asked of the socket in its own offsets, which also count
//! registration replies and transport encryption, so the relay maps one onto the other.
//!
//! A remote binding gives the route a card leg: a Node Link route endpoint whose envelopes
//! go out through `Link` and come back through `receive`. The owner core then counts inner
//! frame bytes, and `DELIVERED` from the card device end gives their acknowledgement (NL-21).
//! The node that holds the bank slot is the card device end: it attaches the leg to the
//! registered bank session, answers bank keepalives itself (NL-34), reports startup ATRs
//! itself (NL-35), and keeps the reader hints of the plain TCP bank stream from the card
//! frames it carries (NL-36).
//!
//! The card device end checks the grant of each card leg again at every route check and
//! takes renewed grants from `GRANT` (NL-22). When the grant expires, no new card exchange
//! starts on the leg; one already in progress may finish within `GRANT_DRAIN_SECONDS`, and
//! then the leg closes with `CLOSE(grant_expired)`. A grant whose key is no longer published
//! closes the leg with `CLOSE(grant_revoked)` (NL-18).
//!
//! A route between two NAT nodes runs through the public transit node that its grant names
//! (NL-10). The owner end sends the leg's envelopes to the transit node, and the card device
//! end takes the leg only from it, one hop away (`hops` 1). The transit node checks the grant
//! of the `OPEN` as `Control::transit_grant`, takes it only from the gateway node, installs a
//! forwarding entry and passes the `OPEN` on to the SIM node. It then forwards every envelope
//! of the route between the two nodes, each with `hops` raised by one, and runs no route
//! state machine and no fencing of its own. A `CLOSE` or `ERROR` of the entry's generation
//! removes the entry. When the transit node loses its channel to either node, or cannot pass
//! an envelope on, it closes the route at both ends: `CLOSE(card_lost)` toward the gateway
//! node and `CLOSE(line_lost)` toward the SIM node, each with the generation of the entry and
//! the epoch that the other end last sent, so that the end's fencing takes it.
//!
//! The owner end measures each card leg's path end to end, through a transit node too, with
//! a route `PING` every `ROUTE_PING_INTERVAL_SECONDS` (`probe`, NL-23). Each `PONG` gives an
//! RTT sample on this node's monotonic clock, smoothed as RFC 6298 smooths TCP's; a `PING`
//! without a `PONG` within the limit counts as lost and as a sample of its age. The limit is
//! the binding's `rtt_limit_ms`, at most `PATH_RTT_CEILING_SECONDS`, the owner core's
//! GET RESPONSE repeat gap. Once a path has `PATH_MIN_SAMPLES` samples and its RTT plus four
//! times the variation reaches the limit, the owner end closes the leg with
//! `CLOSE(path_degraded)` and ends the route as on a lost bank slot. Its next `OPEN` waits
//! `PATH_HOLD_SECONDS` (`path_held`). The card device end lets the bank slot go free.
//!
//! Each end tells `Control` when a card leg opens, begins to carry frames and ends, with
//! the first cause of its end (`Record::Leg`, NL-39): who ended it, why, whether a card
//! exchange was open, and at the owner end the bank loss, the delivery observations and
//! the path's estimate. `legs::LegBook` keeps these records for the authority (NL-40).

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::atr;
use crate::card_trace::Response;
use crate::card_trace::{Entry, Phase, Trace};
use crate::legs::{close_name, reason_name, End, Event as LegEvent, Role};
use crate::listener::{self, Session, Sink};
use crate::node_link::{
    close_reason, delivery_mode, error_code, read_open, Action, DeliveryTracker, Direction, Envelope, Reason,
    RouteDescriptor, RouteEndpoint, RouteTable, Type, Value,
};
use crate::owner::{
    get_response_block, Check, Config, Oracle, Output, Owner, Side, BANK_RESPONSE_SILENCE_SECONDS,
    GET_RESPONSE_REPEAT_GAP_SECONDS, ROUTE_AUTHORIZATION_SECONDS,
};
use crate::wire::{self, SignedFrame, BANK, MODULE};

/// Frames that start route planning in the Python relay (`ROUTE_DISCOVERY` with 50 and 200).
const ROUTE_REQUESTS: [u16; 8] = [1, 3, 101, 10, 76, 77, 50, 200];
/// Close reasons a bank slot keeps (`close_bank_slot`).
const BANK_REASONS: [&str; 4] =
    ["tcp_transport_timeout", "tcp_peer_reset", "bank_slot_idle_timeout", "sim_assignment_reconnect"];
/// Bank reports after which the next card frame checks the route again.
const BANK_REPORTS: [u16; 4] = [11, 93, 76, 77];
/// How long a card exchange in progress may run on after its leg's grant expired (NL-22):
/// the owner core's own limit for a bank that does not answer.
pub const GRANT_DRAIN_SECONDS: f64 = BANK_RESPONSE_SILENCE_SECONDS;

/// Owner end: how often a live card leg sends a route `PING` (NL-23).
pub const ROUTE_PING_INTERVAL_SECONDS: f64 = 1.0;
/// The highest RTT limit of a route: the owner's tightest repeat timer, which would fire
/// before a normal response could cross a path this slow (NL-23).
pub const PATH_RTT_CEILING_SECONDS: f64 = GET_RESPONSE_REPEAT_GAP_SECONDS;
/// Samples a path needs before it may be judged.
pub const PATH_MIN_SAMPLES: u32 = 3;
/// After a route was degraded, how long its next `OPEN` waits: one channel `PING`
/// interval, so that the channel to the next hop has measured its RTT again.
pub const PATH_HOLD_SECONDS: f64 = 10.0;
/// Unanswered route `PING`s kept per route.
const PATH_OUTSTANDING_LIMIT: usize = 16;

/// The RTT limit of a binding: its own `rtt_limit_ms`, at most `PATH_RTT_CEILING_SECONDS`.
pub fn path_limit(rtt_limit_ms: Option<u32>) -> f64 {
    rtt_limit_ms.map_or(PATH_RTT_CEILING_SECONDS, |ms| (f64::from(ms) / 1000.0).min(PATH_RTT_CEILING_SECONDS))
}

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
    /// Card device end: the binding profile for an `OPEN` of `route_id` at `generation`, or
    /// None to refuse it. The implementation verifies the route grant (NL-17).
    fn leg_profile(
        &mut self,
        _route_id: u64,
        _generation: u32,
        _descriptor: &RouteDescriptor,
        _grant: &[u8],
    ) -> Option<Profile> {
        None
    }
    /// Card device end: check the grant of a live card leg again, or a renewed grant for it
    /// (NL-18, NL-22). `profile` is what the leg was opened with; a renewal may not change it.
    fn leg_grant(
        &mut self,
        _route_id: u64,
        _generation: u32,
        _descriptor: &RouteDescriptor,
        _grant: &[u8],
        _profile: &Profile,
    ) -> GrantCheck {
        GrantCheck::Valid
    }
    /// Transit node: Ok when `grant` grants `route_id` at `generation` through this node as
    /// the descriptor's `transit_node`, for a leg toward `toward` (NL-17, NL-31); otherwise
    /// why not.
    fn transit_grant(
        &mut self,
        _route_id: u64,
        _generation: u32,
        _descriptor: &RouteDescriptor,
        _grant: &[u8],
        _toward: Direction,
    ) -> Result<(), &'static str> {
        Err("no_transit")
    }
}

/// A card leg's grant, checked again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantCheck {
    Valid,
    /// Past `not_after`.
    Expired,
    /// Its key is no longer published.
    Revoked,
    /// Any other reason, or a renewal that changes the profile.
    Invalid,
}

/// What happened to a card leg's grant at the card device end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantEvent {
    /// A `GRANT` brought a valid renewed grant.
    Renewed,
    /// The grant expired during an exchange, which may finish first.
    Draining,
    /// The leg closed for its grant: `grant_expired`, `grant_revoked` or `grant_invalid`.
    Ended(&'static str),
}

/// Node Link channels to other nodes.
pub trait Link {
    /// Queue `envelope` on the channel to node `peer`; false when the channel cannot take it.
    fn submit(&mut self, peer: &[u8; 16], envelope: Envelope) -> bool;
}

/// A node without Node Link channels.
pub struct NoLink;

impl Link for NoLink {
    fn submit(&mut self, _peer: &[u8; 16], _envelope: Envelope) -> bool {
        false
    }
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
        connection: String,
        generation: String,
        device_id: String,
        ordinal: u32,
        role: u16,
        wire_id: u32,
        observed: Vec<(&'static str, Option<u16>)>,
        reason: String,
    },
    /// Card device end: a card leg attached the bank slot on `connection`.
    LegOpened {
        connection: String,
        route_id: u64,
        generation: u32,
    },
    /// Owner end: a card leg ended with the bank slot's acknowledgement observations and,
    /// after a response timeout, the close reason that the bank slot's record takes.
    LegClosed {
        route_id: u64,
        generation: u32,
        observed: Vec<(&'static str, Option<u16>)>,
        reason: Option<&'static str>,
    },
    /// Card device end: the grant of card leg `route_id` was renewed, expired or ended it.
    LegGrant {
        route_id: u64,
        generation: u32,
        event: GrantEvent,
    },
    /// Card device end: an `OPEN` came over another path than the one its grant names.
    LegRefused {
        route_id: u64,
        generation: u32,
        gateway: [u8; 16],
        bank_wire: u32,
        reason: &'static str,
    },
    /// Transit node: a forwarding entry of route `route_id` was installed, refused or removed.
    Transit {
        route_id: u64,
        generation: u32,
        event: TransitEvent,
    },
    /// A card leg of this node, in `role`, opened, began to carry frames or ended (NL-39).
    Leg {
        role: Role,
        route_id: u64,
        generation: u32,
        event: LegEvent,
    },
    /// Owner end: the path of card leg `route_id` was measured, or degraded (NL-23).
    Path {
        route_id: u64,
        generation: u32,
        event: PathEvent,
    },
}

/// A route's measured path, in microseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathEstimate {
    /// Smoothed RTT and RTT variation (RFC 6298).
    pub rtt_us: u64,
    pub rttvar_us: u64,
    pub samples: u32,
    /// `PING`s that got no `PONG` within the limit.
    pub lost: u32,
    pub limit_us: u64,
}

/// What the owner end learned of a card leg's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEvent {
    /// The first `PATH_MIN_SAMPLES` samples.
    Measured(PathEstimate),
    /// RTT plus four times its variation reached the limit: the leg closed with
    /// `CLOSE(path_degraded)`. `cause` is `rtt`, or `unanswered` when a `PING` without a
    /// `PONG` gave the last sample.
    Degraded { cause: &'static str, estimate: PathEstimate },
}

/// Owner end: the measured path of a card leg, on the relay's monotonic clock (NL-23).
#[derive(Debug, Clone)]
struct Path {
    limit: f64,
    /// `PING`s without a `PONG`: the sent time in nanoseconds, and whether it counted as lost.
    sent: VecDeque<(u64, bool)>,
    next_ping: f64,
    srtt: f64,
    rttvar: f64,
    samples: u32,
    lost: u32,
    /// The first measurement was recorded.
    measured: bool,
}

impl Path {
    fn new(limit: f64) -> Path {
        let sent = VecDeque::new();
        Path { limit, sent, next_ping: 0.0, srtt: 0.0, rttvar: 0.0, samples: 0, lost: 0, measured: false }
    }

    /// One RTT sample, smoothed as RFC 6298 smooths TCP's.
    fn sample(&mut self, rtt: f64) {
        if self.samples == 0 {
            (self.srtt, self.rttvar) = (rtt, rtt / 2.0);
        } else {
            self.rttvar = 0.75 * self.rttvar + 0.25 * (self.srtt - rtt).abs();
            self.srtt = 0.875 * self.srtt + 0.125 * rtt;
        }
        self.samples += 1;
    }

    fn sent(&mut self, stamp: u64) {
        self.sent.push_back((stamp, false));
        if self.sent.len() > PATH_OUTSTANDING_LIMIT {
            self.sent.pop_front();
        }
    }

    /// A `PONG` echoed `stamp`: true when that gave a sample. A stamp this end did not send
    /// gives none, nor does a `PING` already counted as lost. Earlier `PING`s that are still
    /// unanswered never will be on an ordered channel, and count as lost.
    fn answered(&mut self, stamp: u64, now: f64) -> bool {
        let Some(at) = self.sent.iter().position(|(sent, _)| *sent == stamp) else { return false };
        let skipped = self.sent.iter().take(at).filter(|(_, counted)| !counted).count() as u32;
        let (_, counted) = self.sent.drain(..=at).next_back().unwrap();
        self.lost += skipped;
        if counted {
            return false;
        }
        self.sample((now - stamp as f64 / 1e9).max(0.0));
        true
    }

    /// `PING`s unanswered for the limit count as lost, each as a sample of its age.
    fn overdue(&mut self, now: f64) -> bool {
        let limit = self.limit;
        let ages: Vec<f64> = (self.sent.iter_mut())
            .filter(|(sent, counted)| !counted && now - *sent as f64 / 1e9 >= limit)
            .map(|(sent, counted)| {
                *counted = true;
                now - *sent as f64 / 1e9
            })
            .collect();
        self.lost += ages.len() as u32;
        for &age in &ages {
            self.sample(age);
        }
        !ages.is_empty()
    }

    fn degraded(&self) -> bool {
        self.samples >= PATH_MIN_SAMPLES && self.srtt + 4.0 * self.rttvar >= self.limit
    }

    fn estimate(&self) -> PathEstimate {
        let micros = |seconds: f64| (seconds * 1e6).round() as u64;
        PathEstimate {
            rtt_us: micros(self.srtt),
            rttvar_us: micros(self.rttvar),
            samples: self.samples,
            lost: self.lost,
            limit_us: micros(self.limit),
        }
    }
}

/// What happened to a transit node's forwarding entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitEvent {
    /// The `OPEN` passed on to the SIM node.
    Opened,
    /// The `OPEN` was refused: `path`, the grant check's reason, or `unreachable`.
    Refused(&'static str),
    /// The entry ended: `closed` by an end, `channel_lost`, or `unreachable` when an
    /// envelope could not be passed on.
    Closed(&'static str),
}

/// The card leg of a binding whose bank slot is on another node.
#[derive(Debug, Clone)]
pub struct Remote {
    pub route_id: u64,
    pub generation: u32,
    pub descriptor: RouteDescriptor,
    pub grant: Vec<u8>,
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
    /// The bank slot is on another node; `bank_wire` is its wire id there.
    pub remote: Option<Remote>,
    /// The highest path RTT of a card leg in milliseconds; `path_limit` caps it (NL-23).
    pub rtt_limit_ms: Option<u32>,
}

/// What the card device end needs to know of a binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub ghsfvt_long: bool,
    pub require_bank_atr: bool,
}

struct Connection<P> {
    port: P,
    session: Option<Session>,
    route: Option<u64>,
    /// The card leg (route id) that this bank slot serves as card device end.
    leg: Option<u64>,
    bank_reset_dispatched: bool,
    response_timeout: Option<&'static str>,
    /// Acknowledgement of the reset, card command and repeated card command at expiry.
    delivery: [Option<bool>; 3],
}

impl<P: Port> Connection<P> {
    fn free(&self) -> bool {
        !self.port.is_closing() && self.route.is_none() && self.leg.is_none()
    }
}

struct Route {
    binding: String,
    owner: Owner,
    line: String,
    /// The bank slot's connection, or the card leg's name.
    bank: String,
    line_wire: u32,
    bank_wire: u32,
    /// The card leg (route id) and the node at its other end.
    remote: Option<(u64, [u8; 16])>,
    /// Bytes the owner wrote to the bank, and (owner offset, socket offset) after each write.
    bank_written: u64,
    bank_offsets: VecDeque<(u64, u64)>,
    /// The card leg's measured path.
    path: Option<Path>,
    /// Owner end, for the leg's record: how the route ended (`Output::Closed`) and the bank
    /// slot's delivery observations.
    bank_lost: Option<bool>,
    exchange_open: Option<bool>,
    observed: Vec<&'static str>,
}

impl Route {
    fn connection(&self, side: Side) -> &str {
        match side {
            Side::Line => &self.line,
            Side::Bank => &self.bank,
        }
    }
}

/// The plain TCP reader hints of a bank behind a card leg (NL-36): the owner's ATR wait and
/// pending Long Command GET RESPONSE, kept from the card frames that cross the leg.
#[derive(Default)]
struct Hints {
    ghsfvt_long: bool,
    require_bank_atr: bool,
    reset_sent: bool,
    bank_data: bool,
    pending_get_response: Option<Vec<u8>>,
    trace: Trace,
    /// A frame from the owner reached the bank, and no card frame answered it yet.
    awaiting: bool,
    /// The last status was 61xx or 9Fxx: its GET RESPONSE belongs to the same exchange.
    more_data: bool,
}

impl Hints {
    /// A frame from the owner reached the bank.
    fn delivered(&mut self, frame: &SignedFrame) {
        if matches!(frame.command, 0 | 50) {
            (self.awaiting, self.more_data) = (true, false);
        }
        match frame.command {
            50 => {
                self.reset_sent = true;
                self.bank_data = false;
                self.pending_get_response = None;
                self.trace.reset();
            }
            // A repeated GET RESPONSE leaves the exchange where it was.
            0 if self.pending_get_response.as_deref() == Some(&frame.payload[..]) => {}
            0 => {
                self.trace.command(&frame.payload);
                self.pending_get_response = None;
                if self.trace.phase == Phase::Read && frame.payload.starts_with(&[0xA0, 0xC0, 0, 0]) {
                    self.pending_get_response = Some(frame.payload.clone());
                }
            }
            _ => {}
        }
        self.trace.entries.clear();
    }

    /// A card frame from the bank goes to the owner.
    fn forwarded(&mut self, frame: &SignedFrame) {
        if frame.command != 0 {
            return;
        }
        self.awaiting = false;
        if !self.reset_sent {
            return;
        }
        if !self.bank_data {
            if self.require_bank_atr && atr::parse(&frame.payload).is_none() {
                return;
            }
            self.require_bank_atr = false;
            self.bank_data = true;
            self.trace.atr(&frame.payload, self.ghsfvt_long);
        } else {
            let status = self.trace.response(&frame.payload) == Response::Status;
            let sw1 = frame.payload.len().checked_sub(2).map(|at| frame.payload[at]);
            self.more_data = status && matches!(sw1, Some(0x61 | 0x9F));
            if self.trace.phase != Phase::Read {
                self.pending_get_response = None;
            }
        }
        self.trace.entries.clear();
    }

    fn get_response_size(&self) -> Option<usize> {
        get_response_block(self.pending_get_response.as_deref().filter(|_| self.ghsfvt_long)?)
    }

    /// A card exchange is in progress: a reset awaits its ATR, or a command its procedure
    /// bytes, data, status or GET RESPONSE (NL-22).
    fn in_exchange(&self) -> bool {
        self.awaiting
            || self.more_data
            || matches!(
                self.trace.phase,
                Phase::Pps | Phase::Read | Phase::Response | Phase::WriteHeader | Phase::WriteData
            )
    }

    /// Would this frame from the owner start a new card exchange?
    fn starts_exchange(&self, frame: &SignedFrame) -> bool {
        frame.command == 50 || (frame.command == 0 && !self.in_exchange())
    }
}

/// Card device end of one card leg.
struct CardLeg {
    connection: String,
    peer: [u8; 16],
    gateway_wire: u32,
    tracker: DeliveryTracker,
    hints: Hints,
    generation: u32,
    descriptor: RouteDescriptor,
    /// The grant in force: the `OPEN`'s, or the last valid renewal.
    grant: Vec<u8>,
    profile: Profile,
    /// The grant expired during an exchange: the leg closes when it ends or at this time.
    draining: Option<f64>,
}

/// Transit node: the forwarding entry of one route (NL-10).
#[derive(Debug, Clone, Copy)]
struct Transit {
    generation: u32,
    gateway: [u8; 16],
    sim: [u8; 16],
    /// The gateway node's epoch: of its `OPEN`, or, on a line leg, of its `OPEN_ACK` once it
    /// passed.
    gateway_epoch: Option<u32>,
    /// The SIM node's epoch: of its `OPEN_ACK` once it passed, or, on a line leg, of its `OPEN`.
    sim_epoch: Option<u32>,
}

/// This node's Node Link routes.
struct Node {
    table: RouteTable,
    /// Owner end: card leg route id to the relay's route.
    owned: HashMap<u64, u64>,
    /// Card device end: card legs by route id.
    legs: BTreeMap<u64, CardLeg>,
    /// Transit node: forwarding entries by route id.
    transit: BTreeMap<u64, Transit>,
    /// Owner end: routes whose path degraded, until their next `OPEN` may go.
    held: HashMap<u64, f64>,
    /// Owner end: the first known cause of each card leg's end, who and why (NL-39).
    causes: HashMap<u64, (&'static str, String)>,
}

struct Adapter<'a, P: Port, C: Control> {
    control: &'a mut C,
    binding: &'a str,
    /// Line and bank connection ids with their wire ids.
    sides: [(&'a str, u32); 2],
    bank: Option<&'a P>,
    offsets: &'a VecDeque<(u64, u64)>,
    card: Option<&'a RouteEndpoint>,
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
        if let Some(card) = self.card {
            return card.acknowledged_through(end);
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

fn observations(delivery: [Option<bool>; 3]) -> Vec<(&'static str, Option<u16>)> {
    let [reset, card, repeat] = delivery;
    let mut observed = Vec::new();
    if let Some(acked) = reset {
        observed.push((if acked { "bank_reset_tcp_acked" } else { "bank_reset_tcp_unacked" }, None));
    }
    if let Some(acked) = card {
        observed.push((if acked { "bank_card_tcp_acked" } else { "bank_card_tcp_unacked" }, Some(0)));
    }
    if let Some(acked) = repeat {
        observed.push((if acked { "bank_card_repeat_tcp_acked" } else { "bank_card_repeat_tcp_unacked" }, Some(0)));
    }
    observed
}

/// The name of a card leg in the owner end's records, as `RelayPeerSession` names it.
pub fn leg_name(route_id: u64, generation: u32) -> String {
    format!("node-link:{route_id:x}:{generation}")
}

/// Sessions and routes of the relay.
pub struct Routes<P: Port, C: Control, L: Link = NoLink> {
    pub control: C,
    pub link: L,
    connections: HashMap<String, Connection<P>>,
    sessions: HashMap<(u16, u32), String>,
    routes: BTreeMap<u64, Route>,
    next_route: u64,
    node: Node,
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

impl<P: Port, C: Control> Routes<P, C, NoLink> {
    /// A relay for local routes only.
    pub fn new(control: C) -> Self {
        Self::with_link(control, NoLink, 1)
    }
}

impl<P: Port, C: Control, L: Link> Routes<P, C, L> {
    /// A relay with Node Link channels, running at node epoch `epoch` (NL-19).
    pub fn with_link(control: C, link: L, epoch: u32) -> Self {
        Self {
            control,
            link,
            connections: HashMap::new(),
            sessions: HashMap::new(),
            routes: BTreeMap::new(),
            next_route: 0,
            node: Node {
                table: RouteTable::new(epoch),
                owned: HashMap::new(),
                legs: BTreeMap::new(),
                transit: BTreeMap::new(),
                held: HashMap::new(),
                causes: HashMap::new(),
            },
        }
    }

    /// A device connected; the relay writes to it through `port`.
    pub fn accept(&mut self, connection_id: &str, port: P) {
        self.connections.insert(
            connection_id.to_string(),
            Connection {
                port,
                session: None,
                route: None,
                leg: None,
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

    /// Connections accepted and not yet released.
    pub fn connections(&self) -> usize {
        self.connections.len()
    }

    pub fn routes(&self) -> usize {
        self.routes.len()
    }

    /// The plain TCP reader hints of card leg `route_id` at this end (NL-36): whether the bank's
    /// ATR is awaited, and the size of a pending Long Command GET RESPONSE reply.
    pub fn leg_hints(&self, route_id: u64) -> Option<(bool, Option<usize>)> {
        if let Some(card) = self.node.legs.get(&route_id) {
            return Some((!card.hints.bank_data, card.hints.get_response_size()));
        }
        let owner = &self.routes.get(self.node.owned.get(&route_id)?)?.owner;
        Some((!owner.bank_data(), owner.get_response_size()))
    }

    /// Transit node: the routes it forwards.
    pub fn transit_routes(&self) -> Vec<u64> {
        self.node.transit.keys().copied().collect()
    }

    /// Owner end: the card leg `route_id` was accepted and is still open.
    pub fn leg_live(&self, route_id: u64) -> bool {
        self.node.owned.contains_key(&route_id)
            && self.node.table.routes.get(&route_id).is_some_and(RouteEndpoint::live)
    }

    /// Open a route for `binding`; false when the line or a local bank slot is missing or
    /// closing, or already has a route. A remote binding sends `OPEN` to the bank slot's
    /// node, whose refusal later drops the route without a close record.
    /// The line device of `line_wire` is attached and in no route: `open` can take it.
    pub fn line_free(&self, line_wire: u32) -> bool {
        let line = self.sessions.get(&(MODULE, line_wire));
        line.is_some_and(|id| self.connections.get(id).is_some_and(Connection::free))
    }

    pub fn open(&mut self, binding: &Binding, now: f64) -> bool {
        let line = self.sessions.get(&(MODULE, binding.line_wire)).cloned();
        let Some(line) = line.filter(|id| self.connections.get(id).is_some_and(Connection::free)) else {
            return false;
        };
        let bank = match &binding.remote {
            Some(remote) => leg_name(remote.route_id, remote.generation),
            None => {
                let bank = self.sessions.get(&(BANK, binding.bank_wire)).cloned();
                let Some(bank) = bank.filter(|id| self.connections.get(id).is_some_and(Connection::free)) else {
                    return false;
                };
                bank
            }
        };
        let config = Config {
            line_wire: binding.line_wire,
            bank_wire: binding.bank_wire,
            ghsfvt_long: binding.ghsfvt_long,
            require_bank_atr: binding.require_bank_atr,
            restart_after_peer: binding.restart_after_peer,
            authorized_until: if binding.authorized { now + ROUTE_AUTHORIZATION_SECONDS } else { 0.0 },
            remote_bank: binding.remote.is_some(),
        };
        let mut owner = Owner::new(&config, now);
        let id = self.next_route;
        let remote = match &binding.remote {
            Some(remote) => {
                // Through the transit node when the grant names one (NL-10).
                let peer = remote.descriptor.transit_node.unwrap_or(remote.descriptor.sim_node);
                let Ok((envelopes, _)) =
                    self.node.table.open(remote.route_id, remote.generation, &remote.descriptor, &remote.grant)
                else {
                    return false;
                };
                let (route_id, generation) = (remote.route_id, remote.generation);
                self.leg_record(Role::Owner, route_id, generation, LegEvent::Opened { peer });
                if !envelopes.into_iter().all(|envelope| self.link.submit(&peer, envelope)) {
                    self.node.table.routes.remove(&remote.route_id);
                    let end = LegEvent::Closed(End::new("local", "unsent"));
                    self.leg_record(Role::Owner, route_id, generation, end);
                    return false;
                }
                // The card device end reports startup ATRs itself (NL-35).
                owner.set_bank_reset_dispatched();
                self.node.owned.insert(remote.route_id, id);
                Some((remote.route_id, peer))
            }
            None => {
                let bank_item = self.connections.get_mut(&bank).unwrap();
                if bank_item.bank_reset_dispatched {
                    owner.set_bank_reset_dispatched();
                }
                bank_item.route = Some(id);
                None
            }
        };
        self.next_route += 1;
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
                remote,
                bank_written: 0,
                bank_offsets: VecDeque::new(),
                path: binding.remote.as_ref().map(|_| Path::new(path_limit(binding.rtt_limit_ms))),
                bank_lost: None,
                exchange_open: None,
                observed: Vec::new(),
            },
        );
        true
    }

    /// Owner end: a route `PING` every `ROUTE_PING_INTERVAL_SECONDS` on each live card leg,
    /// and `PING`s unanswered for the limit counted as lost (NL-23).
    pub fn probe(&mut self, now: f64) {
        let ids: Vec<u64> = (self.routes.iter()).filter(|(_, route)| route.path.is_some()).map(|(&id, _)| id).collect();
        for id in ids {
            let route = self.routes.get_mut(&id).unwrap();
            let (leg, peer) = route.remote.unwrap();
            if !self.node.table.routes.get(&leg).is_some_and(RouteEndpoint::live) {
                continue;
            }
            if route.path.as_mut().unwrap().overdue(now) && self.assess(id, "unanswered", now) {
                continue;
            }
            let path = self.routes.get_mut(&id).unwrap().path.as_mut().unwrap();
            if now < path.next_ping {
                continue;
            }
            let card = &self.node.table.routes[&leg];
            path.next_ping = now + ROUTE_PING_INTERVAL_SECONDS;
            let stamp = (now * 1e9) as u64;
            if let Ok(envelope) = card.ping(stamp) {
                if self.link.submit(&peer, envelope) {
                    path.sent(stamp);
                }
            }
        }
    }

    /// Owner end: after a new sample of route `id`'s path, record the first measurement,
    /// and close a degraded leg with `CLOSE(path_degraded)`, ending the route as a lost bank
    /// slot does. True when the route ended.
    fn assess(&mut self, id: u64, cause: &'static str, now: f64) -> bool {
        let route = self.routes.get_mut(&id).unwrap();
        let (leg, peer) = route.remote.unwrap();
        let path = route.path.as_mut().unwrap();
        let generation = self.node.table.routes.get(&leg).map_or(0, |card| card.generation);
        let estimate = path.estimate();
        let degraded = path.degraded();
        if !path.measured && path.samples >= PATH_MIN_SAMPLES {
            path.measured = true;
            self.control.record(Record::Path { route_id: leg, generation, event: PathEvent::Measured(estimate) });
        }
        if !degraded {
            return false;
        }
        self.control.record(Record::Path { route_id: leg, generation, event: PathEvent::Degraded { cause, estimate } });
        self.close_leg_end(leg, &peer, close_reason::PATH_DEGRADED);
        self.node.held.insert(leg, now + PATH_HOLD_SECONDS);
        self.end_owned(id, leg, generation, true, now);
        true
    }

    /// Owner end: route `route_id` degraded less than `PATH_HOLD_SECONDS` ago, so its next
    /// `OPEN` waits.
    pub fn path_held(&mut self, route_id: u64, now: f64) -> bool {
        self.node.held.retain(|_, until| now < *until);
        self.node.held.contains_key(&route_id)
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
        // A card leg that ended here, after an abort, ends the route as a lost bank slot does.
        let table = &self.node.table;
        let lost: Vec<u64> = (self.routes.iter())
            .filter(|(_, route)| {
                route.remote.is_some_and(|(leg, _)| table.routes.get(&leg).map_or(true, |card| card.closed.is_some()))
            })
            .map(|(&id, _)| id)
            .collect();
        for id in lost {
            self.drive(id, |owner, oracle| owner.close_route(Side::Bank, true, now, oracle));
        }
        self.check_grants(now);
    }

    /// Card device end: check every card leg's grant again (NL-18, NL-22).
    fn check_grants(&mut self, now: f64) {
        let legs: Vec<u64> = self.node.legs.keys().copied().collect();
        for leg in legs {
            let card = &self.node.legs[&leg];
            let check = self.control.leg_grant(leg, card.generation, &card.descriptor, &card.grant, &card.profile);
            let card = self.node.legs.get_mut(&leg).unwrap();
            match check {
                GrantCheck::Valid if card.draining.is_none() => {}
                GrantCheck::Revoked | GrantCheck::Invalid => self.end_leg(leg, close_reason::GRANT_REVOKED),
                // Expired, and a grant that seems valid again does not undo DRAINING (NL-28).
                _ => {
                    let started = card.draining.is_none();
                    let deadline = *card.draining.get_or_insert(now + GRANT_DRAIN_SECONDS);
                    if !card.hints.in_exchange() || now >= deadline {
                        self.end_leg(leg, close_reason::GRANT_EXPIRED);
                    } else if started {
                        let generation = card.generation;
                        let event = GrantEvent::Draining;
                        self.control.record(Record::LegGrant { route_id: leg, generation, event });
                    }
                }
            }
        }
    }

    /// Card device end: close card leg `leg` for its grant and let the bank slot go free.
    /// An exchange still open has an unknown outcome and is not replayed.
    fn end_leg(&mut self, leg: u64, reason: u16) {
        let Some(card) = self.node.legs.get(&leg) else { return };
        let (peer, generation) = (card.peer, card.generation);
        self.close_leg_end(leg, &peer, reason);
        let name = if reason == close_reason::GRANT_EXPIRED { "grant_expired" } else { "grant_revoked" };
        self.detach(leg, "local", name);
        self.control.record(Record::LegGrant { route_id: leg, generation, event: GrantEvent::Ended(name) });
    }

    /// Owner end: send the renewed `grant` on card leg `route_id` while it is live at
    /// `generation` (NL-22); false when it is not.
    pub fn renew_leg(&mut self, route_id: u64, generation: u32, grant: &[u8]) -> bool {
        let Some(id) = self.node.owned.get(&route_id) else { return false };
        let Some((_, peer)) = self.routes.get(id).and_then(|route| route.remote) else { return false };
        let Some(card) = self.node.table.routes.get(&route_id) else { return false };
        if !card.live() || card.generation != generation {
            return false;
        }
        match card.renew(grant) {
            Ok(envelope) => self.link.submit(&peer, envelope),
            Err(_) => false,
        }
    }

    /// Card device end: `DELIVERED` for every card leg whose bank acknowledged more (NL-21).
    pub fn report(&mut self) {
        let legs: Vec<u64> = self.node.legs.keys().copied().collect();
        for leg in legs {
            self.report_leg(leg);
        }
    }

    /// An envelope arrived on the channel from node `peer`.
    pub fn receive(&mut self, peer: &[u8; 16], envelope: &Envelope, now: f64) {
        if envelope.kind == Type::Open {
            // An OPEN that has not crossed a transit node yet, of a route through one, is for
            // the transit node; any other is for the card device end.
            let transit = read_open(envelope).is_ok_and(|(descriptor, _)| descriptor.transit_node.is_some());
            if transit && envelope.hops == 0 {
                self.accept_transit(peer, envelope);
            } else {
                self.accept_leg(peer, envelope);
            }
        } else if self.node.transit.contains_key(&envelope.route_id) {
            self.forward_transit(peer, envelope);
        } else if let Some(&id) = self.node.owned.get(&envelope.route_id) {
            self.receive_owner(id, envelope, now);
        } else if self.node.legs.contains_key(&envelope.route_id) {
            self.receive_card(envelope);
        } else if let Some(reply) = self.node.table.dispatch(envelope).reply {
            self.link.submit(peer, reply);
        }
    }

    fn current(&self, session: &Session) -> bool {
        self.sessions.get(&(session.role, session.wire_id)) == Some(&session.connection_id)
    }

    fn route_of(&self, session: &Session) -> Option<&Route> {
        let id = self.connections.get(&session.connection_id)?.route?;
        self.routes.get(&id)
    }

    fn leg_of(&self, session: &Session) -> Option<&CardLeg> {
        let leg = self.connections.get(&session.connection_id)?.leg?;
        self.node.legs.get(&leg)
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
            let lost = match (side, route.remote) {
                (Side::Bank, Some((leg, _))) => {
                    self.node.table.routes.get(&leg).map_or(true, |card| card.closed.is_some())
                }
                _ => self.connections.get(route.connection(side)).map_or(true, |item| item.port.is_closing()),
            };
            if lost {
                route.owner.connection_lost(side);
            }
        }
        let Route { owner, binding, line, bank, line_wire, bank_wire, bank_offsets, remote, .. } = &mut route;
        let mut adapter = Adapter {
            control: &mut self.control,
            binding,
            sides: [(line.as_str(), *line_wire), (bank.as_str(), *bank_wire)],
            bank: self.connections.get(bank.as_str()).map(|item| &item.port),
            offsets: bank_offsets,
            card: remote.and_then(|(leg, _)| self.node.table.routes.get(&leg)),
        };
        let outputs = call(owner, &mut adapter);
        self.apply(&mut route, outputs);
        if route.owner.is_open() {
            self.routes.insert(id, route);
            return;
        }
        if let Some((leg, _)) = route.remote {
            self.owner_leg_ended(leg, &route);
            self.node.owned.remove(&leg);
            self.node.table.routes.remove(&leg);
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
                Output::Send(Side::Bank, frames) if route.remote.is_some() => {
                    let (leg, peer) = route.remote.unwrap();
                    let parts: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
                    let sent = self.node.table.route_mut(leg).map(|card| card.send(&parts));
                    let delivered = match sent {
                        Some(Ok(envelopes)) => envelopes.into_iter().all(|envelope| self.link.submit(&peer, envelope)),
                        _ => false,
                    };
                    if !delivered {
                        // The leg is gone; the route ends at the next tick.
                        self.close_leg_end(leg, &peer, close_reason::CARD_LOST);
                        route.owner.connection_lost(Side::Bank);
                    }
                }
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
                Output::Closed { notify_bank_loss, .. } => {
                    if let Some((leg, peer)) = route.remote {
                        route.bank_lost = Some(notify_bank_loss);
                        route.exchange_open = Some(route.owner.exchange_open());
                        self.close_leg_end(leg, &peer, close_reason::NORMAL);
                    }
                }
                Output::Aborted { reason, reset_acknowledged, card_acknowledged, card_repeat_acknowledged, .. } => {
                    let delivery = [reset_acknowledged, card_acknowledged, card_repeat_acknowledged];
                    if let Some((leg, peer)) = route.remote {
                        let generation = self.node.table.routes.get(&leg).map_or(0, |card| card.generation);
                        route.observed = observations(delivery).into_iter().map(|(name, _)| name).collect();
                        self.ending(leg, "local", reason);
                        self.control.record(Record::LegClosed {
                            route_id: leg,
                            generation,
                            observed: observations(delivery),
                            reason: Some(reason),
                        });
                        // The card device end closes the bank slot, as the relay does below.
                        self.close_leg_end(leg, &peer, close_reason::CARD_LOST);
                    } else if let Some(item) = self.connections.get_mut(&route.bank) {
                        item.response_timeout = Some(reason);
                        item.delivery = delivery;
                        // Unacknowledged data is discarded, not retransmitted after the route expired.
                        item.port.abort();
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

    /// Close this node's end of card leg `leg` and tell the other end.
    fn close_leg_end(&mut self, leg: u64, peer: &[u8; 16], reason: u16) {
        let Some(card) = self.node.table.route_mut(leg) else { return };
        if card.closed.is_some() {
            return;
        }
        self.ending(leg, "local", close_name(reason));
        let Some(card) = self.node.table.route_mut(leg) else { return };
        if let Ok(envelope) = card.close(reason) {
            self.link.submit(peer, envelope);
        }
    }

    /// Owner end: an envelope of card leg route `id`.
    fn receive_owner(&mut self, id: u64, envelope: &Envelope, now: f64) {
        let (leg, peer) = self.routes[&id].remote.unwrap();
        let card = self.node.table.route_mut(leg).unwrap();
        if envelope.kind == Type::OpenAck {
            if card.opened(envelope).is_err() {
                self.ending(leg, "local", "open_ack_invalid");
                self.close_leg_end(leg, &peer, close_reason::NORMAL);
                self.drop_route(id);
            } else if card.live() {
                let (generation, delivery) = (card.generation, card.delivery);
                self.leg_record(Role::Owner, leg, generation, LegEvent::Live { delivery });
            }
            return;
        }
        let accepted = card.peer_epoch.is_some();
        let outcome = card.receive(envelope);
        if let Some(reply) = outcome.reply.clone() {
            self.link.submit(&peer, reply);
        }
        match outcome.action {
            Action::Deliver => {
                let frame = SignedFrame::decode(outcome.frame.as_deref().unwrap()).expect("checked by the endpoint");
                if BANK_REPORTS.contains(&frame.command) {
                    if let Some(route) = self.routes.get_mut(&id) {
                        route.owner.reset_authorization(now);
                    }
                }
                if frame.command == 1 {
                    self.drive(id, |owner, oracle| owner.receive(Side::Bank, &frame, now, oracle));
                } else {
                    self.drive(id, |owner, oracle| owner.handle_frame(Side::Bank, &frame, now, oracle));
                }
            }
            Action::Rtt => {
                let Some(Value::Timestamp(stamp)) = outcome.value else { return };
                let path = self.routes.get_mut(&id).and_then(|route| route.path.as_mut());
                if path.is_some_and(|path| path.answered(stamp, now)) {
                    self.assess(id, "rtt", now);
                }
            }
            Action::Close => {
                // A CLOSE or ERROR in answer to a broken rule of the other end is this end's.
                let by = if outcome.reply.is_some() { "local" } else { "remote" };
                let reason = outcome.reason.map_or_else(|| "normal".to_string(), reason_name);
                self.ending(leg, by, reason);
                if !accepted {
                    return self.drop_route(id);
                }
                let notify_bank_loss = outcome.reason != Some(Reason::Close(close_reason::NORMAL));
                self.end_owned(id, leg, envelope.generation, notify_bank_loss, now);
            }
            _ => {}
        }
    }

    /// Owner end: card leg `leg` of route `id` ended at its other end or with its channel.
    fn end_owned(&mut self, id: u64, leg: u64, generation: u32, notify_bank_loss: bool, now: f64) {
        if notify_bank_loss {
            // The bank slot is gone; what it had acknowledged is still known here.
            let mut delivery = [None; 3];
            self.drive(id, |owner, oracle| {
                delivery = owner.observe_delivery(oracle);
                Vec::new()
            });
            let observed = observations(delivery);
            if let Some(route) = self.routes.get_mut(&id) {
                route.observed = observed.iter().map(|(name, _)| *name).collect();
            }
            if !observed.is_empty() {
                self.control.record(Record::LegClosed { route_id: leg, generation, observed, reason: None });
            }
        }
        self.drive(id, |owner, oracle| owner.close_route(Side::Bank, notify_bank_loss, now, oracle));
    }

    /// The channel to node `peer` is gone, so every card leg to that node ends (NL-28).
    /// Nothing is replayed: the owner end closes its route as on a bank loss, and the card
    /// device end lets its bank slot go free for a new `OPEN`.
    pub fn channel_lost(&mut self, peer: &[u8; 16], now: f64) {
        let carried: Vec<u64> = (self.node.transit.iter())
            .filter(|(_, entry)| entry.gateway == *peer || entry.sim == *peer)
            .map(|(&route, _)| route)
            .collect();
        for route in carried {
            self.close_transit(route, "channel_lost");
        }
        let legs: Vec<u64> =
            (self.node.legs.iter()).filter(|(_, card)| card.peer == *peer).map(|(&leg, _)| leg).collect();
        for leg in legs {
            self.detach(leg, "channel", "channel_lost");
        }
        let owned: Vec<(u64, u64)> = (self.node.owned.iter())
            .filter(|(_, id)| self.routes.get(id).and_then(|route| route.remote).is_some_and(|(_, to)| to == *peer))
            .map(|(&leg, &id)| (leg, id))
            .collect();
        for (leg, id) in owned {
            let Some(card) = self.node.table.route_mut(leg) else { continue };
            let (accepted, generation) = (card.peer_epoch.is_some(), card.generation);
            // The CLOSE has no channel to travel on.
            let _ = card.close(close_reason::CARD_LOST);
            self.ending(leg, "channel", "channel_lost");
            if accepted {
                self.end_owned(id, leg, generation, true, now);
            } else {
                self.drop_route(id);
            }
        }
    }

    /// Owner end: the card device end refused the leg before the route carried anything.
    fn drop_route(&mut self, id: u64) {
        let Some(route) = self.routes.remove(&id) else { return };
        if let Some((leg, _)) = route.remote {
            self.owner_leg_ended(leg, &route);
            self.node.owned.remove(&leg);
            self.node.table.routes.remove(&leg);
        }
        if let Some(item) = self.connections.get_mut(&route.line) {
            item.route = None;
        }
    }

    /// Card device end: attach an `OPEN`ed card leg to the registered bank slot.
    fn accept_leg(&mut self, peer: &[u8; 16], envelope: &Envelope) {
        let refuse = |routes: &mut Self, code: u16| {
            if let Some(reply) = routes.node.table.refusal(envelope, code) {
                routes.link.submit(peer, reply);
            }
        };
        let Ok((descriptor, grant)) = read_open(envelope) else {
            return refuse(self, error_code::MALFORMED);
        };
        // Directly from the gateway node, or one hop away from the transit node the grant names.
        let path = match descriptor.transit_node {
            Some(transit) => (transit, 1),
            None => (descriptor.gateway_node, 0),
        };
        if (*peer, envelope.hops) != path {
            self.control.record(Record::LegRefused {
                route_id: envelope.route_id,
                generation: envelope.generation,
                gateway: descriptor.gateway_node,
                bank_wire: descriptor.sim_wire_id,
                reason: "path",
            });
            return refuse(self, error_code::GRANT_INVALID);
        }
        let Some(profile) = self.control.leg_profile(envelope.route_id, envelope.generation, &descriptor, &grant)
        else {
            return refuse(self, error_code::GRANT_INVALID);
        };
        let bank = self.sessions.get(&(BANK, descriptor.sim_wire_id)).cloned();
        let Some(bank) = bank.filter(|id| self.connections.get(id).is_some_and(Connection::free)) else {
            return refuse(self, error_code::UNKNOWN_ROUTE);
        };
        let installed = match self.node.table.accept(envelope, delivery_mode::REPORTED) {
            Ok(installed) => installed,
            Err(err) => return refuse(self, err.code),
        };
        let (envelopes, previous) = installed;
        if previous.is_some() {
            if let Some(old) = self.node.legs.remove(&envelope.route_id) {
                if let Some(item) = self.connections.get_mut(&old.connection) {
                    item.leg = None;
                }
                let mut end = End::new("remote", "superseded");
                end.exchange_open = Some(old.hints.in_exchange());
                self.leg_record(Role::Card, envelope.route_id, old.generation, LegEvent::Closed(end));
            }
        }
        for reply in envelopes {
            self.link.submit(peer, reply);
        }
        let item = self.connections.get_mut(&bank).unwrap();
        item.leg = Some(envelope.route_id);
        let hints =
            Hints { ghsfvt_long: profile.ghsfvt_long, require_bank_atr: profile.require_bank_atr, ..Hints::default() };
        self.node.legs.insert(
            envelope.route_id,
            CardLeg {
                connection: bank.clone(),
                peer: *peer,
                gateway_wire: descriptor.gateway_wire_id,
                tracker: DeliveryTracker::default(),
                hints,
                generation: envelope.generation,
                descriptor,
                grant,
                profile,
                draining: None,
            },
        );
        let (route_id, generation) = (envelope.route_id, envelope.generation);
        self.leg_record(Role::Card, route_id, generation, LegEvent::Opened { peer: *peer });
        let live = LegEvent::Live { delivery: delivery_mode::REPORTED };
        self.leg_record(Role::Card, route_id, generation, live);
        self.control.record(Record::LegOpened { connection: bank, route_id, generation });
    }

    /// Transit node: an `OPEN` from the leg's owner end whose grant names this node. A valid
    /// one replaces the route's forwarding entry and goes on to the device end: from the
    /// gateway node to the SIM node toward the card, from the SIM node to the gateway node
    /// toward the line, on a line leg (NL-31).
    fn accept_transit(&mut self, peer: &[u8; 16], envelope: &Envelope) {
        let (route_id, generation) = (envelope.route_id, envelope.generation);
        let refuse = |routes: &mut Self, code: u16, reason: &'static str| {
            routes.node.transit.remove(&route_id);
            let event = TransitEvent::Refused(reason);
            routes.control.record(Record::Transit { route_id, generation, event });
            if let Some(reply) = routes.node.table.refusal(envelope, code) {
                routes.link.submit(peer, reply);
            }
        };
        let (descriptor, grant) = read_open(envelope).expect("checked by the caller");
        let toward = envelope.direction;
        let (owner, device) = match toward {
            Direction::Card => (descriptor.gateway_node, descriptor.sim_node),
            Direction::Line => (descriptor.sim_node, descriptor.gateway_node),
        };
        if *peer != owner {
            return refuse(self, error_code::GRANT_INVALID, "path");
        }
        if let Err(reason) = self.control.transit_grant(route_id, generation, &descriptor, &grant, toward) {
            return refuse(self, error_code::GRANT_INVALID, reason);
        }
        let onward = envelope.forwarded().expect("an OPEN from its origin goes one hop");
        if !self.link.submit(&device, onward) {
            return refuse(self, error_code::UNKNOWN_ROUTE, "unreachable");
        }
        let (gateway_epoch, sim_epoch) = match toward {
            Direction::Card => (Some(envelope.epoch), None),
            Direction::Line => (None, Some(envelope.epoch)),
        };
        let entry = Transit {
            generation,
            gateway: descriptor.gateway_node,
            sim: descriptor.sim_node,
            gateway_epoch,
            sim_epoch,
        };
        self.node.transit.insert(route_id, entry);
        self.control.record(Record::Transit { route_id, generation, event: TransitEvent::Opened });
    }

    /// Transit node: pass an envelope of a forwarded route to the route's other node.
    fn forward_transit(&mut self, peer: &[u8; 16], envelope: &Envelope) {
        let route_id = envelope.route_id;
        let entry = self.node.transit.get_mut(&route_id).unwrap();
        let next = if *peer == entry.gateway {
            entry.sim
        } else if *peer == entry.sim {
            entry.gateway
        } else {
            // Not a node of this route.
            if let Some(reply) = self.node.table.refusal(envelope, error_code::UNKNOWN_ROUTE) {
                self.link.submit(peer, reply);
            }
            return;
        };
        let current = envelope.generation == entry.generation;
        if current && envelope.kind == Type::OpenAck {
            // The device end's epoch, at the SIM node or, on a line leg, at the gateway node.
            if *peer == entry.sim {
                entry.sim_epoch = Some(envelope.epoch);
            } else {
                entry.gateway_epoch = Some(envelope.epoch);
            }
        }
        let Ok(onward) = envelope.forwarded() else {
            // It has crossed a transit node already (NL-10, NL-12).
            if let Some(reply) = self.node.table.refusal(envelope, error_code::MALFORMED) {
                self.link.submit(peer, reply);
            }
            return;
        };
        if !self.link.submit(&next, onward) {
            return self.close_transit(route_id, "unreachable");
        }
        if current && matches!(envelope.kind, Type::Close | Type::Error) {
            let generation = envelope.generation;
            self.node.transit.remove(&route_id);
            let event = TransitEvent::Closed("closed");
            self.control.record(Record::Transit { route_id, generation, event });
        }
    }

    /// Transit node: close route `route_id` at both ends and remove its entry (NL-25). Each
    /// end gets the epoch the other end last sent; a device end that has not answered yet,
    /// this node's.
    fn close_transit(&mut self, route_id: u64, why: &'static str) {
        let Some(entry) = self.node.transit.remove(&route_id) else { return };
        let generation = entry.generation;
        let own = self.node.table.epoch;
        let closes = [
            (entry.gateway, Direction::Line, entry.sim_epoch.unwrap_or(own), close_reason::CARD_LOST),
            (entry.sim, Direction::Card, entry.gateway_epoch.unwrap_or(own), close_reason::LINE_LOST),
        ];
        for (node, direction, epoch, reason) in closes {
            let payload = reason.to_le_bytes().to_vec();
            if let Ok(close) = Envelope::new(Type::Close, route_id, generation, epoch, 0, direction, 1, payload) {
                self.link.submit(&node, close);
            }
        }
        self.control.record(Record::Transit { route_id, generation, event: TransitEvent::Closed(why) });
    }

    /// Card device end: an envelope of card leg `envelope.route_id`.
    fn receive_card(&mut self, envelope: &Envelope) {
        let leg = envelope.route_id;
        let peer = self.node.legs[&leg].peer;
        let outcome = self.node.table.route_mut(leg).unwrap().receive(envelope);
        if let Some(reply) = outcome.reply.clone() {
            self.link.submit(&peer, reply);
        }
        match outcome.action {
            Action::Deliver | Action::Control => {
                let raw = outcome.frame.as_deref().unwrap();
                let card = &self.node.legs[&leg];
                if card.draining.is_some() && outcome.action == Action::Deliver {
                    let frame = SignedFrame::decode(raw).expect("checked by the endpoint");
                    if card.hints.starts_exchange(&frame) {
                        // The grant expired: no new card exchange starts on the leg (NL-22).
                        self.end_leg(leg, close_reason::GRANT_EXPIRED);
                        return;
                    }
                }
                if !self.deliver(leg, outcome.action, raw) {
                    self.close_leg_end(leg, &peer, close_reason::CARD_LOST);
                    self.detach(leg, "local", "card_lost");
                    return;
                }
                self.report_leg(leg);
            }
            Action::Grant => {
                let Some(Value::Grant(raw)) = outcome.value else { return };
                self.renewed(leg, envelope, raw);
            }
            Action::Close => {
                let by = if outcome.reply.is_some() { "local" } else { "remote" };
                let reason = outcome.reason.map_or_else(|| "normal".to_string(), reason_name);
                let connection = self.detach(leg, by, reason);
                // The owner gave up on the bank slot's exchange (`Aborted`).
                if outcome.reason == Some(Reason::Close(close_reason::CARD_LOST)) {
                    if let Some(item) = connection.and_then(|id| self.connections.get_mut(&id)) {
                        item.port.abort();
                    }
                }
            }
            _ => {}
        }
    }

    /// Card device end: a `GRANT` of card leg `leg`. A valid renewal replaces the grant in
    /// force; any other ends the leg with `ERROR`. A draining leg takes no renewal (NL-28).
    fn renewed(&mut self, leg: u64, envelope: &Envelope, raw: Vec<u8>) {
        let card = &self.node.legs[&leg];
        if card.draining.is_some() {
            return;
        }
        let (peer, generation) = (card.peer, card.generation);
        let check = self.control.leg_grant(leg, generation, &card.descriptor, &raw, &card.profile);
        if check == GrantCheck::Valid {
            self.node.legs.get_mut(&leg).unwrap().grant = raw;
            self.control.record(Record::LegGrant { route_id: leg, generation, event: GrantEvent::Renewed });
            return;
        }
        let (code, name) = match check {
            GrantCheck::Expired => (error_code::GRANT_EXPIRED, "grant_expired"),
            _ => (error_code::GRANT_INVALID, "grant_invalid"),
        };
        if let Some(endpoint) = self.node.table.route_mut(leg) {
            endpoint.closed = Some(Reason::Error(code));
        }
        if let Some(reply) = self.node.table.refusal(envelope, code) {
            self.link.submit(&peer, reply);
        }
        self.detach(leg, "local", format!("error_{name}"));
        self.control.record(Record::LegGrant { route_id: leg, generation, event: GrantEvent::Ended(name) });
    }

    /// Write a frame or control of card leg `leg` to its bank slot; false when it is gone.
    fn deliver(&mut self, leg: u64, action: Action, raw: &[u8]) -> bool {
        let card = self.node.legs.get_mut(&leg).unwrap();
        let Some(item) = self.connections.get_mut(&card.connection) else { return false };
        let Some(session) = item.session.as_mut() else { return false };
        let local_wire = session.wire_id;
        let (data, frame) = if action == Action::Deliver {
            let frame = SignedFrame::decode(raw).expect("checked by the endpoint");
            (frame.relay(local_wire), Some(frame))
        } else {
            let (_, command, aux) = wire::decode_control(raw).expect("checked by the endpoint");
            (wire::control(local_wire, command, aux).expect("a valid local control").to_vec(), None)
        };
        if !session.send(&mut item.port, &[&data]) {
            return false;
        }
        card.tracker.delivered(data.len() as u64, item.port.written());
        if let Some(frame) = frame {
            card.hints.delivered(&frame);
            if frame.command == 50 {
                item.bank_reset_dispatched = true;
            }
        }
        true
    }

    /// Card device end: forward a frame of the bank slot to the owner end.
    fn forward(&mut self, leg: u64, frame: &SignedFrame) {
        let card = &self.node.legs[&leg];
        let (peer, raw) = (card.peer, frame.relay(card.gateway_wire));
        let sent = self.node.table.route_mut(leg).map(|endpoint| endpoint.send(&[&raw]));
        let delivered = match sent {
            Some(Ok(envelopes)) => envelopes.into_iter().all(|envelope| self.link.submit(&peer, envelope)),
            _ => false,
        };
        if !delivered {
            self.close_leg_end(leg, &peer, close_reason::CARD_LOST);
            self.detach(leg, "local", "card_lost");
        }
    }

    fn report_leg(&mut self, leg: u64) {
        let Some(card) = self.node.legs.get_mut(&leg) else { return };
        let Some(item) = self.connections.get(&card.connection) else { return };
        let Some(endpoint) = self.node.table.routes.get_mut(&leg) else { return };
        if endpoint.delivery != delivery_mode::REPORTED || !endpoint.live() {
            return;
        }
        let Some(offset) = card.tracker.advance(|end| item.port.acknowledged(end)) else { return };
        if let Ok(envelope) = endpoint.delivered(Some(offset)) {
            let peer = card.peer;
            self.link.submit(&peer, envelope);
        }
    }

    /// Card device end: forget card leg `leg`, which `by` ended for `reason` (NL-39); the
    /// bank slot's connection id.
    fn detach(&mut self, leg: u64, by: &'static str, reason: impl Into<String>) -> Option<String> {
        let card = self.node.legs.remove(&leg)?;
        self.node.table.routes.remove(&leg);
        if let Some(item) = self.connections.get_mut(&card.connection) {
            item.leg = None;
        }
        let mut end = End::new(by, reason);
        end.exchange_open = Some(card.hints.in_exchange());
        self.leg_record(Role::Card, leg, card.generation, LegEvent::Closed(end));
        Some(card.connection)
    }

    fn leg_record(&mut self, role: Role, route_id: u64, generation: u32, event: LegEvent) {
        self.control.record(Record::Leg { role, route_id, generation, event });
    }

    /// Owner end: the first known cause of card leg `leg`'s end; a later one changes nothing.
    fn ending(&mut self, leg: u64, by: &'static str, reason: impl Into<String>) {
        if self.node.owned.contains_key(&leg) {
            self.node.causes.entry(leg).or_insert_with(|| (by, reason.into()));
        }
    }

    /// Owner end: record the end of card leg `leg` of `route`, before the leg is forgotten.
    fn owner_leg_ended(&mut self, leg: u64, route: &Route) {
        let Some(generation) = self.node.table.routes.get(&leg).map(|card| card.generation) else { return };
        let (by, reason) = self.node.causes.remove(&leg).unwrap_or(("local", "normal".to_string()));
        let mut end = End::new(by, reason);
        end.bank_lost = route.bank_lost;
        end.exchange_open = route.exchange_open;
        end.observed = route.observed.clone();
        end.path = route.path.as_ref().filter(|path| path.samples > 0).map(Path::estimate);
        self.leg_record(Role::Owner, leg, generation, LegEvent::Closed(end));
    }

    fn close_route(&mut self, session: &Session, notify_bank_loss: bool, now: f64) {
        if let Some(leg) = self.connections.get(&session.connection_id).and_then(|item| item.leg) {
            let peer = self.node.legs[&leg].peer;
            let reason = if notify_bank_loss { close_reason::CARD_LOST } else { close_reason::NORMAL };
            self.close_leg_end(leg, &peer, reason);
            self.detach(leg, "local", close_name(reason));
            return;
        }
        let Some(route) = self.route_of(session) else { return };
        let side = Self::side(route, session);
        let id = self.connections[&session.connection_id].route.unwrap();
        self.drive(id, |owner, oracle| owner.close_route(side, notify_bank_loss, now, oracle));
    }

    fn closed_record(&self, session: &Session, reason: &str) -> Record {
        let item = &self.connections[&session.connection_id];
        let (observed, reason) = if session.role == BANK {
            (observations(item.delivery), bank_close_reason(item.response_timeout, reason))
        } else {
            (Vec::new(), reason.to_string())
        };
        Record::Closed {
            connection: session.connection_id.clone(),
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

impl<P: Port, C: Control, L: Link> listener::Relay for Routes<P, C, L> {
    fn expects_bank_atr(&self, session: Option<&Session>) -> bool {
        let Some(session) = session else { return true };
        if let Some(leg) = self.leg_of(session) {
            return !leg.hints.bank_data;
        }
        match self.route_of(session) {
            None => true,
            Some(route) => route.bank == session.connection_id && !route.owner.bank_data(),
        }
    }

    fn get_response_size(&self, session: Option<&Session>) -> Option<usize> {
        let session = session?;
        if let Some(leg) = self.leg_of(session) {
            return leg.hints.get_response_size();
        }
        let route = self.route_of(session).filter(|route| route.bank == session.connection_id)?;
        route.owner.get_response_size()
    }

    fn physical_route(&self, session: &Session) -> bool {
        self.route_of(session).is_some() || self.leg_of(session).is_some()
    }

    fn reset_authorization(&mut self, session: &Session, now: f64) {
        // Behind a card leg the owner end does this when the report arrives.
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
        let Connection { port, session: own, leg, .. } = item;
        let echoed = own.as_mut().is_some_and(|own| own.send(port, &[&frame.encode()]));
        if let Some(leg) = *leg {
            // Answered here and forwarded, so that the owner end sees the bank alive (NL-34).
            self.forward(leg, frame);
        } else if echoed {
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
        if let Some(leg) = item.leg {
            // The owner end observes delivery from the last report when the leg closes.
            self.report_leg(leg);
        } else if let Some(id) = item.route.filter(|id| self.routes[id].bank == session.connection_id) {
            let mut delivery = [None; 3];
            self.drive(id, |owner, oracle| {
                delivery = owner.observe_delivery(oracle);
                Vec::new()
            });
            self.connections.get_mut(&session.connection_id).unwrap().delivery = delivery;
        }
        self.connections.get_mut(&session.connection_id).unwrap().port.abort();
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
        let dispatched = item.bank_reset_dispatched;
        if let Some(leg) = item.leg {
            if frame.command == 0 && !dispatched {
                // No reset crossed this bank's legs: a startup ATR stays on this node (NL-35).
                self.event(session, Some(0), "startup_atr_observed", "observed");
                return;
            }
            let card = self.node.legs.get_mut(&leg).unwrap();
            card.hints.forwarded(frame);
            let finished = card.draining.is_some() && !card.hints.in_exchange();
            self.forward(leg, frame);
            if finished && self.node.legs.contains_key(&leg) {
                // The exchange that the expired grant let finish has ended (NL-22).
                self.end_leg(leg, close_reason::GRANT_EXPIRED);
            }
            return;
        }
        if !self.current(session) {
            return;
        }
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
