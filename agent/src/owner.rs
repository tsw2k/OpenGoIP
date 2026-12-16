//! The route owner: the physical path of `goipcontrol/native_sim_relay.py` `NativeRelay`.
//!
//! One `Owner` holds one route between a GoIP line and a SIM bank slot. It is a pure
//! state machine: the caller passes each received frame with the current monotonic time,
//! runs `tick` every two seconds, and carries out the returned outputs. Authorization
//! checks, persistence fences and TCP delivery state come from an [`Oracle`].
//!
//! The code follows the Python reference statement by statement, including the order of
//! state changes and floating-point time arithmetic, so that both implementations produce
//! the same outputs for the shared relay trace vectors (`agent/vectors/relay`). Change it
//! only together with the reference and the vectors.

use crate::atr;
use crate::card_trace::{hex_bytes, Response, Trace, DEFAULT_PPS};
use crate::wire::{self, SignedFrame, BANK_TEXT_LENGTH_COMMANDS};

pub const BANK_RESPONSE_SILENCE_SECONDS: f64 = 35.0;
pub const BANK_RESET_REPEAT_GAP_SECONDS: f64 = 5.0;
pub const GET_RESPONSE_REPEAT_GAP_SECONDS: f64 = 2.0;
pub const GET_RESPONSE_CACHE_SECONDS: f64 = 2.0;
pub const ROUTE_AUTHORIZATION_SECONDS: f64 = 10.0;
pub const ROUTE_CHECK_INTERVAL_SECONDS: f64 = 2.0;
const ROUTE_DISCOVERY: [u16; 6] = [1, 3, 101, 10, 76, 77];

/// Size of the bank's reply to the Long Command GET RESPONSE `command`: the procedure
/// byte, the requested bytes (P3, where 0 means 256) and the status word.
pub fn get_response_block(command: &[u8]) -> Option<usize> {
    command.get(4).map(|&size| (if size == 0 { 256 } else { size as usize }) + 3)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Line,
    Bank,
}

impl Side {
    pub fn name(self) -> &'static str {
        match self {
            Side::Line => "line",
            Side::Bank => "bank",
        }
    }

    fn other(self) -> Side {
        match self {
            Side::Line => Side::Bank,
            Side::Bank => Side::Line,
        }
    }
}

/// The authority's answer for the route (`validate_route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    Ready,
    IdentityPending,
    Revoked,
}

pub trait Oracle {
    /// Is the binding still authorized for this line and bank slot?
    fn check(&mut self) -> Check;
    /// Record the first card command of this assignment; false when the binding changed.
    fn card_started(&mut self) -> bool;
    /// Fence previous gateway evidence before resetting a card that replied.
    fn reset_saved(&mut self) -> bool;
    /// Close the route record; true when the line should hear about the loss.
    fn route_closed(&mut self, notify_bank_loss: bool, idle_binding: bool) -> bool;
    /// Outputs produced before the route record closes; returns those still to be returned.
    /// A caller that records events as the authority does may take the leading ones here.
    fn before_close(&mut self, outputs: Vec<Output>) -> Vec<Output> {
        outputs
    }
    /// Has the side acknowledged its byte stream up to `end`? None when unknown.
    fn acknowledged(&mut self, side: Side, end: u64) -> Option<bool>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Frames for one write to `side`, in order.
    Send(Side, Vec<Vec<u8>>),
    Event {
        side: Side,
        command: u16,
        reason: &'static str,
        result: &'static str,
    },
    Trace(crate::card_trace::Entry),
    Closed {
        notify_bank_loss: bool,
        idle_binding: bool,
    },
    Aborted {
        side: Side,
        reason: &'static str,
        reset_acknowledged: Option<bool>,
        card_acknowledged: Option<bool>,
        card_repeat_acknowledged: Option<bool>,
    },
}

#[derive(Debug, Clone)]
pub struct Config {
    pub line_wire: u32,
    pub bank_wire: u32,
    pub ghsfvt_long: bool,
    pub require_bank_atr: bool,
    pub restart_after_peer: bool,
    pub authorized_until: f64,
    /// The bank is behind a Node Link card device end, which answers its keepalives (NL-34).
    pub remote_bank: bool,
}

/// A GET RESPONSE that completed: request payload and sequence, relayed reply, expiry.
#[derive(Debug, Clone)]
struct CachedResponse {
    payload: Vec<u8>,
    sequence: Option<i32>,
    reply: Vec<u8>,
    expires: f64,
}

#[derive(Debug, Clone)]
struct Endpoint {
    wire_id: u32,
    closing: bool,
    bytes_written: u64,
    last_received_at: f64,
    bank_reset_dispatched: bool,
    notify_unbound: bool,
    idle_binding: bool,
    response_timeout: Option<&'static str>,
    reset_acknowledged: Option<bool>,
    card_acknowledged: Option<bool>,
    card_repeat_acknowledged: Option<bool>,
}

impl Endpoint {
    fn new(wire_id: u32, now: f64) -> Self {
        Self {
            wire_id,
            closing: false,
            bytes_written: 0,
            last_received_at: now,
            bank_reset_dispatched: false,
            notify_unbound: false,
            idle_binding: false,
            response_timeout: None,
            reset_acknowledged: None,
            card_acknowledged: None,
            card_repeat_acknowledged: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Owner {
    line: Endpoint,
    bank: Endpoint,
    open: bool,
    remote_bank: bool,
    ghsfvt_long: bool,
    reset_sent: bool,
    bank_data: bool,
    card_request: bool,
    card_started: bool,
    card_response: bool,
    bank_card_pending: bool,
    pending_get_response: Option<Vec<u8>>,
    get_response_sequence: Option<i32>,
    get_response_repeat_after: Option<f64>,
    completed_get_response: Option<CachedResponse>,
    bank_wait_since: Option<f64>,
    bank_reset_since: Option<f64>,
    bank_reset_repeated: bool,
    bank_reset_end: Option<u64>,
    bank_card_end: Option<u64>,
    bank_card_repeat_end: Option<u64>,
    peer_pending: bool,
    restart_after_peer: bool,
    bank_refreshing: bool,
    pending_atr: Option<SignedFrame>,
    authorized_until: f64,
    revoked: bool,
    require_bank_atr: bool,
    card_reported: bool,
    trace: Trace,
}

struct Step<'a, O: Oracle> {
    now: f64,
    oracle: &'a mut O,
    out: Vec<Output>,
}

impl<O: Oracle> Step<'_, O> {
    fn event(&mut self, side: Side, command: u16, reason: &'static str, result: &'static str) {
        self.out.push(Output::Event { side, command, reason, result });
    }
}

impl Owner {
    pub fn new(config: &Config, now: f64) -> Self {
        Self {
            line: Endpoint::new(config.line_wire, now),
            bank: Endpoint::new(config.bank_wire, now),
            open: true,
            remote_bank: config.remote_bank,
            ghsfvt_long: config.ghsfvt_long,
            reset_sent: false,
            bank_data: false,
            card_request: false,
            card_started: false,
            card_response: false,
            bank_card_pending: false,
            pending_get_response: None,
            get_response_sequence: None,
            get_response_repeat_after: None,
            completed_get_response: None,
            bank_wait_since: None,
            bank_reset_since: None,
            bank_reset_repeated: false,
            bank_reset_end: None,
            bank_card_end: None,
            bank_card_repeat_end: None,
            peer_pending: false,
            restart_after_peer: config.restart_after_peer,
            bank_refreshing: false,
            pending_atr: None,
            authorized_until: config.authorized_until,
            revoked: false,
            require_bank_atr: config.require_bank_atr,
            card_reported: false,
            trace: Trace::default(),
        }
    }

    /// False once the route closed or either side's connection is closing.
    pub fn is_live(&self) -> bool {
        self.open && !self.line.closing && !self.bank.closing
    }

    pub fn remote_bank(&self) -> bool {
        self.remote_bank
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// The connection to `side` closed (Python: the session writer closed).
    pub fn connection_lost(&mut self, side: Side) {
        self.endpoint(side).closing = true;
    }

    pub fn card_reported(&mut self) -> bool {
        std::mem::take(&mut self.card_reported)
    }

    /// Does the route wait for the bank's answer to a reset or a card command? A route that
    /// ends now leaves that exchange's outcome unknown (NL-39). A reset in progress keeps
    /// the bank's wait open too.
    pub fn exchange_open(&self) -> bool {
        self.bank_wait_since.is_some()
    }

    /// Has the bank answered the reset? Until then its card data starts with an ATR.
    pub fn bank_data(&self) -> bool {
        self.bank_data
    }

    /// Size of the bank's reply to a pending GHSFVT Long Command GET RESPONSE: the
    /// procedure byte, the requested bytes (P3, where 0 means 256) and the status word.
    pub fn get_response_size(&self) -> Option<usize> {
        get_response_block(self.pending_get_response.as_deref().filter(|_| self.ghsfvt_long)?)
    }

    /// A bank state report arrived: the next card frame checks the route again.
    pub fn reset_authorization(&mut self, now: f64) {
        self.authorized_until = -now;
    }

    /// Has a reset reached the bank slot on its current connection? It outlives the route.
    pub fn bank_reset_dispatched(&self) -> bool {
        self.bank.bank_reset_dispatched
    }

    /// The bank connection already carried a reset for an earlier route.
    pub fn set_bank_reset_dispatched(&mut self) {
        self.bank.bank_reset_dispatched = true;
    }

    /// Offsets of unacknowledged bank writes the route still tracks, in its own byte count.
    pub fn tracked_bank_ends(&self) -> [Option<u64>; 3] {
        [self.bank_reset_end, self.bank_card_end, self.bank_card_repeat_end]
    }

    /// Read the bank's TCP acknowledgement of the tracked writes, as before an abort
    /// (`observe_pending_delivery`): reset, card command and repeated card command.
    pub fn observe_delivery<O: Oracle>(&mut self, oracle: &mut O) -> [Option<bool>; 3] {
        self.observe_bank_delivery(oracle);
        [self.bank.reset_acknowledged, self.bank.card_acknowledged, self.bank.card_repeat_acknowledged]
    }

    /// A frame that is not answered as a keepalive, even A1 (a bank registering again).
    pub fn handle_frame<O: Oracle>(
        &mut self,
        side: Side,
        frame: &SignedFrame,
        now: f64,
        oracle: &mut O,
    ) -> Vec<Output> {
        let mut step = Step { now, oracle, out: Vec::new() };
        self.handle(&mut step, side, frame);
        self.finish(step)
    }

    /// Close the route because `side` disconnected or was replaced (`close_route`); a lost
    /// bank asks the authority whether the line hears about it.
    pub fn close_route<O: Oracle>(
        &mut self,
        side: Side,
        notify_bank_loss: bool,
        now: f64,
        oracle: &mut O,
    ) -> Vec<Output> {
        let mut step = Step { now, oracle, out: Vec::new() };
        self.close(&mut step, side, None, notify_bank_loss);
        self.finish(step)
    }

    /// The silence and revocation half of `tick` (`expire_routes`).
    pub fn expire_route<O: Oracle>(&mut self, now: f64, oracle: &mut O) -> Vec<Output> {
        let mut step = Step { now, oracle, out: Vec::new() };
        self.expire(&mut step);
        self.finish(step)
    }

    /// The authorization half of `tick` (`refresh_route_authorizations`).
    pub fn refresh_route<O: Oracle>(&mut self, now: f64, oracle: &mut O) -> Vec<Output> {
        let mut step = Step { now, oracle, out: Vec::new() };
        self.refresh_authorization(&mut step);
        self.finish(step)
    }

    fn endpoint(&mut self, side: Side) -> &mut Endpoint {
        match side {
            Side::Line => &mut self.line,
            Side::Bank => &mut self.bank,
        }
    }

    fn wire_id(&self, side: Side) -> u32 {
        match side {
            Side::Line => self.line.wire_id,
            Side::Bank => self.bank.wire_id,
        }
    }

    fn finish<O: Oracle>(&mut self, step: Step<'_, O>) -> Vec<Output> {
        debug_assert!(self.trace.entries.is_empty());
        step.out
    }

    /// Card trace entries take their place among the outputs as they are written.
    fn traced<O: Oracle>(&mut self, step: &mut Step<'_, O>) {
        step.out.extend(self.trace.entries.drain(..).map(Output::Trace));
    }

    /// A frame from the line (role MODULE) or the bank (role BANK), already authenticated.
    pub fn receive<O: Oracle>(&mut self, side: Side, frame: &SignedFrame, now: f64, oracle: &mut O) -> Vec<Output> {
        let mut step = Step { now, oracle, out: Vec::new() };
        if frame.command == 1 {
            self.keepalive(&mut step, side, frame);
        } else {
            self.handle(&mut step, side, frame);
        }
        self.finish(step)
    }

    /// Periodic maintenance: revoked routes, bank silence, authorization renewal.
    pub fn tick<O: Oracle>(&mut self, now: f64, oracle: &mut O) -> Vec<Output> {
        let mut step = Step { now, oracle, out: Vec::new() };
        self.expire(&mut step);
        self.refresh_authorization(&mut step);
        self.finish(step)
    }

    fn send<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frames: &[&[u8]]) -> bool {
        let endpoint = self.endpoint(side);
        if endpoint.closing || frames.iter().any(|frame| frame.len() > wire::LEGACY_TCP_MAX_FRAME) {
            endpoint.closing = true;
            return false;
        }
        endpoint.bytes_written += frames.iter().map(|frame| frame.len() as u64).sum::<u64>();
        step.out.push(Output::Send(side, frames.iter().map(|frame| frame.to_vec()).collect()));
        true
    }

    fn relay_to<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame) -> bool {
        let raw = frame.relay(self.wire_id(side));
        self.send(step, side, &[&raw])
    }

    fn keepalive<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame) {
        if self.endpoint(side).closing {
            return;
        }
        // A remote bank's keepalive was answered at the card device end; only its liveness counts here.
        let answered = side == Side::Bank && self.remote_bank;
        if answered || self.send(step, side, &[&frame.encode()]) {
            self.endpoint(side).last_received_at = step.now;
            if self.open && side == Side::Bank && self.bank_wait_since.is_some() {
                self.bank_wait_since = Some(step.now);
            }
        }
    }

    fn handle<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame) {
        if self.open && wire::RELAY_COMMANDS.contains(&frame.command) {
            self.handle_physical(step, side, frame);
            return;
        }
        if self.open && wire::REGISTER.contains(&frame.command) && self.is_live() {
            self.endpoint(side).last_received_at = step.now;
            if side == Side::Bank && self.bank_wait_since.is_some() {
                self.bank_wait_since = Some(step.now);
            }
            return;
        }
        self.endpoint(side).last_received_at = step.now;
        if side == Side::Bank && frame.command == 0 && !self.bank.bank_reset_dispatched {
            step.event(Side::Bank, 0, "startup_atr_observed", "observed");
            return;
        }
        if self.open {
            if side == Side::Bank && frame.command == 11 {
                self.close(step, side, Some(frame), false);
                return;
            }
            if side == Side::Bank && self.bank_wait_since.is_some() {
                self.bank_wait_since = Some(step.now);
            }
            if side == Side::Bank && frame.command == 93 && !self.card_started {
                self.bank_refreshing = true;
                self.pending_atr = None;
                step.event(side, 93, "bank_identity_refresh", "observed");
            }
            let checked_at = step.now;
            if frame.command == 50 {
                self.authorized_until = -checked_at;
            }
            let state = step.oracle.check();
            self.authorized_until =
                if state == Check::Ready { checked_at + ROUTE_AUTHORIZATION_SECONDS } else { -checked_at };
            self.revoked = state == Check::Revoked;
            if state == Check::IdentityPending {
                if side == Side::Bank && frame.command == 10 {
                    self.bank_refreshing = false;
                }
                self.hold_bank_atr(side, frame);
                return;
            }
            if state == Check::Revoked {
                self.close(step, side, None, false);
            }
        }
        if !self.open {
            if [50, 200].contains(&frame.command) || ROUTE_DISCOVERY.contains(&frame.command) {
                // Planning a new route belongs to the authority.
                step.event(side, frame.command, "route_attach_requested", "pending");
            }
            return;
        }
        if self.pending_atr.is_some() {
            if side != Side::Bank || !BANK_TEXT_LENGTH_COMMANDS.contains(&frame.command) {
                return;
            }
            let held = self.pending_atr.take().unwrap();
            if !self.forward_bank_atr(step, &held) {
                return;
            }
        }
        if frame.command == 10 && side == Side::Bank {
            if self.bank_refreshing {
                // The bank can send A10 after reporting the same card again.
                self.bank_refreshing = false;
                return;
            }
            if !self.restart_after_peer && !self.relay_to(step, Side::Line, frame) {
                self.close(step, side, None, false);
            }
        }
    }

    fn hold_bank_atr(&mut self, side: Side, frame: &SignedFrame) {
        if side == Side::Bank
            && frame.command == 0
            && self.reset_sent
            && !self.bank_data
            && self.pending_atr.is_none()
            && atr::parse(&frame.payload).is_some()
        {
            self.pending_atr = Some(frame.clone());
        }
    }

    fn handle_physical<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame) {
        if !self.is_live() {
            return;
        }
        self.endpoint(side).last_received_at = step.now;
        if side == Side::Bank && frame.command == 0 && !self.bank.bank_reset_dispatched {
            step.event(Side::Bank, 0, "startup_atr_observed", "observed");
            return;
        }
        let checked_at = step.now;
        if self.authorized_until > checked_at {
            if self.pending_atr.is_none() {
                self.forward_physical(step, side, frame);
            }
            return;
        }
        let state = step.oracle.check();
        self.revoked = state == Check::Revoked;
        if state == Check::Ready {
            self.authorized_until = checked_at + ROUTE_AUTHORIZATION_SECONDS;
            if self.pending_atr.is_none() {
                self.forward_physical(step, side, frame);
            }
            return;
        }
        self.authorized_until = -checked_at;
        if state == Check::IdentityPending {
            self.hold_bank_atr(side, frame);
        }
    }

    fn forward_physical<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame) {
        let now = step.now;
        if self.restart_after_peer && frame.command != 200 && frame.command != 201 {
            return;
        }
        if side == Side::Bank && self.bank_wait_since.is_some() {
            self.bank_wait_since = Some(now);
        }
        if frame.command == 200 {
            self.peer_pending = true;
        } else if frame.command == 201 {
            if !self.peer_pending {
                return;
            }
            self.peer_pending = false;
            if !self.bank_card_pending && (!self.reset_sent || self.bank_data) {
                self.bank_wait_since = None;
            }
            let reply = frame.relay(self.line.wire_id);
            self.answer_peer_type(step, side, frame, reply);
            return;
        } else if frame.command == 50 {
            self.handle_reset(step, side, frame);
            return;
        } else if !self.reset_sent || (frame.source_role == wire::MODULE && !self.bank_data) {
            return;
        } else if side == Side::Bank && !self.bank_data {
            self.forward_bank_atr(step, frame);
            return;
        } else if side == Side::Line && self.completed_get_response.is_some() {
            let cached = self.completed_get_response.clone().unwrap();
            if frame.payload == cached.payload && Some(frame.sequence) == cached.sequence && now < cached.expires {
                if self.send(step, Side::Line, &[&cached.reply]) {
                    step.event(side, 0, "card_get_response_cached_relay", "observed");
                } else {
                    self.close(step, side, None, false);
                }
                return;
            }
            self.completed_get_response = None;
        } else if side == Side::Line && self.pending_get_response.as_deref() == Some(&frame.payload[..]) {
            self.repeat_get_response(step, side, frame);
            return;
        } else if side == Side::Line && !self.card_started && frame.payload != DEFAULT_PPS {
            if !step.oracle.card_started() {
                // The binding changed while the first dispatch was being prepared.
                self.authorized_until = -now;
                return;
            }
            self.card_started = true;
            if !self.open || self.authorized_until <= now || self.bank.closing || self.endpoint(side).closing {
                return;
            }
        }
        let other = side.other();
        if !self.relay_to(step, other, frame) {
            self.close(step, side, None, false);
            return;
        }
        let mut response_kind = None;
        if frame.command == 0 {
            if side == Side::Line {
                let repeated_pps = self.trace.phase == crate::card_trace::Phase::Pps && frame.payload == DEFAULT_PPS;
                self.trace.command(&frame.payload);
                self.traced(step);
                self.bank_card_pending = true;
                if repeated_pps {
                    self.bank_card_repeat_end = Some(self.bank.bytes_written);
                } else {
                    self.bank_card_end = Some(self.bank.bytes_written);
                    self.bank_card_repeat_end = None;
                }
                self.pending_get_response = None;
                self.get_response_repeat_after = None;
                if self.trace.phase == crate::card_trace::Phase::Read && frame.payload.starts_with(&[0xA0, 0xC0, 0, 0])
                {
                    self.pending_get_response = Some(frame.payload.clone());
                    self.get_response_sequence = Some(frame.sequence);
                    if self.trace.show_response {
                        self.get_response_repeat_after = Some(now + GET_RESPONSE_REPEAT_GAP_SECONDS);
                    }
                }
            } else {
                self.get_response_repeat_after = None;
                let kind = self.trace.response(&frame.payload);
                self.traced(step);
                response_kind = Some(kind);
                if self.trace.phase != crate::card_trace::Phase::Read {
                    if kind == Response::Status && self.pending_get_response.is_some() && self.trace.show_response {
                        self.completed_get_response = Some(CachedResponse {
                            payload: self.pending_get_response.clone().unwrap(),
                            sequence: self.get_response_sequence,
                            reply: frame.relay(self.line.wire_id),
                            expires: now + GET_RESPONSE_CACHE_SECONDS,
                        });
                    }
                    self.pending_get_response = None;
                }
            }
        }
        if side == Side::Line && self.bank_wait_since.is_none() {
            self.bank_wait_since = Some(now);
        }
        if frame.command == 0 && side == Side::Bank {
            // The inventory A10 follows the identifiers on this same TCP stream.
            self.bank_refreshing = false;
            if self.pending_get_response.is_none() && response_kind != Some(Response::Procedure) {
                self.bank_card_pending = false;
                self.bank_card_end = None;
                self.bank_card_repeat_end = None;
                if !self.peer_pending {
                    self.bank_wait_since = None;
                }
            }
        }
        if frame.command == 200 {
            step.event(side, 200, "peer_type_relay", "observed");
        } else if side == Side::Line && !self.card_request && frame.payload != DEFAULT_PPS {
            self.card_request = true;
            step.event(side, frame.command, "card_request_relay", "observed");
        } else if matches!(response_kind, Some(Response::Status | Response::Fragment))
            && self.card_request
            && !self.card_response
        {
            self.card_response = true;
            self.card_reported = true;
        }
    }

    fn handle_reset<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame) {
        let tracked = self.ghsfvt_long && frame.sequence as i64 == self.wire_id(side) as i64;
        let repeated = tracked && self.bank_reset_since.is_some();
        if repeated {
            let elapsed = step.now - self.bank_reset_since.unwrap();
            let unacknowledged = match self.bank_reset_end {
                Some(end) => step.oracle.acknowledged(Side::Bank, end) == Some(false),
                None => false,
            };
            if self.bank_reset_repeated
                || elapsed < BANK_RESET_REPEAT_GAP_SECONDS
                || elapsed >= BANK_RESPONSE_SILENCE_SECONDS
                || unacknowledged
            {
                step.event(side, 50, "card_reset_in_progress", "pending");
                return;
            }
        }
        if self.card_response {
            // Fence previous gateway evidence before resetting a card that replied.
            if self.is_live() && !self.revoked && step.oracle.reset_saved() {
                self.authorized_until = step.now + ROUTE_AUTHORIZATION_SECONDS;
                self.send_reset(step, side, frame, tracked, repeated);
            }
        } else {
            self.send_reset(step, side, frame, tracked, repeated);
        }
    }

    fn send_reset<O: Oracle>(
        &mut self,
        step: &mut Step<'_, O>,
        side: Side,
        frame: &SignedFrame,
        tracked: bool,
        repeated: bool,
    ) {
        if !self.relay_to(step, Side::Bank, frame) {
            return;
        }
        if !repeated {
            self.bank_reset_since = if tracked { Some(step.now) } else { None };
        }
        self.bank_reset_repeated = repeated;
        self.reset_sent = true;
        self.bank_data = false;
        self.card_request = false;
        self.card_response = false;
        self.card_reported = false;
        self.bank_card_pending = false;
        self.bank_card_end = None;
        self.bank_card_repeat_end = None;
        self.pending_get_response = None;
        self.get_response_repeat_after = None;
        self.completed_get_response = None;
        self.bank.bank_reset_dispatched = true;
        self.bank_reset_end = if tracked { Some(self.bank.bytes_written) } else { None };
        if self.bank_wait_since.is_none() {
            self.bank_wait_since = Some(step.now);
        }
        self.trace.reset();
        self.traced(step);
        let reason = if repeated { "card_reset_repeat_relay" } else { "card_reset_relay" };
        step.event(side, 50, reason, "observed");
    }

    fn repeat_get_response<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame) {
        let pending = match self.get_response_repeat_after {
            None => true,
            Some(after) => step.now < after || Some(frame.sequence) == self.get_response_sequence,
        };
        if pending {
            step.event(side, 0, "card_get_response_pending", "observed");
            return;
        }
        if let Some(end) = self.bank_card_end {
            if step.oracle.acknowledged(Side::Bank, end) == Some(false) {
                step.event(side, 0, "card_get_response_tcp_pending", "observed");
                return;
            }
        }
        if !self.relay_to(step, Side::Bank, frame) {
            self.close(step, side, None, false);
            return;
        }
        self.get_response_repeat_after = None;
        self.bank_card_repeat_end = Some(self.bank.bytes_written);
        self.trace.add("to_card", "repeat", frame.payload.len(), Some(hex_bytes(&frame.payload)), None);
        self.traced(step);
        step.event(side, 0, "card_get_response_repeat_relay", "observed");
    }

    fn forward_bank_atr<O: Oracle>(&mut self, step: &mut Step<'_, O>, frame: &SignedFrame) -> bool {
        let valid = atr::parse(&frame.payload).is_some();
        if self.require_bank_atr && !valid {
            step.event(Side::Bank, 0, "bank_reset_atr_pending", "pending");
            return true;
        }
        if !self.relay_to(step, Side::Line, frame) {
            return false;
        }
        self.require_bank_atr = false;
        self.bank_data = true;
        self.bank_reset_since = None;
        self.bank_reset_end = None;
        self.trace.atr(&frame.payload, self.ghsfvt_long);
        self.traced(step);
        if !self.peer_pending {
            self.bank_wait_since = None;
        }
        step.event(Side::Bank, 0, "bank_reset_response_relay", "observed");
        true
    }

    fn answer_peer_type<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, frame: &SignedFrame, reply: Vec<u8>) {
        let restart = self.restart_after_peer;
        let mut controls = vec![reply];
        if restart {
            controls.push(wire::control(self.line.wire_id, 40, 0).unwrap().to_vec());
            self.restart_after_peer = false;
        }
        let parts: Vec<&[u8]> = controls.iter().map(Vec::as_slice).collect();
        if !self.send(step, Side::Line, &parts) {
            self.close(step, side, None, false);
            return;
        }
        step.event(side, frame.command, "peer_type_relay", "observed");
        if restart {
            step.event(Side::Line, 40, "modem_restart_after_peer_type", "observed");
        }
    }

    fn close<O: Oracle>(&mut self, step: &mut Step<'_, O>, side: Side, removal: Option<&SignedFrame>, notify: bool) {
        if !self.open {
            return;
        }
        if side == Side::Line
            && self.line.closing
            && self.card_started
            && self.bank_data
            && self.trace.phase == crate::card_trace::Phase::Ready
            && !self.bank_card_pending
            && !self.peer_pending
            && self.pending_atr.is_none()
            && !self.revoked
        {
            // The last APDU ended before GoIP disconnected; the bank socket can serve a fresh reset.
            self.bank.idle_binding = true;
        }
        self.open = false;
        let notify_bank_loss = notify || removal.is_some();
        let idle_binding = self.bank.idle_binding;
        let pending = std::mem::take(&mut step.out);
        step.out = step.oracle.before_close(pending);
        step.out.push(Output::Closed { notify_bank_loss, idle_binding });
        if !step.oracle.route_closed(notify_bank_loss, idle_binding) {
            return;
        }
        if let Some(removal) = removal {
            if self.relay_to(step, Side::Line, removal) {
                step.event(side, removal.command, "bank_card_unavailable_relay", "observed");
            }
        } else {
            let control = wire::control(self.line.wire_id, 91, 0).unwrap();
            if self.send(step, Side::Line, &[&control]) {
                self.line.notify_unbound = true;
                step.event(Side::Line, 91, "bank_binding_lost_sent", "sent");
            }
        }
    }

    fn expire<O: Oracle>(&mut self, step: &mut Step<'_, O>) {
        if !self.open || self.bank.closing {
            return;
        }
        if self.revoked {
            self.close(step, Side::Line, None, false);
            return;
        }
        let reset_since = self.bank_reset_since;
        let wait_since = reset_since.or(self.bank_wait_since);
        if let Some(since) = wait_since {
            if step.now - since >= BANK_RESPONSE_SILENCE_SECONDS {
                self.bank.response_timeout =
                    Some(if reset_since.is_some() { "bank_slot_reset_timeout" } else { "bank_slot_response_timeout" });
                self.abort_bank(step);
            }
        }
    }

    fn observe_bank_delivery<O: Oracle>(&mut self, oracle: &mut O) {
        if let Some(end) = self.bank_reset_end {
            self.bank.reset_acknowledged = oracle.acknowledged(Side::Bank, end);
        } else if let Some(end) = self.bank_card_end {
            self.bank.card_acknowledged = oracle.acknowledged(Side::Bank, end);
            if let Some(end) = self.bank_card_repeat_end {
                self.bank.card_repeat_acknowledged = oracle.acknowledged(Side::Bank, end);
            }
        }
    }

    fn abort_bank<O: Oracle>(&mut self, step: &mut Step<'_, O>) {
        self.observe_bank_delivery(step.oracle);
        // Unacknowledged data is discarded, not retransmitted after the route expired.
        self.bank.closing = true;
        step.out.push(Output::Aborted {
            side: Side::Bank,
            reason: self.bank.response_timeout.unwrap_or("bank_slot_response_timeout"),
            reset_acknowledged: self.bank.reset_acknowledged,
            card_acknowledged: self.bank.card_acknowledged,
            card_repeat_acknowledged: self.bank.card_repeat_acknowledged,
        });
    }

    fn refresh_authorization<O: Oracle>(&mut self, step: &mut Step<'_, O>) {
        if !self.open {
            return;
        }
        let checked_at = step.now;
        let state = step.oracle.check();
        self.authorized_until =
            if state == Check::Ready { checked_at + ROUTE_AUTHORIZATION_SECONDS } else { -checked_at };
        self.revoked = state == Check::Revoked;
        if state == Check::Ready && self.pending_atr.is_some() && self.is_live() {
            let held = self.pending_atr.take().unwrap();
            self.forward_bank_atr(step, &held);
        }
    }
}
