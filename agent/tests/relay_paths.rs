//! Route-level `PING` (NL-23): the owner end measures each card leg's path end to end and
//! closes a leg whose RTT and variation reach the binding's limit. Three relays exchange
//! envelopes over an in-memory network whose channels each have their own latency; a clock
//! steps the relays as the server's maintenance thread does.
//!
//! The same fleet checks the records that both ends keep of the leg (NL-39): who ended it
//! and why, for each way a leg ends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use opengoip_agent::legs::{End, Event, Role};
use opengoip_agent::listener::{Relay as _, Session, Sink};
use opengoip_agent::node_link::{close_reason, delivery_mode, Direction, Envelope, RouteDescriptor, Type};
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{
    path_limit, Binding, Control, Link, PathEstimate, PathEvent, Port, Profile, Record, Remote, Routes,
    PATH_HOLD_SECONDS, PATH_RTT_CEILING_SECONDS,
};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::{SignedFrame, BANK, MODULE};

const GATEWAY: [u8; 16] = [0x11; 16];
const SIM: [u8; 16] = [0x22; 16];
const TRANSIT: [u8; 16] = [0x33; 16];
const LINE_WIRE: u32 = 101;
const BANK_WIRE: u32 = 202;
const ROUTE: u64 = 9;
/// The clock's step: finer than the maintenance thread's, so that RTTs come out exact.
const STEP: f64 = 0.001;

#[derive(Clone, Default)]
struct Socket(Arc<Mutex<bool>>);

impl Sink for Socket {
    fn write(&mut self, _data: &[u8]) {}

    fn close(&mut self) {
        *self.0.lock().unwrap() = true;
    }

    fn is_closing(&self) -> bool {
        *self.0.lock().unwrap()
    }

    fn buffered(&self) -> usize {
        0
    }
}

impl Port for Socket {
    fn written(&self) -> u64 {
        0
    }

    fn acknowledged(&self, _end: u64) -> Option<bool> {
        Some(true)
    }
}

#[derive(Default)]
struct Script {
    records: Vec<Record>,
    closed: Vec<bool>,
}

#[derive(Clone, Default)]
struct Scripted(Arc<Mutex<Script>>);

impl Scripted {
    fn paths(&self) -> Vec<PathEvent> {
        (self.0.lock().unwrap().records.iter())
            .filter_map(|record| match record {
                Record::Path { route_id: ROUTE, generation: 1, event } => Some(*event),
                _ => None,
            })
            .collect()
    }

    fn closed(&self) -> Vec<bool> {
        self.0.lock().unwrap().closed.clone()
    }

    /// The leg records of route `ROUTE`: role, generation and event.
    fn legs(&self) -> Vec<(Role, u32, Event)> {
        (self.0.lock().unwrap().records.iter())
            .filter_map(|record| match record {
                Record::Leg { role, route_id: ROUTE, generation, event } => Some((*role, *generation, event.clone())),
                _ => None,
            })
            .collect()
    }

    /// The owner end's own record of the bank's delivery when it gave up on the bank.
    fn leg_closed(&self) -> Vec<Vec<&'static str>> {
        (self.0.lock().unwrap().records.iter())
            .filter_map(|record| match record {
                Record::LegClosed { route_id: ROUTE, observed, .. } => {
                    Some(observed.iter().map(|(name, _)| *name).collect())
                }
                _ => None,
            })
            .collect()
    }

    /// How the leg of `generation` ended at this end; it ended once.
    fn end(&self, generation: u32) -> End {
        let ends: Vec<End> = (self.legs().into_iter())
            .filter_map(|(_, number, event)| match event {
                Event::Closed(end) if number == generation => Some(end),
                _ => None,
            })
            .collect();
        assert_eq!(ends.len(), 1, "{:?}", self.legs());
        ends.into_iter().next().unwrap()
    }
}

impl Control for Scripted {
    fn check(&mut self, _binding: &str) -> Check {
        Check::Ready
    }

    fn card_started(&mut self, _binding: &str) -> bool {
        true
    }

    fn reset_saved(&mut self, _binding: &str) -> bool {
        true
    }

    fn route_closed(&mut self, _binding: &str, notify_bank_loss: bool, _idle_binding: bool) -> bool {
        self.0.lock().unwrap().closed.push(notify_bank_loss);
        notify_bank_loss
    }

    fn record(&mut self, record: Record) {
        self.0.lock().unwrap().records.push(record);
    }

    fn leg_profile(
        &mut self,
        _route_id: u64,
        _generation: u32,
        _descriptor: &RouteDescriptor,
        _grant: &[u8],
    ) -> Option<Profile> {
        Some(Profile { ghsfvt_long: true, require_bank_atr: false })
    }

    fn transit_grant(
        &mut self,
        _route_id: u64,
        _generation: u32,
        _descriptor: &RouteDescriptor,
        _grant: &[u8],
        _toward: Direction,
    ) -> Result<(), &'static str> {
        Ok(())
    }
}

/// An envelope in flight: when it arrives, from, to.
type Flight = (f64, [u8; 16], [u8; 16], Envelope);
/// A channel direction: from, to.
type Pair = ([u8; 16], [u8; 16]);

/// Channels with a latency per direction, each in order as a TCP channel is.
#[derive(Clone, Default)]
struct Network {
    clock: Arc<Mutex<f64>>,
    latency: Arc<Mutex<HashMap<Pair, f64>>>,
    flights: Arc<Mutex<Vec<Flight>>>,
    /// Every channel refuses what it is given, as a channel that just went down.
    refuse: Arc<Mutex<bool>>,
}

impl Network {
    fn set(&self, from: [u8; 16], to: [u8; 16], seconds: f64) {
        let mut latency = self.latency.lock().unwrap();
        latency.insert((from, to), seconds);
        latency.insert((to, from), seconds);
    }
}

struct Wire {
    node: [u8; 16],
    network: Network,
}

impl Link for Wire {
    fn submit(&mut self, peer: &[u8; 16], envelope: Envelope) -> bool {
        if *self.network.refuse.lock().unwrap() {
            return false;
        }
        let now = *self.network.clock.lock().unwrap();
        let latency = self.network.latency.lock().unwrap().get(&(self.node, *peer)).copied().unwrap_or(0.0);
        let mut flights = self.network.flights.lock().unwrap();
        // Nothing overtakes an envelope already on the same channel.
        let queued = (flights.iter()).filter(|(_, from, to, _)| (*from, *to) == (self.node, *peer)).map(|f| f.0);
        let arrival = queued.fold(now + latency, f64::max);
        flights.push((arrival, self.node, *peer, envelope));
        true
    }
}

type Relay = Routes<Socket, Scripted, Wire>;

fn session(connection: &str, role: u16, wire_id: u32) -> Session {
    Session {
        connection_id: connection.into(),
        generation: format!("gen-{connection}"),
        wire_id,
        role,
        device_id: connection.into(),
        ordinal: 1,
        mode: Transport::parse("tcp").unwrap(),
        cipher: Vec::new(),
        registered: true,
        smbt32: false,
        disconnect_reason: None,
        bytes_written: 0,
        bank_requires_registration: false,
        idle_binding: None,
    }
}

fn descriptor_of(transit: bool) -> RouteDescriptor {
    RouteDescriptor {
        gateway_node: GATEWAY,
        gateway_line: [0x55; 16],
        gateway_wire_id: LINE_WIRE,
        sim_node: SIM,
        sim_source: [0x66; 16],
        sim_wire_id: BANK_WIRE,
        source_kind: 1,
        transit_node: transit.then_some(TRANSIT),
    }
}

struct Fleet {
    gateway: Relay,
    transit: Relay,
    sim: Relay,
    controls: [Scripted; 3],
    network: Network,
    /// Every envelope delivered: when, from, to.
    log: Vec<Flight>,
    bank: Session,
    bank_socket: Socket,
    now: f64,
}

impl Fleet {
    fn new() -> Fleet {
        let network = Network::default();
        let controls = [Scripted::default(), Scripted::default(), Scripted::default()];
        let relay = |node: [u8; 16], control: &Scripted, epoch: u32| {
            Routes::with_link(control.clone(), Wire { node, network: network.clone() }, epoch)
        };
        let mut gateway = relay(GATEWAY, &controls[0], 3);
        let transit = relay(TRANSIT, &controls[1], 4);
        let mut sim = relay(SIM, &controls[2], 5);
        let (mut line, mut bank) = (session("line-conn", MODULE, LINE_WIRE), session("bank-conn", BANK, BANK_WIRE));
        gateway.accept("line-conn", Socket::default());
        gateway.register(&mut line, 1.0);
        let bank_socket = Socket::default();
        sim.accept("bank-conn", bank_socket.clone());
        sim.register(&mut bank, 1.0);
        Fleet { gateway, transit, sim, controls, network, log: Vec::new(), bank, bank_socket, now: 1.0 }
    }

    fn line(&self) -> Session {
        session("line-conn", MODULE, LINE_WIRE)
    }

    /// The line sends a frame to the card, at once. Its sequence is the line's wire id, so
    /// that a reset is tracked to the bank's acknowledgement.
    fn line_frame(&mut self, command: u16, payload: &[u8]) {
        let mut line = self.line();
        let frame = SignedFrame {
            wire_id: LINE_WIRE,
            command,
            source_role: MODULE,
            sequence: LINE_WIRE as i32,
            digest: [7; 16],
            payload: payload.to_vec(),
        };
        self.gateway.handle(&mut line, &frame, &mut Socket::default(), self.now);
    }

    /// The bank slot sends a frame to the card's owner, at once.
    fn bank_frame(&mut self, payload: &[u8]) {
        let frame = SignedFrame {
            wire_id: BANK_WIRE,
            command: 0,
            source_role: BANK,
            sequence: 1,
            digest: [7; 16],
            payload: payload.to_vec(),
        };
        let (mut bank, mut socket) = (self.bank.clone(), self.bank_socket.clone());
        self.sim.handle(&mut bank, &frame, &mut socket, self.now);
    }

    /// An envelope of `kind` that crossed the network, oldest first.
    fn first(&self, from: [u8; 16], to: [u8; 16], kind: Type) -> Envelope {
        self.sent(from, to, kind).first().copied().cloned().expect("no such envelope")
    }

    /// Open the route with this RTT limit and let `OPEN` and `OPEN_ACK` cross.
    fn open(&mut self, transit: bool, rtt_limit_ms: Option<u32>) {
        self.send_open(transit, rtt_limit_ms, 1);
        while !self.gateway.leg_live(ROUTE) {
            self.step();
        }
    }

    /// Send the `OPEN` of `generation` without waiting for its answer.
    fn send_open(&mut self, transit: bool, rtt_limit_ms: Option<u32>, generation: u32) {
        let binding = Binding {
            id: "binding-path".into(),
            line_wire: LINE_WIRE,
            bank_wire: BANK_WIRE,
            ghsfvt_long: true,
            require_bank_atr: false,
            restart_after_peer: false,
            authorized: true,
            remote: Some(Remote {
                route_id: ROUTE,
                generation,
                descriptor: descriptor_of(transit),
                grant: b"grant".to_vec(),
            }),
            rtt_limit_ms,
        };
        *self.network.clock.lock().unwrap() = self.now;
        assert!(self.gateway.open(&binding, self.now));
        // No PING before the card device end accepted the leg.
        self.gateway.probe(self.now);
        assert!(self.network.flights.lock().unwrap().iter().all(|flight| flight.3.kind == Type::Open));
    }

    /// Deliver what has arrived by now, then run the owner end's probe.
    fn step(&mut self) {
        self.now += STEP;
        *self.network.clock.lock().unwrap() = self.now;
        loop {
            let next = {
                let mut flights = self.network.flights.lock().unwrap();
                let at = (0..flights.len())
                    .filter(|&index| flights[index].0 <= self.now)
                    .min_by(|&a, &b| flights[a].0.total_cmp(&flights[b].0));
                at.map(|index| flights.remove(index))
            };
            let Some((arrival, from, to, envelope)) = next else { break };
            let relay = match to {
                GATEWAY => &mut self.gateway,
                TRANSIT => &mut self.transit,
                _ => &mut self.sim,
            };
            relay.receive(&from, &envelope, self.now);
            self.log.push((arrival, from, to, envelope));
        }
        self.gateway.probe(self.now);
    }

    fn run(&mut self, seconds: f64) {
        let until = self.now + seconds;
        while self.now < until {
            self.step();
        }
    }

    fn sent(&self, from: [u8; 16], to: [u8; 16], kind: Type) -> Vec<&Envelope> {
        (self.log.iter())
            .filter(|(_, f, t, envelope)| (*f, *t, envelope.kind) == (from, to, kind))
            .map(|(_, _, _, envelope)| envelope)
            .collect()
    }

    fn measured(&self) -> PathEstimate {
        match self.controls[0].paths()[..] {
            [PathEvent::Measured(estimate), ..] => estimate,
            ref other => panic!("no measurement: {other:?}"),
        }
    }

    fn degraded(&self) -> Option<(&'static str, PathEstimate)> {
        (self.controls[0].paths().into_iter()).find_map(|event| match event {
            PathEvent::Degraded { cause, estimate } => Some((cause, estimate)),
            _ => None,
        })
    }
}

#[test]
fn a_direct_route_measures_its_rtt_end_to_end() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.020);
    fleet.open(false, None);
    fleet.run(5.0);
    let estimate = fleet.measured();
    assert!((39_000..=42_000).contains(&estimate.rtt_us), "{estimate:?}");
    assert!(estimate.rttvar_us <= 20_500, "half the first sample, then shrinking: {estimate:?}");
    assert_eq!((estimate.lost, estimate.limit_us), (0, 2_000_000), "no limit of its own: the ceiling");
    // One PING a second, each answered by the card device end with its own stamp.
    let stamps = |kind, from, to| -> Vec<Vec<u8>> {
        fleet.sent(from, to, kind).into_iter().map(|envelope| envelope.payload.clone()).collect()
    };
    let (pings, pongs) = (stamps(Type::Ping, GATEWAY, SIM), stamps(Type::Pong, SIM, GATEWAY));
    assert!((5..=6).contains(&pings.len()), "{}", pings.len());
    assert_eq!(pings[..pongs.len()], pongs[..]);
    assert_eq!(fleet.controls[0].paths().len(), 1, "measured once, never degraded");
    assert!(fleet.gateway.leg_live(ROUTE));
}

#[test]
fn a_route_through_a_transit_node_measures_both_hops() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, TRANSIT, 0.030);
    fleet.network.set(TRANSIT, SIM, 0.050);
    fleet.open(true, None);
    fleet.run(4.0);
    let estimate = fleet.measured();
    assert!((159_000..=164_000).contains(&estimate.rtt_us), "twice 30 ms and 50 ms: {estimate:?}");
    // PING and PONG cross the transit node like every other envelope of the route.
    assert!(fleet.sent(GATEWAY, SIM, Type::Ping).is_empty());
    assert!(fleet.sent(TRANSIT, SIM, Type::Ping).iter().all(|ping| ping.hops == 1));
    assert!(fleet.sent(TRANSIT, GATEWAY, Type::Pong).iter().all(|pong| pong.hops == 1));
    assert!(!fleet.sent(TRANSIT, GATEWAY, Type::Pong).is_empty());
    assert!(fleet.gateway.leg_live(ROUTE));

    // The second hop slows down past the ceiling: the CLOSE(path_degraded) crosses the
    // transit node, which removes its entry, and the SIM node frees the bank slot.
    fleet.network.set(TRANSIT, SIM, 1.5);
    fleet.run(6.0);
    let (cause, estimate) = fleet.degraded().expect("degraded");
    assert_eq!((cause, estimate.limit_us), ("unanswered", 2_000_000));
    let close = fleet.sent(TRANSIT, SIM, Type::Close);
    assert_eq!(close.len(), 1);
    assert_eq!(u16::from_le_bytes([close[0].payload[0], close[0].payload[1]]), close_reason::PATH_DEGRADED);
    assert!(fleet.transit.transit_routes().is_empty());
    assert!(!fleet.sim.physical_route(&fleet.bank) && !fleet.bank_socket.is_closing());
}

#[test]
fn a_path_slower_than_the_binding_limit_degrades_the_route() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.080);
    fleet.open(false, Some(100));
    let opened = fleet.now;
    while fleet.gateway.routes() > 0 {
        assert!(fleet.now < opened + 4.0, "not degraded");
        fleet.step();
    }
    // The third PING went 2 s after the first, and was overdue 100 ms later.
    assert!((2.1..2.11).contains(&(fleet.now - opened)), "{}", fleet.now - opened);
    let degraded_at = fleet.now;
    fleet.run(0.2);
    // Each PING is still unanswered after 100 ms: lost, and a sample of its age.
    let (cause, estimate) = fleet.degraded().expect("degraded");
    assert_eq!((cause, estimate.samples, estimate.lost, estimate.limit_us), ("unanswered", 3, 3, 100_000));
    // Three samples, all lost: a late PONG of a PING already counted gave no second one.
    assert!(estimate.rtt_us >= 100_000, "{estimate:?}");
    // The leg closed with CLOSE(path_degraded); the route ended as on a lost bank slot.
    let close = fleet.sent(GATEWAY, SIM, Type::Close);
    assert_eq!(close.len(), 1);
    assert_eq!(u16::from_le_bytes([close[0].payload[0], close[0].payload[1]]), close_reason::PATH_DEGRADED);
    assert_eq!(fleet.gateway.routes(), 0);
    assert_eq!(fleet.controls[0].closed(), vec![true], "the line hears of its lost bank");
    // The card device end lets the bank slot go free and keeps it connected.
    assert!(!fleet.sim.physical_route(&fleet.bank));
    assert!(!fleet.bank_socket.is_closing());
    // The route's next OPEN waits one channel PING interval.
    let now = degraded_at;
    assert!(fleet.gateway.path_held(ROUTE, fleet.now));
    assert!(fleet.gateway.path_held(ROUTE, now + PATH_HOLD_SECONDS - 1.0));
    assert!(!fleet.gateway.path_held(ROUTE, now + PATH_HOLD_SECONDS));
    assert!(!fleet.gateway.path_held(ROUTE + 1, now));
}

#[test]
fn the_hold_is_one_channel_ping_interval() {
    assert_eq!(PATH_HOLD_SECONDS, opengoip_agent::channel::PING_INTERVAL_SECONDS);
}

#[test]
fn the_ceiling_bounds_every_limit() {
    assert_eq!(path_limit(None), PATH_RTT_CEILING_SECONDS);
    assert_eq!(path_limit(Some(150)), 0.150);
    assert_eq!(path_limit(Some(5000)), PATH_RTT_CEILING_SECONDS);
    // Without a limit of its own a route degrades at the ceiling: 2.4 s round trips.
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 1.2);
    fleet.open(false, None);
    // PINGs overdue 2 s after they went: the third one is the third sample.
    fleet.run(3.9);
    assert_eq!(fleet.degraded(), None, "two samples");
    fleet.run(0.2);
    let (cause, estimate) = fleet.degraded().expect("degraded");
    assert_eq!((cause, estimate.limit_us), ("unanswered", 2_000_000));
    assert_eq!(fleet.gateway.routes(), 0);
}

#[test]
fn rtt_variation_degrades_a_path_whose_every_sample_is_under_the_limit() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.010);
    fleet.open(false, Some(300));
    // Round trips of 20 ms and 250 ms by turns: every one under 300 ms. The latency changes
    // half way between two PINGs.
    fleet.run(0.5);
    for turn in 0..6 {
        fleet.network.set(GATEWAY, SIM, if turn % 2 == 0 { 0.125 } else { 0.010 });
        fleet.run(1.0);
    }
    let (cause, estimate) = fleet.degraded().expect("degraded");
    assert_eq!((cause, estimate.lost), ("rtt", 0));
    assert!(estimate.rtt_us < 300_000 && estimate.rtt_us + 4 * estimate.rttvar_us >= 300_000, "{estimate:?}");
}

#[test]
fn a_steady_path_under_the_limit_stays_live() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.050);
    fleet.open(false, Some(300));
    fleet.run(30.0);
    assert_eq!(fleet.degraded(), None);
    assert_eq!(fleet.controls[0].paths().len(), 1);
    assert!(fleet.gateway.leg_live(ROUTE));
    assert!(fleet.sent(GATEWAY, SIM, Type::Close).is_empty());
}

#[test]
fn a_pong_for_a_ping_this_end_did_not_send_gives_no_sample() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.020);
    fleet.open(false, Some(100));
    // PONGs with stamps of no PING, in the SIM node's epoch, before any real one returns.
    for stamp in [1u64, 2, 3] {
        let pong = Envelope::new(Type::Pong, ROUTE, 1, 5, 0, Direction::Line, 0, stamp.to_le_bytes().to_vec()).unwrap();
        fleet.gateway.receive(&SIM, &pong, fleet.now);
    }
    assert!(fleet.controls[0].paths().is_empty(), "no sample from a stamp this end did not send");
    fleet.run(3.5);
    assert_eq!(fleet.measured().samples, 3);
    assert!((39_000..=42_000).contains(&fleet.measured().rtt_us));
}

fn opened(peer: [u8; 16]) -> Event {
    Event::Opened { peer }
}

fn live() -> Event {
    Event::Live { delivery: delivery_mode::REPORTED }
}

#[test]
fn both_ends_record_a_degraded_leg_from_open_to_close() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.080);
    fleet.open(false, Some(100));
    while fleet.gateway.routes() > 0 {
        fleet.step();
    }
    fleet.run(0.2);
    let owner = fleet.controls[0].legs();
    assert_eq!(owner[..2], [(Role::Owner, 1, opened(SIM)), (Role::Owner, 1, live())]);
    let end = fleet.controls[0].end(1);
    assert_eq!(
        (end.by, end.reason.as_str(), end.bank_lost, end.exchange_open),
        ("local", "path_degraded", Some(true), Some(false))
    );
    let path = end.path.expect("the path's estimate");
    assert_eq!((path.samples, path.lost, path.limit_us), (3, 3, 100_000));
    assert!(end.observed.is_empty());
    let card = fleet.controls[2].legs();
    assert_eq!(card[..2], [(Role::Card, 1, opened(GATEWAY)), (Role::Card, 1, live())]);
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.exchange_open), ("remote", "path_degraded", Some(false)));
    assert_eq!((end.bank_lost, end.path), (None, None));
}

#[test]
fn a_leg_through_a_transit_node_names_it_as_peer_at_both_ends() {
    let mut fleet = Fleet::new();
    fleet.open(true, None);
    fleet.run(0.1);
    assert_eq!(fleet.controls[0].legs()[0], (Role::Owner, 1, opened(TRANSIT)));
    assert_eq!(fleet.controls[2].legs()[0], (Role::Card, 1, opened(TRANSIT)));
    // The transit node holds no leg of its own.
    assert!(fleet.controls[1].legs().is_empty());
}

#[test]
fn the_line_leaving_ends_the_leg_normally_at_both_ends() {
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.run(3.5);
    let line = fleet.line();
    fleet.gateway.disconnect(&line, "tcp_peer_reset", fleet.now);
    fleet.run(0.1);
    let end = fleet.controls[0].end(1);
    assert_eq!(
        (end.by, end.reason.as_str(), end.bank_lost, end.exchange_open),
        ("local", "normal", Some(false), Some(false))
    );
    assert!(end.path.is_some_and(|path| path.samples >= 3), "{end:?}");
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("remote", "normal"));
}

#[test]
fn the_bank_slot_leaving_ends_the_leg_as_card_lost() {
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.run(0.1);
    let bank = fleet.bank.clone();
    fleet.sim.disconnect(&bank, "tcp_peer_reset", fleet.now);
    fleet.run(0.1);
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.exchange_open), ("local", "card_lost", Some(false)));
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("remote", "card_lost", Some(true)));
    assert_eq!(fleet.controls[0].closed(), vec![true]);
}

#[test]
fn a_new_registration_of_the_bank_slot_ends_the_leg_normally() {
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.run(0.1);
    fleet.sim.accept("bank-again", Socket::default());
    let mut again = session("bank-again", BANK, BANK_WIRE);
    fleet.sim.register(&mut again, fleet.now);
    fleet.run(0.1);
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("local", "normal"));
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("remote", "normal", Some(false)));
}

#[test]
fn a_lost_channel_ends_the_leg_with_its_exchange_open() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.050);
    fleet.open(false, None);
    // The line resets the card; the bank has not answered when the channel goes.
    fleet.line_frame(50, &[]);
    fleet.run(0.01);
    fleet.gateway.channel_lost(&SIM, fleet.now);
    fleet.sim.channel_lost(&GATEWAY, fleet.now);
    let end = fleet.controls[0].end(1);
    assert_eq!(
        (end.by, end.reason.as_str(), end.bank_lost, end.exchange_open),
        ("channel", "channel_lost", Some(true), Some(true))
    );
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("channel", "channel_lost"));
}

#[test]
fn a_refused_open_ends_the_owners_record_before_it_went_live() {
    let mut fleet = Fleet::new();
    let bank = fleet.bank.clone();
    fleet.sim.disconnect(&bank, "tcp_peer_reset", fleet.now);
    fleet.send_open(false, None, 1);
    fleet.run(0.1);
    assert_eq!(fleet.gateway.routes(), 0);
    let owner = fleet.controls[0].legs();
    assert_eq!(owner.len(), 2, "opened and closed, never live: {owner:?}");
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("remote", "error_unknown_route", None));
    assert!(fleet.controls[2].legs().is_empty());
}

#[test]
fn a_close_in_flight_does_not_change_an_ended_leg() {
    let mut fleet = Fleet::new();
    fleet.network.set(GATEWAY, SIM, 0.050);
    fleet.open(false, None);
    // The bank slot goes; before the card device end's CLOSE arrives, the line leaves.
    let bank = fleet.bank.clone();
    fleet.sim.disconnect(&bank, "tcp_peer_reset", fleet.now);
    let line = fleet.line();
    fleet.gateway.disconnect(&line, "tcp_peer_reset", fleet.now);
    fleet.run(0.2);
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("local", "normal", Some(false)));
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("local", "card_lost"));
}

#[test]
fn an_open_the_channel_refuses_ends_its_record_as_unsent() {
    let mut fleet = Fleet::new();
    *fleet.network.refuse.lock().unwrap() = true;
    let binding = Binding {
        id: "binding-path".into(),
        line_wire: LINE_WIRE,
        bank_wire: BANK_WIRE,
        ghsfvt_long: true,
        require_bank_atr: false,
        restart_after_peer: false,
        authorized: true,
        remote: Some(Remote {
            route_id: ROUTE,
            generation: 1,
            descriptor: descriptor_of(false),
            grant: b"grant".to_vec(),
        }),
        rtt_limit_ms: None,
    };
    assert!(!fleet.gateway.open(&binding, fleet.now));
    assert_eq!(fleet.controls[0].legs()[0], (Role::Owner, 1, opened(SIM)));
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("local", "unsent", None));
}

#[test]
fn a_second_open_ack_ends_the_leg_as_invalid() {
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    let ack = fleet.first(SIM, GATEWAY, Type::OpenAck);
    fleet.gateway.receive(&SIM, &ack, fleet.now);
    fleet.run(0.1);
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("local", "open_ack_invalid"));
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("remote", "normal"));
}

#[test]
fn an_end_that_answers_a_broken_rule_ended_the_leg() {
    // The owner end gets the bank's ATR again and answers with ERROR(sequence_gap).
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.line_frame(50, &[]);
    fleet.run(0.1);
    fleet.bank_frame(&[0x3B, 0x00]);
    fleet.run(0.1);
    let atr = fleet.first(SIM, GATEWAY, Type::Frame);
    fleet.gateway.receive(&SIM, &atr, fleet.now);
    fleet.run(0.1);
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("local", "error_sequence_gap", Some(true)));
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("remote", "error_sequence_gap"));

    // The card device end gets a frame again and answers with ERROR(sequence_gap).
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.line_frame(50, &[]);
    fleet.run(0.1);
    let frame = fleet.first(GATEWAY, SIM, Type::Frame);
    fleet.sim.receive(&GATEWAY, &frame, fleet.now);
    fleet.run(0.1);
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("local", "error_sequence_gap"));
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("remote", "error_sequence_gap", Some(true)));
}

#[test]
fn a_silent_bank_ends_the_leg_with_the_owners_timeout() {
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.line_frame(50, &[]);
    fleet.run(0.1);
    let reset_at = fleet.now;
    while fleet.gateway.routes() > 0 {
        assert!(fleet.now < reset_at + 40.0, "the owner end waited too long");
        fleet.gateway.tick(fleet.now);
        fleet.run(0.5);
    }
    fleet.run(0.1);
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("local", "bank_slot_reset_timeout", Some(true)));
    // The bank's delivery as the owner end recorded it when it gave up.
    assert_eq!(fleet.controls[0].leg_closed(), vec![end.observed.clone()]);
    assert!(!end.observed.is_empty());
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.exchange_open), ("remote", "card_lost", Some(true)));
}

#[test]
fn a_newer_generation_supersedes_the_card_device_ends_leg() {
    // The gateway node opens the route's next generation on another bank slot of the SIM
    // node, before the CLOSE of the first one arrived.
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.sim.accept("bank-two", Socket::default());
    fleet.sim.register(&mut session("bank-two", BANK, BANK_WIRE + 1), fleet.now);
    let mut open = fleet.first(GATEWAY, SIM, Type::Open);
    let mut descriptor = descriptor_of(false);
    descriptor.sim_wire_id = BANK_WIRE + 1;
    open.generation = 2;
    open.payload = [descriptor.encode(), b"grant".to_vec()].concat();
    fleet.sim.receive(&GATEWAY, &open, fleet.now);
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.exchange_open), ("remote", "superseded", Some(false)));
    assert_eq!(fleet.controls[2].legs().last().unwrap(), &(Role::Card, 2, live()));
}

#[test]
fn a_bank_slot_that_takes_no_frame_ends_the_leg_as_card_lost() {
    let mut fleet = Fleet::new();
    fleet.open(false, None);
    fleet.bank_socket.clone().close();
    fleet.line_frame(50, &[]);
    fleet.run(0.1);
    let end = fleet.controls[2].end(1);
    assert_eq!((end.by, end.reason.as_str()), ("local", "card_lost"));
    let end = fleet.controls[0].end(1);
    assert_eq!((end.by, end.reason.as_str(), end.bank_lost), ("remote", "card_lost", Some(true)));
}
