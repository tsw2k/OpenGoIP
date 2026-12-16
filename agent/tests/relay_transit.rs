//! Transit forwarding (NL-10): a route between two NAT nodes runs through the public
//! transit node that its grant names. Three relays, a gateway node, a transit node and a
//! SIM node, exchange envelopes over an in-memory network that can lose a channel.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use opengoip_agent::listener::{Relay as _, Session, Sink};
use opengoip_agent::node_link::{close_reason, error_code, Direction, Envelope, RouteDescriptor, RouteTable, Type};
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{Binding, Control, Link, Port, Profile, Record, Remote, Routes, TransitEvent};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::{SignedFrame, BANK, MODULE};

const GATEWAY: [u8; 16] = [0x11; 16];
const SIM: [u8; 16] = [0x22; 16];
const TRANSIT: [u8; 16] = [0x33; 16];
const OTHER: [u8; 16] = [0x44; 16];
const LINE_WIRE: u32 = 101;
const BANK_WIRE: u32 = 202;
const ROUTE: u64 = 9;

#[derive(Clone, Default)]
struct Socket(Arc<Mutex<(u64, bool)>>);

impl Socket {
    fn written(&self) -> u64 {
        self.0.lock().unwrap().0
    }
}

impl Sink for Socket {
    fn write(&mut self, data: &[u8]) {
        self.0.lock().unwrap().0 += data.len() as u64;
    }

    fn close(&mut self) {
        self.0.lock().unwrap().1 = true;
    }

    fn is_closing(&self) -> bool {
        self.0.lock().unwrap().1
    }

    fn buffered(&self) -> usize {
        0
    }
}

impl Port for Socket {
    fn written(&self) -> u64 {
        self.0.lock().unwrap().0
    }

    fn acknowledged(&self, _end: u64) -> Option<bool> {
        Some(true)
    }
}

#[derive(Default)]
struct Script {
    /// The transit grant check's answer; Ok when None.
    transit: Option<&'static str>,
    /// The direction of each `OPEN` whose transit grant was checked.
    toward: Vec<Direction>,
    records: Vec<Record>,
    /// `route_closed` calls: whether the line hears of a lost bank.
    closed: Vec<bool>,
}

#[derive(Clone, Default)]
struct Scripted(Arc<Mutex<Script>>);

impl Scripted {
    fn refuse_transit(&self, reason: &'static str) {
        self.0.lock().unwrap().transit = Some(reason);
    }

    fn transit_events(&self) -> Vec<TransitEvent> {
        (self.0.lock().unwrap().records.iter())
            .filter_map(|record| match record {
                Record::Transit { route_id: ROUTE, event, .. } => Some(*event),
                _ => None,
            })
            .collect()
    }

    fn refused_paths(&self) -> usize {
        (self.0.lock().unwrap().records.iter())
            .filter(|record| matches!(record, Record::LegRefused { route_id: ROUTE, reason: "path", .. }))
            .count()
    }

    fn closed(&self) -> Vec<bool> {
        self.0.lock().unwrap().closed.clone()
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
        descriptor: &RouteDescriptor,
        grant: &[u8],
        toward: Direction,
    ) -> Result<(), &'static str> {
        assert_eq!((descriptor, grant), (&descriptor_of(), &b"grant"[..]));
        self.0.lock().unwrap().toward.push(toward);
        self.0.lock().unwrap().transit.map_or(Ok(()), Err)
    }
}

/// An envelope on its way: from, to.
type Hop = ([u8; 16], [u8; 16], Envelope);
/// A channel direction: from, to.
type Pair = ([u8; 16], [u8; 16]);

#[derive(Clone, Default)]
struct Network {
    queue: Arc<Mutex<VecDeque<Hop>>>,
    /// Channels that are down, as (from, to).
    down: Arc<Mutex<HashSet<Pair>>>,
}

impl Network {
    fn cut(&self, from: [u8; 16], to: [u8; 16]) {
        self.down.lock().unwrap().insert((from, to));
    }
}

/// One node's channels.
struct Wire {
    node: [u8; 16],
    network: Network,
}

impl Link for Wire {
    fn submit(&mut self, peer: &[u8; 16], envelope: Envelope) -> bool {
        if self.network.down.lock().unwrap().contains(&(self.node, *peer)) {
            return false;
        }
        self.network.queue.lock().unwrap().push_back((self.node, *peer, envelope));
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

fn descriptor_of() -> RouteDescriptor {
    RouteDescriptor {
        gateway_node: GATEWAY,
        gateway_line: [0x55; 16],
        gateway_wire_id: LINE_WIRE,
        sim_node: SIM,
        sim_source: [0x66; 16],
        sim_wire_id: BANK_WIRE,
        source_kind: 1,
        transit_node: Some(TRANSIT),
    }
}

fn frame(wire_id: u32, command: u16, role: u16, payload: &[u8]) -> SignedFrame {
    SignedFrame { wire_id, command, source_role: role, sequence: 1, digest: [7; 16], payload: payload.to_vec() }
}

fn code(envelope: &Envelope) -> u16 {
    u16::from_le_bytes([envelope.payload[0], envelope.payload[1]])
}

/// A gateway node with a line, a transit node and a SIM node with a bank slot.
struct Fleet {
    gateway: Relay,
    transit: Relay,
    sim: Relay,
    controls: [Scripted; 3],
    network: Network,
    /// Every envelope delivered, in order.
    log: Vec<Hop>,
    line: Session,
    line_socket: Socket,
    bank: Session,
    bank_socket: Socket,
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
        let (line_socket, bank_socket) = (Socket::default(), Socket::default());
        let (mut line, mut bank) = (session("line-conn", MODULE, LINE_WIRE), session("bank-conn", BANK, BANK_WIRE));
        gateway.accept("line-conn", line_socket.clone());
        gateway.register(&mut line, 1.0);
        sim.accept("bank-conn", bank_socket.clone());
        sim.register(&mut bank, 1.0);
        Fleet { gateway, transit, sim, controls, network, log: Vec::new(), line, line_socket, bank, bank_socket }
    }

    fn deliver(&mut self, now: f64) {
        loop {
            let next = self.network.queue.lock().unwrap().pop_front();
            let Some((from, to, envelope)) = next else { return };
            let relay = match to {
                GATEWAY => &mut self.gateway,
                TRANSIT => &mut self.transit,
                SIM => &mut self.sim,
                _ => {
                    self.log.push((from, to, envelope));
                    continue;
                }
            };
            relay.receive(&from, &envelope, now);
            self.log.push((from, to, envelope));
        }
    }

    fn binding(generation: u32) -> Binding {
        Binding {
            id: "binding-transit".into(),
            line_wire: LINE_WIRE,
            bank_wire: BANK_WIRE,
            ghsfvt_long: true,
            require_bank_atr: false,
            restart_after_peer: false,
            authorized: true,
            remote: Some(Remote { route_id: ROUTE, generation, descriptor: descriptor_of(), grant: b"grant".to_vec() }),
            rtt_limit_ms: None,
        }
    }

    /// Open the route and let OPEN and OPEN_ACK cross.
    fn open(&mut self) -> bool {
        let opened = self.gateway.open(&Fleet::binding(1), 1.0);
        self.deliver(1.0);
        opened
    }

    fn sent(&self, from: [u8; 16], to: [u8; 16]) -> Vec<&Envelope> {
        (self.log.iter()).filter(|(f, t, _)| (*f, *t) == (from, to)).map(|(_, _, envelope)| envelope).collect()
    }

    fn last(&self, from: [u8; 16], to: [u8; 16]) -> &Envelope {
        self.sent(from, to).pop().unwrap()
    }

    fn live(&self) -> bool {
        self.gateway.leg_live(ROUTE) && self.sim.physical_route(&self.bank)
    }
}

#[test]
fn a_route_between_two_nat_nodes_runs_through_its_transit_node() {
    let mut fleet = Fleet::new();
    assert!(fleet.open());
    assert!(fleet.live());
    assert_eq!(fleet.transit.transit_routes(), vec![ROUTE]);
    assert_eq!(fleet.controls[1].transit_events(), vec![TransitEvent::Opened]);
    // OPEN and OPEN_ACK: one hop each way through the transit node, never directly.
    let open = fleet.sent(GATEWAY, TRANSIT)[0].clone();
    assert_eq!((open.kind, open.hops), (Type::Open, 0));
    assert_eq!(fleet.sent(TRANSIT, SIM)[0], &Envelope { hops: 1, ..open });
    let ack = fleet.sent(SIM, TRANSIT)[0].clone();
    assert_eq!((ack.kind, ack.hops), (Type::OpenAck, 0));
    assert_eq!(fleet.sent(TRANSIT, GATEWAY)[0], &Envelope { hops: 1, ..ack });

    // The line's reset reaches the bank slot, and the bank's ATR the line.
    let (bank_before, line_before) = (fleet.bank_socket.written(), fleet.line_socket.written());
    let mut line_socket = fleet.line_socket.clone();
    fleet.gateway.handle(&mut fleet.line, &frame(LINE_WIRE, 50, MODULE, &[]), &mut line_socket, 1.1);
    fleet.deliver(1.1);
    assert!(fleet.bank_socket.written() > bank_before, "the reset reached the bank slot");
    let mut bank_socket = fleet.bank_socket.clone();
    fleet.sim.handle(&mut fleet.bank, &frame(BANK_WIRE, 0, BANK, &[0x3B, 0x00]), &mut bank_socket, 1.2);
    fleet.deliver(1.2);
    assert!(fleet.line_socket.written() > line_before, "the ATR reached the line");
    let frames = |from, to| fleet.sent(from, to).into_iter().filter(|envelope| envelope.kind == Type::Frame).count();
    assert!(frames(TRANSIT, SIM) >= 1 && frames(TRANSIT, GATEWAY) >= 1);
    assert!(fleet
        .sent(TRANSIT, SIM)
        .iter()
        .chain(fleet.sent(TRANSIT, GATEWAY).iter())
        .all(|envelope| envelope.hops == 1));
    assert!(fleet.sent(GATEWAY, SIM).is_empty() && fleet.sent(SIM, GATEWAY).is_empty());
    assert!(fleet.live());
}

#[test]
fn the_transit_node_forwards_only_for_a_grant_that_names_it() {
    // The grant check refuses: the gateway node's route ends, nothing reaches the SIM node.
    let mut fleet = Fleet::new();
    fleet.controls[1].refuse_transit("not_transit");
    assert!(fleet.open());
    let refusal = fleet.last(TRANSIT, GATEWAY);
    assert_eq!((refusal.kind, code(refusal)), (Type::Error, error_code::GRANT_INVALID));
    assert!(fleet.sent(TRANSIT, SIM).is_empty());
    assert!(fleet.transit.transit_routes().is_empty());
    assert_eq!(fleet.gateway.routes(), 0, "the refused route is dropped");
    assert_eq!(fleet.controls[1].transit_events(), vec![TransitEvent::Refused("not_transit")]);

    // The OPEN must come from the gateway node the grant names.
    let mut fleet = Fleet::new();
    let open = RouteTable::new(7).open(ROUTE, 1, &descriptor_of(), b"grant").unwrap().0.pop().unwrap();
    fleet.transit.receive(&OTHER, &open, 1.0);
    fleet.deliver(1.0);
    assert_eq!(code(fleet.last(TRANSIT, OTHER)), error_code::GRANT_INVALID);
    assert_eq!(fleet.controls[1].transit_events(), vec![TransitEvent::Refused("path")]);

    // Without a channel to the SIM node the OPEN goes nowhere.
    let mut fleet = Fleet::new();
    fleet.network.cut(TRANSIT, SIM);
    assert!(fleet.open());
    assert_eq!(code(fleet.last(TRANSIT, GATEWAY)), error_code::UNKNOWN_ROUTE);
    assert_eq!(fleet.controls[1].transit_events(), vec![TransitEvent::Refused("unreachable")]);
    assert_eq!(fleet.gateway.routes(), 0);
}

#[test]
fn the_sim_node_takes_a_transit_route_only_from_its_transit_node() {
    let mut fleet = Fleet::new();
    let mut table = RouteTable::new(7);
    // Directly from the gateway node: the SIM node is not the transit node and refuses.
    let open = table.open(ROUTE, 1, &descriptor_of(), b"grant").unwrap().0.pop().unwrap();
    fleet.controls[2].refuse_transit("not_transit");
    fleet.sim.receive(&GATEWAY, &open, 1.0);
    assert!(!fleet.sim.physical_route(&fleet.bank));
    assert_eq!(fleet.controls[2].transit_events(), vec![TransitEvent::Refused("not_transit")]);
    // One hop away, but from another node than the named transit node.
    let open = table.open(ROUTE, 2, &descriptor_of(), b"grant").unwrap().0.pop().unwrap();
    fleet.sim.receive(&OTHER, &open.forwarded().unwrap(), 1.0);
    fleet.deliver(1.0);
    assert!(!fleet.sim.physical_route(&fleet.bank));
    assert_eq!(fleet.controls[2].refused_paths(), 1);
    assert_eq!(code(fleet.last(SIM, OTHER)), error_code::GRANT_INVALID);
    // A direct route that arrives one hop away has crossed a node its grant does not name.
    let direct = RouteDescriptor { transit_node: None, ..descriptor_of() };
    let open = table.open(ROUTE, 3, &direct, b"grant").unwrap().0.pop().unwrap();
    fleet.sim.receive(&GATEWAY, &open.forwarded().unwrap(), 1.0);
    assert!(!fleet.sim.physical_route(&fleet.bank));
    assert_eq!(fleet.controls[2].refused_paths(), 2);
    // From the transit node, one hop away: accepted.
    let open = table.open(ROUTE, 4, &descriptor_of(), b"grant").unwrap().0.pop().unwrap();
    fleet.sim.receive(&TRANSIT, &open.forwarded().unwrap(), 1.0);
    assert!(fleet.sim.physical_route(&fleet.bank));
}

#[test]
fn a_transit_node_forwards_one_hop_and_only_between_the_route_nodes() {
    let mut fleet = Fleet::new();
    assert!(fleet.open());
    // An envelope that already crossed a transit node is not forwarded again.
    let raw = frame(BANK_WIRE, 50, MODULE, &[]).encode();
    let mut gateway_side = RouteTable::new(3);
    gateway_side.open(ROUTE, 1, &descriptor_of(), b"grant").unwrap();
    let ack = fleet.sent(TRANSIT, GATEWAY)[0].clone();
    gateway_side.route_mut(ROUTE).unwrap().opened(&ack).unwrap();
    let envelope = gateway_side.route_mut(ROUTE).unwrap().send(&[&raw]).unwrap().pop().unwrap();
    let to_sim = fleet.sent(TRANSIT, SIM).len();
    fleet.transit.receive(&GATEWAY, &envelope.forwarded().unwrap(), 1.1);
    fleet.deliver(1.1);
    assert_eq!(fleet.sent(TRANSIT, SIM).len(), to_sim, "not forwarded");
    let refusal = fleet.last(TRANSIT, GATEWAY);
    assert_eq!((refusal.kind, code(refusal)), (Type::Error, error_code::MALFORMED));
    // A node that is not an end of the route gets no forwarding.
    fleet.transit.receive(&OTHER, &envelope, 1.2);
    fleet.deliver(1.2);
    assert_eq!(fleet.sent(TRANSIT, SIM).len(), to_sim, "not forwarded");
    assert_eq!(code(fleet.last(TRANSIT, OTHER)), error_code::UNKNOWN_ROUTE);
    assert_eq!(fleet.transit.transit_routes(), vec![ROUTE], "the entry stays");
}

#[test]
fn a_close_from_either_end_removes_the_forwarding_entry() {
    // The bank slot disconnects: the SIM node closes the leg, and the CLOSE passes.
    let mut fleet = Fleet::new();
    assert!(fleet.open());
    fleet.sim.disconnect(&fleet.bank.clone(), "tcp_peer_reset", 2.0);
    fleet.deliver(2.0);
    let close = fleet.last(TRANSIT, GATEWAY);
    assert_eq!((close.kind, code(close), close.hops), (Type::Close, close_reason::CARD_LOST, 1));
    assert!(fleet.transit.transit_routes().is_empty());
    assert_eq!(fleet.controls[1].transit_events(), vec![TransitEvent::Opened, TransitEvent::Closed("closed")]);
    fleet.gateway.tick(2.1);
    assert_eq!(fleet.gateway.routes(), 0);
    assert_eq!(fleet.controls[0].closed(), vec![true], "the line hears of its lost bank");

    // The line disconnects: the gateway node closes the route, and the CLOSE passes.
    let mut fleet = Fleet::new();
    assert!(fleet.open());
    fleet.gateway.disconnect(&fleet.line.clone(), "tcp_peer_reset", 2.0);
    fleet.deliver(2.0);
    assert!(fleet.transit.transit_routes().is_empty());
    assert!(!fleet.sim.physical_route(&fleet.bank), "the bank slot is free");
    assert!(!fleet.bank_socket.is_closing());
}

#[test]
fn a_transit_node_that_loses_a_channel_closes_the_route_at_the_other_end() {
    // The channel to the SIM node is lost: the gateway node hears CLOSE(card_lost) in the
    // SIM node's epoch and ends the route as on a lost bank slot.
    let mut fleet = Fleet::new();
    assert!(fleet.open());
    fleet.transit.channel_lost(&SIM, 2.0);
    fleet.deliver(2.0);
    let close = fleet.last(TRANSIT, GATEWAY);
    assert_eq!((close.kind, code(close)), (Type::Close, close_reason::CARD_LOST));
    assert_eq!((close.generation, close.epoch), (1, 5), "the SIM node's epoch");
    assert!(fleet.transit.transit_routes().is_empty());
    assert_eq!(fleet.controls[1].transit_events(), vec![TransitEvent::Opened, TransitEvent::Closed("channel_lost")]);
    fleet.gateway.tick(2.1);
    assert_eq!(fleet.gateway.routes(), 0);
    assert_eq!(fleet.controls[0].closed(), vec![true]);

    // The channel to the gateway node is lost: the SIM node hears CLOSE(line_lost) in the
    // gateway node's epoch, frees the bank slot and keeps it connected.
    let mut fleet = Fleet::new();
    assert!(fleet.open());
    fleet.transit.channel_lost(&GATEWAY, 2.0);
    fleet.deliver(2.0);
    let close = fleet.last(TRANSIT, SIM);
    assert_eq!((close.kind, code(close), close.epoch), (Type::Close, close_reason::LINE_LOST, 3));
    assert!(!fleet.sim.physical_route(&fleet.bank));
    assert!(!fleet.bank_socket.is_closing());

    // An envelope the transit node cannot pass on closes the route at both ends.
    let mut fleet = Fleet::new();
    assert!(fleet.open());
    fleet.network.cut(TRANSIT, SIM);
    let mut line_socket = fleet.line_socket.clone();
    fleet.gateway.handle(&mut fleet.line, &frame(LINE_WIRE, 50, MODULE, &[]), &mut line_socket, 2.0);
    fleet.deliver(2.0);
    assert_eq!(code(fleet.last(TRANSIT, GATEWAY)), close_reason::CARD_LOST);
    assert_eq!(fleet.controls[1].transit_events(), vec![TransitEvent::Opened, TransitEvent::Closed("unreachable")]);
    fleet.gateway.tick(2.1);
    assert_eq!(fleet.gateway.routes(), 0);
}

#[test]
fn a_line_leg_runs_through_the_transit_node_from_its_owner_at_the_sim_node() {
    // Placement (b) (NL-31): the owner end opens a leg toward the line. The OPEN comes from
    // the descriptor's SIM node, the owner, and goes on to its gateway node, the line device end.
    let network = Network::default();
    let control = Scripted::default();
    let mut transit: Relay = Routes::with_link(control.clone(), Wire { node: TRANSIT, network: network.clone() }, 4);
    let take = |network: &Network| network.queue.lock().unwrap().drain(..).collect::<Vec<Hop>>();
    let mut owner = RouteTable::new(5);
    let mut device = RouteTable::new(3);
    let (envelopes, _) = owner.open_toward(ROUTE, 1, &descriptor_of(), b"grant", Direction::Line).unwrap();
    let open = envelopes.last().unwrap().clone();
    assert_eq!(open.direction, Direction::Line);

    // Not from the gateway node: on a line leg that is the device end.
    transit.receive(&GATEWAY, &open, 1.0);
    let refused = take(&network);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (refused[0].1, refused[0].2.kind, code(&refused[0].2)),
        (GATEWAY, Type::Error, error_code::GRANT_INVALID)
    );
    assert!(transit.transit_routes().is_empty());

    transit.receive(&SIM, &open, 1.0);
    assert_eq!(control.0.lock().unwrap().toward, vec![Direction::Line], "the grant is checked as a line leg's");
    let [(from, to, onward)] = &take(&network)[..] else { panic!("one OPEN onward") };
    assert_eq!((*from, *to), (TRANSIT, GATEWAY));
    assert_eq!(onward, &Envelope { hops: 1, ..open.clone() });
    assert_eq!(transit.transit_routes(), vec![ROUTE]);

    let (envelopes, _) = device.accept_as(onward, 1, Direction::Line).unwrap();
    let ack = envelopes.last().unwrap().clone();
    transit.receive(&GATEWAY, &ack, 1.1);
    let [(_, to, ack_onward)] = &take(&network)[..] else { panic!("one OPEN_ACK onward") };
    assert_eq!(*to, SIM);
    owner.route_mut(ROUTE).unwrap().opened(ack_onward).unwrap();

    // The owner's card frames go toward the line.
    let card = frame(LINE_WIRE, 0, BANK, &[0x3B, 0x00]).encode();
    for envelope in owner.route_mut(ROUTE).unwrap().send(&[&card]).unwrap() {
        transit.receive(&SIM, &envelope, 1.2);
    }
    let [(_, to, carried)] = &take(&network)[..] else { panic!("one FRAME onward") };
    assert_eq!(*to, GATEWAY);
    assert_eq!(device.dispatch(carried).action.name(), "deliver");

    // Losing the owner's channel closes the line device end in the owner's epoch.
    transit.channel_lost(&SIM, 2.0);
    let closes = take(&network);
    let toward_line = closes.iter().find(|(_, to, _)| *to == GATEWAY).map(|(_, _, envelope)| envelope).unwrap();
    assert_eq!((toward_line.kind, code(toward_line), toward_line.epoch), (Type::Close, close_reason::CARD_LOST, 5));
    assert_eq!(device.dispatch(toward_line).action.name(), "close");
    let toward_owner = closes.iter().find(|(_, to, _)| *to == SIM).map(|(_, _, envelope)| envelope).unwrap();
    assert_eq!((code(toward_owner), toward_owner.epoch), (close_reason::LINE_LOST, 3), "the device end's epoch");
    assert_eq!(owner.dispatch(toward_owner).action.name(), "close");
}
