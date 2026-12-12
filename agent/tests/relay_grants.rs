//! Grants of live card legs (NL-22): the owner end sends renewed grants as `GRANT`; the
//! card device end checks each leg's grant again at every route check, takes valid
//! renewals, lets an exchange in progress finish after its grant expired, starts no new
//! one, and closes the leg with `CLOSE(grant_expired)` or `CLOSE(grant_revoked)`.

use std::sync::{Arc, Mutex};

use opengoip_agent::legs::{Event, Role};
use opengoip_agent::listener::{Relay as _, Session, Sink};
use opengoip_agent::node_link::{close_reason, delivery_mode, error_code, Envelope, RouteDescriptor, RouteTable, Type};
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{
    Binding, Control, GrantCheck, GrantEvent, Link, Port, Profile, Record, Remote, Routes, GRANT_DRAIN_SECONDS,
};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::{SignedFrame, BANK, MODULE};

const GATEWAY: [u8; 16] = [0x11; 16];
const SIM: [u8; 16] = [0x22; 16];
const LINE_WIRE: u32 = 101;
const BANK_WIRE: u32 = 202;
const ROUTE: u64 = 7;
const ATR: [u8; 2] = [0x3B, 0x00];
const READ: [u8; 5] = [0xA0, 0xB0, 0x00, 0x00, 0x02];

#[derive(Clone, Default)]
struct Socket(Arc<Mutex<(u64, bool)>>);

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

/// The grant checks the test decides, the grants they saw, and the records.
#[derive(Default)]
struct Script {
    answer: Option<GrantCheck>,
    checked: Vec<Vec<u8>>,
    records: Vec<Record>,
}

#[derive(Clone, Default)]
struct Scripted(Arc<Mutex<Script>>);

impl Scripted {
    fn answer(&self, check: GrantCheck) {
        self.0.lock().unwrap().answer = Some(check);
    }

    fn events(&self) -> Vec<GrantEvent> {
        (self.0.lock().unwrap().records.iter())
            .filter_map(|record| match record {
                Record::LegGrant { route_id: ROUTE, generation: 1, event } => Some(*event),
                _ => None,
            })
            .collect()
    }

    /// How the card device end's record of the leg ended: by, reason, exchange open (NL-39).
    fn end(&self) -> (&'static str, String, Option<bool>) {
        let ends: Vec<_> = (self.0.lock().unwrap().records.iter())
            .filter_map(|record| match record {
                Record::Leg { role: Role::Card, route_id: ROUTE, generation: 1, event: Event::Closed(end) } => {
                    Some((end.by, end.reason.clone(), end.exchange_open))
                }
                _ => None,
            })
            .collect();
        assert_eq!(ends.len(), 1, "{ends:?}");
        ends[0].clone()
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
        Some(profile())
    }

    fn leg_grant(
        &mut self,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
        leg: &Profile,
    ) -> GrantCheck {
        assert_eq!((route_id, generation, descriptor, leg), (ROUTE, 1, &descriptor_of(), &profile()));
        let mut script = self.0.lock().unwrap();
        script.checked.push(grant.to_vec());
        script.answer.unwrap_or(GrantCheck::Valid)
    }
}

fn profile() -> Profile {
    Profile { ghsfvt_long: true, require_bank_atr: false }
}

/// An envelope and the node it went to.
type Sent = ([u8; 16], Envelope);

/// Envelopes a node sent.
#[derive(Clone, Default)]
struct Channel(Arc<Mutex<Vec<Sent>>>);

impl Link for Channel {
    fn submit(&mut self, peer: &[u8; 16], envelope: Envelope) -> bool {
        self.0.lock().unwrap().push((*peer, envelope));
        true
    }
}

impl Channel {
    fn last(&self) -> Envelope {
        self.0.lock().unwrap().last().cloned().unwrap().1
    }

    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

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
        gateway_line: [0x33; 16],
        gateway_wire_id: LINE_WIRE,
        sim_node: SIM,
        sim_source: [0x44; 16],
        sim_wire_id: BANK_WIRE,
        source_kind: 1,
        transit_node: None,
    }
}

fn frame(wire_id: u32, command: u16, role: u16, payload: &[u8]) -> SignedFrame {
    SignedFrame { wire_id, command, source_role: role, sequence: 1, digest: [7; 16], payload: payload.to_vec() }
}

fn reason(envelope: &Envelope) -> (Type, u16) {
    (envelope.kind, u16::from_le_bytes([envelope.payload[0], envelope.payload[1]]))
}

/// A SIM node with a registered bank slot that serves card leg `ROUTE`, and the gateway
/// node's end of that leg.
struct Leg {
    sim: Routes<Socket, Scripted, Channel>,
    control: Scripted,
    channel: Channel,
    socket: Socket,
    bank: Session,
    gateway: RouteTable,
}

impl Leg {
    fn open() -> Leg {
        let (control, channel, socket) = (Scripted::default(), Channel::default(), Socket::default());
        let mut sim = Routes::with_link(control.clone(), channel.clone(), 5);
        let mut bank = session("bank-conn", BANK, BANK_WIRE);
        sim.accept("bank-conn", socket.clone());
        sim.register(&mut bank, 1.0);
        let mut gateway = RouteTable::new(3);
        let open = gateway.open(ROUTE, 1, &descriptor_of(), b"grant-1").unwrap().0.pop().unwrap();
        sim.receive(&GATEWAY, &open, 1.0);
        let ack = channel.last();
        assert_eq!(ack.kind, Type::OpenAck);
        gateway.route_mut(ROUTE).unwrap().opened(&ack).unwrap();
        Leg { sim, control, channel, socket, bank, gateway }
    }

    /// The gateway node sends a card frame on the leg.
    fn card_frame(&mut self, command: u16, payload: &[u8], now: f64) {
        let raw = frame(BANK_WIRE, command, MODULE, payload).encode();
        let envelope = self.gateway.route_mut(ROUTE).unwrap().send(&[&raw]).unwrap().pop().unwrap();
        self.sim.receive(&GATEWAY, &envelope, now);
    }

    /// The bank slot answers with a card frame.
    fn bank_frame(&mut self, payload: &[u8], now: f64) {
        let mut socket = self.socket.clone();
        self.sim.handle(&mut self.bank, &frame(BANK_WIRE, 0, BANK, payload), &mut socket, now);
    }

    fn renew(&mut self, grant: &[u8], now: f64) {
        let envelope = self.gateway.route_mut(ROUTE).unwrap().renew(grant).unwrap();
        self.sim.receive(&GATEWAY, &envelope, now);
    }

    fn live(&self) -> bool {
        self.sim.physical_route(&self.bank)
    }

    /// A reset and its ATR: the card is ready and no exchange is in progress.
    fn started(&mut self) {
        self.card_frame(50, &[], 1.1);
        self.bank_frame(&ATR, 1.2);
    }
}

#[test]
fn a_renewed_grant_replaces_the_one_in_force() {
    let mut leg = Leg::open();
    leg.started();
    leg.sim.tick(2.0);
    assert_eq!(leg.control.0.lock().unwrap().checked, vec![b"grant-1".to_vec()]);
    leg.renew(b"grant-2", 3.0);
    assert_eq!(leg.control.events(), vec![GrantEvent::Renewed]);
    leg.sim.tick(4.0);
    assert_eq!(leg.control.0.lock().unwrap().checked.last().unwrap(), b"grant-2", "the renewal is in force");
    assert!(leg.live());
}

#[test]
fn a_renewal_that_does_not_verify_ends_the_leg_with_an_error() {
    for (check, code, name) in [
        (GrantCheck::Invalid, error_code::GRANT_INVALID, "grant_invalid"),
        (GrantCheck::Revoked, error_code::GRANT_INVALID, "grant_invalid"),
        (GrantCheck::Expired, error_code::GRANT_EXPIRED, "grant_expired"),
    ] {
        let mut leg = Leg::open();
        leg.started();
        leg.control.answer(check);
        leg.renew(b"grant-2", 3.0);
        assert_eq!(reason(&leg.channel.last()), (Type::Error, code));
        assert_eq!(leg.control.events(), vec![GrantEvent::Ended(name)]);
        assert_eq!(leg.control.end(), ("local", format!("error_{name}"), Some(false)));
        assert!(!leg.live(), "the bank slot is free for a new OPEN");
        assert!(!leg.socket.is_closing(), "the bank slot stays connected");
    }
}

#[test]
fn an_expired_grant_closes_an_idle_leg_at_the_next_check() {
    let mut leg = Leg::open();
    leg.started();
    leg.control.answer(GrantCheck::Expired);
    leg.sim.tick(5.0);
    assert_eq!(reason(&leg.channel.last()), (Type::Close, close_reason::GRANT_EXPIRED));
    assert_eq!(leg.control.events(), vec![GrantEvent::Ended("grant_expired")]);
    assert_eq!(leg.control.end(), ("local", "grant_expired".to_string(), Some(false)));
    assert!(!leg.live());
    assert!(!leg.socket.is_closing());
}

#[test]
fn an_exchange_in_progress_finishes_before_the_leg_closes() {
    // A reset awaiting its ATR.
    let mut leg = Leg::open();
    leg.card_frame(50, &[], 1.1);
    leg.control.answer(GrantCheck::Expired);
    leg.sim.tick(5.0);
    assert_eq!(leg.control.events(), vec![GrantEvent::Draining]);
    assert!(leg.live());
    leg.sim.tick(7.0);
    assert!(leg.live(), "still waiting for the ATR");
    let sent = leg.channel.count();
    leg.bank_frame(&ATR, 8.0);
    let sent: Vec<Envelope> =
        leg.channel.0.lock().unwrap()[sent..].iter().map(|(_, envelope)| envelope.clone()).collect();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].kind, Type::Frame, "the ATR reaches the owner end");
    assert_eq!(reason(&sent[1]), (Type::Close, close_reason::GRANT_EXPIRED));
    assert_eq!(leg.control.events(), vec![GrantEvent::Draining, GrantEvent::Ended("grant_expired")]);
    assert!(!leg.live());

    // A read awaiting its data and status, and a SELECT whose 9Fxx status awaits GET RESPONSE.
    for (command, answers) in [
        (&READ[..], vec![vec![0xB0, 0x01, 0x02, 0x90, 0x00]]),
        (&[0xA0, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00][..], vec![vec![0x9F, 0x16]]),
    ] {
        let mut leg = Leg::open();
        leg.started();
        leg.card_frame(0, command, 2.0);
        leg.control.answer(GrantCheck::Expired);
        leg.sim.tick(3.0);
        assert_eq!(leg.control.events(), vec![GrantEvent::Draining]);
        for answer in answers {
            leg.bank_frame(&answer, 3.5);
        }
        if command[1] == 0xA4 {
            assert!(leg.live(), "the GET RESPONSE belongs to the exchange");
            let written = leg.socket.written();
            leg.card_frame(0, &[0xA0, 0xC0, 0x00, 0x00, 0x16], 4.0);
            assert!(leg.socket.written() > written, "the GET RESPONSE reaches the bank");
            let mut response = vec![0xC0];
            response.extend_from_slice(&[0; 0x16]);
            response.extend_from_slice(&[0x90, 0x00]);
            leg.bank_frame(&response, 4.5);
        }
        assert!(!leg.live(), "the exchange ended, and so did the leg");
        assert_eq!(leg.control.events(), vec![GrantEvent::Draining, GrantEvent::Ended("grant_expired")]);
    }
}

#[test]
fn a_draining_leg_starts_no_new_exchange() {
    let mut leg = Leg::open();
    leg.started();
    leg.card_frame(0, &READ, 2.0);
    leg.control.answer(GrantCheck::Expired);
    leg.sim.tick(3.0);
    assert_eq!(leg.control.events(), vec![GrantEvent::Draining]);
    let written = leg.socket.written();
    leg.card_frame(50, &[], 3.5);
    assert_eq!(leg.socket.written(), written, "the reset does not reach the bank");
    assert_eq!(reason(&leg.channel.last()), (Type::Close, close_reason::GRANT_EXPIRED));
    assert_eq!(leg.control.events(), vec![GrantEvent::Draining, GrantEvent::Ended("grant_expired")]);
    assert!(!leg.live());

    // The data of an UPDATE after its procedure byte belongs to the exchange in progress.
    let mut leg = Leg::open();
    leg.started();
    leg.card_frame(0, &[0xA0, 0xD6, 0x00, 0x00, 0x02], 2.0);
    leg.control.answer(GrantCheck::Expired);
    leg.sim.tick(3.0);
    leg.bank_frame(&[0xD6], 3.1);
    assert!(leg.live());
    let written = leg.socket.written();
    leg.card_frame(0, &[0x01, 0x02], 3.2);
    assert!(leg.socket.written() > written, "the data reaches the bank");
    assert!(leg.live());
    leg.bank_frame(&[0x90, 0x00], 3.3);
    assert!(!leg.live(), "the status ends the exchange and the leg");
}

#[test]
fn a_draining_leg_ends_at_the_bound() {
    let mut leg = Leg::open();
    leg.started();
    leg.card_frame(0, &READ, 2.0);
    leg.control.answer(GrantCheck::Expired);
    leg.sim.tick(3.0);
    leg.renew(b"grant-2", 3.5);
    assert_eq!(leg.control.events(), vec![GrantEvent::Draining], "a draining leg takes no renewal");
    leg.sim.tick(3.0 + GRANT_DRAIN_SECONDS - 0.5);
    assert!(leg.live());
    leg.sim.tick(3.0 + GRANT_DRAIN_SECONDS);
    assert_eq!(reason(&leg.channel.last()), (Type::Close, close_reason::GRANT_EXPIRED));
    assert!(!leg.live(), "an exchange still open at the bound has an unknown outcome");
    assert_eq!(leg.control.end(), ("local", "grant_expired".to_string(), Some(true)));
    assert!(!leg.socket.is_closing());

    // A grant that seems valid again does not end DRAINING (NL-28).
    let mut leg = Leg::open();
    leg.card_frame(50, &[], 2.0);
    leg.control.answer(GrantCheck::Expired);
    leg.sim.tick(3.0);
    leg.control.answer(GrantCheck::Valid);
    leg.sim.tick(5.0);
    assert!(leg.live());
    leg.sim.tick(3.0 + GRANT_DRAIN_SECONDS);
    assert_eq!(reason(&leg.channel.last()), (Type::Close, close_reason::GRANT_EXPIRED), "the bound still holds");
    assert!(!leg.live());

    let mut leg = Leg::open();
    leg.card_frame(50, &[], 2.0);
    leg.control.answer(GrantCheck::Expired);
    leg.sim.tick(3.0);
    leg.control.answer(GrantCheck::Valid);
    leg.sim.tick(5.0);
    leg.bank_frame(&ATR, 5.1);
    assert!(!leg.live(), "the exchange ended, and so does the leg");
}

#[test]
fn a_revoked_key_closes_the_leg_at_once() {
    let mut leg = Leg::open();
    leg.started();
    leg.card_frame(0, &READ, 2.0);
    leg.control.answer(GrantCheck::Revoked);
    leg.sim.tick(3.0);
    assert_eq!(reason(&leg.channel.last()), (Type::Close, close_reason::GRANT_REVOKED));
    assert_eq!(leg.control.events(), vec![GrantEvent::Ended("grant_revoked")]);
    assert_eq!(leg.control.end(), ("local", "grant_revoked".to_string(), Some(true)));
    assert!(!leg.live(), "even with an exchange in progress");
}

#[test]
fn the_owner_end_sends_a_renewal_only_on_the_live_leg_of_its_generation() {
    let (control, channel, line_socket) = (Scripted::default(), Channel::default(), Socket::default());
    let mut gateway = Routes::with_link(control, channel.clone(), 3);
    gateway.accept("line-conn", line_socket);
    gateway.register(&mut session("line-conn", MODULE, LINE_WIRE), 1.0);
    let binding = Binding {
        id: "binding-remote".into(),
        line_wire: LINE_WIRE,
        bank_wire: BANK_WIRE,
        ghsfvt_long: true,
        require_bank_atr: false,
        restart_after_peer: false,
        authorized: true,
        remote: Some(Remote {
            route_id: ROUTE,
            generation: 1,
            descriptor: descriptor_of(),
            grant: b"grant-1".to_vec(),
        }),
        rtt_limit_ms: None,
    };
    assert!(gateway.open(&binding, 1.0));
    let open = channel.last();
    assert!(!gateway.renew_leg(ROUTE, 1, b"grant-2"), "no OPEN_ACK yet");
    let mut sim = RouteTable::new(5);
    let ack = sim.accept(&open, delivery_mode::REPORTED).unwrap().0.pop().unwrap();
    gateway.receive(&SIM, &ack, 1.1);
    assert!(!gateway.renew_leg(ROUTE, 2, b"grant-2"), "another generation");
    assert!(!gateway.renew_leg(ROUTE + 1, 1, b"grant-2"), "another route");
    let sent = channel.count();
    assert!(gateway.renew_leg(ROUTE, 1, b"grant-2"));
    assert_eq!(channel.count(), sent + 1);
    let (peer, envelope) = channel.0.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        (peer, envelope.kind, envelope.generation, &envelope.payload[..]),
        (SIM, Type::Grant, 1, &b"grant-2"[..])
    );

    // The card device end ends the leg: no renewal goes out any more.
    let close = sim.route_mut(ROUTE).unwrap().close(close_reason::GRANT_EXPIRED).unwrap();
    gateway.receive(&SIM, &close, 2.0);
    assert!(!gateway.renew_leg(ROUTE, 1, b"grant-3"));
    assert_eq!(gateway.routes(), 0, "the route ended as on a lost bank slot");
}
