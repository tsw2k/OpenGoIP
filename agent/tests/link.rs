//! Owner end and card device end joined by Node Link: paths the relay traces do not reach.

use opengoip_agent::link::{Authority, CardLink, Device, LinkOutput, OwnerLink};
use opengoip_agent::node_link::{close_reason, delivery_mode, Reason, RouteDescriptor, RouteTable};
use opengoip_agent::owner::{Check, Config, Owner};
use opengoip_agent::wire::{self, SignedFrame};

const LINE_WIRE: u32 = 101;
const BANK_WIRE: u32 = 202;

struct Ready;

impl Authority for Ready {
    fn check(&mut self) -> Check {
        Check::Ready
    }

    fn card_started(&mut self) -> bool {
        true
    }

    fn reset_saved(&mut self) -> bool {
        true
    }

    fn route_closed(&mut self, _notify_bank_loss: bool, _idle_binding: bool) -> bool {
        true
    }

    fn line_acknowledged(&mut self, _end: u64) -> Option<bool> {
        Some(true)
    }
}

#[derive(Default)]
struct Bank {
    written: u64,
    acknowledged: u64,
    received: Vec<Vec<u8>>,
}

impl Device for Bank {
    fn send(&mut self, raw: &[u8]) -> Option<u64> {
        self.written += raw.len() as u64;
        self.received.push(raw.to_vec());
        Some(self.written)
    }

    fn acknowledged(&mut self, end: u64) -> Option<bool> {
        Some(self.acknowledged >= end)
    }
}

fn frame(wire_id: u32, command: u16, role: u16, sequence: i32, payload: &[u8]) -> SignedFrame {
    let mut raw = Vec::new();
    raw.extend_from_slice(&wire::DEVICE_MAGIC.to_le_bytes());
    raw.extend_from_slice(&wire_id.to_le_bytes());
    raw.extend_from_slice(&command.to_le_bytes());
    raw.extend_from_slice(&role.to_le_bytes());
    raw.extend_from_slice(&sequence.to_le_bytes());
    raw.extend_from_slice(&[7; 16]);
    raw.extend_from_slice(payload);
    SignedFrame::decode(&raw).unwrap()
}

fn config(remote_bank: bool) -> Config {
    Config {
        line_wire: LINE_WIRE,
        bank_wire: BANK_WIRE,
        ghsfvt_long: true,
        require_bank_atr: false,
        restart_after_peer: false,
        authorized_until: 1010.0,
        remote_bank,
    }
}

fn connect() -> (OwnerLink, CardLink) {
    let descriptor = RouteDescriptor {
        gateway_node: [1; 16],
        gateway_line: [2; 16],
        gateway_wire_id: LINE_WIRE,
        sim_node: [3; 16],
        sim_source: [4; 16],
        sim_wire_id: BANK_WIRE,
        source_kind: 1,
        transit_node: None,
    };
    let (mut a, mut b) = (RouteTable::new(7), RouteTable::new(9));
    let (opening, _) = a.open(5, 1, &descriptor, b"grant").unwrap();
    let (accepted, _) = b.accept(opening.last().unwrap(), delivery_mode::REPORTED).unwrap();
    a.route_mut(5).unwrap().opened(accepted.last().unwrap()).unwrap();
    let owner = OwnerLink::new(Owner::new(&config(true), 1000.0), a.routes.remove(&5).unwrap()).unwrap();
    let card = CardLink::new(b.routes.remove(&5).unwrap(), &descriptor, BANK_WIRE).unwrap();
    (owner, card)
}

fn envelopes(outputs: &[LinkOutput]) -> Vec<&opengoip_agent::node_link::Envelope> {
    outputs
        .iter()
        .filter_map(|output| match output {
            LinkOutput::Envelope(envelope) => Some(envelope),
            _ => None,
        })
        .collect()
}

#[test]
fn delivery_is_reported_exactly_at_the_frame_end() {
    let (mut owner, mut card) = connect();
    let mut bank = Bank::default();
    let reset = frame(LINE_WIRE, 50, wire::MODULE, LINE_WIRE as i32, b"");
    let outputs = owner.from_line(&reset, 1000.1, &mut Ready);
    let sent = envelopes(&outputs);
    assert_eq!(sent.len(), 1);
    let (_, accepted) = card.receive(sent[0], &mut bank);
    assert!(accepted);
    assert_eq!(bank.received, vec![reset.relay(BANK_WIRE)]);
    bank.acknowledged = 31;
    assert_eq!(card.report(&mut bank).unwrap(), None);
    bank.acknowledged = 32;
    let delivered = card.report(&mut bank).unwrap().expect("the whole frame is acknowledged");
    owner.from_channel(&delivered, 1000.2, &mut Ready);
    assert_eq!(owner.card.acknowledged_through(32), Some(true));
    assert_eq!(owner.card.acknowledged_through(33), Some(false));
}

#[test]
fn a_closed_card_leg_stops_the_owner_sending_to_the_bank() {
    let (mut owner, mut card) = connect();
    let close = card.endpoint.close(close_reason::CARD_LOST).unwrap();
    let outputs = owner.from_channel(&close, 1000.1, &mut Ready);
    assert_eq!(outputs, vec![LinkOutput::LegClosed(Reason::Close(close_reason::CARD_LOST))]);
    let reset = frame(LINE_WIRE, 50, wire::MODULE, LINE_WIRE as i32, b"");
    let outputs = owner.from_line(&reset, 1000.2, &mut Ready);
    assert!(outputs.is_empty(), "the route is no longer live: {outputs:?}");
}

#[test]
fn bank_keepalives_are_answered_at_the_card_end_and_keep_the_route_alive() {
    let (mut owner, mut card) = connect();
    let mut bank = Bank::default();
    let keepalive = frame(BANK_WIRE, 1, wire::BANK, 44, b"");
    let forwarded = card.from_device(&keepalive, &mut bank).unwrap();
    assert_eq!(bank.received, vec![keepalive.encode()]);
    let outputs = owner.from_channel(&forwarded[0], 1000.1, &mut Ready);
    assert!(outputs.is_empty(), "the owner sends nothing back for a remote keepalive: {outputs:?}");
}

#[test]
fn links_check_their_sides() {
    let (owner, card) = connect();
    assert!(OwnerLink::new(Owner::new(&config(false), 1000.0), owner.card.clone()).is_err());
    assert!(OwnerLink::new(Owner::new(&config(true), 1000.0), card.endpoint.clone()).is_err());
}
