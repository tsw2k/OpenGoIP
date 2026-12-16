//! The card device end accepts a card leg only for a registered bank slot that is free:
//! not closing, without a local route and without another card leg. Its reader hints
//! wait for a bank ATR until a reset crosses the leg (NL-36).

use std::sync::{Arc, Mutex};

use opengoip_agent::listener::{Relay as _, Session, Sink};
use opengoip_agent::node_link::{close_reason, error_code, Envelope, RouteDescriptor, RouteTable, Type};
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{Control, Link, Port, Profile, Record, Routes};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::{SignedFrame, BANK, MODULE};

const GATEWAY: [u8; 16] = [0x11; 16];
const SIM: [u8; 16] = [0x22; 16];
const BANK_WIRE: u32 = 202;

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

struct Authority;

impl Control for Authority {
    fn check(&mut self, _binding: &str) -> Check {
        Check::Ready
    }

    fn card_started(&mut self, _binding: &str) -> bool {
        true
    }

    fn reset_saved(&mut self, _binding: &str) -> bool {
        true
    }

    fn route_closed(&mut self, _binding: &str, _notify_bank_loss: bool, _idle_binding: bool) -> bool {
        false
    }

    fn record(&mut self, _record: Record) {}

    fn leg_profile(
        &mut self,
        _route_id: u64,
        _generation: u32,
        _descriptor: &RouteDescriptor,
        _grant: &[u8],
    ) -> Option<Profile> {
        Some(Profile { ghsfvt_long: true, require_bank_atr: false })
    }
}

/// The SIM node's channel to the gateway node.
#[derive(Clone, Default)]
struct Channel(Arc<Mutex<Vec<Envelope>>>);

impl Link for Channel {
    fn submit(&mut self, peer: &[u8; 16], envelope: Envelope) -> bool {
        assert_eq!(peer, &GATEWAY);
        self.0.lock().unwrap().push(envelope);
        true
    }
}

impl Channel {
    fn last(&self) -> Envelope {
        self.0.lock().unwrap().last().cloned().unwrap()
    }
}

fn bank_session() -> Session {
    Session {
        connection_id: "bank-conn".into(),
        generation: "gen-bank".into(),
        wire_id: BANK_WIRE,
        role: BANK,
        device_id: "bank".into(),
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

fn descriptor() -> RouteDescriptor {
    RouteDescriptor {
        gateway_node: GATEWAY,
        gateway_line: [0x33; 16],
        gateway_wire_id: 101,
        sim_node: SIM,
        sim_source: [0x44; 16],
        sim_wire_id: BANK_WIRE,
        source_kind: 1,
        transit_node: None,
    }
}

/// The gateway node's route table, sending OPEN and CLOSE for its card legs.
struct Gateway(RouteTable);

impl Gateway {
    fn open(&mut self, route_id: u64) -> Envelope {
        self.0.open(route_id, 1, &descriptor(), b"grant").unwrap().0.pop().unwrap()
    }

    fn close(&mut self, route_id: u64, ack: &Envelope) -> Envelope {
        let endpoint = self.0.route_mut(route_id).unwrap();
        if endpoint.peer_epoch.is_none() {
            endpoint.opened(ack).unwrap();
        }
        endpoint.close(close_reason::NORMAL).unwrap()
    }

    fn send(&mut self, route_id: u64, ack: &Envelope, frame: &SignedFrame) -> Envelope {
        let endpoint = self.0.route_mut(route_id).unwrap();
        endpoint.opened(ack).unwrap();
        endpoint.send(&[&frame.encode()]).unwrap().pop().unwrap()
    }
}

fn frame(wire_id: u32, command: u16, role: u16, payload: &[u8]) -> SignedFrame {
    SignedFrame { wire_id, command, source_role: role, sequence: 1, digest: [7; 16], payload: payload.to_vec() }
}

fn refused(envelope: &Envelope) -> bool {
    envelope.kind == Type::Error && envelope.payload[..2] == error_code::UNKNOWN_ROUTE.to_le_bytes()
}

#[test]
fn a_card_leg_needs_a_free_bank_slot() {
    let channel = Channel::default();
    let socket = Socket::default();
    let mut sim = Routes::with_link(Authority, channel.clone(), 5);
    let mut gateway = Gateway(RouteTable::new(3));
    sim.receive(&GATEWAY, &gateway.open(1), 1.0);
    assert!(refused(&channel.last()), "no bank slot is registered");

    sim.accept("bank-conn", socket.clone());
    sim.register(&mut bank_session(), 1.0);
    sim.receive(&GATEWAY, &gateway.open(2), 1.0);
    let ack = channel.last();
    assert_eq!(ack.kind, Type::OpenAck);
    assert!(sim.physical_route(&bank_session()));

    sim.receive(&GATEWAY, &gateway.open(3), 1.0);
    assert!(refused(&channel.last()), "the bank slot serves another card leg");

    sim.receive(&GATEWAY, &gateway.close(2, &ack), 2.0);
    assert!(!sim.physical_route(&bank_session()));
    sim.receive(&GATEWAY, &gateway.open(4), 2.0);
    let ack = channel.last();
    assert_eq!(ack.kind, Type::OpenAck, "the first leg closed");
    sim.receive(&GATEWAY, &gateway.close(4, &ack), 3.0);

    socket.clone().close();
    sim.receive(&GATEWAY, &gateway.open(5), 3.0);
    assert!(refused(&channel.last()), "the bank slot's connection is closing");
}

#[test]
fn a_new_leg_waits_for_its_own_reset() {
    let channel = Channel::default();
    let mut sim = Routes::with_link(Authority, channel.clone(), 5);
    let mut gateway = Gateway(RouteTable::new(3));
    let mut socket = Socket::default();
    sim.accept("bank-conn", socket.clone());
    let mut bank = bank_session();
    sim.register(&mut bank, 1.0);
    let atr = frame(BANK_WIRE, 0, BANK, &[0x3B, 0x00]);

    sim.receive(&GATEWAY, &gateway.open(1), 1.0);
    let ack = channel.last();
    sim.receive(&GATEWAY, &gateway.send(1, &ack, &frame(BANK_WIRE, 50, MODULE, &[])), 1.0);
    assert!(sim.expects_bank_atr(Some(&bank)));
    sim.handle(&mut bank, &atr, &mut socket, 1.1);
    assert_eq!(channel.last().kind, Type::Frame, "the ATR answers the reset");
    assert!(!sim.expects_bank_atr(Some(&bank)));
    sim.receive(&GATEWAY, &gateway.close(1, &ack), 2.0);

    // The bank slot was reset before, so its ATR crosses the new leg, but the new owner
    // has not reset the card: the reader keeps waiting for an ATR.
    sim.receive(&GATEWAY, &gateway.open(2), 3.0);
    let sent = channel.0.lock().unwrap().len();
    sim.handle(&mut bank, &atr, &mut socket, 3.1);
    assert_eq!(channel.0.lock().unwrap().len(), sent + 1);
    assert!(sim.expects_bank_atr(Some(&bank)));
}
