//! Node Link channels over loopback TCP, as they run inside a WireGuard tunnel.
//!
//! Loopback addresses stand for tunnel addresses. A test peer written here speaks the
//! channel protocol byte by byte against a node, to check the handshake, the address
//! pinning, the duplicate-channel rule, the violations that close a channel, `PING`,
//! silence, and envelopes from and to the relay. Two nodes then find each other by
//! themselves: a NAT node dials its public anchor, and two public nodes dial each other.
//! Last, a node follows a changing peer list, as the authority sends it (NL-27).

#![cfg(target_os = "linux")]

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use opengoip_agent::channel::{ChannelListener, Channels, Closed, Mesh, Peer, PeerChanges, Settings};
use opengoip_agent::node_link::{
    self, close_reason, error_code, reason_payload, Direction, Envelope, EnvelopeReader, Reason, Type,
};
use opengoip_agent::owner::Check;
use opengoip_agent::relay::{Control, Link, Record, Routes};
use opengoip_agent::server::Shared;

const NODE: [u8; 16] = [0x55; 16];
const LOWER: [u8; 16] = [0x11; 16];
const HIGHER: [u8; 16] = [0x99; 16];
const HERE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const THERE: Ipv4Addr = Ipv4Addr::LOCALHOST;

fn within(seconds: f64, what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs_f64(seconds);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Clone, Default)]
struct Quiet {
    records: Arc<Mutex<Vec<String>>>,
}

impl Control for Quiet {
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

    fn record(&mut self, record: Record) {
        self.records.lock().unwrap().push(format!("{record:?}"));
    }
}

struct Node {
    mesh: Mesh,
    relay: Shared<Quiet, Mesh>,
    channels: Option<Channels>,
    address: Option<SocketAddr>,
}

impl Node {
    fn start(settings: Settings) -> Node {
        let mesh = Mesh::new(settings.node);
        let relay = Shared::new(Routes::with_link(Quiet::default(), mesh.clone(), 1));
        let listener = ChannelListener::bind(settings).unwrap();
        let address = listener.local_addr();
        let channels = Some(listener.start(&mesh, relay.clone()));
        Node { mesh, relay, channels, address }
    }

    fn closed(&self) -> Vec<Closed> {
        self.mesh.closed()
    }

    fn stop(&mut self) {
        if let Some(channels) = self.channels.take() {
            channels.stop();
        }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        self.stop();
    }
}

fn settings(node: [u8; 16], address: Ipv4Addr, listen: Option<u16>, peers: Vec<Peer>) -> Settings {
    let mut settings = Settings::new(node, address, listen);
    settings.peers = peers;
    settings.ping_interval = 0.3;
    settings.silence_limit = 5.0;
    settings.hello_timeout = 1.0;
    settings.redial = 0.2;
    settings
}

/// A public node at `HERE` with one peer at `THERE`.
fn public_node(peer: [u8; 16], port: Option<u16>) -> Node {
    Node::start(settings(NODE, HERE, Some(0), vec![Peer { node: peer, address: THERE, port }]))
}

#[derive(Debug, PartialEq)]
enum Got {
    Envelope(Envelope),
    End,
    Nothing,
}

/// The other end of a channel, written by hand.
struct Raw {
    stream: TcpStream,
    reader: EnvelopeReader,
    queue: VecDeque<Envelope>,
    nonce: [u8; 16],
}

impl Raw {
    fn new(stream: TcpStream) -> Raw {
        stream.set_nodelay(true).unwrap();
        Raw { stream, reader: EnvelopeReader::default(), queue: VecDeque::new(), nonce: [0x5a; 16] }
    }

    fn connect(to: SocketAddr) -> Raw {
        let raw = Raw::new(TcpStream::connect(to).unwrap());
        assert_eq!(raw.stream.local_addr().unwrap().ip(), THERE);
        raw
    }

    /// The node's next dial, within 5 seconds.
    fn accept(listener: &TcpListener) -> Raw {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (stream, from) = loop {
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("no dial within 5 seconds: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        assert_eq!(from.ip(), HERE, "the node dials from its own tunnel address");
        Raw::new(stream)
    }

    fn send(&mut self, envelope: &Envelope) {
        self.stream.write_all(&envelope.encode()).unwrap();
    }

    fn next(&mut self, seconds: f64) -> Got {
        let deadline = Instant::now() + Duration::from_secs_f64(seconds);
        loop {
            if let Some(envelope) = self.queue.pop_front() {
                return Got::Envelope(envelope);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Got::Nothing;
            }
            self.stream.set_read_timeout(Some(left)).unwrap();
            let mut buffer = [0u8; 65536];
            match self.stream.read(&mut buffer) {
                Ok(0) => return Got::End,
                Ok(size) => self.queue.extend(self.reader.feed(&buffer[..size]).unwrap()),
                Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => return Got::End,
            }
        }
    }

    /// The next envelope that is not a channel PING.
    fn envelope(&mut self) -> Envelope {
        loop {
            match self.next(3.0) {
                Got::Envelope(envelope) if envelope.kind == Type::Ping => continue,
                Got::Envelope(envelope) => return envelope,
                other => panic!("expected an envelope, got {other:?}"),
            }
        }
    }

    /// Nothing but PINGs, then the end of the stream.
    fn ends(&mut self) {
        loop {
            match self.next(3.0) {
                Got::Envelope(envelope) if envelope.kind == Type::Ping => continue,
                Got::End => return,
                other => panic!("expected the end of the channel, got {other:?}"),
            }
        }
    }

    fn hello(&mut self, node: [u8; 16]) {
        let hello = node_link::hello(&node, 1, &self.nonce, 0).unwrap();
        self.send(&hello);
    }

    /// Take the node's HELLO and answer it; send our HELLO and take its HELLO_ACK.
    fn handshake(&mut self, node: [u8; 16]) {
        let theirs = node_link::read_hello(&self.envelope()).unwrap();
        assert_eq!(theirs.node, NODE);
        assert_eq!(theirs.reachability, 1);
        assert_eq!(theirs.versions, (1, 1));
        self.hello(node);
        self.send(&node_link::hello_ack(1, &theirs.nonce, 0).unwrap());
        let (version, _, echoed) = node_link::read_hello_ack(&self.envelope()).unwrap();
        assert_eq!((version, echoed), (1, self.nonce));
    }
}

fn reason(envelope: &Envelope) -> (Type, Reason) {
    (envelope.kind, node_link::read_reason(envelope).unwrap().0)
}

fn channel_reason(kind: Type, code: u16) -> Envelope {
    Envelope::channel(kind, reason_payload(code, "").unwrap()).unwrap()
}

fn frame(route_id: u64) -> Envelope {
    Envelope::new(Type::Frame, route_id, 1, 1, 1, Direction::Card, 0, vec![0; 32]).unwrap()
}

fn last_reason(node: &Node) -> &'static str {
    node.closed().last().expect("a closed channel").reason
}

#[test]
fn settings_pin_one_node_to_one_address() {
    let peer = |node: [u8; 16], last: u8| Peer { node, address: Ipv4Addr::new(10, 9, 0, last), port: None };
    let mut ok = settings(NODE, Ipv4Addr::new(10, 9, 0, 1), None, vec![peer(LOWER, 2), peer(HIGHER, 3)]);
    assert_eq!(ok.validate(), Ok(()));
    assert_eq!(ok.reachability(), 0);
    ok.listen = Some(7400);
    assert_eq!(ok.reachability(), 1);
    let broken = [
        vec![peer(LOWER, 2), peer(LOWER, 3)],
        vec![peer(LOWER, 2), peer(HIGHER, 2)],
        vec![peer(NODE, 2)],
        vec![peer([0; 16], 2)],
        vec![peer(LOWER, 1)],
        vec![Peer { node: LOWER, address: Ipv4Addr::UNSPECIFIED, port: None }],
        vec![Peer { node: LOWER, address: Ipv4Addr::new(10, 9, 0, 2), port: Some(0) }],
    ];
    for peers in broken {
        let settings = settings(NODE, Ipv4Addr::new(10, 9, 0, 1), None, peers.clone());
        assert!(settings.validate().is_err(), "{peers:?}");
        assert!(ChannelListener::bind(settings).is_err());
    }
    let mut slow = settings(NODE, HERE, None, Vec::new());
    slow.ping_interval = slow.silence_limit;
    assert!(slow.validate().is_err());
}

#[test]
fn an_inbound_channel_comes_up_after_both_hellos() {
    let node = public_node(LOWER, None);
    let mut raw = Raw::connect(node.address.unwrap());
    within(2.0, "the channel is open", || node.mesh.channels().len() == 1);
    assert!(!node.mesh.connected(&LOWER), "not up before the handshake");
    raw.handshake(LOWER);
    within(2.0, "the channel is up", || node.mesh.connected(&LOWER));
    let state = &node.mesh.channels()[0];
    assert!(state.up && state.active && !state.outbound);
    assert_eq!(state.peer, LOWER);
}

#[test]
fn the_node_dials_a_public_peer_from_its_tunnel_address() {
    let listener = TcpListener::bind((THERE, 0)).unwrap();
    let node = public_node(LOWER, Some(listener.local_addr().unwrap().port()));
    let mut raw = Raw::accept(&listener);
    raw.handshake(LOWER);
    within(2.0, "the channel is up", || node.mesh.connected(&LOWER));
    assert!(node.mesh.channels()[0].outbound);
}

#[test]
fn a_channel_from_an_address_without_a_peer_is_refused() {
    let node = Node::start(settings(
        NODE,
        HERE,
        Some(0),
        vec![Peer { node: LOWER, address: Ipv4Addr::new(127, 0, 0, 3), port: None }],
    ));
    let mut raw = Raw::connect(node.address.unwrap());
    assert_eq!(raw.next(2.0), Got::End, "no HELLO for an unknown address");
    assert!(node.mesh.channels().is_empty());
}

#[test]
fn a_hello_from_another_node_ends_the_channel_without_a_reply() {
    let node = public_node(LOWER, None);
    let mut raw = Raw::connect(node.address.unwrap());
    assert_eq!(raw.envelope().kind, Type::Hello);
    raw.hello(HIGHER);
    raw.ends();
    within(2.0, "the channel is gone", || node.mesh.channels().is_empty());
    assert_eq!(last_reason(&node), "unknown_node");
}

#[test]
fn violations_before_the_handshake_are_answered_with_error_and_close() {
    let node = public_node(LOWER, None);
    let mut unsupported = node_link::hello(&LOWER, 1, &[1; 16], 0).unwrap();
    unsupported.payload[17..19].copy_from_slice(&[2, 3]);
    let mut wrong_echo = Raw::connect(node.address.unwrap());
    let cases: Vec<(Vec<u8>, u16, &str)> = vec![
        (frame(7).encode(), error_code::MALFORMED, "malformed"),
        (unsupported.encode(), error_code::UNSUPPORTED_VERSION, "unsupported_version"),
        (vec![0xee; 32], error_code::MALFORMED, "malformed"),
        (node_link::hello_ack(1, &[9; 16], 0).unwrap().encode(), error_code::MALFORMED, "malformed"),
    ];
    for (bytes, code, name) in cases {
        let mut raw = Raw::connect(node.address.unwrap());
        assert_eq!(raw.envelope().kind, Type::Hello);
        raw.stream.write_all(&bytes).unwrap();
        assert_eq!(reason(&raw.envelope()), (Type::Error, Reason::Error(code)), "{name}");
        raw.ends();
        within(2.0, "the channel is gone", || node.closed().iter().any(|closed| closed.reason == name));
    }
    // A HELLO_ACK must echo this node's nonce.
    assert_eq!(wrong_echo.envelope().kind, Type::Hello);
    wrong_echo.hello(LOWER);
    assert_eq!(wrong_echo.envelope().kind, Type::HelloAck);
    wrong_echo.send(&node_link::hello_ack(1, &[0; 16], 0).unwrap());
    assert_eq!(reason(&wrong_echo.envelope()), (Type::Error, Reason::Error(error_code::MALFORMED)));
    wrong_echo.ends();
}

#[test]
fn violations_on_an_up_channel_are_answered_with_error_and_close() {
    let node = public_node(LOWER, None);
    let violations: Vec<Vec<u8>> = vec![
        vec![0xee; 40],
        node_link::hello(&LOWER, 1, &[1; 16], 0).unwrap().encode(),
        node_link::hello_ack(1, &[1; 16], 0).unwrap().encode(),
    ];
    for bytes in violations {
        let mut raw = Raw::connect(node.address.unwrap());
        raw.handshake(LOWER);
        raw.stream.write_all(&bytes).unwrap();
        assert_eq!(reason(&raw.envelope()), (Type::Error, Reason::Error(error_code::MALFORMED)));
        raw.ends();
        within(2.0, "the peer has no channel", || !node.mesh.connected(&LOWER));
    }
}

#[test]
fn close_and_error_from_the_peer_end_the_channel_without_a_reply() {
    let node = public_node(LOWER, None);
    for (kind, code, name) in [
        (Type::Close, close_reason::NORMAL, "closed_by_peer"),
        (Type::Error, error_code::OVERLOAD, "error_from_peer"),
        (Type::Close, close_reason::DUPLICATE_CHANNEL, "duplicate_channel"),
    ] {
        let mut raw = Raw::connect(node.address.unwrap());
        raw.handshake(LOWER);
        raw.send(&channel_reason(kind, code));
        raw.ends();
        within(2.0, "the channel is gone", || node.mesh.channels().is_empty());
        assert_eq!(last_reason(&node), name);
        assert!(node.closed().last().unwrap().lost, "the peer's only channel");
    }
}

#[test]
fn ping_is_answered_and_sent_and_measures_the_round_trip() {
    let node = public_node(LOWER, None);
    let mut raw = Raw::connect(node.address.unwrap());
    raw.handshake(LOWER);
    let stamp = 0x0102_0304_0506_0708u64.to_le_bytes().to_vec();
    raw.send(&Envelope::channel(Type::Ping, stamp.clone()).unwrap());
    assert_eq!(raw.envelope(), Envelope::channel(Type::Pong, stamp).unwrap());
    let ping = match raw.next(1.0) {
        Got::Envelope(envelope) if envelope.kind == Type::Ping => envelope,
        other => panic!("expected a PING, got {other:?}"),
    };
    assert_eq!(node.mesh.channels()[0].rtt, None);
    raw.send(&Envelope::channel(Type::Pong, ping.payload).unwrap());
    within(2.0, "the round trip is measured", || node.mesh.channels()[0].rtt.is_some_and(|rtt| rtt < 1.0));
}

#[test]
fn a_silent_peer_and_a_slow_handshake_close_the_channel() {
    let mut quick = settings(NODE, HERE, Some(0), vec![Peer { node: LOWER, address: THERE, port: None }]);
    quick.silence_limit = 0.8;
    let node = Node::start(quick);
    let mut slow = Raw::connect(node.address.unwrap());
    let started = Instant::now();
    assert_eq!(slow.envelope().kind, Type::Hello);
    slow.ends();
    assert!(started.elapsed() >= Duration::from_millis(900), "the hello timeout is 1 s");
    assert_eq!(last_reason(&node), "hello_timeout");

    let mut silent = Raw::connect(node.address.unwrap());
    silent.handshake(LOWER);
    let started = Instant::now();
    silent.ends();
    assert!(started.elapsed() >= Duration::from_millis(700));
    within(1.0, "the reason is known", || last_reason(&node) == "silent");
}

#[test]
fn route_envelopes_cross_between_the_relay_and_the_channel() {
    let node = public_node(LOWER, None);
    let mut mesh = node.mesh.clone();
    assert!(!mesh.submit(&LOWER, frame(5)), "no channel yet");
    let mut raw = Raw::connect(node.address.unwrap());
    raw.handshake(LOWER);
    within(2.0, "the channel is up", || node.mesh.connected(&LOWER));
    assert!(mesh.submit(&LOWER, frame(5)));
    assert_eq!(raw.envelope(), frame(5));
    assert!(!mesh.submit(&HIGHER, frame(5)), "no channel to another node");
    // A FRAME of a route this node does not hold reaches the relay, which refuses it.
    raw.send(&frame(7));
    let refusal = raw.envelope();
    assert_eq!(reason(&refusal), (Type::Error, Reason::Error(error_code::UNKNOWN_ROUTE)));
    assert_eq!(refusal.route_id, 7);
    assert_eq!(node.relay.lock().routes(), 0);
}

/// Bring up the channel the node dials, then the one the peer dials.
fn duplicate(peer: [u8; 16]) -> (Node, Raw, Raw) {
    let listener = TcpListener::bind((THERE, 0)).unwrap();
    let node = public_node(peer, Some(listener.local_addr().unwrap().port()));
    let mut dialled = Raw::accept(&listener);
    dialled.handshake(peer);
    within(2.0, "the dialled channel is up", || node.mesh.connected(&peer));
    let mut inbound = Raw::connect(node.address.unwrap());
    inbound.handshake(peer);
    (node, dialled, inbound)
}

#[test]
fn of_two_channels_the_one_dialled_by_the_lower_node_stays() {
    // The node is higher: the peer's channel wins, and the older one the node dialled goes.
    let (node, mut dialled, mut inbound) = duplicate(LOWER);
    assert_eq!(reason(&dialled.envelope()), (Type::Close, Reason::Close(close_reason::DUPLICATE_CHANNEL)));
    within(2.0, "the relay sends on the peer's channel", || {
        node.mesh.channels().iter().any(|channel| channel.active && !channel.outbound)
    });
    // The losing channel still delivers what the peer sent before it learned of the winner;
    // the relay answers on the kept channel.
    dialled.send(&frame(7));
    assert_eq!(reason(&inbound.envelope()), (Type::Error, Reason::Error(error_code::UNKNOWN_ROUTE)));
    dialled.send(&channel_reason(Type::Close, close_reason::DUPLICATE_CHANNEL));
    dialled.ends();
    within(2.0, "one channel is left", || node.mesh.channels().len() == 1);
    assert_eq!(last_reason(&node), "duplicate_channel");
    assert!(!node.closed().last().unwrap().lost, "the losing channel did not end the peer's legs");
    assert!(node.mesh.connected(&LOWER));
    assert_eq!(node.relay.lock().routes(), 0);

    // The node is lower: its own channel stays, and the new one the peer dialled goes.
    let (node, mut dialled, mut inbound) = duplicate(HIGHER);
    assert_eq!(reason(&inbound.envelope()), (Type::Close, Reason::Close(close_reason::DUPLICATE_CHANNEL)));
    inbound.send(&frame(9));
    assert_eq!(reason(&dialled.envelope()), (Type::Error, Reason::Error(error_code::UNKNOWN_ROUTE)));
    inbound.send(&channel_reason(Type::Close, close_reason::DUPLICATE_CHANNEL));
    inbound.ends();
    within(2.0, "one channel is left", || node.mesh.channels().len() == 1);
    let kept = &node.mesh.channels()[0];
    assert!(kept.active && kept.outbound);
    assert!(!node.closed().last().unwrap().lost);
}

#[test]
fn a_losing_channel_closes_by_itself_when_the_peer_stays_silent_on_it() {
    let (node, mut dialled, _inbound) = duplicate(LOWER);
    assert_eq!(reason(&dialled.envelope()), (Type::Close, Reason::Close(close_reason::DUPLICATE_CHANNEL)));
    // Noticed at the next PING time, then drained for the hello timeout.
    dialled.ends();
    within(2.0, "one channel is left", || node.mesh.channels().len() == 1);
    assert!(node.mesh.connected(&LOWER));
}

#[test]
fn a_redialled_channel_replaces_the_older_one_from_the_same_node() {
    let node = public_node(LOWER, None);
    let mut first = Raw::connect(node.address.unwrap());
    first.handshake(LOWER);
    within(2.0, "the first channel is up", || node.mesh.connected(&LOWER));
    let mut second = Raw::connect(node.address.unwrap());
    second.handshake(LOWER);
    assert_eq!(reason(&first.envelope()), (Type::Close, Reason::Close(close_reason::DUPLICATE_CHANNEL)));
    drop(first);
    within(2.0, "one channel is left", || node.mesh.channels().len() == 1);
    within(2.0, "the older channel closed", || node.closed().len() == 1);
    assert!(!node.closed()[0].lost);
    assert!(node.mesh.connected(&LOWER));
    let mut mesh = node.mesh.clone();
    assert!(mesh.submit(&LOWER, frame(3)));
    assert_eq!(second.envelope(), frame(3));
}

#[test]
fn a_nat_node_dials_its_public_anchor() {
    let anchor_address = Ipv4Addr::new(127, 0, 0, 4);
    let site_address = Ipv4Addr::new(127, 0, 0, 5);
    let anchor = Node::start(settings(
        HIGHER,
        anchor_address,
        Some(0),
        vec![Peer { node: LOWER, address: site_address, port: None }],
    ));
    let port = anchor.address.unwrap().port();
    let site = Node::start(settings(
        LOWER,
        site_address,
        None,
        vec![Peer { node: HIGHER, address: anchor_address, port: Some(port) }],
    ));
    within(3.0, "both ends are up", || anchor.mesh.connected(&LOWER) && site.mesh.connected(&HIGHER));
    assert!(site.mesh.channels()[0].outbound && !anchor.mesh.channels()[0].outbound);
    within(3.0, "both ends measured the round trip", || {
        site.mesh.channels()[0].rtt.is_some() && anchor.mesh.channels()[0].rtt.is_some()
    });
    // The anchor restarts: the site dials again.
    let mut anchor = anchor;
    anchor.stop();
    within(3.0, "the site lost its anchor", || !site.mesh.connected(&HIGHER));
    let again = Node::start(settings(
        HIGHER,
        anchor_address,
        Some(port),
        vec![Peer { node: LOWER, address: site_address, port: None }],
    ));
    within(3.0, "the site dialled the anchor again", || again.mesh.connected(&LOWER) && site.mesh.connected(&HIGHER));
}

#[test]
fn two_public_nodes_keep_one_channel() {
    for round in 0..5 {
        let first = Ipv4Addr::new(127, 0, 1, 2 * round + 1);
        let second = Ipv4Addr::new(127, 0, 1, 2 * round + 2);
        // Bind both before either dials, so that both can dial at once.
        let peer = |node, address| vec![Peer { node, address, port: Some(1) }];
        let a = ChannelListener::bind(settings(LOWER, first, Some(0), peer(HIGHER, second))).unwrap();
        let b = ChannelListener::bind(settings(HIGHER, second, Some(0), peer(LOWER, first))).unwrap();
        let (a_port, b_port) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
        drop((a, b));
        let a = Node::start(settings(LOWER, first, Some(a_port), peer_at(HIGHER, second, b_port)));
        let b = Node::start(settings(HIGHER, second, Some(b_port), peer_at(LOWER, first, a_port)));
        within(5.0, "one up channel on each side", || {
            let (on_a, on_b) = (a.mesh.channels(), b.mesh.channels());
            on_a.len() == 1 && on_b.len() == 1 && on_a[0].active && on_b[0].active
        });
        let (kept_a, kept_b) = (a.mesh.channels()[0].clone(), b.mesh.channels()[0].clone());
        assert_ne!(kept_a.outbound, kept_b.outbound, "both ends of one channel");
        let duplicates =
            (a.closed().into_iter().chain(b.closed())).filter(|closed| closed.reason == "duplicate_channel").count();
        if duplicates > 0 {
            assert!(kept_a.outbound, "the lower node's channel stays");
        }
    }
}

fn peer_at(node: [u8; 16], address: Ipv4Addr, port: u16) -> Vec<Peer> {
    vec![Peer { node, address, port: Some(port) }]
}

#[test]
fn a_channel_that_does_not_drain_refuses_more_envelopes() {
    let node = public_node(LOWER, None);
    let mut raw = Raw::connect(node.address.unwrap());
    raw.handshake(LOWER);
    within(2.0, "the channel is up", || node.mesh.connected(&LOWER));
    let mut mesh = node.mesh.clone();
    let big = Envelope::new(Type::Frame, 5, 1, 1, 1, Direction::Card, 0, vec![0; 4096]).unwrap();
    // The peer reads nothing: the kernel's buffers fill, then the channel's own.
    let accepted = (0..20_000).take_while(|_| mesh.submit(&LOWER, big.clone())).count();
    assert!(accepted < 20_000, "the channel refused envelopes past its buffer limit");
    assert!(accepted * big.encode().len() > opengoip_agent::channel::BUFFER_LIMIT);
    assert!(node.mesh.connected(&LOWER), "a full channel stays up");
}

impl Node {
    fn set_peers(&mut self, peers: Vec<Peer>) -> Result<PeerChanges, String> {
        self.channels.as_mut().unwrap().set_peers(peers)
    }
}

#[test]
fn a_node_follows_a_changing_peer_list() {
    let mut node = Node::start(settings(NODE, HERE, Some(0), Vec::new()));
    let mut raw = Raw::connect(node.address.unwrap());
    assert_eq!(raw.next(2.0), Got::End, "no peer yet");

    // A NAT peer joins: its inbound channel is taken.
    let nat = Peer { node: LOWER, address: THERE, port: None };
    let changes = node.set_peers(vec![nat.clone()]).unwrap();
    assert_eq!(changes, PeerChanges { added: vec![nat.clone()], ..PeerChanges::default() });
    assert_eq!(node.set_peers(vec![nat.clone()]).unwrap(), PeerChanges::default(), "nothing changed");
    let mut raw = Raw::connect(node.address.unwrap());
    raw.handshake(LOWER);
    within(2.0, "the channel is up", || node.mesh.connected(&LOWER));

    // It leaves: its channel closes, and the relay loses the peer.
    let changes = node.set_peers(Vec::new()).unwrap();
    assert_eq!(changes, PeerChanges { removed: vec![nat.clone()], ..PeerChanges::default() });
    raw.ends();
    within(2.0, "the channel is gone", || node.mesh.channels().is_empty());
    let closed = node.closed().last().cloned().unwrap();
    assert_eq!((closed.peer, closed.reason, closed.lost), (LOWER, "peer_removed", true));

    // It comes back public: the node dials it.
    let first = TcpListener::bind((THERE, 0)).unwrap();
    let public = Peer { port: Some(first.local_addr().unwrap().port()), ..nat.clone() };
    let changes = node.set_peers(vec![public.clone()]).unwrap();
    assert_eq!(changes.added, vec![public.clone()]);
    let mut dialled = Raw::accept(&first);
    dialled.handshake(LOWER);
    within(2.0, "the dialled channel is up", || node.mesh.connected(&LOWER));
    assert!(node.mesh.channels()[0].outbound);

    // Its listen port changes: the channel stays, and the next dial goes to the new port.
    let second = TcpListener::bind((THERE, 0)).unwrap();
    let moved = Peer { port: Some(second.local_addr().unwrap().port()), ..nat.clone() };
    let changes = node.set_peers(vec![moved.clone()]).unwrap();
    assert_eq!(changes, PeerChanges { changed: vec![moved.clone()], ..PeerChanges::default() });
    assert_ne!(dialled.next(0.5), Got::End, "the channel stays up");
    assert!(node.mesh.connected(&LOWER));
    dialled.send(&channel_reason(Type::Close, close_reason::NORMAL));
    dialled.ends();
    let mut redialled = Raw::accept(&second);
    redialled.handshake(LOWER);
    within(2.0, "the redialled channel is up", || node.mesh.connected(&LOWER));
    first.set_nonblocking(true).unwrap();
    assert!(first.accept().is_err(), "nothing dials the old port");

    // Its tunnel address changes: the channel from the old address closes, and the node
    // dials the new one.
    let third = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 3), 0)).unwrap();
    let elsewhere =
        Peer { address: Ipv4Addr::new(127, 0, 0, 3), port: Some(third.local_addr().unwrap().port()), ..nat.clone() };
    let changes = node.set_peers(vec![elsewhere.clone()]).unwrap();
    assert_eq!(changes, PeerChanges { changed: vec![elsewhere.clone()], ..PeerChanges::default() });
    redialled.ends();
    within(2.0, "the old channel closed", || last_reason(&node) == "peer_changed");
    let mut moved_away = Raw::accept(&third);
    moved_away.handshake(LOWER);
    within(2.0, "the channel to the new address is up", || node.mesh.connected(&LOWER));

    // A list that names this node, or one address twice, changes nothing.
    let other = Peer { node: HIGHER, address: Ipv4Addr::new(127, 0, 0, 3), port: None };
    for broken in [vec![Peer { node: NODE, ..nat.clone() }], vec![elsewhere.clone(), other]] {
        assert!(node.set_peers(broken).is_err());
    }
    assert_eq!(node.channels.as_ref().unwrap().peers(), vec![elsewhere.clone()]);
    assert!(node.mesh.connected(&LOWER));

    // A public peer leaves: its channel closes and nothing dials it again.
    let changes = node.set_peers(Vec::new()).unwrap();
    assert_eq!(changes, PeerChanges { removed: vec![elsewhere], ..PeerChanges::default() });
    moved_away.ends();
    within(2.0, "the channel closed", || node.mesh.channels().is_empty());
    assert_eq!(last_reason(&node), "peer_removed");
    std::thread::sleep(Duration::from_millis(800));
    third.set_nonblocking(true).unwrap();
    assert!(third.accept().is_err(), "no dial after the removal");
    assert!(node.mesh.channels().is_empty());
}
