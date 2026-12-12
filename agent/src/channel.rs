//! Node Link channels on Linux: plain TCP inside a WireGuard tunnel (NL-12).
//!
//! The tunnel authenticates and encrypts each hop. WireGuard accepts a packet from a
//! tunnel address only from the peer whose key owns that address, so the agent pins each
//! peer's node UUID to its tunnel address in `Settings::peers`: an inbound channel from an
//! address that no peer owns is refused, and a `HELLO` that names another node than the one
//! pinned to the channel's address ends the channel without a reply. The agent itself has
//! no key material and adds no second encryption layer.
//!
//! Reachability (NL-07, NL-08): a node with a listen port is `public` and accepts channels on
//! its tunnel address; every node dials the peers that have a listen port. Two public nodes
//! may dial each other at once; when a second channel to a peer comes up, both sides keep
//! the channel dialled by the lower node UUID and close the other with
//! `CLOSE(duplicate_channel)`. Of two channels dialled by the same node, the newer one is
//! kept: the dialer dials again only after it lost the older one. The closing side keeps
//! reading the losing channel until the peer's `CLOSE` or end of stream, so envelopes the
//! peer sent on it before it learned of the winner are still delivered; their order
//! relative to the winner's envelopes is not guaranteed.
//!
//! Each side sends `HELLO` at once and answers the peer's `HELLO` with `HELLO_ACK`, which
//! selects version 1 and echoes the peer's nonce. A channel is up when both have arrived.
//! Before that, any other envelope is a protocol violation. A malformed envelope or an
//! unsupported version range is answered with a channel-scoped `ERROR`, and the channel
//! closes (NL-12, NL-26). A channel-scoped `CLOSE` or `ERROR` from the peer closes the channel
//! without a reply. Channel-scoped `PING` is answered with `PONG`; an up channel sends `PING`
//! every `PING_INTERVAL_SECONDS`, which also keeps a NAT mapping alive (NL-08), and closes
//! after `SILENCE_LIMIT_SECONDS` without a byte from the peer. Route envelopes go to the
//! shared relay (`relay::Routes::receive`). When the last channel to a peer closes, the
//! relay ends every card leg to that peer (`relay::Routes::channel_lost`).
//!
//! The peers are fixed by the configuration, or follow the authority (NL-27):
//! `Channels::set_peers` takes a new list while the channels run. A new public peer gets a
//! dialer; a peer that left the list, or whose tunnel address changed, loses its channels
//! (`peer_removed`, `peer_changed`) and so its card legs; a peer whose listen port changed
//! is dialled on the new port, and its open channel stays.
//!
//! `Mesh` is the relay's `relay::Link`: it queues an envelope on the peer's kept channel,
//! whose thread hands it to the kernel, and refuses it when no channel is up or the
//! channel holds more than `BUFFER_LIMIT` unsent bytes.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::listener::Sink;
use crate::node_link::{
    self, close_reason, error_code, reason_payload, Envelope, EnvelopeReader, NodeLinkError, Reason, Type, VERSION,
};
use crate::plain_tcp::{Input, Source};
use crate::relay::{Control, Link};
use crate::server::Shared;
use crate::sockets::{self, sys, Socket};

/// The reachability byte of `HELLO` (`goipcore.node_link.Reachability`).
pub mod reachability {
    pub const NAT: u8 = 0;
    pub const PUBLIC: u8 = 1;
}

/// How often an up channel sends `PING`.
pub const PING_INTERVAL_SECONDS: f64 = 10.0;
/// An up channel closes after this long without a byte from the peer.
pub const SILENCE_LIMIT_SECONDS: f64 = 30.0;
/// A channel must be up this long after it connected; a losing duplicate drains this long.
pub const HELLO_TIMEOUT_SECONDS: f64 = 10.0;
/// The pause before a node dials a peer again.
pub const REDIAL_SECONDS: f64 = 5.0;
/// How long a dial may take.
pub const DIAL_TIMEOUT_MS: i32 = 5000;
/// Unsent bytes above which a channel refuses more envelopes.
pub const BUFFER_LIMIT: usize = 1 << 20;
/// Open channels per peer, in any state.
const PEER_CHANNEL_LIMIT: usize = 4;
/// Closed channels that `Mesh::closed` remembers.
const CLOSED_LOG: usize = 64;
/// How long a socket thread waits before it looks at the stop flag again.
const WAIT_MS: i32 = 200;
const READ_SIZE: usize = 64 * 1024;

/// A node of the fleet that this node holds a channel with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub node: [u8; 16],
    /// The peer's tunnel address, which its WireGuard key owns.
    pub address: Ipv4Addr,
    /// The peer's listen port when it is `public`; this node then dials it.
    pub port: Option<u16>,
}

/// This node and its peers.
#[derive(Debug, Clone)]
pub struct Settings {
    pub node: [u8; 16],
    /// This node's tunnel address: channels are dialled from it and accepted on it.
    pub address: Ipv4Addr,
    /// The listen port of a `public` node; None for a `nat` node.
    pub listen: Option<u16>,
    pub peers: Vec<Peer>,
    pub ping_interval: f64,
    pub silence_limit: f64,
    pub hello_timeout: f64,
    pub redial: f64,
}

impl Settings {
    pub fn new(node: [u8; 16], address: Ipv4Addr, listen: Option<u16>) -> Settings {
        Settings {
            node,
            address,
            listen,
            peers: Vec::new(),
            ping_interval: PING_INTERVAL_SECONDS,
            silence_limit: SILENCE_LIMIT_SECONDS,
            hello_timeout: HELLO_TIMEOUT_SECONDS,
            redial: REDIAL_SECONDS,
        }
    }

    pub fn reachability(&self) -> u8 {
        if self.listen.is_some() {
            reachability::PUBLIC
        } else {
            reachability::NAT
        }
    }

    /// Every peer has its own node and its own tunnel address, other than this node's.
    pub fn validate(&self) -> Result<(), String> {
        if self.node == [0; 16] {
            return Err("the node UUID is zero".into());
        }
        if !(0.0 < self.ping_interval && self.ping_interval < self.silence_limit) {
            return Err("the ping interval must be shorter than the silence limit".into());
        }
        if !(self.hello_timeout > 0.0 && self.redial > 0.0) {
            return Err("the hello timeout and the redial pause must be positive".into());
        }
        self.check_peers(&self.peers)
    }

    /// Every peer of `peers` has its own node and its own tunnel address, other than this node's.
    pub fn check_peers(&self, peers: &[Peer]) -> Result<(), String> {
        for (index, peer) in peers.iter().enumerate() {
            if peer.node == [0; 16] || peer.node == self.node {
                return Err(format!("peer {index} has no node UUID of its own"));
            }
            if peer.address.is_unspecified() || peer.address == self.address {
                return Err(format!("peer {index} has no tunnel address of its own"));
            }
            if peer.port == Some(0) {
                return Err(format!("peer {index} has listen port 0"));
            }
            let earlier = &peers[..index];
            if earlier.iter().any(|other| other.node == peer.node || other.address == peer.address) {
                return Err(format!("peer {index} repeats the node UUID or the address of another peer"));
            }
        }
        Ok(())
    }
}

/// What `Channels::set_peers` changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerChanges {
    pub added: Vec<Peer>,
    /// The peers that left the list, as they were.
    pub removed: Vec<Peer>,
    /// The peers whose address or listen port changed, as they are now.
    pub changed: Vec<Peer>,
}

impl PeerChanges {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// One open channel, as `Mesh::channels` reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct ChannelState {
    pub peer: [u8; 16],
    /// This node dialled the channel.
    pub outbound: bool,
    pub up: bool,
    /// The relay's envelopes to the peer go on this channel.
    pub active: bool,
    /// The last `PING` round trip, in seconds.
    pub rtt: Option<f64>,
}

/// A channel that closed, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    pub peer: [u8; 16],
    pub outbound: bool,
    pub reason: &'static str,
    /// It carried the relay's envelopes, so the relay ended the card legs to the peer.
    pub lost: bool,
}

struct Open {
    peer: [u8; 16],
    outbound: bool,
    socket: Socket,
    up: Option<u64>,
    retiring: bool,
    rtt: Option<f64>,
    /// The reason the mesh closed the channel with.
    ending: Option<&'static str>,
}

struct Registry {
    node: [u8; 16],
    next: u64,
    ups: u64,
    open: HashMap<u64, Open>,
    active: HashMap<[u8; 16], u64>,
    closed: VecDeque<Closed>,
    stopping: bool,
}

impl Registry {
    fn dialer(&self, channel: &Open) -> [u8; 16] {
        if channel.outbound {
            self.node
        } else {
            channel.peer
        }
    }

    /// Of two up channels to one peer, the one to keep (NL-08).
    fn keeps(&self, new: u64, old: u64) -> bool {
        let (dialler_new, dialler_old) = (self.dialer(&self.open[&new]), self.dialer(&self.open[&old]));
        if dialler_new == dialler_old {
            return true;
        }
        dialler_new < dialler_old
    }

    fn retire(&mut self, id: u64) {
        let Some(channel) = self.open.get_mut(&id) else { return };
        if !channel.retiring {
            channel.retiring = true;
            channel.socket.write(&duplicate_close().encode());
        }
    }
}

fn duplicate_close() -> Envelope {
    let payload = reason_payload(close_reason::DUPLICATE_CHANNEL, "").expect("a short reason");
    Envelope::channel(Type::Close, payload).expect("a channel-scoped CLOSE")
}

/// The node's channels; the relay sends through it as its `relay::Link`.
#[derive(Clone)]
pub struct Mesh {
    inner: Arc<Mutex<Registry>>,
}

impl Mesh {
    pub fn new(node: [u8; 16]) -> Mesh {
        let channels = Registry {
            node,
            next: 0,
            ups: 0,
            open: HashMap::new(),
            active: HashMap::new(),
            closed: VecDeque::new(),
            stopping: false,
        };
        Mesh { inner: Arc::new(Mutex::new(channels)) }
    }

    fn lock(&self) -> MutexGuard<'_, Registry> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The open channels, oldest first.
    pub fn channels(&self) -> Vec<ChannelState> {
        let channels = self.lock();
        let mut ids: Vec<&u64> = channels.open.keys().collect();
        ids.sort();
        (ids.into_iter())
            .map(|id| {
                let channel = &channels.open[id];
                ChannelState {
                    peer: channel.peer,
                    outbound: channel.outbound,
                    up: channel.up.is_some(),
                    active: channels.active.get(&channel.peer) == Some(id),
                    rtt: channel.rtt,
                }
            })
            .collect()
    }

    /// The last channels that closed, oldest first.
    pub fn closed(&self) -> Vec<Closed> {
        self.lock().closed.iter().cloned().collect()
    }

    /// An up channel carries the relay's envelopes to `peer`.
    pub fn connected(&self, peer: &[u8; 16]) -> bool {
        self.lock().active.contains_key(peer)
    }

    /// The last `PING` round trip of the active channel to `peer`, in seconds.
    pub fn rtt(&self, peer: &[u8; 16]) -> Option<f64> {
        let channels = self.lock();
        channels.open.get(channels.active.get(peer)?)?.rtt
    }

    fn has_channel(&self, peer: &[u8; 16]) -> bool {
        self.lock().open.values().any(|channel| channel.peer == *peer)
    }

    fn attach(&self, peer: [u8; 16], outbound: bool, socket: Socket) -> Option<u64> {
        let mut channels = self.lock();
        let count = channels.open.values().filter(|channel| channel.peer == peer).count();
        if channels.stopping || count >= PEER_CHANNEL_LIMIT {
            return None;
        }
        channels.next += 1;
        let id = channels.next;
        let open = Open { peer, outbound, socket, up: None, retiring: false, rtt: None, ending: None };
        channels.open.insert(id, open);
        Some(id)
    }

    /// Channel `id` finished its handshake; false when an older channel to the peer wins.
    fn up(&self, id: u64) -> bool {
        let mut channels = self.lock();
        channels.ups += 1;
        let order = channels.ups;
        let Some(channel) = channels.open.get_mut(&id) else { return false };
        channel.up = Some(order);
        let peer = channel.peer;
        match channels.active.get(&peer).copied() {
            Some(old) if !channels.keeps(id, old) => {
                channels.open.get_mut(&id).unwrap().retiring = true;
                false
            }
            old => {
                channels.active.insert(peer, id);
                if let Some(old) = old {
                    channels.retire(old);
                }
                true
            }
        }
    }

    fn retiring(&self, id: u64) -> bool {
        self.lock().open.get(&id).is_some_and(|channel| channel.retiring)
    }

    fn set_rtt(&self, id: u64, rtt: f64) {
        if let Some(channel) = self.lock().open.get_mut(&id) {
            channel.rtt = Some(rtt);
        }
    }

    /// Forget channel `id`; true when it carried the relay's envelopes to its peer. No
    /// other channel can take over: of two up channels to a peer, one is always retiring.
    fn detach(&self, id: u64, reason: &'static str) -> bool {
        let mut channels = self.lock();
        let Some(mut channel) = channels.open.remove(&id) else { return false };
        channel.socket.close();
        let reason = channel.ending.unwrap_or(reason);
        let lost = channels.active.get(&channel.peer) == Some(&id);
        if lost {
            channels.active.remove(&channel.peer);
        }
        if channels.closed.len() == CLOSED_LOG {
            channels.closed.pop_front();
        }
        channels.closed.push_back(Closed { peer: channel.peer, outbound: channel.outbound, reason, lost });
        lost
    }

    /// Close every channel to `peer`; each one ends with `reason`.
    fn close_peer(&self, peer: &[u8; 16], reason: &'static str) {
        let mut channels = self.lock();
        for channel in channels.open.values_mut().filter(|channel| channel.peer == *peer) {
            channel.ending.get_or_insert(reason);
            channel.socket.close();
        }
    }

    /// Close every channel and accept no new one.
    fn stop(&self) {
        let mut channels = self.lock();
        channels.stopping = true;
        for channel in channels.open.values_mut() {
            channel.ending.get_or_insert("stopped");
            channel.socket.close();
        }
    }
}

impl Link for Mesh {
    fn submit(&mut self, peer: &[u8; 16], envelope: Envelope) -> bool {
        let mut channels = self.lock();
        let Some(&id) = channels.active.get(peer) else { return false };
        let socket = &mut channels.open.get_mut(&id).unwrap().socket;
        if socket.is_closing() || socket.buffered() > BUFFER_LIMIT {
            return false;
        }
        socket.write(&envelope.encode());
        true
    }
}

fn random_nonce() -> [u8; 16] {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .expect("the kernel's random source is readable");
    bytes
}

fn error_name(code: u16) -> &'static str {
    match code {
        error_code::MALFORMED => "malformed",
        error_code::UNSUPPORTED_VERSION => "unsupported_version",
        _ => "channel_error",
    }
}

fn malformed() -> NodeLinkError {
    NodeLinkError { code: error_code::MALFORMED, route: false }
}

enum Step {
    Go,
    End(&'static str),
}

/// One channel from connect to close, on its own thread.
struct Session<'a, C: Control> {
    id: u64,
    peer: [u8; 16],
    socket: Socket,
    settings: &'a Settings,
    mesh: &'a Mesh,
    relay: &'a Shared<C, Mesh>,
    nonce: [u8; 16],
    reader: EnvelopeReader,
    hello: bool,
    acked: bool,
    up: bool,
    started: f64,
    heard: f64,
    next_ping: f64,
    drain_until: Option<f64>,
}

impl<C: Control> Session<'_, C> {
    fn send(&mut self, envelope: &Envelope) {
        self.socket.write(&envelope.encode());
    }

    fn run(&mut self) -> &'static str {
        let hello = node_link::hello(&self.settings.node, self.settings.reachability(), &self.nonce, 0);
        self.send(&hello.expect("a HELLO of a valid node"));
        loop {
            if self.up && self.drain_until.is_none() && self.mesh.retiring(self.id) {
                self.drain_until = Some(sockets::now() + self.settings.hello_timeout);
            }
            let deadline = if !self.up {
                self.started + self.settings.hello_timeout
            } else if let Some(until) = self.drain_until {
                until
            } else {
                self.next_ping.min(self.heard + self.settings.silence_limit)
            };
            let step = match self.socket.read(READ_SIZE, Some(deadline)) {
                Input::Timeout => self.timeout(),
                Input::Eof => Step::End(self.socket.failure().unwrap_or("peer_closed")),
                Input::Data(data) => {
                    self.heard = sockets::now();
                    match self.reader.feed(&data) {
                        Err(error) => self.fail(error),
                        Ok(envelopes) => {
                            let mut step = Step::Go;
                            for envelope in envelopes {
                                step = self.handle(envelope);
                                if matches!(step, Step::End(_)) {
                                    break;
                                }
                            }
                            step
                        }
                    }
                }
            };
            if let Step::End(reason) = step {
                return reason;
            }
        }
    }

    fn timeout(&mut self) -> Step {
        let now = sockets::now();
        if !self.up {
            return Step::End("hello_timeout");
        }
        if self.drain_until.is_some_and(|until| now >= until) {
            return Step::End("duplicate_channel");
        }
        if now >= self.heard + self.settings.silence_limit {
            return Step::End("silent");
        }
        if now >= self.next_ping {
            let stamp = (now * 1e9) as u64;
            let ping = Envelope::channel(Type::Ping, stamp.to_le_bytes().to_vec()).expect("a channel PING");
            self.send(&ping);
            self.next_ping = now + self.settings.ping_interval;
        }
        Step::Go
    }

    /// Answer a violation with a channel-scoped ERROR and close (NL-12, NL-26).
    fn fail(&mut self, error: NodeLinkError) -> Step {
        let payload = reason_payload(error.code, "").expect("a short reason");
        self.send(&Envelope::channel(Type::Error, payload).expect("a channel-scoped ERROR"));
        self.socket.close();
        Step::End(error_name(error.code))
    }

    fn handle(&mut self, envelope: Envelope) -> Step {
        if !self.up {
            return self.handshake(envelope);
        }
        match envelope.kind {
            Type::Hello | Type::HelloAck => self.fail(malformed()),
            Type::Close | Type::Error if envelope.route_id == 0 => {
                // CLOSE and ERROR never get a reply.
                let duplicate = matches!(
                    node_link::read_reason(&envelope),
                    Ok((Reason::Close(close_reason::DUPLICATE_CHANNEL), _))
                );
                if self.drain_until.is_some() || duplicate {
                    Step::End("duplicate_channel")
                } else if envelope.kind == Type::Close {
                    Step::End("closed_by_peer")
                } else {
                    Step::End("error_from_peer")
                }
            }
            Type::Ping if envelope.route_id == 0 => {
                let pong = Envelope::channel(Type::Pong, envelope.payload).expect("a channel PONG");
                self.send(&pong);
                Step::Go
            }
            Type::Pong if envelope.route_id == 0 => {
                let sent = u64::from_le_bytes(envelope.payload[..8].try_into().unwrap());
                let rtt = ((sockets::now() * 1e9) as u64).saturating_sub(sent);
                self.mesh.set_rtt(self.id, rtt as f64 / 1e9);
                Step::Go
            }
            _ => {
                self.relay.lock().receive(&self.peer, &envelope, sockets::now());
                Step::Go
            }
        }
    }

    fn handshake(&mut self, envelope: Envelope) -> Step {
        match envelope.kind {
            Type::Hello if !self.hello => {
                let hello = match node_link::read_hello(&envelope) {
                    Ok(hello) => hello,
                    Err(error) => return self.fail(error),
                };
                if hello.node != self.peer {
                    // Not the node that owns this tunnel address: no reply.
                    return Step::End("unknown_node");
                }
                let (low, high) = hello.versions;
                if !(low <= VERSION && VERSION <= high) {
                    return self.fail(NodeLinkError { code: error_code::UNSUPPORTED_VERSION, route: false });
                }
                let ack = node_link::hello_ack(VERSION, &hello.nonce, 0).expect("a HELLO_ACK");
                self.send(&ack);
                self.hello = true;
            }
            Type::HelloAck if !self.acked => match node_link::read_hello_ack(&envelope) {
                Ok((_, _, nonce)) if nonce == self.nonce => self.acked = true,
                Ok(_) => return self.fail(malformed()),
                Err(error) => return self.fail(error),
            },
            _ => return self.fail(malformed()),
        }
        if self.hello && self.acked {
            self.up = true;
            self.next_ping = sockets::now() + self.settings.ping_interval;
            if !self.mesh.up(self.id) {
                self.send(&duplicate_close());
                self.drain_until = Some(sockets::now() + self.settings.hello_timeout);
            }
        }
        Step::Go
    }
}

/// Run channel `id` to its end, then forget it; the relay ends the legs of a lost peer.
fn run_channel<C: Control>(
    id: u64,
    peer: [u8; 16],
    socket: Socket,
    settings: &Settings,
    mesh: &Mesh,
    relay: &Shared<C, Mesh>,
) {
    let now = sockets::now();
    let mut session = Session {
        id,
        peer,
        socket: socket.clone(),
        settings,
        mesh,
        relay,
        nonce: random_nonce(),
        reader: EnvelopeReader::default(),
        hello: false,
        acked: false,
        up: false,
        started: now,
        heard: now,
        next_ping: now,
        drain_until: None,
    };
    let reason = session.run();
    // The relay lock first, so that no envelope of a new channel to the peer is taken
    // between the loss and the end of the legs.
    let mut routes = relay.lock();
    if mesh.detach(id, reason) {
        routes.channel_lost(&peer, sockets::now());
    }
}

fn pause(seconds: f64, stop: &AtomicBool) {
    let mut left = seconds;
    while left > 0.0 && !stop.load(Ordering::Acquire) {
        let step = left.min(WAIT_MS as f64 / 1000.0);
        thread::sleep(Duration::from_secs_f64(step));
        left -= step;
    }
}

/// The channel side of a node before it starts.
pub struct ChannelListener {
    settings: Arc<Settings>,
    socket: Option<TcpListener>,
}

impl ChannelListener {
    /// Check the settings and, for a `public` node, bind its listen port.
    pub fn bind(settings: Settings) -> io::Result<ChannelListener> {
        settings.validate().map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let socket = match settings.listen {
            Some(port) => {
                let socket = TcpListener::bind(SocketAddrV4::new(settings.address, port))?;
                socket.set_nonblocking(true)?;
                Some(socket)
            }
            None => None,
        };
        Ok(ChannelListener { settings: Arc::new(settings), socket })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.socket.as_ref()?.local_addr().ok()
    }

    /// Accept channels from the peers and dial the `public` ones. The relay must send
    /// through `mesh`, and the node epoch must already be committed (NL-19).
    pub fn start<C: Control + Send + 'static>(self, mesh: &Mesh, relay: Shared<C, Mesh>) -> Channels {
        assert_eq!(mesh.lock().node, self.settings.node, "the mesh belongs to this node");
        let stop = Arc::new(AtomicBool::new(false));
        let threads: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::default();
        let peers: SharedPeers = Arc::new(Mutex::new(self.settings.peers.clone()));
        let mut own = Vec::new();
        if let Some(socket) = self.socket {
            let (settings, mesh, peers, relay, threads, stop) = (
                Arc::clone(&self.settings),
                mesh.clone(),
                Arc::clone(&peers),
                relay.clone(),
                Arc::clone(&threads),
                Arc::clone(&stop),
            );
            let accept = thread::Builder::new()
                .name("node-link-accept".into())
                .spawn(move || accept(&socket, &settings, &mesh, &peers, &relay, &threads, &stop))
                .expect("the accept thread starts");
            own.push(accept);
        }
        let (settings, dial_mesh) = (Arc::clone(&self.settings), mesh.clone());
        let spawn: Spawn = Box::new(move |peer: Peer, stop: Arc<AtomicBool>| {
            let (settings, mesh, relay) = (Arc::clone(&settings), dial_mesh.clone(), relay.clone());
            thread::Builder::new()
                .name("node-link-dial".into())
                .spawn(move || dial(&peer, &settings, &mesh, &relay, &stop))
                .expect("the dial thread starts")
        });
        let mut channels = Channels {
            settings: self.settings,
            stop,
            mesh: mesh.clone(),
            peers,
            spawn,
            dialers: HashMap::new(),
            retired: Vec::new(),
            threads,
            own,
        };
        let initial = channels.settings.peers.clone();
        for peer in initial {
            channels.dial(peer);
        }
        channels
    }
}

type SharedPeers = Arc<Mutex<Vec<Peer>>>;
type Spawn = Box<dyn Fn(Peer, Arc<AtomicBool>) -> JoinHandle<()> + Send>;

fn lock_peers(peers: &SharedPeers) -> MutexGuard<'_, Vec<Peer>> {
    peers.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn dial<C: Control + Send + 'static>(
    peer: &Peer,
    settings: &Settings,
    mesh: &Mesh,
    relay: &Shared<C, Mesh>,
    stop: &AtomicBool,
) {
    let source = SocketAddrV4::new(settings.address, 0);
    let target = SocketAddrV4::new(peer.address, peer.port.expect("a public peer"));
    while !stop.load(Ordering::Acquire) {
        if !mesh.has_channel(&peer.node) {
            if let Ok(socket) = sys::connect_from(source, target, DIAL_TIMEOUT_MS).and_then(Socket::new) {
                if let Some(id) = mesh.attach(peer.node, true, socket.clone()) {
                    // `set_peers` stops the dialer before it closes the peer's channels: a
                    // channel attached after that close sees the flag here.
                    if stop.load(Ordering::Acquire) {
                        mesh.detach(id, "peer_removed");
                        break;
                    }
                    run_channel(id, peer.node, socket, settings, mesh, relay);
                }
            }
        }
        pause(settings.redial, stop);
    }
}

fn accept<C: Control + Send + 'static>(
    socket: &TcpListener,
    settings: &Arc<Settings>,
    mesh: &Mesh,
    peers: &SharedPeers,
    relay: &Shared<C, Mesh>,
    threads: &Mutex<Vec<JoinHandle<()>>>,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Acquire) {
        let mut fds = [sys::PollFd { fd: socket.as_raw_fd(), events: sys::POLLIN, revents: 0 }];
        if sys::wait(&mut fds, WAIT_MS).is_err() {
            thread::sleep(Duration::from_millis(WAIT_MS as u64));
            continue;
        }
        while let Ok((stream, address)) = socket.accept() {
            let IpAddr::V4(address) = address.ip() else { continue };
            // A refused channel is closed when `stream` drops. The peer list stays locked
            // until the channel is attached, so that `set_peers` closes it if it removes the peer.
            let attached = {
                let peers = lock_peers(peers);
                let Some(peer) = peers.iter().find(|peer| peer.address == address) else { continue };
                let Ok(socket) = Socket::new(stream) else { continue };
                mesh.attach(peer.node, false, socket.clone()).map(|id| (id, peer.node, socket))
            };
            let Some((id, node, socket)) = attached else { continue };
            let (shared, channels, relay) = (Arc::clone(settings), mesh.clone(), relay.clone());
            let spawned = thread::Builder::new()
                .name("node-link".into())
                .spawn(move || run_channel(id, node, socket, &shared, &channels, &relay));
            let mut threads = threads.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            threads.retain(|thread| !thread.is_finished());
            match spawned {
                Ok(thread) => threads.push(thread),
                Err(_) => {
                    mesh.detach(id, "no_thread");
                }
            }
        }
    }
}

struct Dialer {
    peer: Peer,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
}

/// The running channels of a node.
pub struct Channels {
    settings: Arc<Settings>,
    stop: Arc<AtomicBool>,
    mesh: Mesh,
    /// The peers that the accept thread takes channels from.
    peers: SharedPeers,
    spawn: Spawn,
    /// One dial thread per public peer.
    dialers: HashMap<[u8; 16], Dialer>,
    /// Stopped dial threads, which end once their channel has closed.
    retired: Vec<JoinHandle<()>>,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
    own: Vec<JoinHandle<()>>,
}

impl Channels {
    /// The current peers.
    pub fn peers(&self) -> Vec<Peer> {
        lock_peers(&self.peers).clone()
    }

    fn dial(&mut self, peer: Peer) {
        if peer.port.is_none() {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let thread = (self.spawn)(peer.clone(), Arc::clone(&stop));
        self.dialers.insert(peer.node, Dialer { peer, stop, thread });
    }

    fn stop_dialer(&mut self, node: &[u8; 16]) {
        if let Some(dialer) = self.dialers.remove(node) {
            dialer.stop.store(true, Ordering::Release);
            self.retired.push(dialer.thread);
        }
    }

    /// Follow a new peer list (NL-27). The list is refused, and nothing changes, when a
    /// peer is this node or repeats another peer's node or address.
    pub fn set_peers(&mut self, peers: Vec<Peer>) -> Result<PeerChanges, String> {
        self.settings.check_peers(&peers)?;
        let old = std::mem::replace(&mut *lock_peers(&self.peers), peers.clone());
        let mut changes = PeerChanges::default();
        for peer in &old {
            match peers.iter().find(|new| new.node == peer.node) {
                None => {
                    self.stop_dialer(&peer.node);
                    self.mesh.close_peer(&peer.node, "peer_removed");
                    changes.removed.push(peer.clone());
                }
                Some(new) if new != peer => {
                    if new.address != peer.address {
                        self.stop_dialer(&peer.node);
                        self.mesh.close_peer(&peer.node, "peer_changed");
                        self.dial(new.clone());
                    } else if self.dialers.get(&peer.node).map(|dialer| dialer.peer.port) != Some(new.port) {
                        self.stop_dialer(&peer.node);
                        self.dial(new.clone());
                    }
                    changes.changed.push(new.clone());
                }
                Some(_) => {}
            }
        }
        for peer in peers.iter().filter(|peer| !old.iter().any(|other| other.node == peer.node)) {
            self.dial(peer.clone());
            changes.added.push(peer.clone());
        }
        let (finished, running): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.retired).into_iter().partition(|thread| thread.is_finished());
        for thread in finished {
            let _ = thread.join();
        }
        self.retired = running;
        Ok(changes)
    }

    /// Close every channel and stop accepting and dialling.
    pub fn stop(self) {
        self.stop.store(true, Ordering::Release);
        for dialer in self.dialers.values() {
            dialer.stop.store(true, Ordering::Release);
        }
        self.mesh.stop();
        for thread in self.own {
            let _ = thread.join();
        }
        for dialer in self.dialers.into_values() {
            let _ = dialer.thread.join();
        }
        for thread in self.retired {
            let _ = thread.join();
        }
        let threads = std::mem::take(&mut *self.threads.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
        for thread in threads {
            let _ = thread.join();
        }
    }
}
