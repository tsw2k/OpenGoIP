//! The device listener's sockets on Linux, as `goipcontrol/remote_sim_listener.py`
//! `listen` serves them: `SimConnections.handle` for the `tcp` and `tcp_rc4` transports and
//! `SimDatagrams` for `udp` and `udp_rc4`.
//!
//! `Listener` binds one TCP socket per transport. Its accept thread admits a connection
//! when the peer is in the device networks and fewer than `CONNECTION_LIMIT` connections
//! are open, and gives it a thread that runs the connection loop (`listener::Connection`)
//! over a `sockets::Socket`. All connections share one relay (`Shared`). A maintenance
//! thread runs the route checks every `ROUTE_CHECK_INTERVAL_SECONDS` (`maintain_routes`)
//! and, for card legs that end here, sends `DELIVERED` when a bank slot acknowledged more;
//! for card legs that start here, it sends the route `PING`s and judges their paths (NL-23).
//!
//! Each UDP socket has a receiving thread, which queues datagrams from the device networks
//! in a bounded `datagrams::Inbox`, and a serving thread, which admits them one by one and
//! answers registrations to their sender.
//!
//! The authority supplies the credential table and the stores (`Authority`), and opens
//! routes through the shared relay. The Node Link channel is not served here.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::admission::{Registry, Store};
use crate::datagrams::{self, Inbox};
use crate::listener::{self, Connection, Session, Sink};
use crate::owner::ROUTE_CHECK_INTERVAL_SECONDS;
use crate::relay::{Control, Link, Routes};
use crate::sockets::{self, sys, Socket};
use crate::transport::Transport;
use crate::wire::SignedFrame;

/// Open device connections across both TCP transports (`CONNECTION_LIMIT`).
pub const CONNECTION_LIMIT: usize = 256;
/// How often the card device end compares its bank slots' acknowledgement with the last
/// `DELIVERED` it sent. Node Link leaves the interval to the node (NL-21).
pub const REPORT_INTERVAL_SECONDS: f64 = 0.05;
/// How long a socket thread waits before it looks at the stop flag again.
const ACCEPT_WAIT_MS: i32 = 200;
/// Larger than any datagram, so that an oversized one is seen at its full size.
const DATAGRAM_BUFFER: usize = 65536;

/// IPv4 addresses and networks that may connect (`device_networks.DeviceNetworks`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceNetworks {
    networks: Vec<(u32, u32)>,
}

impl DeviceNetworks {
    /// A comma-separated list of addresses and networks, as `a.b.c.d`, `a.b.c.d/len` or
    /// `a.b.c.d/netmask`; host bits must be zero, as `IPv4Network` requires.
    pub fn parse(value: &str) -> Result<DeviceNetworks, String> {
        let invalid = || "Enter a comma-separated list of device IPv4 addresses or networks".to_string();
        let mut networks = Vec::new();
        for item in value.split(',') {
            let item = item.trim();
            let (address, mask) = match item.split_once('/') {
                None => (item, u32::MAX),
                Some((address, suffix)) => (address, mask(suffix).ok_or_else(invalid)?),
            };
            let address = u32::from(address.parse::<Ipv4Addr>().map_err(|_| invalid())?);
            if address & !mask != 0 {
                return Err(invalid());
            }
            networks.push((address, mask));
        }
        Ok(DeviceNetworks { networks })
    }

    pub fn contains(&self, address: Ipv4Addr) -> bool {
        let address = u32::from(address);
        self.networks.iter().any(|&(network, mask)| address & mask == network)
    }
}

fn mask(suffix: &str) -> Option<u32> {
    if !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        let length: u32 = suffix.parse().ok().filter(|length| *length <= 32)?;
        return Some(u32::MAX.checked_shl(32 - length).unwrap_or(0));
    }
    let mask = u32::from(suffix.parse::<Ipv4Addr>().ok()?);
    (mask.leading_ones() + mask.trailing_zeros() == 32).then_some(mask)
}

/// What the listener needs from the authority.
pub trait Authority: Send + Sync + 'static {
    type Store: Store;
    /// The current credential table; a connection keeps the one it started with.
    fn registry(&self) -> Arc<Registry>;
    /// The store a new connection writes through; its records name the connection and
    /// the peer, as `device_connections` rows do.
    fn store(&self, connection_id: &str, peer: SocketAddr) -> Self::Store;
    /// The store that one UDP datagram from `peer` writes through.
    fn datagram_store(&self, peer: SocketAddr) -> Self::Store;
}

/// The relay shared by every connection and the maintenance thread.
pub struct Shared<C: Control, L: Link> {
    routes: Arc<Mutex<Routes<Socket, C, L>>>,
}

impl<C: Control, L: Link> Clone for Shared<C, L> {
    fn clone(&self) -> Self {
        Shared { routes: Arc::clone(&self.routes) }
    }
}

impl<C: Control, L: Link> Shared<C, L> {
    pub fn new(routes: Routes<Socket, C, L>) -> Self {
        Shared { routes: Arc::new(Mutex::new(routes)) }
    }

    pub fn lock(&self) -> MutexGuard<'_, Routes<Socket, C, L>> {
        self.routes.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl<C: Control, L: Link> listener::Relay for Shared<C, L> {
    fn expects_bank_atr(&self, session: Option<&Session>) -> bool {
        self.lock().expects_bank_atr(session)
    }

    fn get_response_size(&self, session: Option<&Session>) -> Option<usize> {
        self.lock().get_response_size(session)
    }

    fn physical_route(&self, session: &Session) -> bool {
        self.lock().physical_route(session)
    }

    fn reset_authorization(&mut self, session: &Session, now: f64) {
        self.lock().reset_authorization(session, now)
    }

    fn keepalive(&mut self, session: &mut Session, frame: &SignedFrame, sink: &mut dyn Sink, now: f64) -> bool {
        self.lock().keepalive(session, frame, sink, now)
    }

    fn expire(&mut self, session: &Session, now: f64) {
        self.lock().expire(session, now)
    }

    fn note(&mut self, session: &Session, command: Option<u16>, reason: &'static str) {
        self.lock().note(session, command, reason)
    }

    fn register(&mut self, session: &mut Session, now: f64) {
        self.lock().register(session, now)
    }

    fn control_event(&mut self, session: &Session, command: u16, reason: &'static str) {
        self.lock().control_event(session, command, reason)
    }

    fn handle(&mut self, session: &mut Session, frame: &SignedFrame, sink: &mut dyn Sink, now: f64) {
        self.lock().handle(session, frame, sink, now)
    }

    fn disconnect(&mut self, session: &Session, reason: &str, now: f64) {
        self.lock().disconnect(session, reason, now)
    }
}

/// Where and whom the listener serves.
#[derive(Debug, Clone)]
pub struct Settings {
    pub host: Ipv4Addr,
    pub allowed: DeviceNetworks,
    /// The transports and their ports; port 0 binds any free port.
    pub ports: Vec<(Transport, u16)>,
    pub connection_limit: usize,
}

impl Settings {
    /// All four transports on their standard ports.
    pub fn new(host: Ipv4Addr, allowed: DeviceNetworks) -> Settings {
        let modes = [Transport::Udp, Transport::Tcp, Transport::UdpRc4, Transport::TcpRc4];
        let ports = modes.into_iter().map(|mode| (mode, mode.port())).collect();
        Settings { host, allowed, ports, connection_limit: CONNECTION_LIMIT }
    }
}

/// The bound sockets, before they serve.
pub struct Listener {
    sockets: Vec<(Transport, TcpListener)>,
    datagrams: Vec<(Transport, UdpSocket)>,
    allowed: DeviceNetworks,
    limit: usize,
}

impl Listener {
    pub fn bind(settings: &Settings) -> io::Result<Listener> {
        let (mut sockets, mut datagrams) = (Vec::new(), Vec::new());
        for &(mode, port) in &settings.ports {
            let address = SocketAddrV4::new(settings.host, port);
            if mode.tcp() {
                let socket = TcpListener::bind(address)?;
                socket.set_nonblocking(true)?;
                sockets.push((mode, socket));
            } else {
                let socket = UdpSocket::bind(address)?;
                socket.set_nonblocking(true)?;
                datagrams.push((mode, socket));
            }
        }
        Ok(Listener { sockets, datagrams, allowed: settings.allowed.clone(), limit: settings.connection_limit })
    }

    pub fn local_addr(&self, mode: Transport) -> Option<SocketAddr> {
        let stream = self.sockets.iter().find(|(item, _)| *item == mode).map(|(_, socket)| socket.local_addr());
        let datagram = || self.datagrams.iter().find(|(item, _)| *item == mode).map(|(_, socket)| socket.local_addr());
        stream.or_else(datagram).and_then(Result::ok)
    }

    /// Start accepting, serving datagrams and the route maintenance.
    pub fn start<C, L, A>(mut self, relay: Shared<C, L>, authority: Arc<A>) -> Running
    where
        C: Control + Send + 'static,
        L: Link + Send + 'static,
        A: Authority,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let clients = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        for (mode, socket) in std::mem::take(&mut self.datagrams) {
            threads.extend(serve_datagrams(mode, socket, self.allowed.clone(), &stop, &authority));
        }
        let accept = {
            let (stop, clients, relay) = (Arc::clone(&stop), Arc::clone(&clients), relay.clone());
            thread::Builder::new()
                .name("device-accept".into())
                .spawn(move || self.accept(&stop, &clients, &relay, &authority))
                .expect("the accept thread starts")
        };
        let maintenance = {
            let stop = Arc::clone(&stop);
            thread::Builder::new()
                .name("route-maintenance".into())
                .spawn(move || maintain(&stop, &relay))
                .expect("the maintenance thread starts")
        };
        threads.extend([accept, maintenance]);
        Running { stop, clients, threads }
    }

    fn accept<C, L, A>(&self, stop: &AtomicBool, clients: &Arc<AtomicUsize>, relay: &Shared<C, L>, authority: &Arc<A>)
    where
        C: Control + Send + 'static,
        L: Link + Send + 'static,
        A: Authority,
    {
        while !stop.load(Ordering::Acquire) {
            let mut fds: Vec<sys::PollFd> = (self.sockets.iter())
                .map(|(_, socket)| sys::PollFd { fd: socket.as_raw_fd(), events: sys::POLLIN, revents: 0 })
                .collect();
            if sys::wait(&mut fds, ACCEPT_WAIT_MS).is_err() {
                thread::sleep(Duration::from_millis(ACCEPT_WAIT_MS as u64));
                continue;
            }
            for (index, (mode, socket)) in self.sockets.iter().enumerate() {
                if fds[index].revents == 0 {
                    continue;
                }
                while let Ok((stream, peer)) = socket.accept() {
                    self.admit(*mode, stream, peer, clients, relay, authority);
                }
            }
        }
    }

    fn admit<C, L, A>(
        &self,
        mode: Transport,
        stream: TcpStream,
        peer: SocketAddr,
        clients: &Arc<AtomicUsize>,
        relay: &Shared<C, L>,
        authority: &Arc<A>,
    ) where
        C: Control + Send + 'static,
        L: Link + Send + 'static,
        A: Authority,
    {
        let IpAddr::V4(address) = peer.ip() else { return };
        // A refused connection is closed when `stream` drops.
        if !self.allowed.contains(address) || clients.load(Ordering::Acquire) >= self.limit {
            return;
        }
        clients.fetch_add(1, Ordering::AcqRel);
        let guard = Client(Arc::clone(clients));
        let (relay, authority) = (relay.clone(), Arc::clone(authority));
        let spawned = thread::Builder::new()
            .name(format!("device-{}", mode.name()))
            .spawn(move || serve(mode, stream, peer, relay, authority, guard));
        // A thread that does not start drops its closure, its stream and its guard.
        drop(spawned);
    }
}

/// One open connection; dropping it frees its place under the limit.
struct Client(Arc<AtomicUsize>);

impl Drop for Client {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A connection id as `portal.db.uid` makes it: 16 random bytes in hex.
fn connection_id() -> String {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .expect("the kernel's random source is readable");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn serve<C, L, A>(
    mode: Transport,
    stream: TcpStream,
    peer: SocketAddr,
    relay: Shared<C, L>,
    authority: Arc<A>,
    client: Client,
) where
    C: Control,
    L: Link,
    A: Authority,
{
    let _client = client;
    let Ok(mut socket) = Socket::new(stream) else { return };
    let id = connection_id();
    relay.lock().accept(&id, socket.clone());
    let registry = authority.registry();
    let mut store = authority.store(&id, peer);
    let mut handle = relay.clone();
    let source_ip = peer.ip().to_string();
    Connection {
        registry: &registry,
        store: &mut store,
        relay: &mut handle,
        mode,
        source_ip: &source_ip,
        connection_id: &id,
    }
    .serve(&mut socket);
    relay.lock().release(&id);
}

fn maintain<C: Control, L: Link>(stop: &AtomicBool, relay: &Shared<C, L>) {
    let mut next_check = sockets::now() + ROUTE_CHECK_INTERVAL_SECONDS;
    while !stop.load(Ordering::Acquire) {
        thread::park_timeout(Duration::from_secs_f64(REPORT_INTERVAL_SECONDS));
        let now = sockets::now();
        let mut routes = relay.lock();
        if now >= next_check {
            routes.tick(now);
            next_check = now + ROUTE_CHECK_INTERVAL_SECONDS;
        }
        routes.probe(now);
        routes.report();
    }
}

type Queue = Arc<(Mutex<Inbox<SocketAddr>>, Condvar)>;

/// The receiving and serving threads of one UDP socket (`SimDatagrams`).
fn serve_datagrams<A: Authority>(
    mode: Transport,
    socket: UdpSocket,
    allowed: DeviceNetworks,
    stop: &Arc<AtomicBool>,
    authority: &Arc<A>,
) -> Vec<JoinHandle<()>> {
    let socket = Arc::new(socket);
    let queue: Queue = Arc::default();
    let receiving = {
        let (socket, queue, stop) = (Arc::clone(&socket), Arc::clone(&queue), Arc::clone(stop));
        thread::Builder::new()
            .name(format!("device-{}", mode.name()))
            .spawn(move || receive_datagrams(&socket, &allowed, &queue, &stop))
            .expect("the datagram thread starts")
    };
    let serving = {
        let (stop, authority) = (Arc::clone(stop), Arc::clone(authority));
        thread::Builder::new()
            .name(format!("device-{}-serve", mode.name()))
            .spawn(move || answer_datagrams(mode, &socket, &queue, &stop, &*authority))
            .expect("the datagram serving thread starts")
    };
    vec![receiving, serving]
}

fn receive_datagrams(socket: &UdpSocket, allowed: &DeviceNetworks, queue: &Queue, stop: &AtomicBool) {
    let mut buffer = vec![0u8; DATAGRAM_BUFFER];
    while !stop.load(Ordering::Acquire) {
        let mut fds = [sys::PollFd { fd: socket.as_raw_fd(), events: sys::POLLIN, revents: 0 }];
        if sys::wait(&mut fds, ACCEPT_WAIT_MS).is_err() {
            thread::sleep(Duration::from_millis(ACCEPT_WAIT_MS as u64));
            continue;
        }
        while let Ok((size, peer)) = socket.recv_from(&mut buffer) {
            let IpAddr::V4(address) = peer.ip() else { continue };
            let (inbox, ready) = &**queue;
            let queued = inbox.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).offer(
                &buffer[..size],
                peer,
                allowed.contains(address),
            );
            if queued {
                ready.notify_one();
            }
        }
    }
}

fn answer_datagrams<A: Authority>(
    mode: Transport,
    socket: &UdpSocket,
    queue: &Queue,
    stop: &AtomicBool,
    authority: &A,
) {
    let (inbox, ready) = &**queue;
    while !stop.load(Ordering::Acquire) {
        let next = {
            let mut inbox = inbox.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if inbox.is_empty() {
                let wait = Duration::from_millis(ACCEPT_WAIT_MS as u64);
                inbox = ready.wait_timeout(inbox, wait).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
            }
            inbox.take()
        };
        let Some((packet, peer)) = next else { continue };
        let registry = authority.registry();
        let mut store = authority.datagram_store(peer);
        if let Some(reply) = datagrams::serve(&registry, &mut store, mode, &packet, &peer.ip().to_string()) {
            // A reply that cannot be sent is lost, as `transport.sendto` loses it.
            let _ = socket.send_to(&reply, peer);
        }
    }
}

/// The accepting listener; connection threads end with their devices.
pub struct Running {
    stop: Arc<AtomicBool>,
    clients: Arc<AtomicUsize>,
    threads: Vec<JoinHandle<()>>,
}

impl Running {
    /// Open device connections.
    pub fn clients(&self) -> usize {
        self.clients.load(Ordering::Acquire)
    }

    /// Stop accepting and the route maintenance; open connections keep running.
    pub fn stop(self) {
        self.stop.store(true, Ordering::Release);
        for thread in self.threads {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}
