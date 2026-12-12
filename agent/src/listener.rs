//! The connection loop of the device listener, as `goipcontrol/remote_sim_listener.py`
//! `SimConnections.handle` defines it for the `tcp` and `tcp_rc4` transports.
//!
//! One loop serves one TCP connection of a line or a bank slot: it reads packets, admits
//! them against the local credential table, answers registrations, enforces the idle and
//! frame deadlines and the rejection limit, and passes admitted frames to the route owner
//! through `Relay`. The socket is a `Source` for reading and a `Sink` for writing.

use crate::admission::{established_frame, Admitted, Packet, Registry, Rejected, Store};
use crate::plain_tcp::{Input, PlainTcpPackets, ReadContext, ReadError, Source, FIRST_REGISTRATION_SECONDS};
use crate::transport::{encode_transport, Transport};
use crate::wire::{self, SignedFrame, BANK, LEGACY_TCP_MAX_FRAME, MAX_FRAME, MODULE, REGISTER, RELAY_COMMANDS};

pub const FRAME_REJECTION_LIMIT: u32 = 3;
/// Startup reports can precede the SMBT32's next 20-second A1.
pub const BANK_STARTUP_REGISTRATION_SECONDS: f64 = 25.0;
/// GHSFVT sends A1 every 20 seconds; a missed A1 and time for the next one.
pub const GATEWAY_TCP_IDLE_SECONDS: f64 = 60.0;
pub const BANK_TCP_IDLE_SECONDS: f64 = 35.0;
/// Unsent bytes at which a session counts as stalled (`BUFFER_LIMIT`).
pub const BUFFER_LIMIT: usize = 32 * MAX_FRAME;
const SMBT32_SLOT_ENABLE: u16 = 92;
const RECOVERABLE: [&str; 3] = ["invalid_frame", "signature_mismatch", "unsupported_message"];

/// The writing half of a device socket.
pub trait Sink {
    fn write(&mut self, data: &[u8]);
    fn close(&mut self);
    /// Close without retransmitting unacknowledged data (`expire_tcp_socket`).
    fn abort(&mut self) {
        self.close();
    }
    fn is_closing(&self) -> bool;
    /// Bytes accepted but not yet handed to the kernel.
    fn buffered(&self) -> usize;
}

/// A registered line or bank slot connection (`native_sim_relay.Session`).
#[derive(Debug, Clone)]
pub struct Session {
    pub connection_id: String,
    pub generation: String,
    pub wire_id: u32,
    pub role: u16,
    pub device_id: String,
    pub ordinal: u32,
    pub mode: Transport,
    pub cipher: Vec<u8>,
    pub registered: bool,
    pub smbt32: bool,
    /// Set by the route owner to replace the close reason.
    pub disconnect_reason: Option<String>,
    pub bytes_written: u64,
    /// The bank reported A11 and must send A1 again before its keepalives count.
    pub bank_requires_registration: bool,
    /// A binding that waits for this idle bank slot; any card traffic clears it.
    pub idle_binding: Option<String>,
}

impl Session {
    pub fn write(&mut self, sink: &mut dyn Sink, data: &[u8]) {
        sink.write(data);
        self.bytes_written += data.len() as u64;
    }

    /// Send normalized frames in the session transport; false when the socket stalled,
    /// closed or a frame does not fit the plain TCP firmware.
    pub fn send(&mut self, sink: &mut dyn Sink, frames: &[&[u8]]) -> bool {
        if sink.is_closing() || sink.buffered() >= BUFFER_LIMIT {
            sink.close();
            return false;
        }
        let mut data = Vec::new();
        for frame in frames {
            if self.mode == Transport::TcpRc4 {
                match encode_transport(frame, self.mode, &self.cipher, MAX_FRAME) {
                    Ok(encoded) => data.extend_from_slice(&encoded),
                    Err(_) => {
                        sink.close();
                        return false;
                    }
                }
            } else if frame.len() > LEGACY_TCP_MAX_FRAME {
                sink.close();
                return false;
            } else {
                data.extend_from_slice(frame);
            }
        }
        self.write(sink, &data);
        true
    }
}

/// The route owner side of the listener (`NativeRelay` as the listener calls it).
pub trait Relay {
    /// Does the bank's next card data start with an ATR?
    fn expects_bank_atr(&self, session: Option<&Session>) -> bool;
    /// Size of a pending Long Command GET RESPONSE block from this bank.
    fn get_response_size(&self, session: Option<&Session>) -> Option<usize>;
    /// Does the session belong to a route with both a line and a bank?
    fn physical_route(&self, session: &Session) -> bool;
    /// A bank state report arrived: the route must renew its authorization.
    fn reset_authorization(&mut self, session: &Session, now: f64);
    /// A1 on a registered session; false when it must be admitted as a registration.
    fn keepalive(&mut self, session: &mut Session, frame: &SignedFrame, sink: &mut dyn Sink, now: f64) -> bool;
    /// The session stayed silent past its idle deadline.
    fn expire(&mut self, session: &Session, now: f64);
    /// A rejected frame that the connection survives.
    fn note(&mut self, session: &Session, command: Option<u16>, reason: &'static str);
    fn register(&mut self, session: &mut Session, now: f64);
    fn control_event(&mut self, session: &Session, command: u16, reason: &'static str);
    fn handle(&mut self, session: &mut Session, frame: &SignedFrame, sink: &mut dyn Sink, now: f64);
    fn disconnect(&mut self, session: &Session, reason: &str, now: f64);
}

/// Identities a bank slot reports before it registers (`remember_startup_identity`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartupIdentities {
    pub atr: Option<Vec<u8>>,
    pub iccid: Option<(String, i32)>,
    pub imsi: Option<(String, i32)>,
}

fn newer_sequence(sequence: i32, previous: Option<i32>) -> bool {
    previous.map_or(true, |previous| {
        let delta = (sequence as i64 - previous as i64).rem_euclid(1 << 32);
        0 < delta && delta < 1 << 31
    })
}

fn significant(digits: &str) -> bool {
    !digits.trim_matches('0').is_empty()
}

/// IMSI: 6 to 15 digits, not all zero.
fn imsi(text: &str) -> Option<String> {
    ((6..=15).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit()) && significant(text))
        .then(|| text.to_string())
}

/// ICCID: 18 to 22 digits, then up to two F fillers.
fn iccid(text: &str) -> Option<String> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    let filler = &text[digits..];
    ((18..=22).contains(&digits) && filler.len() <= 2 && filler.bytes().all(|byte| byte == b'F' || byte == b'f'))
        .then(|| text[..digits].to_string())
        .filter(|value| significant(value))
}

impl StartupIdentities {
    pub fn complete(&self) -> bool {
        self.atr.is_some() && self.iccid.is_some() && self.imsi.is_some()
    }

    pub fn remember(&mut self, frame: &SignedFrame) {
        match frame.command {
            11 | 93 => *self = StartupIdentities::default(),
            0 if crate::atr::parse(&frame.payload).is_some() => self.atr = Some(frame.payload.clone()),
            76 | 77 => {
                let text = String::from_utf8_lossy(&frame.payload);
                let (value, slot) =
                    if frame.command == 76 { (imsi(&text), &mut self.imsi) } else { (iccid(&text), &mut self.iccid) };
                let Some(value) = value else { return };
                let (old, previous) = match slot {
                    Some((old, sequence)) => (Some(old.clone()), Some(*sequence)),
                    None => (None, None),
                };
                if newer_sequence(frame.sequence, previous) {
                    *slot = Some((value.clone(), frame.sequence));
                    if old.is_some_and(|old| old != value) {
                        self.atr = None;
                    }
                }
            }
            _ => {}
        }
    }
}

enum Failure {
    Rejected(Rejected),
    Incomplete { partial_empty: bool },
    Timeout { idle: bool },
    Invalid,
}

impl From<ReadError> for Failure {
    fn from(error: ReadError) -> Failure {
        match error {
            ReadError::Incomplete { partial, .. } => Failure::Incomplete { partial_empty: partial.is_empty() },
            ReadError::Timeout { idle } => Failure::Timeout { idle },
            ReadError::Invalid => Failure::Invalid,
        }
    }
}

/// `readexactly` under an idle deadline and an optional frame deadline. An incomplete read
/// reports only the bytes of this call, as asyncio does.
fn read_exact<S: Source>(source: &mut S, size: usize, idle: f64, frame: Option<f64>) -> Result<Vec<u8>, ReadError> {
    let deadline = frame.map_or(idle, |frame| frame.min(idle));
    let mut value = Vec::with_capacity(size);
    while value.len() < size {
        match source.read(size - value.len(), Some(deadline)) {
            Input::Data(data) => value.extend_from_slice(&data),
            Input::Eof => return Err(ReadError::Incomplete { partial: value, expected: Some(size) }),
            Input::Timeout => return Err(ReadError::Timeout { idle: idle <= deadline }),
        }
    }
    Ok(value)
}

/// The listener's context for one connection.
pub struct Connection<'a, St: Store, R: Relay> {
    pub registry: &'a Registry,
    pub store: &'a mut St,
    pub relay: &'a mut R,
    pub mode: Transport,
    pub source_ip: &'a str,
    pub connection_id: &'a str,
}

impl<St: Store, R: Relay> Connection<'_, St, R> {
    /// Serve the connection until it closes; the socket is closed on return.
    pub fn serve<S: Source + Sink>(&mut self, socket: &mut S) {
        let mut session: Option<Session> = None;
        let close_reason = self.run(socket, &mut session);
        socket.close();
        if let Some(session) = &session {
            let reason = session.disconnect_reason.clone().unwrap_or_else(|| close_reason.to_string());
            let now = socket.now();
            self.relay.disconnect(session, &reason, now);
        }
    }

    fn run<S: Source + Sink>(&mut self, socket: &mut S, relay_session: &mut Option<Session>) -> &'static str {
        let mut admitted: Option<Admitted> = None;
        let mut established = false;
        let mut startup_identities = StartupIdentities::default();
        let mut bank_registration_until: Option<f64> = None;
        let mut rejections = 0u32;
        let mut plaintext = (self.mode == Transport::Tcp).then(PlainTcpPackets::new);
        loop {
            let now = socket.now();
            let generation = admitted.as_ref().map(|item| item.generation.clone());
            let gateway_registered = relay_session.as_ref().is_some_and(|item| item.role == MODULE);
            let idle_seconds = if relay_session.is_some() {
                if gateway_registered {
                    GATEWAY_TCP_IDLE_SECONDS
                } else {
                    BANK_TCP_IDLE_SECONDS
                }
            } else if let Some(until) = bank_registration_until {
                (until - now).max(0.0)
            } else {
                FIRST_REGISTRATION_SECONDS
            };
            let deadline = now + idle_seconds;
            let mut packet: Option<Vec<u8>> = None;
            let outcome = self.receive(
                socket,
                &mut plaintext,
                admitted.as_ref(),
                relay_session,
                generation.as_deref(),
                established,
                deadline,
                &mut packet,
            );
            if let (Step::Failed(_), Some(reason)) = (&outcome, socket.failure()) {
                return reason;
            }
            let result = match outcome {
                Step::Continue => {
                    rejections = 0;
                    continue;
                }
                Step::Admitted(result) => Ok(result),
                Step::Failed(Failure::Rejected(rejected)) => Err(rejected),
                Step::Failed(Failure::Incomplete { partial_empty }) => {
                    if established && partial_empty {
                        return "gateway_sim_disconnected";
                    }
                    Err(Rejected::new("incomplete_frame"))
                }
                Step::Failed(Failure::Timeout { idle }) => {
                    if let (Some(item), true) = (relay_session.as_ref(), idle) {
                        let now = socket.now();
                        self.relay.expire(item, now);
                        return if gateway_registered { "gateway_sim_idle_timeout" } else { "bank_slot_idle_timeout" };
                    }
                    if !established && bank_registration_until.is_some() && idle {
                        let identity = admitted.as_ref().map(|item| &item.identity);
                        self.store.rejected(
                            "bank_registration_timeout",
                            identity.map(|item| item.wire_id),
                            identity.map(|item| item.role),
                            None,
                        );
                        return "gateway_sim_disconnected";
                    }
                    let mut reason = if established { "tcp_frame_timeout" } else { "incomplete_frame" };
                    if established && plaintext.as_ref().is_some_and(|reader| reader.command.is_none()) {
                        reason = "tcp_header_timeout";
                    }
                    Err(Rejected::new(reason))
                }
                Step::Failed(Failure::Invalid) => Err(Rejected::new("invalid_frame")),
            };
            let result = match result {
                Ok(result) => result,
                Err(rejected) => {
                    if !established {
                        self.store.rejected(rejected.reason, rejected.wire_id, rejected.role, rejected.command);
                        return "gateway_sim_frame_rejected";
                    }
                    rejections += 1;
                    let command = plaintext.as_ref().and_then(|reader| reader.command);
                    let item = relay_session.as_ref().expect("an established connection has a session");
                    if let Some(reader) = plaintext.as_mut() {
                        if rejections < FRAME_REJECTION_LIMIT {
                            let mut complete = packet.is_some() && command.is_some();
                            if reader.bad_header.is_some() && rejected.reason != "endpoint_mismatch" {
                                let identity = &admitted.as_ref().unwrap().identity;
                                complete = reader.recover_header(socket, identity, deadline);
                                if let Some(reason) = socket.failure() {
                                    return reason;
                                }
                            }
                            if complete && RECOVERABLE.contains(&rejected.reason) {
                                self.relay.note(item, command, rejected.reason);
                                continue;
                            }
                        }
                    }
                    self.store.observe("rejected", &item.device_id, item.ordinal, Some(rejected.reason), command);
                    if plaintext.is_none()
                        && packet.is_some()
                        && rejections < FRAME_REJECTION_LIMIT
                        && RECOVERABLE.contains(&rejected.reason)
                    {
                        continue;
                    }
                    return "gateway_sim_frame_rejected";
                }
            };
            rejections = 0;
            if let Some(item) = relay_session.as_mut() {
                if item.role == BANK && matches!(result.frame.command, 1 | 11) {
                    item.bank_requires_registration = result.frame.command == 11;
                }
            }
            if let Some(reply) = result.reply.clone() {
                established = true;
                startup_identities = StartupIdentities::default();
                let mut initializing_bank = false;
                if relay_session.is_none() {
                    let created = Session {
                        connection_id: self.connection_id.to_string(),
                        generation: result.generation.clone(),
                        wire_id: result.identity.wire_id,
                        role: result.identity.role,
                        device_id: result.device_id.clone(),
                        ordinal: result.ordinal,
                        mode: self.mode,
                        cipher: result.cipher.clone(),
                        registered: result.registered,
                        smbt32: result.smbt32,
                        disconnect_reason: None,
                        bytes_written: 0,
                        bank_requires_registration: false,
                        idle_binding: None,
                    };
                    let item = relay_session.insert(created);
                    self.relay.register(item, socket.now());
                    if result.smbt32 {
                        let enable =
                            wire::control(result.identity.wire_id, SMBT32_SLOT_ENABLE, 0).expect("a valid control");
                        if !item.send(socket, &[&enable]) {
                            return "gateway_sim_disconnected";
                        }
                        initializing_bank = true;
                    }
                }
                let item = relay_session.as_mut().unwrap();
                item.write(socket, &reply);
                if initializing_bank {
                    self.relay.control_event(item, SMBT32_SLOT_ENABLE, "bank_slot_enable_sent");
                }
            } else if !established && result.identity.role == BANK {
                if bank_registration_until.is_none() {
                    bank_registration_until = Some(socket.now() + BANK_STARTUP_REGISTRATION_SECONDS);
                }
                startup_identities.remember(&result.frame);
                if startup_identities.complete() {
                    self.store.startup_identities(&result.generation, &startup_identities);
                }
            }
            if let Some(item) = relay_session.as_mut() {
                let now = socket.now();
                self.relay.handle(item, &result.frame, socket, now);
            }
            admitted = Some(result);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn receive<S: Source + Sink>(
        &mut self,
        socket: &mut S,
        plaintext: &mut Option<PlainTcpPackets>,
        admitted: Option<&Admitted>,
        relay_session: &mut Option<Session>,
        generation: Option<&str>,
        established: bool,
        deadline: f64,
        packet: &mut Option<Vec<u8>>,
    ) -> Step {
        let read = match plaintext.as_mut() {
            Some(reader) => {
                let relay = &*self.relay;
                let current = relay_session.as_ref();
                let context = ReadContext {
                    established,
                    expecting_bank_atr: &|| relay.expects_bank_atr(current),
                    get_response_size: &|| relay.get_response_size(current),
                    idle_deadline: deadline,
                };
                let registry = self.registry;
                let source_ip = self.source_ip;
                let mut startup = |header: &[u8]| registry.plain_startup_identity(source_ip, header);
                reader.read(socket, admitted.map(|item| &item.identity), &mut startup, context).map(Some)
            }
            None => match admitted {
                Some(item) => read_encrypted_packet(socket, &item.cipher, deadline).map(Some),
                None => read_encrypted_startup(socket, self.registry, self.source_ip, deadline),
            },
        };
        *packet = match read {
            Ok(value) => value,
            Err(error) => return Step::Failed(error.into()),
        };
        let mut frame: Option<Result<SignedFrame, Rejected>> = None;
        if let (Some(data), Some(item), Some(identity)) = (packet.as_ref(), relay_session.as_mut(), admitted) {
            let checked = established_frame(data, self.mode, &identity.identity, &identity.cipher);
            if let Ok(value) = &checked {
                if value.source_role == BANK && !REGISTER.contains(&value.command) {
                    item.idle_binding = None;
                }
            }
            frame = Some(checked);
        }
        let Some(data) = packet.as_ref() else {
            return Step::Failed(Failure::Rejected(Rejected::new("encrypted_frame")));
        };
        match frame {
            Some(Err(rejected)) => return Step::Failed(Failure::Rejected(rejected)),
            Some(Ok(value)) => {
                let item = relay_session.as_mut().unwrap();
                if value.command == 1 {
                    let now = socket.now();
                    if self.relay.keepalive(item, &value, socket, now) {
                        return Step::Continue;
                    }
                }
                if RELAY_COMMANDS.contains(&value.command) && self.relay.physical_route(item) {
                    let mut result = admitted.unwrap().clone();
                    result.reply = None;
                    result.frame = value;
                    return Step::Admitted(result);
                }
                if matches!(value.command, 11 | 93 | 76 | 77) && self.relay.physical_route(item) {
                    let now = socket.now();
                    self.relay.reset_authorization(item, now);
                }
            }
            None => {}
        }
        let request = Packet {
            data,
            source: self.source_ip,
            transport: self.mode,
            generation,
            connection: Some(self.connection_id),
            established,
        };
        match self.registry.register(self.store, request) {
            Ok(result) => Step::Admitted(result),
            Err(rejected) => Step::Failed(Failure::Rejected(rejected)),
        }
    }
}

enum Step {
    Continue,
    Admitted(Admitted),
    Failed(Failure),
}

/// The next `tcp_rc4` packet of a registered connection (`read_encrypted_packet`).
fn read_encrypted_packet<S: Source>(socket: &mut S, cipher: &[u8], idle: f64) -> Result<Vec<u8>, ReadError> {
    let mut prefix = read_exact(socket, 1, idle, None)?;
    let frame = Some(socket.now() + FIRST_REGISTRATION_SECONDS);
    prefix.extend_from_slice(&read_exact(socket, 7, idle, frame)?);
    let size = crate::transport::encrypted_frame_size(&prefix, cipher, MAX_FRAME).map_err(|_| ReadError::Invalid)?;
    prefix.extend_from_slice(&read_exact(socket, size - prefix.len(), idle, frame)?);
    Ok(prefix)
}

/// The first `tcp_rc4` packet, sized by the only device key that gives a plausible length
/// (`read_encrypted_startup`); None when no single key does.
fn read_encrypted_startup<S: Source>(
    socket: &mut S,
    registry: &Registry,
    source_ip: &str,
    idle: f64,
) -> Result<Option<Vec<u8>>, ReadError> {
    let mut prefix = read_exact(socket, 8, idle, None)?;
    let Some(size) = registry.startup_packet_size(source_ip, &prefix) else { return Ok(None) };
    prefix.extend_from_slice(&read_exact(socket, size - prefix.len(), idle, None)?);
    Ok(Some(prefix))
}
