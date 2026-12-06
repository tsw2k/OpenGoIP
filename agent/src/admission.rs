//! Device admission of the listener, as `goipcontrol/remote_sim_listener.py` `register`,
//! `accepted`, `established_frame`, `plain_startup_identity` and `startup_packet_size`
//! define it.
//!
//! The agent keeps its device credentials in a local table (NODE-27). What the Python
//! listener reads from and writes to its database goes through `Store`: whether an endpoint
//! is still current, the TCP connection that registered it, the bank slot record, and the
//! connection observations that the agent projects to the authority.

use crate::transport::{self, constant_time_eq, encrypted_frame_size, EncryptedFrames, Transport};
use crate::wire::{signed_roles, SignedFrame, BANK, DEVICE_MAGIC, MAX_FRAME, MODULE, REGISTER, RELAY_COMMANDS};

pub const SIGNED_LENGTH: usize = 32;
/// Largest normalized frame a device may send (`MAX_PACKET`).
pub const MAX_PACKET: usize = MAX_FRAME - 4;
pub const MODULE_IMEI: u16 = 72;

/// The credentials that authenticate one line or bank slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub wire_id: u32,
    pub role: u16,
    pub password: Vec<u8>,
}

/// One configured line (role MODULE) or bank slot (role BANK).
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub generation: String,
    pub device_id: String,
    pub ordinal: u32,
    pub role: u16,
    pub wire_id: u32,
    pub transport: Transport,
    /// The only source address the endpoint is accepted from; None for any.
    pub source_ip: Option<String>,
    /// Password and RC4 key; None when the stored credentials cannot be read.
    pub credentials: Option<(Vec<u8>, Vec<u8>)>,
}

/// Commands the listener admits in every transport (`ADMITTED_COMMANDS`).
pub fn admitted_command(command: u16) -> bool {
    matches!(command, 1 | 3 | 101 | 10 | 11 | 93 | 76 | 77 | 20 | 21 | 30 | 31 | 50 | 200 | 71..=74)
}

/// `supports_command`: relay commands only on TCP transports.
pub fn supports_command(transport: Transport, command: u16) -> bool {
    admitted_command(command) || (transport.tcp() && RELAY_COMMANDS.contains(&command))
}

/// A plain TCP header of `session` with a valid signature (`authenticated_header`).
pub fn authenticated_header(header: &[u8], session: &Identity) -> bool {
    if header.len() < SIGNED_LENGTH {
        return false;
    }
    let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap());
    let half = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
    let (command, role) = (half(8), half(10));
    let sequence = word(12) as i32;
    word(0) == DEVICE_MAGIC
        && word(4) == session.wire_id
        && role == session.role
        && signed_roles(command).contains(&role)
        && supports_command(Transport::Tcp, command)
        && transport::signature(&session.password, sequence, session.wire_id)
            .is_ok_and(|expected| constant_time_eq(&header[16..], &expected))
}

/// Why a packet was not admitted, with the header fields when the packet had a device header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub reason: &'static str,
    pub wire_id: Option<u32>,
    pub role: Option<u16>,
    pub command: Option<u16>,
}

impl Rejected {
    pub fn new(reason: &'static str) -> Rejected {
        Rejected { reason, wire_id: None, role: None, command: None }
    }

    /// `reject`: the reason and the header fields of a normalized packet.
    pub fn with_header(reason: &'static str, normalized: &[u8]) -> Rejected {
        if normalized.len() >= 16 && normalized[..4] == DEVICE_MAGIC.to_le_bytes() {
            let half = |at: usize| u16::from_le_bytes([normalized[at], normalized[at + 1]]);
            return Rejected {
                reason,
                wire_id: Some(u32::from_le_bytes(normalized[4..8].try_into().unwrap())),
                role: Some(half(10)),
                command: Some(half(8)),
            };
        }
        Rejected::new(reason)
    }

    fn of(reason: &'static str, frame: &SignedFrame) -> Rejected {
        Rejected { reason, wire_id: Some(frame.wire_id), role: Some(frame.source_role), command: Some(frame.command) }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// The registration echo to send back; None for other frames.
    pub reply: Option<Vec<u8>>,
    pub generation: String,
    pub cipher: Vec<u8>,
    pub identity: Identity,
    pub frame: SignedFrame,
    pub device_id: String,
    pub ordinal: u32,
    /// The first registration of this TCP connection.
    pub registered: bool,
    pub smbt32: bool,
}

/// The listener state that the Python reference keeps in its database.
pub trait Store {
    /// Is the endpoint of this generation still configured and enabled?
    fn current(&self, generation: &str) -> bool;
    /// The TCP connection that registered the endpoint.
    fn tcp_connection(&self, generation: &str) -> Option<String>;
    /// Did the endpoint register in the last 120 seconds (UDP)?
    fn recently_seen(&self, generation: &str) -> bool;
    /// Is the device an SMBT32 bank?
    fn smbt32(&self, device_id: &str) -> bool;
    /// Apply a bank frame to the slot record; false when the slot belongs to another connection.
    fn bank_record(
        &mut self,
        endpoint: &Endpoint,
        frame: &SignedFrame,
        connection: Option<&str>,
        established: bool,
    ) -> bool;
    /// A registration frame was seen.
    fn seen(&mut self, generation: &str, command: u16, connection: Option<&str>);
    /// A connection observation of a configured endpoint (`device_connections.write`).
    fn observe(
        &mut self,
        status: &'static str,
        device_id: &str,
        ordinal: u32,
        reason: Option<&'static str>,
        command: Option<u16>,
    );
    fn save_imei(&mut self, endpoint: &Endpoint, value: &str);
    /// A packet that admitted no endpoint (`device_connections.rejected`).
    fn rejected(&mut self, reason: &'static str, wire_id: Option<u32>, role: Option<u16>, command: Option<u16>);
    /// ATR, ICCID and IMSI that a bank slot reported before it registered.
    fn startup_identities(&mut self, generation: &str, identities: &crate::listener::StartupIdentities);
}

/// One received packet and where it came from.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub data: &'a [u8],
    pub source: &'a str,
    pub transport: Transport,
    /// The generation of the endpoint this connection already registered as.
    pub generation: Option<&'a str>,
    pub connection: Option<&'a str>,
    pub established: bool,
}

/// The local credential table.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    pub endpoints: Vec<Endpoint>,
}

fn path_request(command: u16) -> Option<&'static str> {
    match command {
        50 => Some("card_reset_pending"),
        200 => Some("peer_type_pending"),
        _ => None,
    }
}

fn module_observation(command: u16) -> Option<&'static str> {
    match command {
        20 | 21 => Some("module_call_state"),
        30 => Some("module_logout"),
        31 => Some("module_login"),
        73 => Some("gateway_sms_id"),
        71 | 72 | 74 => Some("gateway_diagnostic"),
        _ => None,
    }
}

fn bank_state_report(command: u16) -> Option<&'static str> {
    match command {
        10 => Some("bank_sim_change_report"),
        11 => Some("bank_sim_unavailable_report"),
        93 => Some("bank_enable_report"),
        76 => Some("bank_imsi_report"),
        77 => Some("bank_iccid_report"),
        _ => None,
    }
}

/// The normalized frame of a packet in its transport (`normalize`).
pub fn normalize(packet: &[u8], transport: Transport, cipher: &[u8]) -> Result<Vec<u8>, transport::TransportError> {
    match transport {
        Transport::TcpRc4 => {
            let mut decoder = EncryptedFrames::new(cipher, MAX_PACKET + 4)?;
            let mut frames = decoder.feed(packet)?;
            decoder.eof()?;
            if frames.len() != 1 {
                return Err(transport::TransportError);
            }
            Ok(frames.remove(0))
        }
        Transport::UdpRc4 => transport::udp_frame(packet, transport, cipher),
        _ => Ok(packet.to_vec()),
    }
}

impl Registry {
    fn matching<'a>(&'a self, source: &'a str, transport: Transport) -> impl Iterator<Item = &'a Endpoint> + 'a {
        self.endpoints.iter().filter(move |entry| {
            entry.transport == transport && entry.source_ip.as_deref().map_or(true, |ip| ip == source)
        })
    }

    /// The first endpoint of each device that matches the source and transport, ordered by
    /// device (`startup_credentials`); every line or slot of a device uses one transport key.
    fn startup_credentials<'a>(&'a self, source: &'a str, transport: Transport) -> Vec<&'a Endpoint> {
        let mut first: Vec<&Endpoint> = Vec::new();
        for entry in self.matching(source, transport) {
            match first.iter_mut().find(|item| item.device_id == entry.device_id) {
                Some(item) if entry.ordinal < item.ordinal => *item = entry,
                Some(_) => {}
                None => first.push(entry),
            }
        }
        first.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        first
    }

    /// Admit one packet (`register`).
    pub fn register<S: Store>(&self, store: &mut S, packet: Packet<'_>) -> Result<Admitted, Rejected> {
        let offset = if packet.transport == Transport::TcpRc4 { 4 } else { 0 };
        let size = packet.data.len();
        if size < SIGNED_LENGTH + offset || size > MAX_PACKET + offset {
            return Err(Rejected::with_header("invalid_frame", packet.data));
        }
        if !packet.transport.encrypted() {
            let frame = match SignedFrame::decode(packet.data) {
                Ok(frame) => frame,
                Err(_) => {
                    let metadata = Rejected::with_header("invalid_frame", packet.data);
                    if metadata.command.is_some_and(|command| !supports_command(packet.transport, command)) {
                        return Err(Rejected::with_header("unsupported_message", packet.data));
                    }
                    return Err(metadata);
                }
            };
            if !supports_command(packet.transport, frame.command) {
                return Err(Rejected::with_header("unsupported_message", packet.data));
            }
            let entry = self
                .endpoints
                .iter()
                .find(|entry| (entry.role, entry.wire_id) == (frame.source_role, frame.wire_id))
                .ok_or_else(|| Rejected::with_header("unknown_endpoint", packet.data))?;
            if entry.transport != packet.transport {
                return Err(Rejected::with_header("transport_mismatch", packet.data));
            }
            if entry.source_ip.as_deref().is_some_and(|ip| ip != packet.source) {
                return Err(Rejected::with_header("source_mismatch", packet.data));
            }
            let (password, cipher) = entry
                .credentials
                .clone()
                .ok_or_else(|| Rejected::with_header("credential_unavailable", packet.data))?;
            return accepted(store, &frame, entry, &password, &cipher, packet);
        }

        let candidates: Vec<&Endpoint> = match packet.generation {
            Some(generation) => {
                self.matching(packet.source, packet.transport).filter(|entry| entry.generation == generation).collect()
            }
            None => self.startup_credentials(packet.source, packet.transport),
        };
        let mut failure = Rejected::new("encrypted_frame");
        for candidate in candidates {
            let Some((mut password, cipher)) = candidate.credentials.clone() else { continue };
            let Ok(raw) = normalize(packet.data, packet.transport, &cipher) else { continue };
            let Ok(frame) = SignedFrame::decode(&raw) else { continue };
            let mut entry = candidate;
            if packet.generation.is_none() && (frame.source_role, frame.wire_id) != (candidate.role, candidate.wire_id)
            {
                let found = self.matching(packet.source, packet.transport).find(|item| {
                    item.device_id == candidate.device_id
                        && (item.role, item.wire_id) == (frame.source_role, frame.wire_id)
                });
                let Some(found) = found else {
                    if failure.reason == "encrypted_frame" {
                        failure = Rejected::of("unknown_endpoint", &frame);
                    }
                    continue;
                };
                let Some((found_password, found_cipher)) = found.credentials.clone() else { continue };
                if found_cipher != cipher {
                    continue;
                }
                entry = found;
                password = found_password;
            }
            match accepted(store, &frame, entry, &password, &cipher, packet) {
                Ok(admitted) => return Ok(admitted),
                Err(rejected) => failure = rejected,
            }
        }
        Err(failure)
    }

    /// The identity of an unregistered plain TCP device from its first header
    /// (`plain_startup_identity`), so that a variable-length body can be read.
    pub fn plain_startup_identity(&self, source: &str, header: &[u8]) -> Option<Identity> {
        if header.len() < SIGNED_LENGTH || header[..4] != DEVICE_MAGIC.to_le_bytes() {
            return None;
        }
        let wire_id = u32::from_le_bytes(header[4..8].try_into().unwrap());
        let role = u16::from_le_bytes([header[10], header[11]]);
        if wire_id == 0 {
            return None;
        }
        let entry =
            self.matching(source, Transport::Tcp).find(|entry| (entry.role, entry.wire_id) == (role, wire_id))?;
        let (password, _) = entry.credentials.clone()?;
        let identity = Identity { wire_id, role, password };
        authenticated_header(header, &identity).then_some(identity)
    }

    /// The size of the first `tcp_rc4` packet from an unregistered source, when exactly one
    /// device key gives a plausible size (`startup_packet_size`).
    pub fn startup_packet_size(&self, source: &str, prefix: &[u8]) -> Option<usize> {
        let mut sizes: Vec<usize> = Vec::new();
        for entry in self.startup_credentials(source, Transport::TcpRc4) {
            let Some((_, cipher)) = &entry.credentials else { continue };
            if let Ok(size) = encrypted_frame_size(prefix, cipher, MAX_PACKET + 4) {
                if size >= SIGNED_LENGTH + 4 && !sizes.contains(&size) {
                    sizes.push(size);
                }
            }
        }
        if sizes.len() == 1 {
            sizes.pop()
        } else {
            None
        }
    }
}

/// A frame on a registered connection (`established_frame`).
pub fn established_frame(
    packet: &[u8],
    transport: Transport,
    admitted: &Identity,
    cipher: &[u8],
) -> Result<SignedFrame, Rejected> {
    let raw = normalize(packet, transport, cipher).map_err(|_| Rejected::new("invalid_frame"))?;
    let frame = SignedFrame::decode(&raw).map_err(|_| Rejected::with_header("invalid_frame", &raw))?;
    if (frame.wire_id, frame.source_role) != (admitted.wire_id, admitted.role) {
        return Err(Rejected::with_header("endpoint_mismatch", &raw));
    }
    if !frame.authentic(&admitted.password) {
        return Err(Rejected::with_header("signature_mismatch", &raw));
    }
    Ok(frame)
}

fn ascii_replace(payload: &[u8]) -> String {
    payload.iter().map(|&byte| if byte.is_ascii() { byte as char } else { '\u{FFFD}' }).collect()
}

fn accepted<S: Store>(
    store: &mut S,
    frame: &SignedFrame,
    entry: &Endpoint,
    password: &[u8],
    cipher: &[u8],
    packet: Packet<'_>,
) -> Result<Admitted, Rejected> {
    let failure = |reason| Err(Rejected::of(reason, frame));
    if (frame.source_role, frame.wire_id) != (entry.role, entry.wire_id) {
        return failure("endpoint_mismatch");
    }
    if !supports_command(packet.transport, frame.command) {
        return failure("unsupported_message");
    }
    if packet.generation.is_some_and(|generation| generation != entry.generation) {
        return failure("endpoint_mismatch");
    }
    if !frame.authentic(password) {
        return failure("signature_mismatch");
    }
    let command = frame.command;
    let tcp = packet.transport.tcp();
    let registration = REGISTER.contains(&command);
    let path = path_request(command);
    let early_card_data = command == 0 && frame.source_role == BANK && tcp && !packet.established;
    let observation = if early_card_data { Some("bank_startup_data_observed") } else { module_observation(command) };
    let early_module_report = frame.source_role == MODULE && observation.is_some();
    let mut registered = false;
    let mut smbt32 = false;
    if !store.current(&entry.generation) {
        return failure("endpoint_mismatch");
    }
    let tcp_line = frame.source_role == MODULE && packet.connection.is_some();
    if tcp_line && packet.established && store.tcp_connection(&entry.generation).as_deref() != packet.connection {
        return failure("stale_connection");
    }
    if path.is_some() || observation.is_some() || RELAY_COMMANDS.contains(&command) {
        if (tcp && !(packet.established || early_card_data || early_module_report))
            || (!tcp && !store.recently_seen(&entry.generation))
        {
            return failure("registration_required");
        }
        if observation.is_some() || (path.is_some() && !tcp) {
            let status = if path.is_some() { "pending" } else { "observed" };
            store.observe(status, &entry.device_id, entry.ordinal, path.or(observation), Some(command));
        }
        if command == MODULE_IMEI && (packet.established || !tcp) {
            store.save_imei(entry, &ascii_replace(&frame.payload));
        }
    }
    if frame.source_role == BANK && !store.bank_record(entry, frame, packet.connection, packet.established) {
        return failure("stale_connection");
    }
    if frame.source_role == BANK {
        if let Some(report) = bank_state_report(command) {
            store.observe("observed", &entry.device_id, entry.ordinal, Some(report), Some(command));
        }
    }
    if registration {
        store.seen(&entry.generation, command, if tcp_line { packet.connection } else { None });
        if packet.connection.is_some() && !packet.established {
            registered = true;
            if frame.source_role == BANK {
                smbt32 = store.smbt32(&entry.device_id);
            }
        }
        store.observe("accepted", &entry.device_id, entry.ordinal, None, Some(command));
    }
    let reply = if !registration {
        None
    } else if packet.transport.encrypted() {
        Some(
            transport::encode_transport(&frame.encode(), packet.transport, cipher, MAX_FRAME)
                .map_err(|_| Rejected::of("invalid_frame", frame))?,
        )
    } else {
        Some(frame.encode())
    };
    Ok(Admitted {
        reply,
        generation: entry.generation.clone(),
        cipher: cipher.to_vec(),
        identity: Identity { wire_id: frame.wire_id, role: frame.source_role, password: password.to_vec() },
        frame: frame.clone(),
        device_id: entry.device_id.clone(),
        ordinal: entry.ordinal,
        registered,
        smbt32,
    })
}
