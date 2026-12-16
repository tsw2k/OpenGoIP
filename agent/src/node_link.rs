//! Node Link envelopes and route endpoints, as `goipcore/node_link.py` defines them
//! (`docs/NODE_LINK_PROTOCOL_SPEC_EN.md` revision 0.2).
//!
//! Inner device frames travel verbatim; they are validated with the `wire` decoders and
//! no inner byte is changed. The channel, the HELLO policy and grant signatures are not
//! part of this module; a grant is carried as opaque bytes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::wire;

pub const NODE_LINK_MAGIC: u32 = 0x314B_4C4E;
pub const VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 32;
pub const MAX_PAYLOAD: usize = 2 * wire::MAX_FRAME;
pub const MAX_HOPS: u8 = 1;
pub const MAX_GRANT: usize = 1024;
pub const MAX_TEXT: usize = 256;
pub const NONCE_BYTES: usize = 16;
pub const HELLO_SIZE: usize = 39;
pub const HELLO_ACK_SIZE: usize = 21;
pub const DESCRIPTOR_SIZE: usize = 89;
pub const DELIVERED_SIZE: usize = 9;
pub const TIMESTAMP_SIZE: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Type {
    Hello = 1,
    HelloAck = 2,
    Open = 3,
    OpenAck = 4,
    Frame = 5,
    Control = 6,
    Delivered = 7,
    Grant = 8,
    Ping = 9,
    Pong = 10,
    Close = 11,
    Error = 12,
}

impl Type {
    pub fn from_u8(value: u8) -> Option<Type> {
        use Type::*;
        Some(match value {
            1 => Hello,
            2 => HelloAck,
            3 => Open,
            4 => OpenAck,
            5 => Frame,
            6 => Control,
            7 => Delivered,
            8 => Grant,
            9 => Ping,
            10 => Pong,
            11 => Close,
            12 => Error,
            _ => return None,
        })
    }

    fn channel(self) -> bool {
        matches!(self, Type::Hello | Type::HelloAck)
    }

    fn route(self) -> bool {
        matches!(self, Type::Open | Type::OpenAck | Type::Frame | Type::Control | Type::Delivered | Type::Grant)
    }

    fn sequenced(self) -> bool {
        matches!(self, Type::Frame | Type::Control)
    }

    fn fixed_payload(self) -> Option<usize> {
        match self {
            Type::Hello => Some(HELLO_SIZE),
            Type::HelloAck => Some(HELLO_ACK_SIZE),
            Type::OpenAck => Some(1),
            Type::Delivered => Some(DELIVERED_SIZE),
            Type::Ping | Type::Pong => Some(TIMESTAMP_SIZE),
            _ => None,
        }
    }
}

/// LINE: toward the route owner, which holds the line. CARD: toward the card device end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Line = 0,
    Card = 1,
}

impl Direction {
    fn opposite(self) -> Direction {
        match self {
            Direction::Line => Direction::Card,
            Direction::Card => Direction::Line,
        }
    }

    /// The role of the device frames that the endpoint on this side sends.
    fn sender_role(self) -> u16 {
        match self {
            Direction::Line => wire::MODULE,
            Direction::Card => wire::BANK,
        }
    }
}

pub mod close_reason {
    pub const NORMAL: u16 = 1;
    pub const REBIND: u16 = 2;
    pub const GRANT_EXPIRED: u16 = 3;
    pub const GRANT_REVOKED: u16 = 4;
    pub const POLICY_REVOKED: u16 = 5;
    pub const PATH_DEGRADED: u16 = 6;
    pub const LINE_LOST: u16 = 7;
    pub const CARD_LOST: u16 = 8;
    pub const DUPLICATE_CHANNEL: u16 = 9;
    pub const PEER_RESTARTED: u16 = 10;
}

pub mod error_code {
    pub const UNKNOWN_ROUTE: u16 = 1;
    pub const STALE_GENERATION: u16 = 2;
    pub const STALE_EPOCH: u16 = 3;
    pub const ROLE_MISMATCH: u16 = 4;
    pub const GRANT_INVALID: u16 = 5;
    pub const GRANT_EXPIRED: u16 = 6;
    pub const UNSUPPORTED_VERSION: u16 = 7;
    pub const OVERLOAD: u16 = 8;
    pub const MALFORMED: u16 = 9;
    pub const SEQUENCE_GAP: u16 = 10;
}

const CODE_RANGE: std::ops::RangeInclusive<u16> = 1..=10;

/// Why a route ended: a CLOSE reason or an ERROR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Close(u16),
    Error(u16),
}

pub mod delivery_mode {
    /// The card side cannot observe device TCP acknowledgement.
    pub const UNKNOWN: u8 = 0;
    /// DELIVERED carries the acknowledged inner-byte prefix.
    pub const REPORTED: u8 = 1;
}

/// A protocol violation. Channel scope closes the channel; route scope fails one route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeLinkError {
    pub code: u16,
    pub route: bool,
}

fn malformed(route: bool) -> NodeLinkError {
    NodeLinkError { code: error_code::MALFORMED, route }
}

fn route_error(code: u16) -> NodeLinkError {
    NodeLinkError { code, route: true }
}

pub type Result<T> = std::result::Result<T, NodeLinkError>;

fn check_header(magic: u32, version: u8, length: u32) -> Result<()> {
    if magic != NODE_LINK_MAGIC {
        return Err(malformed(false));
    }
    if version != VERSION {
        return Err(NodeLinkError { code: error_code::UNSUPPORTED_VERSION, route: false });
    }
    if length as usize > MAX_PAYLOAD {
        return Err(malformed(false));
    }
    Ok(())
}

pub fn reason_payload(code: u16, text: &str) -> Result<Vec<u8>> {
    if text.len() > MAX_TEXT {
        return Err(malformed(false));
    }
    let mut payload = code.to_le_bytes().to_vec();
    payload.extend_from_slice(text.as_bytes());
    Ok(payload)
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
}

fn u64_at(raw: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(raw[at..at + 8].try_into().unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub kind: Type,
    pub route_id: u64,
    pub generation: u32,
    pub epoch: u32,
    pub seq: u32,
    pub direction: Direction,
    pub hops: u8,
    pub payload: Vec<u8>,
}

impl Envelope {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kind: Type,
        route_id: u64,
        generation: u32,
        epoch: u32,
        seq: u32,
        direction: Direction,
        hops: u8,
        payload: Vec<u8>,
    ) -> Result<Envelope> {
        let envelope = Envelope { kind, route_id, generation, epoch, seq, direction, hops, payload };
        envelope.validate()?;
        Ok(envelope)
    }

    pub fn channel(kind: Type, payload: Vec<u8>) -> Result<Envelope> {
        Envelope::new(kind, 0, 0, 0, 0, Direction::Line, 0, payload)
    }

    fn validate(&self) -> Result<()> {
        if self.hops > MAX_HOPS || self.payload.len() > MAX_PAYLOAD {
            return Err(malformed(false));
        }
        if self.kind.channel() && (self.route_id != 0 || self.generation != 0 || self.epoch != 0) {
            return Err(malformed(false));
        }
        if self.kind.route() && self.route_id == 0 {
            return Err(malformed(false));
        }
        if self.route_id != 0 && (self.generation == 0 || self.epoch == 0) {
            return Err(malformed(false));
        }
        if self.route_id == 0 && (self.generation != 0 || self.hops != 0) {
            return Err(malformed(false));
        }
        if self.kind.sequenced() != (self.seq > 0) {
            return Err(malformed(false));
        }
        let size = self.payload.len();
        if self.kind.fixed_payload().is_some_and(|expected| expected != size) {
            return Err(malformed(false));
        }
        let valid = match self.kind {
            Type::Open => DESCRIPTOR_SIZE < size && size <= DESCRIPTOR_SIZE + MAX_GRANT,
            Type::Grant => 0 < size && size <= MAX_GRANT,
            Type::Frame => (32..=wire::MAX_FRAME).contains(&size),
            Type::Control => size == 12,
            _ => true,
        };
        if !valid {
            return Err(malformed(false));
        }
        if matches!(self.kind, Type::Close | Type::Error) {
            read_reason(self)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(HEADER_SIZE + self.payload.len());
        raw.extend_from_slice(&NODE_LINK_MAGIC.to_le_bytes());
        raw.extend_from_slice(&[VERSION, self.kind as u8, self.direction as u8, self.hops]);
        raw.extend_from_slice(&self.route_id.to_le_bytes());
        for value in [self.generation, self.epoch, self.seq, self.payload.len() as u32] {
            raw.extend_from_slice(&value.to_le_bytes());
        }
        raw.extend_from_slice(&self.payload);
        raw
    }

    pub fn decode(raw: &[u8]) -> Result<Envelope> {
        if raw.len() < HEADER_SIZE {
            return Err(malformed(false));
        }
        let length = u32_at(raw, 28);
        check_header(u32_at(raw, 0), raw[4], length)?;
        if length as usize != raw.len() - HEADER_SIZE {
            return Err(malformed(false));
        }
        let direction = match raw[6] {
            0 => Direction::Line,
            1 => Direction::Card,
            _ => return Err(malformed(false)),
        };
        let kind = Type::from_u8(raw[5]).ok_or(malformed(false))?;
        Envelope::new(
            kind,
            u64_at(raw, 8),
            u32_at(raw, 16),
            u32_at(raw, 20),
            u32_at(raw, 24),
            direction,
            raw[7],
            raw[HEADER_SIZE..].to_vec(),
        )
    }

    /// The envelope as a transit node sends it on. More than MAX_HOPS is rejected.
    pub fn forwarded(&self) -> Result<Envelope> {
        if self.route_id == 0 {
            return Err(malformed(false));
        }
        let mut next = self.clone();
        next.hops = self.hops.saturating_add(1);
        next.validate()?;
        Ok(next)
    }
}

/// Split a channel byte stream into envelopes. Receive boundaries are not envelope boundaries.
#[derive(Debug, Default)]
pub struct EnvelopeReader {
    buffer: Vec<u8>,
}

impl EnvelopeReader {
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Envelope>> {
        self.buffer.extend_from_slice(data);
        let mut envelopes = Vec::new();
        while self.buffer.len() >= HEADER_SIZE {
            let length = u32_at(&self.buffer, 28);
            check_header(u32_at(&self.buffer, 0), self.buffer[4], length)?;
            let end = HEADER_SIZE + length as usize;
            if self.buffer.len() < end {
                break;
            }
            let raw: Vec<u8> = self.buffer.drain(..end).collect();
            envelopes.push(Envelope::decode(&raw)?);
        }
        Ok(envelopes)
    }
}

fn node_uuid(value: &[u8; 16]) -> Result<[u8; 16]> {
    if value.iter().all(|&byte| byte == 0) {
        return Err(malformed(true));
    }
    Ok(*value)
}

fn nonce_bytes(value: &[u8]) -> Result<[u8; 16]> {
    value.try_into().map_err(|_| malformed(false))
}

pub fn hello(node: &[u8; 16], reachability: u8, nonce: &[u8], features: u32) -> Result<Envelope> {
    let node = node_uuid(node)?;
    if reachability > 1 {
        return Err(malformed(false));
    }
    let nonce = nonce_bytes(nonce)?;
    let mut payload = node.to_vec();
    payload.extend_from_slice(&[reachability, VERSION, VERSION]);
    payload.extend_from_slice(&features.to_le_bytes());
    payload.extend_from_slice(&nonce);
    Envelope::channel(Type::Hello, payload)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub node: [u8; 16],
    pub reachability: u8,
    pub versions: (u8, u8),
    pub features: u32,
    pub nonce: [u8; 16],
}

pub fn read_hello(envelope: &Envelope) -> Result<Hello> {
    if envelope.kind != Type::Hello {
        return Err(malformed(false));
    }
    let raw = &envelope.payload;
    let (reachability, low, high) = (raw[16], raw[17], raw[18]);
    if reachability > 1 {
        return Err(malformed(false));
    }
    if !(1 <= low && low <= high) {
        return Err(malformed(false));
    }
    Ok(Hello {
        node: node_uuid(raw[..16].try_into().unwrap())?,
        reachability,
        versions: (low, high),
        features: u32_at(raw, 19),
        nonce: raw[23..39].try_into().unwrap(),
    })
}

pub fn hello_ack(version: u8, nonce: &[u8], features: u32) -> Result<Envelope> {
    let mut payload = vec![version];
    payload.extend_from_slice(&features.to_le_bytes());
    payload.extend_from_slice(&nonce_bytes(nonce)?);
    Envelope::channel(Type::HelloAck, payload)
}

pub fn read_hello_ack(envelope: &Envelope) -> Result<(u8, u32, [u8; 16])> {
    if envelope.kind != Type::HelloAck {
        return Err(malformed(false));
    }
    let raw = &envelope.payload;
    if raw[0] != VERSION {
        return Err(NodeLinkError { code: error_code::UNSUPPORTED_VERSION, route: false });
    }
    Ok((raw[0], u32_at(raw, 1), raw[5..21].try_into().unwrap()))
}

pub fn read_reason(envelope: &Envelope) -> Result<(Reason, String)> {
    if !matches!(envelope.kind, Type::Close | Type::Error) || envelope.payload.len() < 2 {
        return Err(malformed(false));
    }
    let code = u16::from_le_bytes([envelope.payload[0], envelope.payload[1]]);
    let text = &envelope.payload[2..];
    if text.len() > MAX_TEXT || !CODE_RANGE.contains(&code) {
        return Err(malformed(false));
    }
    let text = String::from_utf8(text.to_vec()).map_err(|_| malformed(false))?;
    let reason = if envelope.kind == Type::Close { Reason::Close(code) } else { Reason::Error(code) };
    Ok((reason, text))
}

pub fn read_delivered(envelope: &Envelope) -> Result<(u8, u64)> {
    if envelope.kind != Type::Delivered {
        return Err(malformed(false));
    }
    let (mode, offset) = (envelope.payload[0], u64_at(&envelope.payload, 1));
    if mode > delivery_mode::REPORTED {
        return Err(malformed(true));
    }
    if mode == delivery_mode::UNKNOWN && offset != 0 {
        return Err(malformed(true));
    }
    Ok((mode, offset))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDescriptor {
    pub gateway_node: [u8; 16],
    pub gateway_line: [u8; 16],
    pub gateway_wire_id: u32,
    pub sim_node: [u8; 16],
    pub sim_source: [u8; 16],
    pub sim_wire_id: u32,
    pub source_kind: u8,
    pub transit_node: Option<[u8; 16]>,
}

impl RouteDescriptor {
    pub fn validate(&self) -> Result<()> {
        for value in [&self.gateway_node, &self.gateway_line, &self.sim_node, &self.sim_source] {
            node_uuid(value)?;
        }
        if self.gateway_wire_id == 0 || self.sim_wire_id == 0 || !(1..=3).contains(&self.source_kind) {
            return Err(malformed(true));
        }
        if self.gateway_node == self.sim_node {
            return Err(malformed(true));
        }
        if let Some(transit) = &self.transit_node {
            if *transit == self.gateway_node || *transit == self.sim_node {
                return Err(malformed(true));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(DESCRIPTOR_SIZE);
        raw.extend_from_slice(&self.gateway_node);
        raw.extend_from_slice(&self.gateway_line);
        raw.extend_from_slice(&self.gateway_wire_id.to_le_bytes());
        raw.extend_from_slice(&self.sim_node);
        raw.extend_from_slice(&self.sim_source);
        raw.extend_from_slice(&self.sim_wire_id.to_le_bytes());
        raw.push(self.source_kind);
        raw.extend_from_slice(&self.transit_node.unwrap_or([0; 16]));
        raw
    }

    pub fn decode(raw: &[u8]) -> Result<RouteDescriptor> {
        if raw.len() != DESCRIPTOR_SIZE {
            return Err(malformed(true));
        }
        let uuid = |at: usize| -> [u8; 16] { raw[at..at + 16].try_into().unwrap() };
        let transit = uuid(73);
        let descriptor = RouteDescriptor {
            gateway_node: uuid(0),
            gateway_line: uuid(16),
            gateway_wire_id: u32_at(raw, 32),
            sim_node: uuid(36),
            sim_source: uuid(52),
            sim_wire_id: u32_at(raw, 68),
            source_kind: raw[72],
            transit_node: transit.iter().any(|&byte| byte != 0).then_some(transit),
        };
        descriptor.validate()?;
        Ok(descriptor)
    }
}

pub fn read_open(envelope: &Envelope) -> Result<(RouteDescriptor, Vec<u8>)> {
    if envelope.kind != Type::Open {
        return Err(malformed(false));
    }
    let descriptor = RouteDescriptor::decode(&envelope.payload[..DESCRIPTOR_SIZE])?;
    Ok((descriptor, envelope.payload[DESCRIPTOR_SIZE..].to_vec()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Give `frame` (a signed device frame) to the local relay or device.
    Deliver,
    /// Give `frame` (a server control) to the local card-side device.
    Control,
    /// The card side confirmed device delivery through `value` inner bytes.
    Acknowledged,
    /// Verify the renewed grant in `value`.
    Grant,
    /// `value` is the echoed timestamp of an earlier PING.
    Rtt,
    Reply,
    Drop,
    Close,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Action::Deliver => "deliver",
            Action::Control => "control",
            Action::Acknowledged => "acknowledged",
            Action::Grant => "grant",
            Action::Rtt => "rtt",
            Action::Reply => "reply",
            Action::Drop => "drop",
            Action::Close => "close",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Offset(u64),
    Timestamp(u64),
    Grant(Vec<u8>),
}

/// What the channel service does with one received route envelope; send `reply` when set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub action: Action,
    pub frame: Option<Vec<u8>>,
    pub reply: Option<Envelope>,
    pub reason: Option<Reason>,
    pub value: Option<Value>,
}

impl Outcome {
    fn new(action: Action) -> Outcome {
        Outcome { action, frame: None, reply: None, reason: None, value: None }
    }
}

/// One side of one route: LINE is the owner end, CARD the card device end.
#[derive(Debug, Clone)]
pub struct RouteEndpoint {
    pub route_id: u64,
    pub generation: u32,
    pub epoch: u32,
    /// Where this end sits on the device path; frames follow it (NL-14).
    pub side: Direction,
    /// Whether this end runs the route: it opens the leg, sends `CONTROL` and `GRANT` and
    /// takes `OPEN_ACK` and `DELIVERED`. By default the end at the line; the owner of a line
    /// leg sits at its card side (placement (b), NL-31).
    pub owner: bool,
    pub peer_epoch: Option<u32>,
    pub delivery: u8,
    pub sent_seq: u32,
    pub received_seq: u32,
    pub bytes_written: u64,
    pub bytes_received: u64,
    pub acknowledged: u64,
    pub reported: u64,
    pub closed: Option<Reason>,
    pub reported_errors: BTreeSet<u16>,
}

impl RouteEndpoint {
    pub fn new(
        route_id: u64,
        generation: u32,
        epoch: u32,
        side: Direction,
        peer_epoch: Option<u32>,
        delivery: u8,
    ) -> Result<RouteEndpoint> {
        if route_id == 0 || generation == 0 || epoch == 0 || delivery > delivery_mode::REPORTED {
            return Err(malformed(true));
        }
        Ok(RouteEndpoint {
            route_id,
            generation,
            epoch,
            side,
            owner: side == Direction::Line,
            peer_epoch,
            delivery,
            sent_seq: 0,
            received_seq: 0,
            bytes_written: 0,
            bytes_received: 0,
            acknowledged: 0,
            reported: 0,
            closed: None,
            reported_errors: BTreeSet::new(),
        })
    }

    pub fn outbound(&self) -> Direction {
        self.side.opposite()
    }

    pub fn live(&self) -> bool {
        self.closed.is_none() && self.peer_epoch.is_some()
    }

    fn envelope(&self, kind: Type, payload: Vec<u8>, seq: u32) -> Result<Envelope> {
        Envelope::new(kind, self.route_id, self.generation, self.epoch, seq, self.outbound(), 0, payload)
    }

    fn reason_envelope(&self, kind: Type, code: u16) -> Envelope {
        self.envelope(kind, code.to_le_bytes().to_vec(), 0).expect("a reason envelope of a valid route")
    }

    /// Record OPEN_ACK on the owner end.
    pub fn opened(&mut self, envelope: &Envelope) -> Result<()> {
        if !self.owner
            || self.peer_epoch.is_some()
            || self.closed.is_some()
            || envelope.kind != Type::OpenAck
            || envelope.direction != self.side
            || envelope.route_id != self.route_id
            || envelope.generation != self.generation
        {
            return Err(route_error(error_code::ROLE_MISMATCH));
        }
        let mode = envelope.payload[0];
        if mode > delivery_mode::REPORTED {
            return Err(malformed(true));
        }
        self.delivery = mode;
        self.peer_epoch = Some(envelope.epoch);
        Ok(())
    }

    /// The envelopes for inner device frames. Every frame is checked before any is counted.
    pub fn send(&mut self, frames: &[&[u8]]) -> Result<Vec<Envelope>> {
        if !self.live() {
            return Err(route_error(error_code::UNKNOWN_ROUTE));
        }
        let mut prepared = Vec::with_capacity(frames.len());
        for raw in frames {
            if raw.len() == 12 {
                if !self.owner {
                    return Err(route_error(error_code::ROLE_MISMATCH));
                }
                wire::decode_control(raw).map_err(|_| malformed(true))?;
                prepared.push((Type::Control, raw.to_vec()));
            } else {
                let frame = wire::SignedFrame::decode(raw).map_err(|_| malformed(true))?;
                if frame.source_role != self.side.sender_role() {
                    return Err(route_error(error_code::ROLE_MISMATCH));
                }
                prepared.push((Type::Frame, raw.to_vec()));
            }
        }
        if self.sent_seq as u64 + prepared.len() as u64 > u32::MAX as u64 {
            return Err(route_error(error_code::OVERLOAD));
        }
        let mut envelopes = Vec::with_capacity(prepared.len());
        for (kind, raw) in prepared {
            self.sent_seq += 1;
            self.bytes_written += raw.len() as u64;
            envelopes.push(self.envelope(kind, raw, self.sent_seq)?);
        }
        Ok(envelopes)
    }

    /// DELIVERED from a device end: `offset` inner bytes reached the device, or None if unknown.
    pub fn delivered(&mut self, offset: Option<u64>) -> Result<Envelope> {
        if self.owner || !self.live() {
            return Err(route_error(error_code::ROLE_MISMATCH));
        }
        let (mode, offset) = match offset {
            None => (delivery_mode::UNKNOWN, 0),
            Some(offset) => {
                if !(self.reported <= offset && offset <= self.bytes_received) {
                    return Err(malformed(true));
                }
                self.reported = offset;
                (delivery_mode::REPORTED, offset)
            }
        };
        let mut payload = vec![mode];
        payload.extend_from_slice(&offset.to_le_bytes());
        self.envelope(Type::Delivered, payload, 0)
    }

    /// `Session.tcp_acknowledged` semantics: true, false, or None when delivery is not observable.
    pub fn acknowledged_through(&self, end_offset: u64) -> Option<bool> {
        if self.delivery == delivery_mode::UNKNOWN {
            return None;
        }
        Some(self.acknowledged >= end_offset)
    }

    pub fn ping(&self, now_ns: u64) -> Result<Envelope> {
        self.envelope(Type::Ping, now_ns.to_le_bytes().to_vec(), 0)
    }

    pub fn renew(&self, grant: &[u8]) -> Result<Envelope> {
        if !self.owner {
            return Err(route_error(error_code::ROLE_MISMATCH));
        }
        self.envelope(Type::Grant, grant.to_vec(), 0)
    }

    pub fn close(&mut self, reason: u16) -> Result<Envelope> {
        if !CODE_RANGE.contains(&reason) {
            return Err(malformed(true));
        }
        self.closed = Some(Reason::Close(reason));
        Ok(self.reason_envelope(Type::Close, reason))
    }

    pub fn receive(&mut self, envelope: &Envelope) -> Outcome {
        debug_assert_eq!(envelope.route_id, self.route_id, "the channel service dispatched to the wrong route");
        if matches!(envelope.kind, Type::Close | Type::Error) {
            return self.receive_close(envelope);
        }
        if self.closed.is_some() {
            return self.reject(error_code::UNKNOWN_ROUTE);
        }
        if envelope.generation < self.generation {
            return self.reject(error_code::STALE_GENERATION);
        }
        if envelope.generation > self.generation {
            return self.fault(close_reason::REBIND);
        }
        let Some(peer_epoch) = self.peer_epoch else {
            return self.violation(error_code::MALFORMED);
        };
        if matches!(envelope.kind, Type::Open | Type::OpenAck) {
            return self.violation(error_code::MALFORMED);
        }
        if envelope.epoch < peer_epoch {
            return self.reject(error_code::STALE_EPOCH);
        }
        if envelope.epoch > peer_epoch {
            return self.fault(close_reason::PEER_RESTARTED);
        }
        if envelope.direction != self.side {
            return self.reject(error_code::ROLE_MISMATCH);
        }
        match envelope.kind {
            Type::Frame | Type::Control => self.receive_frame(envelope),
            Type::Delivered => self.receive_delivered(envelope),
            Type::Grant => {
                if self.owner {
                    return self.reject(error_code::ROLE_MISMATCH);
                }
                Outcome { value: Some(Value::Grant(envelope.payload.clone())), ..Outcome::new(Action::Grant) }
            }
            Type::Ping => match self.envelope(Type::Pong, envelope.payload.clone(), 0) {
                Ok(reply) => Outcome { reply: Some(reply), ..Outcome::new(Action::Reply) },
                Err(_) => self.violation(error_code::MALFORMED),
            },
            Type::Pong => {
                Outcome { value: Some(Value::Timestamp(u64_at(&envelope.payload, 0))), ..Outcome::new(Action::Rtt) }
            }
            _ => self.violation(error_code::MALFORMED),
        }
    }

    fn receive_close(&mut self, envelope: &Envelope) -> Outcome {
        // CLOSE and ERROR never get a reply, so two nodes cannot exchange errors without end.
        if self.closed.is_some() || envelope.generation < self.generation {
            return Outcome::new(Action::Drop);
        }
        if self.peer_epoch.is_some_and(|peer| envelope.epoch < peer) {
            return Outcome::new(Action::Drop);
        }
        let Ok((reason, _)) = read_reason(envelope) else {
            return Outcome::new(Action::Drop);
        };
        self.closed = Some(reason);
        Outcome { reason: Some(reason), ..Outcome::new(Action::Close) }
    }

    fn receive_frame(&mut self, envelope: &Envelope) -> Outcome {
        // The channel preserves order, so a gap or repeat means the exchange can no longer be trusted.
        if envelope.seq as u64 != self.received_seq as u64 + 1 {
            return self.violation(error_code::SEQUENCE_GAP);
        }
        let action = if envelope.kind == Type::Control {
            if self.owner {
                return self.violation(error_code::ROLE_MISMATCH);
            }
            if wire::decode_control(&envelope.payload).is_err() {
                return self.violation(error_code::MALFORMED);
            }
            Action::Control
        } else {
            match wire::SignedFrame::decode(&envelope.payload) {
                Err(_) => return self.violation(error_code::MALFORMED),
                Ok(frame) if frame.source_role != self.outbound().sender_role() => {
                    // Skipping one frame of an ordered card exchange would corrupt it, so the route closes.
                    return self.violation(error_code::ROLE_MISMATCH);
                }
                Ok(_) => Action::Deliver,
            }
        };
        self.received_seq = envelope.seq;
        self.bytes_received += envelope.payload.len() as u64;
        Outcome { frame: Some(envelope.payload.clone()), ..Outcome::new(action) }
    }

    fn receive_delivered(&mut self, envelope: &Envelope) -> Outcome {
        if !self.owner {
            return self.reject(error_code::ROLE_MISMATCH);
        }
        let Ok((mode, offset)) = read_delivered(envelope) else {
            return self.violation(error_code::MALFORMED);
        };
        if mode != self.delivery {
            return self.violation(error_code::MALFORMED);
        }
        if mode == delivery_mode::REPORTED {
            if !(self.acknowledged <= offset && offset <= self.bytes_written) {
                return self.violation(error_code::MALFORMED);
            }
            self.acknowledged = offset;
        }
        Outcome { value: Some(Value::Offset(self.acknowledged)), ..Outcome::new(Action::Acknowledged) }
    }

    /// Drop the envelope and report the cause once per route.
    fn reject(&mut self, code: u16) -> Outcome {
        let reason = Some(Reason::Error(code));
        if !self.reported_errors.insert(code) {
            return Outcome { reason, ..Outcome::new(Action::Drop) };
        }
        Outcome { reply: Some(self.reason_envelope(Type::Error, code)), reason, ..Outcome::new(Action::Drop) }
    }

    fn fault(&mut self, reason: u16) -> Outcome {
        self.closed = Some(Reason::Close(reason));
        Outcome {
            reply: Some(self.reason_envelope(Type::Close, reason)),
            reason: self.closed,
            ..Outcome::new(Action::Close)
        }
    }

    fn violation(&mut self, code: u16) -> Outcome {
        self.closed = Some(Reason::Error(code));
        Outcome {
            reply: Some(self.reason_envelope(Type::Error, code)),
            reason: self.closed,
            ..Outcome::new(Action::Close)
        }
    }
}

/// Routes of one node: live endpoints and the highest generation seen per route (NL-20).
#[derive(Debug, Clone)]
pub struct RouteTable {
    pub epoch: u32,
    pub highest: BTreeMap<u64, u32>,
    pub routes: BTreeMap<u64, RouteEndpoint>,
}

/// The envelopes to send, in order, and the endpoint that the new one replaced.
pub type Installed = (Vec<Envelope>, Option<RouteEndpoint>);

impl RouteTable {
    pub fn new(epoch: u32) -> RouteTable {
        RouteTable { epoch, highest: BTreeMap::new(), routes: BTreeMap::new() }
    }

    pub fn route_mut(&mut self, route_id: u64) -> Option<&mut RouteEndpoint> {
        self.routes.get_mut(&route_id)
    }

    fn fence(&self, route_id: u64, generation: u32) -> Result<()> {
        if generation <= self.highest.get(&route_id).copied().unwrap_or(0) {
            return Err(route_error(error_code::STALE_GENERATION));
        }
        Ok(())
    }

    /// Close a live older generation of the route before the new one sends anything.
    fn install(&mut self, endpoint: RouteEndpoint) -> Result<Installed> {
        let mut envelopes = Vec::new();
        self.highest.insert(endpoint.route_id, endpoint.generation);
        let mut previous = self.routes.insert(endpoint.route_id, endpoint);
        if let Some(old) = previous.as_mut() {
            if old.closed.is_none() {
                envelopes.push(old.close(close_reason::REBIND)?);
            }
        }
        Ok((envelopes, previous))
    }

    /// Owner end: start a card leg. The caller sends the returned envelopes in order.
    pub fn open(
        &mut self,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
    ) -> Result<Installed> {
        self.open_toward(route_id, generation, descriptor, grant, Direction::Card)
    }

    /// Owner end: start a leg toward its device end, the card or, for a line leg, the line
    /// (NL-31). The caller sends the returned envelopes in order.
    pub fn open_toward(
        &mut self,
        route_id: u64,
        generation: u32,
        descriptor: &RouteDescriptor,
        grant: &[u8],
        toward: Direction,
    ) -> Result<Installed> {
        if grant.is_empty() || grant.len() > MAX_GRANT {
            return Err(malformed(true));
        }
        self.fence(route_id, generation)?;
        let mut endpoint =
            RouteEndpoint::new(route_id, generation, self.epoch, toward.opposite(), None, delivery_mode::UNKNOWN)?;
        endpoint.owner = true;
        let mut payload = descriptor.encode();
        payload.extend_from_slice(grant);
        let open = Envelope::new(Type::Open, route_id, generation, self.epoch, 0, toward, 0, payload)?;
        let (mut envelopes, previous) = self.install(endpoint)?;
        envelopes.push(open);
        Ok((envelopes, previous))
    }

    /// Card device end: accept an OPEN whose grant the caller has verified.
    pub fn accept(&mut self, envelope: &Envelope, delivery: u8) -> Result<Installed> {
        self.accept_as(envelope, delivery, Direction::Card)
    }

    /// Device end at `side`: accept an OPEN toward it whose grant the caller has verified;
    /// at the line, of a line leg (NL-31).
    pub fn accept_as(&mut self, envelope: &Envelope, delivery: u8, side: Direction) -> Result<Installed> {
        if envelope.kind != Type::Open || envelope.direction != side {
            return Err(route_error(error_code::ROLE_MISMATCH));
        }
        self.fence(envelope.route_id, envelope.generation)?;
        let mut endpoint = RouteEndpoint::new(
            envelope.route_id,
            envelope.generation,
            self.epoch,
            side,
            Some(envelope.epoch),
            delivery,
        )?;
        endpoint.owner = false;
        let ack = endpoint.envelope(Type::OpenAck, vec![endpoint.delivery], 0)?;
        let (mut envelopes, previous) = self.install(endpoint)?;
        envelopes.push(ack);
        Ok((envelopes, previous))
    }

    /// The ERROR that answers a route envelope this node cannot take, such as a refused OPEN.
    pub fn refusal(&self, envelope: &Envelope, code: u16) -> Option<Envelope> {
        if matches!(envelope.kind, Type::Close | Type::Error) || envelope.route_id == 0 {
            return None;
        }
        Envelope::new(
            Type::Error,
            envelope.route_id,
            envelope.generation,
            self.epoch,
            0,
            envelope.direction.opposite(),
            0,
            code.to_le_bytes().to_vec(),
        )
        .ok()
    }

    pub fn dispatch(&mut self, envelope: &Envelope) -> Outcome {
        match self.routes.get_mut(&envelope.route_id) {
            Some(endpoint) => endpoint.receive(envelope),
            None => Outcome {
                reply: self.refusal(envelope, error_code::UNKNOWN_ROUTE),
                reason: Some(Reason::Error(error_code::UNKNOWN_ROUTE)),
                ..Outcome::new(Action::Drop)
            },
        }
    }
}

/// Card side: map inner-frame bytes to device-side offsets and report the acknowledged prefix.
///
/// Device transport encoding can change byte counts, so each delivered inner frame records
/// the device-side offset at which it ends.
#[derive(Debug, Default)]
pub struct DeliveryTracker {
    pending: VecDeque<(u64, u64)>,
    inner: u64,
    pub reported: u64,
}

impl DeliveryTracker {
    pub fn delivered(&mut self, inner_size: u64, device_end: u64) {
        self.inner += inner_size;
        self.pending.push_back((self.inner, device_end));
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// `acknowledged(device_end)` is the device's TCP state. A new offset to report, or None.
    pub fn advance(&mut self, mut acknowledged: impl FnMut(u64) -> Option<bool>) -> Option<u64> {
        let mut latest = None;
        while let Some(&(inner_end, device_end)) = self.pending.front() {
            if acknowledged(device_end) != Some(true) {
                break;
            }
            self.pending.pop_front();
            latest = Some(inner_end);
        }
        let latest = latest?;
        if latest <= self.reported {
            return None;
        }
        self.reported = latest;
        Some(latest)
    }
}
