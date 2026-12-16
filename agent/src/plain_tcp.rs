//! The plain TCP packet reader of the device listener, as
//! `goipcontrol/remote_sim_listener.py` `PlainTcpPackets` defines it.
//!
//! Plain TCP firmware sends no frame lengths. Fixed layouts are read by size; card data and
//! text reports end at the next authenticated header, at the end of an ATR or a Long Command
//! block, or after a receive gap. The reader is written against `Source`, a socket with read
//! deadlines, so the same code runs on a blocking socket and on the scripted clock of the
//! conformance tests.

use crate::admission::{authenticated_header, Identity};
use crate::atr;
use crate::wire::{BANK, DEVICE_MAGIC, HEADER_SIZE, LEGACY_TCP_MAX_FRAME, MAX_MODULE_LOG, MODULE, MODULE_TEXT_REPORTS};

pub const FIRST_REGISTRATION_SECONDS: f64 = 5.0;
pub const CARD_GAP: f64 = 0.020;
pub const REPORT_GAP: f64 = 0.100;
pub const PARTIAL_HEADER_GAP: f64 = 0.250;
const ICCID_MIN: usize = 18;
const ICCID_MAX: usize = 24;

/// What a socket read gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Data(Vec<u8>),
    Eof,
    Timeout,
}

/// A byte stream with a monotonic clock.
pub trait Source {
    fn now(&self) -> f64;
    /// Up to `max` bytes; waits until data, end of stream or `deadline`.
    fn read(&mut self, max: usize, deadline: Option<f64>) -> Input;
    /// After `Input::Eof`: the close reason of a transport error (`tcp_peer_reset`,
    /// `tcp_transport_timeout`), which ends the connection at once, as the Python exception does.
    fn failure(&self) -> Option<&'static str> {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// End of stream inside a frame: the bytes read and the size that was expected.
    Incomplete { partial: Vec<u8>, expected: Option<usize> },
    /// A deadline passed; `idle` when it was the caller's idle deadline.
    Timeout { idle: bool },
    /// The bytes cannot be a frame of this session.
    Invalid,
}

pub type Result<T> = std::result::Result<T, ReadError>;

/// The context of one `read`, supplied by the session and the route owner. The owner's
/// answers are asked when a bank card frame's header arrived, since the other side of the
/// route can change them while the read waits.
#[derive(Clone, Copy)]
pub struct ReadContext<'a> {
    pub established: bool,
    /// The owner still waits for the bank's ATR (`NativeRelay.expects_bank_atr`).
    pub expecting_bank_atr: &'a dyn Fn() -> bool,
    /// Size of a pending Long Command GET RESPONSE block (`bank_get_response_size`).
    pub get_response_size: &'a dyn Fn() -> Option<usize>,
    /// The caller's idle deadline.
    pub idle_deadline: f64,
}

#[derive(Clone, Copy)]
struct Deadlines {
    idle: Option<f64>,
    frame: Option<f64>,
}

enum Wait {
    Data(Vec<u8>),
    Eof,
    Gap,
}

fn earliest(values: &[Option<f64>]) -> Option<f64> {
    values.iter().flatten().copied().reduce(f64::min)
}

fn wait<S: Source>(source: &mut S, max: usize, outer: Deadlines, gap: Option<f64>) -> Result<Wait> {
    let deadline = earliest(&[outer.idle, outer.frame, gap]);
    match source.read(max, deadline) {
        Input::Data(data) => Ok(Wait::Data(data)),
        Input::Eof => Ok(Wait::Eof),
        Input::Timeout => {
            if gap.is_some() && gap == deadline {
                Ok(Wait::Gap)
            } else {
                // The idle deadline counts as expired when it falls at the same instant.
                Err(ReadError::Timeout { idle: outer.idle.is_some_and(|idle| Some(idle) <= deadline) })
            }
        }
    }
}

fn marker(wire_id: u32) -> [u8; 8] {
    let mut value = [0u8; 8];
    value[..4].copy_from_slice(&DEVICE_MAGIC.to_le_bytes());
    value[4..].copy_from_slice(&wire_id.to_le_bytes());
    value
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    haystack[from..].windows(needle.len()).position(|window| window == needle).map(|at| at + from)
}

fn ends_with_prefix(data: &[u8], marker: &[u8], sizes: std::ops::Range<usize>) -> bool {
    sizes.into_iter().any(|size| data.ends_with(&marker[..size]))
}

fn header_fields(header: &[u8]) -> (u16, u16) {
    (u16::from_le_bytes([header[8], header[9]]), u16::from_le_bytes([header[10], header[11]]))
}

#[derive(Debug, Default)]
pub struct PlainTcpPackets {
    pub pending: Vec<u8>,
    /// The command of the frame being read, once its header authenticated.
    pub command: Option<u16>,
    /// A header of an established session that did not authenticate.
    pub bad_header: Option<Vec<u8>>,
}

impl PlainTcpPackets {
    pub fn new() -> PlainTcpPackets {
        PlainTcpPackets::default()
    }

    fn take(&mut self, size: usize) -> Vec<u8> {
        let size = size.min(self.pending.len());
        self.pending.drain(..size).collect()
    }

    fn exact<S: Source>(&mut self, source: &mut S, size: usize, outer: Deadlines) -> Result<Vec<u8>> {
        let mut value = self.take(size);
        while value.len() < size {
            match wait(source, size - value.len(), outer, None)? {
                Wait::Data(data) => value.extend_from_slice(&data),
                _ => return Err(ReadError::Incomplete { partial: value, expected: Some(size) }),
            }
        }
        Ok(value)
    }

    /// The next packet. `startup` names the identity of an unregistered bank or gateway
    /// whose first frame has a variable length (`plain_startup_identity`).
    pub fn read<S: Source>(
        &mut self,
        source: &mut S,
        session: Option<&Identity>,
        startup: &mut dyn FnMut(&[u8]) -> Option<Identity>,
        context: ReadContext<'_>,
    ) -> Result<Vec<u8>> {
        self.command = None;
        self.bad_header = None;
        let mut outer = Deadlines { idle: Some(context.idle_deadline), frame: None };
        let first = if context.established || session.is_some() { self.exact(source, 1, outer)? } else { Vec::new() };
        if !first.is_empty() {
            outer.frame = Some(source.now() + FIRST_REGISTRATION_SECONDS);
        }
        let mut header = first;
        match self.exact(source, HEADER_SIZE - header.len(), outer) {
            Ok(rest) => header.extend_from_slice(&rest),
            Err(ReadError::Incomplete { partial, .. }) => {
                header.extend_from_slice(&partial);
                return Err(ReadError::Incomplete { partial: header, expected: Some(HEADER_SIZE) });
            }
            Err(error) => return Err(error),
        }
        let (command, role) = header_fields(&header);
        let started;
        let mut session = session;
        if session.is_none()
            && ((role == MODULE && MODULE_TEXT_REPORTS.contains(&command))
                || (role == BANK && (command == 0 || command == 77)))
        {
            started = startup(&header);
            match &started {
                Some(identity) => session = Some(identity),
                None => return Ok(header),
            }
        }
        if let Some(identity) = session {
            if !authenticated_header(&header, identity) {
                if context.established {
                    self.bad_header = Some(header.clone());
                }
                return Ok(header);
            }
            self.command = Some(command);
        }
        let body = match self.command {
            Some(77) => self.iccid_body(source, session.unwrap(), outer),
            Some(value) if value == 0 || MODULE_TEXT_REPORTS.contains(&value) => {
                let bank = command == 0 && role == BANK;
                let bank_atr = bank && (!context.established || (context.expecting_bank_atr)());
                let read_size = if bank { (context.get_response_size)() } else { None };
                self.variable_body(source, session.unwrap(), command, bank_atr, read_size, outer)
            }
            _ => {
                let size = match (role, command) {
                    (BANK, 76) => 15,
                    (BANK, 77) => ICCID_MIN,
                    _ => 0,
                };
                self.exact(source, size, outer)
            }
        };
        match body {
            Ok(body) => {
                header.extend_from_slice(&body);
                Ok(header)
            }
            Err(ReadError::Incomplete { partial, expected }) => {
                let expected = expected.map(|size| header.len() + size);
                header.extend_from_slice(&partial);
                Err(ReadError::Incomplete { partial: header, expected })
            }
            Err(error) => Err(error),
        }
    }

    /// After a header that did not authenticate, find the next authenticated header within
    /// the compatibility limit. False when none arrives before the frame deadline.
    pub fn recover_header<S: Source>(&mut self, source: &mut S, session: &Identity, deadline: f64) -> bool {
        let width = HEADER_SIZE;
        let limit = LEGACY_TCP_MAX_FRAME - 1;
        let marker = marker(session.wire_id);
        if let Some(bad) = &self.bad_header {
            let mut restored = bad[1..].to_vec();
            restored.extend_from_slice(&self.pending);
            self.pending = restored;
        }
        let outer = Deadlines { idle: None, frame: Some(deadline.min(source.now() + FIRST_REGISTRATION_SECONDS)) };
        loop {
            let mut index = find(&self.pending, &marker, 0);
            while let Some(at) = index.filter(|&at| at < limit && at + width <= self.pending.len()) {
                if authenticated_header(&self.pending[at..at + width], session) {
                    self.pending.drain(..at);
                    return true;
                }
                index = find(&self.pending, &marker, at + 1);
            }
            let remaining = (limit + width - 1).saturating_sub(self.pending.len());
            if remaining == 0 {
                return false;
            }
            match wait(source, remaining, outer, None) {
                Ok(Wait::Data(chunk)) => self.pending.extend_from_slice(&chunk),
                _ => return false,
            }
        }
    }

    fn iccid_body<S: Source>(&mut self, source: &mut S, session: &Identity, outer: Deadlines) -> Result<Vec<u8>> {
        let mut body = self.exact(source, ICCID_MIN, outer)?;
        let gap = Some(source.now() + PARTIAL_HEADER_GAP);
        let next = loop {
            if body.len() >= ICCID_MAX {
                return Ok(body);
            }
            let mut next = self.take(1);
            if next.is_empty() {
                match wait(source, 1, outer, gap)? {
                    Wait::Data(data) => next = data,
                    Wait::Eof | Wait::Gap => return Ok(body),
                }
            }
            if !next[0].is_ascii_hexdigit() {
                break next[0];
            }
            body.push(next[0]);
        };
        if next != DEVICE_MAGIC.to_le_bytes()[0] {
            return Err(ReadError::Invalid);
        }
        let mut following = vec![next];
        match self.exact(source, HEADER_SIZE - 1, outer) {
            Ok(rest) => following.extend_from_slice(&rest),
            Err(ReadError::Incomplete { partial, expected }) => {
                return Err(ReadError::Incomplete { partial, expected })
            }
            Err(error) => return Err(error),
        }
        if !authenticated_header(&following, session) {
            return Err(ReadError::Invalid);
        }
        following.extend_from_slice(&self.pending);
        self.pending = following;
        Ok(body)
    }

    fn variable_body<S: Source>(
        &mut self,
        source: &mut S,
        session: &Identity,
        command: u16,
        bank_atr: bool,
        read_size: Option<usize>,
        outer: Deadlines,
    ) -> Result<Vec<u8>> {
        let marker = marker(session.wire_id);
        let width = HEADER_SIZE;
        let card = command == 0;
        let limit = if card { LEGACY_TCP_MAX_FRAME - width } else { MAX_MODULE_LOG };
        loop {
            let mut index = find(&self.pending, &marker, 0);
            let mut incomplete_header = false;
            while let Some(at) = index.filter(|&at| at <= limit) {
                if self.pending.len() < at + width {
                    incomplete_header = true;
                    break;
                }
                if authenticated_header(&self.pending[at..at + width], session) {
                    return Ok(self.take(at));
                }
                index = find(&self.pending, &marker, at + 1);
            }
            if self.pending.len() >= limit + width {
                return Err(ReadError::Invalid);
            }
            let room = limit + width - self.pending.len();
            let mut atr_pending = false;
            if bank_atr && self.pending.first() == Some(&0x3B) {
                if let Ok(layout) = atr::layout(&self.pending) {
                    atr_pending = layout.map_or(true, |(length, _)| self.pending.len() < length);
                    if let (false, Some((length, _))) = (atr_pending, layout) {
                        if atr::parse(&self.pending[..length]).is_some() {
                            let tail = &self.pending[length..];
                            if tail.len() < width && tail.starts_with(&marker[..tail.len().min(marker.len())]) {
                                return Ok(self.take(length));
                            }
                        }
                    }
                }
            }
            let mut read_pending = false;
            if let Some(size) = read_size.filter(|&size| size > 0) {
                if self.pending.len() > 1 && self.pending[0] == 0xC0 {
                    read_pending = self.pending.len() < size;
                    if !read_pending {
                        let tail = &self.pending[size..];
                        let sw1 = self.pending[size - 2];
                        if sw1 != 0x60 && matches!(sw1 >> 4, 6 | 9) && marker.starts_with(tail) {
                            return Ok(self.take(size));
                        }
                    }
                }
            }
            if !incomplete_header {
                incomplete_header = ends_with_prefix(&self.pending, &marker, 4..marker.len());
            }
            let gap = if card { CARD_GAP } else { REPORT_GAP };
            let waiting = atr_pending || incomplete_header || read_pending || (card && self.pending.is_empty());
            let mut timeout = if waiting { FIRST_REGISTRATION_SECONDS } else { gap };
            if !waiting && ends_with_prefix(&self.pending, &marker, 1..4) {
                timeout = timeout.max(PARTIAL_HEADER_GAP);
            }
            match wait(source, room, outer, Some(source.now() + timeout))? {
                Wait::Data(chunk) => self.pending.extend_from_slice(&chunk),
                Wait::Gap => {
                    if !waiting && self.pending.len() <= limit {
                        let size = self.pending.len();
                        return Ok(self.take(size));
                    }
                    return Err(ReadError::Timeout { idle: false });
                }
                Wait::Eof => {
                    if !card && !incomplete_header && self.pending.len() <= limit {
                        let size = self.pending.len();
                        return Ok(self.take(size));
                    }
                    return Err(ReadError::Incomplete { partial: self.pending.clone(), expected: None });
                }
            }
        }
    }
}
