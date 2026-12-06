//! Device transports of the native SIM protocol, as `goipcore/sim_transport.py` and
//! `goipcore/sim.py` define them: the MD5 frame signature, RC4 and the `udp_rc4` and
//! `tcp_rc4` framing. MD5 and RC4 are what the device firmware uses; they authenticate and
//! obscure frames on the LAN and give no protection beyond it.

use crate::wire::{DEVICE_MAGIC, MAX_FRAME};

/// A value outside the verified profile of the device transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportError;

pub type Result<T> = std::result::Result<T, TransportError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
    UdpRc4,
    TcpRc4,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::UdpRc4 => "udp_rc4",
            Transport::TcpRc4 => "tcp_rc4",
        }
    }

    pub fn parse(name: &str) -> Option<Transport> {
        [Transport::Udp, Transport::Tcp, Transport::UdpRc4, Transport::TcpRc4]
            .into_iter()
            .find(|mode| mode.name() == name)
    }

    pub fn encrypted(self) -> bool {
        matches!(self, Transport::UdpRc4 | Transport::TcpRc4)
    }

    pub fn tcp(self) -> bool {
        matches!(self, Transport::Tcp | Transport::TcpRc4)
    }

    /// Default listener port of the transport (`remote_sim_registration.TRANSPORTS`).
    pub fn port(self) -> u16 {
        match self {
            Transport::Udp => 56011,
            Transport::Tcp => 56012,
            Transport::UdpRc4 => 56211,
            Transport::TcpRc4 => 56212,
        }
    }
}

/// MD5 (RFC 1321).
pub fn md5(data: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14,
        20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6,
        10, 15, 21,
    ];
    let constants: [u32; 64] = std::array::from_fn(|i| ((i as f64 + 1.0).sin().abs() * 4_294_967_296.0) as u32);
    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for block in message.chunks_exact(64) {
        let words: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap()));
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let rotated = a.wrapping_add(f).wrapping_add(constants[i]).wrapping_add(words[g]).rotate_left(SHIFTS[i]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(rotated);
        }
        for (value, add) in state.iter_mut().zip([a, b, c, d]) {
            *value = value.wrapping_add(add);
        }
    }
    let mut digest = [0u8; 16];
    for (i, value) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    digest
}

/// The frame signature: MD5 of the password followed by the decimal sequence and the
/// lowercase hexadecimal wire ID. The material must stay below 64 bytes.
pub fn signature(key: &[u8], sequence: i32, wire_id: u32) -> Result<[u8; 16]> {
    let mut material = key.to_vec();
    material.extend_from_slice(format!("{sequence}{wire_id:x}").as_bytes());
    if key.is_empty() || key.contains(&0) || material.len() >= 64 {
        return Err(TransportError);
    }
    Ok(md5(&material))
}

/// RC4 keystream; every frame starts a new keystream from the key.
pub struct Rc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Result<Rc4> {
        if key.is_empty() {
            return Err(TransportError);
        }
        let mut state: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, j as usize);
        }
        Ok(Rc4 { state, i: 0, j: 0 })
    }

    pub fn update(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .map(|byte| {
                self.i = self.i.wrapping_add(1);
                self.j = self.j.wrapping_add(self.state[self.i as usize]);
                self.state.swap(self.i as usize, self.j as usize);
                let index = self.state[self.i as usize].wrapping_add(self.state[self.j as usize]);
                byte ^ self.state[index as usize]
            })
            .collect()
    }
}

fn rc4(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    Ok(Rc4::new(key)?.update(data))
}

/// A normalized frame as the transport sends it (`encode_transport`). `tcp_rc4` inserts the
/// total length after the magic.
pub fn encode_transport(raw: &[u8], transport: Transport, key: &[u8], max_frame: usize) -> Result<Vec<u8>> {
    let header = if transport == Transport::TcpRc4 { 4 } else { 0 };
    if transport == Transport::Tcp
        || raw.len() < 12
        || raw.len() + header > max_frame
        || raw[..4] != DEVICE_MAGIC.to_le_bytes()
    {
        return Err(TransportError);
    }
    match transport {
        Transport::Udp => Ok(raw.to_vec()),
        Transport::UdpRc4 => rc4(key, raw),
        _ => {
            let mut wrapped = raw[..4].to_vec();
            wrapped.extend_from_slice(&((raw.len() + 4) as u32).to_le_bytes());
            wrapped.extend_from_slice(&raw[4..]);
            rc4(key, &wrapped)
        }
    }
}

/// The normalized frame of a datagram (`udp_frame`).
pub fn udp_frame(data: &[u8], transport: Transport, key: &[u8]) -> Result<Vec<u8>> {
    if !matches!(transport, Transport::Udp | Transport::UdpRc4) || data.len() < 12 || data.len() > MAX_FRAME {
        return Err(TransportError);
    }
    if transport == Transport::UdpRc4 {
        rc4(key, data)
    } else {
        Ok(data.to_vec())
    }
}

/// The total length of a `tcp_rc4` frame from its first eight bytes.
pub fn encrypted_frame_size(prefix: &[u8], key: &[u8], max_frame: usize) -> Result<usize> {
    if prefix.len() != 8 {
        return Err(TransportError);
    }
    let plain = rc4(key, prefix)?;
    let magic = u32::from_le_bytes(plain[..4].try_into().unwrap());
    let length = u32::from_le_bytes(plain[4..].try_into().unwrap()) as usize;
    if magic != DEVICE_MAGIC || !(16..=max_frame).contains(&length) {
        return Err(TransportError);
    }
    Ok(length)
}

/// Splits a `tcp_rc4` byte stream into normalized frames (`EncryptedFrames`). After an
/// error the stream is closed and a new TCP session is required.
pub struct EncryptedFrames {
    key: Vec<u8>,
    max_frame: usize,
    buffer: Vec<u8>,
    size: Option<usize>,
    closed: bool,
}

impl EncryptedFrames {
    pub fn new(key: &[u8], max_frame: usize) -> Result<EncryptedFrames> {
        if key.is_empty() || !(16..=65535).contains(&max_frame) {
            return Err(TransportError);
        }
        Ok(EncryptedFrames { key: key.to_vec(), max_frame, buffer: Vec::new(), size: None, closed: false })
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        if self.closed {
            return Err(TransportError);
        }
        let result = self.split(data);
        if result.is_err() {
            self.closed = true;
            self.buffer.clear();
        }
        result
    }

    fn split(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut frames = Vec::new();
        let mut index = 0;
        while index < data.len() {
            let need = self.size.unwrap_or(8) - self.buffer.len();
            let end = data.len().min(index + need);
            self.buffer.extend_from_slice(&data[index..end]);
            index = end;
            if self.size.is_none() && self.buffer.len() == 8 {
                self.size = Some(encrypted_frame_size(&self.buffer, &self.key, self.max_frame)?);
            }
            if self.size == Some(self.buffer.len()) {
                let plain = rc4(&self.key, &self.buffer)?;
                let mut frame = plain[..4].to_vec();
                frame.extend_from_slice(&plain[8..]);
                frames.push(frame);
                self.buffer.clear();
                self.size = None;
            }
        }
        Ok(frames)
    }

    /// End of stream; an error when a frame was cut off.
    pub fn eof(&mut self) -> Result<()> {
        self.closed = true;
        if self.buffer.is_empty() {
            Ok(())
        } else {
            self.buffer.clear();
            Err(TransportError)
        }
    }
}

impl crate::wire::SignedFrame {
    /// Does the digest match the signature for `key`?
    pub fn authentic(&self, key: &[u8]) -> bool {
        signature(key, self.sequence, self.wire_id).is_ok_and(|expected| constant_time_eq(&expected, &self.digest))
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
