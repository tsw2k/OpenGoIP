//! Native SIM wire frames, as `goipcore/sim_transport.py` defines them.

pub const DEVICE_MAGIC: u32 = 0x4321_5678;
pub const BANK: u16 = 1;
pub const MODULE: u16 = 2;
pub const MAX_FRAME: usize = 4096;
pub const LEGACY_TCP_MAX_FRAME: usize = 1024;
pub const HEADER_SIZE: usize = 32;
pub const RELAY_COMMANDS: [u16; 4] = [0, 50, 200, 201];
pub const REGISTER: [u16; 3] = [1, 3, 101];
pub const MODULE_TEXT_REPORTS: [u16; 4] = [71, 72, 73, 74];
pub const MAX_MODULE_LOG: usize = 1024;
pub const CONTROLS: [u16; 7] = [10, 11, 40, 90, 91, 92, 201];
pub const BANK_TEXT_LENGTH_COMMANDS: [u16; 2] = [76, 77];
const ICCID_REPORT: std::ops::RangeInclusive<usize> = 18..=24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Size,
    Namespace,
    Identifier,
    Body,
    Control,
}

/// Roles that may sign each command (`SIGNED_ROLES`).
pub fn signed_roles(command: u16) -> &'static [u16] {
    match command {
        0 | 1 => &[BANK, MODULE],
        10 | 11 | 76 | 77 | 93 | 201 => &[BANK],
        3 | 20 | 21 | 30 | 31 | 50 | 71 | 72 | 73 | 74 | 100 | 101 | 200 => &[MODULE],
        _ => &[],
    }
}

/// Valid body lengths of the bank text reports (`BANK_TEXT_LENGTHS`).
pub fn bank_text_length(command: u16, length: usize) -> Option<bool> {
    match command {
        76 => Some(length == 15),
        77 => Some(ICCID_REPORT.contains(&length)),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFrame {
    pub wire_id: u32,
    pub command: u16,
    pub source_role: u16,
    pub sequence: i32,
    pub digest: [u8; 16],
    pub payload: Vec<u8>,
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().unwrap())
}

fn u16_at(raw: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(raw[at..at + 2].try_into().unwrap())
}

impl SignedFrame {
    pub fn decode(raw: &[u8]) -> Result<Self, WireError> {
        Self::decode_bounded(raw, MAX_FRAME)
    }

    pub fn decode_bounded(raw: &[u8], max_size: usize) -> Result<Self, WireError> {
        if raw.len() < HEADER_SIZE || raw.len() > max_size {
            return Err(WireError::Size);
        }
        let magic = u32_at(raw, 0);
        let wire_id = u32_at(raw, 4);
        let command = u16_at(raw, 8);
        let role = u16_at(raw, 10);
        let sequence = i32::from_le_bytes(raw[12..16].try_into().unwrap());
        if magic != DEVICE_MAGIC || !signed_roles(command).contains(&role) {
            return Err(WireError::Namespace);
        }
        if wire_id == 0 {
            return Err(WireError::Identifier);
        }
        let body = &raw[HEADER_SIZE..];
        if command == 100 && body.len() != 8 {
            return Err(WireError::Body);
        }
        if let Some(valid) = bank_text_length(command, body.len()) {
            if !valid || !body.iter().all(u8::is_ascii_hexdigit) {
                return Err(WireError::Body);
            }
        } else if MODULE_TEXT_REPORTS.contains(&command) {
            if body.len() > MAX_MODULE_LOG || body.contains(&0) {
                return Err(WireError::Body);
            }
        } else if command != 0 && command != 100 && !body.is_empty() {
            return Err(WireError::Body);
        }
        if command == 0 && body.is_empty() {
            return Err(WireError::Body);
        }
        Ok(Self {
            wire_id,
            command,
            source_role: role,
            sequence,
            digest: raw[16..32].try_into().unwrap(),
            payload: body.to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_for(self.wire_id)
    }

    /// The relayed header carries the destination ID and the original source signature.
    pub fn relay(&self, destination_id: u32) -> Vec<u8> {
        self.encode_for(destination_id)
    }

    fn encode_for(&self, wire_id: u32) -> Vec<u8> {
        let mut raw = Vec::with_capacity(HEADER_SIZE + self.payload.len());
        raw.extend_from_slice(&DEVICE_MAGIC.to_le_bytes());
        raw.extend_from_slice(&wire_id.to_le_bytes());
        raw.extend_from_slice(&self.command.to_le_bytes());
        raw.extend_from_slice(&self.source_role.to_le_bytes());
        raw.extend_from_slice(&self.sequence.to_le_bytes());
        raw.extend_from_slice(&self.digest);
        raw.extend_from_slice(&self.payload);
        raw
    }
}

/// A 12-byte server control (`ControlFrame`).
pub fn control(recipient: u32, command: u16, aux: u16) -> Result<[u8; 12], WireError> {
    let aux_valid = if command == 91 { aux <= 1 } else { aux == 0 };
    if !CONTROLS.contains(&command) || !aux_valid {
        return Err(WireError::Control);
    }
    if recipient == 0 {
        return Err(WireError::Identifier);
    }
    let mut raw = [0u8; 12];
    raw[0..4].copy_from_slice(&DEVICE_MAGIC.to_le_bytes());
    raw[4..8].copy_from_slice(&recipient.to_le_bytes());
    raw[8..10].copy_from_slice(&command.to_le_bytes());
    raw[10..12].copy_from_slice(&aux.to_le_bytes());
    Ok(raw)
}

pub fn decode_control(raw: &[u8]) -> Result<(u32, u16, u16), WireError> {
    if raw.len() != 12 {
        return Err(WireError::Size);
    }
    if u32_at(raw, 0) != DEVICE_MAGIC {
        return Err(WireError::Namespace);
    }
    let value = (u32_at(raw, 4), u16_at(raw, 8), u16_at(raw, 10));
    control(value.0, value.1, value.2)?;
    Ok(value)
}
