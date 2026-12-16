//! Signed route grants (NL-17, NL-18).
//!
//! A grant is 102 bytes, little-endian: version, key id, route id, generation, issue and
//! expiry time, profile flags, and an Ed25519 signature over a context text, the route
//! descriptor of the `OPEN` and the grant bytes before the signature. The checks and their
//! order follow the Python reference `goipcore/node_grant.py`, so both refuse a grant for
//! the same reason (`agent/vectors/grants.json`).

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::node_link::{Direction, RouteDescriptor};

pub const VERSION: u8 = 1;
pub const SIZE: usize = 102;
const BODY: usize = 38;
pub const CONTEXT: &[u8] = b"OpenGoIP Node Link grant 1\0";
pub const GHSFVT_LONG: u8 = 0x01;
pub const REQUIRE_BANK_ATR: u8 = 0x02;
/// The grant is for a line leg (NL-31): its `OPEN` goes toward the line, to the gateway node.
pub const LINE_LEG: u8 = 0x04;
const KNOWN_FLAGS: u8 = GHSFVT_LONG | REQUIRE_BANK_ATR | LINE_LEG;
/// How far ahead of this node's clock a grant may have been issued.
pub const CLOCK_SKEW_SECONDS: i64 = 300;

/// The first 8 bytes of SHA-256 of a public key.
pub fn key_id(public_key: &[u8; 32]) -> [u8; 8] {
    let digest = Sha256::digest(public_key);
    digest[..8].try_into().unwrap()
}

/// A grant key the authority published, with its validity window in Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedKey {
    pub key_id: [u8; 8],
    pub public_key: [u8; 32],
    pub not_before: i64,
    pub not_after: i64,
}

impl PublishedKey {
    pub fn new(key_id: [u8; 8], public_key: [u8; 32], not_before: i64, not_after: i64) -> Result<Self, String> {
        if self::key_id(&public_key) != key_id {
            return Err("the key id does not match the public key".into());
        }
        if not_before >= not_after {
            return Err("the key window ends before it starts".into());
        }
        Ok(PublishedKey { key_id, public_key, not_before, not_after })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub key_id: [u8; 8],
    pub route_id: u64,
    pub generation: u32,
    pub issued_at: i64,
    pub not_after: i64,
    pub flags: u8,
}

impl Grant {
    pub fn ghsfvt_long(&self) -> bool {
        self.flags & GHSFVT_LONG != 0
    }

    pub fn require_bank_atr(&self) -> bool {
        self.flags & REQUIRE_BANK_ATR != 0
    }

    pub fn line_leg(&self) -> bool {
        self.flags & LINE_LEG != 0
    }

    /// Read the fields; the signature is not checked here.
    pub fn decode(raw: &[u8]) -> Result<Grant, &'static str> {
        if raw.len() != SIZE {
            return Err("size");
        }
        if raw[0] != VERSION {
            return Err("version");
        }
        let flags = raw[37];
        if flags & !KNOWN_FLAGS != 0 {
            return Err("flags");
        }
        Ok(Grant {
            key_id: raw[1..9].try_into().unwrap(),
            route_id: u64::from_le_bytes(raw[9..17].try_into().unwrap()),
            generation: u32::from_le_bytes(raw[17..21].try_into().unwrap()),
            issued_at: i64::from_le_bytes(raw[21..29].try_into().unwrap()),
            not_after: i64::from_le_bytes(raw[29..37].try_into().unwrap()),
            flags,
        })
    }
}

/// What the receiving node checks of a grant (NL-17). The error is the name of the
/// failed check: `size`, `version`, `flags`, `unknown_key`, `key_window`, `signature`,
/// `route`, `not_yet_valid`, `expired`, `leg` or `receiver`. `toward` is the direction of
/// the `OPEN`: a card leg's grant holds only toward the card, with the SIM node as device
/// end; a line leg's only toward the line, with the gateway node as device end (NL-31).
pub struct Check<'a> {
    pub descriptor: &'a RouteDescriptor,
    pub route_id: u64,
    pub generation: u32,
    pub keys: &'a [PublishedKey],
    pub receiver: &'a [u8; 16],
    pub now: i64,
    pub toward: Direction,
}

impl Check<'_> {
    pub fn verify(&self, raw: &[u8]) -> Result<Grant, &'static str> {
        let grant = Grant::decode(raw)?;
        let key = self.keys.iter().find(|key| key.key_id == grant.key_id).ok_or("unknown_key")?;
        if !(key.not_before <= grant.issued_at && grant.issued_at < key.not_after) {
            return Err("key_window");
        }
        let public = VerifyingKey::from_bytes(&key.public_key).map_err(|_| "signature")?;
        let signature = Signature::from_bytes(raw[BODY..].try_into().unwrap());
        let mut message = Vec::with_capacity(CONTEXT.len() + 128 + BODY);
        message.extend_from_slice(CONTEXT);
        message.extend_from_slice(&self.descriptor.encode());
        message.extend_from_slice(&raw[..BODY]);
        public.verify_strict(&message, &signature).map_err(|_| "signature")?;
        if grant.route_id != self.route_id || grant.generation != self.generation {
            return Err("route");
        }
        if grant.issued_at > self.now.saturating_add(CLOCK_SKEW_SECONDS) {
            return Err("not_yet_valid");
        }
        if grant.not_after <= self.now {
            return Err("expired");
        }
        let line = self.toward == Direction::Line;
        if grant.line_leg() != line {
            return Err("leg");
        }
        let device = if line { self.descriptor.gateway_node } else { self.descriptor.sim_node };
        if *self.receiver != device && Some(*self.receiver) != self.descriptor.transit_node {
            return Err("receiver");
        }
        Ok(grant)
    }
}

/// Unix seconds by the system clock.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs() as i64)
}
