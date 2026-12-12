//! The node's client of the authority's control plane (NL-27).
//!
//! Plain HTTP/1.1 to the authority's tunnel address inside WireGuard, one request per
//! connection, dialled from this node's tunnel address: the authority identifies the node
//! by that source address. Bodies are JSON objects. Every call is bounded by a timeout, so
//! an unreachable authority delays the caller by at most a few seconds.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use opengoip_wg::{parse_key, valid_endpoint, Keys, Switch, WireGuard};
use serde_json::{json, Value};

use crate::channel::Peer;
use crate::config::{format_uuid, parse_uuid};
use crate::grant::{PublishedKey, SIZE};
use crate::node_link::RouteDescriptor;
use crate::relay::PATH_RTT_CEILING_SECONDS;
use crate::sockets::sys;

pub const PREFIX: &str = "/node-link/v1";
/// Connect, write and read timeout of one call.
pub const TIMEOUT: Duration = Duration::from_secs(5);
/// The largest reply this client reads.
pub const MAX_REPLY: usize = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No reply: connection refused, timeout or a broken reply stream.
    Unreachable(String),
    /// The authority answered with an error status.
    Refused { status: u16, message: String },
    /// A reply this client cannot use.
    Invalid(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unreachable(text) => write!(formatter, "unreachable: {text}"),
            Error::Refused { status, message } => write!(formatter, "refused {status}: {message}"),
            Error::Invalid(text) => write!(formatter, "invalid reply: {text}"),
        }
    }
}

/// A cross-site binding of this gateway node, as the authority describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteBinding {
    pub route_id: u64,
    pub name: String,
    pub descriptor: RouteDescriptor,
    pub ghsfvt_long: bool,
    pub require_bank_atr: bool,
    /// The highest path RTT of the card leg in milliseconds, or None for the ceiling (NL-23).
    pub rtt_limit_ms: Option<u32>,
    /// The nodes that may carry the route, in the operator's order; empty for a direct
    /// binding. The descriptor's transit node is one of them: that of the current generation.
    pub transit_candidates: Vec<[u8; 16]>,
}

/// The most transit candidates a binding lists (NL-10).
pub const TRANSIT_CANDIDATES: usize = 8;
/// The most channels one heartbeat reports (NL-27).
pub const CHANNEL_REPORTS: usize = 256;

/// A peer as the authority lists it: what the channels need, and its WireGuard identity
/// when the operator enrolled one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub peer: Peer,
    pub wireguard: Option<WireGuard>,
}

/// The authority's peer list, with this node's own WireGuard keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerList {
    pub peers: Vec<Listed>,
    /// None when the operator enrolled this node without a WireGuard key.
    pub own: Option<Keys>,
}

/// A node's WireGuard keys from `wg_public_key`, `wg_next_key` and `wg_switch_at`: a next key
/// comes with its switch time and a key, and differs from the key (NL-12, NL-27).
fn keys(item: &Value) -> Result<Option<Keys>, Error> {
    let next = match (field(item, "wg_next_key")?, field(item, "wg_switch_at")?) {
        (Value::Null, Value::Null) => None,
        (Value::Null, _) => return Err(invalid("wg_switch_at")),
        _ => Some(Switch {
            key: parse_key(text(item, "wg_next_key")?).ok_or_else(|| invalid("wg_next_key"))?,
            at: seconds(item, "wg_switch_at")?,
        }),
    };
    let public_key = match field(item, "wg_public_key")? {
        Value::Null if next.is_some() => return Err(invalid("wg_next_key")),
        Value::Null => return Ok(None),
        _ => parse_key(text(item, "wg_public_key")?).ok_or_else(|| invalid("wg_public_key"))?,
    };
    if next.is_some_and(|switch| switch.key == public_key) {
        return Err(invalid("wg_next_key"));
    }
    Ok(Some(Keys { public_key, next }))
}

/// A new generation of a binding and its grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub route_id: u64,
    pub generation: u32,
    pub not_after: i64,
    /// The transit node that the grant signs for this generation (NL-10).
    pub transit_node: Option<[u8; 16]>,
    pub grant: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub authority: SocketAddrV4,
    pub source: Ipv4Addr,
    pub node: [u8; 16],
}

fn invalid(what: &str) -> Error {
    Error::Invalid(what.to_string())
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, Error> {
    value.get(key).ok_or_else(|| invalid(&format!("no `{key}`")))
}

fn integer<T: TryFrom<u64>>(value: &Value, key: &str) -> Result<T, Error> {
    field(value, key)?.as_u64().and_then(|number| T::try_from(number).ok()).ok_or_else(|| invalid(key))
}

fn seconds(value: &Value, key: &str) -> Result<i64, Error> {
    field(value, key)?.as_i64().ok_or_else(|| invalid(key))
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, Error> {
    field(value, key)?.as_str().ok_or_else(|| invalid(key))
}

fn flag(value: &Value, key: &str) -> Result<bool, Error> {
    field(value, key)?.as_bool().ok_or_else(|| invalid(key))
}

/// `rtt_limit_ms`: null, or 1 to the RTT ceiling of a route (NL-23).
fn rtt_limit(value: &Value) -> Result<Option<u32>, Error> {
    let ceiling = (PATH_RTT_CEILING_SECONDS * 1000.0) as u32;
    match field(value, "rtt_limit_ms")? {
        Value::Null => Ok(None),
        _ => match integer::<u32>(value, "rtt_limit_ms")? {
            ms if (1..=ceiling).contains(&ms) => Ok(Some(ms)),
            _ => Err(invalid("rtt_limit_ms")),
        },
    }
}

fn uuid(value: &Value, key: &str) -> Result<[u8; 16], Error> {
    parse_uuid(text(value, key)?).filter(|uuid| *uuid != [0; 16]).ok_or_else(|| invalid(key))
}

fn optional_uuid(value: &Value, key: &str) -> Result<Option<[u8; 16]>, Error> {
    match field(value, key)? {
        Value::Null => Ok(None),
        _ => uuid(value, key).map(Some),
    }
}

fn hex(value: &Value, key: &str) -> Result<Vec<u8>, Error> {
    let digits = text(value, key)?;
    if digits.len() % 2 != 0 || !digits.is_ascii() {
        return Err(invalid(key));
    }
    (0..digits.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&digits[index..index + 2], 16).map_err(|_| invalid(key)))
        .collect()
}

/// Has `raw` a whole header and as much body as its Content-Length names?
fn complete(raw: &[u8]) -> bool {
    let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let length = head.split("\r\n").find_map(|line| line.strip_prefix("content-length:"));
    length.and_then(|value| value.trim().parse::<usize>().ok()).is_some_and(|length| raw.len() >= end + 4 + length)
}

/// Split an HTTP/1.1 reply into its status and its JSON body.
pub fn parse_reply(raw: &[u8]) -> Result<(u16, Value), Error> {
    let end = raw.windows(4).position(|window| window == b"\r\n\r\n").ok_or_else(|| invalid("no header end"))?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| invalid("header is not text"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next().is_some_and(|version| version.starts_with("HTTP/1.")) {
        return Err(invalid("not an HTTP/1 reply"));
    }
    let status: u16 = parts.next().and_then(|code| code.parse().ok()).ok_or_else(|| invalid("status"))?;
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(|| invalid("header line"))?;
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim());
        if name == "content-length" {
            length = Some(value.parse::<usize>().map_err(|_| invalid("content-length"))?);
        } else if name == "transfer-encoding" {
            return Err(invalid("transfer-encoding"));
        }
    }
    let body = &raw[end + 4..];
    let body = match length {
        Some(length) if body.len() < length => return Err(invalid("short body")),
        Some(length) => &body[..length],
        None => body,
    };
    let value: Value = serde_json::from_slice(body).map_err(|_| invalid("body is not JSON"))?;
    if !value.is_object() {
        return Err(invalid("body is not a JSON object"));
    }
    Ok((status, value))
}

impl Client {
    pub fn new(authority: SocketAddrV4, source: Ipv4Addr, node: [u8; 16]) -> Client {
        Client { authority, source, node }
    }

    /// One call: the JSON reply of a 2xx status, or the error.
    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, Error> {
        let unreachable = |error: std::io::Error| Error::Unreachable(error.to_string());
        let timeout_ms = TIMEOUT.as_millis() as i32;
        let mut stream =
            sys::connect_from(SocketAddrV4::new(self.source, 0), self.authority, timeout_ms).map_err(unreachable)?;
        stream.set_nonblocking(false).map_err(unreachable)?;
        stream.set_read_timeout(Some(TIMEOUT)).map_err(unreachable)?;
        stream.set_write_timeout(Some(TIMEOUT)).map_err(unreachable)?;
        let payload = body.map(|value| value.to_string()).unwrap_or_default();
        let mut request =
            format!("{method} {PREFIX}{path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n", self.authority);
        if body.is_some() {
            request += &format!("Content-Type: application/json\r\nContent-Length: {}\r\n", payload.len());
        }
        request += "\r\n";
        request += &payload;
        stream.write_all(request.as_bytes()).map_err(unreachable)?;
        // Read to the end of the body that Content-Length names, or else to the end of the
        // stream: a server may keep the connection open after the reply.
        let mut reply = Vec::new();
        let mut chunk = [0u8; 4096];
        while !complete(&reply) {
            let count = stream.read(&mut chunk).map_err(unreachable)?;
            if count == 0 {
                break;
            }
            reply.extend_from_slice(&chunk[..count]);
            if reply.len() > MAX_REPLY {
                return Err(invalid("reply too large"));
            }
        }
        let (status, value) = parse_reply(&reply)?;
        if !(200..300).contains(&status) {
            let message = value.get("error").and_then(Value::as_str).unwrap_or_default().to_string();
            return Err(Error::Refused { status, message });
        }
        Ok(value)
    }

    fn node_path(&self, operation: &str) -> String {
        format!("/nodes/{}/{operation}", format_uuid(&self.node))
    }

    /// Record this process start; `listen_port` is None for a NAT node.
    pub fn register(&self, epoch: u32, listen_port: Option<u16>, features: u32) -> Result<(), Error> {
        let body = json!({"epoch": epoch, "listen_port": listen_port, "features": features});
        self.call("POST", &self.node_path("register"), Some(&body)).map(drop)
    }

    /// A heartbeat with the channel report: the last `PING` round trip of each active
    /// channel, in microseconds (NL-10). It replaces the node's previous report.
    pub fn heartbeat(&self, epoch: u32, channels: &[([u8; 16], u32)]) -> Result<(), Error> {
        let report: Vec<Value> = (channels.iter().take(CHANNEL_REPORTS))
            .map(|(node, rtt_us)| json!({"node": format_uuid(node), "rtt_us": rtt_us}))
            .collect();
        let body = json!({"epoch": epoch, "channels": report});
        self.call("POST", &self.node_path("heartbeat"), Some(&body)).map(drop)
    }

    pub fn grant_keys(&self) -> Result<Vec<PublishedKey>, Error> {
        let reply = self.call("GET", "/grant-keys", None)?;
        let items = field(&reply, "keys")?.as_array().ok_or_else(|| invalid("keys"))?;
        items
            .iter()
            .map(|item| {
                let key_id = hex(item, "key_id")?.try_into().map_err(|_| invalid("key_id"))?;
                let public_key = hex(item, "public_key")?.try_into().map_err(|_| invalid("public_key"))?;
                PublishedKey::new(key_id, public_key, seconds(item, "not_before")?, seconds(item, "not_after")?)
                    .map_err(Error::Invalid)
            })
            .collect()
    }

    /// The nodes this node must hold channels to: those that share a live binding with it,
    /// and this node's own WireGuard keys.
    pub fn peers(&self) -> Result<PeerList, Error> {
        let reply = self.call("GET", &self.node_path("peers"), None)?;
        let items = field(&reply, "peers")?.as_array().ok_or_else(|| invalid("peers"))?;
        let peers = items
            .iter()
            .map(|item| {
                let address = text(item, "address")?.parse().map_err(|_| invalid("address"))?;
                let port = match field(item, "port")? {
                    Value::Null => None,
                    _ => Some(integer(item, "port")?),
                };
                let wireguard = match (keys(item)?, field(item, "wg_endpoint")?) {
                    (None, Value::Null) => None,
                    (None, _) => return Err(invalid("wg_endpoint")),
                    (Some(keys), endpoint) => {
                        let endpoint = match endpoint {
                            Value::Null => None,
                            _ => Some(text(item, "wg_endpoint")?.to_string()),
                        };
                        if endpoint.as_deref().is_some_and(|endpoint| !valid_endpoint(endpoint)) {
                            return Err(invalid("wg_endpoint"));
                        }
                        Some(WireGuard { keys, endpoint })
                    }
                };
                Ok(Listed { peer: Peer { node: uuid(item, "node")?, address, port }, wireguard })
            })
            .collect::<Result<_, Error>>()?;
        Ok(PeerList { peers, own: keys(&reply)? })
    }

    /// This node's cross-site bindings as the gateway node.
    pub fn bindings(&self) -> Result<Vec<RemoteBinding>, Error> {
        let reply = self.call("GET", &self.node_path("bindings"), None)?;
        let items = field(&reply, "bindings")?.as_array().ok_or_else(|| invalid("bindings"))?;
        items
            .iter()
            .map(|item| {
                let transit_node = optional_uuid(item, "transit_node")?;
                let descriptor = RouteDescriptor {
                    gateway_node: self.node,
                    gateway_line: uuid(item, "gateway_line")?,
                    gateway_wire_id: integer(item, "gateway_wire_id")?,
                    sim_node: uuid(item, "sim_node")?,
                    sim_source: uuid(item, "sim_source")?,
                    sim_wire_id: integer(item, "sim_wire_id")?,
                    source_kind: integer(item, "source_kind")?,
                    transit_node,
                };
                descriptor.validate().map_err(|error| Error::Invalid(format!("descriptor: {error:?}")))?;
                let candidates =
                    field(item, "transit_candidates")?.as_array().ok_or_else(|| invalid("transit_candidates"))?;
                let transit_candidates = (candidates.iter())
                    .map(|node| node.as_str().and_then(parse_uuid).ok_or_else(|| invalid("transit_candidates")))
                    .collect::<Result<Vec<[u8; 16]>, Error>>()?;
                // The current transit node is a candidate; no candidate repeats or is an end.
                let ends = [descriptor.gateway_node, descriptor.sim_node, [0; 16]];
                if transit_candidates.len() > TRANSIT_CANDIDATES
                    || (transit_candidates.iter().enumerate())
                        .any(|(index, node)| ends.contains(node) || transit_candidates[..index].contains(node))
                    || transit_node.map_or(!transit_candidates.is_empty(), |node| !transit_candidates.contains(&node))
                {
                    return Err(invalid("transit_candidates"));
                }
                let route_id: u64 = integer(item, "route_id")?;
                if route_id == 0 {
                    return Err(invalid("route_id"));
                }
                Ok(RemoteBinding {
                    route_id,
                    name: text(item, "name")?.to_string(),
                    descriptor,
                    ghsfvt_long: flag(item, "ghsfvt_long")?,
                    require_bank_atr: flag(item, "require_bank_atr")?,
                    rtt_limit_ms: rtt_limit(item)?,
                    transit_candidates,
                })
            })
            .collect()
    }

    /// Ask for the next generation of `route_id` and its grant.
    pub fn open(&self, route_id: u64, epoch: u32) -> Result<Opened, Error> {
        let reply = self.call("POST", &format!("/bindings/{route_id}/open"), Some(&json!({"epoch": epoch})))?;
        granted(&reply, route_id, None)
    }

    /// Report leg records (NL-27, NL-40): the records the authority took, and the indexes
    /// of those it refused, each with its reason.
    pub fn report_legs(&self, epoch: u32, legs: &[Value]) -> Result<Reported, Error> {
        let body = json!({"epoch": epoch, "legs": legs});
        let reply = self.call("POST", &self.node_path("legs"), Some(&body))?;
        let accepted = field(&reply, "accepted")?.as_u64().ok_or_else(|| invalid("accepted"))?;
        let items = field(&reply, "refused")?.as_array().ok_or_else(|| invalid("refused"))?;
        let refused = (items.iter())
            .map(|item| {
                let index = item.get("index").and_then(Value::as_u64).filter(|index| *index < legs.len() as u64);
                let error = item.get("error").and_then(Value::as_str);
                match (index, error) {
                    (Some(index), Some(error)) => Ok((index as usize, error.to_string())),
                    _ => Err(invalid("refused leg record")),
                }
            })
            .collect::<Result<Vec<_>, Error>>()?;
        if accepted + refused.len() as u64 != legs.len() as u64 {
            return Err(invalid("leg report counts"));
        }
        Ok(Reported { accepted, refused })
    }

    /// Ask for a renewed grant of `route_id` at its current `generation` (NL-22).
    pub fn renew(&self, route_id: u64, generation: u32, epoch: u32) -> Result<Opened, Error> {
        let body = json!({"epoch": epoch, "generation": generation});
        let reply = self.call("POST", &format!("/bindings/{route_id}/grant"), Some(&body))?;
        granted(&reply, route_id, Some(generation))
    }
}

/// The authority's answer to a leg report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reported {
    pub accepted: u64,
    /// The refused records, by their index in the report, with the reason.
    pub refused: Vec<(usize, String)>,
}

/// A grant reply for `route_id`, and for `generation` when it is known.
fn granted(reply: &Value, route_id: u64, generation: Option<u32>) -> Result<Opened, Error> {
    let opened = Opened {
        route_id: integer(reply, "route_id")?,
        generation: integer(reply, "generation")?,
        not_after: seconds(reply, "not_after")?,
        transit_node: optional_uuid(reply, "transit_node")?,
        grant: hex(reply, "grant")?,
    };
    if opened.route_id != route_id
        || opened.generation == 0
        || generation.is_some_and(|generation| generation != opened.generation)
        || opened.grant.len() != SIZE
    {
        return Err(invalid("grant"));
    }
    Ok(opened)
}
