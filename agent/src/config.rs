//! The agent's configuration file.
//!
//! The file holds the credential table, the peers, and the bindings that this node opens
//! or accepts. With `authority` set, the authority holds the cross-site bindings and signs
//! their grants (NL-17, NL-27); without it the file plays the authority's part for a lab.
//! It is plain text: `key = value` lines, `#` comment lines, and sections that start with
//! `[peer]`, `[endpoint]`, `[binding]` or `[card]` and may repeat. A value runs to the end
//! of its line, so a password may hold `#` or `=`. Every error names its line.
//!
//! Top level:
//!
//! | Key | Meaning |
//! |---|---|
//! | `node` | This node's UUID (required) |
//! | `epoch_file` | Where the node epoch is kept (required, NL-19) |
//! | `device_networks` | IPv4 addresses and networks that devices may connect from (required) |
//! | `device_host` | Address the device sockets bind to; default `0.0.0.0` |
//! | `transports` | `name:port` pairs; default all four transports on their standard ports |
//! | `connection_limit` | Open device connections; default 256 |
//! | `tunnel_address` | This node's WireGuard address; required with peers, `listen` or `authority` |
//! | `listen` | Node Link listen port; makes the node `public` |
//! | `ping_interval`, `silence_limit`, `hello_timeout`, `redial` | Channel timers in seconds |
//! | `authority` | The authority's tunnel address and port, `address:port` |
//! | `authority_interval` | Seconds between heartbeats and refreshes of keys, bindings and peers; default 30. Above 120 the authority's transit selection finds no fresh channel report from this node |
//! | `wireguard_peers` | With `authority`: the file to write the WireGuard peers of the authority's peer list to, for `--wireguard-apply` |
//!
//! `[peer]`, without an authority only: `node`, `address` (its tunnel address) and, for a
//! public peer, `port`. With an authority the peers come from the authority (NL-27).
//! `[endpoint]`: one device credential: `generation`, `device_id`, `ordinal` (default 1),
//! `role` (`line` or `bank`), `wire_id`, `transport`, `password`, `key` (required for the
//! RC4 transports), `source_ip` (optional), `smbt32` (default false).
//! `[binding]`: a route this node owns: `id`, `line_wire`, `bank_wire`, `ghsfvt_long`,
//! `require_bank_atr`, `restart_after_peer` (all three default false), and `rtt_limit_ms`
//! (optional, 1 to 2000: the highest path RTT of a remote bank slot's card leg, NL-23).
//! Without an authority, a bank slot on another node also takes `sim_node`, `route_id` and
//! `grant`.
//! `[card]`, without an authority only: a card leg this node accepts for one of its bank
//! slots: `gateway_node`, `bank_wire`, `grant`, `ghsfvt_long`, `require_bank_atr`.
//!
//! Without an authority a grant is shared text: the card device end accepts an `OPEN`
//! whose gateway node, bank wire id and grant match a `[card]` section.

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::str::FromStr;

use crate::admission::{Endpoint, Registry};
use crate::channel::{self, Peer};
use crate::node_link::MAX_GRANT;
use crate::relay::{Binding, Profile, PATH_RTT_CEILING_SECONDS};
use crate::server::{self, DeviceNetworks};
use crate::transport::Transport;
use crate::wire::{BANK, MODULE};

/// A route this node owns. `sim_node`, `route_id` and `grant` are set when the bank slot is
/// on another node.
#[derive(Debug, Clone)]
pub struct StaticBinding {
    pub binding: Binding,
    pub remote: Option<RemoteLeg>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteLeg {
    pub sim_node: [u8; 16],
    pub route_id: u64,
    pub grant: Vec<u8>,
}

/// A card leg this node accepts for one of its bank slots.
#[derive(Debug, Clone)]
pub struct CardRule {
    pub gateway_node: [u8; 16],
    pub bank_wire: u32,
    pub grant: Vec<u8>,
    pub profile: Profile,
}

/// The authority's control plane (NL-27).
#[derive(Debug, Clone, PartialEq)]
pub struct AuthoritySettings {
    pub address: SocketAddrV4,
    /// This node's tunnel address, the source of every call.
    pub source: Ipv4Addr,
    /// Seconds between heartbeats and refreshes of keys and bindings.
    pub interval: f64,
    /// Where to write the WireGuard peers of the authority's peer list, for root to apply.
    pub wireguard_peers: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub node: [u8; 16],
    pub epoch_file: PathBuf,
    pub devices: server::Settings,
    /// None when the node has neither peers nor a listen port.
    pub channels: Option<channel::Settings>,
    pub registry: Registry,
    /// Device ids of SMBT32 banks.
    pub smbt32: HashSet<String>,
    pub bindings: Vec<StaticBinding>,
    pub cards: Vec<CardRule>,
    pub authority: Option<AuthoritySettings>,
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path).map_err(|error| format!("cannot read the file: {error}"))?;
        parse(&text)
    }
}

/// A UUID in its usual text form, 32 hex digits with optional dashes.
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let digits: String = text.chars().filter(|&c| c != '-').collect();
    if digits.len() != 32 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(bytes)
}

pub fn format_uuid(bytes: &[u8; 16]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

fn at(line: usize, message: impl std::fmt::Display) -> String {
    format!("line {line}: {message}")
}

struct Section {
    kind: String,
    line: usize,
    values: BTreeMap<String, (String, usize)>,
}

impl Section {
    fn take(&mut self, key: &str) -> Option<(String, usize)> {
        self.values.remove(key)
    }

    fn required(&mut self, key: &str) -> Result<(String, usize), String> {
        let name = if self.kind.is_empty() { "the top level".to_string() } else { format!("[{}]", self.kind) };
        self.take(key).ok_or_else(|| at(self.line, format!("{name} needs `{key}`")))
    }

    fn value<T: FromStr>(&mut self, key: &str) -> Result<Option<T>, String> {
        match self.take(key) {
            None => Ok(None),
            Some((text, line)) => text.parse().map(Some).map_err(|_| at(line, format!("`{key}` is not valid: {text}"))),
        }
    }

    fn number<T: FromStr>(&mut self, key: &str) -> Result<T, String> {
        let (text, line) = self.required(key)?;
        text.parse().map_err(|_| at(line, format!("`{key}` is not valid: {text}")))
    }

    fn flag(&mut self, key: &str) -> Result<bool, String> {
        match self.take(key) {
            None => Ok(false),
            Some((text, line)) => match text.as_str() {
                "true" | "yes" => Ok(true),
                "false" | "no" => Ok(false),
                _ => Err(at(line, format!("`{key}` must be true or false"))),
            },
        }
    }

    fn uuid(&mut self, key: &str) -> Result<[u8; 16], String> {
        let (text, line) = self.required(key)?;
        match parse_uuid(&text) {
            Some(uuid) if uuid != [0; 16] => Ok(uuid),
            _ => Err(at(line, format!("`{key}` is not a node UUID: {text}"))),
        }
    }

    /// `rtt_limit_ms`, optional: 1 to the RTT ceiling of a route (NL-23).
    fn rtt_limit(&mut self) -> Result<Option<u32>, String> {
        let line = self.values.get("rtt_limit_ms").map(|(_, line)| *line);
        let ceiling = (PATH_RTT_CEILING_SECONDS * 1000.0) as u32;
        match self.value::<u32>("rtt_limit_ms")? {
            Some(ms) if ms == 0 || ms > ceiling => {
                Err(at(line.unwrap(), format!("`rtt_limit_ms` must be 1 to {ceiling}")))
            }
            limit => Ok(limit),
        }
    }

    fn grant(&mut self) -> Result<Vec<u8>, String> {
        let (text, line) = self.required("grant")?;
        if text.is_empty() || text.len() > MAX_GRANT {
            return Err(at(line, format!("`grant` must hold 1 to {MAX_GRANT} bytes")));
        }
        Ok(text.into_bytes())
    }

    fn finish(self) -> Result<(), String> {
        match self.values.into_iter().min_by_key(|(_, (_, line))| *line) {
            Some((key, (_, line))) => Err(at(line, format!("unknown key `{key}`"))),
            None => Ok(()),
        }
    }
}

fn sections(text: &str) -> Result<Vec<Section>, String> {
    let mut sections = vec![Section { kind: String::new(), line: 1, values: BTreeMap::new() }];
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let content = raw.trim();
        if content.is_empty() || content.starts_with('#') {
            continue;
        }
        if let Some(kind) = content.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            if !matches!(kind, "peer" | "endpoint" | "binding" | "card") {
                return Err(at(line, format!("unknown section [{kind}]")));
            }
            sections.push(Section { kind: kind.to_string(), line, values: BTreeMap::new() });
            continue;
        }
        let Some((key, value)) = content.split_once('=') else {
            return Err(at(line, "expected `key = value`"));
        };
        let (key, value) = (key.trim(), value.trim());
        let section = sections.last_mut().unwrap();
        if section.values.insert(key.to_string(), (value.to_string(), line)).is_some() {
            return Err(at(line, format!("`{key}` appears twice in this section")));
        }
    }
    Ok(sections)
}

fn transports(text: &str, line: usize) -> Result<Vec<(Transport, u16)>, String> {
    let mut ports = Vec::new();
    for item in text.split(',').map(str::trim) {
        let parsed = item.split_once(':').and_then(|(name, port)| Some((Transport::parse(name)?, port.parse().ok()?)));
        let Some((mode, port)) = parsed else {
            return Err(at(line, format!("`transports` expects name:port pairs, not {item}")));
        };
        if ports.iter().any(|(other, _)| *other == mode) {
            return Err(at(line, format!("`transports` names {} twice", mode.name())));
        }
        ports.push((mode, port));
    }
    Ok(ports)
}

fn endpoint(section: &mut Section) -> Result<(Endpoint, bool), String> {
    let generation = section.required("generation")?.0;
    let device_id = section.required("device_id")?.0;
    let ordinal = section.value("ordinal")?.unwrap_or(1);
    let (role, line) = section.required("role")?;
    let role = match role.as_str() {
        "line" => MODULE,
        "bank" => BANK,
        _ => return Err(at(line, "`role` must be line or bank")),
    };
    let wire_id = section.number("wire_id")?;
    let (name, line) = section.required("transport")?;
    let transport = Transport::parse(&name).ok_or_else(|| at(line, format!("unknown transport {name}")))?;
    let password = section.required("password")?.0;
    let key = section.take("key");
    if matches!(transport, Transport::UdpRc4 | Transport::TcpRc4)
        && key.as_ref().map_or(true, |(key, _)| key.is_empty())
    {
        return Err(at(section.line, format!("an {} endpoint needs `key`", transport.name())));
    }
    let source_ip = match section.take("source_ip") {
        None => None,
        Some((text, line)) => {
            text.parse::<Ipv4Addr>().map_err(|_| at(line, format!("`source_ip` is not an IPv4 address: {text}")))?;
            Some(text)
        }
    };
    let smbt32 = section.flag("smbt32")?;
    let key = key.map(|(key, _)| key).unwrap_or_default();
    let credentials = Some((password.into_bytes(), key.into_bytes()));
    Ok((Endpoint { generation, device_id, ordinal, role, wire_id, transport, source_ip, credentials }, smbt32))
}

pub fn parse(text: &str) -> Result<Config, String> {
    let mut sections = sections(text)?.into_iter();
    let mut top = sections.next().unwrap();
    let node = top.uuid("node")?;
    let epoch_file = PathBuf::from(top.required("epoch_file")?.0);
    let (networks, line) = top.required("device_networks")?;
    let allowed = DeviceNetworks::parse(&networks).map_err(|error| at(line, error))?;
    let host = top.value("device_host")?.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let mut devices = server::Settings::new(host, allowed);
    if let Some((text, line)) = top.take("transports") {
        devices.ports = transports(&text, line)?;
    }
    if let Some(limit) = top.value("connection_limit")? {
        devices.connection_limit = limit;
    }
    let tunnel: Option<Ipv4Addr> = top.value("tunnel_address")?;
    let listen: Option<u16> = top.value("listen")?;
    let mut channels = channel::Settings::new(node, tunnel.unwrap_or(Ipv4Addr::UNSPECIFIED), listen);
    for (key, slot) in [
        ("ping_interval", &mut channels.ping_interval),
        ("silence_limit", &mut channels.silence_limit),
        ("hello_timeout", &mut channels.hello_timeout),
        ("redial", &mut channels.redial),
    ] {
        if let Some(value) = top.value::<f64>(key)? {
            *slot = value;
        }
    }
    let mut authority = match top.take("authority") {
        None => None,
        Some((text, line)) => {
            let address =
                text.parse().map_err(|_| at(line, format!("`authority` expects address:port, not {text}")))?;
            let Some(source) = tunnel else {
                return Err(at(line, "`authority` needs `tunnel_address`"));
            };
            Some(AuthoritySettings { address, source, interval: 30.0, wireguard_peers: None })
        }
    };
    if let Some((text, line)) = top.take("authority_interval") {
        let interval: f64 = text.parse().map_err(|_| at(line, format!("`authority_interval` is not valid: {text}")))?;
        let Some(settings) = authority.as_mut().filter(|_| interval.is_finite() && interval >= 1.0) else {
            return Err(at(line, "`authority_interval` needs `authority` and at least 1 second"));
        };
        settings.interval = interval;
    }
    if let Some((text, line)) = top.take("wireguard_peers") {
        let path = PathBuf::from(&text);
        let Some(settings) = authority.as_mut().filter(|_| path.is_absolute() && path.file_name().is_some()) else {
            return Err(at(line, "`wireguard_peers` needs `authority` and an absolute file path"));
        };
        settings.wireguard_peers = Some(path);
    }
    top.finish()?;

    let mut registry = Registry { endpoints: Vec::new() };
    let (mut smbt32, mut bindings, mut cards) = (HashSet::new(), Vec::new(), Vec::new());
    let mut wires = Vec::new();
    for mut section in sections {
        let line = section.line;
        match section.kind.as_str() {
            "peer" if authority.is_some() => {
                return Err(at(line, "with an authority, peers come from the authority"));
            }
            "peer" => {
                let node = section.uuid("node")?;
                let address = section.number("address")?;
                let port = section.value("port")?;
                channels.peers.push(Peer { node, address, port });
            }
            "endpoint" => {
                let (endpoint, is_smbt32) = endpoint(&mut section)?;
                if registry.endpoints.iter().any(|other| other.generation == endpoint.generation) {
                    return Err(at(line, format!("generation {} appears twice", endpoint.generation)));
                }
                if is_smbt32 {
                    smbt32.insert(endpoint.device_id.clone());
                }
                registry.endpoints.push(endpoint);
            }
            "binding" => {
                let id = section.required("id")?.0;
                let line_wire = section.number("line_wire")?;
                let bank_wire = section.number("bank_wire")?;
                let binding = Binding {
                    id,
                    line_wire,
                    bank_wire,
                    ghsfvt_long: section.flag("ghsfvt_long")?,
                    require_bank_atr: section.flag("require_bank_atr")?,
                    restart_after_peer: section.flag("restart_after_peer")?,
                    authorized: true,
                    remote: None,
                    rtt_limit_ms: section.rtt_limit()?,
                };
                let remote = match section.take("sim_node") {
                    None => None,
                    Some((_, line)) if authority.is_some() => {
                        return Err(at(line, "with an authority, cross-site bindings come from the authority"));
                    }
                    Some((text, line)) => {
                        let sim_node = parse_uuid(&text)
                            .filter(|uuid| *uuid != [0; 16])
                            .ok_or_else(|| at(line, format!("`sim_node` is not a node UUID: {text}")))?;
                        let route_id: u64 = section.number("route_id")?;
                        if route_id == 0 {
                            return Err(at(line, "`route_id` must not be 0"));
                        }
                        Some(RemoteLeg { sim_node, route_id, grant: section.grant()? })
                    }
                };
                wires.push((line, binding.line_wire, remote.is_none().then_some(binding.bank_wire)));
                bindings.push((line, StaticBinding { binding, remote }));
            }
            "card" if authority.is_some() => {
                return Err(at(line, "with an authority, card legs are accepted by their signed grants"));
            }
            "card" => {
                let gateway_node = section.uuid("gateway_node")?;
                let bank_wire = section.number("bank_wire")?;
                let grant = section.grant()?;
                let profile = Profile {
                    ghsfvt_long: section.flag("ghsfvt_long")?,
                    require_bank_atr: section.flag("require_bank_atr")?,
                };
                wires.push((line, 0, Some(bank_wire)));
                cards.push((line, CardRule { gateway_node, bank_wire, grant, profile }));
            }
            _ => unreachable!("sections() admits these kinds only"),
        }
        section.finish()?;
    }

    let has = |role: u16, wire: u32| registry.endpoints.iter().any(|item| item.role == role && item.wire_id == wire);
    for (line, line_wire, bank_wire) in wires {
        if line_wire != 0 && !has(MODULE, line_wire) {
            return Err(at(line, format!("no line endpoint has wire id {line_wire}")));
        }
        if let Some(bank_wire) = bank_wire.filter(|&wire| !has(BANK, wire)) {
            return Err(at(line, format!("no bank endpoint has wire id {bank_wire}")));
        }
    }
    let peers: Vec<[u8; 16]> = channels.peers.iter().map(|peer| peer.node).collect();
    let (mut ids, mut routes) = (HashSet::new(), HashSet::new());
    for (line, item) in &bindings {
        if !ids.insert(item.binding.id.clone()) {
            return Err(at(*line, format!("binding {} appears twice", item.binding.id)));
        }
        if let Some(remote) = &item.remote {
            if !peers.contains(&remote.sim_node) {
                return Err(at(*line, "`sim_node` is not a configured peer"));
            }
            if !routes.insert(remote.route_id) {
                return Err(at(*line, format!("route_id {} appears twice", remote.route_id)));
            }
        }
    }
    for (line, card) in &cards {
        if !peers.contains(&card.gateway_node) {
            return Err(at(*line, "`gateway_node` is not a configured peer"));
        }
    }
    let channels = if channels.peers.is_empty() && listen.is_none() && authority.is_none() {
        None
    } else {
        if tunnel.is_none() {
            return Err("peers and `listen` need `tunnel_address`".into());
        }
        channels.validate().map_err(|error| format!("Node Link: {error}"))?;
        Some(channels)
    };
    Ok(Config {
        node,
        epoch_file,
        devices,
        channels,
        registry,
        smbt32,
        bindings: bindings.into_iter().map(|(_, item)| item).collect(),
        cards: cards.into_iter().map(|(_, item)| item).collect(),
        authority,
    })
}
