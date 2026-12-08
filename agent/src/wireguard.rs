//! WireGuard peers from the authority's peer list (NL-12, NL-27).
//!
//! The agent holds no WireGuard key and no capability. With `wireguard_peers` set, it
//! writes the `[Peer]` sections of the nodes the authority lists to that file (`render`,
//! `write_peers`): each peer's public key, its tunnel address as the only allowed IP, its
//! underlay endpoint when it has one, and a keepalive when this node is NAT and the peer is
//! not. A node's tunnel address is how channels and the authority know it, so the peer that
//! may send from that address must be the node's own key and nothing wider.
//!
//! Root applies the file with `opengoip-agent --wireguard-apply` (`Apply`), which a systemd
//! path unit runs when the file changes. It trusts the file no more than the agent that
//! wrote it: only `[Peer]` sections with a public key, one `/32` inside the tunnel network,
//! an optional endpoint and keepalive, no key or address that the base configuration
//! already has, and no more than `PEER_LIMIT` peers. It joins the base configuration, an
//! operator's `wg-quick` file without its `wg-quick` keys, with the checked peers and runs
//! `wg syncconf`, so that peers the authority no longer lists go and the interface, its
//! private key and the authority's own peer stay as the base sets them.
//!
//! A node's key changes by a scheduled switch (NL-12): the authority lists the next key and
//! the switch time, and from that time the agent writes the next key for that peer. For the
//! node itself the file names, in an `[Interface]` section, the public key the interface must
//! hold now; root chooses between the base private key and the next private key the
//! operator placed beside the base (`--next-key`) by that public key, and refuses one it
//! does not hold.

use std::collections::HashSet;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::authority::Listed;
use crate::config::format_uuid;

/// The keepalive a NAT node keeps toward a peer with an endpoint, below common NAT timeouts.
pub const KEEPALIVE_SECONDS: u16 = 25;
/// The most peers a peers file may hold.
pub const PEER_LIMIT: usize = 256;
/// Keys of a `wg-quick` interface section that `wg` itself does not take.
const WG_QUICK_KEYS: [&str; 8] = ["address", "dns", "mtu", "table", "preup", "postup", "predown", "postdown"];
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value =
            chunk.iter().enumerate().fold(0u32, |value, (index, byte)| value | u32::from(*byte) << (16 - 8 * index));
        for index in 0..4 {
            if index <= chunk.len() {
                text.push(ALPHABET[(value >> (18 - 6 * index) & 63) as usize] as char);
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// Standard base64 with padding, in its one canonical spelling; None for anything else.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 != 0 {
        return None;
    }
    let digits = text.trim_end_matches('=');
    if text.len() - digits.len() > 2 {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let (mut value, mut bits) = (0u32, 0);
    for symbol in digits.bytes() {
        let digit = ALPHABET.iter().position(|&letter| letter == symbol)? as u32;
        (value, bits) = (value << 6 | digit, bits + 6);
        if bits >= 8 {
            bits -= 8;
            bytes.push((value >> bits) as u8);
        }
    }
    (base64_encode(&bytes) == text).then_some(bytes)
}

/// A WireGuard public key as `wg` prints it: 32 bytes in base64.
pub fn parse_key(text: &str) -> Option<[u8; 32]> {
    base64_decode(text)?.try_into().ok()
}

/// A peer's underlay endpoint, `host:port`: an IPv4 address or a DNS name, or an IPv6
/// address in brackets, and a port from 1 to 65535.
pub fn valid_endpoint(text: &str) -> bool {
    let Some((host, port)) = text.rsplit_once(':') else { return false };
    if !port.bytes().all(|byte| byte.is_ascii_digit()) || port.starts_with('0') || port.parse::<u16>().is_err() {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= 253
        && !host.bytes().all(|byte| byte.is_ascii_digit() || byte == b'.')
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// The public key of a WireGuard private key, as `wg pubkey` derives it (X25519).
pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*private).to_bytes()
}

/// A scheduled switch to a node's next WireGuard key (NL-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switch {
    pub key: [u8; 32],
    /// Unix seconds; the next key is in force from then on.
    pub at: i64,
}

/// A node's WireGuard keys as the authority lists them: the key in force when the authority
/// answered, and a scheduled switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    pub public_key: [u8; 32],
    pub next: Option<Switch>,
}

impl Keys {
    /// The key in force at `now` (Unix seconds), by this node's clock.
    pub fn at(&self, now: i64) -> [u8; 32] {
        match self.next {
            Some(switch) if now >= switch.at => switch.key,
            _ => self.public_key,
        }
    }
}

/// A node's WireGuard identity as the authority lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireGuard {
    pub keys: Keys,
    /// The underlay `host:port` of a node that others reach directly; None for a NAT node.
    pub endpoint: Option<String>,
}

/// One WireGuard peer of this node, with the key in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgPeer {
    pub node: [u8; 16],
    pub address: Ipv4Addr,
    pub public_key: [u8; 32],
    pub endpoint: Option<String>,
}

/// Why a listed peer has no `[Peer]` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOut {
    /// The operator enrolled the node without a WireGuard key.
    NoKey,
    /// The peer is at this node's or the authority's tunnel address, which the base owns.
    ReservedAddress,
}

impl LeftOut {
    pub fn name(self) -> &'static str {
        match self {
            LeftOut::NoKey => "no_key",
            LeftOut::ReservedAddress => "reserved_address",
        }
    }
}

/// The WireGuard peers of the authority's peer list with their keys in force at `now`, and
/// the nodes left out with why.
pub fn select(listed: &[Listed], reserved: &[Ipv4Addr], now: i64) -> (Vec<WgPeer>, Vec<([u8; 16], LeftOut)>) {
    let (mut peers, mut left_out) = (Vec::new(), Vec::new());
    for item in listed {
        let (node, address) = (item.peer.node, item.peer.address);
        match &item.wireguard {
            None => left_out.push((node, LeftOut::NoKey)),
            Some(_) if reserved.contains(&address) => left_out.push((node, LeftOut::ReservedAddress)),
            Some(wireguard) => peers.push(WgPeer {
                node,
                address,
                public_key: wireguard.keys.at(now),
                endpoint: wireguard.endpoint.clone(),
            }),
        }
    }
    (peers, left_out)
}

/// The peers file: the public key this node's interface must hold now, when the operator
/// enrolled one, then one `[Peer]` section per peer, in address order. A NAT node (`nat`)
/// keeps every peer with an endpoint alive.
pub fn render(own: Option<&[u8; 32]>, peers: &[WgPeer], nat: bool) -> String {
    let mut peers: Vec<&WgPeer> = peers.iter().collect();
    peers.sort_by_key(|peer| peer.address);
    let mut text = String::from("# WireGuard peers from the OpenGoIP authority, written by opengoip-agent.\n");
    if let Some(key) = own {
        text.push_str(&format!(
            "\n[Interface]\n# the public key this node's interface holds now\nPublicKey = {}\n",
            base64_encode(key)
        ));
    }
    for peer in peers {
        text.push_str(&format!(
            "\n[Peer]\n# node {}\nPublicKey = {}\nAllowedIPs = {}/32\n",
            format_uuid(&peer.node),
            base64_encode(&peer.public_key),
            peer.address
        ));
        if let Some(endpoint) = &peer.endpoint {
            text.push_str(&format!("Endpoint = {endpoint}\n"));
            if nat {
                text.push_str(&format!("PersistentKeepalive = {KEEPALIVE_SECONDS}\n"));
            }
        }
    }
    text
}

/// Replace `path` with `text` in one step: a reader sees the old file or the new one.
pub fn write_peers(path: &Path, text: &str) -> std::io::Result<()> {
    let name = path.file_name().ok_or_else(|| std::io::Error::other("no file name"))?;
    let partial = path.with_file_name(format!(".{}.partial", name.to_string_lossy()));
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&partial)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&partial, path)
}

/// The agent's peers file: written again only when the peers changed.
pub struct PeerFile {
    pub path: PathBuf,
    /// This node is NAT: it keeps its peers with an endpoint alive.
    pub nat: bool,
    written: Option<String>,
}

impl PeerFile {
    pub fn new(path: PathBuf, nat: bool) -> PeerFile {
        PeerFile { path, nat, written: None }
    }

    /// Write `own` and `peers` unless the file already holds them; true when it was written.
    pub fn update(&mut self, own: Option<&[u8; 32]>, peers: &[WgPeer]) -> std::io::Result<bool> {
        let text = render(own, peers, self.nat);
        if self.written.as_deref() == Some(text.as_str()) {
            return Ok(false);
        }
        write_peers(&self.path, &text)?;
        self.written = Some(text);
        Ok(true)
    }
}

/// One `key = value` line of a WireGuard configuration, or a section header.
enum Line<'a> {
    Section(&'a str),
    Pair(String, &'a str),
    Blank,
}

fn lines(text: &str) -> impl Iterator<Item = (usize, &str, Result<Line<'_>, String>)> {
    text.lines().enumerate().map(|(index, raw)| {
        let line = raw.split('#').next().unwrap().trim();
        let parsed = if line.is_empty() {
            Ok(Line::Blank)
        } else if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            Ok(Line::Section(name))
        } else if let Some((key, value)) = line.split_once('=') {
            Ok(Line::Pair(key.trim().to_ascii_lowercase(), value.trim()))
        } else {
            Err(format!("line {}: expected `key = value`", index + 1))
        };
        (index + 1, raw, parsed)
    })
}

fn ipv4_network(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, length) = text.split_once('/')?;
    let length: u8 = length.parse().ok().filter(|length| *length <= 32)?;
    Some((address.parse().ok()?, length))
}

fn contains((network, length): (Ipv4Addr, u8), address: Ipv4Addr) -> bool {
    let mask = if length == 0 { 0 } else { u32::MAX << (32 - length) };
    u32::from(network) & mask == u32::from(address) & mask
}

/// What the base configuration already holds.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Base {
    /// The configuration without its `wg-quick` keys.
    pub text: String,
    pub keys: HashSet<[u8; 32]>,
    /// The interface's own addresses and every address the base peers allow, as written.
    pub addresses: HashSet<String>,
    /// The interface's private key, and where its line is in `text`.
    pub private_key: Option<([u8; 32], std::ops::Range<usize>)>,
}

/// The operator's base configuration, without the keys only `wg-quick` takes. A base that
/// `wg-quick` would save the running peers into is refused.
pub fn strip_base(text: &str) -> Result<Base, String> {
    let mut base = Base::default();
    let mut section = String::new();
    for (number, raw, parsed) in lines(text) {
        match parsed? {
            Line::Section(name) => section = name.to_ascii_lowercase(),
            Line::Pair(key, value) if section == "interface" && key == "saveconfig" => {
                if value.eq_ignore_ascii_case("true") {
                    return Err(format!(
                        "line {number}: SaveConfig = true would save the authority's peers into the base"
                    ));
                }
                continue;
            }
            Line::Pair(key, value) if section == "interface" && WG_QUICK_KEYS.contains(&key.as_str()) => {
                if key == "address" {
                    base.addresses.extend(value.split(',').map(|item| item.trim().to_string()));
                }
                continue;
            }
            Line::Pair(key, value) if section == "interface" && key == "privatekey" => {
                if base.private_key.is_some() {
                    return Err(format!("line {number}: PrivateKey appears twice"));
                }
                let private = parse_key(value).ok_or_else(|| format!("line {number}: not a private key"))?;
                let start = base.text.len();
                base.private_key = Some((private, start..start + raw.len() + 1));
            }
            Line::Pair(key, value) if section == "peer" && key == "publickey" => {
                base.keys.insert(parse_key(value).ok_or_else(|| format!("line {number}: not a public key"))?);
            }
            Line::Pair(key, value) if section == "peer" && key == "allowedips" => {
                base.addresses.extend(value.split(',').map(|item| item.trim().to_string()));
            }
            _ => {}
        }
        base.text.push_str(raw);
        base.text.push('\n');
    }
    Ok(base)
}

/// A checked `[Peer]` section of a peers file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedPeer {
    pub public_key: [u8; 32],
    pub address: Ipv4Addr,
    pub endpoint: Option<String>,
    pub keepalive: Option<u16>,
}

/// A `[Peer]` section while it is read: its first line and the keys so far.
#[derive(Default)]
struct Pending {
    line: usize,
    public_key: Option<[u8; 32]>,
    address: Option<Ipv4Addr>,
    endpoint: Option<String>,
    keepalive: Option<u16>,
}

/// A checked peers file: the public key the interface must hold now, if it names one, and
/// the peers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    pub interface_key: Option<[u8; 32]>,
    pub peers: Vec<CheckedPeer>,
}

impl Pending {
    fn finish(self, base: &Base, checked: &mut Checked) -> Result<(), String> {
        let (line, peers) = (self.line, &mut checked.peers);
        let (Some(public_key), Some(address)) = (self.public_key, self.address) else {
            return Err(format!("line {line}: a peer needs PublicKey and AllowedIPs"));
        };
        if base.keys.contains(&public_key)
            || checked.interface_key == Some(public_key)
            || peers.iter().any(|peer| peer.public_key == public_key)
        {
            return Err(format!("line {line}: the public key appears twice"));
        }
        let taken = [format!("{address}/32"), address.to_string()];
        if taken.iter().any(|text| base.addresses.contains(text)) || peers.iter().any(|peer| peer.address == address) {
            return Err(format!("line {line}: the address {address} appears twice"));
        }
        if peers.len() == PEER_LIMIT {
            return Err(format!("line {line}: more than {PEER_LIMIT} peers"));
        }
        peers.push(CheckedPeer { public_key, address, endpoint: self.endpoint, keepalive: self.keepalive });
        Ok(())
    }
}

/// Where a peers file is while it is read.
enum Place {
    Start,
    /// In the `[Interface]` section that comes first, if any.
    Interface(usize),
    Peer(Pending),
}

/// Check a peers file against the tunnel network and the base configuration: an optional
/// first `[Interface]` section with only the `PublicKey` the interface must hold now, then
/// `[Peer]` sections.
pub fn check_peers(text: &str, network: (Ipv4Addr, u8), base: &Base) -> Result<Checked, String> {
    let mut checked = Checked::default();
    let mut place = Place::Start;
    for (number, _, parsed) in lines(text) {
        let error = |message: &str| format!("line {number}: {message}");
        match parsed? {
            Line::Blank => {}
            Line::Section(name) if name.eq_ignore_ascii_case("interface") && matches!(place, Place::Start) => {
                place = Place::Interface(number);
            }
            Line::Section(name) if name.eq_ignore_ascii_case("peer") => {
                match std::mem::replace(&mut place, Place::Peer(Pending { line: number, ..Pending::default() })) {
                    Place::Peer(pending) => pending.finish(base, &mut checked)?,
                    Place::Interface(line) if checked.interface_key.is_none() => {
                        return Err(format!("line {line}: [Interface] needs PublicKey"))
                    }
                    _ => {}
                }
            }
            Line::Section(name) => {
                return Err(error(&format!(
                    "only one first [Interface] with PublicKey and [Peer] sections, not [{name}]"
                )))
            }
            Line::Pair(key, value) => {
                let peer = match &mut place {
                    Place::Peer(peer) => peer,
                    Place::Interface(_) if key == "publickey" && checked.interface_key.is_none() => {
                        checked.interface_key = Some(parse_key(value).ok_or_else(|| error("not a public key"))?);
                        continue;
                    }
                    Place::Interface(_) => {
                        return Err(error(&format!("`{key}` is not allowed in [Interface] or appears twice")))
                    }
                    Place::Start => return Err(error("a key outside a section")),
                };
                match key.as_str() {
                    "publickey" if peer.public_key.is_none() => {
                        peer.public_key = Some(parse_key(value).ok_or_else(|| error("not a public key"))?);
                    }
                    "allowedips" if peer.address.is_none() => {
                        let allowed = ipv4_network(value).filter(|(_, length)| *length == 32);
                        let address = allowed.map(|(address, _)| address).filter(|address| contains(network, *address));
                        peer.address =
                            Some(address.ok_or_else(|| error("AllowedIPs must be one /32 in the tunnel network"))?);
                    }
                    "endpoint" if peer.endpoint.is_none() => {
                        let endpoint = Some(value).filter(|value| valid_endpoint(value));
                        peer.endpoint = Some(endpoint.ok_or_else(|| error("not an endpoint"))?.to_string());
                    }
                    "persistentkeepalive" if peer.keepalive.is_none() => {
                        let seconds = value.parse().ok().filter(|seconds| *seconds > 0);
                        peer.keepalive = Some(seconds.ok_or_else(|| error("not a keepalive"))?);
                    }
                    _ => return Err(error(&format!("`{key}` is not allowed here or appears twice"))),
                }
            }
        }
    }
    match place {
        Place::Peer(pending) => pending.finish(base, &mut checked)?,
        Place::Interface(line) if checked.interface_key.is_none() => {
            return Err(format!("line {line}: [Interface] needs PublicKey"))
        }
        _ => {}
    }
    Ok(checked)
}

/// The base configuration, with `private_key` in place of its own when given, followed by
/// the checked peers, as `wg syncconf` takes it.
pub fn merge(base: &Base, private_key: Option<&[u8; 32]>, peers: &[CheckedPeer]) -> String {
    let mut text = base.text.clone();
    if let (Some(key), Some((_, line))) = (private_key, &base.private_key) {
        text.replace_range(line.clone(), &format!("PrivateKey = {}\n", base64_encode(key)));
    }
    for peer in peers {
        text.push_str(&format!(
            "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}/32\n",
            base64_encode(&peer.public_key),
            peer.address
        ));
        if let Some(endpoint) = &peer.endpoint {
            text.push_str(&format!("Endpoint = {endpoint}\n"));
        }
        if let Some(seconds) = peer.keepalive {
            text.push_str(&format!("PersistentKeepalive = {seconds}\n"));
        }
    }
    text
}

/// What `--wireguard-apply` works on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apply {
    pub interface: String,
    pub network: (Ipv4Addr, u8),
    pub base: PathBuf,
    pub peers: PathBuf,
    pub merged: PathBuf,
    pub wg: PathBuf,
    /// The next private key, as `wg genkey` writes it, readable by root only (NL-12).
    pub next_key: PathBuf,
}

pub const APPLY_USAGE: &str = "usage: opengoip-agent --wireguard-apply --interface NAME --network A.B.C.D/N \
     [--base PATH] [--peers PATH] [--merged PATH] [--wg PATH] [--next-key PATH]";

/// Which private key the interface holds after an apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    Base,
    Next,
}

impl Held {
    pub fn name(self) -> &'static str {
        match self {
            Held::Base => "base",
            Held::Next => "next",
        }
    }
}

/// What an apply set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub peers: usize,
    pub key: Held,
}

impl Apply {
    /// The options after `--wireguard-apply`.
    pub fn parse(args: impl Iterator<Item = String>) -> Result<Apply, String> {
        let (mut interface, mut network, mut base, mut peers, mut merged, mut wg, mut next_key) =
            (None, None, None, None, None, None, None);
        let mut args = args.peekable();
        while let Some(option) = args.next() {
            let value = args.next().ok_or_else(|| format!("{option} needs a value"))?;
            let slot = match option.as_str() {
                "--interface" => &mut interface,
                "--network" => &mut network,
                "--base" => &mut base,
                "--peers" => &mut peers,
                "--merged" => &mut merged,
                "--wg" => &mut wg,
                "--next-key" => &mut next_key,
                _ => return Err(format!("unknown option {option}")),
            };
            *slot = Some(value);
        }
        let interface = interface.ok_or("--interface is required")?;
        let valid = |byte: u8| byte.is_ascii_alphanumeric() || b"_=+.-".contains(&byte);
        if interface.is_empty() || interface.len() > 15 || !interface.bytes().all(valid) || interface.starts_with('.') {
            return Err(format!("not an interface name: {interface}"));
        }
        let network = network.ok_or("--network is required")?;
        let network = ipv4_network(&network).ok_or_else(|| format!("not an IPv4 network: {network}"))?;
        Ok(Apply {
            base: PathBuf::from(base.unwrap_or_else(|| format!("/etc/wireguard/{interface}.conf"))),
            peers: PathBuf::from(peers.unwrap_or_else(|| "/run/opengoip-agent/wg-peers.conf".into())),
            merged: PathBuf::from(merged.unwrap_or_else(|| format!("/run/opengoip-wireguard/{interface}.conf"))),
            wg: PathBuf::from(wg.unwrap_or_else(|| "wg".into())),
            next_key: PathBuf::from(next_key.unwrap_or_else(|| format!("/etc/wireguard/{interface}.next.key"))),
            network,
            interface,
        })
    }

    /// The private key whose public key is `wanted`: the base's, or the next one. A next
    /// private key that others may read is refused.
    pub fn choose_key(&self, base: &Base, wanted: Option<[u8; 32]>) -> Result<(Held, Option<[u8; 32]>), String> {
        let Some(wanted) = wanted else { return Ok((Held::Base, None)) };
        let Some((private, _)) = &base.private_key else {
            return Err(format!("{}: no PrivateKey for the interface key", self.base.display()));
        };
        if public_key(private) == wanted {
            return Ok((Held::Base, None));
        }
        let path = self.next_key.display();
        let refused =
            |why: String| format!("the interface key {} is not the base's and {path} {why}", base64_encode(&wanted));
        let metadata =
            std::fs::metadata(&self.next_key).map_err(|error| refused(format!("cannot be read: {error}")))?;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(format!("{path}: the next private key is readable by others"));
        }
        let text =
            std::fs::read_to_string(&self.next_key).map_err(|error| refused(format!("cannot be read: {error}")))?;
        let next = parse_key(text.trim()).ok_or_else(|| format!("{path}: not a private key"))?;
        if public_key(&next) != wanted {
            return Err(refused("does not hold it".into()));
        }
        Ok((Held::Next, Some(next)))
    }

    /// Check the peers file and set the interface to the base and those peers, with the
    /// private key the file names. None when there is no peers file yet: the interface keeps
    /// what it has.
    pub fn run(&self) -> Result<Option<Applied>, String> {
        let peers = match std::fs::read_to_string(&self.peers) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(format!("{}: {error}", self.peers.display())),
        };
        let base = std::fs::read_to_string(&self.base).map_err(|error| format!("{}: {error}", self.base.display()))?;
        let base = strip_base(&base).map_err(|error| format!("{}: {error}", self.base.display()))?;
        let checked =
            check_peers(&peers, self.network, &base).map_err(|error| format!("{}: {error}", self.peers.display()))?;
        let (held, private_key) = self.choose_key(&base, checked.interface_key)?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&self.merged)
            .map_err(|error| format!("{}: {error}", self.merged.display()))?;
        file.write_all(merge(&base, private_key.as_ref(), &checked.peers).as_bytes())
            .map_err(|error| format!("{}: {error}", self.merged.display()))?;
        drop(file);
        let status = Command::new(&self.wg)
            .arg("syncconf")
            .arg(&self.interface)
            .arg(&self.merged)
            .status()
            .map_err(|error| format!("{}: {error}", self.wg.display()))?;
        if !status.success() {
            return Err(format!("{} syncconf {}: {status}", self.wg.display(), self.interface));
        }
        Ok(Some(Applied { peers: checked.peers.len(), key: held }))
    }
}
