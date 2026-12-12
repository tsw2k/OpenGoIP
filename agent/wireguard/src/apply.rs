//! The root side: check a peers file and set the interface to the base configuration, the
//! private key the file names and those peers.
//!
//! Root trusts the peers file no more than whoever wrote it (`check_peers`). It joins the
//! base configuration, an operator's `wg-quick` file without its `wg-quick` keys, with the
//! checked peers and runs `wg syncconf`, so that peers the authority no longer lists go and
//! the interface, its private key and the authority's own peer stay as the base sets them.
//!
//! A node's key changes by a scheduled switch (NL-12): the file names, in an `[Interface]`
//! section, the public key the interface must hold now; root chooses between the base
//! private key and the next private key the operator placed beside the base (`next_key`)
//! by that public key, and refuses one it does not hold.

use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;

use crate::{base64_encode, check_peers, ipv4_network, merge, parse_key, strip_base, Base};

/// The public key of a WireGuard private key, as `wg pubkey` derives it (X25519).
pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*private).to_bytes()
}

/// What `opengoip-wg apply` works on.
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

pub const APPLY_USAGE: &str = "usage: opengoip-wg apply --interface NAME --network A.B.C.D/N \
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
    /// The options after `apply`.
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
