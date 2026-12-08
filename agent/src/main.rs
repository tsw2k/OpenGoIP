//! `opengoip-agent`: the site agent process.
//!
//! ```text
//! opengoip-agent [--config PATH] [--check]
//! opengoip-agent --wireguard-apply --interface NAME --network A.B.C.D/N [--base PATH]
//!                [--peers PATH] [--merged PATH] [--wg PATH] [--next-key PATH]
//! ```
//!
//! The agent reads its configuration (`config`), commits the next node epoch (NL-19),
//! binds the device sockets and, with peers, a listen port or an authority, the Node Link
//! channels, and serves until SIGTERM or SIGINT. With `authority` set it registers with the
//! authority, follows its bindings, peers and grant keys, and asks it for every generation
//! (`authority`);
//! without it the configuration plays the authority's part (`local`). Records go to
//! standard error, one line each. `--check` reads the configuration, prints a summary and
//! exits.
//!
//! With `wireguard_peers` set the agent also writes the WireGuard peers of the authority's
//! peer list to that file, each with its key in force by this node's clock, and the public
//! key this node's interface must hold now. `--wireguard-apply`, run as root, checks such a
//! file and sets the interface to its base configuration, the private key that file names
//! (the base's or the next one) and those peers (`wireguard`).
//!
//! Exit status: 0 after a stop by signal or a good `--check`, 1 when the agent cannot
//! start, 2 for a bad command line or configuration.

#[cfg(target_os = "linux")]
mod agent {
    use std::path::PathBuf;
    use std::process::ExitCode;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use opengoip_agent::authority::PeerList;
    use opengoip_agent::channel::{ChannelListener, Channels, Mesh, Peer};
    use opengoip_agent::config::{format_uuid, Config};
    use opengoip_agent::epoch;
    use opengoip_agent::grant::unix_now;
    use opengoip_agent::local::{log, LocalAuthority, LocalControl, Opener, OPEN_INTERVAL_SECONDS};
    use opengoip_agent::relay::Routes;
    use opengoip_agent::server::{Listener, Shared};
    use opengoip_agent::sockets;
    use opengoip_agent::wireguard::{self, Apply, PeerFile};

    const DEFAULT_CONFIG: &str = "/etc/opengoip-agent.conf";
    const USAGE: &str = "usage: opengoip-agent [--config PATH] [--check]";

    static STOP: AtomicBool = AtomicBool::new(false);

    extern "C" fn on_signal(_signal: i32) {
        STOP.store(true, Ordering::SeqCst);
    }

    extern "C" {
        fn signal(number: i32, handler: extern "C" fn(i32)) -> usize;
    }

    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;

    fn install_signals() {
        for number in [SIGINT, SIGTERM] {
            // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
            unsafe { signal(number, on_signal) };
        }
    }

    pub fn main() -> ExitCode {
        let mut args = std::env::args().skip(1).peekable();
        if args.peek().map(String::as_str) == Some("--wireguard-apply") {
            args.next();
            return apply_wireguard(args);
        }
        let (mut path, mut check) = (PathBuf::from(DEFAULT_CONFIG), false);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--config" => match args.next() {
                    Some(value) => path = PathBuf::from(value),
                    None => {
                        eprintln!("{USAGE}");
                        return ExitCode::from(2);
                    }
                },
                "--check" => check = true,
                "--version" => {
                    println!("opengoip-agent {}", env!("CARGO_PKG_VERSION"));
                    return ExitCode::SUCCESS;
                }
                "--help" | "-h" => {
                    println!("{USAGE}");
                    return ExitCode::SUCCESS;
                }
                _ => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            }
        }
        let config = match Config::load(&path) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("{}: {error}", path.display());
                return ExitCode::from(2);
            }
        };
        if check {
            let peers = config.channels.as_ref().map_or(0, |channels| channels.peers.len());
            println!(
                "{}: node {}, {} endpoints, {} peers, {} bindings, {} card legs",
                path.display(),
                format_uuid(&config.node),
                config.registry.endpoints.len(),
                peers,
                config.bindings.len(),
                config.cards.len()
            );
            if let Some(authority) = &config.authority {
                println!("authority {} from {}, every {} s", authority.address, authority.source, authority.interval);
            }
            return ExitCode::SUCCESS;
        }
        install_signals();
        match run(config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                log("failed", &[("error", &error)]);
                ExitCode::from(1)
            }
        }
    }

    /// Root's side: check the agent's peers file and apply it with the base configuration.
    fn apply_wireguard(args: impl Iterator<Item = String>) -> ExitCode {
        let apply = match Apply::parse(args) {
            Ok(apply) => apply,
            Err(error) => {
                eprintln!("{error}\n{}", wireguard::APPLY_USAGE);
                return ExitCode::from(2);
            }
        };
        match apply.run() {
            Ok(None) => {
                log("wireguard_unchanged", &[("interface", &apply.interface), ("reason", &"no_peers_file")]);
                ExitCode::SUCCESS
            }
            Ok(Some(applied)) => {
                let key = applied.key.name();
                log("wireguard_applied", &[("interface", &apply.interface), ("peers", &applied.peers), ("key", &key)]);
                ExitCode::SUCCESS
            }
            Err(error) => {
                log("wireguard_refused", &[("interface", &apply.interface), ("error", &error)]);
                ExitCode::from(1)
            }
        }
    }

    fn run(config: Config) -> Result<(), String> {
        // NL-19: the epoch is committed before any channel is accepted or dialled.
        let epoch = epoch::advance(&config.epoch_file)
            .map_err(|error| format!("epoch file {}: {error}", config.epoch_file.display()))?;
        let mut opener = Opener::new(&config, epoch)?;
        log("starting", &[("node", &format_uuid(&config.node)), ("epoch", &epoch)]);
        let mesh = Mesh::new(config.node);
        let relay = Shared::new(Routes::with_link(LocalControl::new(&config, opener.granted()), mesh.clone(), epoch));
        let devices = Listener::bind(&config.devices).map_err(|error| format!("device sockets: {error}"))?;
        for (mode, _) in &config.devices.ports {
            if let Some(address) = devices.local_addr(*mode) {
                log("listening", &[("transport", &mode.name()), ("address", &address)]);
            }
        }
        let mut channels = match config.channels.clone() {
            None => None,
            Some(settings) => {
                let listener = ChannelListener::bind(settings).map_err(|error| format!("Node Link: {error}"))?;
                if let Some(address) = listener.local_addr() {
                    log("listening", &[("transport", &"node_link"), ("address", &address)]);
                }
                Some(listener.start(&mesh, relay.clone()))
            }
        };
        let mut wireguard = config.authority.as_ref().and_then(|authority| {
            let nat = config.channels.as_ref().map_or(true, |channels| channels.listen.is_none());
            authority.wireguard_peers.clone().map(|path| WireGuardFile {
                file: PeerFile::new(path, nat),
                list: None,
                named: None,
            })
        });
        let reserved = config.authority.as_ref().map(|authority| [authority.source, *authority.address.ip()]);
        let running = devices.start(relay.clone(), Arc::new(LocalAuthority::new(&config)));
        opener.start().map_err(|error| format!("authority thread: {error}"))?;
        log("ready", &[]);
        let wait = Duration::from_millis(100);
        let mut next = 0.0;
        while !STOP.load(Ordering::SeqCst) {
            let now = sockets::now();
            if now >= next {
                opener.pass(&relay, &mesh, now);
                let listed = opener.take_peers();
                if let (Some(state), Some(reserved)) = (wireguard.as_mut(), reserved) {
                    if let Some(list) = &listed {
                        state.list = Some(list.clone());
                    }
                    // A scheduled key switch takes effect here, by this node's clock (NL-12).
                    state.write(&reserved, unix_now());
                }
                if let (Some(list), Some(channels)) = (listed, channels.as_mut()) {
                    follow_peers(channels, list.peers.into_iter().map(|item| item.peer).collect());
                }
                next = now + OPEN_INTERVAL_SECONDS;
            }
            thread::sleep(wait);
        }
        log("stopping", &[]);
        opener.stop();
        if let Some(channels) = channels {
            channels.stop();
        }
        running.stop();
        log("stopped", &[]);
        Ok(())
    }

    /// The WireGuard peers file and the authority's last peer list.
    struct WireGuardFile {
        file: PeerFile,
        list: Option<PeerList>,
        /// The interface key the file last named.
        named: Option<[u8; 32]>,
    }

    impl WireGuardFile {
        /// Write the WireGuard peers of the authority's last list, with the keys in force at
        /// `now`, when they changed. A peer without a WireGuard key is left out, and so is one
        /// at this node's or the authority's tunnel address, which the base configuration owns.
        fn write(&mut self, reserved: &[std::net::Ipv4Addr; 2], now: i64) {
            let Some(list) = &self.list else { return };
            let (peers, left_out) = wireguard::select(&list.peers, reserved, now);
            let own = list.own.map(|keys| keys.at(now));
            match self.file.update(own.as_ref(), &peers) {
                Ok(false) => {}
                Ok(true) => {
                    log("wireguard_peers", &[("path", &self.file.path.display()), ("peers", &peers.len())]);
                    for (node, reason) in left_out {
                        log("wireguard_peer_left_out", &[("peer", &format_uuid(&node)), ("reason", &reason.name())]);
                    }
                    if own != self.named {
                        let key = own.map_or("-".into(), |key| wireguard::base64_encode(&key));
                        log("wireguard_interface_key", &[("key", &key)]);
                        self.named = own;
                    }
                }
                Err(error) => log("wireguard_failed", &[("path", &self.file.path.display()), ("error", &error)]),
            }
        }
    }

    /// Take the authority's peer list (NL-27) and log what changed.
    fn follow_peers(channels: &mut Channels, peers: Vec<Peer>) {
        let field =
            |peer: &Peer| (format_uuid(&peer.node), peer.address, peer.port.map_or("-".into(), |p| p.to_string()));
        match channels.set_peers(peers) {
            Err(error) => log("peers_refused", &[("error", &error)]),
            Ok(changes) => {
                for (event, list) in [
                    ("peer_added", &changes.added),
                    ("peer_removed", &changes.removed),
                    ("peer_changed", &changes.changed),
                ] {
                    for peer in list {
                        let (node, address, port) = field(peer);
                        log(event, &[("peer", &node), ("address", &address), ("port", &port)]);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    agent::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("opengoip-agent runs on Linux only");
    std::process::ExitCode::from(1)
}
