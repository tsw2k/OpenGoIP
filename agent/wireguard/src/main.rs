//! `opengoip-wg`: the root side of OpenGoIP's WireGuard peers (Node Link NL-12).
//!
//! ```text
//! opengoip-wg apply --interface NAME --network A.B.C.D/N [--base PATH] [--peers PATH]
//!                   [--merged PATH] [--wg PATH] [--next-key PATH]
//! ```
//!
//! `apply`, run as root, checks a peers file that a site agent, a Python node or the
//! authority host wrote and sets the interface to its base configuration, the private key
//! that file names (the base's or the next one) and those peers (`opengoip_wg::apply`). A
//! systemd path or timer unit runs it when the file changes. Records go to standard error,
//! one `event key=value` line each.
//!
//! Exit status: 0 when applied or when there is no peers file yet, 1 when refused, 2 for a
//! bad command line.

use std::process::ExitCode;

use opengoip_wg::apply::{Apply, APPLY_USAGE};

const USAGE: &str = "usage: opengoip-wg apply --interface NAME --network A.B.C.D/N [options]";

fn log(event: &str, fields: &[(&str, &dyn std::fmt::Display)]) {
    let mut line = String::from(event);
    for (key, value) in fields {
        line.push_str(&format!(" {key}={value}"));
    }
    eprintln!("{line}");
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("apply") => apply(args),
        Some("--version") => {
            println!("opengoip-wg {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") => {
            println!("{USAGE}\n{APPLY_USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn apply(args: impl Iterator<Item = String>) -> ExitCode {
    let apply = match Apply::parse(args) {
        Ok(apply) => apply,
        Err(error) => {
            eprintln!("{error}\n{APPLY_USAGE}");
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
