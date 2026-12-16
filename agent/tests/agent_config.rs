//! The agent's configuration file: the shipped examples, and every error with its line.

#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::path::PathBuf;

use opengoip_agent::config::{format_uuid, parse, parse_uuid, Config};
use opengoip_agent::transport::Transport;
use opengoip_agent::wire::{BANK, MODULE};

fn example(name: &str) -> Config {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("deploy").join(name);
    Config::load(&path).unwrap_or_else(|error| panic!("{name}: {error}"))
}

#[test]
fn the_examples_describe_a_gateway_site_and_a_sim_site() {
    let gateway = example("gateway.conf.example");
    let sim = example("sim-site.conf.example");
    assert_eq!(format_uuid(&gateway.node), "6f1c2a3e-0b7d-4c55-9a11-2d4e5f607181");
    assert_eq!(gateway.devices.ports, vec![(Transport::Tcp, 56012), (Transport::TcpRc4, 56212)]);
    assert!(gateway.devices.allowed.contains(Ipv4Addr::new(192, 168, 10, 20)));
    assert!(!gateway.devices.allowed.contains(Ipv4Addr::new(192, 168, 11, 20)));
    let channels = gateway.channels.as_ref().unwrap();
    assert_eq!(
        (channels.address, channels.listen, channels.reachability()),
        (Ipv4Addr::new(10, 70, 0, 1), Some(7400), 1)
    );
    assert_eq!(channels.peers[0].node, sim.node);
    assert_eq!(gateway.registry.endpoints.len(), 3);
    let line = &gateway.registry.endpoints[0];
    assert_eq!((line.role, line.wire_id, line.transport), (MODULE, 101, Transport::TcpRc4));
    assert_eq!(line.credentials, Some((b"change-me".to_vec(), b"change-me-too".to_vec())));
    assert_eq!(line.source_ip.as_deref(), Some("192.168.10.20"));
    assert_eq!(gateway.registry.endpoints[1].role, BANK);
    assert_eq!(gateway.bindings.len(), 2);
    assert!(gateway.bindings[0].remote.is_none() && gateway.bindings[0].binding.ghsfvt_long);
    let remote = gateway.bindings[1].remote.as_ref().unwrap();
    assert_eq!((remote.sim_node, remote.route_id), (sim.node, 1));

    let channels = sim.channels.as_ref().unwrap();
    assert_eq!((channels.listen, channels.reachability()), (None, 0));
    assert_eq!(channels.peers[0].port, Some(7400));
    assert_eq!(sim.cards.len(), 1);
    assert_eq!((sim.cards[0].gateway_node, sim.cards[0].bank_wire), (gateway.node, 501));
    assert_eq!(sim.cards[0].grant, remote.grant);
    assert!(sim.cards[0].profile.ghsfvt_long && !sim.cards[0].profile.require_bank_atr);

    // With an authority, the cross-site binding and the peers come from the authority.
    let follower = example("gateway-authority.conf.example");
    assert_eq!(follower.node, gateway.node);
    let authority = follower.authority.as_ref().unwrap();
    assert_eq!((authority.address, authority.source), ("10.70.0.9:7401".parse().unwrap(), channels_address(&follower)));
    let channels = follower.channels.as_ref().unwrap();
    assert!(channels.peers.is_empty() && channels.listen == Some(7400));
    assert_eq!(follower.bindings.len(), 1);
    assert!(follower.bindings[0].remote.is_none());

    // A transit node: public, with an authority, and no devices or bindings of its own.
    let transit = example("transit-node.conf.example");
    let channels = transit.channels.as_ref().unwrap();
    assert_eq!((channels.address, channels.listen), (Ipv4Addr::new(10, 70, 0, 3), Some(7400)));
    assert!(channels.peers.is_empty() && transit.authority.is_some());
    assert!(transit.registry.endpoints.is_empty() && transit.bindings.is_empty());
    assert_eq!(
        (transit.devices.host, transit.devices.ports.clone()),
        (Ipv4Addr::LOCALHOST, vec![(Transport::Tcp, 56012)])
    );
}

fn channels_address(config: &Config) -> Ipv4Addr {
    config.channels.as_ref().unwrap().address
}

const NODE: &str = "11111111-1111-1111-1111-111111111111";
const PEER: &str = "22222222222222222222222222222222";

fn base() -> String {
    format!(
        "node = {NODE}\nepoch_file = /tmp/epoch\ndevice_networks = 10.0.0.0/8\n\
         [endpoint]\ngeneration = line-1\ndevice_id = gw\nrole = line\nwire_id = 101\ntransport = tcp\npassword = p#w=1\n\
         [endpoint]\ngeneration = bank-1\ndevice_id = bank\nrole = bank\nwire_id = 201\ntransport = tcp\npassword = x\n"
    )
}

#[test]
fn a_minimal_file_takes_the_defaults() {
    let config = parse(&base()).unwrap();
    assert_eq!(config.devices.ports.len(), 4, "all four transports");
    assert_eq!(config.devices.host, Ipv4Addr::UNSPECIFIED);
    assert_eq!(config.devices.connection_limit, 256);
    assert!(config.channels.is_none(), "no peers, no listen port");
    assert_eq!(config.registry.endpoints[0].ordinal, 1);
    assert_eq!(config.registry.endpoints[0].credentials.as_ref().unwrap().0, b"p#w=1", "a value runs to the line end");
    assert!(config.smbt32.is_empty());
    let with_binding =
        parse(&(base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\nrestart_after_peer = yes\n"));
    let binding = &with_binding.unwrap().bindings[0].binding;
    assert!(binding.restart_after_peer && !binding.ghsfvt_long && binding.authorized);
    assert_eq!(binding.rtt_limit_ms, None, "no RTT limit of its own: the ceiling");
    let limited = parse(&(base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\nrtt_limit_ms = 250\n"));
    assert_eq!(limited.unwrap().bindings[0].binding.rtt_limit_ms, Some(250));
    let public = parse(&base().replace("device_networks", "tunnel_address = 10.9.0.1\nlisten = 7400\ndevice_networks"));
    let channels = public.unwrap().channels.expect("a listen port alone starts the channels");
    assert!(channels.peers.is_empty() && channels.reachability() == 1);
    assert_eq!(parse_uuid(PEER), Some([0x22; 16]));
    assert_eq!(parse_uuid("2222"), None);
}

#[test]
fn every_error_names_its_line() {
    let tbase = || base().replace("device_networks", "tunnel_address = 10.9.0.1\ndevice_networks");
    let remote = format!(
        "[peer]\nnode = {PEER}\naddress = 10.9.0.2\n\
         [binding]\nid = r\nline_wire = 101\nbank_wire = 501\nsim_node = {PEER}\nroute_id = 4\ngrant = g\n"
    );
    parse(&(tbase() + &remote)).unwrap();
    let cases: Vec<(String, &str)> = vec![
        (base().replace(&format!("node = {NODE}\n"), ""), "line 1: the top level needs `node`"),
        (base().replace(NODE, "not-a-uuid"), "line 1: `node` is not a node UUID"),
        (base().replace(NODE, "00000000-0000-0000-0000-000000000000"), "line 1: `node` is not a node UUID"),
        (base().replace("device_networks = 10.0.0.0/8\n", ""), "line 1: the top level needs `device_networks`"),
        (base().replace("10.0.0.0/8", "10.0.0.0/33"), "line 3:"),
        (base() + "colour = blue\n", "line 18: unknown key `colour`"),
        (base() + "[gateway]\n", "line 18: unknown section [gateway]"),
        (base() + "just words\n", "line 18: expected `key = value`"),
        (base().replace("transport = tcp\npassword = x", "transport = tcp\ntransport = udp\npassword = x"), "line 17:"),
        (base().replace("role = bank", "role = card"), "line 14: `role` must be line or bank"),
        (base().replace("wire_id = 201", "wire_id = many"), "line 15: `wire_id` is not valid"),
        (base().replace("transport = tcp\npassword = x", "transport = tcp_rc4\npassword = x"), "line 11: an tcp_rc4 endpoint needs `key`"),
        (base().replace("generation = bank-1", "generation = line-1"), "line 11: generation line-1 appears twice"),
        (base() + "transports = tcp:1\n", "line 18: unknown key `transports`"),
        (base().replace("device_networks", "transports = tcp:1, tcp:2\ndevice_networks"), "line 3: `transports` names tcp twice"),
        (base().replace("device_networks", "transports = sctp:1\ndevice_networks"), "line 3: `transports` expects name:port"),
        (base() + "[binding]\nid = b\nline_wire = 102\nbank_wire = 201\n", "line 18: no line endpoint has wire id 102"),
        (base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 202\n", "line 18: no bank endpoint has wire id 202"),
        (base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\nghsfvt_long = maybe\n", "line 22: `ghsfvt_long` must be true or false"),
        (base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\n[binding]\nid = b\nline_wire = 101\nbank_wire = 201\n", "line 22: binding b appears twice"),
        (tbase() + &remote.replace("route_id = 4", "route_id = 0"), "route_id` must not be 0"),
        (tbase() + &remote.replace("grant = g\n", ""), "line 22: [binding] needs `grant`"),
        (tbase() + &remote + &remote[remote.find("[binding]").unwrap()..].replace("id = r", "id = r2"), "line 29: route_id 4 appears twice"),
        (tbase() + &remote.replace(&format!("sim_node = {PEER}"), "sim_node = 33333333333333333333333333333333"), "line 22: `sim_node` is not a configured peer"),
        (base() + &remote, "peers and `listen` need `tunnel_address`"),
        (tbase() + &remote.replace("address = 10.9.0.2", "address = 10.9.0.1"), "Node Link: peer 0 has no tunnel address of its own"),
        (base() + &format!("[card]\ngateway_node = {PEER}\nbank_wire = 201\ngrant = g\n"), "line 18: `gateway_node` is not a configured peer"),
        (tbase() + &remote + "[card]\ngateway_node = " + PEER + "\nbank_wire = 999\ngrant = g\n", "line 29: no bank endpoint has wire id 999"),
        (tbase() + &remote.replace("grant = g", &format!("grant = {}", "g".repeat(1025))), "line 28: `grant` must hold 1 to 1024 bytes"),
        (base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\nrtt_limit_ms = 0\n", "line 22: `rtt_limit_ms` must be 1 to 2000"),
        (base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\nrtt_limit_ms = 2001\n", "line 22: `rtt_limit_ms` must be 1 to 2000"),
        (base() + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\nrtt_limit_ms = soon\n", "line 22: `rtt_limit_ms` is not valid"),
    ];
    for (text, expected) in cases {
        let error = parse(&text).expect_err(expected);
        assert!(error.contains(expected), "expected {expected:?}, got {error:?}");
    }
}

#[test]
fn an_authority_holds_the_cross_site_bindings() {
    let with = |extra: &str| base().replace("device_networks", &format!("{extra}device_networks"));
    let config = parse(&with("tunnel_address = 10.9.0.1\nauthority = 10.9.0.254:7401\n")).unwrap();
    let authority = config.authority.expect("the authority");
    assert_eq!(authority.address, "10.9.0.254:7401".parse().unwrap());
    assert_eq!((authority.source, authority.interval), (Ipv4Addr::new(10, 9, 0, 1), 30.0));
    let faster = parse(&with("tunnel_address = 10.9.0.1\nauthority = 10.9.0.254:7401\nauthority_interval = 5\n"));
    assert_eq!(faster.unwrap().authority.unwrap().interval, 5.0);
    assert_eq!(authority.wireguard_peers, None);
    let wireguard = with("tunnel_address = 10.9.0.1\nauthority = 10.9.0.254:7401\nwireguard_peers = /run/a/wg.conf\n");
    let wireguard = parse(&wireguard).unwrap().authority.unwrap().wireguard_peers;
    assert_eq!(wireguard, Some(std::path::PathBuf::from("/run/a/wg.conf")));
    // Local bindings stay in the file.
    let local = with("tunnel_address = 10.9.0.1\nauthority = 10.9.0.254:7401\n")
        + "[binding]\nid = b\nline_wire = 101\nbank_wire = 201\n";
    assert_eq!(parse(&local).unwrap().bindings.len(), 1);
    assert!(parse(&base()).unwrap().authority.is_none());
    // The channels run with an authority even with no listen port: the peers come later.
    let channels = parse(&local).unwrap().channels.expect("channels with an authority");
    assert!(channels.peers.is_empty() && channels.listen.is_none());

    let authority = with("tunnel_address = 10.9.0.1\nauthority = 10.9.0.254:7401\n");
    let cases: Vec<(String, &str)> = vec![
        (with("authority = 10.9.0.254:7401\n"), "line 3: `authority` needs `tunnel_address`"),
        (with("tunnel_address = 10.9.0.1\nauthority = 10.9.0.254\n"), "line 4: `authority` expects address:port"),
        (with("tunnel_address = 10.9.0.1\nauthority_interval = 5\n"), "line 4: `authority_interval` needs `authority`"),
        (authority.replace("7401\n", "7401\nauthority_interval = 0.5\n"), "line 5: `authority_interval` needs"),
        (authority.replace("7401\n", "7401\nauthority_interval = soon\n"), "line 5: `authority_interval` is not valid"),
        (
            with("tunnel_address = 10.9.0.1\nwireguard_peers = /run/a/wg.conf\n"),
            "line 4: `wireguard_peers` needs `authority`",
        ),
        (authority.replace("7401\n", "7401\nwireguard_peers = wg.conf\n"), "line 5: `wireguard_peers` needs"),
        (authority.replace("7401\n", "7401\nwireguard_peers = /\n"), "line 5: `wireguard_peers` needs"),
        (
            authority.clone()
                + &format!(
                    "[binding]\nid = r\nline_wire = 101\nbank_wire = 501\nsim_node = {PEER}\nroute_id = 4\ngrant = g\n"
                ),
            "line 24: with an authority, cross-site bindings come from the authority",
        ),
        (
            authority.clone() + &format!("[card]\ngateway_node = {PEER}\n"),
            "line 20: with an authority, card legs are accepted by their signed grants",
        ),
        (
            authority.clone() + &format!("[peer]\nnode = {PEER}\naddress = 10.9.0.2\nport = 7400\n"),
            "line 20: with an authority, peers come from the authority",
        ),
    ];
    for (text, expected) in cases {
        let error = parse(&text).expect_err(expected);
        assert!(error.contains(expected), "expected {expected:?}, got {error:?}");
    }
}
