//! WireGuard peers from the authority's peer list: the file the agent writes, and the root
//! side that checks it and runs `wg syncconf` (here a script that records its call).

#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use opengoip_agent::authority::Listed;
use opengoip_agent::channel::Peer;
use opengoip_agent::wireguard::{
    base64_decode, base64_encode, check_peers, merge, parse_key, public_key, render, select, strip_base,
    valid_endpoint, Applied, Apply, Base, CheckedPeer, Held, Keys, LeftOut, PeerFile, Switch, WgPeer, WireGuard,
    PEER_LIMIT,
};

const NETWORK: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 70, 0, 0), 16);

fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("opengoip-wireguard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

fn key(byte: u8) -> String {
    base64_encode(&[byte; 32])
}

fn peer(node: u8, address: [u8; 4], endpoint: Option<&str>) -> WgPeer {
    WgPeer {
        node: [node; 16],
        address: Ipv4Addr::from(address),
        public_key: [node; 32],
        endpoint: endpoint.map(String::from),
    }
}

fn unhex(text: &str) -> [u8; 32] {
    let bytes: Vec<u8> =
        (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

const BASE: &str = "# The operator's wg-quick file.
[Interface]
Address = 10.70.0.1/16
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
ListenPort = 51820
DNS = 10.70.0.254
MTU = 1420
Table = off
PostUp = ip rule add from 10.70.0.1 table 200
SaveConfig = false

[Peer]
# the authority
PublicKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
AllowedIPs = 10.70.0.254/32
Endpoint = authority.example.net:51820
";

#[test]
fn keys_are_base64_in_their_one_spelling() {
    assert_eq!(base64_encode(&[]), "");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(base64_encode(b"fo"), "Zm8=");
    assert_eq!(base64_encode(b"foo"), "Zm9v");
    assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
    assert_eq!(base64_decode("Zm9vYg==").unwrap(), b"foob");
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(base64_decode(&base64_encode(&all)).unwrap(), all);
    for broken in ["Zm9vYg=", "Zm9vYg", "Zm9vY===", "Zm9v Yg==", "Zm9vYh==", "Zm=vYg==", "Zm9v-g=="] {
        assert_eq!(base64_decode(broken), None, "{broken}");
    }
    let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    assert_eq!(parse_key(zero), Some([0; 32]));
    assert_eq!(parse_key("AAAA"), None, "3 bytes");
    assert_eq!(parse_key(&base64_encode(&[1; 33])), None, "33 bytes");
}

#[test]
fn an_endpoint_is_a_host_and_a_port() {
    for good in ["203.0.113.5:51820", "wg.example.net:1", "a-b.c:65535", "[2001:db8::1]:51820", "localhost:51820"] {
        assert!(valid_endpoint(good), "{good}");
    }
    for bad in [
        "203.0.113.5",
        "203.0.113.5:0",
        "203.0.113.5:65536",
        "203.0.113.5:051820",
        ":51820",
        "2001:db8::1:51820",
        "[203.0.113.5]:51820",
        "-wg.example.net:51820",
        "wg..example:51820",
        "wg example:51820",
        "wg.example:51820\nAllowedIPs = 0.0.0.0/0",
        "wg.example:51820 # x",
        "999.1.1.1:51820",
    ] {
        assert!(!valid_endpoint(bad), "{bad:?}");
    }
}

#[test]
fn the_agent_writes_one_peer_section_per_node_with_its_tunnel_address_only() {
    let peers = [peer(0x33, [10, 70, 0, 3], None), peer(0x22, [10, 70, 0, 2], Some("203.0.113.2:51820"))];
    let text = render(None, &peers, false);
    let expected = format!(
        "# WireGuard peers from the OpenGoIP authority, written by opengoip-agent.\n\
         \n[Peer]\n# node 22222222-2222-2222-2222-222222222222\nPublicKey = {}\nAllowedIPs = 10.70.0.2/32\n\
         Endpoint = 203.0.113.2:51820\n\
         \n[Peer]\n# node 33333333-3333-3333-3333-333333333333\nPublicKey = {}\nAllowedIPs = 10.70.0.3/32\n",
        key(0x22),
        key(0x33)
    );
    assert_eq!(text, expected);
    // A NAT node keeps the peer with an endpoint alive; a peer without one dials in itself.
    let nat = render(None, &peers, true);
    assert_eq!(
        nat,
        expected.replace("Endpoint = 203.0.113.2:51820\n", "Endpoint = 203.0.113.2:51820\nPersistentKeepalive = 25\n")
    );
    // What the agent writes, root accepts as it is.
    let base = strip_base(BASE).unwrap();
    let checked = check_peers(&nat, NETWORK, &base).unwrap();
    assert_eq!(checked.interface_key, None);
    assert_eq!(
        checked.peers,
        vec![
            CheckedPeer {
                public_key: [0x22; 32],
                address: Ipv4Addr::new(10, 70, 0, 2),
                endpoint: Some("203.0.113.2:51820".into()),
                keepalive: Some(25),
            },
            CheckedPeer {
                public_key: [0x33; 32],
                address: Ipv4Addr::new(10, 70, 0, 3),
                endpoint: None,
                keepalive: None
            },
        ]
    );
    assert_eq!(render(None, &[], false), "# WireGuard peers from the OpenGoIP authority, written by opengoip-agent.\n");
}

#[test]
fn a_peer_without_a_key_or_at_a_reserved_address_is_left_out() {
    let listed = |node: u8, address: [u8; 4], key: bool| Listed {
        peer: Peer { node: [node; 16], address: Ipv4Addr::from(address), port: None },
        wireguard: key.then_some(WireGuard { keys: Keys { public_key: [node; 32], next: None }, endpoint: None }),
    };
    let reserved = [Ipv4Addr::new(10, 70, 0, 1), Ipv4Addr::new(10, 70, 0, 254)];
    let list = [
        listed(2, [10, 70, 0, 2], true),
        listed(3, [10, 70, 0, 3], false),
        listed(4, [10, 70, 0, 254], true),
        listed(5, [10, 70, 0, 1], true),
        listed(6, [10, 70, 0, 6], true),
    ];
    let (peers, left_out) = select(&list, &reserved, 0);
    assert_eq!(peers, vec![peer(2, [10, 70, 0, 2], None), peer(6, [10, 70, 0, 6], None)]);
    assert_eq!(
        left_out,
        vec![([3; 16], LeftOut::NoKey), ([4; 16], LeftOut::ReservedAddress), ([5; 16], LeftOut::ReservedAddress)]
    );
    assert_eq!((LeftOut::NoKey.name(), LeftOut::ReservedAddress.name()), ("no_key", "reserved_address"));
}

#[test]
fn the_peers_file_is_replaced_whole_and_only_when_it_changes() {
    let dir = directory("file");
    let path = dir.join("wg-peers.conf");
    let mut file = PeerFile::new(path.clone(), true);
    let peers = vec![peer(0x22, [10, 70, 0, 2], Some("203.0.113.2:51820"))];
    assert!(file.update(None, &peers).unwrap());
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(written, render(None, &peers, true));
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    assert!(!file.update(None, &peers).unwrap(), "the same peers: not written again");
    assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), modified);
    // Another interface key is a change.
    assert!(file.update(Some(&[7; 32]), &peers).unwrap());
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains(&format!("[Interface]\n# the public key this node's interface holds now\nPublicKey = {}\n", key(7))));
    assert!(!file.update(Some(&[7; 32]), &peers).unwrap());
    assert!(file.update(None, &[]).unwrap());
    assert!(!std::fs::read_to_string(&path).unwrap().contains("[Peer]"));
    let names: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    assert_eq!(names, vec!["wg-peers.conf"], "no partial file is left");
    // A directory that cannot be written: an error, and the next update tries again.
    let mut missing = PeerFile::new(dir.join("absent").join("wg-peers.conf"), false);
    assert!(missing.update(None, &peers).is_err());
    assert!(missing.update(None, &peers).is_err());
}

#[test]
fn the_base_loses_its_wg_quick_keys_and_keeps_the_rest() {
    let base = strip_base(BASE).unwrap();
    for gone in ["Address", "DNS", "MTU", "Table", "PostUp", "SaveConfig"] {
        assert!(!base.text.contains(gone), "{gone}");
    }
    for kept in ["PrivateKey = yAnz5", "ListenPort = 51820", "AllowedIPs = 10.70.0.254/32", "# the authority"] {
        assert!(base.text.contains(kept), "{kept}");
    }
    assert_eq!(base.keys.len(), 1);
    assert!(base.addresses.contains("10.70.0.1/16") && base.addresses.contains("10.70.0.254/32"));
    // wg-quick would save the running peers, the authority's among them, into the base.
    let saving = BASE.replace("SaveConfig = false", "SaveConfig = true");
    assert!(strip_base(&saving).unwrap_err().contains("SaveConfig"));
    assert!(strip_base("[Peer]\nPublicKey = nope\n").is_err());
    assert!(strip_base("[Interface]\nnot a pair\n").is_err());
    // The private key and where its line is, for a switch to the next one.
    let (private, line) = base.private_key.clone().unwrap();
    assert_eq!(private, parse_key("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=").unwrap());
    assert_eq!(&base.text[line], "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n");
    let twice = BASE.replace("ListenPort", &format!("PrivateKey = {}\nListenPort", key(9)));
    assert!(strip_base(&twice).unwrap_err().contains("PrivateKey appears twice"));
    let short = BASE.replace("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "AQID");
    assert!(strip_base(&short).unwrap_err().contains("not a private key"));
    // A merge with another private key changes that line only.
    let next = merge(&base, Some(&[9; 32]), &[]);
    assert_eq!(next, base.text.replace("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", &key(9)));
    assert_eq!(merge(&base, None, &[]), base.text);
}

#[test]
fn a_public_key_is_the_x25519_base_point_times_the_private_key() {
    // RFC 7748 section 6.1, as `wg pubkey` derives it.
    let cases = [
        (
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ),
        (
            "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
        ),
    ];
    for (private, public) in cases {
        assert_eq!(public_key(&unhex(private)), unhex(public));
    }
}

#[test]
fn a_scheduled_switch_puts_the_next_key_in_force_at_its_time() {
    let keys = Keys { public_key: [1; 32], next: Some(Switch { key: [2; 32], at: 1000 }) };
    assert_eq!((keys.at(999), keys.at(1000), keys.at(5000)), ([1; 32], [2; 32], [2; 32]));
    assert_eq!(Keys { next: None, ..keys }.at(5000), [1; 32]);
    let listed = Listed {
        peer: Peer { node: [2; 16], address: Ipv4Addr::new(10, 70, 0, 2), port: None },
        wireguard: Some(WireGuard { keys, endpoint: Some("203.0.113.2:51820".into()) }),
    };
    let reserved = [Ipv4Addr::new(10, 70, 0, 1), Ipv4Addr::new(10, 70, 0, 254)];
    let before = select(std::slice::from_ref(&listed), &reserved, 999).0;
    let after = select(std::slice::from_ref(&listed), &reserved, 1000).0;
    assert_eq!((before[0].public_key, after[0].public_key), ([1; 32], [2; 32]));
    assert_eq!(after[0].endpoint.as_deref(), Some("203.0.113.2:51820"));
}

#[test]
fn the_peers_file_names_the_interface_key_in_a_first_interface_section() {
    let base = strip_base(BASE).unwrap();
    let peers = [peer(0x22, [10, 70, 0, 2], None)];
    let text = render(Some(&[7; 32]), &peers, false);
    assert!(text.starts_with(&format!(
        "# WireGuard peers from the OpenGoIP authority, written by opengoip-agent.\n\
         \n[Interface]\n# the public key this node's interface holds now\nPublicKey = {}\n\n[Peer]\n",
        key(7)
    )));
    let checked = check_peers(&text, NETWORK, &base).unwrap();
    assert_eq!((checked.interface_key, checked.peers.len()), (Some([7; 32]), 1));
    assert_eq!(check_peers(&render(Some(&[7; 32]), &[], false), NETWORK, &base).unwrap().interface_key, Some([7; 32]));
    let interface = format!("[Interface]\nPublicKey = {}\n", key(7));
    let peer_text = format!("[Peer]\nPublicKey = {}\nAllowedIPs = 10.70.0.2/32\n", key(0x22));
    let cases: Vec<(String, &str)> = vec![
        (peer_text.clone() + &interface, "not [Interface]"),
        (interface.clone() + &interface, "not [Interface]"),
        ("[Interface]\n".to_string() + &peer_text, "[Interface] needs PublicKey"),
        ("[Interface]\n".to_string(), "[Interface] needs PublicKey"),
        (interface.clone() + &format!("PrivateKey = {}\n", key(9)), "`privatekey` is not allowed in [Interface]"),
        (interface.clone() + &format!("PublicKey = {}\n", key(8)), "appears twice"),
        (interface.clone() + "ListenPort = 51820\n", "`listenport` is not allowed in [Interface]"),
        (interface.replace(&key(7), "AQID"), "not a public key"),
        (interface.replace(&key(7), &key(0x22)) + &peer_text, "the public key appears twice"),
    ];
    for (text, expected) in cases {
        let error = check_peers(&text, NETWORK, &base).expect_err(expected);
        assert!(error.contains(expected), "{text:?}: expected {expected:?}, got {error:?}");
    }
}

#[test]
fn root_refuses_a_peers_file_that_reaches_beyond_its_peers() {
    let base = strip_base(BASE).unwrap();
    let good = |address: &str| format!("[Peer]\nPublicKey = {}\nAllowedIPs = {address}\n", key(0x22));
    assert!(check_peers(&good("10.70.0.2/32"), NETWORK, &base).is_ok());
    let cases: Vec<(String, &str)> = vec![
        (format!("[Interface]\nPrivateKey = {}\n", key(9)), "not allowed in [Interface]"),
        (format!("[Peer]\nPublicKey = {}\nAllowedIPs = 10.70.0.2/32\n[Interface]\n", key(0x22)), "not [Interface]"),
        ("[Other]\n".into(), "not [Other]"),
        (format!("PublicKey = {}\n", key(0x22)), "outside a section"),
        (good("10.70.0.2/32") + &format!("PrivateKey = {}\n", key(9)), "`privatekey` is not allowed"),
        (good("10.70.0.2/32") + "PresharedKey = x\n", "`presharedkey` is not allowed"),
        (good("10.70.0.2/32") + "AllowedIPs = 10.70.0.3/32\n", "appears twice"),
        (good("0.0.0.0/0"), "one /32 in the tunnel network"),
        (good("10.70.0.0/24"), "one /32 in the tunnel network"),
        (good("10.70.0.2/32, 10.70.0.3/32"), "one /32 in the tunnel network"),
        (good("192.168.1.2/32"), "one /32 in the tunnel network"),
        (good("10.70.0.254/32"), "the address 10.70.0.254 appears twice"),
        (
            good("10.70.0.2/32") + &good("10.70.0.2/32").replace(&key(0x22), &key(0x23)),
            "the address 10.70.0.2 appears twice",
        ),
        (good("10.70.0.2/32") + &good("10.70.0.3/32"), "the public key appears twice"),
        (
            good("10.70.0.2/32").replace(&key(0x22), "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="),
            "the public key appears twice",
        ),
        (good("10.70.0.2/32").replace(&key(0x22), "AQID"), "not a public key"),
        ("[Peer]\nAllowedIPs = 10.70.0.2/32\n".into(), "needs PublicKey and AllowedIPs"),
        (good("10.70.0.2/32") + "Endpoint = 203.0.113.2\n", "not an endpoint"),
        (good("10.70.0.2/32") + "PersistentKeepalive = 0\n", "not a keepalive"),
        (good("10.70.0.2/32") + "nonsense\n", "expected `key = value`"),
    ];
    for (text, expected) in cases {
        let error = check_peers(&text, NETWORK, &base).expect_err(expected);
        assert!(error.contains(expected), "{text:?}: expected {expected:?}, got {error:?}");
    }
    // The interface's own address belongs to the base too.
    let own = Base { addresses: ["10.70.0.1/16".to_string(), "10.70.0.1".to_string()].into(), ..Base::default() };
    assert!(check_peers(&good("10.70.0.1/32"), NETWORK, &own).is_err());
    // At most PEER_LIMIT peers.
    let many: String = (0..=PEER_LIMIT)
        .map(|index| {
            let address = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 70, 1, 0)) + index as u32);
            format!(
                "[Peer]\nPublicKey = {}\nAllowedIPs = {address}/32\n",
                base64_encode(&(index as u32).to_le_bytes().repeat(8))
            )
        })
        .collect();
    assert!(check_peers(&many, NETWORK, &base).unwrap_err().contains("more than 256 peers"));
}

#[test]
fn apply_takes_its_options_with_defaults() {
    let args = |text: &str| text.split_whitespace().map(String::from).collect::<Vec<_>>().into_iter();
    let apply = Apply::parse(args("--interface wg0 --network 10.70.0.0/16")).unwrap();
    assert_eq!(apply.base, PathBuf::from("/etc/wireguard/wg0.conf"));
    assert_eq!(apply.peers, PathBuf::from("/run/opengoip-agent/wg-peers.conf"));
    assert_eq!(apply.merged, PathBuf::from("/run/opengoip-wireguard/wg0.conf"));
    assert_eq!(apply.next_key, PathBuf::from("/etc/wireguard/wg0.next.key"));
    assert_eq!((apply.wg, apply.network), (PathBuf::from("wg"), NETWORK));
    let next = Apply::parse(args("--interface wg1 --network 10.70.0.0/16 --next-key /etc/wg/next")).unwrap();
    assert_eq!(next.next_key, PathBuf::from("/etc/wg/next"));
    for (text, expected) in [
        ("--network 10.70.0.0/16", "--interface is required"),
        ("--interface wg0", "--network is required"),
        ("--interface wg0 --network 10.70.0.0", "not an IPv4 network"),
        ("--interface wg0/x --network 10.70.0.0/16", "not an interface name"),
        ("--interface averyveryverylongname --network 10.70.0.0/16", "not an interface name"),
        ("--interface wg0 --network 10.70.0.0/16 --peers", "--peers needs a value"),
        ("--interface wg0 --network 10.70.0.0/16 --colour blue", "unknown option --colour"),
    ] {
        assert!(Apply::parse(args(text)).unwrap_err().contains(expected), "{text}");
    }
}

/// A `wg` that records its arguments and the configuration it was given.
fn fake_wg(dir: &std::path::Path, exit: u8) -> PathBuf {
    let path = dir.join("wg");
    let script =
        format!("#!/bin/sh\necho \"$@\" > {dir}/wg-args\ncp \"$3\" {dir}/wg-seen\nexit {exit}\n", dir = dir.display());
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn apply_sets_the_interface_to_the_base_and_the_checked_peers() {
    let dir = directory("apply");
    std::fs::write(dir.join("base.conf"), BASE).unwrap();
    let apply = Apply {
        interface: "wg0".into(),
        network: NETWORK,
        base: dir.join("base.conf"),
        peers: dir.join("wg-peers.conf"),
        merged: dir.join("merged.conf"),
        wg: fake_wg(&dir, 0),
        next_key: dir.join("wg0.next.key"),
    };
    // No peers file yet: nothing changes.
    assert_eq!(apply.run(), Ok(None));
    assert!(!dir.join("wg-args").exists());

    let peers = [peer(0x22, [10, 70, 0, 2], Some("203.0.113.2:51820")), peer(0x33, [10, 70, 0, 3], None)];
    std::fs::write(&apply.peers, render(None, &peers, true)).unwrap();
    assert_eq!(apply.run(), Ok(Some(Applied { peers: 2, key: Held::Base })));
    let args = std::fs::read_to_string(dir.join("wg-args")).unwrap();
    assert_eq!(args.trim(), format!("syncconf wg0 {}", apply.merged.display()));
    let merged = std::fs::read_to_string(dir.join("wg-seen")).unwrap();
    assert_eq!(merged, std::fs::read_to_string(&apply.merged).unwrap());
    assert!(merged.starts_with(&strip_base(BASE).unwrap().text));
    assert!(merged.contains(&format!(
        "[Peer]\nPublicKey = {}\nAllowedIPs = 10.70.0.2/32\nEndpoint = 203.0.113.2:51820\nPersistentKeepalive = 25\n",
        key(0x22)
    )));
    assert!(merged.contains(&format!("[Peer]\nPublicKey = {}\nAllowedIPs = 10.70.0.3/32\n", key(0x33))));
    assert!(!merged.contains("Address") && !merged.contains("# node"), "only what wg takes");
    assert_eq!(
        std::fs::metadata(&apply.merged).unwrap().permissions().mode() & 0o777,
        0o600,
        "it holds the private key"
    );

    // A refused peers file never reaches wg, and the interface keeps what it has.
    std::fs::remove_file(dir.join("wg-args")).unwrap();
    std::fs::write(&apply.peers, render(None, &peers, false) + "AllowedIPs = 0.0.0.0/0\n").unwrap();
    assert!(apply.run().unwrap_err().contains("wg-peers.conf: line"));
    assert!(!dir.join("wg-args").exists());
    // A failing wg is an error.
    std::fs::write(&apply.peers, render(None, &peers, false)).unwrap();
    let failing = Apply { wg: fake_wg(&dir, 3), ..apply.clone() };
    assert!(failing.run().unwrap_err().contains("syncconf wg0"));
    // A base that would save the peers is refused before wg runs.
    std::fs::write(&apply.base, BASE.replace("SaveConfig = false", "SaveConfig = true")).unwrap();
    std::fs::remove_file(dir.join("wg-args")).unwrap();
    assert!(apply.run().unwrap_err().contains("SaveConfig"));
    assert!(!dir.join("wg-args").exists());
}

#[test]
fn apply_gives_the_interface_the_private_key_whose_public_key_the_file_names() {
    let dir = directory("switch");
    std::fs::write(dir.join("base.conf"), BASE).unwrap();
    let apply = Apply {
        interface: "wg0".into(),
        network: NETWORK,
        base: dir.join("base.conf"),
        peers: dir.join("wg-peers.conf"),
        merged: dir.join("merged.conf"),
        wg: fake_wg(&dir, 0),
        next_key: dir.join("wg0.next.key"),
    };
    let base_private = parse_key("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=").unwrap();
    let next_private = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let peers = [peer(0x22, [10, 70, 0, 2], None)];
    let seen = || std::fs::read_to_string(dir.join("wg-seen")).unwrap();
    let wrote = |private: &[u8; 32]| seen().contains(&format!("PrivateKey = {}\n", base64_encode(private)));

    // Before the switch the file names the base key: the base private key stays, and no
    // next key file is needed.
    std::fs::write(&apply.peers, render(Some(&public_key(&base_private)), &peers, false)).unwrap();
    assert_eq!(apply.run(), Ok(Some(Applied { peers: 1, key: Held::Base })));
    assert!(wrote(&base_private) && !wrote(&next_private));

    // From the switch the file names the next key: the next private key, as `wg genkey`
    // writes it, takes the base key's place and nothing else changes.
    std::fs::write(&apply.peers, render(Some(&public_key(&next_private)), &peers, false)).unwrap();
    let error = apply.run().unwrap_err();
    assert!(error.contains("is not the base's") && error.contains("cannot be read"), "{error}");
    std::fs::write(&apply.next_key, base64_encode(&next_private) + "\n").unwrap();
    std::fs::set_permissions(&apply.next_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(apply.run(), Ok(Some(Applied { peers: 1, key: Held::Next })));
    assert!(wrote(&next_private) && !wrote(&base_private));
    let base = strip_base(BASE).unwrap();
    assert_eq!(
        seen(),
        merge(&base, Some(&next_private), &check_peers(&render(None, &peers, false), NETWORK, &base).unwrap().peers)
    );
    assert_eq!((Held::Base.name(), Held::Next.name()), ("base", "next"));

    // A key the node holds neither way, a next key others may read and a broken next key
    // are refused, and wg does not run.
    std::fs::remove_file(dir.join("wg-args")).unwrap();
    std::fs::write(&apply.peers, render(Some(&[7; 32]), &peers, false)).unwrap();
    assert!(apply.run().unwrap_err().contains("does not hold it"));
    std::fs::write(&apply.peers, render(Some(&public_key(&next_private)), &peers, false)).unwrap();
    std::fs::set_permissions(&apply.next_key, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(apply.run().unwrap_err().contains("readable by others"));
    std::fs::set_permissions(&apply.next_key, std::fs::Permissions::from_mode(0o604)).unwrap();
    assert!(apply.run().unwrap_err().contains("readable by others"));
    std::fs::write(&apply.next_key, "AQID\n").unwrap();
    std::fs::set_permissions(&apply.next_key, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(apply.run().unwrap_err().contains("not a private key"));
    // A base without a private key cannot hold a named key.
    std::fs::write(&apply.base, "[Interface]\nListenPort = 51820\n").unwrap();
    assert!(apply.run().unwrap_err().contains("no PrivateKey"));
    assert!(!dir.join("wg-args").exists());
}
