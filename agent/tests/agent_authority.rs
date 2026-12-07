//! The authority client over real loopback sockets: the source address it calls from, the
//! request it writes, and what it makes of good, refused, broken and missing replies.

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use opengoip_agent::authority::{parse_reply, Client, Error, Listed};
use opengoip_agent::channel::Peer;
use opengoip_agent::wireguard::{self, WireGuard};
use serde_json::json;

const NODE: [u8; 16] = [0x11; 16];
const SOURCE: Ipv4Addr = Ipv4Addr::new(127, 6, 230, 2);

/// A server that answers one request with `reply` and reports the peer and the request.
fn serve_once(address: SocketAddrV4, reply: Vec<u8>) -> mpsc::Receiver<(SocketAddr, String)> {
    let listener = TcpListener::bind(address).unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, peer) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 1024];
        stream.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        while let Ok(count) = stream.read(&mut chunk) {
            if count == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..count]);
            let text = String::from_utf8_lossy(&request);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = (head.lines())
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .map_or(0, |value| value.parse().unwrap());
                if body.len() >= length {
                    break;
                }
            }
        }
        let _ = stream.write_all(&reply);
        sender.send((peer, String::from_utf8(request).unwrap())).unwrap();
    });
    receiver
}

fn reply(status: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
        .into_bytes()
}

fn client(port: u16) -> Client {
    Client::new(SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), port), SOURCE, NODE)
}

#[test]
fn a_call_comes_from_the_tunnel_address_and_carries_json() {
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7411);
    let seen = serve_once(address, reply("200 OK", r#"{"epoch": 7}"#));
    client(7411).register(7, None, 0).unwrap();
    let (peer, request) = seen.recv().unwrap();
    assert_eq!(peer.ip(), SOURCE);
    let (head, body) = request.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("POST /node-link/v1/nodes/11111111-1111-1111-1111-111111111111/register HTTP/1.1\r\n"));
    assert!(head.contains("\r\nContent-Type: application/json\r\n") && head.contains("\r\nConnection: close"));
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body, json!({"epoch": 7, "listen_port": null, "features": 0}));
}

#[test]
fn a_refusal_keeps_its_status_and_message() {
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7412);
    let _seen = serve_once(address, reply("409 Conflict", r#"{"error": "Epoch 3 is not the registered epoch"}"#));
    let error = client(7412).heartbeat(3).unwrap_err();
    assert_eq!(error, Error::Refused { status: 409, message: "Epoch 3 is not the registered epoch".into() });
}

#[test]
fn replies_the_client_cannot_use() {
    let cases: Vec<(&[u8], &str)> = vec![
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n[1,2]", "body is not a JSON object"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{\"a\": ", "short body"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n", "transfer-encoding"),
        (b"SSH-2.0-OpenSSH\r\n\r\n", "not an HTTP/1 reply"),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n", "no header end"),
        (b"HTTP/1.1 2xx OK\r\n\r\n{}", "status"),
    ];
    for (raw, expected) in cases {
        assert_eq!(parse_reply(raw), Err(Error::Invalid(expected.into())), "{}", String::from_utf8_lossy(raw));
    }
    // Without a length the body runs to the end of the stream.
    assert_eq!(parse_reply(b"HTTP/1.0 200 OK\r\n\r\n{\"keys\": []}").unwrap().0, 200);

    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7413);
    let _seen = serve_once(address, reply("200 OK", r#"{"keys": [{"key_id": "00", "public_key": "zz"}]}"#));
    assert!(matches!(client(7413).grant_keys(), Err(Error::Invalid(_))));
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7414);
    let grant = "00".repeat(101);
    let body = format!(r#"{{"route_id": 9, "generation": 1, "not_after": 1, "grant": "{grant}"}}"#);
    let _seen = serve_once(address, reply("200 OK", &body));
    assert_eq!(client(7414).open(9, 1), Err(Error::Invalid("grant".into())), "a grant has 102 bytes");
}

#[test]
fn bindings_and_keys_are_read_whole() {
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7415);
    let body = json!({"bindings": [{
        "route_id": 42, "name": "binding-remote", "gateway_line": "a1a1a1a1-0000-4000-8000-000000000001",
        "gateway_wire_id": 401, "sim_node": "22222222-2222-2222-2222-222222222222",
        "sim_source": "b2b2b2b2-0000-4000-8000-000000000002", "sim_wire_id": 501, "source_kind": 1,
        "transit_node": null, "ghsfvt_long": true, "require_bank_atr": false, "rtt_limit_ms": 250}]});
    let _seen = serve_once(address, reply("200 OK", &body.to_string()));
    let [binding] = &client(7415).bindings().unwrap()[..] else { panic!("one binding") };
    assert_eq!((binding.route_id, binding.name.as_str()), (42, "binding-remote"));
    assert_eq!(binding.descriptor.gateway_node, NODE, "this node is the gateway node");
    assert_eq!((binding.descriptor.gateway_wire_id, binding.descriptor.sim_wire_id), (401, 501));
    assert_eq!(binding.descriptor.sim_node, [0x22; 16]);
    assert!(binding.ghsfvt_long && !binding.require_bank_atr && binding.descriptor.transit_node.is_none());
    assert_eq!(binding.rtt_limit_ms, Some(250));

    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7416);
    let broken = body.to_string().replace("\"source_kind\":1", "\"source_kind\":9");
    let _seen = serve_once(address, reply("200 OK", &broken));
    assert!(matches!(client(7416).bindings(), Err(Error::Invalid(_))), "an unknown source kind");

    // The RTT limit is null, or 1 to the 2000 ms ceiling (NL-23).
    for (port, limit, expected) in [
        (7440, "null", Ok(None)),
        (7441, "0", Err(Error::Invalid("rtt_limit_ms".into()))),
        (7442, "2000", Ok(Some(2000))),
        (7443, "2001", Err(Error::Invalid("rtt_limit_ms".into()))),
    ] {
        let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), port);
        let changed = body.to_string().replace("\"rtt_limit_ms\":250", &format!("\"rtt_limit_ms\":{limit}"));
        let _seen = serve_once(address, reply("200 OK", &changed));
        let found = client(port).bindings().map(|bindings| bindings[0].rtt_limit_ms);
        assert_eq!(found, expected, "rtt_limit_ms {limit}");
    }
}

#[test]
fn no_authority_is_unreachable_within_the_timeout() {
    let started = Instant::now();
    assert!(matches!(client(7417).heartbeat(1), Err(Error::Unreachable(_))), "connection refused");
    // An authority that accepts and never answers.
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7418);
    let listener = TcpListener::bind(address).unwrap();
    let silent = thread::spawn(move || {
        let held = listener.accept().unwrap();
        thread::sleep(Duration::from_secs(7));
        drop(held);
    });
    let error = client(7418).heartbeat(1).unwrap_err();
    assert!(matches!(error, Error::Unreachable(_)), "{error:?}");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(7), "{elapsed:?}");
    silent.join().unwrap();
}

#[test]
fn a_reply_ends_with_its_body_even_on_an_open_connection() {
    // The server keeps the connection open after the reply, as a keep-alive server may.
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7419);
    let listener = TcpListener::bind(address).unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut chunk = [0u8; 1024];
        let _ = stream.read(&mut chunk).unwrap();
        stream.write_all(&reply("200 OK", r#"{"epoch": 4}"#)).unwrap();
        thread::sleep(Duration::from_secs(3));
    });
    let started = Instant::now();
    client(7419).heartbeat(4).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
    server.join().unwrap();
}

#[test]
fn a_renewal_asks_for_the_current_generation_and_must_get_it() {
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7420);
    let grant = "00".repeat(102);
    let body = format!(r#"{{"route_id": 9, "generation": 4, "issued_at": 1, "not_after": 601, "grant": "{grant}"}}"#);
    let seen = serve_once(address, reply("200 OK", &body));
    let renewed = client(7420).renew(9, 4, 2).unwrap();
    assert_eq!((renewed.route_id, renewed.generation, renewed.not_after, renewed.grant.len()), (9, 4, 601, 102));
    let (_, request) = seen.recv().unwrap();
    let (head, body) = request.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("POST /node-link/v1/bindings/9/grant HTTP/1.1\r\n"));
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(body, json!({"epoch": 2, "generation": 4}));

    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7421);
    let other = format!(r#"{{"route_id": 9, "generation": 5, "issued_at": 1, "not_after": 601, "grant": "{grant}"}}"#);
    let _seen = serve_once(address, reply("200 OK", &other));
    assert_eq!(client(7421).renew(9, 4, 2), Err(Error::Invalid("grant".into())), "a grant of another generation");
}

#[test]
fn peers_come_with_their_tunnel_address_and_listen_port() {
    let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), 7422);
    let key = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    let other = wireguard::base64_encode(&[7; 32]);
    let body = json!({"peers": [
        {"node": "22222222-2222-2222-2222-222222222222", "address": "10.9.0.2", "port": 7400,
         "wg_public_key": key, "wg_endpoint": "203.0.113.2:51820"},
        {"node": "33333333-3333-3333-3333-333333333333", "address": "10.9.0.3", "port": null,
         "wg_public_key": other, "wg_endpoint": null},
        {"node": "44444444-4444-4444-4444-444444444444", "address": "10.9.0.4", "port": null,
         "wg_public_key": null, "wg_endpoint": null}]});
    let seen = serve_once(address, reply("200 OK", &body.to_string()));
    let peers = client(7422).peers().unwrap();
    let first: [u8; 32] = std::array::from_fn(|index| index as u8 + 1);
    assert_eq!(
        peers,
        vec![
            Listed {
                peer: Peer { node: [0x22; 16], address: Ipv4Addr::new(10, 9, 0, 2), port: Some(7400) },
                wireguard: Some(WireGuard { public_key: first, endpoint: Some("203.0.113.2:51820".into()) }),
            },
            Listed {
                peer: Peer { node: [0x33; 16], address: Ipv4Addr::new(10, 9, 0, 3), port: None },
                wireguard: Some(WireGuard { public_key: [7; 32], endpoint: None }),
            },
            Listed {
                peer: Peer { node: [0x44; 16], address: Ipv4Addr::new(10, 9, 0, 4), port: None },
                wireguard: None
            },
        ]
    );
    let (_, request) = seen.recv().unwrap();
    assert!(request.starts_with("GET /node-link/v1/nodes/11111111-1111-1111-1111-111111111111/peers HTTP/1.1\r\n"));

    let peer = |port: &str, key: &str, endpoint: &str| {
        format!(
            r#"{{"peers": [{{"node": "22222222-2222-2222-2222-222222222222", "address": "10.9.0.2", "port": {port}, "wg_public_key": {key}, "wg_endpoint": {endpoint}}}]}}"#
        )
    };
    let quoted = format!("\"{key}\"");
    for (port, broken) in [
        (7423, peer("1", "null", "null").replace("10.9.0.2", "10.9.0")),
        (7424, peer("70000", "null", "null")),
        (
            7425,
            r#"{"peers": [{"address": "10.9.0.2", "port": null, "wg_public_key": null, "wg_endpoint": null}]}"#.into(),
        ),
        (7426, r#"{"peers": {}}"#.into()),
        // WireGuard: an endpoint without a key, a key that is not 32 bytes, an endpoint that
        // is not host:port or would add a line to the file, and fields left out.
        (7450, peer("null", "null", "\"203.0.113.2:51820\"")),
        (7451, peer("null", "\"AQID\"", "null")),
        (7452, peer("null", &quoted, "\"203.0.113.2\"")),
        (7453, peer("null", &quoted, "\"203.0.113.2:51820\\nAllowedIPs = 0.0.0.0/0\"")),
        (
            7454,
            r#"{"peers": [{"node": "22222222-2222-2222-2222-222222222222", "address": "10.9.0.2", "port": null}]}"#
                .into(),
        ),
    ] {
        let address = SocketAddrV4::new(Ipv4Addr::new(127, 6, 230, 1), port);
        let _seen = serve_once(address, reply("200 OK", &broken));
        assert!(matches!(client(port).peers(), Err(Error::Invalid(_))), "{broken}");
    }
}
