# Stage 24 site agent UDP registration path result

This stage gives the site agent the device listener's UDP registration path, for the `udp` and `udp_rc4` transports, as `SimDatagrams` in `goipcontrol/remote_sim_listener.py` defines it. A UDP device only registers. Each datagram is admitted on its own against the local credential table, without a connection, and a registration is answered to its sender. Card frames need a TCP transport, as admission already enforced (stage 19). The Python listener is unchanged; only its vector generator gains a datagram section.

## Python reference and vectors

`SimDatagrams.datagram_received` queues a datagram when its size is within the signed frame limits (32 to 4092 bytes), its source is in the device networks, and the queue (64 datagrams) has room. Otherwise the datagram is dropped without any record. `run` admits queued datagrams one at a time with `register`. It records a rejection with `device_connections.rejected` and sends a registration reply to the sender with `sendto`.

`tools/listener_vectors.py` now writes a `datagrams` section to `agent/vectors/listener.json`. The unchanged `SimDatagrams` runs with the scripted credential table of the admission vectors. Scenarios are bursts of datagrams: a burst reaches `datagram_received` before `run` gets the event loop, so the queue limit decides which datagrams are served. `run` then serves the queue. Replies, rejections and store writes go into one ordered log:

| Content | Count |
|---|---|
| Scenarios (13 hand-written, 200 seeded) | 213 |
| Datagrams | 3494 |
| Replies (`sendto`) | 557 |
| Rejections | 2214, eight reasons |
| Other store writes (`seen`, connection observations, IMEI) | 1603 |

The hand-written scenarios cover:

- a registration in each transport;
- an `udp_rc4` report before and after registration;
- a source outside the device networks;
- the size limits on both sides;
- wrong password, wrong key, card data, a TCP endpoint over UDP and a disabled endpoint;
- a burst of 70 datagrams, of which the queue keeps 64;
- replies to several peers in one burst.

The seeded scenarios vary transports, commands, keys, passwords, truncation, trailing bytes, sources, ports and burst sizes up to 70. `tests/test_agent_vectors.py` checks that the section covers these outcomes.

## Rust modules

- `agent/src/datagrams.rs` (portable): `servable` is the size filter. `Inbox` is the bounded queue, which drops a datagram that is not servable, comes from outside the device networks, or finds the queue full. `serve` admits one datagram, with no connection and no previous registration, records a rejection and returns the reply.
- `agent/src/server.rs`: `Settings::new` now binds all four transports on their standard ports, as `listen` does. Each UDP socket has two threads:
  - a receiving thread queues datagrams; its buffer is larger than any datagram, so an oversized one is seen at its full size and dropped;
  - a serving thread admits them one by one and sends each reply to its sender's address.
- `server::Authority::datagram_store` gives the store that one datagram writes through.

## Evidence

| Check | Outcome |
|---|---|
| `tests/listener_vectors.rs` `datagrams_match_the_reference`: `Inbox` and `serve` replay every burst | 213 of 213 logs equal, entry by entry |
| `tests/server_datagrams.rs`: the scenarios whose bursts fit the queue, sent over loopback UDP to `server::Listener` | 197 of 197: each client receives the reference's replies, and the records are the reference's, in order |
| `tests/server_sockets.rs`: default ports | `udp` 56011, `tcp` 56012, `udp_rc4` 56211, `tcp_rc4` 56212 |

Over UDP, reference sources become loopback addresses: 192.0.2.x becomes 127.0.0.x and other addresses become 127.0.1.x. The device networks are 127.0.0.0/24, so sources inside and outside them keep their roles, and the credential table's source addresses are mapped the same way. The 16 scenarios with a burst larger than the queue are left out of the socket run. Over a real socket the serving thread works while such a burst arrives, so how many datagrams are dropped depends on timing. The vector replay covers them. The socket test passed 10 runs in a row in under a second each.

## Mutation checks

14 single changes to `datagrams.rs` and the UDP part of `server.rs`; 12 fail the tests. These include:

- both size bounds, the device network check, the queue limit and its order;
- the rejection record, and a connection passed to admission;
- the receiving thread's network check and buffer size;
- the reply, the sender's address as the admission source, and the default ports.

The other 2 survive:

- unreached by the vectors: admitting a datagram as an established connection. For UDP, admission uses that flag only in the bank slot record, and the vectors have no UDP bank slot. Python passes it as false, and so does the agent.
- latency only: without the wakeup from the receiving thread, the serving thread finds a datagram at its next 200 ms check.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --write`, then `--check` | Vectors regenerated with the datagram section; check passes. |
| `python -m unittest discover -s tests` (dependencies installed) | 169 tests passed. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 39 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- `device_connections.rejected` limits rejection rows per minute. In the agent this limit belongs to the store, which the authority client supplies.
- `transport.sendto` buffers a reply the kernel does not take at once; the agent's non-blocking socket drops it. A registration reply is about 32 bytes, and the device retries its registration.
- The Node Link channel (mutual TLS or WireGuard), the authority client and the agent's `main`; the open items of stages 22 and 23.
- No hardware or WAN test is claimed. The sockets were tested on loopback only.
