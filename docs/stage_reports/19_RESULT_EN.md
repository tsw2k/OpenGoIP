# Stage 19 site agent device listener result

This stage ports the device-facing part of the native SIM listener to the Rust site agent: the device transports, the plain TCP packet reader and device admission (architecture items NODE-23, NODE-27 and NODE-29). As in stages 17 and 18, every part is checked against vectors generated from the unchanged Python reference.

The connection loop of the listener and its sockets are not part of this stage, so no device connects to the agent yet.

## Listener vectors

`tools/listener_vectors.py` (called by `tools/agent_vectors.py`) writes `agent/vectors/listener.json` from `goipcontrol/remote_sim_listener.py`, `goipcore/sim_transport.py` and `goipcore/sim.py`:

| Section | Content |
|---|---|
| `transport` | 52 MD5 frame signatures (including the 64-byte material limit), 20 RC4 streams, 14 `encode_transport`, 6 `udp_frame` and 17 `encrypted_frame_size` cases, 60 `tcp_rc4` byte streams cut at random points, some corrupted or truncated. |
| `plain` | 10 hand-written and 1000 seeded plain TCP streams (2434 reads). The unchanged `PlainTcpPackets` runs on an asyncio event loop whose clock moves to the next timer instead of waiting, with bytes fed at scripted times. Each vector holds the arrival times, the context of each read (session, established, ATR expected, GET RESPONSE size, idle deadline) and each result with its time: packet, timeout (idle or frame), incomplete frame with the bytes read, invalid frame, and header recovery. |
| `admission` | 24 hand-written and 300 seeded packets for `register` in all four transports against a credential table of 12 endpoints and a scripted database state (enabled, registering connection, recently seen, SMBT32, bank slot ownership), with the result and every database write; 120 `established_frame` cases; 45 `startup_packet_size` cases. |

## Rust modules

| Module | Content |
|---|---|
| `agent/src/transport.rs` | MD5 and RC4 (no dependencies), the frame signature, `udp_rc4` and `tcp_rc4` framing, `EncryptedFrames`, `SignedFrame::authentic`. |
| `agent/src/plain_tcp.rs` | `PlainTcpPackets` against a `Source` trait (a socket with read deadlines), so the same code serves a blocking socket and the scripted clock of the tests. Nested asyncio timeouts become explicit idle, frame and gap deadlines. |
| `agent/src/admission.rs` | `Registry` (the local credential table of NODE-27), `register`, `established_frame`, `plain_startup_identity`, `startup_packet_size`. What the Python listener keeps in PostgreSQL goes through a `Store` trait; its writes are the connection observations that the agent projects to the authority (NODE-17). |

| Requirement | Evidence and verification |
|---|---|
| NODE-29 | `tests/listener_vectors.rs`: all transport, plain TCP and admission vectors match, including read times within 2 µs, the bytes left in the reader, and the order and content of every store write. |
| NODE-27 | Admission works from the local table; credentials that cannot be read give `credential_unavailable` as in Python. |
| NODE-23 | The reader and admission need no database and no asynchronous runtime. |

One rule had to be found from the vectors: when the idle deadline and the five-second frame deadline expire at the same instant, Python reports the idle deadline as expired. The first Rust version reported the frame deadline in these 19 of 1000 streams.

Mutation checks: 24 single changes to `plain_tcp.rs` and 13 to `admission.rs`. Eight passed at first and led to added vectors: card data at and over the 992-byte limit, a Long Command block that ends in procedure byte `60`, a module log over the limit, endpoints whose first row is not the lowest ordinal, a line with another RC4 key than its device, two devices that share a key, startup sizes below 36 bytes, and invalid frames with unsupported commands. All changes now fail the tests (one, a looser size check before the read, makes the reader wait forever and is stopped by a time limit), except one that is equivalent: the index limit in header recovery cannot be reached, because recovery reads at most up to that limit.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --check` | Vectors match the Python reference. |
| `python -m unittest discover -s tests` (dependencies installed) | 167 tests passed. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 19 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `bash tools/test_postgres.sh` | Run on the lab VM (Ubuntu 26.04.1, Docker 29.1.3, Python 3.14, the pinned `postgres:17-alpine` image) at `ddabdc65`: 163 tests, 159 passed, including all 9 in `test_node_link`. The 4 others fail the same way on the upstream base `21a209c9`: 3 errors in `test_pcsc_integration`, because the fixture CA has no key usage extension and Python 3.14 rejects it, and 1 failure in `test_sim_control` (`gsm_state` is `awaiting_sim_report` where the test expects `unknown`), reproduced twice on each commit. |

## Open items

- The listener's connection loop (`SimConnections.handle`): idle deadlines, the three-rejection limit, registration echo, SMBT32 slot enable, bank startup identities, keepalive and hand-off to the owner core; the UDP datagram path; sockets.
- Channel (mutual TLS or WireGuard) and HELLO policy, in Python (phase 2) and in the agent.
- NL-34 in the Python channel service of phase 2.
- No hardware or WAN test is claimed.
