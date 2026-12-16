# Stage 18 site agent Node Link endpoint result

This stage gives the Rust site agent its Node Link endpoint and joins it to the route owner core of stage 17, so that the owner in a gateway-site agent can hold its card leg on Node Link (architecture item NODE-28, placement (c) of `NODE_LINK_PROTOCOL_SPEC_EN.md` NL-31). As in stage 17, every part is checked against vectors generated from the Python reference.

No channel, socket or device listener is added, so no route runs through the agent yet.

## Node Link vectors

`tools/node_link_vectors.py` (called by `tools/agent_vectors.py`) writes `agent/vectors/node_link.json` from `goipcore/node_link.py`:

| Section | Content |
|---|---|
| `envelopes` | 485 raw envelopes, hand-built for every type, flag and boundary, plus seeded byte corruptions: decode result or error code and scope, re-encoding, and the forwarded envelope of a transit node. |
| `readers` | 32 byte streams cut at fixed and random points, and streams with a bad version, flags or length, for `EnvelopeReader`. |
| `payloads`, `builders` | HELLO, HELLO_ACK, CLOSE/ERROR reasons, DELIVERED and OPEN descriptors, valid and invalid. |
| `routes`, `fuzz_routes` | 9 hand-written and 120 seeded scenarios on the route tables of two nodes (3049 steps): open, accept, OPEN_ACK, frames and controls, delivery, ping, grant renewal, close, refusals, and envelopes with changed generation, epoch, sequence, direction and hops. Each step stores the result and the state of every endpoint and table. |
| `trackers` | 40 delivery tracker sequences. |

## Rust Node Link endpoint and link

`agent/src/node_link.rs` ports the codec, stream reader, payload readers, route descriptor, route endpoint, route table and delivery tracker. A replaced endpoint is handed back to the caller instead of being shared, as Rust ownership requires; the vectors check old endpoints through the same operations as in Python.

`agent/src/link.rs` adds `OwnerLink` (the owner core with its card leg on a route endpoint; bank offsets count inner-frame bytes and their acknowledgement comes from `DELIVERED`, as `RelayPeerSession` does) and `CardLink` (the card device end: readdresses frames and controls to the local bank and reports the acknowledged prefix, as `CardSide` does).

Replaying the relay traces across Node Link showed a protocol gap. The relay answers a bank keepalive with the same bank-role frame, but on a remote card leg the owner may not send bank-role frames toward the card (NL-14), and the answer would also shift the acknowledged offsets. New rule NL-34: the card device end answers bank keepalives locally and forwards them for liveness; the owner end does not answer them. The owner core takes `Config::remote_bank` for this. The Python channel service of phase 2 must follow the same rule.

| Requirement | Evidence and verification |
|---|---|
| NODE-29, NL-33, NODE-T10 | `tests/node_link_vectors.rs`: all envelope, reader, payload, route and tracker vectors match, including the full endpoint and table state after each route step. |
| NODE-28, NL-31 (c), NL-34 | `tests/relay_over_link.rs`: 138 of the 181 relay scenarios run with the owner on node A and the bank behind a card device end on node B; every step gives the outputs of the Python relay with a local bank. The other 43 script a TCP acknowledgement that shrinks below bytes already written or becomes unknown, which `DELIVERED` cannot express. |
| NL-21, NL-25, NL-34 | `tests/link.rs`: delivery is reported exactly at a frame end; a closed card leg stops all owner output to the bank; a bank keepalive is answered at the card end and the owner sends nothing back; each link checks its side. |

Mutation checks: 26 single changes to `node_link.rs` (fencing, once-per-route errors, close handling, sequence and role checks, delivery bounds, header and payload rules, stream reader, tracker, descriptor and HELLO checks) and 5 to `link.rs` and the owner keepalive path. All of them now fail the tests. Some passed at first and were caught after added cases (a DELIVERED past the written bytes, an oversized header fed alone, a transit node equal to an endpoint); two link changes (no `connection_lost` on a closed leg, a device end off by one) passed the relay replay and led to the tests in `tests/link.rs`. The descriptor variants of the first vectors used wrong offsets for the source kind and transit node; this was found by the surviving mutant and corrected.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --check` | Vectors match the Python reference. |
| `python -m unittest discover -s tests` (dependencies installed) | 166 tests passed. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 16 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `bash tools/test_postgres.sh` | Run on the lab VM (Ubuntu 26.04.1, Docker 29.1.3, Python 3.14, the pinned `postgres:17-alpine` image) at `ddabdc65`: 163 tests, 159 passed, including all 9 in `test_node_link`. The 4 others fail the same way on the upstream base `21a209c9`: 3 errors in `test_pcsc_integration`, because the fixture CA has no key usage extension and Python 3.14 rejects it, and 1 failure in `test_sim_control` (`gsm_state` is `awaiting_sim_report` where the test expects `unknown`), reproduced twice on each commit. |

## Open items

- Channel (mutual TLS or WireGuard), HELLO policy and dialling by reachability, in Python (phase 2) and in the agent.
- Agent device listeners: GoIP line (registration, keepalive, RC4 modes, MD5 frame authentication) and SIM bank.
- NL-34 in the Python channel service of phase 2.
- No hardware or WAN test is claimed.
