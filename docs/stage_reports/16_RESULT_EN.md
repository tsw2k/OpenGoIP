# Stage 16 decentralized nodes, phase 1 result

Phase 1 of the [decentralized node architecture](../DECENTRALIZED_NODE_ARCHITECTURE_EN.md) adds the parts of the [Node Link protocol](../NODE_LINK_PROTOCOL_SPEC_EN.md) that the relay needs before nodes can connect: a stable node identity, persisted epochs, the envelope codec, route endpoint state with fencing, and an adapter that presents a remote card side to `NativeRelay` as a `Session`. A single-node installation behaves as before. No channel listens or dials in this phase, and no cross-site route can start yet.

Node Link is an inter-node protocol of this project. Its `OPEN` and `PING` envelopes are not RADMIN messages; the RADMIN rule in AGENTS.md item 13 still applies unchanged to the device protocol.

## Node identity and epochs

Schema 44 adds `node_identity` with one stable node UUID and `node_link_epochs` with an identity column. `goipcontrol.node_identity.start_epoch` commits a new epoch before the caller may accept or dial a channel. An epoch never repeats after a restart, and the column check keeps it inside the 32-bit header field. Schema 44 also admits the `node_link` transport in `device_connections`, so relay events of a peer session keep a real channel peer address.

| Requirement | Evidence and verification |
|---|---|
| NL-19, AGENTS item 6 | `tests_postgres/test_node_link.py` `NodeLinkSchemaTests`: upgrade from schema 43 keeps existing connection rows and admits `node_link` only after schema 44; one node UUID across calls and threads; strictly increasing epochs from eight concurrent starts; `EpochExhausted` at 4294967295 with no row written. **Pending:** these tests need PostgreSQL and run on the lab VM. |

## Envelope codec and route endpoint

`goipcore/node_link.py` is stdlib only. The 32-byte header, envelope types, route descriptor, HELLO payloads and stream reader follow NL-06 to NL-16. Inner `SignedFrame` and `ControlFrame` bytes pass unchanged; the codec validates them with the existing decoders and preserves the source role, as AGENTS.md item 10 requires.

| Requirement | Evidence and verification |
|---|---|
| NL-01, NL-02, NL-14, NL-T01, NL-T02 | `tests/test_node_link.py`: reset and card frames cross with the same digest, sequence, role and body; a stream cut every 7 bytes and a joined stream give the same envelopes; a gap or repeat of `seq` closes the route with `sequence_gap`. |
| NL-03, NL-12, NL-T09 | Foreign `DEVICE_MAGIC` bytes, an unknown version, unknown flag bits, a hop count above 1 and an oversized length are rejected before the payload arrives. Channel envelopes carry no route and are not forwarded. |
| NL-15, NL-T12 | Only the route owner sends `CONTROL`; the card side readdresses it to its device. A `FRAME` whose role contradicts the direction closes the route, because a skipped frame would corrupt the ordered exchange. |
| NL-16, NL-20, NL-T06, NL-T07 | Older generation or epoch: dropped and reported once. Newer generation: the stale endpoint closes with `rebind`. Newer peer epoch: closes with `peer_restarted`. `OPEN` with a generation that is not newer is refused even with an unexpired grant. A rebind sends `CLOSE` for the live old route before the new `OPEN`. |
| NL-21, NL-T09 | `DELIVERED` advances the acknowledged inner-byte prefix; a report past the bytes sent, a regressing offset or a changed mode closes the route. The delivery tracker reports only a contiguous acknowledged prefix and maps inner bytes to device offsets. |
| NL-26 | `CLOSE` and `ERROR` never get a reply; an `ERROR` that answers `OPEN` closes the pending route. |

Mutation checks were run against the test module: disabling `OPEN` fencing, the sequence check, the `DELIVERED` dependency, or the no-reply rule each made one or more tests fail.

## Relay peer session and card side

`goipcontrol/node_link_session.py` adds `RelayPeerSession`, a `Session` with transport `node_link`, and `CardSide` for the SIM node. The peer session counts inner-frame bytes in `bytes_written`, so `tcp_acknowledged(end_offset)` keeps its meaning through `DELIVERED`. Its writer has no socket, so the kernel queue of the channel is never taken as device delivery.

| Requirement | Evidence and verification |
|---|---|
| NODE-09, NL-04, NL-21, NL-T09 | `RelayPeerSessionTests` drives the relay's own `send_reset`, `forward_bank_atr` and `repeat_get_response` across two route tables. The reset reaches the local bank readdressed with the original digest; the bank ATR reaches the GoIP line and the route startup record; the GET RESPONSE repeat stays `card_get_response_tcp_pending` until the bank's TCP acknowledges the earlier frame and `DELIVERED` crosses back, then relays. |
| NL-15, NL-25 | A control frame reaches the local bank with its local wire id and the same command. A peer `CLOSE` makes the writer closing and `send` returns False; closing the writer sends one `CLOSE`. A full channel or a bank-role frame closes the route without counting bytes. |
| NL-21 | `delivery_mode` reports `unknown` for UDP devices and `reported` for TCP devices on Linux, matching the local `tcp_acknowledged` behavior. |

These six tests need only the project dependencies, not a database. They ran in a local virtual environment.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python3 -m unittest discover -s tests` | 162 tests passed (136 before this stage). |
| `python3 -m unittest discover -s tools/protocol_reference_v0_13` | 60 tests passed. |
| `python -m unittest test_node_link.RelayPeerSessionTests` (from `tests_postgres`, dependencies installed) | 6 tests passed. |
| `python3 tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `GOIP_TEST_MODULE=test_node_link bash tools/test_postgres.sh` | Passed on the lab VM: 9 tests (3 schema, 6 relay peer session). Without Docker and uv, set `GOIP_TEST_DATABASE_URL` to an empty PostgreSQL database and run `python -m unittest -v test_node_link` from `tests_postgres`. |
| `bash tools/test_postgres.sh` | Run on the lab VM (Ubuntu 26.04.1, Docker 29.1.3, Python 3.14, the pinned `postgres:17-alpine` image) at `ddabdc65`: 163 tests, 159 passed, including all 9 in `test_node_link`. The 4 others fail the same way on the upstream base `21a209c9`: 3 errors in `test_pcsc_integration`, because the fixture CA has no key usage extension and Python 3.14 rejects it, and 1 failure in `test_sim_control` (`gsm_state` is `awaiting_sim_report` where the test expects `unknown`), reproduced twice on each commit. |
| `python3 tools/check_dev.py` | Not run here: the workstation has no Node.js for the portal syntax step. The portal is unchanged; both unittest suites of that script passed. |

## Open items

- Phase 2: the channel service (mutual TLS or WireGuard), the HELLO policy, dialling by reachability, transit forwarding, relay registration and lifecycle records of a peer session, and route liveness by `PING`. `NativeRelay.disconnect` still writes local bank slot records; a peer session must not reach that path before phase 2.
- Phase 3: authority, signed grants and key rotation. A grant is opaque bytes in this phase. The highest generation per route is kept in memory; it becomes durable when routes are stored with the authority's ledger.
- Phase 4: admission by measured RTT, variation and loss against the relay timers and the card profile.
- No hardware or WAN test is claimed. Cross-site Remote SIM remains unverified on equipment.
