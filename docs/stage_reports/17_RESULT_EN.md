# Stage 17 site agent route owner core result

This stage starts architecture item NODE-28 of the [decentralized node architecture](../DECENTRALIZED_NODE_ARCHITECTURE_EN.md): the route owner inside a gateway-site agent, so that a cross-site exchange crosses one WAN leg. NODE-28 allows a second implementation of the relay only together with a differential trace harness. This stage adds both: the harness and its vectors, generated from the unchanged Python relay, and the Rust owner core in `agent/`, which reproduces every vector.

No socket, listener or Node Link endpoint is added to the agent, so no route runs through it yet. A single-node installation behaves as before.

## Differential trace harness

`tools/agent_vectors.py` drives one `NativeRelay` route with timed line and bank frames, maintenance ticks, TCP acknowledgement state and scripted authority answers (`check`, `card_started`, `reset_saved`, `notify`). The clock is fake, sessions write into memory, and the database methods are replaced by the scripted answers; the relay logic of the physical path runs unchanged. For every step the harness records the frames written to each side in order, the relay events, the card trace entries and how the route ended (`closed` with the bank-loss and idle-binding decisions, or `aborted` with the timeout reason and the delivery state of the outstanding frames).

To call the maintenance timers once per tick, two loop bodies of `NativeRelay` moved into methods without other change: `expire_routes` (revoked routes and bank silence, from `maintain_routes`) and `refresh_route_authorizations` (from `refresh_authorizations`).

| Vectors | Content |
|---|---|
| `agent/vectors/relay/handwritten.json` | 21 scenarios built from the bench exchanges in `tests_postgres/test_remote_sim_registration.py`: GHSFVT Long and short mode, PPS and its repeat, SELECT with `9F`/`61` status and GET RESPONSE repeat and cache, READ BINARY with P3=0, UPDATE BINARY with procedure bytes, tracked reset repeat with TCP pending, reset and response silence timeouts, reset fence after a card reply, required bank ATR, restart after peer type, identity refresh holding the ATR, authorization expiry and revocation, card removal with and without notification, keepalives. |
| `agent/vectors/relay/fuzz.json` | 160 seeded mutations of those scenarios (insert, delete and repeat steps; change timing, acknowledgement, authority answers and route flags), cut at the step where the route ends. |
| `agent/vectors/wire.json` | Decoding results of the reference `SignedFrame` (242 cases), `ControlFrame` (81) and `ATR` (606) parsers for valid and invalid input. |

## Rust owner core

The crate `agent/` has no runtime dependencies. `owner::Owner` is a pure state machine for one route: a received frame or a tick goes in with the monotonic time, outputs come out. It follows the Python physical path statement by statement, including the order of state changes and the floating-point time arithmetic. Authority answers, persistence fences and delivery state come from an `Oracle` trait; in the agent they will come from the signed grant, the authority API and `DELIVERED` (NL-21).

Outside the core, and staying with a full node or the authority: SoftSIM routes, route planning (`attach`), retries while the database is unavailable, SMBT32 registration waits (`bank_update`), and persistence of events, traces and keepalives.

| Requirement | Evidence and verification |
|---|---|
| NODE-28, NODE-T14 | `cargo test` in `agent`: all 181 relay scenarios produce the stored outputs at every step. |
| NODE-29, NODE-T10 | `cargo test`: frames, controls and ATRs decode and encode as the reference does, including the relayed header with the original signature. |
| NODE-29 | `tests/test_agent_vectors.py`: the stored vectors equal a fresh generation from the Python reference; patching `GET_RESPONSE_REPEAT_GAP_SECONDS` or `BANK_RESPONSE_SILENCE_SECONDS` changes the traces; every fuzz scenario ends at its last step at most. |

Mutation checks on the Rust core: 18 single changes (each relay timer, the TCP pending check on reset repeat, the bank wait refresh on keepalive, the peer-pending wait rule, A10 suppression during identity refresh, the required-ATR rule, restart after peer type, the reset fence, the PPS repeat offset, revocation close at tick, the GET RESPONSE visibility rule, `61xx` select status, P3=0 width, ATR release at tick, the PPS exemption from the card start fence). The first run let four of them pass; four hand-written scenarios were added for those paths, and all 18 now fail the vectors.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --check` | Vectors match the Python reference. |
| `python -m unittest discover -s tests` (dependencies installed) | 166 tests passed (4 new). |
| `python -m unittest discover -s tools/protocol_reference_v0_13` | 60 tests passed. |
| `python -m unittest test_node_link.RelayPeerSessionTests` (from `tests_postgres`) | 6 tests passed after the maintenance refactor. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99) | 5 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed; `tools/repository_manifest.py` now leaves out the local Cargo build directory `agent/target`. |
| `bash tools/test_postgres.sh` | Run on the lab VM (Ubuntu 26.04.1, Docker 29.1.3, Python 3.14, the pinned `postgres:17-alpine` image) at `ddabdc65`: 163 tests, 159 passed, including all 9 in `test_node_link`. The 4 others fail the same way on the upstream base `21a209c9`: 3 errors in `test_pcsc_integration`, because the fixture CA has no key usage extension and Python 3.14 rejects it, and 1 failure in `test_sim_control` (`gsm_state` is `awaiting_sim_report` where the test expects `unknown`), reproduced twice on each commit. The CI verify job now also runs `cargo test --locked` in `agent`. |

## Open items

- Agent Node Link endpoint (codec, route endpoint, fencing) in Rust, checked by Node Link vectors from `goipcore/node_link.py`; it needs the phase 2 channel.
- Agent device side: GoIP line listener (registration, keepalive, RC4 transport modes, MD5 frame authentication) and SIM bank listener.
- Recorded traces from the bench (timed captures of real GoIP and SMBT32 exchanges) as further vectors; the present scenarios are built from the bench exchanges in the integration tests.
- No hardware or WAN test is claimed.
