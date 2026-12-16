# Stage 20 site agent listener connection loop result

This stage ports the connection loop of the native SIM listener (`SimConnections.handle` in `goipcontrol/remote_sim_listener.py`) to the Rust site agent, for the `tcp` and `tcp_rc4` transports (architecture items NODE-23, NODE-27 and NODE-29). With stage 19 the agent now has the whole device-facing path of a line or bank slot connection, apart from the sockets themselves. The lab VM PostgreSQL results recorded after stage 19 still apply: this stage changes no Python code.

## Session vectors

`tools/listener_vectors.py` adds a `sessions` section to `agent/vectors/listener.json`: 20 hand-written and 400 seeded device connections (4323 log entries). The unchanged `SimConnections.handle` runs on the virtual-clock event loop of stage 19, with:

- bytes of a line or bank slot arriving at scripted times, in plain TCP or `tcp_rc4`, with corrupted, truncated, wrongly signed and foreign frames, gaps around every deadline, and end of stream or silence;
- the scripted credential table of stage 19, whose state now changes as the listener writes (registering connection, last seen) and can disable an endpoint during the connection;
- a recording route owner in place of `NativeRelay`. It answers `keepalive` as the relay does (refused while the bank must register again after A11, echoed otherwise), reports a physical route when the scenario has one, and sets a waiting binding on the session so that its clearing is visible.

Each vector is one ordered log of socket writes and closes, route owner calls (register, handle, keepalive, note, expire, control event, authorization reset, disconnect with its reason) and store writes, with times.

## Rust module

`agent/src/listener.rs`: `Connection::serve` runs one connection over a `Source` (stage 19) and a `Sink`. The route owner is reached through the `Relay` trait, the listener state through the `Store` trait of `admission.rs`, which gains `rejected` and `startup_identities`. `Session` carries what the owner needs (identity, transport, RC4 key, SMBT32, bank re-registration, waiting binding) and sends frames with the session transport and the plain TCP size limit. `StartupIdentities` ports `remember_startup_identity`, including ICCID and IMSI validation and sequence order.

| Requirement | Evidence and verification |
|---|---|
| NODE-29 | `tests/listener_sessions.rs`: all 420 connections give the same log as the Python listener, entry by entry, with times within 2 µs. |
| NODE-23, NODE-27 | The loop needs no database, no asynchronous runtime and no Python; credentials come from the local table. |

Hand-written connections cover the rejection limit and its reset by a keepalive or an admitted frame, end of stream between frames and inside a header, a stalled plain TCP header and a stalled `tcp_rc4` frame, bank identities before registration (complete, changed, cleared by A11 and A93, older ICCID, all-zero IMSI), the bank startup window, SMBT32 slot enable, a bank that must register again after A11, recoverable `tcp_rc4` frames, a relay with a physical route, and an endpoint disabled during the connection.

Mutation checks: 28 single changes to `listener.rs`. Fourteen passed the seeded connections at first and led to the hand-written ones. All now fail the tests, except one that is equivalent: the listener clears the startup identities when a connection registers, but nothing reads them after that.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --check` | Vectors match the Python reference. |
| `python -m unittest discover -s tests` (dependencies installed) | Passed. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 20 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- Sockets: the accept loop with the source network and connection limit, TCP keepalive options, write buffering and `TCP_INFO` acknowledgement, socket errors as `tcp_peer_reset` and `tcp_transport_timeout`.
- The UDP registration path (`SimDatagrams`).
- A `Relay` implementation over the owner core and `link.rs`, and a `Store` that projects observations to the authority.
- Channel (mutual TLS or WireGuard) and HELLO policy; NL-34 in the Python channel service of phase 2.
- No hardware or WAN test is claimed.
