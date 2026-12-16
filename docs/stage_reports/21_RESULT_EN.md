# Stage 21 site agent relay over the owner core result

This stage joins the listener connection loop of stage 20 to the owner core of stage 17. `agent/src/relay.rs` implements the listener's `Relay` trait for local routes, where the line and the bank slot connect to the same node (architecture items NODE-23, NODE-28 and NODE-29). The Rust agent can now serve a whole local route from device bytes to device bytes, apart from the sockets themselves. This stage changes no Python product code, so the lab VM PostgreSQL results recorded after stage 19 still apply.

## Full-stack vectors

`tools/stack_vectors.py` adds `agent/vectors/stack.json`: 298 scenarios and 11652 log entries. Each scenario runs a line and a bank slot connection, and in 52 scenarios a second connection of either kind, through the unchanged `SimConnections.handle` and a `NativeRelay` subclass on the virtual-clock event loop of stage 19. The scripts cover:

- the 58 hand-written scenarios: every relay trace of stage 17 in `tcp` and `tcp_rc4`, plus routes that open after the bank registers, line and bank reconnection, a route reopened after revocation, an unauthorized route, a bank report rejected during a route, idle sockets, bank and reset silence with unacknowledged data, and GET RESPONSE of 256 bytes and with a short status;
- 240 seeded mutations of the relay traces, with end of stream on either side, keepalives, two-second ticks, moved route opens and extra connections.

The authority's part is scripted. Route opens come at set times; binding checks, card start and reset fences come from an oracle that can change during the route. TCP acknowledgement follows a rule per connection. The relay subclass replaces only the database calls. Each vector is one ordered log of socket writes and closes with times, relay events, card trace entries, route opens and closes, and the connection observations and close reasons that the listener stores.

## Rust module

`relay::Routes` keeps the session table, one entry per registered device. When the authority opens a binding, it creates an owner core between the two current sessions. It drives that owner with frames, keepalives, disconnects, expiry and ticks, and carries out its outputs:

- frames are sent through the session transport, one write per owner send;
- the owner's bank byte counts are mapped to socket offsets for TCP delivery;
- events and trace entries go to the authority in owner order, before the route record closes;
- on an abort, the bank connection gets the timeout as its close reason, the delivery observations, and a close.

Frames without a route give the startup ATR observation or a route attach request, as in `NativeRelay`. Authority checks, card start, reset fences and route close go through the `Control` trait. The plain TCP reader now asks the relay for the bank ATR expectation and the GET RESPONSE size when a header arrives, not when the read starts.

The owner core gains entry points for the relay (frame without keepalive dispatch, close with bank loss notice, expiry and refresh passes, delivery observation) and keeps each send's frames apart, so that `tcp_rc4` encrypts them one by one.

| Requirement | Evidence and verification |
|---|---|
| NODE-28, NODE-29 | `tests/relay_stack.rs` serves every scenario with `listener::Connection` and `relay::Routes`, one thread per connection on a shared virtual clock. All 298 give the Python log entry by entry, with times within 2 µs. |
| NODE-23 | The relay needs no database and no asynchronous runtime; the authority is reached only through `Control`. |
| NODE-28 | The stage 17 to 20 vectors still pass with the changed owner and reader interfaces. |

The stack vectors found two differences that the separate vectors could not show. The reader had taken the ATR expectation and GET RESPONSE size when a read started, but the owner can change them while that read waits. And the owner had returned its events after the route close call, while Python records them before it.

## Mutation checks

55 single changes to `relay.rs` and to the new owner entry points. 39 fail the tests. Ten of them passed the first full-stack run and led to added scenarios (route opens with a routed, unauthorized or reset-dispatched bank, re-registration during a route, frames from a replaced session, GET RESPONSE of 256 bytes) or to the role and wire id in the event log. The other 16 are equivalent in the relay as the listener drives it:

- guards the listener already enforces: the reader asks for the ATR expectation and GET RESPONSE size only on bank sessions and, before registration, sees no card frames; a port that is closing gets no further calls, and a replaced session's port is closed when the new one registers, so the current and closing checks in open, keepalive and expiry, the close after expiry, and a failed keepalive echo cannot be reached;
- delivery observations taken on an expired line session: close records carry them only for bank slots;
- a GET RESPONSE size outside Long mode: the owner keeps no pending GET RESPONSE there;
- a session table entry left after its disconnect: the next registration replaces it;
- offsets kept when nothing is tracked: only memory, no lookup reads them;
- a trace entry before a route close: no owner path writes one and then closes in the same call;
- the authorization reset of a bank report (two mutants): see the open items.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --check` | Vectors match the Python reference. |
| `python -m unittest discover -s tests` (dependencies installed) | Passed. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 21 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- Remote placement: a route whose line and bank slot are on different nodes, through `OwnerLink` and `CardLink` of stage 18, in the relay.
- Sockets: the accept loop, TCP keepalive options, write buffering and `TCP_INFO` acknowledgement, socket errors as `tcp_peer_reset` and `tcp_transport_timeout`.
- The UDP registration path (`SimDatagrams`).
- Channel (mutual TLS or WireGuard) and HELLO policy.
- Binding-ready controls (91/1, 40) when a route opens; the vectors open routes as the authority does and start with attach requests.
- The authorization reset of a bank report (`reset_authorization`) shows only while Python waits for the database during `bank_update`; the virtual clock has no such wait, so the vectors cannot observe it.
- The owner assumes that a send succeeds; a write that stalls behind a full socket buffer is not modelled.
- No hardware or WAN test is claimed.
