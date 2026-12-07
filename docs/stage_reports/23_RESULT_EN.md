# Stage 23 site agent sockets and accept loop result

This stage gives the site agent real device sockets and the accept loop of the device listener on Linux, for the `tcp` and `tcp_rc4` transports. Until now the connection loop (stage 20) and the relay (stages 21 and 22) ran only against scripted sockets on a virtual clock. Now `server::Listener` accepts device connections, serves each with `listener::Connection` over a `sockets::Socket` on its own thread, shares one relay among them, and runs the route checks.

The Python reference for this stage is the asyncio side of `goipcontrol/remote_sim_listener.py` and `goipcontrol/native_sim_relay.py`: `listen`, the admission at the top of `SimConnections.handle`, `keep_socket_alive`, the exception handling that sets the close reason, `Session.tcp_acknowledged`, `expire_tcp_socket` and `maintain_routes`. Python code changes only in the vector harness, which now logs aborts apart from closes (below).

## Rust modules

`agent/src/sockets.rs` (Linux) is one accepted TCP connection, cloneable and shared between its connection thread and the relay:

- `Source`: reads wait in `poll` until data, the end of the stream or the read deadline. The descriptor is non-blocking. A write, close or abort from another thread wakes the reader through a socket pair.
- `Sink`: bytes the kernel does not take at once wait in a user-space buffer, as in an asyncio transport. The reading thread flushes them while it waits for input. `buffered` is that buffer, which `Session.send` compares with `BUFFER_LIMIT`.
- `Port`: acknowledgement is bytes written, minus the user-space buffer, minus the kernel's send queue (`TIOCOUTQ`). It is unknown (`None`) when the connection is not established, as in `Session.tcp_acknowledged`.
- `close` flushes what the kernel takes, then sends FIN. The reading thread sees the end of the stream, as a reader does after `writer.close()`.
- `abort` is `expire_tcp_socket`. When written data is unacknowledged, the last close of the descriptor sends a reset (`SO_LINGER` with zero seconds) instead of retransmitting.
- A read or write error records a close reason, as the Python exception handler maps it: `tcp_peer_reset` for `ECONNRESET`, `tcp_transport_timeout` for `ETIMEDOUT`, and `gateway_sim_disconnected` for any other error.
- TCP keepalive (45, 15 and 3) and `TCP_NODELAY`, which asyncio sets, are on from accept. The Python listener turns keepalive on at registration, but its first probe cannot come before the 5-second first registration deadline.

`agent/src/server.rs` (Linux):

- `DeviceNetworks` parses the device network setting as `DeviceNetworks` does: comma-separated IPv4 addresses and networks, with host bits zero.
- `Listener::bind` binds one socket per TCP transport. Its accept thread closes a connection from outside the device networks, or beyond `CONNECTION_LIMIT` (256 across both transports). Every other connection gets a thread, a connection id of 16 random bytes (`portal.db.uid`), the relay (`accept`, then `release` when the loop returns), and the authority's credential table and store.
- `Shared` is the relay behind one mutex, as `NativeRelay` runs on one event loop. Each listener call takes the lock for that call only, so no lock is held while a socket waits.
- A maintenance thread runs `Routes::tick` every `ROUTE_CHECK_INTERVAL_SECONDS` (2 s, `maintain_routes`). Every 50 ms it also calls `Routes::report`, so that card legs ending here send `DELIVERED` when a bank slot has acknowledged more. Node Link leaves that interval to the node (NL-21).
- `Authority` supplies the credential table and a store for each connection, given the connection id and the peer. A production authority client is not part of this stage.

Changes to existing modules:

- `plain_tcp::Source::failure` and the connection loop: after a read that ended with a transport error, the loop returns that error's close reason at once, before any rejection is recorded, as the Python exception leaves `handle`.
- `listener::Sink::abort`, by default `close`. The relay aborts where the Python relay calls `expire_tcp_socket`: an idle bank slot, a bank slot whose route timed out, and, at the card device end, a bank slot whose leg the owner closed with `card_lost` after such a timeout (NL-37).
- `Routes::connections` counts accepted connections that are not yet released.

## Abort in the reference vectors

The Python harness of the stack vectors logged `transport.abort()` as a close. `tools/stack_vectors.py` now logs it as `abort`, and `agent/vectors/stack.json` was regenerated: 215 aborts in 177 of the 298 scenarios. The Rust harness logs `Sink::abort` the same way. Both replays of `tests/relay_stack.rs` still match: 298 of 298 local, and 289 remote plus the 9 that have no Node Link equivalent (stage 22). The three abort sites of the relay are now checked against Python (mutation checks below).

## Evidence over real sockets

`agent/tests/server_sockets.rs` runs on loopback TCP.

Full-stack scenarios in real time: the scenarios of `stack.json` whose timers only open routes or change authority answers, and that end within 10 seconds: 37 scenarios, 20 in `tcp` and 17 in `tcp_rc4`, one of them (`fuzz_136`) with a second bank slot connection. None of them aborts; aborts come from timeouts that need route checks or long silences, and are covered by the socket tests and the stack vectors. Route checks run on the listener's own clock, so scenarios with scripted checks or acknowledgement are left out. Each scenario gets its own listener. Every device is a TCP client that connects at its start time, sends its chunks at their times, and ends at its end time, while the test opens the route at the authority's timer. Then:

- every device must have received exactly the bytes that the Python reference wrote to it;
- a device must see the server end its connection exactly when the Python log closes it before the device ends;
- the store and relay records must be the Python records as a multiset. Their order across two connections depends on real time, so it is not compared.

| Run | Scenarios | Outcome |
|---|---|---|
| Devices end with FIN | 37 | all match |
| Devices end with a reset, in the scenarios where every connection is ended by its device | 36 | all match, with the close reasons of both lines and bank slots as `tcp_peer_reset` |

The reset run expects the Python close reason that `SimConnections.handle` sets for `ConnectionResetError`, kept for bank slots by `close_bank_slot`. That expectation is derived from the Python code; no Python run with resets was recorded.

Socket and listener tests:

- read deadlines, data and the end of the stream; a peer reset as `tcp_peer_reset`, with acknowledgement unknown afterwards;
- the user-space buffer when the peer stops reading, acknowledgement that stays false while the peer's window is closed, flushing by the reading thread, and acknowledgement once the peer has read everything;
- a write from another thread that leaves bytes buffered, which wakes a reader that already waits;
- a close from another thread, which ends a blocked read and delivers the written bytes before FIN;
- an abort, which closes normally when everything is acknowledged and resets when data is unacknowledged;
- keepalive and `TCP_NODELAY` on an accepted socket;
- device networks (prefix and netmask forms, invalid input) and the connection limit across both transports;
- the route checks: a route whose authorization the authority revokes closes within two checks on the listener's clock.

The socket tests take about 10 seconds and passed 20 runs in a row.

## Mutation checks

32 single changes to `sockets.rs`, `server.rs`, the transport failure checks of `listener.rs` and the three abort sites of `relay.rs`. 29 fail the tests, some by hanging until the test's time limit.

Two of them passed at first, and their tests were tightened:

- Without `POLLOUT` in the reader's wait, a full buffer moved to the kernel only when the reading thread happened to start its wait after the peer had read. The buffer test now lets the reader wait first.
- Without the wakeup after a write that leaves bytes buffered, a reader already waiting never flushed them. `a_write_from_another_thread_wakes_the_waiting_reader` fills the socket from a second thread while the reader waits.

Each abort site of the relay that becomes a close fails the stack replay: idle expiry in both replays, the local response timeout in the local one, and the card device end's `card_lost` close in the remote one.

The other 3 survive:

- equivalent in practice: acknowledgement without the user-space buffer. Bytes stay in that buffer only while the kernel's send queue is full, and the queue then holds more unacknowledged bytes than the buffer;
- unreached by the tests: the failure check after plain TCP header recovery, which needs a reset during recovery; the `DELIVERED` reports of the maintenance thread, which need a card leg ending at this node and so the channel.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --write`, then `--check` | Vectors regenerated with aborts; check passes. |
| `python -m unittest discover -s tests` (dependencies installed) | 168 tests passed. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 36 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- The UDP registration path (`udp`, `udp_rc4`), the Node Link channel (mutual TLS or WireGuard), the authority client (credential table, stores, `Control`, grant verification) and the agent's `main` with its configuration.
- `close_previous_sessions` at startup and the enrollment check of `maintain_keepalives` belong to the authority client.
- After the registration reply, Python waits up to 5 seconds for the write buffer to drain. The agent does not wait; its buffer holds the reply until the kernel takes it.
- After `close`, bytes still in the user-space buffer are dropped; asyncio keeps writing them until the transport closes. This needs a peer that has stopped reading at the moment of the close.
- From stage 22: latency and NL-23 admission, line frames before `OPEN_ACK`, grant renewal, PING, transit nodes, rebinds, and NL-35 to NL-37 in the Python channel service of phase 2.
- No hardware or WAN test is claimed. The sockets were tested on loopback only.
