# Stage 25 site agent Node Link channel result

This stage gives the site agent its Node Link channel, so that two agents can carry a card leg between them. The channel is plain TCP inside a WireGuard tunnel, one of the two channels that NL-12 allows. The kernel's WireGuard authenticates each peer by its key and encrypts the hop. The agent holds no key material, adds no second encryption layer and contains no cryptographic code. It pins each peer's node UUID to the tunnel address that the peer's key owns. No Python reference exists for the channel: the Python channel service is phase 2 of the decentralized plan. So this stage has no differential vectors; the checks are real-socket tests and the existing stack vectors run across the channel.

## Channel rules in the agent

- **Pinning.** `channel::Settings` lists the peers: node UUID, tunnel address and, for a public peer, its listen port. Each node and each address appears once. An inbound channel from an address that no peer owns is closed at once. A `HELLO` that names another node than the one pinned to the channel's address ends the channel without a reply (`unknown_node`). WireGuard accepts a packet from a tunnel address only from the peer whose key owns that address, so the pinned address authenticates the node.
- **Reachability (NL-07, NL-08).** A node with a listen port is public and accepts channels on its tunnel address. Every node dials the peers that have a listen port, from its own tunnel address, and dials again after `REDIAL_SECONDS` (5 s) while it has no channel to that peer. A NAT node therefore dials its anchor; two public nodes may dial each other.
- **Handshake.** Each side sends `HELLO` (node UUID, reachability, version range 1..1, features 0, a random nonce) at once. It answers the peer's `HELLO` with `HELLO_ACK`, which selects version 1 and echoes the peer's nonce. The channel is up when both have arrived, within `HELLO_TIMEOUT_SECONDS` (10 s).
- **Violations (NL-12, NL-26).** These are answered with a channel-scoped `ERROR`, and then the channel closes:
  - a malformed envelope or byte stream;
  - a version range without version 1 (`unsupported_version`);
  - a `HELLO_ACK` with the wrong nonce;
  - a route envelope before the handshake;
  - a second `HELLO` or `HELLO_ACK`.

  A channel-scoped `CLOSE` or `ERROR` from the peer closes the channel without a reply.
- **Duplicate channels (NL-08, NL-T05).** When a second channel to a peer comes up, both sides keep the channel dialled by the lower node UUID and send `CLOSE(duplicate_channel)` on the other. Of two channels dialled by the same node, the newer one is kept: the dialer dials again only after it lost the older one, for example after a restart. The closing side keeps reading the losing channel until the peer's `CLOSE` or end of stream, or for the hello timeout. Envelopes that the peer sent on it before it learned of the winner still reach the relay.
- **Liveness (NL-08, NL-23).** An up channel sends a channel `PING` every `PING_INTERVAL_SECONDS` (10 s), which also keeps a NAT mapping alive, and answers the peer's `PING` with `PONG`. The last round trip is reported per channel. A channel closes after `SILENCE_LIMIT_SECONDS` (30 s) without a byte from the peer. TCP keepalive (45/15/3) stays on as for device sockets.
- **Relay.** Route envelopes go to `relay::Routes::receive` under the relay lock. `channel::Mesh` is the relay's `relay::Link`: it queues an envelope on the peer's kept channel, whose thread hands it to the kernel. It refuses the envelope when no channel is up or the channel holds more than `BUFFER_LIMIT` (1 MiB) of unsent bytes. The relay treats a refused envelope as a lost leg, as before.
- **Channel loss (NL-28).** When the kept channel to a peer closes, the relay ends every card leg to that peer in one step under the relay lock (`Routes::channel_lost`). The owner end closes its route as on a bank loss: the line hears it, and the bank slot's delivery observations are recorded. A leg that was not yet accepted is dropped. The card device end lets its bank slot go free for a new `OPEN` and keeps the bank connection. Nothing is replayed; the binding needs a new `OPEN` with a new generation.
- **Epoch (NL-19).** `epoch::advance` takes the next node epoch from a file and commits it before it returns: write to a staged file, `fsync`, rename, `fsync` of the directory. A missing file starts at 1. A file without an epoch, or with the last `u32`, is an error: such a node must not start.

## Rust modules

- `agent/src/channel.rs` (Linux): `Settings`, `Peer`, `Mesh` (the `relay::Link`, with `channels()`, `closed()` and `connected()` for status), `ChannelListener` (bind, then `start` with the mesh and the shared relay) and `Channels` (`stop`). One accept thread for a public node, one dial thread per public peer, and one thread per channel.
- `agent/src/epoch.rs` (portable): `advance`.
- `agent/src/sockets.rs`: `sys::connect_from` dials from a given local address (non-blocking `connect`, `poll` for the timeout, `SO_ERROR`), so that a channel leaves from the tunnel address.
- `agent/src/relay.rs`: `Routes::channel_lost`. The owner end's close on a leg `CLOSE` and on channel loss share `end_owned`.

## Evidence

| Check | Outcome |
|---|---|
| `tests/node_link_channels.rs`: a test peer that speaks the protocol byte by byte against a node | 17 tests: settings, handshake, dialling from the tunnel address, refusal of an unknown address, a `HELLO` of another node, 4 violations before and 3 after the handshake, peer `CLOSE` and `ERROR`, `PING`/`PONG` and round trip, hello timeout and silence, route envelopes both ways and the relay's refusal, the duplicate rule in both orders with delivery on the losing channel, a drained loser, a redialled channel, the buffer limit |
| `tests/node_link_channels.rs`: two nodes on their own | A NAT node dials its anchor and dials again after the anchor restarts; two public nodes started at once keep one channel, dialled by the lower node when a duplicate occurred (5 rounds) |
| `tests/server_channels.rs` `stack_scenarios_run_across_a_real_channel`: the real-time stack scenarios with the lines on a gateway node and the bank slots on a SIM node, which dials the gateway node | 37 of 37: every device receives the bytes the Python reference wrote to it with a local bank, and is closed by the server where the reference closed it; no route or connection is left |
| `tests/server_channels.rs` `a_lost_channel_ends_the_route_on_both_nodes` | The SIM node's channels stop under a live leg. The SIM node frees its bank slot and keeps the bank connection. The gateway node closes the route as a bank loss, and a new `OPEN` is refused while no channel is up. |
| `tests/epoch.rs` | Epochs advance and are committed; an empty, non-numeric, negative, too large or exhausted epoch file, and a missing directory, are errors that leave the file as it was |

Records are not compared in the two-node run: the owner end names the card leg, not the bank slot. `tests/relay_stack.rs` already compares them with a zero-latency channel. The run passed several times in a row; each takes about 10 seconds, the length of the longest scenario.

## Mutation checks

32 single changes to `channel.rs`, `epoch.rs` and `Routes::channel_lost`; 31 fail the tests. These include:

- the duplicate rule in both directions, the newer-of-one-dialer rule, and the `CLOSE(duplicate_channel)` of either side;
- address pinning, the `HELLO` node check, the nonce echo in both directions, and the up condition;
- the `ERROR` reply, a route envelope before the handshake, `PONG`, `PING`, round trip, silence and hello timeout;
- the peer's `CLOSE`, delivery on a losing channel, the per-peer limit, the buffer limit, the dial source address, redialling and the close on stop;
- the relay's loss call, the losing channel not counting as a loss, the card device end's release, the owner end's bank-loss close and its route end;
- the epoch increment, the refusal of a broken epoch file and the staged rename.

One survives, and it is equivalent: dropping the upper bound of the version check. `read_hello` already requires 1 ≤ low ≤ high, so with version 1 a range that passes the lower bound always contains it.

A first run had a second survivor: a losing channel that closed could count as the loss of its peer and end the card legs that run on the kept channel. Each closed channel now records whether it ended the peer's legs (`Closed::lost`), and the duplicate tests check that the losing channel did not.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 169 tests passed; the Python code is unchanged. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 60 tests passed (39 before this stage); no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- The spec leaves the `HELLO` exchange policy open. The agent's policy (both sides send `HELLO` at once; the newer of two channels from one dialer wins) should go into `docs/NODE_LINK_PROTOCOL_SPEC_EN.md` before the Python channel service of phase 2 is written.
- Across the switch from a losing to a kept channel, the order of envelopes on the two channels is not guaranteed. A route opened during the switch can fail with `sequence_gap` and is opened again. Duplicates only arise when two public nodes dial each other at the same moment.
- When the peer closes the kept channel with `duplicate_channel` before this node has seen the other channel come up, this node reports the peer as lost for that moment. Routes are opened only after the channel is up, so this affects only the start.
- Transit forwarding (NL-10), route-level `PING` for admission (NL-23), and the authority client that supplies peers, grants and the binding profile are not part of this stage. The agent's `main` is still missing.
- WireGuard itself (interface, keys, allowed IPs) is deployment configuration. No WireGuard, hardware or WAN test is claimed; the channels were tested on loopback only.
