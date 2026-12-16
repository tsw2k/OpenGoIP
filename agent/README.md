# OpenGoIP site agent

A compact Rust implementation of the site agent described in
[`docs/DECENTRALIZED_NODE_ARCHITECTURE_EN.md`](../docs/DECENTRALIZED_NODE_ARCHITECTURE_EN.md)
section 8. It builds for 64-bit and 32-bit ARM Linux (Raspberry Pi class hardware) and
x86-64. Its runtime dependencies are `ed25519-dalek` (grant signatures), `sha2` (key ids)
and `serde_json` (the authority's JSON), all without default features.

This revision holds the parts that must behave exactly like the Python reference:

| Module | Python reference | Purpose |
|---|---|---|
| `wire` | `goipcore/sim_transport.py` | `SignedFrame` decode, encode and relay with the source signature kept; `ControlFrame` |
| `atr` | `goipcore/card_transport.py` `ATR` | Direct-convention ATR framing and protocols |
| `card_trace` | `goipcontrol/card_diagnostics.py` `Trace` | T=0 exchange phases and the bounded card diagnostics |
| `owner` | `goipcontrol/native_sim_relay.py` `NativeRelay` physical path | The route owner (NODE-28): reset tracking and repeat, ATR hold, PPS, GET RESPONSE repeat and cache, peer type, bank silence, authorization renewal, route close |
| `node_link` | `goipcore/node_link.py` | Node Link envelopes, stream reader, HELLO, route descriptor, route endpoint with fencing and an owner role separate from its side, route table that opens and accepts card legs and line legs (`open_toward`, `accept_as`, NL-31 placement (b)), delivery tracker |
| `link` | `goipcontrol/node_link_session.py` | `OwnerLink`: the owner core with its card leg on a route endpoint; `CardLink`: the card device end in front of a bank (NL-31 placement (c), NL-34) |
| `transport` | `goipcore/sim_transport.py`, `goipcore/sim.py` | MD5 frame signature, RC4, `udp_rc4` and `tcp_rc4` framing |
| `plain_tcp` | `goipcontrol/remote_sim_listener.py` `PlainTcpPackets` | Plain TCP frame splitting by authenticated headers, ATR and Long Command layouts and receive gaps; header recovery |
| `admission` | `goipcontrol/remote_sim_listener.py` `register` | Device admission against a local credential table: registration, reject reasons, established-frame checks, startup identity and packet size |
| `listener` | `goipcontrol/remote_sim_listener.py` `SimConnections.handle` | Connection loop for `tcp` and `tcp_rc4`: idle and frame deadlines, rejection limit and header recovery, registration echo, SMBT32 slot enable, bank startup identities, hand-off to the route owner through `Relay` |
| `datagrams` | `goipcontrol/remote_sim_listener.py` `SimDatagrams` | UDP registration path for `udp` and `udp_rc4`: size and device network filter, the 64-datagram queue, admission of each datagram without a connection, the reply to its sender |
| `relay` | `goipcontrol/native_sim_relay.py` `NativeRelay` sessions and routes | `Relay` over the owner core: session table, route open on a binding, socket offsets for TCP delivery, bank close reasons and delivery observations, route attach requests, authority calls through `Control`; for a remote bank slot the card leg on Node Link (owner end) and, on the bank's node, the card device end with startup ATRs, reader hints and `DELIVERED` (NL-34 to NL-37); grants of live card legs: `GRANT` from the owner end, and at the card device end the grant checked again at every route check, expiry with the exchange in progress allowed to finish, and revocation (NL-18, NL-22); the transit node's forwarding entries between two NAT nodes (NL-10); route `PING` on each card leg the node owns, its RTT and variation, and the close of a degraded path (NL-23) |
| `sockets` (Linux) | asyncio streams in `remote_sim_listener.py` and `native_sim_relay.py` | Device socket as `Source`, `Sink` and `Port`: read deadlines, user-space write buffer flushed by the reading thread, wakeups from other threads, `TIOCOUTQ` acknowledgement, transport failures as close reasons (`tcp_peer_reset`, `tcp_transport_timeout`), reset on abort while data is unacknowledged (`expire_tcp_socket`), TCP keepalive 45/15/3 |
| `server` (Linux) | `remote_sim_listener.py` `listen`, `SimConnections.handle` admission, `SimDatagrams`, `NativeRelay.maintain_routes` | All four transport sockets: accept loop for `tcp` and `tcp_rc4` (device networks, 256-connection limit, one thread per connection, the shared relay), a receiving and a serving thread per UDP socket, route checks every 2 seconds and `DELIVERED` reports of card legs every 50 ms |
| `channel` (Linux) | none; `docs/NODE_LINK_PROTOCOL_SPEC_EN.md` NL-07 to NL-12, NL-23, NL-25, NL-26 | Node Link channels as plain TCP inside a WireGuard tunnel: peers pinned by tunnel address, dialling by reachability, `HELLO`/`HELLO_ACK`, the duplicate-channel rule, channel `PING`, silence limit, channel-scoped `ERROR` and `CLOSE`; a peer list that changes while the channels run (`Channels::set_peers`); `Mesh` is the relay's `relay::Link`, and a lost peer ends its card legs (`Routes::channel_lost`) |
| `config` (Linux) | none | The configuration file: device sockets and networks, Node Link peers (without an authority), the credential table, the bindings this node opens and the card legs it accepts; every error names its line |
| `grant` | `goipcore/node_grant.py` | Signed leg grants (NL-17): the published keys and their ids, the 102-byte grant with its line leg flag, and every check in the order the specification gives, for an `OPEN` toward the card or the line |
| `authority` (Linux) | `goipcontrol/node_authority.py` (the server) | The authority client (NL-27): plain HTTP/1.1 from the node's tunnel address to the authority's, register, heartbeat with the channel report, grant keys, the node's bindings with their transit candidates and peers, `OPEN` with a signed grant and its transit node, grant renewal |
| `local` (Linux) | the authority's part in `NativeRelay` and the listener's database | The credential table and an in-memory store from `config`, the relay's authority answers, and the opener; with an authority, a background thread that registers, heartbeats and refreshes keys, bindings and peers, `OPEN`s through the authority, grants of live legs renewed at half their lifetime, and card legs accepted and kept by their signed grants; without one, the bindings and card legs of the file |
| `wireguard` (Linux) | `goipcore/node_wireguard.py` `PeerWriter`; NL-12, NL-27 | The WireGuard peers of the authority's peer list as a peers file, written whole and only when it changes, through the `opengoip-wg` crate without its root side (`wireguard/`) |
| `epoch` | none; NL-19 | The persisted node epoch: the next value is committed (write, `fsync`, rename, directory `fsync`) before the node accepts or dials a channel |
| `legs` | `goipcontrol/node_legs.py` | Leg records (NL-39): one per leg this node holds as owner end or card device end, from its `OPEN` to its end with the first cause, in memory and bounded; the JSON records the authority takes (NL-40), each kept until the authority has taken its last change and the leg has ended |

`owner::Owner` is a pure state machine. The caller passes each received frame with the
current monotonic time, calls `tick` every two seconds, and carries out the returned
outputs (frames to send, relay events, card trace entries, close or abort). Authorization,
persistence fences and TCP delivery state come from an `owner::Oracle`; `link::OwnerLink`
supplies the card leg's delivery state from `DELIVERED`. `plain_tcp` reads from a
`Source`, a socket with read deadlines; `listener::Connection` serves one device connection
over a `Source` and a `Sink`; `relay::Routes` joins those connections to owner cores
when the authority opens a binding; a binding whose bank slot is on another node gets a
card leg, whose envelopes go out through `relay::Link` and come back through
`Routes::receive`. On Linux, `server::Listener` serves UDP registrations through `datagrams`, accepts device connections, serves each
with `listener::Connection` over a `sockets::Socket` on its own thread, shares one relay
among them (`server::Shared`) and runs the route checks; the authority supplies the
credential table and the stores (`server::Authority`). `channel::ChannelListener` joins
the node to its peers: it accepts channels on the node's tunnel address when the node is
public and dials every public peer, and the relay sends through `channel::Mesh`. The
agent relies on WireGuard for peer authentication and encryption; it holds no key
material. With `wireguard_peers` it writes the WireGuard peers of the authority's list to
a file, which root applies with the separate `opengoip-wg` binary. Everything about
WireGuard is in the `opengoip-wg` crate (`wireguard/`, see `wireguard/README.md`), a member
of this Cargo workspace; the agent uses it without the root side. The `opengoip-agent` binary (`src/main.rs`) runs all of this from a
configuration file. With an `authority` key, `authority::Client` fetches the cross-site
bindings, the peers and the grant keys, the channels follow the peer list, and every card leg needs a grant that the authority signed
for its route, generation and descriptor (`grant::Check`). The gateway agent renews the
grant of each live card leg and sends it as `GRANT`; the SIM agent checks the grant in
force at every route check and closes the leg when it expires or its key is revoked.

## Conformance

The vectors in `vectors/` are generated from the Python reference and must not be edited
by hand:

```bash
python tools/agent_vectors.py --write
```

```bash
cd agent && cargo build --workspace && cargo test --workspace --locked
```

The process tests run the built `opengoip-wg` beside `opengoip-agent`, so the workspace
build comes first.

- `vectors/relay/handwritten.json`: relay traces from the bench exchanges (GHSFVT Long
  and short mode, PPS, SELECT and GET RESPONSE, tracked reset repeat, silence timeouts,
  identity refresh, revocation, card removal).
- `vectors/relay/fuzz.json`: seeded mutations of those traces.
- `vectors/wire.json`: decoding results for valid and invalid frames, controls and ATRs.
- `vectors/node_link.json`: envelope decoding and forwarding, stream splitting, payload
  readers, route scenarios between two nodes with the endpoint and table state after every
  step, card legs and line legs (placement (b)), handwritten and fuzzed, delivery tracking.
- `vectors/listener.json`: signatures, RC4 and encrypted framing; plain TCP byte streams
  with arrival times and every read result (the Python reader runs on an event loop with a
  virtual clock); admission of packets against a scripted credential table; device
  connections served by the unchanged `SimConnections.handle` with a recording route owner,
  as one ordered log of socket writes, owner calls and store writes; bursts of UDP datagrams
  served by the unchanged `SimDatagrams`, as one ordered log of replies, rejections and
  store writes.
- `vectors/grants.json`: grants signed by the Python reference with test keys, and the
  result of the full check for each, including every reason a grant is refused.
- `vectors/stack.json`: a line and a bank slot connection (and sometimes a second one of
  each) served together by the unchanged `SimConnections.handle` and `NativeRelay` on the
  virtual clock, with scripted authority answers and TCP acknowledgement; one ordered log
  of socket writes, closes and aborts (`expire_tcp_socket`), relay events, card trace entries, route opens and closes,
  and connection observations. The relay traces in both transports, hand-written route
  cases and seeded mutations. `tests/relay_stack.rs` replays them twice: with one relay,
  and with the line on a gateway node and the bank slot on a SIM node joined by a card
  leg; both must give the Python log of the local relay.

`tests/server_sockets.rs` (Linux) runs the full-stack scenarios that need no route check
or scripted acknowledgement in real time over loopback TCP through `server::Listener`:
every device must receive the bytes the Python reference wrote to it, with the same store
and relay records, once with devices that end with FIN and once with devices that reset.
It also checks the socket's deadlines, buffer, acknowledgement, close and abort, the
device networks and connection limit, and the route checks on the listener's clock.

`tests/server_datagrams.rs` (Linux) sends the datagram scenarios over loopback UDP to
`server::Listener`: every client must receive the replies the reference sent to it, with
the reference's records in order.

`tests/node_link_channels.rs` (Linux) checks the channel protocol over loopback TCP, with
loopback addresses as tunnel addresses: the handshake, the address pinning, the
duplicate-channel rule, the violations that close a channel, `PING`, silence, the buffer
limit, two nodes that find each other, and a node that follows a changing peer list: a
peer that joins, leaves, moves to another listen port or another tunnel address, and a
list that is refused. `tests/server_channels.rs` (Linux) runs the
real-time stack scenarios across a real channel between two full nodes, with the lines on
the gateway node and the bank slots on the SIM node: every device must receive the bytes
the Python reference wrote to it with a local bank. It also checks that a lost channel ends
the route on both nodes. `tests/epoch.rs` checks the persisted epoch.

`tests/agent_process.rs` (Linux) runs the binary itself. A gateway site and a SIM site run
as two agent processes that take everything from their configuration files. Each
real-time stack scenario with one route open plays across them: the gateway agent opens
the route by itself, and every device must receive the bytes the Python reference wrote
to it with a local bank. The test also covers `--check`, the epoch and the stop on
SIGTERM, and a restarted gateway that opens the route again with a higher generation.
With a test authority in the test process, it also checks that both sites take their peers
from the authority, that the gateway agent asks for no generation while its line device is
absent and opens every generation the authority assigns, that a released binding closes
its route and the channel between the sites, that
the SIM site refuses legs with a bad signature, an unknown key or an expired grant, that it
accepts no leg before it has the keys, and that a silent authority does not hold up local
bindings, and that the gateway renews a live leg's grant at half its lifetime until the
authority refuses, after which the SIM site closes the leg when the grant expires and the
gateway opens the next generation. Three agent processes, two NAT sites and a public
transit node, play the same stack scenario byte for byte through the transit node, and
the transit node closes the route at the gateway when the SIM site goes away and at the
SIM site when the gateway goes away. A delaying TCP proxy between two agent processes
slows a live route down past the binding's RTT limit: the gateway closes it with
`CLOSE(path_degraded)`, refuses the next `OPEN` without asking for a generation while the
path stays slow, and opens the route again once it recovers, with the bank slot connected
throughout. With the WireGuard keys and endpoints the test authority lists, each site
writes its WireGuard peers file: a peer without a key left out, the NAT site's keepalive,
one write per change, and no peer after the release; `opengoip-wg apply` then sets an
interface (a recording `wg`) from the SIM site's file and refuses one that names the
authority's address. Four agent processes, two NAT sites and two transit candidates with a
binding's 50 ms limit, the far candidate behind a delaying proxy: the sites report both
channels' RTTs with their heartbeats, the route runs through the near candidate although
the binding lists it second and the far one alone is over the limit, and when the near one
stops, an `OPEN` reply that names a node outside the candidates is refused and one that
names a candidate without a channel goes unsent, each with a back-off, before the next
generation runs through the far one without a release. `tests/agent_grant.rs` checks the grant vectors, `tests/agent_authority.rs` the
client against real sockets (source address, status, `Content-Length`, malformed replies, peers,
the channel report, transit candidates and the transit node of an `OPEN`),
and `tests/agent_config.rs` and `tests/agent_local.rs` the configuration file and the
authority's part.

`tests_postgres/test_node_authority_agents.py` runs the Python authority on PostgreSQL
with two agent processes and no `[peer]` in either file: the sites take their peers from
the authority, the gateway agent opens a binding with grants the Python authority signed,
a restart raises the generation, a release closes the route and the channel, the
grant keys rotate while the sites run, and live legs are renewed every five seconds with
short grants until their key is revoked, which closes the leg. A third agent process as
transit node carries a binding between two NAT sites with grants the Python authority
signed, and the gateway measures a route under the RTT limit the Python authority set for
its binding. With two transit candidates, the sites report their channel RTTs to the Python
authority, the route runs through the candidate it chooses, and when that one stops the next
generation runs through the other. Both sites write WireGuard peers files from the keys and endpoints enrolled at
the Python authority, and the root helper takes a site's file and the one
`node-wg-peers` renders for the authority host. With a key switch scheduled at the Python
authority, both sites and the authority host's peers move to the next key at the switch
time, and the root helper gives the SIM site's interface the next private key. Set
`GOIP_AGENT_BINARY` to the built binary.

`tests_postgres/test_node_transit.py` checks the agent against the Python node, whose
channels (`goipcontrol/node_link_channel.py`) follow the same rules (NL-38). A Python
channel service and an agent process hold one channel, answer each other's `PING`, and when
both dial keep the channel the lower node UUID dialled, in both orders of the UUIDs. Then
the Python authority, two NAT agent processes and the Python transit node (`python -m
goipcontrol node-transit`) carry the stack scenario byte for byte; the Python transit node
reports its channels in its heartbeats, closes the route at the gateway when the SIM site
stops and at the SIM site when the gateway stops, and after its own restart registers a
higher epoch and carries the route's next generation. Set `GOIP_AGENT_BINARY` to the built
binary. CI sets it to the debug build of the workspace, so both modules run on every push.

`tests_postgres/test_node_card.py` runs a gateway agent as owner end against a Python node as
card device end: the bank slot registers with the server's Remote SIM listener, which runs the
node (`python -m goipcontrol remote-sim-listen --node-address ...`). The stack scenario's card
exchange crosses the leg byte for byte, and the leg closes as NL-37 states when the slot
disconnects, is replaced, loses its grant key or loses the owner's channel. The same variable
runs it.

`tests_postgres/test_node_owner.py` is the reverse: the GoIP line registers with the server's
Remote SIM listener, whose Python node is the owner end, and a SIM agent holds the bank slot.
The stack scenario crosses byte for byte; the owner measures the path with route `PING`,
renews the grant, and closes the route when the line leaves, the slot disconnects or is
replaced, the binding is released or the SIM site stops. The same variable runs it.

Both modules also read the server's leg records (`node_link_legs`, NL-39) after the run: each
leg the Python node held, with who ended it and why. The server is also the authority in
these tests, so they read its join of the route too (NL-40): both ends' records arrive while
the legs run, the Python node's from its database and the agent's from memory, and each end
names its own cause. A gateway agent that stops with a leg open has that record closed as
`restart` when it registers again.

`tests/wireguard_peers.rs` checks which peers of the authority's list the agent writes:
a peer without a key or at a reserved address left out, and each peer's key in force by
the agent's clock. The peers file itself, the root side and the vectors from the Python
module are tested in the crate (`wireguard/README.md`).

`tests/relay_transit.rs` runs a gateway node, a transit node and a SIM node over an
in-memory network: the route and a reset and ATR cross with `hops` 1; the transit node
refuses an `OPEN` whose grant does not name it, one from another node than the gateway
node and one it cannot pass on; the SIM node takes the route only from the named transit
node; a forwarded envelope is not forwarded again; a `CLOSE` from either end removes the
entry; and a lost channel or an envelope that cannot pass closes the route at both ends.

`tests/relay_paths.rs` steps three relays on a clock over an in-memory network whose
channels each have their own latency: a direct route and a route through a transit node
measure their end-to-end RTT; no `PING` goes before the `OPEN_ACK`; a path slower than the
binding's limit, one without a limit beyond the 2-second ceiling, and one whose every RTT is
under the limit but whose variation is not, each close their leg with
`CLOSE(path_degraded)`; a steady path under the limit stays live for 30 seconds; and a
`PONG` with a stamp the owner end did not send gives no sample.

The same fleet checks the leg records of both ends (NL-39): a degraded path, the line
leaving, the bank slot lost, replaced or taking no frame, a lost channel with a reset in
progress, a refused `OPEN`, an `OPEN` the channel refuses, a second `OPEN_ACK`, an `ERROR`
that either end sends for a broken rule, a bank silent after a reset, a newer generation on
another bank slot and a `CLOSE` that crosses an end already decided; who ended each leg and why, whether
the bank slot was lost, whether an exchange was open and the path's estimate. `tests/relay_stack.rs`
checks in every remote scenario that each leg opens once, goes live at most once and ends at
most once with a known cause, and that every card record has its owner record.

`tests/relay_grants.rs` checks the grants of live card legs at both ends with a scripted
authority: renewals that replace the grant in force or end the leg with `ERROR`, an
expired grant on an idle leg, a reset, read, UPDATE or SELECT in progress that finishes
first, a new exchange refused while draining, the 35-second bound, a revoked key, and the
owner end's `GRANT` only on the live leg of its generation; and the card device end's record
of each leg ended by its grant, with whether an exchange was open.

`tests/relay_over_link.rs` also replays the relay traces with the bank behind a card device
end on a second node; the outputs must equal those of the Python relay with a local bank.

`tests/test_agent_vectors.py` in the Python suite fails when the reference changes and the
vectors were not regenerated. A change to either implementation needs both suites to pass.

## Running the agent

```bash
opengoip-agent --config /etc/opengoip-agent/agent.conf --check
opengoip-agent --config /etc/opengoip-agent/agent.conf
```

The agent reads its configuration, commits the next node epoch to `epoch_file` (NL-19),
binds the device sockets and, with peers, a `listen` port or an authority, the Node Link
channels, and serves until SIGTERM or SIGINT. The configuration file always holds:

- the credential table (`[endpoint]`);
- the bindings with a local bank slot (`[binding]`).

With `authority = address:port`, the node authority holds the cross-site bindings and the
peers and signs the grants. The agent registers with its epoch and listen port, heartbeats,
and refreshes the grant keys, its bindings and its peers every `authority_interval`
seconds (30 by default) on a thread of its own, so a slow authority never holds up the
relay. The authority counts a channel report for 120 seconds, so an interval above that
leaves this node's channels unmeasured for transit selection. Its peers are the nodes that share an unreleased binding with it, each with its
tunnel address and registered listen port (NL-08): the agent dials the public ones,
accepts channels only from their addresses, and follows the list. A peer that leaves the
list, or whose tunnel address changes, loses its channel and with it its card legs; a peer
whose listen port changes is dialled there next. A `[peer]`, a `[binding]` with `sim_node`
and any `[card]` section are errors in this mode. Without `authority`, the file plays the
authority's part for a lab: it also holds the peers and their tunnel addresses
(`[peer]`), the cross-site bindings with their `route_id` and grant, and the card legs
that the node accepts (`[card]`).

`src/config.rs` documents every key. `deploy/gateway.conf.example` and
`deploy/sim-site.conf.example` describe a gateway site and a NAT SIM site joined by
WireGuard. `deploy/opengoip-agent.service` runs the agent under systemd with a dynamic
user, and passes it the root-only configuration as a credential.

### WireGuard peers

The agent holds no WireGuard key and no capability, so it does not configure the
interface itself. With `wireguard_peers = /run/opengoip-agent/wg-peers.conf` (and an
authority) it writes the WireGuard peers of the authority's peer list to that file, whole
and only when they change: one `[Peer]` per listed node that the operator enrolled with a
key, with that key, the node's tunnel address as the only allowed IP (`/32`), its underlay
endpoint when it has one and, when this node is NAT, `PersistentKeepalive = 25` toward a
peer with an endpoint (NL-12). It leaves out a peer without a key and one at its own or the
authority's tunnel address (`wireguard_peer_left_out`).

Root applies the file with `opengoip-wg apply --interface wg0 --network 10.70.0.0/16`
from `wireguard/deploy/opengoip-wg-peers.path` and `.service`. The checks it makes, the
authority host's file, the units and key rotation are in `wireguard/README.md`. At a
scheduled key switch the agent rewrites the file by its own clock, without waiting for the
next peer list, and logs `wireguard_interface_key key=` whenever the key its file names
changes.

The agent opens a binding when its line is registered and, for a remote bank slot, the
channel to the SIM node is up. It tries again while the line has no route. With an
authority, each `OPEN` asks it for the next generation, only once the line device is
attached and in no route, and a grant valid for 10 minutes;
the authority refuses a node whose epoch is not the registered one. Without an authority,
a remote binding's generation is `epoch << 16 | n` for its n-th `OPEN` in this process,
so every `OPEN` after a restart has a higher generation than any before it (NL-19, NL-20),
and a grant is a text that the gateway site's `[binding]` and the SIM site's `[card]`
share. The pause between `OPEN`s of a leg that does not come up doubles up to 60 seconds.
A binding that the authority releases closes its route.

Two NAT sites reach each other through a public **transit node** that the authority names
for each generation and the grant signs (NL-10). The operator lists one to eight transit
candidates per binding (`node-binding-add --transit-node`, repeated, in order of
preference). Each site has every candidate as its peer for that binding, and each
candidate has both sites. With every heartbeat the agent reports the last channel `PING`
round trip of each active channel in microseconds. At each `OPEN` the authority takes the
candidates registered with a listen port and adds the two sites' reported round trips to
each, from reports no older than 120 seconds. It leaves out a candidate whose sum reaches
the route's limit, and names the one with the lowest sum. The transit node of the current
generation stays while it is within 10 ms, or a tenth of the best sum if that is more. A
candidate that one site has not reported is unmeasured; without a measured candidate the
first unmeasured one in the operator's order wins, and without any the `OPEN` is refused
with 409, using no generation. The `OPEN` reply names the transit node; the gateway agent
takes only one of the binding's candidates and sends the route's envelopes there, and a
binding whose transit node changes between generations is not released. It asks for a
generation only while it has a channel to a candidate. When the reply names a node outside
the candidates (`route_open_refused`) or one it has no channel to (`route_open_unsent`), it
backs off as after an `OPEN` that did not come up. The transit node takes the `OPEN` only from the gateway node and checks
its grant with the published keys, as the SIM site does, then passes it and every later
envelope of the route on with `hops` 1. It forwards nothing that crossed a transit node
already or comes from a node that is not an end of the route. When it loses the channel to
one site, or cannot pass an envelope on, it closes the route at both ends:
`CLOSE(card_lost)` to the gateway site, which ends the route as on a lost bank slot, and
`CLOSE(line_lost)` to the SIM site, which frees the bank slot and keeps it connected. The
SIM site takes a route through a transit node only from that node, one hop away, and a
direct route only from the gateway node. `deploy/transit-node.conf.example` is a transit
node: public, with an authority, and no devices of its own.

The gateway agent measures the path of every card leg it owns with a route `PING` each
second, end to end through a transit node too (NL-23). Each `PONG` gives an RTT sample on
the agent's monotonic clock, smoothed as TCP smooths its own (RFC 6298); a `PING` that has
no `PONG` within the limit counts as lost and as a sample of its age. The limit is the
binding's `rtt_limit_ms` (`node-binding-add --rtt-limit-ms`, or `rtt_limit_ms` in a
`[binding]` without an authority), at most 2000 ms: the owner core repeats a GET RESPONSE
after 2 seconds, so a slower path would fire the repeat before a normal reply came back.
Without a limit the binding gets the 2000 ms ceiling. The ceiling follows from the relay's
own timer; it is not a measured modem or card tolerance, which the operator states per
binding. After three samples, once the RTT plus four times its variation reaches the limit,
the gateway closes the leg with `CLOSE(path_degraded)` and ends the route as on a lost
bank slot; the SIM site frees the bank slot and keeps it connected. Before it asks the
authority for a generation, the gateway refuses the route's next `OPEN` for 10 seconds
after a degradation, one channel `PING` interval, and then while the last channel `PING`
to every reachable next hop (the SIM site, or the transit candidates) took as long as the
limit or longer. Through a transit node the gateway sees its own hop only; the authority's
choice adds the SIM site's from its reports, and the route's own `PING`s measure the whole
path once it is open.

With an authority, the gateway agent renews the grant of each live card leg once half of
the time to its `not_after` has passed (`POST /bindings/{route}/grant`), and sends it to
the SIM site as `GRANT` (NL-22). A failed call is retried after 5 seconds; after a refusal
the gateway lets the grant run out.

The SIM site checks every card leg's grant offline with the keys it last fetched: the
signature, the key's window, the route and generation of the `OPEN`, the descriptor, the
receiver and the expiry, with 300 seconds of clock skew allowed (NL-17). It checks the
grant in force again at every route check (2 seconds) and takes a renewal that keeps the
leg's profile. When the grant expires, no new card exchange starts: a reset or a new
command closes the leg with `CLOSE(grant_expired)` instead of reaching the bank. An
exchange in progress may finish within 35 seconds, the owner core's limit for a silent
bank; then the leg closes with `CLOSE(grant_expired)`. A grant whose key the authority no
longer publishes closes the leg with `CLOSE(grant_revoked)` at once. The bank slot stays
connected for the next `OPEN`. Both sites need a synchronized clock.

With an authority, the agent keeps a record of every card leg it holds, as owner end or as
card device end (NL-39), and reports the records every 5 seconds with
`POST /node-link/v1/nodes/{node}/legs`, at most 32 a call, again after each change the authority has not taken, and
once more when it stops (NL-40). The records stay in memory, at most 4096; a record goes once
the authority has taken its last change and the leg has ended, and when the limit is reached
the oldest goes first. The authority closes the records a stopped process left open when the
node registers again. Their times are the wall clock, as the authority's are; the relay's
own clock is monotonic and never leaves the agent.

`deploy/gateway-authority.conf.example` is the gateway site with an authority. The
authority itself is `python -m goipcontrol node-authority --host <tunnel address>`
(`../deploy/native/opengoip-node-authority.service`); the operator enrolls nodes, adds and
releases bindings and rotates grant keys with the `node-*` commands of `goipcontrol`. A
transit node may be an agent with `listen` and no devices, or the server itself:
`python -m goipcontrol node-transit --address <tunnel address> --authority <address:port>`
(`../deploy/native/opengoip-node-transit.service`) runs the database's node as a transit
node, enrolled at the authority like any other, and writes the same `channel_*`, `peer_*`,
`authority_*` and `transit_*` records.

Records go to standard error, one line each (`event key=value ...`), for the journal:

- device observations, rejections (at most 20 a minute), and session and leg closes;
- relay events, route opens (`route_opened`, with `transit` through a transit node) and
  closes, and an `OPEN` reply naming a transit node without a channel (`route_open_unsent`);
- the authority: registration, failures, grant keys, bindings added and released, refused
  `OPEN`s and refused card legs with their reason;
- grants of live legs: renewals sent (`grant_renewal`) and refused or failed, renewals
  taken (`grant_renewed`), expiry during an exchange (`leg_draining`), and legs ended for
  their grant (`leg_ended` with `grant_expired`, `grant_revoked` or `grant_invalid`);
- a transit node's forwarding entries: installed (`transit_opened`), refused
  (`transit_refused` with `path`, the grant check's reason or `unreachable`) and removed
  (`transit_closed` with `closed`, `channel_lost` or `unreachable`); a card leg refused
  for its path (`leg_refused` with `path`);
- the paths of card legs this node owns: the first measurement (`route_path`) and a
  degradation (`route_degraded` with `rtt` or `unanswered`), each with RTT, variation,
  samples, lost `PING`s and limit; a route refused before its `OPEN` (`route_refused` with
  `degraded` or `channel_rtt`) and admitted again (`route_admitted`);
- peers added, removed or changed from the authority's list (`peer_added`,
  `peer_removed`, `peer_changed`), and a list refused (`peers_refused`);
- channels that come up or go down, with the reason (`peer_removed` and `peer_changed`
  for a peer that left the list or moved);
- the end of every card leg this node holds (`leg_finished` with `role`, `by` and
  `reason`), records the authority refused (`leg_report_refused` with its reason), reports
  that failed (`leg_report_failed`), and records dropped at the memory limit
  (`leg_records_dropped`).

Exit status: 0 after a signal or a good `--check`, 1 when the agent cannot start (for
example an unreadable epoch file), 2 for a bad command line or configuration.

## Release build

```bash
cargo build --release --target aarch64-unknown-linux-musl
```

The release profile optimizes for size and builds one static binary, `opengoip-agent`.
Add `-p opengoip-wg` for the root helper, on nodes whose WireGuard peers the agent writes.
