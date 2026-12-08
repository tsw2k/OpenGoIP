# Stage 35 Python channel service result

Until this stage only the Rust site agent could hold a Node Link channel. The Python side had the envelope codec, the route endpoint, the relay peer session and the authority, but no channel: a Python node could not take part in a route. The agent's channel rules had never been written into the specification either; stage 25 noted that they should be before a second implementation was written.

This stage:
- makes those channel rules normative as NL-38;
- gives a Python node Node Link channels under them (`goipcontrol/node_link_channel.py`);
- adds the transit node's forwarding entries to the reference implementation (`goipcore.node_link.TransitTable`);
- runs a Python node as a transit node (`python -m goipcontrol node-transit`).

A Python node and an agent now keep the same one of two channels, and two NAT agents carry a card exchange through a Python transit node byte for byte.

The Node Link specification moves to revision 0.11.

## Specification revision 0.11

- **NL-38, channel session (new).** The rules the agent has followed since stage 25, now binding on both implementations:
  - **Pinning.** A channel is accepted only from a peer's tunnel address and takes that peer's node UUID. Any other connection, and a fifth one from a peer that has four, is closed at once without a byte.
  - **Handshake.** Both sides send `HELLO` at once. The channel is up when a side has the peer's `HELLO` and the `HELLO_ACK` of its own nonce. The refusals:
    - a `HELLO` naming another node ends the channel without a reply;
    - a version range without version 1 gets `ERROR(unsupported_version)`;
    - anything else before the channel is up, a second `HELLO` or `HELLO_ACK`, and a `HELLO_ACK` with another nonce get `ERROR(malformed)`;
    - a channel not up within the hello timeout (10 s) closes.
  - **Liveness.** Channel `PING` every ping interval (10 s), answered with `PONG`; the round trip is what the heartbeat reports. A channel closes after the silence limit (30 s) without a byte.
  - **Close.** A violation after the handshake gets a channel-scoped `ERROR`; a channel-scoped `CLOSE` or `ERROR` from the peer closes the channel without a reply.
  - **Duplicates.** Both sides keep the channel the lower node UUID dialled, or of one dialler the newer one. The losing channel gets `CLOSE(duplicate_channel)` and stays open for reading until the peer's `CLOSE`, the end of the stream or the hello timeout. Routes hear of a loss only when the channel that carries their envelopes closes.
  - **Dialling.** Each peer with a listen port is dialled from the node's tunnel address while there is no channel to it, with a pause (5 s) between attempts, and the peer list changes as NL-08 says.
  - **Back-pressure.** An envelope is refused on a channel with more than 1 MiB unsent.
- **NL-10.** A transit node holds no card device end. It refuses an `OPEN` that is not for it as transit node with `ERROR(unknown_route)`, or with `ERROR(malformed)` when the descriptor does not decode.
- **NL-37 note.** The transit node now has two implementations: the agent's, and the reference `TransitTable` run by the Python node over the NL-38 channels.
- **NL-T19 (new).**
  - A Python node and an agent hold one channel and answer each other's `PING`. When both dial, both keep the channel the lower UUID dialled.
  - Two NAT agents carry a card exchange byte for byte through a Python transit node that checks the authority's grant.
  - That transit node closes the route at one site when it loses the other.
  - After a restart with a higher epoch it carries the route's next generation.

## Reference forwarding (`goipcore/node_link.py`)

`TransitTable(node, epoch)` holds a transit node's entries (`TransitEntry`: generation, gateway, SIM node, gateway epoch, SIM epoch). It has no I/O: `send(node, envelope)` hands an envelope to a channel and returns False when it cannot, and `check(route_id, generation, descriptor, grant)` returns None or the reason a grant does not name this node. Each call returns `TransitEvent`s (`opened`, `refused`, `closed`, with a reason).

- **`OPEN` with `hops` 0 whose descriptor names a transit node.** The checks, in order:
  - from the descriptor's gateway node only, otherwise `path`;
  - the descriptor names this node, otherwise `not_transit`;
  - `check` accepts the grant, otherwise its reason;
  - the `OPEN` goes on to the SIM node with `hops` 1, otherwise `unreachable` with `ERROR(unknown_route)`.

  The first three failures get `ERROR(grant_invalid)`. Any refusal removes the route's entry; a pass installs or replaces it with the `OPEN`'s epoch.
- **Any other `OPEN`** is refused with `ERROR(unknown_route)`, or `ERROR(malformed)` when its descriptor does not decode, and installs nothing.
- **Forwarding.** Every other envelope of a route with an entry goes to the other end with `hops` raised by one. The rules:
  - the SIM node's `OPEN_ACK` of the entry's generation records its epoch;
  - an envelope from a third node gets `ERROR(unknown_route)`;
  - one with `hops` already 1 gets `ERROR(malformed)`;
  - neither is forwarded.
- **Removal.** A `CLOSE` or `ERROR` of the entry's generation removes the entry after it passed; one of another generation passes and leaves the entry.
- **Loss.** An envelope that cannot go on, or `channel_lost(peer)` for either end, closes the route at both ends:
  - `CLOSE(card_lost)` toward the gateway with the SIM node's epoch, or this node's before the `OPEN_ACK`;
  - `CLOSE(line_lost)` toward the SIM node with the gateway's epoch;
  - both with the entry's generation and `hops` 1.

  This is the agent's behaviour (`agent/src/relay.rs`), written without a relay.
- **Unknown routes.** An envelope of a route without an entry gets `ERROR(unknown_route)`; `CLOSE` and `ERROR` get no reply.

## Channel service (`goipcontrol/node_link_channel.py`)

One asyncio event loop runs every channel of the node, under NL-38.

- **`Settings`:**
  - fields: node UUID, tunnel address, optional listen port, peers, and the four timers;
  - `validate` refuses a nil node, an unspecified address, listen port 0 and timers out of relation;
  - `check_peers` refuses the node itself, a repeated node or address, an unspecified address and port 0.
- **`ChannelService(settings, routes, log=...)`:**
  - **Start and stop.** `start` binds the listen port of a public node and dials every public peer. `stop` closes everything and waits for the channel tasks.
  - **`connect(peer)`** dials once from the tunnel address and runs the channel to its end; the dialler loop uses it.
  - **`submit(peer, envelope)`** queues on the active channel, and refuses without one or above 1 MiB unsent.
  - **`set_peers(peers)`** returns `PeerChanges(added, removed, changed)` and closes `peer_removed` or `peer_changed` channels as the agent's `Channels::set_peers` does.
  - **Inspection.** `channels()`, `connected`, `rtt`, `channel_report` (microseconds, capped at a minute) and a log of the last 64 closed channels.
  - **Routes.** `routes.receive(peer, envelope)` takes route envelopes and route `PING`/`PONG`. `routes.channel_lost(peer)` runs when the active channel closes, in the same step, so no envelope of a new channel comes first.
  - **Records.** `log` hears `channel_up` and `channel_down peer= reason=`.
- **Close reasons** match the agent's:
  - `hello_timeout`, `unknown_node`, `malformed`, `unsupported_version`;
  - `duplicate_channel`, `silent`, `closed_by_peer`, `error_from_peer`, `peer_closed`;
  - `peer_removed`, `peer_changed`, `stopped`;
  - for socket errors, `tcp_peer_reset` and `tcp_error`.

## Transit node (`goipcontrol/node_transit.py`, `node-transit`)

- **`python -m goipcontrol node-transit --address ADDR --authority HOST:PORT`:**
  - Options: `--listen` (default 7400), `--interval` (default 30 s), and the four channel timers.
  - It checks the schema and takes this database's node UUID.
  - It commits a new epoch (`node_identity.start_epoch`, worker `node-transit`) before any channel (NL-19).
  - It runs until SIGTERM or SIGINT and exits 0.
- **`AuthorityClient`:**
  - Plain HTTP/1.1 from the tunnel address, one request per connection, 5 s per call and at most 1 MiB of reply, as `agent/src/authority.rs`.
  - Calls: `register` with the listen port, `heartbeat` with at most 256 channel reports, `grant_keys`, `peers`.
  - Errors: `Unreachable`, `Refused(status, message)` and `Invalid`.
  - The WireGuard fields of the peer list are not used. The host's WireGuard peers come from `node-wg-peers` when the transit node is the authority's host, or from a site agent's helper.
- **`refresh`:**
  - It registers, then sends heartbeats; a 409 makes it register again.
  - Each round it refreshes the grant keys and the peers, logging `grant_keys` when they change and `peer_added`, `peer_removed`, `peer_changed` or `peers_refused` as the agent does.
  - After a failure (`authority_failed`) it retries within 5 s.
- **`TransitRoutes`:**
  - It runs `TransitTable` over the channels.
  - It checks a grant with `node_grant.verify` under the published keys, with this node as receiver; `no_authority` until the first refresh.
  - Records: `transit_opened`, `transit_refused ... reason=`, `transit_closed ... reason=`.
- **Deployment.** New `deploy/native/opengoip-node-transit.service` runs it as `opengoip` from `/etc/opengoip/platform.env` (`OPENGOIP_NODE_TRANSIT_ADDRESS`, `OPENGOIP_NODE_AUTHORITY`). The installer does not enable it.

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_link.py` `TransitTests` (10 new) | • **`OPEN` taken:** from the gateway with a valid grant it goes on with `hops` 1, and the entry holds the gateway's epoch.<br>• **`OPEN` refused:** from the SIM node or a third node (`path`); naming another transit node; with a refused grant; with no way on (`unreachable`, `ERROR(unknown_route)`). A refusal removes an existing entry.<br>• **Other `OPEN`s:** one with `hops` 1, one without a transit node and one with a bad descriptor are refused, unchecked.<br>• **Forwarding:** both directions; the SIM epoch from the current `OPEN_ACK` only; a third node and `hops` 1 refused.<br>• **Removal:** `CLOSE` and `ERROR` of the entry's generation remove it, older ones pass; replies without an entry.<br>• **Loss:** a lost channel to either end, or an envelope that cannot go on, closes both ends with the right reason, epoch, generation and `hops`. |
| `tests/test_node_link_channel.py` (15 new, loopback sockets, one address per node) | • **Up and running:** a NAT node dials a public node and a route envelope crosses; both measure RTT and the report is in microseconds; the public node hears of the loss once when the NAT node stops.<br>• **Duplicates:** two public Python nodes dialling at once keep the channel the lower UUID dialled, with no route loss; the same dialler's newer channel wins; a losing channel drains, still delivers envelopes, and closes after the hello timeout.<br>• **Refusals:** an unknown address, a fifth channel, a `HELLO` from another node (no reply), an unsupported version range, an envelope before the handshake, a second `HELLO`, a `HELLO_ACK` with another nonce, and garbage each close as NL-38 says.<br>• **Liveness:** `PING` answered with the same timestamp; route `PING` goes to the routes; `CLOSE` and `ERROR` from the peer, where `CLOSE(9)` is a duplicate and `ERROR(9)` is not; a silent peer gets `PING`s, then closes; a peer that never finishes the handshake closes.<br>• **Peer list:** a wrong port, then the right one; a port change keeps the channel; removal; an address change; a peer removed while its dial is under way gets no channel; seven invalid lists and six invalid settings refused.<br>• **Back-pressure:** a peer that stops reading fills the kernel buffers, then `submit` refuses above the limit. |
| `tests/test_node_transit.py` (8 new) | • **Replies:** HTTP/1.0 and 1.1, `Content-Length` honoured, and 10 malformed replies each with its reason.<br>• **Client:** each call against a scripted authority, from the client's own loopback address, with the agent's bodies; the 256-report bound.<br>• **Refusals:** status and message; 6 bad key lists and 8 bad peers; a short body; a reply over 1 MiB; a closed port and a silent server (`Unreachable`).<br>• **`refresh`:** register, keys, peers, heartbeat, then a 409 heartbeat and a new registration; a refused list; keys logged once; failures retried before the interval.<br>• **`TransitRoutes`:** `no_authority`, a valid grant, `expired`, `route`, `unknown_key`, and the routes' own clock; the records of opened, refused, closed and unreachable entries. |
| `tests_postgres/test_node_transit.py` `test_both_keep_the_channel_dialled_by_the_lower_node_and_carry_envelopes` (new) | For each order of the UUIDs:<br>• an agent process dials a Python node, which then dials too; both keep the channel of the lower UUID;<br>• the agent answers a `DELIVERED` of an unknown route with `ERROR(unknown_route)`;<br>• the channel outlives both 2 s silence limits;<br>• when the agent stops, the Python routes hear of the loss once. |
| `tests_postgres/test_node_transit.py` `test_a_route_between_two_nat_agents_runs_through_the_python_transit_node` (new) | **Setup:** the Python authority on PostgreSQL, two NAT agent processes, and the Python transit node as a process, enrolled with the database's node UUID.<br>**Route:** the stack scenario crosses byte for byte, with no refusal; the transit node's heartbeats report both channels to the authority.<br>**Next generation:** opens through it with new devices.<br>**SIM site stops:** `transit_closed ... reason=channel_lost` and `route_closed ... bank_lost=true` at the gateway, whose channel stays up. The gateway's next `OPEN`s are refused with `unreachable`.<br>**SIM site restarts:** its next leg runs through the transit node.<br>**Gateway stops:** the SIM site keeps its bank slot, and the restarted gateway's leg comes through.<br>**Release:** every side drops its peers, and the transit node exits 0 with `stopped`. |
| `tests_postgres/test_node_transit.py` `test_the_sites_lose_the_route_with_the_python_transit_node_and_regain_it_after_its_restart` (new) | **Transit stop:** both sites report `channel_down` for it, and the gateway closes the route as on a lost bank slot.<br>**Restart:** the transit node registers a higher epoch, and the route's next generation runs through it with the devices still connected. |
| `systemd-analyze verify` | `opengoip-node-transit.service` passes, with stub `postgresql.service` and `opengoip-migrate.service` and the interpreter path pointed at `python3`. |

`tests_postgres/test_node_authority_agents.py` now keeps its setup in `AuthorityCase`, which the new module reuses; its tests are unchanged.

## Mutation checks

Each change was applied to a copy of the tree, the tests below were run, and the change was reverted.

| Code | Tests | Outcome |
|---|---|---|
| `goipcore/node_link.py` (`TransitTable`), `goipcontrol/node_link_channel.py`, `goipcontrol/node_transit.py` | `tests/test_node_link.py`, `tests/test_node_link_channel.py`, `tests/test_node_transit.py` (workstation) | 50 of 51 fail the tests, each through a named test. One equivalent change survives. |
| `goipcontrol/__main__.py`, `goipcontrol/node_transit.py` | `tests_postgres/test_node_transit.py` (lab VM, with the agent binary) | 3 of 3 fail the tests. |

The offline changes:
- **Transit `OPEN`:** from any node, not naming this node, the grant unchecked, `hops` ignored, a refusal keeping the old entry.
- **Transit forwarding:** no SIM epoch, the SIM epoch from any generation, a third node forwarded, a `CLOSE` of any generation removing the entry, a `CLOSE` keeping it, an envelope that cannot go on ignored, the wrong epoch or `hops` 0 on the closing envelopes, a lost channel ignored, no reply for an unknown route.
- **Duplicates:** keeping the higher UUID's channel, keeping the older of one dialler's channels, no `CLOSE(duplicate_channel)` on the old channel, `ERROR(9)` taken as a duplicate.
- **Handshake:** an unknown address accepted, a `HELLO` from another node, the version range or the nonce unchecked, envelopes before the handshake, a `HELLO` after it.
- **Liveness:** no `PONG`, no `PING`, no silence limit, no hello timeout, no RTT recorded, the routes not told of a lost channel.
- **Limits and peers:** a fifth channel, no buffer bound, a removed peer, an address change or a port change not acted on, an invalid list taken, a dial completed after its peer was removed.
- **Transit node:** grants checked without keys, the wall clock instead of the routes' clock, no new registration after 409, heartbeats without the channel report, retries only at the interval, an error status taken as success, `Content-Length` or the reply limit ignored, keys not stored, peers not followed, more than 256 reports, registration without the listen port.

The process-level changes: a fixed epoch passed to the node instead of the committed one, registration without the listen port, and a stop that leaves the channels open.

The survivor drops the line that starts the drain when a node finds its own new channel losing. The channel's session starts the same drain at its next loop step, because `channel_up` has already marked the channel as retiring; the agent has the same two places. The change is equivalent.

The checks found two faults:
- **`ChannelService.stop()` could spin forever.** It waited for its tasks with `gather` until the set of tasks was empty. A task that had finished but whose removal callback had not run yet made `gather` return without yielding to the event loop, so the callback never ran. The dial-race mutation exposed it. `stop()` now waits only for unfinished tasks, and `test_a_peer_removed_while_its_dial_is_under_way_gets_no_channel` was added for the race itself.
- **The silent-peer test could loop.** Under the no-silence-limit change it read `PING`s forever and was ended only by the 300-second timeout; it now fails after 30 `PING`s.

## Commands and outcomes

The PostgreSQL suite ran on the lab VM; the offline tests and the offline mutations ran on the workstation. No Rust code changed.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 207 tests passed, 33 of them new, in three runs; `tools/agent_vectors.py --check` matches. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 195 tests ran (192 before this stage); 191 passed, including the 3 new end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. This run came before the `stop()` fix. |
| `GOIP_TEST_MODULE=test_node_transit tools/test_postgres.sh` after the `stop()` fix | 3 of 3 passed, in two runs. |
| `cargo test` | Not run again: no Rust file changed, and the agent binary of stage 34 served the process tests. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **No Python owner end or card device end.** Relay registration and lifecycle records of peer sessions, and NL-34 to NL-37 for `RelayPeerSession` and `CardSide`, are still to come. A Python node therefore carries routes only as a transit node, and refuses every other `OPEN`.
- **No route `PING` from Python.** A Python transit node forwards route `PING` and `PONG`, but a Python owner end that measures a path (NL-23) does not exist yet.
- **WireGuard on the transit host.** The Python node writes no WireGuard peers. On the authority's host `node-wg-peers` already lists every enrolled node; a transit node on another host needs a site agent's helper or the operator's peers.
- **One event loop.** All channels of a Python node share one asyncio loop. A slow `routes.receive` holds up every channel, and no load figure for a Python transit node has been measured.
- **Mutual TLS.** NL-12 also allows mutual-TLS channels; neither implementation has them.
- **No shared vector for transit or the channel session.** Both implementations are checked against each other through processes, not against stored vectors.
- **Still pending:** the catalogue, policy and observation projection of phase 3.
- **Testing.** No real WireGuard interface, hardware or WAN test is claimed; the nodes ran on loopback addresses.
