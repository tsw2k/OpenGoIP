# Stage 37 Python card device end result

Until this stage a Python node could only forward routes as a transit node. A bank slot had to sit behind a SIM site agent to serve a route that another node owns. The usual central server, where SIM banks register with the Remote SIM listener, could not lend a slot to a GoIP at a remote site.

This stage:
- runs the server's Node Link node inside its Remote SIM listener (`remote-sim-listen --node-address ... --node-authority ...`);
- makes the listener's bank slots the card device end of routes that another node owns, such as a gateway site agent next to the GoIP (placement (c) of NL-31);
- follows the rules the site agent follows for that end: NL-21, NL-22, NL-28 and NL-34 to NL-37;
- keeps transit forwarding in the same node, so one node runs one Node Link process;
- turns `node-transit` into the same runner without bank slots.

The wire protocol, the authority's API and the schema do not change. The Node Link specification moves to revision 0.13 for the normative text and NL-T21.

The Python owner end (`RelayPeerSession`) is not part of this stage. A route still needs an agent or the phase 1 code as its owner.

## Specification revision 0.13

- **NL-10.** A transit node without bank slots still refuses an `OPEN` that is not for it as transit node. A node with bank slots gives that `OPEN` to its card device end.
- **NL-32.** The card device end of placement (c) is a SIM site agent or a Python node whose Remote SIM listener holds the bank slot.
- **NL-34 and NL-37.** The text names `goipcontrol/node_card.py` as the Python implementation of the card device end. It states that the listener takes a leg's card frames as it takes a local route's, without database work per frame. A Python owner end must still follow the same rules.
- **NL-T21** (new acceptance item). A bank slot of a server's listener serves a gateway agent's route through the server's Python node:
  - the card exchange crosses byte for byte;
  - the leg closes with `card_lost` when the slot disconnects, and with `normal` when a new registration replaces it;
  - a revoked grant key ends the leg at the Python node;
  - when the owner's channel ends, the slot stays registered.

## `goipcontrol/node_card.py`

`CardLegs` is the card device end. It holds a route table for its legs and a reference to the listener's `NativeRelay`.

### Opening a leg

An `OPEN` is taken in this order:
1. **Path.** The `OPEN` must come directly from the gateway node (`hops` 0), or one hop from the transit node that the descriptor names. Otherwise it is refused with `ERROR(grant_invalid)` and `leg_refused reason=path`.
2. **Node and grant.**
   - The descriptor's `sim_node` must be this node; otherwise the reason is `not_sim_node`.
   - The grant is verified under the authority's published keys, with this node as receiver; otherwise the reason is the verifier's (`no_authority` before the first key list).
3. **Bank slot.** The slot for the descriptor's `sim_wire_id` must be:
   - registered and current;
   - not closing;
   - not in a local route;
   - not behind another leg.

   Otherwise the `OPEN` is refused with `ERROR(unknown_route)`, and the owner tries again.
4. **Accept.** The leg is fenced and accepted. `OPEN_ACK` carries `reported` delivery for a TCP slot on Linux. The leg is recorded as `leg_opened` and as a `card_leg_opened` relay event of the slot in `device_connections`.

### Carrying frames

- **From the owner.** `FRAME` and `CONTROL` reach the bank readdressed to the slot's wire id. A reset marks the slot `bank_reset_dispatched`, for every later leg of the slot (NL-35).
- **Delivery.** A `DeliveryTracker` maps the leg's inner bytes to the slot's TCP offsets. `DELIVERED` reports the acknowledged prefix after each delivery and every 50 ms, as often as the site agent sends it (NL-21).
- **From the bank.** Card frames go to the owner readdressed to the gateway's wire id.
  - A keepalive is answered by the relay as before and also forwarded (NL-34).
  - A card frame before any reset is a startup ATR. The relay records it on the slot as it does for an unbound slot, and it is not forwarded (NL-35).
- **Reader hints (NL-36).** `Hints` follows the owner's card trace from the frames that cross the leg:
  - whether the bank's ATR is still awaited, which a required ATR must be valid to end;
  - the size of the reply to a pending GHSFVT Long Command GET RESPONSE;
  - whether an exchange is in progress.

  The relay's `expects_bank_atr` and `bank_get_response_size` answer from these hints for a slot behind a leg.

### Closing a leg (NL-37)

| Event | Close |
|---|---|
| The slot disconnects or expires | `CLOSE(card_lost)`. An expiring slot first reports what the bank acknowledged. |
| A new registration of the slot replaces the connection | `CLOSE(normal)` |
| The slot takes no more data, or the channel takes no more envelopes | `CLOSE(card_lost)` |
| `CLOSE(card_lost)` from the owner, which gave up on the exchange | The slot's connection is aborted (`card_leg_aborted`). Any other close leaves the slot connected. |
| The owner's channel is lost | The leg is forgotten, and the slot stays registered for the next `OPEN`. |

### Grants (NL-18, NL-22, NL-28)

- **Renewal.** A `GRANT` that verifies with the same profile replaces the grant in force (`grant_renewed`). A changed profile ends the leg with `ERROR(grant_invalid)`; an expired grant ends it with `ERROR(grant_expired)` (`leg_ended`). A draining leg takes no renewal.
- **Check every second.**
  - A grant whose key is no longer published ends the leg with `CLOSE(grant_revoked)`; so does an invalid grant.
  - An expired grant ends an idle leg with `CLOSE(grant_expired)`. During an exchange, the leg drains instead (`leg_draining`). It ends when the exchange ends, when the owner starts another exchange, or after the bank silence limit (35 s). A grant that seems valid again does not undo the draining.

## The relay and the listener

`NativeRelay` gets a `legs` attribute, which the node sets, and these hooks:
- `handle`: a slot behind a leg goes to `handle_leg` before any lock or database work. Only the startup-ATR record touches the database.
- `keepalive`: answers, then forwards the keepalive over the leg instead of planning a local route.
- `register` (a new registration replaces the slot) and `disconnect`: close the leg.
- `expire_tcp_socket`: reports the slot's acknowledged prefix before it aborts.
- `attach`: no local route takes a slot that serves a leg.
- `expects_bank_atr` and `bank_get_response_size`: answer from the leg's hints.

The listener passes a leg's card frames (commands 0, 50, 200 and 201) to the relay as it passes a local route's, without the registration path's database round trip. `physical_route` stays `None` for a slot behind a leg, so a bank report does not reset a local authorization. The owner end does that when the report arrives over the leg (NL-37).

## The node runner

- **`node_transit.run`** is the node's runner, split out of `serve`. It commits nothing itself: the caller commits the epoch first (NL-19). It registers, sends heartbeats, refreshes keys and peers, and writes the WireGuard peers file. It also runs the routes' `maintain` coroutine when they have one.
- **`serve`** (`node-transit`) runs it with `TransitRoutes`.
- **`remote_sim_listener.listen`** takes `node_card.NodeOptions`. With them it runs the node with `NodeRoutes` (transit plus card legs) in its task group.
  - The listener commits the epoch under the worker name `remote-sim-listen`.
  - SIGTERM or SIGINT stops the node, aborts the listener's device connections and ends the process with status 0. Without a node the listener behaves as before.
- **Command line.** `remote-sim-listen` gets `--node-address`, `--node-authority`, `--node-listen` (default 7400), `--node-interval` (default 30), `--wireguard-peers` and the four channel timers as `--node-*`. The option checks are shared with `node-transit`.
- **systemd.** `deploy/native/opengoip-node-transit.service` explains in its header how to run the node inside the listener with a drop-in for `opengoip@remote-sim-listen.service`, and that the transit unit then stays off.

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_card.py` (26 new) | An owner end played with the reference route table, and bank slots as relay sessions with recording writers:<br>• **Opening:** the slot is attached, frames and controls cross readdressed, and the reset marks the slot.<br>• **Refusals:** a wrong path, through a transit node from another peer, `not_sim_node`, a grant for another route and no keys are refused with `grant_invalid`; a missing, busy (local route or other leg) or closing slot gets `unknown_route`. An `OPEN` one hop from the named transit node is taken.<br>• **Local routes:** a leg keeps its slot against the relay's own route planning.<br>• **Bank rules:** keepalives answered and forwarded; a startup ATR kept, and a reset of an earlier leg counted for the next; plain `tcp` hints through reset, ATR, PPS, SELECT and a repeated GET RESPONSE; a required ATR waits for a valid one.<br>• **Closes:** disconnect gives `card_lost`, replacement gives `normal`, the owner's `card_lost` aborts the slot and `normal` does not; a full slot or channel ends the leg.<br>• **`DELIVERED`:** the acknowledged prefix, nothing when nothing is new, and a report before expiry.<br>• **Owner channel lost:** the leg ends and the slot stays.<br>• **Grants:** a renewal kept or refused for a changed profile or expiry; a revoked key; an idle leg ending at expiry; draining until the ATR ends the exchange, a refused new exchange, and the deadline although the grant seems valid again.<br>• **Dispatch:** transit routes still forwarded; an unknown route answered with `ERROR(unknown_route)`. |
| `tests/test_node_card.py` `test_the_listener_carries_a_legs_frames_as_a_local_routes` | All 215 stored listener sessions with a route (`agent/vectors/listener.json`), played with a card leg instead of a local route, give the same socket writes, relay calls and database records, without the authorization resets. |
| `tests_postgres/test_node_card.py` (new) | **Setup:** a gateway site agent as owner, a bank slot (wire id 501, `tcp_rc4`) provisioned at the server, the listener with its node as a process, and the authority on PostgreSQL.<br>**Scenario:** the stack scenario's card exchange crosses the leg byte for byte. `card_leg_opened` is recorded, and no card frame of the leg wrote an `accepted` row. The line leaves first, so the owner closes without a bank loss.<br>**Bank loss:** with new devices, the slot disconnecting gives the owner `bank_lost=true`, and the slot's close is recorded.<br>**Replacement:** the slot registers again and takes the next leg. A second registration closes that leg with `bank_lost=false`, and another opens; generations only grow.<br>**Key revocation:** a second key is added and the first revoked; the Python node ends the leg (`leg_ended reason=grant_revoked`), and the owner opens the next one under the new key.<br>**Owner gone:** the gateway agent stops; the channel goes down, the slot stays connected, and a new gateway agent opens the next generation.<br>**Stop:** the listener exits with status 0 and logs `stopped`. |
| `tests_postgres/test_node_transit.py`, `test_remote_sim_registration.py` | 5 of 5 and 27 of 27 passed with the split runner and the relay hooks. |
| `tools/agent_vectors.py --check` | The stored vectors match: the listener and stack vector tools build `SimConnections` with the new `writers` set, and the listener stub has `leg_of`. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcontrol/node_card.py`, `goipcontrol/native_sim_relay.py`, `goipcontrol/remote_sim_listener.py` (38 changes) | `tests/test_node_card.py`, `tests/test_node_transit.py`, `tests/test_node_link_channel.py` (offline) | 37 of 38 fail the tests, each through a named test, three of them only after new checks (below). The 38th cannot fail: see below. |
| `goipcontrol/remote_sim_listener.py`, `goipcontrol/node_transit.py` (3 changes) | `tests_postgres/test_node_card.py`, `tests_postgres/test_node_transit.py` (lab VM, with the agent binary) | 3 of 3 fail the tests, one of them only after a new check (below). |

The offline changes:
- **Opening:** path, `sim_node` or grant not checked; a busy or closing slot taken.
- **Carrying:** frames or controls not readdressed; the reset not marked; bank frames addressed to the slot instead of the line; the delivered offset off by one.
- **Closes:** the owner's `card_lost` not closing the slot; every close closing it.
- **Grants:** a renewal's profile ignored; a revoked key treated as expired; draining never or without its deadline; a new exchange taken while draining; draining undone; a finished exchange not ending the leg.
- **Hints:** a repeated GET RESPONSE counted; the required ATR ignored; a reset keeping the bank's data state; the GHSFVT Long flag ignored.
- **Dispatch:** a lost channel keeping legs; transit `OPEN`s sent to the legs; an unknown route answered with nothing.
- **Relay hooks:**
  - replacement closing nothing, or closing as a loss;
  - keepalives not forwarded; a disconnect keeping the leg;
  - local planning taking a leg's slot;
  - both hints ignored;
  - a startup ATR forwarded;
  - no report before expiry;
  - a leg's frames handled as a local slot's.
- **Listener:** a leg's card frames sent through the database path.

The PostgreSQL-level changes: the node not started by the listener, the routes' maintenance not run, and the device connections not aborted at stop.

Four changes survived the first runs:
- **A draining leg whose grant seems valid again.** With the change, the check skipped such a leg, and no test reached the deadline in that state. The draining test now lets the grant seem valid again before the deadline, and the leg must still end.
- **A new reset keeping the bank's data state.** No test sent a second reset. The hints test now does, and the ATR is awaited again.
- **A leg's card frames through the database path.** Behaviour stayed the same, at the cost of a database round trip per card frame, which no end-to-end test sees. The new listener test plays the 215 stored route sessions with a card leg, and the extra database records appear.
- **The routes' maintenance not run.** No `DELIVERED` came after a delivery, and no grant was checked again. The PostgreSQL test did not depend on either. It now revokes the grant key and expects the Python node to end the leg.

The GHSFVT Long flag ignored survives and cannot fail: without that flag the card trace does not decode T=0, never reaches the `read` phase, and so never holds a pending GET RESPONSE.

In two early offline runs `tests/test_node_transit.py` `test_the_peer_list_gives_the_wireguard_peers_and_a_switch_follows_the_clock` also failed, beside the card tests that killed the change. It passed in five runs on its own. It is a clock-based test from stage 36; the failures came under load and are noted, not counted.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 245 tests passed. |
| `python tools/agent_vectors.py --check` | The agent vectors match the Python reference. |
| `GOIP_TEST_MODULE=test_node_card tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | Passed in each of four runs on the lab VM (about 29 s each). |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 198 tests ran on the lab VM; 194 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `systemd-analyze verify deploy/native/opengoip-node-transit.service` | Only the missing `/opt/opengoip` interpreter of this workstation is reported. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `cargo test` | Not run again: no Rust file changed. The PostgreSQL tests ran the agent binary of stage 36. |
| `pyflakes` | Not run: not installed on the workstation or the lab VM. |

## Open items

- **No Python owner end.** A route whose GoIP line registers with the Python gateway listener cannot yet use a bank slot at another node. That needs `RelayPeerSession` in `NativeRelay`, route `PING` (NL-23) and the leg records of the owner end.
- **Leg records stay local.** The Python node records `card_leg_opened` and the slot's close in its own `device_connections`, and logs the leg's other events. As at the site agent, the authority does not yet join the owner's leg record to the card end's close record (NL-37).
- **A race with local planning.** The relay's route planning checks the slot before its database work. A leg that opens during that work could meet a local route on the same slot. A leg takes only a slot that is free at that moment, and local planning skips a slot behind a leg, so only that narrow window remains.
- **One event loop.** The card legs share the listener's asyncio loop with all device sessions, as the transit node of stage 35 shares its loop with its channels. No load figure is measured.
- **Testing.** No real WireGuard interface, hardware or WAN test is claimed. The nodes ran on loopback addresses, and the bank was the stack scenario's recorded device.
