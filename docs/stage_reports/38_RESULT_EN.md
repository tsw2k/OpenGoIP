# Stage 38 Python owner end result

Until this stage a Python node could carry a route only as its transit node or as its card device end (stage 37). A GoIP line that registers with the server's Remote SIM listener could use only a bank slot of the same server. A route whose card was at another node needed a gateway site agent as owner.

This stage:
- makes the node that the Remote SIM listener runs the owner end of the routes of its lines (placement (a) of NL-31);
- follows the authority's bindings of the node, opens the card leg with the authority's grant, and renews it (NL-22);
- joins the leg to the line in one relay route, with a `RelayPeerSession` as the bank side, so that the relay's own timers, repeats and reports run on it as on a local route (NL-21, NL-34 to NL-37);
- measures the path with route `PING` and admits or closes routes by the binding's RTT limit (NL-23).

The wire protocol, the authority's API and the schema do not change. The Node Link specification moves to revision 0.14 for the normative text and NL-T22.

## Specification revision 0.14

- **NL-32.** A Python node with a Remote SIM listener implements placement (a) in `goipcontrol/node_owner.py`. Its card device end is a SIM site agent or another Python node.
- **NL-34 and NL-37.** The text names `goipcontrol/node_owner.py` as the Python owner end. The note that a Python owner end is not implemented is removed.
- **NL-T22** (new acceptance item). A GoIP line of a server's listener uses a SIM site agent's bank slot through the server's Python node as owner end:
  - the card exchange crosses byte for byte;
  - the route closes without a bank loss when the line leaves, and as a lost bank slot when the slot disconnects or the channel ends;
  - a replaced slot ends the leg normally, and the next generation opens;
  - three route `PING`s measure the path under the binding's limit;
  - the grant is renewed at half its life, with the generation kept;
  - after a release no `OPEN` follows;
  - every stack scenario that a remote leg can express gives the local relay's log when a Python owner node and a Python card node carry it.

## `goipcontrol/node_owner.py`

`OwnerEnd` is the owner end. It holds a route table for its legs, the node's bindings and a reference to the listener's `NativeRelay`, which gets it as `relay.owner`.

### Bindings

- The authority client gets `bindings()`, `open(route, epoch)` and `renew(route, generation, epoch)` (`goipcontrol/node_transit.py`). A listed binding is checked as the site agent checks it: descriptor fields, up to eight transit candidates with no repeat and no end node among them, the current transit node among the candidates, the flags, and `rtt_limit_ms` from 1 to 2000. A grant reply must name the route, a generation other than 0 (the asked one for a renewal) and a grant of the signed size.
- The node takes the list at each refresh (`binding_added`, `binding_released`). A second binding of the same name is left out (`binding_conflict`). A change of the transit node is a new generation's choice and keeps the binding; any other change replaces it.
- The relay's local planning leaves a line that is the gateway line of a binding alone.

### Opening a leg

Once a second, for each binding:
1. A next hop must be connected: one of the transit candidates, or the SIM node.
2. After an `OPEN` that brought no leg, the delay doubles from 1 s up to 60 s; a leg that came up resets it.
3. The line must be registered, current, not closing, not in a route and not behind another leg of this node.
4. **Path admission (NL-23).** No `OPEN` within 10 s after the route's path degraded (`route_refused reason=degraded`), nor while the channel to every reachable next hop alone is as slow as the binding's limit (`reason=channel_rtt`). `route_admitted` marks the change back.
5. The authority opens the next generation. A transit node in the reply must be a candidate, and none may come when there are candidates; otherwise the reply is refused (`route_open_refused`).
6. The `OPEN` goes to the transit node the grant names, or to the SIM node (`route_opened`). The leg is known before the `OPEN` leaves, so an answer finds it however soon it comes. An `OPEN` that found no channel is logged as `route_open_unsent`; its generation is used up.

An `OPEN` without an answer for 10 s is given up with `CLOSE(normal)` (`leg_unanswered`). An `ERROR` or `CLOSE` before `OPEN_ACK` frees the line.

### The leg as bank side

At `OPEN_ACK` the line must still be the one the `OPEN` was for; otherwise the leg closes normally. The leg becomes the bank side of a relay `Route`:
- `RelayPeerSession` sends the relay's frames as `FRAME`, counts inner bytes and answers `tcp_acknowledged` from `DELIVERED`.
- The bank slot counts as reset (`bank_reset_dispatched`): startup ATRs stay at the card device end (NL-35).
- The route has the binding's name, the generation and the binding's GHSFVT Long and bank ATR flags. `Route.remote` names the leg.
- Frames from the card device end reach `NativeRelay.handle` in order, from one queue per leg. A bank report (commands 11, 93, 76, 77) resets the route's authorization, as in the local listener. A forwarded keepalive only shows the bank alive; the owner does not answer it (NL-34).

The relay treats a route over a leg as follows:
- `validate` and `check_physical_routes` ask the owner: the route stays authorized while its binding is listed unchanged.
- `expire_routes` runs the bank silence limits on the leg. On expiry the owner records the delivery observations and the timeout (`leg_closed`), closes the leg with `CLOSE(card_lost)`, and the route ends as with a lost bank slot.
- `close_route` ends the leg with `CLOSE(normal)` unless it already ended. `close_db_route` writes nothing; it logs `route_closed` with `bank_lost`.
- No `device_connections` record, route row, card diagnostics, reset save or card start is written for the leg's side: the bank has no device on this node.

### Closes (NL-28, NL-37)

| Event | Route |
|---|---|
| `CLOSE(normal)` from the card device end | Ends without a bank loss notice. |
| Any other `CLOSE`, or an `ERROR` | Ends as a lost bank slot; the line hears `bank_binding_lost`. What the bank had acknowledged is logged (`leg_closed reason=-`). |
| The channel to the leg's peer is lost | Ends as a lost bank slot. Nothing is replayed. |
| The bank stays silent past the relay's limit | `CLOSE(card_lost)` to the card device end, which closes the slot; the route ends as a lost bank slot. |
| The line leaves, or the binding is released | `CLOSE(normal)`. |

The comparison with `normal` is by identity: `ErrorCode.UNKNOWN_ROUTE` and `CloseReason.NORMAL` have the same integer value.

### Grants (NL-22)

The owner renews a live leg's grant once half the time to `not_after` has passed, and sends it as `GRANT` (`grant_renewal`). A failed call is tried again after 5 s. A refusal (403, 404, 409) stops the renewals of that generation (`grant_renewal_refused`); the card device end then lets the grant expire.

### Path (NL-23)

- A route `PING` goes every second on each live leg; the probe runs every 250 ms.
- `Path` smooths the samples as RFC 6298 smooths TCP's RTT. A `PING` unanswered for the limit counts as lost, with its age as a sample. A `PONG` counts earlier unanswered `PING`s as lost; a late `PONG` of a `PING` already counted gives no sample. At most 16 `PING`s are kept.
- The limit is the binding's `rtt_limit_ms`, at most 2 s (`GET_RESPONSE_REPEAT_GAP_SECONDS`).
- After three samples the first estimate is logged (`path_measured`). A path whose `srtt + 4 rttvar` reaches the limit is degraded: `path_degraded` with its cause (`rtt` or `unanswered`), `CLOSE(path_degraded)`, the route ends as a lost bank slot, and the binding's next `OPEN` waits 10 s.

## The node

- `NodeRoutes` (`goipcontrol/node_card.py`) creates the owner end beside the card legs and transit forwarding. It gives the envelopes of owned routes and lost channels to the owner, and lends it the channel service's `connected`, `rtt` and `buffered`.
- Its `maintain` coroutine also runs the owner's once-a-second pass and probes paths every 250 ms.
- `node_transit.run` gives the routes the authority client and the bindings at each refresh.
- `ChannelService.buffered(peer)` reports the bytes waiting on a channel, for the peer session's writer.
- `RelayPeerSession.MODE` is the relay's `PEER_MODE` (`node_link`).

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_owner.py` `RemoteStackTests` (new) | The stored full-stack scenarios (`agent/vectors/stack.json`) are played with the lines at a Python owner node and the bank slots at a Python card node, envelopes crossing at once and in order. 289 of 298 scenarios give the local relay's log. The other 9 script an acknowledgement that shrinks or becomes unknown, which `DELIVERED` cannot express; they are skipped. In 12 scenarios a bank slot that went away by itself had acknowledgement state that the local socket loses; the owner logs it, and the replay sets it aside. |
| `tests/test_node_owner.py` (28 more, new) | With a scripted authority and the reference route table as card device end:<br>• **Bindings:** added, released, a conflict, a transit change kept and every other change replacing the binding; the client's checks of listed bindings and grant replies.<br>• **Opening:** the `OPEN` to the SIM node or the named transit node with the authority's generation and grant; a transit node that is no candidate refused; no `OPEN` without a channel or a free line, nor while a pending `OPEN` holds the line; path admission by channel RTT and by a recent degradation; backoff to 60 s and its reset; an unanswered `OPEN` given up; a refused `OPEN` freeing the line; `OPEN_ACK` after the line left.<br>• **The leg:** both route ends registered, flags, authorization, the peer session's frames and `DELIVERED`; bank frames in order and reports resetting authorization; `normal` and the other closes; observations of a lost bank; the route's own close; a silent bank; a lost channel; a released binding; nothing written to the database; local planning leaving the line alone.<br>• **Grants:** renewal at half life, a failure tried again, a refusal stopping.<br>• **Path:** three samples measured; a slow path closed and held; unanswered `PING`s lost; a `PONG` skipping earlier ones.<br>• **Node:** owned envelopes and lost channels given to the owner. |
| `tests_postgres/test_node_owner.py` (new, 2 tests) | **Setup:** a GoIP line (wire id 401, `tcp_rc4`) provisioned at the server, the listener with its node as a process, a SIM site agent with the bank slot, and the authority on PostgreSQL.<br>**Scenario:** the stack scenario's card exchange crosses byte for byte; the line leaves first, so the owner closes with `bank_lost=False`.<br>**Bank loss and replacement:** with new devices, the slot disconnecting gives `bank_lost=True`; it registers again and takes the next leg; a second registration closes that leg with `bank_lost=False`, and another opens. No `OPEN` went unanswered.<br>**Release:** the route closes and no `OPEN` follows.<br>**Path and grants:** with `rtt_limit_ms` 1500 and 10 s grants, `path_measured` shows 3 samples, none lost, limit 1.5 s; two renewals reach the SIM site with the generation kept.<br>**Channel:** the SIM site stops; the owner closes with `bank_lost=True`; a new SIM agent takes the next generation, and the line leaving closes it normally.<br>Passed in three runs on the lab VM (about 38 s each). |
| `tests_postgres/test_node_card.py`, `test_node_transit.py` | Passed in the full run below with the owner end in the node. |
| `tools/agent_vectors.py --check` | The stored vectors match. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcontrol/node_owner.py`, `goipcontrol/native_sim_relay.py`, `goipcontrol/node_card.py`, `goipcontrol/node_transit.py` (76 changes) | `tests/test_node_owner.py`, `tests/test_node_card.py`, `tests/test_node_transit.py` (offline) | 75 of 76 fail the tests, each through a named test, three of them only after new checks (below). The 76th cannot fail: see below. |
| `goipcontrol/node_transit.py`, `goipcontrol/node_card.py` (4 changes) | `tests_postgres/test_node_owner.py` (lab VM, with the agent binary) | 4 of 4 fail the tests. |

The offline changes:
- **Bindings:** a changed binding kept; a transit change treated as a new binding; conflicts taken; local planning taking a binding's line.
- **Opening:** an `OPEN` without a reachable hop; no backoff, no cap, no reset; a busy, closing or pending line taken; path admission by hold or channel RTT ignored, or by any hop instead of all; the transit node of the reply not checked; the `OPEN` sent past the transit node; the leg recorded after the `OPEN` left.
- **Grants:** renewal at once or at `not_after`; refusals tried again; failures stopping; the `GRANT` not sent.
- **The leg:** an envelope from another peer taken; reports not resetting authorization, or every frame doing so; `PONG`s ignored; `normal` notifying a loss, other closes not, or the close compared by value; a refusal attaching; any line attached; the startup ATR state not set; one route end registered; the route not authorized; a lost bank's observations not logged; a lost channel keeping legs or ending them normally.
- **Path:** no `PING`s, or one per probe; overdue `PING`s never counted; earlier `PING`s not lost; a late `PONG` sampled; `rttvar` not smoothed; degradation without `rttvar` or before three samples; no hold; an unanswered `OPEN` kept.
- **Relay hooks:** the release ignored; a silent bank not closing the leg, or closing it as `normal`; the route's close not ending the leg; a leg not current, validated locally, not expired, or expired as a local socket; the leg's events, relay events, controls, reset, card start, route row or trace written locally.
- **Node and client:** owned envelopes or lost channels not given to the owner; candidates, their repeats, the RTT limit, the grant length or the renewed generation not checked.

The PostgreSQL-level changes: the bindings not followed, no authority client for the owner, the owner's pass not run, and no path probe.

Three changes survived the first runs:
- **An `OPEN` without a reachable hop.** Path admission then refused it as `channel_rtt`, since every one of no hops is slow, so no `OPEN` left. The test now expects no `route_refused` either.
- **A line behind a pending `OPEN` taken again.** The backoff held the second `OPEN` back in the test. The test now waits past the backoff while the `OPEN` is unanswered.
- **A refusal before `OPEN_ACK` attaching.** The condition had two equivalent parts: a leg is accepted exactly when it has its route. The code now checks only the route; the mutation of the simpler condition fails the tests.

The limit without its 2 s ceiling survives and cannot fail: the client already refuses a binding whose `rtt_limit_ms` exceeds 2000, so the ceiling only matters for a binding without a limit, which takes the ceiling itself. The site agent keeps the same ceiling, and so does this code.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 274 tests passed. |
| `python tools/agent_vectors.py --check` | The agent vectors match the Python reference. |
| `GOIP_TEST_MODULE=test_node_owner tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | Passed in each of three runs on the lab VM (about 38 s each). |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 200 tests ran on the lab VM; 196 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `cargo test` | Not run again: no Rust file changed. The PostgreSQL tests ran the agent binary of stage 36. |
| `pyflakes` | Not run: not installed on the workstation or the lab VM. |

## Open items

- **Leg records stay local.** The owner logs the leg's events (`route_opened`, `leg_live`, `leg_closed`, `route_closed`, `path_measured`, `path_degraded`) to its standard error, as the site agent does. It writes no route row and no `device_connections` record for the leg, and the authority does not yet join the owner's leg record to the card end's close record (NL-37).
- **Placement (b).** A separate owner with a line device end (a gateway site agent that is not the owner) is not implemented in Python or Rust.
- **Ordering.** Frames of a leg reach the relay through one queue per leg, after the envelope that carried them. A close travels the same queue, so the route ends after the frames before it. In the replay a replaced bank slot's reader ends after the new registration, as on a real socket when nothing in between yields.
- **One event loop.** The owned legs share the listener's asyncio loop with all device sessions and the card legs. No load figure is measured.
- **Testing.** No real WireGuard interface, hardware or WAN test is claimed. The nodes ran on loopback addresses, and the devices were the stack scenario's recorded ones.
