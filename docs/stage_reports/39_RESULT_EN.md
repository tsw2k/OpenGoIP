# Stage 39: Node Link leg records

Until this stage a Python node held legs as owner end (stage 38) and as card device end (stage 37), and left nothing of them in its database: only log lines showed which legs had run, how each one ended, and whether an exchange was open when it did. The relay skipped every event of a peer session, because the session had no device and its peer was a node UUID, not an address.

This stage adds lifecycle records of legs and of peer sessions:
- every leg the node holds, in either role, has a row in `node_link_legs` (schema 51), from its `OPEN` to its end;
- the relay's events of a peer session go to `device_connections` with the transport `node_link`, as schema 44 intended;
- administrators read the records over the portal API, and old ones are pruned.

The wire protocol and the authority's API do not change. The Node Link specification moves to revision 0.15 for the new rule NL-39 and the acceptance item NL-T23.

## Specification revision 0.15

- **NL-39** (new). An end of a leg records the leg under the node's epoch, the route's id and generation, and its role:
  - the descriptor's ends, the transit node, the channel peer, the local device and, at the owner end, the binding's name;
  - when it opened and began to carry frames, with its delivery mode;
  - when it ended, with the first cause known: who ended it (`local`, `remote`, `channel`, or `restart`) and why, as the `CLOSE` reason, `error_` with the `ERROR` code, or a named local cause;
  - whether a card exchange was open, so that its outcome stays unknown;
  - at the owner end, whether the route ended as a lost bank slot, the delivery observations of NL-37 and the path's estimate of NL-23.

  A record is written when its leg opens, begins to carry frames and ends, never per frame. A record left open by an earlier epoch closes as `restart` at the next start, with the outcome unknown. The relay's events of a peer session carry the transport `node_link`, no device, and the channel peer's tunnel address and listen port.
- **NL-37.** The last bullet now says that each end keeps its record (NL-39) and that the authority joins the two on the route's id and generation.
- **NL-T23** (new acceptance item). A Python node records every leg it holds in both roles, with who ended it and why. A record that an earlier epoch left open closes at the next start with an unknown outcome. The peer session's relay events name no device and the SIM site's tunnel address.

## Schema 51: `node_link_legs`

| Column | Meaning |
|---|---|
| `role`, `epoch`, `route_id`, `generation` | The leg's key (unique). Both ends of a leg share `route_id` and `generation`. |
| `binding` | The binding's name; owner end only (a check keeps it empty at the card device end). |
| `peer_node`, `gateway_node`, `sim_node`, `transit_node`, `gateway_wire_id`, `sim_wire_id` | The channel peer and the descriptor. |
| `device_id`, `endpoint` | The local device: the GoIP at the owner end, the bank slot's device at the card device end. A device this node does not know is recorded as none; a deleted device leaves the row. |
| `delivery` | `reported` or `unknown` (NL-21). |
| `opened_at`, `live_at`, `closed_at` | When the leg opened, began to carry frames, ended. |
| `closed_by`, `close_reason` | `local`, `remote`, `channel` or `restart`, and why. Both are set together with `closed_at`. |
| `bank_lost` | The owner end ended the route as a lost bank slot (owner end only). |
| `exchange_open` | A card exchange was open at the end: its outcome is unknown. Empty after a restart, where this is not known. |
| `observed`, `path_rtt_us`, `path_rttvar_us`, `path_samples`, `path_lost` | The owner end's delivery observations and path estimate. |

The upgrade adds only the table and its indexes; no existing row changes.

## `goipcontrol/node_legs.py`

`LegRecords` belongs to one node epoch.
- `opened`, `live` and `closed` queue a record with the wall time of the event. The queue holds up to 4096 records; past that the oldest give way, and the loss is logged as `leg_records_dropped`.
- `run` closes the rows that earlier epochs left open (`leg_records_restarted`). It then writes the queue once a second from a thread in one transaction, and once more after the node stops.
- A failed write keeps the records for the next pass. Records queued while a write runs stay for the next one.
- The first close of a row wins. An `OPEN_ACK` after the end, or a second `OPEN` of the same generation, changes nothing.
- `reason_name` names a `CLOSE` reason or an `ERROR` code by its type: the two enumerations share values, so `normal` and `error_unknown_route` are both 1.

`read` serves `GET /api/v1/node-link-legs` to administrators: the newest 100 rows. The filters are `role`, `closed_by`, `route_id` and `open=1`. `prune`, run by `prune-device-connections`, removes the rows of legs that ended more than 30 days ago.

## The owner end

`node_owner.OwnerEnd` records a leg when it sends the leg's `OPEN`, so a generation whose `OPEN` found no channel is recorded too (`unsent`). It records the leg's `OPEN_ACK` with its delivery mode. The first cause of the end is kept on the leg:

| Event | `closed_by`, `close_reason` |
|---|---|
| The route's own close (line left, release, new registration) | `local`, `normal` |
| `CLOSE` or `ERROR` from the card device end | `remote`, the reason or `error_` code |
| A broken rule of the card device end, answered here | `local`, the `error_` code |
| The channel lost | `channel`, `channel_lost` |
| A silent bank | `local`, `bank_slot_response_timeout` or `bank_slot_reset_timeout` |
| A degraded path | `local`, `path_degraded` |
| No answer to `OPEN` in 10 s | `local`, `unanswered` |
| `OPEN_ACK` after the line left, or a malformed `OPEN_ACK` | `local`, `line_left` or `open_ack_invalid` |
| The `OPEN` found no channel | `local`, `unsent` |

A leg that never joined a route is recorded when it is dropped. A route's leg is recorded when the relay closes the route (`route_closed`), with the bank loss that the relay acted on, whether a reset or a card response was awaited, the delivery observations and the path's estimate.

The peer session's channel names the peer by its tunnel address and listen port (`ChannelService.peername`), and the session has no device. The relay therefore writes its events (`event`, `write_relay_event`, `control_event`) as for a local session, with the transport `node_link`. Route rows, card diagnostics, resets and card starts are still not written for the leg's side.

## The card device end

`node_card.CardLegs` records a leg when it accepts the `OPEN`, live at once, with the bank slot's device. Every end passes through `forget`, which now takes who ended the leg and why, and records whether the bank still owed an answer:

| Event | `closed_by`, `close_reason` |
|---|---|
| `CLOSE` or `ERROR` from the owner end | `remote`, the reason or `error_` code |
| A broken rule of the owner end, answered here | `local`, the `error_` code |
| The slot disconnects or expires, or takes no more frames | `local`, `card_lost` |
| A new registration of the slot | `local`, `normal` |
| A revoked key, an expired grant (after the drain) | `local`, `grant_revoked` or `grant_expired` |
| A renewal refused | `local`, `error_grant_invalid` or `error_grant_expired` |
| The channel lost | `channel`, `channel_lost` |
| A newer generation of the same route accepted | `remote`, `superseded` |

`NodeRoutes` creates one `LegRecords` for the node, on the listener's database, gives it to both ends and runs it beside the other maintenance tasks.

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_legs.py` (new, 11 tests) | With a recording connection:<br>• reason names of both enumerations;<br>• one flush writing the queue in order in one transaction, with the statements' values;<br>• card records without a binding or path;<br>• records kept while the database fails;<br>• records queued during a write kept for the next one;<br>• the limit dropping the oldest and logging the loss;<br>• no writes without settings;<br>• checked roles, causes and observation length;<br>• the restart close;<br>• `run` closing the earlier epoch, writing until stopped and once more, and going on after failures. |
| `tests/test_node_owner.py` (8 new or changed) | A leg recorded from `OPEN` to its end through a transit node. Each close of a live leg recorded once with its cause: `normal`, `card_lost`, `error_unknown_route`. A broken rule answered here. A refused, unanswered, unsent leg and one lost with its channel before an answer. An `OPEN_ACK` after the line left and a malformed one. A lost channel with a reset open, and a silent bank with its observations. A degraded path with its estimate. The relay's events of the peer session with the transport `node_link`, no device and the peer's address. |
| `tests/test_node_card.py` (3 new) | A leg recorded from `OPEN` to its end, directly and through a transit node. Every end with who ended it and why: slot lost, replaced, the owner's `card_lost`, the channel, a revoked key, a refused renewal, a sequence gap, a slot that takes no more, a channel that refuses a bank frame. An exchange open at the end. |
| `tests/test_node_link_channel.py` (1 new) | A peer's name for relay events: tunnel address and listen port, 0 without a port, the unspecified address for a node that is no peer. |
| `tests_postgres/test_node_legs.py` (new, 6 tests) | On the migrated schema:<br>• a row following its leg and keeping its first close, with every column;<br>• both roles of one generation, and an unknown device recorded as none;<br>• the checks refusing bad roles, epochs, ids, generations, names, half-closed rows, card rows with owner fields and long reasons, and the unique key;<br>• the restart close of earlier epochs only;<br>• the API for administrators only, newest first, with its filters and their refusals;<br>• pruning only rows of legs that ended more than 30 days ago. |
| `tests_postgres/test_node_owner.py` (2, extended) | After the runs of stage 38: the four legs recorded as `local normal`, `remote card_lost` with `bank_lost`, `remote normal`, and a closed release, each with the binding, the SIM node as peer, the line's device and `reported` delivery. The peer session's relay events all name no device and the SIM site's tunnel address, among them `bank_reset_response_relay`. In the second run, the leg lost with its channel has `channel_lost`, `bank_lost` and at least three path samples, and the next one ends `local normal`. |
| `tests_postgres/test_node_card.py` (1, extended) | The six legs of the run recorded with the bank's device, the gateway as peer and `reported` delivery; the first five ended `remote normal`, `local card_lost`, `local normal`, `local grant_revoked` and `channel channel_lost`. |
| `tools/build_openapi.py --check` | The published contract includes `GET /api/v1/node-link-legs`. |
| `tools/agent_vectors.py --check` | The stored vectors match. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcontrol/node_legs.py`, `goipcontrol/node_owner.py`, `goipcontrol/node_card.py`, `goipcontrol/native_sim_relay.py`, `goipcontrol/node_link_channel.py` (56 changes) | `tests/test_node_legs.py`, `tests/test_node_owner.py`, `tests/test_node_card.py`, `tests/test_node_link_channel.py` (offline) | 55 of 56 fail the tests, each through a named test, one of them only after a new check (below). The 56th cannot fail: see below. |
| `goipcontrol/node_legs.py`, `goipcontrol/node_card.py` (14 changes) | `tests_postgres/test_node_legs.py`, `test_node_card.py` or `test_node_owner.py` (lab VM, with the agent binary) | 14 of 14 fail the tests. |

The offline changes:
- **Records:** an `ERROR` code named as a `CLOSE` reason or a reason named raw; roles, causes and observation length unchecked; the queue unbounded, dropping the newest, or the loss not counted or not logged; a failed write dropping its batch; a write taking records queued during it; no write at stop; no restart close; a failure stopping the writer; path fields swapped; the delivery mode lost.
- **Owner end:** no open or live record; a later cause overwriting the first; a route's leg recorded at its drop; a reply to a broken rule taken as remote; each cause (`unsent`, `open_ack_invalid`, `line_left`, `channel_lost`, `unanswered`, `path_degraded`, the bank timeout, the route's own close) left out; the bank loss constant; an open reset or card wait ignored; observations or path dropped, or a path recorded without samples; the peer named by UUID; an empty device id; the line's device left out.
- **Card device end:** no open or live record; each cause (reply side, a slot that takes no more, a refused renewal, a grant's end, the channel, a channel that refuses a bank frame, the slot's loss) changed; an open exchange recorded as closed; the bank's device or the channel peer replaced.
- **Relay and channel:** the peer session's events, card events or controls skipped again; the peer's listen port dropped; an unknown peer not named.

The PostgreSQL-level changes: the restart closing every epoch or closed rows too; `OPEN_ACK` and the close not guarded, so a later one wins; the insert without its conflict rule; an unknown device kept; the API for every role, without the route id check, the `open` or other filters, or oldest first; pruning by opening time; the node not running its records, or the owner end keeping its own.

One change survived the first run: **a bank frame that the owner's channel no longer takes** was recorded with a wrong reason unseen, because no test made the channel refuse a frame from the bank. The test now does.

`superseded` survives and cannot fail. The card device end forgets a leg of the same route before it accepts a newer generation, but a newer `OPEN` reaches that point only for a free bank slot, and a slot behind a leg is never free: its leg ends when the slot goes or is replaced. The call stays as a guard, and its record names the cause should it ever run.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 296 tests passed. |
| `python tools/agent_vectors.py --check` | The agent vectors match the Python reference. |
| `python tools/build_openapi.py --check` | The published contract is current (150 paths, 195 operations). |
| `GOIP_TEST_MODULE=test_node_legs tools/test_postgres.sh` | 6 tests passed on the lab VM. |
| `GOIP_TEST_MODULE=test_node_owner` and `test_node_card` with `GOIP_AGENT_BINARY` | Passed on the lab VM (about 39 s and 22 s). |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 206 tests ran on the lab VM; 202 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `cargo test` | Not run again: no Rust file changed. The PostgreSQL tests ran the agent binary of stage 36. |

## Not in this stage

- **The authority's join.** Both ends' rows share the route's id and generation, but the authority does not collect them yet. Its own record of the generations it issued is the third part of that join.
- **A portal view.** The records are served by the API only; the web interface has no page for them.
- **The site agent.** It keeps no database; its log holds the same events. A Rust node's legs appear only in the record of the Python node at the other end.
- **Records lost at a stop.** The last write runs when the node stops. A leg that the listener closes after that keeps an open row, which the next start closes as `restart`.
