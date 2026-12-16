# Stage 45: the Python node's leg report at a stop

NL-40 says a node that stops reports once more what changed since its last report. The site agent has done so since stage 41. A Python node did not: `LegRecords.run` wrote its queue and returned when the stop was set, before the channel service closed the channels. The legs that the stop ended were closed after that, so their records stayed in memory and were lost. The authority kept the records open until the node registered again and then closed them as `restart` with `node_restarted`, the outcome unknown, although the node had known how each leg ended.

In this stage the Python node reports at its stop:
- `node_transit.run` calls the routes' `finish()` once the channel service stopped (`goipcontrol/node_transit.py`). The transit node's routes have none and stop as before.
- `NodeRoutes.finish` (`goipcontrol/node_card.py`) first waits for the owner end's legs (`OwnerEnd.settle`, `goipcontrol/node_owner.py`), then gives the records their last report.
- `LegRecords.finish` (`goipcontrol/node_legs.py`) writes the queue and reports every record the authority has not answered.

The Node Link specification moves to revision 0.21, which says how the Python node meets NL-40 at a stop. The wire, the authority and the schema do not change.

## Specification revision 0.21

NL-40: at a stop the Python node reports after its channels closed. It waits up to 5 seconds for the relay to close the routes of the legs that ended with them, writes their records and reports what the authority has not answered, for up to 10 seconds more. What is left, its next registration closes as `restart`.

## Why the owner's legs are waited for

A card device end records its leg's close at once (`CardLegs.forget`). An owner end does not. When its channel goes, `OwnerEnd.channel_lost` puts the close on the leg's queue, and the leg's task has the relay close the route (`close_route`). The close record is written only then, from `route_closed`, with what the bank had acknowledged and whether an exchange was open.

The first form of this stage reported right after the channels closed. On the lab VM the authority's record stayed open in 1 of 6 runs: the relay had not yet closed the route, so there was nothing to report. In 2 of those 6 runs the listener also logged `PoolClosed` after `stopped`: the relay closed a device's line session after the listener had closed its database pool. `OwnerEnd` now keeps the legs' tasks (`carriers`), and `settle` waits for them, 5 seconds at most, before the last report. Past that limit it logs `legs_unsettled` with their count. After this change both effects were absent in 8 of 8 runs.

## Limits

The stop now takes at most 15 seconds longer: 5 for the routes, 10 for the report. Each call to the authority keeps its own 5 second limit inside them.

Outcomes:
- the authority does not answer within the limit: `leg_report_unfinished`;
- the authority refuses the node or cannot be reached: `leg_report_failed`;
- the queue cannot be written: an error is logged and nothing is reported, so the authority is never told of a record the node does not hold.

A refusal of one record is logged as before (`leg_report_refused`). The unanswered records stay in the table, and the next start reports them after its registration closed the open ones.

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_legs.py` (3 new) | At a stop the queue is written first, then 34 records go in two batches, refusals logged. An authority that is unreachable is logged once and its records stay. One that does not answer is given up after the limit, logged with it. A queue that cannot be written is not reported. |
| `tests/test_node_transit.py` (1 new) | `run` maintains, closes the channels, finishes the routes, then logs `stopped`, in that order. Routes without `finish` stop as before. |
| `tests/test_node_owner.py` (3 new) | A lost channel's leg has no close record until `settle`, then `channel`/`channel_lost` with the bank lost, no tasks left and no route. A route whose close does not end is given up after the limit and logged. `NodeRoutes.finish` settles before it reports. |
| `tests_postgres/test_node_owner.py` (1 new) | The Python node with a live leg to a site agent: the authority has the open owner record. The node stops. The authority then has it closed by `channel` with `channel_lost` and the bank lost, and so does the node's own table, with nothing left unanswered and nothing logged as failed or unsettled. Run 8 times in a row on the lab VM. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `node_legs.py`, `node_transit.py`, `node_card.py`, `node_owner.py` (15 changes) | `tests/test_node_legs.py`, `test_node_transit.py`, `test_node_owner.py`, `test_node_card.py` | 15 of 15 fail the tests. |
| 7 of them | `tests_postgres/test_node_owner.py` (lab VM, one run each) | 5 of 7 fail the tests; 2 pass. |

The changes:
- `finish`: the queue not written first; one batch only; no time limit; an authority error raised; records reported although the queue was not written; the limit passed silently.
- `run`: `finish` not called; called before the channels close; called for routes without one.
- `NodeRoutes.finish`: no `settle`; `settle` after the report.
- `settle`: the tasks not kept; no wait; no limit; the limit passed silently.

The two that pass on PostgreSQL are `settle` after the report and the tasks not kept. Both bring back the race this stage closes: a single run sees the relay close the route in time in most runs, as the first form of the stage did in 5 of 6. The offline tests catch both every time.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 308 tests passed. |
| `python tools/build_openapi.py --check` | The published contract is current (152 paths, 197 operations); no API changed. |
| `GOIP_TEST_MODULE=test_node_owner.PythonOwnerEndTests.test_a_stopping_node_reports_the_legs_its_stop_ended tools/test_postgres.sh`, 8 times | 8 of 8 passed on the lab VM, none with `PoolClosed`. |
| `GOIP_TEST_MODULE=test_node_card`, `test_node_transit`, `test_node_legs` | 1, 5 and 9 tests passed on the lab VM. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 214 tests ran on the lab VM; 210 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `npm run test:ui`, `cargo test` | Not run again: no portal or Rust file changed. |

## Not in this stage

- **A stop that names itself.** The legs that a stop ends are recorded as their channel's loss (`channel`, `channel_lost`), which is what the other end sees too. A close reason for a node's own stop would change NL-39's reasons and the authority's rules.
- **The site agent.** It already reports at its stop (stage 41).
- **The transit node.** It holds no leg records.
