# Stage 40: the authority's join of leg records

After stage 39 each Python node recorded the legs it held, as owner end and as card device end, under the route's id and generation. The two records of one leg sat on two nodes, though, and the authority, which issues every generation, kept no record of the generations at all: its ledger held only the route's current generation counter. Nobody could see in one place whether a leg had both ends, how each end saw it end, or whether its last exchange had an unknown outcome.

This stage brings the three records of a generation together at the authority:
- the authority records each generation it issues and each renewal of its grant (`node_link_generations`, schema 52);
- a node reports its leg records to the authority over a new control plane operation, `POST /node-link/v1/nodes/{node}/legs` (`node_link_leg_reports`);
- the authority joins, for each generation of a route, its own record and both ends' records, and names what is missing or unknown. The operator reads the join with a command, administrators over the portal API.

The data plane does not change. The control plane gains one operation. The Node Link specification moves to revision 0.16: the new operation in NL-27, the new rule NL-40, a note in NL-37 and the acceptance item NL-T24.

## Specification revision 0.16

- **NL-27:** the operation `POST /nodes/{node}/legs`, with its body, its reply (`accepted` and the `refused` records by index with their reason) and its rules.
- **NL-37:** each end reports its record of the leg to the authority, which joins them.
- **NL-40 (new):** what the authority records of a generation; how a node reports its records (again after each change, oldest first, at most 32 per call, a refused record not again until it changes, reporting never holding up a leg); the first close kept; the join and its four findings; the join reports and changes nothing.
- **NL-T24 (new):** the acceptance item for the above.

## Schema 52

`node_link_generations`, at the authority, one row per issued generation:

| Column | Meaning |
|---|---|
| `route_id`, `generation` | The key. The route must be a binding. |
| `gateway_epoch` | The gateway node's registered epoch that asked for the generation. |
| `transit_node` | The transit node chosen for it (NL-10), or none for a direct binding. |
| `issued_at`, `not_after` | When the first grant was issued, and when the last grant (first or renewal) ends. |
| `renewals` | The number of renewals (NL-22). |

`node_link_leg_reports`, at the authority, one row per reporting node, role, epoch, route and generation. It holds the reported fields of `node_link_legs` (NL-39) that the join needs: the channel peer, the delivery mode, the open, live and close times, who closed the leg and why, `bank_lost`, `exchange_open`, the observations and the path estimate, and when the authority last took a report of it. The same checks as on the node keep the close fields together and the owner fields off card rows.

`node_link_legs` gains `revision`, raised by each change of the row (open, `OPEN_ACK`, close, the restart close), and `reported_revision`, the highest revision the authority has answered. A partial index finds the rows still to report.

## The authority

`open_binding` inserts the generation's row in the same transaction that raises the route's generation; `renew_grant` moves `not_after` and counts the renewal.

`report_legs` takes 1 to 32 records from the registered epoch of the calling node, identified by its tunnel address as for every other operation. Each record is checked on its own, so one bad record does not hold back the others:

| Refused as | When |
|---|---|
| Wrong form | An unknown or missing field; a `role` other than `owner` or `card`; an `epoch` or `generation` outside 1 to 2^32−1; a `route_id` that is not one; a peer that is not a node UUID; a time that is not Unix seconds or is more than 400 days from the authority's clock; a close with only some of its three fields; a reason that is not a short name; observations over 256 printable characters; `bank_lost` or a `path` from a card end; a path that is not four counts. |
| Not a binding | The route id is unknown. |
| Not this end | The binding's gateway node (role `owner`) or SIM node (role `card`) is another node. |
| Not issued | The generation is above the route's current one. |
| A later epoch | The record's epoch is above the node's registered epoch. A lower one is taken: a restart closes the records of the earlier epoch, and the node reports them after it registers again. |

A taken record is inserted or merged with the one the authority has. The first close stays, with its bank loss, open exchange, observations and path; a later report fills in what was missing, such as the close of a record first reported open.

`route_legs` joins, newest first and at most 100 generations, every generation the authority issued or an end reported. For each one it gives the authority's record, the owner end's and the card device end's records (the latest epoch's when an end reported the same generation twice), and the findings:

| Finding | When |
|---|---|
| `owner_not_reported` | The authority issued the generation, but the owner end has not reported it. |
| `card_not_reported` | The owner end has the card device end's `OPEN_ACK` (`live_at`), so that end held the leg, but it has not reported it. Without the `OPEN_ACK` the owner cannot tell. |
| `open` | An end's record has no close yet. |
| `outcome_unknown` | An end's record shows a card exchange open at the end, or a restart closed it. |

The operator command `python -m goipcontrol node-route-legs ROUTE [--limit N]` prints the join as JSON; `GET /api/v1/node-link-routes/{route}` serves it to administrators of the authority's host, with `limit` from 1 to 100.

## The node

`LegRecords` keeps writing the queue once a second. Every 5 seconds it also reads the oldest 32 rows whose revision is above `reported_revision` and sends them through the node's authority client, the one the node's refresh loop already holds. It sends at once again while a full batch went. For each refused record it logs `leg_report_refused` with the route, generation, role and reason. Then it marks the batch with the revisions it read: a row that changed while the batch was on its way keeps its newer revision and goes again, and marks that arrive out of order never lower the mark. A failed call (`leg_report_failed`) leaves the rows for the next pass. The records wait in the node's database while the authority cannot be reached, and a stopping node does not report: the next start does.

`AuthorityClient.report_legs` checks the reply: `accepted` an integer, each refusal an index within the batch with a text reason, and the counts adding up.

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_legs.py` (4 new) | A row reported as the authority takes it: times in Unix seconds, the path as four counts or none. Batches of 32 with a second call while a batch was full, the node's current epoch, refusals logged and marked, nothing sent again. Nothing sent without a client or settings; a failed call marks nothing. `run` reporting only after the interval and logging a refused call. |
| `tests/test_node_transit.py` (1 new) | The client's request path and body, and every reply it must refuse: missing fields, a non-integer or boolean `accepted`, refusals out of range or without a reason, counts that do not add up; a 409 as `Refused`. |
| `tests_postgres/test_node_authority.py` (2 new) | Generations recorded at `OPEN` with the epoch and transit node, and the renewal counted with the new `not_after`. A mixed report taken and refused record by record, with each reason. A card end reporting an earlier epoch's restart close and an earlier record of the same generation. A later close not replacing the first, and an open record getting its close. The join: newest first, the limit, every record's fields, each finding, the latest epoch's record, no `card_not_reported` without an `OPEN_ACK`. The portal read for administrators only, with 404 and 422. The CLI printing the same join. The reports refused whole (wrong epoch, another node's path, empty, too many, not a list) 25 records of a wrong form refused one by one, and a card end's bank loss and path refused from the card end itself. |
| `tests_postgres/test_node_legs.py` (1 new, 2 extended) | The revision raised by each change and not by an ignored one. The rows to report: oldest first, 32 at a time, none after they are marked, a row that changed after its batch was read going again, marks out of order, the restart close going again. The portal route of the join for administrators only, with 404 and 422. |
| `tests_postgres/test_node_owner.py` (2, extended) | While the runs go on, the Python owner end's records reach the authority. The join shows all four generations issued with no transit node and the owner's records with their causes and bank losses; the agent's card end shows as not reported. In the second run, the first generation's renewals are counted (at least two) and its reported record carries the lost channel and the path samples. No record is refused. |
| `tests_postgres/test_node_card.py` (1, extended) | While the run goes on, the Python card device end's six records reach the authority, five closed with their causes and the last open; each generation was issued to the gateway agent, whose owner end shows as not reported. No record is refused. |
| `tools/build_openapi.py --check` | The published contract includes `GET /api/v1/node-link-routes/{id}`. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcontrol/node_legs.py`, `goipcontrol/node_transit.py` (17 changes) | `tests/test_node_legs.py`, `tests/test_node_transit.py` (offline) | 17 of 17 fail the tests, one of them only after a new check (below). |
| `goipcontrol/node_authority.py`, `goipcontrol/node_legs.py`, `goipcontrol/node_card.py` (38 changes) | `tests_postgres/test_node_authority.py`, `test_node_legs.py` or `test_node_card.py` (lab VM, with the agent binary) | 38 of 38 fail the tests, two of them only after a new check (below). |

The offline changes:
- **Reporter:** sending without a client; never sending a second batch; refusals not logged; the batch not marked; the interval ignored; a failed call not logged, or stopping the loop; path fields swapped; times as text; a path sent without samples; the wrong epoch.
- **Client:** the counts, the index range, a boolean index, the reason's type or the type of `accepted` unchecked; the wrong path.

The PostgreSQL-level changes:
- **Generations:** not recorded at `OPEN`, recorded with the wrong epoch, renewals not counted.
- **Reports:** each check of NL-27 left out (the end of the record's role, the card end taken as the gateway, the generation, the record's epoch, the call's epoch, the caller, the batch size, the close fields, the reason, the observations, a card's bank loss or path, the clock, unknown fields); a record of the wrong form refusing the whole report; a later close replacing the first; a later bank loss or path overwriting the first.
- **Join:** each finding left out or widened (`card_not_reported` without an `OPEN_ACK`), the earliest epoch's record, oldest first, the limit ignored; the API for every role or without the limit check.
- **Node:** a change that raises no revision (`OPEN_ACK`, close, restart close); a mark that goes back; all rows reported again, or newest first; the node's authority client not handed to the records.

Three changes survived the first runs:
- **The client took any `accepted` that made the counts add up**, `2.0` or `true` among them. The test now gives it such replies.
- **A card end's `bank_lost` and path were not checked** at the authority, unseen: the test sent those records from the gateway node, where the end check refused them first. The test now sends them from the SIM node and checks the reason.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 301 tests passed. |
| `python tools/build_openapi.py --check` | The published contract is current (151 paths, 196 operations). |
| `GOIP_TEST_MODULE=test_node_authority tools/test_postgres.sh` | 23 tests passed on the lab VM. |
| `GOIP_TEST_MODULE=test_node_legs tools/test_postgres.sh` | 8 tests passed on the lab VM. |
| `GOIP_TEST_MODULE=test_node_owner` and `test_node_card` with `GOIP_AGENT_BINARY` | Passed on the lab VM (about 40 s and 24 s). |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 210 tests ran on the lab VM; 206 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `cargo test` | Not run again: no Rust file changed. The PostgreSQL tests ran the agent binary of stage 36. |

## Not in this stage

- **The site agent's reports.** The Rust agent keeps no records and does not report; its end of every leg shows as not reported. Reporting from its log events is the next step.
- **A portal page.** The join is served by the API and the CLI; the web interface has no page for it.
- **Retention at the authority.** `node_link_generations` and `node_link_leg_reports` grow with the routes' generations. They are not pruned yet; `node-route-legs` and the API read only the newest 100 generations of a route.
- **Reports at a stop.** A stopping node writes its last records but does not report them; the next start does.
