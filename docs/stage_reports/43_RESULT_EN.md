# Stage 43: retention of the authority's leg tables

Since stage 40 the authority keeps one issue record for each generation it grants (`node_link_generations`) and each node's report of each leg end (`node_link_leg_reports`). Nothing removed them: both tables grew with every `OPEN` of every route for as long as the authority ran. The nodes have removed their own leg records 30 days after the leg ended since stage 39.

In this stage the authority removes them the same way. The changes:
- `node_authority.prune` removes the generations that ended long ago, each with its issue record and both ends' records (`goipcontrol/node_authority.py`);
- the daily `prune-device-connections` runs it, after the node's own records (`goipcontrol/__main__.py`);
- the routes page no longer says that a route without generation records was never opened (`portal/app.js`).

The data plane, the control plane and the schema do not change. The Node Link specification moves to revision 0.19, which adds the retention to NL-40.

## Specification revision 0.19

NL-40: the daily prune removes a generation 30 days after its last grant ended and both ends' records of it were last reported closed, by the authority's clock: its issue record and both records together. A generation with an open record stays until its node reports the close or registers again.

## The rule

A generation of a route, the unit of the join, goes when, 30 days (`LEG_RETENTION_DAYS`) before the prune:
- its last grant had ended (`not_after` of its issue record), if the authority issued it; and
- every end's record of it was closed and last reported (`reported_at`), if an end reported it.

So a generation that the authority issued and no end ever reported goes 30 days after its grant ended, and one that an end reported without an issue record here goes 30 days after its last report. A generation with any open record stays.

Only the authority's clock counts. `not_after` and `reported_at` are written by the authority, while a record's `closed_at` is the node's own time, which the authority takes within 400 days of its clock (stage 40): a node whose clock is wrong could otherwise age its records at once, or keep them for a year.

A generation goes whole. Its issue record and both ends' records are removed by one statement, under the write lock that `register` and the leg reports also take. The join therefore never shows a generation with one end missing because the prune took it: a finding such as `card_not_reported` keeps its meaning. A report that comes after the prune for a generation it removed is taken as any other and starts a new 30 days.

`prune` returns the number of generations it removed, of reports, and of issue records. The command prints nothing, as before.

## The routes page

A route whose generations ended long ago now has none in the join, like a route never opened. And `release_binding` raises a route's generation, so its number cannot tell the two apart. The list therefore shows *No generation records* in place of *No generation yet*, and a route's page says that the gateway node has not opened the route, or that its generations ended long ago, with the 30 days.

## Evidence

| Check | Outcome |
|---|---|
| `tests_postgres/test_node_authority.py` (1 new) | Seven generations of one route and one of another route with the same number. Every record carries a node time 300 days ahead. Through `python -m goipcontrol prune-device-connections`: the generation ended long ago at both ends goes with its issue record and both records; one with an open card device end stays; one reported closed lately stays; one whose grant ended lately stays; one issued and never reported goes; one reported without an issue record goes, and another one stays while one of its ends reported it lately. The other route's generation and its record stay. The join then lists the four left. Two days later, a direct `prune` removes all but the open one and returns 3 generations, 4 reports and 2 issue records; a second prune removes nothing. |
| `tools/smoke_english_ui.mjs` | The released route without generation records shows *No generation records* in the list and the retention on its own page. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcontrol/node_authority.py`, `goipcontrol/__main__.py` (13 changes) | The new test of `tests_postgres/test_node_authority.py` (lab VM) | 13 of 13 fail the test. |
| `portal/app.js` (2 changes) | `npm run test:ui` on SQLite, then the DOM smoke test on PostgreSQL (lab VM) | 2 of 2 fail the test. |

The changes: the prune not run by the command; the reports or the issue records kept; the reports or the issue records of another route with the same generation removed; an open record not keeping its generation; the node's close time in place of the authority's report time; a grant that ended lately not keeping its generation; a generation issued and never reported, or reported and not issued here, kept; 29 or 31 days; the counts mixed up. On the page: the old label, and the retention left out of a route's page.

None survived the first run.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 301 tests passed. |
| `python tools/build_openapi.py --check` | The published contract is current (152 paths, 197 operations). |
| `npm run test:ui` (lab VM) | The DOM smoke test passed on SQLite: 20 sections, 14 dialogs. |
| `GOIP_TEST_MODULE=test_node_authority tools/test_postgres.sh --ui` | 25 tests passed on the lab VM, then the DOM smoke test on PostgreSQL: 26 sections, 17 dialogs. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 213 tests ran on the lab VM; 209 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `cargo test` | Not run again: no Rust file changed. |

## Not in this stage

- **A setting for the 30 days.** The retention is fixed, as at the nodes. The portal's retention setting is still stored only.
- **Bindings.** Released bindings stay, with their generation counter; they are small and nothing refers to them by time.
- **Channel RTT reports** (`node_link_channel_rtts`). Each heartbeat replaces a node's report, so the table does not grow with time.
- **A page for a node's own leg records**, as after stage 42.
