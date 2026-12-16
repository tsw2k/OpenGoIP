# Stage 42: the portal page of the join

After stage 41 both kinds of node reported their leg records, and the authority joined both ends' records of each generation. Administrators could read the join only one route at a time, from `node-route-legs` or `GET /api/v1/node-link-routes/{route}`, and had to know the route's id first. The web interface had no page for it.

In this stage the authority's host gets a page for its routes. The changes:
- a list of the authority's routes, each with the join of its newest generation, for administrators (`goipcontrol/node_authority.py`, `GET /api/v1/node-link-routes`);
- the portal page *Node Link routes*, with the list and, for one route, its joined generations (`portal/app.js`).

The page reads only: nothing on it changes a route, a binding or a record. The data plane, the control plane and the schema do not change. The Node Link specification moves to revision 0.18, which names the list and the page under NL-40.

## Specification revision 0.18

NL-40 names, beside the join of one route, its list: the bindings, unreleased first, each with both ends' epoch and last heartbeat and the join of its newest generation, and the portal page that shows both to administrators.

## The list

`node_authority.routes` returns the authority's bindings, unreleased first and then newest first. Each item has:
- the route's id and name, its current generation, and when it was created and released;
- for the gateway node and for the SIM node: the node, the line or bank slot (wire id), the node's current epoch and its last heartbeat;
- the binding's transit node, or none for a direct route;
- `latest`: the join of the route's newest generation, the same object as one item of `generations` in `GET /api/v1/node-link-routes/{route}`, or null before the first.

The join of one generation moved from `route_legs` into `joined_generations`, which both use, so the list and the route show a generation the same way.

`GET /api/v1/node-link-routes` serves the list to administrators, others get 403. `state` is `active` or `released`; `limit` is 1 to 100, 50 by default; `offset` is 0 or more. Any other value gets 422. The reply has `items`, `total` (with the state filter, before paging), `limit` and `offset`. The published contract has the operation (152 paths, 197 operations).

## The page

*Node Link routes* is in the Platform section of the navigation for administrators of a native installation, as *Device connections* is. A development installation on SQLite has no Node Link authority and does not show it.

The list shows each route with:
- its name, linking to the route, and its id;
- each end's node, its line or slot, its last heartbeat and its epoch;
- the transit node, or *Direct*;
- the current generation;
- the newest generation's findings, and the owner end's close reason when it ended;
- *Active* or *Released* with the time.

A state filter narrows the list, pages hold 50 routes, and the count shows the total. Without routes the page says how to add one (`opengoip-admin node-binding-add` on the authority host).

The page of one route (`#node-routes?route=ID`) shows the binding (the two nodes, the current generation, active or released) and its newest 100 generations, newest first. For each:
- the issue record: when, the gateway node's epoch, the renewals, and the transit node or *Direct*; a generation the authority did not issue shows *Not issued here*;
- each end: *Not reported*, or its state (*Opening*, *Live* or closed) with the time and the node, who ended it (*This end*, *The other end*, *Channel lost*, *Node restarted*) and why, with the reason's name for the reasons the relays use and its code otherwise; then the end's epoch, its delivery mode, bank loss, an open card exchange and the path's RTT, samples and losses;
- the findings: *Owner end not reported*, *Card device end not reported*, *Open*, *Outcome unknown*; a generation without findings shows *Ended*.

Node ids show their first eight hex digits, with the full id as the title. Every value from the server is escaped.

## Evidence

| Check | Outcome |
|---|---|
| `tests_postgres/test_node_legs.py` (1 new) | Three bindings: one released, one with two generations and a transit node, one without a generation. The list's order (unreleased first, newest first), each end's node, wire id, epoch and heartbeat, the transit node, and only the newest generation's join (`card_not_reported`, `open`), while the route itself still shows the older one with `outcome_unknown`. The state filters with their totals, a page past the first and past the end, 403 for a viewer, 422 for six bad values. |
| `tools/smoke_english_ui.mjs` with `tools/english_ui_fixture.py` | On PostgreSQL the fixture seeds two routes: a released one, and one whose one generation both ends closed on a lost card with an exchange open. The page lists the active route first with its heartbeat, epoch, *Direct*, *Active*, *Outcome unknown* and the owner's reason, and the count; the route's page shows its title, each end's cause in its own cell and its facts (bank loss and path only at the owner end), the issue record and the finding. The back link and the state filter form lead to the released route alone, *Released*, without a generation, counted as one. All text is English. On SQLite the navigation still has 20 sections; on PostgreSQL 26. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcontrol/node_authority.py`, `goipcontrol/app.py` (18 changes) | `tests_postgres/test_node_legs.py` (lab VM) | 18 of 18 fail the tests, one of them only after a new check (below). |
| `portal/app.js` (22 changes) | `npm run test:ui` on SQLite, then `tools/test_postgres.sh --ui` (lab VM) | 22 of 22 fail the tests, two of them only after a new check (below). |

The API changes: the administrator check left out; the route not served; the unreleased not first, or the oldest first; each state filter left out; the total counted without the filter; the offset ignored; the oldest generation's join in place of the newest; the SIM node's heartbeat, epoch or wire id at the gateway end; no transit node; the state, a limit of 0 or over 100, or a number's form unchecked; 100 routes by default.

The page changes: the page left out of the navigation, or shown without a native installation; the page or the route's page not served; the filter dropped, or its form not handled; a finding's label; the two closers swapped; a reason's code in place of its name; the path, an open exchange, the bank loss, the end's epoch or its delivery mode left out; the owner's reason or the heartbeat left out of the list; a released route shown as active; the transit node or the renewals left out; the count's plural; the back link; the route's title.

Three changes survived the first runs:
- **A number of another form** (`1_0`, `+1`): Python's `int` takes them, so without the digit check the list took them as a limit or offset. The test now sends both.
- **The two closers swapped**: the test found *This end* and *The other end* anywhere in the generation's row. It now reads them in the owner's and the card device end's cells.
- **A released route shown as active**: the fixture had no released route. It now has one, and the test filters for it and checks its state, its count and that it has no generation.

A first run was spoiled: a runner from before a change to the page kept running beside the next one, and both changed the same files. Both were stopped, the tree was copied again, and every change ran again alone.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 301 tests passed. |
| `python tools/build_openapi.py --check` | The published contract is current (152 paths, 197 operations). |
| `python tools/check_dev.py` (lab VM, with Node.js 24.15.0) | Passed, `node --check portal/app.js` among its steps. |
| `npm run check:portal` (lab VM) | `tsc --noEmit` and the portal bundle check passed. |
| `npm run test:ui` (lab VM) | The DOM smoke test passed on SQLite: 20 sections, 14 dialogs. |
| `GOIP_TEST_MODULE=test_node_legs tools/test_postgres.sh --ui` | 9 tests passed on the lab VM, then the DOM smoke test on PostgreSQL: 26 sections, 17 dialogs. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 212 tests ran on the lab VM; 208 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `cargo test` | Not run again: no Rust file changed. |

The lab VM had no Node.js; Node.js 24.15.0, the version CI uses, was installed in the lab user's home directory from the official archive after its SHA-256 sum was checked. CI runs the DOM smoke test on PostgreSQL only after the whole PostgreSQL suite passes, so on this branch, with the 4 upstream failures, CI does not reach it.

## Not in this stage

- **Paging in the DOM test.** The fixture has one route; the list's pages are checked at the API only.
- **A browser test.** `npm run test:browser` (Playwright with Chromium) was not run: the lab VM has no browser. The DOM test checks text and flows, not layout.
- **The node's own records.** `GET /api/v1/node-link-legs` (a node's own leg records, stage 39) still has no page; the join shows what both ends reported to the authority.
- **Retention at the authority**, as after stage 40.
