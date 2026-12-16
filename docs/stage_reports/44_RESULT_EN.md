# Stage 44: the portal page of a node's leg records

Since stage 39 a Python node records each card leg it holds in `node_link_legs`, and administrators could read the newest 100 records with `GET /api/v1/node-link-legs`. Since stage 40 the node reports them to the authority, whose join has had a portal page since stage 42. The node's own records had none. The API also had no pages, gave its times in PostgreSQL's text form (`2026-12-11 10:00:00+00`), which a browser does not reliably parse, and did not say whether the authority had answered a record yet.

In this stage the records get their page. The changes:
- the API pages the records and says whether the authority answered each one as it is now (`goipcontrol/node_legs.py`);
- the portal page *Node Link legs* lists them (`portal/app.js`).

The page reads only. The data plane, the control plane and the schema do not change. The Node Link specification moves to revision 0.20, which names the API and the page under NL-39.

## Specification revision 0.20

NL-39: administrators read a node's records with `GET /api/v1/node-link-legs`, newest first, by role, by who ended the leg, by route or open only, in pages of up to 100, each with whether the authority answered it as it is now; the portal's page *Node Link legs* shows them.

## The API

`GET /api/v1/node-link-legs` keeps its filters (`role`, `closed_by`, `route_id`, `open`) and its order, newest first. It now also takes:
- `limit`, 1 to 100, 100 by default, as many as before;
- `offset`, 0 or more.

Any other value gets 422, as a filter does. The reply has `total` (with the filters, before paging), `limit` and `offset` beside `items`.

Each item's `opened_at`, `live_at` and `closed_at` are ISO 8601 with their offset (`2026-12-11T10:00:00+00:00`). Each item has `reported`: true when the authority answered the record's latest revision (`reported_revision >= revision`, stage 40), false while a change waits for the next report. The node marks a record answered whether the authority took it or refused it; a refusal is in the log as `leg_report_refused` and waits for the record's next change. The published contract has the new parameters and fields (152 paths, 197 operations).

## The page

*Node Link legs* is in the Platform section of the navigation for administrators of a native installation, after *Node Link routes*. A development installation on SQLite does not show it.

Each record shows:
- when the leg opened;
- the binding's name at the owner end, or the route's id, and the generation;
- the end (*Owner end*, *Card device end*) and the epoch;
- the local device, with its line or bank slot and the wire id at this end, or *Unknown device*;
- the peer node, and *Through a transit node* or *Direct*;
- the state (*Opening*, *Live* or closed, with who ended it and why) and its time;
- the epoch, the delivery mode, bank loss, an open card exchange, the path's RTT, samples and losses, and what the bank had acknowledged (*Observed*);
- *Reported*, or *Not reported yet*.

The state and the details use the same functions as the route's page of stage 42, now shared. Filters by end, by who ended the leg, by route and for open legs narrow the list, in pages of 50, and the count shows the total. Without records the page says what the node records and for how long.

## Evidence

| Check | Outcome |
|---|---|
| `tests_postgres/test_node_legs.py` (1 extended) | Three records, one answered by the authority as it is, one answered before its last change, one never: `reported` true, false, false. Times in ISO 8601 with a zero offset, in order. `total`, `limit` and `offset`; pages of 2, the second page, a filtered page, a page past the end. 422 for `limit` 0 or 101, a negative `offset` and `1_0`, beside the earlier filter values. |
| `tools/smoke_english_ui.mjs` with `tools/english_ui_fixture.py` | On PostgreSQL the fixture seeds two records of this node: an owner leg of a known gateway that the other end closed on a lost card, with bank loss, an open exchange, a path and observations, reported; and a card leg through a transit node, live, of no known device, not reported yet. The page lists both, newest first, with every column checked; the role filter leaves the owner record, counted as one; the route and open filters, sent with the form, leave the live card record, with the hash they wrote. All text is English. The navigation has 27 sections on PostgreSQL and still 20 on SQLite. The route's page of stage 42 still passes its checks with the shared functions. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcontrol/node_legs.py` (10 changes) | `tests_postgres/test_node_legs.py` (lab VM) | 10 of 10 fail the tests. |
| `portal/app.js` (19 changes) | `npm run test:ui` on SQLite, then the DOM smoke test on PostgreSQL (lab VM) | 19 of 19 fail the tests. |

The API changes: the total counted without the filters; the offset or the limit ignored; a limit of 0 or over 100, or a number's form, unchecked; `reported` as more than the latest revision, or as any revision answered; times in PostgreSQL's text form; the oldest first.

The page changes: the page left out of the navigation, or shown without a native installation, or not served; the filter form not handled, or the filters not sent; the authority's answer inverted; the two ends' names swapped; the gateway's wire id at the card device end; *Line* for a bank slot; *Direct* through a transit node; the observations, the path, the state's time, the binding's name, the device's name or the epoch left out; the route shown twice; the count's plural; the open filter's value.

None survived. The first form of the total change removed the filter's text but not its parameters, so the query failed rather than counted wrongly; it was replaced by one that counts every record, which the test also catches.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 301 tests passed. |
| `python tools/build_openapi.py --check` | The published contract is current (152 paths, 197 operations). |
| `python tools/check_dev.py` (lab VM, with Node.js) | Passed, `node --check portal/app.js` among its steps. |
| `npm run test:ui` (lab VM) | The DOM smoke test passed on SQLite: 20 sections, 14 dialogs. |
| `GOIP_TEST_MODULE=test_node_legs tools/test_postgres.sh --ui` | 9 tests passed on the lab VM, then the DOM smoke test on PostgreSQL: 27 sections, 17 dialogs. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 213 tests ran on the lab VM; 209 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |
| `cargo test` | Not run again: no Rust file changed. |

## Not in this stage

- **The site agent's records.** The Rust agent keeps its records in memory and has no portal; its log and the authority's join show them.
- **A link from a record to its route's join.** The join is at the authority, which may be another host.
- **Paging in the DOM test.** The fixture has two records; the pages are checked at the API.
