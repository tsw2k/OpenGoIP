# Stage 41: the site agent's leg records

After stage 40 the authority joined both ends' records of each generation, but only a Python node reported them. The Rust site agent kept no records: its end of every leg showed as `owner_not_reported` or `card_not_reported`, and the only trace of how its legs ended was its log.

In this stage the site agent keeps the records and reports them. The changes:
- the agent's relay records every card leg it holds, as owner end and as card device end, from its `OPEN` to its end, with the first cause known (`agent/src/relay.rs`);
- the records are kept in memory and turned into the JSON records the authority takes (`agent/src/legs.rs`);
- the agent's authority thread reports them as a Python node does, plus once more when the agent stops (`agent/src/local.rs`, `agent/src/authority.rs`);
- the agent keeps nothing across a restart, so the authority now closes a node's leftover open records when the node registers again (`goipcontrol/node_authority.py`).

The data plane does not change, and the schema does not change. The Node Link specification moves to revision 0.17. The register operation of NL-27 gains the restart close, NL-39 and NL-40 cover the agent, and NL-T25 is the new acceptance item.

## Specification revision 0.17

- **NL-27:**
  - `register` closes the node's open leg records of lower epochs.
  - The `legs` operation keeps a first close unless it was that presumed restart close.
- **NL-39:** the site agent's records:
  - kept in memory, at most 4096, the oldest dropped first with a log line;
  - a record goes once the authority has its last change and the leg has ended;
  - each end is logged as `leg_finished`.
- **NL-40:**
  - The agent's memory holds the records while the authority cannot be reached.
  - A stopping node reports once more.
  - The authority closes leftover records as `restart` with `node_restarted` when the node registers again. A close reported later replaces that presumed close, once.
  - The site agent reports from its authority thread.
- **NL-T25 (new):** the acceptance item.

## The relay's records

`Record::Leg { role, route_id, generation, event }` goes to the relay's `Control` at three points of a leg: `Opened` with the channel peer (the transit node on a transit route), `Live` with the delivery mode, and `Closed` with an `End`. An `End` carries:
- who ended the leg: `local`, `remote` or `channel`;
- the reason: the `CLOSE` reason's name, or `error_` with the `ERROR` code's name;
- whether a card exchange was open;
- at the owner end only: whether the route ended as a lost bank slot, the delivery observations, and the path's estimate when it has samples.

The owner end decides the cause when the leg's end begins, and the first cause stays:

| How the leg ends | Owner end's record |
|---|---|
| The line leaves, or the binding is released | `local`, `normal` |
| The owner end's own `CLOSE`: a degraded path, a bank timeout | `local`, its reason (`path_degraded`, `card_lost`, ...) |
| The card device end's `CLOSE` or `ERROR` | `remote`, its reason (`card_lost`, `grant_revoked`, `error_unknown_route`, ...) |
| An `OPEN_ACK` that does not verify | `local`, `open_ack_invalid` |
| An `OPEN` the channel would not take | `local`, `unsent` |
| The channel goes | `channel`, `channel_lost` |

The card device end's causes:

| How the leg ends | Card device end's record |
|---|---|
| The bank slot disconnects, or a frame cannot reach it | `local`, `card_lost` |
| A new registration of the same bank slot | `local`, `normal` |
| The owner end's `CLOSE` or `ERROR` | `remote`, its reason |
| A renewal that does not verify | `local`, `error_grant_invalid` or `error_grant_expired` |
| The grant expires or its key is revoked | `local`, `grant_expired` or `grant_revoked` |
| A newer generation of the same route | `remote`, `superseded` |
| The channel goes | `channel`, `channel_lost` |

The relay's own clock is monotonic. `LocalControl` stamps each record with the wall clock when it takes the record, which is what the authority expects.

## The leg book

`LegBook` holds the records under the process's epoch, keyed like the authority's by role, route and generation:
- it keeps the first `Opened` and the first `Closed` of a leg;
- `Live` counts only before the close;
- each change raises the record's revision;
- `pending` gives the oldest records whose latest revision the authority does not have, as JSON;
- `answered` marks them and drops the ones whose leg has ended;
- at 4096 records the oldest goes and is counted.

A card record never carries `bank_lost` or a path, a path goes only with samples, and the observations are cut at 256 characters, as the authority requires.

## Reporting

The authority thread of `agent/src/local.rs` reports between its rounds, every 5 seconds once the node is registered:
- batches of 32, and at once again while a batch was full;
- a refused record logged as `leg_report_refused`, with its route, generation, role and reason, and not sent again until it changes;
- a failed call logged as `leg_report_failed`, leaving the records for the next pass;
- dropped records logged as `leg_records_dropped`.

When the agent stops, `Opener::stop` waits for the thread, which reports once more after its loop. `authority::Client::report_legs` checks the reply as the Python client does: `accepted` an unsigned integer, each refusal an index within the batch with a text reason, and the counts adding up.

## The authority's restart close

A site agent's records live only as long as its process. When a node registers, `register` closes, in the same transaction, the node's records of earlier epochs that are still open:
- `closed_by` becomes `restart` and `close_reason` becomes `node_restarted`;
- `exchange_open` is unknown, so the join shows `outcome_unknown`.

The Python node closes its own rows the same way at its start and reports them. Its report then meets a record that is already closed, and nothing changes.

That close is only presumed. A close the node reports later for the record, other than another `restart`, replaces it, once: the race between an agent's last report and its next registration cannot hide a real cause. Any other close still stays as the first one.

## Evidence

| Check | Outcome |
|---|---|
| `agent/src/legs.rs` (6 unit tests) | A record's JSON as the authority takes it, with its first open and first close kept, `Live` only once and never after the close, and its revisions counted. A card record without bank loss or path, an open one without close fields, observations cut at 256, no path without samples, a delivery mode other than reported as `unknown`. Records oldest first in batches; answered records leave once closed; a change after its batch was read goes again; marks never go back, for a closed or an open record. A report pass: full batches until one is not full, refusals returned with their record, dropped records counted once, a failed call ending the pass with the rest left, no call with nothing to send. The limit drops the oldest record. The reason names. |
| `agent/tests/relay_paths.rs` (14 new) | Over the in-memory network, both ends' records for: a degraded path (owner `local`/`path_degraded` with bank loss and the path's samples, card `remote`/`path_degraded`); a transit route (the transit node as peer, no record at the transit node); the line leaving; the bank slot lost (card `local`/`card_lost`, owner `remote`/`card_lost` with bank loss), replaced, or taking no frame; a lost channel with a reset in progress (`exchange_open` true); a refused `OPEN` (owner `remote`/`error_unknown_route`, never live, no card record); an `OPEN` the channel refuses (`local`/`unsent`); a second `OPEN_ACK` (`local`/`open_ack_invalid`); an `ERROR(sequence_gap)` that the owner end, and then the card device end, sends for a repeated frame (`local` at the sender, `remote` at the other end); a bank silent after a tracked reset (owner `local`/`bank_slot_reset_timeout` with the delivery observations it recorded, card `remote`/`card_lost` with the exchange open); a newer generation on another bank slot (`remote`/`superseded`); and a `CLOSE` that crosses an end already decided. |
| `agent/tests/relay_grants.rs` (5 extended) | The card device end's record of each leg ended by its grant: `error_grant_invalid` and `error_grant_expired` for renewals, `grant_expired` idle and at the drain bound with the exchange open, `grant_revoked` with it open. |
| `agent/tests/relay_stack.rs` (remote replay, extended) | In each remote scenario every leg opens once, goes live at most once and ends at most once with a known cause, and every card record has an owner record: 340 owner and 325 card records closed. Local routes give none. |
| `agent/tests/agent_authority.rs` (1 new) | The request path and body of `report_legs`, a mixed answer, and ten answers it must refuse. |
| `tests_postgres/test_node_authority.py` (1 new) | A registration under the same epoch closes nothing. A higher one closes the node's open record as `restart` and leaves its closed record and another node's open record alone. The join shows `open` and `outcome_unknown`. A reported `restart` does not replace the presumed close, a reported real close does, and a second real close does not. |
| `tests_postgres/test_node_authority_agents.py` (2 extended) | Two agents report both ends. The first gateway process stopped with its leg open, its next registration closed the owner record as `restart`, and the SIM agent recorded the channel's loss. A released leg is closed at both ends. A revoked key gives `remote`/`grant_revoked` with bank loss at the owner and `local`/`grant_revoked` at the card end. No report refused or failed. |
| `tests_postgres/test_node_owner.py` (extended) | The SIM agent's card records join the Python owner's: no `card_not_reported` or `open`, and each card end's own cause (`local`/`normal` for the replaced slot, `local`/`card_lost`, `remote`/`normal` for the line leaving). |
| `tests_postgres/test_node_card.py` (extended) | The gateway agent's owner records join the Python card device end's. Each owner cause is checked, with the bank loss. The first gateway process's open fifth leg is closed as `restart` (`outcome_unknown`), and the second process's leg is open. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `agent/src/legs.rs`, `agent/src/relay.rs`, `agent/src/owner.rs`, `agent/src/authority.rs` (59 changes) | `cargo test --lib legs`, `--test relay_paths`, `--test relay_grants`, `--test agent_authority`, `--test relay_stack remote` (lab VM) | 58 of 59 fail the tests; the one left is equivalent (below). |
| `agent/src/local.rs`, `agent/src/main.rs` (5 changes) | `tests_postgres/test_node_authority_agents.py` or `test_node_owner.py` with the changed agent binary (lab VM) | 5 of 5 fail the tests. |
| `goipcontrol/node_authority.py` (7 changes) | `tests_postgres/test_node_authority.py` (lab VM) | 7 of 7 fail the tests. |

The Rust changes:
- **Leg book (25):** an open recorded twice; the limit ignored, or the newest record dropped, or a drop not counted; `Live` twice or after the close; a close replaced; a change that raises no revision; every record pending, or no batch limit; an answer that lowers a mark; an open record removed once answered, or a closed one kept; a card record with bank loss or a path; a path without samples; observations not cut; any delivery mode named `reported`; the wrong epoch; an error reason without its prefix; a report pass that stops after one batch, loses refusals, leaves records unanswered or counts drops again.
- **Owner end (17):** each record left out (open, unsent, live, close); each cause left out or changed (`open_ack_invalid`, a `CLOSE` from the other end taken as local, the reason as `normal`, the end's own close, an abort's reason, `channel_lost`, a first cause overwritten, the default cause); bank loss, the exchange, the path or the observations left unset; the owner core never reporting an exchange open.
- **Card device end (11):** each record left out (open, live, close, superseded); a failed delivery as `card_lost`; a `CLOSE` from the other end taken as remote; the grant reasons as `normal` or without their prefix; the channel's loss as local; the exchange never open.
- **Client (6):** the counts or the index range unchecked, the error not required, `accepted` taken as a float, the wrong epoch or path.

The PostgreSQL-level changes:
- **Agent process (5):** no report at the stop, no periodic report, records not booked, stamped with the monotonic clock, the book not handed to the control.
- **Restart close (7):** not done; done for other nodes, for closed records or for the current epoch; a presumed close kept against a real one, replaced by a reported `restart`, or any close replacing a real one.

Eighteen changes survived the first runs: 3 at the PostgreSQL level, 1 in the agent process and 14 in Rust:
- **The restart close took only records of the previous epoch's process when the epoch rose.** `register` skipped the close under the same epoch; two changes to that guard went unseen, and the guard was not needed. It was removed: `register` now closes every open record of a lower epoch.
- **A reported `restart` replacing the presumed close** survived only because the lab VM's tree did not yet have the last test change. Run again with it, the test fails.
- **The agent sent only the first batch** of a report and no test held more than 32 records. The loop moved from the agent process into `legs::report`, with a unit test of full batches.
- **The leg book's corner cases** (`Live` after a close, an older answer lowering an open record's mark, a delivery mode other than reported): new unit tests.
- **The owner end's rarer causes and fields** (unsent, a second `OPEN_ACK`, a `CLOSE` from the other end, a first cause overwritten, an abort's reason, the observations) and **the card device end's** (superseded, a failed delivery, a `CLOSE` from the other end): the 14 new `relay_paths` tests.
- **The owner end's own close** set its cause inline and could be skipped unseen; it now goes through the same helper as every other cause.
- **The exchange taken as open during a reset only.** The reset keeps the bank's wait open, so `exchange_open` was reduced to the wait; its change is `owner_exchange_never`.
- **A report pass that never marks its batch answered** sent the same batch again without end, and the test hung instead of failing. The test now bounds the number of calls.

One change is equivalent: `owner_default_cause`, the cause taken when an owner leg ends with none named. Both paths that end an owner leg name its cause first, so the default is never read.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 301 tests passed. |
| `python tools/build_openapi.py --check` | The published contract is current (151 paths, 196 operations). |
| `python tools/agent_vectors.py --check`, `python tools/stack_vectors.py --check` | The vectors match. |
| `cargo test --workspace --locked --no-fail-fast` (lab VM) | 159 tests passed, none failed. In an earlier run `server_sockets::devices_that_reset_close_with_tcp_peer_reset`, which uses real sockets and local routes only, failed once; it passed in three runs after it. |
| `cargo test --test relay_stack remote` (lab VM) | 289 scenarios match; 340 owner and 325 card leg records closed. |
| `GOIP_TEST_MODULE=test_node_authority tools/test_postgres.sh` | 24 tests passed on the lab VM. |
| `GOIP_TEST_MODULE=test_node_authority_agents` with `GOIP_AGENT_BINARY` | 8 tests passed on the lab VM. |
| `GOIP_TEST_MODULE=test_node_owner` and `test_node_card` with `GOIP_AGENT_BINARY` | 2 and 1 tests passed on the lab VM. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 211 tests ran on the lab VM; 207 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `cargo fmt --check` (lab VM) | Clean. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Not in this stage

- **Records across an agent restart.** The agent keeps its records in memory. A record that its last report could not deliver is lost with the process, and the authority's restart close stands in for it.
- **The Python node's report at a stop.** A stopping Python node still does not report; its next start does.
- **A portal page and retention at the authority**, as after stage 40.
