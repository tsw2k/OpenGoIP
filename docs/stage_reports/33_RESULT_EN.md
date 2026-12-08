# Stage 33 transit selection by RTT result

Since stage 30, a binding between two NAT sites has had one transit node, named by the operator. If that node was slow or down, the binding's routes had nowhere else to go, and the stage 31 admission could see only the gateway's own hop. This stage lets the authority choose the transit node of each generation by measured RTT:

- A binding lists up to eight transit candidates in the operator's order (schema 49). Each site holds a channel to every candidate.
- Every agent reports the last `PING` round trip of each active channel with its heartbeat.
- At each `OPEN` the authority adds the two sites' reported round trips for each candidate. It names the lowest sum under the route's limit, keeping the current transit node within a switch margin. When no candidate qualifies it refuses the `OPEN` without using a generation.
- The grant signs the chosen transit node, and the reply names it. The gateway agent follows it, and the binding is not released when its transit node changes between generations.

The Node Link specification moves to revision 0.9.

## Specification revision 0.9

- **NL-10, selection:**
  - The operator lists one to eight transit candidates in order of preference.
  - At each `OPEN` the authority considers the candidates registered with a listen port.
  - A candidate is **measured** when both ends reported a channel to it within the last 120 seconds. Its estimate is the sum of the two round trips. A candidate's own reports do not count.
  - A measured candidate whose estimate reaches the route's limit (NL-23) is left out.
  - The measured candidate with the lowest estimate wins. The current transit node stays instead while it is measured and within the **switch margin** of the best: the larger of 10 ms and a tenth of the best estimate.
  - Without a measured candidate, the first unmeasured one in the operator's order wins. Without any, the `OPEN` is refused with 409 and uses no generation.
  - A live route keeps its transit node; a new one applies from the next generation.
- **NL-08:** each end of a binding through a transit node has every candidate as its peer, and each candidate has both ends.
- **NL-23:** the gateway node refuses an `OPEN` before asking for a generation only while every reachable next hop is as slow as the limit. The next hops are the SIM node of a direct binding, or the transit candidates. The authority's selection adds the SIM node's hop from its reports.
- **NL-27:**
  - The heartbeat body carries `channels`: at most 256 entries of `{node, rtt_us}`, 0 to 60 000 000 µs. The list replaces the node's previous report, and a registration clears it. Channels to the node itself or to nodes that are not enrolled are left out.
  - `GET /nodes/{node}/bindings` adds `transit_candidates`. `transit_node` is the current generation's transit node, or the first candidate before any `OPEN`.
  - The `OPEN` and renewal replies add `transit_node`.
  - `OPEN` is refused with 409 when no candidate is registered with a listen port or none is under the route's limit.
  - The peer list follows NL-08.
- **NL-T17:** the acceptance scenario for transit selection.

## Authority (`goipcontrol/node_authority.py`, schema 49)

- **Schema 49** (`049_node_link_transit_selection.sql`):
  - `node_link_binding_transits(route_id, node_id, rank)`: unique per route by node and by rank, with rank 0 to 7.
  - The migration moves each binding's existing transit node into the table as its rank-0 candidate.
  - A composite foreign key makes `node_link_bindings.transit_node` always one of its binding's candidates.
  - `node_link_channel_rtts(node_id, peer_id, rtt_us, reported_at)`: one row per reported channel. `rtt_us` is 0 to 60 000 000, and a node cannot report itself.
- **`add_binding(..., transit_nodes=())`:**
  - It takes a list of node UUIDs and refuses with 400: a string instead of a list, more than eight entries, a repeated node, and a candidate that is an end of the binding. A candidate that is not enrolled gets 404.
  - Candidates are stored in the given order. The binding names the first until its first `OPEN`.
  - The `node-binding-add --transit-node` option can be repeated.
- **Heartbeat:**
  - `channel_report` checks the body's `channels` and refuses anything else with 400: not a list, more than 256 entries, a malformed entry, a nil or non-UUID node, an RTT that is not an integer in range, and a node reported twice.
  - The heartbeat replaces the node's rows, keeping only enrolled peers other than itself.
  - `register` deletes the node's rows.
- **`choose_transit(db, row, now)`** implements NL-10 as above. `open_binding` calls it in the same transaction as the generation, signs the grant for the chosen node, and stores it as the binding's `transit_node`. A refusal leaves the generation unchanged.
- **Replies:**
  - `granted` adds `transit_node`.
  - `bindings` adds `transit_candidates`.
  - `peers` lists every candidate to both ends, and both ends to every candidate.
- `MAX_BODY` rises from 4 096 to 32 768 bytes, so a full 256-channel report fits.

## Agent

**Authority client (`agent/src/authority.rs`):**

- `heartbeat(epoch, channels)` sends at most `CHANNEL_REPORTS` (256) entries as `{node, rtt_us}`.
- `RemoteBinding` gains `transit_candidates`. The client refuses a reply whose current transit node is not a candidate, which names a transit node without candidates or none with them, or whose candidates repeat, include an end or the nil UUID, or number more than eight.
- `Opened` gains `transit_node`, which every grant reply must carry (null or a UUID).

**Opener (`agent/src/local.rs`):**

- `channel_report(mesh)` lists each active channel's last `PING` round trip in microseconds, capped at a minute. The opener refreshes it on every pass, and the refresh thread sends it with each heartbeat.
- `Plan::Authority` keeps the binding's candidates.
- **Next hops.** The next hops are the candidates, or the SIM node of a direct binding. The opener needs a channel to at least one of them, and refuses with `channel_rtt` only while every reachable one is as slow as the limit.
- **The `OPEN` reply:**
  - The transit node it names must be one of the candidates, or none for a direct binding. Otherwise the opener logs `route_open_refused ... error=invalid reply: transit_node` and backs off.
  - The leg's descriptor takes that transit node, so the relay sends the `OPEN` there.
  - If the relay cannot send it, because there is no channel to that node, the opener logs `route_open_unsent` and backs off, since the generation is used.
- `route_opened` adds `transit=` for a route through a transit node.
- **Reconciling bindings.** The opener compares bindings without their transit node, and with their candidates. A transit node that changes between generations therefore keeps the attempt; changed candidates release it.

**Documentation:** `authority_interval` above 120 seconds leaves a node's channels unmeasured. `deploy/transit-node.conf.example` shows a binding with two candidates.

## Evidence

| Check | Outcome |
|---|---|
| `agent/tests/agent_authority.rs` `the_heartbeat_reports_the_channels_and_the_authority_names_the_transit_node` (new) | • The heartbeat body carries `epoch` and `channels` with `node` and `rtt_us`, and 300 channels are cut to 256.<br>• A binding with two candidates reads them in order, with the current transit node.<br>• Nine broken bindings are refused as `transit_candidates`:<br>&nbsp;&nbsp;– a transit node outside the candidates;<br>&nbsp;&nbsp;– none named although there are candidates, and one named without candidates;<br>&nbsp;&nbsp;– a repeated candidate, the SIM node, the gateway node, or a number as a candidate;<br>&nbsp;&nbsp;– nine candidates, and no list.<br>• Eight candidates are accepted.<br>• The `OPEN` reply's `transit_node` is read as a UUID or null. A bad UUID and a missing field are refused. |
| `agent/tests/agent_process.rs` `the_authority_chooses_the_transit_node_by_the_reported_channel_rtts` (new) | Four agent processes: two NAT sites and two transit candidates, with a test authority that chooses as the Python one does (lowest reported sum, first registered without one). The binding's limit is 50 ms, and both sites reach the first candidate through a proxy that adds 40 ms each way.<br>• Both sites and both candidates hold their four channels.<br>• Both sites report both channels: at least 80 000 µs through the proxy, under 40 000 µs to the second candidate.<br>• The route opens through the second candidate (`route_opened ... transit=4444...`), which logs `transit_opened`; the first does not. No `route_refused` is logged, although the first candidate's channel alone is over the limit.<br>• The proxy delay goes to 0 and the second candidate stops:<br>&nbsp;&nbsp;– an `OPEN` reply naming a node outside the candidates is refused (`invalid reply: transit_node`), with at most one more `OPEN` in 3.5 s;<br>&nbsp;&nbsp;– a reply naming the stopped candidate goes unsent (`route_open_unsent ... transit=4444...`), again with at most one more `OPEN` in 3.5 s;<br>&nbsp;&nbsp;– chosen by the reports again, the next generation runs through the first candidate, with no `binding_released`.<br>• Changing the candidates releases the binding's attempt. |
| `agent/tests/agent_process.rs`, the rest | The other 12 process tests pass unchanged, with the test authority now giving `transit_candidates` and `transit_node`. |
| `tests_postgres/test_node_authority.py` `test_heartbeats_report_the_channel_rtts` (new) | • A report keeps the SIM site and a 0 µs channel, but leaves out the node itself and a stranger.<br>• A second report replaces the first, and a heartbeat without channels clears it, as does a registration.<br>• 256 channels fit in the body limit.<br>• 14 bad reports are refused with 400.<br>• The database refuses a self report, a negative RTT and one above a minute. |
| `tests_postgres/test_node_authority.py` `test_the_authority_chooses_the_transit_node_by_the_reported_rtts` (new) | • Six bad candidate lists are refused: five with 400, and an unenrolled node with 404.<br>• `transit_candidates` keeps the order, and the binding names the first.<br>• Both ends have both candidates as peers, and each candidate has both ends.<br>• Fifteen granted `OPEN`s and two refusals, each granted `OPEN` checking the named transit node, the generation and the grant signed for that transit node:<br>&nbsp;&nbsp;– with no candidate public, refused;<br>&nbsp;&nbsp;– unmeasured, the first public candidate by order;<br>&nbsp;&nbsp;– measured, the lower sum, before the order; a renewal signs the same transit node, and the bindings list shows it;<br>&nbsp;&nbsp;– the current node stays at 10 ms behind and moves at 20 ms;<br>&nbsp;&nbsp;– above 100 ms the margin is a tenth: it stays at 40 ms behind on 460 ms and moves at 60 ms on 440 ms;<br>&nbsp;&nbsp;– a candidate at exactly the 1000 ms limit is left out for an unmeasured one, and with both over the limit the `OPEN` is refused;<br>&nbsp;&nbsp;– a report from one end only, or one 121 s old, leaves a candidate unmeasured;<br>&nbsp;&nbsp;– a candidate that registers without a listen port takes no part until it registers with one;<br>&nbsp;&nbsp;– a candidate's own report of the two ends counts for nothing;<br>&nbsp;&nbsp;– after both ends register again their reports are gone and the order decides;<br>&nbsp;&nbsp;– without a limit of its own the binding gets the 2000 ms ceiling: the current transit node at exactly 2000 ms is left out, although it is within the margin of the other at 1900 ms.<br>• The refusals used no generation: the binding ends at generation 15.<br>• The database refuses a transit node that is not a candidate of its binding. |
| `tests_postgres/test_node_authority.py` `TransitSelectionMigrationTests` (new) | A schema-48 binding with a transit node, migrated to 49, has it as its rank-0 candidate. A direct binding has none. |
| `tests_postgres/test_node_authority_agents.py` `test_the_authority_moves_the_route_to_another_transit_node_by_the_reports` (new) | The Python authority with four agent processes. Both sites report both candidates, with RTTs under a second. The route opens through the candidate the authority names. When that candidate stops, the next generation runs through the other one, the binding's `transit_node` follows, and the gateway releases nothing. |
| Existing transit tests | Moved to `transit_nodes=[...]`. Rust and Python pass unchanged otherwise. |

## Mutation checks

52 single changes:

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/authority.rs`, `local.rs` | `agent_authority`, then `agent_process` `the_authority_chooses_the_transit_node_by_the_reported_channel_rtts` and `a_route_whose_path_slows_down_is_degraded_and_admitted_again` | 21 of 21 fail |
| `goipcontrol/node_authority.py`, `migrations/049_node_link_transit_selection.sql` | `tests_postgres/test_node_authority.py` | 31 of 31 fail |

They cover these areas:

- **Client:**
  - the heartbeat without channels, or with no cap;
  - candidates unbounded, repeated, including an end, or not containing the transit node;
  - the `OPEN` reply's transit node dropped.
- **Report:** RTT in milliseconds; the report never refreshed; an empty report sent.
- **Opener:**
  - the next hop being only the SIM node or only the first candidate;
  - `channel_rtt` judged on any hop, or never;
  - the reply's transit node unchecked;
  - no back-off after an invalid or unsent `OPEN`;
  - the descriptor keeping the listed transit node;
  - `route_opened` without `transit`;
  - bindings compared with their transit node, or without their candidates.
- **Authority, reports:**
  - not stored, not replaced, or kept over a registration;
  - a self report kept;
  - RTT unbounded, duplicates or extra keys allowed;
  - 257 entries accepted.
- **Authority, selection:**
  - one hop only;
  - the limit ignored or made inclusive, or the ceiling unused;
  - no hysteresis, or a margin without its tenth or its 10 ms floor;
  - unmeasured candidates before measured ones;
  - old reports counted;
  - private candidates taken;
  - the order reversed.
- **Authority, storage and replies:**
  - the chosen node not stored, or the grant signing the old one;
  - the reply without `transit_node`, and the bindings without candidates;
  - the peers listing only the current transit node, at either end;
  - the first candidate not named;
  - candidates stored reversed, unbounded, repeated, or an end;
  - the migration dropping the existing transit node.

One change survived the first run: a binding without a limit judged against no ceiling. The selection test then gained the ceiling case, and the change now fails. A second flaw came from the full suite: the test expected a renewed grant to differ from the `OPEN`'s, which Ed25519 does not give within the same second. The test now checks the renewed grant's signature for the chosen transit node instead.

## Commands and outcomes

All Rust builds and the PostgreSQL suite ran on the lab VM (Ubuntu, Rust 1.100.1); the workstation's disk is still full.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed; `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 126 tests passed (124 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 190 tests ran (186 before this stage); 186 passed, including the 19 authority tests, the migration test and the 7 end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **The estimate is two channel round trips, not a route.**
  - The authority adds the ends' last channel `PING` samples. Forwarding time at the transit node is not in it, and one sample every `ping_interval` is noisy.
  - Route-level `PING` (NL-23) still judges the open route, and a route that degrades through the chosen node is held for 10 s.
  - The authority does not hear about a degradation. If the reports still favour the same candidate, the next `OPEN` names it again.
- **Freshness depends on the heartbeat.** Reports count for 120 seconds. A stopped candidate stays measured until both ends' next heartbeats leave it out. Until then the authority may name it, and the gateway logs `route_open_unsent` and backs off.
- **Every candidate costs a channel.** With eight candidates each end holds eight channels and sends eight channel `PING`s per interval. The transit node itself still sees inner frames in clear (NL-06), so every candidate must be trusted as a transit node.
- **The candidates are fixed per binding.** Changing them means releasing the binding and adding a new one, which the gateway treats as another binding. There is no operator command to edit candidates.
- **Reference implementation.** The Python channel service of phase 2 has no heartbeat report or transit choice yet. No shared vector covers the selection.
- **Still pending:** WireGuard key rotation, the Python channel service's transit node, and the catalogue, policy and observation projection of phase 3.
- **Testing.** No WireGuard, hardware or WAN test is claimed. Processes ran on loopback addresses, and latency came from a proxy.
