# Stage 31 route-level PING result

NL-23 requires a route's admission to depend on the RTT and variation measured on that route, because the relay's repeat timers run on the route owner and every T=0 exchange now crosses the path. NL-T11 is the acceptance scenario. Until this stage the agent answered a route `PING` but never sent one. This stage implements the measurement and the admission rule:

- The gateway agent sends a route `PING` every second on each card leg it owns. It measures RTT, RTT variation and lost `PING`s end to end, through a transit node too.
- A binding may carry an RTT limit, at most the relay's 2-second GET RESPONSE repeat gap.
- A leg whose path reaches its limit closes with `CLOSE(path_degraded)`. The route's next `OPEN` waits while the path stays slow.

The Node Link specification moves to revision 0.7.

## Specification revision 0.7

- **NL-23, measurement:**
  - The route owner sends a route `PING` each second on each live leg, from the `OPEN_ACK` on.
  - The payload is the owner's monotonic time in nanoseconds; the other end echoes it in `PONG`, and a transit node forwards both.
  - A `PONG` with a stamp the owner did not send gives no sample.
- **NL-23, smoothing and loss:**
  - RFC 6298: the first sample R gives SRTT = R and RTTVAR = R/2. Each later sample gives RTTVAR = 3/4 RTTVAR + 1/4 |SRTT - R|, then SRTT = 7/8 SRTT + 1/8 R.
  - A `PING` without a `PONG` within the route's limit counts as lost and as a sample of its age. Its late `PONG` gives no second sample. Over an ordered TCP channel, loss shows as delay, so this is what loss means for a route.
- **NL-23, the limit:**
  - A route's limit is its binding's `rtt_limit_ms`, 1 to 2000. The operator uses it to state the T=0 tolerance of the profile's modem and card.
  - Every limit is capped by a **ceiling** of 2000 ms, `GET_RESPONSE_REPEAT_GAP_SECONDS`. A binding without a limit gets the ceiling.
  - The ceiling follows from the relay's own timer. It is not a measured modem or card tolerance (`DIST-06`). `BANK_RESET_REPEAT_GAP_SECONDS` (5 s) lies above it.
- **NL-23, degradation:**
  - The rule applies once a route has three samples: when SRTT + 4·RTTVAR reaches the limit, the owner closes the route with `CLOSE(path_degraded)` and ends it as on a lost bank slot.
  - It records the cause with SRTT, RTTVAR, the samples, the lost `PING`s and the limit. The cause is `rtt`, or `unanswered` when a lost `PING` gave the last sample.
- **NL-23, refusal before `OPEN`:** before it asks the authority for a generation, the gateway node refuses the route's next `OPEN`:
  - for one channel `PING` interval (10 s) after the route degraded;
  - then while the last channel `PING` to the next hop took as long as the limit or longer.

  A refused `OPEN` uses no generation. Through a transit node, that channel covers the first hop only.
- **NL-25:** `path_degraded` is the owner's close for a path that reached its limit. The other end frees the bank slot and keeps it connected.
- **NL-27:** `GET /nodes/{node}/bindings` returns `rtt_limit_ms`, null for the ceiling.
- **NL-10:** route-level `PING` measures a route through its transit node end to end, not each candidate's legs. The operator still names the transit node.
- **NL-T11:** now names the degraded close, the refusal without a generation, and admission once the path recovers.

## Authority (`goipcontrol/node_authority.py`, schema 47)

- Migration 47 adds `node_link_bindings.rtt_limit_ms`: null, or 1 to 2000 (`node_link_bindings_rtt_limit_check`).
- `add_binding(..., rtt_limit_ms=...)`:
  - takes an integer from 1 to `RTT_CEILING_MS` (2000);
  - refuses anything else with status 400, including a boolean, a float and a string.

  `python -m goipcontrol node-binding-add --rtt-limit-ms` exposes it.
- `GET /nodes/{node}/bindings` returns the limit with each binding.

## Agent

**Relay (`agent/src/relay.rs`):**

- Each route with a card leg keeps a `Path`, which holds:
  - the limit, from `path_limit(binding.rtt_limit_ms)`;
  - the unanswered `PING`s (sent time, and whether each already counted as lost);
  - SRTT, RTTVAR, the samples and the lost count.
- `Routes::probe(now)` runs every 50 ms from the server's maintenance thread. For each live leg:
  1. `PING`s unanswered for the limit count as lost, each a sample of its age.
  2. The path is judged (`assess`).
  3. If due, a `PING` goes out with the monotonic time as its stamp.

  Nothing is sent before the `OPEN_ACK`.
- `receive_owner` takes `Action::Rtt`. A `PONG` matches only a stamp still unanswered. Earlier unanswered `PING`s count as lost, because the channel is ordered.
- `assess` records the first measurement once (`PathEvent::Measured`). On degradation it:
  1. records `PathEvent::Degraded { cause, estimate }`;
  2. sends `CLOSE(path_degraded)`;
  3. holds the route for `PATH_HOLD_SECONDS`;
  4. ends the route through `end_owned` with the bank-loss notice.
- `Routes::path_held(route_id, now)` tells the opener whether the hold is still on.
- The card device end needed no change: a `CLOSE` other than `card_lost` frees the bank slot without closing its socket.
- Constants:
  - `ROUTE_PING_INTERVAL_SECONDS` 1;
  - `PATH_RTT_CEILING_SECONDS` = `GET_RESPONSE_REPEAT_GAP_SECONDS`;
  - `PATH_MIN_SAMPLES` 3;
  - `PATH_HOLD_SECONDS` = the channel `PING_INTERVAL_SECONDS` (10 s).
- `Binding` gains `rtt_limit_ms`.

**Opener and records (`agent/src/local.rs`):**

- Before asking for a generation, the opener checks two things:
  - `path_held` for the route;
  - `Mesh::rtt` of the channel to the next hop against the binding's limit.
- It logs `route_refused` with `degraded` or `channel_rtt` once per change, and `route_admitted` when a refusal clears.
- Authority bindings carry `rtt_limit_ms`. A changed limit counts as a changed binding.
- `route_path` and `route_degraded` log RTT, variation, samples, lost `PING`s and the limit, in milliseconds.

**Client and configuration:**

- `authority.rs` reads `rtt_limit_ms` (null, or 1 to 2000) and refuses any other value as an invalid reply.
- `config.rs` takes an optional `rtt_limit_ms` in `[binding]` with the same range.
- `channel.rs` adds `Mesh::rtt(peer)`, the last channel `PING` round trip of the active channel.
- `sockets.rs` adds `connect_from`, a blocking connection from a given local address, which the delay proxy of the process test uses.
- `deploy/gateway.conf.example` shows the key, commented out.

## Evidence

| Check | Outcome |
|---|---|
| `agent/tests/relay_paths.rs` (7 tests, new) | Three relays stepped on a 1 ms clock over an in-memory network whose channels each have their own latency and keep their order:<br>• a direct route with 20 ms each way measures 40 ms with no loss and the 2000 ms ceiling; one `PING` a second; every `PONG` echoes its `PING`'s stamp; one `route_path` and no degradation; no `PING` before the `OPEN_ACK`;<br>• through a transit node with 30 ms and 50 ms hops the route measures 160 ms; `PING` and `PONG` cross the transit node with `hops` 1; when the second hop slows to 1.5 s, the leg degrades, `CLOSE(path_degraded)` crosses the transit node, the entry goes, and the SIM node frees the bank slot;<br>• with a 100 ms limit and 160 ms round trips, the leg degrades with cause `unanswered` 2.1 s after it opened, with 3 samples and 3 lost; the late `PONG`s add no sample; `CLOSE(path_degraded)` reaches the SIM node, the gateway ends the route with the bank-loss notice, the SIM node keeps the bank slot connected, and the hold lasts 10 s;<br>• `path_limit` caps 5000 ms at the ceiling; without a limit, 2.4 s round trips degrade at the third lost `PING`, not before;<br>• round trips of 20 ms and 250 ms by turns, all under a 300 ms limit, degrade with cause `rtt` through their variation;<br>• a steady 100 ms path under a 300 ms limit stays live for 30 s;<br>• `PONG`s with stamps the owner never sent give no sample. |
| `agent/tests/agent_process.rs` `a_route_whose_path_slows_down_is_degraded_and_admitted_again` (new) | Two agent processes and a test authority with a 100 ms limit. The SIM site reaches the gateway's channel port only through a TCP proxy that dials from the SIM site's own address and holds bytes for an adjustable delay:<br>• the leg opens and `route_path` reports 3 samples, no loss and the 100 ms limit;<br>• at 80 ms each way the gateway logs `route_degraded ... cause=unanswered`, closes the route with `bank_lost=true`, then refuses the `OPEN` as `degraded` and, after the hold, as `channel_rtt`; the authority sees one `OPEN` only;<br>• without the delay the route is admitted and opens generation 2; the bank slot never closed and the channel never went down. |
| `agent/tests/agent_authority.rs` | The client reads `rtt_limit_ms` 250, null and 2000, and refuses 0 and 2001. |
| `agent/tests/agent_config.rs` | A `[binding]` reads `rtt_limit_ms`, none by default; 0, 2001 and a word are errors that name their line. |
| `tests_postgres/test_node_authority.py` `test_a_binding_with_an_rtt_limit` | On the Python authority, 0, 2001, -5, 1.5, `True` and `'250'` are refused with 400. A binding with 250 returns it, and one without returns null. |
| `tests_postgres/test_node_authority_agents.py` `test_the_gateway_measures_the_route_under_the_bindings_rtt_limit` | The database refuses a limit of 2001. With the Python authority and two agent processes, the gateway measures the route under the binding's 1500 ms limit with no loss and no degradation. |

## Mutation checks

31 single changes:

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/relay.rs`, `local.rs`, `server.rs`, `authority.rs`, `config.rs`, `channel.rs` | `relay_paths`, `agent_authority`, `agent_config`, then `agent_process` `a_route_whose_path_slows_down_is_degraded_and_admitted_again` | 26 of 26 fail |
| `goipcontrol/node_authority.py` | `tests_postgres/test_node_authority.py` | 5 of 5 fail |

They cover these areas:

- **Sending:** no probe on the maintenance thread; `PING` before the `OPEN_ACK`; a `PING` on every probe instead of each second.
- **Samples:** lost `PING`s not counted; lost `PING`s counted without a sample; a late `PONG` sampled again; any `PONG` taken as the oldest `PING`'s; `PONG`s not judged; the first measurement recorded at every sample.
- **Judging:** the variation ignored; one sample enough; the binding's limit ignored; the ceiling not applied.
- **Degrading:** no `CLOSE(path_degraded)`; the route kept; the bank-loss notice dropped; no hold; a hold that never ends.
- **Opener:** the hold, the channel RTT and the binding's limit each ignored; the authority's limit dropped; `Mesh::rtt` always unknown.
- **Client and configuration:** an out-of-range limit taken from the authority; a zero limit accepted; a file limit dropped.
- **Authority:** the limit not returned; not stored; not checked; a boolean accepted; the ceiling raised to 2001.

No change survived.

## Commands and outcomes

All Rust builds and the PostgreSQL suite ran on the lab VM (Ubuntu, Rust 1.100.1); the workstation's disk is still full.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed; `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 113 tests passed (105 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 184 tests ran (182 before this stage); 180 passed, including the 16 authority tests and the 5 end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **Limits are operator statements.**
  - No modem or card T=0 tolerance was measured for this stage. The 2-second ceiling comes from the relay's own repeat timer.
  - A binding's limit should be lowered only on evidence for its profile (`DIST-06`).
- **Admission before `OPEN` sees the first hop only.**
  - The gateway knows the channel RTT to its next hop, so through a transit node it cannot see the second hop until the route is open.
  - A route whose second hop is slow opens, measures and degrades again after each hold.
  - The hold does not grow, so such a route opens and degrades once per hold period and measurement, about every 12 to 15 seconds, using one generation each time.
- **No transit selection.** The authority does not compare transit nodes by RTT or move a binding to a faster one.
- **The SIM site does not measure.** Only the route owner sends route `PING`s. The SIM site's own timers do not depend on the path.
- **Fixed constants.** The `PING` interval (1 s), the three samples, the factor 4 and the 10-second hold are fixed in the agent. The hold equals the default channel `PING` interval even when a deployment sets another `ping_interval`.
- **A changed limit** reaches the gateway as a changed binding, which the opener replaces. A live route keeps the limit it opened with until its next `OPEN`. The authority has no command to change a limit; the operator releases the binding and adds a new one.
- **Reference implementation.** The Python channel service of phase 2 has no route `PING` sender yet, and no shared vector covers path admission.
- **Still pending:** WireGuard peer configuration from enrollment, and the catalogue, policy and observation projection of phase 3.
- **Testing.** No WireGuard, hardware or WAN test is claimed. Processes ran on loopback addresses, and latency came from a proxy and a simulated network.
