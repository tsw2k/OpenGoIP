# Stage 28 grant renewal and expiry result

Stage 27 gave every card leg a signed grant of 600 seconds, but nothing happened when it ran out: the SIM site checked the grant only on `OPEN`, and the gateway never renewed it. This stage implements NL-22 for live legs:

- The gateway site renews each live leg's grant.
- The SIM site keeps checking the grant in force.
- An expired grant lets the card exchange in progress finish and then closes the leg.
- A revoked key closes its legs (NL-18).

The Node Link specification moves to revision 0.4 to state the timing and the exchange rules that 0.3 left open.

## Specification revision 0.4

- **NL-22, renewal:**
  - The gateway node asks the authority for a renewed grant once half of the time from receipt to `not_after` has passed. Revision 0.3 tied renewal to `ROUTE_AUTHORIZATION_SECONDS` (10 s), which would mean an HTTP call per leg every 10 seconds.
  - A failed call is retried after 5 seconds. A refusal stops renewal of that generation.
- **NL-22, checks:** the SIM node checks a `GRANT` as it checks an `OPEN` grant, and requires the same profile flags.
  - A valid `GRANT` replaces the grant in force.
  - An expired one fails the route with `ERROR(grant_expired)`; any other invalid one with `ERROR(grant_invalid)`.
  - The grant in force is checked again at every route check (2 s).
- **NL-22, expiry:**
  - No new card exchange starts. A reset, or a command while no exchange is in progress, closes the route with `CLOSE(grant_expired)` and does not reach the bank.
  - An exchange in progress may finish. That covers a reset awaiting its ATR, a command awaiting procedure bytes, data or status, and the GET RESPONSE that `61xx` or `9Fxx` calls for.
  - The bound for that exchange is `BANK_RESPONSE_SILENCE_SECONDS` (35 s), the owner core's own limit for a bank that does not answer. Revision 0.3 named "the active profile's maximum exchange time", which no profile defines.
  - The route then closes with `CLOSE(grant_expired)`, and an exchange still open has an unknown outcome. A draining route takes no `GRANT`.
- **NL-18:**
  - A key stays published until one grant lifetime after its window ends. Otherwise a grant signed just before the window's end would be refused as `unknown_key` while still valid.
  - A grant whose key left the list closes the route with `CLOSE(grant_revoked)` at the next check, even during an exchange.
- **NL-28:** the state table gains the direct close of an idle leg on expiry, the close on an invalid `GRANT` or a revoked key, and the ignored `GRANT` while draining.

## Gateway site (`agent/src/local.rs`, `authority.rs`, `relay.rs`)

**Opener:**

- After a successful authority `OPEN`, the opener keeps the generation and the renewal time, which falls halfway to `not_after`.
- On each pass in which the leg is live and renewal is due, it calls `Client::renew`: `POST /bindings/{route}/grant` with the epoch and generation.
  - The reply must carry the same route and generation, and a 102-byte grant.
  - `Routes::renew_leg` then sends `GRANT` on the leg, but only while the leg is live at that generation.
- Log events:
  - `grant_renewal route= generation= not_after=` after each renewal sent;
  - `grant_renewal_refused` for 403, 404 and 409, after which renewal of that generation stops;
  - `grant_renewal_failed` for anything else, retried after 5 seconds.

When the SIM site ends the leg, the gateway's route closes as on a lost bank slot, and the opener opens the binding again with a new generation.

## SIM site (`agent/src/relay.rs`, `local.rs`)

**Grant checks:**

- Each card leg keeps its generation, descriptor, profile and the grant in force.
- The new `Control::leg_grant` returns one of four results: `Valid`, `Expired`, `Revoked` or `Invalid`.
  - `LocalControl` verifies the grant against the keys last fetched.
  - An `unknown_key` result counts as `Revoked`.
  - A renewal with another profile is `Invalid`.
  - Without an authority, a `[card]` grant is always valid.
- `Routes::tick` checks every leg's grant (`check_grants`).

**Exchange tracking.** The card device end decides whether an exchange is in progress from the frames that cross it:

- `awaiting`: a frame went to the bank and no card frame came back yet.
- `more_data`: the last status was `61xx` or `9Fxx`.
- The T=0 phase of the card trace: PPS, a read, a write header or its data, or a response.

That covers the non-T=0 profile too, where the trace stays opaque. There, every command after an answer counts as a new exchange.

**Drain and close:**

- Expired with no exchange in progress: the leg closes at once.
- Expired during an exchange: the leg drains, which is logged as `leg_draining`, with a deadline 35 seconds ahead.
  - The leg closes when the exchange ends, checked after each bank frame is forwarded, or at the deadline.
  - A reset or a new command from the owner closes the leg instead of reaching the bank.
- Revoked or invalid: `CLOSE(grant_revoked)` at once.
- A `GRANT` with a valid renewal replaces the grant in force (`grant_renewed`). Any other ends the leg with `ERROR(grant_invalid)` or `ERROR(grant_expired)`.
- Every close is logged as `leg_ended` with its reason. The bank slot stays connected and free for the next `OPEN`.

The check runs at the route check interval. A new exchange can therefore still start up to 2 seconds after `not_after`.

## Authority (`goipcontrol/node_authority.py`)

`published_keys` keeps a key that is not revoked until `GRANT_SECONDS` after its window ends. Signing still takes only a key whose window contains the present. The renewal endpoint is unchanged from stage 27.

## Evidence

| Check | Outcome |
|---|---|
| `agent/tests/relay_grants.rs` (8 tests) | A scripted authority on both ends of a card leg:<br>• a valid renewal replaces the grant in force;<br>• an invalid, revoked or expired renewal ends the leg with the matching `ERROR` and leaves the bank slot connected;<br>• an expired grant closes an idle leg at the next check;<br>• a reset awaiting its ATR, a read awaiting data and status, and a SELECT whose `9F16` needs its GET RESPONSE each finish first; the ATR reaches the owner before `CLOSE(grant_expired)`;<br>• the data of an UPDATE after its procedure byte still reaches the bank;<br>• a reset during draining does not;<br>• the leg closes at the 35-second bound and not before;<br>• a grant that seems valid again does not end draining, and a draining leg takes no renewal;<br>• a revoked key closes the leg during an exchange;<br>• the owner end sends `GRANT` only on a live leg of its route and generation, and no longer once the SIM end closed it. |
| `agent/tests/agent_local.rs` `a_live_leg_keeps_its_grant_while_it_verifies` | `LocalControl::leg_grant` gives:<br>• `Revoked` without the key or after it is removed;<br>• `Valid` under the published key;<br>• `Invalid` for another profile or generation;<br>• `Expired` past `not_after`.<br>Without an authority, only the `[card]` grant with its profile is valid. |
| `agent/tests/agent_authority.rs` `a_renewal_asks_for_the_current_generation_and_must_get_it` | The request path and body. A reply of another generation is refused. |
| `agent/tests/agent_process.rs` `a_live_leg_is_renewed_and_closes_when_its_grant_expires` | Two agent processes with a test authority signing 14-second grants.<br>• The gateway renews no earlier than 6 seconds after the leg opened, and the SIM site takes the renewal.<br>• The authority then refuses: the gateway logs one refusal and asks no more.<br>• The SIM site ends the leg with `grant_expired` more than 14 seconds after it opened, so after the first grant's expiry, and the gateway's route closes with the bank lost.<br>• The gateway then opens generation 2. |
| `tests_postgres/test_node_authority.py` `test_an_ended_key_stays_published_while_its_grants_can_live` | A key whose window ended 60 seconds ago is published. One that ended a grant lifetime plus 60 seconds ago is not. Signing still uses the current key. |
| `tests_postgres/test_node_authority_agents.py` `test_live_legs_are_renewed_and_end_with_their_key` | The Python authority on PostgreSQL with 10-second grants drives two agent processes:<br>• two renewals at generation 1, with the generation in the database unchanged;<br>• revoking the only key ends the leg with `grant_revoked`;<br>• the gateway's next `OPEN` is refused, and a new key lets it open generation 2. |

## Mutation checks

36 single changes:

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/relay.rs`, `local.rs`, `authority.rs` | `relay_grants`, `relay_legs`, `agent_authority`, `agent_local`, `agent_process` | 34 of 34 fail |
| `goipcontrol/node_authority.py` | `tests_postgres/test_node_authority.py` | 2 of 2 fail |

They cover these areas:

- **Card device end:**
  - Checks: no grant checks at all; a revoked key treated as expired; an idle leg not closed at once; no drain bound, or twice the bound; a grant valid again ending draining.
  - Exchange tracking: draining legs delivering new exchanges; a reset not counted as a new exchange; `9Fxx` ignored; the T=0 phases ignored; an answer not ending the wait; a delivered frame not awaited; the end of the drained exchange not noticed.
  - Closing and renewal: a closed leg kept; the close reason fixed; a draining leg taking renewals; a renewal not kept; the `ERROR` code of an expired renewal; a bad renewal keeping the leg.
- **Owner end:** `GRANT` sent before `OPEN_ACK` or for another generation.
- **`LocalControl`:** the profile of a renewal not compared; expired or unknown-key grants classed as invalid.
- **Opener:**
  - renewal at expiry, or at every pass;
  - a refusal retried;
  - no renewal sent, no lease kept, renewal never called.
- **Client:** the wrong path; no generation in the body; a reply of another generation accepted.
- **Authority:** an ended key dropped at once, or kept for two lifetimes.

In the first run, two changes survived, and the tests now catch both:

- **Ignoring a valid answer while draining.** The draining state was kept, so only a test past the bound shows the difference. `a_draining_leg_ends_at_the_bound` now ticks past the bound after a valid answer.
- **Retrying a refused renewal every 5 seconds.** `a_live_leg_is_renewed_and_closes_when_its_grant_expires` now uses 14-second grants, so a retry would come before the renewed grant expires. The test asserts a single refusal.

A first version of that test used 16-second grants and failed unmutated: the silent test bank reached its 35-second idle limit before the next generation could open. The mutations that ran against that version were run again with the final test, and all were caught.

## Commands and outcomes

All Rust builds and the PostgreSQL suite ran on the lab VM (Ubuntu, Rust 1.100.1); the workstation's disk is still full.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed; `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 95 tests passed (84 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 179 tests ran (177 before this stage); 175 passed, including the 13 authority tests and the 3 end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **Expiry timing.** Expiry is noticed at the next route check, so a new exchange can start up to 2 seconds after `not_after`. An earlier cut would need the grant's `not_after` on the relay's own clock.
- **Renewal calls.** Renewal runs on the opener's pass, like `OPEN`. A silent authority holds that pass for up to the 5-second client timeout per leg due. The refresh thread of stage 27 keeps registration and keys apart from it.
- **Still pending:** peers from the authority, transit forwarding, route-level `PING`, and the catalogue, policy and observation projection of phase 3.
- **Testing.** No WireGuard, hardware or WAN test is claimed. Processes ran on loopback addresses with shortened grant lifetimes.
