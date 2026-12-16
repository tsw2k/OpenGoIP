# Stage 46: line legs on the wire (placement (b), first step)

NL-31 places the owner end of a route in one of three ways. Placements (a) and (c) put it with the GoIP line, on a Python node or in the gateway-site agent, and both run. Placement (b) puts it on a separate node: a site agent next to the GoIP is the *line device end*, and the owner node holds two legs, a line leg to that agent and a card leg to the SIM side.

Placement (b) needs several pieces:
- the wire rules of a line leg;
- the line device end in the site agent;
- an owner that joins two legs in one relay route;
- authority bindings with an owner node;
- leg records and a join with three ends.

This stage delivers the first piece, in the Python reference and in the site agent. The rules come with shared vectors, so both implementations of each later end start from the same wire behaviour.

Until now the code tied the owner role to the side: the endpoint at the line was the owner. NL-32 said placement (b) needs an owner flag separate from the direction.

## Specification revision 0.22

- **NL-17.** Grant flag bit 2 marks a line leg. Two new checks:
  - the bit must match the `OPEN`'s direction, else the grant is refused as `leg`;
  - the receiving node must be the leg's device end: the SIM node toward the card, the gateway node toward the line, or the transit node.
- **NL-10.** A transit node takes an `OPEN` with `hops` 0 only from the leg's owner end. For a card leg that is the gateway node, and the `OPEN` goes on to the SIM node. For a line leg it is the SIM node, and the `OPEN` goes on to the gateway node. The transit node keeps the device end's epoch from its `OPEN_ACK`.
- **NL-32.** The owner role is separate from the side, and the spec now says how. A line leg's descriptor is the route's own, so its grant names the line and the bank slot; its `sim_node` is the owner end. The ends of placement (b) are not implemented yet, and a card device end refuses an `OPEN` toward the line.
- **NL-T26.** A new acceptance item covers line legs.

## The rules

`RouteEndpoint` (`goipcore/node_link.py`) has `owner` beside `side`. The side decides the frames, as NL-14 says: an end at the card side sends bank frames, an end at the line sends module frames. The owner role decides everything else.

| Operation | Allowed end |
|---|---|
| send `CONTROL` | owner |
| renew (`GRANT`) | owner |
| take `OPEN_ACK` | owner |
| take `DELIVERED` | owner |
| send `DELIVERED` | device end |
| take `CONTROL` | device end |
| take `GRANT` | device end |

An endpoint made without the flag is the owner when it is at the line, as before.

`RouteTable.open(..., toward=LINE)` makes the owner end of a line leg. It sits at the card side, and its `OPEN` has direction `line`. The owner takes the `OPEN_ACK` only when it comes toward its own side.

`RouteTable.accept(..., side=LINE)` makes the line device end. A table accepts an `OPEN` only as the end it goes toward, so a card device end (`side` default `card`) refuses a line leg's `OPEN` with `role_mismatch`.

The Python card device end (`goipcontrol/node_card.py`) needed no change:
- a line leg's grant fails its check as `leg`;
- with a card leg's grant, the table refuses the `OPEN` as `role_mismatch`.

`node_grant.verify` takes `toward`, and `sign` takes `line_leg`. `TransitTable` (`goipcore/node_link.py`) takes a line leg's `OPEN` from the SIM node and passes it to the gateway node. It passes `toward` to its grant check (`TransitRoutes.check` in `goipcontrol/node_transit.py`). When it closes a route, each end gets the other end's epoch; a device end that has not answered yet gets the transit node's own epoch.

The site agent has the same rules:
- `agent/src/node_link.rs`: `RouteEndpoint::owner`, `RouteTable::open_toward` and `accept_as`. `open` and `accept` keep their card leg meaning.
- `agent/src/grant.rs`: `LINE_LEG` and `Check::toward`.
- `agent/src/relay.rs`: its transit node. `Control::transit_grant` takes `toward`, and `LocalControl` checks it (`agent/src/local.rs`).

## Vectors

`tools/node_link_vectors.py` writes `agent/vectors/node_link.json`:
- `open` steps may say `toward: line` and `accept` steps `side: line`;
- every endpoint row has its `owner` flag;
- three handwritten line leg scenarios:
  - an exchange with delivery, ping, renewal and close;
  - the role rules;
  - an `OPEN` taken only as the end it names, with its `OPEN_ACK` only from that side;
- 60 fuzzed line legs under their own seed (`line_fuzz_routes`).

The 120 earlier fuzzed scenarios keep their seed and their steps. Their state rows gained the flag.

`tools/grant_vectors.py` writes `agent/vectors/grants.json` with six new cases:
- a line leg's grant at the gateway node and at the transit node;
- a line leg's grant toward the card;
- a card leg's grant toward the line;
- a line leg's grant at the SIM node;
- a card leg's grant with the line leg bit set afterwards (`signature`).

The unknown flag case now uses bit 3. Every case says `toward`, and the expected profile has `line_leg`.

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_link.py` (6 new) | A line leg opens toward the line and is answered. An endpoint without the flag is the owner at the line. An `OPEN` is taken only as the end it goes toward, and its `OPEN_ACK` only from that side. Frames keep their device roles. The line device end reports delivery and the owner renews. The owner's rights are refused from the line device end. A transit node takes a line leg's `OPEN` only from the SIM node, passes it to the gateway node, and closes both ends in the other end's epoch or in its own. |
| `tests/test_node_grant.py` (1 new) | A line leg's grant holds toward the line at the gateway node, and is refused toward the card (`leg`) and at the SIM node (`receiver`). A card leg's grant is refused toward the line. The `leg` check has a vector case. |
| `tests/test_node_card.py` (1 new) | The Python card device end takes no `OPEN` toward the line. With a line leg's grant it refuses as `leg`, with a card leg's grant as `role_mismatch`, and it keeps no leg. |
| `agent/tests/node_link_vectors.rs` (2 new) | The agent replays every route vector, the 60 fuzzed line legs included, with identical state after each step. An endpoint made without a table is the owner at the line. |
| `agent/tests/agent_grant.rs` | The agent gives every grant case, the six line leg cases included, the reference's verdict, with `line_leg`. |
| `agent/tests/agent_local.rs` | A transit grant of a line leg holds only for an `OPEN` toward the line, and a card leg's only toward the card. |
| `agent/tests/relay_transit.rs` (1 new) | The agent's transit node refuses a line leg's `OPEN` from the gateway node and takes it from the SIM node, checking the grant as a line leg's. It passes the `OPEN` to the gateway node, then the `OPEN_ACK` back and the owner's card frame on. Losing the owner's channel closes the line device end in the owner's epoch and the owner in the device end's. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Changed code | Tests | Outcome |
|---|---|---|
| `goipcore/node_link.py`, `goipcore/node_grant.py` (21 changes) | Python unit tests: `test_node_link`, `test_node_grant`, `test_node_transit`, `test_node_card`, `test_node_owner` | 21 of 21 fail the tests. |
| the same 21 | `tools/agent_vectors.py --check` alone | 15 of 21 fail the check. |
| `agent/src/node_link.rs`, `grant.rs`, `relay.rs` (16 changes) | `cargo test` of `node_link_vectors`, `agent_grant`, `agent_local`, `relay_transit` (lab VM) | 16 of 16 fail the tests. |

The changes:
- **Owner rights tied to the side again:** the default owner at the card; the `OPEN_ACK` taken from either side; controls, `DELIVERED`, renewals, `GRANT` and `CONTROL` allowed by side instead of by role.
- **`OPEN` and `accept`:** an `OPEN` always toward the card; the owner always at the line; `accept` without the direction check or without clearing the owner flag.
- **Transit:** the owner taken to be the gateway node; the grant checked as a card leg's; the epochs and the `OPEN_ACK` kept as on a card leg; the close epochs crossed.
- **Grant:** the `leg` check removed; the receiver always the SIM node; the flag unknown; `sign` dropping it.

**First run.** The Python unit tests killed only 10 of 21: the endpoint's line leg rules were covered by the vectors and not by the reference's own tests. The `LineLegTests` class closed that gap. The Rust run killed 14 of 16 at first: the default owner flag and the direction of the owner's `OPEN_ACK` had no vector step. A vector step and an agent test closed both.

**What the vectors do not cover.** Six Python changes pass the vector check alone:
- five change the transit node, which `node_link.json` does not hold;
- one changes the owner flag of an endpoint made without a table, which no vector step makes.

Each implementation's own tests catch these: Python 21 of 21, Rust 16 of 16.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` | 316 tests passed. |
| `python tools/agent_vectors.py --write`, then `--check` | The vectors were regenerated; the stored ones match the reference. |
| `cargo fmt --check`, `cargo clippy --all-targets` (lab VM) | No difference, no warning. |
| `cargo test` (lab VM) | 145 tests passed. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` | 214 tests ran on the lab VM; 210 passed. The 4 failures are the pre-existing ones of the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/build_openapi.py --check` | The published contract is current; no API changed. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Not in this stage

- **The line device end.** It terminates the GoIP's native SIM connection on the agent, answers registration and keepalives locally, rewrites a `CONTROL`'s recipient to the GoIP's wire id, and reports `DELIVERED` from the line's TCP acknowledgements.
- **The owner with two legs.** It joins a line leg and a card leg in one relay route, with a peer session for each side.
- **The authority.** A binding names no owner node yet, and nothing issues a line leg's grant.
- **Leg records and the join.** They know an owner end and a card device end; a line device end and a third record per generation come with the ends.
- **Real devices.** Nothing here was run against a GoIP or a SIM bank.
