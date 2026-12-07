# Stage 30 transit forwarding result

Since stage 29 the authority has given each site its Node Link peers, but two NAT sites could not reach each other: neither accepts a channel, so a binding between them could never open. NL-10 calls for a public transit node that carries such routes. This stage implements it:

- A binding between two NAT sites names a transit node, which the authority keeps and the grant signs.
- Each site has the transit node as its peer for that binding. The transit node has both sites.
- The transit node checks the grant of the `OPEN`, installs a forwarding entry, and forwards the route's envelopes between its two channels.
- When it loses one site, it closes the route at the other.

The Node Link specification moves to revision 0.6.

## Specification revision 0.6

- **NL-10, transit node:**
  - The authority names the transit node in the route descriptor, so the grant signs it.
  - Selection by measured RTT needs route-level `PING`. Until then, the operator names the transit node when it creates the binding.
  - The authority grants an `OPEN` through the transit node only while that node is registered with a listen port.
- **NL-10, the `OPEN`:** the transit node takes an `OPEN` with `hops` 0 that names it only if two things hold:
  - it comes from the descriptor's `gateway_node`;
  - its grant verifies with the transit node as receiver.

  Then the transit node installs or replaces the route's entry and sends the `OPEN` on to the `sim_node` with `hops` 1. Two refusals install no entry:
  - any other such `OPEN` gets `ERROR(grant_invalid)`;
  - an `OPEN` it cannot pass on gets `ERROR(unknown_route)`.
- **NL-10, forwarding:**
  - Every envelope of the route goes from one end to the other with `hops` raised by one.
  - The SIM node's epoch is taken from its `OPEN_ACK`.
  - An envelope that already crossed a transit node gets `ERROR(malformed)`. One from a node that is not an end of the route gets `ERROR(unknown_route)`. Neither is forwarded.
  - A `CLOSE` or `ERROR` of the entry's generation removes the entry. Envelopes of other generations pass without touching the entry: the ends fence them.
- **NL-10, the SIM node:** it takes a route through a transit node only from that node, one hop away. It takes a direct route only from the gateway node, with `hops` 0.
- **NL-25, a lost side:** a transit node closes the route at both ends when it loses either channel or cannot pass an envelope on:
  - `CLOSE(card_lost)` goes to the gateway node, `CLOSE(line_lost)` to the SIM node.
  - Each carries the route's generation and the epoch that the other end last sent, so the receiving end's fencing takes it as its peer's close.
- **NL-08 and NL-27:**
  - Peers: each end has the transit node as its peer for the binding, and the transit node has both ends.
  - Bindings: `transit_node` is null for a direct binding.
  - `OPEN` through a transit node that is not public: 409, using no generation.
- **NL-T16:** the acceptance scenario for transit.

## Authority (`goipcontrol/node_authority.py`, schema 46)

- Migration 46 adds `node_link_bindings.transit_node`. It references an enrolled node and may not be either end of the binding.
- `add_binding(..., transit_node=...)` checks the same rules and returns status 400 or 404. `python -m goipcontrol node-binding-add --transit-node` exposes it.
- The route descriptor that the grant signs now carries the transit node. `GET /nodes/{node}/bindings` returns it.
- `peers()` lists, for the caller:
  - the other end of each direct binding;
  - the transit node of each binding through one;
  - both ends of each binding that the caller carries as transit node.
- `open_binding` refuses with 409 while the transit node has no registered listen port. The generation stays where it was.

## Agent

**Relay (`agent/src/relay.rs`):**

- The owner end sends the leg's envelopes to `transit_node` when the descriptor names one, otherwise to `sim_node`. The opener (`local.rs`) waits for the channel to that node.
- `Routes::receive` routes each `OPEN`:
  - an `OPEN` with `hops` 0 whose descriptor names a transit node goes to the transit path (`accept_transit`);
  - any other `OPEN` goes to the card device end (`accept_leg`).

  Every other envelope of a route with a forwarding entry is forwarded (`forward_transit`).
- `accept_transit` checks four things in order:
  1. the channel peer is the gateway node;
  2. the grant passes `Control::transit_grant`;
  3. the `OPEN` can go one hop further;
  4. the channel to the SIM node takes it.

  It then installs `Transit { generation, gateway, sim, gateway_epoch, sim_epoch }`.
- `forward_transit`:
  - picks the other end by the channel peer;
  - records the SIM node's epoch from `OPEN_ACK`;
  - raises `hops` with `Envelope::forwarded`;
  - removes the entry after a `CLOSE` or `ERROR` of its generation.

  An envelope it cannot pass on closes the route (`close_transit`).
- `channel_lost` closes every route whose entry names the lost node, before it ends card legs and owned routes.
- `accept_leg` now checks the path: the named transit node with `hops` 1, or the gateway node with `hops` 0. A wrong path is refused with `ERROR(grant_invalid)` and logged as `leg_refused ... reason=path`.
- New records:
  - `Record::Transit` with `TransitEvent::{Opened, Refused, Closed}`;
  - `Record::LegRefused`;
  - `Routes::transit_routes` for tests.

**Grant checks (`agent/src/local.rs`):**

- `LocalControl::transit_grant` requires an authority (`no_authority`) and a descriptor that names this node as transit node (`not_transit`). Then it verifies the grant with the published keys.
- A card leg now also requires that the descriptor's `sim_node` is this node. The grant check alone accepts the transit node as receiver too.

**Logs:**

- `transit_opened`;
- `transit_refused` with `path`, the grant check's reason or `unreachable`;
- `transit_closed` with `closed`, `channel_lost` or `unreachable`;
- `leg_refused ... reason=path`.

**Deployment:** `deploy/transit-node.conf.example` describes a transit node: public, with an authority, and no devices of its own. Its device listener binds the loopback address only. The example also gives the operator's enrollment and binding commands.

## Evidence

| Check | Outcome |
|---|---|
| `agent/tests/relay_transit.rs` (6 tests, new) | A gateway node, a transit node and a SIM node over an in-memory network:<br>• `OPEN` and `OPEN_ACK` cross the transit node with `hops` 0 in and `hops` 1 out, and nothing goes directly between the ends. A reset reaches the bank and the ATR the line, every forwarded envelope with `hops` 1;<br>• a grant that does not name the transit node, an `OPEN` from another node than the gateway node, and an `OPEN` with no channel onward are refused with the right code and no entry. The gateway drops its route;<br>• the SIM node refuses a transit route sent directly by the gateway node, one from another node than the named transit node, and a direct route that arrives one hop away. It accepts the route from the transit node;<br>• an envelope that already crossed a transit node gets `ERROR(malformed)`, and one from a node outside the route `ERROR(unknown_route)`; neither is forwarded;<br>• a `CLOSE` from the SIM side (bank lost) or the gateway side (line lost) passes and removes the entry. The gateway ends its route with the bank-loss notice; the SIM node frees the bank slot and keeps it connected;<br>• a lost channel to the SIM node sends `CLOSE(card_lost)` in the SIM node's epoch to the gateway node, which ends the route. A lost channel to the gateway node sends `CLOSE(line_lost)` in the gateway node's epoch to the SIM node. An envelope that cannot pass on closes the route as well. |
| `agent/tests/agent_local.rs` `a_transit_grant_must_name_this_node_as_its_transit_node` | A signed grant that names this node as transit node passes. Another generation is refused. The same grant does not open a card leg here. This node's own route through another transit node is refused as `not_transit` and accepted as a card leg. Without an authority: `no_authority`. |
| `agent/tests/agent_config.rs` | The transit node example loads: public, with an authority, no peers, endpoints or bindings, and devices on loopback only. |
| `agent/tests/agent_process.rs` `a_route_between_two_nat_sites_runs_through_the_transit_node` | Three agent processes: two NAT sites and a public transit node, with a test authority that names the transit node and signs it.<br>• Each site's only peer is the transit node, and the transit node has both.<br>• The `startup_select_get_response_tcp_rc4` stack scenario plays through the transit node, and both devices receive the Python reference's bytes.<br>• New devices open generation 2. When the SIM site stops, the transit node closes the route (`channel_lost`) and the gateway ends it with `bank_lost=true`, keeping its channel to the transit node. The gateway's further `OPEN`s are refused at the transit node as `unreachable`.<br>• The SIM site restarts and gets a leg of a later generation.<br>• When the gateway stops, the transit node closes the route toward the SIM site. A new gateway process opens again, and the SIM site's bank slot never closed. |
| `tests_postgres/test_node_authority.py` `test_a_binding_through_a_transit_node` | On the Python authority:<br>• a transit node that is an end of the binding, or is not enrolled, is refused;<br>• the binding returns its transit node;<br>• each end has only the transit node as peer, and the transit node has both;<br>• `OPEN` is refused with 409 until the transit node registers with a listen port, and then gets generation 1;<br>• the grant verifies for the SIM node and the transit node but not for the gateway node, and not against a descriptor without the transit node. |
| `tests_postgres/test_node_authority_agents.py` `test_two_nat_sites_open_the_binding_through_the_transit_node` | The Python authority with three agent processes:<br>• the gateway asks for no generation before the transit node is up;<br>• after it, both sites switch to the transit node's listen port, the transit node checks the Python-signed grant, and the SIM site opens the leg with generation 1;<br>• on release, the route closes, the entry goes, and the peers are removed. |

The existing tests run unchanged. Their `OPEN`s come directly from the gateway node, so the new path check accepts them.

## Mutation checks

31 single changes:

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/relay.rs`, `local.rs` | `relay_transit`, `agent_local`, `relay_legs`, `relay_grants`, `agent_process` | 22 of 22 fail |
| `goipcontrol/node_authority.py` | `tests_postgres/test_node_authority.py` | 9 of 9 fail |

They cover these areas:

- **Dispatch:** no transit path; the transit path for any `hops`; entries never consulted.
- **The transit node's `OPEN`:** taken from any node; the grant unchecked; passed on with `hops` 0; installed when it cannot be passed on.
- **Forwarding:** `hops` not raised; a stranger's envelope forwarded; an envelope sent back to its sender; the SIM node's epoch not recorded; an entry kept after its `CLOSE`.
- **Closing:** the SIM-side `CLOSE` in the transit node's epoch; the gateway-side `CLOSE` with reason `normal`; a lost channel ignored; a failed pass-on ignored.
- **The SIM node's path check:** off; the hop count ignored.
- **Owner end and opener:** the leg sent to the SIM node directly; the opener waiting for a channel to the SIM node.
- **Grant checks:** a transit grant for any node; a card leg for a grant that names another SIM node.
- **Authority:** the descriptor signed without the transit node; the binding's transit node hidden; each end's peers ignoring the transit node; the transit node's peers missing either end; `OPEN` through a NAT transit node; a transit node equal to an end; the transit node not stored.

No change survived.

## Commands and outcomes

All Rust builds and the PostgreSQL suite ran on the lab VM (Ubuntu, Rust 1.100.1); the workstation's disk is still full.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed; `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 105 tests passed (97 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 182 tests ran (180 before this stage); 178 passed, including the 15 authority tests and the 4 end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **Choosing the transit node.**
  - The operator names it per binding. The authority does not measure RTT, pick a node, or move a binding to another transit node.
  - Changing it means releasing the binding and adding a new one.
  - Admission by the transit path's RTT waits for route-level `PING` (NL-23).
- **Renewals and revocation at the transit node.** The transit node checks the grant only on `OPEN`.
  - Renewed grants pass through it unchecked.
  - An expired or revoked grant ends the route at the SIM node, and that `CLOSE` then removes the entry.
- **One hop.** Version 1 allows at most one transit node per route. A route needs a public transit node that both sites can reach.
- **The transit node's device listener.** The agent always runs a device listener. The example binds it to the loopback address with no credentials.
- **Reference implementation.** `goipcore/node_link.py` has the `hops` rule and `Envelope.forwarded`, but no forwarding entry. The Python channel service of phase 2 must follow NL-10 as the agent does. No shared vector covers transit yet.
- **Trust.** As NL-06 states, the transit node sees inner frames in clear. A deployment that distrusts a fleet node must not name it as a transit node.
- **Still pending:** route-level `PING`, WireGuard peer configuration from enrollment, and the catalogue, policy and observation projection of phase 3.
- **Testing.** No WireGuard, hardware or WAN test is claimed. Processes ran on loopback addresses.
