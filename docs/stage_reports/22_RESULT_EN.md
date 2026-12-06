# Stage 22 site agent remote card legs result

This stage gives the agent's relay routes whose bank slot is on another node. This is placement (c) of the Node Link specification (NL-31) and architecture item NODE-28. On the gateway node, the owner core keeps the line local and runs its card leg on a Node Link route endpoint. On the node that holds the bank slot, the relay is the card device end: it attaches the leg to the registered bank session and carries its frames. This stage changes no Python code, and the vectors of stage 21 are reused unchanged.

## Evidence

Python has no card device end in front of a listener bank yet; the channel service and peer session registration belong to phase 2. The reference is therefore the local relay. Placed remotely, a route must be invisible to the devices and the authority. `tests/relay_stack.rs` replays the 298 full-stack scenarios of `agent/vectors/stack.json` a second time:

- the lines connect to a gateway node and the bank slots to a SIM node, each node a `relay::Routes` with its own Node Link table and epoch;
- every route the authority opens gets a card leg: `OPEN`, `OPEN_ACK`, `FRAME`, `DELIVERED` and `CLOSE` cross a zero-latency channel. An envelope reaches the other node as soon as that node is not busy, and nothing overtakes an envelope that waits;
- the records of both nodes go to one log. Owner-end events of the bank side carry the leg's name, which maps to the bank slot's connection. The owner end's leg close joins the bank slot's close record, as the authority would join them.

The run must give the Python log of the local relay entry by entry, with times within 2 µs:

| Outcome | Scenarios |
|---|---|
| Same log as the local relay | 289 |
| Scripted acknowledgement shrinks or becomes unknown, and the log differs | 9 |
| Total | 298 |

`DELIVERED` is cumulative (NL-20), so acknowledgement can only grow across Node Link. Of the scenarios whose scripted acknowledgement shrinks or becomes unknown, the 9 above give a different log and are skipped; all others match. In 12 scenarios the bank slot disconnects by itself during an exchange. There the owner end still knows from `DELIVERED` what the bank had acknowledged, and records it, while the local relay lost that knowledge with its socket. These 12 observations are counted and kept out of the comparison.

After every step, the run also compares the reader hints of both ends of each card leg (NL-36). They differ after 54 steps in 9 scenarios, and all of these are cases NL-36 names. In 8, the owner still waits for a bank ATR that the card device end forwarded, because the owner held it (as in `identity_refresh_holds_atr`) or did not take it. In one, a revoked owner drops a GET RESPONSE reply that the card device end already forwarded. None of these differences changes the log.

The local replay of stage 21 still matches all 298 scenarios.

## Rust module

`agent/src/relay.rs`:

- `Binding.remote` names the card leg (route id, generation, route descriptor, grant). `Routes::open` sends `OPEN` through the `Link` trait. A refusal from the card device end drops the route before it carried anything, as a failed local open does.
- Owner end: the owner core runs with `remote_bank`, so bank keepalives are not echoed (NL-34). Bank acknowledgement comes from the endpoint (`acknowledged_through`). A bank report over the leg resets the route's authorization, as the local listener does.
- Card device end: `receive` accepts `OPEN` for a registered, free bank slot whose binding profile `Control::leg_profile` gives. Delivered frames and controls are readdressed to the bank's wire id. Bank frames are readdressed to the line's wire id and forwarded. Bank keepalives are answered locally and forwarded. `report` sends `DELIVERED` for the acknowledged prefix.
- The `Record` enum gains `LegOpened` (device end) and `LegClosed` (owner end). `Closed` now names its connection.

Three behaviors needed new rules in the Node Link specification:

| Rule | Why |
|---|---|
| NL-35 startup ATRs | The relay tells a bank's startup ATR from a reset answer by whether a reset reached that bank since it connected. Only the bank's node sees every reset, across all legs, so the card device end reports startup ATRs and the owner end treats the bank as reset. |
| NL-36 reader hints | The plain TCP reader frames a bank's card frame with the owner's ATR wait and pending Long Command GET RESPONSE size. The card device end keeps both from the frames it carries, with its own card trace and the binding profile. Without them, bank ATRs and GET RESPONSE replies of a plain `tcp` bank are framed later and the log differs (mutation checks below). |
| NL-37 leg close and records | `card_lost` and `normal` from the card device end map to a lost bank slot (the line hears of it) and to a replaced bank connection (no notice). After a response or reset timeout, the owner end records the timeout and closes the leg with `card_lost`, and the card device end closes the bank slot's connection. The route then ends at the end of that maintenance pass, as it ends locally when the bank's socket closes. |

| Requirement | Evidence and verification |
|---|---|
| NODE-28, NL-31 (c) | `tests/relay_stack.rs` `remote_card_legs_match_the_local_reference`: 289 of 298 scenarios give the local Python log; the other 9 have no Node Link equivalent. |
| NL-21, NL-34 to NL-37 | The same run, through `DELIVERED`, forwarded keepalives, startup ATRs, plain TCP framing of bank replies and leg closes in both transports; `tests/relay_legs.rs` for refused legs and the hints of a new leg. |
| NODE-29 | Stage 17 to 21 vectors still pass. |

## Mutation checks

33 single changes to the remote code of `relay.rs`. 26 fail the tests. Three of them passed the full-stack runs at first and led to `tests/relay_legs.rs`: an `OPEN` for a bank slot that is not registered, serves another leg or is closing must be refused; and a new leg's reader hints wait for an ATR until that leg delivers a reset, even when an earlier leg reset the bank slot. The other 7 survive:

- equivalent: a repeated GET RESPONSE that goes through the hint tracker as a new command leaves the same pending command; the GHSFVT Long filter on the GET RESPONSE size cannot matter, because the trace reaches the read phase only with Long mode's T=0 decoding; the device end's address on forwarded bank frames does not matter, because the owner readdresses every frame it relays;
- equivalent in this test only: a final `DELIVERED` when the bank slot expires, because the harness reports at every change of acknowledgement, while a real socket's acknowledgement changes between reports;
- unreached by the vectors: a bank card frame after a GET RESPONSE reply and before the next command; a forwarded bank keepalive taken through the frame path, which differs only while the route is open but not live; the authorization reset of a bank report, which the local relay shows only during the database wait (stage 21).

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python tools/agent_vectors.py --check` | Vectors match the Python reference. |
| `python -m unittest discover -s tests` (dependencies installed) | Passed. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 24 tests passed; no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- Latency: the channel in the test has none. With path RTT, frames from the line can reach the owner before `OPEN_ACK`, and the relay timers need the admission of NL-23.
- Frames from the line before `OPEN_ACK`: the owner end cannot send them yet. A send on a leg that is not open ends the leg, and the route closes at the next tick.
- Grant verification and renewal (NL-17, NL-22), PING, transit nodes and rebinds of a live route are not used by the relay yet.
- The Python channel service of phase 2 must follow NL-35 to NL-37 for `RelayPeerSession` and `CardSide`.
- Sockets and the accept loop, the UDP registration path and the channel (mutual TLS or WireGuard), as before.
- No hardware or WAN test is claimed.
