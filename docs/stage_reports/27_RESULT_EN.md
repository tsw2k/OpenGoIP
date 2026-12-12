# Stage 27 node authority and authority client result

This stage gives Node Link its control plane. The authority side is Python. `goipcontrol/node_authority.py` runs on a full node with PostgreSQL. The client side is the Rust site agent. Both follow the specification at revision 0.3. The amendments of this revision are:

- **NL-17:** a grant is now a 102-byte Ed25519-signed structure, with a fixed list and order of checks.
- **NL-18:** the authority publishes its grant keys, and nodes refresh them with every heartbeat.
- **NL-27:** version 1 of the control plane is plain HTTP/1.1 inside the WireGuard tunnel. The authority knows each node by the source tunnel address pinned at enrollment.

Two decisions from the start of the stage:

- **Grants are Ed25519 signatures.** The agent gains its first runtime dependencies: `ed25519-dalek`, `sha2` and `serde_json`, all without default features.
- **Cross-site bindings live in the authority.** The operator creates them there, and the authority assigns the route id. The gateway agent fetches them. Local bindings and the credential table stay in the agent's file. Without `authority =` the agent works as in stage 26.

## Grants (NL-17)

`goipcore/node_grant.py` is the reference and `agent/src/grant.rs` is its port. Both are pure code with no I/O.

The grant is 102 bytes, little-endian:

| Field | Type |
|---|---|
| version | u8, always 1 |
| key id | the first 8 bytes of SHA-256 of the public key |
| route id | u64 |
| generation | u32 |
| `issued_at` | i64 |
| `not_after` | i64 |
| flags | u8: bit 0 is GHSFVT Long, bit 1 requires a bank ATR |
| signature | 64 bytes |

The signature covers a context string, the full NL-16 route descriptor and the 38-byte body. A grant therefore cannot move to another descriptor, route, generation or profile.

The receiving node checks a grant in this order, and each failure has its own reason:

1. size;
2. version;
3. unknown flags;
4. unknown key;
5. key window (`not_before <= issued_at < not_after`);
6. strict signature;
7. route id and generation equal the `OPEN`;
8. not yet valid (`issued_at` more than 300 seconds ahead);
9. expired;
10. receiver: the grant names this node as the SIM node or the transit node.

`tools/grant_vectors.py` writes `agent/vectors/grants.json`. It has 29 cases signed by the Python reference with test keys: one valid grant per flag combination, one case for every reason, and a change to each descriptor field. `tools/agent_vectors.py --check` covers this file too.

## The authority (`goipcontrol/node_authority.py`, schema 45)

Migration 045 adds three tables:

- **`node_link_nodes`:** the enrolled node, its unique /32 tunnel address, and the registered epoch, listen port, features and times.
- **`node_link_grant_keys`:** each key's id, its public key, and the private key encrypted with AES-GCM under `GOIP_NODE_AUTHORITY_WRAPPING_KEY` (the key id is bound as associated data), with its validity window and revocation time.
- **`node_link_bindings`:** route id (identity), name, gateway node, line and wire id, SIM node, source and wire id, profile flags, generation, and release time. Partial unique indexes keep one live binding per name, per line and per bank slot.

`python -m goipcontrol node-authority --host <tunnel address> [--port 7401]` serves the version 1 operations under `/node-link/v1`:

| Call | Behaviour |
|---|---|
| `POST /nodes/{node}/register` | Records the epoch, listen port and features. A lower epoch than the registered one gives 409. |
| `POST /nodes/{node}/heartbeat` | 409 unless the epoch is the registered one. |
| `GET /grant-keys` | The keys that are not revoked or expired. |
| `GET /nodes/{node}/bindings` | The node's live bindings as gateway node, each with its descriptor and profile. |
| `POST /bindings/{route}/open` | Only for the gateway node with its registered epoch. Raises the generation in the same transaction (`FOR UPDATE`), then signs a 600-second grant with the newest key valid now. |
| `POST /bindings/{route}/grant` | Renews the grant for the current generation. |

Requests are checked as follows:

- a caller whose source address is not the enrolled one for that node gets 403;
- bodies must be JSON of at most 4096 bytes;
- unknown paths and methods get JSON errors.

Uvicorn runs without proxy headers, so the address is the TCP peer.

Operator commands:

- `node-enroll`;
- `node-binding-add`, which prints the route id;
- `node-binding-release`, which raises the generation, so a leg of the old generation cannot reopen;
- `node-grant-key --starts-in-days --days`;
- `node-grant-key-revoke`.

`deploy/native/opengoip-node-authority.service` runs the authority. The installer does not enable it.

## The agent (`agent/src/authority.rs`, `local.rs`, `config.rs`)

**Configuration:**

- `authority = address:port` requires `tunnel_address`. `authority_interval` is optional, defaults to 30 seconds and must be at least 1.
- With an authority, a `[binding]` with `sim_node` and any `[card]` section are errors.
- `agent/deploy/gateway-authority.conf.example` shows a gateway site in this mode, with the operator commands that set it up.

**Client (`authority::Client`):**

- HTTP/1.1 from the tunnel address to the authority, with a 5-second timeout and replies of at most 1 MiB.
- The reply ends at its `Content-Length`. Uvicorn keeps the connection open, so reading to EOF would wait for its keep-alive timeout.
- Chunked replies, short bodies, bad JSON, a malformed descriptor or a grant of the wrong size are `Invalid`. A non-2xx status is `Refused` with its status and message. Socket errors are `Unreachable`.

**Refresh thread:**

- Registers with the node epoch and then heartbeats.
- A 409 on heartbeat registers again.
- Fetches the keys and the node's bindings every `authority_interval`, and retries after at most 5 seconds when a round fails.
- Runs apart from the relay's pass, because a silent authority would otherwise stall the channel and route records; a test checks this.

**Opener:**

- Reconciles the latest bindings: it logs `binding_added`, `binding_released` and `binding_conflict` when an authority binding has the name of a file binding.
- Opens each binding through `POST /bindings/{route}/open` once the line is registered and the channel to the SIM node is up.
- The generation and grant come from the authority. A refusal is logged as `route_open_refused`, and the opener backs off as for a leg that does not come up.

**Route control (`LocalControl`):**

- `check()` keeps a route Ready while its binding is in the file or among the authority's bindings. A released binding gives Revoked, and the relay closes the route.
- A card leg is accepted only with a grant that passes `grant::Check` against the keys last fetched, for this node as receiver. The profile comes from the grant's flags.
- A refused leg is logged with its route, generation, gateway, bank wire and reason. A SIM site that has no keys yet accepts no leg.

`relay::Control::leg_profile` now receives the route id and generation from the `OPEN` envelope, so the grant can be checked against them.

## Evidence

| Check | Outcome |
|---|---|
| `tests/test_node_grant.py` | Layout and signed text. A valid grant gives its profile, and every check reason has a case. Every descriptor field is signed. Published key consistency. Signing refuses bad values. |
| `agent/tests/agent_grant.rs` | All 29 vectors give the Python verdict and profile. A published key must match its id and have a valid window. With no keys there is no grant. |
| `agent/tests/agent_authority.rs` | Against real sockets on loopback addresses: calls come from the tunnel address and carry JSON; refusals keep status and message; eight unusable replies are refused; bindings and keys are read whole; an absent authority is unreachable within the timeout; a reply ends at its body on a connection the server keeps open. |
| `agent/tests/agent_config.rs` `an_authority_holds_the_cross_site_bindings` | The authority keys parse. The interval default and limit hold. `authority` without `tunnel_address`, a remote `[binding]` and a `[card]` are refused with their line. |
| `agent/tests/agent_local.rs` | With an authority, `check()` and card legs follow what it published. A grant needs the right signature, key, route, generation, bank slot and receiver. A released binding is revoked. |
| `agent/tests/agent_process.rs` `the_authority_assigns_every_generation_and_signs_the_grant` | Two agent processes and a test authority in the test process. The gateway opens route 42 at generations 1 to 4 across gateway restarts and a bank slot that registers again. Every leg the SIM agent accepts carries the generation the authority assigned. A release closes the route on both sites. A new binding (route 44) on the same bank slot opens at generation 1. |
| `agent_process.rs` `a_card_leg_needs_a_grant_the_authority_signed_for_it` | A spoiled signature, an unknown key and an expired grant are each refused by the SIM agent with that reason, and no route opens. |
| `agent_process.rs` `a_sim_site_accepts_no_leg_before_it_has_the_keys`, `a_silent_authority_does_not_hold_up_local_bindings` | No leg without keys. A node whose heartbeat is refused registers again. An authority that accepts and never answers leaves local bindings and the channel records working. |
| `tests_postgres/test_node_authority.py` (12 tests) | The real authority under uvicorn on PostgreSQL, called from different loopback source addresses: epochs on register and heartbeat, the source address as identity, binding descriptors, an increasing generation and a grant on every open, distinct generations for concurrent opens, renewal, release, the last generation, key rotation and revocation, a wrong wrapping key, malformed requests, and the operator rules. |
| `tests_postgres/test_node_authority_agents.py` (2 tests) | The Python authority on PostgreSQL drives two `opengoip-agent` processes. The gateway agent opens a binding with grants signed in Python. A gateway restart gives generation 2 and the next epoch in the database. A release closes the route (`binding_released`, `route_closed`), and generation 3 opens nothing more. The grant keys rotate while both sites run. |

## Mutation checks

66 single changes, each run against the tests named:

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/grant.rs`, `authority.rs`, `local.rs`, `config.rs` | `agent_grant`, `agent_authority`, `agent_local`, `agent_config`, `agent_process` | 32 of 32 fail |
| `goipcore/node_grant.py` | `tests/test_node_grant.py`, `tests/test_agent_vectors.py` | 17 of 17 fail |
| `goipcontrol/node_authority.py` | `tests_postgres/test_node_authority.py` | 17 of 17 fail |

The changes cover:

- **Grant checks, on both sides:** each check of NL-17 removed or loosened; an unsigned descriptor; the transit node refused; the flag bits swapped or dropped; key ids and windows not checked.
- **Client:** no source address; the status ignored; reading to EOF; chunked replies, short bodies, malformed descriptors and short grants accepted.
- **Agent:** a heartbeat 409 that does not lead to a new registration; keys or bindings never taken; a release ignored by the opener or by `check()`; a card leg accepted without its grant; the descriptor's SIM node taken as the receiver; a generation not taken from the authority; `[card]` allowed with an authority.
- **Authority:**
  - any source address accepted;
  - an older epoch registered, or any epoch taken as current;
  - a generation not persisted, or reused on release or renewal;
  - a released or foreign binding opened;
  - the oldest or a revoked key used for signing, or revoked keys published;
  - the profile not signed;
  - an unbounded or non-JSON body accepted;
  - a live line reused or an address taken over;
  - the last generation opened.

In the first run, one Rust change survived. When a heartbeat got 409, it kept the node marked as registered, so the agent would have sent refused heartbeats forever. `a_sim_site_accepts_no_leg_before_it_has_the_keys` now makes the test authority forget the SIM node's registration. The agent must then register again, and that test catches the change.

Before the run, a case was added to `agent_local.rs`: a grant signed for another SIM node is refused.

## A test fix from stage 25

`tests/server_channels.rs` `a_lost_channel_ends_the_route_on_both_nodes` failed about one run in ten on the lab VM. Its second `OPEN` could arrive before the bank slot registered again and was refused as intended. The retry then reused the same generation, and the card device end's fencing refused it. The test now reopens with a higher generation each time, as the opener does. It passed 15 runs in a row afterwards. The agent code did not change.

## Commands and outcomes

The workstation's disk was full, so all Rust builds and the PostgreSQL suite ran on a lab VM (Ubuntu, Rust 1.100.1).

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed (169 before this stage). `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 84 tests passed (69 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `cargo +1.81 check --locked --all-targets` | Passes. `ed25519-dalek` 2.2 needs Rust 1.81, so `rust-version` moves from 1.80 to 1.81. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 177 tests ran (163 before this stage); 173 passed, including the 12 authority tests and the 2 end-to-end tests. The 4 failures occur unchanged on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **Grant renewal and expiry on live legs (NL-22).** The authority renews grants, but the agent does not yet call renewal or send `GRANT` on a live leg. A card device end does not yet close a leg whose grant has expired. A live route ends only through the release check or its own close.
- **`CLOSE(grant_revoked)`.** A released binding closes its route on the gateway site, which ends the leg. Revoking a key does not close a live leg on its own.
- **Peers** still come from the agent's file, not from the authority.
- **Not part of version 1:** transit forwarding, route-level `PING`, and the catalogue, policy and observation projection of phase 3.
- **TLS.** The control plane relies on WireGuard for encryption and peer authentication. A deployment without the tunnel has none.
- **Clocks.** Both sites need a synchronized clock; 300 seconds of skew is tolerated.
- **Testing.** No WireGuard, hardware or WAN test is claimed. Processes ran on loopback addresses. The authority's systemd unit was checked with `systemd-analyze verify` only.
