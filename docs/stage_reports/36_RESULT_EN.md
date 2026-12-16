# Stage 36 WireGuard module result

Until this stage WireGuard was spread across the code. The agent's `wireguard.rs` held the key and endpoint parsing, the peers file, the checker and the root side. Its `main.rs` held the writer loop and `--wireguard-apply`. The agent binary therefore carried the code that sets the interface. On the Python side, `node_authority.py` held key parsing, the authority host's file and its atomic write, mixed in with bindings and grants. The upstream maintainer asked for WireGuard as a separate module.

This stage:
- moves everything about WireGuard into the `opengoip-wg` crate (`agent/wireguard`) and its Python counterpart `goipcore/node_wireguard.py`;
- splits the root side off into its own binary, `opengoip-wg apply`, which the agent no longer contains;
- specifies the peers file as the one hand-off between the process that speaks Node Link and the one that applies WireGuard peers;
- lets the Python transit node write its own peers file, which stage 35 left open;
- holds Rust and Python to the same output with a new vector file.

The wire protocol, the authority's API and the schema do not change. The Node Link specification moves to revision 0.12.

## Specification revision 0.12

- **NL-12.** The process that speaks Node Link and the process that applies the WireGuard peers are separate programs. The peers file is the only thing between them:
  - The writer holds no WireGuard key and no code that changes the interface. The applier holds no Node Link code.
  - A node whose peers the operator keeps by hand runs neither part.
  - **Format.**
    - An optional first `[Interface]` section with only `PublicKey`.
    - Then one `[Peer]` section per peer in tunnel address order, with `PublicKey`, `AllowedIPs` as one `/32`, `Endpoint` when the peer has one, and `PersistentKeepalive = 25` from a NAT writer toward a peer with an endpoint.
    - Comment lines name the file and each peer's node; the applier ignores them.
  - **Writing.** The writer replaces the file in one step, and only when the text changes.
  - **Agreement.** The site agent, the Python node and the authority's host write the same text for the same peers, and the reference implementation's output is the conformance vector.
- **NL-T20 (new).** Each of the three writers produces a file that the separate applier accepts and applies. The same peers give the same text from the reference and from the agent. The agent process contains no code that changes the interface.

## The `opengoip-wg` crate (`agent/wireguard`)

The crate is a member of the agent's Cargo workspace (`agent/Cargo.toml` `[workspace]`, one `Cargo.lock`, one `target/`).

- **Library, always built** (`src/lib.rs`):
  - keys as `wg` prints them (`base64_encode`, `base64_decode`, `parse_key`) and `valid_endpoint`;
  - a node's keys with a scheduled switch (`Switch`, `Keys::at`, `WireGuard`);
  - the peers file: `render`, `write_peers`, `PeerFile` and the `HEADER` line;
  - the checker: `check_peers`, the base configuration (`strip_base`) and `merge`.

  The code is the stage 32 and stage 34 code, moved. Two things changed:
  - The header line is now the same for every writer: `# WireGuard peers from the OpenGoIP node authority (Node Link NL-12).` The agent's and the authority host's files used to start with different comments.
  - The node comment uses the crate's own `uuid_text`.
- **Root side, feature `apply` (default)** (`src/apply.rs`, `src/main.rs`):
  - `public_key` (X25519 through `curve25519-dalek`, now an optional dependency of this crate only);
  - `Apply`, choosing the private key and running `wg syncconf`;
  - the `opengoip-wg` binary (`required-features = ["apply"]`), with `opengoip-wg apply` taking the options of the old `--wireguard-apply` and giving the same records and exit codes.
- **Units.** `opengoip-wg-peers.path` and `.service` moved from `agent/deploy` to `agent/wireguard/deploy`. The service now runs `/usr/local/bin/opengoip-wg apply`.
- **Docs.** `agent/wireguard/README.md` documents:
  - the peers file and its three writers;
  - the apply step and its outcomes;
  - the units;
  - key rotation, moved there from the agent README.

## The agent

- `agent/Cargo.toml` depends on `opengoip-wg` with `default-features = false`. The dev-dependency enables `apply` for tests.
- `agent/src/wireguard.rs` now holds only the agent's side:
  - `select`: which listed peers get a section, with the key in force by the agent's clock;
  - `LeftOut`;
  - `PeerWriter`: the writer loop that used to sit in `main.rs`, with the same records `wireguard_peers`, `wireguard_peer_left_out`, `wireguard_interface_key` and `wireguard_failed`.
- `agent/src/authority.rs` takes the key types and checks from the crate.
- `opengoip-agent --wireguard-apply` exits 2 and names `opengoip-wg apply`.
- **Check.** Built with `cargo build -p opengoip-agent`, the agent binary contains none of the strings of the root side (`syncconf`, the next-key and `SaveConfig` messages). `cargo tree` shows `opengoip-wg` in the agent without features.

## The Python module (`goipcore/node_wireguard.py`)

- **Moved from `node_authority.py`:** `parse_key` (raising `ValueError`), `encode_key`, `valid_endpoint`, `write_peers`.
- **New, after the agent's:**
  - `Keys` and `Switch` with `Keys.at`, and `WireGuard`;
  - `listed_keys` and `listed_wireguard`: a peer list entry's fields, with the agent's rules;
  - `Peer`, `render`, `select`;
  - `PeerWriter`, which logs with the agent's names.
- `node_authority.py` keeps the ledger: enrollment, key switches and the `node_link_nodes` queries. It uses the module for keys, endpoints and `wireguard_peers`, whose text now comes from `render`.
- `encoded_key` stays as an alias for the module's `encode_key`, so callers and tests are unchanged. `PEERS_HEADER` is gone; the header is `node_wireguard.HEADER`.

## The Python transit node writes its peers

- `python -m goipcontrol node-transit --wireguard-peers PATH` (an absolute path) writes the node's WireGuard peers from each peer list, as an agent with `wireguard_peers` does.
- `AuthorityClient.peers()` now returns `PeerList(peers, own)`:
  - each `Listed(peer, wireguard)`, with the WireGuard fields checked by `listed_wireguard`;
  - the node's own keys, checked by `listed_keys`. A bad field is `Invalid`.
- `peers_writer` builds the writer:
  - `nat=False`, because a transit node listens;
  - the node's and the authority's tunnel addresses reserved for the base.
- `refresh` hands each list to the writer.
- `keep_peers_file` writes again every second, so a scheduled switch takes effect by the node's clock without a new list.
- The file write is a small blocking write on the event loop, as the agent's is on its maintenance thread.
- `deploy/native/opengoip-node-transit.service` explains in its header how to turn this on: the option, a runtime directory, and the path for `opengoip-wg apply`. The option stays off by default.

## Conformance vectors

`tools/wireguard_vectors.py` writes `agent/vectors/wireguard.json` through `tools/agent_vectors.py`. It holds the Python module's verdicts and output:
- 17 key texts and 37 endpoints;
- 4 switch moments;
- 6 whole peers files: own key only, direct, NAT with keepalives, public without them, address order.

`agent/wireguard/tests/vectors.rs` checks the crate against them:
- the header and the keepalive;
- each key and endpoint verdict;
- the key in force;
- each file byte for byte, and that `check_peers` accepts it.

`tests/test_agent_vectors.py` keeps the stored file equal to the reference. The other vector files did not change.

## CI

- The verify job builds and tests the agent workspace before the PostgreSQL step.
- The PostgreSQL step now gets `GOIP_AGENT_BINARY`, set to the debug agent from that build, with `opengoip-wg` beside it. Before this, the 13 tests that run agent processes against the Python authority and transit node skipped in CI and ran only on the lab VM.

## Evidence

| Check | Outcome |
|---|---|
| `agent/wireguard/tests/peers_file.rs` (12, moved) | The stage 32 and 34 tests of the file, the checker, the base, X25519 and `Apply`, now against the crate; the switch test keeps its `Keys` half here. |
| `agent/wireguard/tests/vectors.rs` (5 new) | The crate matches the Python module on every key, endpoint, switch moment and file, and accepts every file. |
| `agent/tests/wireguard_peers.rs` (2) | The agent's `select`: peers without a key or at a reserved address left out, and each peer's key in force by the agent's clock (the `select` half of the old switch test). |
| `agent/tests/agent_process.rs` | The two WireGuard process tests run the separate `opengoip-wg` binary on the files the agents wrote: applied, refused, no file, usage. `opengoip-agent --wireguard-apply` exits 2 naming `opengoip-wg apply`. The key switch test applies the base, then the next key, through the new binary. |
| `tests/test_node_wireguard.py` (9 new) | • **Keys:** canonical base64 only (including a 32-byte text with non-zero trailing bits).<br>• **Endpoints:** the agent's rules, including an IPv6 zone refused.<br>• **Switch:** the key in force at the switch second.<br>• **Listed fields:** 9 bad entries refused.<br>• **File:** the exact text with and without NAT; the `[Interface]` section; `select` with no key and reserved addresses; the one-step file written only on change.<br>• **`PeerWriter`:** nothing before a list; the records; no rewrite for the same peers; the switch by the clock; an empty list; a failed write recorded and tried again. |
| `tests/test_node_transit.py` (2 new, 1 extended) | • **Client:** parses the WireGuard fields and the node's own keys, and refuses 6 more bad entries and a bad own key.<br>• **`refresh` with a writer and `keep_peers_file`:** writes the gateway's key and endpoint, leaves out a node without a key and one at the authority's address, names the interface key, and switches the gateway's key at its second without a second peer list.<br>• **`peers_writer`:** public, with both base addresses reserved. |
| `tests_postgres/test_node_transit.py` `test_the_python_transit_node_writes_its_wireguard_peers_and_opengoip_wg_applies_them` (new) | **Setup:** the Python transit node as a process with `--wireguard-peers`, and the authority on PostgreSQL.<br>**First list:** the file holds the gateway's peer and the node's interface key, with the SIM site left out for want of a key, and equals `render` for those peers. `opengoip-wg apply` takes it (`peers=1 key=base`) and writes the gateway's peer.<br>**SIM site enrolled with a key:** the file and the interface follow (`peers=2`).<br>**After the release:** the file holds no peers (`peers=0`). |
| `tests_postgres/test_node_transit.py` `test_the_python_transit_node_switches_a_peer_key_by_its_own_clock` (new) | The gateway's key switch is scheduled 8 s ahead, and the transit node runs with a 60 s interval, so it gets one peer list. It writes the gateway's current key, then the next key at the switch second, with no second list. |
| `tests_postgres/test_node_authority_agents.py` | The two WireGuard tests run `opengoip-wg apply` beside the agent binary on the agents' and the authority host's files. |
| `tests_postgres/test_node_authority.py` | The authority host's file starts with `node_wireguard.HEADER`. |
| `systemd-analyze verify` | The moved `opengoip-wg-peers.service` and `.path` pass, with a stub `wg-quick@.service` and `ExecStart` pointed at `/usr/bin/true`. |

## Mutation checks

Each change was applied, the tests below were run, and the change was reverted.

| Code | Tests | Outcome |
|---|---|---|
| `agent/wireguard/src/lib.rs`, `apply.rs`, `main.rs`, `agent/src/wireguard.rs`, `agent/src/main.rs` | `cargo test -p opengoip-wg`, the agent's `wireguard_peers`, `agent_authority` and both WireGuard process tests, after a workspace build (lab VM) | 23 of 23 fail the tests, each through a named test, one of them only after a new check (below). |
| `goipcore/node_wireguard.py`, `goipcontrol/node_transit.py` | `tests/test_node_wireguard.py`, `tests/test_node_transit.py`, `tests/test_agent_vectors.py` (workstation) | 19 of 19 fail the tests, each through a named test. |
| `goipcontrol/node_authority.py`, `goipcontrol/__main__.py`, `goipcontrol/node_transit.py` | `tests_postgres/test_node_transit.py`, `tests_postgres/test_node_authority.py` (lab VM, with the agent and `opengoip-wg` binaries) | 4 of 4 fail the tests, one of them only after a new test (below). |

The Rust changes:
- **Peers file:** another header, a keepalive always or never, peers unsorted, a wrong node comment, any bracketed host taken as an endpoint, a non-canonical key taken, the switch a second late, the file written on every pass, a wider `AllowedIPs` taken.
- **Root side:** the interface key ignored, the next key's mode unchecked, a failing `wg` taken as success, a refusal exiting 0, the no-file record renamed.
- **Agent:** `select` ignoring the switch or the reserved addresses, the node's own key not switched, the interface key not logged, the writer never given a list or given no clock, the authority's address not reserved, NAT inverted.

The Python changes:
- **Module:** another header, keepalive always, peers unsorted, a non-canonical key taken, an IPv6 zone taken, the switch late, a next key equal to the key taken, an endpoint without a key taken, reserved addresses or the switch ignored by `select`, the file or the writer writing every time, the interface key not logged, a failed write raised instead of recorded.
- **Transit node:** the once-a-second writer idle, `refresh` not handing the list to the writer, the writer as NAT, the authority's address not reserved, the node's own keys not read.

The process-level changes: the authority host's file written as NAT, `--wireguard-peers` dropped by the command line, and `serve` without the writer or without the once-a-second writer.

Two changes survived the first run.

The agent reserving its own address twice instead of the authority's survived the Rust run. No test listed a peer at the authority's tunnel address; a real authority never does. `each_site_writes_the_wireguard_peers_the_authority_lists_and_root_applies_them` now adds such a peer to the test authority's lists and checks that neither site's file changes or names that address. The change then fails that test.

`serve` without the once-a-second writer survived the PostgreSQL run. The end-to-end test refreshed the peer list every second, so a new list carried every change before the clock mattered. The offline test drove `keep_peers_file` itself, not `serve`. `test_the_python_transit_node_switches_a_peer_key_by_its_own_clock` now gives the process one peer list and a switch 8 s ahead. The change then fails that test.

The run also showed a trap of the build: the tree is copied to the lab VM with its file times, so after a copy `cargo build` can keep a binary built from a mutated file. The checks below ran after the sources were touched and the workspace rebuilt.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `cargo build --workspace`, `cargo test --workspace --locked` in `agent` | 138 tests passed: 121 in the agent and 17 in `opengoip-wg` (132 before this stage; 12 tests moved to the crate, the switch test split in two, 5 vector tests new). The WireGuard process tests passed again after the authority-address check was added and the workspace was rebuilt. |
| `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --all --check` | No findings. |
| `cargo build -p opengoip-agent`; `strings` on the binary | No `syncconf`, next-key or `SaveConfig` text: the agent binary has no root side. |
| `python -m unittest discover -s tests` | 218 tests passed, 11 of them new, in three runs; `tools/agent_vectors.py --check` matches. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 196 tests ran (195 before this stage); 192 passed, including the new transit peers-file test. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. The clock-switch test was added after this run. |
| `GOIP_TEST_MODULE=test_node_transit tools/test_postgres.sh` with the clock-switch test | 5 of 5 passed, in two runs. |
| `GOIP_TEST_MODULE=test_node_authority`, `test_node_authority_agents` | 21 of 21 and 8 of 8 passed. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **The maintainer's exact request.** It came outside GitHub, so this stage takes "a separate module" to mean all of WireGuard in one crate and one Python module, with the root side as its own binary. If the maintainer wants it elsewhere, the crate can become a top-level directory or its own repository without code changes. Possible places: a separate Python package, or a Cargo feature that removes `wireguard_peers` from the agent altogether.
- **The agent still parses the WireGuard fields of the peer list.** It does so through the crate, because it writes the file. A build without WireGuard support at all would need a feature in the agent.
- **No `opengoip-wg check`.** An operator can test a peers file only by applying it.
- **Still open from stage 35:**
  - no Python owner end or card device end;
  - no route `PING` from Python;
  - one event loop;
  - no mutual TLS;
  - no shared vectors for transit or the channel session;
  - the phase 3 projection.
- **Testing.** No real WireGuard interface is claimed: `wg` is a recording script in every test, and the nodes ran on loopback addresses.
