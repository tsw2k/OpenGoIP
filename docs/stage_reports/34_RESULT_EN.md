# Stage 34 WireGuard key rotation result

Since stage 32 the authority holds each node's WireGuard public key, and every peer of the node and the authority's host take that key from it. Changing a key still meant re-enrolling the node and racing every holder: until each had rewritten its peer, the node was cut off, and the node's own interface had to change its private key at the same moment by hand.

This stage rotates a node's key by a **scheduled switch**:
- The operator gives the authority the next public key and a switch time (schema 50).
- The peer list carries both, for each peer and for the caller itself.
- At the switch time every holder switches by its own clock:
  - each agent rewrites its peers file;
  - the authority host's timer rewrites the authority's file;
  - the node's root helper gives its interface the next private key that the operator placed beside the base configuration.
- The agent still holds no key.

The Node Link specification moves to revision 0.10.

## Specification revision 0.10

- **NL-12, a key changes by a scheduled switch.**
  - **Preparation.** The operator generates the next key pair on the node and keeps the next private key beside the base configuration, readable by root only.
  - **Scheduling.** The operator gives the authority the next public key and a switch time, at least `KEY_SWITCH_NOTICE_SECONDS` (300 s) and at most 30 days ahead. The next key differs from the current one and names one node.
  - **Changes to a pending switch.** Scheduling again replaces it, the operator can cancel it, and enrolling the node again drops it.
- **NL-12, which key is listed.** Until the switch time the authority lists the current key; from then on the next key is the node's key.
- **NL-12, who switches.** At the switch time, each by its own clock:
  - every node with a peer for the node changes that peer's key;
  - the authority's host does the same;
  - the node's interface takes the next private key.

  The process that applies the peers is told which public key the interface must hold now, and chooses the base or the next private key by it. It refuses a key it does not hold and changes nothing. After the switch the operator makes the next private key the base one.
- **NL-12, effect on channels.** Tunnel addresses do not change. A channel stalls from the first holder's switch to the last one's: clock skew plus apply time.
  - A channel whose silence limit is longer keeps its routes.
  - A holder that refreshes less often than the notice switches at its next refresh.
- **NL-27, the peer list:**
  - `wg_public_key` is the key in force at the authority's clock;
  - `wg_next_key` and `wg_switch_at` give a scheduled switch, both null without one, and a next key comes only with a key;
  - the reply also gives the caller's own three fields beside `peers`.
- **NL-27, operator.** The operator schedules or cancels a node's key switch.
- **NL-T18 (new).** Before the switch time the peers and the authority's host hold the current key and the interface the base private key; from the switch time the next key and the next private key, with no change to tunnel addresses. The test also covers two refusals, neither of which changes the interface:
  - a public key the interface does not hold;
  - a next private key readable by others.

## Authority (`goipcontrol/node_authority.py`, schema 50)

- **Schema 50** (`050_node_link_wireguard_rotation.sql`) adds two columns to `node_link_nodes`, `wg_next_key BYTEA` and `wg_switch_at TIMESTAMPTZ`. The database enforces:
  - a next key of 32 bytes, unique across nodes;
  - a next key and a switch time only together;
  - a next key only beside a current key, and never equal to it.
- **`schedule_key_switch(db, node, wg_public_key, switch_at, now)`:**
  - The switch time is whole Unix seconds, from `now + 300` to `now + 30 days`. Anything else, a bool included, is refused with 400.
  - An unknown node is refused with 404. A node without a key is refused with 409 and told to enroll with one.
  - The current key is refused with 409, and so is a key that is another node's current or next key.
  - A pending switch is replaced.
- **`cancel_key_switch(db, node, now)`** drops a pending switch. Without one it is refused with 404, including a switch whose time has already come.
- **`switch_keys(db, now)`:**
  - It makes the next key the node's key for every switch whose time has come.
  - It runs before scheduling, cancelling, the peer list and the authority host's peers, so every reader sees the key in force.
- **`enroll`:**
  - A key that is any node's current or next key belongs to that node (409).
  - Enrolling again clears a pending switch.
- **`peers(db, node, address, now)`** gives each peer `wg_public_key`, `wg_next_key` and `wg_switch_at`, and the caller's own three fields at the top level.
- **`wireguard_peers(db, now)`** renders the keys in force at `now`.
- **`write_peers`** leaves a file that already holds the text alone and returns whether it wrote.
- **Command line:**
  - `node-wg-key-switch NODE --wg-public-key KEY [--switch-at UNIX]` defaults to 600 s ahead and prints the time in Unix seconds and ISO 8601.
  - `node-wg-key-switch NODE --cancel` cancels; `--cancel` with `--switch-at` exits 1, and neither option exits 2.
  - `node-wg-peers --output FILE` says `written to` or `unchanged in`.
- **Deployment:**
  - New `deploy/native/opengoip-node-wg-peers.service`, an `opengoip` oneshot, writes `/run/opengoip-authority/wg-peers.conf`. Its runtime directory is 0755 and preserved; the file holds public keys and addresses only.
  - New `.timer` runs that service every 10 seconds.

## Agent

- **`wireguard`:**
  - `public_key(private)` is X25519 of the base point, as `wg pubkey` derives it. It uses `curve25519-dalek` 4.1, already in the lock file through `ed25519-dalek`, now a direct dependency.
  - `Switch { key, at }` and `Keys { public_key, next }`; `Keys::at(now)` is the next key from `at` on.
  - `WireGuard` holds `Keys`. `WgPeer` holds the resolved key, and `select(listed, reserved, now)` resolves each peer at `now`.
  - `render(own, peers, nat)` writes, when the node has a key, a first `[Interface]` section with a comment and the `PublicKey` its interface must hold now.
  - `PeerFile::update(own, peers)`.
- **Root side:**
  - **Peers file.** `check_peers` returns `Checked { interface_key, peers }`. It accepts one first `[Interface]` with only `PublicKey`, then `[Peer]` sections. It refuses:
    - `[Interface]` after a peer or twice, or without `PublicKey`;
    - any other key there, or `PublicKey` twice;
    - an interface key that is also a peer's.
  - **Base configuration.** `strip_base` records the base `PrivateKey` and the range of its line. It refuses a second `PrivateKey` and one that is not 32 bytes of base64.
  - **Merge.** `merge(base, private_key, peers)` puts another private key in that line only.
  - **`Apply`:**
    - It takes `--next-key PATH` (default `/etc/wireguard/IFACE.next.key`).
    - `choose_key` returns `Held::Base` when no key is named or the base key's public key matches.
    - It returns `Held::Next` when the next key file matches. That file must be readable by its owner only and hold the key as `wg genkey` writes it.
    - Anything else is refused before `wg` runs. `run` returns `Applied { peers, key }`.
- **Client (`authority.rs`):**
  - `peers()` returns `PeerList { peers, own }`, with `keys()` parsing the three fields for each peer and for the reply itself.
  - The following are malformed replies:
    - a next key without its time, or a time without a next key;
    - a next key without a key, or equal to it;
    - a next key that is not a key, or a time that is not whole seconds;
    - the node's own fields left out.
- **Main loop:**
  - The agent keeps the last peer list and, once a second, writes the peers file with the keys in force by its clock (`grant::unix_now`). A switch therefore lands at its second without a new list.
  - The channels still follow only new lists.
  - The agent logs `wireguard_interface_key key=` when the named key changes, and `wireguard_applied ... key=base|next` from the helper.
- **Deployment.** The `opengoip-wg-peers.service` comment names the next key file.

## Evidence

| Check | Outcome |
|---|---|
| `agent/tests/wireguard_peers.rs` (4 tests new, 9 updated) | • **X25519:** both RFC 7748 section 6.1 key pairs.<br>• **Switch timing:** `Keys::at` before, at and after the switch second, and `select` with the endpoint kept.<br>• **`[Interface]` section:** written first and checked back; 9 refusals, each with its reason.<br>• **Base private key:** read with its line; twice and short refused; `merge` changes that line only.<br>• **`Apply` without a next key:** named base key → `key=base`; next key named without a file → refused.<br>• **`Apply` with a next key:** owner-only `wg genkey` file → `key=next`, with merged text equal to `merge` with the next key.<br>• **`Apply` refusals, none of which runs `wg`:** a key held neither way, modes 0640 and 0604, a broken next key, and a base without `PrivateKey`.<br>• **Existing peers-file checks:** the unchanged-file check now also covers a change of the interface key. |
| `agent/tests/agent_authority.rs` `peers_and_the_node_itself_come_with_a_scheduled_key_switch` (new) | • A peer and the node itself with a switch, and the node without one.<br>• Ten malformed replies, each refused. |
| `agent/tests/agent_process.rs` `every_holder_of_a_key_switches_to_the_next_key_at_its_time_by_its_own_clock` (new) | **Setup:** two agent processes with `authority_interval = 60` and a switch 6 s after start.<br>**Before the switch:** the gateway's peer and the SIM site's interface key are the current ones, and the binary's `--wireguard-apply` gives `key=base`.<br>**At the switch time:**<br>• both files change with no new peer-list call to the test authority;<br>• the SIM site's peers line count stays at 2;<br>• the helper gives `key=next` with the next private key and without the base one.<br>**Refusal:** a 0644 next key file exits 1, `readable by others`. |
| `agent/tests/agent_process.rs` `each_site_writes_the_wireguard_peers...` (updated) | The SIM site's key is now that of its base private key. Its file names the key once enrolled, and the helper applies it with `key=base`. |
| `tests_postgres/test_node_authority.py` `test_a_scheduled_wireguard_key_switch` (new) | • **Scheduling refusals:** 9, each with its status.<br>• **Peer list:** a switch at 30 days and at 300 s; the HTTP peer list before the switch, for the peer and for the node itself.<br>• **Pending switch:** replaced, cancelled once, and dropped by re-enrolment.<br>• **At the switch:** `wireguard_peers` before and at the second; the key moves, and the old key is free for another node.<br>• **Authority clock:** a switch whose time passed is applied when the peer list is read.<br>• **Command line:** default 600 s, cancel and second cancel, too soon, `--cancel --switch-at`, no option (exit 2).<br>• **Database:** five check violations and one unique violation. |
| `tests_postgres/test_node_authority.py` `test_wireguard_keys_and_endpoints_at_enrollment` (updated) | The peer list carries the new fields. A second `node-wg-peers --output` leaves the file and its time unchanged. |
| `tests_postgres/test_node_authority_agents.py` `test_the_sites_and_the_authority_host_switch_to_the_next_key_at_its_time` (new) | **Setup:** the Python authority schedules a switch with the real function, with its clock set back so the switch comes in 6 s, and two agent processes run against it.<br>**Before the switch:** the gateway's peer, the SIM site's interface key and the authority host's peers hold the current key, and the helper gives `key=base`.<br>**After the switch:**<br>• all three hold the next key and the helper gives `key=next`;<br>• the database row is switched;<br>• the authority's later lists, now without a switch, cause no further writes. |
| `systemd-analyze verify` | `opengoip-node-wg-peers.service` and `.timer` pass, with stub `postgresql.service` and `opengoip-migrate.service` and the interpreter path pointed at `python3`. |

## Mutation checks

Each change was applied to a copy of the tree on the lab VM. The tests below were then run, and the change was reverted.

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/wireguard.rs`, `authority.rs`, `main.rs` | `wireguard_peers`, `agent_authority`, then `agent_process` `every_holder_of_a_key...` and `each_site_writes_the_wireguard...` | 22 of 22 fail the tests. |
| `goipcontrol/node_authority.py`, `__main__.py`, `migrations/050_node_link_wireguard_rotation.sql` | `tests_postgres/test_node_authority.py` | 19 of 19 fail the tests. |

The Rust changes:
- **Switch timing:** never, a second early or a second late; peers resolved without the switch.
- **Interface key:** not written; ignored by the helper.
- **Next key file:** mode check only for others, or none at all.
- **Key checks:** next or base key not verified; the base key kept in the merge.
- **Base configuration:** a second `PrivateKey` allowed.
- **`[Interface]` section:** after a peer, without a key, `PublicKey` twice, or the interface key as a peer's.
- **Client:** a time without a next key, a next key equal to the key or without a key, the node's own fields ignored.
- **Main loop:** switching only on a new list, or on a frozen clock.

The Python changes:
- **Scheduling bounds:** no notice, no horizon, a non-integer time.
- **Scheduling refusals:** a node without a key, the current key, a next key not checked across nodes.
- **When keys switch:** never, or a second late; not at the peer list, or not for the authority host.
- **Pending switch:** kept on re-enrolment, and a cancel that does nothing.
- **Peer list:** the node's own fields missing, next keys hidden.
- **Writing and the command line:** a file written every time, a 300 s default.
- **Migration:** without the unique next key, the pairing check, or the different-key check.

None survived. One change was left out of the table: the agent naming the interface key in its log at every write instead of only when it changes. The tests count `wireguard_interface_key` lines only where every write changes the key, so it would survive. That record is a log nicety, not a check.

## Commands and outcomes

All Rust builds and the PostgreSQL suite ran on the lab VM (Ubuntu, Rust 1.100.1); the workstation's disk is still full.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed; `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 132 tests passed (126 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 192 tests ran (190 before this stage); 188 passed, including the 21 authority tests and the 8 end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **Clocks decide the switch.** Every holder switches at the same Unix second by its own clock, so skew between sites becomes a stall of that length. The authority host switches up to 10 seconds late by its timer. No stall has been measured on a real interface, and a stall longer than a channel's silence limit (30 s by default) closes its routes.
- **The operator handles the private keys.** The next private key is generated, placed and, after the switch, moved into the base by hand; nothing checks that the base was updated before the next rotation. A node whose base still holds the old key keeps working with the next key file, but a further switch then needs that file replaced.
- **Missed notice.** A node whose `authority_interval` is longer than the notice, or that is down at the switch time, holds the old key for its peers until its next list. A node that is down through the switch learns its own new key only from the list.
- **The authority's own key** stays in every node's base configuration and is not rotated by this mechanism.
- **No compromise response.** A switch is planned, not a revocation: a leaked key stays valid until the switch time, which is at least 300 seconds away.
- **Reference implementation.** The Python channel service of phase 2 does not write WireGuard peers.
- **Still pending:** the Python channel service's transit node, and the catalogue, policy and observation projection of phase 3.
- **Testing.** No real WireGuard interface, hardware or WAN test is claimed; `wg` was a recording script, and processes ran on loopback addresses.
