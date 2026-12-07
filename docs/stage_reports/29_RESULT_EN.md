# Stage 29 peers from the authority result

Since stage 27 the authority has held a site's cross-site bindings, but each site still listed its Node Link peers in `[peer]` sections. Every new binding to a new site meant editing both files, and a released binding left the channel up. This stage moves the peers to the authority:

- The authority lists each node's peers: the nodes that share an unreleased binding with it.
- The agent fetches the list with its bindings and keys, and its channels follow the list while they run.
- With an authority, `[peer]` is a configuration error, as `[binding] sim_node` and `[card]` became in stage 27.

The Node Link specification moves to revision 0.5.

## Specification revision 0.5

- **NL-08:** a node's peers are the nodes that share an unreleased binding with it, as gateway or SIM node. The authority lists them with their tunnel addresses and registered listen ports. A node:
  - dials its public peers;
  - accepts channels only from its peers' addresses;
  - follows the list as it changes:
    - a peer that leaves the list loses its channels, and so its routes;
    - a peer whose address changes loses the channel from the old address;
    - a peer whose listen port changes is dialled there next, and its open channel stays.

  Two NAT peers have no channel, so their routes need a transit node (NL-10).
- **NL-27:** a new operation, `GET /nodes/{node}/peers`. It returns `peers`, each with `node`, its tunnel `address`, and its registered listen `port`. The port is null for a NAT node or one that has not registered yet.
- **NL-T15:** the acceptance scenario for the above.

## Authority (`goipcontrol/node_authority.py`)

`peers()` serves `GET /nodes/{node}/peers`. Its rules:

- The caller is identified by its tunnel address, as for every other call. Another node's list is refused with 403.
- The list holds the other node of each unreleased binding in which the caller is the gateway node or the SIM node, ordered by node UUID.
- The port is the `listen_port` of the node's last registration.

## Agent

**Channels (`agent/src/channel.rs`):**

- `Channels::set_peers` takes a new list while the channels run. It returns the peers added, removed and changed (`PeerChanges`).
  - A list in which a peer is this node, or repeats another peer's node UUID or address, is refused and changes nothing. These are the checks that `Settings::validate` already applied to the file, now in `Settings::check_peers`.
  - A new public peer gets a dial thread of its own.
  - A peer that left the list gets two things: its dial thread stops, and `Mesh::close_peer` closes its channels with the reason `peer_removed`. The relay then ends its card legs, as for any lost channel.
  - A peer whose tunnel address changed is handled the same way, with the reason `peer_changed`, and is dialled at the new address.
  - A peer whose listen port changed gets a new dial thread. Its open channel stays, and the next dial goes to the new port.
- The accept thread looks peers up in the shared list. It keeps the list locked until the channel is attached. A dial thread checks its stop flag after attaching. Together these rules mean a channel attached during `set_peers` cannot outlive its removal.
- Stopped dial threads end once their channel closes. They are joined at the next `set_peers` or at `Channels::stop`.

**Client and opener (`agent/src/authority.rs`, `local.rs`):**

- `Client::peers` reads the list. A bad address, a port out of range, a missing node or a list that is not an array is refused.
- The refresh thread fetches the peers in every round, after the keys and bindings. `Opener::take_peers` hands the last good list over once.

**Main loop (`agent/src/main.rs`):**

- On each pass, the main loop applies a new list. It logs `peer_added`, `peer_removed` and `peer_changed` with the peer's node, address and port, or `peers_refused` with the error.
- With an authority, the channels always run, even with no `listen` port and no peer yet.

**Configuration (`agent/src/config.rs`):**

- `[peer]` with `authority` set is an error: "with an authority, peers come from the authority".
- `deploy/gateway-authority.conf.example` loses its `[peer]` section. A test now loads it.

**No generation without a line.** With peers from the authority, the channel came up later than before. That exposed an old fault in the opener:

- The opener asked the authority for a generation as soon as the channel was up, even when the binding's line device had not registered yet.
- `Routes::open` then declined, so the generation was used up for nothing, and the opener asked again at the next pass.
- The fix: the opener now asks only when `Routes::line_free` says the line device is attached and in no route.

## Evidence

| Check | Outcome |
|---|---|
| `agent/tests/node_link_channels.rs` `a_node_follows_a_changing_peer_list` | A public node with no peers refuses a channel. Then:<br>• a NAT peer joins and its inbound channel comes up; the same list again changes nothing;<br>• it leaves: its channel ends with `peer_removed`, and the relay counts the peer as lost;<br>• it returns as public and is dialled;<br>• its listen port changes: the open channel stays, and after the peer closes it the node dials the new port and not the old one;<br>• its tunnel address changes: the old channel ends with `peer_changed`, and the node dials the new address;<br>• lists naming the node itself or one address twice are refused and leave the list as it was;<br>• the public peer leaves: its channel ends with `peer_removed`, and nothing dials it again. |
| `agent/tests/agent_authority.rs` `peers_come_with_their_tunnel_address_and_listen_port` | The request path; a public and a NAT peer. Four broken replies are refused. |
| `agent/tests/agent_config.rs` | `[peer]` with an authority is an error at its line. With an authority, the channels run with no peer and no listen port. The authority example loads, with no peers in the file. |
| `agent/tests/agent_process.rs` (authority tests) | The test authority serves `/peers`, and no agent file has `[peer]`.<br>• Before the gateway registers, the SIM site knows it with no port. After registration, the gateway shows up with port 7400 (`peer_changed`), and the SIM site dials it.<br>• The gateway asks for no generation while its line device is absent.<br>• On release, both sites remove each other, and the channel closes with `peer_removed`.<br>• With a new binding, the peers return and the route opens again.<br>The grant, key and renewal tests now run on peers from the authority as well. |
| `tests_postgres/test_node_authority.py` `test_peers_follow_the_live_bindings` | On the Python authority:<br>• an unregistered peer has no port, and a registered one shows its port, from either side of the binding;<br>• a node with no binding has no peers;<br>• a re-enrolled node shows its new address, and its old address is refused;<br>• another node's list is refused;<br>• a released binding empties the list. |
| `tests_postgres/test_node_authority_agents.py` | The three end-to-end tests run with no `[peer]` in either file. The first one also checks `peer_added` and `peer_changed` on both sites, and the removal of the peers and the channel on release. |

## Mutation checks

21 single changes:

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/channel.rs`, `authority.rs`, `local.rs`, `main.rs`, `config.rs`, `relay.rs` | `node_link_channels`, `agent_authority`, `agent_config`, `agent_process` | 17 of 17 fail |
| `goipcontrol/node_authority.py` | `tests_postgres/test_node_authority.py` | 4 of 4 fail |

They cover these areas:

- **Channels:** a removed peer's channel not closed; its dialer kept; a moved peer's channel not closed or not dialled again; a port change ignored; an added peer not dialled; the accept thread keeping the old list; a list taken unchecked; `close_peer` closing nothing.
- **Client, opener and main loop:** the wrong path; a null port read as 0; peers fetched but not kept; peers taken but not applied.
- **Configuration:** `[peer]` accepted with an authority; no channels with an authority and no listen port.
- **Opener:** a generation asked for with no line device; `line_free` always true.
- **Authority:** released bindings still counted; the port hidden; a stale address; peers from the gateway side only.

No change survived. In the first run, three of the channel changes stopped a dial that the test waited for in a blocking `accept`, so the test hung until the runner's 15-minute timeout. That counted as a failure, but not as a clear one. The test helper now waits at most 5 seconds for a dial. The three changes were run again with it, and each failed an assertion.

## Commands and outcomes

All Rust builds and the PostgreSQL suite ran on the lab VM (Ubuntu, Rust 1.100.1); the workstation's disk is still full.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed; `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 97 tests passed (95 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 180 tests ran (179 before this stage); 176 passed, including the 14 authority tests and the 3 end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **Two NAT sites.** Two NAT peers get no channel, so a binding between two NAT sites cannot open until transit forwarding (NL-10) exists. The authority does not refuse such a binding yet.
- **The authority as the only source.** A site that loses the authority keeps its last peer list, so its channels stay. A site that restarts without the authority has no peers until the authority answers.
- **Refresh latency.** A change reaches a site at its next refresh, every `authority_interval` (30 seconds by default).
- **WireGuard configuration.** The agent pins peers to tunnel addresses but does not configure WireGuard. The operator still keeps the WireGuard peer list in step with enrollment.
- **Still pending:** transit forwarding, route-level `PING`, and the catalogue, policy and observation projection of phase 3.
- **Testing.** No WireGuard, hardware or WAN test is claimed. Processes ran on loopback addresses.
