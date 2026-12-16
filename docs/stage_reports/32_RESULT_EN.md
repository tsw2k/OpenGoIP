# Stage 32 WireGuard peers result

NL-12 runs Node Link inside WireGuard, and both the channels and the authority know a node by its tunnel address. Until this stage the operator kept every site's WireGuard peers by hand, so nothing tied a peer's allowed IPs to the node the authority lists at that address. This stage builds the WireGuard peers from enrollment:

- The operator enrolls a node with its WireGuard public key and, for a node that others reach directly, its underlay endpoint (schema 48). The peer list carries both.
- The agent writes the WireGuard peers of its peer list to a file. It still holds no key and no capability.
- A root helper, `opengoip-agent --wireguard-apply`, checks that file again, joins it to the operator's base configuration and runs `wg syncconf`. A systemd path unit runs it when the file changes.

The Node Link specification moves to revision 0.8.

## Specification revision 0.8

- **NL-12, one key per tunnel address:**
  - Each node's WireGuard peer for another node has that node's public key and exactly that node's tunnel address as its allowed IPs (`/32`), with its underlay endpoint when it has one.
  - A NAT node keeps each peer with an endpoint alive with a persistent keepalive below common NAT timeouts.
- **NL-12, which peers:**
  - A node's WireGuard peers are its Node Link peers (NL-08), from the authority's list, plus the authority's own peer.
  - The authority's host has a peer for every enrolled node with a key.
- **NL-12, the base stays the operator's:**
  - The interface, its private key and the authority's peer are the operator's base configuration; the listed peers never replace them.
  - A list entry without a key gives no peer, and one at the node's own or the authority's tunnel address is not applied.
- **NL-12, checked before applying:** the process that applies the peers checks them again: only peer sections, one `/32` inside the tunnel network each, no key or address twice or already in the base, and a bounded number of peers. A process that speaks Node Link therefore needs no WireGuard key and cannot widen what a peer may send.
- **NL-27:**
  - `GET /nodes/{node}/peers` gives each peer's `wg_public_key` (base64, as `wg` prints it) and `wg_endpoint` (`host:port`), each null when none was enrolled. An endpoint comes only with a key.
  - The operator enrolls a node's key and endpoint with its tunnel address. A key names one node, and enrolling a node again states its whole identity.

## Authority (`goipcontrol/node_authority.py`, schema 48)

- **Schema 48** (`048_node_link_wireguard.sql`) adds two nullable columns to `node_link_nodes`:
  - `wg_public_key BYTEA`: 32 bytes and unique;
  - `wg_endpoint TEXT`: needs a key, at most 261 characters, `host:port` with no space or `#`, and a port without a leading zero.
- **`enroll(db, node, tunnel_address, *, wg_public_key=None, wg_endpoint=None)`:**
  - The key must be 32 bytes in canonical padded base64; anything else is refused with 400.
  - The endpoint must be an IPv4 address, a DNS name or a bracketed IPv6 address, with a port from 1 to 65535. The rules match the agent's. An endpoint without a key is refused with 400.
  - A key enrolled for another node is refused with 409.
  - Enrolling a node again replaces its key and endpoint. Without them, the node has no WireGuard peers any more.
- **Peers.** The peer list gives `wg_public_key` and `wg_endpoint` for each peer.
- **Command line:**
  - `node-enroll NODE ADDRESS --wg-public-key KEY --wg-endpoint HOST:PORT`.
  - `node-wg-peers [--output FILE]` renders a `[Peer]` for every enrolled node with a key, in the agent's format, for the authority host. The file is replaced in one step. Without `--output` the text goes to standard output.

## Agent

- **`wireguard` (new, Linux):**
  - Canonical base64, key and endpoint checks.
  - `select` takes the authority's list and leaves out a peer without a key (`no_key`) and one at a reserved address (`reserved_address`).
  - `render` writes one `[Peer]` per node in address order, with a `# node` comment, the key, `AllowedIPs = address/32`, the endpoint, and `PersistentKeepalive = 25` toward a peer with an endpoint when this node is NAT.
  - `PeerFile` replaces the file in one step (a temporary file, `fsync`, rename, mode 0644), only when its text changes. After a failed write it tries again on the next list.
- **Root side (`Apply`):**
  - It strips the base: `wg-quick`'s `Address`, `DNS`, `MTU`, `Table` and `Pre`/`Post` `Up`/`Down` keys go, and the interface addresses are recorded as reserved. `SaveConfig = true` is refused, because `wg-quick` would then save the authority's peers into the base.
  - It checks the peers file, as above.
  - It writes the base and the checked peers, without comments, to the merged file (mode 0600) and runs `wg syncconf INTERFACE MERGED`.
  - It exits 0 when applied (`wireguard_applied peers=N`) and 0 without a peers file, changing nothing (`wireguard_unchanged reason=no_peers_file`). It exits 1 when it refuses (`wireguard_refused`) and 2 on a bad command line.
- **Client (`authority.rs`).** The peer list now needs both fields:
  - a bad or short key, an endpoint without a key, and a bad endpoint (no port, an injected line) are malformed replies;
  - each peer comes as `Listed { peer, wireguard }`.
- **Configuration.** `wireguard_peers = /absolute/path` needs `authority`. `nat` is a node without a `listen` port.
- **Main loop.** On each peer list, the agent writes the WireGuard peers before the channels follow the list. It logs:
  - `wireguard_peers path= peers=` on each write;
  - `wireguard_peer_left_out peer= reason=` for each peer left out;
  - `wireguard_failed` when the file cannot be written.
- **Deployment:**
  - `opengoip-agent.service` gets `RuntimeDirectory=opengoip-agent` with `RuntimeDirectoryPreserve=yes`, so the file outlives a restart.
  - New `opengoip-wg-peers.path` watches the file.
  - New `opengoip-wg-peers.service` is a root oneshot with only `CAP_NET_ADMIN`, `AF_NETLINK` and `AF_UNIX`, and a private 0700 runtime directory. It runs the helper and is wanted by `wg-quick@wg0`, so the peers come back when the interface restarts.
  - `gateway-authority.conf.example` sets `wireguard_peers` and shows enrollment with keys.
- **Clean-up.** `relay::PATH_HOLD_SECONDS` is now its own constant (10 s), no longer the channel module's. The cross-platform relay must not depend on the Linux channel module. A test keeps it equal to the default channel `PING` interval.

## Evidence

| Check | Outcome |
|---|---|
| `agent/tests/wireguard_peers.rs` (9 tests, new) | • Base64 vectors, all 256 byte values round trip, and seven non-canonical or broken spellings are refused; 3- and 33-byte keys are refused.<br>• 5 good and 13 bad endpoints, including an IPv6 address without brackets, a bracketed IPv4 address, `999.1.1.1`, a leading-zero port and an injected `AllowedIPs` line.<br>• The rendered file byte for byte, with the keepalive only for a NAT node and only toward a peer with an endpoint. What the agent writes passes the root check unchanged.<br>• `select` keeps keyed peers and leaves out one without a key and two at reserved addresses.<br>• The file is mode 0644, is not rewritten for the same peers, leaves no partial file, and an unwritable directory is an error each time.<br>• The base loses its `wg-quick` keys and keeps the private key, port and authority peer; `SaveConfig = true` and broken bases are refused.<br>• 18 refused peers files, each with its reason: another section, a key outside a section, `PrivateKey`, `PresharedKey`, a second `AllowedIPs`, `0.0.0.0/0`, a `/24`, two addresses, an address outside the network, the authority's address, an address or key twice, the base's key, a short key, a missing `AllowedIPs`, a bad endpoint, a zero keepalive, a line without `=`. Also the interface's own address, and 257 peers.<br>• `Apply` options and defaults, and 7 bad command lines.<br>• `Apply::run` with a recording `wg`: nothing without a peers file; `syncconf wg0 MERGED` with the merged text, mode 0600; a refused file and a refusing base never reach `wg`; a failing `wg` is an error. |
| `agent/tests/agent_process.rs` `each_site_writes_the_wireguard_peers_the_authority_lists_and_root_applies_them` (new) | Two agent processes with a test authority that lists WireGuard keys and endpoints:<br>• the gateway leaves out the SIM site while it has no key (`no_key`); the NAT SIM site writes the gateway with its endpoint and `PersistentKeepalive = 25`;<br>• once the SIM site's key is enrolled, the gateway writes it without an endpoint; the same list over 2.5 s gives no further write;<br>• the binary's `--wireguard-apply` sets an interface (a recording `wg`) from the SIM site's file and a base with the authority's peer, exits 1 for a file that names the authority's address without running `wg`, exits 0 without a peers file, and exits 2 on a bad command line;<br>• after the release both files lose their peers. |
| `agent/tests/agent_authority.rs` | The client reads a key with an endpoint, a key without one, and no WireGuard; it refuses an endpoint without a key, a short key, an endpoint without a port, an injected newline, and missing fields. |
| `agent/tests/agent_config.rs` | `wireguard_peers` reads an absolute path and is unset by default. Without `authority`, a relative path, or `/`, it is an error that names its line. |
| `tests_postgres/test_node_authority.py` `test_wireguard_keys_and_endpoints_at_enrollment` (new) | • The peers carry keys and endpoints.<br>• `wireguard_peers` renders both nodes in address order, and `node-wg-peers --output` writes the same text and leaves no partial file; an unwritable path exits 1.<br>• `node-enroll` with another node's key exits 1 with the 409 message.<br>• 12 bad enrollments are refused: the other node's key (409), a short, non-canonical or non-base64 key, an endpoint without a key, without a port, with an injected line, a bracketed IPv4 address, `999.1.1.1`, two leading-zero ports and port 0 (400).<br>• A bracketed IPv6 endpoint is accepted, and enrolling again without a key clears it.<br>• The database refuses a short key and an endpoint without a port. |
| `tests_postgres/test_node_authority_agents.py` `test_each_site_and_the_authority_host_write_their_wireguard_peers` (new) | With the Python authority and two agent processes, each site writes the other's key; the NAT SIM site adds the gateway's endpoint and keepalive. The root helper applies the authority host's `wireguard_peers` (2 peers) and the SIM site's file (1 peer). After the release both files are empty of peers. |
| `systemd-analyze verify` | `opengoip-agent.service`, `opengoip-wg-peers.path` and `opengoip-wg-peers.service` pass, with a stub `wg-quick@.service` because the lab VM has no WireGuard tools. |

## Mutation checks

57 single changes:

| Code | Tests | Outcome |
|---|---|---|
| `agent/src/wireguard.rs`, `authority.rs`, `config.rs`, `main.rs` | `wireguard_peers`, `agent_authority`, `agent_config`, then `agent_process` `each_site_writes_the_wireguard_peers_the_authority_lists_and_root_applies_them` | 43 of 43 fail |
| `goipcontrol/node_authority.py` | `tests_postgres/test_node_authority.py` | 14 of 14 fail |

They cover these areas:

- **Keys and endpoints:** a non-canonical base64 key accepted; port 0 or a leading zero accepted; anything in brackets taken as IPv6; an all-digit name taken as a DNS name; any characters in a label.
- **The agent's file:**
  - a peer without a key, or one at a reserved address, kept;
  - the keepalive always or never;
  - the peers unsorted, or written with `/24`;
  - the file written in place, written on every list, or remembered before it was written.
- **The base:** `SaveConfig = true` allowed; the `wg-quick` keys kept; the interface address, the base peers' addresses or the base keys not reserved.
- **The peers check:** a key or address twice; no peer limit; other sections or keys allowed; any prefix or an address outside the network; a zero keepalive; an unchecked endpoint.
- **Apply:** the merged file readable by others; a failing `wg` ignored; a missing peers file refused; the endpoint or keepalive dropped in the merge; the interface name unchecked; exit 0 on a refusal.
- **Client, configuration and main loop:** an endpoint without a key, a bad key or a bad endpoint taken from the authority; a relative path accepted; the path dropped; the file never written; a NAT site taken as public.
- **Authority:**
  - a non-canonical key or one of any length;
  - an endpoint without a key or unchecked;
  - another node's key taken;
  - a key kept on enrolling again;
  - the key or endpoint missing from the peers;
  - the host's peers listing nodes without a key or dropping endpoints;
  - any bracketed address, an all-digit name or a leading-zero port accepted;
  - the host's file written in place.

The leading-zero port first survived: the test's only such port also had six digits, which the length rule refused anyway. Ports `01820` and `0` were added, and the change now fails the test. No change survived in the end.

## Commands and outcomes

All Rust builds and the PostgreSQL suite ran on the lab VM (Ubuntu, Rust 1.100.1); the workstation's disk is still full.

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 175 tests passed; `tools/agent_vectors.py --check` matches. |
| `cargo test --locked` in `agent` | 124 tests passed (113 before this stage). |
| `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` | No findings. |
| `tools/test_postgres.sh` with `GOIP_AGENT_BINARY` set | 186 tests ran (184 before this stage); 182 passed, including the 17 authority tests and the 6 end-to-end tests. The same 4 failures as on the upstream base `21a209c9`: 3 PC/SC fixture CA errors under Python 3.14 and 1 `gsm_state` assertion in `test_sim_control`. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- **No real interface.**
  - No WireGuard interface was configured in these tests: `wg` was a script that records its call, and the lab VM has no WireGuard tools.
  - `wg syncconf` on a live interface, the keepalive across a real NAT, and the path unit firing on rename are not tested here.
- **Keys are entered by hand.** The operator copies each node's public key into `node-enroll`. The authority does not generate keys, rotate them or check that a node holds the private key.
- **The authority host's peers are a command.** `node-wg-peers` writes them when the operator runs it. Nothing reruns it after an enrollment.
- **One network.** `--network` is one IPv4 prefix. IPv6 tunnel addresses are not supported, as in the rest of Node Link.
- **Endpoints are static.** An endpoint is what the operator enrolled. The node's registration does not report or update it, and a NAT node's address learned by WireGuard is not shared (NL-11 keeps direct NAT traversal out of version 1).
- **Two NAT sites** still reach each other through a transit node only. Their WireGuard peers allow only the transit node and the authority, and the transit node has both.
- **Still pending:** transit selection by RTT, the Python channel service's transit node, and the catalogue, policy and observation projection of phase 3.
- **Testing.** No WireGuard, hardware or WAN test is claimed. Processes ran on loopback addresses.
