# opengoip-wg

The WireGuard module of OpenGoIP. Everything OpenGoIP knows about WireGuard lives in this
crate and in its Python counterpart, `goipcore/node_wireguard.py`. The rest of OpenGoIP
(the channels, the relay, the authority's bindings and grants) sees only tunnel addresses.
Node Link relies on the tunnel for peer authentication and encryption (NL-12), and this
module keeps each node's WireGuard peers in line with the authority's enrollment.

The crate has two parts:

| Part | Feature | Users | What it does |
| --- | --- | --- | --- |
| library (`src/lib.rs`) | always | the site agent, the root helper | Keys as `wg` prints them, endpoints, a node's keys with a scheduled switch (`Keys::at`), the peers file (`render`, `write_peers`, `PeerFile`), its checker (`check_peers`), the operator's base configuration (`strip_base`) and the configuration `wg syncconf` takes (`merge`) |
| root side (`src/apply.rs`, `src/main.rs`) | `apply` (default) | root, through systemd | X25519 public keys, choosing the private key the file names, `wg syncconf`, and the `opengoip-wg` binary |

The site agent depends on the crate with `default-features = false`. It writes the peers
file but compiles none of the root side: its binary holds no `wg syncconf` call, no
private-key handling and no X25519 code from this crate.

## The peers file

The peers file is the only interface between whoever writes the peers and root, who
applies them. Three writers produce the same format, byte for byte:

- a site agent with `wireguard_peers` (`agent/src/wireguard.rs`);
- the Python transit node with `--wireguard-peers` (`goipcontrol/node_transit.py`);
- the authority host with `python -m goipcontrol node-wg-peers --output FILE`.

The file is a WireGuard configuration:

```ini
# WireGuard peers from the OpenGoIP node authority (Node Link NL-12).

[Interface]
# the public key this node's interface holds now
PublicKey = <base64>

[Peer]
# node 6f1c2a3e-0b7d-4c55-9a11-2d4e5f607181
PublicKey = <base64>
AllowedIPs = 10.70.0.2/32
Endpoint = 203.0.113.2:51820
PersistentKeepalive = 25
```

- The first `[Interface]` section is optional. It holds only `PublicKey`, the key the
  node's interface must hold now. A writer names it when the operator enrolled the node
  with a key; the authority host's file has none.
- Each listed node that the operator enrolled with a key gets one `[Peer]` section, in
  address order. The section holds the key in force by the writer's clock, the node's
  tunnel address as the only allowed IP (`/32`), and its underlay endpoint if it has one.
- A NAT writer adds `PersistentKeepalive = 25` toward every peer with an endpoint.
- Two kinds of peer are left out (`wireguard_peer_left_out`): a node without a key, and a
  node at the writer's own or the authority's tunnel address, because the base
  configuration owns those addresses.
- The file is replaced in one step (written to a partial file, `fsync`, rename), and only
  when its text changes.

`agent/vectors/wireguard.json` holds the Python module's output: key and endpoint
verdicts, switch moments and whole peers files. This crate must match it (`tests/vectors.rs`).

## Applying the peers

```bash
opengoip-wg apply --interface wg0 --network 10.70.0.0/16
```

Run as root. It reads two files:

- the base configuration (`--base`, default `/etc/wireguard/wg0.conf`): the operator's
  `wg-quick` file with the interface, its private key and the authority's peer;
- the peers file (`--peers`, default `/run/opengoip-agent/wg-peers.conf`).

It trusts the peers file no more than whoever wrote it.

**The base.** It drops the base's `wg-quick` keys (`Address`, `DNS`, `MTU`, `Table`,
`PreUp` and the rest). It refuses `SaveConfig = true`, which would save the authority's
peers into the base.

**The peers file.** It accepts only:

- an optional first `[Interface]` section with only `PublicKey`;
- then `[Peer]` sections, each with a public key and one `/32` inside `--network`, and an
  optional endpoint and keepalive;
- no key or address twice, or already in the base;
- at most 256 peers.

**The result.** It writes the base and the checked peers to
`/run/opengoip-wireguard/wg0.conf` (`--merged`, mode 0600) and runs `wg syncconf` (`--wg`
names the binary). Peers the authority no longer lists go, and the interface, its private
key and the authority's peer stay as the base sets them.

Outcomes:

| Case | Interface | Exit | Record |
| --- | --- | --- | --- |
| applied | set | 0 | `wireguard_applied interface=wg0 peers=N key=base` (or `key=next`) |
| no peers file yet | unchanged | 0 | `wireguard_unchanged interface=wg0 reason=no_peers_file` |
| refused file or base | unchanged | 1 | `wireguard_refused interface=wg0 error=...` |
| bad command line | unchanged | 2 | usage |

Records go to standard error, one `event key=value` line each.

The units for running it under systemd are in `deploy/`:

- `opengoip-wg-peers.path` runs `opengoip-wg-peers.service` when the peers file changes.
- The service also runs when `wg-quick@wg0` starts.

On the authority host, `../../deploy/native/opengoip-node-wg-peers.timer` writes the file
every 10 seconds into `/run/opengoip-authority/wg-peers.conf`. A path unit with that path
runs the helper with `--peers /run/opengoip-authority/wg-peers.conf`. A Python transit
node writes to the path its `--wireguard-peers` names, and the same units apply it.

Earlier versions of the agent ran this step as `opengoip-agent --wireguard-apply`. That
option now exits 2 and names `opengoip-wg apply`, which takes the same options.

## Key rotation

A node's WireGuard key changes by a scheduled switch (NL-12), with no flag day:

1. On the node, as root, generate the next key pair beside the base configuration:
   `umask 077; wg genkey > /etc/wireguard/wg0.next.key; wg pubkey < /etc/wireguard/wg0.next.key`.
2. On the authority host, schedule the switch:
   `python -m goipcontrol node-wg-key-switch NODE --wg-public-key NEXT [--switch-at UNIX]`.
   - Without `--switch-at` the switch comes 600 seconds later. With it, the switch time
     can be from 300 seconds to 30 days ahead.
   - The next key must differ from the node's key and belong to no other node.
   - Scheduling again replaces a pending switch. `--cancel` drops it, and enrolling the
     node again drops it too.
3. Until the switch time, the peer list gives the node's current key with `wg_next_key`
   and `wg_switch_at`, both to every peer and to the node itself.
4. At the switch time, every writer rewrites its file by its own clock, without waiting
   for the next list:
   - its peers with the next key;
   - on the node itself, the `[Interface]` section that names the public key its interface
     must hold now.

   The authority host's timer writes the next key within 10 seconds, and from then on the
   authority lists the next key as the node's.
5. `opengoip-wg apply` chooses the private key by that public key:
   - the base `PrivateKey`, or
   - the next private key in `--next-key` (default `/etc/wireguard/wg0.next.key`), which
     must be readable by its owner only.

   It logs `key=base` or `key=next`. It refuses a named key it holds neither way, a next
   key file that others may read and a broken key; the interface then keeps what it has.
6. After the switch, put the next private key into the base `PrivateKey` and remove the
   next key file. The base then holds the node's key again before the next rotation.

Tunnel addresses do not change. A channel stalls from the first holder's switch to the
last one's: the clock skew plus the time to apply. The nodes therefore need synchronized
clocks, as grants already do. A channel keeps its routes while the stall is shorter than
its silence limit (30 seconds by default). Writers log `wireguard_interface_key key=`
whenever the key their file names changes. The authority's own WireGuard key stays in each
node's base configuration and is not rotated this way.

## Tests

```bash
cd agent && cargo build --workspace && cargo test --workspace --locked
```

- `tests/peers_file.rs` tests the crate on its own:
  - canonical base64 keys and endpoints;
  - the rendered `[Peer]` sections and the `[Interface]` section;
  - the atomic file;
  - the base configuration without its `wg-quick` keys, with `SaveConfig = true` refused;
  - every refusal of a peers file: other sections and keys, a wider or outside address, a
    key or address of the base or one that appears twice, too many peers;
  - the X25519 public key against RFC 7748 and the switch at its second;
  - `Apply` with a recording `wg`, choosing the base or the next private key and refusing
    one it does not hold or that others may read.
- `tests/vectors.rs` holds the crate to the Python module's output.
- The agent's process tests (`../tests/agent_process.rs`) and the PostgreSQL tests run the
  built `opengoip-wg` binary on files that agents, the Python transit node and the
  authority host wrote, so `cargo build --workspace` must come first.

## Release build

```bash
cargo build --release --target aarch64-unknown-linux-musl -p opengoip-wg
```

Build it from `agent/`; the binary goes beside `opengoip-agent`. A node that keeps its
WireGuard peers by hand needs neither the binary nor `wireguard_peers`: the agent and the
Python node work on any tunnel that pins each node to its own tunnel address (NL-12).
