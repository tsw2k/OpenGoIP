# Stage 26 site agent binary result

This stage turns the site agent crate into a program, `opengoip-agent`, that a site can run. The authority API of NL-27 does not exist yet on either side: there are no Python endpoints, and grants are opaque bytes in `goipcore/node_link.py`. So the agent takes the authority's part from a configuration file:

- the credential table;
- the peers;
- the bindings that the node opens;
- the card legs that it accepts.

The authority client follows in stage 27, as plain HTTP to the authority's tunnel address inside WireGuard. That is the same model as the Node Link channel, and NL-27 will need a matching amendment. No Python code changes in this stage, and no new crate is added.

## The program

`opengoip-agent [--config PATH] [--check]`:

1. Read the configuration (`agent/src/config.rs`). Any error names its line and gives exit status 2. `--check` stops here with a one-line summary.
2. Commit the next node epoch to `epoch_file` (NL-19), before any socket. A broken epoch file gives exit status 1.
3. Bind the device sockets and, with peers or a `listen` port, the Node Link channels. Log the bound addresses.
4. Serve until SIGTERM or SIGINT. Every second the opener looks at the configured bindings, and the agent logs channels that come up or go down.
5. Close the channels, stop the device listener, exit with status 0.

Records go to standard error, one `event key=value ...` line each, for the service manager's journal:

- device observations, rejections (at most 20 a minute, the rest counted);
- relay events, session and leg opens and closes;
- route opens and closes, channels up and down.

## Configuration file

The file is plain text: `key = value` lines, `#` comment lines, and repeatable `[peer]`, `[endpoint]`, `[binding]` and `[card]` sections. A value runs to the end of its line, so a password may hold `#` or `=`. The parser rejects:

- unknown keys and sections, and a key that appears twice in one section;
- missing required keys and malformed values;
- an RC4 endpoint without a key;
- a repeated generation, binding id or route id;
- a binding or card leg whose wire id has no endpoint of the right role;
- a remote binding whose `sim_node`, or a card leg whose `gateway_node`, is not a configured peer;
- an oversized grant;
- peers without a `tunnel_address`;
- channel settings that `channel::Settings::validate` refuses.

`device_networks` has no default, as in the listener since upstream PR #6.

## The authority's part (`agent/src/local.rs`)

- **`LocalAuthority`** gives the listener the configured credential table and one in-memory store for every connection and datagram. The store keeps:
  - the TCP connection that registered each endpoint;
  - the last registration time, for the 120-second UDP check;
  - the connection that holds each bank slot record. A later established frame from another connection is stale, as `native_simbank.record` decides.
- **`LocalControl`**:
  - a configured binding is ready, any other is revoked;
  - the card start and reset fences hold;
  - a closed route tells the line of a bank loss;
  - a card leg is accepted only when a `[card]` section names its gateway node, its bank wire id and its grant.
- **`Opener`** opens each configured binding when its line is registered and, for a remote bank slot, the channel to the SIM node is up.
  - A local binding needs nothing more: `open` declines while the line has a route.
  - A remote binding's generation is `epoch << 16 | n` for the n-th `OPEN` in this process. Generations rise strictly within a process. A restart raises the epoch, so every `OPEN` after it is above every earlier generation, which the card device end's fencing requires (NL-20).
  - The pause between `OPEN`s whose leg does not come up doubles from 1 to 60 seconds.
  - An epoch above 65535 with remote bindings refuses to start. After 65535 `OPEN`s in one process, the binding stops opening until the next start.
- **Descriptors.** The route descriptor's line and SIM source UUIDs come from the binding id (MD5, never zero). Grants are shared text until the authority signs them (NL-17).

## Deployment files

- `agent/deploy/gateway.conf.example`: a public gateway site with a local and a remote binding.
- `agent/deploy/sim-site.conf.example`: the NAT SIM site that serves the remote binding.
- `agent/deploy/opengoip-agent.service`: a systemd unit with these settings:
  - a dynamic user;
  - the root-only configuration passed in with `LoadCredential`;
  - the epoch file in `StateDirectory`;
  - `--check` before start;
  - a strict file-system view, IPv4 and Unix sockets only, and no capabilities, since the device ports are above 1024.

  It is ordered after `wg-quick@wg0`.

## Evidence

| Check | Outcome |
|---|---|
| `tests/agent_config.rs` | Both examples parse to the expected sites. A minimal file takes the defaults, and a listen port alone starts the channels. 29 broken files each give their error with the right line. |
| `tests/agent_local.rs` | Bindings and card legs are authorized only as configured: gateway node, bank wire and grant each matter. The store shares registrations across connections and datagrams, and tells a stale bank connection from a new registration. |
| `tests/agent_process.rs` `check_reads_the_configuration_and_names_errors` | `--check` summarizes the example, names the line of an error, and gives exit status 2 for a missing file or an unknown option. |
| `tests/agent_process.rs` `the_agent_commits_an_epoch_serves_and_stops_on_sigterm` | Two starts commit epochs 1 and 2, serve a device and exit 0 on SIGTERM. A broken epoch file gives exit status 1 before any socket. |
| `tests/agent_process.rs` `stack_scenarios_run_between_two_agent_processes` | 23 of 23 real-time stack scenarios with one route open and the default authority answers, with a gateway agent and a SIM agent as separate processes on their own loopback addresses: every device receives the bytes the Python reference wrote to it with a local bank, and is closed by the server where the reference closed it. Both agents exit 0 on SIGTERM. |
| `tests/agent_process.rs` `a_restarted_gateway_opens_the_route_again_with_a_higher_generation` | The SIM agent accepts the leg at generation 65537; the gateway agent stops and starts again; the SIM agent accepts the new leg at generation 131073. The bank slot stays connected through both restarts and is never closed. A third gateway process opens at 196609; then the bank slot disconnects and registers again, and the same process opens a leg of a later generation in epoch 3. |
| `systemd-analyze verify agent/deploy/opengoip-agent.service` | No finding other than the binary missing from `/usr/local/bin` on this workstation. |

In the process test the agent opens the route on its own clock. The devices therefore send their chunks before the scenario's open time at once. The rest of each scenario is timed from the moment the SIM agent logs that it attached the bank slot. The scenarios that change the authority's answers while they run, or need route ticks or scripted acknowledgement, cannot be expressed with a configuration file; `tests/server_channels.rs` covers them in one process.

## Mutation checks

32 single changes to `config.rs`, `local.rs` and `main.rs`; 30 fail the tests. These include:

- comment lines, duplicate and unknown keys, value trimming, the role names, the RC4 key requirement, wire ordinals of zero, flag defaults, zero UUIDs, the grant length;
- the binding checks (line wire, bank wire, SIM node, a repeated route id), the card's peer check, channels from a listen port alone, and the channel settings;
- binding authorization, each of the three card-leg conditions (gateway node, bank wire, grant), the stale bank connection, the bank holder, registrations seen across connections, the bank-loss reply of `route_closed`;
- the epoch in the generation, and the count that raises the generation of a later `OPEN` in the same process;
- the signal handlers, `--check` running nothing, and the refusal of a broken epoch file.

Two survive:

- Keeping a registration recent forever. Only a registration older than 120 seconds would show the difference, and no test waits that long.
- Dropping the backoff between `OPEN` attempts that do not bring a leg up. This changes only how often the gateway retries, not what it opens.

A first run had five more survivors. Three were patterns that no longer matched after `cargo fmt`, and they fail the tests once fixed. The other two led to new tests: a configuration with a route id used twice, and a bank slot that reconnects while the same gateway process runs, which must get a leg of a later generation.

## Commands and outcomes

| Command | Outcome |
|---|---|
| `python -m unittest discover -s tests` (dependencies installed) | 169 tests passed; the Python code is unchanged. |
| `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` (in `agent`, Rust 1.99, MSRV 1.80) | 69 tests passed (60 before this stage); no lint or format findings. |
| `python tools/repository_checks.py --verify-manifest` | Passed after the manifest was regenerated. |

## Open items

- Stage 27: the authority client over plain HTTP to the authority's tunnel address, and the Python endpoints of NL-27 it calls. NL-27 must be amended for that transport. Until then a remote binding's generation is derived from the epoch, not assigned by the authority, and grants are shared text, not signatures (NL-17, NL-18).
- The configuration is read once; a change needs a restart, which raises the epoch.
- `[endpoint]` always has readable credentials; disabling an endpoint means removing it.
- Rejection rows are rate-limited in the log only; there is no database.
- No WireGuard, hardware or WAN test is claimed. The processes ran on loopback addresses, and the systemd unit was checked with `systemd-analyze` only.
