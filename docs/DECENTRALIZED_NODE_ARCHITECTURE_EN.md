# Decentralized Node Architecture for OpenGoIP

Revision 0.2 (design draft). 0.2 places the authority on a public node, names the gateway node as route owner, and adds connectivity by reachability; the wire protocol is in `NODE_LINK_PROTOCOL_SPEC_EN.md`. Supplements `DISTRIBUTED_DEPLOYMENT_AND_ROAMING_CONCEPT_EN.md` and `ARCHITECTURE_EN.md`. This is a design requirement document. It does not confirm implementation or hardware compatibility, and it does not change the current single-server deployment until the migration phases below are delivered and accepted.

## 1. Purpose and relationship to the central model

NODE-01. The baseline concept (DIST-04) places a single central server with isolated adapters and one PostgreSQL. In that model every Remote SIM exchange is forwarded through the centre: both the gateway-facing TCP/UDP session and the SIM-source session terminate in one `NativeRelay` process. This document specifies an alternative *decentralized* deployment in which one OpenGoIP node runs at each site, local SIM exchanges never leave the site, and only cross-site SIM relay and catalogue federation cross the inter-node links.

NODE-02. The decentralized model is a deployment variant, not a replacement. A single-node install remains valid and is the degenerate case of this design (one node that is also the authority). The target fleet is small — on the order of a few sites, a few gateways and a few lines — so the design favours correctness and low per-exchange latency over horizontal scale. Distributed consensus, a message broker and per-site Kubernetes are out of scope.

NODE-03. The design keeps every invariant already stated for the SIM data plane (`ARCHITECTURE_EN.md`, "SIM data plane"; `DIST-06`, `DIST-07`): no heavy SQL or HTTP round-trip per APDU, in-memory session and binding state, epoch and generation fencing, T=0 procedure-byte granularity, and recovery that treats transport loss as a new session epoch without automatic replay of unknown-outcome exchanges.

## 2. Node and role model

NODE-04. A **node** is one OpenGoIP instance (FastAPI, PostgreSQL, protocol workers) at one site. A node owns its local inventory: gateways, SIMbanks, PC/SC agents and SoftSIM engines that register to its own native listeners. A node has a stable node UUID. Every catalogue object keeps its existing per-node UUID; the federated identity of an object is the pair `(node_id, local_uuid)`. Wire IDs and aliases are unchanged.

NODE-05. Exactly one node in a fleet additionally holds the **authority** role. The authority owns the authoritative binding ledger: binding ownership, desired state, generation counter and server epoch, lease issuance and fencing. Control is centralized on the authority even though the data plane is distributed. This is the project's own guidance (DIST-04: reliable jobs, outbox, leases and fencing can live in one PostgreSQL) applied to a multi-node deployment, and it removes binding split-brain by construction: there is one source of truth for the generation that fences stale workers.

NODE-06. The authority role is a function, not a separate product. In a single-node install the node is its own authority. The authority MUST run on a node with a public, stable address, because every node, including nodes behind NAT, must be able to reach it; it may be one of the site nodes or a dedicated small VPS. Authority failover (promoting a second node) is a later item; until then, authority loss degrades the fleet as specified in NODE-16, it does not corrupt it.

## 3. Two planes

NODE-07. **Control plane (federation).** Node registration and heartbeat; catalogue and inventory projection to the authority; binding creation, modification and release; lease grant and renewal; policy distribution (roaming, activity, scopes); network observations and events. The control plane uses request/response over HTTPS with mutual authentication between each node and the authority. It is not on the per-APDU path.

NODE-08. **Data plane (inter-node SIM relay).** When a gateway on node B is bound to a SIM source on node A, the APDU stream flows directly between node A and node B over a dedicated inter-node SIM tunnel, never through the authority. Local bindings (gateway and SIM source on the same node) use the existing in-process relay unchanged and open no tunnel.

## 4. Inter-node SIM relay — core mechanism

NODE-09. Today `NativeRelay` holds a `Route` with two `Session` objects — `line` (gateway side) and `bank` (SIM-source side) — and `Route.other(session)` returns the opposite side. For a cross-site binding, one side is physically on another node. The design introduces a **relay peer session**: an object that implements the same `Session` surface the relay already uses (`write`, `send`, `tcp_acknowledged`, the `bank_update` event and the generation/epoch fields) but whose transport is the inter-node tunnel rather than a local socket.

- On node B (the gateway's node) the local `NativeRelay` sees a `Route` whose `bank` is a relay peer session. Frames the relay would write to the SIM source are framed and sent to node A.
- On node A (the SIM source's node) a mirror relay peer session stands in for the gateway. It feeds the real SIM-source `Session` and returns its frames to node B.

Because the relay already talks only to the `Session` interface and to `Route.other()`, the change to `NativeRelay` itself is minimal; the new transport lives behind the `Session` surface.

The route state machine runs only on the gateway node, which is the route owner; the SIM node runs the card endpoint and forwards. The relay's reset and GET RESPONSE repeats depend on `Session.tcp_acknowledged`, so the relay peer session reports delivery to the remote *device*, not arrival at the remote node (Node Link `DELIVERED`).

NODE-10. **Frame transparency and T=0.** The tunnel forwards complete relay frames as produced by the existing codec (`goipcore.sim` / `card_transport` / `wire`). It MUST preserve frame boundaries and order and MUST NOT re-chunk payloads in a way that changes T=0 procedure-byte handling (`handle_physical` keeps exchanges pending on procedure bytes; `GET RESPONSE` delivery and repeats are tracked separately). The tunnel is a frame pipe, not a byte pipe.

NODE-11. **Endpoint ownership.** Modem-facing behaviour (reset timing, PPS, ATR hold, `GET RESPONSE` repeat) stays on the gateway node, which owns the modem. Card-facing behaviour (ATR production, IMSI/ICCID read, SoftSIM auth state) stays on the SIM node, which owns the card. The tunnel carries reset, ATR and control frames between them; neither endpoint delegates its timing decisions across the WAN.

NODE-12. **Fencing across the link.** Every tunnel frame carries the binding id, binding generation and the originating node epoch. The receiving peer drops any frame whose generation or epoch is older than the route it currently holds — the cross-node mirror of `valid_pair` and the `server_epoch` rule. A rebind bumps the generation at the authority; both peers tear down the old tunnel route before the new generation can forward a single frame. The older worker and the older tunnel cannot confirm or mutate the newer operation.

NODE-13. **No per-exchange database on the link.** Once a tunnel route is established the data path performs no SQL and no authority call per APDU. Lease validation, binding checks and policy are resolved at route setup and refreshed out of band (lease renewal); relay events and card diagnostics are written asynchronously, as they are today. This preserves `DIST-06` and the "SIM data plane" rule across nodes.

## 5. Latency is a physical limit, not an architectural one

NODE-14. A cross-country binding adds WAN round-trip time to every T=0 exchange. GSM/USIM authentication and network registration have timing tolerances, and the GoIP modem can reset the card if APDU responses arrive too late. No topology removes this: it is the speed of light plus the carriers' tolerances. The design therefore requires, per `DIST-06`:

- admission by profile plus *measured* RTT, jitter, loss and reset rate on the specific A→B path, not a universal RTT limit;
- explicit degraded and refused states with cause when a path is too slow or unstable;
- no promise of local-SIM continuity when the WAN path fails; a local SIM at the gateway node is a separate, independent option.

NODE-15. Loss of the inter-node link interrupts the cross-site Remote SIM even when the local GSM signal is good. This follows `DIST-07`: produce one related incident for the path loss; keep the last network observation as stale rather than overwriting it with "registration denied"; on reconnect, open a new session epoch, reconcile the binding and re-observe the network; do not replay APDU, SMS or calls whose outcome is unknown.

## 6. Federation, catalogue and observations

NODE-16. The authority stores the fleet catalogue projection keyed by `(node_id, local_uuid)` and the authoritative binding ledger. Each node remains able to run and recover its **existing local bindings** if the authority is unreachable, but it cannot create or modify a cross-node binding while the authority is unreachable, because a new generation requires the authoritative counter. This is the deliberate trade that removes split-brain.

NODE-17. Observations and summaries (network registration, roaming, balance, SMS/USSD state) are produced at the owning node and projected to the authority with their `source_adapter`, `source node`, `received_at`, `device_session`/epoch, generation and confidence preserved (`ARCHITECTURE_EN.md` catalogue invariants; `NETWORK_ROAMING_EN.md`). A projection never overwrites a confirmed value with an empty keepalive, and an out-of-order projection never rolls back state (`ROAM-T11`).

NODE-18. Geography and identity fields stay separated exactly as in `DIST-09`: server/authority region, gateway site and country, SIM source location, SIM home PLMN, serving PLMN, observed network country. The node adds the gateway *site node* to this set; it does not infer location from a node's IP address, and a SIM served cross-site is not placed at the SIM node's address.

## 7. Transport (deferred — to be fixed after this architecture is accepted)

NODE-19. Transport selection is deliberately left open at this revision. Two legs exist and will be specified separately:

- **Control leg:** HTTPS with mutual TLS between each node and the authority.
- **SIM tunnel leg:** a mutually authenticated, encrypted, order-preserving, frame-transparent stream between two nodes. Candidate carriers are WireGuard between the sites with the tunnel as plain TCP inside, or direct mutual-TLS TCP. The choice will be driven by measured latency and operational simplicity.

Connectivity follows reachability. Nodes with a public, stable address accept inbound channels; nodes behind NAT only dial out to a public node. The node that dials a channel and the node that opens a route over it are independent. A route between two NAT nodes runs through one public transit node. The wire protocol, fencing and route grants are specified in `NODE_LINK_PROTOCOL_SPEC_EN.md`.

NODE-20. **Transport constraint (binding on all legs).** All inter-node traffic runs over network paths the operator controls, as standard, openly identifiable encrypted transport. The design does not include, and this project does not build, traffic obfuscation, protocol mimicry (for example disguising the tunnel as ordinary web traffic) or any mechanism whose purpose is to defeat deep packet inspection on a third party's network. This is both a project boundary and a sound engineering choice: mimicry adds latency and failure modes that the T=0 relay in Section 5 cannot absorb.

## 8. Site agent

NODE-23. **Purpose.** A site may run a *site agent* instead of a full node. The agent is one compact process written in Rust, built as a single static binary for 64-bit and 32-bit ARM Linux (Raspberry Pi class hardware) and for x86-64. It has no portal, no API, no job engine and no PostgreSQL. It attaches local devices to Node Link. Its advantages are size, no database on removable storage, one binary without runtime dependencies and a small attack surface; throughput is not the reason. A full Python node on a Raspberry Pi 4 or 5 remains a valid alternative.

NODE-24. **Owner end and device end.** Every cross-site route has exactly one *owner end*, which runs the route state machine (Section 4, NODE-11), and one or two *device ends*, which attach a device and forward its frames. Revision 0.2 places the owner end on the gateway node. A site agent is a device end; in its first version it never runs the route state machine. It has two placements:
- **SIM site (card device end).** The agent runs the bank listener, optional PC/SC readers through pcsc-lite, and the card side of Node Link. This is exactly the SIM node role of Section 4, which already has no route state machine.
- **Gateway site (line device end).** The GoIP's native SIM connection terminates on the agent over the LAN. The agent answers registration and keepalives locally and forwards line frames to the route owner over Node Link. The route owner is then a separate node with two legs: one to the line agent and one to the SIM side, local or remote. The wire rules are in `NODE_LINK_PROTOCOL_SPEC_EN.md` Section 13.

NODE-25. **Latency of a gateway-site agent.** With an owner end that is separate from both device ends, a cross-site exchange crosses two WAN legs (line agent to owner, owner to SIM side), as in the current central deployment. The agent adds LAN termination: no inbound port and no PPTP at the gateway site, registration and keepalives answered locally, one outbound Node Link channel per site. It does not shorten the path. Place the owner node near the SIM side to keep the path close to one WAN leg. One WAN leg between two agents needs the owner role inside the gateway-site agent (NODE-28).

NODE-26. **Outside the agent.** The route state machine outside the owner core of NODE-28, SoftSIM (Ki/OPc and the rollback-protected SQN do not belong on removable storage in a physically exposed box), the authority role, the portal, API, jobs and policy, and SMS/USSD processing. In version 1 a gateway-site agent carries only the native SIM protocol; SMS, USSD and RADMIN keep their existing paths to a full node.

NODE-27. **State and identity.** The agent keeps its node UUID and epoch in local files. It increments the epoch by writing a temporary file, calling fsync, renaming it over the old file and calling fsync on the directory, before it accepts or dials any channel (NL-19). Device keys are in configuration files that only the agent's user can read. The agent fetches the authority's grant public keys over NL-27 at every heartbeat and keeps them in memory only (implemented in stage 27). Apart from configuration changes, the agent writes to storage only at startup. It registers with the authority like any node, usually with reachability `nat`. It projects observations (slot inventory, identity reads, connection events) to the authority with provenance (NODE-17); a bounded memory queue holds them while the authority is unreachable, and the agent reports how many it dropped.

NODE-28. **Owner role in a gateway-site agent.** Running the route state machine inside the gateway-site agent gives one WAN leg between two agents: the line is local and the card leg goes straight to the SIM-side device end. It is a second implementation of the physical path of `NativeRelay`, whose behavior comes from bench evidence: GHSFVT Long Command, ATR hold, PPS and GET RESPONSE repeats. It is checked by a differential trace harness:
- `tools/agent_vectors.py` drives the unchanged Python relay with timed line and bank frames, maintenance ticks, TCP acknowledgement state and scripted authority answers on a fake clock. It stores the frames written to each side, relay events, card trace entries and route end decisions in `agent/vectors/relay`: hand-written scenarios from the bench exchanges and seeded mutations of them.
- The Rust owner core `agent/src/owner.rs` is a pure state machine (frame or tick in, outputs out) and must reproduce every stored vector. `tests/test_agent_vectors.py` fails when the Python relay changes and the vectors were not regenerated; `cargo test` in `agent` then fails until the Rust core follows.
- `agent/src/node_link.rs` ports the Node Link codec, route endpoint, route table and delivery tracker, checked by vectors generated from `goipcore/node_link.py`. `agent/src/link.rs` joins the owner core to its card leg (placement (c), NL-31, NL-34); the relay traces replayed across Node Link between two nodes produce the same outputs as the Python relay with a local bank.
- `agent/src/relay.rs` serves routes for the device listener. A route's bank slot is either local or behind a card leg to the node that holds it (NL-35 to NL-37). Full-stack scenarios of the Python listener and relay give the same log locally and with the line and bank slot on two agents joined by Node Link.
- `agent/src/sockets.rs` and `agent/src/server.rs` give the listener its sockets and accept loop on Linux: device networks, the connection limit, one thread per connection, the shared relay and its route checks. Full-stack scenarios run in real time over loopback TCP give every device the bytes the Python reference wrote to it. `agent/src/datagrams.rs` is the UDP registration path; its vectors come from the unchanged `SimDatagrams`, and they also pass over loopback UDP.
- `agent/src/channel.rs` is the agent's Node Link channel: plain TCP inside a WireGuard tunnel (NL-12), with each peer's node UUID pinned to its tunnel address, dialling by reachability (NL-08), `HELLO`, the duplicate-channel rule and channel liveness. `agent/src/epoch.rs` commits the node epoch before any channel (NL-19). The full-stack scenarios run in real time between two agents joined by such a channel give every device the bytes of the Python reference with a local bank.
- The `opengoip-agent` binary runs the agent from a configuration file. Two agent processes, a gateway site and a SIM site, carry the real-time stack scenarios between them, with the route opened by the gateway agent itself.
- With `authority` set, `agent/src/authority.rs` speaks the authority's control plane (NL-27 version 1: plain HTTP from the node's tunnel address). The authority (`goipcontrol/node_authority.py`, schemas 45 to 48) assigns the route id, raises the generation on every `OPEN` and signs an Ed25519 grant; `agent/src/grant.rs` checks it on the SIM site with the published keys, against vectors signed by `goipcore/node_grant.py`. Cross-site bindings and, since stage 29, the Node Link peers live in the authority; the file keeps the credential table and the bindings with a local bank slot, and the channels follow the authority's peer list while they run (NL-08). Without an authority, the file also plays the authority's part (bindings with shared grant text and accepted card legs) for a lab. Since stage 28 the gateway agent renews the grants of live card legs and sends them as `GRANT`; the SIM agent checks the grant in force at every route check, lets an exchange in progress finish after expiry within the owner's bank silence limit, and closes legs whose grant expired or whose key was revoked (NL-18, NL-22). Since stage 30 two NAT sites reach each other through a public transit node that the binding names and the grant signs (NL-10): the transit node is an agent with an authority and no devices, takes the `OPEN` only from the gateway node with a grant that names it, forwards the route's envelopes between its two channels with `hops` 1, and closes the route at both ends when it loses one of them. The operator names the transit node. Since stage 31 the gateway agent measures each card leg's path with route-level `PING` (NL-23), closes a leg whose RTT and variation reach the binding's limit (schema 47, at most the 2-second GET RESPONSE repeat gap) with `CLOSE(path_degraded)`, and refuses the next `OPEN` while the path stays slow; transit selection by RTT is not implemented. Since stage 32 the authority also keeps each node's WireGuard public key and endpoint (schema 48) and lists them with the peers; the agent writes its WireGuard peers to a file, each allowing only the peer's tunnel address, and a root helper (`opengoip-agent --wireguard-apply`) checks that file against the operator's base configuration and applies it with `wg syncconf`, so the agent still holds no key (NL-12).
- The core covers the physical path only. SoftSIM routes, route planning (attach), retries while the database is unavailable, SMBT32 registration waits and persistence stay with a full node or the authority. In the agent, the authorization answer comes from the signed grant and the authority API, and acknowledgement of the card leg comes from `DELIVERED` (NL-21).

NODE-29. **Conformance.** The specifications define wire behavior; neither implementation does. Shared vectors are generated from `goipcore/node_link.py` (encoding, decoding, fencing outcomes, delivery tracking), taken from `tools/protocol_reference_v0_13` for the native SIM wire, from `goipcontrol/remote_sim_listener.py` for the device listener (the plain TCP reader runs on a virtual clock, so receive gaps and deadlines are part of the vectors), for NODE-28, from the relay traces, and, for the whole device path, from the listener and relay serving a line and a bank slot together on the virtual clock. The Python and Rust test suites both run them, and a change to either implementation requires both to pass. The agent lives in its own crate outside the Python packages; it does not change the portal stack of `AGENTS.md` item 2.

## 9. Migration phases (minimal change to current code)

NODE-21. The phases keep the running single-node install working at every step.

| Phase | Deliverable | Risk |
|---|---|---|
| 0 | Current single server declared authority + node in one process; no wire change | None; definitional |
| 1 | Node UUID and persisted epochs (schema 44); Node Link envelope codec, route endpoint and fencing; relay peer session behind the existing `Session` interface and the card-side delivery adapter; local bindings unaffected. Catalogue rows stay implicitly local until phase 3 stores remote objects | Low; isolated behind an interface the relay already uses |
| 2 | Channel service and listener (analogous to `remote_sim_listener.py`, node-to-node): mutual TLS or WireGuard, HELLO, reachability-based dialling and transit forwarding; relay registration and lifecycle records of peer sessions; route liveness by `PING` | Medium; new transport module and failure handling |
| 3 | Authority federation API: node registration/heartbeat, catalogue projection, authoritative binding/lease/generation, policy and observation projection. Stage 27 delivered registration, heartbeat, grant keys, cross-site bindings with their generations and signed grants (schema 45); the rest is pending | Medium; control-plane surface and scopes |
| 4 | Admission by measured path quality (NODE-14), degraded/refused states, cross-site recovery per NODE-15 | Medium; depends on real-path measurement |
| 5 | Site agent (Rust) as a device end, needs the phase 2 channel: SIM site (bank listener, optional PC/SC, card side) and gateway site (line termination and forwarding to a separate owner), shared vectors (NODE-29). The owner core inside the agent (NODE-28), its Node Link endpoint and the device listener (transports, plain TCP reader, admission, connection loop and UDP registration) and the relay over the owner core, local and with a remote card leg, pass the shared vectors; the TCP accept loop serves devices over real sockets; the agent's channel is plain TCP inside WireGuard, and cross-site routes run between two agents over it | Medium; second implementation of the wire protocols |

## 10. Acceptance scenarios

| ID | Scenario and expected outcome |
|---|---|
| NODE-T01 | A binding whose gateway and SIM source are on the same node opens no inter-node tunnel and behaves exactly as the current in-process relay. |
| NODE-T02 | A cross-site binding forwards complete relay frames A↔B in order; a deliberately re-chunked tunnel is rejected by the T=0 pending-exchange check, not silently accepted. |
| NODE-T03 | A rebind bumps the authority generation; a frame from the old generation arriving late on either peer is dropped, and the old tunnel route is torn down before the new one forwards a frame. |
| NODE-T04 | The data path during an established cross-site session performs no SQL and no authority call per APDU; relay events and diagnostics still appear asynchronously. |
| NODE-T05 | Measured WAN instability on an A→B path drives the binding to a degraded or refused state with a recorded cause; it does not promise local-SIM continuity. |
| NODE-T06 | Inter-node link loss produces one related incident, keeps the last observation stale (not "denied"), and on reconnect opens a new epoch without replaying unknown-outcome exchanges. |
| NODE-T07 | With the authority unreachable, a node keeps serving and recovering its existing local bindings but refuses to create or modify a cross-node binding. |
| NODE-T08 | Observations projected to the authority keep source node, epoch, generation and received_at; an out-of-order or empty-keepalive projection neither rolls back state nor erases a confirmed value. |
| NODE-T09 | No inter-node leg uses traffic obfuscation or DPI-evasion; all legs are standard mutually-authenticated encrypted transport over operator-controlled paths. |
| NODE-T10 | The site agent and the Python implementation pass the same Node Link and native SIM wire vectors; a deliberately altered vector fails in both. |
| NODE-T11 | A restarted site agent uses a higher epoch, writes to storage only at startup, and peers drop frames that carry its previous epoch. |
| NODE-T12 | A SIM-site agent with a local bank produces the same envelopes as the Python card side for the same recorded exchange. |
| NODE-T13 | A GoIP behind a gateway-site agent registers and keeps alive over the LAN with no inbound port at the site; its card exchanges cross the owner node; loss of the agent closes both legs without replaying unknown-outcome exchanges. |
| NODE-T14 | The Rust owner core reproduces every stored relay trace; a changed relay timer or decision in Python changes the vectors, and the stored-vector check fails until both implementations agree. |

## 11. Boundaries

NODE-22. This document specifies topology, the inter-node relay mechanism, federation and the migration path. It does not fix the transport (Section 7), does not add voice/SIP/RTP, and does not claim hardware compatibility. Protocol evidence and limits remain in `NATIVE_SIM_PROTOCOL_SPEC_EN.md`, `SMS_WIRE_PROTOCOL_SPEC_EN.md`, `RADMIN_WIRE_PROTOCOL_SPEC_EN.md` and `COMPATIBILITY_AUDIT_EN.md`. The latency limit in Section 5 is physical and is not closed by any later revision.
