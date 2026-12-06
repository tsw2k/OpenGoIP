# Node Link Protocol Specification (OpenGoIP, inter-node)

Revision 0.1 (design draft). Companion to `DECENTRALIZED_NODE_ARCHITECTURE_EN.md`. Defines the wire protocol between OpenGoIP nodes (data plane) and between a node and the coordinator (control plane). This is a design requirement document; it does not confirm implementation or hardware compatibility.

## 1. Design principle: two layers, device frames untouched

NL-01. The existing SIM protocol already relays device frames by *readdressing*: `goipcore.sim_transport.SignedFrame.relay(destination_id)` rewrites the destination identifier in the header and **keeps the original device signature and payload**. The Node Link protocol follows the same idea across nodes. It defines an **outer envelope** that is node-to-node, and it carries **inner device frames** (`SignedFrame`, `ControlFrame`, `Manager*`) as opaque, unmodified byte strings.

NL-02. Consequences of the two-layer rule:
- The inner device signature (`SignedFrame.digest`, HMAC over key, sequence and wire id) travels end to end. A node never re-signs a device frame and never needs a device's signing key to pass its frames through. The node that owns the relay logic for that device validates the device signature exactly as today.
- The opaque card fragment (`command == 0`) — the actual APDU data of the T=0 exchange — is never parsed, re-chunked or merged by the Node Link layer. One inner frame maps to exactly one `FRAME` envelope (NODE-10: frame transparency).
- The Node Link layer adds only what is missing between nodes: route identity, fencing (generation, epoch), direction, lease, measurement and lifecycle.

NL-03. Magic separation. The outer envelope uses its own `NODE_LINK_MAGIC`, distinct from `DEVICE_MAGIC` and `MANAGER_MAGIC`, so a mis-delivered frame is rejected by namespace, never silently reinterpreted.

## 2. Channel and authentication

NL-04. All Node Link traffic runs inside one mutually-authenticated, confidential, order-preserving channel per node pair: either mutual-TLS TCP, or plain TCP inside a WireGuard tunnel between the sites. Peer authenticity and confidentiality are provided by the channel; the envelope does not add a second encryption or per-frame HMAC layer on top of it. The channel runs over operator-controlled network paths and is openly identifiable; the protocol contains no obfuscation or DPI-evasion (`NODE-20`).

NL-05. One channel per node pair carries many routes, multiplexed by `route_id`. Ordering is preserved per route because the single channel preserves global order. At the target scale (a few concurrent routes) one channel suffices; if head-of-line blocking between routes is observed, a deployment may open one channel per route. This is a transport choice and does not change the envelope.

## 3. Envelope format

NL-06. Every Node Link message is one length-delimited envelope:

```
struct NodeLinkHeader {       // little-endian, 32 bytes
    u32 magic;                // NODE_LINK_MAGIC
    u8  version;              // protocol version, this spec = 1
    u8  type;                 // EnvelopeType (NL-08)
    u8  flags;                // bit0 direction: 0 = toward MODULE, 1 = toward BANK
    u8  reserved;             // zero on send, ignored on receive at v1
    u64 route_id;             // coordinator-assigned route, 0 for session-scoped types
    u32 generation;           // binding generation (fencing)
    u32 epoch;                // originating node session epoch (fencing)
    u32 length;               // payload byte count, 0..MAX_NL_PAYLOAD
}
// followed by `length` bytes of payload
```

NL-07. `MAX_NL_PAYLOAD` is at least `MAX_FRAME` (4096) so any inner device frame fits in one envelope with room for typed-control payloads. A receiver rejects an envelope whose `magic`, `version` or `type` is unknown, or whose `length` exceeds the negotiated maximum, by sending `ERROR` and closing the channel.

## 4. Envelope types

NL-08. Envelope types:

| type | Name | Direction | route_id | Payload |
|---|---|---|---|---|
| 1 | `HELLO` | both, at connect | 0 | node id, version range, features, nonce |
| 2 | `HELLO_ACK` | both | 0 | selected version, features, nonce echo |
| 3 | `OPEN` | initiator → peer | set | route descriptor + lease token (NL-11) |
| 4 | `OPEN_ACK` | peer → initiator | set | accepting node epoch, ready flag |
| 5 | `FRAME` | either | set | one inner device frame, verbatim |
| 6 | `CONTROL` | either | set | one inner `ControlFrame`, verbatim |
| 7 | `RESET` | gateway node → SIM node | set | reset marker + gateway reset timestamp |
| 8 | `ATR` | SIM node → gateway node | set | ATR bytes as produced by the card endpoint |
| 9 | `LEASE` | initiator → peer | set | renewed lease token |
| 10 | `PING` | either | 0 or set | monotonic send timestamp |
| 11 | `PONG` | either | echo | echoed timestamp + responder timestamp |
| 12 | `CLOSE` | either | set | reason code + text (NL-15) |
| 13 | `ERROR` | either | 0 or set | error code + context (NL-16) |

NL-09. `FRAME` and `CONTROL` payloads are the exact output of `SignedFrame.encode()` / `ControlFrame.encode()`. The receiving node feeds the decoded inner frame to its local relay as if it had arrived on a local socket from the device named by the route. The `flags` direction bit selects which local endpoint (module/gateway side or bank/SIM side) receives it; it must agree with the inner frame's `source_role`, or the receiver answers `ERROR` (role mismatch) and does not deliver the frame.

## 5. Route lifecycle and fencing

NL-10. **Who opens.** The coordinator grants a cross-site binding and designates the gateway's node (the MODULE side) as the Node Link initiator. The initiator sends `OPEN` to the SIM source's node (the BANK side). Local bindings (both endpoints on one node) never use Node Link; they stay in the in-process relay.

NL-11. **OPEN payload (route descriptor + lease).**

```
struct RouteDescriptor {      // little-endian
    u8  gateway_node[16];     // node UUID owning the module/gateway line
    u8  gateway_line[16];     // local line UUID
    u32 gateway_wire_id;      // device wire id of the module side
    u8  sim_node[16];         // node UUID owning the SIM source
    u8  sim_source[16];       // local SIM source UUID (bank slot / pcsc / softsim)
    u32 sim_wire_id;          // device wire id of the bank side
    u8  source_kind;          // 1 bank, 2 pcsc, 3 softsim
}
```
The `OPEN` payload is the `RouteDescriptor` followed by a **lease token**: a coordinator-signed statement `{route_id, gateway_node, sim_node, generation, issued_at, not_after}` (NL-19). The SIM node validates the lease token's signature **offline** against the coordinator's published key; it performs no coordinator round trip per `OPEN`. On success it replies `OPEN_ACK` with its session epoch; the route is then live in both directions.

NL-12. **Fencing on every data envelope.** `FRAME`, `CONTROL`, `RESET`, `ATR` carry the route's `generation` and the sender's `epoch`. A receiver drops — and answers `ERROR` (stale) once — any such envelope whose `generation` is older than the route it currently holds, or whose `epoch` is older than the last epoch it accepted for that peer on that route. This is the cross-node mirror of the in-process `valid_pair` / `server_epoch` rule. A rebind increments `generation` at the coordinator; both nodes `CLOSE` the old route before the first envelope of the new generation is delivered. An older channel or worker cannot confirm or mutate the newer operation.

NL-13. **No per-APDU control traffic.** Once `OPEN_ACK` is seen, the data path exchanges only `FRAME`/`CONTROL`/`RESET`/`ATR` and periodic `LEASE`/`PING`. It makes no coordinator call and no database write per APDU; relay events and card diagnostics are written asynchronously at each node, as today (NODE-13).

NL-14. **Endpoint ownership (NODE-11).** Modem-facing timing (reset decision, PPS, ATR hold, GET RESPONSE repeat) stays on the gateway node. Card-facing behaviour (ATR production, IMSI/ICCID read, SoftSIM auth state) stays on the SIM node. `RESET` carries the gateway node's reset decision to the SIM node; `ATR` carries the card's answer back. Neither node makes the other's timing decision across the WAN.

NL-15. **CLOSE.** Either node may `CLOSE` a route with a reason code (normal, rebind, lease expired, policy revoked, transport degraded, gateway loss, SIM loss). `CLOSE` runs the local `end_route` semantics: last network observation kept **stale**, not overwritten with "denied"; no replay of APDU/SMS/USSD with unknown outcome; the next use opens a **new epoch** (`DIST-07`, NODE-15).

NL-16. **ERROR codes.** `unknown_route`, `stale_generation`, `stale_epoch`, `role_mismatch`, `lease_invalid`, `lease_expired`, `unsupported_version`, `overload`, `malformed`. `ERROR` with a route context fails that route only; a session-level `ERROR` (version, malformed header) closes the channel.

## 6. Lease, liveness and latency measurement

NL-17. **Lease renewal.** The initiator sends `LEASE` with a fresh coordinator-signed token before `not_after`. If a valid renewal does not arrive before expiry, the SIM node `CLOSE`s the route with `lease_expired`. This bounds how long a partitioned node can keep forwarding without coordinator authority, without putting the coordinator on the per-APDU path.

NL-18. **PING/PONG and admission.** Nodes exchange `PING`/`PONG` to measure RTT, jitter and loss continuously on the live path. These measurements drive admission and degraded/refused states per `NODE-14`: a route whose measured path cannot meet the active SIM profile's T=0 tolerance is refused or marked degraded with cause. The protocol supplies the measurement; it does not promise a universal RTT limit, and it never promises local-SIM continuity when the path fails.

## 7. Control plane (node ↔ coordinator)

NL-19. The control plane is request/response over HTTPS with mutual TLS; it is not on the per-APDU path. Minimum operations:

| Operation | Purpose |
|---|---|
| `POST /nodes/register`, `POST /nodes/{id}/heartbeat` | Node identity, liveness, feature set |
| `PUT /catalogue/{node}/...` | Inventory projection keyed by `(node_id, local_uuid)` |
| `POST /bindings` | Create/modify a cross-site binding; returns `route_id`, `generation`, signed lease token |
| `POST /bindings/{route}/lease` | Renew the lease token |
| `DELETE /bindings/{route}` | Release; bumps generation |
| `GET /policy/...` | Roaming, activity, scope policy |
| `POST /observations`, `POST /events` | Network observations and events with provenance |

NL-20. The **lease token** is the trust bridge between the planes: the coordinator signs it, the peer node validates it offline, so the data plane never calls the coordinator per `OPEN` or per frame, yet a node cannot forge authority for a route or keep it past `not_after`. Observations and events projected to the coordinator keep `source_adapter`, source node, epoch, generation and `received_at`; a projection never overwrites a confirmed value with an empty keepalive and never rolls back state on out-of-order arrival (NODE-17, `ROAM-T11`).

## 8. State machine (one route, one node)

NL-21. Per route, per node:

```
IDLE --OPEN sent/recv--> OPENING --OPEN_ACK--> LIVE
LIVE --FRAME/CONTROL/RESET/ATR--> LIVE        (generation+epoch checked each envelope)
LIVE --LEASE ok--> LIVE
LIVE --lease expiry | CLOSE | channel loss | stale fence--> CLOSING --> CLOSED(new epoch next time)
any  --ERROR(route)--> CLOSING
```
Channel loss is not a route reset that replays traffic: the route moves to `CLOSED`, and reuse requires a new `OPEN` with a fresh generation/epoch granted by the coordinator.

## 9. Acceptance scenarios

| ID | Scenario and expected outcome |
|---|---|
| NL-T01 | A `FRAME` payload decodes to the identical `SignedFrame` the device sent (same digest, sequence, wire id, body); the Node Link layer alters no inner byte. |
| NL-T02 | An opaque card fragment (`command == 0`) crosses as exactly one `FRAME`; a sender that coalesces or splits inner frames is rejected by the receiver's T=0 pending-exchange check, not accepted. |
| NL-T03 | A rebind increments `generation`; a late `FRAME` at the old generation is dropped with one `ERROR(stale_generation)`, and both nodes `CLOSE` the old route before any new-generation frame is delivered. |
| NL-T04 | During a live route no coordinator call and no DB write occurs per APDU; relay events and diagnostics still appear asynchronously; `LEASE` renews out of band. |
| NL-T05 | An inner frame whose `source_role` disagrees with the envelope direction bit is answered with `ERROR(role_mismatch)` and not delivered. |
| NL-T06 | Lease expiry without renewal closes the route with `lease_expired`; a forged or edited lease token fails offline validation and the `OPEN` is refused with `lease_invalid`. |
| NL-T07 | Channel loss moves the route to `CLOSED`; reuse requires a new `OPEN` with a fresh epoch; no unknown-outcome APDU/SMS is replayed; the last observation stays stale, not denied. |
| NL-T08 | `PING`/`PONG` measurements drive a degraded/refused admission decision with recorded cause when the path cannot meet the profile's T=0 tolerance; no local-SIM continuity is promised. |
| NL-T09 | A frame bearing `DEVICE_MAGIC`/`MANAGER_MAGIC` but not `NODE_LINK_MAGIC` at the channel layer is rejected by namespace; the envelope carries no obfuscation and is openly identifiable. |

## 10. Boundaries

NL-22. This spec fixes the envelope, types, fencing, lease bridge and lifecycle. It intentionally keeps the inner device protocol unchanged and defers the concrete channel choice (mTLS vs WireGuard) to deployment, with the standing constraint of `NODE-20` (no obfuscation, operator-controlled paths). The WAN latency limit of `DECENTRALIZED_NODE_ARCHITECTURE_EN.md` Section 5 is physical and is not closed by this protocol. Inner-frame grammar and limits remain defined in `NATIVE_SIM_PROTOCOL_SPEC_EN.md` and `goipcore/sim_transport.py`.
