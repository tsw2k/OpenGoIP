# Node Link Protocol Specification (OpenGoIP, inter-node)

Revision 0.22 (design draft). Companion to `DECENTRALIZED_NODE_ARCHITECTURE_EN.md`. Defines the wire protocol between OpenGoIP nodes (data plane) and between a node and the authority node (control plane). This is a design requirement document; it does not confirm implementation or hardware compatibility.

Changes from 0.1: connectivity by reachability (public nodes listen, NAT nodes dial out) with transit routing for NAT-to-NAT routes; end-to-end delivery acknowledgement replacing the local TCP acknowledgement; persisted epochs; OPEN-time fencing; route grants validated against endpoints rather than the channel peer; authorization expiry rules for an exchange in progress; RESET and ATR envelope types removed (they are ordinary device frames); corrected header size; explicit trust model; scale-neutral authority role.

Changes from 0.2: the route grant format and its Ed25519 signature over the whole route descriptor (NL-17); key refresh and the signing key choice (NL-18); the control plane over plain HTTP inside WireGuard with source-address identification, and the version 1 operations (NL-27).

Changes from 0.3: when the gateway node renews a grant, how the SIM node checks the grant in force and a renewed one, which exchange may finish after expiry and for how long (NL-22); keys stay published for one grant lifetime after their window, and a revoked key closes live routes at the next check (NL-18).

Changes from 0.5: transit forwarding in detail: how the transit node is named, which `OPEN` it takes, what it forwards and refuses, and how it closes a route when it loses one side (NL-10, NL-25); each end's peers with a transit node (NL-08); the `transit_node` of a binding and an `OPEN` through a transit node that is not public (NL-27).

Changes from 0.7: WireGuard peers from enrollment: each node's WireGuard peer for another node allows exactly that node's tunnel address, the operator enrolls a node's public key and underlay endpoint at the authority, and the peer list carries both (NL-12, NL-27).

Changes from 0.8: transit selection by RTT. A binding lists up to eight transit candidates, and each end holds a channel to every one (NL-08). Each node reports the RTT of its channels with its heartbeat. The authority chooses the transit node of each generation from those reports, keeps the current one within a switch margin, and refuses an `OPEN` when no candidate qualifies (NL-10, NL-23, NL-27).

Changes from 0.9: WireGuard key rotation by a scheduled switch. The operator gives the authority a node's next public key and a switch time; the peer list carries both, for each peer and for the caller itself; every holder of the node's key switches at that time by its own clock, and the node's interface takes the next private key that the operator placed beside its base configuration (NL-12, NL-27).

Changes from 0.10: the channel session policy of the site agent is now normative (NL-38): both sides send `HELLO` at once, a channel is up when each side has the other's `HELLO` and the `HELLO_ACK` of its own nonce, the peer is pinned to its tunnel address, channel `PING`, the silence limit and the drain of a losing duplicate. The reference implementation now holds a transit node's forwarding entries (NL-10), and the Python node carries routes as a transit node (NL-T19).

Changes from 0.11: the WireGuard peers are handed from the process that speaks Node Link to the process that applies them as one peers file in a fixed format, and the two are separate programs: the first holds no WireGuard key and no code that changes the interface (NL-12). The site agent, the Python node and the authority's host write that format, and one applier takes it from each (NL-T20).

Changes from 0.12: a Python node can be the card device end of a route that another node owns. A server's Remote SIM listener runs the node, and its bank slots serve card legs under the rules of NL-34 to NL-37, which the site agent already follows. One node runs one Node Link process: the same node forwards the routes it is transit node for, so an `OPEN` that is not for it as transit node goes to its card device end (NL-10, NL-37, NL-T21).

Changes from 0.13: a Python node can be the owner end of a route whose card is at another node. A GoIP line registered with the server's Remote SIM listener is the gateway line of a binding of that node; the node opens the card leg with the authority's grant, joins it to the line in one relay route with a peer session as bank side, renews the grant, measures the path by route `PING` and closes the leg as NL-37 states for the owner end (NL-22, NL-23, NL-32, NL-34 to NL-37, NL-T22).

Changes from 0.14: an end of a leg keeps a record of it. A Python node, as owner end or as card device end, records each leg from its `OPEN` to its end: who ended it and why, whether the route ended as a lost bank slot, whether a card exchange was open, what the bank had acknowledged and the path's estimate. Rows that an earlier epoch left open close at the next start with an unknown outcome. The relay's events of a peer session name no device and the channel peer's tunnel address (NL-37, NL-39, NL-T23).

Changes from 0.15: the authority joins the two ends' records of a leg. It records each generation it issues with the gateway node's epoch, the transit node and the end of the last grant. A node reports its leg records with the new operation `POST /nodes/{node}/legs`, as the owner end of the route or as its card device end; the authority takes each record or refuses it alone, keeps the first close it hears, and shows, per generation, what is issued, what each end reported and what is missing or unknown (NL-27, NL-40, NL-T24).

Changes from 0.16: the site agent keeps leg records too, in memory, as owner end and as card device end, and reports them to the authority as a Python node does, the last ones as it stops. A node's registration closes, at the authority, the records its earlier processes left open, as `restart` with the outcome unknown; a close that the node reports later replaces that presumed close once (NL-27, NL-39, NL-40, NL-T25).

Changes from 0.17: the administrators' view of the join. The authority's host lists its routes with both ends' node state and the join of each route's newest generation, and its portal shows the list and each route's generations (NL-40).

Changes from 0.18: the authority keeps a generation's records for 30 days after its last grant ended and its ends last reported it closed, then removes the generation with both ends' records at once; a generation with an open record stays (NL-40).

Changes from 0.19: a Python node's administrators read its own leg records in pages, with whether the authority answered each record as it is now, and its portal shows them (NL-39).

Changes from 0.20: a stopping Python node reports its leg records once more after its channels closed and the routes of the legs they ended closed, for at most 15 seconds together (NL-40).

Changes from 0.21: the wire rules of a line leg (placement (b), NL-31). A route endpoint's owner role is separate from its side: the owner end of a line leg sits at the card side and opens toward the line, and the line device end takes the `OPEN` with direction `line`. A grant flag (bit 2) marks a line leg's grant, which holds only toward the line with the gateway node as device end. A transit node takes a line leg's `OPEN` from the SIM node and passes it to the gateway node. Python reference, site agent and shared vectors (NL-32, NL-T26).

## 1. Design principle: two layers, device frames untouched

NL-01. The existing SIM protocol relays device frames by *readdressing*: `goipcore.sim_transport.SignedFrame.relay(destination_id)` rewrites the destination identifier in the header and keeps the original device signature and payload. The card reset from the gateway (`command == 50`) and the card's ATR and APDU fragments (`command == 0`) are all relayed this way today (`send_reset`, `forward_bank_atr`, `forward_physical`). The Node Link protocol follows the same idea across nodes: an **outer envelope** that is node-to-node, carrying **inner device frames** (`SignedFrame`, `ControlFrame`) as opaque, unmodified byte strings.

NL-02. Consequences of the two-layer rule:
- The **ingress node** — the node whose listener received a device frame — validates the device signature with that device's key, exactly as today, before forwarding. A node never re-signs a device frame and never needs another node's device keys.
- The opaque card fragment is never parsed, re-chunked or merged by the Node Link layer. One inner frame maps to exactly one `FRAME` envelope.
- The inner frame is transport-independent. Each node applies the device-side transport codec of *its own* device (`udp`, `udp_rc4`, `tcp_rc4`, legacy TCP limits) when it delivers the frame locally. A bank on `tcp_rc4` and a gateway on `udp` therefore interoperate across nodes without any transport bridging in Node Link.
- The Node Link layer adds only what is missing between nodes: route identity, fencing, direction, delivery acknowledgement, authorization, measurement and lifecycle.

NL-03. Magic separation. The outer envelope uses its own `NODE_LINK_MAGIC`, distinct from `DEVICE_MAGIC` and `MANAGER_MAGIC`, so a mis-delivered frame is rejected by namespace, never silently reinterpreted.

## 2. Roles and trust model

NL-04. **Route owner.** For a cross-site binding, the relay state machine (`NativeRelay` `Route`: reset tracking, GET RESPONSE repeat, PPS, ATR hold, timers, card diagnostics) runs on the **gateway node** in the default placement (NL-31) — the node that owns the module/line. It is the route owner. The **SIM node** runs the card endpoint: the bank listener and admission, SIM identity observation, and — for `pcsc` and `softsim` sources — the card engine presented to the route as a bank-like endpoint. The SIM node forwards; it does not run a second copy of the route state machine.

NL-05. **Authority.** Exactly one node holds the authority role: it owns the binding ledger, assigns `route_id`, increments `generation`, and signs route grants (NL-17). The authority MUST be a public node (NL-08) so that every node can reach it. In a small fleet the authority is simply one of the site nodes; a dedicated authority host is optional. Nothing else in this spec depends on fleet size.

NL-06. **Trust model.** Node Link is a protocol between **mutually trusting nodes of one fleet**. The channel authenticates and encrypts each hop; a transit node (NL-10) sees inner frames in clear inside its process. A signed route grant prevents a node from creating or redirecting a route it was not granted, but it does not protect a route's frames from a malicious fleet node that carries them. Compromise of one fleet node is compromise of the routes that traverse it. Deployments that need to distrust a transit node must avoid transit for those routes.

## 3. Connectivity by reachability

NL-07. Every node has a **reachability** attribute recorded at the authority:
- `public` — the node has a stable address and accepts inbound Node Link channels on a configured listen endpoint;
- `nat` — the node accepts no inbound connections and only dials out.

NL-08. Channel establishment follows reachability, not route roles:
- A `nat` node dials at least one `public` node, its **anchor**, and may dial a second public node for redundancy. It keeps each channel alive with `PING` at an interval below the NAT mapping timeout recorded for its site (`DIST-05`).
- Two `public` nodes may each dial the other. The pair keeps exactly one channel: if two channels exist, both sides keep the channel dialled by the node with the lower node UUID and close the other with session-level `CLOSE(duplicate_channel)`.
- Two `nat` nodes never have a direct channel.
- A node's **peers** are the nodes that share an unreleased binding with it, as gateway or SIM node; the authority lists them with their tunnel addresses and registered listen ports (`GET /nodes/{node}/peers`, NL-27). For a binding through a transit node (NL-10), each end has every transit candidate of the binding as its peer instead of the other end, and each candidate has both ends. A node dials its public peers, accepts channels only from its peers' addresses, and follows the list as it changes: a node that leaves the list loses its channels, and so its routes; a node whose address changes loses the channel from the old address; a node whose listen port changes is dialled there next, and its open channel stays. Two `nat` peers have no channel, so their routes need a transit node (NL-10).

NL-09. **Dialer and OPEN initiator are independent.** Once a channel is up it is symmetric. The gateway node always initiates `OPEN` for its routes (NL-04), whichever side dialled the channel. A NAT gateway node therefore opens routes towards public SIM nodes over its own outbound channel, and a public gateway node opens routes towards a NAT SIM node over the channel that SIM node dialled.

NL-10. **Transit.** A route between two `nat` nodes runs through one `public` **transit node** that holds a channel to both. The authority names the transit node in the route descriptor, so the grant signs it.

**Selection.** The operator lists the binding's transit candidates, one to eight, in order of preference. Each end holds a channel to every candidate (NL-08) and reports that channel's last `PING` round trip with its heartbeat (NL-27). At each `OPEN` the authority chooses the transit node of the new generation among the candidates registered with a listen port:
- A candidate is **measured** when both ends reported a channel to it within the last 120 seconds. Its estimate is the sum of the two round trips, the route RTT through it without forwarding time. A candidate's own reports do not count.
- A measured candidate whose estimate reaches the route's limit (NL-23) is left out.
- The measured candidate with the lowest estimate wins. The transit node of the current generation stays instead while it is measured and its estimate is within the **switch margin** of the best: the larger of 10 ms and a tenth of the best estimate.
- Without a measured candidate, the first unmeasured one in the operator's order wins.
- Without any, the `OPEN` is refused with 409 and uses no generation.

A live route keeps its transit node; a new one applies from the next generation. Route-level `PING` (NL-23) then measures the chosen path end to end. The transit node forwards envelopes for that `route_id` between its two channels using a forwarding entry installed when the `OPEN` passes through it; it does not run the route state machine and makes no fencing decisions on behalf of the endpoints. Version 1 allows at most one transit hop (`hops` field, NL-12). A transit hop adds its own latency to every T=0 exchange and is subject to the same admission rule as a direct path. A transit node without bank slots holds no card device end: it refuses an `OPEN` that is not for it as transit node with `ERROR(unknown_route)`, or `ERROR(malformed)` when its descriptor does not decode. A node with bank slots gives such an `OPEN` to its card device end (NL-37).
- The gateway node sends the route's envelopes to the transit node. The transit node takes an `OPEN` with `hops` 0 whose descriptor names it only from the leg's owner end: the descriptor's `gateway_node` for an `OPEN` toward the card, its `sim_node` for a line leg's `OPEN` toward the line (NL-31), which it passes on to the `gateway_node`; and only with a grant that verifies for it as receiver (NL-17). It then installs or replaces the route's entry, with the generation and the `OPEN`'s epoch, and sends the `OPEN` on to the leg's device end with `hops` 1. It refuses any other such `OPEN` with `ERROR(grant_invalid)`, and one it cannot pass on with `ERROR(unknown_route)`; neither installs an entry.
- With an entry, every envelope of the route from one end goes to the other end with `hops` raised by one. The transit node records the device end's epoch from its `OPEN_ACK`, the `sim_node`'s or, on a line leg, the `gateway_node`'s. An envelope with `hops` already 1 is answered with `ERROR(malformed)` and not forwarded; one from a node that is not an end of the route with `ERROR(unknown_route)`.
- A `CLOSE` or `ERROR` of the entry's generation removes the entry after it is forwarded. An envelope of another generation is forwarded and leaves the entry alone; the ends fence it.
- The SIM node takes a route through a transit node only from that transit node with `hops` 1, and a direct route only from the gateway node with `hops` 0. Any other `OPEN` is refused with `ERROR(grant_invalid)`.

NL-11. Direct NAT traversal (for example WireGuard endpoint discovery between two NAT sites) is out of scope for version 1. If two NAT sites can reach each other through a deployment-level tunnel, the deployment may declare one of them `public` within that tunnel's address space.

## 4. Channel and envelope

NL-12. All Node Link traffic runs inside one mutually-authenticated, confidential, order-preserving channel per node pair: either mutual-TLS TCP, or plain TCP inside a WireGuard tunnel. Peer authenticity and confidentiality are per hop and are provided by the channel; the envelope adds no second encryption layer. Channels run over operator-controlled network paths and are openly identifiable; the protocol contains no obfuscation or DPI-evasion (`NODE-20`).

With WireGuard, a node's identity on a channel and at the authority is its tunnel address, so the WireGuard peer that may send from that address must be that node's key and nothing wider:
- Each node's WireGuard peer for another node has that node's public key and exactly that node's tunnel address as its allowed IPs (`/32`), with the node's underlay endpoint when it has one. A node behind NAT keeps each peer with an endpoint alive with a persistent keepalive below common NAT timeouts.
- A node's WireGuard peers are its Node Link peers (NL-08), from the authority's peer list (NL-27), and the authority's own peer. The authority's host has a peer for every enrolled node with a key.
- The node's interface, its private key and the authority's peer are the operator's base configuration; the peers from the list never replace them. A peer list entry without a key gives no WireGuard peer, and one at the node's own or the authority's tunnel address is not applied.
- The process that applies the peers checks them again before the interface takes them: only peer sections, one `/32` inside the tunnel network each, no key or address twice or already in the base, and a bounded number of peers. A process that speaks Node Link therefore needs no WireGuard key and cannot widen what a peer may send.

A node's WireGuard key changes by a scheduled switch, without a flag day:
- The operator generates the node's next key pair on the node, keeps the next private key there beside the base configuration, readable by root only, and gives the authority the next public key and a switch time at least `KEY_SWITCH_NOTICE_SECONDS` (300 s) and at most 30 days ahead. The next key differs from the current one and names one node. Scheduling again replaces a pending switch; the operator can cancel one; enrolling the node again states its whole identity and drops it.
- Until the switch time the authority lists the node's current key; from then on the next key is the node's key. The peer list gives each peer's key in force with its next key and switch time, and the caller's own (NL-27).
- At the switch time every node with a peer for that node changes the peer's key, the authority's host does the same, and the node's interface takes the next private key, each by its own clock. The process that applies the peers is told which public key the interface must hold now and chooses between the base private key and the next one by that key; it refuses a key it does not hold and changes nothing. After the switch the operator makes the next private key the base one.
- Tunnel addresses do not change, so a channel stalls only from the first holder's switch to the last one's: clock skew plus the time to apply. A channel whose silence limit is longer keeps its routes. A holder that refreshes the peer list less often than the notice switches at its next refresh.

The process that speaks Node Link and the process that applies the WireGuard peers are separate programs, and the peers file is the only thing between them:
- The writer holds no WireGuard key and no code that changes the interface; the applier runs with the right to change it and holds no Node Link code. A node whose peers the operator keeps by hand runs neither part; Node Link needs only a tunnel that pins each node to its own tunnel address.
- The peers file is a WireGuard configuration. An optional first `[Interface]` section holds only `PublicKey`, the public key the interface must hold now, named when the node has a key. Then one `[Peer]` section per peer, in tunnel address order, with `PublicKey` (the key in force by the writer's clock), `AllowedIPs` (the tunnel address as one `/32`), `Endpoint` when the peer has one and, when the writer is behind NAT and the peer has an endpoint, `PersistentKeepalive` of 25 seconds. Comment lines name the file and each peer's node; the applier ignores them.
- The writer replaces the file in one step, so that the applier reads either the old file or the new one, and only when its text changes, so that an applier started on every change does work only then.
- The site agent, the Python node and the authority's host write the same text for the same peers; the reference implementation's output is the conformance vector for the others.

Every message is one length-delimited envelope:

```
struct NodeLinkHeader {       // little-endian, 32 bytes
    u32 magic;                // NODE_LINK_MAGIC
    u8  version;              // this spec = 1
    u8  type;                 // EnvelopeType (NL-13)
    u8  flags;                // bit0 direction: 0 = toward line (gateway), 1 = toward card (SIM); other bits zero
    u8  hops;                 // 0 at the origin; a transit node increments; receiver rejects > 1
    u64 route_id;             // authority-assigned route, 0 for channel-scoped types
    u32 generation;           // binding generation (fencing)
    u32 epoch;                // originating node epoch (fencing, NL-19)
    u32 seq;                  // per route and direction, +1 per FRAME or CONTROL starting at 1; 0 for other types
    u32 length;               // payload bytes, 0..MAX_NL_PAYLOAD
}
// followed by `length` bytes of payload
```

`MAX_NL_PAYLOAD` is at least `MAX_FRAME` (4096). A receiver rejects an envelope with unknown `magic`, `version` or `type`, `hops` above the limit, or `length` above the negotiated maximum, by sending `ERROR(malformed)` and closing the channel.

NL-38. **Channel session.** One TCP connection inside the tunnel is one channel. Its rules:
- **Pinning.** With WireGuard, a node accepts a channel only from the tunnel address of one of its peers (NL-08) and takes that peer's node UUID as the channel's peer; a connection from any other address is closed at once, without a byte. A node holds at most four channels to one peer in any state and closes a fifth connection the same way.
- **Handshake.** Each side sends `HELLO` at once, without waiting for the other, and answers the peer's `HELLO` with `HELLO_ACK`, which selects version 1 and echoes the peer's nonce. The channel is **up** when a side has both the peer's `HELLO` and the `HELLO_ACK` of its own nonce. A `HELLO` that names another node than the one pinned to the address ends the channel without a reply. A version range without version 1 is answered with `ERROR(unsupported_version)`. Any other envelope before the channel is up, a second `HELLO` or `HELLO_ACK`, or a `HELLO_ACK` with another nonce is answered with `ERROR(malformed)`. A channel that is not up within the hello timeout (10 s) closes.
- **Liveness.** An up channel sends a channel-scoped `PING` every ping interval (10 s), which keeps a NAT mapping alive, and answers each channel `PING` with a `PONG` that echoes its timestamp; the `PONG` gives the sender the channel's round trip, which the heartbeat reports (NL-27). A channel closes after the silence limit (30 s) without a byte from the peer. The ping interval is shorter than the silence limit. Route `PING` and `PONG` (NL-23) are route envelopes.
- **Close.** A violation after the handshake, such as a `HELLO`, is answered with a channel-scoped `ERROR` and closes the channel. A channel-scoped `CLOSE` or `ERROR` from the peer closes it without a reply.
- **Duplicates.** When a second channel to a peer comes up, both sides keep the one dialled by the lower node UUID (NL-08); of two channels dialled by the same node, the newer one. The side that finds its new channel losing sends `CLOSE(duplicate_channel)` on it; the side whose old channel loses sends `CLOSE(duplicate_channel)` on the old one. The losing channel stays open for reading until the peer's `CLOSE` or the end of the stream, at most the hello timeout, so that route envelopes the peer sent on it before it learned of the winner are still delivered; their order relative to the winner's is not guaranteed. A route hears of no loss while one of a peer's channels carries its envelopes; when the channel that carries them closes, every route through that peer ends before an envelope of a new channel is taken (NL-28).
- **Dialling.** A node dials each peer with a listen port from its own tunnel address while it has no channel to that peer, and pauses between attempts (5 s). A peer that leaves the list loses its channels; one whose address changes loses the channels from the old address; one whose listen port changes is dialled there next, and its open channel stays.
- **Back-pressure.** A node refuses to queue an envelope on a channel that holds more than 1 MiB of unsent bytes; the route treats the refusal as an envelope it cannot send.

The timers are deployment settings within these relations; the values given are the defaults of both implementations.

## 5. Envelope types

NL-13. Version 1 types:

| type | Name | Scope | Payload |
|---|---|---|---|
| 1 | `HELLO` | channel | node UUID, reachability, version range, features, nonce |
| 2 | `HELLO_ACK` | channel | selected version, features, nonce echo |
| 3 | `OPEN` | route | route descriptor + signed route grant (NL-16) |
| 4 | `OPEN_ACK` | route | delivery mode: 0 unknown, 1 reported (NL-21); the header carries the accepting node epoch |
| 5 | `FRAME` | route | one inner `SignedFrame`, verbatim |
| 6 | `CONTROL` | route | one inner `ControlFrame` the route owner addresses to the remote device, verbatim |
| 7 | `DELIVERED` | route | cumulative delivered inner-byte offset, or unknown (NL-20) |
| 8 | `GRANT` | route | renewed signed route grant |
| 9 | `PING` | channel or route | sender monotonic timestamp |
| 10 | `PONG` | echo | echoed timestamp |
| 11 | `CLOSE` | channel or route | reason code + text (NL-24) |
| 12 | `ERROR` | channel or route | error code + context (NL-25) |

NL-14. **FRAME.** The payload is the exact output of `SignedFrame.encode()`. The direction bit MUST agree with the inner `source_role`: frames with role `MODULE` travel toward the card, frames with role `BANK` toward the line. Otherwise the receiver does not deliver the frame and closes the route with `ERROR(role_mismatch)`: skipping one frame of an ordered card exchange would corrupt the exchange. `FRAME` and `CONTROL` carry `seq` equal to the previous value plus one; a gap or a repeat closes the route with `ERROR(sequence_gap)` for the same reason. The receiver delivers the frame to its local device with `frame.relay(local_wire_id)` and the device's own transport codec.

NL-15. **CONTROL.** `ControlFrame` has a recipient and no source role, so the role rule of NL-14 does not apply. Most controls (90, 91, 40) go from the route owner to its *local* line and never cross Node Link. `CONTROL` carries only controls the route owner addresses to the **remote** device; the direction bit names that device's side, and the receiver rewrites the recipient to its local wire id before delivery. A `CONTROL` whose direction points at the sender's own side is rejected with `ERROR(role_mismatch)`.

## 6. Route lifecycle, grants and fencing

NL-16. **OPEN.** The gateway node sends `OPEN` towards the SIM node, directly or through the transit node named in the grant. Payload:

```
struct RouteDescriptor {      // little-endian
    u8  gateway_node[16];     // node UUID owning the line
    u8  gateway_line[16];     // local line UUID
    u32 gateway_wire_id;      // module-side device wire id
    u8  sim_node[16];         // node UUID owning the SIM source
    u8  sim_source[16];       // local SIM source UUID (bank slot / pcsc / softsim)
    u32 sim_wire_id;          // bank-side device wire id
    u8  source_kind;          // 1 bank, 2 pcsc, 3 softsim
    u8  transit_node[16];     // all zero for a direct route
}
```
followed by the signed route grant (NL-17).

NL-17. **Route grant.** The authority signs each grant with Ed25519. The grant is binary and little-endian:

```
struct RouteGrant {           // 102 bytes
    u8  version;              // 1
    u8  key_id[8];            // first 8 bytes of SHA-256 of the signing public key
    u64 route_id;
    u32 generation;
    i64 issued_at;            // Unix seconds
    i64 not_after;            // Unix seconds
    u8  flags;                // bit 0: GHSFVT Long Command; bit 1: bank ATR required (NL-36);
                              // bit 2: line leg (NL-31); others zero
    u8  signature[64];        // Ed25519
}
```

The signature covers the ASCII text `OpenGoIP Node Link grant 1`, one zero byte, the route descriptor of the `OPEN` (NL-16) and the grant bytes before the signature. The descriptor is signed whole, so a grant names both nodes, the transit node, the line, the SIM source and both wire ids: a gateway node cannot reuse it for another bank slot of the same SIM node. Every node validates grants **offline** against the authority's published grant keys (NL-18); there is no authority round trip per `OPEN` or per frame. Validation checks:
- the version, and that the flags hold no unknown bit;
- that `key_id` names a published key whose window contains `issued_at`;
- the signature, in the strict form that refuses non-canonical encodings;
- that `route_id` and `generation` equal those of the `OPEN` header;
- that `issued_at` is at most 300 seconds ahead of the node's clock and `not_after` is later than it;
- that the grant's line leg bit matches the `OPEN`: set for an `OPEN` toward the line, clear toward the card (refused as `leg`);
- that the receiving node is the leg's device end, the descriptor's `sim_node` toward the card and its `gateway_node` toward the line (or its `transit_node`).

The check is against the **endpoints named in the grant, not the channel peer**, because with transit the channel peer is legitimately a third node. A transit node installs its forwarding entry only for a valid grant that names it. Nodes need clocks within a few seconds of the authority (NTP).

NL-18. **Grant keys.** The authority publishes its current and next grant public keys with validity windows through the control plane (NL-27). A node refreshes the list at every heartbeat and accepts grants under any key on its latest list whose window contains the grant's `issued_at`, which allows rotation without a flag day. The authority signs with the newest key whose window contains the present. Revoking a key takes it off the list and ends acceptance of new grants under it; live routes under a revoked key are closed with `CLOSE(grant_revoked)`. A key that is not revoked stays on the list until one grant lifetime after its window ends, so that a grant it signed near the end of its window stays verifiable until it expires. The SIM node checks the grant in force of every live route against its latest list at each route check (`ROUTE_CHECK_INTERVAL_SECONDS`, 2 s); a grant whose key has left the list closes the route with `CLOSE(grant_revoked)`, even during an exchange.

NL-19. **Epoch.** Each node keeps a persisted, strictly increasing `u32` epoch. On every process start, the node increments it and commits it durably **before** it accepts or dials any channel. An epoch is never reused. `generation` is likewise persisted and strictly increasing per route at the authority. This prevents a restarted node from reusing an epoch that a late frame could match (`ARCHITECTURE_EN.md`: a restart does not give an old event the right to confirm a new operation).

NL-20. **Fencing.** The SIM node, and the gateway node on `OPEN_ACK`, record the highest `generation` and peer `epoch` per `route_id`.
- `OPEN` is refused with `ERROR(stale_generation)` when its `generation` is not greater than the highest recorded for that `route_id`, even if its grant is still within `not_after`.
- Data envelopes (`FRAME`, `CONTROL`, `DELIVERED`) are dropped, with one `ERROR(stale_generation|stale_epoch)`, when their `generation` or `epoch` is older than the live route's.
- A rebind closes the old route on both endpoints before the first envelope of the new generation is delivered.
This is the cross-node form of the in-process `valid_pair` and `server_epoch` rules.

## 7. Delivery acknowledgement

NL-21. The relay's timing decisions rely on knowing whether the device has received a frame: `Session.tcp_acknowledged(end_offset)` checks, through the kernel's unacknowledged-byte count, whether TCP has acknowledged the frame ending at `end_offset`; reset repeats and GET RESPONSE repeats wait on it. Across Node Link a local TCP acknowledgement only proves arrival at the next node. Therefore:
- The node that delivers frames to the device sends `DELIVERED` carrying the cumulative count of **inner-frame bytes** (before device-side transport encoding) that the device's TCP has acknowledged, as a contiguous prefix of the route's frames in that direction.
- When it cannot know (UDP device, or a platform without the kernel counter), it sends `DELIVERED` with the unknown flag; the remote side's `tcp_acknowledged` then returns `None`, exactly as the local implementation already does on such platforms.
- The relay peer session on the route owner counts inner-frame bytes for `end_offset`, so `tcp_acknowledged(end_offset)` keeps its current meaning end to end.

## 8. Authorization, timers and latency

NL-22. **Grant renewal and expiry during an exchange.** The gateway node asks the authority to renew the grant of each live route (`POST /bindings/{route}/grant`, NL-27) once half of the time from receipt to `not_after` has passed, and sends the renewed grant as `GRANT`. It retries a failed call after 5 seconds; after a refusal it stops renewing that generation and lets the grant expire. The SIM node checks a `GRANT` as it checks the grant of an `OPEN` (NL-17) and also requires the same profile flags. A valid one replaces the grant in force. Any other fails the route with `ERROR(grant_expired)` for an expired grant or `ERROR(grant_invalid)` otherwise. The SIM node checks the grant in force at each route check (NL-18), so it notices expiry within that interval. On expiry without renewal:
- no new card exchange starts on the route. A reset, or a command when no exchange is in progress, closes the route with `CLOSE(grant_expired)` and does not reach the bank;
- an exchange already in progress may complete. That is a reset awaiting its ATR, a command awaiting procedure bytes, data or status, or the GET RESPONSE that a `61xx` or `9Fxx` status calls for. The bound is `BANK_RESPONSE_SILENCE_SECONDS` (35 s), the route owner's own limit for a bank that does not answer;
- the SIM node closes the route with `CLOSE(grant_expired)` when the exchange completes or at that bound. Any exchange still open at close has an **unknown outcome** and is not replayed (`DIST-07`). A route in this state takes no `GRANT`.

NL-23. **Measurement and admission.** `PING`/`PONG` on a route travels end to end, including through a transit node, and measures the route RTT on the sender's monotonic clock. Version 1 reports RTT, RTT variation and loss; it does not claim one-way delay, which would need synchronized clocks. The relay timers run on the route owner and now include path RTT: `GET_RESPONSE_REPEAT_GAP_SECONDS` (2 s) and `BANK_RESET_REPEAT_GAP_SECONDS` (5 s) are the tightest. Admission must refuse or degrade a route whose measured RTT and variation would make these timers fire before a normal response can arrive, and must respect the modem/card T=0 tolerance of the active profile. No universal RTT limit is set without evidence (`DIST-06`).
- The route owner sends a route `PING` on each live leg every second, from the `OPEN_ACK` on. Its payload is the owner's monotonic time in nanoseconds, which the other end echoes in `PONG`; a transit node forwards both like any envelope of the route. A `PONG` with a stamp the owner did not send gives no sample.
- Each `PONG` gives an RTT sample, smoothed as RFC 6298 smooths TCP's: the first sample R sets SRTT = R and RTTVAR = R/2; each later one sets RTTVAR = 3/4 RTTVAR + 1/4 |SRTT - R|, then SRTT = 7/8 SRTT + 1/8 R. A `PING` without a `PONG` within the route's limit counts as lost and as a sample of its age at that moment; its late `PONG` gives no second sample. Over an ordered TCP channel loss shows as delay, so this is what loss means for a route.
- A route's limit is its binding's `rtt_limit_ms` (1 to 2000), which states the T=0 tolerance of the profile's modem and card, and at most the **ceiling** of 2000 ms, `GET_RESPONSE_REPEAT_GAP_SECONDS`. A binding without a limit gets the ceiling. The ceiling follows from the relay's own timer; it is not a measured modem or card tolerance. `BANK_RESET_REPEAT_GAP_SECONDS` lies above it.
- Once a route has three samples and SRTT + 4·RTTVAR reaches its limit, the owner closes it with `CLOSE(path_degraded)` and ends it as on a lost bank slot. It records the cause, `rtt`, or `unanswered` when a lost `PING` gave the last sample, with SRTT, RTTVAR, the samples, the lost `PING`s and the limit.
- Before it asks the authority for a generation, the gateway node refuses a route's next `OPEN` for one channel `PING` interval (10 s) after the route degraded, and while the last channel `PING` to every reachable next hop took as long as the route's limit or longer. The next hops are the SIM node of a direct binding, or the transit candidates. A refused `OPEN` uses no generation. Through a transit node the gateway node sees its own hop only. The authority's selection (NL-10) adds the SIM node's hop from its reports, and the route's own `PING`s measure the whole path once it is open.

NL-24. **Head-of-line blocking.** TCP blocks a route behind its own lost segments: a retransmission delays every following APDU of that route, and a long delay can make the modem reset the card. A separate channel per route removes blocking *between* routes but not this blocking *within* a route. The only mitigation in version 1 is admission by measured loss and RTT (NL-23). A datagram transport with per-route ordering is a possible later revision; it is not specified here.

## 9. Close and errors

NL-25. **CLOSE reasons:** `normal`, `rebind`, `grant_expired`, `grant_revoked`, `policy_revoked`, `path_degraded`, `line_lost`, `card_lost`, `peer_restarted`, `duplicate_channel` (channel scope). A route owner whose measured path reached its limit closes with `path_degraded` (NL-23); the other end frees the bank slot and keeps it connected. A route endpoint that receives an envelope of a newer generation closes with `rebind`; one that receives a newer peer epoch closes with `peer_restarted`. A route `CLOSE` runs the local `end_route` semantics: the last network observation stays **stale**, not "denied"; no APDU/SMS/USSD with unknown outcome is replayed; the next use needs a new `OPEN` with a new generation (`DIST-07`, NODE-15). A transit node that loses either channel, or cannot pass an envelope of the route on, closes the route at both ends and removes its entry: `CLOSE(card_lost)` toward the gateway node and `CLOSE(line_lost)` toward the SIM node. Each carries the route's generation and the epoch that the other end last sent, the gateway node's from the `OPEN` and the SIM node's from the `OPEN_ACK` (the transit node's own before the `OPEN_ACK`), so that each end's fencing takes it as its peer's close.

NL-26. **ERROR codes:** `unknown_route`, `stale_generation`, `stale_epoch`, `role_mismatch`, `grant_invalid`, `grant_expired`, `unsupported_version`, `overload`, `malformed`, `sequence_gap`. A route-scoped `ERROR` fails that route only; a channel-scoped `ERROR` closes the channel. A dropped envelope is reported with one `ERROR` per code and route. `CLOSE` and `ERROR` never get a reply, so two nodes cannot exchange errors without end; an `ERROR` that answers an `OPEN` closes the pending route on the gateway node.

## 10. Control plane (node ↔ authority)

NL-27. Nodes call the authority over the same kind of channel as Node Link (NL-12): HTTPS with mutual TLS, or plain HTTP/1.1 to the authority's tunnel address inside WireGuard. Because the authority is public (NL-05), this works for NAT nodes as well. With WireGuard the authority identifies the calling node by its source tunnel address, which the authority pins to the node UUID when the operator enrolls the node, as channels pin their peers. A call from an address that is not enrolled, or whose path names another node, is refused with status 403. Requests and replies are JSON objects; UUIDs are canonical text, binary values are lowercase hexadecimal, and times are Unix seconds. An error reply is `{"error": text}` with status 400, 403, 404, 409, 413 or 415.

Version 1 operations, under the prefix `/node-link/v1`:

| Operation | Caller | Purpose |
|---|---|---|
| `POST /nodes/{node}/register` | the node | Body `epoch`, `listen_port` (or null for a NAT node), `features`. Records the process start; refused with 409 when `epoch` is lower than the registered one. It closes the node's open leg records of lower epochs as `restart` (NL-40). |
| `POST /nodes/{node}/heartbeat` | the node | Body `epoch` and `channels`. Refused with 409 unless `epoch` is the registered one, which tells an old process that a newer one replaced it. `channels` lists at most 256 active channels as `{node, rtt_us}`: the last channel `PING` round trip in microseconds, 0 to 60 000 000. The list replaces the node's previous report; a registration clears it (NL-10). Channels to the node itself or to nodes that are not enrolled are left out. |
| `GET /grant-keys` | any enrolled node | `keys`: `key_id`, `public_key`, `not_before`, `not_after` of each unrevoked key whose window has not ended. |
| `GET /nodes/{node}/bindings` | the gateway node | `bindings`: the node's unreleased cross-site bindings with `route_id`, `name`, the route descriptor fields (`gateway_line`, `gateway_wire_id`, `sim_node`, `sim_source`, `sim_wire_id`, `source_kind`, `transit_node`, null for a direct binding), `transit_candidates` in the operator's order (empty for a direct binding; `transit_node` is one of them, that of the current generation, or the first before any `OPEN`), the profile flags `ghsfvt_long` and `require_bank_atr`, and `rtt_limit_ms`, null for the ceiling (NL-23). |
| `POST /bindings/{route}/open` | the route's gateway node | Body `epoch`, which must be the registered one. Chooses the transit node of the new generation (NL-10), raises the route's `generation` by one, durably, and returns `route_id`, `generation`, `not_after`, `transit_node` (null for a direct binding) and the signed `grant`. Refused with 409, using no generation, when no candidate is registered with a listen port or none is under the route's limit. |
| `POST /bindings/{route}/grant` | the route's gateway node | Body `epoch` and `generation`, which must be the current one. Returns a renewed grant for the same generation and its `transit_node` (NL-22). |
| `POST /nodes/{node}/legs` | the node | Body `epoch`, which must be the registered one, and `legs`: 1 to 32 leg records (NL-39) with `role`, `epoch` (the record's, which may be an earlier one), `route_id`, `generation`, `peer_node`, `delivery`, `opened_at`, `live_at`, `closed_at`, `closed_by`, `close_reason`, `bank_lost`, `exchange_open`, `observed` and `path` (`rtt_us`, `rttvar_us`, `samples`, `lost`, or null). Returns `accepted` and `refused`, the list of `{index, error}` of the records the authority does not take: one of a wrong form, of a route that is not a binding, of a role whose end of the binding is another node, of a generation not yet issued, or of an epoch above the registered one. A record the authority has keeps its first close, unless that close was the authority's presumed `restart`; a later report only fills in what it lacked (NL-40). |
| `GET /nodes/{node}/peers` | the node | `peers`: each other node that shares an unreleased binding with the caller, as gateway or SIM node, or each transit candidate of the binding in place of the other end, and both ends of each binding that lists the caller as a transit candidate; with `node`, its tunnel `address`, its registered listen `port` (null for a NAT node or one that has not registered yet) (NL-08), and its WireGuard `wg_public_key` (base64, as `wg` prints it) and underlay `wg_endpoint` (`host:port`), each null when the operator enrolled none; an endpoint comes only with a key (NL-12). `wg_public_key` is the key in force at the authority's clock; `wg_next_key` and `wg_switch_at` give a scheduled switch, both null without one, and a next key comes only with a key. The reply also gives the caller's own `wg_public_key`, `wg_next_key` and `wg_switch_at` beside `peers`, by the same rules. |
| `PUT /catalogue/{node}/...` | the node | Inventory projection keyed by `(node_id, local_uuid)`. Not in version 1. |
| `GET /policy/...` | any node | Roaming, activity and scope policy. Not in version 1. |
| `POST /observations`, `POST /events` | any node | Network observations and events with provenance. Not in version 1. |

The operator enrolls nodes with their tunnel address and, for WireGuard, their public key and, for a node that others reach directly, its underlay endpoint; a key names one node, and enrolling a node again states its whole identity. The operator schedules a node's next WireGuard key with its switch time, or cancels a scheduled switch (NL-12). The operator also creates and releases bindings, lists the transit candidates of a binding between two NAT nodes, and adds grant keys through the authority's administration commands, not over the node control plane. Creating a binding assigns its `route_id`; releasing it raises its generation, so no grant issued before the release can open it again.

Authority-initiated actions (revoke, rebind) reach a node as Node Link `CLOSE` on the channel that node already holds; the authority never needs to dial a NAT node. Projected observations keep `source_adapter`, source node, epoch, generation and `received_at`; a projection never overwrites a confirmed value with an empty keepalive and never rolls back state on out-of-order arrival (NODE-17, `ROAM-T11`).

## 11. State machine (one route, one endpoint)

NL-28.

```
IDLE    --OPEN sent / valid OPEN received-->         OPENING
OPENING --OPEN_ACK-->                                LIVE
LIVE    --FRAME / CONTROL / DELIVERED-->             LIVE   (generation and epoch checked on each)
LIVE    --GRANT valid-->                             LIVE
LIVE    --grant expiry, no exchange in progress-->   CLOSED (grant_expired)
LIVE    --grant expiry-->                            DRAINING (no new exchange; in-progress exchange bounded)
LIVE    --GRANT invalid | key revoked-->             CLOSED (ERROR grant_invalid | CLOSE grant_revoked)
DRAINING--GRANT-->                                   DRAINING (ignored)
DRAINING--exchange done | bound reached-->           CLOSED
LIVE    --CLOSE | channel loss | stale fence | ERROR(route)--> CLOSED
CLOSED  --new OPEN with a higher generation-->       OPENING
```
Channel loss never replays traffic: the route closes, and reuse requires a new grant and `OPEN`.

## 12. Acceptance scenarios

| ID | Scenario and expected outcome |
|---|---|
| NL-T01 | A `FRAME` payload decodes to the identical `SignedFrame` the device sent; Node Link alters no inner byte. A bank on `tcp_rc4` and a gateway on `udp` exchange frames across nodes, each node applying its own device codec. |
| NL-T02 | A card fragment crosses as exactly one `FRAME`; a sender that coalesces or splits inner frames is detected by the T=0 pending-exchange check, not accepted. |
| NL-T03 | A NAT gateway node and a public SIM node: the NAT node dials, the gateway node sends `OPEN` over that channel, and the route goes live. With the roles reversed, the public gateway node sends `OPEN` over the channel the NAT SIM node dialled. |
| NL-T04 | Two NAT nodes: the route goes through the transit node named in the grant; the transit node forwards only for a grant that names it; `hops` above 1 is rejected. |
| NL-T05 | Two public nodes dial each other at once; both keep the channel dialled by the lower node UUID and close the other with `duplicate_channel`. |
| NL-T06 | A late `FRAME` at an old generation is dropped with one `ERROR(stale_generation)`; an `OPEN` whose generation is not higher than the recorded one is refused even with an unexpired grant. |
| NL-T07 | A node restarted between two frames uses a higher persisted epoch; a frame carrying its previous epoch is dropped. |
| NL-T08 | A grant with edited endpoints, a wrong `sim_node`, an expired `not_after` or an unpublished key is refused with `grant_invalid`/`grant_expired`; a grant signed by the published next key is accepted after rotation. |
| NL-T09 | `DELIVERED` makes the route owner's `tcp_acknowledged` true only after the remote device's TCP acknowledged the frame; for a UDP device it returns `None`; reset and GET RESPONSE repeats behave as with a local bank. |
| NL-T10 | Grant expiry during an APDU exchange moves the route to `DRAINING`; the exchange may finish within the profile bound; an exchange cut by the close is recorded as unknown outcome and not replayed. |
| NL-T11 | Measured RTT and variation that would trigger the 2 s GET RESPONSE repeat before a normal reply, or reach the binding's lower `rtt_limit_ms`, lead to a degraded route (`CLOSE(path_degraded)`) with recorded cause, directly and through a transit node; the route's next `OPEN` is refused without using a generation while the path stays slow, and admitted once it recovers. |
| NL-T12 | A `CONTROL` directed at the sender's own side, or a `FRAME` whose role contradicts the direction bit, is answered with `ERROR(role_mismatch)` and not delivered. |
| NL-T13 | Revoking a binding at the authority reaches a NAT node as `CLOSE` over its existing channel. |
| NL-T14 | No channel uses obfuscation or DPI-evasion; envelopes are identifiable by `NODE_LINK_MAGIC`; all legs are standard mutually-authenticated encrypted transport over operator-controlled paths. |
| NL-T15 | With an authority, a node holds channels only with the peers the authority lists. Releasing the last binding between two nodes closes their channel; a peer that registers a new listen port is dialled there without losing its open channel. |
| NL-T16 | Through a transit node, a card exchange between two NAT nodes reaches each device byte for byte. When the transit node loses the SIM node, the gateway node closes the route as on a lost bank slot and keeps its channel to the transit node; when it loses the gateway node, the SIM node frees the bank slot and keeps it connected. |
| NL-T17 | A binding between two NAT nodes with two transit candidates: the authority names the candidate with the lower reported RTT sum, before the operator's order, and the route runs through it. When it stops, the route's next generation runs through the other candidate without a release. A candidate over the route's limit is left out; an `OPEN` with no candidate left is refused without using a generation. |
| NL-T18 | A node's WireGuard key switch: before the switch time its peers and the authority's host hold its current key and its interface the base private key; from the switch time they hold the next key and its interface the next private key, with no change to tunnel addresses. A public key the interface does not hold, or a next private key readable by others, is refused without changing the interface. |
| NL-T19 | A Python node and a site agent hold one channel between them: each answers the other's `PING`, and when both dial, both keep the channel the lower node UUID dialled. Two NAT site agents carry a card exchange byte for byte through a Python transit node that checks the authority's grant; when it loses either site it closes the route at the other, and after a restart with a higher epoch it carries the route's next generation. |
| NL-T20 | The site agent, the Python transit node and the authority's host each write a peers file that the separate applier accepts and applies; the same peers give the same file text from the reference and from the agent; the agent process contains no code that changes the interface. |
| NL-T21 | A bank slot registered with a server's Remote SIM listener serves, through that server's Python node, the card leg of a route that a gateway site agent owns: the card exchange crosses byte for byte; the leg closes with `card_lost` when the slot disconnects and with `normal` when a new registration replaces it; a revoked grant key ends it at the Python node; when the owner's channel ends, the slot stays registered for the next `OPEN`. |
| NL-T22 | A GoIP line registered with a server's Remote SIM listener uses, through that server's Python node as owner end, the bank slot of a SIM site agent: the card exchange crosses byte for byte; the owner closes the route without a bank loss when the line leaves, and as a lost bank slot when the slot disconnects or the channel ends; a replaced slot ends the leg normally and the next generation opens; three route `PING`s measure the path under the binding's limit; the grant is renewed at half its life with the generation kept; after a release no `OPEN` follows. Every scenario of the stack vectors that a remote leg can express gives the local relay's log when the Python owner end and the Python card device end carry it. |
| NL-T23 | A Python node records every leg it holds, as owner end and as card device end, under the route's id and generation, with who ended it and why: the owner's records show the line leaving, a lost bank slot, a replaced slot, a lost channel and the path's estimate; the card device end's records show the owner's close, a slot that disconnects or is replaced, a revoked grant and a lost channel. A record that an earlier epoch left open closes at the next start with an unknown outcome. The relay's events of a peer session name no device and the SIM site's tunnel address. |
| NL-T24 | The authority records each generation it issues and each renewal of its grant. A node's report of its leg records is taken record by record: a record of a route that is not a binding, of the other end's role, of a generation not issued or of a later epoch is refused alone, and a record of the wrong form too. A reported close stays when a later report names another. The join of a route shows each generation with its issue record and both ends' records, the latest epoch's of each end, and finds a missing end, an open record and an unknown outcome. A Python owner end's and a Python card device end's records reach the authority while their legs run, and a change after a report goes again. |
| NL-T25 | The site agent records every leg it holds, as owner end and as card device end, with who ended it and why: the line leaving, a lost or replaced bank slot, a degraded path, a lost channel, a renewal that does not verify, an expired or revoked grant, a refused `OPEN`; at the owner end whether the bank slot was lost and the path's estimate, at both ends whether a card exchange was open. The first cause stays. Its records reach the authority while its legs run and when it stops, and the authority checks every answer. Between two site agents and between a site agent and a Python node, as owner end or as card device end, the authority joins both ends' records of each generation; a site agent that stopped with a leg open has that record closed as `restart` at its next registration. |
| NL-T26 | A line leg (placement (b)): the owner end opens toward the line and the line device end answers; frames keep their device roles, the owner sends controls and renewals and takes `DELIVERED`, the line device end refuses to send either; an `OPEN` is taken only as the end it goes toward and its `OPEN_ACK` only from that side. A line leg's grant holds only toward the line at the gateway node or the transit node, a card leg's only toward the card. A transit node takes a line leg's `OPEN` only from the SIM node, passes it to the gateway node, and closes both ends in the other end's epoch. The Python reference and the site agent agree on every step (shared vectors, fuzzed line legs included). |

## 13. Owner end and device end

NL-30. Every route has one **owner end**, which runs the route state machine, and **device ends**, which attach one device each and forward its frames. A *leg* connects the owner end to one device end, and each leg is one Node Link route with its own `route_id`, generation and grant. The direction bit keeps its device meaning: toward the line or toward the card. The rules that earlier sections state for the gateway node apply to the owner end, and the rules for the SIM node apply to any device end:
- `OPEN`, `GRANT` and `CONTROL` travel from the owner end to a device end;
- `OPEN_ACK` and `DELIVERED` travel from a device end to the owner end;
- `FRAME` travels in both directions under the role rule of NL-14.

NL-31. Placements:
- **(a) Owner with the line** (default of revision 0.2): the gateway node is the owner end and holds the GoIP line locally; one leg goes to the card device end.
- **(b) Separate owner:** a site agent next to the GoIP is the line device end (`DECENTRALIZED_NODE_ARCHITECTURE_EN.md` NODE-24). The owner node holds a line leg to that agent and a card leg to the SIM side, and joins them in one relay route with a peer session for each side. On the line leg, `CONTROL` carries the controls that the owner addresses to the GoIP (for example 90, 91, 40); the line device end rewrites the recipient to the GoIP's local wire id. `DELIVERED` from the line device end keeps the owner's `tcp_acknowledged` checks for the line valid, as NL-21 does for the card.
- **(c) Owner in the gateway-site agent** (architecture item NODE-28): the agent holds the GoIP line locally and is the owner end; its card leg goes directly to the SIM-side device end, so an exchange crosses one WAN leg. `DELIVERED` from the card device end gives the owner core its acknowledgement state.
- A route never has two owner ends.

NL-32. The phase 1 code (`goipcore/node_link.py`) implemented placement (a): its LINE endpoint was the owner end. Since revision 0.22 a route endpoint's owner role is separate from its side (`RouteEndpoint.owner`): the owner end opens the leg, sends `CONTROL` and `GRANT`, and takes `OPEN_ACK` and `DELIVERED`, whatever its side; frames follow the side (NL-14). The owner end of a line leg opens it toward the line (`RouteTable.open(..., toward=LINE)`) and sits at its card side: it sends the bank's frames and the controls it addresses to the GoIP, and takes the line's frames and the line device end's `DELIVERED`. The line device end takes the `OPEN` with direction `line` (`RouteTable.accept(..., side=LINE)`); an `OPEN` is taken only as the end it goes toward. A line leg's descriptor is the route's own, so the grant names the line and the bank slot, and its `sim_node` is the owner end; the grant's line leg bit (NL-17) keeps a line leg's grant from opening a card leg and the other way round. The site agent follows the same rules (`agent/src/node_link.rs`, `agent/src/grant.rs`, its transit node in `agent/src/relay.rs`), checked by the shared vectors. The ends of placement (b) — the line device end in the site agent, the owner with two legs, the authority's bindings with an owner node — are not implemented yet; a card device end refuses an `OPEN` toward the line. Placement (c) uses the agent's owner core (`agent/src/owner.rs`) and the agent's own Node Link endpoint; its card device end is a SIM site agent or a Python node whose Remote SIM listener holds the bank slot (`goipcontrol/node_card.py`). A Python node with a Remote SIM listener implements placement (a) in `goipcontrol/node_owner.py`: the line registered with its listener and a `RelayPeerSession` for the card leg form one relay route, and the relay's own timers, repeats and reports run on it as on a local route. Its card device end is a SIM site agent or another Python node.

NL-33. **Conformance.** Every implementation of an owner end or a device end, including the Rust site agent, must pass the shared vectors of architecture item NODE-29. The vectors are generated from the reference implementation `goipcore/node_link.py`; the wire behavior is the one this specification states.

NL-34. **Bank keepalives on a remote card leg.** A keepalive (command 1) from the bank is answered by the card device end, locally, with the same frame, as the relay answers a local bank. The card device end then forwards the keepalive as a `FRAME`, so the owner end still sees the bank alive and keeps its response wait running (`bank_wait_since`). The owner end does not answer a forwarded keepalive: its reply would be a bank-role frame toward the card, which NL-14 forbids, and its bytes would shift the inner-byte offsets that `DELIVERED` acknowledges. The Rust site agent implements this rule (`agent/src/link.rs`), and so do the card device end (`goipcontrol/node_card.py`) and the owner end (`goipcontrol/node_owner.py`) of a Python node.

NL-35. **Startup ATRs on a remote card leg.** A card frame (command 0) from a bank slot to which no reset has been delivered since it connected is a startup ATR (`bank_reset_dispatched` in the relay). The card device end tracks this per bank slot from the `FRAME`s with command 50 that it delivers, across all legs of that bank slot. It records a startup ATR itself (`startup_atr_observed`) and does not forward it. The owner end treats the bank slot of a remote card leg as already reset. Without this rule the owner end of a new leg could not tell a startup ATR from the answer to a reset that an earlier leg delivered.

NL-36. **Reader hints on a remote card leg.** A plain `tcp` bank stream has no length field. The device listener frames a card frame with the route owner's exchange state: whether the owner still waits for the bank's ATR, and the size of the bank's reply to a pending GHSFVT Long Command GET RESPONSE. The card device end keeps this state from the frames that cross the leg: the resets and card commands it delivers (a repeated GET RESPONSE leaves it unchanged) and the ATR and card responses it forwards. It also uses the binding's GHSFVT Long and required-ATR settings, which it receives with the grant check from the authority. The state follows the owner's card trace for these frames. It can lag behind the owner only where the owner holds or drops a bank frame that the device end forwarded. Self-delimiting device transports (`tcp_rc4`, `udp_rc4`) need no hints.

NL-37. **Leg close and records.**
- A card device end closes the leg with `card_lost` when its bank slot disconnects or expires. It closes the leg with `normal` when a new registration of the same bank slot replaces the connection.
- The owner end handles `card_lost` as a lost bank slot: the line hears of the loss (`bank_binding_lost`). It handles `normal` as a route close without that notice.
- On `card_lost` the owner end records the leg's delivery observations from the last `DELIVERED`. The observations stay known after the bank's socket is gone, so a remote leg can report them where a local relay could not.
- When the owner end gives up on the bank's exchange (reset or response timeout), it records the timeout with the delivery observations. It closes the leg with `card_lost`, and the card device end then closes the bank slot's connection, as the local relay does. The route ends as with a lost bank slot.
- Each end keeps its record of the leg (NL-39) and reports it to the authority, which joins the owner end's record to the card device end's on the route's id and generation (NL-40).
- A bank report that resets the route's authorization in the local listener (commands 11, 93, 76, 77) does so on the owner end when it arrives over the leg.

The Rust site agent implements NL-35 to NL-37 (`agent/src/relay.rs`). On a Python node, `goipcontrol/node_card.py` implements them for the card device end, with the Remote SIM listener's bank slots: the listener takes a leg's card frames as it takes a local route's, without database work per frame. The owner end of a Python node implements them in `goipcontrol/node_owner.py`, with the relay's own route over a `RelayPeerSession`, and also renews grants (NL-22) and measures the path with route `PING` under the binding's limit (NL-23). The transit node of NL-10 has two implementations: the Rust site agent (`agent/src/relay.rs`), and the reference `goipcore.node_link.TransitTable`, which the Python node runs as `python -m goipcontrol node-transit` over the channels of `goipcontrol/node_link_channel.py` (NL-38).

NL-39. **Leg records.** An end of a leg records it under the node's epoch, the route's id and generation, and its role (owner end or card device end):
- the descriptor's ends, the transit node, the channel peer, the local device (the line's at the owner end, the bank slot's at the card device end), and the binding's name at the owner end;
- when the leg opened (the owner sent its `OPEN`, or the card device end accepted one) and when it began to carry frames (`OPEN_ACK`), with its delivery mode;
- when it ended, and the first cause known: who ended it (`local`, `remote`, `channel`, or `restart` for a record an earlier epoch left open) and why, as the `CLOSE` reason or `error_` with the `ERROR` code, or one of `unsent`, `unanswered`, `open_ack_invalid`, `line_left`, `superseded`, `node_restarted` and the relay's bank timeouts. A `CLOSE` or `ERROR` that an end sends in answer to a broken rule of the other end counts as `local`;
- whether a card exchange was open when the leg ended. Its outcome is then unknown, and nothing may count it as delivered; after a restart this is not known either;
- at the owner end, whether the route ended as a lost bank slot, the delivery observations of NL-37 and the path's last estimate (NL-23).

A record is written when its leg opens, begins to carry frames and ends, never per frame. A record still open when its node starts again is closed as `restart` with the outcome unknown. The relay's events of a peer session (`RelayPeerSession`) carry the transport `node_link`, no device, and the channel peer's tunnel address and listen port. On a Python node `goipcontrol/node_legs.py` implements this rule in the table `node_link_legs` (schema 51). Administrators read the records with `GET /api/v1/node-link-legs`, newest first, by role, by who ended the leg, by route or open only, in pages of up to 100, each with whether the authority answered it as it is now (`reported`); the portal's page *Node Link legs* shows them. The site agent (`agent/src/legs.rs`) keeps its records in memory, at most 4096, the oldest dropped first and the drop logged; a record goes once the authority took it and the leg ended. It logs each end as `leg_finished` with who ended the leg and why. The agent leaves no record open across a restart: the authority closes it (NL-40).

NL-40. **The authority's join.** The authority records each generation it issues: the gateway node's epoch that asked for it, the transit node it chose, when it was issued and when the last grant for it ends, with the number of renewals (NL-22). Each node reports its leg records to the authority (NL-27):
- a record goes again after each change of it that the authority has not taken, oldest first, in batches of at most 32, a few seconds after the change; a record the authority refuses is not sent again until it changes, and its refusal is logged;
- a record the authority has keeps its first close, as the node's own record does; a later report fills in what the first one lacked, such as the close of a leg that was still open;
- reporting never holds up a leg: it runs beside the legs, and while the authority cannot be reached the records wait in the node's database, or in the site agent's memory;
- a node that stops reports once more what changed since its last report;
- when a node registers, the authority closes the node's records of lower epochs that are still open as `restart` with `node_restarted`, the outcome unknown: the process that held those legs is gone. A close that the node reports later for such a record replaces this presumed close, once; a reported close stays as always.

The authority joins, for each generation of a route, its own record and the owner end's and the card device end's reported records, the latest epoch's when an end reported the same generation from two epochs. It shows what the join finds:
- `owner_not_reported`: the generation was issued, but the owner end has not reported it;
- `card_not_reported`: the owner end had the card device end's `OPEN_ACK`, so that end held the leg, but it has not reported it;
- `open`: an end's record is not closed yet;
- `outcome_unknown`: an end's record shows a card exchange open when the leg ended, or a restart closed it.

The join reports; it changes nothing on the route and counts nothing as delivered. A missing record may still be on its way. On the authority's host `goipcontrol/node_authority.py` implements this rule in the tables `node_link_generations` and `node_link_leg_reports` (schema 52), with the operator command `node-route-legs`, the administrators' API `GET /api/v1/node-link-routes/{route}`, and its list `GET /api/v1/node-link-routes`: the bindings, unreleased first, each with both ends' epoch and last heartbeat and the join of its newest generation. The portal's page *Node Link routes* shows both to administrators. The daily `prune-device-connections` removes a generation 30 days after its last grant ended and both ends' records of it were last reported closed, by the authority's clock: its issue record and both records together, so the join never shows half of a generation. A generation with an open record stays until its node reports the close or registers again. A Python node reports from `goipcontrol/node_legs.py`, the site agent from its authority thread (`agent/src/local.rs`). At a stop the Python node reports after its channels closed: it waits up to 5 seconds for the relay to close the routes of the legs that ended with them, writes their records and reports what the authority has not answered, for up to 10 seconds more; what is left its next registration closes as `restart`.

## 14. Boundaries

NL-29. This spec fixes the envelope, connectivity, transit, fencing, grants, delivery acknowledgement and lifecycle. It keeps the inner device protocol unchanged and leaves the concrete channel choice (mutual TLS or WireGuard) to deployment, under the constraint of `NODE-20`. The WAN latency limit in `DECENTRALIZED_NODE_ARCHITECTURE_EN.md` Section 5 is physical and is not closed by this protocol. Inner-frame grammar and limits remain defined in `NATIVE_SIM_PROTOCOL_SPEC_EN.md` and `goipcore/sim_transport.py`.
