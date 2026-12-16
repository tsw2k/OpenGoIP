# Development stage status

Stage 00 verified the stdlib/SQLite baseline. See the [gap matrix](BASELINE_GAP_MATRIX_EN.md) and [stage report](stage_reports/00_RESULT_EN.md) for the baseline checks and archive differences.

Stage 01 defined the [architecture decisions](ARCHITECTURE_DECISIONS_EN.md) and [application contracts](APPLICATION_CONTRACTS_EN.md). The [stage report](stage_reports/01_RESULT_EN.md) records the design inputs and regression checks.

Stage 02 added a FastAPI backend with PostgreSQL, migrations, a SQLite import, and compatible portal routes. See the [development guide](POSTGRESQL_DEVELOPMENT_EN.md) and [stage report](stage_reports/02_RESULT_EN.md). Production deployment and hardware admission are pending. Device requests remain in `waiting_adapter`.

Stage 03 added sites, device profiles, SIM sources, and group permissions to PostgreSQL. A synthetic worker verifies durable attempts, leases, fencing, outbox events, and restart recovery. See the [inventory and jobs guide](INVENTORY_AND_JOBS_EN.md) and [stage report](stage_reports/03_RESULT_EN.md).

Stage 04 added native SMS and USSD codecs and a durable PostgreSQL ledger. Stage 15 connects the ledger to the native UDP listener. Schema 35 adds the GoIP-1 bench profile for gateway-generated multipart SMS and one-shot USSD. The listener saves authenticated incoming SMS and USSD notifications. Hardware acceptance remains pending. [Lab guide](SMS_USSD_LAB_EN.md) · [Stage report](stage_reports/15_RESULT_EN.md#goip-1-sms-and-ussd-bench-profile)

Stage 05 added the RADMIN duplex codec, scoped PostgreSQL leases, and isolated reverse-web handling for synthetic devices. Stage 15 connects this path to the native TCP listener. [Lab guide](RADMIN_LAB_EN.md) · [Stage report](stage_reports/15_RESULT_EN.md)

Stage 06 added profile-specific network observations, operator resolution, and domain-specific roaming. The portal shows the scoped projection and CSV. See the [network guide](NETWORK_ROAMING_EN.md) and [stage report](stage_reports/06_RESULT_EN.md). Live telemetry and notification delivery remain pending.

Stage 07 added independent manager and native SIM sessions, synthetic binding reconciliation, and UDP and encrypted TCP framing. Stage 15 connects ordinary TCP and TCP with RC4 to enrolled GoIP and SMBT32 device sessions. Hardware acceptance remains pending. [SIM lab guide](SIM_CONTROL_LAB_EN.md) · [Stage 07 report](stage_reports/07_RESULT_EN.md)

Stage 08 added SIMbank slot evidence, exclusive card leases, and native and T=0 card transport in the offline lab. The startup evidence matrix gives the bench procedures for unresolved modem behavior. [SIMbank lab guide](SIMBANK_LAB_EN.md) · [Stage report](stage_reports/08_RESULT_EN.md)

Stage 09 added a Windows and Linux PC/SC agent, mutual TLS enrollment, fenced reader leases, and an explicit T=0 bridge. The tests use a mock reader and an actual loopback TLS connection. Reader, driver, and gateway hardware admission remains pending. [PC/SC lab guide](PCSC_AGENT_LAB_EN.md) · [Stage report](stage_reports/09_RESULT_EN.md)

Stage 10 added the SoftSIM filesystem and T=0 provider, GSM-MILENAGE and USIM AKA, encrypted credentials and mutable files, and persistent SQN. Schema 32 adds scoped identifiers, editing, and removal. The native TCP listener supports a local card on a gateway with a matching direct T=0 hardware profile. Schema 33 adds the administrator bench action for one GHSFVT GoIP-1 assignment. The operator confirmed one SoftSIM assignment with GSM registration on this firmware. General hardware acceptance remains pending. [SoftSIM lab guide](SOFTSIM_LAB_EN.md) · [GHSFVT evidence](stage_reports/15_RESULT_EN.md#ghsfvt-switch-to-a-physical-sim-bank-slot)

Stage 11 added SIM Summary, correlated USSD and SMS balance observations, recurring activity policies, and typed call control in the PostgreSQL offline lab. The planner uses fresh network observations and the existing job services. The free call directory supports manual home and roaming entries and can use approved numbers from welcome SMS. Hardware call admission and carrier validation remain pending. [Subscription lab guide](SUBSCRIPTION_ACTIVITY_LAB_EN.md) · [Free call directory](FREE_CALL_NUMBERS_EN.md) · [Stage report](stage_reports/11_RESULT_EN.md)

Stage 12 added the TypeScript and React NOC Summary and common records tables. The PostgreSQL portal serves scoped metrics, a local site map, versioned layouts, and read-only wallboard sessions. The test fixture checks responsive layout in Chromium. The existing management forms use the same job and inventory services. Load acceptance and hardware admission remain pending. [NOC guide](NOC_SUMMARY_EN.md) · [Stage report](stage_reports/12_RESULT_EN.md)

Stage 13 added group-scoped Bearer tokens, signed webhook delivery, and a durable event feed. The PostgreSQL portal accepts verified Telegram and email updates and shows SMS reply drafts that use the common job service. Synthetic provider tests verify retries, identity checks, and dispatch after revocation. Live provider admission remains pending. [Integration guide](INTEGRATIONS_EN.md) · [Stage report](stage_reports/13_RESULT_EN.md)

Stage 14 added a FastAPI and PostgreSQL Compose deployment, private backup bundles, a restore exercise, aggregate operational metrics, and a redacted HTTP access log. The NOC groups expired transport observations by site. The benchmark records results for 20 synthetic gateways, 50 lines, 30 days of history, and five users. The Remote SIM test uses a synthetic controller and provider. Production capacity and hardware admission remain pending. [Runbook](RUNBOOK_EN.md) · [Stage report](stage_reports/14_RESULT_EN.md)

Stage 15 adds native listeners and encrypted credentials for SMS, RADMIN, and Remote SIM. The portal records the actual source IPv4 and port for device connections. The SMS receiver saves authenticated incoming messages. An admitted hardware profile enables native SMS and USSD dispatch. The native RADMIN broker serves device pages and standard forms on a separate HTTPS port. The SMBT32 status action reads slot presence, power, and available ICCID and IMSI values through RADMIN. The Remote SIM worker carries card data for an authorized TCP assignment. Local socket fixtures verify these paths. Hardware acceptance and controlled call transport remain pending. [Stage report](stage_reports/15_RESULT_EN.md)

Schema 37 records the first card dispatch for a physical SIM Bank route. A new authenticated TCP session can recover an interrupted startup before that dispatch. The dashboard includes current CS registration and SIM binding evidence from the native gateway reports. [Stage report](stage_reports/15_RESULT_EN.md#physical-startup-recovery-and-summary-registration)

Schema 38 records when the server forwards the SIM Bank reset response to GoIP. The native worker can wait for a fresh report of the same card during startup. Hardware acceptance remains pending. [Stage report](stage_reports/15_RESULT_EN.md#sim-bank-identity-reports-during-startup)

The **SIM Bank slots** table, assignment form, and API use the same physical SIM assignment check. An eligible slot can be offline when the server saves the assignment. The relay waits for both TCP sessions and evidence of the matching card. [Stage report](stage_reports/15_RESULT_EN.md#offline-physical-sim-assignment)

The GoIP line shows the saved ATR and the recent trace of its authorized card exchanges. The plain TCP listener can retain a partial GET RESPONSE block for the reviewed Long Command profile. [Stage report](stage_reports/15_RESULT_EN.md#physical-get-response-framing-and-trace-retention)

When an active bank slot becomes unavailable, the relay notifies the assigned GoIP session. The connection log includes authenticated SIM Bank state and identity report types. [Stage report](stage_reports/15_RESULT_EN.md#sim-bank-card-loss-and-gateway-notification)

The physical Long Command relay supports one eligible gateway repeat of A50 or of a file GET RESPONSE. The server keeps the exchange deadline and checks both authenticated connections. [Stage report](stage_reports/15_RESULT_EN.md#gateway-repeats-during-physical-sim-startup)

The operator can read recorded ATR and APDU bytes in the GoIP line dialog. The connection log identifies repeats held for TCP acknowledgment. The VPS report shows TCP closures on other slots of the same bank. The cause of the bank-side TCP failure in the December 4 exchange remains open. [Stage report](stage_reports/15_RESULT_EN.md#tcp-delivery-during-the-december-4-physical-sim-exchange)

The SMBT32 listener accepts 19-byte and 20-byte ICCID reports. The operator can compare the same slot check-in and card observation times across the associated inventory screens. [Stage report](stage_reports/15_RESULT_EN.md#slot-timestamps-and-smbt32-iccid-frames)

**Retry** can start a new physical assignment after a closed exchange with an unknown outcome. The previous job and trace remain available in history. Hardware verification remains open. [Stage report](stage_reports/15_RESULT_EN.md#manual-restart-after-a-closed-physical-exchange)

ICCID reports can contain 18 to 22 decimal digits and up to two trailing F characters. The physical EF.ICCID retains its 10-byte card format. [Stage report](stage_reports/15_RESULT_EN.md#iccid-card-file-and-text-report)

New physical SIM exchanges require recent authenticated traffic from the selected slot. The listener closes a silent SIM Bank slot socket after 35 seconds. The next authenticated TCP session can start a new physical exchange under the existing assignment rules. [Stage report](stage_reports/15_RESULT_EN.md#silent-smbt32-tcp-session-expiry)

The portal displays the full recorded hex in wrapped APDU rows and interprets known commands and status words. The interpretation uses the recorded command header, file ID, and status. [Stage report](stage_reports/15_RESULT_EN.md#readable-apdu-diagnostics)

New SMBT32 assignments refresh the selected slot and line TCP sessions. The listener sends a C92 enable to each newly authenticated SMBT32 slot. The APDU dialog identifies repeated complete SELECT requests. The physical SIM registration observed on the VPS still requires hardware verification with this sequence. [Stage report](stage_reports/15_RESULT_EN.md#smbt32-reconnect-on-a-new-fixed-assignment)

SoftSIM supports a configured default SMS service centre in EF_SMSP, writable EF_SMSS, and an empty writable GSM EF_BCCH. The native SoftSIM tests cover reading the configured record through Remote SIM. Actual outgoing SMS with this card configuration requires hardware verification. [Stage report](stage_reports/15_RESULT_EN.md#softsim-sms-parameters-and-gsm-startup-files)

The physical APDU trace identifies forwarded GET RESPONSE and default T=0 PPS repeats. At timeout the listener can show TCP acknowledgment results for the first send and the latest repeat. The cause of the bank-side interruptions remains open. [Stage report](stage_reports/15_RESULT_EN.md#physical-pps-delivery-after-reset)

A T=0 procedure byte keeps a recognized physical card exchange pending. The relay uses the later response to set the earliest time for a matching gateway report. [Stage report](stage_reports/15_RESULT_EN.md#split-select-and-the-gap-after-the-card-response)

The physical Remote SIM relay forwards authenticated A0 traffic with a periodically checked route in memory. It uses a bounded PostgreSQL connection pool for registration and route maintenance. Physical SIM registration on the VPS remains open. [Stage report](stage_reports/15_RESULT_EN.md#physical-apdu-forwarding-during-postgresql-writes)

An expired job lease no longer expires a live physical route. After a TCP interruption, a fresh bank session can start a new exchange on the same assignment. The physical relay uses the current route for A50 and peer type frames. [Stage report](stage_reports/15_RESULT_EN.md#physical-sim-recovery-and-control-frame-forwarding)

Established Remote SIM TCP sessions echo A1 before writing check-ins to PostgreSQL. A50 after a card response waits only for its route row. Physical recovery remains eligible after the third attempt. [Stage report](stage_reports/15_RESULT_EN.md#physical-reset-and-tcp-keepalive)

Established Remote SIM TCP sessions can echo A1 during a PostgreSQL outage. The plain TCP listener can continue at a verified frame boundary. A reconnecting gateway can use the current authorized bank session after a completed T=0 exchange and a fresh reset and ATR. [Stage report](stage_reports/15_RESULT_EN.md#remote-sim-keepalive-and-reconnect-recovery)

The optional native Device VPN runs the OpenGoIP PPTP, GRE, PPP, MS-CHAPv2, and stateless MPPE modules. It proposes 128-bit MPPE and supports the 40-bit mode requested by the GoIP legacy client. It uses Linux TUN interfaces for IPv4 traffic. An explicit disable setting remains in effect after an upgrade. It creates PPTP accounts from gateway and SIM Bank serial numbers and each device's own RADMIN password. An accepted RADMIN ID in the device serial number format also supplies the serial when the inventory field is empty. The page refreshes listener, account, PPP connection, and VPS firewall status automatically. It shows the startup error and reports when the Remote SIM sockets are ready. It displays the selected device's SIM Server settings for the VPN. The VPS restricts tunnel traffic to the device listeners. Hardware compatibility remains pending. [Installation procedure](NATIVE_DEPLOYMENT_EN.md#add-the-optional-pptp-device-vpn)

The Linux Remote SIM listener resets an expired bank TCP socket when output is pending. This discards the old data and lets the bank open a fresh session if the reset reaches it. The hardware result of the original selection remains open. [Stage report](stage_reports/15_RESULT_EN.md#pending-sim-bank-tcp-data-after-a-timeout)

SoftSIM can start a new card session after the gateway reconnects during read-only startup. An identity read, authentication, or update ends automatic startup recovery. **Retry** creates a fresh assignment for a closed SoftSIM exchange with an unknown outcome. [Stage report](stage_reports/15_RESULT_EN.md#softsim-recovery-after-a-read-only-startup)

The listener can close a silent physical slot during a card exchange and wait for a new connection. The USSD form shows the current line and the reason it cannot send. The TCP and UDP checks use simulated equipment. [Stage report](stage_reports/15_RESULT_EN.md#silent-sim-bank-slot-and-ussd-line-selection)

The listener waits 60 seconds for activity on an authenticated GoIP TCP session. On Linux it resets the expired connection if the socket still has unacknowledged output. The VPS report shows active slots, SoftSIM and physical assignment history, and the served portal asset versions. Live SIM registration remains open. [Stage report](stage_reports/15_RESULT_EN.md#pending-goip-tcp-data-after-a-timeout)

The PostgreSQL portal saves device inventory and connection credentials in one operation. The native installer finds the VPS public IPv4 address and configures systemd, Nginx, PostgreSQL, and the host firewall. The device form uses that address for Auto-provision. Schema 25 adds automatic SIM inventory from bank reports and Remote SIM rejection details. [VPS installation](NATIVE_DEPLOYMENT_EN.md) · [Device setup and Auto-provision](DEVICE_AUTO_PROVISION_EN.md)

Schema 30 adds modem IMEI from SMS or Remote SIM reports. The inventory also records equipment identity from the device web status page and learns a missing serial number from an authorized profile download. [Stage 15 report](stage_reports/15_RESULT_EN.md#automatic-equipment-and-modem-identity)

# English edition0.18

Portal text, API/core messages, CLI messages, documentation, and development prompts now use English. The current code is still the stdlib/SQLite prototype. This language change does not complete production stages or hardware admission. See ENGLISH_EDITION_DELIVERY_EN.md and english_validation.json.

# Delivery 0.17: Repository preparation

The entrypoints, prompts, and research inputs are prepared. Production stages00–15 are not complete. See. REPOSITORY_DELIVERY_EN.md and DEVELOPMENT_PROGRESS_EN.md. Current requirements: distributed concept0.16, Summary1.2, SIM overview1.1. Runtime baseline former; no new live adapters added.

# Supplement 0.15: SIM balances and activity scheduler

Added SIMOV-01..05, BAL-01..08, ACT-01..22 and 22 acceptance scenarios. Dashboard expanded DASH-32..37/T18..23. Requirements include limited scheduled call controller; broad SIP/RTP/analytics remains phase 2. Live balance parsers, periodic SMS/calls scheduler, temporary attach planner and new API are not implemented. Code baseline0.3, protocol research0.13. Status pages must not report synthetic results as real.

# Supplement 0.14: requirements for Summary dashboard

Added DASH-01..31 and DASH-T01..17 to SUMMARY_DASHBOARD_REQUIREMENTS_EN.md. New Summary/NOC frontend, aggregation API and wallboard not implemented; demo/synthetic metrics not allowed as live measurements. Code baseline0.3; protocol documentation 0.13, set 0.14. The current status indicators below are not an acceptance of the new dashboard..

# Current Supplement 0.13

Documentation extended by source-derived tables and security requirements.60 offline reference tests; product baseline0.3.81 tests. native adapters/card engine/proxy workers still not implemented; research model production worker. not counted See. STATIC_RESEARCH_COMPLETION_EN.md and SECURITY_AND_REMOTE_ACCESS_EN.md. The historical status is maintained below.

# Supplement 0.12: Protocols SIM, SMS and RADMIN

Read docs/SIM_COMMAND_CONTRACTS_EN.md, docs/SMS_WIRE_PROTOCOL_SPEC_EN.md and docs/RADMIN_WIRE_PROTOCOL_SPEC_EN.md (for file docs, adjacent documents). Network live workers are not added. Own offline references: tools/protocol_reference_v0_12.42 tests. The full specification with evidence is at research/GoIP_Implementation_Spec_v0_12.zip.. The previous statuses below are preserved as history.

# Current status and limits of readiness

This is the primary source of the actual status of code 0.3 and documentation 0.4. Documents in the previous package describe the target architecture; if they diverge from this table, the actual status is taken here.

| The Domain | Implemented and verified | More is needed. |
|---|---|---|
| Portal web | 20 routes, tables, forms, search, pages, details, mass device jobs | Hardware live- states, complex filters, all target workflows |
| HTTP/API | Own server, JSON API, error handling, login/logout/me | ASGI/runtime for use, versioned API evolution |
| Identity | 3 roles, scrypt, server sessions, cookie, CSRF, Origin, limiting login attempts | Group scopes, MFA/OIDC, password lifecycle, session UI |
| Inventory | Devices, lines, slots, SIM, groups; creation and enable/disable | edit/archive/import and provenance of each observation |
| Binding | Uniqueness of active SIM/ lines, desired/observed, release_requested and generation | Network controller, observed reports, fencing after reconnect |
| SMS | Queue entities, text protocol, kernel sender, idempotency | UDP listener/sender worker, inbox ingestion, DLR, multipart |
| USSD | Job API and wire-state machine kernels | Live dialog worker and UI of the next step |
| Remote | RC4/ registration RADMIN in the core, request session in API | Network listener, duplex proxy, TTL/revoke controller |
| Config | Masked text import for viewing | Full-fledged backup storage, diff/apply/read-back |
| Schedules | Definitions off and timezone validation | Performer, windows, exceptions, enable workflow |
| Webhooks | Definitions HTTPS endpoints off | Signature, outbox, retry/replay, SSRF policy |
| Server | Real settings portal, schema state, JSON catalog export | Adapter metrics, service lifecycle, retention executor |
| Audit | Persistent append-only records of user transactions | External durable storage and expanded exports |
| Tests | 81 unittest (32 core + 28 portal/HTTP/backup + 21 network/operator), JS syntax check | Hardware fixtures, load/end-to-end tests, authenticated browser QA |

## Results of the audit

- All 81 tests were completed during the inspection of the 0.4 kit. `test_results.txt` contains a conclusion.
- Competing binding of the two connections, rollback, query repeat API-, CSRF/Origin, role hiding password and SMS body, data retention were tested.
- The login page is open and visually verified in the browser.
- Authorized browser scripts are not manually verified: sign-in UI was not filled in through automation. Authorization and operations API were verified by HTTP- tests.
- SQLite and HTTP runtime are locally verified. Docker/systemd/Nginx examples were not run in this environment.
- The original services and gateway did not start or connect during operation.

## Operating boundaries

The current server is designed for development and internal test bench.. By default, he listens to 127.0.0.1. Scaling, production HTTP runtime, TLS front, scopes and background workers are included in the plan prior to operational tolerance. The content SMS in the current SQLite is kept plain text; real data requires a selected storage policy and storage protection.

Do not show waiting_adapter job as performed. Do not include schedules, webhook delivery or retention, just because their settings are saved. Import masked configuration is not recoverable backup.

## Addendum 0.3: Network and USSD- profiles

81 test. Autonomous parsers CELLINFO/CGATT/BCCH, clear profile normalization, resolver MNC2/3 and USSD selector. added Details - NETWORK_OPERATOR_PORTAL_AUDIT_EN.md. The world PLMN/MVNO registry, telemetry collector network tables/endpoints and new network screens are not yet implemented. The historical figures for inspections above are at 0.2.


## Documentation 0.4, 2026-11-11

Complemented mandatory requirements of independent implementation without PHP, full hardware compatibility of the current fleet, production Python/FastAPI/PostgreSQL and TypeScript/React, external API and Telegram/email integrations. EXTERNAL_API_REQUIREMENTS_EN.md and MESSAGING_EMAIL_REQUIREMENTS_EN.md are targeted contracts. The current running OpenAPI remains the same: 47 paths/61 operations, cookie sessions; production stack, scoped Bearer/OAuth, bots/mail adapters, notification delivery and their new screens are NOT implemented. Tests 81/JS syntax are old code and do not confirm the availability of new requirements.

## Research Supplement 0.5

Two firmware functions were extracted, and 11 applications ELF/3190 functions were disassembled. Report - FIRMWARE_FINDINGS_EN.md. parser accepts extended RECEIVE, but so far rejects AT events and negative sequence edge case. The application code and the current OpenAPI have not changed; hardware validation/live adapters are still missing. The requirements for independent implementation of 0.4 are maintained.

## Research Supplement 0.6

Added GoIP-1 GHSFVT-1.1-68-9: 6 ARM- programs / 1947 functions, a total of 17 / 5137. GOIP1_COMPARISON_EN.md shares common protocols and family profiles. Product code and OpenAPI have not been changed. AT events and negative-sequence gap remain unimplemented, live adapters not included.

## 0.7

Added GS-4.01-102: CRAMFS/XOBJ/ARM ET_REL, 5 programs / 1370 C- functions. A total of 22 selected programs/6507 functions. Added AT manual catalog and requirements ATREF/GS. Code and hardware acceptance were not expanded. The full AT manuals M25/M26/MC8618 and special RSIM extensions remain documentary gaps.

## Compatibility audit 0.8

Basic result and admission criteria: COMPATIBILITY_AUDIT_EN.md and compatibility_matrix.json. Full compatibility is not confirmed; live adapters is not implemented. Eight offline probes are reproduced, AT events and signed sequence remain spaces. machine capability catalog added GS; it is a static evidence, not hardware admission. 81 unit test and JS syntax check re-passed.


## Requirements PC/SC 0.9

Added the ability to use SIM of the standard contact PC/SC- readers on Windows/Linux, locally and through the remote agent. Requirements PCSC-01..30 and acceptance PCSC-T01..12 are at PCSC_SIM_SOURCE_REQUIREMENTS_EN.md.

Actual status: PC/SC provider/agent/GoIPSimBridge, new UI/API and no migrations; hardware verification missing. Code baseline 0.3 and existing 81 test do not confirm PC/SC support. The audit information 0.8 of four firmware families is retained.


## SoftSIM requirements 0.10

Added draft software_sim backend, separate section portal for IMSI/Ki/OPc and assignment of virtual card gateway line. SSIM-01..24 and SSIM-T01..12 are described in SOFTSIM_REQUIREMENTS_EN.md.. SoftSIM engine, secret store integration, SQN persistence, new UI/API and hardware pairing are not yet implemented. Code baseline0.3 is retained. The81 existing tests do not establish SoftSIM support.


## Sheet 0.11

source-linked analysis of key paths: 57 function extracts, bank EF table and scan 22 firmware programs. Defined encrypted TCP prefix buffering reference codec; 14 offline tests passed. These tests are not included in the previous 81 baseline tests and are not hardware interop tests. The full live workers and SoftSIM engine are still not implemented. The proven conclusions/interpretations/open variants are divided into three new documents.


## Verification of five tasks 0.11.1

FIVE_ITEM_COMPLETION_AUDIT_EN.md records the partial status of the five study tasks. Completely verified offline reference framing encrypted TCP, but not all session recovery. In command table, the error mark ICCID report as stub. was corrected. Runtime and hardware status did not change.

Stage 16 started the decentralized node deployment. Phase 1 adds the node identity, persisted epochs, the Node Link codec and route endpoint, and the relay peer session. A single-node installation is unchanged. The channel service, authority, signed grants and path admission remain pending, and no cross-site route can start yet. [Architecture](DECENTRALIZED_NODE_ARCHITECTURE_EN.md) · [Node Link protocol](NODE_LINK_PROTOCOL_SPEC_EN.md) · [Stage report](stage_reports/16_RESULT_EN.md)

Stage 17 added the differential trace harness for the route owner and the Rust owner core of the site agent. The core matches the Python relay on all stored vectors. The agent cannot yet carry a route: its device listeners and Node Link endpoint are pending, and no hardware or WAN test is claimed.

Stage 18 added the agent's Node Link endpoint and the owner-to-card link, checked against vectors from the Python reference. The agent still has no channel or device listeners, and no hardware or WAN test is claimed.

Stage 19 added the agent's device transports, plain TCP reader and admission, checked against vectors from the Python listener. The agent still has no listener connection loop, sockets or channel, and no hardware or WAN test is claimed.

Stage 20 added the agent's listener connection loop, checked against the Python listener. The agent still has no sockets, UDP path or channel, and no hardware or WAN test is claimed.

Stage 21 added the agent's relay over the owner core for local routes, checked end to end against the Python listener and relay. Remote placement through Node Link, sockets, the UDP path and the channel are still pending, and no hardware or WAN test is claimed.

Stage 22 added remote card legs to the agent's relay, checked against the Python log of the local relay with a zero-latency channel. Sockets, the UDP path and the channel are still pending, and no hardware or WAN test is claimed.

Stage 23 added the agent's device sockets and TCP accept loop on Linux, checked by the full-stack scenarios run in real time over loopback TCP. The UDP path, the channel, the authority client and the agent's `main` are still pending, and no hardware or WAN test is claimed.

Stage 24 added the agent's UDP registration path, checked against the Python listener and over loopback UDP. The channel, the authority client and the agent's `main` are still pending, and no hardware or WAN test is claimed.

Stage 25 added the agent's Node Link channel as plain TCP inside WireGuard and the persisted node epoch, checked over loopback TCP between two agents. Transit forwarding, route-level `PING` for admission, the authority client and the agent's `main` are still pending, and no WireGuard, hardware or WAN test is claimed.

Stage 26 added the `opengoip-agent` binary with a configuration file in place of the authority, checked with two agent processes over loopback. The authority client (stage 27, HTTP inside the WireGuard tunnel), grant signatures, transit forwarding and route-level `PING` are still pending, and no WireGuard, hardware or WAN test is claimed.

Stage 27 added the node authority (schema 45, NL-27 version 1 over plain HTTP inside WireGuard, Ed25519 grants of NL-17) and the agent's authority client, checked with shared grant vectors, real sockets, and the Python authority on PostgreSQL driving two agent processes over loopback. Grant renewal and expiry on live legs (NL-22), `CLOSE(grant_revoked)` for live routes, peers from the authority, transit forwarding, route-level `PING`, and catalogue, policy and observation projection are still pending, and no WireGuard, hardware or WAN test is claimed.

Stage 28 added grant renewal and expiry on live card legs (NL-22) and the closing of legs under a revoked key (NL-18), with Node Link specification revision 0.4, checked by relay tests, an agent-process test and the Python authority driving two agent processes over loopback. Peers from the authority, transit forwarding, route-level `PING`, and catalogue, policy and observation projection are still pending, and no WireGuard, hardware or WAN test is claimed.

Stage 29 made the authority the source of a site's Node Link peers (`GET /nodes/{node}/peers`, Node Link specification revision 0.5): the agent's channels follow the peer list while they run, and a peer that leaves it loses its channel and card legs. It is checked by channel tests over loopback, real-socket client tests, two agent processes with a test authority, and the Python authority driving two agent processes. Two NAT sites still have no path, because transit forwarding is pending, as are route-level `PING` and catalogue, policy and observation projection; no WireGuard, hardware or WAN test is claimed.

Stage 30 added transit forwarding between two NAT sites (NL-10, schema 46, Node Link specification revision 0.6): the binding names a public transit node, which forwards the route's envelopes one hop and closes the route at both ends when it loses either site. It is checked by relay tests over an in-memory network, three agent processes with a test authority playing a stack scenario through the transit node, and the Python authority driving three agent processes. Transit selection by measured RTT and route-level `PING`, the Python channel service's transit node, and catalogue, policy and observation projection are still pending; no WireGuard, hardware or WAN test is claimed.

Stage 31 added route-level `PING` with path admission (NL-23, NL-T11, schema 47, Node Link specification revision 0.7): the gateway agent measures each card leg's RTT, variation and lost `PING`s end to end, closes a leg whose path reaches the binding's RTT limit (at most the 2-second GET RESPONSE repeat gap) with `CLOSE(path_degraded)`, and refuses the next `OPEN` without using a generation while the path stays slow. It is checked by relay tests on a stepped clock, two agent processes through a delaying TCP proxy, and the Python authority driving two agent processes. The limits are operator statements; no modem or card T=0 tolerance has been measured, and no WireGuard, hardware or WAN test is claimed. The Python channel service's transit node, and catalogue, policy and observation projection are still pending.

Stage 32 added WireGuard peers from enrollment (NL-12, NL-27, schema 48, Node Link specification revision 0.8): the authority keeps each node's WireGuard public key and endpoint and lists them with the peers, the agent writes the peers to a file without holding a key, and `opengoip-agent --wireguard-apply`, run as root by a systemd path unit, checks the file against the tunnel network and the operator's base configuration and runs `wg syncconf`. It is checked by unit and file tests, two agent processes with a test authority and a recording `wg`, the Python authority driving two agent processes, and `systemd-analyze verify` of the units. No real WireGuard interface, hardware or WAN test is claimed. The Python channel service's transit node, and catalogue, policy and observation projection are still pending.

Stage 33 added transit selection by RTT (NL-10, NL-23, NL-27, schema 49, Node Link specification revision 0.9): a binding lists up to eight transit candidates, every agent reports its channel RTTs with its heartbeat, and at each `OPEN` the authority names the candidate with the lowest sum of the two ends' reported RTTs under the route's limit, with a switch margin, or refuses the `OPEN` without using a generation. It is checked by real-socket client tests, four agent processes with a test authority and a delaying TCP proxy, the Python authority's selection on PostgreSQL, a migration test, and the Python authority driving four agent processes through a transit failover. The estimate is the sum of two channel round trips, not a measured route; no WireGuard, hardware or WAN test is claimed. The Python channel service's transit node, and catalogue, policy and observation projection are still pending.

Stage 34 added WireGuard key rotation by a scheduled switch (NL-12, NL-27, schema 50, Node Link specification revision 0.10): the operator gives the authority a node's next public key and a switch time; every agent with a peer for that node, the authority host's timer and the node's own root helper switch at that time by their own clocks, the node's interface taking the operator's next private key. It is checked by RFC 7748 vectors, file and helper tests with a recording `wg`, real-socket client tests, two agent processes that switch without a new peer list, the Python authority on PostgreSQL, and the Python authority driving two agent processes through a switch. No real WireGuard interface, hardware or WAN test is claimed; the switch stalls channels for clock skew plus apply time, which has not been measured. The authority's own WireGuard key is not rotated this way. The Python channel service's transit node, and catalogue, policy and observation projection are still pending.

Stage 35 added the Python channel service and the Python transit node (NL-08, NL-10, NL-38, NL-T19, Node Link specification revision 0.11): `goipcontrol/node_link_channel.py` follows the channel session rules of the site agent, now normative as NL-38, and `python -m goipcontrol node-transit` runs the database's node as a transit node that registers at the authority, reports its channels, follows the peer list and forwards the routes whose grant names it (`goipcore.node_link.TransitTable`). It is checked by offline forwarding tests, channel tests over loopback sockets, client tests against a scripted authority, a Python node and an agent process on one channel, and the Python authority with two NAT agent processes carrying a card exchange through the Python transit node byte for byte, through the loss of either site and a transit restart. No real WireGuard interface, hardware or WAN test is claimed. A Python node holds no owner end or card device end on Node Link: relay registration of peer sessions and NL-34 to NL-37 for `RelayPeerSession` and `CardSide` are pending, as are catalogue, policy and observation projection.

Stage 36 put WireGuard in a module of its own (NL-12, NL-T20, Node Link specification revision 0.12): the `opengoip-wg` crate (`agent/wireguard`, a member of the agent's Cargo workspace) holds the keys, endpoints, scheduled switches, the peers file and its checker, and, behind its `apply` feature, the root side as the separate `opengoip-wg apply` binary; `goipcore/node_wireguard.py` is the Python side. The agent writes the peers file through the crate without the root side and no longer runs `--wireguard-apply`; the authority host's `node-wg-peers` and, new, the Python transit node with `--wireguard-peers` write the same format. It is checked by the moved crate tests, vectors from the Python module that the crate matches byte for byte, offline tests of the Python module and the transit node's writer, the agent process tests with the separate binary, and the Python authority with the Python transit node whose file `opengoip-wg apply` takes. No real WireGuard interface is claimed; `wg` is a recording script in every test.

Stage 37 made a Python node the card device end of a route that another node owns (NL-30, NL-34 to NL-37, NL-T21, Node Link specification revision 0.13): `python -m goipcontrol remote-sim-listen --node-address ... --node-authority ...` runs the server's Node Link node inside its Remote SIM listener. `goipcontrol/node_card.py` checks an `OPEN`'s path and grant, attaches the leg to the free bank slot of the descriptor's wire id, carries its frames readdressed in both directions with `DELIVERED`, answers and forwards bank keepalives, keeps startup ATRs, keeps the reader hints of a plain `tcp` bank from the frames that cross the leg, closes the leg as NL-37 states, and checks its grant every second with the drain of NL-22. The relay takes a leg's frames before its database work, and the listener takes them as a local route's. The same node forwards the routes it is transit node for. It is checked by offline tests of every rule with the relay's sessions, the stored listener sessions played with a card leg, and a gateway site agent whose route runs over a bank slot of the Python node for the authority on PostgreSQL, byte for byte. No Python owner end exists yet.

Stage 38 made a Python node the owner end of a route whose card is at another node (NL-22, NL-23, NL-30 to NL-37, NL-T22, Node Link specification revision 0.14): the node that a server's Remote SIM listener runs follows the authority's bindings of its lines (`GET /node-link/v1/nodes/{node}/bindings`, checked as the site agent checks them) and keeps the listener's local planning off those lines. `goipcontrol/node_owner.py` opens the leg once a second while the line is registered and free and a next hop is connected, with the backoff of the site agent, path admission by the binding's RTT limit and the last degraded path, and the authority's grant through the transit node it names. At `OPEN_ACK` the leg becomes the bank side of the line's relay route as a `RelayPeerSession`, so the relay's own timers, repeats, `tcp_acknowledged` checks over `DELIVERED` and bank reports run on it as on a local route, with nothing of the leg written to the node's database. The owner renews the grant at half its life, sends a route `PING` every second and closes a degraded path with `CLOSE(path_degraded)` and a 10 s hold, records a forwarded keepalive only as liveness, treats the bank slot as reset, ends the route as a lost bank slot on any close but `normal` or a lost channel, and on a silent bank closes the leg with `card_lost` after recording the delivery observations. It is checked by offline unit tests of every rule, by the stack vectors replayed between a Python owner node and a Python card node (289 of 298 scenarios give the local relay's log; 9 cannot be expressed over a leg), and by a Python owner node against a SIM site agent for the authority on PostgreSQL, byte for byte.

Stage 39 gave the legs of a Python node their records (NL-37, NL-39, NL-T23, Node Link specification revision 0.15, schema 51). `goipcontrol/node_legs.py` keeps one `node_link_legs` row for each leg the node holds as owner end or as card device end, keyed by the node's epoch and the route's id and generation, which both ends share: the descriptor's ends, the channel peer, the local device and binding, when the leg opened, began to carry frames and ended, who ended it (`local`, `remote`, `channel`, `restart`) and why, whether a card exchange was open, and at the owner end whether the route ended as a lost bank slot, the delivery observations and the path's estimate. Records queue on the event loop and are written once a second from a thread, never per frame; at the next start, rows that an earlier epoch left open close as `restart` with the outcome unknown. The relay's events of a peer session are now written too, with the transport `node_link`, no device, and the channel peer's tunnel address and listen port; route rows, card diagnostics and resets are still not written for a leg's side. Administrators read the records at `GET /api/v1/node-link-legs`, and `prune-device-connections` removes those of legs that ended more than 30 days ago. It is checked by offline tests of the queue and of every close path at both ends, by the statements on PostgreSQL, and by the Python owner and card device ends against site agents. Stage 40 added the authority's join of these records.

Stage 40 gave the authority the join of both ends' leg records (NL-27, NL-40, NL-T24, Node Link specification revision 0.16, schema 52). The authority records each generation when it issues it, with the gateway node's epoch, the transit node, the issue time and the end of the last grant, and counts the renewals (`node_link_generations`). A node reports its records with `POST /node-link/v1/nodes/{node}/legs`, at most 32 a call: the authority checks each record's form, that the route is a binding, that the caller is the binding's end for the record's role, that the generation was issued and that the record's epoch is not above the registered one, and takes or refuses each record alone (`node_link_leg_reports`). A record it has keeps its first close; a later report fills in what was missing. On the node every change of a `node_link_legs` row raises its revision, and the rows whose latest revision the authority has not taken go every 5 seconds, oldest first, from `goipcontrol/node_legs.py` through the node's authority client; a refused row is logged and waits for its next change, and a failed call leaves the rows for the next pass. `node_authority.route_legs` joins, for each generation of a route, the authority's record with the owner end's and the card device end's records, the latest epoch's of each, and finds `owner_not_reported`, `card_not_reported` (only after the owner's `OPEN_ACK`), `open` and `outcome_unknown`; the operator prints it with `node-route-legs ROUTE` and administrators read it at `GET /api/v1/node-link-routes/{route}`. It is checked by offline tests of the reporter and of the client, by the authority's endpoint and join on PostgreSQL, and by the Python owner and card device ends against site agents, whose own records reach the authority while their legs run. At this stage the site agent kept no records, so its end of a leg showed as not reported.

Stage 41 gave the site agent its leg records and their reports (NL-27, NL-39, NL-40, NL-T25, Node Link specification revision 0.17). The relay (`agent/src/relay.rs`) emits a leg record at each step of every card leg it holds: the `OPEN` sent or accepted, the `OPEN_ACK` sent or taken, and the end with the first cause known. At the owner end that is the line leaving, the card device end's `CLOSE` or `ERROR`, the owner's own `CLOSE` (a degraded path, a bank timeout), a lost channel, an `OPEN` that could not be sent or an `OPEN_ACK` that does not verify, with whether the route ended as a lost bank slot, whether a card exchange was open, the delivery observations and the path's estimate; at the card device end a lost or replaced bank slot, the owner's `CLOSE`, a renewal that does not verify, an expired or revoked grant, a lost channel or a superseded leg, with whether an exchange was open. `agent/src/legs.rs` keeps the records in memory under the node's epoch, stamped with the wall clock, at most 4096, and gives the JSON records the authority takes; the authority thread of `agent/src/local.rs` reports the changed ones every 5 seconds, 32 a call, and once more when the agent stops, and the authority client checks every answer. The authority now closes, when a node registers, that node's records of lower epochs that are still open as `restart` with `node_restarted`, since the agent keeps nothing across a restart; a close the node reports later replaces that presumed close once. It is checked by the leg book's unit tests, by both ends' records over an in-memory network for each way a leg ends, by every remote stack scenario, by the client against good and broken answers, and on PostgreSQL by the authority's restart close and by the join of both ends' records between two agents and between an agent and a Python owner or card device end.

Stage 42 gave the join a portal page (NL-40, Node Link specification revision 0.18). `node_authority.routes` lists the authority's bindings, unreleased first and then newest, each with both ends' node, line or slot, epoch and last heartbeat, the transit node, and the join of its newest generation; administrators read it with `GET /api/v1/node-link-routes` (`state`, `limit` up to 100, `offset`). The portal's *Node Link routes* page, shown to administrators of a native installation, lists the routes with a state filter and pages of 50, and opens one route's generations from `GET /api/v1/node-link-routes/{route}`: the issue record, each end's state and close with its cause, bank loss, an open card exchange and path, and the findings. The page reads only. It is checked on PostgreSQL by the list's order, filters, pages and limits, and by the DOM smoke test against a seeded route on SQLite, where the page is hidden, and on PostgreSQL.

Stage 43 bounded the authority's leg tables (NL-40, Node Link specification revision 0.19). `node_authority.prune` removes each generation whose last grant ended (`not_after`) and whose ends' records were all closed and last reported (`reported_at`) more than 30 days ago on the authority's clock, so a node's wrong clock cannot age its records; a generation that the authority issued but no end reported, or that an end reported without an issue record, follows the same rule. The issue record and both ends' records go in one statement under the write lock that the reports take too. A generation with an open record stays. The daily `prune-device-connections` (the `opengoip-prune.timer` of a native installation) runs it after the node's own leg records. It is checked on PostgreSQL through that command and directly, with each case of the rule, a second route with the same generation, and the join afterwards.

Stage 44 gave a node's own leg records a portal page (NL-39, Node Link specification revision 0.20). `GET /api/v1/node-link-legs` now takes `limit` (1 to 100, 100 by default) and `offset` and returns `total` with the items; its times are ISO 8601 instead of PostgreSQL's text form, and each item says whether the authority answered its latest revision, taking or refusing it (`reported`). The portal's *Node Link legs* page, shown to administrators of a native installation, lists the records with filters by end, by who ended the leg, by route and for open legs, in pages of 50. The page reads only. It is checked on PostgreSQL by the API's pages, totals, times and report state, and by the DOM smoke test against two seeded records and both filters.

Stage 45 gave the Python node's leg records a last report at a stop (NL-40, Node Link specification revision 0.21). `node_transit.run` calls the routes' `finish()` once the channel service stopped; `NodeRoutes.finish` waits for the owner end's leg tasks (`OwnerEnd.settle`, 5 seconds at most, `legs_unsettled` past it), because the relay writes a route's close record at the end of that task, then `LegRecords.finish` writes the queue and reports every unanswered record within 10 seconds (`leg_report_unfinished` past it, `leg_report_failed` on an authority error). Before, the closes that the stop caused stayed in memory and were lost, and the authority closed the records as `restart` only when the node registered again. It is checked offline by the order of the stop and the limits, and on PostgreSQL by a node stopped with a live leg whose close, `channel_lost` with the bank lost, the authority then holds.

Stage 46 gave the wire core the rules of a line leg, the first step of placement (b) (NL-31, NL-32, NL-T26, Node Link specification revision 0.22). `RouteEndpoint.owner` is separate from `side`: `RouteTable.open(..., toward=LINE)` makes an owner end at the card side whose `OPEN` goes toward the line, and `RouteTable.accept(..., side=LINE)` makes the line device end; an `OPEN` is taken only as the end it goes toward. The grant has a line leg flag (bit 2) and `node_grant.verify(..., toward=...)` holds a line leg's grant only toward the line, at the gateway node or the transit node, and a card leg's only toward the card (`leg`). `TransitTable` takes a line leg's `OPEN` from the SIM node and passes it to the gateway node, keeping each end's epoch for a close. The site agent has the same rules (`node_link.rs` `open_toward`/`accept_as`, `grant.rs`, the transit node in `relay.rs`), and `agent/vectors/node_link.json` and `grants.json` hold handwritten and fuzzed line legs and line leg grants. No node opens or serves a line leg yet: the line device end, the owner with two legs and the authority's bindings with an owner node follow.
