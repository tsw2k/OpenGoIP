# Development progress

The development repository supports FastAPI with PostgreSQL and the legacy stdlib/SQLite entry point. Production deployment and hardware admission remain pending.

| Stages | Status |
|---|---|
| 00 | Local audit complete. 84 application tests, 60 protocol tests, and the 20-section DOM check passed. Two primary asset hashes require recovery. [Stage 00 report](stage_reports/00_RESULT_EN.md) |
| 01 | Architecture and contracts complete. [Stage 01 report](stage_reports/01_RESULT_EN.md) |
| 02 | PostgreSQL foundation, schema upgrades, SQLite import, and API compatibility verified. [Stage 02 report](stage_reports/02_RESULT_EN.md) |
| 03 | PostgreSQL inventory, group permissions, and durable job lifecycle verified with a synthetic worker. [Stage 03 report](stage_reports/03_RESULT_EN.md) |
| 04 | Native SMS and USSD codecs, durable exchanges, and restart behavior verified in the PostgreSQL offline lab. [Stage 04 report](stage_reports/04_RESULT_EN.md) |
| 05 | RADMIN codec, reverse-web isolation, and scoped session revocation verified in the offline lab. [Stage 05 report](stage_reports/05_RESULT_EN.md) |
| 06 | Network observations, operator resolution, and roaming verified in the PostgreSQL offline lab and portal. [Stage 06 report](stage_reports/06_RESULT_EN.md) |
| 07 | Manager and native SIM sessions, binding reconciliation, and UDP and encrypted TCP framing verified in the PostgreSQL offline lab. [Stage 07 report](stage_reports/07_RESULT_EN.md) |
| 08 | SIMbank slot evidence, exclusive card leases, and native and T=0 card transport verified in the offline lab. [Stage 08 report](stage_reports/08_RESULT_EN.md) |
| 09 | PC/SC agent, mutually authenticated registration, reader ownership, and T=0 bridge verified with a mock driver and PostgreSQL. [Stage 09 report](stage_reports/09_RESULT_EN.md) |
| 10 | SoftSIM inventory supports identifiers, edits, and removal. The operator confirmed a SoftSIM assignment and cellular registration on one GHSFVT-1.1-68-2 GoIP-1. General hardware acceptance remains pending. [Stage 10 report](stage_reports/10_RESULT_EN.md) · [GHSFVT evidence](stage_reports/15_RESULT_EN.md#ghsfvt-switch-to-a-physical-sim-bank-slot) |
| 11 | SIM Summary, correlated balance queries, and scheduled SMS and controlled calls verified in the PostgreSQL lab. The free call directory supports manual home and roaming entries and optional welcome SMS numbers. [Stage 11 report](stage_reports/11_RESULT_EN.md) · [Free call directory](FREE_CALL_NUMBERS_EN.md) |
| 12 | The React NOC Summary and common inventory tables are available in the PostgreSQL portal. The offline checks cover scoped metrics, drilldown, layout revisions, wallboards, and gateway inventory creation on a small screen. [Stage 12 report](stage_reports/12_RESULT_EN.md) · [NOC guide](NOC_SUMMARY_EN.md) |
| 13 | Scoped service tokens, a durable event feed, signed webhooks, and Telegram and email reply drafts pass the offline PostgreSQL tests. The portal has reply previews and delivery history. Live provider admission remains pending. [Stage 13 report](stage_reports/13_RESULT_EN.md) · [Integration guide](INTEGRATIONS_EN.md) |
| 14 | The PostgreSQL deployment and restore exercise, runtime metrics, grouped transport expiry, and fixed DIST-08 benchmark are available. The VPS bootstrap uses a sparse Git checkout and supports HTTPS on a public IPv4 address. The Remote SIM latency test covers a synthetic transport profile. Hardware and production admission remain pending. [Stage 14 report](stage_reports/14_RESULT_EN.md) · [Runbook](RUNBOOK_EN.md) · [VPS deployment](GITHUB_DEPLOYMENT_EN.md) |
| 15 | The native VPS installer detects the IPv4 address and restarts Nginx to apply its listeners. The administrator command loads the installed package from any working directory. The portal adds devices by ID and password and displays the source endpoint. The SMS and USSD job path passes a native UDP socket test. The RADMIN broker opens device pages and forwards standard web forms through native TCP. Hardware acceptance and original server parity remain pending. [Stage 15 report](stage_reports/15_RESULT_EN.md) · [VPS installation](NATIVE_DEPLOYMENT_EN.md) |

The [hardware acceptance plan](../prompts/15_hardware_acceptance.md) defines the remaining bench evidence.

The native installer rebuilds the application on each upgrade. An upgrade test with a populated package cache applies schema 23 to a schema 22 database and starts the portal and RADMIN broker. [Stage 15 report](stage_reports/15_RESULT_EN.md)

Schema 24 stores SMBT32 slot observations. Read the bank in the portal to see confirmed presence, power, and reported card identifiers. The test uses a synthetic bank on a native RADMIN socket. [Stage 15 report](stage_reports/15_RESULT_EN.md)

The Remote SIM listener accepts the SMBT32 startup sequence with A93 before A1. The socket tests check the subsequent signed bank reports and the next A1 keepalive. [Stage 15 report](stage_reports/15_RESULT_EN.md#smbt32-startup-registration)

Schema 25 adds automatic SMBT32 card inventory from native reports and RADMIN status reads. The portal shows the rejection reason and the reported wire identity for accepted packet layouts. [Stage 15 report](stage_reports/15_RESULT_EN.md#automatic-smbt32-card-inventory)

Schema 26 adds gateway SIM identity and registration reports, MCC/MNC lookup, and current binding status. Native USSD requires a current gateway report for the assigned SIM. The native SIM Bank to GoIP data path still requires implementation and hardware acceptance. [Stage 15 report](stage_reports/15_RESULT_EN.md#sim-identity-assignment-confirmation-and-ussd)

Schema 27 adds equipment identity from RADMIN status pages. The portal can change or remove assignments before adapter dispatch and shows authenticated gateway diagnostic reports. The native SIM Bank to GoIP card data path remains open. [Stage 15 report](stage_reports/15_RESULT_EN.md#assignment-management-and-equipment-reports)

Schema 28 adds a native SIM route for authorized GoIP and SMBT32 profiles on TCP with RC4. A two-socket PostgreSQL test verifies binding, reset, both directions of card data transfer, confirmation, reconnect, and release. The native deployment guide gives the firmware settings and a packet capture procedure. Hardware acceptance remains pending. [Stage 15 report](stage_reports/15_RESULT_EN.md#native-sim-assignment-over-tcp-with-rc4) · [Native VPS guide](NATIVE_DEPLOYMENT_EN.md)

Schema 29 adds automatic SIM assignment for enrolled TCP endpoints. A gateway and bank with existing TCP 56012 settings can use a saved assignment. A new registration requires the base ID and SIM password. The socket tests cover ordinary TCP and TCP with RC4. [Stage 15 report](stage_reports/15_RESULT_EN.md#automatic-sim-assignment-over-tcp)

Schema 30 records modem IMEI from authenticated GoIP reports. The portal captures equipment identity from the normal device status page. Auto-provision learns a missing equipment serial from the first authorized download. [Stage 15 report](stage_reports/15_RESULT_EN.md#automatic-equipment-and-modem-identity)

Schema 31 adds a list of devices with RADMIN enabled and their current connection state. The Remote SIM binding view shows the selected slot's TCP and card status. The latest bench capture has no SIM Bank traffic. Hardware verification needs a capture that includes the selected slot. [Stage 15 report](stage_reports/15_RESULT_EN.md#radmin-device-list-and-live-sim-bank-status)

The next capture shows one A1 exchange with SIM Bank slot 129 and a server idle timeout. Slot 101 has no connection in the capture. The connection log identifies the TCP idle timeout and the A73 SMS Client ID report. [Stage 15 report](stage_reports/15_RESULT_EN.md#sim-bank-tcp-close-and-sms-client-id)

After a SIM Bank reboot, the bench capture shows the ATR and card data relay from slot 101 to the GoIP line. The listener now keeps the startup TCP connection open if the bank sends its ATR before A1. Cellular registration still requires hardware verification. [Stage 15 report](stage_reports/15_RESULT_EN.md#smbt32-startup-atr-and-first-captured-sim-relay)

The listener uses the bank's authenticated A76 and A77 reports when the same TCP connection registers with A1. The latest capture has no traffic from the SIM Bank. The VPS guide gives a procedure to capture the same test on the VPS and on the bank's LAN. [Stage 15 report](stage_reports/15_RESULT_EN.md#smbt32-identity-reports-before-a1)

The slot inventory shows the time of the last card observation, the time of the last Remote SIM check-in, and the current TCP connection state. The RADMIN read result gives the number of ICCIDs, IMSIs, and MSISDNs from the device response. [Stage 15 report](stage_reports/15_RESULT_EN.md#remote-sim-connection-recovery)

Schema 34 adds authenticated SMS keepalive data to **GoIP lines**. The native relay starts a new physical card exchange on the identified GHSFVT Long Command line. A socket regression verifies the switch from SoftSIM to a physical slot. The physical SIM Bank bench check remains open. [Stage 15 report](stage_reports/15_RESULT_EN.md#ghsfvt-switch-to-a-physical-sim-bank-slot)

Schema 35 adds an administrator-selected GoIP-1 SMS and USSD bench profile. Incoming SMS and USSD notifications use event authentication independently of the UDP source port for commands. UDP tests verify multipart submission, delivery report handling, and correlated USSD replies. Hardware verification remains open. [Stage 15 report](stage_reports/15_RESULT_EN.md#goip-1-sms-and-ussd-bench-profile)

Remote SIM accepts the GHSFVT call state reports and authenticated startup diagnostics. TCP keepalive monitors idle SIM Bank connections. For a new GHSFVT assignment that starts with A200, the server sends the peer type reply before C40 to restart the modem. If the path closes before A50, negotiation can start again when a device reconnects. Socket tests cover both SoftSIM and physical slots. Cellular registration after this change requires a hardware test. [Stage 15 report](stage_reports/15_RESULT_EN.md#remote-sim-connection-recovery)

The plain TCP listener can receive a bank ATR in separate TCP segments. A confirmed physical assignment on GHSFVT restarts the modem when the route opens again. **GoIP lines** waits for a matching SIM report before it shows current radio data for a new assignment. The network details use service names and show the available reports. [Stage 15 report](stage_reports/15_RESULT_EN.md#sim-bank-reset-response-and-line-status)

Schema 37 lets a physical assignment recover after a TCP disconnect during reset startup. Recovery requires a new authenticated session and no prior card command on the interrupted attempt. **Summary** counts the authenticated CS report and the confirmed native assignment. It shows when the report has no roaming data. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-startup-recovery-and-summary-registration)

The plain TCP parser keeps a split signed header after SIM data. A read failure on an authenticated connection identifies the enrolled slot. **Summary** shows live SIM Bank readiness, SIM path failures, and recorded Remote SIM events. It uses the configured SoftSIM MNC length to show the home network code. The physical test on slot 101 remains open. [Stage 15 report](stage_reports/15_RESULT_EN.md#split-tcp-headers-and-sim-bank-status-in-summary)

Schema 38 records the SIM Bank reset response. During startup, a route can wait for the bank to report the same card again. The portal shows the reset response, the last slot identifiers, and the card identity report event. [Stage 15 report](stage_reports/15_RESULT_EN.md#sim-bank-identity-reports-during-startup)

The physical switch test now covers a slot that stops responding with an open TCP connection. The USSD form shows registered lines that need a hardware profile. [Stage 15 evidence and checks](stage_reports/15_RESULT_EN.md#silent-sim-bank-slot-and-ussd-line-selection)

The TCP tests cover an idle GoIP Remote SIM session, SoftSIM startup after reconnection, and release after a SIM Bank connection closes. [Stage 15 report](stage_reports/15_RESULT_EN.md#goip-connection-recovery-after-a-sim-switch)

**Add SoftSIM** saves an enabled profile. Administrators can show and replace Ki and OPc in **Edit**. **Assign SIM** selects the built-in profile for the supported GHSFVT Long Command line. [SoftSIM procedure](SOFTSIM_LAB_EN.md#assign-softsim-on-a-ghsfvt-goip-1)

Schema 36 tracks live GoIP TCP connections. The listener completes a peer type exchange that has already started, then waits for card data and a current gateway report. The connection log shows the first card command and response separately from the reset response. [Stage 15 report](stage_reports/15_RESULT_EN.md#remote-sim-connection-recovery)

The operator confirmed GSM registration with a physical MTS SIM and with SoftSIM on the GHSFVT-1.1-68-2 GoIP-1. Schema 39 adds an administrator-selected profile for manual dial tests, SMS, and USSD. USSD requests clear their active state after an expired dispatch. The dial worker checks that the line is idle and records the gateway acknowledgment. Operator USSD and dial results still need a test on the equipment. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-registration-and-goip-1-dial-test)

Schema 40 automatically selects known GHSFVT capabilities. The USSD transcript records each menu step and its result. A configured operator profile can queue a single-step native USSD balance query. The GHSFVT SMS Server forwards decoded text and the sender. [Stage 15 report](stage_reports/15_RESULT_EN.md#automatic-gateway-capabilities-and-native-messaging)

The native relay retains a following plain TCP header when the endpoint ID arrives in parts. The bank route can start a fresh reset after a reconnect during default PPS. The socket suite also covers a framed bank connection with a plain TCP gateway. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-bank-tcp-header-and-pps-recovery)

Schema 41 adds the latest validated ATR to physical SIM properties and shows the template ATR for SoftSIM. GoIP line properties show up to 24 recent card exchange events with APDU headers and status words for recognized exchanges. [Stage 15 report](stage_reports/15_RESULT_EN.md#sim-atr-and-line-apdu-diagnostics)

The Remote SIM connection log identifies a transport timeout reported by the operating system. The socket checks cover a timeout while idle and a timeout while the server reads a card frame. [Stage 15 report](stage_reports/15_RESULT_EN.md#remote-sim-transport-timeout-reporting)

The native installer checks the packaged portal assets and the JavaScript served over HTTPS. The GoIP line detail can show the previous APDU exchange when the same SIM is assigned again. [Stage 15 report](stage_reports/15_RESULT_EN.md#installed-portal-assets-and-apdu-history)

The authenticated GoIP TCP session allows a missed A1 at the measured 20-second interval. The VPS report checks the selected SIM Bank slot, physical assignment history, and the served ATR and APDU assets. Recovery of slot 103 on the operator's bank remains open. [Stage 15 report](stage_reports/15_RESULT_EN.md#goip-idle-timeout-and-vps-report)

The GoIP line properties can show a released APDU exchange when the user has access to the line and the SIM. The December 3 VPS report confirmed stored ATR and APDU records and previous SMS and USSD results for slot 103. Its TCP timeout is still open for hardware diagnosis. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-evidence-and-apdu-history-after-release)

The active binding detail shows the stored ATR and the line exchange for its assigned SIM. The installer and the VPS report verify the script URL in the served HTML. The report lists slot and gateway events separately. [Stage 15 report](stage_reports/15_RESULT_EN.md#diagnostics-in-sim-bindings-and-portal-script-delivery)

The assignment selector shows the SIM Bank and physical slot number. The GHSFVT Long Command relay waits for the first bank reset reply while the GoIP repeats A50. The December 3 disconnect still requires bench verification. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-reset-retries-and-slot-selection)

The physical GHSFVT Long Command relay forwards one copy of a recognized T=0 GSM GET RESPONSE while the bank reply is pending. The December 3 VPS trace confirms two ATRs and one complete GET RESPONSE reply on slot 103. The reason for the next missing bank reply remains open. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-get-response-exchange)

The Linux Remote SIM listener now records TCP acknowledgment of A50 at a SIM Bank reset timeout. The December 3 VPS log confirms this timeout on slot 103. The capture began after the closure, so delivery of that reset remains unknown. [Stage 15 report](stage_reports/15_RESULT_EN.md#tcp-acknowledgment-at-sim-bank-reset-timeout)

The SMBT32 listener allows time for A1 after authenticated startup reports and saves valid ATRs from those reports for the matching card. The portal opens ATR and APDU details without an HTML feature flag. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-startup-reports-and-diagnostic-sections)

The VPS report shows the APDU trace and connection events near the most recent closed physical SIM exchange for the selected line and slot. The December 3 report confirms a saved ATR and 22 APDU trace entries for slot 103. [Stage 15 report](stage_reports/15_RESULT_EN.md#vps-report-for-a-closed-physical-sim-exchange)

The portal and API require a live Remote SIM TCP session and a matching card report for a new physical SIM Bank assignment, replacement, or retry. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-assignment-availability)

The **SIM Bank slots** table and the assignment options use one availability check. The form shows only the physical cards which pass this check. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-assignment-availability)

The plain TCP relay retains a partial Long Command GET RESPONSE block. The GoIP line shows the saved ATR and the recent card exchanges across a reconnect of the same confirmed assignment. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-get-response-framing-and-trace-retention)

The server saves manual SIM Bank assignments while an eligible slot is offline. The native relay starts the exchange after the slot registers and reports the matching card. [Stage 15 report](stage_reports/15_RESULT_EN.md#offline-physical-sim-assignment)

The native relay forwards A11 and reports loss of the bank socket to the assigned GoIP session. The VPS report includes the gateway control events near the closed exchange. [Stage 15 report](stage_reports/15_RESULT_EN.md#sim-bank-card-loss-and-gateway-notification)

The native relay can forward a bounded repeat sent by the GoIP during physical SIM startup. The VPS report shows the current exchange and the job status before dispatch. [Stage 15 report](stage_reports/15_RESULT_EN.md#gateway-repeats-during-physical-sim-startup)

The APDU table shows the complete recorded response inside the dialog. Connection events distinguish a repeat held for TCP acknowledgment, and the VPS report shows other slot closures near the selected exchange. [Stage 15 report](stage_reports/15_RESULT_EN.md#tcp-delivery-during-the-december-4-physical-sim-exchange)

The Remote SIM listener accepts both observed ICCID report lengths. The slot, SIM card, binding, and assigned line show consistent card update and slot check-in times. The connection log includes modem restart controls. [Stage 15 report](stage_reports/15_RESULT_EN.md#slot-timestamps-and-smbt32-iccid-frames)

An operator can retry a closed physical exchange with an unknown assignment outcome. The new assignment waits for a fresh gateway reset and keeps the previous exchange in history. [Stage 15 report](stage_reports/15_RESULT_EN.md#manual-restart-after-a-closed-physical-exchange)

The inventory normalizes ICCIDs with up to two trailing F characters. The native A77 parser accepts the supported text lengths and preserves the following authenticated frame. [Stage 15 report](stage_reports/15_RESULT_EN.md#iccid-card-file-and-text-report)

The physical SIM relay waits for fresh authenticated bank traffic before it starts a new exchange on a quiet TCP connection. The socket test verifies startup after the next A1 on that connection. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-startup-after-slot-silence)

The listener closes a silent SIM Bank slot TCP connection after 35 seconds as the Scheduler does. The socket test checks expiry and a new connection with A1 for TCP and TCP with RC4. [Stage 15 report](stage_reports/15_RESULT_EN.md#silent-smbt32-tcp-session-expiry)

The wider SIM binding and GoIP line dialogs wrap the recorded APDU hex and explain standard SIM commands, file selections, and status words. [Stage 15 report](stage_reports/15_RESULT_EN.md#readable-apdu-diagnostics)

The SMBT32 relay refreshes the selected endpoints for a new assignment and sends a C92 enable at slot admission. APDU diagnostics show an identical file SELECT received again before the response. [Stage 15 report](stage_reports/15_RESULT_EN.md#smbt32-reconnect-on-a-new-fixed-assignment)

Schema 42 adds a default SMS service centre to SoftSIM profiles. The GSM and USIM templates return it through EF_SMSP. The files include EF_SMSS and the GSM EF_BCCH requested in the registered GoIP-1 trace. [Stage 15 report](stage_reports/15_RESULT_EN.md#softsim-sms-parameters-and-gsm-startup-files)

The physical SIM trace shows a GET RESPONSE repeat when the relay forwards it. Linux timeout events track TCP acknowledgment for the first send and the repeat. The two results can differ on the same connection. [Stage 15 report](stage_reports/15_RESULT_EN.md#tcp-acknowledgment-of-the-first-and-repeated-get-response)

The Linux listener discards pending writes and resets the bank TCP connection when an expired slot socket still has unacknowledged output. A loopback test checks the reset and a fresh A1 for the same slot. [Stage 15 report](stage_reports/15_RESULT_EN.md#pending-sim-bank-tcp-data-after-a-timeout)

Schema 43 fences previous SoftSIM sessions that reached reset. New SoftSIM sessions can recover from a gateway TCP interruption during read-only startup. A closed assignment can also use the existing **Retry** action. [Stage 15 report](stage_reports/15_RESULT_EN.md#softsim-recovery-after-a-read-only-startup)

The Remote SIM report now shows SoftSIM assignment history and the latest SoftSIM APDU trace for the selected line. It prints the last cellular report time to help identify reports from an earlier exchange. [Report command](NATIVE_DEPLOYMENT_EN.md#check-a-remote-sim-assignment)

The Linux listener also discards unacknowledged TCP output when a GoIP session expires. The socket test checks the reset and a fresh GoIP registration. [Stage 15 report](stage_reports/15_RESULT_EN.md#pending-goip-tcp-data-after-a-timeout)

The December 5 GoIP-1 report confirms SoftSIM registration after the operator created a new assignment. The gateway reads EF_SMSP and updates EF_BCCH. The native fixture checks both operations with the nine-file DF_GSM response. [Stage 15 report](stage_reports/15_RESULT_EN.md#softsim-registration-after-a-new-assignment)

The physical Remote SIM trace identifies repeated default T=0 PPS requests. Linux TCP timeout events record separate delivery results for the first PPS request and its latest repeat. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-pps-delivery-after-reset)

The physical relay keeps the card exchange pending after a recognized T=0 procedure byte. The TCP fixture checks a split SELECT and a matching GoIP report received before the final status word. [Stage 15 report](stage_reports/15_RESULT_EN.md#split-select-and-the-gap-after-the-card-response)

The physical Remote SIM relay forwards APDU traffic from memory while database writes wait. Registration, route checks, and diagnostics share a bounded PostgreSQL connection pool in the listener. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-apdu-forwarding-during-postgresql-writes)

Physical route lifetime follows the current authorized sessions and card identity. A fresh bank session can recover an interrupted assignment without replaying the interrupted card command. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-sim-recovery-and-control-frame-forwarding)

Physical routes can recover on later authenticated slot sessions after the third attempt. An established TCP peer receives its A1 reply while PostgreSQL writes wait. [Stage 15 report](stage_reports/15_RESULT_EN.md#physical-reset-and-tcp-keepalive)

Remote SIM socket fixtures cover failed PostgreSQL enrollment checks, recovery at an authenticated plain TCP frame boundary, and a fresh reset on the same bank session after a completed T=0 exchange and GoIP reconnect. [Stage 15 report](stage_reports/15_RESULT_EN.md#remote-sim-keepalive-and-reconnect-recovery)

Administrators can manage the optional native PPTP listener and per-device credentials. The portal uses a local Unix socket to manage the host service. The listener requires MS-CHAPv2 and MPPE. The VPS firewall blocks forwarding from the device tunnels. [Stage 15 report](stage_reports/15_RESULT_EN.md#optional-pptp-device-vpn)

The PPTP service opens TCP 1723 and GRE on the VPS IPv4 address at startup and removes the managed host firewall rules at shutdown. [Stage 15 report](stage_reports/15_RESULT_EN.md#pptp-firewall-lifecycle)

The Device VPN page checks the managed TCP 1723 and GRE rules. Administrators can restore host firewall rules and tunnel isolation while the PPTP listener stays active. The PostgreSQL, portal DOM, and Linux network namespace checks passed. Device testing on the VPS remains pending. [Stage 15 report](stage_reports/15_RESULT_EN.md#pptp-firewall-check-and-repair)

The Device VPN synchronizes enabled gateway and SIM Bank accounts from inventory. Each account uses the saved serial number and a common RADMIN password. A new account preserves existing sessions and the migration preserves assigned tunnel addresses. The PostgreSQL and portal DOM checks passed. Live device tests remain pending. [Stage 15 report](stage_reports/15_RESULT_EN.md#automatic-pptp-accounts)

The optional Device VPN installation starts PPTP automatically. The native readiness check verifies the Poptop process with the `ss` binary from iproute2. An explicit disable setting survives upgrades. The portal shows startup errors and lets an administrator retry the listener. [Stage 15 report](stage_reports/15_RESULT_EN.md#pptp-startup-by-default)

The native Device VPN uses OpenGoIP modules for PPTP control, enhanced GRE, PPP, MS-CHAPv2, and 128-bit stateless MPPE. Linux TUN carries IPv4 traffic to the existing tunnel firewall. The service uses the existing accounts. Device acceptance remains pending. [Stage 15 report](stage_reports/15_RESULT_EN.md#native-opengoip-pptp-listener)

Device VPN refreshes the PPTP listener state and reports startup failures. It shows the SIM Server settings by device after Remote SIM starts listening. The PostgreSQL and portal DOM checks passed. [Stage 15 report](stage_reports/15_RESULT_EN.md#live-device-vpn-status-and-sim-server-settings)

The Device VPN account timer uses each device's own RADMIN password. It can enroll devices with an empty inventory serial when the accepted RADMIN registration identifies them by serial number. The portal displays accounts as they become available. [Stage 15 report](stage_reports/15_RESULT_EN.md#provision-pptp-accounts-from-radmin)

The GoIP gateway reached CHAP Success on the VPS and requested 40-bit stateless MPPE. The PPP session now negotiates this mode from the device's CCP messages. [Stage 15 report](stage_reports/15_RESULT_EN.md#negotiate-40-bit-mppe-for-goip)

Decentralized nodes, phase 1: schema 44 adds a stable node UUID and persisted Node Link epochs. The stdlib Node Link codec carries device frames unchanged with route, generation and epoch fencing. A relay peer session presents a remote card side to the existing relay, and end-to-end delivery reports keep the reset and GET RESPONSE repeat checks valid across nodes. Offline and relay adapter tests passed; the PostgreSQL schema tests are pending on the lab VM. No channel service exists yet. [Stage 16 report](stage_reports/16_RESULT_EN.md)

Site agent route owner (NODE-28): `tools/agent_vectors.py` drives the unchanged Python relay on a fake clock and stores its outputs as differential trace vectors. The Rust crate `agent/` adds the native SIM wire, ATR, card trace and the route owner core, which reproduces all 181 relay scenarios and the wire vectors. The agent has no sockets or Node Link endpoint yet. [Stage 17 report](stage_reports/17_RESULT_EN.md)

Site agent Node Link endpoint: the Rust agent ports the Node Link codec, route endpoint, table and delivery tracker against vectors from `goipcore/node_link.py`, and joins the owner core to its card leg. The relay traces replayed across Node Link between two nodes match the Python relay; this exposed a keepalive gap, now rule NL-34. [Stage 18 report](stage_reports/18_RESULT_EN.md)

Site agent device listener: the Rust agent ports the device transports (MD5 signature, RC4, `tcp_rc4` and `udp_rc4` framing), the plain TCP packet reader and device admission against a local credential table. Vectors come from the unchanged Python listener; its plain TCP reader runs on a virtual clock so that receive gaps and deadlines are compared too. [Stage 19 report](stage_reports/19_RESULT_EN.md)

PostgreSQL suites on the lab VM for stages 16 to 19: 159 of 163 passed, including all Node Link schema and relay peer session tests; the 4 failures occur unchanged on the upstream base (PC/SC fixture CA rejected by Python 3.14, one `gsm_state` assertion in `test_sim_control`).

Site agent listener connection loop: the Rust agent ports `SimConnections.handle` for `tcp` and `tcp_rc4`. The unchanged Python loop runs on the virtual clock with a recording route owner; 420 device connections give the same ordered log of socket writes, owner calls and store writes in both. [Stage 20 report](stage_reports/20_RESULT_EN.md)

Site agent relay over the owner core: the Rust agent implements the listener's `Relay` for local routes, with the line and bank slot on one node. The unchanged Python listener and `NativeRelay` serve both connections on the virtual clock; 298 scenarios give the same ordered log of socket writes, relay events, trace entries, route closes and connection observations in both. [Stage 21 report](stage_reports/21_RESULT_EN.md)

Site agent remote card legs: the agent's relay serves routes whose bank slot is on another node (placement (c)): the owner end runs the card leg on Node Link, and the bank's node is the card device end. The full-stack scenarios replayed with the line and bank slot on two agents give the Python log of the local relay; the work added Node Link rules NL-35 to NL-37 (startup ATRs, plain TCP reader hints, leg close and records). [Stage 22 report](stage_reports/22_RESULT_EN.md)

Site agent sockets and accept loop: on Linux the agent accepts `tcp` and `tcp_rc4` device connections from the device networks, up to 256 at a time, serves each with the connection loop on its own thread over a non-blocking socket, and runs the route checks of the shared relay. The full-stack scenarios that need no route check or scripted acknowledgement run in real time over loopback TCP: every device receives the bytes the Python reference wrote to it, with the same records, whether it ends with FIN or with a reset. The stack vectors now tell aborts (`expire_tcp_socket`) from closes. [Stage 23 report](stage_reports/23_RESULT_EN.md)

Site agent UDP registration path: the agent serves `udp` and `udp_rc4` registrations as `SimDatagrams` does: size and device network filter, a 64-datagram queue, admission of each datagram and the reply to its sender. 213 datagram scenarios from the unchanged Python listener give the same log of replies, rejections and store writes, and the 197 that fit the queue give it again over loopback UDP. [Stage 24 report](stage_reports/24_RESULT_EN.md)

Site agent Node Link channel: the agent holds its channels as plain TCP inside a WireGuard tunnel, with each peer's node UUID pinned to its tunnel address. A NAT node dials its public anchor, two public nodes keep the channel dialled by the lower node UUID, and the channel does `HELLO`, `PING`, silence and the channel-scoped violations of the spec. A lost channel ends the card legs to that node, and the node epoch is committed before any channel. The 37 real-time stack scenarios run across a real channel between two agents give every device the bytes of the Python reference with a local bank. [Stage 25 report](stage_reports/25_RESULT_EN.md)

Site agent binary: `opengoip-agent` runs the agent from a configuration file, commits the node epoch, serves devices and Node Link channels, logs to standard error and stops on SIGTERM. Until the authority client exists, the file holds the credential table, the peers, the bindings the node opens and the card legs it accepts. Two agent processes, a gateway site and a SIM site on loopback addresses, carry the 23 real-time stack scenarios with one route open, with the route opened by the gateway agent itself. A restarted gateway opens the route again with a higher generation. A systemd unit and example configurations ship with the crate. [Stage 26 report](stage_reports/26_RESULT_EN.md)

Node authority and its client: schema 45 adds the authority's nodes, grant keys and cross-site bindings. `python -m goipcontrol node-authority` serves the Node Link control plane (NL-27) as plain HTTP inside the WireGuard tunnel and knows each node by its enrolled tunnel address. It registers nodes with their epochs, takes heartbeats, publishes the Ed25519 grant keys, gives each gateway node its bindings, and on `OPEN` raises the generation durably and signs a 10-minute grant (NL-17). The signing keys are stored encrypted with a wrapping key from the settings. The operator enrolls nodes, adds and releases bindings and adds and revokes keys with `node-*` commands. With `authority =` in its configuration file, `opengoip-agent` takes its cross-site bindings and keys from the authority on a background thread and opens every route with the generation and grant it assigns. The SIM site checks each grant offline. A released binding closes its route. Without an authority the agent runs as in stage 26. Shared grant vectors from the Python reference, real-socket tests of the client, two agent processes with a test authority, and the Python authority on PostgreSQL with two agent processes check the contract. Grant renewal on live legs, transit, and catalogue, policy and observations are not implemented. [Stage 27 report](stage_reports/27_RESULT_EN.md)

Grants of live card legs (NL-22): the gateway agent renews the grant of each live card leg at the authority once half of its lifetime has passed and sends it as Node Link `GRANT`. The SIM agent checks the grant in force at every route check and takes renewals that keep the leg's profile. When the grant expires, no new card exchange starts, and an exchange in progress may finish within 35 seconds; then the leg closes with `CLOSE(grant_expired)`. A grant whose key is no longer published closes the leg with `CLOSE(grant_revoked)`. The authority keeps a key published for one grant lifetime after its window ends. Node Link specification revision 0.4 records these rules. Relay tests with a scripted authority, an agent-process test with a test authority, and the Python authority driving two agent processes check them. [Stage 28 report](stage_reports/28_RESULT_EN.md)

Peers from the authority (NL-08, NL-27): with an authority, a site's Node Link peers come from the authority, as its bindings do, and a `[peer]` section is an error. `GET /nodes/{node}/peers` lists the nodes that share an unreleased binding with the caller, with their tunnel addresses and registered listen ports. The agent dials the public peers, accepts channels only from the listed addresses, and follows the list while it runs. A peer that leaves the list or moves to another tunnel address loses its channel and card legs; a peer with a new listen port is dialled there without dropping its open channel. The gateway agent also stops asking the authority for a generation while the binding's line device is absent. Node Link specification revision 0.5 records the peer list. Channel tests over loopback, real-socket client tests, two agent processes with a test authority, and the Python authority driving two agent processes check it. [Stage 29 report](stage_reports/29_RESULT_EN.md)

Transit forwarding (NL-10): a binding between two NAT sites names a public transit node, and schema 46 keeps it with the binding; the grant signs it as part of the descriptor. Each site has the transit node as its peer for that binding, and the transit node has both sites. The authority grants an `OPEN` through the transit node only while that node is registered with its listen port. The gateway agent sends the route to the transit node. The transit node checks the grant offline, takes the `OPEN` only from the gateway node, forwards the route's envelopes between the two sites with `hops` 1, and refuses what crossed a transit node already or comes from a node outside the route. When it loses one site it closes the route at the other: the gateway ends the route as on a lost bank slot, and the SIM site frees the bank slot and keeps it connected. The SIM site takes a transit route only from the named transit node. The operator names the transit node (`node-binding-add --transit-node`); selection by measured RTT waits for route-level `PING`. Node Link specification revision 0.6 records the rules. Relay tests over an in-memory network, three agent processes with a test authority that play a stack scenario byte for byte through the transit node, and the Python authority driving three agent processes check it. [Stage 30 report](stage_reports/30_RESULT_EN.md)

Route-level `PING` (NL-23): the gateway agent sends a route `PING` each second on every card leg it owns and measures the path end to end, through a transit node too, on its monotonic clock. RTT and variation are smoothed as RFC 6298 smooths TCP's; a `PING` without a `PONG` within the limit counts as lost. Schema 47 lets the operator give a binding an RTT limit (`node-binding-add --rtt-limit-ms`, 1 to 2000 ms) for its profile's modem and card; the gateway caps every limit at 2000 ms, the relay's GET RESPONSE repeat gap, which is also the limit of a binding without one. After three samples, once RTT plus four times the variation reaches the limit, the gateway closes the leg with `CLOSE(path_degraded)` and ends the route as on a lost bank slot; the SIM site frees the bank slot and keeps it connected. The gateway then refuses the route's next `OPEN` for 10 seconds, and while the channel to the next hop is as slow as the limit, without asking the authority for a generation. Transit selection by RTT is not part of this stage. Node Link specification revision 0.7 records the rules. Relay tests on a stepped clock with per-channel latency, two agent processes joined through a delaying TCP proxy, real-socket client and configuration tests, and the Python authority driving two agent processes check it. [Stage 31 report](stage_reports/31_RESULT_EN.md)

WireGuard peers from enrollment (NL-12, NL-27): schema 48 lets the operator enroll a node with its WireGuard public key and, for a node that others reach directly, its underlay endpoint (`node-enroll --wg-public-key --wg-endpoint`); a key names one node. The peer list carries both. With `wireguard_peers` in its configuration, the agent writes the WireGuard peers of that list to a file, whole and only when they change: each peer's key, its tunnel address as the only allowed IP, its endpoint, and a keepalive when the site is NAT. The agent still holds no key and no capability. Root applies the file with `opengoip-agent --wireguard-apply`, which a systemd path unit runs: it checks the file again (only `[Peer]` sections, one `/32` inside the tunnel network each, no key or address of the base configuration or twice, at most 256 peers), joins it to the operator's base configuration without its `wg-quick` keys, and runs `wg syncconf`. `node-wg-peers` renders the authority host's peers in the same format. Node Link specification revision 0.8 records the rules. Unit and file tests, two agent processes with a test authority and a recording `wg`, and the Python authority driving two agent processes check it; no real WireGuard interface was configured. [Stage 32 report](stage_reports/32_RESULT_EN.md)
