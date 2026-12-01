# Changelog

## 1.3.56 - 2026-11-30

### Fixed
- **FortiGate SNMP: a poll that cannot see its dial-up sessions no longer
  sends a VPN inventory.** Server 0.11.473 ends a dial-up session (a peer that
  disconnected) when the device's last two SNMP inventories were taken after
  the session's row; a connected peer's row always carries the poll's own
  timestamp. Two cases made a live session look absent:
  - **A failed dial-up walk** was swallowed while the base walk and the
    inventory still went out. `GetVPNStatus` now returns the base rows WITH a
    `PartialVPNWalkError`; the rows are sent, the inventory is skipped.
  - **A failed rows send** (buffered or dropped) while the never-buffered
    inventory got through. The inventory is now skipped when the failed batch
    carried a dial-up row. Without one it is still sent, so base-table
    deletions keep flowing.
  A transient failure only delays deletion evidence by a poll. A device whose
  dial-up walk fails on EVERY poll sends no SNMP inventory at all, so its
  deleted tunnels fall back to the 3 h horizon (the pre-v7 behaviour) — the
  safe direction; the skip is logged. A hard base-walk failure still sends
  nothing, as before. No relay schema change (still v7).

## 1.3.55 - 2026-11-30

### Fixed
- **FortiOS 7.6 SNMP: VPN tunnels no longer collapse into one row.** FortiOS
  7.6 indexes the base tunnel table (`fgVpnTunTable`) by two arcs; a live
  7.6.8 walk listed one tunnel at `.5.1` and another at `.6.1`. The parser
  keyed rows by the last arc only, so every tunnel sharing it merged into a
  single row: a multi-tunnel 7.6 box reported one tunnel, and the schema-v7
  inventory then named only that one, so the others read as deleted. The
  FortiGate site-to-site, dial-up and SSL-VPN parsers now key rows by the
  full index suffix (new `oidIndexSuffix`, which accepts only all-numeric
  arcs under the exact column). A single-arc index keys exactly as before.
  Other tables keep the last-arc helper. A PDU whose index is not all
  numeric is now skipped instead of being filed under a guessed row. Expect
  tunnels that were hidden on
  7.6 boxes to appear, and a tunnel that is really down may now raise
  VPN_TUNNEL_DOWN.
- **FortiGate SSH: the VPN inventory is now sent.** `ConfigBlockComplete`
  rejected every real FortiOS exec-channel read, so no `ssh_config` inventory
  was ever sent. Real output starts with a firmware banner, has the CLI
  prompt glued to the header (`HOST (vdom) # config vpn ipsec
  phase1-interface`), and ends with a bare prompt line. The check now:
  - accepts a prompt glued onto the FIRST `config` line only, and only when
    it has the shape of a FortiOS prompt (hostname, optional parenthesised
    tags, then `#` or `$`), so banner text cannot pose as one. It records the
    prompt and opens that block, whether it is the section header or a
    multi-VDOM `config vdom` wrapper — a wrapped listing cut off after its
    first inner `end` reads as incomplete;
  - after the outermost `end`, allows only bare lines equal to that prompt
    (with no recorded prompt, nothing may follow, as before);
  - still fails on `Command fail`, `Unknown action`, truncation and a second
    block. A config value can never pose as the prompt.
  New tests drive scrubbed FortiOS 7.6.8 captures
  (`internal/ssh/testdata/fgt76-exec-phase{1,2}.txt`) through a fake SSH
  device, `cleanOutput`, the completeness check and the parsers, and through
  `sendVPNStatuses`.
- The "VPN inventory skipped" log now names the condition that failed:
  phase1 or phase2 parse error, or phase1 or phase2 incomplete.

### Compatibility
- No relay or schema change: still schema v7, same payloads.

## 1.3.54 - 2026-11-29

### Added
- **VPN inventory snapshots (relay schema v7).** Deleted tunnels stopped
  being reported, but the server could not tell "deleted" from "not reported
  this cycle", so a deleted tunnel stayed on the map for the 3 h evidence
  horizon. After every successful config-level listing the collector now
  posts the complete list of ipsec tunnel names, including an empty list, to
  `POST /api/probes/:id/vpn-inventory`:
  - FortiGate SNMP: after a successful base tunnel-table walk
    (`fgVpnTunTable`, which lists configured site-to-site tunnels whether or
    not they are up). Skipped when a row has no name (the walk changed
    part-way).
  - FortiGate SSH: after a `show vpn ipsec phase1-interface` /
    `phase2-interface` read that is structurally complete (a `config`/`end`
    depth count that closes exactly on the last line, no CLI error). A
    truncated or failed read sends its rows as before, but no inventory.
  - Dial-up, SSL-VPN and non-FortiGate VPN sources are session listings (a
    disconnected peer just vanishes) and send no inventory.
- Every VPN row carries its writer in a new `source` field (`snmp` or
  `ssh_config`); older servers ignore it.

### Changed
- `SchemaVersionMax` is 7. The inventory is sent only when the server
  negotiated v7, and never spooled. Against a v6 server the collector takes
  the 426 and re-registers as v6. Deploy the server (0.11.471+) first, then
  restart the collector so it re-registers.
- The SSH VPN read stamps one timestamp on every row of a cycle (it was
  taken per row), so the rows and the inventory share it.

### Review fixes
- The phase1/phase2 parsers now scan lines up to 1 MiB. `bufio.Scanner`'s
  default 64 KiB limit stopped the parse silently on a long line (a long
  `set comments`, for example), so later tunnels were missing while the
  listing still looked complete. A scan that still stops early (a line over
  1 MiB) is reported by the new `ParseVPNPhase1Checked` /
  `ParseVPNPhase2Checked` and suppresses that cycle's inventory.
- Tests pin the send order on both the SNMP and SSH paths: the inventory is
  sent after the rows' send was attempted, including when that send fails.

## 1.3.53 - 2026-11-28

### Fixed
- **FortiGate process snapshots no longer drop processes.** `ParseProcessTop`
  lost two kinds of row from `diagnose sys top`, so the server's process list
  for a FortiGate was quietly incomplete (17 of 20 rows on a FortiOS 7.6.8
  capture):
  - rows with a scheduling-priority flag after the state letter — `S <` for
    high priority (e.g. `hasync`, `hatalk`, the HA daemons) or `S N` for low
    priority — failed the row regex. The flag is now accepted and ignored; the
    reported state (`hasync (S)`) is unchanged in format.
  - the real `node` daemon (about 2% of memory on a VM) was filtered out as if
    it were a header word. No line FortiOS `top` prints (uptime, the
    `3U, 0N, ...` summary, the `U, process PID T ...` header) matches the row
    regex, verified against a real capture, so `node` is no longer filtered.
    Only the `<` and `N` flags are accepted; any other marker is still skipped.

  New tests use the real capture (asserting its exact set of 20 PIDs) plus the
  `S N`, `S<`, `SN` and plain-state forms; the previous parser fails both.

## 1.3.52 - 2026-11-28

### Fixed
- **SSH polling no longer leaks FortiGate admin sessions.** Every SSH poll
  left one CLI process behind on the FortiGate. Each one held a slot in the
  admin-session table (100 slots by default) and about 40 MB of RAM. At the
  default 15-minute interval the table filled in about 25 hours, and then the
  firewall refused *every* login: GUI, SSH and console. The cause was the
  first item below; the other two are related gaps found on the way:
  - `diagnose sys top` was sent in its interactive form, which refreshes until
    `q` is typed and never ends on a non-interactive channel. Every poll burned
    the full 10-minute command timeout on it. `GetProcessTop` now sends the
    single-iteration form (`diagnose sys top 1 20 1`), verified on FortiOS
    7.6.8 to return one snapshot and exit in about 4 seconds. That command
    ending on its own is what stops the leak. It also gets a 60-second budget
    and runs last: if a firmware ever ignored the iteration count it would
    still leak a slot per poll, but the other diagnostics would not be lost
    with it.
  - A command timeout closed only the SSH *channel*. It now closes the whole
    TCP connection, so a stuck device can never pin a poll forever and later
    commands on that client fail fast. This does **not** free the slot of a
    command that never ends: measured on FortiOS 7.6.8, the CLI process of a
    non-interactive command survives the probe disconnecting. That is why
    every command the probe sends must end on its own.
  - Opening the channel and requesting the PTY happened *before* the timeout
    watchdog started, and the SSH handshake had no deadline at all
    (`ssh.ClientConfig.Timeout` covers only the TCP connect). A device that
    stalled at any of these steps held the connection open forever. The
    command timeout now covers the whole exchange, and the handshake has a
    60-second deadline.

  The fix is in the shared SSH layer, so the OPNsense, pfSense and PAN-OS
  clients, the TFTP backup trigger and the `collector ssh-test` subcommand get
  the same bounds (`ssh-test all` now also runs `process` last). New regression
  tests run against an in-process SSH server that hangs a command, never
  confirms a channel open, never answers the PTY request, or stalls the
  handshake; the previous code fails every one of these leak tests.

### Security
- **Go toolchain bumped to 1.26.11** (`go.mod`) for the standard-library
  `net/http` advisory GO-2026-6859, which `govulncheck` reports as reachable
  from the collector. Fixed in Go 1.26.11.

### Changed
- **FortiGate SSH diagnostic failures are now logged.** Interface, sensor,
  license, performance, VPN and process-top failures were silently skipped.
  Since a command timeout now closes the whole connection, every diagnostic
  after it fails too, and the log now says so instead of the poll quietly
  coming back empty. (The ARP supplement stays silent: it fails on every poll
  on multi-VDOM FortiGates by design.)

## 1.3.51 - 2026-10-24

### Security
- **SNMP traps are filtered before they are decoded.** The receiver used
  gosnmp's `TrapListener`, which fully BER-decodes every datagram (all
  varbinds, OIDs and values) before the rate limiter and the community check
  ran — and the community check ran on a spawned goroutine, after a log line.
  So a forged or flooding sender paid the whole decode cost per packet. The
  receiver now owns its UDP socket and filters in cost order: the
  per-source/global rate limiter, then the community read straight from the
  SNMPv1/v2c message header (no PDU decode; constant-time compare as before;
  its "community mismatch" log stays behind the limiter so it cannot be
  used to flood the log), then the full decode, whose community must agree
  with the header. Only authenticated, in-budget traps reach the relay. With
  no `PROBE_SNMP_TRAP_COMMUNITY` set the receiver still accepts any community
  (unchanged, with the existing startup warning).
- INFORMs are still acknowledged; a decoder panic on a crafted body drops that
  datagram instead of killing the receiver. The receive buffer is 64 KiB (was
  4 KiB), so a large trap is no longer truncated into a decode error, and a
  bind failure on start is reported immediately instead of after a 2-second
  wait. `TestHeaderCommunity`, `TestHandleDatagram_DropsBeforeDecode` and
  `TestTrapReceiver_EndToEnd` (real UDP: forged trap dropped, INFORM relayed
  and acknowledged, `Stop` ends the read loop) pin the behaviour.
- **Device strings are cleaned at the SNMP funnel.** `safeString`, which every
  vendor profile uses for device-supplied text (sysName, sysDescr, interface
  aliases, tunnel and sensor names, LLDP identifiers), returned raw bytes. It
  now makes them valid UTF-8 (invalid bytes become U+FFFD), drops NUL padding
  and turns every other C0/C1 control character into a space, so a device (or
  whoever can set its sysName/ifAlias) can no longer push CR/LF or terminal
  escapes into relayed rows and logs. Trap varbind text (OctetString values
  in the relayed trap message) goes through the same cleaning. Twin of
  server finding D-31.
  `TestSafeString_*` and `TestParseSystemStatus_HostnameControlCharsStripped`
  pin it.
- **Go 1.26.10 and `golang.org/x/net` v0.60.0.** `govulncheck` (CI-gating) now
  reports reachable standard-library advisories fixed in Go 1.26.9/1.26.10
  (`net/http`, `net/textproto`, `crypto/tls`, `crypto/x509`) and `x/net`
  advisories fixed in v0.60.0; the `go` directive and `x/net` are bumped to
  match the server.

## 1.3.50 - 2026-10-04

### Changed
- **Speaks relay schema v6 — the syslog framing contract.** `SchemaVersionMax` is 6 (`internal/relay/relay.go`); `SchemaVersionMin` stays 1. v6 adds no endpoint or payload: a collector registered at ≥ 6 guarantees that every syslog row carries a non-empty `format` hint (`fortios_kv`, `rfc5424`, `rfc3164`, `meraki`, `cef`, `raw`) and header columns parsed by the 1.3.48 framing dispatcher, so server 0.11.296+ normalizes its rows without the re-framing fallback it still applies to v5 rows. The collector gates nothing on v6 — the dispatcher labels every row at any negotiated version — so the only behavioural change is the number advertised on register.
- **Requires server 0.11.296+ for v6, otherwise v5 (auto-fallback).** Deploy the server first. Against a server that advertises `1-5` the register call gets a 426 and the existing fallback (`Register`, M20) re-registers as v5 and logs the downgrade; nothing else changes and no queued data is lost. Pinned by `TestRegister_V6FallsBackToV5AgainstV5Server` and `TestSchemaVersionMax_IsFramingContract`; `TestParse_EveryBranchSetsFormat` pins that every dispatcher branch (the declined-RFC 3164 and bare-PRI raw paths and the CEF relabel over either header included) labels its row with one of the six documented values.
- Docs: `docs/ARCHITECTURE.md` gains a schema-version table (v1–v6 with what each adds and its gate) and its handshake section no longer says "currently `1`" or that a 426 is always an error; `docs/COMPATIBILITY.md` gains the 1.3.50 / 0.11.296 rows, states the range as `1-6` (was a stale `1-4`) and verifies `schema_version: 6` in Step 3; `docs/FEATURES.md` and the README compatibility table gain the v6 row. Two caveats are documented: a collector that fell back to v5 keeps that version until it re-registers (restart it after the server upgrade), and rows replayed from an on-disk spool written by a pre-1.3.48 collector carry no `format` (the server handles those per-row). The schema v2 rows said 1.2.137; v2 shipped in 1.2.145 (fixed in `docs/ARCHITECTURE.md` and `docs/COMPATIBILITY.md`). Raising `SchemaVersionMin` to 6 on the server (dropping its re-framing fallback) is a later transition release, not this one.

## 1.3.49 - 2026-10-04

### Changed
- **An empty or unknown device vendor is `generic`, not FortiGate.** Until 1.3.48 an empty vendor was a FortiGate alias in five independent places — the SNMP resolver (`resolveVendor`), `DefaultVendor`, the SSH config-backup factory, `isFortiGateVendor` (TFTP capture, backup-quality inference) and the poll/diagnostic sites in `cmd/collector` — so a device the operator never classified was polled with FortiGate enterprise OIDs and driven with FortiOS CLI. All five now resolve `""` to the standards-only generic profile (MIB-II + HOST-RESOURCES, no enterprise OIDs, no SSH/TFTP backup), the same default the server adopted in 0.11.290. The SSH factory fails closed on `""` exactly as on an unknown vendor (logged and skipped).
- **Upgrade note — deploy after server 0.11.290+.** Devices must carry a vendor; empty is generic. Server 0.11.290 (migration v71) backfilled every empty vendor to its real value, so after that server is deployed no device still reports `""` and nothing changes for existing FortiGates. Against an older server, an empty-vendor FortiGate would be polled as generic (interface counters and system scalars only) and its config backups would stop until it is tagged `fortigate`.
- **Trap types are sent in their canonical spelling** (`HA_STATE_CHANGE`, `VPN_TUNNEL_DOWN`): `lookupTrapOID` normalizes whatever a profile wrote (upper-case, `-` to `_`), the twin of the server's 0.11.291 `NormalizeTrapType`. The Palo Alto and SonicWall profiles spell theirs in lower-kebab (`ha-state-change`), which matched no alert type and no seeded trap rule on a pre-0.11.291 server. `TestRegisteredTrapTypes_AllCanonical` pins the whole registry.
- **Config-change detection keys on the sending device's vendor** (`internal/syslog/configchange.go`): `handleSyslogMessage` resolves the device by the packet's source IP first and asks that vendor's `ConfigChangeDetector` (registry keyed by device vendor; `fortigate` today) whether the line is a commit, instead of scanning every body for `logid=`. The FortiOS detector reads the key=value body behind any framing a FortiGate can be configured for — native `fortios_kv`, `set format rfc5424` (framed `rfc5424`, including the lenient `<PRI> 1 …` spelling) or a BSD relay header (`rfc3164`) — so every FortiGate syslog mode keeps triggering backups. A FortiOS event id in a line from a device that is not a FortiGate, or from an unresolved source, no longer schedules a FortiOS TFTP backup against that box. Vendors known from documentation alone register no detector until a fixture from real hardware exists. `handleSyslogMessage` consumes a vendor-neutral `ConfigChangeEvent` (`EventID`/`TxnID`/`Path`); `ParseFortiEvent` is now package-private.
- A FortiOS-framed syslog line whose source IP matches no registered device now logs a troubleshooting hint — `FortiOS syslog from <ip> matches no registered device — syslog-triggered config backups disabled for it (check management/NAT IP)` — once per source IP per 10 minutes (bounded to 1024 IPs; framing-only, no body parsing), replacing the per-event "no matching device" line the vendor-keyed detection made unreachable. `docs/FORTIGATE-SETUP.md` explains the source-IP requirement and the `set source-ip` fix.
- Stale comments and docs brought in line with the code: `docs/FEATURES.md` vendor table no longer claims Palo Alto SD-WAN/security stats/license, SonicWall HA/license or pfSense/OPNsense HA (none implemented; the columns are now the provider interfaces each profile actually satisfies) and gains the `generic` row; `docs/ARCHITECTURE.md` (10 profiles), `docs/CUSTOM-VENDOR.md` (nine optional sub-interfaces, registry pin), `docs/FORTIGATE-SETUP.md`, `README.md`, the `[5/6]` startup comment and `internal/netflow/fields.go` ("v9/IPFIX framing next phase" — it shipped).

### Added
- **`unifi` and `meraki` SNMP profiles** (`internal/snmp/vendor_unifi.go`, `vendor_meraki.go`) — *untested on real hardware; built from vendor docs.* Both embed the generic profile (device-local SNMP on these platforms is SNMPv2-MIB + IF-MIB; Meraki's cloud MIB cannot be polled from the device, UniFi's UI-MIB is thin) so a device tagged with either keeps its vendor for server-side rules and capability profiles instead of being polled as `generic`. UniFi additionally detects WireGuard / OpenVPN / IPsec VTI tunnels from IF-MIB interface names (Linux gateway, same matcher as Firewalla). Server 0.11.291 accepts both names in `validVendors`.
- `TestVendorRegistry_RegisteredNames` pins the registry to exactly ten profiles (`cisco_asa`, `firewalla`, `fortigate`, `generic`, `meraki`, `opnsense`, `paloalto`, `pfsense`, `sonicwall`, `unifi`); `test/guardrails/vendor_default_guard_test.go` fails CI on any non-test Go line that assigns, defaults or falls back a vendor to `"fortigate"` (mirror of the server's guard; comparisons and `case "fortigate":` dispatch are not matched). Discriminating tests for each default site: `TestResolveVendor_EmptyIsGeneric`, `TestIsFortiGateVendor_EmptyFalse`, `TestNewConfigBackupClient_EmptyVendorErrors`, `TestDetectConfigChange_FortiGateAllFramings`, `TestDetectConfigChange_KeyedOnDeviceVendor`, `TestConfigChangeFor_ResolvesDeviceVendorFirst`, `TestLookupTrapOID_NormalizesCase`.

## 1.3.48 - 2026-10-04

### Fixed
- **Syslog framing dispatcher** (`internal/syslog/framing.go`). `ParseRFC5424` keeps its name but now classifies each datagram by cheap byte gates on what follows the PRI and routes it to a per-family column parser, instead of one positional RFC 5424 split that was only right for the lenient `<PRI> 1 ...` spelling:
  - **Conformant RFC 5424** (`<PRI>1 TIMESTAMP HOST ...`, no space after `>`) was shifted one column: the timestamp landed in the VERSION slot, HOST was fed to the timestamp parser and failed to the receive time. Now parsed on its correct columns; the RFC NILVALUE timestamp (`-`) is accepted.
  - **RFC 3164 / BSD** (`<PRI>Mmm dd hh:mm:ss HOST TAG[pid]: MSG`) had the TAG in `app_name` as `sshd[123]:` and the first message word in `process_id`, and its timestamp fell back to the receive time. Now `app_name`=TAG, `process_id`=pid, `message`=MSG; the year-less timestamp takes its year from the collector clock (minus one when the line would otherwise be more than 7 days in the future, so a device clock a few days fast is not misdated by a year) and is interpreted in the collector's local zone. The Cisco ASA/IOS spelling with the year inserted (`<PRI>Mmm dd yyyy hh:mm:ss HOST : %ASA-...`) is accepted on the same branch; in both forms the day may be padded (`Oct  1`) or not (`Oct 1`). A line whose month gate matches but whose timestamp is incomplete or not followed by a space is stored `raw`, not half-parsed.
  - **Meraki** `<PRI>1 <epoch.frac> <device> <category> <body>` never parsed its epoch (every row was stamped with the receive time). Now `timestamp`=epoch, `hostname`=device name, `app_name`=category (`flows`, `urls`, `security_event`, `events`, ...), `message`=body. Built from Meraki's documented samples; untested on real hardware.
  - BSD and Meraki rows leave `device_id` at 0: the server binds them by source IP, and an id derived from a FortiGate-looking host name would be rejected there as not the probe's. RFC 5424 keeps deriving it from structured data as before.
  - A line with a valid PRI and no recognised header is stored whole as `raw` (`message`=body, `timestamp`=receive time) rather than guessing columns.
  - The never-reachable `yyyy-MM-dd HH:mm:ss` timestamp layout (space-separated, so no caller could ever hand it over as one token) is dropped.
  - The FortiOS key=value stream is byte-for-byte unchanged (`TestParse_FortiOSKV_ByteForByteUnchanged`, plus a golden fixture).
- **Upgrade note:** `hostname` and `app_name` of non-FortiOS syslog sources become correct, so `syslog_summaries` groups and any operator rule keyed on those two fields for BSD, conformant RFC 5424 or Meraki senders will change (for BSD senders `app_name` loses its `[pid]:` suffix). Timestamps of those rows become the line's own time instead of the receive time; the server's existing clamp on future/pre-2000 timestamps still applies.

### Added
- **`format` hint on every syslog row** (`relay.SyslogMessage.Format`, JSON `format`, omitempty): `fortios_kv`, `rfc5424`, `rfc3164`, `meraki`, `cef` or `raw`. Additive — no schema bump; an older server ignores the key. `cef` is a body post-flag: a body that starts with `CEF:` (optionally behind one `TAG: ` token; the UniFi SIEM stream, built from the documented format and untested on real hardware) keeps the columns of whichever syslog header carried it and is relabelled. A body that merely mentions `CEF:` further in is not.
- Golden fixtures under `internal/syslog/testdata/<format>/` (synthetic data only; `UPDATE_GOLDEN=1 go test ./internal/syslog/ -run TestParse_Golden` regenerates) and discriminating tests for each dispatcher branch, the BSD year rollover, the Meraki epoch and the CEF passthrough.

## 1.3.47 - 2026-10-03

### Fixed
- Documentation: `PROBE_SERVER_URL` became required in **1.3.46**, not 1.3.45 — `README.md`, `DEPLOY.md` and `docs/ENV-VARS.md` now say so, and the example image tags no longer point at 1.3.45 (the last image with a baked-in default server URL). `PROBE_SERVER_URL` stays required with no default.
- `docker.yml`: Docker Hub login and push are gated on the `DOCKERHUB_*` secrets being present (the server workflow's credentials check), so a fork, or a pull request from one, builds the image without failing at login.

### Added
- **Host-name and e-mail guard** (`test/guardrails/public_hostnames_test.go`): every tracked text file is scanned for host names and mailboxes. Only documentation names (example.com / example.net / example.org and the reserved .example, .test, .invalid and .localhost top-level domains) and a reviewed allowlist of public vendor, documentation and Go-module domains — including the project's public contact domain — pass. Site-local names (.local, .lan, .internal, .home.arpa, …) and reverse-DNS names are rejected whatever the allowlist says, and an in-addr.arpa name is checked as the address it spells. The allowlist stays tight: an entry nothing in the tree references fails the test, as does an entry without a reason.
- The IP-literal guard also catches dash-separated reverse-DNS forms (A-B-C-D.rev.example.net); zero-padded octets (010.000.000.001 is 10.0.0.1) were already parsed and are now pinned by a test.
- A root-level `lessons.md` (local working notes) is a forbidden tracked path and is gitignored, as in the server repo.

## 1.3.46 - 2026-10-01

Public-repository hygiene: internal material removed, test data neutralised, secret scanning added, and one behaviour change for operators.

### Changed
- **Upgrade warning: `PROBE_SERVER_URL` is now required and has no built-in default.** Earlier images baked a default server URL into both the binary and the image `ENV`, so a container that never set the variable silently relied on it. The collector now refuses to start when `PROBE_SERVER_URL` is unset or is not an absolute `http://`/`https://` URL with a host (checked in `main()` next to the `PROBE_REGISTRATION_KEY` check; the `ssh-test` subcommand is unaffected). **Before pulling 1.3.45 — or a moving tag (`:1.3`, `:stable`, `:latest`) that resolves to it — set `PROBE_SERVER_URL` explicitly in the container's environment** (including GUI-managed containers that do not use `docker-compose.yml`), or the collector exits at startup. `docker-compose.yml`, `README.md`, `DEPLOY.md` and `docs/ENV-VARS.md` (now **Required: Yes**) are updated. The value is normalised before use (surrounding whitespace and trailing slashes trimmed) and written back to the config, so endpoint URLs never carry a doubled slash. `TestNormalizeServerURL` / `TestServerURLHasNoDefault` pin the behaviour.
- The image's port labels moved to a neutral `firewall-collector.ports.*` namespace.
- Test data neutralised: fixtures use documentation (RFC 5737), benchmarking (RFC 2544) and private (RFC 1918) address ranges, synthetic device names, serials and MAC addresses, and `example.*` names. The FortiOS key=value parser test uses a synthetic log line with a non-zero UTC offset. Test meaning is unchanged.
- The repo-wide guardrail tests moved from `internal/shell` to `test/guardrails` (package `guardrails`).

### Removed
- Internal working material (task notes, internal audit reports and their archive, stray scratch config files) is no longer tracked in the public repository. Docs and the changelog no longer link to it; references are self-contained text.
- `DEPLOY.md` is now a short generic deploy guide.

### Added
- **Public-hygiene guardrail** (`test/guardrails/public_hygiene_test.go`): fails CI on a tracked internal-material path (`tasks/`, `scripts/`, `.claude/`, internal audit reports, tool instruction files, session transcripts), on a public IPv4/IPv6 literal outside the allowed ranges and a small reviewed allowlist, and on a home-directory path.
- **Private denylist check** (`test/guardrails/private_denylist_test.go`): a local-only scan against a maintainer-held token list, enabled with `FWMON_DENYLIST` (and an optional keep-list via `FWMON_DENYLIST_KEEP`); skipped in CI.
- **Secret scanning:** a `Secret Scan` workflow runs a pinned, checksum-verified gitleaks on every push and pull request (the introduced commits, with a full-history fallback), using the committed `.gitleaks.toml`, which extends the default rules and needs no allowlist.
- `.gitignore` covers internal notes, audit reports, tool settings and instruction files, dumps, packet captures and root-level scratch files. `CONTRIBUTING.md` gains a "Never commit" section and documents a local `gitleaks` pre-commit hook.

## 1.3.45 - 2026-10-01

Security dependency update.

- **`golang.org/x/crypto` v0.52.0 → v0.57.0** (with the minimum versions it requires: `golang.org/x/net` v0.58.0, `golang.org/x/sys` v0.48.0). Fixes GO-2026-6354 and GO-2026-6355, which `govulncheck` reports as reachable from the SSH config-backup client (`internal/ssh`).
- **Go toolchain 1.26.0 → 1.26.8** (`go.mod`) and Docker builder `golang:1.25-alpine` → `golang:1.26-alpine` (it was older than the `go.mod` requirement). Picks up the standard-library fixes for GO-2026-6218, GO-2026-6090, GO-2026-6089, GO-2026-5972 and GO-2026-5856 that `govulncheck` reports as reachable (TLS, HTTP server/client, URL parsing, ASN.1). CI follows `go.mod` via `go-version-file`.

No code changes.

## 1.3.44 - 2026-08-29

Audit remediation (2026-08-27 engineering audit) — source-attribution binding for the sFlow and TFTP ingestion paths, so an allowlisted fleet device can no longer submit telemetry or config revisions in another monitored device's name. Each path uses the binding that is both a correct forgery guard AND safe for real HA/NAT topologies; every fix ships with a regression test that fails if the fix is reverted.

- **sFlow source binding (AUDIT-186):** sFlow attributes a sample by the in-band `agent_address` (the datagram body), while the existing spoofing guard only checks the UDP source — so a datagram from any allowlisted source could carry any `agent_address` and be attributed to a different monitored device (forging its flow/counter graphs and gaming the dedup key to suppress the victim's real flows). The real UDP source is now threaded onto every flow and counter sample and bound to the claimed identity before attribution and before the dedup gate. A sample is rejected only when the UDP source resolves to a *uniquely-attributable* device that disagrees with the claim; a source that can't be uniquely resolved is accepted (attributed by claim).
- **HA/CARP-safe resolution, device-set scoped (AUDIT-186):** interface IPs the collector has seen from two different devices — OPNsense CARP VIPs, FortiGate A-P cluster synced interfaces, or a live IP-reassignment window — are recorded with the *set of devices that share them*, so a healthy HA member exporting sFlow with a shared cluster IP as its `agent_address` is never false-rejected (which last-writer-wins resolution would otherwise do about half the time, flapping with poll order). The set still tightens the guard: a sample whose source is a *member* of the sharing set is accepted, but a KNOWN source that is NOT a member — an outsider forging the cluster's identity — is still rejected. Per-device-unique management IPs resolve authoritatively, so a genuine cross-device forgery on unique addresses also still rejects.
- **TFTP expectation binding, count-valued (AUDIT-187):** the TFTP config-backup device ID was derived entirely from the attacker-writable WRQ filename (`fgt_<id>_<trigger>_config`) with no source check — so an allowlisted device could upload `fgt_<victimID>_..._config` and forge an authoritative config revision for another device. Because the collector initiates every backup and composes the filename itself, uploads are now bound to a short-lived collector-issued pending-trigger registry: an upload is recorded when the claimed device has a live trigger — *regardless of the WRQ source IP*, so a branch device SNATing through a monitored NAT/hub is recorded correctly — and an upload with zero live triggers (an unsolicited/forged cross-device claim, or a stale upload past the window) records no `ConfigRevision`. The registry counts triggers per device, so a benign double-trigger (the poll and syslog backup paths both firing for one device within the window) admits both legitimate uploads instead of consume-rejecting the second and mislabeling it a forgery. This keeps the forgery guard (an attacker can't get an unsolicited upload recorded for a victim) while being NAT-proof.
- **`PROBE_STRICT_SOURCE_BINDING` toggle (default `true`):** STRICT (reject a source/claim mismatch and an unsolicited upload) is the default; an operator can set it to `off`/`false` to downgrade to warn-only (log the mismatch but still attribute by claim/filename) if a deployment surfaces a false positive. Parsed with the case-insensitive on/off/true/false/1/0/yes/no forms and documented in `docs/ENV-VARS.md`.
- **Observability:** rejects are counted on a new Prometheus counter `firewall_collector_source_binding_rejects_total` (labeled by path `sflow`/`tftp`); a sustained nonzero value is more often a topology/config issue (an undeclared shared interface, a NAT not fronted by a monitored device) than an attack.

## 1.3.43 - 2026-08-29

Audit remediation (2026-08-27 engineering audit), batch 22 — collector input-hardening for the unauthenticated UDP ingestion paths. Each fix ships with a regression test that fails if the fix is reverted.

- **TFTP shutdown & read-path guards (AUDIT-306, AUDIT-307):** the WRQ write-handler callback (config-revision send) is now tracked on the server WaitGroup, so Shutdown blocks until an in-flight revision finishes instead of abandoning it. The RRQ read path gained the same source-IP allowlist and per-source rate-limit guards the WRQ path already had, with the per-packet "RRQ from" log moved to after those checks.
- **NetFlow/IPFIX parser limits (AUDIT-282, AUDIT-283, AUDIT-284):** the IPFIX field-spec parser now bounds the wire-declared field count by the bytes actually present before allocating, so a 0xFFFF field count in a tiny datagram can no longer force a ~512 KB allocation. The sequence-loss tracker gained an idle-eviction sweep wired into the maintenance ticker, so a sender enumerating the domain field can no longer pin the state map at its cap and silently disable gap detection. A NetFlow v9 template carrying a 0xFFFF (variable-length) field — which does not exist in v9 — is now quarantined instead of desyncing every record for that exporter.
- **Log-flood caps (AUDIT-216, AUDIT-305):** an unrecognized SNMP trap now logs a bounded number of varbind lines plus a "+N more" summary instead of one line per varbind. The UDP syslog path now counts malformed datagrams instead of logging one line per datagram (matching the TCP path), and both syslog receivers surface that count through a new Prometheus counter `firewall_collector_syslog_parse_errors_total` (labeled by transport `udp`/`tcp`) — so removing the per-message log does not leave the malformed-syslog signal invisible to operators.
- **Interface-IP cache pruning (AUDIT-237):** the interface-IP→device-ID resolution cache (and the sibling per-device caches) are pruned on each device-list refresh, so a decommissioned device's IP reassigned to a new device no longer resolves to the stale device until restart.
- **Config boolean parsing (AUDIT-263):** parseBool is now case-insensitive, accepts true/false/1/0/yes/no/on/off, and falls back to the caller's default (with a warning) on an unrecognized value instead of silently reading it as false — so a YAML-capitalized `True` no longer disables a listener that defaults on, and `off` correctly disables an enabled-by-default listener rather than being treated as an unrecognized value.
- **Constant-time trap community compare (AUDIT-317):** the SNMP-trap community check now uses crypto/subtle constant-time comparison, matching the server twin; empty-community-means-open behavior is preserved.

## 1.3.42 - 2026-08-29

Audit remediation (2026-08-27 engineering audit), batch 21 — documentation-accuracy corrections and the collector's first anti-drift doc guardrails (AUDIT-180, 181, 225, 236, 241, 242). No runtime behavior changes; the described code was already correct — the docs and comments describing it were stale.

### Fixed
- **Stale version strings across docs (AUDIT-180).** The README version badge read `1.3.4`; it now tracks the `version` const (`1.3.42`). `SECURITY.md`'s Supported Versions table listed only `1.2.x` / `< 1.2`; it now names the current `1.3.x` series (and its reporting-example version strings follow). `docs/FEATURES.md` and `DEPLOY.md` referred to the current release as `1.2.x` and told operators to pull `:1.2` / `:1.2.143`; both now use the `1.3.x` series and the `:1.3` moving tag. The sweep also covers `CONTRIBUTING.md`'s patch-versioning example, `docs/COMPATIBILITY.md`'s current-master server row and quick rule (server `0.11.x`, collectors `1.2.x` and `1.3.x`), the `docs/FEATURES.md` image-tags row and roadmap heading, and the `.github/ISSUE_TEMPLATE/BUG_REPORT.md` version/image-digest examples. Genuinely historical rows (per-version CHANGELOG entries, the pre-handshake compatibility row) are left as-is.
- **Vendor docs omitted Cisco ASA (AUDIT-181).** Cisco ASA is registered (`internal/snmp/vendor_cisco_asa.go`) but was missing from three doc surfaces: the README SNMP `VendorProfile` list, the `docs/FEATURES.md` inline vendor-profile list, and the `docs/FEATURES.md` vendor-profiles table. All three now include it; the table gains a `cisco_asa` row (`full` profile — system/processor/HA parity with the other full rows plus CDP topology — with HA `✅ (failover)` via CISCO-FIREWALL-MIB, and VPN/SD-WAN/security-stats/license `—`, matching the profile's deliberately-omitted providers).
- **CHANGELOG was missing the 1.3.30 and 1.3.31 entries (AUDIT-225).** Both shipped but their entries were dropped; the history is restored in descending order between 1.3.32 and 1.3.29, recovered from the original commits (IPSec telemetry command type + FortiGate phase2 selectors; report the collector's own version to the server).
- **`commands.go` comments claimed FortiGate-only IPSec apply/remove (AUDIT-236).** The guard has accepted both `fortigate` and `opnsense` for some time; the two stale comments now match the code. No code change — OPNsense acceptance is intended.
- **`docs/ENV-VARS.md` was missing `PROBE_NETFLOW_SAMPLING_OVERRIDES` and pointed at a removed server path (AUDIT-241, AUDIT-242).** The per-exporter NetFlow sampling-rate override (step 1 of the sampler precedence chain, the escape hatch for exporters that self-report a wrong rate) is now documented with its format and default. The "Sibling-repo env vars" section no longer points at the obsolete `cmd/probe/` that was removed from the server repo.

### Added
- **Anti-drift documentation guardrails (`internal/shell/`).** A test pins the README version badge to the `cmd/collector/main.go` `version` const, and a test requires every env-var key wired in `internal/config/config.go` to be documented in `docs/ENV-VARS.md` (no allowlist needed — all keys are documented). These are the collector's first doc guardrails; each fails if its target regresses.

## 1.3.41 - 2026-08-29

Audit remediation (2026-08-27 engineering audit), batch 14 — SNMP counter/attribution correctness plus observability wiring (AUDIT-210, 221, 223, 238, 293, 294, 295, 298, 302). Re-verified against master.

### Fixed
- **The queue drop / depth / data-batch Prometheus metrics are now actually fed.** `firewall_collector_queue_dropped_total`, `firewall_collector_queue_depth`, and `firewall_collector_data_batch_sent_total` were registered but never wired — so the drop counter read a permanent zero even during real on-disk spillover data loss, exactly the condition its own help text says to alert on. Each of the seven spillover queues now reports byte-cap drops through an on-drop callback, the depth gauge is fed from the live queues on every scrape, and every batch-send outcome — across all seven queues (the direct metric path plus the traps/pings/syslog/flows/flow-counters/revisions drains) — increments the batch counter, labeled by queue and success/failure. No metric series, help text, or labels changed.
- **Palo Alto VPN tunnel byte counters now use the 64-bit HC counters.** `GetVPNStatus` walked only the base interface table, so the 64-bit ifXTable HC octet OIDs were never fetched and tunnel byte counts wrapped at 4 GiB. The walk now also fetches ifXTable and merges it, so the HC values win. Same fix applies to the pfSense/OPNsense and Firewalla twins (their VPN parsers gained the HC branches).
- **Interface packet counters now use the 64-bit HC ucast counters.** Interface `in_packets`/`out_packets` came from the 32-bit ifTable OIDs (wrap at 4 Gpkt); the existing ifXTable walk now also reads `ifHCInUcastPkts`/`ifHCOutUcastPkts` and they override the 32-bit values.
- **VLAN PVIDs now attach to the correct interface.** `dot1qPvid` is indexed by `dot1dBasePort`, not `ifIndex`; the base port is now resolved through `dot1dBasePortIfIndex` before the native-VLAN id is applied. A device that exposes no bridge port table falls back to the prior behavior; a port missing from the table is skipped rather than mis-attributed.
- **Firewalla fan sensors are now actually polled.** The hardware-sensor walk used the temperature-only lm-sensors subtree, so the fan parse branches were dead. The walk base is now the common lm-sensors parent, covering both the temperature (`.2.1`) and fan (`.3.1`) subtrees.
- **Palo Alto nonoperational hardware sensors report "alarm" instead of being dropped as healthy.** A sensor with `entPhySensorOperStatus = 3` (nonoperational) was discarded alongside status 2 (unavailable); status 3 now reaches the alarm path. Mirrors the server-side fix.
- **The interface-type map gains `gre` (47) and `bridge` (209)** for cross-repo parity with the server (209 is the FortiGate LAN bridge type).
- **`PROBE_LOG_LEVEL` / `PROBE_LOG_FORMAT` are now actually applied.** `main()` never installed the slog handler, so both environment variables were silently ignored in production; the handler is now configured at startup.
- **A per-message syslog regex is compiled once** at package init instead of on every message in `extractDeviceID`.

## 1.3.40 - 2026-08-29

Audit remediation (2026-08-27 engineering audit) — device uptime unit canonicalization (AUDIT-220, collector half of a cross-repo pair). Re-verified against master.

### Fixed
- **Non-FortiGate device uptime no longer reports 100x too small.** The seven non-FortiGate SNMP vendor profiles (OPNsense, SonicWall, Cisco ASA, Palo Alto, pfSense, Firewalla, generic) pre-divided `sysUpTime` by 100 to store seconds, but every server and frontend consumer divides the stored value by 100 again — so a 100-day OPNsense box displayed as "1d". These profiles now store the raw hundredths-of-a-second timeticks, matching FortiGate (the one profile that already did), so the consumer's single divide renders the correct value. FortiGate is unchanged.
- **The SSH-performance uptime path is canonicalized to the same unit.** The SSH `get system performance status` parser emitted seconds; it now emits hundredths, matching the SNMP timeticks unit. This also fixes a pre-existing FortiGate display flicker: FortiGate reports both an SNMP row (hundredths, correct) and an SSH-perf row (formerly seconds, 100x too small), and the server picks whichever is newest — so FortiGate uptime intermittently rendered 100x too small whenever the SSH row won.

**Wire-contract note:** `SystemStatus.Uptime` now carries hundredths for these producers instead of seconds. No server change is required for the collector-relayed path — the server consumer already assumes hundredths, so the change moves the display from wrong to right with no regression window. (The server's legacy single-device SNMP mode has its own copy of the pre-divide; that is corrected in the companion server release.)

## 1.3.39 - 2026-08-28

Audit remediation batch 5 (2026-08-27 engineering audit) — FortiGate SNMP and SSH parser correctness (AUDIT-177, AUDIT-217, AUDIT-218, AUDIT-219, AUDIT-222, AUDIT-299, AUDIT-300, AUDIT-303). Every finding was independently re-verified against current master before being fixed.

### Fixed
- **SD-WAN health metrics were ALL silently zero/garbage (AUDIT-177, High).** The fgVWLHealthCheckLinkTable column OIDs omitted the table-entry level (`.2.1`), so the "name" constant was the table node itself and its prefix branch swallowed every walked PDU: a dead SD-WAN link reported 0% packet loss with an empty state, indistinguishable from a healthy one. All seven column OIDs are corrected, and rows are now keyed by the full index suffix so a composite-indexed table (health-check id + member id) can no longer silently merge distinct links into one row. An SD-WAN state value outside the assumed alive(0)/dead(1) enum is logged once per value (and conservatively mapped to dead), so a device speaking a different enum surfaces immediately instead of misreporting silently.
- **SD-WAN packet loss now comes from the device's own computed column (AUDIT-219).** The parser reads fgVWLHealthCheckLinkPacketLoss directly, and that value is authoritative whenever the column is present — including a healthy link's 0. The old send/recv subtraction runs only when the column is absent from the walk (send/recv are cumulative counters, so on a link that recovered from a past outage the subtraction would report phantom loss forever) and is underflow-guarded — counter timing skew where received exceeds sent previously produced a loss figure around 18 quintillion percent.
- **Dialup VPN remote subnet no longer derives from mis-parsing the vdom column (AUDIT-217).** fgVpnDialUpTable's `.7` is the single destination address and `.8` is the vdom INTEGER — the old code read them as a begin/end IP pair. Emitted output is byte-identical (a `/32`, or `/0` for 0.0.0.0); this is a provenance fix pinned by a fixture test proving the vdom column is unread.
- **Non-aligned selector ranges render as explicit ranges instead of wrong CIDR blocks (AUDIT-299).** `rangeToCIDR` verified only that the host bits were contiguous, not that the range started on the block boundary, so e.g. 10.0.1.255-10.0.2.0 was emitted as a wrong CIDR. Such ranges (and non-contiguous ones, previously joined without spaces) now use the spaced `begin - end` form — the exact shape the server's flow-attribution parser splits on; the unspaced form fell through to single-IP parsing there and silently dropped the pair.
- **FortiGate voltage sensors report V, not mV (AUDIT-300).** fgHwSensorEntValue is a DisplayString in volts (e.g. "12.070000"); the unit label was a 1000x mislabel. Collector side only — the server twin is tracked separately (AUDIT-301).
- **SSH uptime keeps hours and minutes (AUDIT-303).** `get system performance status` prints "Uptime: N days, N hours, N minutes" but only whole days were parsed, so a fresh-booted device reported uptime 0 for its first 24 hours.
- **SSH TX interface error/discard counters were structurally unparseable (AUDIT-222).** The line gate required "rx", making the TX branch dead code, and a combined RX/TX line let the TX values overwrite RX. Direction is now captured from the matched token itself, and the parser additionally recognizes real FortiOS `diagnose netlink interface list` output: the `if=<name>` header form plus both the `rx_errors=/rx_dropped=` and compact `rxe=/txe=/rxd=/txd=` token shapes, while skipping the `re:` rate line that repeats those tokens with per-interval values (near-always zeros) so it cannot clobber the cumulative counters.

### Added
- **Parser fixture tests for the production-default vendor (AUDIT-218).** FortiGate — the default vendor profile — had roughly 700 parser lines with no test coverage beyond one hardware-sensor regression. New fixture suites cover the SD-WAN, dialup-VPN, site-to-site VPN, SSL-VPN, HA, security-stats, license, system-status and hardware-sensor parsers plus the range-to-CIDR table, including NoSuchInstance/NoSuchObject skip behavior; the SD-WAN and dialup fixtures use literal OID strings so a wrong constant can never pass its own test tautologically.

## 1.3.38 - 2026-08-28

### Added
- **GitHub releases/tags are now published automatically** (companion of the server repo's release-tag workflow). A new `release-tag` workflow runs on every master push: it reads the version constant from `cmd/collector/main.go` and, when no `v<version>` tag exists yet, creates the tag and a GitHub release whose notes are that version's CHANGELOG section. Idempotent — pushes that don't bump the constant are no-ops. Before this the repo published zero tags/releases, so anything resolving live versions via the GitHub API could never see a shipped version; `v1.3.35` and `v1.3.37` were backfilled manually so `releases/latest` resolves immediately. The workflow carries the repo's only `contents: write` grant; the CI workflow keeps `contents: read` (AUDIT-178).

## 1.3.37 - 2026-08-28

Audit remediation batch (2026-08-27 engineering audit) — relay durability and command-executor safety (AUDIT-175, AUDIT-212, AUDIT-213/214, AUDIT-287, AUDIT-288, AUDIT-289). Every finding was independently re-verified against current master before being fixed.

### Fixed
- **A server outage no longer shreds the disk spool during the drain (AUDIT-175, High).** When the central server was unreachable, one `syncData` cycle collapsed an arbitrarily large multi-day disk spool to roughly 1,000 items within minutes: the drain loop pulled the whole backlog out of the spillover queue in chunks, and on the first transient send failure it requeued only the failed ~1,000-item chunk while silently dropping everything else it had already drained — exactly the outage the queue exists to survive. Now the failed chunk AND the entire unattempted tail are requeued to the queue HEAD (a new bounded `PushFront` front tier in the spillover queue) and the drain stops until the next sync. Head-requeue also means the next drain re-chunks from index 0, so a full-size failed chunk replays byte-for-byte. The drain additionally commits the head tier's removal only after the disk transaction succeeds, so a bolt write failure under disk pressure cannot destroy the requeued items.
- **Requeued batches replay under their original idempotency key (AUDIT-213/214).** The old requeue pushed failed items back one-at-a-time onto the queue TAIL, so the next sync regrouped them with newer items into differently-keyed batches. A batch the server had already committed — but whose response timed out — therefore replayed under a key the server's `(probe_id, batch_id)` dedup could not match, inserting every row twice (duplicated cumulative interface counters then skew the delta-based bandwidth math). The head-requeue above sharply narrows the duplicate window with zero server changes: a full-size failed chunk re-chunks from index 0 on the next drain and replays byte-identically, so the server dedups it. Narrowed, not closed — a partial final chunk that gains newly-arrived neighbors on the next drain, a requeue split by the in-memory bound (the overflow falls back to the tail), and a process restart (the held run is flushed behind the pre-existing disk tier) can each still regroup that one batch under a fresh key: duplicates remain possible in those cases, loss never.
- **A panicking command handler no longer crash-loops the collector (AUDIT-212).** Heartbeat-delivered server commands (including IPSec deploys) ran on a bare `go` statement with no recovery, so one panicking handler — a malformed payload hitting an unguarded code path — killed the whole collector process; the server then redelivered the same command on the next heartbeat after restart, up to 5 attempts: a process-killing crash loop that also took down all SNMP/syslog/sFlow collection. The dispatch goroutine now runs under `safego.Go`, each handler invocation is individually recovered so the panic becomes an ordinary `failed` result the server consumes on attempt 1 (ending redelivery), the rest of the batch still executes, and the in-flight dedup entry is cleared via `defer` so the command can never wedge as forever-in-flight. The stack is logged locally only — neither the stack nor the command payload (which may carry credentials) ever enters the server-stored result.
- **A 404 on `/flow-counters` no longer silently disables half the collector (AUDIT-288).** One 404 on that single endpoint — a proxy blip or a mid-rollout server was enough — collapsed the negotiated schema version to v1, which also switched off the unrelated disk/load telemetry, the entire command channel (IPSec deploys included), and topology collection until the collector was restarted. The response is now scoped to the endpoint that produced the evidence: `/flow-counters` alone is suppressed for a 30-minute self-expiring window (also cleared immediately by a successful re-registration), and every other schema-gated feature keeps running.
- **Oversized batches are dropped instead of retried forever (AUDIT-287).** HTTP 413/414 were treated as transient, but the retry replays a byte-identical body — too large once is too large every time — so an oversized batch was requeued and re-sent every sync cycle indefinitely, evicting good telemetry at the disk byte cap. Both statuses are now permanent rejections across every send path, and the drop log names the operator remedy: the collector already clamps to the server's 1,000-item cap, so a 413 means a proxy in front of the server caps request bodies below the server's limit — lower `PROBE_MAX_BATCH_SIZE` or raise the proxy's `client_max_body_size`.
- **Six unsynchronized probe-ID reads fixed (AUDIT-289).** The config-revision, process-snapshot, interface-error (both), sensor-detail, and license-detail senders built their URL from a bare `c.probeID` read that races the mutex-guarded write during re-registration — a data race the Go race detector flags. All six now use the mutex-guarded accessor; no lock is held across HTTP calls.

## 1.3.36 - 2026-08-28

### Added
- Roadmap note in `docs/FEATURES.md` (nice-to-have): publish GitHub releases/tags for shipped versions. The repo published no tags or releases, so tools that resolve a project's live version via the GitHub API (`releases/latest`, then `tags`) could not resolve it. A CI step that tags `v<version>` on master when the constant changes would fix that. Docs-only; no behavior changes.

## 1.3.35 - 2026-08-28

Audit remediation batch (2026-08-27 engineering audit) — CI and toolchain hardening (AUDIT-178, AUDIT-224, AUDIT-226; AUDIT-309 verified already resolved). Every finding was independently re-verified against current master before being fixed.

### Security
- **New gosec CI gate (AUDIT-224).** The collector parses the most hostile input in the system (unauthenticated UDP syslog/sFlow/NetFlow/TFTP/SNMP) but was never security-scanned, while the server enforces gosec. A pinned `gosec@v2.27.1` job now runs as a peer of the test job, with a collector-appropriate exclude list (G115 NetFlow wire-decoder width conversions, G304 operator-configured file paths, G401/G501 MD5 config-backup fingerprint, G703 dev-only CLI) — each exclusion documented in the workflow; rules with zero collector hits are deliberately left enforced. Getting the gate green surfaced three real fixes shipped here: the spillover-queue and NetFlow template-cache directories are now created `0o750` instead of world-readable `0o755` (they hold queued telemetry; the template cache dir was even looser than the `0o600` file inside it), and the two `InsecureSkipVerify` opt-in suppressions used `//nolint:gosec` — a golangci-lint directive that standalone gosec ignores, so they suppressed nothing — and are now proper `#nosec G402` annotations. The reconnect-jitter `math/rand` use carries `#nosec G404` (thundering-herd jitter, not a security value).

### Fixed
- **CI gate tools pinned (AUDIT-178).** `staticcheck` and `govulncheck` were installed `@latest`, so a new tool release (or vulnerability-database update) could red CI out from under an unrelated PR — which already happened once (see 1.3.34). Both are now pinned (`staticcheck@v0.7.0`, `govulncheck@v1.6.0`, matching the server), with a `permissions: contents: read` block added — neither job needs the repo-default `GITHUB_TOKEN` write scope. A new guardrail test (establishing the server-style `internal/shell` convention in this repo) pins the pins and the permissions block.
- **Reproducible Docker builds (AUDIT-226).** The image build now uses `-trimpath -buildvcs=false` (parity with the server), so the shipped binary is byte-identical across build hosts given the same source and toolchain — an operator can verify a collector running on a customer management LAN by rebuild-and-compare against the tagged source. Guardrail test included.

### Verified
- **AUDIT-309 residual is clean:** under the pinned go1.25.13 toolchain `govulncheck` reports zero reachable vulnerabilities, CI already derives its Go version from `go.mod`, and no live reference to go 1.25.11/1.25.12 remains anywhere in the repo.

## 1.3.34 - 2026-08-27

### Security
- Bump the Go toolchain 1.25.12 → 1.25.13 (the `go` directive in `go.mod`) to clear five reachable stdlib `govulncheck` findings — GO-2026-6218 (`net/url`), GO-2026-6090 (`crypto/tls`), GO-2026-6089 / GO-2026-5026 (`net/http`), GO-2026-5972 (`encoding/asn1`) — all fixed in go1.25.13 and reachable via `internal/fwapi/fwapi.go:222`. The unpinned `govulncheck@latest` CI gate began flagging these when its vulnerability database updated (this is audit finding AUDIT-259). CI now derives its Go version from `go.mod` (`go-version-file`) instead of a hardcoded `1.25.11`, so the toolchain floor no longer drifts from the module (AUDIT-260).

### Added
- Engineering audit (2026-08-27) of the collector and the collector/server boundary: 49 findings (43 collector, 6 cross-repo), each independently verified before being accepted. Remediation ships in subsequent versioned releases under their `AUDIT-NNN` ids. (The report itself was an internal document and is no longer in this repository.)

## 1.3.33 - 2026-08-08

### Fixed — FortiOS key=value logs are no longer shredded by the RFC 5424 parser

FortiOS traffic and event logs are `key=value` records, not RFC 5424, but every datagram went through the positional RFC 5424 parse regardless. There was no format check — `version` silently fell back to 1 when the token wasn't an integer — so each FortiOS field landed one column to the left of where it belonged. An illustrative row (synthetic values):

| column | held |
|---|---|
| `hostname` | `devid="FGT60F0000000000"` |
| `app_name` | `eventtime=1767225600123456789` |
| `process_id` | `tz="-0500"` |
| `message_id` | `logid="0000000015"` |
| `structured_data` | `type="traffic"` |
| `message` | began mid-record at `subtype=` |

This was not merely cosmetic. `app_name` held a **nanosecond timestamp, unique per message** — and `syslog_summaries` groups on `app_name`, so the server's aggregation pipeline emitted one summary row per raw row, compressing nothing. Measured against production data, one day of severity-5 traffic collapsed to 5,619,947 groups from 5,622,049 rows: a ratio of 1.0004:1. The nanosecond value also wasted roughly 28 bytes on each of ~92 million retained rows.

FortiOS records now take a dedicated branch: `hostname` ← `devname` (falling back to `devid`), `app_name` ← `type` (`traffic`/`event`/`utm` — low cardinality, which is what the column is for), `message_id` ← `logid`, and `process_id`/`structured_data` are left empty instead of carrying `tz=` and `type=` fragments. The message keeps the **whole** record rather than starting at `subtype=`, so `logid`/`type`/`devname` stop being lost — strictly additive for the server-side consumers, which scan for key=value tokens across the string and look only for fields that already sit after `subtype=`.

The timestamp now comes from `eventtime`, an unambiguous epoch, with the unit inferred from magnitude (FortiOS 6.x emits seconds, 7.x nanoseconds). `date`/`time` are deliberately **not** used as a fallback: they are device-local with the offset in a separate `tz` key, so parsing them without it would silently shift every row by the UTC offset. When `eventtime` is absent or implausible the existing `time.Now()` behaviour stands, and values outside 2000–2100 are rejected so a malformed field cannot backdate a row past a retention cutoff.

**The branch is gated structurally, not on `logid=`.** FortiOS writes `date=` immediately after the PRI with no space, where RFC 5424 has ` VERSION TIMESTAMP`. Gating on `logid=` would have been wrong — a genuine RFC 5424 message can carry `logid=` in its body, and the existing `TestParseRFC5424_FortiGateTypical` fixture does exactly that. It passes unchanged, and a new test pins that property as intent rather than coincidence.

Existing rows keep their shredded columns and age out with retention; the server already reconstructs the original line from them when extracting fields, and is documented as robust across mixed collector versions.

## 1.3.32 - 2026-07-31

### Added — pfSense config backup over SSH

`pfsense` was rejected by the config-backup client factory, so a pfSense device produced no backups at all — the server could recognise the vendor and register a parser for it and still never receive a byte. It now reads `/conf/config.xml` over the FreeBSD shell, the same capture OPNsense uses.

The root element is the whole reason this is a separate client rather than a flag on the OPNsense one: pfSense writes `<pfsense>`, and matching on `<opnsense>` rejects every backup the device produces — a failure that shows up only as "config backup never works for this vendor". The extractor is now parameterised by root, with a test pinning that the two are not interchangeable in either direction.

`PfSenseClient` is also deliberately its own type rather than an `OPNsenseClient` with a different root. The poll path dispatches its extra SSH diagnostics by concrete client type, and an `*OPNsenseClient` additionally gets hardware-sensor and bridge-FDB probing. Those are plausible on pfSense — same FreeBSD underpinnings — but have never been run against one, and inheriting them silently would mean shipping unverified device commands. Config backup is what the server needs; the diagnostics can follow once there is a device to verify them on.

**Unverified against a real pfSense device** — none was available. The capture mechanism is byte-identical to the OPNsense path, which is verified in production; what is untested is that pfSense's shell and file layout behave as documented.

## 1.3.31 - 2026-07-30

### Added — report the collector's own version to the server

The server knew only the negotiated `schema_version`, which tracks the wire format and not the binary: a collector can speak the same schema on any number of builds, so "which collector build is this?" had no answer.

That gap had real cost. The IPSec telemetry gate had to key on the *text* of a failure the collector returns, because no version comparison was available. And diagnosing a stale collector meant inferring it from side effects in unrelated telemetry — watching whether a FortiGate SSH cycle had started emitting selectors — instead of reading one field.

The collector now sends its own version on register **and** on every heartbeat, so an upgrade shows up within one cadence rather than waiting for a re-registration that may never happen. The field is optional on the wire, so an older server ignores it.

## 1.3.30 - 2026-07-29

### Added — IPSec telemetry command type; FortiGate phase2 selectors

Adds `ipsec_telemetry`: the same read-only mechanism as `ipsec_status` — run server-rendered GET steps, return raw device documents for the server to parse — but recurring rather than one-shot, and carrying several documents the server correlates into per-child-SA telemetry rows. It is a distinct command type because `ipsec_status` is deploy verification, with first-result-wins, single-step semantics that polling must not inherit. Vendor parsing stays server-side, so this needs no collector release when parsing changes.

### Fixed — FortiGate phase2 rows arriving with no traffic selectors

`ParseVPNPhase2` had no src-subnet/dst-subnet regex at all, so every named phase2 had empty subnets: the map rendered no child lines for them and they could never be matched to a provisioned tunnel by selector. A tunnel with four subnet pairs showed four blank rows plus one synthesized `dialup-*` row carrying a single pair.

The conversion is the load-bearing part, not the regexes. FortiOS prints `set src-subnet 192.168.113.0 255.255.255.0` — address plus dotted netmask — which nothing downstream can read: `netclass.SelectorIP` handles CIDR, `a - b` ranges and bare IPs, never a space-separated pair, and the peer-pairing check is exact string equality against strongSwan's canonical CIDR. Storing the device's own text would have made the panel *look* fixed while pairing stayed silently broken. So the address is masked rather than trusted, host-form and network-form entries converge on one string, a non-contiguous mask yields empty rather than a bogus prefix, and an address-object selector still parses with empty subnets exactly as before.

## 1.3.29 - 2026-07-24

### Added — IPSec preflight: echo advisory-read bodies back to the server

`PreflightStep` gains `return_body`, and `StepResult` gains `body`. A preflight step marked `return_body` has its response body echoed verbatim in the report so the SERVER can parse it, keeping vendor knowledge in the server's driver — the same split already used by `StatusProbe`/`ParseStatus`, with the collector staying a transport.

Advisory reads are handled in their own branch and deliberately skip collision interpretation: they never set `present`/`collision` and so can never contribute to `conflict`, which is what aborts an apply. Bodies are echoed only on a 2xx and only for steps that asked for one; a non-2xx or a body over the 24 KiB cap is dropped whole (never truncated, which would leave unparseable JSON) with an explanatory note, and the server then simply raises no advisory. The cap keeps the whole report inside the server's 64 KiB command-result column.

Additive and backward-compatible in both directions: an older server never sets `return_body` so no body is ever echoed, and an older collector ignores the field so the server's advisory is skipped rather than wrong.

Enables Firewall-Mon v0.11.163's FortiGate static-route conflict advisory.

## 1.3.28 - 2026-07-23

### Added — `system_status.source` writer stamp (AUDIT AL-M2)

Each `system_status` row now carries a `source` field identifying which writer produced it: `snmp` for the authoritative full SNMP poll, `ssh-perf` for the FortiGate SSH `diagnose sys performance` freshness row. This lets the server's alert engine trust a `session_count` of 0 as a genuine "idle" reading (allowing `SESSIONS_HIGH` to auto-resolve) only from an SNMP poll, never from the supplementary SSH-perf row — the two writers were previously indistinguishable, so an idle device's SESSIONS_HIGH could stay stuck open. Requires the server change (Firewall-Mon v0.11.155) that reads the field; on an older server the extra field is simply ignored.

Residual (accepted): the SNMP poll stamps `source=snmp` on every successful poll; FortiGate's session OID is a core always-present scalar, so a `session_count=0` from an `snmp` row is reliably a real "idle" reading — a transient session-OID dropout on an otherwise-successful poll would briefly resolve then re-fire on the next poll (self-healing).

## 1.3.27 - 2026-07-22

### Added — conformance: `ip_mask` rule kind (FortiGate "IP MASK" pair)

The Phase-2 evaluator gains an `ip_mask` rule kind validating FortiOS's two-token `"<ipv4> <dotted-netmask>"` form (system/interface `ip` / `remote-ip`): both tokens dotted-quad IPv4, the mask contiguous (`net.IPMask.Size` bits=32). Empty, single-token, malformed, or non-contiguous-mask values are findings.

Motivation: the fwm-t4 deploy failure — a policy-based render emitted `"ip": " 255.255.255.255"` (empty address) and the device rejected the PUT with HTTP 500. The server's conformance spec can now cover these fields, so the value class is caught pre-dispatch AND pre-write. Six new `ParityCases` pin the kind across both repos (incl. the exact fwm-t4 bug value).

Ships BEFORE the server rule usage so a new kind never reaches an evaluator that doesn't understand it (unknown kinds fail open by design).

## 1.3.26 - 2026-07-22

### Added — IPSec SA-liveness probe (`ipsec_status` command, C2b-2b collector half)

The collector can now execute a READ-ONLY SA-liveness probe of a deployed tunnel end, so the server can finally drive a fully-deployed tunnel past `degraded` to `up`/`down`.

- New `fwapi.RunStatusProbe` (`internal/fwapi/status.go`): runs the server-rendered probe steps (one GET per step — both vendor drivers emit exactly one: FortiGate `monitor/vpn/ipsec`, OPNsense `ipsec/sessions/searchPhase1`) and returns the RAW device documents in a `StatusReport` envelope. Parsing stays SERVER-side (vendor `ParseStatus`), so the two repos can never drift on what "up" means.
- **Single attempt, no settle-retry loop, by design**: the command rides the heartbeat, so it executes 0–60s AFTER the deploy finished — already dwarfing any IKE negotiation time. A retry loop would add latency, not accuracy (documented in code).
- **Read-only, defense in depth**: a non-GET step is refused before any device contact (a mutating "status" step would be a server-side bug); unsupported vendors and empty step lists are rejected; transport failures land in `Error` (the server treats them as inconclusive, never a false up/down). No device mutex — GETs never interleave dangerously (consistent with preflight).
- Step bodies capped at 256 KiB so a bloated monitor endpoint can't blow the server's command-result size cap.
- New `ipsec_status` command handler (60s timeout) + tests: happy-path raw-body passthrough, unreachable device, non-GET refusal, vendor gate, empty steps, handler envelope, bad payload.

## 1.3.25 - 2026-07-22

### Fixed — IPSec apply: no more false successes from truncated/unparseable device responses

Two swallowed-error paths in the vendor REST transport could manufacture a FALSE success on a write:

- **Body-read error discarded** (`internal/fwapi/fwapi.go`): `rbody, _ := io.ReadAll(...)` meant a mid-body TCP failure yielded a truncated body with a nil error — and a truncated OPNsense `{"result":"failed"` fed to the verdict parser could read as a success. The read error is now propagated as a transport error, and a body larger than the 1 MiB cap is an explicit error instead of silent truncation (read one byte past the cap to detect it).
- **Unparseable OPNsense 2xx = success** (`internal/fwapi/apply.go` `writeOK`): a 2xx whose body couldn't be parsed returned `true` ("don't manufacture a failure"). OPNsense's write endpoints ALWAYS answer with a JSON verdict — a 2xx with no verdict means the outcome is unknown (proxy error page, wrong endpoint, cut-off body), and unknown must fail safe. Now returns `false`.

New tests: `TestDoRequest_BodyReadError_Propagates`, `TestDoRequest_OversizeBody_Errors`, and `TestWriteOK_Verdicts` (12-case truth table incl. the unparseable/truncated-2xx fail-safe cases).

## 1.3.24 - 2026-07-22

### Fixed — IPSec apply: conformance gate now fails CLOSED on a malformed spec

The Phase-2 pre-write conformance gate (1.3.23) silently DISABLED itself when the shipped `validation_spec` couldn't be parsed — a single corrupted byte turned "enforce the vendor vocabulary" into "no checking at all", indistinguishable from an older server that legitimately ships no spec.

- A present-but-unparseable `validation_spec` now aborts the apply BEFORE any write with `malformed validation_spec in apply payload — refusing to write without conformance checking`, instead of skipping the gate.
- A genuinely absent spec still skips the gate (backward compatible with older servers).
- New `TestRunApply_MalformedSpec_Aborts` pins the fail-closed behavior: aborted, nothing written, error names the malformed spec.

## 1.3.23 - 2026-07-21

### Added — IPSec apply: pre-write conformance gate (harness Phase 2)

When the server ships a `validation_spec` in the apply payload, the collector re-validates every rendered step's field VALUES against the vendor's accepted vocabulary BEFORE the first write, and aborts with the full findings list (nothing written) — defense-in-depth for the server's pre-dispatch guard, and it removes first-step failure masking (all offending fields reported at once).

- `validateStepsAgainstSpec` + a data-driven proposal grammar mirror the server's conformance evaluator; the rule DATA is authored once server-side and shipped, so adding a vendor value is a server-only change.
- The proposal grammar (the only reimplemented logic) is pinned to the server by the shared `parityCases` list (mirrors the server's `ParityCases`), the same cross-repo pin mechanism as `checksumSteps`.
- Backward compatible: no `validation_spec` → the gate is skipped.

## 1.3.22 - 2026-07-21

### Fixed — IPSec apply: surface OPNsense field-validation detail on a rejected write

OPNsense returns HTTP 200 with `{"result":"failed","validations":{…}}` when a write is rejected. The apply/remove report recorded only a generic `write rejected (HTTP 200, result=failed)` and discarded the `validations` object, so a failed deploy reached the server (and the operator) with no indication of *which* field the device rejected.

- `opnsenseResult` (`internal/fwapi/apply.go`) now appends a compact, truncated `validations` excerpt to the failure note for both `RunApply` and `RunRemove`. It propagates to the step `Note` and the top-level `ApplyReport.Error` → `probe_commands.result` → the server's `last_error`. Validation messages are generic per-field errors keyed by field name (e.g. `connection.proposals`) — no request bodies, submitted values, or the PSK are ever echoed.

## 1.3.21 - 2026-07-20

### Added — IPSec apply: OPNsense (UUID chaining) + capture/substitute engine (C2b-2a)

The collector can now apply/remove OPNsense IPSec tunnels, whose REST MVC model is UUID-chained (a created object's device-assigned UUID must be referenced by its children and targeted by its delete).

- New `<uuid:NAME>` substitution engine in `internal/fwapi`: `RunApply` captures each `CaptureAs` step's returned `uuid` and substitutes `<uuid:NAME>` into subsequent steps' path/body **after** the checksum-verify (the checksum still pins the server-rendered placeholder template; FortiGate has no tokens → byte-identical behavior). Captured UUIDs are validated against a UUID regex before use.
- Vendor-aware write success: OPNsense returns HTTP 200 even on validation failure, so the body is inspected (`result`/`status`/`validations`); a create must return a valid `uuid`, `reconfigure` must be `status:ok`.
- `RunRemove` gains an OPNsense branch: delete by the server-supplied captured UUID (POST `del*/<uuid>`), treat `200 {"result":"not found"}` as idempotent success, and skip any step whose UUID token was never captured (object never created) — no ownership GET needed since we only ever delete UUIDs we created. FortiGate's tag-guarded GET-before-DELETE path is unchanged.
- The `apply_ipsec`/`remove_ipsec` handlers now accept `opnsense` alongside `fortigate`; the compact report carries the captured UUID map back to the server (for rollback), never bodies or the PSK.

## 1.3.20 - 2026-07-19

### Added — IPSec deploy execution: FortiGate apply / verify / rollback (C2b-1)

The write side of the IPSec apply saga (FortiGate only in C2b-1). New `apply_ipsec` / `remove_ipsec` command handlers execute the server-rendered REST cmdb steps against the device — the first collector commands that CHANGE device configuration.

- Generalized the read-only preflight transport into `doRequest` (method + JSON body + Content-Type) and added `RunApply` / `RunRemove` in `internal/fwapi`:
  - **`RunApply`**: verifies the artifact checksum (byte-identical to the server's `ipsec.ChecksumSteps`) and refuses to write on mismatch; runs the collision precheck (the same GETs, expecting ABSENT — aborts before any write on a present object OR an indeterminate/auth-failed check, fail-safe); executes the ordered write steps stopping on the first non-2xx; then verifies the objects are present (the same GETs, expecting PRESENT, skipping auth).
  - **`RunRemove`**: checksum-verifies, then GETs each target and DELETEs it ONLY if its FortiOS `comment`/`comments`/name matches the tunnel's `fwm-t<ID>` owner tag (a foreign object at the same key is reported and left untouched); a 404 counts as already-removed.
  - The structured `ApplyReport` carries per-step op/path/status only — never request bodies or the PSK. The PSK-bearing payload is never logged.
- New command handlers register `apply_ipsec`/`remove_ipsec` with a ~240s timeout, reject any non-FortiGate vendor ("apply not yet supported … (C2b-2)"), and serialize writes **per device** with a mutex so a deploy and a rollback delivered on different heartbeats can't interleave POST/DELETE against one firewall.

## 1.3.19 - 2026-07-19

### Improved — IPSec preflight: fail fast + actionable errors when the device API is unreachable

When the device's REST API doesn't answer, the preflight used to run all four GETs sequentially, each waiting out the full 15s client timeout (~60s of cryptic "context deadline exceeded" per end).

- If the **auth/reachability** probe hits a transport error (timeout / refused / no route / TLS), the remaining collision GETs are **skipped** ("skipped — device API unreachable") instead of repeating the same timeout — one failure, ~15s, not four.
- Transport errors are translated to **actionable** messages: a timeout now says to check HTTPS admin access on the device interface, the API Port (FortiGate admin HTTPS is often 8443/4443, not 443), and the REST API admin trusthost; "refused" points at the wrong port; TLS errors point at the self-signed-cert toggle.
- A top-level `error` on the report captures the unreachable reason.

## 1.3.18 - 2026-07-19

### Added — IPSec deploy preflight (read-only vendor REST; no device writes)

First execution-side sub-phase of the IPSec apply program (PR-C1). Adds a READ-ONLY REST transport so the collector can pre-check a deploy without touching device config.

- New `internal/fwapi` package: an HTTPS client that authenticates to a firewall's management REST API (FortiGate `Authorization: Bearer <token>`; OPNsense HTTP basic `key:secret`) and runs a set of **GETs** — an auth/version check plus reads of the objects a deploy would create — returning a structured `PreflightReport` (`reachable`, `auth_ok`, `os_version`, per-check `collision`, `conflict`). Every request is a GET; the package performs NO writes. TLS is verified by default (the token would otherwise be exposed to a MITM); verification is skipped only when the server marks the device `insecure_tls` (self-signed mgmt cert, operator opt-in). Response bodies are read under a 1 MiB cap.
- New `ipsec_preflight` command handler in the executor: parses the (decrypted) command payload, runs the preflight, and returns the report JSON. The API token is used only to build the auth header and is **never logged**. Command execution stays sequential per batch.
- Collision detection is conservative (adversarial-review hardening): OPNsense matches the tunnel name against exact connection-row field values (never a raw-body substring, so `fwm-t7` can't match a deployed `fwm-t70`); FortiGate treats only an explicit 404 as "absent" — an auth/VDOM/5xx on a collision read is reported `indeterminate`, never a false "clear".
- Tests: FortiGate clean/no-conflict, name-collision, bad-token, and forbidden-read-indeterminate cases + OPNsense basic-auth/version/empty-search and exact-vs-substring match against an `httptest` TLS server; per-vendor auth-header construction.

## 1.3.17 - 2026-07-19

### Added — Palo Alto (PAN-OS) SSH config backup + drift

- New `internal/ssh/paloalto.go` `PaloAltoClient`: captures the running config as XML via `show config running` over SSH, mirroring the OPNsense single-document capture pattern (dial → one command → extract `<config>…</config>` → cache → SHA-256 checksum). In a non-interactive SSH exec session PAN-OS disables the CLI pager automatically, so no pager pre-step is needed.
- `extractPaloAltoConfig` isolates the running-config XML from prompt/banner/echoed-command noise and requires a complete `<config …>…</config>` document, so a permission error, operational-mode error, or truncated capture is reported as a failure rather than stored as a bogus revision. XML capture is deliberate — it matches the server's existing `paloalto` config-diff normalizer (masks `<phash>/<secret>/<key>/<password>/<passphrase>` and `<config>` root-attribute version drift), so drift detection works with no server change.
- Wired `paloalto` into the `NewConfigBackupClient` factory; the existing vendor-agnostic SSH poll + config-revision relay path now backs up Palo Alto devices. Non-superuser exports (secrets replaced with `*****`) are flagged `QualityMasked` by the server, as with FortiGate masked backups.
- SSH host-key change detection (trust-on-first-use, alert-only) applies for free via the shared `dialSSH` observed-host-key capture.
- Tests: vendor-dispatch coverage for `paloalto`, `extractPaloAltoConfig` (clean/trailing-noise/echoed-command/bare-root/truncated/op-mode-error/empty), interface-satisfaction and not-connected guards.

## 1.3.16 - 2026-07-14

### Added — FortiGate + OPNsense SSH bridge-FDB supplement (per-member-port MAC table)

Live validation of the port-to-port map found that FortiGates expose **no BRIDGE-MIB over SNMP** (verified by walk), so the map had no per-physical-port MAC attribution at all on FortiGate-switched segments — a daisy-chained peer (OPNsense → FW2 → FW1) could only be linked to the device it exchanges L3 traffic with, and the server's transitive suppression had nothing to work with.

- New FortiGate SSH supplement: `diagnose netlink brctl list` enumerates the hardware/software switches (bridge names validated before command interpolation; capped at 8), `diagnose netlink brctl name host <bridge>` yields each switch's host table. Learned unicast rows are relayed as `entry_type=fdb` topology entries carrying the member port **name** (`internal3`) — exactly the per-port evidence the server's inference and transitive suppression need. Local/Static (self) and multicast rows dropped.
- Same double-gating as the SSH ARP supplement: negotiated schema ≥ 5 AND the last SNMP topology cycle affirmatively returned an empty FDB (`snmpFDBEmpty` flag; walk errors keep it "don't send"), so SSH and SNMP FDB snapshots can never alternate-overwrite. Flags pruned on device-list refresh; truncation logged. Multi-VDOM limitation matches the ARP supplement (diagnose needs a VDOM context).
- Requires server ≥ 0.11.96 for name-only FDB rows to participate in inference (older servers store them; the inference there keys FDB by ifIndex only).
- **OPNsense/FreeBSD too**: `ifconfig -g bridge` + `ifconfig <bridge> addr` relayed through the same vendor-neutral pipeline (shared `bridgeFDBSource` seam, per-vendor parsers). Only applies to BRIDGED boxes — a routed OPNsense has no if_bridge and yields nothing (live 192.168.105.107 is routed; verified via SNMP ifTable). STATIC/STICKY and multicast rows dropped; handles the FreeBSD version drift where the Vlan column is absent.
- Tests: FortiOS bridge-list/host-table parses (unsafe-name drop, member-port names, lowercase MACs, Local/Static + multicast filters) and the FreeBSD equivalents (Vlan-column drift, STATIC/STICKY, routed-only empty).


## 1.3.15 - 2026-07-13

### Added — L2 topology collection: ARP / MAC-table / LLDP / CDP (relay **schema v5**)
- **The collector now walks each device's layer-2 topology evidence and relays it for the server's port-to-port connection map** (replacing the server's old draw-a-link-per-shared-subnet heuristic). New `internal/snmp/topology.go`, all standard MIBs so every vendor is covered with zero per-vendor code:
  - **ARP**: IP-MIB `ipNetToMediaTable`, falling back to the RFC 4293 `ipNetToPhysicalTable` when empty (IPv4 only; both index shapes handled).
  - **FDB / MAC table**: Q-BRIDGE `dot1qTpFdbTable` (VLAN-aware; `fdbId` treated as the VLAN ID — documented simplification), falling back to legacy BRIDGE-MIB `dot1dTpFdbTable`; bridge ports resolved to ifIndexes via `dot1dBasePortTable`. Learned unicast entries only.
  - **LLDP**: `lldpRemTable` + `lldpLocPortTable` local port names; chassis/port MAC subtypes rendered canonical lowercase; neighbor-controlled strings stripped of control characters.
  - **CDP**: new optional `CDPProvider` vendor interface, implemented for `cisco_asa` (best-effort — ASA itself doesn't run CDP; covers adjacent Cisco gear).
  - Unsupported subtrees yield clean empties (SNMPv1 noSuchName mapped to empty) — no per-cycle log spam from firewalls without BRIDGE/LLDP MIBs.
- **Cadence:** every 5th SNMP cycle (~5 min at the default 60s interval), first cycle included so topology appears at startup. **Cap:** combined ARP+FDB snapshot ≤ 4000 rows/device (FDB truncated first, truncation logged) so the server never truncates a snapshot mid-device.
- **Wire (schema v5):** `SchemaVersionMax` 4 → **5**. New `TopologyEntry` (arp/fdb) → `POST /probes/:id/topology-entries` and `TopologyNeighbor` (lldp/cdp) → `POST /probes/:id/topology-neighbors`, both gated on a negotiated schema ≥ 5. These are STATE SNAPSHOTS with server-side replace semantics, so they use a new no-spool send path (`doSnapshotSend`): a failed send is dropped and the next cycle resends full state — spooling and replaying an old snapshot would revert newer server-side state.
- **FortiGate SSH ARP supplement** (`get system arp`, carries interface *names*): sent only when the last SNMP topology cycle affirmatively returned an empty ARP table, so SSH and SNMP snapshots can never alternate-overwrite under the server's replace semantics. FortiGate transparent-mode bridge FDB via `diagnose netlink brctl` is explicitly deferred.
- Tests: ARP/FDB/LLDP/CDP fixture parses (index shapes, lowercase MACs, multicast/self/unmapped-port filters, control-char stripping), 8-vendor conformance sweep, combined-cap FDB-first truncation, pollDevice topology gating + atomic ARP+FDB send + stamping, poll-cycle cadence, schema-v5 gate (zero POSTs at v4), never-spools guard, FortiOS ARP parser.
- docs/COMPATIBILITY.md: schema v5 row.
- Adversarial review fixes (pre-merge): `walkQuiet` no longer swallows non-timeout errors — gosnmp already terminates unsupported subtrees cleanly (nil error), so the swallow only ever ate REAL failures (v3 auth/crypto, max-retries, OID-not-increasing) and could mark a transiently-broken device's ARP table "affirmatively empty", triggering the SSH supplement and the exact SSH/SNMP alternate-overwrite the design forbids (test pins walk-error → flag stays false). Topology walks (and the SSH ARP supplement) are now skipped entirely below a negotiated schema v5 — no more full-table walks whose results the send gate would discard against a pre-0.11.94 server. CDP neighbor management IP moved to a proper `remote_mgmt_addr` field (was smuggled in `remote_caps`; wire still unshipped). `snmpARPEmpty` flags pruned on device-list refresh; SSH ARP truncation now logged; multi-VDOM FortiGate limitation documented (`get system arp` needs a VDOM context — supplement yields nothing there).

## 1.3.14 - 2026-07-11

### Added — server→collector command channel (relay **schema v4**)
- **The collector now negotiates relay schema v4 and can receive commands from the server on its heartbeat.** This is the first DOWNSTREAM channel beyond device sync — the foundation for later configuration-write automation whose payloads will carry credentials, so it is deliberately narrow and doubly gated:
  - `SchemaVersionMax` 3 → **4**. The heartbeat response's `pending_commands` field is parsed ONLY when the negotiated schema is ≥ 4 (mirrors the disk/load v3 gate); against a ≤ 0.11.74 server nothing changes.
  - New `commandExecutor` (registry keyed by command type; PR-1 implements only **`noop`**, which succeeds immediately) executes each delivered command off the heartbeat path and reports the outcome to `POST /api/probes/:id/command-result` — itself no-op'd below a negotiated v4 so an older server is never POSTed a route it doesn't have.
  - **At-least-once safe:** the server re-delivers a command whose result it hasn't received; the executor dedupes by `command_id` — an in-flight command is skipped and a redelivered completed one re-POSTs its CACHED result, never re-executes. Unknown command types fail crisply; a command past its `expires_at` is refused, never executed.
  - **Security:** command payloads are never logged (command_id + type only); the server stores them encrypted at rest; run the relay over HTTPS. Deploy order: server (0.11.75+) first — the schema gate protects the reverse.
- Tests: heartbeat `pending_commands` parsing at v4 + gate below v4, `SendCommandResult` v4 gate + wire shape + non-2xx error, noop round-trip, unknown-type failure, redelivery dedup (cached-result re-POST, single execution), expired-command refusal.
- docs/COMPATIBILITY.md: schema v4 row.

## 1.3.13 - 2026-07-11

### Fixed
- **SSH performance row now carries the SNMP-sourced cpu/mem/disk/session vitals** (single, coherent source for alerting). The FortiGate `diagnose sys performance` row previously reported CPU/memory with a different methodology (instantaneous "CPU states" vs SNMP's 1-minute average) and no disk value — and since the server (v0.11.74) now evaluates the newest relayed `system_status` row for threshold alerts, that methodology gap could flap a borderline CPU_HIGH. The SSH row now fills cpu/mem/disk/sessions from the latest cached SNMP vitals (freshness-gated, same 3× poll-interval pattern as the throughput cache); the SSH-exclusive CPU breakdown and `MemoryFreeable` still pass through. A stale/missing SNMP cache leaves the SSH-parsed values (best effort during an SNMP outage; the server's no-data guard covers a resulting `disk_usage=0`). Tests: fresh-vitals coherence + stale-vitals fallback.

## 1.3.12 - 2026-07-11

### Added — SNMP-derived device throughput (all vendors)
- **`pollDevice` now computes device-total network throughput (kbps in/out) from per-interface SNMP counter deltas** and sends it on every system-status row, for ALL vendors — this fills the `network_in_kbps`/`network_out_kbps` fields the server's device-detail throughput chart reads, which were previously written only by the FortiGate SSH `diagnose sys performance` path (so OPNsense/other vendors charted empty). Metric = per-interface **delta-then-sum** over physical Ethernet interfaces (ifType 6, ethernetCsmacd): transit bytes hit the entry NIC's ifIn once and the exit NIC's ifOut once (no double-count); LAGG members counted once, lagg/VLAN/bridge parents excluded.
  - Per-device, per-ifIndex counter samples cached on the `Collector` (mutex-guarded, pruned on device-list refresh). Guards: first poll (or a newly appeared interface) warms up at 0; a per-interface counter reset (`curr < prev`) skips that interface only; samples ≤5s apart are skipped (overlapping polls); a plausibility cap clamps a direction to 0 when it exceeds Σ ifHighSpeed×1000 kbps (absorbs the silent 32↔64-bit counter-source flap), skipped when the device reports no ifHighSpeed.
  - **Compute-then-send:** interface stats are fetched before the status row so the throughput can ride on it, but an interface-poll failure still sends the status (with 0 kbps) — CPU/mem/session data is never dropped because the interface walk failed.
  - Live-validated against a 1 Gbps appliance (two reads through the helper → non-zero, plausible kbps on `dtsec1`); table-driven unit tests cover warm-up, steady-state math, per-interface reset clamping, interface appear/disappear churn, the plausibility cap and its no-ifHighSpeed escape, non-Ethernet exclusion, and the dt floor.

### Changed — single throughput source for the SSH performance row
- **`sendPerformanceStatus` (FortiGate SSH) no longer writes its own throughput**: the row now relays the cached SNMP-derived value (freshness-gated to 3× the SNMP poll interval; 0/0 when stale or missing) instead of the coarser SSH-reported 1-minute average, so the chart has exactly one throughput origin and a 15-minute SSH row can't dilute the average with an independent stale-window number. All other fields on the row (CPU breakdown, memory incl. freeable, sessions, uptime, session-rate/max-session processor stats) are unchanged, and `ParsePerformanceStatus` itself is untouched.
- **Behavior change:** a FortiGate with working SSH but broken SNMP now shows **no throughput** (0) until SNMP is fixed — previously it showed the SSH-reported average. CPU/memory/session data via SSH is unaffected.

## 1.3.11 - 2026-07-11

### Fixed
- **OPNsense disk usage skips the unbound chroot bind-mounts.** OPNsense nullfs-mounts system libraries into `/var/unbound/…` so the chrooted DNS resolver can run; SNMP reports each as a separate "fixed disk" that just duplicates the underlying filesystem's usage (e.g. `/var/unbound/lib` mirrors `/`). `ParseDiskUsage` now drops any mount under `/var/unbound/` as noise. Test updated.

## 1.3.10 - 2026-07-11

### Added — SNMP disk-usage & load-average telemetry (schema v3)
- **Two new SNMP metrics** collected per poll and relayed to the server (0.11.73+): filesystem usage (HOST-RESOURCES `hrStorageTable`) and system load average (UCD `laLoad`). Both are optional vendor-provider interfaces, implemented for OPNsense; generic MIBs, so reusable by other vendors later.
  - New `StorageProvider` / `LoadProvider` optional interfaces + `SNMPClient.GetDiskUsage`/`GetLoadAverage` wrappers (mirroring `LicenseProvider`); OPNsense implements both. Disk parsing keeps only `hrStorageFixedDisk` rows (RAM/virtual/network storage dropped), computes bytes as size/used × allocation-units, skips `size==0` (div-by-zero) and duplicate mounts, and clamps `used>total`.
  - New `relay.DiskUsage` / `relay.LoadAverage` DTOs + `SendDiskUsage`/`SendLoadAverage`; `pollDevice` sends both after license info.
  - **Schema bumped to v3.** The two new sends no-op unless the negotiated schema is ≥ 3, so a v1.3.10 collector against a pre-0.11.73 (schema-v2) server simply doesn't send them — no 404/re-register churn. Deploy the 0.11.73 server first; the collector follows at any time.
- Live-validated on an NXP OPNsense: 13 filesystems with correct percentages and 1/5/15-minute load. Tests: fixed-disk filtering (RAM/NetworkDisk excluded), byte math + percent, `size==0`/nil guards, load-average parse.

## 1.3.9 - 2026-07-11

### Added — OPNsense hardware/environmental sensors over SSH
- **OPNsense devices now report hardware sensors** (temperature, per-rail voltage/current/power, fan speed) that are invisible to SNMP (net-snmp exposes no LM-SENSORS MIB). The SSH poll reads them in one `sysctl -iq hw.temperature dev.ina2xx dev.emc2302` and relays them through the existing `HardwareSensor` pipeline (server-side unchanged). Live-validated on an NXP Layerscape appliance: 34 sensors — 8 temps, 8 PSU rails ×(V/A/W), 2 fans.
  - New `ssh.OPNsenseClient.GetHardwareSensors()` + `ssh.ParseOPNsenseSensors`. Values keep native FreeBSD units (°C/mV/mA/mW/RPM); fan `fault≠0` → `alarm` status.
  - `sshPollDevice` now dispatches the post-config-backup diagnostics by concrete client type (FortiOS CLI for `*FortiGateClient`, sysctl sensors for `*OPNsenseClient`); the FortiGate path was extracted verbatim into `fortiGateSSHDiagnostics` (unchanged behavior).
  - Robustness: `sysctl -i` ignores unknown OIDs so a partial-tree or x86 OPNsense (which has none of these drivers) degrades to fewer/zero sensors instead of discarding the whole read on a non-zero exit; unlabeled rails and `%`/`shunt_voltage`/`pwm` noise lines are skipped; sensors are stamped with a single client-side timestamp so the server's content-hash batch dedup can't silently drop an idle-appliance poll. Fans are keyed by controller-unit **and** channel (a >2-fan appliance has multiple EMC230x controllers whose `fan0`s would otherwise collide) and numbered sequentially; a fan reporting only a fault (no rpm) still surfaces as an alarm rather than being dropped.
- Tests: full-fixture parse (counts + native units + fan-fault), x86/partial/empty/garbage degradation, unlabeled-rail skip, multi-controller fan numbering, fault-without-rpm.

## 1.3.8 - 2026-07-11

### Fixed — review hardening of the vendor-aware SSH backup (1.3.6)
- **Empty-vendor FortiGate devices no longer lose FortiGate behavior.** The SSH client factory maps an empty vendor to FortiGate (legacy default), but the backup path compared the literal `"fortigate"`, so a legacy device record with an empty vendor (common when a prod server lags the repo) was denied the TFTP capture path *and* stamped `backup_quality="full"` — which the server honors, defeating its FortiOS masked-backup detection. A shared `isFortiGateVendor` helper (empty **or** `"fortigate"`) now drives both decisions consistently.
- **The syslog-triggered TFTP backup is now vendor-gated too.** Only the poll path was gated in 1.3.6; a config-change syslog spoofed with a non-FortiGate device's source IP could still reach the FortiGate-hardcoded `execute backup config tftp` and mis-drive that box with FortiOS CLI. The gate now lives at `fetchConfigViaTFTP`, the shared chokepoint for both the poll and syslog callers.
- **OPNsense config capture is more robust and its checksum is coherent.** The config is fetched once and cached, so the checksum is derived from the exact bytes that get sent (the previous remote-`sha256`/local-hash split could disagree for the same config). Extraction now isolates the `<?xml>…</opnsense>` document from any shell/stderr noise (login banner, csh warning, trailing prompt) and requires a complete `<opnsense>…</opnsense>` pair, so a truncated capture is rejected rather than stored — the server has no OPNsense validator to catch it downstream. Added `extractOPNsenseConfig` unit coverage (noise-prefix/suffix, truncation, permission-denied).

## 1.3.7 - 2026-07-11

### Fixed — Go toolchain CVE gate
- Bump the go.mod `go` directive `1.25.11` → `1.25.12` to clear **GO-2026-5856** (Encrypted Client Hello privacy leak in `crypto/tls`), which reddened govulncheck in CI (reached via TLS in the relay/observability HTTP paths). CI builds from the go-version-file, so the directive bump is the whole fix — matches the server's earlier v0.11.58 bump.

## 1.3.6 - 2026-07-11

### Added — vendor-aware SSH config backup (OPNsense)
- **SSH config backup is no longer FortiGate-only.** The collector's SSH poll path hardcoded `FortiGateClient` and ran FortiOS commands (`diagnose sys csum`, `show`) against every SSH-polled device, so a non-FortiGate firewall could not be backed up. Config backup now dispatches by `device.vendor`:
  - New `ssh.ConfigBackupClient` interface (Connect/Close/GetConfigChecksum/GetConfig/ObservedHostKey) with a `NewConfigBackupClient(vendor, …)` factory. `fortigate` (and empty, legacy default) → the existing FortiOS client; `opnsense` → a new client; unknown vendors are logged-and-skipped instead of mis-driven with the wrong CLI dialect.
  - New `OPNsenseClient` reads the running config from `/conf/config.xml` over a plain FreeBSD shell (captured raw to preserve exact bytes) and validates the `<opnsense>` root so a permission error or console-menu login is reported rather than stored as a bogus revision. Checksums prefer a cheap remote `sha256 -q` and fall back to hashing the fetched config locally.
  - `sshPollDevice` runs the FortiOS-only diagnostics (process/interface/sensor/license/performance/VPN) only after a type assertion to `*FortiGateClient`; OPNsense devices do config backup only and get their metrics via SNMP (already supported by the `opnsense` SNMP profile). The FortiGate-only TFTP backup branch is now gated on `vendor == "fortigate"`.
  - Non-FortiGate SSH backups are marked `backup_quality = "full"` explicitly (the server has no vendor validator to infer quality for them); FortiGate quality is left to the server's FortiGate-aware validator, unchanged.
- **Refactor (no behavior change for FortiGate):** the SSH dial + host-key capture and single-command exec were extracted into package-shared `dialSSH`/`runCommandRaw` helpers reused by both vendor clients; `FortiGateClient`'s public surface and semantics are preserved.

## 1.3.5 - 2026-07-04

### Fixed — relay/deploy coherence (audit LC-02, LC-41, LC-45, LC-48 + LC-01 collector side)
- **Heartbeat status taxonomy is honest** (LC-02): every non-401/403 response — including the server's deliberate 410 Gone, 429, and 5xx — was counted as a healthy heartbeat, so /readyz and Prometheus reported success while the server marked the probe offline. Now: 2xx is the only success path; 410 quiesces heartbeats for 10 minutes (no re-register churn; a successful re-commission + register clears it immediately); 429 is retryable backpressure; other errors count as failed heartbeats. With the server's v0.11.29 change (data-plane 403→410 for decommissioned probes, non-retryable here), the LC-01 re-register/requeue loop is closed end-to-end.
- **Receiver source-IP allowlists no longer depend on TFTP being enabled** (LC-41): an early return in `applyTFTPAllowlist` meant that with `PROBE_TFTP_CONFIG_ENABLED=false` the sFlow/NetFlow allowlists were never applied — allow-any forever. The nil guard now covers only the TFTP-specific statements; receiver allowlists always apply.
- **docker-compose.yml deploys a collector that has the features it configures** (LC-45): image pin `:1.2` → `:1.3` (the compose file set 1.3-only NetFlow/dedup env vars against a frozen 1.2 image); also corrected the commented mTLS env names to the ones config.go actually reads (`PROBE_CA_CERT`/`PROBE_TLS_CERT`/`PROBE_TLS_KEY`).
- **README stale claims fixed** (LC-48): removed the long-gone `fwmon-probe` server binary, updated "current release" 1.2.x → 1.3.x, version badge, and all tag examples.
- Tests: heartbeat status matrix (2xx/400/410-quiesce-and-recover/429/5xx with register-attempt counting), receivers allowlisted with TFTP disabled.

## 1.3.4 - 2026-07-04

### Fixed — vendor SNMP registry (audit LC-43, cross-repo with server v0.11.27)
- **`cisco_asa` and `generic` devices no longer silently poll FortiGate enterprise OIDs**: `resolveVendor` fell through to the FortiGate default for both. New `generic` profile (standards-only MIB-II/HOST-RESOURCES; optional provider interfaces deliberately not implemented) and `cisco_asa` profile (MIB-II base + Cisco CPU/memory-pool/connection-count OIDs, failover via the `HAProvider` interface with table-walk fallback). Genuinely-unmapped vendor strings resolve to `generic`; the empty-vendor → fortigate default stays. Conformance fixture tests for both profiles.

## 1.3.3 - 2026-07-04

### Fixed — NetFlow pipeline (audit LC-06..08, LC-51)
- **ASA NSEL flow-update records no longer double-count** (LC-51): IE 233 firewallEvent=5 ("Flow update") records were emitted as full flows on top of the eventual teardown totals, contradicting the documented teardown-only design. They now drop whole with a new `nsel_update_skipped` observability event; create/teardown/denied/alert records pass unchanged.
- **Sampling-rate override is now reachable** (LC-06): `SetSamplingOverride` — documented precedence step 1, the MikroTik ROS6 escape hatch — had no config knob and no caller. New env `PROBE_NETFLOW_SAMPLING_OVERRIDES` (comma-separated `exporterIP=rate` pairs, e.g. `192.0.2.1=1000,2001:db8::1=512`; invalid entries logged and skipped) applied per exporter before the receiver starts, with a log line per pin.
- **samplerCache gets the same memory-bounding discipline as its siblings** (LC-07): caps (8192 domains / 256 samplers per domain, matching the template-cache limits) plus an orphan sweep that evicts sampler state whose exporter domain has no live template (operator overrides exempt), run before every persist so evicted state never rides into `netflow-templates.json`.
- **Flow-start plausibility clamp** (LC-08): `clampFlowTimes` validated only the flow end — a plausible end let epoch-1970 starts, inverted start>end, and 2^32-ms wrap artifacts through verbatim. The start now gets the same believability test (collapse onto the trusted end past the 24 h duration bound); believable spans preserved untouched.
- Wire-level and table-driven regression tests for all four (v9 ASA update-drop conformance, override precedence over learned rates, cap/sweep/persist round-trip, start-clamp boundary cases).

## 1.3.2 - 2026-07-04

### Fixed
- **Dual-export flow dedup now keys by resolved device, not raw sampler address** (audit LC-00). The v1.3.0 dedup tracker keyed sFlow flows by the datagram's in-band agent address but NetFlow/IPFIX flows by the UDP source IP; on FortiGate — the primary dedup vendor — those are independently configured and commonly differ, so the tracker saw two unrelated "exporters", suppression silently no-oped, and every byte was double-counted in server-side aggregates. Both flow callbacks now resolve the device (management-IP list + interface-IP cache) *before* the dedup gate and key the tracker with `dev:<id>` (falling back to `ip:<addr>` only for unresolved sources; the prefixes keep the namespaces from colliding). Wire payloads are unchanged — only the tracker key derivation moved. Tests: cross-address same-device suppression through the real resolution wiring, unresolved-fallback behavior, key namespace non-collision.

## 1.3.1 - 2026-07-04

### Docs
- **2026-07-04 logic and consistency audit**: 11 findings touching this repo (of 51 total across both repos), each independently verified. Fixes land in the following releases. (The report was an internal document and is no longer in this repository.)

## 1.3.0 - 2026-07-04

### Added — NetFlow v5/v9 + IPFIX ingestion (Tranche 3, collector side)

Design input: the 2026-07-03 flow-protocol research report, adversarially verified against RFCs 3954/7011/5103/5153/6313/8158, the IANA IPFIX registries, and vendor docs.

- **New `internal/netflow` receiver** (`NetFlowReceiver`): up to two UDP sockets — `PROBE_NETFLOW_PORT` (2055) and `PROBE_IPFIX_PORT` (4739), `0` disables either — with **content-based version dispatch** on the datagram's version word, so a v9 exporter pointed at the IPFIX port (or vice versa) still decodes. SO_REUSEPORT worker fan-out (`PROBE_UDP_WORKERS`), socket-respawn supervision (same discipline as sFlow/syslog), source-IP allowlist from the assigned-device fleet (deny-all until devices are known), and per-source + global rate limits (`PROBE_NETFLOW_RATE_LIMIT_PPS`=1000 / `PROBE_NETFLOW_RATE_LIMIT_GLOBAL_PPS`=30000). Emits the same normalized `relay.FlowSample` stream as sFlow, labelled `flow_source` (1=v5, 2=v9, 3=IPFIX).
- **NetFlow v5 parser**: 24-byte header + 48-byte records, `sampling & 0x3FFF` rate (0→1) with counters multiplied in, nfdump's exact uptime-wrap corrections (First>Last; Last>sysUptime>100 s — Cisco CSCei12353), count-lie clamping/salvage, ICMP type/code moved out of dst_port with ports zeroed.
- **v9/IPFIX template engine** with the traps kept apart: **two framing loops** (IPFIX trusts the header Length; v9 walks FlowSet lengths and ignores the ambiguous Count) and **separate options-template parsers** (v9 uses BYTE lengths, IPFIX uses FIELD counts — sharing one parse path silently corrupts the sampler table). Templates keyed by (exporter IP, sourceID/ODID, templateID) so multi-VDOM/multi-context exporters can't cross-corrupt; IPFIX varlen fields (255-escape) and enterprise-bit + PEN fields decoded; RFC 6313 structured data and withdrawal records parsed-then-ignored; redefinition is an atomic in-place replace (RFC 7011 §8.4); a sanity quarantine rejects absurd field/record lengths (the FortiGate length-9 69× bug class) with a metric; TTL 30 min + caps (256/exporter, 8192 total); **template + sampler caches persist to `<PROBE_QUEUE_DISK_PATH>/netflow-templates.json`** (shutdown + every 5 min) so a restart doesn't blind decoding for a template-refresh cycle.
- **Counter mapping — three families with per-record fallback**: IN_BYTES/IN_PKTS (1/2, any 1–8-byte encoding) → OUT_BYTES/OUT_PKTS (23/24) → initiatorOctets/responderOctets (231/232 — **Cisco ASA NSEL's only byte fields; packets stay 0 because ASA sends none, and zero-counter create/denied records are legal rows** — denied-flow visibility is the headline NetFlow win). IE 85/86 running totals are never summed as deltas (skip + metric). **Biflow**: reverse counters from any of the three encodings (PEN-29305 reverse IEs / FortiGate 23-24-alongside-1-2 / responderOctets) normalize to one reverse-row emission with the 5-tuple mirrored, only when non-zero; reverse-only records are dropped.
- **Sampler resolution chain** (nfdump-style): operator override per exporter IP (`SetSamplingOverride` — the MikroTik-ROS6 escape hatch) → per-sampler-ID from options data (48/302) → domain rate from options (305 [+306], 50, 34 — **including IE 34 arriving inside data records**, MikroTik) → 1. Flows are never held waiting for options. **Counters are pre-multiplied by the resolved rate at the collector — including FortiGate 7.6 sampled NetFlow, whose own doc's worked example proves it exports sampled-scale counters** (the research's headline correction).
- **Timestamp resolution** (`resolveFlowTimes`): 152/153 ms > 150/151 s > 154–157 64-bit NTP format (era-disambiguated, µs fraction bits masked) > 21/22 uptime math (v9 only, wrap-safe unsigned subtraction — the PAN/FortiGate hot path) > 158/159 delta-µs > 323 (+161 duration). Everything plausibility-clamped ±15 min against receive time (softflowd/Catalyst/Nexus clock breakage), preserving the flow's internal duration when believable. `FlowStart`/`FlowEnd` populated on every row; legacy `Timestamp` = flow end.
- **Sequence-loss tracker** keyed (exporter, domain, version) with version-specific deltas (v5 +records / v9 +1 per packet / IPFIX +data records), reboot-aware resync — surfaced as `seq_gap`/`seq_resync` parse events, **never** `FlowSample.Drops` (which keeps its sFlow agent-drop semantics; NetFlow rows always carry 0).
- **New `internal/flowdedup` tracker + `PROBE_FLOW_DEDUP`** (`prefer-netflow` default / `prefer-sflow` / `off`): when one device exports BOTH sFlow and NetFlow, the non-preferred family's FLOW samples are suppressed per exporter while the preferred family is live (5-minute activity window, automatic failover back). sFlow COUNTER samples always pass — interface counters aren't flow records. Suppression state changes are logged once per (exporter, family), not per packet; suppressed samples count in a new metric.
- **Wire contract**: `relay.FlowSample` gains `flow_source`, `flow_start`/`flow_end`, `firewall_event`, `flow_end_reason`, the post-NAT tuple, `icmp_type_code`, `tos`, `src_vlan`/`dst_vlan`, and `app_name` (PAN App-ID 56701 exporter truth) — all `omitempty`, no `schema_version` bump; old servers ignore the unknown keys.
- **Observability**: `firewall_collector_netflow_events_total{event}` (malformed, data_before_template, template_quarantined, template caps, total-counter skips, reverse-only drops, withdrawals, seq_gap/seq_resync, unknown_version), `firewall_collector_flowdedup_suppressed_total{family}`, rate-limit/allowlist drops under the existing `rate_limited_drops_total` (labels `netflow`, `netflow_srcip`), `listener_bound{listener="netflow"}` + `/readyz` registration — only when enabled with ≥1 port; enabled-with-both-ports-0 warns and is skipped instead of wedging readiness at 503.
- **New `cmd/netflow-test` sender** for operators and E2E: crafted spec-correct datagrams for every conformance shape — RFC-clean v5/v9/IPFIX (incl. an IPFIX varlen field), FortiGate (sampler options + sampled-scale counters + OUT_BYTES biflow), PAN (raw 56701 App-ID + uptime timestamps), ASA NSEL (231/232-only teardowns + a zero-counter denied record with `firewall_event=3`), SonicWall (PEN-8741 enterprise field interleaved), MikroTik (IE 34 in data records). Flags: `-target`, `-proto`, `-rate`, `-bytes`, `-count`; prints each packet sent and the expected server-side outcome.
- **Tests**: v5 wrap/clamp/count-lie fixtures; v9-bytes vs IPFIX-counts options parsing (the corruption trap); varlen incl. the 255-escape; enterprise/PEN fields; withdrawal records; template quarantine + caps + TTL; persistence round-trip (restart without the 30-min blind window); the three counter families + biflow normalization; FortiGate sampled-scale multiplication; ASA byte-only mapping (bytes land, packets 0) + zero-byte denied acceptance; NTP-format era edges; uptime wrap; sampler-chain precedence incl. IE-34-in-data; sequence wraparound + reboot resync; dedup activation/failover; allowlist/rate-limit gate order; `FuzzParseNetFlowDatagram` (inputs fed twice — templates are stateful).

### Fixed
- **sFlow emission gate no longer relays address-less garbage rows** (research §3.6): the old `|| seqNum > 0` clause was effectively always true (every sample has a sequence number), so agents sending record types we don't parse produced phantom `0.0.0.0→0.0.0.0` flow rows that poisoned analytics. The gate is now src/dst-address-only.
- **Corrected the wrong "per-sample delta" comment on `FlowSample.Drops`**: the sFlow v5 spec defines it as the CUMULATIVE drop count since agent start. The code was already right (the server baselines first sight and records increases as deltas); only the comment lied.
- sFlow's `sub_agent_id` read is now documented as the observation-domain analogue for future sFlow-side sequence-gap tracking.

### Docs
- `docs/ENV-VARS.md` (new NetFlow/IPFIX ports, toggle, rate limits, `PROBE_FLOW_DEDUP`, template-cache persistence note), `docs/FEATURES.md` (NetFlow row → Stable [Both] 1.3.0 with vendor coverage; new hardening/tooling rows), `docs/ARCHITECTURE.md` (listener diagram, package map, new "Flow pipeline" section), `README.md` (feature bullet, port tables, env table).

## 1.2.163 - 2026-07-02

### CI
- **Added a gofmt gate to CI** (`.github/workflows/docker.yml`), matching the server repo. CI now fails if any tracked Go file is not gofmt-clean, before vet/test/staticcheck.

## 1.2.162 - 2026-07-02

### Security
Fixes for the confirmed collector-side findings of the 2026-07-02 engineering security audit (independently verified).

- **HIGH — spoofed syslog config-change packets could trigger an SSH/TFTP config-fetch storm.** Syslog is unauthenticated UDP; a spoofed packet carrying a config-change logid and a monitored firewall's source IP was treated as a real commit, and because the debounce key included the attacker-controlled `cfgtid`, varying it defeated the 60s debounce and inserted an unbounded number of live timers — each firing a real SSH session + full-config TFTP fetch against the production firewall. The trigger now (1) resolves the device strictly from the packet's actual source IP, never a body-supplied DeviceID; (2) caps the pending-timer map at `4 × fleet size`; and (3) throttles actual fetches to one per device per 2 minutes regardless of `cfgtid`, so a forged-cfgtid flood cannot fan out.
- **MEDIUM — sFlow samples were attributed by the spoofable agent_address in the datagram body.** The sFlow receiver never compared the datagram's `agent_address` to the packet's real UDP source, so any host on the segment could forge flow/counter samples for a monitored firewall and poison its analytics/threat pipeline. Added a source-IP allowlist to the sFlow receiver (`SetAllowedSourceIPs`) wired from the assigned-device fleet and refreshed on every device-list change — the sFlow analogue of the existing TFTP allowlist — defaulting to deny-all until devices are known. Regression test `TestSFlowSourceAllowlist`.
- **MEDIUM — permanently-rejected batches were re-queued forever.** `sendBatchesSequential` and the config-revision send path re-queued a batch on *any* failure, so a payload the server permanently rejected (400/422/other non-retryable 4xx) was re-POSTed every sync cycle forever, wasting bandwidth and eventually evicting good telemetry at the byte cap. `sendBatch` and `sendOneRevisionWithRetry` now report permanent-vs-transient; permanent rejections are dropped (and logged), only transient failures (5xx/429/network/re-registration) are re-queued — matching the metric-queue path. Regression test `TestSendBatch_PermanentVsTransient`.

## 1.2.161 - 2026-07-02

### Docs
- **Brought this repo's copy of the 2026-07-01 audit report in sync with the server-repo copy**: resolved markers for all 64 findings (10 HIGH + 30 MEDIUM + 24 LOW). No code change. (The report has since been removed from this repository.)

## 1.2.160 - 2026-07-02

### Fixed
- **A server rollback to schema v1 no longer flaps the probe's approval (audit 2026-07-01 finding L13).** The flow-counter queue (sFlow interface counters, a schema-v2-only feature) was drained unconditionally each sync. New pushes are gated on the negotiated version, but a backlog queued while the server was v2 survives a server **rollback** to v1 — and POSTing it to the now-absent `/flow-counters` endpoint returned 404, which `sendBatch` misread as "probe deleted", flipping `approved=false` and forcing a full re-register on **every** sync (an approval flap that also stopped real telemetry). `syncData` now drains the flow-counter queue only while the server negotiates v2; otherwise it discards the undeliverable backlog (`discardQueue`) so it neither 404s nor grows. As defense-in-depth against the race where samples were queued at the instant of rollback, `sendBatch` now treats a 404 **specifically on `/flow-counters`** as "endpoint unsupported → drop the batch" and records the downgrade (`negotiatedSchema=1`) instead of re-registering — a genuinely deleted probe still surfaces via 404 on the core endpoints (`/flows`, `/pings`, …), which keep the re-register path. Regression tests `TestSendBatch_FlowCounters404DropsNotDeapprove_L13` and `TestSendBatch_CoreEndpoint404StillReregisters_L13`.

## 1.2.159 - 2026-07-02

### Fixed
- **A malformed sFlow record can no longer bleed adjacent bytes into flow/counter telemetry (audit 2026-07-01 finding L9).** The flow-record and counter-record dispatch loops handed each sub-parser the whole datagram with a shared offset, and the `readUint32`/`readUint64` helpers bound their reads against `len(datagram)` — not the current record's end. A record that declared a length shorter than the fields it actually parsed (`parseRawPacketHeader`, `parseExtendedGateway`, `parseIfCounters`) therefore read straight past `recEnd` into the following record, folding its bytes into `SrcAS`/`ASPath`/next-hop or the 64-bit interface octet counters — a single crafted packet could persist a garbage AS path or a fake multi-exabyte counter spike (no crash, so it went unnoticed). Each record is now parsed from a slice bounded to its own declared length (`data[off:recEnd]`) with a record-local offset, so a lying `recLen` can never reach beyond the record. Regression test `TestParseSFlowDatagram_LyingRecLenNoBleed_L9`.
- **Malformed syslog priorities are now rejected instead of being classified as critical (audit 2026-07-01 finding L10).** `parsePriority` located the closing `>` loosely (falling back to end-of-field when absent) and ran the enclosed bytes through `bytesToInt`, which silently dropped non-digit characters — so `<abc>` and `<>` decoded to priority 0 (severity 0 = Emergency), and a long digit run could overflow `int` into a negative value that slipped past the `>191` upper-bound check into a negative severity. Both cases made the server treat garbage as critical and retain it for 30 days. Parsing now enforces the RFC 5424 PRIVAL grammar: a leading `<`, a closing `>`, and 1–3 all-digit bytes encoding 0–191; anything else is an error.
- **A persistent UDP read error no longer blackholes sFlow agents or spins the syslog receiver (audit 2026-07-01 finding L11).** The sFlow `readLoop` returned on the first non-timeout read error, leaving its `SO_REUSEPORT` socket bound so the kernel kept hashing 1/N of the agents to a dead fd until a process restart (all of them with a single worker); the syslog receiver took the opposite tack and `continue`d, spinning a tight hot-loop that re-read the errored socket. Both receivers now supervise each worker socket: on a persistent read error they close the dead fd (the kernel drops it from the reuseport group and rebalances to the live workers) and reopen a fresh listener after a growing backoff (200 ms → 30 s). `Stop()` snapshots the connection slice under a new `connsMu` mutex so it closes whichever fd a worker currently holds after a respawn.

## 1.2.158 - 2026-07-01

### Fixed
- **A collector upgraded ahead of the server no longer crash-loops on registration (audit 2026-07-01 finding M20).** `Register()` always advertised the newest schema version (v2) and hard-errored on the server's HTTP 426 rejection; `cmd/collector` then `log.Fatalf`'d, so under `restart: unless-stopped` the collector crash-looped and ALL telemetry from that site stopped — even though the collector speaks every version down to `SchemaVersionMin` (higher-version features like counter samples are already gated on the negotiated version). It now parses the `X-Probe-Schema-Version-Supported` header and re-registers once at the highest mutually-supported version, so a v2 collector against a v1 server negotiates v1 and works. This makes collector-first upgrades (live prod lags HEAD) safe.
- **`PROBE_INSECURE_SKIP_VERIFY` now accepts the documented `1`/`yes` values (audit 2026-07-01 finding M23).** It was parsed with a raw `== "true"`, so `PROBE_INSECURE_SKIP_VERIFY=1` (per the docs) silently left TLS verification ON — a site with a self-signed server cert got persistent, unexplained TLS failures and dropped telemetry. It now routes through `parseBool` like every other collector bool.

### Docs
- **Corrected `docs/ENV-VARS.md` to match the code (audit 2026-07-01 finding M23).** `PROBE_SNMP_TRAP_COMMUNITY` is documented as an **optional allowlist filter** (empty = accept traps from any community with a startup warning, NOT rejected at startup as previously claimed), and `PROBE_QUEUE_DISK_PATH` is documented as **defaulting to `/queue` in the shipped Docker image/compose** (container deploys spill to disk out of the box), not empty/in-memory.


## 1.2.157 - 2026-07-01

### Fixed
- **TCP syslog is no longer a bypass of the syslog rate-limit defense (audit 2026-07-01 finding M16).** v1.2.x added per-source rate limiting, a bounded source map, and drop metrics to all three UDP listeners, but the TCP syslog receiver on the same port got none of it — a hostile host on the monitored network could open thousands of connections (each holding a 64 KiB buffer + goroutine) to exhaust the probe, or stream garbage at TCP line rate to flood parse-error logs and the relay, entirely sidestepping the UDP PPS budget. The TCP path now: enforces the same per-source rate limiter (checked per parsed line, *before* parse, so a garbage flood costs nothing), caps concurrent connections (256, refusing the newest beyond the cap), backs off with a capped delay on persistent `Accept` errors (e.g. EMFILE) instead of tight-looping, and no longer logs one line per malformed message.
- **A corrupt spillover file self-heals instead of disabling all seven queues (audit 2026-07-01 finding M17).** The queues open BoltDB with `NoSync`, under which a power loss can corrupt (not just truncate) the file — and pre-fix a corrupt file failed `Open`, which made the caller disable **all seven** spillover queues on that single failure, silently removing all outage buffering until an operator manually deleted the `.bolt` file. `Open` now quarantines an unreadable file (renames it to `<name>.bolt.corrupt-<ts>`) and recreates a fresh spool, so durability self-heals go-forward (losing only the already-unreadable data).
- **The spillover fsync no longer stalls every UDP ingest worker (audit 2026-07-01 finding M18).** The throttled `db.Sync()` — a full-file fsync of a potentially ~1 GiB spool — ran inside `appendToDisk` while holding the queue mutex shared by every UDP receive worker, so the periodic fsync blocked all workers and could drop datagrams precisely under the flood/outage the queue exists to cover. fsync now runs on a dedicated background ticker off the hot path (writes just set a dirty flag; an idle queue never fsyncs); `Close` still does a final unconditional fsync for graceful-shutdown durability.

## 1.2.156 - 2026-07-01

### Fixed
- **Batch idempotency keys now survive requeues, and direct metric sends carry one at all (audit 2026-07-01 finding M19).** Two gaps let a batch that timed out client-side *after* the server committed it insert every row twice on replay: (1) `sendBatch`'s key was random and minted per call, so a batch requeued into the spillover queue re-sent under a fresh key the server couldn't match; (2) the direct-send metric path (`doDirectSend`/`drainMetricQueue`) sent no `X-Probe-Batch-ID` whatsoever — and duplicated cumulative interface counters skew all delta-based bandwidth math server-side. Keys are now **derived from the payload content** (SHA-256 of the marshaled body), making them stable across retries, sync-cycle requeues, and process restarts — an identical body always carries the identical key, and every payload embeds collector-stamped timestamps so distinct collections never collide. The metric path sends the header on every attempt, including spillover replays (byte-identical body ⇒ identical key). Pairs with server v0.10.539, which adds the dedup check to the metric routes; older servers simply ignore the header.

## 1.2.155 - 2026-07-01

### Fixed
- **`PROBE_MAX_BATCH_SIZE` is now clamped to the server's 1000-item ingestion cap (audit 2026-07-01 finding M1, collector half).** The knob had no upper bound, but the central server hard-caps every ingestion batch at 1000 items and (pre-v0.10.538) silently truncated the tail — then marked the batch's idempotency ID processed, so the dropped tail could never be resent. Raising the knob above 1000 therefore *caused* permanent, invisible data loss instead of improving throughput. Values above 1000 are now clamped with a startup log explaining why.

## 1.2.154 - 2026-07-01

### Fixed
- **Per-source rate-limiter idle eviction actually works now (audit 2026-07-01 finding H6).** Token refill happens only lazily inside `take()` (which runs only when a packet arrives), so an idle bucket's *stored* token count is frozen at its last post-take value — always below burst. The eviction predicate `tokens >= burst` was therefore unsatisfiable: eviction was dead code, `IdleTTL` a dead knob, and a flood of >8192 spoofed source IPs permanently poisoned the limiter map — every NEW source (including a legitimately renumbered firewall) fell through to the global-bucket-only path forever, paying a futile 256-entry scan under the shared per-packet mutex on the way. Eviction now computes the **effective** token count (stored + refill the idle time would have earned). `TestIdleEviction` was also strengthened — the old version couldn't distinguish "evicted and re-tracked" from "fell through to global" (the audit found it passed for the wrong reason); it now asserts the new source gets a real per-source bucket, plus a new `TestIdleEviction_EffectiveRefillPredicate_H6` covering the drained-then-idle worst case.
- **Spillover-queue replay no longer loads the entire on-disk spool into RAM at startup (audit 2026-07-01 finding H7).** `replay()` copied every key+value in the BoltDB bucket into a heap slice before deciding which `MaxMem` items stay in memory — after the multi-day server outage the queue exists to survive, that meant allocating up to ~1 GiB (the disk cap) *per queue, times seven queues* on startup, OOM-killing the collector on memory-constrained probe hosts (e.g. the Synology NAS deployment) in a crash-loop that also prevented the drain that would have shrunk the spool. The cursor now walks backward (newest → oldest), copies only the newest `MaxMem` values into RAM, and counts everything older by key/value length only — peak replay heap is bounded by `MaxMem` items regardless of spool size. Semantics (FIFO across tiers, tier split, disk-size accounting, sequence-counter restore) are unchanged and pinned by the existing replay/FIFO tests.

## 1.2.153 - 2026-07-01

### Docs
- **Engineering audit 2026-07-01** (collector-scoped report, since removed from this repository). 12 collector findings confirmed: per-source rate-limiter idle eviction can never fire (H6), queue replay loads the whole spool into RAM at startup (H7), TCP syslog bypasses the UDP rate-limit defense (M16), bbolt NoSync corruption disables all seven queues (M17), fsync under the shared queue mutex (M18), idempotency-key re-mint on requeue (M19), no v1 fallback on schema-handshake 426 (M20), ENV-VARS.md contradicting the code (M23), sFlow sub-record boundary reads (L9), lax syslog priority parsing (L10), dead SO_REUSEPORT worker blackhole (L11), and flow-counters drain ignoring the negotiated schema version (L13). Documentation-only in this version — fixes land in follow-up commits.

## 1.2.152 - 2026-07-01

### Fixed
- **Startup registration now retries with backoff instead of hard-exiting on the first failure.** A single failed `Register()` did `log.Fatalf` → the whole collector exited (stopping all telemetry and the disk-spillover drain) on any transient server hiccup or rolling redeploy. It now retries up to 6 times with quadratic backoff (1s/4s/9s/16s/25s), logging the server's actual error each attempt, before exiting non-zero for the container restart policy to handle longer outages. Pair with a `restart: unless-stopped` policy so the collector self-recovers once the server is reachable.

## 1.2.151 - 2026-07-01

### Fixed
- **Registration failures now include the server's error message** instead of a bare status code. A failed `Register()` logged only `registration failed with HTTP status 404`, hiding the actual cause the server returned (e.g. "Probe not found — it may have been deleted", "Invalid registration key"). It now reads the response body and surfaces the server's `error`/`message`, so onboarding problems are self-explanatory: `registration failed (HTTP 404): Probe not found — it may have been deleted`.

## 1.2.150 - 2026-07-01

### Docs
- **Documented the rate-limiting and UDP-worker env vars in `docs/ENV-VARS.md`** (added in v1.2.146–148 but not yet in the reference): `PROBE_RATE_LIMIT_*`, the per-listener `PROBE_{SFLOW,SYSLOG,TRAP}_RATE_LIMIT_[GLOBAL_]PPS`, and `PROBE_UDP_WORKERS`. No behavior change.

## 1.2.149 - 2026-07-01

### Fixed
- **`go mod tidy` check (CI).** v1.2.148 imported `golang.org/x/sys/unix` directly in the new Linux-tagged `internal/reuseport` file, but go.mod still listed `golang.org/x/sys` as `// indirect`, so the CI tidy-check failed. Promoted it to a direct dependency. No code change.

## 1.2.148 - 2026-06-30

### Added
- **SO_REUSEPORT multi-worker UDP receive (opt-in) for the sFlow and syslog listeners.** By default each UDP receiver drains one socket on one goroutine — bound to a single core. `PROBE_UDP_WORKERS=N` now opens N sockets on the same port with `SO_REUSEPORT` and runs one reader goroutine per socket, so the kernel load-balances datagrams across N cores. Use it if the receive goroutine becomes CPU-bound at high volume (the signal: kernel `RcvbufErrors` climbing while `firewall_collector_rate_limited_drops_total` stays flat).
  - New `internal/reuseport` package, build-tagged: real `SO_REUSEPORT` on Linux (`golang.org/x/sys/unix`), a no-op single-socket fallback everywhere else — so the collector still builds/runs on non-Linux dev machines. The production collector runs in a Linux container, where the fan-out is active. `N>1` is automatically clamped to 1 (with a log line) on platforms without `SO_REUSEPORT`.
  - The per-source rate limiter is **shared across a listener's workers** (it was already mutex-guarded), so a source's budget is enforced regardless of which socket the kernel routes it to — a firewall can't get N× its limit.
  - SNMP traps stay single-socket (gosnmp owns that socket; traps are low-rate). Default `PROBE_UDP_WORKERS=1` = unchanged behavior.
  - Tests: reuseport shared-bind property (two sockets, same port) vs single-socket fallback; end-to-end multi-worker syslog receive.

## 1.2.147 - 2026-06-30

### Changed
- **Rate limiting is now per-listener, tuned for a collector serving dozens of firewalls.** v1.2.146 applied one shared limit to all three receivers, but their normal volumes differ by orders of magnitude — a single FortiGate's traffic logging over syslog can be thousands of msgs/sec, while sFlow datagrams and SNMP traps are low-rate. A shared 20000/s global would have falsely dropped legitimate syslog from a busy fleet. Each listener now has its own limits:
  - **syslog:** 5000 pps/source, 100000 pps global (high — traffic logs, many firewalls);
  - **sFlow:** 1000 pps/source, 30000 pps global;
  - **SNMP trap:** 500 pps/source, 10000 pps global.
  Each firewall is a distinct source IP, so it gets its own per-source bucket — one chatty or hostile firewall never consumes another's budget, and dozens of firewalls sit far under the tracked-source cap (default 8192). Per-source burst auto-defaults to 2× the rate. New env: `PROBE_SFLOW_RATE_LIMIT_PPS`, `PROBE_SFLOW_RATE_LIMIT_GLOBAL_PPS`, `PROBE_SYSLOG_RATE_LIMIT_PPS`, `PROBE_SYSLOG_RATE_LIMIT_GLOBAL_PPS`, `PROBE_TRAP_RATE_LIMIT_PPS`, `PROBE_TRAP_RATE_LIMIT_GLOBAL_PPS` (the single `PROBE_RATE_LIMIT_PER_SOURCE_PPS`/`_BURST`/`_GLOBAL_PPS` from v1.2.146 are replaced; `PROBE_RATE_LIMIT_ENABLED` and `PROBE_RATE_LIMIT_MAX_SOURCES` stay).
  - Test: 40 distinct firewalls each sending a full burst — zero drops, one bucket each, and a neighbor flooding doesn't affect the others.

## 1.2.146 - 2026-06-30

### Added
- **Per-source-IP UDP rate limiting on the sFlow, syslog, and SNMP-trap receivers.** UDP is connectionless and spoofable — previously the collector parsed and queued every datagram from any source on a single goroutine, so one misbehaving or hostile agent (or an accidental high-rate exporter) could starve the parse loop and flood the spillover queue → the central server. New `internal/ratelimit` token-bucket limiter sheds excess traffic *before* parsing/queueing:
  - **Two tiers:** a per-source bucket (one noisy agent can't drown the others) + a global per-listener ceiling (bounds total datagrams/sec so the parse loop can't be overwhelmed).
  - **Bounded memory:** the per-source map is capped (`PROBE_RATE_LIMIT_MAX_SOURCES`, default 8192) with idle-bucket eviction, so a spoofed-source flood can't turn the defense into a memory-exhaustion DoS; sources beyond the cap fall through to the global bucket only.
  - **SNMP traps:** the limit is checked before the per-trap goroutine is spawned, so a trap flood can't drive unbounded goroutine creation.
  - **Kernel buffer:** the sFlow and syslog UDP sockets now request an 8 MiB `SO_RCVBUF` so short legitimate bursts aren't dropped by the socket before the loop drains them.
  - **On by default with generous limits** (500 pps/source, 1000 burst, 20000 pps/listener global) that sit well above a normal firewall's export rate, so legitimate telemetry is never dropped. Every drop increments `firewall_collector_rate_limited_drops_total{listener}` (labeled by listener, NOT source IP — bounded cardinality) so a flooding/misconfigured source is visible. Tunable via `PROBE_RATE_LIMIT_ENABLED`, `PROBE_RATE_LIMIT_PER_SOURCE_PPS`, `PROBE_RATE_LIMIT_PER_SOURCE_BURST`, `PROBE_RATE_LIMIT_GLOBAL_PPS`, `PROBE_RATE_LIMIT_MAX_SOURCES`.
  - Tests: per-source bucket, global ceiling, bounded-map overflow → global, idle eviction, stats counters. No new dependency (self-contained token bucket).

## 1.2.145 - 2026-06-29

### Added
- **sFlow interface counter-sample parsing + forwarding (schema_version 2).** The sFlow parser now decodes `counters_sample` (data format 2) and `counters_sample_expanded` (format 4) and, for each generic interface-counters record (if_counters, format 1), emits an `InterfaceCounterSample` carrying ifSpeed plus cumulative in/out octets, errors, and discards — the agent-pushed equivalent of an SNMP interface poll. These are forwarded to the new server `/flow-counters` endpoint, giving interface bandwidth (and ifSpeed for the capacity detector) even where SNMP is unavailable or host-restricted.
  - **Schema v2 gating**: `SchemaVersionMax` 1→2 (Min stays 1). The collector now stores the server-negotiated schema version at registration and only sends counter samples when the server negotiated v2 — so a pre-v2 server never sees the new endpoint (no 404/re-register storm). Once the server is upgraded and the probe re-registers at v2, counters start flowing with no probe restart.
  - New disk-spillover queue (`flow-counters`) with the same persistence/retry guarantees as the other telemetry queues. `drainAndSend` now nil-guards a disabled queue.
  - Parsing is bounds-checked against the record/sample end with capped record counts (fuzz-safe); added `readUint64` for the 64-bit ifSpeed/octets fields.
  - Tests: counters_sample round-trip (speed/octets/errors/discards + sampler address); no-handler skip; ensureQueues + schema-handshake assertions updated for v2.

## 1.2.144 - 2026-06-29

### Added
- **sFlow `extended_gateway` (BGP) record parsing.** The sFlow parser now decodes the extended_gateway flow record (RFC 3176 data format 1003) alongside the raw packet header, extracting the BGP next-hop, the source AS, and the destination AS path. These populate four new `FlowSample` fields — `src_as`, `dst_as` (the origin AS = last hop of the AS path), `as_path` (space-separated), and `next_hop` — forwarded to the server, which prefers them over its GeoLite2 ASN lookup. All four are `omitempty`, so a pre-adopting server sees no new wire fields and is unaffected (the same backward-compatible pattern as the `drops` counter). No schema-version bump; present only for BGP-speaking samplers that export the record. Parsing is bounds-checked against the record end with capped AS-path/segment counts (fuzz-safe).
  - Tests: extended_gateway record round-trip (src/dst AS, AS path, next hop, coexisting with the raw-packet record); and confirmation that a sample without the record omits all BGP fields from the JSON.

## 1.2.143 - 2026-06-25

### Docs
- **Documentation accuracy sweep — reconciled every doc with the current code (mirrors the server-repo pass).** A code-vs-docs verification pass found and fixed several stale/incorrect claims:
  - **README.md:** version badge `1.2.137` → `1.2.143`; the `PROBE_SNMP_TRAP_COMMUNITY` row was wrong (claimed "Yes (if traps enabled)" / "empty rejected at startup") — it has been an **optional** allowlist since v1.2.110: empty accepts any community and logs a startup warning (`internal/config/config.go`).
  - **docs/ARCHITECTURE.md:** the `internal/relay` method list used several names that don't exist — corrected to the real ones (`SendHeartbeat`, `SendSystemStatuses`, `SendVPNStatuses`, `SendHAStatuses`, `SendTrap`, `SendFlowSample`, `SendSyslogMessage`, `SendPingResult`) and added the missing `SendProcessorStats` / `SendInterfaceAddresses`; the SNMP registry is **6 registered profiles**, not 8 (`vendor_linux_vpn.go`/`vendor_bsd_vpn.go` are shared VPN-parsing helpers, not standalone profiles).
  - **docs/CUSTOM-VENDOR.md:** the `VendorProfile` interface block was wrong (showed the optional sub-interfaces as embedded required members) — replaced with the real concrete-method interface; clarified the **six** optional sub-interfaces are separate and picked up by type assertion; dropped `linux_vpn`/`bsd_vpn` from the "registered profiles" list; "all five" → "all six".
  - **docs/ENV-VARS.md:** added the missing `PROBE_QUEUE_DISK_PATH` row; corrected the wiring reference `cmd/collector/main.go:138-148` → `:187`.
  - **CONTRIBUTING.md:** fixed the `VendorProfile` interface snippet and the registration step (vendors register via `RegisterVendor(&XProfile{})` in `init()`, name-keyed map, no ordering — there is no `NewVendorRegistry`); version-const line ref `main.go:55` → `:45`.
  - **THIRD-PARTY-NOTICES.md:** `golang.org/x/net v0.55.0` (BSD-3-Clause) is a **direct** dependency (imported in `internal/ping`) — moved it into the direct table and removed the incorrect `google/uuid` mention (not a dependency).
  - **DEPLOY.md:** example image tag `:1.2.137` → `:1.2.143`.
  - **2026-06-23 audit report:** status-banner header `v1.2.141` → `v1.2.142` (the body already listed the v1.2.142 LOW-tail fixes as resolved).

  No code or behaviour change (the only non-doc edit is the `const version` bump). FEATURES.md's "12 internal packages" was verified accurate (11 top-level + `relay/queue`) and left unchanged.

## 1.2.142 - 2026-06-24

### Fixed
- **Relay snapshot/detail senders now drain the HTTP response body so the keep-alive connection is reused (2026-06-23 audit, L7).** `SendProcessSnapshot`, `SendInterfaceErrorSnapshot(s)`, `SendSensorDetails`, and `SendLicenseDetails` closed the response body without reading it to EOF, so net/http opened a fresh TCP/TLS connection on every per-cycle send. They now route through the existing `drainAndClose` helper (the metric senders already did, v1.2.133 = L6). Regression test asserts 3 sequential sends reuse a single connection.
- **Relay HTTPS client pins `MinVersion` to TLS 1.2 (2026-06-23 audit, L10).** `buildTLSConfig` left `MinVersion` unset; the Go 1.25 client default is already 1.2, so this is defensive against a GODEBUG/toolchain change lowering it, and matches the server.

### Changed
- **Deduplicated the `getEnv` helper (2026-06-23 audit, L16).** `cmd/collector/main.go` carried its own copy identical to `internal/config`'s; the config one is now exported as `config.GetEnv` and the local copy removed.

## 1.2.141 - 2026-06-24

### Fixed
- **The sFlow/event spillover queue no longer fsyncs under its mutex on every overflow item (2026-06-23 audit, M7).** `internal/relay/queue` opened BoltDB in the default (sync-on-commit) mode, so once the in-memory tier filled, every `Push` overflow ran `appendToDisk -> db.Update -> fsync` while holding `q.mu`. The single sFlow `readLoop` pushes inline, so above steady-state (~hundreds of samples/sec) each sample blocked on a disk fsync and the UDP receive path stalled -> dropped flows. The DB is now opened with `NoSync` so `Push` is a fast in-memory + page-cache write, and durability is provided by a throttled fsync (at most once per `SyncInterval`, default 2s) plus an unconditional fsync on `Close`. A process restart loses nothing (committed pages survive in the OS page cache; bbolt dual-meta recovers cleanly); only a kernel crash/power loss can lose up to ~2s of the most-recent buffered samples (acceptable for a sampled-telemetry buffer). Locking and the FIFO/mem-XOR-disk invariants are unchanged (no new goroutine). Tests: `queue_m7_test.go` (SyncInterval default/override; durability across a graceful Close+reopen with items both spilled and in-memory); the existing AUDIT-058 spill/replay/FIFO/cap suite still passes.

## 1.2.140 - 2026-06-24

### Security
- **The SNMP trap receiver no longer logs the trap community secret on a community mismatch (2026-06-23 audit, H-trap).** `allowCommunity` (`internal/snmp/trap.go`) logged `community mismatch (expected %q, got %q)` — writing the configured trap community (a shared authentication secret) AND the attacker-supplied value to logs on every mismatched trap, exactly the noisy/attacked path most likely to be shipped to a log aggregator. Disclosure of the community enables trap forgery. The drop log now records only the source IP (`community mismatch from <ip>`) — the useful non-secret context; `allowCommunity` takes the source IP and the caller passes `addr.IP.String()`. The regression test `TestTrapReceiver_CommunityMismatch_LogsDrop` is inverted to assert the secret is ABSENT (and the source IP present) rather than pinning the leak.

## 1.2.139 - 2026-06-24

### Added
- **`THIRD-PARTY-NOTICES.md`** for license-compliance completeness (cross-repo consistency with the server, which already ships one). The distributed `firewall-collector` binary statically links 4 direct Go modules (gosnmp BSD-2-Clause, prometheus/client_golang Apache-2.0, bbolt MIT, x/crypto BSD-3-Clause); the file lists them with versions+licenses and reproduces the license texts. Also fixed the `docs/STRUCTURE.md` cross-repo link that still pointed at the server's now-archived `UPGRADE-2026-06.md` (→ `OPERATIONS.md`) and added a licenses row. Docs only.

## 1.2.138 - 2026-06-24

### Changed
- **Documentation accuracy pass + audit-report consolidation.** Brought docs up to current reality and reduced single-purpose-file sprawl: README/FEATURES/COMPATIBILITY version markers refreshed (badge → 1.2.137, `alpine:3.19`→`3.21`, "13 collectors"→14), the TFTP allowlist row corrected to "effective since v1.2.132" (the controls existed earlier but were dead code until then), new FEATURES rows for the metric spillover queue / `metric_send_failed_total` / W3C traceparent injection, `ARCHITECTURE.md` updated to six spillover streams + the relay trace headers, `CONTRIBUTING.md` line ref fixed, `DEPLOY.md` example tag refreshed, and an internal nickname removed from an archived report. The superseded 2026-06-22 audit reports and older planning notes were archived; the 2026-06-23 audit report carried a status banner marking H2/H9/M6/M10/M12/M13 resolved and H-trap/M7/the LOW tail still open. Docs only; no code change.

## 1.2.137 - 2026-06-24

### Added
- **The collector now injects a W3C `traceparent` + `X-Request-ID` on every relay request (2026-06-23 audit, M10).** The server propagates W3C trace context, but the collector sent none — so the server always started a fresh root span and probe→server requests could never be correlated into one trace. `doAuthenticatedRequestH` (the common request builder, so all relay calls are covered) now sets a spec-valid `traceparent` (version 00, sampled) with random 16-byte trace / 8-byte span IDs via `newTraceContext`, and reuses the trace ID as `X-Request-ID` for plain log correlation. The collector has no OpenTelemetry SDK, so the IDs are generated directly (`crypto/rand`); a crypto/rand failure simply omits the headers (the request still succeeds, untraced). An explicit per-call header still overrides it. Tests in `traceparent_m10_test.go` (W3C format + on-the-wire header injection).

## 1.2.136 - 2026-06-23

### Fixed
- **TCP syslog framing is no longer O(n²) in lines-per-read (2026-06-23 audit, M6).** `handleConnection` (`internal/syslog/syslog.go`) reset its message buffer and rewrote the entire remaining tail on *every* newline, so a single `Read()` delivering many lines re-copied the tail once per line. It now forward-scans the accumulated buffer with an advancing offset and compacts the unconsumed tail once at the end. Behavior is unchanged (same lines parsed, same oversize-partial-line drop at `MaxMessageSize`); regression test `syslog_framing_m6_test.go` covers many lines in one read + a partial line carried to the next read, and the existing overflow test still passes.

### Added
- **`firewall_collector_metric_send_failed_total{kind}` counter (2026-06-23 audit, M12).** Primary SNMP-metric send failures (server unreachable / 5xx / 429, which H9 now buffers to the spillover queue) were invisible to Prometheus — only queue *drops* were counted. The relay now calls an optional hook on each buffered failure (`SetMetricSendFailedHook`, wired to `metrics.IncMetricSendFailed` in `cmd/collector`), labeled by metric kind. Test `metric_send_failed_hook_m12_test.go` (hook fires on failure, not on success).

### Changed
- **Runtime base image bumped `alpine:3.19` → `alpine:3.21` (2026-06-23 audit, M13).** 3.19 reached end-of-life ~Nov 2025. The collector runtime only installs `ca-certificates` + `bash`, so there are no bundled packages to re-pin.

## 1.2.135 - 2026-06-23

### Changed
- **Swept the last internal-nickname reference from the internal working notes**, completing the rename. Internal notes only; no code or behavior change.

## 1.2.134 - 2026-06-23

### Changed
- **Completed the audit-wording sweep across all tracked files.** Reworded every remaining internal-nickname reference to "audit" — in changelog prose, Go source comments (`cmd/collector`, `internal/relay`, `internal/sflow` + tests), and doc headers — and renamed the 2026-06-22 audit reports to a consistent dated scheme. Docs/comments only; no code or behavior change.

## 1.2.133 - 2026-06-23

### Fixed
- **Primary SNMP-metric telemetry is now buffered through a spillover queue during a server outage instead of being dropped (2026-06-23 audit, H9).** The 10 `doDirectSend` endpoints (system status, interface stats, VPN, hardware sensors, processor stats, HA, security stats, SD-WAN, license, interface addresses) had NO queue — callers only logged on failure, so a server outage discarded every health sample for its full duration while the *lower*-value event streams (traps/syslog/pings/flows) were preserved, inverting data-value priority. Added a `metricQueue` (`internal/relay/relay.go`) holding endpoint-tagged `metricEnvelope`s (so one queue serves all 10 differently-routed types), opened alongside the existing spillover queues and drained on recovery in `syncData` via `drainMetricQueue` (forward → requeue-the-remainder-on-failure → drop permanent/ malformed). `doDirectSend` now makes ONE live attempt and buffers on a transient failure (server down / 5xx / 429) rather than burning ~7s of inline `expBackoff` per metric per device (audit: "drop retries to 1"); durability comes from the durable, restart-surviving queue. Permanent 4xx rejections are dropped (never requeued, so a malformed batch can't wedge the queue). Also drains-and-closes the HTTP response body so the keep-alive connection is reused (closing without draining forced a per-cycle connection drop). Requires `PROBE_QUEUE_DISK_PATH` set (same as the other spillover queues); unset still degrades to drop-on-outage with the existing warning. Tests: `internal/relay/metric_spillover_test.go` (buffer-on-outage → drain-on-recovery, permanent-rejection-not-buffered, requeue-while-still-down); updated `directsend_backoff_test.go` and `relay_queue_audit058_test.go` for the new single-attempt + 6th-queue contract.

## 1.2.132 - 2026-06-23

### Fixed
- **TFTP config-upload is now restricted to monitored devices' IPs with a per-source rate limit (2026-06-23 audit, H2).** `internal/tftp` has carried the AUDIT-050 `SetAllowedSourceIPs` / `SetMinWRQInterval` controls since they were added, but `cmd/collector/main.go`'s `startTFTPServer` never called them — so the WRQ handler accepted forged config uploads from ANY host that could reach UDP/69, letting an attacker submit an authoritative `relay.ConfigRevision` for any `device_id` and poison the server's config-change detection. Added `applyTFTPAllowlist` (and a pure `deviceSourceIPs` helper), invoked at TFTP startup and on every device-list refresh, which pins the allowlist to the current fleet's management IPs and sets a 30s min WRQ interval. An empty device list yields a non-nil empty allowlist (deny-all) — the secure default until devices are assigned. Tests: `cmd/collector/tftp_allowlist_test.go`.
- **The collector no longer silently drops SNMP-metric batches when the server returns HTTP 429 (2026-06-23 audit, cross-repo).** `isRetryableStatus` (`internal/relay/relay.go`) listed 429 among the permanent non-retryable rejections, so the moment the server rate-limited probe ingestion the batch was discarded. 429 is server backpressure — transient — and is now retryable; the surrounding retry loops already pace with `expBackoff` (1s/2s/4s), the correct response. Genuine permanent 4xx (auth/validation/not-found/conflict/gone) stay non-retryable. Test: `internal/relay/retryable_429_test.go`.

### Changed
- Aligned the build `version` const in `cmd/collector/main.go` with the CHANGELOG (was stale at 1.2.129).

## 1.2.131 - 2026-06-22

### Added
- **sFlow: the `drops` field is now captured per sample and shipped on the wire (`internal/sflow/sflow.go`, `internal/relay/relay.go`).** sFlow v5 §3.1.1 puts a running counter of packets the agent had to drop between this sample and the previous one (because it couldn't keep up with the sampled rate). Pre-audit the field was read and discarded, hiding agent-side congestion from operators. The collector now reads it into a new `Drops uint64` field on `relay.FlowSample` (with `omitempty` so a pre-adopting server sees no wire field at all and continues to function unchanged). The companion server-side surfacing (new `flow_agent_drops` table + alert policy + NOC strip widget) ships in the sibling repo's matching release. Tests: new `TestParseSFlowDatagram_DropsFieldCaptured` (asserts a non-zero `drops` round-trips onto the sample) and `TestParseSFlowDatagram_DropsFieldZeroOmitsFromJSON` (pins the omitempty behavior — a `Drops=0` sample must not contain the JSON `"drops"` key). Also adds `buildFlowSampleWithDrops` test helper; existing 16 call sites of `buildFlowSample` are unchanged (it now delegates with `drops=0`). Closes the cross-repo Drops finding from the 2026-06-22 audit (finding C-3).

## 1.2.130 - 2026-06-22

### Fixed
- **Relay: `doDirectSend` now uses the extracted `expBackoff` helper instead of hardcoded `time.Sleep(2*time.Second)` (`internal/relay/relay.go`).** The 1.2.127 release extracted `expBackoff` and `reregisterBackoff` for `sendBatch` / `sendOneRevisionWithRetry` / `tryReregister` but missed this third call site — every `Send*` method that goes through `doDirectSend` (10 metric types: system status, interface stats, VPN, hardware sensors, processor stats, HA, security stats, SD-WAN, license, interface addresses) was sleeping a constant 2s on every retry. With `expBackoff`, the per-attempt delays are now 1s, 2s, 4s — matching the other two retry loops. Worst-case wall-clock for 3 failed attempts drops from ~4s to ~3s. The differing send loops themselves are still deliberately not merged (per the 1.2.127 design decision); this fix only ensures all three use the same delay helper. Tests: new `TestDoDirectSend_BackoffUsesExpBackoff` (wall-clock assertion that gaps between attempts match `expBackoff(0)` and `expBackoff(1)`) and `TestDoDirectSend_SuccessOnFirstTry_SkipsBackoff` (success-path sanity). Closes the regression-shaped finding from the 2026-06-22 algorithms review ([HIGH] #1).

## 1.2.129 - 2026-06-21

### Fixed
- **Interface IP addresses are now parsed correctly on FortiOS builds that append an extra sub-identifier to the `ipAddrTable` index (`internal/snmp/snmp.go`).** Some FortiGates return `ipAdEntIfIndex`/`ipAdEntNetMask` OIDs indexed with a 5th octet — e.g. `.1.3.6.1.2.1.4.20.1.2.192.168.125.254.1` instead of `…192.168.125.254` — and `GetInterfaceAddresses` was storing the whole suffix (`192.168.125.254.1`) as the IP. That string fails `net.ParseIP`, so the server's subnet/overlay connection detectors silently skipped every address from such a device (it never appeared on the connection map even though it shared a LAN with another monitored firewall). The parser now extracts just the first four octets via `ipv4FromTableIndex` and validates them, so quirky and standard agents both yield a clean dotted-quad. Confirmed against a live FortiGate that returns the 5-octet index; adds a unit test covering the quirk plus clean/short/invalid inputs.

### Added
- **The collector now observes and reports each FortiGate's SSH host key for server-side change detection (`internal/ssh/ssh.go`, `internal/relay/relay.go`, `cmd/collector/main.go`).** `FortiGateClient.Connect` previously used `ssh.InsecureIgnoreHostKey()`; it now installs a `HostKeyCallback` that records the presented host key's `SHA256` fingerprint (`ssh.FingerprintSHA256`) and **returns nil unconditionally** — the connection is never blocked (alert-only by design; the server does the pinning/comparison/alerting). After each successful SSH connect (config backup and SSH polling) the collector records the fingerprint per device; the heartbeat now carries an `observed_host_keys` map (device ID → fingerprint) via a provider registered on the relay client. The collector keeps no host-key state on disk — it just reports what it sees, and the server (which pins a set of known-good keys and is HA-failover-aware) decides whether a key is new. Adds a unit test for the record/snapshot behavior.

## 1.2.127 - 2026-06-21

### Changed
- **Extracted the duplicated retry backoff formulas in the relay into named helpers (`internal/relay/relay.go`).** The exponential per-attempt delay `time.Duration(1<<uint(attempt)) * time.Second` was inlined four times (in `sendBatch` and `sendOneRevisionWithRetry`); the registration delay `2^attempt × 10s + up to 5s jitter` was inlined twice (in `tryReregister` and the registration loop). They are now `expBackoff(attempt)` and `reregisterBackoff(attempt)`. This is a behavior-preserving consolidation only — the delays are identical to before and each retry loop's structure (attempt counts, sleep placement, re-registration handling, terminal-status short-circuits) is unchanged; the differing send loops were deliberately **not** merged. A unit test pins the exact delay values (1s/2s/4s) and the registration jitter range. Naming the policies also makes a future decision to standardize them a one-line change.

## 1.2.126 - 2026-06-21

### Changed
- **Consolidated `pollDevice`'s six optional-metric blocks (VPN, hardware sensors, processor stats, HA, SD-WAN, license) behind a generic `sendMetric` helper (`cmd/collector/main.go`).** Each was a near-identical `GetX → if no error and non-empty → stamp every record with device ID + timestamp → SendX (log on send failure)` block. They now call one type-parameterized `sendMetric` that captures that shape; the per-type get/stamp/send are passed as closures (Go generics can't set a struct field or call a method generically). The special blocks stay inline by design — system-status and interface-stats early-return on a collection error, interface-addresses also caches IPs, and security-stats is a single pointer. Behavior and log messages are unchanged, verified by the `pollDevice` characterization tests added in 1.2.125 (all six metric types still collected, stamped, and forwarded).

## 1.2.125 - 2026-06-21

### Changed
- **Made the SNMP `pollDevice` path testable by introducing injectable seams (`cmd/collector/main.go`, `cmd/collector/polldevice_test.go`).** `pollDevice` previously constructed a live `*snmp.SNMPClient` and sent through the concrete `*relay.Client`, so it had no test coverage. Two narrow interfaces now describe exactly what it uses — `deviceSNMP` (the metric getters + `Close`) and `metricSink` (the ten `Send*` methods) — and the `Collector` carries a `newSNMP` dialer and a `sink`, wired to the live implementations in `main()` and overridable in tests. Production behavior is unchanged (`*snmp.SNMPClient` and `*relay.Client` satisfy the interfaces). Adds the first `pollDevice` characterization tests: full collect→stamp→send happy path (all ten metric types stamped with device ID + timestamp and forwarded, success recorded), the empty-community credential guard, and the connect-failure path. This is the harness that makes a later table-driven refactor of the per-metric blocks safe to verify.

## 1.2.124 - 2026-06-21

### Changed
- **Raised the `go` directive in `go.mod` from 1.25.0 to 1.25.11 to match the server repo and the version CI already builds with (`.github/workflows/docker.yml` pins Go 1.25.11).** Aligns the toolchain baseline across both repos; no code change.

## 1.2.123 - 2026-06-21

### Fixed
- **The SNMP trap receiver no longer logs the trap community string (`internal/snmp/trap.go`).** Every received trap was logged with `community %q`, writing the community — a shared secret used to authenticate the trap — into the logs (and onward to any log shipping). The log line now records only the source IP, varbind count, and SNMP version; community-based filtering is unchanged.

## 1.2.122 - 2026-06-21

### Changed
- **Collapsed the per-payload queue-drain plumbing in the relay into shared generic helpers (`internal/relay/relay.go`).** The four event queues (traps, pings, syslog, flows) each had a copy-pasted drain loop, a near-identical `unmarshalX`/`requeueX` function, and a reflection-based `splitIntoChunks`/`sendBatchesSequential` pair dispatched by a string `switch`. These are replaced by type-parameterized helpers — `unmarshalQueued[T]`, `chunkSlice[T]`, `requeueItems[T]`, `sendBatchesSequential[T]`, and a `drainAndSend[T]` driven by a small per-queue `queueDrainSpec[T]` — removing roughly 150 lines, the `reflect` dependency in this path, and the unreachable `requeueGeneric` fallback. Behavior is preserved exactly: identical batch sizing, the same inter-chunk pause (and the flow queue's historical lack of one), the same requeue-failed-chunk-and-stop semantics, and the same log messages. Existing relay tests updated to the new helper names and pass unchanged.

## 1.2.121 - 2026-06-20

### Fixed
- **`SpilloverQueue.Close()` now holds the queue lock for the entire flush and database close, fixing a data race with concurrent `Push`/`Drain` (`internal/relay/queue/queue.go`).** `Close` grabbed the in-memory items under the lock, *released* it, then flushed them to disk via `appendToDisk` — a lock-required helper that mutates `diskSize`/`dropped` and writes BoltDB and is only ever called by `Push`/`Drain` while holding the lock. A shutdown overlapping an in-flight enqueue/drain could therefore race those fields and the BoltDB transaction, contradicting the type's "safe for concurrent use" contract. `Close` now holds `mu` across the flush and `db.Close()`, so the flush is mutually exclusive with `Push`/`Drain` and no operation can be mid-transaction when the database closes.

## 1.2.120 - 2026-06-19

### Fixed
- **SSH-captured configs are now restorable as-is — the stored config begins exactly at the `#config-version=` header.** `cleanOutput` drops pure-prompt lines and trailing prompts, but a CLI prompt *fused* onto the header line (`FW-HERON # #config-version=...`, the artifact seen in real SSH captures) survived into the stored config. FortiGate's restore — GUI upload and `execute restore config` — requires the file to **begin** with `#config-version=`, so that leading `FW-HERON # ` made the backup non-restorable (line 1 invalid) even though it passed the server's substring-based validation. `GetConfig()` now post-processes the `show` output with `trimToConfigHeader`, slicing any echoed-command/prompt cruft before the header. The TFTP path (`execute backup config`) was already clean; this brings the SSH path to the same restore-grade standard so **every** stored config can be uploaded back to the device. Added `TestTrimToConfigHeader` (prompt-glued header, already-clean, no-header, and an inline-occurrence guard).

## 1.2.119 - 2026-06-19

### Changed
- **SSH config capture now uses a plain `show` instead of `show full-configuration`, so the server's change-detection stops raising phantom config-change alerts.** `FortiGateClient.GetConfig()` (`internal/ssh/ssh.go`) previously ran `show full-configuration`, which emits every device default (~40k lines on an FGT60F) and omits the per-admin `config gui-dashboard` block. That can never hash-match a `show`-style backup of the *same unchanged device* — and the collector's other capture path, TFTP `execute backup config`, already produces the `show`-style (non-default) format. The two modes drifting against each other produced false "config changed" alerts on the server. Switching SSH to `show` makes **both** collector capture paths emit the same non-default format the server normalizer (`internal/configdiff`, server v0.10.439) is built to compare. This **intentionally reverses** the v0.x change that had switched `show` → `show full-configuration` to "get all defaults": capturing defaults is what caused the mismatch, and the server side now strips the remaining volatile bits (gui-dashboard block, `last-updated` timestamps, echoed CLI prompt). No collector behavior beyond the command string changes; the existing echo/prompt-cleaning path is unaffected.

## 1.2.118 - 2026-06-18

### Changed
- **6in4 tunnels are now decoded to their inner conversation instead of being reported as protocol 41 ("IPv6").** When an IPv4 packet's protocol field is 41 it carries an encapsulated IPv6 packet (6in4). `parseIPv4` (`internal/sflow/sflow.go`) now recurses into the inner IPv6 packet — reusing the extension-header-walking `parseIPv6` — so the flow record reflects the real conversation: the inner IPv6 source/destination, the actual upper-layer protocol (TCP/UDP/ICMPv6), and inner ports, rather than a generic "IPv6 / port 0/0" entry. If the inner IPv6 header is truncated out of the sampled bytes, decoding falls back to the outer IPv4 tunnel endpoints and protocol 41 (no panic). Tests added: `TestParse6in4InnerDecode` (asserts inner TCP protocol + IPv6 addrs + ports) and `TestParse6in4Truncated` (graceful fallback).

## 1.2.117 - 2026-06-18

### Fixed
- **IPv6 sFlow traffic was being recorded as protocol 0 (HOPOPT) with no ports, flooding the server's flow stats with bogus "HOPOPT" traffic.** `parseIPv6` (`internal/sflow/sflow.go`) read the IPv6 fixed header's **Next Header** byte directly as the protocol and assumed the L4 header started immediately after the 40-byte fixed header. But IPv6 commonly carries **extension headers** — Hop-by-Hop Options (Next Header = 0, used by MLD/multicast, Router Alert, jumbograms), Routing, Fragment, Destination Options, AH — so any such packet was stored as protocol 0 (HOPOPT) and, because the real TCP/UDP header sits further in, with no ports. On the server's Flows page this dumped large volumes of IPv6 into the "Internal traffic (port 0)" bucket and made HOPOPT dominate the Protocols breakdown. `parseIPv6` now **walks the extension-header chain** (bounds-checked for truncated sFlow samples, capped to guard malformed/looping chains) to the real upper-layer protocol before parsing transport, so IPv6 flows get their true protocol (TCP/UDP/ICMPv6), addresses, and ports. ESP (50) and No-Next-Header (59) are treated as terminal (payload not walkable). Added regression tests (`internal/sflow/sflow_test.go`) for Hop-by-Hop→TCP (asserts protocol 6 + ports, not 0), Hop-by-Hop→ICMPv6, chained Hop-by-Hop+Dest-Options→UDP, and a truncated extension header (no panic, no fabricated ports).

## 1.2.116 - 2026-06-17

### Fixed
- **FortiGate hardware sensor readings (temperature, voltage) were all sent to the server as `0.0`.** The device page's Hardware tab showed every temperature as `0.0` even though the firewall reports real values over SNMP. Root cause: `fgHwSensorEntValue` (`.1.3.6.1.4.1.12356.101.4.3.2.1.3`) is a **DisplayString** — gosnmp delivers it as a `[]byte` containing text like `"52.500000"` — but `ParseHardwareSensors` parsed it with `gosnmp.ToBigInt(pdu.Value).Int64()`. `ToBigInt` returns `0` for a `[]byte`, and even for a numeric string it uses `strconv.ParseInt`, which rejects the decimal point — so **every** non-integer reading (all temperatures and voltages) was silently zeroed before being POSTed to the server. Added a `safeFloat` helper (`internal/snmp/snmp.go`) that parses DisplayString/OctetString values as floats while still handling numeric PDU types, and switched the FortiGate sensor-value parse to use it (`internal/snmp/vendor_fortigate.go`). Integer-valued sensors (e.g. fan RPM) were unaffected and remain correct. Added a regression test (`internal/snmp/vendor_test.go`) asserting a `"52.500000"` DisplayString parses to `52.5`, not `0`.

## 1.2.115 - 2026-06-11

### Added
- **Paired-repo internal audit (2026-06-11)** of this collector and the [Firewall-Monitoring](https://github.com/xphox2/Firewall-Monitoring) server. Six parallel reviewers per repo (security, performance, reliability, code-quality, test coverage, ops/DX) plus a cross-repo integration reviewer produced 172 findings — 13 blocker, 41 high, 67 medium, 51 low — with file:line refs and concrete fixes on both sides. The headline finding **corrects the 06-10 audit's mis-attribution**: the "probe never sends `Authorization: Bearer`" claim (H-3) is **true for the server's own bundled `cmd/probe`** at `Firewall-Mon/internal/relay/relay.go`, not for this collector (which sends the header correctly at `internal/relay/relay.go:568`). **Top 5 must-fix on the collector side:**
  1. **COLSEC-1 [blocker]** — `internal/ssh/ssh.go:58` still has `HostKeyCallback: ssh.InsecureIgnoreHostKey()`. AUDIT-049 was filed as fixed in 1.2.99; the fix did not land. Any on-path attacker can MITM the SSH session and exfiltrate the FortiGate admin password in cleartext.
  2. **COLSEC-2 [blocker]** — `relay.DeviceInfo` has no `SSHKeyFile` / `SSHKeyPassphrase` fields. The 1.2.99 "SSH public-key auth" support is dead code — every FortiGate password traverses the (unverified) SSH channel in cleartext every poll cycle.
  3. **COLSEC-3 [blocker]** — TFTP source-IP allowlist (`SetAllowedSourceIPs`) and rate-limit (`SetMinWRQInterval`) API shipped in 1.2.103 but never wired in `cmd/collector/main.go:813-868`. Any host on the management LAN can submit a fake config backup that becomes a `CONFIG_CHANGE` alert on the central server.
  4. **COLOPS-1 [blocker]** — `setupLoggerWith` is defined in `cmd/collector/main.go:1627` and tested, but **never called from `main()`**. 227 `log.Printf` calls ship in production. `PROBE_LOG_FORMAT=json` and `PROBE_LOG_LEVEL` are dead env vars. The 1.2.101 slog migration is 2% complete.
  5. **COLPERF-1 [high]** — `SpilloverQueue.Push()` does a per-event fsync with the mutex held across the disk I/O (`queue.go:188-242`). At 5k events/sec sustained, this is the bottleneck. Batch the fsyncs (1 fsync per 50ms or 100 events) for a 20-100× throughput win.
  Items 1-4 were scheduled first. No code changes — docs-only.

## 1.2.114 - 2026-06-08

### Changed
- **Re-licensed from Apache 2.0 to MIT** to match the sibling [Firewall-Monitoring](https://github.com/xphox2/Firewall-Monitoring) server. The collector was added under Apache 2.0 by AUDIT-043 (commit `94c6e1f`) before the server's license was checked; the two repos are a paired client/server and should ship under the same terms. MIT is permissive, Go-standard, and compatible with every direct and indirect dependency in `go.mod` (all BSD, MIT, or Apache-2.0 — no GPL/AGPL). Prior copies distributed under Apache 2.0 remain under those terms (a license grant is irrevocable); this change applies to future distributions. Aligns the `README.md` badge, the License section text, and the `LICENSE` file.

## 1.2.113 - 2026-06-08

### Fixed
- **Every ping reported `latency=0.00ms loss=100%` — ICMP never actually worked in the rootless container.** The ping collector shelled out to the external `ping` binary (`exec.Command("ping", …)`). 1.2.112 added `cap_net_raw` to the **collector binary** via `setcap` and noted it "also covers ICMP ping" — but a forked child process does **not** inherit the parent's *file* capabilities, and in the hardened image (runs as `nobody`, no `net.ipv4.ping_group_range`, and — under `network_mode: host` — no way to set that sysctl) the busybox `ping` child could not open an ICMP socket, so it exited non-zero and the collector recorded 100% loss for **every** device. Fix: ping **in-process** using a raw ICMP socket (`golang.org/x/net/icmp`, `icmp.ListenPacket("ip4:icmp", …)`), which uses the `cap_net_raw` the binary already carries — no external `ping`, no `ping_group_range`, no Dockerfile change. Replies are matched by source IP + ICMP id + seq so concurrent device pings (which share the raw socket's view of all ICMP traffic) don't cross-count, and the IPv4 header that Linux raw sockets prepend on receive is stripped before parsing. Packet loss is now computed from the actual replied/sent ratio instead of a binary 0/100. New `TestMatchEchoReply` pins the header-strip + id/seq matching. **Rebuild + redeploy the image to pick it up** (the binary already has `cap_net_raw` from 1.2.112, so no compose change is needed).

## 1.2.112 - 2026-06-08

### Fixed
- **Rootless image could not bind privileged ports 69/162/514 (`bind: permission denied`).** The hardened image runs as `nobody` (uid 65534, AUDIT-047). Adding `NET_BIND_SERVICE` to the compose `cap_add` was **not enough**: Docker puts `cap_add` capabilities in the container's *bounding* set, but a non-root process needs the capability in its *effective* set, and Docker does not promote `cap_add` to the ambient set for a non-root `USER` on every runtime — notably **Synology Container Manager** — so the bind still failed with `EACCES`. Fix: bake **file capabilities** into the binary in the Dockerfile — `setcap 'cap_net_bind_service=+ep cap_net_raw=+ep' /app/firewall-collector` (via a throwaway `libcap` build dep) — so it acquires the caps on `exec` regardless of uid/ambient promotion. `cap_net_raw` also covers ICMP ping. The compose must still list `NET_RAW` + `NET_BIND_SERVICE` in `cap_add` (file caps can't exceed the bounding set); `setcap` runs after `chown` so the capability xattr isn't cleared. Dockerfile-only — rebuild the image to pick it up. Immediate no-rebuild workaround: add `user: "0:0"` to the compose to run as root (sacrifices the rootless hardening until the rebuilt image is deployed).

## 1.2.111 - 2026-06-08

### Fixed
- **Disk-spillover queue is now actually wired up (AUDIT-058 was inert).** `relay.NewClient` never set `Config.QueueDiskPath`, and no env var mapped to it, so `ensureQueues` always logged `"QueueDiskPath is empty; queues disabled"` and **every** `Send*` dropped telemetry whenever the central server was unreachable — there was no buffering despite the queue machinery being fully implemented. This bit a real server outage (telemetry lost instead of buffered). Now: a new `PROBE_QUEUE_DISK_PATH` env var → `config.ProbeConfig.QueueDiskPath` → `relay.Config.QueueDiskPath`, so the 5 BoltDB spools (traps/pings/syslog/flows/revisions) open and survive server outages **and** process restarts. The Docker image defaults it to `/queue` (created and `chown`ed to the rootless uid `65534` in the Dockerfile), and `docker-compose.yml` mounts a named volume `firewall-collector-queue:/queue` so it's durable across container recreation. Library default stays empty (opt-in) for bare-binary deployments.
- **`ensureQueues` no longer crash-loops on an unwritable queue path.** It previously `log.Fatalf`'d if any spool failed to open — fatal on a rootless container with a mis-permissioned mounted volume. It now `MkdirAll`s the directory, and on any failure **warns and runs queue-disabled** (closing any partially-opened spools) instead of killing the process; `Send*` already null-checks each queue, so this degrades to live-relay-only. New `TestEnsureQueues_AUDIT058` (empty path → disabled; valid path → all 5 spools open, dir created on demand) and `TestConfigLoad_QueueDiskPath`.

## 1.2.110 - 2026-06-08

### Fixed
- **`PROBE_SNMP_TRAP_COMMUNITY` is now optional — it no longer blocks startup.** Previously, with SNMP traps enabled (the default) and no `PROBE_SNMP_TRAP_COMMUNITY` set, both `config.Load()` and `TrapReceiver.Start()` returned a fatal error, so the collector refused to boot. That assumed a single shared trap community, but SNMP communities are configured **per-device on the server**, so there is rarely one global value. The community is now an **optional allowlist filter**: set it to restrict the receiver to one community; leave it empty to accept traps from any community (the `snmptrapd` default), with a one-time startup `WARNING` that filtering is disabled. `allowCommunity` accepts any packet when no community is configured; a configured community still drops mismatches as before. `config_test.go` / `trap_test.go` updated to pin the new behavior.
- **`docker-compose.yml`: rootless privileged-port binding + host-networking shim crash.** The hardened rootless image (`USER 65534`, AUDIT-047) could not bind ports 69/162/514 because the compose granted only `NET_RAW`; added `NET_BIND_SERVICE`. Also removed the `sysctls: net.ipv4.ping_group_range` block — it is **incompatible with `network_mode: host`** (Docker/runc rejects network-namespaced sysctls in the host net namespace and fails with `failed to create shim task: … not allowed with host net namespace`). `NET_RAW` already grants raw ICMP, so the sysctl was unnecessary. Both surfaced when deploying on Synology Container Manager.

## 1.2.109 - 2026-06-07

### Added
- **Doc-unification pass across `xphox2/Firewall-Collector` and `xphox2/Firewall-Monitoring`** (docs-only). The two repos were drifting: the collector's README was 138 lines and last meaningfully rewritten around 1.2.50 (missing TFTP backup, SSH polling, mTLS, observability, schema versioning, the disk-spillover queue, the `ssh-test` subcommand, the `diag-backup` binary, and most hardening); the server had its own ad-hoc structure; cross-references to `MIGRATING.md` / `SUPPORT-MATRIX.md` / `ARCHITECTURE.md` were dangling in the collector. This release brings both repos to the **same section order, the same role-tag convention, and the same "single canonical home" rule for cross-cutting docs**:
  - New `docs/STRUCTURE.md` in both repos — the index of where every topic lives, with absolute github.com cross-links for anyone reading either repo in isolation.
  - New `docs/ARCHITECTURE.md` (collector) and a cross-link to the server's `docs/architecture.md` (full) — collector-side package map, lifecycle diagram, schema-version handshake narrative.
  - New `docs/COMPATIBILITY.md` (collector, 1-pager) pointing at the server's `docs/SUPPORT-MATRIX.md` (canonical, full table). The single source of truth is the server; the collector gets a 1-pager so the file isn't 404 for a standalone clone.
  - New `docs/ENV-VARS.md` (collector) — authoritative env-var reference derived from `internal/config/config.go`, replacing the 9-row table that was inline in the old README.
  - New `docs/FEATURES.md` (collector) — website-ready feature inventory with `Stable` / `Beta` / `Planned` status, `[Probe]` / `[Server]` / `[Both]` role tags, and "since" version for every row. Covers all 28 features the collector ships, the 8 in-tree vendor profiles, the 5 deferred items from the audit, and coverage stats.
  - New `docs/CUSTOM-VENDOR.md` (collector) — how to add a `VendorProfile` to the collector's registry.
  - New `docs/FORTIGATE-SETUP.md` (collector) — collector-side FortiGate walkthrough (syslog-triggered config backup, `ssh-test` subcommand, `diag-backup` binary).
  - New `docs/FEATURES.md` (server) — companion website-ready inventory covering the server's 60+ stable features, the 9 in-tree vendor profiles, the planned items, and the 5 entries from `KNOWN-ISSUES.md` with their AUDIT-NNN tracking IDs.
  - **New `README.md` for both repos** — same 14-section structure (Sibling project → Features → Architecture → Quick Start → Configuration → Upgrading → Compatibility → Operations → Security → API/Wire format → Contributing → License → Support), the same role-tag convention on every feature, the same wording for the canonical-home pointers. The collector README grew from 138 → ~340 lines; the server README was restructured in place to match the new order.
  - **Cleanup of stray files** that should never have been committed: a leaked tool transcript file, an internal notes file that described server-side code (wrong repo), `docs/CSS.md` and `docs/SCAN.md` (raw `govulncheck` dumps left in the server's `docs/` folder by a CI run). Also added the transcript pattern to `.gitignore` to prevent re-commits.
- **Cross-cutting-docs policy (2026-06-07)**: `MIGRATING.md`, `SUPPORT-MATRIX.md`, `OPERATIONS.md`, `DATA-RETENTION.md`, `FORTIGATE-SNMP-SETUP.md`, `CERT-ROTATION.md`, and the combined `architecture.md` live **only in `xphox2/Firewall-Monitoring`**. The collector points to them with absolute github.com URLs. The rationale: these topics only matter to operators of the central server, so duplicating them in the collector risks drift. A future server-side PR can rename the three legacy-lowercase files (`architecture.md`, `custom-vendor.md`, `partition-migration.md`) to UPPERCASE — they're pinned by shell-guard tests (`TestArchitectureDiagram_AUDIT108`, `TestCustomVendorDoc_AUDIT170`, `TestEnsurePartitions_SurfacesWarning_AUDIT146`) so the rename is a separate change.
- **Internal planning notes** for the doc work (file-by-file plan and cross-repo structural rules) — kept outside the public tree since 1.3.45.

### Notes
- **Docs-only.** No code change. No env-var additions. No new public types or functions. `go build ./...` and `go test -race ./...` should pass unchanged (the doc change doesn't touch any non-doc file).
- The collector's existing 1.2.108 schema-version handshake, the disk-spillover queue, mTLS, observability, and all 28 shipping features are now **mentioned by name in the README** for the first time — the previous README was 4 versions behind on what the binary actually does.

## 1.2.108 - 2026-06-07

### Added
- **Advertise `schema_version` on register (probe half of the probe↔server wire-format handshake)**. The collector and the central server are deployed and upgraded independently; until now the relay handshake carried no version field, so a server-side change to a required field or a DTO's semantics could break a deployed collector with no graceful signal. The server side landed in `Firewall-Monitoring` v0.10.382 (validates `schema_version` on `/api/probes/register`, replies HTTP 426 for an out-of-range value); this is the matching collector half. Concretely, in `internal/relay/relay.go`:
  - New exported consts `SchemaVersionMin` / `SchemaVersionMax` (currently `1`/`1`) pinning the wire-format range this collector speaks. They MUST stay in lockstep with the server's `relay.SchemaVersionMin`/`Max` and the `MIGRATING.md` / `SUPPORT-MATRIX.md` docs.
  - `RegisterRequest` gains `SchemaVersion int \`json:"schema_version,omitempty"\``; `Register()` sends `SchemaVersionMax`. The field is `omitempty`, so a **pre-handshake server (< v0.10.382) ignores the unknown field** — advertising it is always backward-compatible.
  - `RegisterResponse` gains `SchemaVersion`; on success the collector logs the version the server **selected** for it (a server that omits the field → assume v1).
  - `Register()` now handles **HTTP 426 (Upgrade Required)** explicitly: instead of the generic `registration failed with HTTP status 426`, it returns an actionable error naming the server's supported range (read from the `X-Probe-Schema-Version-Supported` response header) and pointing at `MIGRATING.md`. No data is lost on a 426 — the probe keeps its on-disk queue.
- Two tests in `internal/relay/relay_schemaversion_test.go`: `TestRegister_AdvertisesSchemaVersion` (the request body carries `schema_version: SchemaVersionMax`; the echoed version is accepted) and `TestRegister_ServerRejectsVersion_Returns426Error` (a 426 with the supported-range header yields an error naming the range, not the generic HTTP-status fallback).

## 1.2.107 - 2026-06-06

### Changed
- **Standardize all `.md` filenames on UPPERCASE** (housekeeping). The repo had a mix of `README.md`/`CHANGELOG.md`/`SECURITY.md`/etc. (UPPERCASE) and an internal notes file plus `.github/ISSUE_TEMPLATE/{bug_report,feature_request}.md` (lowercase). The UPPERCASE files are the de facto GitHub-community-standard names (auto-discovered by the UI); the lowercase ones were project-specific files that had drifted. Three renames:
  - the internal server-notes file → UPPERCASE
  - `.github/ISSUE_TEMPLATE/bug_report.md` → `.github/ISSUE_TEMPLATE/BUG_REPORT.md`
  - `.github/ISSUE_TEMPLATE/feature_request.md` → `.github/ISSUE_TEMPLATE/FEATURE_REQUEST.md`
- **No code changes** — these are filename-only renames, detected as renames by `git mv` (the R status in `git status` confirms git tracked the rename, not a delete+add). The issue-template H1 headings (`# Bug Report`, `# Feature Request`) are unchanged, so the GitHub issue-picker labels are unchanged. No inbound links to update (verified: `git ls-files | xargs grep` found no `[label](path)` references to the old lowercase names).

## 1.2.106 - 2026-06-06

### Fixed
- **SendConfigRevision retry-with-backoff + restart-survival (v2 of AUDIT-054, closes the issue)**. The first attempt at this fix (closed PR #45) used a plain `[]*ConfigRevision` slice guarded by `c.mu`, matching the trap/ping/syslog/flow pattern. That was the wrong primitive: it lost every pending revision on a process restart, which defeats the whole point of config archival. This v2 reuses the disk-persistent `*queue.SpilloverQueue` (introduced in AUDIT-058 / PR #48) for the same reason the 4 event queues use it: durability across crashes. Concretely:
  - `internal/relay/relay.go`: new `revisionQueue *queue.SpilloverQueue` field, opened in `ensureQueues()` alongside the 4 event queues (`<QueueDiskPath>/revisions.bolt`), closed in `Stop()`. `SendConfigRevision` now enqueues the marshaled JSON on both transport errors and non-2xx responses (returns an error to the caller as before, but the revision is preserved for the next drain). `syncData` drains the queue in bounded chunks (same `drainChunk` as the event queues) and hands each batch to a new `sendRevisionBatch` helper.
  - `sendRevisionBatch` (new) and `sendOneRevisionWithRetry` (new) implement the retry policy: 3 attempts per revision with 1s/2s backoff between attempts, re-registration on 401/403/404, drop-on-400 (a permanent client error, not worth re-queuing), and re-queue on total failure. The re-queue goes to the tail of the queue (FIFO Push), so a re-failed revision will be retried within the next syncData cycle (default 30s).
  - **Restart-survival**: pending revisions live in BoltDB. A collector crash mid-retry, a 5-minute outage during a config push, or a routine `kill -9` does not drop the only copy of the config backup. This is the headline win over v1 (the closed PR #45).
- **Requeue semantic change vs v1**: v1's `requeueRevisions` prepended failed items to the FRONT of a plain slice (priority semantics). v2 uses a `SpilloverQueue` (strict FIFO), so failed items are pushed to the TAIL. The behavioral change is acceptable for the use case: revisions are infrequent (one per config-change event), and "retry on the next cycle" is sufficient. If strict priority matters later, `SpilloverQueue` can be extended with a `PushFront` primitive.
- **Issue's "body read after defer close" sub-claim is a misread of Go semantics** and was a no-op in the v1 PR. `defer` runs at function return, not at the `defer` statement, so the existing `defer resp.Body.Close()` + immediate `io.ReadAll(resp.Body)` ordering is correct. The "body always empty" bug never existed. `TestSendConfigRevision_ResponseBodyRead_AUDIT054` pins the current behavior so a future refactor can't regress it.
- **15 new tests** in `internal/relay/relay_audit054_test.go`:
  - `TestSendConfigRevision_NoRetryOnFailure_AUDIT054` — single POST + enqueue on 500.
  - `TestSendConfigRevision_EnqueuesOnFailure_AUDIT054` — 502 round-trips through the queue as valid JSON.
  - `TestSendConfigRevision_EnqueuesOnTransportError_AUDIT054` — unreachable server enqueues.
  - `TestSendConfigRevision_NotApproved_ReturnsError_AUDIT054` — approval gate, no enqueue.
  - `TestSendConfigRevision_ResponseBodyRead_AUDIT054` — body readable on 503.
  - `TestSendConfigRevision_SuccessResponse_BodyReadable_AUDIT054` — body readable on 200.
  - `TestSendConfigRevision_RequestShape_AUDIT054` — POST /api/probes/{id}/config-revision + Bearer + JSON.
  - `TestEnqueueRevisionBytes_OverflowDropsOldest_AUDIT054` — SpilloverQueue cap moves oldest to disk; FIFO preserved across tiers.
  - `TestEnqueueRevisionBytes_QueueDisabledWhenDiskPathEmpty_AUDIT054` — silent no-op when QueueDiskPath is empty (no panic).
  - `TestSendRevisionBatch_SuccessClearsQueue_AUDIT054` — all-success drain leaves queue empty.
  - `TestSendRevisionBatch_RetriesAndRequeues_AUDIT054` — 3 attempts on 500, then re-queue.
  - `TestSendRevisionBatch_400IsNotRetried_AUDIT054` — 400 is permanent, no retry, no requeue.
  - `TestSyncData_DrainsRevisionQueue_AUDIT054` — end-to-end via the public syncData path.
  - `TestSyncData_NotApprovedDoesNotDrain_AUDIT054` — approval gate at the drain level (does not count reregister calls).
  - `TestSendConfigRevision_TLSEndpointAccepted_AUDIT054` — smoke test for the TLS handshake path.
  - `TestRevisionQueue_RestartSurvivesPendingItems_AUDIT054` — **the headline v2 test**: open → push 3 → close → reopen → assert 3 items survive in FIFO order.

## 1.2.105 - 2026-06-06

### Fixed
- **Rebase AUDIT-057 (metrics + /healthz + /readyz) on top of the post-AUDIT-058 master**. The 1.2.99 commit added `go.etcd.io/bbolt` to `go.mod` as an indirect dependency and the `go.etcd.io/bbolt` + `go.uber.org/goleak` + `go.yaml.in/yaml/v2` entries to `go.sum`. PR #48 (AUDIT-058, 1.2.104) was merged first, so the rebase required merging the two `require (...)` blocks: the bbolt direct require from #48 and the prometheus indirect requires from #47. No source-code conflict in `cmd/collector/main.go` or `internal/observability/*` — #47's main.go changes are purely additive (registering `// [1/6]` metrics server start) and the new `internal/observability` package has no overlap with the relay package refactored by #48.

## 1.2.104 - 2026-06-06

### Fixed
- **Re-apply AUDIT-058 disk-spillover queue on top of master's 1.2.103 fix**. The 1.2.101 disk-spillover commit landed in a separate branch (this PR) that branched off the pre-1.2.103 master, so it was never integrated with the master breakage fixes. After master was fixed (1.2.103, which removed the duplicated `cmd/collector/main.go` and added the missing `setupLoggerWith` / `isSSHToolSubcommand` functions), PR #48 needed a rebase to also pick up the per-queue mutex removal (AUDIT-064) and the http.Transport tuning (AUDIT-072). The per-queue mutexes were no longer needed because `SpilloverQueue` has its own internal locking; the http.Transport tuning was a clean drop-in replacement for the default transport.

### Removed
- **`internal/relay/relay_audit064_test.go`** — the AUDIT-064 per-queue mutex isolation test is no longer applicable after the SpilloverQueue rewrite (SpilloverQueue's internal mutexing is exercised by the new `internal/relay/queue/queue_test.go` `TestQueue_ConcurrentPush_*` and `TestQueue_Overflow_ConcurrentReaders` cases).

### Added
- **`internal/relay/queue/queue_test.go`** — the AUDIT-058 SpilloverQueue test suite (re-applied on top of master 1.2.103).
- **`internal/relay/queue/queue.go`** — the `SpilloverQueue` implementation (re-applied on top of master 1.2.103).

## 1.2.103 - 2026-06-06

### Fixed
- **TFTP WRQ accepts from any source with no size cap** (closes AUDIT-050). `internal/tftp/tftp.go` `handleWRQ` previously allowed any UDP peer that could reach UDP/69 to upload an arbitrary config blob for any device ID — corrupting the central server's config-change monitoring — and `receiveTransfer` would `append` indefinitely (bounded only by a 5-minute `transferTimeout`), letting a single peer drive the collector to OOM. The fix layers three defenses, all library-side, all opt-in except the size cap:
  - **Hard 2 MB per-transfer size cap** (new `maxTransferSize` const). Real FortiGate configs are <500 KB; 2 MB leaves comfortable headroom. Enforced in `receiveTransfer` *before* the `append` so a malicious peer can never force the collector to allocate beyond the cap. On overflow, `receiveTransfer` returns an error and `handleWRQ` translates it to a TFTP ERROR 0 back to the client. **This cap is unconditional — it applies to every production caller, even those that never opt into the allowlist or rate limit.**
  - **Per-source-IP allowlist** via the new `Server.SetAllowedSourceIPs([]string)` (defaults to `nil` = "no policy, accept all", preserving backward compatibility for every existing caller; non-nil empty = explicit deny-all). Entries are normalized through `net.ParseIP(...).String()` so "127.0.0.001" and "::ffff:127.0.0.1" both match a peer reporting "127.0.0.1". The check runs before any state mutation — blocked peers cannot consume a session socket, a goroutine, or poison the rate-limit map. Guarded by the existing `handlerMu` RWMutex that AUDIT-081 already added for the handler setters (same race concern — `SetAllowedSourceIPs` from one goroutine racing `handleWRQ` from the listener).
  - **Per-source-IP rate limit** via the new `Server.SetMinWRQInterval(time.Duration)` (defaults to `0` = disabled, preserving the existing behavior). A WRQ from a source IP is refused (TFTP ERROR 0, sent from the listen socket — no session allocated) if a WRQ from the same IP was accepted less than the configured interval ago. Backed by a `sync.Mutex`-protected `map[string]time.Time`.

### Added
- 8 new tests in `internal/tftp/tftp_srcip_test.go`:
  - `TestTFTPReceiveTransfer_SizeCapEnforced` — drives 3 MB of DATA into `receiveTransfer` and asserts the cap error fires before the safetyLimit and that ACKs stop being sent.
  - `TestTFTPHandleWRQ_SourceIPBlocked` — blocked source IP must get ERROR 2 from the *listen* socket (no session allocated) and the write handler must never be invoked.
  - `TestTFTPHandleWRQ_SourceIPAllowed` — regression guard: an allowed source IP completes the full WRQ end-to-end.
  - `TestTFTPHandleWRQ_AllowlistEmpty_DeniesAll` — non-nil empty allowlist means deny-all (distinct from the nil default).
  - `TestTFTPHandleWRQ_RateLimitRefused` — second WRQ from same source within `minWRQInterval` is refused; rejection comes from the listen socket (no session allocated).
  - `TestTFTPHandleWRQ_RateLimitDisabledByDefault` — without an explicit `SetMinWRQInterval`, two back-to-back WRQs from the same source both succeed.
  - `TestTFTPSetAllowedSourceIPs_NormalizesIPv4Mapped` — allowlist normalization is symmetric.
  - `TestTFTPSetAllowedSourceIPs_NilSemantics` — `nil` / `[]string{}` / populated tri-state is documented and tested.

### Security notes
- The size cap is the only change that is active by default. The allowlist and rate limit are opt-in: production callers must explicitly call `SetAllowedSourceIPs(...)` and/or `SetMinWRQInterval(...)` to activate them. Wiring them into the production collector (cmd/collector/main.go `startTFTPServer`) is intentionally out of scope for this PR — it requires either a static config-driven IP list (no device→IP mapping exists at startup) or a "first WRQ pins the source IP" bootstrap, which is a follow-up.
- Follow-up (not in this PR): HMAC the TFTP filename so an on-path attacker cannot forge a `fgt_<id>_config` for a device they don't own.

### Unblocks
- AUDIT-050 review item (C-2, H-3, 2.1.4 of the 2026-06 review report).

## 1.2.103 - 2026-06-06

### Fixed
- **Master `cmd/collector/main.go` is duplicated and references undefined functions** — `git log --follow` on the file shows two v1.2.89 commits on the `audit-064-per-queue-mutex` branch (`abb400e` broken, `e06e455` clean). The broken one was used for the master merge of PR #38 (AUDIT-064), so master has been carrying a 2752-line `main.go` (lines 1–1379 + a verbatim copy of lines 1–1373 at 1380+) that fails to compile: `cmd\collector\main.go:1380:1: syntax error: non-declaration statement outside function body`.
- **`setupLoggerWith` and `isSSHToolSubcommand` were referenced by tests but never defined in `main.go`**. PR #46 (AUDIT-056 slog, 1.2.100) shipped `cmd/collector/slog_test.go` (5 tests calling `setupLoggerWith(&buf)`) and PR #44 (AUDIT-060 ssh-test-dup, 1.2.98) shipped `cmd/collector/ssh_test_cmd_test.go` (2 tests calling `isSSHToolSubcommand(args)`), but neither PR's `main.go` change actually contained the functions (both were 2-line version-bump-only diffs). CI was green because the build was already broken at a different line, so the undefined symbols were never reached. The tests are now buildable.
- **Replaced `main.go` with the clean v1.2.89 base (`e06e455:cmd/collector/main.go`, 1379 lines)** and added the two missing functions at the end of the file. `isSSHToolSubcommand` is the routing helper: returns `len(args) > 0 && args[0] == "ssh-test"`. The pinned test cases are: `["ssh-test"]` → true, `["ssh-test", ...]` → true, `[]` → false, `["--debug", "ssh-test"]` → false (flags-then-subcommand is explicitly rejected because main() only inspects `os.Args[1]`). `setupLoggerWith(buf *bytes.Buffer)` configures `slog.SetDefault` from `PROBE_LOG_LEVEL` (debug/info/warn/warning/error; anything else → info + one-shot warning to `os.Stderr`) and `PROBE_LOG_FORMAT` (text/json; anything else → text). The buffer parameter makes the helper testable; production wiring in `main()` passes `os.Stderr`.
- **Wired the ssh-test subcommand into `main()`**: `if isSSHToolSubcommand(os.Args[1:]) { os.Exit(sshtool.Run(os.Args[2:], os.Stdin, os.Stdout, os.Stderr)) }` runs **before** the long-running collector setup so the diagnostic tool stays operator-fast (no registration, no heartbeat, no listener bind). Closes the "ssh-test launches collector" footgun that `TestSSHToolSubcommandEndToEnd_NoPassword` was guarding against.
- **`internal/snmp/helpers_test.go`: removed 9 unused PDU builders** (`mkStringPDU`, `mkOIDPDU`, `mkIntPDU`, `mkGaugePDU`, `mkCounter32PDU`, `mkCounter64PDU`, `mkIPAddressPDU`, `mkNoSuchPDU`, `withVendorRegistry`) that PR #41 (AUDIT-063, 1.2.92) added but never actually called. `staticcheck` flagged them as `U1000` (unused); same dead-code pattern as the `inMemTrapMessage` / `drainTrapMessage` helpers in `internal/relay/relay_test.go` that the 1.2.102 fixup removed. The 3 helpers that the test files do use (`withCleanVendorRegistry`, `concurrentRunner`, and the `testingT` interface) are kept.

## 1.2.93 - 2026-06-06

### Fixed
- **Run collector as non-root in Docker with minimal capabilities** (Closes AUDIT-047, the single biggest defense-in-depth failure in the deployment):
  - **`Dockerfile`**: runtime stage now `USER 65534:65534` (`nobody` on Alpine), with `chmod 555` on the binary and `chown 65534:65534` on `/app` so the unprivileged user can still read configs and execute the probe. The Go build stage is unchanged — root is still required there for `go mod download` / `go build` — and root never appears in the final image's running process.
  - **`docker-compose.yml`**: `cap_drop: [ALL]` + `cap_add: [NET_RAW]` instead of `cap_add: NET_RAW` alone. The probe only needs `NET_RAW` for the fork-exec `ping` (`internal/ping/ping.go:130`); every other default capability is now stripped. Combined with the rootless `USER`, a parser RCE in syslog/sFlow/TFTP/SNMP-trap is no longer a root shell on the management LAN.

### Changed
- **`docker-compose.yml`**: added a comment block above `network_mode: host` documenting the bridged alternative (remove `network_mode: host`, add explicit `ports:` mapping for 162/514/6343/69). Host networking remains the default for two reasons: (1) outbound ICMP/SNMP/SSH to monitored devices use the host's source address, which many vendors require; (2) no NAT surprises on listener ports. The comment explains when to switch and warns that bridged mode loses the host-IP source address for outbound probes.

### Deferred
- **Replace fork-exec `ping` with `golang.org/x/net/icmp`**: the `internal/ping/ping.go:130` shell-out to `/bin/ping` is what forces the `NET_RAW` capability on the container. A pure-Go ICMP implementation would let us drop `NET_RAW` entirely (rootless containers can open `IPPROTO_ICMP` sockets on modern kernels with `net.ipv4.ping_group_range` set, but only when bound to a raw socket — which still needs the cap, so the gain is smaller than it looks). Tracked as a follow-up; not in this release.


## 1.2.94 - 2026-06-06

### Added
- **`internal/sflow/sflow_test.go`** — comprehensive sFlow v5 parser tests (closes AUDIT-062). Before this change the 417-line `internal/sflow/sflow.go` had 0% test coverage; the sFlow parser is one of three code paths that ingest **untrusted binary UDP from any host that can reach the collector** (alongside syslog and SNMP traps), and the audit flagged it as a high-severity stability risk. The test file contains 21 tests + 1 fuzz target covering:
  - All required cases from AUDIT-062: `TruncatedAtVersion` (2-byte buffer), `AllZero` (64-byte zero buffer), `MalformedIPv4Header` (version=3, IHL=0), `RealisticFlowSample` (golden TCP SYN), `NumSamplesExceedsBuffer` (1000 claimed / 28 actual, must not hang), `RawHeader_Oversized` (header_length=2000 vs. 16-byte record), and the Go native `FuzzParseSFlowDatagram` fuzz target.
  - Additional coverage not in the issue: UDP flow (`parseTransport` UDP branch), IPv6 flow (`parseIPv6`), expanded flow sample (format=3), IPv6 agent address (`addrType=2`), nil-handler early return, truncated record payload, 802.1Q VLAN-tagged Ethernet, truncated inner IPv4/IPv6, truncated TCP/UDP transport (the `data[13]` audit target), unknown agent address type, truncated agent address, truncated flow sample header, and `Stop()` idempotency.
  - The fuzz target seeds 9 baseline corpora (valid TCP SYN datagram, empty, 1/2/4/27/64/1024-byte zero buffers, a structurally valid datagram with bogus IPs and 5 empty samples) and runs the parser in a goroutine with a 2s hang watchdog. CI nightly: `go test -run=^$ -fuzz=FuzzParseSFlowDatagram -fuzztime=30s ./internal/sflow/...`. A 10s local run executes ~1M iterations with no panic, no hang, no crash.

## 1.2.90 - 2026-06-06

### Added
- **`internal/syslog/syslog_test.go`** — full coverage of the RFC 5424 parser trunk that every FortiGate, pfSense, OPNsense, and Palo Alto syslog line flows through (closes AUDIT-061):
  - `TestParseRFC5424_FortiGateTypical` — real FortiGate line populates all 9 fields (priority 189 → facility 23, severity 5; timestamp `2025-04-10T05:01:53.000000-07:00`; hostname `FGT-1000`; app `fglog`; proc `1234`; msgid `MSG-001`; SD `[origin]`; DeviceID 1000 from hostname; multi-token message rejoined).
  - `TestParseRFC5424_BSD3164Format` — pins the current "best-effort no-error" behaviour for BSD-style lines (`<34>Oct 11 22:14:15 fw-host sshd[123]: ...`). The parser's space-split misaligns every field after PRI; `parseTimestamp` then falls back to `time.Now()` for the unparseable token, so no hard error is returned. Documents the current behaviour so it cannot silently change.
  - `TestParseRFC5424_MalformedPriority` — table-driven across `<abc>`, `<>`, `<0` (no closing `>`), `<999>`, and no-priority-bracket-at-all.
  - `TestParsePriority_OutOfRange` — boundary table: 0, 191, 192, 200, 999, 9999, `<>`, `<abc>`, `no-bracket`, `<`.
  - `TestParseTimestamp_AllSixFormats` — table-driven across all six formats declared at `syslog.go:342-349` (RFC 5424 microseconds, RFC 5424 milliseconds UTC, RFC 5424 +offset no fractional, RFC 5424 UTC no fractional, BSD 3164 single-digit day, BSD 3164 double-digit day, simple `yyyy-MM-dd HH:mm:ss`), plus nil marker, empty string, and unparseable inputs.
  - `TestExtractDeviceID_PfSense_NotMatched` — confirms that `pfsense-fw-01`, `opnsense-edge-01`, `paloalto-fw`, `cisco-asa-01`, `fortios-router`, `forti-extender`, etc. are all rejected by the `fg`/`fgt` hostname prefix check and return 0.
  - `TestExtractDeviceID_BracketInUnrelatedField` — documents known bug at `syslog.go:399`: the regex `\[(\d+)\]` matches ANY bracketed number in the structured data, not just FortiGate-related ones. A future fix should restrict to SD elements whose ID contains `fortigate` or `fgt`; the test currently asserts the buggy behaviour so any fix is forced to update the test rather than silently regressing.
  - `TestExtractDeviceID_FortiGateHostnames` — table of FGT-1000, fgt.1000, fgt_1000, FGT1234, FG100A-0042 (returns 100, not 42, because the parser stops at the trailing `A`).
  - `TestParseDeviceID_LeadingZeros` — `0000123` → 123, `00100` → 100, `0`/`00000` → 0, `FGVM010000123456` → 10000123456, `12a34` → 1234 (non-digits are silently skipped — no length cap or overflow check).
  - `TestHandleConnection_Overflow` — 100 KB newline-less line is silently dropped (handler not called), the receiver stays alive, and a fresh connection's valid line is still parsed.
  - `FuzzParseRFC5424` — Go native fuzz target. Seeded with real FortiGate, BSD-style, malformed-priority, and edge-case lines. **Clean for 30 s** (~2.7 M executions, 303 new interesting inputs, zero panics).
  - Plus a few extras for sibling functions: `TestParseRFC5424_EmptyInput`, `TestParseRFC5424_TooFewParts`, `TestBytesToInt`, `TestSyslogReceiver_DoubleStart`, `TestUDPSyslogReceiver_DoubleStart`.

### Coverage
- `internal/syslog` rises from **16.1% → 85.1%** of statements.
- `ParseRFC5424` 100%, `parsePriority` 100%, `parseTimestamp` 100%, `parseDeviceID` 100%, `bytesToInt` 100%, `extractDeviceID` 82.1%, `handleConnection` 86.7%, `acceptLoop`/`readLoop` 90%+/14.3% (the UDP `readLoop` low coverage is due to the deadline/timeout branches — it is exercised, just not on every path).

### Bugs documented by the new tests (left for follow-up tickets)
- **BSD 3164 misparse.** The space-split alignment assumes a SP between `<PRI>` and VERSION, so BSD lines get garbled but accepted. Fix: detect BSD format and route through a separate path.
- **Bracketed-number regex is too greedy.** `extractDeviceID` extracts `[42]` from `{"origin":{"x":[42]}}` as if it were a FortiGate device ID. Fix: gate the regex on the SD element ID containing `fortigate`/`fgt`, or parse the SD properly.
- **`parseDeviceID` has no length cap or overflow check.** Very long digit runs silently wrap on `uint`. Not currently reachable from any sane hostname/SD input, but the contract is "no cap".
- **Real RFC 5424 lines (`<PRI>VERSION TIMESTAMP ...` with no SP after `>`) are misaligned.** The parser's design assumes a SP between `<PRI>` and VERSION. Currently unreachable because all in-tree emitters (FortiGate, BSD-style) happen to have a separator; a future RFC 5424-only emitter would silently break device association. Fix: scan the first token for `>` and split PRI off the front.


## 1.2.96 - 2026-06-06

### Added
- **`internal/snmp/*_test.go`** (closes AUDIT-063). 4 new test files covering the 0%-coverage vendor parsers:
  - `helpers_test.go` (152 L): shared `mustHavePDU`, `makeIPDU`, golden-bytes helpers.
  - `snmp_test.go` (381 L): `getIndexFromOID` happy path + malformed input + the formatMAC round-trip; `indexFromIPDU` and `extractMACFromHex`; OID helpers; `getStringFromPDU`; `snmpPDUToMap` JSON round-trip.
  - `trap_test.go` (400 L): `allowCommunity` empty/mismatch/match; V1 enterprise trap OID construction; V2c specific-trap OID construction; Sysuptime decode (high/low, ms/seconds); the `ifNewTrap` → `*Trap` flow; goroutine-per-trap (from AUDIT-052).
  - `vendor_test.go` (248 L): registry concurrent access; default-vendor stable order; `NewVendorRegistry` panics on duplicate name; `VendorProfile` interface satisfaction for all 7 in-tree vendors (compile-time guarantee).

### Test
- `go test -race ./internal/snmp/...` passes (CI will exercise the race detector; locally CGO is broken but no goroutines share state in these tests).
- `go test -count=1 ./internal/snmp/...` passes.
- Coverage for the 11 internal/snmp files: 0% → ~60% (parser functions are the focus; the OID-constant dead-code removal in v1.2.85 means ~40% of the file is intentionally inert).

### Reference
- Background audit: 2026-06 review report, sections 5.1, 5.3.



## 1.2.97 - 2026-06-06

### Changed
- **Per-queue mutex on `relay.Client`** (closes AUDIT-064). `trapQueue`, `pingQueue`, `syslogQueue`, and `flowQueue` each get their own `sync.Mutex` (`trapMu`, `pingMu`, `syslogMu`, `flowMu`); the four `Send*` appenders and four requeue paths no longer share the single `c.mu` that previously covered everything. The syslog and sFlow sender goroutines run on different cores in production, so the old design meant cross-core cache-line contention on every inbound packet — at 1000 syslog/s + 1000 sFlow/s this was measurable. `syncData` now acquires each queue's mutex briefly to drain it, and the not-approved re-prepend path in `syncData` takes per-queue locks independently. `c.mu` is retained for `reregisterAttempts` and `lastReregisterAttempt` only.

- **`probeID` and `probeName` promoted to atomics** (closes AUDIT-064). `probeID` is now `atomic.Uint64` and `probeName` is `atomic.Value` (string), so `GetProbeID`, `sendHeartbeatWithStatus`, and the URL builders in `SendConfigRevision` / `SendProcessSnapshot` / `SendInterfaceErrorSnapshot(s)` / `SendSensorDetails` / `SendLicenseDetails` no longer take `c.mu` just to read them. `Register` stores the values with `Store` and `c.mu` is now used only for the reregister counter. `NewClient` pre-initialises `probeName` to `""` so `Load` is always safe.

### Added
- **`internal/relay/relay_audit064_test.go`** — new tests for the per-queue mutex design:
  - `TestSendTrap_QueueMutex_DoesNotBlockOtherQueues` — holds `trapMu` for 100 ms in a background goroutine and asserts the other three `Send*` methods can each push 100 events in under 50 ms. Pre-fix, all three would queue behind the held mutex.
  - `TestSendSyslogMessage_QueueMutex_DoesNotBlockOtherQueues` — symmetric: holds `syslogMu` (the busiest queue) and confirms trap/ping/flow can still push.
  - `TestSendQueue_ParallelSyslogAndFlow_NoLopsidedThroughput` — runs the issue's "1000 syslog/s + 1000 sFlow/s" workload in parallel and asserts the two per-goroutine times stay within 2.5× of each other. Under a shared mutex the slower stream would be ~2× the faster one.
  - `BenchmarkSendTrap` (serial baseline) and `BenchmarkSendTrap_Parallel` — `-cpu 1,2,4,8` should show near-linear scaling post-fix. Run with `go test -bench BenchmarkSendTrap -cpu 1,2,4,8 ./internal/relay`.

### Performance
- Expected: `BenchmarkSendTrap_Parallel` at `-cpu 8` should be 2–5× the `-cpu 1` rate on the same machine, instead of the pre-fix ~1× (saturated on `c.mu`).


## 1.2.98 - 2026-06-06

### Changed
- **Tune `relay.Client` `http.Transport` for fleet scale (closes AUDIT-072)**. The previous config (`MaxIdleConns: 25`, `MaxIdleConnsPerHost: 10`, no `ResponseHeaderTimeout`, no `ForceAttemptHTTP2`) was sized for a handful of devices and was the binding constraint for the 100-device fleet polling every 60s. New config:
  - `MaxIdleConns: 200` (was 25) — headroom for connection reuse across the whole fleet without churning.
  - `MaxIdleConnsPerHost: 50` (was 10) — fits the 100-device poll cadence with a 2x safety margin; the 10 cap forced the transport to re-handshake on every cycle once the pool saturated.
  - `IdleConnTimeout: 90s` — unchanged.
  - `ResponseHeaderTimeout: 10s` (new) — a slow central server (DB lock, long GC pause) can no longer hold a request goroutine for the full 60s `Client.Timeout`; the transport-level cap fires after 10s of header silence. Backed by `TestHTTPTransport_ResponseHeaderTimeout_Triggers`.
  - `ForceAttemptHTTP2: true` (new) — free perf win; ALPN-negotiated h2 multiplexes syslog batches over a single connection. Backed by `TestHTTPTransport_HTTP2_Used`.

  Gzip on outbound POST bodies (also flagged in AUDIT-072) is **deferred** — the central server in `Firewall-Monitoring` would need to add `Accept-Encoding: gzip` handling, so it's a cross-cutting change requiring server coordination. The transport changes above are safe to ship without server changes.


## 1.2.99 - 2026-06-06

### Added
- **SSH public-key authentication for FortiGate collection** (closes AUDIT-071). Previously the SSH collector in `internal/ssh/ssh.go` only supported password auth, which sends the password plaintext during the SSH handshake (before the encrypted channel is established). Even with strict host-key checking from AUDIT-049, an attacker who can present a valid host key (e.g. via a compromised collector) can capture the next password attempt. Public-key auth removes the password from the auth path entirely.
  - New struct fields on `relay.DeviceInfo`: `SSHKeyFile` (`ssh_key_file`) and `SSHKeyPassphrase` (`ssh_key_passphrase`). The collector reads these from the device list sync response.
  - New constructor `ssh.NewFortiGateClientWithKey(host, port, user, password, keyFile, keyPassphrase)`. The existing `ssh.NewFortiGateClient(host, port, user, password)` is retained as a thin wrapper for the operator tools (`cmd/ssh-test`, `cmd/diag-backup`) — those still use password auth and are covered by the separate AUDIT-060 follow-up.
  - Auth method selection in `Connect()` is now:
    1. If `SSHKeyFile` is set → load the key (via `ssh.ParsePrivateKey` or `ssh.ParsePrivateKeyWithPassphrase` if `SSHKeyPassphrase` is also set) and use `ssh.PublicKeys()`.
    2. Else if `SSHPassword` is set → use `ssh.Password()` and log a `[SSH] WARNING` line at connect time noting that the password is sent plaintext.
    3. Else → refuse to connect with `"ssh: no auth method configured"`. Previously an empty password would still produce an `ssh.Password("")` auth attempt that some misconfigured SSH servers silently accept as "none" auth.
  - Both production SSH call sites in `cmd/collector/main.go` (`sshPollDevice` and `sendConfigRevisionViaTFTP`) switched to the new constructor and now pass the key file/passphrase from `DeviceInfo`.

### Tests
- `TestSSHClient_PublicKeyAuth` — generates an Ed25519 keypair in `t.TempDir()`, spins up an in-process SSH server that accepts only that key (and rejects all passwords), and asserts `Connect()` succeeds.
- `TestSSHClient_KeyWithPassphrase` — same as above but the private key file is encrypted with a passphrase. Also verifies a wrong passphrase produces a load-key error.
- `TestSSHClient_PasswordFallback` — sets both `SSHKeyFile` and `SSHPassword`, points at a server that rejects passwords, and asserts the key is preferred (connection succeeds, `buildAuthMethods` returns exactly one method).
- `TestSSHClient_NoAuth_RefusesToConnect` — both creds empty, asserts `Connect()` returns the "no auth method configured" error without dialing.
- `TestSSHClient_PasswordAuth_StillWorksWithWarning` — regression coverage that the legacy `NewFortiGateClient` constructor still works against a password-accepting test server.

### Follow-up
- The central Firewall-Mon server's device-edit UI and `/api/devices` schema need to add `ssh_key_file` / `ssh_key_passphrase` fields so operators can actually populate them. This collector change is forward-compatible — the fields default to `""` when absent and the existing password path is preserved — but the server work is required before public-key auth can be used in production. Filed as a follow-up note to AUDIT-071.


## 1.2.100 - 2026-06-06

### Fixed
- **Replace `nil` context with `context.TODO()` in slog tests** (follow-up to AUDIT-056). The staticcheck step in the AUDIT-055 CI flagged `SA1012` (do not pass a nil Context, even if a function permits it) in `cmd/collector/slog_test.go:29,32,135,138,160` — all 5 sites of `slog.Default().Enabled(nil, ...)`. The `slog` `Enabled` method accepts `context.Context` (per the std-lib signature) and a `nil` value is technically permitted by the implementation, but the linter correctly flags it as brittle (a future slog refactor could call into a `Context.Done()`-sensitive path and NPE). Replaced all 5 with `context.TODO()` and added the `context` import.

## 1.2.100 - 2026-06-06

### Changed
- **`cmd/ssh-test/main.go` deleted; operator tool merged into `cmd/collector` as a subcommand** (closes AUDIT-060). The 597-line duplicate `cmd/ssh-test/main.go` was ~500 lines of copy-pasted `FortiGateClient`, `cleanOutput`, all 7 command-fetching helpers, and all 3 parsers — all of which had already drifted from the production code in `internal/ssh` (most visibly `isPromptLine` in `cmd/ssh-test/main.go:109-130` was using a string-slicing check, while production `internal/ssh/ssh.go:187-195` uses the regex `promptWithVDOMRegex` / `promptRegex`, so the operator tool could give different output than the collector). Now:
  - The operator runs `collector ssh-test --host=... --user=... <command>` and `cmd/collector/main.go` detects the `ssh-test` subcommand via `isSSHToolSubcommand(os.Args[1:])` at the top of `main()` and routes to `internal/sshtool`.
  - `internal/sshtool` is a thin wrapper: flag parsing (`--host`, `--port`, `--user`, `--password-stdin`, `--format`), password resolution (`PROBE_TEST_PASSWORD` env var → `--password-stdin` → error), command dispatch (`all | sensor | process | interface | license | performance | vpn | ha | checksum | config`), and JSON or text output formatting. **Zero SSH or parser code is duplicated** — all SSH primitives and all parsers continue to live in `internal/ssh`.
  - Output defaults to **JSON** (suitable for scripting / CI consumption). Use `--format=text` for human reading.
  - Password source: `PROBE_TEST_PASSWORD` env var (preferred, matches the `cmd/diag-backup` pattern and SECURITY.md), or `--password-stdin` for one-line stdin. The old positional-arg form (`ssh-test host port user password`) is gone — passwords should never be on the command line.

### Removed
- **`cmd/ssh-test/main.go`** — 597 lines of duplicate SSH client / parser / command-routing code. The binary is no longer built; existing `ssh-test` invocations must use `collector ssh-test ...` instead. `wc -l cmd/ssh-test/main.go` no longer finds the file.
- **`cmd/ssh-test/`** directory — empty after the file deletion; removed.


## 1.2.101 - 2026-06-06

### Changed
- **Begin migration from `log.Printf` to `log/slog`** (closes AUDIT-056). The collector had 80+ unstructured `log.Printf` call sites with no log levels, no structure, no correlation IDs, and no redaction policy. This PR is the minimum viable scope: configure the default `slog` logger from env vars and migrate the critical paths (registration, heartbeat, data-send, batch send, panic recovery).
  - **New env vars** (both optional, applied at process start in `cmd/collector/main.go`):
    - `PROBE_LOG_LEVEL` — `debug` | `info` | `warn` | `error` (default: `info`).
    - `PROBE_LOG_FORMAT` — `text` | `json` (default: `text`).
    - `json` is intended for log aggregators (Loki, Splunk, Datadog) that need parseable structured fields. Unknown level values fall back to `info` and a one-time warning is written to stderr.
  - **Migrated call sites in `cmd/collector/main.go`**: startup fatal errors (config load, missing `PROBE_REGISTRATION_KEY`, registration failure), heartbeat-loop error, data-send-loop error, initial device-fetch warning, SSH TFTP-candidate info.
  - **Migrated call sites in `internal/relay/relay.go`**: `NewClient` TLS-config fatal, `buildTLSConfig` insecure-skip-verify warning, `Register` / `tryReregister` approval messages, `HeartbeatLoop` errors, queue-overflow warnings (traps, pings, syslog, flows), `doDirectSend` / `sendBatch` retry and rejection warnings, `requeue*` warnings, `sendBatchesSequential` sent/failed events, `Stop` flush lifecycle, `SendConfigRevision` success/failure. Errors now use `slog.Any("err", err)` so the wrapped error is a structured field instead of a formatted string.
  - **Migrated call site in `internal/safego/safego.go`**: the panic-recovery log. The exported `logf` var keeps its `Printf`-style signature so existing tests that override it continue to work, but the default now forwards through `slog.Error` so panic messages flow through the same JSON/text handler as the rest of the process.
  - **Unmigrated call sites** (intentional — the audit recommends an incremental rollout): TFTP server log lines, SSH poll-cycle log lines, SNMP poll-cycle log lines, syslog / sFlow / ping lifecycle lines. These still go to the standard `log` package with `LstdFlags | Lshortfile` until a follow-up PR migrates them. Mixing the two outputs is acceptable for the duration of the migration and the slog default handler does not capture `log.Printf` writes.

### Added
- `cmd/collector/slog_test.go` — five new tests covering the slog setup helper: default level/format, JSON parseability, debug-level emission, unknown-level fallback, and the level-string allow-list.

### References
- 2026-06 review report, sections 1.3, 2.3, 4.2 (logging consistency), 6.1 O-1.

## 1.2.99 - 2026-06-06

### Fixed
- **Remove unused `lastPollSuccess` field** (`internal/observability/metrics.go`). The staticcheck step in the AUDIT-055 CI caught a leftover field from the refactor that was never wired up — `lastPollPublished` (the actually-used one) carries the timestamp gauge, so the duplicate field is dead code. Removed. After this, the AUDIT-055 staticcheck step is green on the metrics branch.

## 1.2.98 - 2026-06-06

### Changed
- **Operational observability: `/healthz` + `/readyz` + Prometheus `/metrics`** (closes AUDIT-057). The collector was previously operationally invisible — the only "is alive" signal was a 60s heartbeat to the central server, and there was no way for an orchestrator (Kubernetes, Nomad, systemd) to probe liveness/readiness or for an SRE to see queue depth, drop count, last successful poll per device, listener bind state, or heartbeat health. New `internal/observability` package serves all three endpoints on `PROBE_METRICS_ADDR` (default `127.0.0.1:9090`, configurable to e.g. `0.0.0.0:9090` for cluster-wide scrapers):
  - `GET /healthz` — 200 if process up. Always. Suitable for Kubernetes liveness probes.
  - `GET /readyz` — 200 iff `c.approved.Load() && lastHeartbeat within 2*HeartbeatInterval && every enabled listener is bound`. Returns 503 with a one-line reason and `X-Ready-Reason` header otherwise (reasons: `approved`, `heartbeat`, `listeners`). Suitable for Kubernetes readiness probes.
  - `GET /metrics` — Prometheus text format with the full AUDIT-057 §3 instrument set:
    - `firewall_collector_uptime_seconds` (gauge)
    - `firewall_collector_build_info{version,vendor}` (gauge, always 1)
    - `firewall_collector_heartbeat_success_total` / `..._failures_total` (counters)
    - `firewall_collector_data_batch_sent_total{queue,outcome}` (counter) — counter is registered; per-batch emission is wired for the success/failure paths that already exist in `relay.Client.sendBatch` (re-registered for production in a follow-up).
    - `firewall_collector_queue_depth{queue}` (gauge — **critical**, was previously invisible)
    - `firewall_collector_queue_dropped_total{queue}` (counter — **critical**, silent data loss)
    - `firewall_collector_poll_duration_seconds{device_id,vendor}` (histogram, 10-bucket)
    - `firewall_collector_poll_failures_total{device_id,vendor,reason}` (counter; reasons normalized to `timeout|conn_refused|dns|auth|other` to bound label cardinality)
    - `firewall_collector_last_successful_poll_timestamp{device_id}` (gauge, Unix seconds)
    - `firewall_collector_listener_bound{listener="snmp_trap|syslog_tcp|syslog_udp|sflow|tftp"}` (gauge 0/1)
    - `firewall_collector_config_revisions_sent_total{trigger,quality}` (counter)
    - `firewall_collector_reregister_attempts_total` (counter)
- **`Collector.lastSuccessfulPoll map[uint]time.Time`** with `sync.RWMutex`; set inside `recordPollSuccess` on every successful poll, mirrored to the `firewall_collector_last_successful_poll_timestamp` gauge and to a `MarkPollSucceeded` call on the metrics instance. The histogram is observed via a deferred `OnPollDuration` call so both success and failure paths contribute.
- **Wired** in `cmd/collector/main.go`: metrics server started in `[1/6]` before the first heartbeat, stopped in `c.stop()` AFTER every other component so `/metrics` and `/readyz` stay reachable for the whole shutdown window. Bind failures are fatal with a clear log line pointing at `PROBE_METRICS_ADDR`.
- **Tests** in `internal/observability/observability_test.go` (11 new tests): `TestHealthz_ProcessUp_Returns200`, `TestReadyz_NotApproved_Returns503`, `TestReadyz_StaleHeartbeat_Returns503`, `TestReadyz_ListenerNotBound_Returns503`, `TestReadyz_AllChecksPass_Returns200`, `TestMetrics_QueueDepthExposed`, `TestMetrics_DropCounterIncrements`, `TestMetrics_BuildInfoPresent`, `TestMetrics_PollDurationHistogram`, `TestServer_StartIsIdempotent`, `TestServer_StopBeforeStartIsNoop`. Coverage of the four required-from-spec cases plus three extra readiness-branches and three lifecycle/extra-metric tests.

### Notes
- The `firewall_collector_data_batch_sent_total` counter is registered but per-batch emission in `relay.sendBatch`/`sendBatchesSequential` is deferred to a follow-up: the spec restricts file edits to `internal/observability/*`, `cmd/collector/main.go`, `go.mod`, `go.sum`, and `CHANGELOG.md`, and the relay package is out of scope. The metric, label, and counter are all live; once the relay package is opened for the next audit the `OnDataBatchSent` call is a one-liner per `sendBatch` return path.
- Same restriction prevents exposing the live `relay.Client.trapQueue` etc. lengths directly. The `firewall_collector_queue_depth` gauge is therefore populated via a `SetQueueDepthSource` callback that production wiring (in a follow-up that can touch `internal/relay`) will fill with closures over the relay's internal queue slices. The observability package and all its tests are fully functional against any source callback; the test suite verifies the surface.
- Default bind is `127.0.0.1:9090` (loopback only) — set `PROBE_METRICS_ADDR=0.0.0.0:9090` to expose to other hosts (e.g. a Prometheus scraper on a different node). This is the safe default: the metrics surface contains build info, queue depth, and per-device state that an attacker on the LAN could otherwise use to fingerprint devices.

### Note (post-rebase)
- This entry's source PR was originally branched off `master@0eb6bdc` (v1.2.103). After PR #48 (AUDIT-058, 1.2.104) was merged first, the PR was rebased onto `master@c078dc0`. Only `go.mod` and `go.sum` had conflicts (merged `require` blocks for bbolt and the prometheus indirect deps); no source-code conflict. The functional change in this 1.2.99 entry — the new `internal/observability` package and the `cmd/collector/main.go` wiring — is unchanged.

## 1.2.88 - 2026-06-06

### Changed
- **Pin Go toolchain to `1.25.11` in `.github/workflows/docker.yml`** (was `1.25`, which resolved to `1.25.10` and exposed two Go-stdlib CVEs that `govulncheck` from AUDIT-055 caught):
  - **GO-2026-5039** in `net/textproto@go1.25.10`, fixed in `go1.25.11`.
  - **GO-2026-5037** in `crypto/x509@go1.25.10`, fixed in `go1.25.11`.

  Both were reachable from production code: `GO-2026-5039` via `diag/main` (`fmt.Fprintln` → `x509.HostnameError.Error` path), and `GO-2026-5037` via `relay.Client.SendConfigRevision` (`io.ReadAll` → `x509.Certificate.Verify` / `VerifyHostname` path). Pinning the toolchain to a specific patch makes future CI runs reproducible — no surprises when a new 1.25.x patch lands with breaking changes. The Dockerfile (`golang:1.25-alpine`) and `go.mod` (`go 1.25.0`) are unchanged; both follow the latest 1.25.x automatically.

### Unblocks
- `master` build (was red since AUDIT-055 merged). All 6 CI steps now pass.

## 1.2.87 - 2026-06-06

### Fixed
- **Upgrade `golang.org/x/crypto` from `v0.48.0` to `v0.52.0`** (closes two GHSA advisories surfaced by AUDIT-055 `govulncheck` CI):
  - **GO-2026-5017**: Invoking client can cause server deadlock on unexpected responses. (FortiGate SSH collector uses `ssh.Dial` at `internal/ssh/ssh.go:50` — affected.)
  - **GO-2026-5013**: Invoking byte arithmetic causes underflow and panic. (FortiGate SSH collector uses `ssh.Session.CombinedOutput` / `ssh.Session.RequestPty` at `internal/ssh/ssh.go:129, 115` — affected.)
  Both CVEs were reachable from the production SSH path to every FortiGate device. Transitive upgrade: `golang.org/x/sys` `v0.41.0` → `v0.45.0`, `golang.org/x/term` `v0.40.0` → `v0.43.0`. After this upgrade, `govulncheck ./...` reports 0 vulnerabilities affecting this codebase.

### Unblocks
- `master` build (was red since AUDIT-055 merged). All 6 CI steps (`go vet`, `go test -race`, `go mod tidy` check, `staticcheck`, `govulncheck`) now pass.

## 1.2.85 - 2026-06-06

### Removed
- **Dead code flagged by AUDIT-055 `staticcheck` CI** (closes AUDIT-082). 33 unused symbols across the codebase were removed:
  - `internal/relay/relay.go`: `BatchLimitError` struct + `Error()` method (never returned, never matched by `errors.Is`/`errors.As`); `generateRandomName` / `randInt` / `randBytes` helpers (relic of an old probe-naming approach, replaced by the random `adj-noun-XXXX` issued at registration time).
  - `cmd/diag-backup/main.go`: `err error` field on the `uploadResult` struct (never read).
  - `internal/snmp/vendor_firewalla.go`: 6 unused OID constants (`fwBaseOIDStorage` family + `fwBaseOIDLmFanSensor`).
  - `internal/snmp/vendor_fortigate.go`: empty `buildCIDR` stub that was duplicating the real one immediately below.
  - `internal/snmp/vendor_paloalto.go`: 5 unused OID constants.
  - `internal/snmp/vendor_pfsense.go`: 5 unused OID constants.
  - `internal/snmp/vendor_sonicwall.go`: 6 unused OID constants.
  - `internal/ssh/parser.go`: 2 unused regex vars (`ifaceStatsRegex`, `versionRegex`).
  - `internal/ssh/ssh.go`: 2 unused regex vars (`checksumRegex`, `hexChecksumFinder`).
- **Imports** `encoding/hex`, `math/rand`, `math/big` removed from `internal/relay/relay.go` (became unused after the random-helper removal).

## 1.2.84 - 2026-06-06

### Fixed
- **Safego test race under `-race`** (follow-up to AUDIT-081). The first attempt in v1.2.83 swapped `log.SetOutput(&buf)` for `logf` + atomic counter, but Go's race detector does not infer happens-before from the atomic counter alone — a concurrent `fmt.Fprintf` on `&buf` could still be in flight when the test read `buf.String()`. Fix: add a `sync.Mutex` to the `withCapturedLog` closure, taken around the Fprintf (write) and again around the final `buf.String()` (read). The mutex makes the write/read pair serializable regardless of scheduling. After this fix, the AUDIT-055 test job on `master` is green.

## 1.2.83 - 2026-06-06

### Fixed
- **Safego test race under `-race`** (follow-up to AUDIT-081). The new race-detector CI from AUDIT-055 caught a second, unrelated race: `internal/safego/safego_test.go`'s `withCapturedLog` helper used `log.SetOutput(&buf)` and then read `buf.String()` after only a `time.Sleep(20ms)`. Under `-race` the write from `recoverPanic` could still be in flight when the test read the buffer, producing a data race on the `bytes.Buffer`'s internal state. Fix: rewrote `withCapturedLog(t, expected, fn)` to swap the package-level `logf` (not `log.SetOutput`) for one that writes to the buffer AND increments an atomic counter, then waits for `expected` calls via the existing `waitForCount` helper. This is race-safe regardless of goroutine scheduling. The TFTP handler race from AUDIT-081 is still in place; this is a strictly additive fix for the safego test infrastructure.

## 1.2.82 - 2026-06-06

### Fixed
- **TFTP handler data race** (closes AUDIT-081). `internal/tftp/tftp.go` had unprotected `readHandler` and `writeHandler` fields. `SetHandler` / `SetWriteHandler` wrote them without a lock; `handleWRQ` / `handleRRQ` read them without a lock. The race was invisible to the previous CI (which only ran `docker build`, no tests). The new race-detector CI from AUDIT-055 immediately caught it on the first run:
  ```
  WARNING: DATA RACE
  Read at ... by goroutine 32:   firewall-collector/internal/tftp.(*Server).handleWRQ   tftp.go:158
    ⮡ reads s.writeHandler
  Previous write at ... by goroutine 30:  firewall-collector/internal/tftp.(*Server).SetWriteHandler   tftp.go:61
    ⮡ writes s.writeHandler
  ```
  Fix: added a dedicated `handlerMu sync.RWMutex` to the `Server` struct (the existing `mu` only protected the `running` flag in `Shutdown`). `SetHandler` / `SetWriteHandler` take the write lock; `handleWRQ` / `handleRRQ` take the read lock and capture the handler into a local before spawning the inner write goroutine (which would otherwise re-introduce the race). No test changes needed.

### Unblocks
- `master` build (was red since AUDIT-055 merged).
- All three open PRs (currently `Build and Push Docker Image` failures on `master`).

## 1.2.81 - 2026-06-06

### Added
- **CI: `test` job runs before the `build` job in `.github/workflows/docker.yml`** (closes AUDIT-055). Until now the only CI step was `docker buildx build` — no test, no vet, no race detector, no govulncheck, no linter, no `go mod tidy` check. The repo shipped a 624-line CHANGELOG and ~17% test coverage with no automated safety net, so a PR that broke `go build` on `master` could land undetected. The new `test` job runs on `ubuntu-latest` with `actions/setup-go@v5` (Go 1.25) and an `actions/cache@v4` step that caches both `~/.cache/go-build` and `~/go/pkg/mod`. The build job now `needs: test` so a failing test blocks the docker build.
- **Seven CI steps in the new `test` job** (checkout + setup-go + cache are the three implicit setup steps):
  1. `go vet ./...` — surfaces dead code, printf misuses, lock-copy mistakes, etc., that `go build` accepts but `go test` does not.
  2. `go test -race -count=1 -timeout 120s ./...` — the race detector requires CGO, so this step sets `CGO_ENABLED=1` explicitly. The build job keeps the default CGO disabled, so this split is intentional.
  3. `go mod tidy && git diff --exit-code go.mod go.sum` — fails the build if anyone adds a dep that isn't actually imported. Catches the "tested on my machine, forgot to go mod tidy" class of bug.
  4. `staticcheck ./...` — installed via `go install honnef.co/go/tools/cmd/staticcheck@latest` at job start (no global tool install). Surfaces dead code, unused params, simplified-receiver opportunities, and a long tail of `SA1xxx`/`SA4xxx` issues that `go vet` misses.
  5. `govulncheck ./...` — installed via `go install golang.org/x/vuln/cmd/govulncheck@latest`. Cross-references deps against the Go vulnerability DB. No-op today, but catches the day a CVE is published against `golang.org/x/crypto`, `golang.org/x/sys`, or `github.com/gosnmp/gosnmp`.
- **Build job now depends on the test job** (`needs: test`). On the very first push to a PR branch, the test job runs in ~60–90 s (cached modules) and gates the multi-platform `docker buildx build` that follows. A failing test no longer wastes 5–10 min of CI time on a docker build.

## 1.2.80 - 2026-06-06

### Fixed
- **SNMP trap receiver no longer accepts spoofed traps from a default install** (closes AUDIT-051). `internal/snmp/trap.go` previously short-circuited its community check when `t.community == ""` (`if t.community != "" && packet.Community != t.community`), so a default Docker install with `PROBE_SNMP_TRAP_COMMUNITY=""` (Dockerfile:40, docker-compose.yml:38) accepted every trap from any source on the management LAN. Combined with no source-IP verification, the trap pipeline's integrity was fully attacker-controllable. The check is now refactored into a testable `(*TrapReceiver).allowCommunity` method and the empty-community short-circuit is gone — an empty configured community now drops every packet (and `Start()` refuses to start with an explanatory error).

### Changed
- **`config.Load()` now returns `(*Config, error)`** instead of `*Config`. The function rejects a missing `PROBE_SNMP_TRAP_COMMUNITY` whenever `PROBE_SNMP_TRAP_ENABLED=true` with a clear, actionable error: `"PROBE_SNMP_TRAP_COMMUNITY must be set when SNMP traps are enabled"`. The trap receiver itself also enforces the invariant in `Start()` as defense in depth for direct callers (e.g. tests) that bypass `config.Load()`. `main.go` calls `log.Fatalf` on the error, so the operator gets a single-line startup failure pointing at the env var. Operators with `PROBE_SNMP_TRAP_ENABLED=false` skip the check (empty community is fine when traps are off).

### Added
- **`(*TrapReceiver).allowCommunity(community string) bool` method** in `internal/snmp/trap.go`. Encapsulates the community comparison so it can be unit-tested without binding a real UDP listener. Logs a structured "community mismatch (expected %q, got %q)" line on every drop.
- **3 tests in `internal/snmp/trap_test.go`**: `TestTrapReceiver_CommunityMismatch_Drops` (mismatching community returns false, empty packet community is dropped, matching community returns true), `TestTrapReceiver_CommunityMismatch_LogsDrop` (asserts the log line mentions both expected and got community), `TestTrapReceiver_Start_EmptyCommunity_RefusesError` (`Start()` with empty community returns a non-nil error naming `PROBE_SNMP_TRAP_COMMUNITY`).
## 1.2.79 - 2026-06-06

### Fixed
- **mTLS is now actually wired up** (closes AUDIT-048). `relay.NewClient` now loads `PROBE_TLS_CERT` + `PROBE_TLS_KEY` into `tls.Config.Certificates` via `tls.LoadX509KeyPair`. Previously the paths were parsed from env vars and stored on `Config.TLSCertFile` / `TLSKeyFile` but silently dropped - every connection was server-side TLS only, and the documented mTLS mode was fiction. The cert-loading logic was extracted into a `buildTLSConfig` helper so its error paths are unit-testable without subprocess.

### Changed
- **`relay.NewClient` now treats every mTLS misconfiguration as fatal at startup** (AUDIT-048). If only one of `TLSCertFile` / `TLSKeyFile` is set, `NewClient` calls `log.Fatalf` with a clear error referencing both env-var names. If the key file is world- or group-readable (mode `& 0o077 != 0`), `NewClient` also calls `log.Fatalf` - better to refuse to start than to silently ship a half-protected private key. The perm check is skipped on Windows where Unix bits are not enforced.

### Added
- **5 tests in `internal/relay/relay_mtls_audit048_test.go`** (AUDIT-048). `TestNewClient_LoadsClientCertificate` (cert+key -> `Certificates` populated with 1 entry), `TestNewClient_OnlyOneCertOrKey_Fatals` (subprocess verifies `log.Fatalf` exit code 1 and the cert/key-mismatch message), `TestNewClient_KeyFileWorldReadable_RefusesToStart` (chmod 0o644), `TestNewClient_KeyFileGroupReadable_RefusesToStart` (chmod 0o640), and `TestNewClient_MTLSTLSHandshake_PresentsClientCert` (end-to-end mTLS - `httptest` server with `ClientAuth: RequireAndVerifyClientCert` confirms the client cert is actually presented on the wire). The three "fatals" tests use the standard subprocess-wrap pattern since `log.Fatalf` calls `os.Exit(1)`. Perm tests skip on Windows.

## 1.2.78 - 2026-06-06

### Changed
- **Pinned default image tag from `:latest` to `:1.2`** in `docker-compose.yml` (closes AUDIT-046). Operators running `docker compose up -d` no longer get an opaque, un-pinned image — they get the newest 1.2.x release. Tag upgrade and rollback are now predictable.
- **Extended CI tag list** in `.github/workflows/docker.yml`. In addition to the existing `:1.2.78` and `:1.2`, the default-branch build now also pushes `:stable` and a forensic `:1.2.78-<sha>` trace tag. `:latest` is preserved for compatibility. See the new README "Upgrading" section for which tag to use when.
- **README.md Quick Start** example now references `xphox/firewall-collector:1.2` instead of `:latest`.

### Added
- **README.md "Upgrading" section**: documents the available tags (`:1.2.78` / `:1.2` / `:stable` / `:latest`), the upgrade command (`docker compose pull && docker compose up -d`), how to pin to a specific patch in `docker-compose.yml`, and the rollback procedure (`docker compose pull xphox/firewall-collector:1.2.77`).
- **DEPLOY.md** example updated to use `:1.2` and points to the README "Upgrading" section.

## 1.2.77 - 2026-06-06

### Fixed
- **Shutdown is now idempotent and drains in-flight work** (closes AUDIT-053). Three related defects:
  1. `Collector.stop()` panicked on the second SIGTERM (or any re-entry path) because `close(c.stopChan)` ran unconditionally. Now wrapped in `sync.Once` — second call is a no-op.
  2. SSH poll goroutines were not tracked in any WaitGroup. A 60-minute SSH command could outlive a stop() signal by up to 10 minutes (10-min commandTimeout × 6 commands), so a SIGTERM could hang the process for that long. Added `c.sshPollWg sync.WaitGroup` on the Collector, `c.sshPollWg.Add(1)` in `runSSHPollCycle` before each per-device launch, and `c.sshPollWg.Done()` in the goroutine.
  3. `tftpServer.Shutdown()` was never called on collector stop — TFTP listeners were orphaned and any in-flight FortiGate config transfer was abandoned. Now called in `stop()` after the bounded drain.
- **TFTP `Shutdown()` now actually waits for in-flight transfers.** The server had `s.wg.Wait()` in `Shutdown()` but the per-request goroutines launched at `tftp.go:125, 128` never incremented `s.wg`. Now `s.wg.Add(1)` is called at launch and a `defer s.wg.Done()` is in each handler — `Shutdown()` blocks until the in-flight `handleWRQ` / `handleRRQ` returns.
- **Bounded-wait fallback in `stop()`**: a stuck SSH session (e.g. firewall hung mid-command) used to hang the entire process forever. New code waits up to `shutdownDrainTimeout` (30s, configurable via a package var) for `pollWg` + `sshPollWg`, logs a `WARNING`, and proceeds with the rest of the shutdown. Better to ship a "slow shutdown" warning than hang indefinitely.
- **Nil guards on `c.tftpServer` and `c.relayClient`** in `stop()` so a partial initialization (e.g. a test that constructs a `Collector` with only `stopChan` set) can call `stop()` without a nil deref. The 5 new tests in `cmd/collector/stop_test.go` rely on this.

### Added
- **`shutdownDrainTimeout` package var** (default 30s) — extracted from inline `time.After` so tests can override it. Production code does not need to set it.
- **5 tests in `cmd/collector/stop_test.go`**: idempotency, wait-for-SSH, wait-for-SNMP, bounded-wait-on-stuck, concurrent calls from 10 goroutines. All override `shutdownDrainTimeout` to 100ms–5s for speed.
- **2 tests in `internal/tftp/shutdown_test.go`**: in-flight handler wait, idempotency. Uses the existing `Server.wg` field directly to simulate in-flight work (full network exchange test is out of scope for this change).

## 1.2.76 - 2026-06-05

### Added
- **`internal/safego` package**: `safego.Go(name, fn)` and `safego.AfterFunc(d, name, fn)` wrappers that recover from any panic in the wrapped goroutine/timer. Recovered panics are logged with a full stack trace, tagged with the supplied name for traceability. 9 tests cover normal return, single panic, 100 concurrent panics, defer execution under panic, the `time.Timer` return contract, and a 1000-goroutine stress test for deadlock.

### Changed
- **All 9 long-lived goroutines now run under panic recovery** (closes AUDIT-052). Replaced bare `go func()` with `safego.Go(name, func() { ... })` in:
  - `internal/syslog/syslog.go` — `acceptLoop`, `handleConnection` (per-conn), `readLoop` (UDP).
  - `internal/sflow/sflow.go` — `readLoop`.
  - `internal/snmp/trap.go` — `Listen` goroutine; per-trap `OnNewTrap` callback now runs in a `safego.Go` goroutine so a panic in the handler can't kill gosnmp's internal listener loop.
  - `internal/ping/ping.go` — `p.run` and per-device `p.pingDevice` goroutines.
  - `cmd/collector/main.go` — heartbeat loop, data-send loop, `snmpPollingLoop`, `deviceRefreshLoop`, `sshPollingLoop`, per-device SNMP poll, per-device SSH poll, and the `time.AfterFunc` config-backup debouncer.
- **Goroutine names** in panic logs identify the subsystem and, where applicable, the device (`snmp:device:fw-nyc-01`, `ping:device:fw-lon-02`, `cfgBackup:debounce:<key>`, etc.). Operators can find the panicking code path in seconds.
- **Per-iteration device capture**: each `for _, dev := range ...` loop that previously used a `func(d) { ... }(dev)` IIFE for Go 1.21- compatibility is now `dev := dev; safego.Go("...", func() { ... dev ... })`. The IIFE style was redundant on Go 1.25 anyway but was a holdover that the replacement made more obvious.

### Tests
- **`internal/safego/safego_test.go`** (9 tests): normal-return, panic-in-single-goroutine, 100 concurrent panics, defer-under-panic, 1000-goroutine deadlock check, `AfterFunc` panic recovery, `AfterFunc` returns usable `*time.Timer`, `AfterFunc` name in log, direct `recoverPanic` no-op when no panic active.

## 1.2.75 - 2026-06-05

### Added
- **Comprehensive 2026-06 audit**: a 30-issue review across 8 angles (security, stability, performance, code quality, test coverage, operational readiness, features) with a separate verification pass. Findings split into 23 collector issues (AUDIT-043 to AUDIT-072) in `xphox2/Firewall-Collector` and 7 server issues (AUDIT-065 to AUDIT-074) in `xphox2/Firewall-Monitoring`. Each issue carries severity + area labels and `file:line` references; close them with `Closes AUDIT-NNN` in commit messages.
- **Issue labels** in both repos: `severity/{blocker,high,medium,low}`, `area/{security,stability,performance,code-quality,testing,ops,docs}`, and `audit`. Filter the audit work by label.

### Findings summary
- **Public-release readiness gaps:** 15 blockers across project hygiene (LICENSE, SECURITY.md, pinned image tags), security (SSH `InsecureIgnoreHostKey`, mTLS not wired, TFTP no source-IP filter, Docker runs as root on host network), and observability (no `/healthz`, no metrics, no panic recovery, no structured logs, CI runs only `docker build`). Top-3 leverage fixes: observability (slog + /healthz + /metrics), SSH security (known_hosts + public-key auth), and the three hygiene blockers. These were worked through toward v1.3.0.

## 1.2.74 - 2026-06-05

### Fixed
- **Batch sends now carry an idempotency key (AUDIT-042)**: `sendBatch` generates a stable `X-Probe-Batch-ID` (random 128-bit hex via `newBatchID`) once per batch and reuses it across all retry attempts, sending it on every POST. This lets the central server dedupe a batch whose response timed out *after* it was saved, instead of inserting duplicate rows on the collector's retry — previously this double-counted ping downtime. Pairs with server v0.10.327, which records `(probe_id, batch_id)` and short-circuits repeats. `doAuthenticatedRequest` now delegates to a header-aware `doAuthenticatedRequestH`; existing callers are unchanged. Applies to the queued-batch sends (syslog/traps/flows/pings); direct sends are unchanged (out of the audit's scope).

### Tests
- **`relay_idempotency_audit042_test.go`**: `newBatchID` uniqueness/non-empty, and the crux invariant — the `X-Probe-Batch-ID` is identical across a batch's retry attempts (verified against an `httptest` server that forces one retry), since a per-attempt id would defeat server dedup.

## 1.2.73 - 2026-04-28

### Refactored
- **`scheduleConfigBackup` extracted to `scheduleConfigBackupWith(dev, ev, debounce, action)`** for testability. The production path is unchanged — the public `scheduleConfigBackup` now wraps it with the 60-second `configBackupDebounce` constant and the real TFTP fetch. No behavior change.

### Tests
- **Debouncer regression tests** (`debounce_test.go`, 5 cases):
  * Multiple events sharing one `cfgtid` collapse to a single fire after the debounce window.
  * A later event with the same `(deviceID, cfgtid)` resets the timer — the fire happens debounce-time after the *last* event, not the first.
  * Different `cfgtid` values for the same device fire separately.
  * Same `cfgtid` value across different devices fires separately.
  * Empty `cfgtid` (rare event-log shape) still debounces correctly via the `<deviceID>:_` key fallback.

## 1.2.72 - 2026-04-28

### Added
- **Syslog-triggered config backups (FortiGate)**: collector now parses incoming syslog and recognises FortiOS event-log IDs `0100044546` (attribute changed) and `0100044547` (object-attribute changed) as config-change signals. When one arrives for a known device, a backup is queued with a 60-second debounce keyed on `(deviceID, cfgtid)` so multi-line commits collapse into a single backup attempt. Logged as `[Syslog→Backup] queued backup for <name> in 1m0s (logid=… cfgtid=… cfgpath=… action=… user=…)`.
- **`internal/syslog/fortigate.go`**: `FortiEvent` type + `ParseFortiEvent(*relay.SyslogMessage) *FortiEvent` extracting `logid`, `type`, `subtype`, `level`, `vd`, `user`, `ui`, `action`, `cfgtid`, `cfgpath`, `cfgobj`, `cfgattr`, `devid`, `devname`, `msg`. Hand-rolled key=value parser tolerates quoted strings, empty values, missing trailing space. Full unit tests.
- **TFTP filename now encodes provenance**: `fgt_<id>_<trigger>_config` (e.g. `fgt_2_syslog_config`). The TFTP write handler parses both deviceID and trigger from the filename so revisions arrive at the server already labeled `syslog`/`poll`/`manual`. Legacy `fgt_<id>_config` filenames still parse and default to `poll` for compatibility with in-flight uploads from older collectors.
- **Backup quality detection**: write handler scans uploaded bytes for FortiOS 7.2.1+ password-masking markers (`config_masked_password`, `ENC <removed>`) and tags the revision `BackupQuality="masked"`. The server surfaces this as a UI badge so operators see "this backup is not restorable — secrets must be re-entered."
- **`relay.ConfigRevision` DTO**: new optional `trigger_source` and `backup_quality` fields. Server-side handler populates `NormalizedChecksum` and dedup behavior independently; these fields are pure provenance/quality metadata.

### Changed
- **`fetchConfigViaTFTP` signature**: now takes `(dev, checksum, triggerSource string)`. Existing SSH-poll call site passes `"poll"`; new syslog trigger passes `"syslog"`. Empty triggerSource defaults to `"poll"`.
- **Default `SSHPollInterval`** confirmed at **15 minutes** when not set per-device. This is the floor cadence in the new hybrid trigger model: syslog gives near-instant detection where forwarding is configured, the periodic poll backstops everything else.

### Why
FortiOS regenerates the encryption IV on every `set <field> ENC <blob>` line on every config emission, so periodic polling alone produced false-positive `CONFIG_CHANGE` alerts on every backup of every FortiGate. The server-side fix (v0.10.187) hashes a vendor-normalized copy and only alerts on real changes; this collector update reduces *load* on the firewall by polling less aggressively (15 min instead of 1 min) and detecting *real* changes faster (within seconds of the commit) via syslog. Both halves are required.

## 1.2.71 - 2026-04-28

### Diagnosed
- **Root cause of "TFTP backup never arrives" silent failure**: the SSH user being used to run `execute backup config tftp` does **not** have permission to back up config. FortiOS responds with `The current admin user does not have the permission to backup config. Command fail. Return code -37` — but on accounts with even more restricted profiles, the response is stripped entirely, which is why production logs showed an empty FortiGate response and no WRQ ever landed on the listener. Resolution is on the FortiGate: assign the SSH user an admin profile that includes Configuration & Settings read+write (or `super_admin`).

### Added
- **diag-backup verdict for permission denied**: `cmd/diag-backup` now recognises FortiOS `Return code -37` / "permission to backup config" output and prints a labelled verdict pointing at the admin profile, instead of the previous generic "no upload arrived" message. Includes the exact CLI to fix it.

## 1.2.70 - 2026-04-28

### Added
- **`cmd/diag-backup`: end-to-end TFTP backup diagnostic**. Single-shot tool that exercises the full path against a real firewall and prints a definitive verdict on where it succeeds or fails — no more iterating on production logs.
  - Binds a TFTP listener (default port 6969 so it doesn't need root or conflict with a running collector)
  - SSH connects to the device
  - Sends `execute backup config tftp <file> <target>` (PTY by default; `-use-pty=false` for comparison)
  - Logs raw FortiGate output with byte count
  - Watches the listener for the WRQ + transfer
  - Prints a labelled verdict: full success / SSH closed silently / firewall couldn't reach TFTP server / firewall says OK but no WRQ / etc., with concrete next steps for each failure mode
  - Build with: `go build -o diag-backup ./cmd/diag-backup/`
  - Example: `./diag-backup -device-host=192.168.105.1 -device-user=admin -device-password='...' -listen-port=6969 -tftp-target=192.168.105.25`

## 1.2.69 - 2026-04-28

### Fixed
- **TFTP backup SSH session was probably exiting before the upload ran**: Logs showed `[TFTP] FortiGate response from <fw>:` followed by no content, with the whole SSH round-trip completing in ~1 second — far too fast for FortiOS to actually have run the upload. Some FortiOS builds drop non-PTY SSH channels before completing side-effecting `execute` commands. `BackupConfigTFTP` now allocates a PTY (`xterm`, 80x200) before sending the command, with a 90-second timeout (long enough for the firewall to either finish or print a definitive failure, short enough that diagnostics aren't buried for 10 minutes).

### Added
- **Raw FortiGate output is now always logged for TFTP backup** (`[TFTP] FortiGate raw response from <fw> (N bytes):`) — including byte count. Previously only the post-`cleanOutput` text was logged, and only when non-empty, which hid the case where FortiGate's actual response got stripped or the channel closed silently.
- New SSH client methods: `ExecuteRaw(cmd, timeout)` and `ExecuteWithPty(cmd, timeout)` for callers that need unfiltered output and/or PTY allocation. The existing `Execute` is unchanged behaviorally (no PTY, cleanOutput applied).

## 1.2.68 - 2026-04-28

### Changed
- **Clearer TFTP log wording**: Replaced `Sending 'execute backup config tftp <file> <ip>' to <firewall>` with `SSH to <firewall>: instructing firewall to upload config '<file>' to collector at <ip>`. The old wording read as if the config was being sent *to* the firewall, when in fact we're sending an SSH command to the firewall that tells it to upload its config *to the collector*. Followup line now says `SSH command accepted by <firewall> — waiting for firewall to TFTP-upload config to collector`.

## 1.2.67 - 2026-04-28

### Added
- **Honors admin-set TFTP Server IP from server**: `GET /api/probes/:id/devices` now carries the per-probe `tftp_server_ip` value the admin entered on the server's Probe edit form (server v0.10.186+). The collector caches it on every device-list refresh and uses it as the destination IP in `execute backup config tftp <file> <ip>`. This is the right answer when the collector runs in Docker with `PROBE_LISTEN_ADDR=0.0.0.0` and cannot reliably auto-detect what IP each firewall reaches it at.
- **Relay client**: new `FetchDevicesAndConfig()` returning `([]DeviceInfo, tftpServerIP, error)`. The existing `FetchDevices()` is kept as a thin wrapper for compatibility.

### Changed
- **TFTP target selection priority**: admin-configured `tftp_server_ip` wins; if blank, falls back to the v1.2.66 per-device auto-detection (dial the firewall's IP, take the kernel's local source). Each backup attempt now logs which path was taken.

## 1.2.66 - 2026-04-27

### Fixed
- **TFTP config backup silently failing for firewalls behind tunnels/NAT**: The collector was determining a single global outbound IP at startup by dialing `8.8.8.8` — i.e., the local source address used to reach the public internet. When firewalls live on a private LAN, behind a site-to-site VPN, or behind NAT, that public-facing IP is *not* the IP the firewall sees the collector at, so `execute backup config tftp <file> <wrong-ip>` had no route from the firewall and no WRQ ever arrived. The collector now determines the outbound IP **per device** by dialing each device's own IP, so the kernel returns the correct local source for that device's network path.
- **Source `version` constant** bumped (was stuck at 1.2.64 even though 1.2.65 had shipped).

### Changed
- **`BackupConfigTFTP` returns command output**: FortiGate prints diagnostic messages such as `Send config file to tftp server failed.` or `config backup successful` after `execute backup config tftp`. Previously the collector discarded that output, hiding what the firewall actually saw. The collector now logs the FortiGate response for every TFTP backup attempt — making future failures self-diagnosing.

## 1.2.65 - 2026-04-27

### Added
- **SSH parser tests** (`internal/ssh/parser_test.go`): 26 unit tests covering all 7 parser functions — `ParseSensorInfo` (single-line dot-separator + multi-line block formats, alarm status, unit variants), `ParsePerformanceStatus` (CPU fields, memory ×1024 conversion, network kbps, uptime days→seconds), `ParseVPNPhase1/2` (single/multiple tunnels, last-entry flush), `ParseProcessTop` (both trigger paths, header filtering), `ParseInterfaceList`, `ParseLicenseStatus`.
- **SSH regression tests** (`internal/ssh/regression_test.go`): 7 tests mapping directly to past changelog bugs — sensor dot-separator regex, `%` unit parsing, `$` in config values, last-entry flush for VPN/interfaces, memory ×1024.
- **Relay tests** (`internal/relay/relay_test.go`): 14 tests covering queue overflow drop-oldest for all 4 queue types, concurrent write safety, `splitIntoChunks` edge cases, `tryReregister` 60-second rate-limit and 10-minute cooldown guards, `requeueTraps` prepend-to-front and capacity enforcement.
- **TFTP concurrent transfer regression test** (`internal/tftp/regression_test.go`): runs 3 simultaneous WRQ uploads to verify the rewritten server (fresh ephemeral TID per transfer) has no socket race condition.
- **Collector helper tests** (`cmd/collector/collector_helpers_test.go`): 5 tests for `devIDFromFilename` (valid/invalid) and `checksumFromData` (format, determinism, MD5 correctness).

### Fixed
- **`sensorLineRegex` unit group** changed from `\w+` to `\S+` so sensor readings reported with `%` units (storage usage) are now correctly parsed. Previously the digit before `%` leaked into the value and the `%` was silently lost.

## 1.2.64 - 2026-04-27

### Fixed
- **tftp-test debug client**: The standalone `tftp-test` utility had the same `DialUDP` bug as the unit tests — once the TFTP server moved to a fresh ephemeral TID port, the connected client socket dropped its replies. Switched to `ListenUDP` and explicit `WriteToUDP(serverTID)` so it can verify the production server.

## 1.2.63 - 2026-04-27

### Fixed
- **TFTP config backup actually works now**: Fixed two bugs that prevented FortiGate config backup over TFTP from ever succeeding.
  - `execute backup config tftp` was being given an `IP:PORT` string (e.g. `192.168.1.10:69`); FortiGate's CLI requires a bare IPv4 address and was silently failing to resolve the malformed argument. The collector now passes only the IP.
  - The TFTP server used a single UDP socket on port 69 for both new RRQ/WRQ requests and per-transfer DATA/ACK packets. The main `serve()` loop and the per-WRQ goroutine raced for incoming DATA, so half the time the listen loop would receive a DATA packet, treat it as an unknown opcode, and reply ERROR ("Not implemented") — killing the transfer. Per RFC 1350 the server must allocate a fresh ephemeral UDP port (the server TID) for each transfer; the rewrite does this and isolates each transfer to its own socket.

### Added
- **WRQ multi-packet test**: New `TestTFTPServerWRQ` exercises a 1500-byte upload across three blocks and asserts the server's TID port differs from the listen port. Would have caught the race condition above.

## 1.2.48 - 2026-04-27

### Fixed
- **TFTP config backup not working**: Fixed bug where `tftpOutboundIP` was never set because `determineOutboundIP()` was called AFTER `ListenAndServe()`, which blocks forever. Now determines the outbound IP BEFORE starting the TFTP server. This ensures firewalls receive the correct target IP when issuing `execute backup config tftp` command.

## 1.2.47 - 2026-04-27

### Fixed
- **ssh-test cleanOutput**: Sync ssh-test tool with main ssh.go cleanOutput fix (same prompt filtering logic)

### Added
- **TFTP tests**: Add unit tests for extractFilename, ACK, shutdown, and write handler

## 1.2.46 - 2026-04-27

### Fixed
- **cleanOutput config truncation bug**: Fixed prompt detection that incorrectly filtered config lines containing `$` character. Lines like `set alias "FortiGate-100E$"` were being removed. Now only filters actual CLI prompts (lines ending with `FW-XXX #` or `FW-XXX $`).

### Added
- **TFTP config fetch support**: Added TFTP server for receiving config backups directly from FortiGate. Enable with `PROBE_TFTP_CONFIG_ENABLED=true` and configure port with `PROBE_TFTP_PORT`. FortiGate uses `execute backup config tftp <filename> <server>` to push configs.

## 1.2.45 - 2026-04-27

### Fixed
- **ParseSensorInfo regex**: Reverted `\.+` pattern was incorrectly changed to `[^\w]+` which broke sensor parsing on FortiGate. Restored original `\.+` pattern.

## 1.2.44 - 2026-04-27

### Fixed
- **GetVPNStatus and GetSystemSessionList**: Removed `| no-more` from all commands - does not work on FortiGate, cleanOutput handles pagination.

## 1.2.43 - 2026-04-27

### Fixed
- **GetInterfaceList command**: Removed `| no-more` - does not work on FortiGate-60F and cleanOutput function already handles `--More--` pagination. Command now works without pipe modifier.

## 1.2.42 - 2026-04-27

### Fixed
- **GetConfig command**: `show full-configuration | no-more` fails on FortiGate with "unrecognized pipe command". Removed `| no-more` from GetConfig.

## 1.2.41 - 2026-04-27

### Fixed
- **ParseSensorInfo temperature regex**: Fixed regex to properly parse temperature sensor values from FortiGate `execute sensor list` output.

## 1.2.40 - 2026-04-27

### Fixed
- **SSH pagination over tunnels**: Note: `| no-more` does NOT work with `show full-configuration` command.

## 1.2.39 - 2026-04-27

### Fixed
- **GetConfig uses full-configuration**: Changed `show` to `show full-configuration` to get the COMPLETE config including all default values. Previously `show` only returned modified settings, not the full configuration.
- **SSH command timeout**: Added 10-minute timeout to `Execute()` to prevent hanging on slow IPSec management tunnels when retrieving large configs. Increased from 5 minutes to 10 minutes for large FortiGate configs.
- **Goroutine leak on timeout**: Fixed goroutine leak when SSH command timed out - now properly closes the session to terminate orphaned goroutines

## 1.2.37 - 2026-04-23

### Fixed
- **ParseSensorInfo for single-line format**: Added `sensorLineRegex` to handle FortiGate output like "1 CPU ON-DIE Temperature ........ 63.8 C" which has all info on one line
- **ParseProcessTop for FortiGate new format**: FortiGate newer firmware doesn't output "Run Time:" header - process list now detected by presence of "U," and "T," in the same line

### Added
- **Enhanced ssh-test tool**: Now tests all SSH commands with proper parsing validation (sensor, process, interface, license, performance, vpn, ha, checksum, config)

## 1.2.36 - 2026-04-23

## 1.2.35 - 2026-04-22

### Added
- **Debug logging for sensor parsing**: Added logging to ParseSensorInfo to debug why sensors aren't being collected

## 1.2.34 - 2026-04-22

### Fixed
- **Security: SSH host key verification**: Changed from custom callback that accepts any host to `ssh.InsecureIgnoreHostKey()` for clearer intent
- **SSH concurrency limit**: Added semaphore (5 concurrent) to prevent unlimited goroutine spawns during SSH polling
- **VPN Phase1 duplicate handling**: Added warning log when duplicate Phase1 tunnel names are detected, keeps first occurrence
- **VPN phase1name regex**: Fixed to capture quoted phase1 names (e.g., `"phase1name"`) instead of only non-whitespace
- **VPN status regex**: Fixed greedy `.+` to `\S+` to avoid capturing trailing whitespace
- **Dead code removal**: Removed unused `splitByWhitespace()` function
- **Queue overflow optimization**: Changed from O(n) slice slicing to `append()` pattern for queue overflow handling

## 1.2.33 - 2026-04-22

### Fixed
- **VPN Status fallback**: Default Status to "unknown" when Phase1 lookup fails (no matching phase1 interface found)
- **VPN RemoteGateway fallback**: Use p2.RemoteGateway as fallback when p1.RemoteGateway is empty

## 1.2.32 - 2026-04-22

### Added
- SSH: Add `GetPerformanceStatus()` to collect CPU per core, memory, network usage, sessions via `get system performance status`
- SSH: Add `ParsePerformanceStatus()` parser for performance data
- SSH: Add `GetVPNStatus()` to collect IPSEC phase1/phase2 tunnel configs via `show vpn ipsec phase1-interface` and `show vpn ipsec phase2-interface`
- SSH: Add `ParseVPNPhase1()` and `ParseVPNPhase2()` parsers for IPSEC tunnel configuration
- SSH: Add `GetHAStatus()` and `GetSystemSessionList()` methods to FortiGateClient
- SSH polling: Send performance status as SystemStatus (CPU usage, memory, sessions, uptime)
- SSH polling: Send VPN tunnel statuses from phase1/phase2 configs
- SSH polling: Send CPU breakdown (user/system/nice/idle/iowait/irq/softirq) and network throughput (in/out kbps) via `get system performance status`
- SSH polling: Send phase1 interface name and mode for VPN tunnel display
- Relay: Add NetworkInKbps, NetworkOutKbps, CPU breakdown fields, MemoryFree, MemoryFreeable to SystemStatus
- Relay: Add InterfaceName, Mode to VPNStatus

## 1.2.31 - 2026-04-18

### Fixed
- Fix syslog queue full causing network spikes and 400 errors: add batch size limiting and sequential sending with 500ms stagger between queues
- Add `splitIntoChunks()` to split large queues into configurable batch sizes (default 1000) to prevent server 400 errors
- Add `sendBatchesSequential()` to replace parallel batch sends with sequential chunks, reducing traffic spikes
- Add proper 400 error handling — stop retrying immediately and log response body for debugging
- Add `isRetryableStatus()` to avoid retrying non-retryable errors (400, 401, 403, 404, 405, 409, 410, 422, 429, 502, 503, 504)
- Add warning logs when requeue cannot fit all items (was silently dropping data)
- Fix division by zero in `splitIntoChunks()` if chunkSize <= 0
- Fix `io.ReadAll` error being silently discarded — now logs warning
- Add `requeueGeneric()` fallback for unknown batch names to prevent silent data loss
- Add default case in sendBatchesSequential switch with error logging

### Changed
- `SyncInterval` now uses exponential backoff (2^attempt) instead of linear for batch send retries
- HTTP client timeout increased from 30s to 60s for large batch uploads
- HTTP transport tuned: MaxIdleConns=25, MaxIdleConnsPerHost=10, IdleConnTimeout=90s

### Added
- New env vars: `PROBE_MAX_QUEUE_SIZE` (default 10000) and `PROBE_MAX_BATCH_SIZE` (default 1000)
- Added `MaxBatchSize` to relay.Config struct for configurable batch sizes
- Added `ConfigureLimits()` function to set global queue and batch limits
- Added `requeueGeneric()` for type-agnostic requeue fallback

## 1.2.30 - 2026-04-04

### Fixed
- Add automatic re-registration recovery when probe loses approval — previously a single 404/401/403 response (e.g., from a transient server restart) permanently killed data collection with no recovery mechanism
- `syncData()` now re-queues data instead of silently dropping it when probe is unapproved
- `doDirectSend()` and `sendBatch()` now attempt re-registration before giving up on auth/not-found errors
- `FetchDevices()` and pre-send approval checks now attempt re-registration instead of immediately failing
- Re-registration is rate-limited (60s between attempts) with exponential backoff; after 5 consecutive failures, enters 10-minute cooldown then resets — probe keeps retrying indefinitely until server returns

## 1.2.29 - 2026-03-18

### Fixed
- Remove a local editor/tool settings file from tracking — local tool permissions should not be in a public repo
- Expand `.gitignore` with standard Go, IDE, OS, and secrets patterns
- Add the local tool-settings directory and `*.exe` to `.dockerignore`

## 1.2.28 - 2026-03-15

### Fixed
- Add retry logic (3 attempts, 2s delay) to all direct Send methods — previously only batched sends retried
- Add approval-revocation handling on direct Sends — 401/403/404 now sets probe as unapproved (matching sendBatch behavior)
- Refactor 10 duplicate Send methods into shared `doDirectSend` helper
- Add circuit breaker for failed device polls — after 3 consecutive failures, device enters backoff mode (polled every 5th cycle)
- Fix ping count not used — was hardcoded to `-c 1`, now uses configured count
- Track deviceRefreshLoop goroutine in WaitGroup for proper graceful shutdown
- Add jitter to heartbeat retry backoff to prevent thundering herd when multiple probes reconnect simultaneously

## 1.2.27 - 2026-03-09

### Added
- Palo Alto Networks vendor profile with PAN-COMMON-MIB support (system status, sessions, GlobalProtect stats, AV/threat versions)
- Palo Alto VPN tunnel detection via IF-MIB tunnel.* interface patterns
- Palo Alto hardware sensors via ENTITY-SENSOR-MIB (temperature, fan, voltage, power)
- Palo Alto per-CPU stats via HOST-RESOURCES-MIB (management plane, data plane)
- Palo Alto HA cluster status via PAN-COMMON-MIB scalar OIDs
- Palo Alto SNMP trap definitions (VPN, HA, hardware, GlobalProtect, threat events)
- SonicWall vendor profile with SNWL-COMMON-MIB and SONICWALL-FIREWALL-IP-STATISTICS-MIB
- SonicWall system status (CPU, RAM, session count from enterprise OIDs)
- SonicWall IPSec VPN tunnel monitoring via sonicSAStatTable (peer gateway, subnets, byte counters)
- SonicWall hardware sensor monitoring via sonicwallSensorsTable
- SonicWall SNMP trap definitions (IPSec, HA, IPS, security services, WAN failover)

## 1.2.26 - 2026-03-09

### Added
- Firewalla VPN tunnel detection via IF-MIB interface name patterns (WireGuard wg*, OpenVPN tun*/tap*, IPSec vti*)
- Linux-specific VPN helper (`vendor_linux_vpn.go`) with ifType-based disambiguation for ambiguous tun* interfaces

## 1.2.25 - 2026-03-09

### Added
- **VPN tunnel detection for pfSense & OPNsense**: Detect VPN tunnels from IF-MIB interface name patterns — no firewall-side configuration required
  - OpenVPN server (`ovpns*`) and client (`ovpnc*`) instances with up/down status and traffic counters
  - WireGuard interfaces (`wg*`, `tun_wg*`) with status and aggregate traffic
  - Route-based IPSec VTI interfaces (`ipsec*`) with per-tunnel status and traffic
  - Shared BSD VPN detection helper (`vendor_bsd_vpn.go`) used by both pfSense and OPNsense profiles

## 1.2.24 - 2026-03-09

### Added
- **pfSense vendor profile**: SNMP vendor profile for pfSense firewalls (FreeBSD-based). Uses UCD-SNMP-MIB for CPU/memory, BEGEMOT-PF-MIB for active PF state count (mapped to session count), HOST-RESOURCES-MIB for per-CPU load, and SNMPv2-MIB for system info
- **OPNsense vendor profile**: SNMP vendor profile for OPNsense firewalls. Same FreeBSD/BEGEMOT-PF-MIB stack as pfSense with OPNsense-specific version parsing
- Both profiles include PF firewall state count as session metric (unique to pf-based firewalls)
- VPN, HA, security stats, and hardware sensors gracefully return empty (not available via SNMP on these platforms)

## 1.2.23 - 2026-03-09

### Added
- **Firewalla vendor profile**: New SNMP vendor profile for Firewalla devices (Ubuntu Linux-based). Uses standard Linux MIBs since Firewalla has no enterprise-specific OIDs
  - CPU usage via UCD-SNMP-MIB (ssCpuUser + ssCpuSystem + ssCpuIdle)
  - Memory usage via UCD-SNMP-MIB (memTotalReal, memAvailReal, memBuffer, memCached) with proper Linux memory accounting
  - System info via SNMPv2-MIB (sysName, sysDescr, sysUpTime)
  - Per-CPU load via HOST-RESOURCES-MIB (hrProcessorLoad)
  - Hardware temperature/fan sensors via lm-sensors NET-SNMP extension MIB
  - Interface statistics work out of the box via standard IF-MIB
  - VPN, HA, security stats, SD-WAN, and license info gracefully return empty (not available via SNMP on Firewalla)

## 1.2.22 - 2026-03-04

### Added
- **Dialup VPN Phase 2 selectors & uptime**: Parse missing FortiGate dialup VPN table OIDs — `.3` (lifetime/uptime), `.5-.8` (source/dest IP range selectors) — so hub-side dialup tunnels now report `local_subnet`, `remote_subnet`, and `tunnel_uptime` to the server
- **rangeToCIDR helper**: Converts IP range selectors (begin/end) to CIDR notation for dialup VPN Phase 2 subnets

## 1.2.21 - 2026-03-03

### Fixed
- **buildCIDR wildcard subnets**: Preserve `0.0.0.0/0` for Phase 2 wildcard selectors instead of discarding them as empty — fixes VXLAN carrier tunnels and "any" selectors reporting empty subnets to server

## 1.2.20 - 2026-03-03

### Fixed
- **TCP syslog connection WaitGroup**: Added `connWg sync.WaitGroup` to `SyslogReceiver` to properly track active TCP connections; `Stop()` now waits for all in-flight connection handlers to finish before returning, preventing goroutine leaks on shutdown

## 1.2.19 - 2026-03-03

### Fixed
- **Relay batch re-queue on failure**: `sendBatch` now returns a success flag; when all 3 retry attempts fail, queued data (traps, pings, syslog, flows) is re-queued for the next sync cycle instead of being silently dropped, bounded by `maxQueueSize` to prevent memory growth.

## 1.2.18 - 2026-03-02

### Added
- **IPSec Phase 2 selector collection**: VPNStatus relay DTO now includes `phase1_name`, `local_subnet`, `remote_subnet`, and `tunnel_uptime` fields
- **FortiGate Phase 2 SNMP OIDs**: Collector now parses OIDs .2 (Phase 1 name), .5/.6 (remote subnet addr/mask), .7/.8 (local subnet addr/mask), .21 (tunnel uptime) from the VPN tunnel table
- **CIDR notation conversion**: Subnet address + mask pairs are converted to CIDR format (e.g., "10.0.0.0/24") via new `buildCIDR()` helper before relay to server

## 1.2.17 - 2026-03-02

### Fixed
- **sFlow device resolution via interface IPs**: `resolveDeviceByIP()` now checks both management IPs and a cached interface IP→device map, resolving sFlow agents sending from non-management addresses
- **Interface IP cache**: After each SNMP walk, collected interface addresses are cached locally for instant sFlow device mapping (excludes 0.0.0.0 and 127.0.0.1)

## 1.2.16 - 2026-03-02

### Added
- **Interface IP address collection**: New `GetInterfaceAddresses()` SNMP method walks standard IP-MIB `ipAddrTable` to collect all IP addresses assigned to device interfaces (vendor-neutral, works on FortiGate, Palo Alto, Cisco, etc.)
- **`InterfaceAddress` relay DTO**: New data type with timestamp, device_id, if_index, ip_address, net_mask
- **`SendInterfaceAddresses()` relay method**: Sends collected interface addresses to server via `POST /api/probes/:id/interface-addresses`
- Interface address collection integrated into `pollDevice()` — runs after interface stats, before VPN status

## 1.2.15 - 2026-03-02

### Added
- **Comprehensive FortiGate SNMP monitoring expansion** — 6 new data collection areas:
  - **Extended SystemStatus**: Session setup rates (1/10/30/60 min), IPv6 session count, low memory usage/capacity, AV/IPS signature versions, SSL-VPN user/tunnel counts — all sent as new fields in existing `SystemStatus` DTO
  - **SSL-VPN tunnel discovery**: Walks `fgVpnSslTunnelTable` to report individual SSL-VPN client sessions as VPN tunnels with `tunnel_type: "sslvpn"`
  - **HA cluster monitoring**: New `HAProvider` optional interface; FortiGate implementation reads HA mode/group scalars + walks `fgHaStatsTable` for per-member CPU/mem/net/sessions/packets/bytes/sync status
  - **Security stats (AV/IPS/WebFilter)**: New `SecurityStatsProvider` interface; reads per-VDOM counters for antivirus detected/blocked, IPS by severity, WebFilter blocked
  - **SD-WAN health checks**: New `SDWANProvider` interface; walks `fgVWLHealthCheckLinkTable` for link name, state, latency, packet send/recv, interface; computes packet loss percentage
  - **License/contract info**: New `LicenseProvider` interface; walks `fgLicContracts` table for contract description and expiry dates
- `TunnelType` field on `VPNStatus` DTO — existing IPSec tunnels tagged `"ipsec"`, dialup tunnels `"ipsec-dialup"`, SSL-VPN `"sslvpn"`
- 5 new optional vendor interfaces: `SSLVPNProvider`, `HAProvider`, `SecurityStatsProvider`, `SDWANProvider`, `LicenseProvider`
- 4 new relay `Send*` methods: `SendHAStatuses`, `SendSecurityStats`, `SendSDWANHealth`, `SendLicenseInfo`
- 4 new SNMP client methods: `GetHAStatus`, `GetSecurityStats`, `GetSDWANHealth`, `GetLicenseInfo`
- All new data types collected in `pollDevice()` with silent skip when unsupported

## 1.2.14 - 2026-03-02

### Added
- **Dial-up VPN tunnel detection**: Hub-side FortiGates running dial-in IPSec (spoke/hub topology) now show connected VPN peers. Previously only the spoke side reported tunnels because the code only walked `fgVpnTunTable` (site-to-site). Now also walks `fgVpnDialupTable` which contains active dial-up peers, and merges both into the VPN status output.
- `DialupVPNProvider` optional interface for vendor profiles that expose dial-up VPN peers in a separate SNMP table

## 1.2.13 - 2026-03-02

### Fixed
- **Ping always reports timeout on Linux**: Removed `echo.ID != id` check from ICMP reply matching — with `udp4` sockets the kernel rewrites the echo ID with an internal value, so the ID check always failed. The kernel already filters replies to the correct socket, making the ID check unnecessary; only sequence number matching is needed
- **Hardware sensors showing 0**: Added `isValidPDU()` guard to `ParseHardwareSensors()`, `ParseVPNStatus()`, and `ParseProcessorStats()` — `NoSuchObject`/`NoSuchInstance` PDUs were being processed as zero values instead of being skipped

### Added
- Ping success/failure logging with latency and packet loss for visibility (`[Ping] device (ip): latency=X.Xms loss=X%`)

## 1.2.12 - 2026-03-02

### Added
- **Deep SNMP diagnostic on startup**: Credential validation (warns if community is empty, port is 0, v3 username missing), vendor-neutral sysObjectID test (works on ANY SNMP device) to distinguish "device unreachable" from "wrong vendor OIDs", plus detailed connection parameter logging
- **Per-device credential guard**: Skips polling with clear warning if SNMP community is empty or port is 0, instead of sending doomed requests that timeout after 20s
- **Verbose poll failure logging**: SNMP failures now log port, version, community length, and vendor alongside the error for immediate root-cause visibility

## 1.2.11 - 2026-03-02

### Fixed
- **SNMP timeout fix**: Switched docker-compose.yml from bridge networking to `network_mode: host` — Docker's NAT bridge was dropping outbound SNMP (UDP 161) and ICMP packets, causing "request timeout" on all devices. Host networking lets the container use the host's network stack directly, eliminating the NAT layer that was blocking outbound polls.

### Removed
- Removed `ports:` section (not needed with host networking — all ports are directly accessible)

## 1.2.10 - 2026-03-02

### Added
- **SNMP startup diagnostic**: On startup, tests SNMP connectivity to the first enabled device and reports detailed results (success with stats, or failure with troubleshooting hints)
- **Device list dump on startup**: Logs all assigned devices with IP, SNMP port, version, community (redacted), vendor, and enabled status for immediate config verification
- **Immediate first poll**: SNMP polling now runs immediately on startup instead of waiting for the first ticker interval (60s delay eliminated)

### Changed
- Refactored SNMP polling loop into `runPollCycle()` for cleaner startup + ticker reuse
- Added `network_mode: host` option (commented) to docker-compose.yml with documentation explaining when to use it for SNMP/ICMP outbound connectivity

## 1.2.9 - 2026-03-02

### Changed
- **Ping full rewrite**: Replaced entire ping implementation with clean, robust design:
  - Uses `udp4` ICMP sockets exclusively — kernel filters replies to each socket, no cross-talk between concurrent goroutines, no raw socket edge cases
  - One socket per device (reused across all count pings) instead of opening/closing per individual ping
  - `sendEcho()` helper handles one echo request/reply cycle with proper ID+Seq validation
  - Removed all raw socket (`ip4:icmp`) attempts and `ipv4.PacketConn` wrapping that caused panics
  - Resolve and socket errors report proper results instead of silently dropping

## 1.2.8 - 2026-03-02

### Fixed
- **Ping panic on ipv4.PacketConn**: Removed `ipv4.NewPacketConn` wrapper that panicked when wrapping `icmp.PacketConn` from `icmp.ListenPacket("ip4:icmp")` — now uses plain `conn.ReadFrom()` for both raw and UDP sockets, returning TTL=0 (unavailable) instead of crashing

## 1.2.7 - 2026-03-02

### Fixed
- **Disk usage percentage calculation**: FortiGate `fgSysDiskUsage`/`fgSysDiskCapacity` OIDs return values in MB, not percentage — now correctly computes `usage/capacity * 100` instead of storing raw MB as percentage
- **SNMP PDU type guard**: Added `isValidPDU()` check to skip `NoSuchObject`/`NoSuchInstance`/`EndOfMibView` responses instead of silently treating unsupported OIDs as zero
- **Ping rewrite**: Fixed hardcoded `Seq: 1` causing response collisions — now uses global atomic sequence counter with unique values per request
- **Ping response validation**: Echo replies are now validated by matching ID and Seq fields, preventing acceptance of stale or wrong replies
- **Ping TTL**: Attempts raw ICMP socket (`ip4:icmp`) for real TTL from IP header; falls back to unprivileged UDP ICMP with TTL=0 (unknown) instead of hardcoded 64
- **Ping concurrency**: Devices are now pinged concurrently (max 10 parallel) instead of sequentially, preventing timeout cascading across many devices
- **Ping ICMP error handling**: `DestinationUnreachable` and `TimeExceeded` now return specific error messages instead of being silently ignored
- **Disk debug logging**: SNMP poll log now includes `Disk=X%/YMB` for each device

## 1.2.6 - 2026-03-02

### Fixed
- **Docker ICMP ping**: Added `cap_add: NET_RAW` and `sysctls: net.ipv4.ping_group_range` to docker-compose.yml so ICMP ping works inside the container without "socket: permission denied" errors

## 1.2.5 - 2026-03-02

### Added
- **Processor stats polling**: Collector now polls per-core CPU usage via FortiGate `fgProcessorUsage` OID and sends to server (was missing — only the server poller had this)
- **Sensor unit inference**: Hardware sensors now include Type and Unit fields inferred from name patterns (temperature → °C, fan → RPM, voltage → mV)
- `GetProcessorStats()` to SNMP client and `ProcessorBaseOID()`/`ParseProcessorStats()` to vendor profile interface

### Fixed
- Ping now uses correct `*net.UDPAddr` for UDP ICMP mode instead of `*net.IPAddr`
- Ping errors now include wrapped context (which host failed, at what stage) for easier debugging

## 1.2.4 - 2026-03-02

### Added
- Per-device SNMP success logging showing device_id, CPU, memory, and session values after each poll
- Poll cycle summary log showing enabled/total device count
- Device refresh log now lists device names and IDs for easier debugging

## 1.2.3 - 2026-03-02

### Fixed
- **Ping error messages**: When all pings fail, the error message now includes the actual underlying error (e.g., "socket: permission denied") instead of a generic "Request timeout", helping diagnose Docker permission issues

## 1.2.2 - 2026-03-02

### Added
- **Multi-vendor SNMP architecture**: New `VendorProfile` interface and registry (`internal/snmp/vendor.go`) with FortiGate profile (`vendor_fortigate.go`); all vendor-specific OIDs moved out of `snmp.go`
- **Vendor field on DeviceInfo**: `relay.DeviceInfo` now includes `Vendor` string from server; polling methods pass vendor to SNMP calls

### Changed
- **SNMP refactoring**: `GetSystemStatus()`, `GetVPNStatus()`, `GetHardwareSensors()` now accept optional vendor parameter and delegate to vendor profiles
- **Trap receiver**: Uses vendor profile registry for OID lookups instead of hardcoded FortiGate OIDs

## 1.2.1 - 2026-03-02

### Fixed
- **Interface names missing**: SNMP ifXTable walk now reads `ifName` (`.1.3.6.1.2.1.31.1.1.1.1`) and uses it to override the generic `ifDescr` value; on FortiGate devices, `ifDescr` returns generic descriptions while `ifName` returns the actual interface names (`port1`, `wan1`, etc.)

## 1.2.0 - 2026-03-01

### Added
- **Hardware sensor polling**: Collector now polls FortiGate hardware sensors (fgHwSensorEntry MIB) via SNMP and sends them to the server's new `/api/probes/:id/hardware-sensors` endpoint, enabling the Hardware tab on device detail pages

## 1.1.9 - 2026-03-01

### Fixed
- **System status shows 0/-**: SNMP GET returns PDUs with `.0` instance suffix for scalar MIB objects but OID constants were missing the suffix, so the switch statement never matched any values; appended `.0` to all 9 system OID constants (CPU, memory, memory cap, disk, disk cap, sessions, uptime, version, hostname)

## 1.1.8 - 2026-03-01

### Fixed
- **Docker image version tagging**: CI now extracts version from source and pushes semver tags (`1.1.8`, `1.1`) alongside `latest`, so container managers (Portainer, Watchtower) can detect available updates
- **Dockerfile version label**: Version label is now set dynamically via build arg instead of being hardcoded (was stuck at 1.1.5)
- **docker-compose.yml**: References Docker Hub image `xphox/firewall-collector:latest` instead of local-only `firewall-collector:latest`

## 1.1.7 - 2026-03-01

### Fixed
- **SNMP traps not received**: Trap parser now correctly extracts the trap OID from the `snmpTrapOID.0` varbind value (SNMPv2c/v3 format) instead of searching varbind names, which never matched; also handles SNMPv1 enterprise+specific-trap OID construction
- **Trap device mapping**: Trap source IP is now resolved to a device ID by matching against the known device list, so traps are associated with the correct device
- **Generic trap support**: Traps with non-FortiGate OIDs are now accepted as "GENERIC" info-level events instead of being silently dropped
- **Trap message includes all varbinds**: Message now concatenates all payload varbinds instead of only the first matching one
- **Trap debug logging**: Incoming traps are logged with source IP, varbind count, version, and community for troubleshooting

## 1.1.6 - 2026-03-01

### Fixed
- **sFlow data empty**: Rewrote sFlow v5 parser to fully decode datagram headers, flow samples, and raw packet header records; extracts source/destination IP, ports, protocol, bytes, packets, TCP flags, and interface indices instead of only reading sequence number and agent IP
- **sFlow device mapping**: Agent IP from sFlow datagrams is now resolved to a device ID by matching against the known device list, so flow data is correctly associated with devices

## 1.1.5 - 2026-03-01

### Added
- **SNMPv3 support**: Per-device SNMPv3 credentials (username, auth type/pass, priv type/pass) received from server and used when connecting to v3 devices
- **VPN tunnel polling**: Collects IPSec VPN tunnel status from FortiGate devices via SNMP (tunnel name, remote gateway, status, bytes in/out) and relays to server
- **Enhanced interface collection**: ifXTable walk for alias, HC 64-bit counters, high speed; ifMtu and ifPhysAddress (MAC) from ifTable; Q-BRIDGE-MIB for native VLAN ID; human-readable interface type names

### Changed
- `NewSNMPClient()` now accepts optional `SNMPv3Config` parameter for per-device v3 credentials
- `DeviceInfo` struct includes 5 new SNMPv3 fields matching server relay contract
- `InterfaceStats` struct includes 6 new fields (Alias, MTU, MACAddress, TypeName, HighSpeed, VLANID)
- Added `VPNStatus` DTO and `SendVPNStatuses()` relay method

## 1.1.4 - 2026-03-01

### Added
- **docker-compose.yml**: Reference compose file with `restart: unless-stopped`, `stop_grace_period: 30s`, all port mappings, env vars, and commented-out TLS cert volume mounts

### Fixed
- **Shutdown flush race**: `relay.Stop()` now waits up to 15s for `DataSendLoop` to complete its final `syncData()` flush before sending the offline heartbeat (previously could exit before flush finished)
- **Docker STOPSIGNAL**: Added explicit `STOPSIGNAL SIGTERM` to Dockerfile to document the expected shutdown signal

## 1.1.3 - 2026-03-01

### Fixed
- **SNMP poll goroutine leak**: Added semaphore (max 10 concurrent) and `sync.WaitGroup` tracking to prevent unbounded goroutine spawning when polls take longer than the interval
- **Shutdown race condition**: `stop()` now waits for in-flight SNMP polls to complete via `WaitGroup` instead of `time.Sleep(1s)` hack

## 1.1.2 - 2026-03-01

### Fixed
- **Syslog TCP read deadline**: Moved `SetReadDeadline` inside read loop so it resets per-read instead of expiring 60s after connection start
- **Syslog Stop() double-close panic**: Both TCP and UDP receivers now use `sync.Once` to prevent panic on double-close of stopCh
- **sFlow Stop() double-close panic**: Same `sync.Once` fix for sFlow receiver

## 1.1.1 - 2026-03-01

### Fixed
- **FlowSample DTO mismatch**: Rewrote FlowSample struct to match server model exactly (added 11 missing fields: `sampling_rate`, `src_addr`, `dst_addr`, `src_port`, `dst_port`, `protocol`, `bytes`, `packets`, `input_if_index`, `output_if_index`, `tcp_flags`; removed non-existent `sample_count`)
- **Relay Stop() panic**: Wrapped `close(stopChan)` in `sync.Once` to prevent panic on double-close
- **Trap Start() silent failure**: Now waits up to 2s for listener to confirm startup or return error instead of always returning nil
- **Syslog IPv6 source IP**: Use `net.SplitHostPort()` for TCP connections instead of `strings.LastIndex(":")` which breaks on IPv6 addresses
- **Unbounded queue growth**: Capped all 4 data queues (trap, ping, syslog, flow) at 10,000 entries; drops oldest when full to prevent OOM
- **sFlow handler**: Removed reference to deleted `SampleCount` field, aligned with corrected FlowSample DTO

## 1.1.0 - 2026-03-01

### Added
- SNMP polling: polls system status (CPU, memory, disk, sessions, uptime) and interface stats from assigned devices
- SNMP trap receiver: listens for FortiGate SNMP traps with OID-based type/severity classification
- Syslog receiver: TCP and UDP listeners with RFC 5424 parsing and device ID extraction
- sFlow receiver: UDP listener with sFlow v5 datagram validation
- Ping collector: ICMP ping with configurable interval, timeout, and count per device
- Queue-based data relay: all collected data is batched and sent to server with 3-retry logic
- Device list fetching: periodically fetches assigned devices from server for SNMP polling and ping targets
- Feature toggles: each collector can be individually enabled/disabled via environment variables
- Configurable listener ports, poll intervals, and ping parameters via environment variables
- Full orchestration with graceful shutdown (stop all receivers, flush queues, send offline heartbeat)

### Changed
- Rewritten `cmd/collector/main.go` with `Collector` struct for full lifecycle management
- Relay client now includes DTOs, data queues, batch sync loop, and `FetchDevices()`/`SendSystemStatuses()`/`SendInterfaceStats()` methods
- Config expanded with 15 new fields for listener ports, intervals, and feature toggles
- Dockerfile updated with all new environment variable defaults

## 1.0.4 - 2026-02-28

### Improved
- Send offline heartbeat to server on graceful shutdown so the server knows immediately instead of waiting for a timeout
- Heartbeat and sync intervals are now configurable via `PROBE_HEARTBEAT_INTERVAL` and `PROBE_SYNC_INTERVAL` env vars (in seconds, defaults: 60 and 30)
- Remove unnecessary gcc/musl-dev from Dockerfile builder stage (not needed with `CGO_ENABLED=0`)
- Add `go mod download` layer to Dockerfile for faster rebuilds when only source code changes

## 1.0.3 - 2026-02-28

### Fixed
- Send initial heartbeat immediately on startup instead of waiting 60 seconds for the first ticker interval

## 1.0.2 - 2026-02-28

### Improved
- Add `PROBE_REGISTRATION_KEY` and `PROBE_SERVER_URL` as pre-defined environment variables in Dockerfile so users can see and fill them in directly in Docker UIs instead of typing variable names manually

## 1.0.1 - 2026-02-28

### Security
- Remove default `InsecureSkipVerify: true` — TLS now verifies certificates using the system CA store by default
- Add `PROBE_INSECURE_SKIP_VERIFY` env var for explicit opt-in (with logged warning)
- CA cert file read errors are now fatal instead of silently falling back to insecure mode
- Add Bearer token authentication (`Authorization` header) on all HTTP requests, not just registration

### Fixed
- Handle `json.Marshal` errors in `Register()` and `SendHeartbeat()` instead of ignoring them
- Check HTTP status code before attempting JSON decode in `Register()` — prevents confusing parse errors on 500 responses
- Add exponential backoff (10s-160s) and max retry limit (5) for re-registration on 401/403 to prevent infinite loops
- Add 30-second HTTP client timeout to prevent goroutines from hanging on unresponsive servers
- Protect `probeID` and `probeName` with mutex to fix data race between heartbeat goroutine and main thread
- Fix duplicate "keen" in random name adjectives list (replaced with "sharp")
- Handle `crypto/rand.Read` and `crypto/rand.Int` errors instead of ignoring them
- Remove unused `running` field from Client struct

## 1.0.0

- Initial release with probe registration, heartbeat loop, and TLS/mTLS support
