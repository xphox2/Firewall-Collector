# Compatibility (collector ↔ server)

> Canonical table: [xphox2/Firewall-Monitoring/docs/SUPPORT-MATRIX.md](https://github.com/xphox2/Firewall-Monitoring/blob/master/docs/SUPPORT-MATRIX.md).
> This file is a 1-pager so anyone reading the collector's docs in
> isolation can see the version matrix. **The canonical version is the
> server's** — if this file and the server's disagree, the server wins.

## Quick rules

1. The server is **backward-compatible** with any supported collector
   (1.2.78 through the current 1.3.x series).
2. A collector ≥ the server's `schema_version` floor just works.
3. A collector with a `schema_version` outside the server's accepted
   range gets **HTTP 426** on `/api/probes/register` and the probe
   surfaces an actionable error. The probe's on-disk queue is
   preserved — no data loss.
4. Wire format: `internal/relay/relay.go::SchemaVersionMin` / `SchemaVersionMax`
   on both repos. They **MUST** stay in lockstep. The current value
   is `1-6` on both sides (collector 1.3.50 / server 0.11.296). A
   collector whose `SchemaVersionMax` is above the server's range
   renegotiates down to the highest version both speak.

## Compatibility table

| Server version | Accepts collectors | Notes |
|---|---|---|
| **0.11.471+** (current master) | all 1.2.x and 1.3.x (schema `1-7`) | Accepts **schema v7** (VPN inventory snapshots) from 1.3.54+ collectors: deleted FortiGate tunnels leave the map within about two SNMP cycles instead of the 3 h horizon. |
| 0.11.296 – 0.11.470 | all 1.2.x and 1.3.x (schema `1-6`) | Accepts **schema v6** (syslog framing contract) from 1.3.50+ collectors; keeps re-framing v5 rows from older ones. A 1.3.54+ collector gets a 426 on its v7 advertisement and renegotiates as v6 — no inventory is sent, nothing else changes. |
| 0.11.x before 0.11.296 | all 1.2.x and 1.3.x (schema `1-5`) | Server-side `schema_version` validation introduced in 0.10.382. A 1.3.50+ collector gets a 426 on its v6 advertisement and renegotiates as v5 — no failure, no data loss. |
| 0.10.382 | 1.2.108+ | `schema_version` field is required starting here; absent field → 1 (back-compat). |
| 0.10.380 and earlier | all 1.2.x | Pre-handshake. The probe's `schema_version` field is ignored. |

| Collector version | Talks to server | Notes |
|---|---|---|
| **1.3.54+** (current, **schema v7**) | 0.11.471+ for v7; 0.11.296+ for v6; any 0.11.x otherwise (auto-falls back) | Negotiates **schema v7** — **VPN inventory snapshots**. After every successful config-level listing — the FortiGate SNMP base tunnel table, and a structurally complete FortiGate SSH `show vpn ipsec phase{1,2}-interface` read — the collector posts the complete list of ipsec tunnel names to `POST /probes/:id/vpn-inventory` (`{"device_id","source":"snmp"\|"ssh_config","taken_at","tunnels":[...]}`, `[]` when empty), and tags every VPN row with its writer (`source`). The server uses two consecutive inventories to stop showing tunnels deleted from the device. Gated on negotiated schema ≥ 7 and never spooled (a replayed listing must not stand in for a newer one). Dial-up, SSL-VPN and non-FortiGate VPN sources are session listings and send no inventory. **Deploy the server first**, then restart the collectors so they re-register at v7. **1.3.55**: no schema change (still v7). It fixes two collector-side gaps in the inventories: FortiOS 7.6 tunnels at two-arc SNMP indexes no longer collapse into one row, and real FortiOS exec-channel SSH reads (banner, glued prompt, trailing prompt) now count as complete, so `ssh_config` inventories are actually sent. **1.3.56**: no schema change (still v7). The SNMP inventory is skipped for a poll whose dial-up walk failed or whose failed rows send carried dial-up sessions, because server 0.11.473+ uses the SNMP inventory's time to end disconnected dial-up sessions. Works with any v7 server; pair with 0.11.473+ for the session-end behaviour. |
| 1.3.50 – 1.3.53 (**schema v6**) | 0.11.296+ for v6; any 0.11.x otherwise (auto-falls back to v5) | Negotiates **schema v6** — the **syslog framing contract**. No new endpoint or payload: a v6 collector guarantees the `format` hint (`fortios_kv`, `rfc5424`, `rfc3164`, `meraki`, `cef`, `raw`) on every syslog row and header columns parsed by the 1.3.48 framing dispatcher, so the server normalizes its rows without the re-framing fallback it still applies to v5 rows. The collector gates nothing on v6 (the dispatcher labels every row at any version), so against a ≤ 0.11.295 server it takes the 426 and re-registers as v5 with nothing else changed. **Deploy the server first**, then restart the collectors (see Step 3). The contract covers rows the 1.3.48+ dispatcher parsed: rows replayed from an on-disk spool written by a pre-1.3.48 collector carry no `format` and the server handles those per-row (re-frames them). Raising `SchemaVersionMin` to 6 is a later transition release. |
| 1.3.15 – 1.3.49 (**schema v5**) | 0.11.94+ for L2 topology; any 0.11.x otherwise | Negotiates **schema v5** — L2 topology snapshots for the port-to-port connection map: `POST /probes/:id/topology-entries` (ARP + MAC-table rows) and `POST /probes/:id/topology-neighbors` (LLDP/CDP), collected every 5th SNMP cycle. Both sends are gated on the negotiated schema ≥ 5, so against a ≤ 0.11.93 server nothing changes. Snapshots are never spooled: a failed send is dropped and the next cycle resends the complete state (the server REPLACES a device's rows per batch — replaying an old snapshot would revert newer state). |
| 1.3.14 (**schema v4**) | 0.11.75+ for the command channel; any 0.11.x otherwise | Negotiates **schema v4** — the first server→collector COMMAND CHANNEL: the heartbeat response may carry `pending_commands`, which the collector executes (only the `noop` type so far) and acknowledges via `POST /api/probes/:id/command-result`, idempotent by `command_id`. Both directions are gated on the negotiated schema ≥ 4, so against a ≤ 0.11.74 server nothing changes (no parsing, no result POSTs, no 404 churn). Command payloads may later carry credentials — run the relay over **HTTPS**; payloads are never logged. Deploy the server first; the collector follows at any time. |
| 1.3.10 – 1.3.13 | 0.11.73+ for disk/load; any 0.11.x otherwise | Negotiates **schema v3**. Sends `disk_usage` + `load_average` only when the server negotiates ≥ 3; against an older (v2) server those two sends no-op, everything else works. |
| 1.2.145 – 1.3.9 (**schema v2**) | 0.10.382+ (recommended), 0.10.380+ (works, field ignored) | Negotiates **schema v2** — sFlow interface counter samples to `POST /probes/:id/flow-counters`, sent only when the server negotiated ≥ 2. |
| 1.2.108 – 1.2.144 | 0.10.382+ (recommended), 0.10.380+ (works, field ignored) | Advertises `schema_version` on register (v1). |
| 1.2.78 – 1.2.107 | any 0.10.x | Pre-handshake. Field omitted → server assumes v1. |
| < 1.2.78 | unsupported | Missing disk-spillover (1.2.101) and several other hardening fixes. |

## Upgrading

The server-first order is recommended (server can keep accepting old
probes; new probes can register against a server that's already aware of
the new `schema_version`), but the order is **not** required — the
handshake is symmetric and both directions are backward-compatible.

**Step 1.** Update the server (see the upgrade section of the server's [docs/OPERATIONS.md](https://github.com/xphox2/Firewall-Monitoring/blob/master/docs/OPERATIONS.md) for a runbook).

**Step 2.** Update each collector (the container's `stop_grace_period`
matches the drain timeout, so `docker compose pull && up -d` is safe).

**Step 3.** Verify in the admin UI: Probes page should show
`schema_version: 7` for every re-registered 1.3.54+ probe on a 0.11.471+
server (`6` for 1.3.50–1.3.53 probes, or on a 0.11.296–0.11.470 server) (0.11.75+ persists the negotiated version on the probe row). A
lower value means the probe fell back — the server is older than the
collector's `SchemaVersionMax`, or the range overlapped only partially.
The negotiated version is fixed until the probe re-registers (a restart,
or a 401/403/404 from the server), so a collector upgraded **before** the
server stays at v5 after the server catches up: restart it once the
server is on 0.11.296+. Otherwise check the probe's logs
(`re-registering as vN`) and the server's
[MIGRATING.md](https://github.com/xphox2/Firewall-Monitoring/blob/master/MIGRATING.md).
