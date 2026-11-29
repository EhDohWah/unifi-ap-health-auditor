# UniFi AP Health Auditor — Implementation Spec

Version 1.2 · 29 November 2026 (M2: LAN discovery made precise)

This is the source of truth for the project. The Claude Code prompts are in [`docs/PROMPT.md`](PROMPT.md), and the working rules for Claude are in [`CLAUDE.md`](../CLAUDE.md). Open questions that later milestones must settle are in [`docs/SPEC-ISSUES.md`](SPEC-ISSUES.md).

## Repository

| Field | Value |
| --- | --- |
| GitHub name | `unifi-ap-health-auditor` |
| Description | Cross-platform desktop and CLI tool that discovers UniFi access points, audits their hardware, firmware and Wi-Fi health, and gives each AP a keep, monitor or replace verdict with the evidence behind it. Built in Rust, with a native GPUI desktop app. |
| Topics | `unifi`, `ubiquiti`, `wifi`, `access-point`, `network-monitoring`, `health-check`, `rust`, `gpui`, `gpui-kit`, `cli` |
| License | `MIT OR Apache-2.0` (the usual Rust dual license) |
| Binary names | `apaudit` (CLI), `UniFi AP Health Auditor` (desktop app) |
| README disclaimer | Independent project. Not affiliated with or endorsed by Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc. |

## Overview

UniFi AP Health Auditor answers one question for every access point on a network: keep it, monitor it, or replace it. Each answer comes with the findings and raw evidence that produced it.

Ubiquiti publishes no service-life figure for UniFi APs, and existing tools (UniFi Network, unpoller with Grafana, LibreNMS, Zabbix) monitor devices without judging them. An admin with a five-year-old fleet has to read uptime, logs, firmware pages and RF stats by hand and decide alone. This tool does that reading and shows its reasoning.

The first target fleet is UAP-AC-Pro, UAP-AC-Lite, U6 Lite and U7 Lite. Other models work with reduced lifecycle data until they are added to the reference database.

### Goals

- Find every UniFi AP on a network, adopted or not.
- Collect hardware, lifecycle and Wi-Fi performance signals without changing anything on the network.
- Score each AP from 0 to 100 and assign Keep, Monitor or Replace, listing every finding with its evidence.
- Tell a hardware fault apart from a firmware regression or a PoE problem before recommending replacement.
- Export results as CSV, JSON and a printable HTML report.
- Ship one installer per OS (Windows, macOS, Linux) and a standalone CLI.

### Non-goals

- No adoption, set-inform, reboot, firmware upgrade or configuration change. The tool is read-only.
- No continuous monitoring or alerting. It runs an audit on demand and stores the result.
- No switches, gateways or cameras in the first three releases.
- No cloud service. All data and credentials stay on the user's machine.

### Users

- IT staff at small organisations who own the network and must justify a replacement budget.
- Managed service providers auditing a client site before quoting a refresh.

## Scope and releases

The tool ships in three releases, CLI first, so the scoring logic is proven before any UI work starts.

| Release | Adds | Done when |
| --- | --- | --- |
| v0.1 CLI | Controller discovery and collection through the official Integration API. LAN discovery on UDP 10001. Reference database for the four target models. Scoring engine. CSV and JSON export. | `apaudit audit` prints a verdict table for a real site and writes both export files. |
| v0.2 Desktop | Native GPUI desktop app built with GPUI Kit. SQLite audit history. Legacy controller API collector (events, alarms, temperature, satisfaction). HTML report. Credentials in the OS keychain. | A non-technical user can install the app, connect a controller, run an audit and print the report. |
| v0.3 Deep hardware | SSH collector (reboot and crash evidence, flash usage, `mca-dump`). Trend comparison between audits. Remote reference database updates. PDF export. | An AP with kernel panics in its log is flagged with the log lines quoted as evidence. |

Out of scope until after v0.3: SNMP collection, the Site Manager cloud API for multi-site fleets, and non-AP device types.

## Architecture

The project is one Cargo workspace: three library crates, a CLI binary and a native GPUI desktop app that share one audit engine.

```mermaid
flowchart TB
    cli["apaudit CLI<br/>crate auditor-cli"]
    desktop["Desktop app<br/>native GPUI app built with GPUI Kit"]
    collect["auditor-collect<br/>UDP 10001 discovery<br/>Integration and legacy API<br/>SSH collector (v0.3)"]
    core["auditor-core<br/>domain types, reference DB<br/>checks, score, verdict<br/>CSV, JSON, HTML reports"]
    store["auditor-store<br/>SQLite audit history<br/>OS keychain (v0.2)"]
    controller["UniFi controller<br/>HTTPS, GET requests only"]
    aps["Access points<br/>UDP 10001 probe, SSH reads"]
    local["This computer<br/>SQLite file, OS keychain"]

    cli --> core
    desktop --> core
    collect -- snapshots --> core
    core -- audits --> store
    collect --> controller
    collect --> aps
    store --> local
```

The CLI and the desktop app both call `run_audit` in `auditor-core`. `auditor-collect` is the only crate that opens sockets, and `auditor-store` is the only one that writes to disk or the keychain.

### Repository layout

```text
unifi-ap-health-auditor/
  Cargo.toml              workspace manifest
  crates/
    auditor-core/         types, reference DB, checks, scoring, reports (no IO)
    auditor-collect/      discovery, API clients, SSH collector
    auditor-store/        SQLite history, keychain access (v0.2)
    auditor-cli/          the apaudit binary
  apps/desktop/           native GPUI desktop app on GPUI Kit (v0.2)
    src/main.rs           application start, window, theme, tokio runtime
    src/bridge.rs         runs audits on tokio and sends progress to the views
    src/views/            one view per screen: connect, devices, audit,
                          results, detail, history, settings
  refdb/models.toml       reference database
  refdb/scoring.toml      thresholds and weights (M5)
  fixtures/               recorded API JSON, discovery packets, log samples
  docs/SPEC.md            this document
  docs/SPEC-ISSUES.md     open spec questions, by milestone
  docs/PROMPT.md          Claude Code prompts
  README.md               project summary
  CLAUDE.md               working rules for Claude Code
```

### Dependency rules

- `auditor-core` depends on no other workspace crate and performs no network or disk IO. Every function takes data in and returns data out, so it is fully unit-testable.
- `auditor-core` defines the `Collector` trait (from M4). `auditor-collect` implements it once per data source.
- `auditor-collect` and `auditor-store` depend on `auditor-core` only.
- The front ends depend on all three and contain no business logic. A desktop view calls a crate function and renders the result; it holds no parsing or scoring code.

### Audit pipeline

1. Discover: list APs from the controller, then add LAN-only devices found on UDP 10001. Merge by MAC address.
2. Collect: run every configured collector for each AP, concurrently, with a per-AP timeout. A failed collector leaves its fields empty and records the error.
3. Enrich: look up each model in the reference database.
4. Check: run every check against the snapshot. Each check returns a finding, a pass, or "not evaluated" when its input is missing.
5. Score: combine findings into category scores, a total, a confidence level and a verdict.
6. Persist and report: store the audit (v0.2), then render the requested exports.

## Discovery

Discovery runs in two modes and merges the results by MAC address. Controller mode is the primary source; LAN mode finds devices the controller does not know about.

### Controller mode

1. `GET /v1/info` to confirm the API answers and to record the Network application version.
2. `GET /v1/sites` to list sites. The user picks one, or the CLI takes `--site`.
3. `GET /v1/sites/{siteId}/devices`, following `offset` and `limit` paging until `totalCount` is reached.
4. Keep devices whose `features` object contains `accessPoint`.

All paths sit under `https://{controller}/proxy/network/integration`. Paths and fields are from the official [Network API reference, v11.0.97](https://developer.ui.com/network/v11.0.97/llms.txt).

### LAN mode

LAN mode speaks the Ubiquiti discovery protocol on UDP port 10001. The protocol is reverse-engineered and unofficial, so the parser must tolerate anything. The parser and the scan live in `auditor-collect` (module `discovery`); the scan returns `DiscoveredDevice` values, a type in `auditor-core` (module `discovery`) so that the merge (M6) can use it. LAN discovery is not a `Collector`.

Which interfaces are probed:

- One socket per IPv4 address on an interface that is up, not loopback and not point-to-point, where the address is private (RFC 1918: 10/8, 172.16/12, 192.168/16) and the network is /30 or larger, so it has a broadcast address. Virtual interfaces (VPN, Docker, Hyper-V) that pass these rules are probed too; that is harmless.
- `--interface <NAME>` (repeatable, letter case ignored) limits the scan to the named interfaces. An unknown name, or a named interface that fails the rules, is an error that says why.
- The interface list comes from the `if-addrs` crate.

Probing and listening:

- Each socket binds to its address, port 0, with `SO_BROADCAST`. It sends the 4-byte probe `01 00 00 00` to the subnet broadcast address, port 10001, and the v2 probe `02 08 00 00` 200 ms later. The tool never listens on port 10001.
- All interfaces are probed at once. The scan listens for `--timeout` seconds (1 to 30, default 3), counted from the first probe.
- Windows Defender Firewall lets unicast replies to a broadcast in for 3 seconds only. With a longer timeout, the scan sends both probes again every 2.5 seconds, but only when the whole pair fits before the deadline. The socket is read the whole time, including the 200 ms between the two probes.
- An error before the first probe is sent (no socket, no broadcast, the first send failing) means the interface could not start. A later error stops that interface's sending or receiving, keeps what it found, and becomes a warning.
- On Windows, a receive can report an earlier ICMP "port unreachable" as a connection reset; that error is ignored.

A reply is a 4-byte header (version, command, 2-byte big-endian payload length) followed by TLV records: 1-byte type, 2-byte big-endian length, value. Only these headers are replies: version 1 command 0, and version 2 commands 6, 9 and 11. The records end at the declared payload length, or at the end of the datagram if that comes first.

| Type | Meaning | Decoded as |
| --- | --- | --- |
| `0x01` | MAC address | 6 bytes |
| `0x02` | MAC and IPv4 address | 10 bytes (MAC then IPv4), or 4 bytes (IPv4 only); may repeat |
| `0x04` | IPv4 address | 4 bytes, or 10 bytes (MAC then IPv4) |
| `0x05` | MAC address | 6 bytes |
| `0x03` | Full firmware build string | text |
| `0x0A` | Uptime | 4 bytes: u32 seconds, big-endian |
| `0x0B` | Hostname | text |
| `0x0C` | Platform (short model code) | text |
| `0x0D` | ESSID | text |
| `0x13` | MAC address (a third MAC field; not a serial number) | 6 bytes |
| `0x14` | Model (v1 replies) | text |
| `0x15` | Model (v2 replies) | text |
| `0x16` | Short firmware version (v2 replies) | text |
| `0x17` | Factory default | 1 or 4 bytes, big-endian: 1 = not set up by a UniFi Network controller, 0 = set up by one; other values are unknown. Devices managed by UniFi Protect report 1 even when in service (M2 hand test) |

Parser rules:

- A known type whose value has an unexpected length, and every type not in the table, is kept as an unknown record with its raw bytes for debugging.
- A length that runs past the end of the packet ends parsing and returns what was decoded so far. One or two leftover bytes are ignored. The parser never panics and never indexes without a bounds check.
- A reply without a MAC is dropped. The device key is the `0x01` MAC, else the first `0x02` (or 10-byte `0x04`) MAC, else the `0x13` MAC, else the `0x05` MAC. Every distinct MAC and IPv4 address is kept.
- Text is decoded lossily as UTF-8. NUL bytes are removed, the text is trimmed, control characters are replaced with U+FFFD (so no terminal escape reaches the screen), and the result is capped at 256 characters. Empty text counts as absent and never replaces an earlier value.
- A later record of the same type wins within one reply. A repeat reply from the same MAC (another probe, the other protocol version, another interface) merges into the existing record: each single value takes the newer one when the newer reply has it, and the lists keep every distinct entry.
- The address shown for a device is the first `0x02` address inside the receiving interface's subnet, else the first `0x02` address, else the address the reply came from.
- Caps: a 65,536-byte receive buffer; at most 1,024 devices per scan; per device at most 16 distinct MACs, 16 distinct IPv4 addresses and 64 distinct unknown records of at most 64 bytes each (repeats never count against a cap). Replies beyond the device cap are counted and reported once.
- Messages on stderr never include MACs, IP addresses or packet bytes.

Fixtures: a hidden `apaudit discover --dump` prints each device's first v1 and first v2 reply as one line of hex, redacted. Raw replies are kept only for `--dump`, cut to their declared length, and only up to 4 KiB each. Redaction keeps every length, so the redacted reply parses the same way:

- MAC records (`0x01`, `0x05`, `0x13`, the MAC half of `0x02`) get the label `00:00:5e:00:53:NN` (RFC 7042), and address records (`0x02`, `0x04`) `192.0.2.NN` (RFC 5737). The all-zero and all-ones MACs and addresses are kept. At most 254 distinct MACs and 254 addresses get labels of their own; any more share the one ending in 255.
- Hostnames, ESSIDs and user names (`0x06`) become `x` characters.
- Model, platform and firmware text (`0x03`, `0x0C`, `0x14`, `0x15`, `0x16`) is kept, except that any run of 12 or more hex digits (a MAC written as text, or a long identifier) becomes `x` characters. Uptime and factory-default values are kept.
- Every other record, including every type the parser does not decode, becomes `x` characters whatever it holds. Only what is known to be safe is kept: a UniFi OS console sends undecoded records with port MACs, its remote-access hostname, an ID string and a UUID (M2 hand test).
- Bytes after the last complete record become `x`; a cut-off record keeps its 3-byte header.
- Every reply is read once before any is redacted, so the same MAC or address gets the same label everywhere in a dump.

The developer runs it on the real network and saves the output as a `.hex` file in `fixtures/discovery/`; a test parses every such file and checks that it holds only documentation addresses.

The [nmap `ubiquiti-discovery` script](https://svn.nmap.org/nmap/scripts/ubiquiti-discovery.nse), the Rust project [galiehneh/ubnt-discovery](https://github.com/galiehneh/ubnt-discovery) and Wireshark's UBDP dissector (`epan/dissectors/packet-ubdp.c`) are the references for packet layout. nmap and Wireshark are GPL-licensed: take facts only and write the parser from scratch.

### Merge

- A device seen in both modes becomes one record, with controller fields taking priority.
- A device seen only on the LAN is listed as "not adopted by this controller". It is assessed on lifecycle checks alone, with Low confidence.
- Discovery alone cannot tell whether a device is adopted by this controller: its `0x17` flag only says factory default or set up by some controller.

## Data collection

Three collectors feed one snapshot per AP. Each is optional except the first, and each fills only the fields it can see.

| Collector | Release | Credential | Gives | Limits |
| --- | --- | --- | --- | --- |
| Integration API (official) | v0.1 | API key in the `X-API-KEY` header | State, firmware, updatable flag, supported flag, adoption date, CPU, memory, load, uptime, TX retries per radio | A live snapshot only. No history, events, temperature or channel utilisation. |
| Legacy controller API (unofficial) | v0.2 | Local view-only admin username and password | Channel utilisation, satisfaction, client counts, uplink link speed, temperature where reported, events and alarms | Undocumented. Fields differ by controller version and can change in any release. |
| SSH to the AP | v0.3 | Device SSH username and password set in the controller | Kernel log, system log, flash usage, full `mca-dump` state | Logs live in RAM and are lost at reboot. Output differs by model and firmware. |

### Integration API collector

Fields below are confirmed against the official OpenAPI document for Network v11.0.97.

| Call | Fields used |
| --- | --- |
| `GET /v1/sites/{siteId}/devices/{deviceId}` | `id`, `macAddress`, `ipAddress`, `name`, `model`, `state`, `supported`, `firmwareVersion`, `firmwareUpdatable`, `adoptedAt`, `provisionedAt`, `features`, `interfaces.radios[]` (`frequencyGHz`, `channel`, `channelWidthMHz`, `wlanStandard`, `txPowerMode`), `uplink` |
| `GET /v1/sites/{siteId}/devices/{deviceId}/statistics/latest` | `uptimeSec`, `cpuUtilizationPct`, `memoryUtilizationPct`, `loadAverage1Min`, `loadAverage5Min`, `loadAverage15Min`, `lastHeartbeatAt`, `nextHeartbeatAt`, `uplink.txRateBps`, `uplink.rxRateBps`, `interfaces.radios[]` (`frequencyGHz`, `txRetriesPct`) |
| `GET /v1/sites/{siteId}/clients` | Count of connected clients per AP, for context |

Rules:

- Call `GET /v1/info` first and store the application version in the audit record.
- Deserialize every field except `id` and `macAddress` as optional. Unknown fields are ignored. A missing field never fails the audit.
- The same API also exposes adopt, remove, restart and port actions. The client must not implement them (see Security).
- Limit concurrency to 8 in-flight requests per controller and retry once on a timeout.

### Legacy controller API collector

This collector is isolated behind a feature flag and its own module, because it will break first.

- UniFi OS consoles: `POST /api/auth/login` with a JSON username and password, keep the session cookie and the `X-CSRF-Token` response header, then `GET /proxy/network/api/s/{site}/stat/device`.
- Self-hosted controllers: `POST /api/login`, then `GET /api/s/{site}/stat/device`, usually on port 8443.
- Fields to read when present: `uptime`, `upgradable`, `satisfaction`, `num_sta`, `general_temperature`, `board_rev`, `uplink.speed`, `uplink.full_duplex`, and per radio from `radio_table_stats`: `cu_total`, `tx_retries`, `satisfaction`, `num_sta`.
- Device events and alarms for the last 30 days, filtered to the AP's MAC, to count disconnects and restarts.

These names come from community references, not from Ubiquiti. Before writing the parser, record the real JSON from a live controller into `fixtures/` and build the types from that.

### SSH collector

The SSH collector runs a fixed list of read-only commands and nothing else.

| Command | Used for |
| --- | --- |
| `info` | Model, firmware, inform status |
| `mca-dump` | Full AP state as JSON: radios, clients, counters |
| `cat /proc/uptime` | Uptime cross-check |
| `cat /proc/meminfo`, `cat /proc/loadavg` | Memory and load cross-check |
| `df` | Flash and overlay usage |
| `dmesg` | Kernel panic, oops, watchdog and radio driver errors |
| `logread` | Reboot reasons, PoE and link messages |

- Each command has a 10-second timeout and a 2 MB output cap.
- Log lines are matched against a pattern list in `refdb/log-patterns.toml` (for example `Kernel panic`, `Oops`, `watchdog`, `BEACON_EVENT_SWBA_SEND_FAILED`). A match is stored with up to two lines of context as evidence.
- Because AP logs do not survive a reboot, log evidence proves a problem but its absence proves nothing. Reboot counting relies on uptime history and controller events instead.

## Data model

The core types live in `auditor-core` and are the contract between collectors, scoring, storage and both front ends. Every measured value is an `Option`, because any collector can be missing.

```rust
pub struct ApIdentity {
    pub mac: MacAddr,               // primary key everywhere
    pub name: Option<String>,
    pub model_raw: Option<String>,  // as reported by the source, if it gave one
    pub model_sku: Option<String>,  // resolved through the reference DB
    pub serial: Option<String>,
    pub ip: Option<IpAddr>,
    pub site: Option<String>,
    pub adopted: bool,
}

pub struct ApSnapshot {
    pub identity: ApIdentity,
    pub collected_at: DateTime<Utc>,
    pub sources: Vec<SourceResult>,      // which collectors ran, and their errors
    pub state: Option<DeviceState>,      // Online, Offline, Updating, ...
    pub controller_supported: Option<bool>,
    pub firmware: Option<FirmwareVersion>,
    pub firmware_updatable: Option<bool>,
    pub adopted_at: Option<DateTime<Utc>>,
    pub uptime_sec: Option<u64>,
    pub cpu_pct: Option<f32>,
    pub mem_pct: Option<f32>,
    pub load_avg: Option<[f32; 3]>,
    pub uplink: Option<Uplink>,          // link speed, duplex, tx/rx rate
    pub radios: Vec<RadioSnapshot>,
    pub temperature_c: Option<f32>,
    pub client_count: Option<u32>,
    pub satisfaction: Option<u8>,
    pub flash_used_pct: Option<f32>,
    pub events: Vec<DeviceEvent>,        // restarts, disconnects (legacy API, added in M8)
    pub log_evidence: Vec<LogMatch>,     // matched lines with context (SSH, added in M11)
}

pub struct RadioSnapshot {
    pub band: Band,                      // Ghz2_4, Ghz5, Ghz6
    pub channel: Option<u16>,
    pub channel_width_mhz: Option<u16>,
    pub tx_retries_pct: Option<f32>,
    pub channel_util_pct: Option<f32>,
    pub client_count: Option<u32>,
    pub satisfaction: Option<u8>,
}

pub struct Uplink {
    pub speed_mbps: Option<u32>,         // negotiated link speed
    pub full_duplex: Option<bool>,
    pub tx_rate_bps: Option<u64>,        // current traffic
    pub rx_rate_bps: Option<u64>,
}

pub struct SourceResult {
    pub source: SourceKind,              // LanDiscovery, IntegrationApi, LegacyApi, Ssh
    pub error: Option<String>,           // None when the collector succeeded
}

pub enum CheckOutcome {
    Pass,
    Finding(Finding),
    NotEvaluated { reason: String },
}

pub struct Finding {
    pub check_id: CheckId,               // "HW-02"
    pub category: Category,              // Hardware, Lifecycle, Performance
    pub severity: Severity,              // Info, Minor, Major, Critical
    pub title: String,
    pub evidence: Vec<String>,           // numbers, dates, quoted log lines
    pub penalty: u8,
    pub rule_out: Vec<RuleOutStep>,      // what to try before replacing
    pub forces: Option<Verdict>,         // override or cap, if any
}

pub struct RuleOutStep {
    pub text: String,
    pub done: bool,                      // marked done by the user
}

pub struct NotEvaluated {
    pub check_id: CheckId,
    pub reason: String,
}

pub struct CategoryScores {              // None: no evaluated check in that category
    pub hardware: Option<u8>,
    pub lifecycle: Option<u8>,
    pub performance: Option<u8>,
}

pub struct ApAssessment {
    pub identity: ApIdentity,
    pub score: Option<u8>,               // 0..=100; None when not online (HW-01)
    pub category_scores: CategoryScores,
    pub verdict: Verdict,                // Keep, Monitor, Replace
    pub confidence: Confidence,          // High, Medium, Low
    pub summary: String,                 // generated sentence (see Explanation)
    pub findings: Vec<Finding>,
    pub not_evaluated: Vec<NotEvaluated>,
}

pub struct Audit {
    pub schema_version: u32,             // 1; raised when the JSON format changes
    pub id: Uuid,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub site: String,
    pub controller_version: Option<String>,
    pub tool_version: String,
    pub refdb_version: String,
    pub assessments: Vec<ApAssessment>,
}
```

All types derive `Serialize` and `Deserialize`. JSON field names are `snake_case` and the JSON export is the serialized `Audit`, so the export format and the storage format cannot drift apart.

Type rules:

- `MacAddr` is six bytes. It reads `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff` in any letter case and is always written in lowercase with colons. Its parse error never repeats the input, so a real address cannot leak into a log.
- `FirmwareVersion` holds the version text exactly as reported. Parsing and ordering arrive in M5, once M3 has shown the real formats.
- `DeviceState` has one variant for each of the ten Integration API `state` values (`ONLINE`, `OFFLINE`, `PENDING_ADOPTION`, `UPDATING`, `GETTING_READY`, `ADOPTING`, `DELETING`, `CONNECTION_INTERRUPTED`, `ISOLATED`, `U5G_INCORRECT_TOPOLOGY`), plus `Other(text)` for any other value, capped at 64 characters. An unknown value never fails an audit.
- `Band` is written as `"2.4"`, `"5"` and `"6"`, in both the reference DB TOML and the JSON export.
- `CheckId` is a closed list of the 23 check ids, written as `"HW-01"` and so on, and read in any letter case.
- Other enum values are written in snake_case, for example `"keep"`, `"monitor"`, `"pending_adoption"`.
- `DeviceEvent` and `LogMatch` are defined in M8 and M11 from real captures. A field added to a stored type later uses `#[serde(default)]`, so older JSON still loads.

### Storage (v0.2)

One SQLite file in the OS application-data directory, with schema migrations numbered from 1.

| Table | Holds |
| --- | --- |
| `audits` | One row per audit: id, times, site, versions, verdict counts |
| `snapshots` | One row per AP per audit: MAC, boot time, the full `ApSnapshot` as JSON |
| `assessments` | One row per AP per audit: score, category scores, verdict, confidence |
| `findings` | One row per finding, keyed to its assessment |
| `rule_outs` | Rule-out steps the user has marked done, per MAC and check |
| `ap_notes` | User-entered install date, purchase date and location per MAC |
| `settings` | Controller URL, pinned certificate fingerprint, threshold overrides |

Boot time is stored as `collected_at - uptime_sec`. Comparing it between audits is how the tool counts reboots without depending on device logs. Secrets are never written to this file.

## Health checks and scoring

Each AP gets a score from 0 to 100 built from three weighted categories, then a verdict from fixed rules. The scoring is deterministic: the same snapshot, history and reference data always give the same result.

Every threshold and penalty below is a default stored in `refdb/scoring.toml`. They are starting values chosen for this spec, not Ubiquiti figures, and should be tuned once real audits exist.

### Score

- Three categories: Hardware (weight 40), Lifecycle (weight 30), Performance (weight 30).
- A category starts at 100. Each finding subtracts its penalty. The floor is 0.
- The total is the weighted mean of the categories that had at least one evaluated check, rounded to the nearest whole number, halves up.
- Confidence is the share of applicable checks that could be evaluated: High at 80% or more, Medium from 50%, Low below 50%.

### Hardware checks

| ID | Check | Source | Default rule | From |
| --- | --- | --- | --- | --- |
| HW-01 | Device not online | Integration `state` | Not `ONLINE`: no score, verdict Monitor | v0.1 |
| HW-02 | Unexplained reboots in 30 days | Boot-time history, controller events | 1 reboot: 10. 2 to 3: 25. 4 or more: 50, Critical | v0.2 |
| HW-03 | Kernel panic, oops or watchdog reset in logs | SSH `dmesg`, `logread` | Any match: 50, Critical | v0.3 |
| HW-04 | Uplink below capability | Legacy `uplink.speed`, `uplink.full_duplex` | Below the model's uplink speed, or half duplex: 25 | v0.2 |
| HW-05 | Radio missing | Integration `interfaces.radios` against the reference DB | A band the model has is absent: 60, Critical | v0.1 |
| HW-06 | High internal temperature | Legacy `general_temperature` | 85 °C or more: 10. 95 °C or more: 25 | v0.2 |
| HW-07 | Memory pressure | Integration `memoryUtilizationPct` | 90% or more: 10 | v0.1 |
| HW-08 | Sustained CPU load | Integration `loadAverage15Min` | 2.0 or more: 10. 4.0 or more: 20 | v0.1 |
| HW-09 | Flash nearly full | SSH `df` | 90% or more: 10 | v0.3 |
| HW-10 | Model advisory | Reference DB | Info, no penalty | v0.1 |

### Lifecycle checks

| ID | Check | Source | Default rule | From |
| --- | --- | --- | --- | --- |
| LC-01 | Ubiquiti lifecycle status | Reference DB | Vintage: 40 and capped at Monitor. Legacy: Replace | v0.1 |
| LC-02 | Firmware behind | Integration `firmwareVersion`, `firmwareUpdatable`, reference DB | Update available: 10. On an older major.minor branch than the latest: 20. The larger applies | v0.1 |
| LC-03 | Wi-Fi generation | Reference DB | Wi-Fi 4: 50. Wi-Fi 5: 25. Wi-Fi 6: 5. Wi-Fi 6E or 7: 0 | v0.1 |
| LC-04 | Model age since launch | Reference DB | 7 to 10 years: 10. Over 10 years: 20 | v0.1 |
| LC-05 | Time deployed | User install date, else `adoptedAt` | 5 to 7 years: 10. 7 years or more: 20 | v0.1 |
| LC-06 | Controller reports the device unsupported | Integration `supported` | `false`: 30 | v0.1 |
| LC-07 | Warranty expired | User purchase date | Info, no penalty | v0.2 |
| LC-08 | Model not in the reference DB | Reference DB | Info. LC-01, LC-03 and LC-04 are not evaluated | v0.1 |

### Performance checks

| ID | Check | Source | Default rule | From |
| --- | --- | --- | --- | --- |
| PF-01 | TX retries, worst radio | Integration `txRetriesPct` | 15% to 25%: 10. Over 25%: 25 | v0.1 |
| PF-02 | Channel utilisation, worst radio | Legacy `cu_total` | 60% to 80%: 10. Over 80%: 20 | v0.2 |
| PF-03 | Low Wi-Fi experience | Legacy `satisfaction` | 60 to 79: 10. Under 60: 20 | v0.2 |
| PF-04 | Outlier against site peers | PF-01 values across the site | Retries of 10% or more and over twice the site median for that band: 20 | v0.1 |
| PF-05 | Client load | Client counts | Info, no penalty | v0.1 |

### Site-level corrections

These run before scoring so that a site problem is not blamed on one AP.

- A reboot is a site event, and not counted by HW-02, when half or more of the site's APs restarted within the same 10 minutes. That pattern is a power cut or a scheduled upgrade.
- A reboot within 15 minutes of a firmware version change is an upgrade and is not counted.
- When every AP on a band has TX retries over 15%, PF-01 findings are downgraded to Info with the note "site-wide RF condition". PF-04 still applies.

### Verdict rules

Apply in order and stop at the first that matches.

1. Not online (HW-01): verdict Monitor, no score, unless LC-01 is Legacy.
2. Lifecycle status Legacy (LC-01): Replace.
3. A Critical hardware finding (HW-02 at 4 or more, HW-03, or HW-05) whose rule-out steps are all marked done: Replace.
4. Score below 50: Replace.
5. Any of the following: Monitor.
   - Score from 50 to 75.
   - A Critical finding whose rule-out steps are not finished, or any hardware finding with a penalty of 25 or more.
   - Wi-Fi 5 or older and deployed for 5 years or more.
   - Lifecycle status Vintage.
   - Confidence Low.
6. Otherwise: Keep.

### Rule-out steps

Community reports show that many "dying AP" symptoms are PoE or firmware problems. A Critical hardware finding therefore carries steps the user must try, and tick off, before the tool will say Replace.

| Check | Steps |
| --- | --- |
| HW-02 | Move the AP to another PoE port or an injector. Replace the patch cable. Stay on one firmware version for 7 days and audit again. |
| HW-03 | Move one firmware release up or down. Audit again after 7 days. |
| HW-04 | Replace the cable. Try another switch port. |
| HW-05 | Confirm the radio is not disabled in the controller. Restart the AP once and audit again. |

In v0.1 there is no stored state, so rule 3 cannot fire and a Critical finding always yields Monitor with its steps listed.

### Explanation

Every assessment carries a generated summary sentence, the findings sorted by penalty, and the checks that were not evaluated with the reason. Example: "Monitor (score 63). 3 unexplained reboots in 30 days; 5 GHz TX retries 27%; Wi-Fi 5 model deployed 5 years; firmware update available. Try another PoE port before replacing."

## Reference database

The reference database is a TOML file that tells the tool what each model is, where it stands in Ubiquiti's lifecycle and what its latest firmware is. It ships inside the binary and can be replaced without a new release.

### Format

```toml
schema_version = 1
updated = "2026-11-28"

[[model]]
sku = "UAP-AC-Pro"
display_name = "UniFi AC Pro"
aliases = ["AC Pro"]                   # other strings a source may report
wifi_generation = 5
bands = ["2.4", "5"]
launched = "2015-09-02"
lifecycle = "supported"                # supported | vintage | legacy
latest_firmware = "6.8.2"
latest_firmware_date = "2026-02-10"
uplink_mbps = 1000
max_power_w = 9.0
operating_temp_c = [-10, 70]
advisories = [
  "Community report: 802.3af/at negotiation failure on aged units. Test on a passive 48 V injector before replacing.",
]
sources = [
  "https://www.ui.com/download/software/uap-ac-pro",
  "https://techspecs.ui.com/unifi/wifi/uap-ac-pro",
  "https://help.ui.com/hc/en-us/articles/1500001268521-Ubiquiti-s-Vintage-and-Legacy-Products",
]
reviewed = "2026-11-28"
```

File rules:

- `schema_version` is 1. A file with another value is rejected with a message that names both versions. Adding, removing or renaming a key requires a `schema_version` bump.
- Required: `schema_version`, `updated`, at least one `[[model]]`, and in each model `sku`, `display_name`, `wifi_generation`, `bands`, `lifecycle` and `reviewed`. Every other model key is optional.
- An unknown key is an error, so a typo cannot silently drop a value.
- Dates are quoted `"YYYY-MM-DD"` strings. `launched` is the date Ubiquiti announced or first sold the model. `reviewed` is the date someone last checked the entry against its `sources`. `updated` is the date the file last changed, and is on or after every `reviewed`.
- `wifi_generation` is 4, 5, 6 or 7. A Wi-Fi 6 model whose `bands` include `"6"` is Wi-Fi 6E (LC-03).
- `bands` lists each band once, from `"2.4"`, `"5"` and `"6"`. `operating_temp_c` is `[minimum, maximum]`.
- `sources` lists the pages that each value and date comes from.
- Every `sku`, `display_name` and alias is unique across the file, compared ignoring letter case and surrounding spaces.

### Seed data

Values were checked against the linked Ubiquiti pages on 28 November 2026 (M1), and must be re-checked before the first release. Every model has the bands 2.4 and 5 GHz.

| SKU | Display name | Wi-Fi | Launched | Lifecycle | Latest firmware | Uplink | Max power | Operating range |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [UAP-AC-Pro](https://www.ui.com/download/software/uap-ac-pro) | UniFi AC Pro | 5 | 2 Sep 2015 | Supported | 6.8.2, 10 Feb 2026 | 1 GbE | 9 W | -10 to 70 °C |
| [UAP-AC-Lite](https://ui.com/download/software/uap-ac-lite) | UniFi AC Lite | 5 | 2 Sep 2015 | Supported | 6.8.2, 10 Feb 2026 | 1 GbE | 6.5 W | -10 to 70 °C |
| [U6-Lite](https://www.ui.com/download/software/u6-lite) | UniFi U6 Lite | 6 | 13 Nov 2020 | Supported | 6.7.57, 3 Sep 2026 | 1 GbE | 12 W | -30 to 60 °C |
| [U7-Lite](https://www.ui.com/download/software/u7-lite) | UniFi U7 Lite | 7 | 27 Feb 2025 | Supported | 8.8.14, 12 Nov 2026 | 2.5 GbE | 13 W | -30 to 40 °C |

Launch dates are Ubiquiti's own, and each one's source is in that model's `sources`:

- AC Pro and AC Lite: the date of the Quick Start Guide and datasheet on the download page. (Press coverage is dated 3 Sep 2015.)
- U6 Lite: general availability in the Ubiquiti store, from an archived store page. Early Access units shipped from May 2020.
- U7 Lite: the announcement on the Ubiquiti blog. The first firmware followed on 3 Mar 2025.

The U6 Lite tech specs page gives 12 W and its 2021 datasheet 13.5 W; the file uses the tech specs value. The U6 Lite's 2.4 GHz radio is Wi-Fi 4; only its 5 GHz radio is Wi-Fi 6.

Lifecycle status comes from Ubiquiti's [Vintage and Legacy Products](https://help.ui.com/hc/en-us/articles/1500001268521-Ubiquiti-s-Vintage-and-Legacy-Products) page. A model that is not on that page is `supported`.

### Model matching

- A source reports a model as free text. Matching trims surrounding spaces, ignores letter case, and compares against `sku`, `display_name` and `aliases`. Names are unique (see File rules), so a match is never ambiguous.
- The alias lists must be filled from real devices: record what the Integration API `model` field, the legacy API and discovery types `0x0C`, `0x14` and `0x15` each report for all four models. Until then the aliases hold only Ubiquiti's own product names. Ubiquiti's firmware download folder `U7PG2` serves both the AC Pro and the AC Lite, so a device code like it must be confirmed on real devices before it becomes an alias.
- No match produces finding LC-08 and the raw string is shown, so the user can report it.

### Updates

1. Bundled copy: compiled into the binary with `include_str!`. Always available offline.
2. Local override (M10): a `models.toml` in the application-data directory wins when its `updated` date is newer. Until M10 the tool uses the bundled copy only.
3. Remote update (v0.3): on request only, download the file and a detached Ed25519 signature from the project's GitHub releases, verify against a public key compiled into the app, then save it as the local override. The tool never fetches anything without the user asking.

Maintaining the data is a manual review each time Ubiquiti ships AP firmware: check the download pages and the lifecycle page, edit the file, set each checked model's `reviewed` date, and set `updated`. `apaudit refdb check` validates the file, prints each model's `reviewed` date and its age, and warns on stderr when the file or an entry is more than 90 days old.

## User interface

The CLI ships first and stays the reference front end; the desktop app presents the same audit with history and a rule-out checklist.

### CLI (v0.1)

| Command | Does |
| --- | --- |
| `apaudit discover` | Probes the LAN on UDP 10001 and prints name, model, platform, IP, MAC, firmware, uptime and factory-default state for each device that answers. Options: `--timeout <SECONDS>` (1 to 30, default 3), `--interface <NAME>` (repeatable). |
| `apaudit sites --controller <url>` | Lists the controller's sites. |
| `apaudit audit --controller <url> --site <name>` | Runs the full pipeline and prints one row per AP: name, model, score, verdict, confidence, top finding. Options: `--json <file>`, `--csv <file>`, `--no-lan`, `--fail-on monitor\|replace`. |
| `apaudit explain <check-id>` | Prints what a check measures, its thresholds and its rule-out steps. |
| `apaudit refdb show` and `apaudit refdb check` | `show` prints every model. `check` validates the data and prints how long ago each entry was reviewed, with a warning on stderr for anything over 90 days. |

- The API key is read from the `UNIFI_API_KEY` environment variable, or prompted for without echo. It is never accepted as a command-line argument.
- Exit code 0 means the command ran. With `--fail-on`, exit code 2 means at least one AP reached that verdict. Exit code 1 is an error, including a mistake on the command line (clap's own code for that, 2, is not used). `--help` and `--version` exit 0. `refdb check` exits 0 when the data is valid, even if stale, and 1 when it is invalid. `discover` exits 0 when the scan ran, even if no device answered, and 1 when no interface can be probed, no interface could start, or an option is wrong.
- Output goes to stdout as a table by default and as JSON with `--format json`. Diagnostics go to stderr.

### Desktop app (v0.2)

| Screen | Shows | Main actions |
| --- | --- | --- |
| Connect | Controller URL, API key, optional legacy login, certificate fingerprint prompt | Test connection, save to keychain |
| Devices | Merged list from the controller and the LAN scan: name, model, IP, firmware, source | Rescan, select APs, start audit |
| Audit progress | One row per AP with the collector currently running and any error | Cancel |
| Results | Counts by verdict, then a sortable table: score, verdict, confidence, top finding | Filter by verdict or model, export |
| AP detail | Score by category, every finding with evidence, checks not evaluated, rule-out checklist, raw snapshot | Tick rule-out steps, set install and purchase dates |
| History | Past audits per site, with verdict changes since the previous audit | Open, compare two audits, delete |
| Settings | Threshold overrides, reference DB version, redaction options | Reset to defaults, import a reference DB file |

- The app is native GPUI, built with GPUI Kit components. There is no web view, HTML UI or JavaScript.
- Devices and Results use the GPUI Kit `DataTable`: sortable and resizable columns, row selection and virtual scrolling. Forms, dialogs, tabs and the light and dark themes come from `gpui-component`.
- Each screen is one GPUI view (an entity that implements `Render`). App-wide state, such as the current site and the last audit, lives in one shared entity.
- Audits run on a `tokio` runtime owned by the app, because `reqwest` and `russh` need tokio and GPUI's own executors are not tokio. A GPUI task started with `cx.spawn` awaits the work, receives progress messages over a channel, and updates the view, so the window never freezes.
- Verdict colours always appear with a text label and an icon, never colour alone. GPUI Kit's built-in AccessKit support gives screen readers the table and form controls.
- The views hold no scoring logic. They render the `Audit` value that `auditor-core` returns, with no serialization step in between.

## Reports and export

Every export is rendered by `auditor-core` from one `Audit` value, so the CLI and the desktop app produce identical files.

| Format | Release | Contents |
| --- | --- | --- |
| JSON | v0.1 | The serialized `Audit`, including findings, evidence and checks not evaluated. Carries `schema_version`. |
| CSV | v0.1 | One row per AP: site, name, model, MAC, IP, firmware, score, three category scores, verdict, confidence, top three findings, audit time. UTF-8 with a header row. |
| HTML | v0.2 | A single self-contained file with inline CSS and no scripts or remote assets. Opens offline and prints cleanly on A4 and Letter. |
| PDF | v0.3 | The HTML report opened in the default browser for Print to PDF. GPUI has no web view to print from, so a built-in PDF writer is deferred. |

The HTML report has four parts:

1. Summary: site, audit date, counts by verdict, tool and reference DB versions.
2. Replacement shortlist: APs with verdict Replace, then Monitor, each with its one-line reason.
3. One block per AP: score by category, findings with evidence, rule-out steps and their status.
4. Method: the check catalogue and thresholds in force, and the statement that thresholds are tool defaults, not Ubiquiti figures.

A redaction option replaces MAC addresses, serials and IP addresses with stable short labels, for reports that leave the organisation.

## Security

The tool is read-only by construction, and credentials never touch disk in plain text. These rules are requirements, not guidelines.

### Read-only

- The HTTP client wrapper in `auditor-collect` exposes `get` and nothing else. The one exception is the legacy API login `POST`, which lives in its own function and is the only non-GET request in the codebase.
- The Integration API offers adopt, remove, restart and port actions. No code path may call them. A test greps the collector sources for other HTTP verbs and fails the build if one appears.
- SSH commands come from a closed `enum` with a fixed string per variant. No function accepts a command as a string.
- The only UDP datagrams the tool sends are the two fixed 4-byte discovery probes, from a closed `enum`, to port 10001 at the broadcast address of a qualifying interface. No function sends caller-supplied bytes.
- The tool never sends `set-inform`, never reboots, never upgrades and never writes configuration.

### Credentials

- Secrets are held in memory in a type that does not print in `Debug` output or logs.
- The desktop app stores them in the OS keychain (Windows Credential Manager, macOS Keychain, Secret Service on Linux). The SQLite file and config files hold no secrets.
- The CLI takes secrets from environment variables or a no-echo prompt, never from arguments.
- The setup guide tells the user to create a dedicated view-only local admin for the legacy API, and to scope the API key to one controller.

### Transport

- TLS certificates are verified by default.
- Most controllers present a self-signed certificate. For those, the tool shows the certificate's SHA-256 fingerprint, asks the user to confirm it once, and pins it for that host. Any later change blocks the connection with a clear warning.
- No credential is sent until the certificate has been verified or matched to its pin. There is no global "accept invalid certificates" switch.
- SSH host keys are pinned the same way on first connection, per AP.

### Network behaviour

- Discovery probes are sent only on interfaces with private (RFC 1918) addresses.
- The tool makes no outbound internet request during an audit. The only internet access is the reference DB update the user triggers.

### Data handling

- Logs record request paths and status codes, never headers, bodies or secrets.
- SSH log evidence is stored as matched lines with two lines of context, not as full logs.
- Inputs from the network (discovery packets, API JSON, SSH output) are untrusted: size-capped, bounds-checked and never interpolated into commands or HTML without escaping. Text from the network has its control characters replaced before it reaches a terminal.

## Tech stack and dependencies

The whole stack is Rust: the network and scoring crates, the CLI, and a native desktop app built on GPUI with GPUI Kit components. Rust was the stated preference, and GPUI keeps the project to one language and one toolchain, with no web view or JavaScript. The trade-off is that the UI is Rust too: Vue skills do not carry over, and GPUI's entity and context model is a second thing to learn alongside Rust.

| Layer | Choice | Why |
| --- | --- | --- |
| Language | Rust, stable toolchain 1.92 or later | Single static binary per OS, strong typing for untrusted input. GPUI Kit needs 1.92 or later |
| Async runtime | `tokio` | Standard runtime; UDP sockets, timers and concurrency limits built in |
| HTTP | `reqwest` with `rustls` | No OpenSSL dependency, so cross-platform builds stay simple |
| JSON and TOML | `serde`, `serde_json`, `toml` | Derive-based parsing with optional fields |
| UDP discovery | `tokio::net::UdpSocket`, hand-written TLV parser | The protocol is tiny; no protocol crate needed |
| Interface list | `if-addrs` | std and tokio cannot list interfaces with their netmasks. Adds one crate on every OS |
| UniFi API client | Hand-written thin client over `reqwest` | Five GET endpoints. Existing Rust UniFi crates are young and unofficial, and a thin client keeps the read-only rule easy to audit |
| SSH (v0.3) | `russh` | Pure Rust and async; host-key checking through its client handler |
| CLI | `clap` with derive, `comfy-table` | Typed arguments, readable tables |
| Errors | `thiserror` in libraries, `anyhow` in binaries | Typed errors where callers branch, simple ones at the top |
| Logging | `tracing`, `tracing-subscriber` | Structured, levelled, works with async |
| Time | `chrono` | Dates for lifecycle maths and audit records. `auditor-core` does not enable chrono's clock features and takes today's date as input; CI lints `auditor-core` on its own, so a clock read there fails to build |
| Audit ids | `uuid` | The `Audit.id` type. `auditor-core` uses only its serde support; the binary that creates audits enables `v4` |
| Secrets | `secrecy`, `keyring` | No accidental printing; OS keychain storage |
| Storage (v0.2) | `rusqlite` with the bundled SQLite | Synchronous and simple, no system library needed |
| Reports | `csv`, `askama` templates | Compile-time checked HTML templates with escaping on by default |
| Desktop UI (v0.2) | [GPUI Kit](https://gpui-kit.com/docs) 0.11 (`gpui-kit` crate, Apache-2.0) | Native, GPU-rendered UI on Zed's GPUI. Includes a virtualised data table, forms, dialogs, tabs, themes and AccessKit accessibility. Runs in Longbridge's production desktop app |
| GPUI itself | Comes through `gpui-kit`, which pins a matching snapshot (`gpui-pre` 0.3.14 in Kit 0.11) | One dependency line; never add or override GPUI separately |
| Async bridge (v0.2) | One app-owned `tokio` runtime; GPUI tasks await its results | GPUI's executors are not tokio, and `reqwest` and `russh` need tokio |
| Packaging (v0.2) | GPUI Kit [packaging guide](https://gpui-kit.com/docs/packaging): `.app` in a `.dmg`, an Inno Setup installer for Windows, `.deb` and `.tar.gz` for Linux | GPUI has no bundler like Tauri's, so each format is built by a release script |

Checked while writing this spec, on 28 November 2026:

- GPUI Kit documentation through Firecrawl and Context7 (`/longbridge/gpui-kit`): version 0.11.0, released 23 November 2026; the `DataTable` with a `TableDelegate`; async work with `cx.spawn` and `background_spawn`; and the note that `reqwest` needs a tokio runtime because GPUI's executors are not one.
- `russh` documentation through Context7: `client::connect`, a `check_server_key` handler for host keys, then `channel_open_session`, `exec` and a `wait` loop for output and exit status.
- UniFi Network API v11.0.97 through Firecrawl: endpoint paths and response fields used above.

The test-only crates named in the Testing section (`proptest`, `wiremock`, `assert_cmd`, `insta`) are approved dev-dependencies, declared once in `[workspace.dependencies]`.

Version numbers are absent except for GPUI Kit, which is still 0.x and may change its API between releases: pin it, and upgrade on purpose. Take the current stable release of each crate when the workspace is created, confirm its API through Context7, and commit `Cargo.lock`.

### Desktop platform requirements

GPUI renders on the GPU, so the desktop app needs more from each machine than the CLI does. Requirements are from the [GPUI Kit installation guide](https://gpui-kit.com/docs/installation).

| Platform | To run the app | To build it |
| --- | --- | --- |
| macOS | macOS 15 or later | Xcode Command Line Tools |
| Windows | Windows 10 or later | Visual Studio 2022 Build Tools with the C++ workload and a Windows SDK, the MSVC Rust toolchain, CMake |
| Linux | A Wayland or X11 session with a working Vulkan driver | On Ubuntu 24.04: `gcc`, `g++`, `clang`, and the fontconfig, Wayland, xkbcommon, X11, OpenSSL, zstd and Vulkan development packages |

The CLI has none of these requirements, so it remains the fallback on older or headless machines. Add the guide's `[profile.dev.package]` overrides to the workspace `Cargo.toml` so debug builds of the app stay responsive.

Deferred: an SNMP collector. UniFi APs expose little over SNMP and no temperature, so it adds a dependency for almost no new signal.

## Testing and acceptance criteria

The scoring engine and the parsers are tested without a network; anything that needs real hardware is tested against recorded fixtures.

| Area | Method |
| --- | --- |
| TLV parser | Unit tests on built and recorded packets (`fixtures/discovery/`). Property tests with `proptest`: random and truncated bytes never panic, and a redacted reply still parses and holds no original MAC or address. |
| UDP scan | Interface selection is a pure function tested on fixed interface lists. The socket loop is tested against a fake device on 127.0.0.1. No test sends to a broadcast address. |
| Checks and scoring | Table-driven unit tests, one per threshold boundary. Golden tests: fixture snapshot in, expected assessment JSON out. |
| API clients | `wiremock` server replaying recorded JSON, including missing fields, unknown fields, paging, 401, 429 and timeouts. |
| SSH collector | Parser tests on recorded command output per model. Connection logic behind a trait with a fake. |
| CLI | `assert_cmd` for exit codes and `insta` snapshots for table, JSON and CSV output. |
| Reports | Snapshot tests. An HTML test asserts that injected markup in an AP name is escaped. |
| UI | GPUI Kit UI integration tests: `#[gpui_kit::test]` opens a headless window, clicks and types through `gpui_kit::test`, and asserts view state and the audit result. Formatting helpers are plain functions with unit tests. |
| CI | GitHub Actions on Linux, Windows and macOS: `cargo fmt --check`, `cargo clippy -- -D warnings` for the workspace and for `auditor-core` alone, `cargo test`, `cargo deny check`. |

### Acceptance scenarios

Each row is a golden test in `fixtures/scenarios/` and must pass before a release is tagged.

| Scenario | Expected |
| --- | --- |
| U7 Lite, online, current firmware, 1 year deployed, TX retries 4% | Keep, score 100 |
| U6 Lite, healthy, deployed 5 years, firmware current | Keep, score 96 |
| UAP-AC-Pro, healthy, deployed 5 years, firmware current | Monitor (Wi-Fi 5 at 5 years), score 84 |
| UAP-AC-Pro, deployed 5 years, 3 unexplained reboots, 5 GHz retries 27%, update available | Monitor, score 63 |
| UAP-AC-Pro, 4 unexplained reboots, rule-out steps not done | Monitor, steps listed |
| Same AP, rule-out steps all done | Replace |
| Any model with lifecycle Legacy | Replace |
| AP offline | Monitor, no score, finding HW-01 only |
| Whole site rebooted within 10 minutes | No HW-02 finding on any AP |
| LAN-only device, not adopted | Monitor, confidence Low |
| Unknown model string | Finding LC-08, lifecycle checks not evaluated |
| Integration API returns a device with only `id` and `macAddress` | Audit completes, confidence Low |

### Release gates

- v0.1: all scenarios that need no history pass; a full audit of a 20-AP site finishes in under 30 seconds on a LAN.
- v0.2: installers build on all three operating systems; no secret appears in the SQLite file, logs or exports (checked by a test that greps for a sentinel value).
- v0.3: SSH collector verified on at least one real unit of each of the four models.

## Milestones

Thirteen milestones, each sized for one working session and each ending with something that runs.

1. **M0 Scaffold.** Cargo workspace, the four crates, licence files, README stub, `CLAUDE.md`, CI workflow with fmt, clippy and test.
2. **M1 Core types and reference DB.** Domain types (except `DeviceEvent` and `LogMatch`), the TOML loader and its validation, seed data for four models, `apaudit refdb show` and `refdb check`.
3. **M2 Discovery.** TLV parser with unit and property tests, the fixture redactor and `discover --dump`, UDP scan on private interfaces, `apaudit discover`.
4. **M3 Fixture capture.** A hidden `apaudit capture` command that saves raw GET responses to `fixtures/` with secrets, MACs and IPs redacted. Run it against the real controller and commit the output.
5. **M4 Integration API client.** The `Collector` trait, GET-only client, paging, optional fields, certificate pinning, `apaudit sites`. Tests replay the M3 fixtures.
6. **M5 Checks and scoring.** `refdb/scoring.toml`, firmware version parsing, the v0.1 checks, category scores, confidence, verdict rules, `apaudit explain`, and the acceptance scenarios that need no history.
7. **M6 Audit command and exports.** `apaudit audit`, table output, JSON and CSV. Tag v0.1.
8. **M7 Store and history.** SQLite schema and migrations, boot-time history, HW-02 and the site-level corrections.
9. **M8 Legacy API collector.** Login, `stat/device`, events, and checks HW-04, HW-06, PF-02 and PF-03. Built only after its fixtures are captured.
10. **M9 Desktop shell.** GPUI Kit app. First a spike: a window with a DataTable filled from a saved audit JSON file. Then the tokio bridge, the Connect, Devices, Audit progress and Results views, keychain storage and the fingerprint prompt.
11. **M10 Desktop detail.** AP detail with the rule-out checklist, History, Settings with the local reference DB override, and the HTML report. Build installers. Tag v0.2.
12. **M11 SSH collector.** `russh` client, command allowlist, host-key pinning, log pattern matching, checks HW-03 and HW-09.
13. **M12 Finish.** Signed reference DB updates, audit comparison, PDF export. Tag v0.3.

## Assumptions to verify

These points are not confirmed by an official source or a real device. Each one is resolved by a capture or a test on the real network, at the milestone shown.

- [x] Adopted APs may not answer UDP 10001 probes. Settled by the M2 hand test (29 November 2026, Windows): the APs adopted by UniFi Network on the probed subnet stayed silent, while 12 UniFi Protect UAP bridges (v1 replies, `0x17` = 1) and the UniFi OS console (v1 and v2 command 9 replies, `0x17` = 0) answered. LAN mode therefore finds unadopted devices only, as intended. (M2)
- [x] Replies arrive unicast at the probe's source port, through the host firewall. Settled by the same hand test: on Windows, with the default 3-second listen, 13 devices answered. (M2)
- [ ] The model string each source reports for the four models, to fill `aliases`. `U7PG2` is a firmware folder shared by the AC Pro and AC Lite, so it may not identify one model. (M3)
- [ ] Seed values re-checked on the linked Ubiquiti pages before the v0.1 tag. First checked on 28 November 2026. (M6)
- [ ] Where the controller's API key is created and whether it can be limited to read access. The tool must behave the same either way. (M3)
- [ ] What `supported: false` means in the Integration API, and whether any of the four models reports it. (M3)
- [ ] The firmware version format in each source, for example `6.8.2` against a longer build string, so comparison is correct. (M3)
- [ ] Legacy API paths, field names and the events endpoint on the installed Network version. All legacy field names in this spec are from community references. (M8)
- [ ] Which of the four models report `general_temperature`, and whether 85 °C and 95 °C are sensible thresholds for them. (M8)
- [ ] Whether `mca-dump`, `dmesg` and `logread` behave the same on U7 Lite 8.x firmware as on the 6.x models. (M11)
- [ ] Whether UniFi Network 11.x still manages the AC models. The research found no official statement. (before upgrading the controller)
- [ ] All scoring thresholds and penalties. Review them after the first three real audits. (after v0.1)
- [ ] Every computer that will run the desktop app meets GPUI's requirements: macOS 15 or later, Windows 10 or later, and a working Vulkan driver on Linux. Machines that do not use the CLI. (before M9)
- [ ] GPUI Kit's `DataTable` and dialogs cover the Results and AP detail screens without custom drawing. The M9 spike settles this. (M9)
- [ ] Current crate and GPUI Kit versions and APIs, through Context7, at the start of each milestone.
