# UniFi AP Health Auditor

Cross-platform desktop and CLI tool that discovers UniFi access points, audits their hardware, firmware and Wi-Fi health, and gives each AP a keep, monitor or replace verdict with the evidence behind it. Built in Rust, with a native GPUI desktop app.

> **Status:** planning. The specification is complete; the code starts at milestone M0.

## Why

Ubiquiti publishes no service life for UniFi access points. Existing tools such as UniFi Network, unpoller with Grafana, LibreNMS and Zabbix monitor devices, but none of them say whether an AP should stay in service. This tool reads the same signals, scores each AP, and explains its verdict.

## What it does

- Finds every UniFi AP through the controller's official API and a LAN scan on UDP 10001.
- Collects hardware, lifecycle and Wi-Fi performance signals without changing anything on the network.
- Scores each AP from 0 to 100 and gives a **Keep**, **Monitor** or **Replace** verdict, listing every finding with its evidence.
- Tells a hardware fault apart from a PoE or firmware problem, and lists the checks to try before recommending replacement.
- Exports results as CSV, JSON and a printable HTML report.

First target models: UAP-AC-Pro, UAP-AC-Lite, U6 Lite and U7 Lite.

## Planned releases

| Release | Adds |
| --- | --- |
| v0.1 | `apaudit` CLI: discovery, Integration API collector, scoring, CSV and JSON export |
| v0.2 | Native GPUI desktop app built with GPUI Kit, audit history, legacy controller API, HTML report |
| v0.3 | SSH collector for logs and crash evidence, audit comparison, signed reference data updates |

## Safety

The tool is read-only by design. It sends only HTTP GET requests (plus one login request for the legacy API), runs only a fixed list of read-only SSH commands, and never adopts, reboots, upgrades or reconfigures a device. Credentials are kept in the OS keychain, never in files.

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md): the implementation specification and source of truth
- [`docs/PROMPT.md`](docs/PROMPT.md): prompts for building the project with Claude Code
- [`CLAUDE.md`](CLAUDE.md): working rules for Claude Code in this repository

## Licence

Dual-licensed under MIT OR Apache-2.0. The licence files are added in milestone M0.

## Disclaimer

This is an independent project. It is not affiliated with or endorsed by Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.
