//! Output for `apaudit discover`.
//!
//! Interface selection, the scan and redaction live in
//! `auditor_collect::discovery`. This module runs the scan and turns the
//! report into text.

use std::time::Duration;

use anyhow::Context;
use auditor_collect::discovery::interfaces::{ProbeTarget, list_interfaces, select_targets};
use auditor_collect::discovery::packet::{Redactor, parse_reply};
use auditor_collect::discovery::scan::{MAX_DEVICES, ScanReport, scan};
use auditor_core::discovery::DiscoveredDevice;
use clap::Args;
use comfy_table::{Table, presets};

use crate::Output;

/// Options for `apaudit discover`.
#[derive(Debug, Args)]
pub struct DiscoverArgs {
    /// Seconds to listen for replies, from 1 to 30.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 3,
        value_parser = clap::value_parser!(u64).range(1..=30)
    )]
    pub timeout: u64,
    /// Probe only this interface, by the name the system shows (for example
    /// "Ethernet"). Repeat to name several.
    #[arg(long = "interface", value_name = "NAME")]
    pub interfaces: Vec<String>,
    /// Print each reply as redacted hex, for test fixtures.
    #[arg(long, hide = true)]
    pub dump: bool,
}

/// Probes the LAN and lists the devices that answered.
pub fn discover(args: &DiscoverArgs) -> anyhow::Result<Output> {
    let addresses =
        list_interfaces().context("could not list this computer's network interfaces")?;
    let targets = select_targets(&addresses, &args.interfaces)?;
    let probed = describe_targets(&targets);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not start the network runtime")?;
    let listen = Duration::from_secs(args.timeout);
    let report = runtime.block_on(scan(targets, listen, args.dump));
    finish(&report, args, &probed)
}

/// The output for a finished scan, or an error (exit 1) when no interface
/// could even start.
fn finish(report: &ScanReport, args: &DiscoverArgs, probed: &str) -> anyhow::Result<Output> {
    if report.all_failed() {
        anyhow::bail!(
            "the scan could not run on any interface: {}",
            report.failures.join("; ")
        );
    }
    let text = if args.dump {
        render_dump(report)
    } else {
        render_table(report, probed, args.timeout)
    };
    Ok(Output {
        text,
        warnings: warnings(report),
    })
}

/// "Ethernet (192.168.1.10/24), Wi-Fi (10.0.0.5/24)"
fn describe_targets(targets: &[ProbeTarget]) -> String {
    let parts: Vec<String> = targets
        .iter()
        .map(|t| format!("{} ({}/{})", t.interface, t.address, t.prefix_len))
        .collect();
    parts.join(", ")
}

fn render_table(report: &ScanReport, probed: &str, timeout: u64) -> String {
    let mut lines = vec![
        format!(
            "Probed {} for {}: {probed}.",
            count(report.probed, "interface", "interfaces"),
            count(
                usize::try_from(timeout).unwrap_or(usize::MAX),
                "second",
                "seconds"
            )
        ),
        String::new(),
    ];
    if report.devices.is_empty() {
        lines.push("No device answered.".to_string());
        return lines.join("\n");
    }

    let mut table = Table::new();
    table.load_style(presets::ASCII_FULL_CONDENSED);
    table.set_header(vec![
        "Name",
        "Model",
        "Platform",
        "IP",
        "MAC",
        "Firmware",
        "Uptime",
        "Factory default",
    ]);
    for device in &report.devices {
        table.add_row(vec![
            text(&device.hostname),
            text(&device.model_v2.clone().or(device.model_v1.clone())),
            text(&device.platform),
            device
                .ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "-".to_string()),
            device.mac.to_string(),
            text(&device.firmware.clone().or(device.firmware_short.clone())),
            device
                .uptime_sec
                .map(uptime)
                .unwrap_or_else(|| "-".to_string()),
            factory_default(device),
        ]);
    }
    lines.push(table.to_string());
    lines.push(String::new());
    lines.push(format!(
        "{} answered.",
        count(report.devices.len(), "device", "devices")
    ));
    lines.join("\n")
}

/// Each kept reply, redacted, as one line of hex, with a comment line that
/// says what it is. The developer pastes this output to make fixtures.
fn render_dump(report: &ScanReport) -> String {
    let mut lines = vec![
        "# apaudit discover --dump: each reply as hex, one per line, redacted.".to_string(),
        "# MACs are 00:00:5e:00:53:NN, IP addresses 192.0.2.NN, names and ESSIDs are x."
            .to_string(),
        "# Check that nothing private is left before you share it.".to_string(),
    ];
    // Learn every address first, so each one gets the same label in every
    // reply, even inside a record of an earlier reply.
    let mut redactor = Redactor::new();
    for datagram in &report.replies {
        redactor.learn(datagram);
    }
    let mut number = 0;
    for datagram in &report.replies {
        let Some(redacted) = redactor.redact(datagram) else {
            continue;
        };
        number += 1;
        lines.push(format!("# reply {number}: {}", describe_reply(&redacted)));
        lines.push(hex(&redacted));
    }
    if number == 0 {
        lines.push("# No device answered.".to_string());
    }
    lines.join("\n")
}

/// "protocol v1, model UAP-AC-Pro, platform U7PG2, firmware 6.8.2"
fn describe_reply(datagram: &[u8]) -> String {
    let version = datagram.first().copied().unwrap_or(0);
    let mut parts = vec![format!("protocol v{version}")];
    if let Some(device) = parse_reply(datagram) {
        if let Some(model) = device.model_v2.or(device.model_v1) {
            parts.push(format!("model {model}"));
        }
        if let Some(platform) = device.platform {
            parts.push(format!("platform {platform}"));
        }
        if let Some(firmware) = device.firmware_short.or(device.firmware) {
            parts.push(format!("firmware {firmware}"));
        }
    }
    parts.join(", ")
}

fn warnings(report: &ScanReport) -> Vec<String> {
    let mut warnings = report.failures.clone();
    warnings.extend(report.warnings.iter().cloned());
    if report.over_limit > 0 {
        warnings.push(format!(
            "{} came from devices beyond the limit of {MAX_DEVICES} and were not kept.",
            count(
                usize::try_from(report.over_limit).unwrap_or(usize::MAX),
                "reply",
                "replies"
            )
        ));
    }
    if report.ignored > 0 {
        warnings.push(format!(
            "{} {} not a discovery reply and {} ignored.",
            count(
                usize::try_from(report.ignored).unwrap_or(usize::MAX),
                "datagram",
                "datagrams"
            ),
            if report.ignored == 1 { "was" } else { "were" },
            if report.ignored == 1 { "was" } else { "were" },
        ));
    }
    if report.devices.is_empty() {
        warnings.push(
            "no device answered. If UniFi devices are on this network, check that the firewall \
             lets apaudit receive UDP replies from port 10001. On Windows, allow apaudit on \
             private networks when asked."
                .to_string(),
        );
    }
    warnings
}

fn text(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "-".to_string())
}

fn factory_default(device: &DiscoveredDevice) -> String {
    match device.factory_default {
        Some(true) => "Yes".to_string(),
        Some(false) => "No".to_string(),
        None => "-".to_string(),
    }
}

/// "3d 04:05:06", or "04:05:06" under a day.
fn uptime(seconds: u32) -> String {
    let days = seconds / 86_400;
    let hours = seconds % 86_400 / 3_600;
    let minutes = seconds % 3_600 / 60;
    let secs = seconds % 60;
    if days > 0 {
        format!("{days}d {hours:02}:{minutes:02}:{secs:02}")
    } else {
        format!("{hours:02}:{minutes:02}:{secs:02}")
    }
}

/// "1 device", "3 devices"
fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_core::mac::MacAddr;
    use std::net::Ipv4Addr;

    // Addresses from the documentation ranges only (RFC 7042 and RFC 5737).
    const MAC_A: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0xa1];

    fn device() -> DiscoveredDevice {
        let mut device = DiscoveredDevice::new(MacAddr::new(MAC_A));
        device.ip = Some(Ipv4Addr::new(192, 0, 2, 20));
        device.hostname = Some("hall".to_string());
        device.model_v1 = Some("UAP-AC-Pro".to_string());
        device.platform = Some("U7PG2".to_string());
        device.firmware = Some("6.8.2".to_string());
        device.uptime_sec = Some(3 * 86_400 + 4 * 3_600 + 5 * 60 + 6);
        device.factory_default = Some(false);
        device
    }

    /// A v1 reply with a MAC and a hostname.
    fn reply_bytes() -> Vec<u8> {
        let mut body = vec![0x01, 0x00, 0x06];
        body.extend_from_slice(&MAC_A);
        body.extend_from_slice(&[0x0b, 0x00, 0x04]);
        body.extend_from_slice(b"hall");
        body.extend_from_slice(&[0x0c, 0x00, 0x05]);
        body.extend_from_slice(b"U7PG2");
        let mut packet = vec![0x01, 0x00, 0x00, u8::try_from(body.len()).unwrap()];
        packet.extend(body);
        packet
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_table_lists_each_device() {
        let report = ScanReport {
            devices: vec![device()],
            probed: 1,
            ..ScanReport::default()
        };
        let text = render_table(&report, "Ethernet (192.0.2.50/24)", 3);
        for expected in [
            "Probed 1 interface for 3 seconds: Ethernet (192.0.2.50/24).",
            "| hall ",
            "| UAP-AC-Pro ",
            "| U7PG2 ",
            "| 192.0.2.20 ",
            "| 00:00:5e:00:53:a1 ",
            "| 6.8.2 ",
            "| 3d 04:05:06 ",
            "| No ",
            "1 device answered.",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        assert!(text.is_ascii());
    }

    #[test]
    fn the_v2_model_wins_and_missing_values_show_a_dash() {
        let mut only_mac = DiscoveredDevice::new(MacAddr::new(MAC_A));
        only_mac.model_v1 = Some("v1 name".to_string());
        only_mac.model_v2 = Some("U7P".to_string());
        let report = ScanReport {
            devices: vec![only_mac],
            probed: 2,
            ..ScanReport::default()
        };
        let text = render_table(&report, "a, b", 10);
        assert!(text.contains("Probed 2 interfaces for 10 seconds"));
        assert!(text.contains("| U7P "));
        assert!(!text.contains("v1 name"));
        assert!(text.contains("| - "));
    }

    #[test]
    fn no_answer_says_so_and_hints_at_the_firewall() {
        let report = ScanReport {
            probed: 1,
            ..ScanReport::default()
        };
        assert!(
            render_table(&report, "Ethernet (192.0.2.50/24)", 3).ends_with("No device answered.")
        );
        let warnings = warnings(&report);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("firewall"));
    }

    #[test]
    fn failures_limits_and_noise_become_warnings() {
        let report = ScanReport {
            devices: vec![device()],
            probed: 2,
            failures: vec!["Wi-Fi: could not send the discovery probe".to_string()],
            over_limit: 3,
            ignored: 1,
            ..ScanReport::default()
        };
        let warnings = warnings(&report);
        assert_eq!(warnings.len(), 3);
        assert_eq!(warnings[0], "Wi-Fi: could not send the discovery probe");
        assert!(warnings[1].starts_with("3 replies came from devices beyond the limit of 1024"));
        assert_eq!(
            warnings[2],
            "1 datagram was not a discovery reply and was ignored."
        );
    }

    #[test]
    fn the_dump_is_redacted_hex_that_still_parses() {
        let report = ScanReport {
            devices: vec![device()],
            replies: vec![reply_bytes()],
            probed: 1,
            ..ScanReport::default()
        };
        let text = render_dump(&report);
        assert!(
            !text.contains("00005e0053a1"),
            "the original MAC must not appear"
        );
        assert!(text.contains("# reply 1: protocol v1, platform U7PG2"));
        let line = text.lines().find(|line| !line.starts_with('#')).unwrap();
        let parsed = parse_reply(&unhex(line)).unwrap();
        assert_eq!(parsed.mac.to_string(), "00:00:5e:00:53:01");
        assert_eq!(parsed.hostname.as_deref(), Some("xxxx"));
        assert_eq!(parsed.platform.as_deref(), Some("U7PG2"));
    }

    fn args(dump: bool) -> DiscoverArgs {
        DiscoverArgs {
            timeout: 3,
            interfaces: Vec::new(),
            dump,
        }
    }

    #[test]
    fn a_scan_that_could_not_start_anywhere_is_an_error() {
        let report = ScanReport {
            probed: 2,
            failures: vec![
                "Ethernet: could not open a UDP socket".to_string(),
                "Wi-Fi: could not open a UDP socket".to_string(),
            ],
            ..ScanReport::default()
        };
        let error = finish(&report, &args(false), "Ethernet, Wi-Fi").unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("the scan could not run on any interface")
        );
        assert!(
            error
                .to_string()
                .contains("Wi-Fi: could not open a UDP socket")
        );
    }

    #[test]
    fn a_scan_where_one_interface_worked_is_not_an_error() {
        let report = ScanReport {
            probed: 2,
            failures: vec!["Wi-Fi: could not open a UDP socket".to_string()],
            warnings: vec!["Ethernet: could not receive; stopped".to_string()],
            devices: vec![device()],
            ..ScanReport::default()
        };
        let output = finish(&report, &args(false), "Ethernet, Wi-Fi").unwrap();
        assert!(output.text.contains("1 device answered."));
        assert_eq!(output.warnings.len(), 2);
    }

    #[test]
    fn an_unknown_interface_is_an_error_before_anything_is_sent() {
        let named = DiscoverArgs {
            interfaces: vec!["zz-no-such-interface-zz".to_string()],
            ..args(false)
        };
        let error = discover(&named).unwrap_err().to_string();
        assert!(error.contains("zz-no-such-interface-zz"), "{error}");
    }

    #[test]
    fn the_dump_gives_each_device_its_own_label_and_keeps_it() {
        const MAC_B: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0xb2];
        let mut second = reply_bytes();
        second[7..13].copy_from_slice(&MAC_B);
        let mut first_v2 = reply_bytes();
        first_v2[0] = 0x02;
        first_v2[1] = 0x06;
        let report = ScanReport {
            replies: vec![reply_bytes(), second, first_v2],
            probed: 1,
            ..ScanReport::default()
        };
        let text = render_dump(&report);
        let keys: Vec<String> = text
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| parse_reply(&unhex(line)).unwrap().mac.to_string())
            .collect();
        assert_eq!(
            keys,
            [
                "00:00:5e:00:53:01",
                "00:00:5e:00:53:02",
                "00:00:5e:00:53:01"
            ]
        );
    }

    #[test]
    fn the_dump_hides_an_address_that_only_a_later_reply_declares() {
        const MAC_B: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0xb2];
        // Reply 1 mentions MAC_B only inside an unknown record (type 0x30).
        let mut first = reply_bytes();
        first.extend_from_slice(&[0x30, 0x00, 0x06]);
        first.extend_from_slice(&MAC_B);
        first[3] = u8::try_from(first.len() - 4).unwrap();
        // Reply 2 declares MAC_B as its own MAC.
        let mut second = reply_bytes();
        second[7..13].copy_from_slice(&MAC_B);
        let report = ScanReport {
            replies: vec![first, second],
            probed: 1,
            ..ScanReport::default()
        };
        assert!(!render_dump(&report).contains("00005e0053b2"));
    }

    #[test]
    fn an_empty_dump_says_so() {
        assert!(render_dump(&ScanReport::default()).ends_with("# No device answered."));
    }

    #[test]
    fn formats_uptime_and_counts() {
        assert_eq!(uptime(0), "00:00:00");
        assert_eq!(uptime(3_661), "01:01:01");
        assert_eq!(uptime(90_061), "1d 01:01:01");
        assert_eq!(count(1, "device", "devices"), "1 device");
        assert_eq!(count(0, "device", "devices"), "0 devices");
        assert_eq!(hex(&[0x01, 0xab]), "01ab");
    }
}
