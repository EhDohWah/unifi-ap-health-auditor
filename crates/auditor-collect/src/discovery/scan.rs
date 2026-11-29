//! The LAN scan: probe each target, collect the replies, combine them by MAC.
//!
//! [`scan`] opens one UDP socket per target, sends the two fixed probes, and
//! listens until the deadline. [`ScanState`] does the bookkeeping and
//! [`next_send`] the timing; both are pure, so they are tested without
//! sockets or a clock.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use auditor_core::discovery::DiscoveredDevice;
use auditor_core::mac::MacAddr;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::discovery::interfaces::{ProbeTarget, same_subnet};
use crate::discovery::packet::{Probe, parse_reply, trim_reply};

/// Most devices one scan keeps.
pub const MAX_DEVICES: usize = 1024;
/// Longest listening time a scan accepts.
pub const MAX_LISTEN: Duration = Duration::from_secs(30);
/// Longest reply kept for `--dump`. Real replies are a few hundred bytes.
pub const MAX_KEPT_REPLY_BYTES: usize = 4096;

/// Large enough for any UDP datagram, so Windows never truncates one.
const RECEIVE_BUFFER_BYTES: usize = 65_536;
/// The v2 probe follows the v1 probe after this delay.
const V2_DELAY: Duration = Duration::from_millis(200);
/// Windows Firewall lets unicast replies to a broadcast in for 3 seconds.
const FIREWALL_WINDOW: Duration = Duration::from_secs(3);
/// With a longer listen, the probes are sent again this often.
const RESEND_EVERY: Duration = Duration::from_millis(2500);

/// What a scan found.
#[derive(Debug, Default)]
pub struct ScanReport {
    /// Sorted by IP address, then MAC; devices without an address come last.
    pub devices: Vec<DiscoveredDevice>,
    /// With `keep_replies`: the first v1 and the first v2 reply of each
    /// device, trimmed to their declared length, in the order of `devices`.
    /// Used for fixtures, after redaction.
    pub replies: Vec<Vec<u8>>,
    /// Datagrams that were not discovery replies.
    pub ignored: u32,
    /// Replies from devices beyond [`MAX_DEVICES`], not kept.
    pub over_limit: u32,
    /// How many targets were probed.
    pub probed: usize,
    /// One message per target that could not start (no socket, or the first
    /// probe could not be sent). Messages never contain addresses.
    pub failures: Vec<String>,
    /// One message per target that started but stopped early. Its replies
    /// are kept.
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// Every target failed to start, so the scan did not really run.
    pub fn all_failed(&self) -> bool {
        self.probed > 0 && self.failures.len() >= self.probed
    }
}

/// The replies collected so far. Pure bookkeeping: no sockets, no clock.
#[derive(Debug, Default)]
pub struct ScanState {
    keep_replies: bool,
    devices: HashMap<MacAddr, DiscoveredDevice>,
    /// Keyed by device MAC and header version (1 or 2).
    replies: HashMap<(MacAddr, u8), Vec<u8>>,
    ignored: u32,
    over_limit: u32,
}

impl ScanState {
    /// An empty state. With `keep_replies`, it also keeps raw replies for
    /// `--dump`; otherwise it keeps only the parsed devices.
    pub fn new(keep_replies: bool) -> ScanState {
        ScanState {
            keep_replies,
            ..ScanState::default()
        }
    }

    /// Handles one datagram that arrived on the socket for `target`.
    pub fn add_reply(&mut self, datagram: &[u8], source: SocketAddr, target: &ProbeTarget) {
        let Some(mut device) = parse_reply(datagram) else {
            self.ignored = self.ignored.saturating_add(1);
            return;
        };
        device.ip = primary_ip(&device, source, target);
        let key = device.mac;
        let version = datagram.first().copied().unwrap_or(0);
        let kept = self.insert(device);
        let trimmed = trim_reply(datagram);
        if kept && self.keep_replies && trimmed.len() <= MAX_KEPT_REPLY_BYTES {
            self.replies
                .entry((key, version))
                .or_insert_with(|| trimmed.to_vec());
        }
    }

    /// Combines another socket's results into this one. When a device
    /// answered on several interfaces, single values come from the socket
    /// combined last.
    pub fn absorb(&mut self, other: ScanState) {
        for device in other.devices.into_values() {
            self.insert(device);
        }
        for (key, datagram) in other.replies {
            if self.keep_replies && self.devices.contains_key(&key.0) {
                self.replies.entry(key).or_insert(datagram);
            }
        }
        self.ignored = self.ignored.saturating_add(other.ignored);
        self.over_limit = self.over_limit.saturating_add(other.over_limit);
    }

    /// The final, sorted report.
    pub fn into_report(
        self,
        probed: usize,
        mut failures: Vec<String>,
        mut warnings: Vec<String>,
    ) -> ScanReport {
        let mut devices: Vec<DiscoveredDevice> = self.devices.into_values().collect();
        devices.sort_by_key(|device| (device.ip.is_none(), device.ip, device.mac));

        let mut replies: Vec<((MacAddr, u8), Vec<u8>)> = self.replies.into_iter().collect();
        let position = |mac: &MacAddr| {
            devices
                .iter()
                .position(|device| device.mac == *mac)
                .unwrap_or(usize::MAX)
        };
        replies.sort_by_key(|((mac, version), _)| (position(mac), *version));

        failures.sort();
        warnings.sort();
        ScanReport {
            devices,
            replies: replies.into_iter().map(|(_, datagram)| datagram).collect(),
            ignored: self.ignored,
            over_limit: self.over_limit,
            probed,
            failures,
            warnings,
        }
    }

    /// Adds a new device or merges a repeat. Returns `false` when the device
    /// is new but the scan already holds [`MAX_DEVICES`].
    fn insert(&mut self, device: DiscoveredDevice) -> bool {
        if let Some(existing) = self.devices.get_mut(&device.mac) {
            existing.merge(device);
            return true;
        }
        if self.devices.len() >= MAX_DEVICES {
            self.over_limit = self.over_limit.saturating_add(1);
            return false;
        }
        self.devices.insert(device.mac, device);
        true
    }
}

/// The address to show for a device: the first one it reported inside the
/// receiving interface's subnet, else the first one it reported, else the
/// address its reply came from.
fn primary_ip(
    device: &DiscoveredDevice,
    source: SocketAddr,
    target: &ProbeTarget,
) -> Option<Ipv4Addr> {
    let in_subnet = device
        .ipv4
        .iter()
        .copied()
        .find(|ip| same_subnet(*ip, target.address, target.netmask));
    let from_source = match source {
        SocketAddr::V4(v4) => Some(*v4.ip()),
        SocketAddr::V6(_) => None,
    };
    in_subnet.or(device.ipv4.first().copied()).or(from_source)
}

/// How often to send the probes again. Only a listen longer than the
/// Windows Firewall window needs it.
fn resend_interval(listen: Duration) -> Option<Duration> {
    if listen > FIREWALL_WINDOW {
        Some(RESEND_EVERY)
    } else {
        None
    }
}

/// What to send after `sent`, which went out at `sent_at`. The v2 probe
/// follows v1 after 200 ms; another round starts `resend` after the last v1,
/// but only if its v2 also fits before the deadline.
pub fn next_send(
    sent: Probe,
    sent_at: Instant,
    round_start: Instant,
    resend: Option<Duration>,
    deadline: Instant,
) -> Option<(Instant, Probe)> {
    match sent {
        Probe::V1 => {
            let at = sent_at + V2_DELAY;
            (at < deadline).then_some((at, Probe::V2))
        }
        Probe::V2 => {
            let at = round_start + resend?;
            (at + V2_DELAY < deadline).then_some((at, Probe::V1))
        }
    }
}

/// Probes every target at the same time and listens for `listen`, at most
/// [`MAX_LISTEN`]. With `keep_replies`, the report also holds the raw
/// replies for `--dump`.
pub async fn scan(targets: Vec<ProbeTarget>, listen: Duration, keep_replies: bool) -> ScanReport {
    let listen = listen.min(MAX_LISTEN);
    scan_with(targets, listen, resend_interval(listen), keep_replies).await
}

async fn scan_with(
    targets: Vec<ProbeTarget>,
    listen: Duration,
    resend: Option<Duration>,
    keep_replies: bool,
) -> ScanReport {
    let probed = targets.len();
    let mut tasks = JoinSet::new();
    for target in targets {
        tasks.spawn(probe_target(target, listen, resend, keep_replies));
    }
    let mut total = ScanState::new(keep_replies);
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(outcome) => {
                total.absorb(outcome.state);
                failures.extend(outcome.failure);
                warnings.extend(outcome.warning);
            }
            Err(error) => failures.push(format!("a probe task stopped: {error}")),
        }
    }
    total.into_report(probed, failures, warnings)
}

/// What one target produced.
struct TargetOutcome {
    state: ScanState,
    /// The target could not start.
    failure: Option<String>,
    /// The target started, then stopped sending or receiving early.
    warning: Option<String>,
}

/// Probes one target and listens until the deadline.
async fn probe_target(
    target: ProbeTarget,
    listen: Duration,
    resend: Option<Duration>,
    keep_replies: bool,
) -> TargetOutcome {
    let mut outcome = TargetOutcome {
        state: ScanState::new(keep_replies),
        failure: None,
        warning: None,
    };
    let name = target.interface.clone();
    let socket = match open_socket(&target).await {
        Ok(socket) => socket,
        Err(error) => {
            outcome.failure = Some(format!("{name}: {error}"));
            return outcome;
        }
    };

    let start = Instant::now();
    let deadline = start + listen;
    let mut round_start = start;
    let mut planned = Some((start, Probe::V1));
    let mut started = false;
    let mut buffer = vec![0u8; RECEIVE_BUFFER_BYTES];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        // Send a probe that is due, then plan the next one.
        if let Some((at, probe)) = planned
            && now >= at
        {
            if let Err(error) = send_probe(&socket, probe, target.destination).await {
                if started {
                    // Keep listening: replies to earlier probes still count.
                    outcome.warning = Some(format!("{name}: {error}; stopped sending probes"));
                    planned = None;
                    continue;
                }
                outcome.failure = Some(format!("{name}: {error}"));
                return outcome;
            }
            started = true;
            if probe == Probe::V1 {
                round_start = at;
            }
            planned = next_send(probe, at, round_start, resend, deadline);
            continue;
        }
        // Receive until the next probe is due or the deadline passes.
        let wake = planned.map_or(deadline, |(at, _)| at.min(deadline));
        match timeout_at(wake, socket.recv_from(&mut buffer)).await {
            Err(_elapsed) => {}
            Ok(Ok((length, source))) => {
                let datagram = buffer.get(..length).unwrap_or(&[]);
                outcome.state.add_reply(datagram, source, &target);
            }
            Ok(Err(error)) if is_harmless(&error) => {}
            Ok(Err(error)) => {
                outcome.warning = Some(format!("{name}: could not receive: {error}"));
                break;
            }
        }
    }
    outcome
}

/// A socket bound to the target's address, allowed to broadcast.
async fn open_socket(target: &ProbeTarget) -> Result<UdpSocket, String> {
    let socket = UdpSocket::bind(SocketAddrV4::new(target.address, 0))
        .await
        .map_err(|error| format!("could not open a UDP socket: {error}"))?;
    socket
        .set_broadcast(true)
        .map_err(|error| format!("could not allow broadcast: {error}"))?;
    Ok(socket)
}

async fn send_probe(
    socket: &UdpSocket,
    probe: Probe,
    destination: SocketAddrV4,
) -> Result<(), String> {
    match socket.send_to(&probe.bytes(), destination).await {
        Ok(_) => Ok(()),
        Err(error) if is_harmless(&error) => Ok(()),
        Err(error) => Err(format!("could not send the discovery probe: {error}")),
    }
}

/// Errors that say nothing about this scan. Windows reports an earlier ICMP
/// "port unreachable" as a connection reset on the next receive.
fn is_harmless(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Addresses from the documentation ranges (RFC 7042 and RFC 5737), and
    // loopback for the socket tests.
    const MAC_A: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x01];
    const MAC_B: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x02];

    /// A reply with a MAC, optional MAC+IPv4 pairs, optional filler (an
    /// unknown record) and a hostname.
    fn reply_with(
        version: u8,
        mac: [u8; 6],
        ips: &[[u8; 4]],
        filler: usize,
        hostname: &[u8],
    ) -> Vec<u8> {
        let command = if version == 2 { 0x06 } else { 0x00 };
        let mut body = vec![0x01, 0x00, 0x06];
        body.extend_from_slice(&mac);
        for ip in ips {
            body.extend_from_slice(&[0x02, 0x00, 0x0a]);
            body.extend_from_slice(&mac);
            body.extend_from_slice(ip);
        }
        if filler > 0 {
            body.push(0x30);
            body.extend_from_slice(&u16::try_from(filler).unwrap().to_be_bytes());
            body.extend(std::iter::repeat_n(0x7a, filler));
        }
        body.push(0x0b);
        body.extend_from_slice(&u16::try_from(hostname.len()).unwrap().to_be_bytes());
        body.extend_from_slice(hostname);
        let mut packet = vec![version, command];
        packet.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        packet.extend(body);
        packet
    }

    fn reply(version: u8, mac: [u8; 6], ips: &[[u8; 4]], hostname: &[u8]) -> Vec<u8> {
        reply_with(version, mac, ips, 0, hostname)
    }

    fn target(address: [u8; 4], prefix: u32, destination: SocketAddrV4) -> ProbeTarget {
        ProbeTarget {
            interface: "test".to_string(),
            address: Ipv4Addr::from(address),
            netmask: Ipv4Addr::from(u32::MAX.checked_shl(32 - prefix).unwrap_or(0)),
            prefix_len: u8::try_from(prefix).unwrap(),
            destination,
        }
    }

    /// A target for the bookkeeping tests. Nothing is ever sent to it.
    fn lan_target() -> ProbeTarget {
        target(
            [192, 0, 2, 50],
            24,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
        )
    }

    fn source(address: [u8; 4]) -> SocketAddr {
        SocketAddr::from((address, 10001))
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    // --- Bookkeeping

    #[test]
    fn datagrams_that_are_not_replies_are_counted_and_dropped() {
        let mut state = ScanState::new(true);
        state.add_reply(b"hello", source([192, 0, 2, 9]), &lan_target());
        state.add_reply(&Probe::V1.bytes(), source([192, 0, 2, 9]), &lan_target());
        let report = state.into_report(1, Vec::new(), Vec::new());
        assert_eq!(report.ignored, 2);
        assert!(report.devices.is_empty());
        assert!(report.replies.is_empty());
    }

    #[test]
    fn repeat_replies_from_one_mac_become_one_device() {
        let mut state = ScanState::new(true);
        let from = source([192, 0, 2, 9]);
        state.add_reply(&reply(1, MAC_A, &[], b"hall"), from, &lan_target());
        state.add_reply(&reply(1, MAC_A, &[], b"hall"), from, &lan_target());
        state.add_reply(&reply(2, MAC_A, &[], b"hall-2"), from, &lan_target());
        let report = state.into_report(1, Vec::new(), Vec::new());
        assert_eq!(report.devices.len(), 1);
        assert_eq!(report.devices[0].hostname.as_deref(), Some("hall-2"));
        // The first v1 reply and the first v2 reply are kept, in that order.
        assert_eq!(report.replies.len(), 2);
        assert_eq!(report.replies[0][0], 1);
        assert_eq!(report.replies[1][0], 2);
    }

    #[test]
    fn replies_are_kept_only_when_asked_and_only_up_to_their_declared_length() {
        let from = source([192, 0, 2, 9]);
        let mut without = ScanState::new(false);
        without.add_reply(&reply(1, MAC_A, &[], b"hall"), from, &lan_target());
        assert!(
            without
                .into_report(1, Vec::new(), Vec::new())
                .replies
                .is_empty()
        );

        let mut with = ScanState::new(true);
        let mut padded = reply(1, MAC_A, &[], b"hall");
        let real_length = padded.len();
        padded.extend_from_slice(&[0xee; 50]);
        with.add_reply(&padded, from, &lan_target());
        // Too big to keep, though its device still counts.
        with.add_reply(
            &reply_with(2, MAC_A, &[], 5000, b"hall"),
            from,
            &lan_target(),
        );
        let report = with.into_report(1, Vec::new(), Vec::new());
        assert_eq!(report.replies.len(), 1);
        assert_eq!(report.replies[0].len(), real_length);
        assert_eq!(report.devices.len(), 1);
    }

    #[test]
    fn the_shown_address_is_the_one_in_the_receiving_subnet() {
        let mut state = ScanState::default();
        let ips = [[198, 51, 100, 7], [192, 0, 2, 20]];
        state.add_reply(
            &reply(1, MAC_A, &ips, b"a"),
            source([192, 0, 2, 9]),
            &lan_target(),
        );
        let report = state.into_report(1, Vec::new(), Vec::new());
        assert_eq!(report.devices[0].ip, Some(Ipv4Addr::new(192, 0, 2, 20)));
    }

    #[test]
    fn without_an_address_in_the_subnet_the_first_reported_one_is_shown() {
        let mut state = ScanState::default();
        let ips = [[198, 51, 100, 7], [198, 51, 100, 8]];
        state.add_reply(
            &reply(1, MAC_A, &ips, b"a"),
            source([192, 0, 2, 9]),
            &lan_target(),
        );
        let report = state.into_report(1, Vec::new(), Vec::new());
        assert_eq!(report.devices[0].ip, Some(Ipv4Addr::new(198, 51, 100, 7)));
    }

    #[test]
    fn without_any_reported_address_the_sender_is_shown() {
        let mut state = ScanState::default();
        state.add_reply(
            &reply(1, MAC_A, &[], b"a"),
            source([192, 0, 2, 9]),
            &lan_target(),
        );
        let report = state.into_report(1, Vec::new(), Vec::new());
        assert_eq!(report.devices[0].ip, Some(Ipv4Addr::new(192, 0, 2, 9)));
    }

    #[test]
    fn devices_are_sorted_by_address() {
        let mut state = ScanState::new(true);
        let a = reply(1, MAC_A, &[[192, 0, 2, 30]], b"a");
        let b = reply(1, MAC_B, &[[192, 0, 2, 4]], b"b");
        state.add_reply(&a, source([192, 0, 2, 30]), &lan_target());
        state.add_reply(&b, source([192, 0, 2, 4]), &lan_target());
        let report = state.into_report(1, Vec::new(), Vec::new());
        let ips: Vec<Option<Ipv4Addr>> = report.devices.iter().map(|d| d.ip).collect();
        assert_eq!(
            ips,
            [
                Some(Ipv4Addr::new(192, 0, 2, 4)),
                Some(Ipv4Addr::new(192, 0, 2, 30))
            ]
        );
        assert_eq!(report.replies, [b, a]);
    }

    /// Locally administered MACs (02:...), which no hardware ships with: the
    /// RFC 7042 documentation block has only 256 values, and this needs more.
    fn local_mac(n: usize) -> [u8; 6] {
        let [.., high, low] = u32::try_from(n).unwrap().to_be_bytes();
        [0x02, 0x00, 0x00, 0x00, high, low]
    }

    #[test]
    fn a_scan_keeps_at_most_the_device_limit_and_no_replies_beyond_it() {
        let mut state = ScanState::new(true);
        for n in 0..(MAX_DEVICES + 5) {
            let datagram = reply(1, local_mac(n), &[], b"x");
            state.add_reply(&datagram, source([192, 0, 2, 9]), &lan_target());
        }
        let report = state.into_report(1, Vec::new(), Vec::new());
        assert_eq!(report.devices.len(), MAX_DEVICES);
        assert_eq!(report.replies.len(), MAX_DEVICES);
        assert_eq!(report.over_limit, 5);
    }

    #[test]
    fn absorbing_at_the_limit_adds_neither_devices_nor_replies() {
        let from = source([192, 0, 2, 9]);
        let mut full = ScanState::new(true);
        for n in 0..MAX_DEVICES {
            full.add_reply(&reply(1, local_mac(n), &[], b"x"), from, &lan_target());
        }
        let mut more = ScanState::new(true);
        more.add_reply(&reply(1, MAC_A, &[], b"new"), from, &lan_target());
        full.absorb(more);
        let report = full.into_report(2, Vec::new(), Vec::new());
        assert_eq!(report.devices.len(), MAX_DEVICES);
        assert_eq!(report.replies.len(), MAX_DEVICES);
        assert_eq!(report.over_limit, 1);
    }

    #[test]
    fn results_from_two_sockets_are_combined() {
        let from = source([192, 0, 2, 9]);
        let mut first = ScanState::new(true);
        first.add_reply(&reply(1, MAC_A, &[], b"hall"), from, &lan_target());
        first.add_reply(b"noise", from, &lan_target());
        let mut second = ScanState::new(true);
        second.add_reply(&reply(2, MAC_A, &[], b"hall"), from, &lan_target());
        second.add_reply(&reply(1, MAC_B, &[], b"lobby"), from, &lan_target());
        first.absorb(second);
        let report = first.into_report(2, Vec::new(), Vec::new());
        assert_eq!(report.devices.len(), 2);
        assert_eq!(report.replies.len(), 3);
        assert_eq!(report.ignored, 1);
    }

    #[test]
    fn all_failed_counts_only_targets_that_never_started() {
        let mut report = ScanReport {
            probed: 2,
            failures: vec!["a".to_string()],
            warnings: vec!["b stopped early".to_string()],
            ..ScanReport::default()
        };
        assert!(!report.all_failed());
        report.failures.push("b".to_string());
        assert!(report.all_failed());
        assert!(!ScanReport::default().all_failed());
    }

    // --- Timing

    #[test]
    fn probes_are_resent_only_for_listens_longer_than_the_firewall_window() {
        assert_eq!(resend_interval(Duration::from_secs(3)), None);
        assert_eq!(resend_interval(Duration::from_secs(4)), Some(RESEND_EVERY));
    }

    #[test]
    fn v2_follows_v1_after_200_ms_and_only_before_the_deadline() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(3);
        assert_eq!(
            next_send(Probe::V1, start, start, None, deadline),
            Some((start + V2_DELAY, Probe::V2))
        );
        let late = deadline - Duration::from_millis(100);
        assert_eq!(next_send(Probe::V1, late, late, None, deadline), None);
    }

    #[test]
    fn a_new_round_starts_only_if_both_probes_fit() {
        let start = Instant::now();
        let every = Some(RESEND_EVERY);
        let v2_at = start + V2_DELAY;
        let long = start + Duration::from_secs(10);
        assert_eq!(
            next_send(Probe::V2, v2_at, start, every, long),
            Some((start + RESEND_EVERY, Probe::V1))
        );
        assert_eq!(next_send(Probe::V2, v2_at, start, None, long), None);
        // A round at 2.5 s whose v2 (at 2.7 s) would miss a 2.6 s deadline.
        let short = start + Duration::from_millis(2600);
        assert_eq!(next_send(Probe::V2, v2_at, start, every, short), None);
    }

    // --- Sockets, against a fake device on 127.0.0.1. Nothing is broadcast.

    /// A fake device: answers every datagram with `answer`, and returns
    /// everything it received during `window`. It never waits longer, so a
    /// lost probe makes a test fail instead of hang.
    async fn fake_device(
        window: Duration,
        answer: Vec<u8>,
    ) -> (SocketAddrV4, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
            panic!("expected IPv4");
        };
        let handle = tokio::spawn(async move {
            let until = Instant::now() + window;
            let mut received = Vec::new();
            let mut buffer = [0u8; 64];
            while let Ok(Ok((length, from))) =
                timeout_at(until, socket.recv_from(&mut buffer)).await
            {
                received.push(buffer[..length].to_vec());
                let _ = socket.send_to(&answer, from).await;
            }
            received
        });
        (address, handle)
    }

    fn probe_bytes(probes: &[Probe]) -> Vec<Vec<u8>> {
        probes.iter().map(|probe| probe.bytes().to_vec()).collect()
    }

    #[test]
    fn a_scan_sends_both_probes_once_and_reads_the_replies() {
        runtime().block_on(async {
            let answer = reply(1, MAC_A, &[[127, 0, 0, 1]], b"fake-ap");
            let (device, received) = fake_device(Duration::from_millis(1500), answer).await;
            let localhost = target([127, 0, 0, 1], 8, device);
            let report = scan(vec![localhost], Duration::from_millis(700), false).await;

            assert_eq!(
                received.await.unwrap(),
                probe_bytes(&[Probe::V1, Probe::V2])
            );
            assert!(report.failures.is_empty(), "{:?}", report.failures);
            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            assert_eq!(report.probed, 1);
            assert_eq!(report.devices.len(), 1);
            let found = &report.devices[0];
            assert_eq!(found.mac, MacAddr::new(MAC_A));
            assert_eq!(found.hostname.as_deref(), Some("fake-ap"));
            assert_eq!(found.ip, Some(Ipv4Addr::LOCALHOST));
            assert!(
                report.replies.is_empty(),
                "replies are kept only for --dump"
            );
        });
    }

    #[test]
    fn a_long_listen_sends_whole_probe_rounds_again() {
        runtime().block_on(async {
            let (device, received) =
                fake_device(Duration::from_millis(1500), reply(1, MAC_A, &[], b"x")).await;
            let short_resend = Some(Duration::from_millis(300));
            let localhost = target([127, 0, 0, 1], 8, device);
            let report = scan_with(
                vec![localhost],
                Duration::from_millis(900),
                short_resend,
                true,
            )
            .await;
            let probes = received.await.unwrap();
            assert!(probes.len() >= 4, "at least two rounds: {}", probes.len());
            assert_eq!(probes.len() % 2, 0, "rounds are whole");
            for pair in probes.chunks(2) {
                assert_eq!(pair, probe_bytes(&[Probe::V1, Probe::V2]));
            }
            assert_eq!(report.devices.len(), 1);
            assert_eq!(report.replies.len(), 1);
        });
    }

    #[test]
    fn a_reply_larger_than_an_ethernet_frame_is_read_whole() {
        runtime().block_on(async {
            let answer = reply_with(1, MAC_A, &[], 3000, b"big-ap");
            let (device, received) = fake_device(Duration::from_millis(1500), answer).await;
            let localhost = target([127, 0, 0, 1], 8, device);
            let report = scan(vec![localhost], Duration::from_millis(500), false).await;
            received.await.unwrap();
            assert_eq!(report.devices.len(), 1);
            assert_eq!(report.devices[0].hostname.as_deref(), Some("big-ap"));
        });
    }

    #[test]
    fn a_target_that_cannot_start_becomes_a_message_not_a_crash() {
        runtime().block_on(async {
            // The bind should fail: 192.0.2.1 is a documentation address. The
            // destination is loopback, so even if the bind ever succeeded,
            // nothing would leave this computer.
            let unusable = target(
                [192, 0, 2, 1],
                24,
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
            );
            let report = scan(vec![unusable], Duration::from_millis(100), false).await;
            assert_eq!(report.failures.len(), 1, "{:?}", report.failures);
            assert!(report.failures[0].starts_with("test: could not open a UDP socket"));
            assert!(
                !report.failures[0].contains("192.0.2"),
                "no addresses in messages"
            );
            assert!(report.all_failed());
        });
    }
}
