//! The Ubiquiti discovery protocol on UDP port 10001: the two probes, the
//! reply parser, and the redactor that makes replies safe to keep as fixtures.
//!
//! The protocol is unofficial, so every reply is untrusted. The parser checks
//! every length, takes values with slice patterns and `split_at_checked`
//! instead of indexing, and never panics. Layout facts come from the nmap
//! `ubiquiti-discovery` script, galiehneh/ubnt-discovery and Wireshark's UBDP
//! dissector (see docs/SPEC.md, "LAN mode"); no code was copied.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::ops::Range;

use auditor_core::discovery::{
    DiscoveredDevice, MAX_IPV4, MAX_MACS, MAX_UNKNOWN_TLV_BYTES, MAX_UNKNOWN_TLVS,
};
use auditor_core::mac::MacAddr;

/// The UDP port devices listen on.
pub const DISCOVERY_PORT: u16 = 10001;

/// Longest text kept from one TLV, in characters.
pub const MAX_TEXT_CHARS: usize = 256;

/// The only datagrams this tool ever sends. No function sends anything else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// Version 1, command 0, no payload.
    V1,
    /// Version 2, command 8, no payload.
    V2,
}

impl Probe {
    /// The four bytes of the probe.
    pub fn bytes(self) -> [u8; 4] {
        match self {
            Probe::V1 => [0x01, 0x00, 0x00, 0x00],
            Probe::V2 => [0x02, 0x08, 0x00, 0x00],
        }
    }
}

// TLV types this version decodes. Anything else is kept as an unknown record.
const TLV_MAC: u8 = 0x01;
const TLV_MAC_IP: u8 = 0x02;
const TLV_FIRMWARE: u8 = 0x03;
const TLV_IP: u8 = 0x04;
const TLV_MAC_2: u8 = 0x05;
const TLV_UPTIME: u8 = 0x0A;
const TLV_HOSTNAME: u8 = 0x0B;
const TLV_PLATFORM: u8 = 0x0C;
const TLV_ESSID: u8 = 0x0D;
const TLV_OTHER_MAC: u8 = 0x13;
const TLV_MODEL_V1: u8 = 0x14;
const TLV_MODEL_V2: u8 = 0x15;
const TLV_FIRMWARE_SHORT: u8 = 0x16;
const TLV_FACTORY_DEFAULT: u8 = 0x17;

// A TLV type the parser does not decode but the redactor blanks as a name.
const TLV_USERNAME: u8 = 0x06;

/// The header: version, command, 2-byte big-endian payload length.
const HEADER_LEN: usize = 4;
/// A TLV record's own header: type, 2-byte big-endian value length.
const TLV_HEADER_LEN: usize = 3;

/// Reads one reply datagram. Returns `None` when it is not a discovery reply
/// or names no MAC address.
pub fn parse_reply(datagram: &[u8]) -> Option<DiscoveredDevice> {
    let mut rest = tlv_area(datagram)?;
    let mut fields = Fields::default();
    while let Some((tlv_type, value, after)) = next_tlv(rest) {
        fields.apply(tlv_type, value);
        rest = after;
    }
    fields.into_device()
}

/// The header and the declared payload of a reply: the bytes the parser can
/// read. Bytes after the declared payload length are dropped.
pub fn trim_reply(datagram: &[u8]) -> &[u8] {
    match tlv_area(datagram) {
        Some(area) => datagram.get(..HEADER_LEN + area.len()).unwrap_or(datagram),
        None => datagram,
    }
}

/// Turns untrusted bytes into safe text: lossy UTF-8, no NUL bytes, trimmed,
/// control characters (such as terminal escapes) replaced, at most
/// [`MAX_TEXT_CHARS`] characters. Empty text counts as absent.
pub fn clean_text(bytes: &[u8]) -> Option<String> {
    let decoded = String::from_utf8_lossy(bytes);
    let without_nul: String = decoded.chars().filter(|c| *c != '\0').collect();
    let safe: String = without_nul
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .take(MAX_TEXT_CHARS)
        .collect();
    if safe.is_empty() { None } else { Some(safe) }
}

/// The TLV records of a reply, or `None` if the header is not a reply header.
///
/// The records end at the declared payload length, or at the end of the
/// datagram if that comes first.
fn tlv_area(datagram: &[u8]) -> Option<&[u8]> {
    let [version, command, len_high, len_low, body @ ..] = datagram else {
        return None;
    };
    if !is_reply_header(*version, *command) {
        return None;
    }
    let declared = usize::from(u16::from_be_bytes([*len_high, *len_low]));
    Some(body.get(..declared).unwrap_or(body))
}

/// The version and command pairs that real replies use. Our own probes
/// (1/0 with no payload, 2/8) never parse as a device: 1/0 needs a MAC and
/// 2/8 is not listed.
fn is_reply_header(version: u8, command: u8) -> bool {
    matches!(
        (version, command),
        (1, 0x00) | (2, 0x06) | (2, 0x09) | (2, 0x0b)
    )
}

/// Splits off the next TLV record: its type, its value, and what follows.
/// Returns `None` at the end, or when a record claims more bytes than remain.
fn next_tlv(rest: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let [tlv_type, len_high, len_low, tail @ ..] = rest else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([*len_high, *len_low]));
    let (value, after) = tail.split_at_checked(len)?;
    Some((*tlv_type, value, after))
}

/// What one reply carried, before the key MAC is known.
#[derive(Default)]
struct Fields {
    mac: Option<MacAddr>,
    pair_macs: Vec<MacAddr>,
    other_mac: Option<MacAddr>,
    mac_2: Option<MacAddr>,
    ipv4: Vec<Ipv4Addr>,
    firmware: Option<String>,
    firmware_short: Option<String>,
    uptime_sec: Option<u32>,
    hostname: Option<String>,
    platform: Option<String>,
    essid: Option<String>,
    model_v1: Option<String>,
    model_v2: Option<String>,
    factory_default: Option<bool>,
    unknown: Vec<(u8, Vec<u8>)>,
}

impl Fields {
    /// Decodes one record. A known type with an unexpected length is kept as
    /// an unknown record instead.
    fn apply(&mut self, tlv_type: u8, value: &[u8]) {
        match (tlv_type, value) {
            (TLV_MAC, &[a, b, c, d, e, f]) => self.mac = Some(MacAddr::new([a, b, c, d, e, f])),
            (TLV_MAC_IP | TLV_IP, &[a, b, c, d, e, f, i0, i1, i2, i3]) => {
                self.add_pair_mac(MacAddr::new([a, b, c, d, e, f]));
                self.add_ipv4(Ipv4Addr::new(i0, i1, i2, i3));
            }
            (TLV_MAC_IP | TLV_IP, &[i0, i1, i2, i3]) => {
                self.add_ipv4(Ipv4Addr::new(i0, i1, i2, i3));
            }
            (TLV_MAC_2, &[a, b, c, d, e, f]) => self.mac_2 = Some(MacAddr::new([a, b, c, d, e, f])),
            (TLV_OTHER_MAC, &[a, b, c, d, e, f]) => {
                self.other_mac = Some(MacAddr::new([a, b, c, d, e, f]));
            }
            (TLV_UPTIME, &[a, b, c, d]) => self.uptime_sec = Some(u32::from_be_bytes([a, b, c, d])),
            (TLV_FACTORY_DEFAULT, &[0] | &[0, 0, 0, 0]) => self.factory_default = Some(false),
            (TLV_FACTORY_DEFAULT, &[1] | &[0, 0, 0, 1]) => self.factory_default = Some(true),
            (TLV_FIRMWARE, text) => set_text(&mut self.firmware, text),
            (TLV_FIRMWARE_SHORT, text) => set_text(&mut self.firmware_short, text),
            (TLV_HOSTNAME, text) => set_text(&mut self.hostname, text),
            (TLV_PLATFORM, text) => set_text(&mut self.platform, text),
            (TLV_ESSID, text) => set_text(&mut self.essid, text),
            (TLV_MODEL_V1, text) => set_text(&mut self.model_v1, text),
            (TLV_MODEL_V2, text) => set_text(&mut self.model_v2, text),
            (other, value) => {
                let kept = value.get(..MAX_UNKNOWN_TLV_BYTES).unwrap_or(value);
                let record = (other, kept.to_vec());
                if !self.unknown.contains(&record) && self.unknown.len() < MAX_UNKNOWN_TLVS {
                    self.unknown.push(record);
                }
            }
        }
    }

    // Each list skips repeats before its limit counts them, so a reply that
    // repeats one record cannot crowd out a distinct one.

    fn add_pair_mac(&mut self, mac: MacAddr) {
        if !self.pair_macs.contains(&mac) && self.pair_macs.len() < MAX_MACS {
            self.pair_macs.push(mac);
        }
    }

    fn add_ipv4(&mut self, ip: Ipv4Addr) {
        if !self.ipv4.contains(&ip) && self.ipv4.len() < MAX_IPV4 {
            self.ipv4.push(ip);
        }
    }

    /// The device, keyed by the 0x01 MAC, else the first 0x02 (or 0x04)
    /// MAC, else the 0x13 MAC, else the 0x05 MAC. A reply without any MAC is
    /// dropped.
    fn into_device(self) -> Option<DiscoveredDevice> {
        let key = self
            .mac
            .or(self.pair_macs.first().copied())
            .or(self.other_mac)
            .or(self.mac_2)?;
        let mut device = DiscoveredDevice::new(key);
        for mac in self
            .mac
            .into_iter()
            .chain(self.pair_macs)
            .chain(self.other_mac)
            .chain(self.mac_2)
        {
            device.add_mac(mac);
        }
        for ip in self.ipv4 {
            device.add_ipv4(ip);
        }
        for (tlv_type, value) in &self.unknown {
            device.add_unknown(*tlv_type, value);
        }
        device.firmware = self.firmware;
        device.firmware_short = self.firmware_short;
        device.uptime_sec = self.uptime_sec;
        device.hostname = self.hostname;
        device.platform = self.platform;
        device.essid = self.essid;
        device.model_v1 = self.model_v1;
        device.model_v2 = self.model_v2;
        device.factory_default = self.factory_default;
        Some(device)
    }
}

/// Stores cleaned text, unless it is empty: an empty record never replaces
/// an earlier one.
fn set_text(field: &mut Option<String>, bytes: &[u8]) {
    if let Some(text) = clean_text(bytes) {
        *field = Some(text);
    }
}

/// Replaces what identifies a device in a reply with documentation values,
/// so the reply can be kept as a test fixture.
///
/// - MAC records (0x01, 0x05, 0x13 and the MAC half of 0x02) and IPv4
///   records (0x02, 0x04) get labels: MACs become 00:00:5e:00:53:NN
///   (RFC 7042), addresses 192.0.2.NN (RFC 5737). The all-zero and all-ones
///   MACs and addresses identify nothing and are kept.
/// - Hostnames, ESSIDs and user names become `x` characters.
/// - Model, platform and firmware text is kept, except that any run of 12 or
///   more hex digits (a MAC written as text, or a long identifier) becomes
///   `x` characters. Uptime and factory-default values are kept.
/// - Every other record, including every type the parser does not decode,
///   becomes `x` characters, whatever it holds. Only what is known to be safe
///   is kept.
/// - Bytes after the last complete record, which the parser never reads,
///   become `x`. A cut-off record keeps its 3-byte header, so parsing still
///   stops at the same place.
///
/// Every length stays the same. Call [`Redactor::learn`] on every reply
/// before redacting any, so an address that one reply only mentions inside
/// an unknown record, and a later reply declares, is still replaced.
#[derive(Debug, Default)]
pub struct Redactor {
    /// Each known MAC and the last byte of its label.
    macs: HashMap<[u8; 6], u8>,
    /// Each known address and the last byte of its label.
    ips: HashMap<[u8; 4], u8>,
}

/// Distinct MACs (and, separately, addresses) that get a label of their own.
/// Any more share the label ending in 255. This keeps redaction work linear
/// in the size of the input, whatever a hostile device sends.
const MAX_LABELS: usize = 254;

/// What one TLV record is, for redaction.
enum Part {
    Mac([u8; 6]),
    MacAndIp([u8; 6], [u8; 4]),
    Ip([u8; 4]),
    /// A hostname, ESSID or user name.
    Name,
    /// An uptime or factory-default value the parser decodes.
    Number,
    /// Model, platform or firmware text the parser decodes.
    Text,
    /// Anything else: blanked, whatever it holds.
    Other,
}

/// A run of this many hex digits in kept text is blanked: a MAC written as
/// text has 12.
const MIN_HEX_RUN: usize = 12;

impl Redactor {
    pub fn new() -> Redactor {
        Redactor::default()
    }

    /// Remembers every MAC and address a reply declares, without changing it.
    pub fn learn(&mut self, datagram: &[u8]) {
        if parse_reply(datagram).is_none() {
            return;
        }
        for (tlv_type, range) in tlv_spans(datagram) {
            match datagram.get(range).map(|value| classify(tlv_type, value)) {
                Some(Part::Mac(mac)) => {
                    self.mac_label(mac);
                }
                Some(Part::MacAndIp(mac, ip)) => {
                    self.mac_label(mac);
                    self.ip_label(ip);
                }
                Some(Part::Ip(ip)) => {
                    self.ip_label(ip);
                }
                _ => {}
            }
        }
    }

    /// A redacted copy of a reply, or `None` if it is not a discovery reply.
    pub fn redact(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let area_end = HEADER_LEN + tlv_area(datagram)?.len();
        parse_reply(datagram)?;
        self.learn(datagram);

        let spans = tlv_spans(datagram);
        let mut output = datagram.to_vec();
        for (tlv_type, range) in &spans {
            let Some(part) = datagram
                .get(range.clone())
                .map(|value| classify(*tlv_type, value))
            else {
                continue;
            };
            let Some(value) = output.get_mut(range.clone()) else {
                continue;
            };
            match part {
                Part::Mac(mac) => overwrite(value, &self.mac_label(mac)),
                Part::MacAndIp(mac, ip) => {
                    let labels =
                        [self.mac_label(mac).as_slice(), self.ip_label(ip).as_slice()].concat();
                    overwrite(value, &labels);
                }
                Part::Ip(ip) => overwrite(value, &self.ip_label(ip)),
                Part::Name | Part::Other => value.fill(b'x'),
                Part::Number => {}
                Part::Text => {
                    self.replace_known(value);
                    blank_hex_runs(value);
                }
            }
        }

        let parsed_end = spans.last().map_or(HEADER_LEN, |(_, range)| range.end);
        blank_unparsed(&mut output, parsed_end, area_end);
        Some(output)
    }

    /// The label for a MAC, learning it if it is new.
    fn mac_label(&mut self, mac: [u8; 6]) -> [u8; 6] {
        if mac == [0x00; 6] || mac == [0xff; 6] {
            return mac;
        }
        let label = next_label(&mut self.macs, mac);
        [0x00, 0x00, 0x5e, 0x00, 0x53, label]
    }

    /// The label for an address, learning it if it is new.
    fn ip_label(&mut self, ip: [u8; 4]) -> [u8; 4] {
        if ip == [0x00; 4] || ip == [0xff; 4] {
            return ip;
        }
        let label = next_label(&mut self.ips, ip);
        [192, 0, 2, label]
    }

    /// Replaces every known MAC, then every known address, wherever its
    /// bytes appear in `value`. Each step is one map lookup.
    fn replace_known(&self, value: &mut [u8]) {
        let mut start = 0;
        while let Some(window) = value.get_mut(start..start + 6) {
            let known = <[u8; 6]>::try_from(&*window)
                .ok()
                .and_then(|mac| self.macs.get(&mac));
            match known {
                Some(label) => {
                    overwrite(window, &[0x00, 0x00, 0x5e, 0x00, 0x53, *label]);
                    start += 6;
                }
                None => start += 1,
            }
        }
        let mut start = 0;
        while let Some(window) = value.get_mut(start..start + 4) {
            let known = <[u8; 4]>::try_from(&*window)
                .ok()
                .and_then(|ip| self.ips.get(&ip));
            match known {
                Some(label) => {
                    overwrite(window, &[192, 0, 2, *label]);
                    start += 4;
                }
                None => start += 1,
            }
        }
    }
}

/// What a record holds, judged by the same rules as the parser.
fn classify(tlv_type: u8, value: &[u8]) -> Part {
    match (tlv_type, value) {
        (TLV_MAC | TLV_MAC_2 | TLV_OTHER_MAC, &[a, b, c, d, e, f]) => Part::Mac([a, b, c, d, e, f]),
        (TLV_MAC_IP | TLV_IP, &[a, b, c, d, e, f, i0, i1, i2, i3]) => {
            Part::MacAndIp([a, b, c, d, e, f], [i0, i1, i2, i3])
        }
        (TLV_MAC_IP | TLV_IP, &[i0, i1, i2, i3]) => Part::Ip([i0, i1, i2, i3]),
        (TLV_HOSTNAME | TLV_ESSID | TLV_USERNAME, _) => Part::Name,
        (TLV_UPTIME, &[_, _, _, _]) | (TLV_FACTORY_DEFAULT, &[_] | &[_, _, _, _]) => Part::Number,
        (TLV_FIRMWARE | TLV_FIRMWARE_SHORT | TLV_PLATFORM | TLV_MODEL_V1 | TLV_MODEL_V2, _) => {
            Part::Text
        }
        _ => Part::Other,
    }
}

/// The label byte for `key`: its own (1 to 254) if it is known or there is
/// room, else 255, shared by everything past the limit.
fn next_label<K: std::hash::Hash + Eq>(labels: &mut HashMap<K, u8>, key: K) -> u8 {
    if let Some(label) = labels.get(&key) {
        return *label;
    }
    if labels.len() >= MAX_LABELS {
        return u8::MAX;
    }
    let label = u8::try_from(labels.len() + 1).unwrap_or(u8::MAX);
    labels.insert(key, label);
    label
}

/// Replaces every run of [`MIN_HEX_RUN`] or more ASCII hex digits with `x`.
fn blank_hex_runs(value: &mut [u8]) {
    let mut run_start = 0;
    let mut run_len = 0;
    for index in 0..=value.len() {
        let is_hex = value
            .get(index)
            .is_some_and(|byte| byte.is_ascii_hexdigit());
        if is_hex {
            if run_len == 0 {
                run_start = index;
            }
            run_len += 1;
            continue;
        }
        if run_len >= MIN_HEX_RUN
            && let Some(run) = value.get_mut(run_start..run_start + run_len)
        {
            run.fill(b'x');
        }
        run_len = 0;
    }
}

/// Copies `new` over the start of `bytes`. Never changes the length, and
/// never panics: it stops at the shorter of the two.
fn overwrite(bytes: &mut [u8], new: &[u8]) {
    for (byte, new_byte) in bytes.iter_mut().zip(new) {
        *byte = *new_byte;
    }
}

/// Fills the bytes the parser never reads with `x`: a cut-off last record
/// keeps its 3-byte header, so parsing still stops at the same place, and
/// everything else after the last complete record is replaced.
fn blank_unparsed(output: &mut [u8], parsed_end: usize, area_end: usize) {
    let keep = if area_end.saturating_sub(parsed_end) >= TLV_HEADER_LEN {
        TLV_HEADER_LEN
    } else {
        0
    };
    if let Some(rest) = output.get_mut(parsed_end + keep..) {
        rest.fill(b'x');
    }
}

/// The position of each TLV value inside the datagram.
fn tlv_spans(datagram: &[u8]) -> Vec<(u8, Range<usize>)> {
    let mut spans = Vec::new();
    let Some(mut rest) = tlv_area(datagram) else {
        return spans;
    };
    let mut offset = HEADER_LEN;
    while let Some((tlv_type, value, after)) = next_tlv(rest) {
        let start = offset + TLV_HEADER_LEN;
        let end = start + value.len();
        spans.push((tlv_type, start..end));
        offset = end;
        rest = after;
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_core::discovery::{MAX_IPV4, MAX_MACS, MAX_UNKNOWN_TLV_BYTES, MAX_UNKNOWN_TLVS};
    use auditor_core::mac::MacAddr;
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    // Addresses from the documentation ranges only (RFC 7042 and RFC 5737).
    const MAC_A: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0xa1];
    const MAC_B: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0xb2];
    const MAC_C: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0xc3];
    const IP_A: [u8; 4] = [198, 51, 100, 21];
    const IP_B: [u8; 4] = [198, 51, 100, 22];

    /// Builds a datagram: the header, then each TLV as type, 2-byte length, value.
    fn datagram(version: u8, command: u8, tlvs: &[(u8, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (tlv_type, value) in tlvs {
            body.push(*tlv_type);
            body.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
            body.extend_from_slice(value);
        }
        let mut packet = vec![version, command];
        packet.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        packet.extend(body);
        packet
    }

    fn mac_ip(mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        [mac.as_slice(), ip.as_slice()].concat()
    }

    /// A made-up v1 reply with every field this version decodes.
    fn sample_v1() -> Vec<u8> {
        let pair = mac_ip(MAC_A, IP_A);
        datagram(
            1,
            0,
            &[
                (TLV_MAC_IP, &pair),
                (TLV_MAC, &MAC_A),
                (TLV_UPTIME, &[0x00, 0x01, 0x86, 0xa0]),
                (TLV_HOSTNAME, b"office-ap"),
                (TLV_PLATFORM, b"U7PG2"),
                (TLV_FIRMWARE, b"BZ.qca956x.v6.8.2.15592.260126.1358"),
                (TLV_ESSID, b"office"),
                (TLV_MODEL_V1, b"UAP-AC-Pro-Gen2"),
                (TLV_FACTORY_DEFAULT, &[0x00]),
            ],
        )
    }

    /// A made-up v2 reply: the model in 0x15, a short firmware version in 0x16.
    fn sample_v2() -> Vec<u8> {
        let pair = mac_ip(MAC_A, IP_A);
        datagram(
            2,
            0x06,
            &[
                (TLV_MAC_IP, &pair),
                (TLV_MAC, &MAC_A),
                (TLV_MODEL_V2, b"U7P"),
                (TLV_FIRMWARE_SHORT, b"6.8.2"),
                (TLV_FACTORY_DEFAULT, &[0x00, 0x00, 0x00, 0x01]),
                (TLV_OTHER_MAC, &MAC_A),
                (0x12, &[0x00, 0x00, 0x00, 0x07]),
            ],
        )
    }

    fn mac(bytes: [u8; 6]) -> MacAddr {
        MacAddr::new(bytes)
    }

    fn ip(bytes: [u8; 4]) -> Ipv4Addr {
        Ipv4Addr::from(bytes)
    }

    /// The bytes of the value of the first TLV of this type.
    fn find_value(packet: &[u8], wanted: u8) -> Vec<u8> {
        let mut rest = &packet[4..];
        while rest.len() >= 3 {
            let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
            if rest[0] == wanted {
                return rest[3..3 + len].to_vec();
            }
            rest = &rest[3 + len..];
        }
        panic!("TLV {wanted:#04x} not found");
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    // --- Probes

    #[test]
    fn probes_are_the_four_fixed_bytes() {
        assert_eq!(Probe::V1.bytes(), [0x01, 0x00, 0x00, 0x00]);
        assert_eq!(Probe::V2.bytes(), [0x02, 0x08, 0x00, 0x00]);
    }

    #[test]
    fn our_own_probes_are_not_replies() {
        assert_eq!(parse_reply(&Probe::V1.bytes()), None);
        assert_eq!(parse_reply(&Probe::V2.bytes()), None);
    }

    // --- Parsing replies

    #[test]
    fn parses_a_v1_reply_with_every_field() {
        let device = parse_reply(&sample_v1()).unwrap();
        assert_eq!(device.mac, mac(MAC_A));
        assert_eq!(device.macs, [mac(MAC_A)]);
        assert_eq!(device.ipv4, [ip(IP_A)]);
        assert_eq!(device.ip, None, "the scan chooses the address to show");
        assert_eq!(device.uptime_sec, Some(100_000));
        assert_eq!(device.hostname.as_deref(), Some("office-ap"));
        assert_eq!(device.platform.as_deref(), Some("U7PG2"));
        assert_eq!(
            device.firmware.as_deref(),
            Some("BZ.qca956x.v6.8.2.15592.260126.1358")
        );
        assert_eq!(device.essid.as_deref(), Some("office"));
        assert_eq!(device.model_v1.as_deref(), Some("UAP-AC-Pro-Gen2"));
        assert_eq!(device.model_v2, None);
        assert_eq!(device.factory_default, Some(false));
        assert!(device.unknown.is_empty());
    }

    #[test]
    fn parses_a_v2_reply_with_the_model_in_0x15() {
        let device = parse_reply(&sample_v2()).unwrap();
        assert_eq!(device.mac, mac(MAC_A));
        assert_eq!(device.model_v2.as_deref(), Some("U7P"));
        assert_eq!(device.firmware_short.as_deref(), Some("6.8.2"));
        assert_eq!(device.factory_default, Some(true));
        assert_eq!(device.unknown.len(), 1);
        assert_eq!(device.unknown[0].tlv_type, 0x12);
    }

    #[test]
    fn accepts_only_known_reply_headers() {
        let pair = mac_ip(MAC_A, IP_A);
        let tlvs: &[(u8, &[u8])] = &[(TLV_MAC_IP, &pair)];
        for (version, command) in [(1, 0x00), (2, 0x06), (2, 0x09), (2, 0x0b)] {
            assert!(
                parse_reply(&datagram(version, command, tlvs)).is_some(),
                "{version}/{command}"
            );
        }
        for (version, command) in [(1, 0x01), (2, 0x08), (2, 0x00), (3, 0x00), (0, 0x00)] {
            assert!(
                parse_reply(&datagram(version, command, tlvs)).is_none(),
                "{version}/{command}"
            );
        }
    }

    #[test]
    fn rejects_datagrams_shorter_than_a_header() {
        for short in [&[][..], &[1], &[1, 0], &[1, 0, 0]] {
            assert_eq!(parse_reply(short), None);
        }
    }

    #[test]
    fn a_reply_needs_a_mac() {
        let packet = datagram(1, 0, &[(TLV_HOSTNAME, b"no-mac")]);
        assert_eq!(parse_reply(&packet), None);
        let packet = datagram(1, 0, &[(TLV_MAC_IP, &IP_A)]);
        assert_eq!(parse_reply(&packet), None, "an address alone is not enough");
    }

    #[test]
    fn the_key_is_the_0x01_mac_then_the_0x02_mac_then_the_0x13_mac() {
        let pair = mac_ip(MAC_B, IP_A);
        let all: &[(u8, &[u8])] = &[
            (TLV_OTHER_MAC, &MAC_C),
            (TLV_MAC_IP, &pair),
            (TLV_MAC, &MAC_A),
        ];
        let device = parse_reply(&datagram(1, 0, all)).unwrap();
        assert_eq!(device.mac, mac(MAC_A));
        assert_eq!(device.macs[0], mac(MAC_A), "the key comes first");
        assert_eq!(device.macs.len(), 3);

        let device = parse_reply(&datagram(1, 0, &all[..2])).unwrap();
        assert_eq!(device.mac, mac(MAC_B));
        let device = parse_reply(&datagram(1, 0, &all[..1])).unwrap();
        assert_eq!(device.mac, mac(MAC_C));
    }

    #[test]
    fn collects_every_distinct_mac_and_address() {
        let first = mac_ip(MAC_A, IP_A);
        let second = mac_ip(MAC_B, IP_B);
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC_IP, &first),
                (TLV_MAC_IP, &second),
                (TLV_MAC_IP, &first),
                (TLV_MAC, &MAC_A),
            ],
        );
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.macs, [mac(MAC_A), mac(MAC_B)]);
        assert_eq!(device.ipv4, [ip(IP_A), ip(IP_B)]);
    }

    #[test]
    fn a_four_byte_0x02_is_an_address_without_a_mac() {
        let packet = datagram(1, 0, &[(TLV_MAC, &MAC_A), (TLV_MAC_IP, &IP_B)]);
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.ipv4, [ip(IP_B)]);
        assert_eq!(device.macs, [mac(MAC_A)]);
    }

    #[test]
    fn records_0x04_and_0x05_add_addresses_and_macs() {
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC, &MAC_A),
                (0x04, &IP_A),
                (0x04, &mac_ip(MAC_B, IP_B)),
                (0x05, &MAC_C),
                (0x05, &MAC_C[..5]),
            ],
        );
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.macs, [mac(MAC_A), mac(MAC_B), mac(MAC_C)]);
        assert_eq!(device.ipv4, [ip(IP_A), ip(IP_B)]);
        assert_eq!(device.unknown.len(), 1, "the 5-byte 0x05 is unknown");

        let only_0x05 = datagram(1, 0, &[(0x05, &MAC_C)]);
        assert_eq!(parse_reply(&only_0x05).unwrap().mac, mac(MAC_C));
    }

    #[test]
    fn a_known_type_with_the_wrong_length_is_kept_as_unknown() {
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC, &MAC_A),
                (TLV_MAC, &MAC_B[..5]),
                (TLV_MAC_IP, &[1, 2, 3, 4, 5, 6, 7]),
                (TLV_UPTIME, &[0, 1, 2]),
                (TLV_FACTORY_DEFAULT, &[2]),
            ],
        );
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.mac, mac(MAC_A));
        assert_eq!(device.uptime_sec, None);
        assert_eq!(device.factory_default, None);
        let types: Vec<u8> = device
            .unknown
            .iter()
            .map(|record| record.tlv_type)
            .collect();
        assert_eq!(
            types,
            [TLV_MAC, TLV_MAC_IP, TLV_UPTIME, TLV_FACTORY_DEFAULT]
        );
    }

    #[test]
    fn factory_default_is_one_or_zero_in_one_or_four_bytes() {
        let cases: [(&[u8], Option<bool>); 6] = [
            (&[0], Some(false)),
            (&[1], Some(true)),
            (&[0, 0, 0, 0], Some(false)),
            (&[0, 0, 0, 1], Some(true)),
            (&[1, 0, 0, 0], None),
            (&[0xff], None),
        ];
        for (value, expected) in cases {
            let packet = datagram(1, 0, &[(TLV_MAC, &MAC_A), (TLV_FACTORY_DEFAULT, value)]);
            assert_eq!(
                parse_reply(&packet).unwrap().factory_default,
                expected,
                "{value:?}"
            );
        }
    }

    #[test]
    fn a_record_that_runs_past_the_end_stops_parsing_and_keeps_the_rest() {
        let mut packet = datagram(1, 0, &[(TLV_MAC, &MAC_A), (TLV_HOSTNAME, b"hall")]);
        // A firmware record that claims 200 bytes but carries 3.
        packet.extend_from_slice(&[TLV_FIRMWARE, 0x00, 200, b'a', b'b', b'c']);
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.hostname.as_deref(), Some("hall"));
        assert_eq!(device.firmware, None);
    }

    #[test]
    fn bytes_after_the_declared_payload_length_are_ignored() {
        let mut packet = datagram(1, 0, &[(TLV_MAC, &MAC_A)]);
        packet.extend_from_slice(&[TLV_HOSTNAME, 0x00, 0x04, b'e', b'x', b't', b'r']);
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.hostname, None);
    }

    #[test]
    fn a_declared_length_longer_than_the_datagram_parses_what_arrived() {
        let mut packet = datagram(1, 0, &[(TLV_MAC, &MAC_A), (TLV_HOSTNAME, b"hall")]);
        packet[2] = 0x7f; // claim far more payload than there is
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.hostname.as_deref(), Some("hall"));
    }

    #[test]
    fn one_or_two_trailing_bytes_are_ignored() {
        for extra in [&[0x0b][..], &[0x0b, 0x00]] {
            let mut packet = datagram(1, 0, &[(TLV_MAC, &MAC_A)]);
            packet.extend_from_slice(extra);
            let declared = u16::try_from(packet.len() - 4).unwrap().to_be_bytes();
            packet[2] = declared[0];
            packet[3] = declared[1];
            assert_eq!(parse_reply(&packet).unwrap().mac, mac(MAC_A));
        }
    }

    #[test]
    fn empty_text_does_not_replace_earlier_text() {
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC, &MAC_A),
                (TLV_HOSTNAME, b"hall"),
                (TLV_HOSTNAME, b""),
                (TLV_ESSID, b"   "),
            ],
        );
        let device = parse_reply(&packet).unwrap();
        assert_eq!(device.hostname.as_deref(), Some("hall"));
        assert_eq!(device.essid, None);
    }

    #[test]
    fn a_later_text_record_of_the_same_type_wins() {
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC, &MAC_A),
                (TLV_HOSTNAME, b"old"),
                (TLV_HOSTNAME, b"new"),
            ],
        );
        assert_eq!(
            parse_reply(&packet).unwrap().hostname.as_deref(),
            Some("new")
        );
    }

    #[test]
    fn lists_stop_at_their_limits() {
        let pairs: Vec<Vec<u8>> = (0..40u8)
            .map(|n| mac_ip([0x00, 0x00, 0x5e, 0x00, 0x53, n], [198, 51, 100, n]))
            .collect();
        let unknown_value = [7u8; 100];
        let mut tlvs: Vec<(u8, &[u8])> = pairs
            .iter()
            .map(|pair| (TLV_MAC_IP, pair.as_slice()))
            .collect();
        for n in 0x30..0x80u8 {
            tlvs.push((n, &unknown_value));
        }
        let device = parse_reply(&datagram(1, 0, &tlvs)).unwrap();
        assert_eq!(device.macs.len(), MAX_MACS);
        assert_eq!(device.ipv4.len(), MAX_IPV4);
        assert_eq!(device.unknown.len(), MAX_UNKNOWN_TLVS);
        assert_eq!(device.unknown[0].value.len(), MAX_UNKNOWN_TLV_BYTES);
    }

    // --- Text

    #[test]
    fn text_is_trimmed_and_loses_nul_padding() {
        assert_eq!(clean_text(b"  hall \0\0").as_deref(), Some("hall"));
        assert_eq!(clean_text(b"ha\0ll").as_deref(), Some("hall"));
    }

    #[test]
    fn empty_or_blank_text_is_absent() {
        assert_eq!(clean_text(b""), None);
        assert_eq!(clean_text(b" \t\0 "), None);
    }

    #[test]
    fn control_characters_cannot_reach_the_terminal() {
        let text = clean_text(b"ap\x1b[31mred\x07").unwrap();
        assert!(!text.chars().any(char::is_control), "{text:?}");
        assert!(text.starts_with("ap"));
    }

    #[test]
    fn invalid_utf8_is_replaced_not_rejected() {
        let text = clean_text(&[b'a', 0xff, b'b']).unwrap();
        assert_eq!(text, "a\u{fffd}b");
    }

    #[test]
    fn text_is_capped() {
        let long = "x".repeat(1000);
        assert_eq!(
            clean_text(long.as_bytes()).unwrap().chars().count(),
            MAX_TEXT_CHARS
        );
    }

    // --- Redaction

    #[test]
    fn redaction_replaces_macs_addresses_and_names_and_keeps_lengths() {
        let original = sample_v1();
        let redacted = Redactor::new().redact(&original).unwrap();
        assert_eq!(redacted.len(), original.len());
        assert!(!contains(&redacted, &MAC_A));
        assert!(!contains(&redacted, &IP_A));
        assert_eq!(find_value(&redacted, TLV_HOSTNAME), b"xxxxxxxxx");
        assert_eq!(find_value(&redacted, TLV_ESSID), b"xxxxxx");

        let device = parse_reply(&redacted).unwrap();
        assert_eq!(device.mac.to_string(), "00:00:5e:00:53:01");
        assert_eq!(device.ipv4, [Ipv4Addr::new(192, 0, 2, 1)]);
        // The fields that fixtures exist for are kept.
        assert_eq!(device.platform.as_deref(), Some("U7PG2"));
        assert_eq!(device.model_v1.as_deref(), Some("UAP-AC-Pro-Gen2"));
        assert_eq!(device.uptime_sec, Some(100_000));
    }

    #[test]
    fn redaction_labels_each_device_once_across_replies() {
        let mut redactor = Redactor::new();
        let first = redactor.redact(&sample_v1()).unwrap();
        let again = redactor.redact(&sample_v2()).unwrap();
        let other = redactor
            .redact(&datagram(1, 0, &[(TLV_MAC_IP, &mac_ip(MAC_B, IP_B))]))
            .unwrap();
        assert_eq!(
            parse_reply(&first).unwrap().mac.to_string(),
            "00:00:5e:00:53:01"
        );
        assert_eq!(
            parse_reply(&again).unwrap().mac.to_string(),
            "00:00:5e:00:53:01"
        );
        let other = parse_reply(&other).unwrap();
        assert_eq!(other.mac.to_string(), "00:00:5e:00:53:02");
        assert_eq!(other.ipv4, [Ipv4Addr::new(192, 0, 2, 2)]);
    }

    #[test]
    fn redaction_blanks_every_record_it_does_not_decode() {
        let mut inner = MAC_A.to_vec();
        inner.extend_from_slice(&IP_A);
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC, &MAC_A),
                (0x05, &inner),
                (0x06, b"admin"),
                (0x10, &[0xa6, 0x50]),
                (TLV_FACTORY_DEFAULT, &[0, 1]),
            ],
        );
        let redacted = Redactor::new().redact(&packet).unwrap();
        assert!(!contains(&redacted, &MAC_A));
        assert!(!contains(&redacted, &IP_A));
        assert_eq!(find_value(&redacted, 0x05), [b'x'; 10]);
        assert_eq!(find_value(&redacted, 0x06), b"xxxxx");
        assert_eq!(find_value(&redacted, 0x10), b"xx");
        assert_eq!(find_value(&redacted, TLV_FACTORY_DEFAULT), b"xx");
    }

    /// Shaped like a gateway's reply: port records with MACs it declares
    /// nowhere else, a remote-access hostname and an ID string that spell its
    /// MAC as text, and a UUID. Made-up documentation values only.
    #[test]
    fn redaction_of_a_gateway_style_reply_keeps_only_known_safe_fields() {
        let mut port = MAC_B.to_vec();
        port.extend_from_slice(&[0, 0, 0, 0]);
        port.extend_from_slice(br#"{"type":"LAN","name":"eth1","plugged":false}"#);
        let packet = datagram(
            2,
            0x09,
            &[
                (TLV_MAC_IP, &mac_ip(MAC_A, IP_A)),
                (0x2f, &mac_ip(MAC_C, IP_B)),
                (TLV_MAC, &MAC_A),
                (0x32, &port),
                (0x30, b"00005e0053a10123456789abcdef.id.example"),
                (0x20, b"00005E0053A1000000000000:1234567890"),
                (0x33, b"67e55044-10b1-426f-9247-bb680e5fe0c8"),
                (TLV_HOSTNAME, b"gateway"),
                (TLV_PLATFORM, b"UDMPRO"),
                (TLV_FIRMWARE, b"6.0.19"),
                (TLV_FIRMWARE_SHORT, b"11.0.104"),
                (TLV_MODEL_V2, b"UDMPRO"),
                (TLV_FACTORY_DEFAULT, &[0]),
            ],
        );
        let redacted = Redactor::new().redact(&packet).unwrap();
        assert_eq!(redacted.len(), packet.len());
        for secret in [
            &MAC_B[..],
            &MAC_C,
            &IP_B,
            b"00005e0053a1",
            b"00005E0053A1",
            b"67e55044",
            b"id.example",
        ] {
            assert!(!contains(&redacted, secret), "{secret:?} survived");
        }
        let device = parse_reply(&redacted).unwrap();
        assert_eq!(device.mac.to_string(), "00:00:5e:00:53:01");
        assert_eq!(device.model_v2.as_deref(), Some("UDMPRO"));
        assert_eq!(device.platform.as_deref(), Some("UDMPRO"));
        assert_eq!(device.firmware.as_deref(), Some("6.0.19"));
        assert_eq!(device.firmware_short.as_deref(), Some("11.0.104"));
        assert_eq!(device.factory_default, Some(false));
        for record in &device.unknown {
            assert!(
                record.value.iter().all(|byte| *byte == b'x'),
                "{:#04x}",
                record.tlv_type
            );
        }
    }

    #[test]
    fn long_hex_runs_in_kept_text_are_blanked() {
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC, &MAC_A),
                (TLV_FIRMWARE, b"UFP.v1.1.0.4.2fed14f36e.260126"),
                (TLV_MODEL_V1, b"model-00005e0053a1-x"),
            ],
        );
        let device = parse_reply(&Redactor::new().redact(&packet).unwrap()).unwrap();
        // A 10-digit build hash stays; a 12-digit MAC written as text goes.
        assert_eq!(
            device.firmware.as_deref(),
            Some("UFP.v1.1.0.4.2fed14f36e.260126")
        );
        assert_eq!(device.model_v1.as_deref(), Some("model-xxxxxxxxxxxx-x"));
    }

    #[test]
    fn redaction_skips_datagrams_that_are_not_replies() {
        assert_eq!(Redactor::new().redact(&Probe::V1.bytes()), None);
        assert_eq!(Redactor::new().redact(b"garbage"), None);
    }

    #[test]
    fn a_value_longer_than_its_type_allows_is_kept_as_unknown() {
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC, &MAC_A),
                (TLV_MAC, &[MAC_B.as_slice(), &[0x01]].concat()),
                (TLV_OTHER_MAC, &MAC_C[..5]),
                (TLV_OTHER_MAC, &[MAC_C.as_slice(), &[0x01]].concat()),
                (TLV_UPTIME, &[0, 0, 0, 1, 2]),
                (
                    TLV_MAC_IP,
                    &[mac_ip(MAC_B, IP_B).as_slice(), &[0x01]].concat(),
                ),
                (TLV_FACTORY_DEFAULT, &[0, 1]),
            ],
        );
        let device = parse_reply(&packet).unwrap();
        assert_eq!(
            device.macs,
            [mac(MAC_A)],
            "no oversized value is read as a MAC"
        );
        assert!(device.ipv4.is_empty());
        assert_eq!(device.uptime_sec, None);
        assert_eq!(device.factory_default, None);
        let types: Vec<u8> = device
            .unknown
            .iter()
            .map(|record| record.tlv_type)
            .collect();
        assert_eq!(
            types,
            [
                TLV_MAC,
                TLV_OTHER_MAC,
                TLV_OTHER_MAC,
                TLV_UPTIME,
                TLV_MAC_IP,
                TLV_FACTORY_DEFAULT
            ]
        );
    }

    #[test]
    fn repeated_records_do_not_crowd_out_distinct_ones() {
        let same = mac_ip(MAC_A, IP_A);
        let other = mac_ip(MAC_B, IP_B);
        let mut tlvs: Vec<(u8, &[u8])> = vec![(TLV_MAC_IP, same.as_slice()); 20];
        tlvs.push((TLV_MAC_IP, other.as_slice()));
        tlvs.extend(vec![(0x30, &[1u8, 2][..]); 70]);
        tlvs.push((0x31, &[3u8][..]));
        let device = parse_reply(&datagram(1, 0, &tlvs)).unwrap();
        assert_eq!(device.macs, [mac(MAC_A), mac(MAC_B)]);
        assert_eq!(device.ipv4, [ip(IP_A), ip(IP_B)]);
        assert_eq!(device.unknown.len(), 2);
    }

    #[test]
    fn redaction_covers_every_record_that_carries_a_mac_or_address() {
        let packet = datagram(
            1,
            0,
            &[
                (TLV_MAC_IP, &mac_ip(MAC_A, IP_A)),
                (TLV_OTHER_MAC, &MAC_C),
                (0x05, &MAC_B),
                (0x04, &IP_B),
            ],
        );
        let redacted = Redactor::new().redact(&packet).unwrap();
        for original in [&MAC_A[..], &MAC_B, &MAC_C, &IP_A, &IP_B] {
            assert!(!contains(&redacted, original), "{original:?} survived");
        }
        let device = parse_reply(&redacted).unwrap();
        assert_eq!(device.mac.to_string(), "00:00:5e:00:53:01");

        let keyed_by_0x13 = datagram(1, 0, &[(TLV_OTHER_MAC, &MAC_C)]);
        let redacted = Redactor::new().redact(&keyed_by_0x13).unwrap();
        assert_eq!(
            parse_reply(&redacted).unwrap().mac.to_string(),
            "00:00:5e:00:53:01"
        );
    }

    #[test]
    fn redaction_blanks_bytes_the_parser_never_reads() {
        // Bytes after the declared payload length.
        let mut after = datagram(1, 0, &[(TLV_MAC, &MAC_A)]);
        after.extend_from_slice(&[TLV_HOSTNAME, 0x00, 0x09]);
        after.extend_from_slice(b"office-ap");
        after.extend_from_slice(&MAC_A);
        let redacted = Redactor::new().redact(&after).unwrap();
        assert_eq!(redacted.len(), after.len());
        assert!(!contains(&redacted, b"office-ap"));
        assert!(!contains(&redacted, &MAC_A));

        // A last record that claims more bytes than arrived.
        let mut cut = datagram(1, 0, &[(TLV_MAC, &MAC_A)]);
        cut.extend_from_slice(&[TLV_HOSTNAME, 0x00, 0x28]);
        cut.extend_from_slice(b"office-ap");
        let declared = u16::try_from(cut.len() - 4).unwrap().to_be_bytes();
        cut[2] = declared[0];
        cut[3] = declared[1];
        let redacted = Redactor::new().redact(&cut).unwrap();
        assert!(!contains(&redacted, b"office-ap"));
        // The cut-off record keeps its header, so the parse is unchanged.
        assert_eq!(
            parse_reply(&redacted).unwrap().macs.len(),
            parse_reply(&cut).unwrap().macs.len()
        );
        assert_eq!(redacted[redacted.len() - 9..], *b"xxxxxxxxx");
    }

    #[test]
    fn learning_first_catches_an_address_a_later_reply_declares() {
        let mut mention = MAC_B.to_vec();
        mention.extend_from_slice(&IP_B);
        let first = datagram(1, 0, &[(TLV_MAC, &MAC_A), (0x30, &mention)]);
        let second = datagram(1, 0, &[(TLV_MAC_IP, &mac_ip(MAC_B, IP_B))]);
        let mut redactor = Redactor::new();
        redactor.learn(&first);
        redactor.learn(&second);
        let first = redactor.redact(&first).unwrap();
        assert!(!contains(&first, &MAC_B));
        assert!(!contains(&first, &IP_B));
    }

    #[test]
    fn redaction_keeps_decoded_numbers_and_placeholder_addresses() {
        // The uptime and factory-default values happen to hold the same four
        // bytes as an address the reply declares. They must stay numbers.
        let packet = datagram(
            2,
            0x06,
            &[
                (TLV_MAC, &MAC_A),
                (TLV_MAC_IP, &mac_ip(MAC_A, IP_A)),
                (TLV_MAC_IP, &mac_ip(MAC_A, [0, 0, 0, 1])),
                (TLV_MAC_IP, &mac_ip(MAC_A, [0, 0, 0, 0])),
                (TLV_UPTIME, &IP_A),
                (TLV_FACTORY_DEFAULT, &[0, 0, 0, 1]),
            ],
        );
        let original = parse_reply(&packet).unwrap();
        let redacted = parse_reply(&Redactor::new().redact(&packet).unwrap()).unwrap();
        assert_eq!(redacted.uptime_sec, original.uptime_sec);
        assert_eq!(redacted.factory_default, Some(true));
        assert!(redacted.unknown.is_empty());
        assert!(
            redacted.ipv4.contains(&Ipv4Addr::UNSPECIFIED),
            "0.0.0.0 identifies nothing"
        );
        assert!(!redacted.ipv4.contains(&ip(IP_A)));
    }

    #[test]
    fn redaction_work_stays_bounded_with_many_distinct_macs() {
        let macs: Vec<[u8; 6]> = (0..1000u16)
            .map(|n| {
                let [high, low] = n.to_be_bytes();
                [0x02, 0x00, 0x00, 0x00, high, low]
            })
            .collect();
        let tlvs: Vec<(u8, &[u8])> = macs.iter().map(|m| (TLV_MAC, m.as_slice())).collect();
        let packet = datagram(1, 0, &tlvs);
        let mut redactor = Redactor::new();
        let redacted = redactor.redact(&packet).unwrap();
        assert!(redactor.macs.len() <= MAX_LABELS);
        for original in &macs {
            assert!(!contains(&redacted, original));
        }
    }

    /// Real replies from 12 UniFi Protect UAP bridges, recorded with
    /// `apaudit discover --dump` on the developer's network and redacted.
    const PROTECT_BRIDGES: &str =
        include_str!("../../../../fixtures/discovery/unifi-protect-uap-bridge.hex");

    fn fixture_replies(text: &str) -> Vec<Vec<u8>> {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                (0..line.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                    .collect()
            })
            .collect()
    }

    #[test]
    fn real_protect_bridge_replies_decode_as_the_hand_test_showed() {
        let replies = fixture_replies(PROTECT_BRIDGES);
        assert_eq!(replies.len(), 12);
        let mut keys = Vec::new();
        for reply in &replies {
            assert_eq!(reply[..2], [0x01, 0x00], "v1 replies");
            let device = parse_reply(reply).unwrap();
            assert_eq!(device.model_v1.as_deref(), Some("Unifi-Protect-UAP-Bridge"));
            assert_eq!(device.model_v2, None);
            assert_eq!(device.platform.as_deref(), Some("UFP-UAP-B"));
            assert!(
                device
                    .firmware
                    .as_deref()
                    .unwrap()
                    .starts_with("UFP-UAP-B.Maple.v1.1.0.4.")
            );
            // Protect-managed bridges still report "factory default" to UniFi Network.
            assert_eq!(device.factory_default, Some(true));
            assert!(device.uptime_sec.is_some());
            assert_eq!(device.ipv4.len(), 1);
            assert_eq!(device.hostname.as_deref().map(str::len), Some(10));
            keys.push(device.mac);
        }
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), 12, "each bridge keeps its own label");
    }

    /// Real replies from a UniFi OS console (UDM Pro) to both probes,
    /// recorded with `apaudit discover --dump` and redacted.
    const OS_CONSOLE: &str = include_str!("../../../../fixtures/discovery/unifi-os-console.hex");

    #[test]
    fn real_console_replies_decode_and_carry_nothing_identifying() {
        let replies = fixture_replies(OS_CONSOLE);
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0][..2], [0x01, 0x00], "v1 reply");
        assert_eq!(replies[1][..2], [0x02, 0x09], "v2 reply, command 9");
        for reply in &replies {
            let device = parse_reply(reply).unwrap();
            assert_eq!(device.model_v2.as_deref(), Some("UDMPRO"));
            assert_eq!(device.platform.as_deref(), Some("UDMPRO"));
            assert_eq!(device.firmware.as_deref(), Some("6.0.19"));
            assert_eq!(device.firmware_short.as_deref(), Some("11.0.104"));
            assert_eq!(device.factory_default, Some(false));
            assert_eq!(device.ipv4.len(), 5, "one address per network");
            assert!(device.uptime_sec.is_some());
            // Port records, remote-access hostname, ID string and UUID: all blanked.
            let blanked: Vec<u8> = device
                .unknown
                .iter()
                .map(|record| record.tlv_type)
                .collect();
            for tlv_type in [0x2f, 0x32, 0x30, 0x20, 0x33] {
                assert!(blanked.contains(&tlv_type), "{tlv_type:#04x}");
            }
        }
    }

    /// Every file in fixtures/discovery/ that ends in .hex: one redacted reply
    /// per line, `#` lines are comments. Passes trivially while there are none.
    #[test]
    fn recorded_fixtures_parse_and_hold_only_documentation_addresses() {
        let folder =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/discovery");
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("hex") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (number, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let place = format!("{}:{}", path.display(), number + 1);
                assert!(
                    line.len() % 2 == 0 && line.chars().all(|c| c.is_ascii_hexdigit()),
                    "{place}: not hex"
                );
                let bytes: Vec<u8> = (0..line.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                    .collect();
                let device = parse_reply(&bytes).unwrap_or_else(|| panic!("{place}: not a reply"));
                for found in &device.macs {
                    let [a, b, c, d, e, _] = found.bytes();
                    let placeholder = found.bytes() == [0; 6] || found.bytes() == [0xff; 6];
                    assert!(
                        placeholder || [a, b, c, d, e] == [0x00, 0x00, 0x5e, 0x00, 0x53],
                        "{place}: {found}"
                    );
                }
                for found in &device.ipv4 {
                    let [a, b, c, _] = found.octets();
                    let placeholder = found.is_unspecified() || found.is_broadcast();
                    assert!(placeholder || [a, b, c] == [192, 0, 2], "{place}: {found}");
                }
                for name in [&device.hostname, &device.essid].into_iter().flatten() {
                    assert!(name.chars().all(|c| c == 'x'), "{place}: {name}");
                }
                for record in &device.unknown {
                    assert!(
                        record.value.iter().all(|byte| *byte == b'x'),
                        "{place}: record {:#04x} is not blanked",
                        record.tlv_type
                    );
                }
                let kept = [
                    &device.firmware,
                    &device.firmware_short,
                    &device.platform,
                    &device.model_v1,
                    &device.model_v2,
                ];
                for text in kept.into_iter().flatten() {
                    let mut run = 0;
                    for c in text.chars() {
                        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
                        assert!(run < MIN_HEX_RUN, "{place}: long hex run in {text:?}");
                    }
                }
            }
        }
    }

    // --- Properties: hostile input never panics

    proptest! {
        #[test]
        fn random_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
            let _ = parse_reply(&bytes);
            let _ = Redactor::new().redact(&bytes);
            let _ = clean_text(&bytes);
        }

        #[test]
        fn random_bytes_after_a_valid_header_never_panic(
            version_two in any::<bool>(),
            body in prop::collection::vec(any::<u8>(), 0..600),
        ) {
            let mut packet = if version_two { vec![2, 0x06] } else { vec![1, 0x00] };
            packet.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            packet.extend(body);
            let _ = parse_reply(&packet);
            let _ = Redactor::new().redact(&packet);
        }

        #[test]
        fn every_truncation_never_panics_and_redaction_still_hides_the_mac(cut in 0usize..200) {
            for sample in [sample_v1(), sample_v2()] {
                let truncated = &sample[..cut.min(sample.len())];
                let parsed = parse_reply(truncated);
                if let Some(redacted) = Redactor::new().redact(truncated) {
                    prop_assert!(parsed.is_some());
                    prop_assert!(parse_reply(&redacted).is_some());
                    prop_assert!(!contains(&redacted, &MAC_A));
                    prop_assert!(!contains(&redacted, &IP_A));
                }
            }
        }

        #[test]
        fn nothing_after_the_declared_length_survives_redaction(
            extra in prop::collection::vec(any::<u8>(), 0..120),
        ) {
            let mut packet = sample_v1();
            packet.extend_from_slice(&MAC_A);
            packet.extend_from_slice(&IP_A);
            packet.extend(extra);
            let redacted = Redactor::new().redact(&packet).unwrap();
            prop_assert_eq!(redacted.len(), packet.len());
            prop_assert!(!contains(&redacted, &MAC_A));
            prop_assert!(!contains(&redacted, &IP_A));
            prop_assert_eq!(parse_reply(&redacted).map(|d| d.macs.len()), parse_reply(&packet).map(|d| d.macs.len()));
        }

        #[test]
        fn nothing_in_a_cut_off_last_record_survives_redaction(
            extra in prop::collection::vec(any::<u8>(), 0..120),
        ) {
            let mut packet = sample_v1();
            packet.extend_from_slice(&[0x30, 0xff, 0xff]);
            packet.extend_from_slice(&MAC_A);
            packet.extend(extra);
            let declared = u16::try_from(packet.len() - 4).unwrap().to_be_bytes();
            packet[2] = declared[0];
            packet[3] = declared[1];
            let redacted = Redactor::new().redact(&packet).unwrap();
            prop_assert!(!contains(&redacted, &MAC_A));
            prop_assert!(parse_reply(&redacted).is_some());
        }
    }
}
