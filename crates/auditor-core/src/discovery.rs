//! What LAN discovery on UDP port 10001 learns about one device.
//!
//! The scan and the packet parser live in `auditor-collect`. This module holds
//! the result type and the rule for combining repeated replies, so that the
//! merge with controller data (M6) can use them too. LAN discovery is not a
//! `Collector`: it finds devices, it does not audit them.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::mac::MacAddr;

/// Most MAC addresses kept per device.
pub const MAX_MACS: usize = 16;
/// Most IPv4 addresses kept per device.
pub const MAX_IPV4: usize = 16;
/// Most unknown TLV records kept per device.
pub const MAX_UNKNOWN_TLVS: usize = 64;
/// Most bytes kept from each unknown TLV value.
pub const MAX_UNKNOWN_TLV_BYTES: usize = 64;

/// One device that answered a discovery probe.
///
/// Each field says which TLV type it comes from. Every value is untrusted
/// input from the network, already cleaned and capped by the parser.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    /// The key: the 0x01 MAC, else the first 0x02 MAC, else the 0x13 MAC.
    pub mac: MacAddr,
    /// Every distinct MAC the device reported, the key first.
    pub macs: Vec<MacAddr>,
    /// The address to show and use, chosen by the scan: the first 0x02
    /// address inside the receiving interface's subnet, else the first 0x02
    /// address, else the address the reply came from.
    pub ip: Option<Ipv4Addr>,
    /// Every distinct IPv4 address from 0x02.
    pub ipv4: Vec<Ipv4Addr>,
    /// 0x03: the full firmware build string.
    pub firmware: Option<String>,
    /// 0x16: the short firmware version, in v2 replies.
    pub firmware_short: Option<String>,
    /// 0x0A: seconds since the device started.
    pub uptime_sec: Option<u32>,
    /// 0x0B
    pub hostname: Option<String>,
    /// 0x0C: the short platform or model code.
    pub platform: Option<String>,
    /// 0x0D
    pub essid: Option<String>,
    /// 0x14: the model, in v1 replies.
    pub model_v1: Option<String>,
    /// 0x15: the model, in v2 replies.
    pub model_v2: Option<String>,
    /// 0x17: `Some(true)` when the device is in its factory-default state,
    /// `Some(false)` when some controller has set it up.
    pub factory_default: Option<bool>,
    /// TLV records this version does not decode, kept for debugging.
    pub unknown: Vec<UnknownTlv>,
}

/// A TLV record this version does not decode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownTlv {
    pub tlv_type: u8,
    /// At most [`MAX_UNKNOWN_TLV_BYTES`] bytes of the value.
    pub value: Vec<u8>,
}

impl DiscoveredDevice {
    /// A record with only its key MAC.
    pub fn new(mac: MacAddr) -> DiscoveredDevice {
        DiscoveredDevice {
            mac,
            macs: vec![mac],
            ip: None,
            ipv4: Vec::new(),
            firmware: None,
            firmware_short: None,
            uptime_sec: None,
            hostname: None,
            platform: None,
            essid: None,
            model_v1: None,
            model_v2: None,
            factory_default: None,
            unknown: Vec::new(),
        }
    }

    /// Adds a MAC unless it is already listed or the list is full.
    pub fn add_mac(&mut self, mac: MacAddr) {
        if !self.macs.contains(&mac) && self.macs.len() < MAX_MACS {
            self.macs.push(mac);
        }
    }

    /// Adds an IPv4 address unless it is already listed or the list is full.
    pub fn add_ipv4(&mut self, ip: Ipv4Addr) {
        if !self.ipv4.contains(&ip) && self.ipv4.len() < MAX_IPV4 {
            self.ipv4.push(ip);
        }
    }

    /// Keeps an unknown record, cut to [`MAX_UNKNOWN_TLV_BYTES`], unless the
    /// same record is already kept or the list is full.
    pub fn add_unknown(&mut self, tlv_type: u8, value: &[u8]) {
        if self.unknown.len() >= MAX_UNKNOWN_TLVS {
            return;
        }
        let kept = value.get(..MAX_UNKNOWN_TLV_BYTES).unwrap_or(value);
        let record = UnknownTlv {
            tlv_type,
            value: kept.to_vec(),
        };
        if !self.unknown.contains(&record) {
            self.unknown.push(record);
        }
    }

    /// Combines a newer reply from the same device into this record.
    ///
    /// Each single value takes the newer one when the newer reply has it, so
    /// a v2 reply without a hostname keeps the hostname from the v1 reply.
    /// The lists keep every distinct entry, up to their limits.
    pub fn merge(&mut self, newer: DiscoveredDevice) {
        for mac in newer.macs {
            self.add_mac(mac);
        }
        for ip in newer.ipv4 {
            self.add_ipv4(ip);
        }
        for record in newer.unknown {
            self.add_unknown(record.tlv_type, &record.value);
        }
        replace_if_some(&mut self.ip, newer.ip);
        replace_if_some(&mut self.firmware, newer.firmware);
        replace_if_some(&mut self.firmware_short, newer.firmware_short);
        replace_if_some(&mut self.uptime_sec, newer.uptime_sec);
        replace_if_some(&mut self.hostname, newer.hostname);
        replace_if_some(&mut self.platform, newer.platform);
        replace_if_some(&mut self.essid, newer.essid);
        replace_if_some(&mut self.model_v1, newer.model_v1);
        replace_if_some(&mut self.model_v2, newer.model_v2);
        replace_if_some(&mut self.factory_default, newer.factory_default);
    }
}

/// Puts `newer` into `current`, unless `newer` is `None`.
fn replace_if_some<T>(current: &mut Option<T>, newer: Option<T>) {
    if newer.is_some() {
        *current = newer;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From the documentation range 00:00:5e:00:53:00 to ff (RFC 7042).
    fn mac(last: u8) -> MacAddr {
        MacAddr::new([0x00, 0x00, 0x5e, 0x00, 0x53, last])
    }

    /// From the documentation range 192.0.2.0/24 (RFC 5737).
    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    #[test]
    fn a_new_record_holds_only_its_key() {
        let device = DiscoveredDevice::new(mac(1));
        assert_eq!(device.mac, mac(1));
        assert_eq!(device.macs, [mac(1)]);
        assert_eq!(device.ip, None);
        assert!(device.ipv4.is_empty());
        assert!(device.unknown.is_empty());
    }

    #[test]
    fn lists_skip_repeats_and_stop_at_their_limits() {
        let mut device = DiscoveredDevice::new(mac(1));
        device.add_mac(mac(1));
        device.add_ipv4(ip(1));
        device.add_ipv4(ip(1));
        assert_eq!(device.macs.len(), 1);
        assert_eq!(device.ipv4.len(), 1);

        for n in 0..40 {
            device.add_mac(mac(n));
            device.add_ipv4(ip(n));
        }
        assert_eq!(device.macs.len(), MAX_MACS);
        assert_eq!(device.ipv4.len(), MAX_IPV4);
    }

    #[test]
    fn unknown_records_are_cut_and_limited() {
        let mut device = DiscoveredDevice::new(mac(1));
        device.add_unknown(0x30, &[7; 200]);
        assert_eq!(device.unknown[0].value.len(), MAX_UNKNOWN_TLV_BYTES);
        device.add_unknown(0x30, &[7; 200]);
        assert_eq!(device.unknown.len(), 1, "the same record is kept once");

        for n in 0..100u8 {
            device.add_unknown(n, &[n]);
        }
        assert_eq!(device.unknown.len(), MAX_UNKNOWN_TLVS);
    }

    /// A record with every single value set, each ending in `tag`.
    fn filled(tag: &str, last: u8) -> DiscoveredDevice {
        let mut device = DiscoveredDevice::new(mac(1));
        device.ip = Some(ip(last));
        device.firmware = Some(format!("firmware {tag}"));
        device.firmware_short = Some(format!("short {tag}"));
        device.uptime_sec = Some(u32::from(last));
        device.hostname = Some(format!("host {tag}"));
        device.platform = Some(format!("platform {tag}"));
        device.essid = Some(format!("essid {tag}"));
        device.model_v1 = Some(format!("v1 {tag}"));
        device.model_v2 = Some(format!("v2 {tag}"));
        device.factory_default = Some(last.is_multiple_of(2));
        device
    }

    #[test]
    fn merge_takes_every_newer_single_value() {
        let mut older = filled("old", 1);
        older.merge(filled("new", 2));
        assert_eq!(older, {
            let mut expected = filled("new", 2);
            expected.macs = vec![mac(1)];
            expected
        });
    }

    #[test]
    fn merge_keeps_every_older_value_the_newer_reply_lacks() {
        let mut older = filled("old", 1);
        older.merge(DiscoveredDevice::new(mac(1)));
        assert_eq!(older, filled("old", 1));
    }

    #[test]
    fn merge_combines_the_lists() {
        let mut older = DiscoveredDevice::new(mac(1));
        older.add_ipv4(ip(1));
        older.add_unknown(0x30, &[1]);
        let mut newer = DiscoveredDevice::new(mac(1));
        newer.add_mac(mac(2));
        newer.add_ipv4(ip(2));
        newer.add_unknown(0x30, &[1]);
        newer.add_unknown(0x31, &[2]);
        older.merge(newer);
        assert_eq!(older.macs, [mac(1), mac(2)]);
        assert_eq!(older.ipv4, [ip(1), ip(2)]);
        assert_eq!(older.unknown.len(), 2);
    }

    #[test]
    fn round_trips_through_json() {
        let mut device = DiscoveredDevice::new(mac(1));
        device.ip = Some(ip(10));
        device.add_ipv4(ip(10));
        device.platform = Some("U7PG2".to_string());
        device.add_unknown(0x12, &[0, 0, 0, 1]);
        let json = serde_json::to_string(&device).unwrap();
        assert!(json.contains("\"mac\":\"00:00:5e:00:53:01\""));
        assert!(json.contains("\"ip\":\"192.0.2.10\""));
        let back: DiscoveredDevice = serde_json::from_str(&json).unwrap();
        assert_eq!(back, device);
    }
}
