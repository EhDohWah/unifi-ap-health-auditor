//! What the collectors report about one access point at one moment.
//!
//! Every measured value is an `Option`, because any collector can fail or
//! leave a field out. A missing value is never an error.

use std::fmt;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::mac::MacAddr;

/// Longest text kept from a device state this version does not know.
const MAX_OTHER_STATE_CHARS: usize = 64;

/// Who an access point is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApIdentity {
    /// The primary key everywhere, and the key for merging sources.
    pub mac: MacAddr,
    pub name: Option<String>,
    /// The model exactly as the source reported it, if it reported one.
    pub model_raw: Option<String>,
    /// The model's SKU, found through the reference database.
    pub model_sku: Option<String>,
    pub serial: Option<String>,
    pub ip: Option<IpAddr>,
    pub site: Option<String>,
    /// Whether the controller has adopted this AP. LAN-only devices are not.
    pub adopted: bool,
}

/// Everything the collectors found out about one AP during one audit.
///
/// `events` (legacy API, M8) and `log_evidence` (SSH, M11) are added in
/// those milestones, once real captures show their shape.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApSnapshot {
    pub identity: ApIdentity,
    pub collected_at: DateTime<Utc>,
    /// Which collectors ran, and the error of each one that failed.
    pub sources: Vec<SourceResult>,
    pub state: Option<DeviceState>,
    pub controller_supported: Option<bool>,
    pub firmware: Option<FirmwareVersion>,
    pub firmware_updatable: Option<bool>,
    pub adopted_at: Option<DateTime<Utc>>,
    pub uptime_sec: Option<u64>,
    pub cpu_pct: Option<f32>,
    pub mem_pct: Option<f32>,
    /// Load averages over 1, 5 and 15 minutes.
    pub load_avg: Option<[f32; 3]>,
    pub uplink: Option<Uplink>,
    pub radios: Vec<RadioSnapshot>,
    pub temperature_c: Option<f32>,
    pub client_count: Option<u32>,
    pub satisfaction: Option<u8>,
    pub flash_used_pct: Option<f32>,
}

/// One radio of an access point.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RadioSnapshot {
    pub band: Band,
    pub channel: Option<u16>,
    pub channel_width_mhz: Option<u16>,
    pub tx_retries_pct: Option<f32>,
    pub channel_util_pct: Option<f32>,
    pub client_count: Option<u32>,
    pub satisfaction: Option<u8>,
}

/// The AP's wired link to the network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Uplink {
    /// Negotiated link speed in Mbit/s.
    pub speed_mbps: Option<u32>,
    pub full_duplex: Option<bool>,
    /// Current traffic in bit/s.
    pub tx_rate_bps: Option<u64>,
    pub rx_rate_bps: Option<u64>,
}

/// Which collector produced data, and whether it failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceResult {
    pub source: SourceKind,
    /// `None` when the collector succeeded.
    pub error: Option<String>,
}

/// The data sources an audit can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    LanDiscovery,
    IntegrationApi,
    LegacyApi,
    Ssh,
}

/// A device state as the official Integration API reports it.
///
/// The ten named variants are the values listed in the Network API v11.0.97
/// reference. Any other value becomes `Other`, so a new controller release
/// can never make an audit fail.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Online,
    Offline,
    PendingAdoption,
    Updating,
    GettingReady,
    Adopting,
    Deleting,
    ConnectionInterrupted,
    Isolated,
    U5gIncorrectTopology,
    /// A value this version does not know, kept as text (at most 64 characters).
    Other(String),
}

impl DeviceState {
    /// Maps a `state` value from the Integration API, such as `"ONLINE"`.
    pub fn from_api(value: &str) -> DeviceState {
        match value {
            "ONLINE" => DeviceState::Online,
            "OFFLINE" => DeviceState::Offline,
            "PENDING_ADOPTION" => DeviceState::PendingAdoption,
            "UPDATING" => DeviceState::Updating,
            "GETTING_READY" => DeviceState::GettingReady,
            "ADOPTING" => DeviceState::Adopting,
            "DELETING" => DeviceState::Deleting,
            "CONNECTION_INTERRUPTED" => DeviceState::ConnectionInterrupted,
            "ISOLATED" => DeviceState::Isolated,
            "U5G_INCORRECT_TOPOLOGY" => DeviceState::U5gIncorrectTopology,
            other => DeviceState::Other(other.chars().take(MAX_OTHER_STATE_CHARS).collect()),
        }
    }
}

/// A Wi-Fi frequency band.
///
/// Written as "2.4", "5" and "6" in both the reference database TOML and the
/// JSON export, so the two can be compared directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Band {
    #[serde(rename = "2.4")]
    Ghz2_4,
    #[serde(rename = "5")]
    Ghz5,
    #[serde(rename = "6")]
    Ghz6,
}

impl Band {
    /// The band as written in files: "2.4", "5" or "6".
    pub fn as_str(self) -> &'static str {
        match self {
            Band::Ghz2_4 => "2.4",
            Band::Ghz5 => "5",
            Band::Ghz6 => "6",
        }
    }
}

impl fmt::Display for Band {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} GHz", self.as_str())
    }
}

/// A firmware version exactly as a source reported it, for example "6.8.2".
///
/// Parsing and ordering arrive in M5, after M3 has shown the real formats.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FirmwareVersion(String);

impl FirmwareVersion {
    pub fn new(raw: &str) -> FirmwareVersion {
        FirmwareVersion(raw.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bands_use_the_same_text_in_json_and_as_str() {
        for band in [Band::Ghz2_4, Band::Ghz5, Band::Ghz6] {
            let json = serde_json::to_string(&band).unwrap();
            assert_eq!(json, format!("\"{}\"", band.as_str()));
            let back: Band = serde_json::from_str(&json).unwrap();
            assert_eq!(back, band);
        }
    }

    #[test]
    fn band_rejects_unknown_text() {
        assert!(serde_json::from_str::<Band>("\"60\"").is_err());
        assert!(serde_json::from_str::<Band>("2.4").is_err());
    }

    #[test]
    fn band_displays_with_unit() {
        assert_eq!(Band::Ghz2_4.to_string(), "2.4 GHz");
    }

    #[test]
    fn every_api_state_has_a_named_variant() {
        let named = [
            ("ONLINE", DeviceState::Online),
            ("OFFLINE", DeviceState::Offline),
            ("PENDING_ADOPTION", DeviceState::PendingAdoption),
            ("UPDATING", DeviceState::Updating),
            ("GETTING_READY", DeviceState::GettingReady),
            ("ADOPTING", DeviceState::Adopting),
            ("DELETING", DeviceState::Deleting),
            ("CONNECTION_INTERRUPTED", DeviceState::ConnectionInterrupted),
            ("ISOLATED", DeviceState::Isolated),
            ("U5G_INCORRECT_TOPOLOGY", DeviceState::U5gIncorrectTopology),
        ];
        for (api_value, expected) in named {
            assert_eq!(DeviceState::from_api(api_value), expected);
        }
    }

    #[test]
    fn unknown_api_state_becomes_other() {
        assert_eq!(
            DeviceState::from_api("SOMETHING_NEW"),
            DeviceState::Other("SOMETHING_NEW".to_string())
        );
    }

    #[test]
    fn unknown_api_state_text_is_capped() {
        let long = "X".repeat(10_000);
        match DeviceState::from_api(&long) {
            DeviceState::Other(text) => assert_eq!(text.chars().count(), 64),
            state => panic!("expected Other, got {state:?}"),
        }
    }

    #[test]
    fn device_state_json_spelling() {
        let json = serde_json::to_string(&DeviceState::PendingAdoption).unwrap();
        assert_eq!(json, "\"pending_adoption\"");
        let json = serde_json::to_string(&DeviceState::Other("X".to_string())).unwrap();
        assert_eq!(json, r#"{"other":"X"}"#);
    }

    #[test]
    fn firmware_version_is_plain_text_in_json() {
        let version = FirmwareVersion::new("6.8.2.15592");
        let json = serde_json::to_string(&version).unwrap();
        assert_eq!(json, "\"6.8.2.15592\"");
        let back: FirmwareVersion = serde_json::from_str(&json).unwrap();
        assert_eq!(back, version);
    }

    #[test]
    fn firmware_version_keeps_the_text_exactly_as_reported() {
        assert_eq!(FirmwareVersion::new(" 6.8.2 ").as_str(), " 6.8.2 ");
    }
}
