//! MAC addresses: the key that identifies an access point everywhere.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// A 48-bit MAC address.
///
/// Reads `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff` in any letter case.
/// Always displays and serializes as lowercase, colon-separated text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MacAddr([u8; 6]);

/// The text was not a MAC address.
///
/// The text itself is left out of the message on purpose, so a real address
/// can never leak into a log through an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("invalid MAC address: expected six hex pairs separated by ':' or '-'")]
pub struct MacParseError;

impl MacAddr {
    pub const fn new(bytes: [u8; 6]) -> MacAddr {
        MacAddr(bytes)
    }

    pub const fn bytes(self) -> [u8; 6] {
        self.0
    }
}

impl FromStr for MacAddr {
    type Err = MacParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        // Six pairs and five separators are exactly 17 characters. Checking
        // the length first also turns away oversized input before any work.
        if text.len() != 17 {
            return Err(MacParseError);
        }
        let separator = if text.contains('-') { '-' } else { ':' };
        let parts: Vec<&str> = text.split(separator).collect();
        if parts.len() != 6 {
            return Err(MacParseError);
        }
        let mut bytes = [0u8; 6];
        for (byte, part) in bytes.iter_mut().zip(parts) {
            // u8::from_str_radix alone would also accept a sign such as "+f".
            if part.len() != 2 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(MacParseError);
            }
            *byte = u8::from_str_radix(part, 16).map_err(|_| MacParseError)?;
        }
        Ok(MacAddr(bytes))
    }
}

impl TryFrom<String> for MacAddr {
    type Error = MacParseError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<MacAddr> for String {
    fn from(mac: MacAddr) -> String {
        mac.to_string()
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [b0, b1, b2, b3, b4, b5] = self.0;
        write!(f, "{b0:02x}:{b1:02x}:{b2:02x}:{b3:02x}:{b4:02x}:{b5:02x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From the documentation range 00:00:5e:00:53:00 to ff (RFC 7042).
    const DOC_MAC: MacAddr = MacAddr::new([0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]);

    #[test]
    fn parses_lowercase_with_colons() {
        assert_eq!("00:00:5e:00:53:01".parse::<MacAddr>(), Ok(DOC_MAC));
    }

    #[test]
    fn parses_uppercase_with_hyphens() {
        assert_eq!("00-00-5E-00-53-01".parse::<MacAddr>(), Ok(DOC_MAC));
    }

    #[test]
    fn ignores_surrounding_whitespace() {
        assert_eq!(" 00:00:5e:00:53:01\n".parse::<MacAddr>(), Ok(DOC_MAC));
    }

    #[test]
    fn displays_lowercase_with_colons() {
        let mac = MacAddr::new([0x00, 0x00, 0x5E, 0x00, 0x53, 0xAF]);
        assert_eq!(mac.to_string(), "00:00:5e:00:53:af");
    }

    #[test]
    fn rejects_malformed_text() {
        let bad = [
            "",
            "00:00:5e:00:53",
            "00:00:5e:00:53:01:02",
            "00:00:5e:00:53:zz",
            "00:00:5e:00-53:01",
            "+0:00:5e:00:53:01",
            "000:0:5e:00:53:01",
            "00::5e:00:53:01:0",
            "00005e005301",
            "00:00:5e:00:53:1",
            "00:00:5é:00:53:1",
        ];
        for text in bad {
            assert_eq!(text.parse::<MacAddr>(), Err(MacParseError), "{text:?}");
        }
    }

    #[test]
    fn rejects_very_long_input() {
        let text = "00:".repeat(100_000);
        assert_eq!(text.parse::<MacAddr>(), Err(MacParseError));
    }

    #[test]
    fn error_message_does_not_repeat_the_input() {
        let error = "00:00:5e:00:53:zz".parse::<MacAddr>().unwrap_err();
        assert!(!error.to_string().contains("5e"));
    }

    #[test]
    fn serializes_as_lowercase_text() {
        assert_eq!(
            serde_json::to_string(&DOC_MAC).unwrap(),
            "\"00:00:5e:00:53:01\""
        );
    }

    #[test]
    fn deserializes_from_any_accepted_format() {
        let mac: MacAddr = serde_json::from_str("\"00-00-5E-00-53-01\"").unwrap();
        assert_eq!(mac, DOC_MAC);
    }

    #[test]
    fn deserialize_rejects_invalid_text() {
        assert!(serde_json::from_str::<MacAddr>("\"not a mac\"").is_err());
        assert!(serde_json::from_str::<MacAddr>("42").is_err());
    }
}
