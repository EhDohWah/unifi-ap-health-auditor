//! Identifiers of the health checks, such as "HW-01".

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Longest text kept from an unknown check id in an error message.
const MAX_ERROR_TEXT_CHARS: usize = 32;

/// The three scored categories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Hardware,
    Lifecycle,
    Performance,
}

/// One health check from `docs/SPEC.md`, "Health checks and scoring".
///
/// Written as its spec id, such as "HW-01", in JSON and on the command line.
/// [`CheckId::as_str`] is the single place that spells each id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum CheckId {
    Hw01,
    Hw02,
    Hw03,
    Hw04,
    Hw05,
    Hw06,
    Hw07,
    Hw08,
    Hw09,
    Hw10,
    Lc01,
    Lc02,
    Lc03,
    Lc04,
    Lc05,
    Lc06,
    Lc07,
    Lc08,
    Pf01,
    Pf02,
    Pf03,
    Pf04,
    Pf05,
}

/// The text is not one of the check ids.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("unknown check id {0:?}; check ids look like \"HW-01\"")]
pub struct UnknownCheckId(String);

impl CheckId {
    /// Every check, in spec order.
    pub const ALL: [CheckId; 23] = [
        CheckId::Hw01,
        CheckId::Hw02,
        CheckId::Hw03,
        CheckId::Hw04,
        CheckId::Hw05,
        CheckId::Hw06,
        CheckId::Hw07,
        CheckId::Hw08,
        CheckId::Hw09,
        CheckId::Hw10,
        CheckId::Lc01,
        CheckId::Lc02,
        CheckId::Lc03,
        CheckId::Lc04,
        CheckId::Lc05,
        CheckId::Lc06,
        CheckId::Lc07,
        CheckId::Lc08,
        CheckId::Pf01,
        CheckId::Pf02,
        CheckId::Pf03,
        CheckId::Pf04,
        CheckId::Pf05,
    ];

    /// The id as written in the spec, such as "HW-01".
    pub fn as_str(self) -> &'static str {
        match self {
            CheckId::Hw01 => "HW-01",
            CheckId::Hw02 => "HW-02",
            CheckId::Hw03 => "HW-03",
            CheckId::Hw04 => "HW-04",
            CheckId::Hw05 => "HW-05",
            CheckId::Hw06 => "HW-06",
            CheckId::Hw07 => "HW-07",
            CheckId::Hw08 => "HW-08",
            CheckId::Hw09 => "HW-09",
            CheckId::Hw10 => "HW-10",
            CheckId::Lc01 => "LC-01",
            CheckId::Lc02 => "LC-02",
            CheckId::Lc03 => "LC-03",
            CheckId::Lc04 => "LC-04",
            CheckId::Lc05 => "LC-05",
            CheckId::Lc06 => "LC-06",
            CheckId::Lc07 => "LC-07",
            CheckId::Lc08 => "LC-08",
            CheckId::Pf01 => "PF-01",
            CheckId::Pf02 => "PF-02",
            CheckId::Pf03 => "PF-03",
            CheckId::Pf04 => "PF-04",
            CheckId::Pf05 => "PF-05",
        }
    }

    /// The category whose score this check affects.
    pub fn category(self) -> Category {
        match self {
            CheckId::Hw01
            | CheckId::Hw02
            | CheckId::Hw03
            | CheckId::Hw04
            | CheckId::Hw05
            | CheckId::Hw06
            | CheckId::Hw07
            | CheckId::Hw08
            | CheckId::Hw09
            | CheckId::Hw10 => Category::Hardware,
            CheckId::Lc01
            | CheckId::Lc02
            | CheckId::Lc03
            | CheckId::Lc04
            | CheckId::Lc05
            | CheckId::Lc06
            | CheckId::Lc07
            | CheckId::Lc08 => Category::Lifecycle,
            CheckId::Pf01 | CheckId::Pf02 | CheckId::Pf03 | CheckId::Pf04 | CheckId::Pf05 => {
                Category::Performance
            }
        }
    }
}

impl FromStr for CheckId {
    type Err = UnknownCheckId;

    /// Accepts the id in any letter case, such as "hw-01".
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let wanted = text.trim();
        for id in CheckId::ALL {
            if id.as_str().eq_ignore_ascii_case(wanted) {
                return Ok(id);
            }
        }
        Err(UnknownCheckId(
            wanted.chars().take(MAX_ERROR_TEXT_CHARS).collect(),
        ))
    }
}

impl TryFrom<String> for CheckId {
    type Error = UnknownCheckId;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<CheckId> for String {
    fn from(id: CheckId) -> String {
        id.as_str().to_string()
    }
}

impl fmt::Display for CheckId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_are_ten_hardware_eight_lifecycle_and_five_performance_checks() {
        let count = |category| {
            CheckId::ALL
                .iter()
                .filter(|id| id.category() == category)
                .count()
        };
        assert_eq!(count(Category::Hardware), 10);
        assert_eq!(count(Category::Lifecycle), 8);
        assert_eq!(count(Category::Performance), 5);
    }

    #[test]
    fn each_id_prefix_matches_its_category() {
        for id in CheckId::ALL {
            let prefix = match id.category() {
                Category::Hardware => "HW-",
                Category::Lifecycle => "LC-",
                Category::Performance => "PF-",
            };
            assert!(id.as_str().starts_with(prefix), "{id}");
        }
    }

    #[test]
    fn each_id_is_spelled_like_its_variant_name() {
        for id in CheckId::ALL {
            let name = format!("{id:?}"); // for example "Hw03"
            let expected = format!("{}-{}", name[..2].to_uppercase(), &name[2..]);
            assert_eq!(id.as_str(), expected);
        }
    }

    #[test]
    fn every_id_is_spelled_uniquely() {
        let mut spellings: Vec<&str> = CheckId::ALL.iter().map(|id| id.as_str()).collect();
        spellings.sort();
        spellings.dedup();
        assert_eq!(spellings.len(), CheckId::ALL.len());
    }

    #[test]
    fn every_id_round_trips_through_json() {
        for id in CheckId::ALL {
            let json = serde_json::to_string(&id).unwrap();
            assert_eq!(json, format!("\"{}\"", id.as_str()));
            let back: CheckId = serde_json::from_str(&json).unwrap();
            assert_eq!(back, id);
        }
    }

    #[test]
    fn parses_in_any_case_with_spaces_around() {
        assert_eq!(" hw-02 ".parse::<CheckId>(), Ok(CheckId::Hw02));
        assert_eq!("PF-05".parse::<CheckId>(), Ok(CheckId::Pf05));
    }

    #[test]
    fn rejects_unknown_ids() {
        for text in ["", "HW-11", "HW01", "XX-01", "LC-00"] {
            assert!(text.parse::<CheckId>().is_err(), "{text:?}");
        }
        assert!(serde_json::from_str::<CheckId>("\"HW-99\"").is_err());
    }

    #[test]
    fn unknown_id_error_text_is_capped() {
        let error = "X".repeat(10_000).parse::<CheckId>().unwrap_err();
        assert!(error.to_string().len() < 100);
    }
}
