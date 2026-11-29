//! The reference database: what each access point model is, where it stands
//! in Ubiquiti's lifecycle, and its latest firmware.
//!
//! The bundled copy is `refdb/models.toml`, compiled into the binary. The
//! functions here work only on text and dates passed in: no file access and
//! no clock reads.

use std::collections::{HashMap, HashSet};
use std::fmt;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::snapshot::{Band, FirmwareVersion};

/// The only `schema_version` this version of the tool reads.
pub const SCHEMA_VERSION: u32 = 1;

/// The file, or an entry in it, is stale when it is older than this.
pub const STALE_AFTER_DAYS: i64 = 90;

/// How far a date may be ahead of today before it counts as "in the future".
/// Dates in the file are the maintainer's local date and today is the UTC
/// date, so time zones alone can put a fresh date one day ahead.
pub const FUTURE_TOLERANCE_DAYS: i64 = 1;

/// The bundled copy, compiled into the binary.
const BUNDLED_TOML: &str = include_str!("../../../refdb/models.toml");

/// Where a model stands in Ubiquiti's product lifecycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    /// Not on Ubiquiti's Vintage and Legacy Products page.
    Supported,
    /// No longer made, but still receives critical fixes.
    Vintage,
    /// No longer updated.
    Legacy,
}

impl fmt::Display for Lifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Lifecycle::Supported => "Supported",
            Lifecycle::Vintage => "Vintage",
            Lifecycle::Legacy => "Legacy",
        };
        f.write_str(text)
    }
}

/// The whole reference database.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefDb {
    pub schema_version: u32,
    /// The date the file was last changed. Decides whether a local override
    /// is newer than the bundled copy.
    pub updated: NaiveDate,
    /// Written as `[[model]]` tables in the TOML file.
    #[serde(rename = "model", default)]
    pub models: Vec<ModelEntry>,
}

/// One access point model.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEntry {
    pub sku: String,
    pub display_name: String,
    /// Other names a source may report for this model.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// 4, 5, 6 or 7. A Wi-Fi 6 model with the "6" band is Wi-Fi 6E.
    pub wifi_generation: u8,
    pub bands: Vec<Band>,
    pub launched: Option<NaiveDate>,
    pub lifecycle: Lifecycle,
    pub latest_firmware: Option<FirmwareVersion>,
    pub latest_firmware_date: Option<NaiveDate>,
    pub uplink_mbps: Option<u32>,
    pub max_power_w: Option<f32>,
    /// Minimum and maximum, in degrees Celsius.
    pub operating_temp_c: Option<[i16; 2]>,
    #[serde(default)]
    pub advisories: Vec<String>,
    /// Web pages the values come from.
    #[serde(default)]
    pub sources: Vec<String>,
    /// The date someone last checked this entry against its sources.
    pub reviewed: NaiveDate,
}

/// Why a reference database file was rejected.
#[derive(Debug, Error)]
pub enum RefDbError {
    #[error("the reference database is not valid: {0}")]
    Parse(#[from] toml::de::Error),
    #[error(
        "the reference database has schema_version {found}, but this version of apaudit reads only version {expected}"
    )]
    UnsupportedSchema { found: u32, expected: u32 },
    #[error("the reference database lists no models")]
    NoModels,
    #[error("model {sku:?}: {problem}")]
    InvalidModel { sku: String, problem: String },
    #[error(
        "{name:?} names both {first:?} and {second:?}; every sku, display_name and alias must be unique"
    )]
    DuplicateName {
        name: String,
        first: String,
        second: String,
    },
}

/// How old the file and each of its entries are on a given day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgeReport {
    pub updated: NaiveDate,
    /// Negative when `updated` is after today.
    pub age_days: i64,
    pub stale: bool,
    /// `updated` is after today, usually a mistyped date.
    pub in_future: bool,
    pub models: Vec<ModelAge>,
}

/// How long ago one model entry was reviewed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelAge {
    pub sku: String,
    pub reviewed: NaiveDate,
    /// Negative when `reviewed` is after today.
    pub age_days: i64,
    pub stale: bool,
    pub in_future: bool,
}

impl RefDb {
    /// The copy compiled into the binary.
    pub fn bundled() -> Result<RefDb, RefDbError> {
        RefDb::parse(BUNDLED_TOML)
    }

    /// Reads and validates a reference database from TOML text.
    pub fn parse(text: &str) -> Result<RefDb, RefDbError> {
        // Read schema_version on its own first. A file written for a newer
        // version then gets a clear message instead of "unknown field".
        let version: SchemaVersionOnly = toml::from_str(text)?;
        if version.schema_version != SCHEMA_VERSION {
            return Err(RefDbError::UnsupportedSchema {
                found: version.schema_version,
                expected: SCHEMA_VERSION,
            });
        }
        let db: RefDb = toml::from_str(text)?;
        db.validate()?;
        Ok(db)
    }

    /// Finds the model a source reported, by sku, display name or alias.
    /// Letter case and surrounding spaces are ignored.
    pub fn find_model(&self, reported: &str) -> Option<&ModelEntry> {
        let wanted = normalize(reported);
        if wanted.is_empty() {
            return None;
        }
        self.models
            .iter()
            .find(|model| model.names().iter().any(|name| normalize(name) == wanted))
    }

    /// How old the file and each entry are on `today`.
    pub fn age_report(&self, today: NaiveDate) -> AgeReport {
        let age_days = days_between(self.updated, today);
        let models = self
            .models
            .iter()
            .map(|model| {
                let model_age = days_between(model.reviewed, today);
                ModelAge {
                    sku: model.sku.clone(),
                    reviewed: model.reviewed,
                    age_days: model_age,
                    stale: is_stale(model_age),
                    in_future: is_in_future(model_age),
                }
            })
            .collect();
        AgeReport {
            updated: self.updated,
            age_days,
            stale: is_stale(age_days),
            in_future: is_in_future(age_days),
            models,
        }
    }

    /// Checks the rules that the TOML types alone cannot express.
    fn validate(&self) -> Result<(), RefDbError> {
        if self.models.is_empty() {
            return Err(RefDbError::NoModels);
        }
        // Every name seen so far, normalized, with the SKU of its model.
        // Each model has already checked that its own names do not repeat.
        let mut owners: HashMap<String, &str> = HashMap::new();
        for model in &self.models {
            model.validate(self.updated)?;
            for name in model.names() {
                if let Some(first_sku) = owners.insert(normalize(name), model.sku.as_str()) {
                    return Err(RefDbError::DuplicateName {
                        name: name.to_string(),
                        first: first_sku.to_string(),
                        second: model.sku.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

impl ModelEntry {
    /// Every name a source may use for this model: sku, display name, aliases.
    pub fn names(&self) -> Vec<&str> {
        let mut names = vec![self.sku.as_str(), self.display_name.as_str()];
        for alias in &self.aliases {
            names.push(alias.as_str());
        }
        names
    }

    fn validate(&self, file_updated: NaiveDate) -> Result<(), RefDbError> {
        let invalid = |problem: &str| RefDbError::InvalidModel {
            sku: self.sku.clone(),
            problem: problem.to_string(),
        };
        if self.names().iter().any(|name| name.trim().is_empty()) {
            return Err(invalid("sku, display_name and aliases must not be empty"));
        }
        let mut seen = HashSet::new();
        for name in self.names() {
            if !seen.insert(normalize(name)) {
                return Err(invalid(
                    "sku, display_name and aliases must not repeat a name",
                ));
            }
        }
        if !(4..=7).contains(&self.wifi_generation) {
            return Err(invalid("wifi_generation must be 4, 5, 6 or 7"));
        }
        if self.bands.is_empty() {
            return Err(invalid("bands must list at least one band"));
        }
        let mut unique_bands = self.bands.clone();
        unique_bands.sort();
        unique_bands.dedup();
        if unique_bands.len() != self.bands.len() {
            return Err(invalid("bands lists the same band twice"));
        }
        if let Some([minimum, maximum]) = self.operating_temp_c
            && minimum > maximum
        {
            return Err(invalid("operating_temp_c minimum is above its maximum"));
        }
        if self.reviewed > file_updated {
            return Err(invalid(
                "reviewed is after the file's updated date; set updated to the newest reviewed date",
            ));
        }
        Ok(())
    }
}

/// Whether something this many days old is due for review.
pub fn is_stale(age_days: i64) -> bool {
    age_days > STALE_AFTER_DAYS
}

/// Whether a date this many days "old" is really after today, beyond what
/// time zones explain. That usually means a mistyped date.
pub fn is_in_future(age_days: i64) -> bool {
    age_days < -FUTURE_TOLERANCE_DAYS
}

/// The first key the parser reads; all other keys are ignored at this step.
#[derive(Deserialize)]
struct SchemaVersionOnly {
    schema_version: u32,
}

/// The form in which names are compared.
fn normalize(name: &str) -> String {
    name.trim().to_lowercase()
}

/// Whole days from `from` to `to`; negative when `to` is earlier.
fn days_between(from: NaiveDate, to: NaiveDate) -> i64 {
    (to - from).num_days()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Days;

    /// A small valid file. Each test changes one thing in it.
    const VALID: &str = r#"
schema_version = 1
updated = "2026-11-28"

[[model]]
sku = "UAP-AC-Pro"
display_name = "UniFi AC Pro"
aliases = ["AC Pro"]
wifi_generation = 5
bands = ["2.4", "5"]
launched = "2015-09-02"
lifecycle = "supported"
latest_firmware = "6.8.2"
latest_firmware_date = "2026-02-10"
uplink_mbps = 1000
max_power_w = 9.0
operating_temp_c = [-10, 70]
reviewed = "2026-11-28"

[[model]]
sku = "U6-Lite"
display_name = "UniFi U6 Lite"
aliases = ["U6 Lite"]
wifi_generation = 6
bands = ["2.4", "5"]
lifecycle = "vintage"
reviewed = "2026-11-01"
"#;

    /// VALID with `old` replaced by `new`. Fails if `old` is missing, so a
    /// typo in a test can never silently test the unchanged file.
    fn variant(old: &str, new: &str) -> String {
        assert!(VALID.contains(old), "{old:?} is not in VALID");
        VALID.replacen(old, new, 1)
    }

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).unwrap()
    }

    fn invalid_model_problem(text: &str) -> String {
        match RefDb::parse(text) {
            Err(RefDbError::InvalidModel { problem, .. }) => problem,
            other => panic!("expected InvalidModel, got {other:?}"),
        }
    }

    fn parse_error_text(text: &str) -> String {
        match RefDb::parse(text) {
            Err(RefDbError::Parse(error)) => error.to_string(),
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    // --- Reading the file

    #[test]
    fn valid_file_parses() {
        let db = RefDb::parse(VALID).unwrap();
        assert_eq!(db.schema_version, 1);
        assert_eq!(db.updated, date(2026, 11, 28));
        assert_eq!(db.models.len(), 2);

        let ac_pro = &db.models[0];
        assert_eq!(ac_pro.sku, "UAP-AC-Pro");
        assert_eq!(ac_pro.bands, vec![Band::Ghz2_4, Band::Ghz5]);
        assert_eq!(ac_pro.launched, Some(date(2015, 9, 2)));
        assert_eq!(ac_pro.lifecycle, Lifecycle::Supported);
        assert_eq!(ac_pro.latest_firmware, Some(FirmwareVersion::new("6.8.2")));
        assert_eq!(ac_pro.max_power_w, Some(9.0));
        assert_eq!(ac_pro.operating_temp_c, Some([-10, 70]));
    }

    #[test]
    fn optional_keys_may_be_left_out() {
        let db = RefDb::parse(VALID).unwrap();
        let u6 = &db.models[1];
        assert_eq!(u6.lifecycle, Lifecycle::Vintage);
        assert_eq!(u6.launched, None);
        assert_eq!(u6.latest_firmware, None);
        assert_eq!(u6.uplink_mbps, None);
        assert!(u6.advisories.is_empty());
        assert!(u6.sources.is_empty());
    }

    #[test]
    fn whole_numbers_are_accepted_for_power() {
        let text = variant("max_power_w = 9.0", "max_power_w = 9");
        let db = RefDb::parse(&text).unwrap();
        assert_eq!(db.models[0].max_power_w, Some(9.0));
    }

    #[test]
    fn bundled_file_is_valid() {
        let db = RefDb::bundled().unwrap();
        let skus: Vec<&str> = db.models.iter().map(|m| m.sku.as_str()).collect();
        assert_eq!(skus, ["UAP-AC-Pro", "UAP-AC-Lite", "U6-Lite", "U7-Lite"]);
    }

    /// One row of the seed table in docs/SPEC.md, plus the page that the
    /// launch date comes from.
    struct SeedRow {
        sku: &'static str,
        wifi_generation: u8,
        launched: NaiveDate,
        launch_source: &'static str,
        firmware: &'static str,
        firmware_date: NaiveDate,
        uplink_mbps: u32,
        max_power_w: f32,
        operating_temp_c: [i16; 2],
    }

    #[test]
    fn bundled_seed_values_match_the_spec() {
        let spec = [
            SeedRow {
                sku: "UAP-AC-Pro",
                wifi_generation: 5,
                launched: date(2015, 9, 2),
                launch_source: "https://www.ui.com/download/software/uap-ac-pro",
                firmware: "6.8.2",
                firmware_date: date(2026, 2, 10),
                uplink_mbps: 1000,
                max_power_w: 9.0,
                operating_temp_c: [-10, 70],
            },
            SeedRow {
                sku: "UAP-AC-Lite",
                wifi_generation: 5,
                launched: date(2015, 9, 2),
                launch_source: "https://ui.com/download/software/uap-ac-lite",
                firmware: "6.8.2",
                firmware_date: date(2026, 2, 10),
                uplink_mbps: 1000,
                max_power_w: 6.5,
                operating_temp_c: [-10, 70],
            },
            SeedRow {
                sku: "U6-Lite",
                wifi_generation: 6,
                launched: date(2020, 11, 13),
                launch_source: "https://web.archive.org/web/20201205013435/https://store.ui.com/collections/unifi-network-access-points/products/unifi-ap-6-lite",
                firmware: "6.7.57",
                firmware_date: date(2026, 9, 3),
                uplink_mbps: 1000,
                max_power_w: 12.0,
                operating_temp_c: [-30, 60],
            },
            SeedRow {
                sku: "U7-Lite",
                wifi_generation: 7,
                launched: date(2025, 2, 27),
                launch_source: "https://blog.ui.com/article/unifi-7-just-got-even-better",
                firmware: "8.8.14",
                firmware_date: date(2026, 11, 12),
                uplink_mbps: 2500,
                max_power_w: 13.0,
                operating_temp_c: [-30, 40],
            },
        ];
        let db = RefDb::bundled().unwrap();
        assert_eq!(db.models.len(), spec.len());
        for (model, row) in db.models.iter().zip(&spec) {
            assert_eq!(model.sku, row.sku);
            assert_eq!(model.wifi_generation, row.wifi_generation, "{}", row.sku);
            assert_eq!(model.bands, [Band::Ghz2_4, Band::Ghz5], "{}", row.sku);
            assert_eq!(model.launched, Some(row.launched), "{}", row.sku);
            assert!(
                model.sources.iter().any(|s| s == row.launch_source),
                "{} must list its launch-date source",
                row.sku
            );
            assert_eq!(model.lifecycle, Lifecycle::Supported, "{}", row.sku);
            let firmware = Some(FirmwareVersion::new(row.firmware));
            assert_eq!(model.latest_firmware, firmware, "{}", row.sku);
            assert_eq!(model.latest_firmware_date, Some(row.firmware_date));
            assert_eq!(model.uplink_mbps, Some(row.uplink_mbps), "{}", row.sku);
            assert_eq!(model.max_power_w, Some(row.max_power_w), "{}", row.sku);
            assert_eq!(model.operating_temp_c, Some(row.operating_temp_c));
        }
        let ac_pro = &db.models[0];
        assert!(ac_pro.advisories[0].starts_with("Community report:"));
    }

    // --- Rejecting bad files

    #[test]
    fn rejects_another_schema_version() {
        let text = variant("schema_version = 1", "schema_version = 2");
        assert!(matches!(
            RefDb::parse(&text),
            Err(RefDbError::UnsupportedSchema {
                found: 2,
                expected: 1
            })
        ));
    }

    #[test]
    fn a_newer_schema_is_reported_as_such_even_with_new_keys() {
        let text = variant(
            "schema_version = 1",
            "schema_version = 2\nsome_future_key = true",
        );
        assert!(matches!(
            RefDb::parse(&text),
            Err(RefDbError::UnsupportedSchema { found: 2, .. })
        ));
    }

    #[test]
    fn rejects_an_unknown_key() {
        let text = variant(
            "reviewed = \"2026-11-28\"",
            "reviewed = \"2026-11-28\"\nfirmware_branch = \"6.x\"",
        );
        assert!(parse_error_text(&text).contains("firmware_branch"));

        let at_top_level = variant(
            "updated = \"2026-11-28\"",
            "updated = \"2026-11-28\"\nmaintainer = \"someone\"",
        );
        assert!(parse_error_text(&at_top_level).contains("maintainer"));
    }

    #[test]
    fn rejects_a_missing_required_key() {
        let text = variant("reviewed = \"2026-11-01\"\n", "");
        assert!(parse_error_text(&text).contains("reviewed"));
    }

    #[test]
    fn parse_errors_name_the_line() {
        let text = variant("wifi_generation = 5", "wifi_generation = \"five\"");
        assert!(parse_error_text(&text).contains("line"));
    }

    #[test]
    fn rejects_an_unquoted_date() {
        let text = variant("updated = \"2026-11-28\"", "updated = 2026-11-28");
        parse_error_text(&text);
    }

    #[test]
    fn rejects_an_unknown_band_or_lifecycle() {
        parse_error_text(&variant(
            "bands = [\"2.4\", \"5\"]",
            "bands = [\"2.4\", \"60\"]",
        ));
        parse_error_text(&variant("bands = [\"2.4\", \"5\"]", "bands = [2.4, 5]"));
        parse_error_text(&variant(
            "lifecycle = \"supported\"",
            "lifecycle = \"retired\"",
        ));
    }

    #[test]
    fn rejects_a_file_without_models() {
        let text = "schema_version = 1\nupdated = \"2026-11-28\"\n";
        assert!(matches!(RefDb::parse(text), Err(RefDbError::NoModels)));
    }

    #[test]
    fn rejects_the_same_sku_twice_in_any_case() {
        let text = variant("sku = \"U6-Lite\"", "sku = \"uap-ac-pro\"");
        assert!(matches!(
            RefDb::parse(&text),
            Err(RefDbError::DuplicateName { .. })
        ));
    }

    #[test]
    fn rejects_an_alias_that_names_another_model() {
        let text = variant(
            "aliases = [\"U6 Lite\"]",
            "aliases = [\"U6 Lite\", \" ac pro \"]",
        );
        match RefDb::parse(&text) {
            Err(RefDbError::DuplicateName { first, second, .. }) => {
                assert_eq!(first, "UAP-AC-Pro");
                assert_eq!(second, "U6-Lite");
            }
            other => panic!("expected DuplicateName, got {other:?}"),
        }
    }

    #[test]
    fn rejects_a_name_repeated_within_one_model() {
        let repeats_sku = variant(
            "aliases = [\"AC Pro\"]",
            "aliases = [\"AC Pro\", \"uap-ac-pro\"]",
        );
        assert!(invalid_model_problem(&repeats_sku).contains("repeat"));
        let repeats_alias = variant(
            "aliases = [\"AC Pro\"]",
            "aliases = [\"AC Pro\", \" ac pro \"]",
        );
        assert!(invalid_model_problem(&repeats_alias).contains("repeat"));
    }

    #[test]
    fn rejects_empty_names() {
        invalid_model_problem(&variant("sku = \"U6-Lite\"", "sku = \" \""));
        invalid_model_problem(&variant(
            "display_name = \"UniFi U6 Lite\"",
            "display_name = \"\"",
        ));
        invalid_model_problem(&variant("aliases = [\"U6 Lite\"]", "aliases = [\"\"]"));
    }

    #[test]
    fn rejects_empty_or_repeated_bands() {
        let empty = variant("bands = [\"2.4\", \"5\"]", "bands = []");
        assert!(invalid_model_problem(&empty).contains("bands"));
        let repeated = variant("bands = [\"2.4\", \"5\"]", "bands = [\"5\", \"5\"]");
        assert!(invalid_model_problem(&repeated).contains("bands"));
    }

    #[test]
    fn rejects_a_wifi_generation_outside_4_to_7() {
        for generation in ["3", "8", "0"] {
            let text = variant(
                "wifi_generation = 5",
                &format!("wifi_generation = {generation}"),
            );
            assert!(invalid_model_problem(&text).contains("wifi_generation"));
        }
    }

    #[test]
    fn accepts_every_wifi_generation_from_4_to_7() {
        for generation in ["4", "5", "6", "7"] {
            let text = variant(
                "wifi_generation = 5",
                &format!("wifi_generation = {generation}"),
            );
            assert!(RefDb::parse(&text).is_ok(), "wifi_generation {generation}");
        }
    }

    #[test]
    fn rejects_an_upside_down_temperature_range() {
        let text = variant(
            "operating_temp_c = [-10, 70]",
            "operating_temp_c = [70, -10]",
        );
        assert!(invalid_model_problem(&text).contains("operating_temp_c"));
    }

    #[test]
    fn rejects_a_review_after_the_file_update() {
        let text = variant("reviewed = \"2026-11-01\"", "reviewed = \"2026-11-29\"");
        assert!(invalid_model_problem(&text).contains("reviewed"));
    }

    // --- Finding a model

    #[test]
    fn finds_a_model_by_any_of_its_names() {
        let db = RefDb::parse(VALID).unwrap();
        for reported in ["UAP-AC-Pro", "uap-ac-pro", "  UniFi AC Pro ", "ac pro"] {
            let model = db.find_model(reported).map(|m| m.sku.as_str());
            assert_eq!(model, Some("UAP-AC-Pro"), "{reported:?}");
        }
        let model = db.find_model("U6 LITE").map(|m| m.sku.as_str());
        assert_eq!(model, Some("U6-Lite"));
    }

    #[test]
    fn an_unknown_or_empty_model_finds_nothing() {
        let db = RefDb::parse(VALID).unwrap();
        for reported in ["UAP-AC-LR", "", "   ", "AC"] {
            assert!(db.find_model(reported).is_none(), "{reported:?}");
        }
    }

    #[test]
    fn names_lists_sku_display_name_and_aliases() {
        let db = RefDb::parse(VALID).unwrap();
        assert_eq!(
            db.models[0].names(),
            ["UAP-AC-Pro", "UniFi AC Pro", "AC Pro"]
        );
    }

    // --- Ages

    #[test]
    fn ninety_days_is_not_stale_but_ninety_one_is() {
        assert!(!is_stale(90));
        assert!(is_stale(91));
        assert!(!is_stale(0));
        assert!(!is_stale(-5));
    }

    #[test]
    fn one_day_ahead_is_time_zones_but_two_is_the_future() {
        assert!(!is_in_future(0));
        assert!(!is_in_future(-1));
        assert!(is_in_future(-2));
    }

    #[test]
    fn age_report_flags_a_date_in_the_future() {
        let db = RefDb::parse(VALID).unwrap();
        let report = db.age_report(date(2026, 11, 27));
        assert_eq!(report.age_days, -1);
        assert!(!report.in_future);

        let report = db.age_report(date(2026, 11, 20));
        assert_eq!(report.age_days, -8);
        assert!(report.in_future);
        assert!(!report.stale);
        // AC Pro was reviewed on 2026-11-28, U6 Lite on 2026-11-01.
        assert!(report.models[0].in_future);
        assert!(!report.models[1].in_future);
    }

    #[test]
    fn age_report_on_the_day_of_the_update() {
        let db = RefDb::parse(VALID).unwrap();
        let report = db.age_report(date(2026, 11, 28));
        assert_eq!(report.updated, date(2026, 11, 28));
        assert_eq!(report.age_days, 0);
        assert!(!report.stale);
        assert_eq!(report.models.len(), 2);
        assert_eq!(report.models[1].sku, "U6-Lite");
        assert_eq!(report.models[1].reviewed, date(2026, 11, 1));
        assert_eq!(report.models[1].age_days, 27);
    }

    #[test]
    fn age_report_at_the_ninety_day_boundary() {
        let db = RefDb::parse(VALID).unwrap();
        let day_90 = date(2026, 11, 28).checked_add_days(Days::new(90)).unwrap();
        let report = db.age_report(day_90);
        assert_eq!(report.age_days, 90);
        assert!(!report.stale);
        // The U6 Lite entry was reviewed 27 days before the file update.
        assert_eq!(report.models[1].age_days, 117);
        assert!(report.models[1].stale);

        let day_91 = day_90.checked_add_days(Days::new(1)).unwrap();
        assert!(db.age_report(day_91).stale);
    }
}
