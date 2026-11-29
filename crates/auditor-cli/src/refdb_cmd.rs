//! Output for `apaudit refdb show` and `apaudit refdb check`.
//!
//! The reference data, its validation and the age rules live in
//! `auditor_core::refdb`. This module only turns them into text.

use anyhow::Context;
use auditor_core::refdb::{AgeReport, ModelEntry, RefDb, STALE_AFTER_DAYS};
use chrono::NaiveDate;
use comfy_table::{Table, presets};

use crate::Output;

/// Every model in the reference data.
pub fn show() -> anyhow::Result<Output> {
    let db = load()?;
    Ok(Output {
        text: render_show(&db),
        warnings: Vec::new(),
    })
}

/// How long ago each entry was reviewed. Stale or future dates give warnings,
/// not an error, so the command still exits 0.
pub fn check(today: NaiveDate) -> anyhow::Result<Output> {
    let db = load()?;
    Ok(check_db(&db, today))
}

fn load() -> anyhow::Result<RefDb> {
    RefDb::bundled().context("the reference data built into apaudit is invalid")
}

fn check_db(db: &RefDb, today: NaiveDate) -> Output {
    let report = db.age_report(today);
    Output {
        text: render_check(db, &report),
        warnings: warnings(&report),
    }
}

fn render_show(db: &RefDb) -> String {
    let mut table = new_table();
    table.set_header(vec![
        "SKU",
        "Name",
        "Wi-Fi",
        "Bands (GHz)",
        "Launched",
        "Lifecycle",
        "Latest firmware",
        "Uplink",
        "Max power",
        "Temp (C)",
    ]);
    for model in &db.models {
        table.add_row(vec![
            model.sku.clone(),
            model.display_name.clone(),
            model.wifi_generation.to_string(),
            bands(model),
            optional_date(model.launched),
            model.lifecycle.to_string(),
            firmware(model),
            uplink(model.uplink_mbps),
            power(model.max_power_w),
            temperature(model.operating_temp_c),
        ]);
    }

    let mut lines = vec![
        format!(
            "Reference data built into apaudit: updated {}, {} models.",
            db.updated,
            db.models.len()
        ),
        String::new(),
        table.to_string(),
    ];
    let with_aliases: Vec<&ModelEntry> =
        db.models.iter().filter(|m| !m.aliases.is_empty()).collect();
    if !with_aliases.is_empty() {
        lines.push(String::new());
        lines.push("Also matched by these names:".to_string());
        for model in with_aliases {
            lines.push(format!("  {}: {}", model.sku, model.aliases.join(", ")));
        }
    }
    let with_advisories: Vec<&ModelEntry> = db
        .models
        .iter()
        .filter(|m| !m.advisories.is_empty())
        .collect();
    if !with_advisories.is_empty() {
        lines.push(String::new());
        lines.push("Advisories:".to_string());
        for model in with_advisories {
            for advisory in &model.advisories {
                lines.push(format!("  {}: {advisory}", model.sku));
            }
        }
    }
    lines.join("\n")
}

fn render_check(db: &RefDb, report: &AgeReport) -> String {
    let mut table = new_table();
    table.set_header(vec!["SKU", "Reviewed", "Age", "Status"]);
    for model in &report.models {
        table.add_row(vec![
            model.sku.clone(),
            model.reviewed.to_string(),
            age(model.age_days, model.in_future),
            status(model.stale, model.in_future).to_string(),
        ]);
    }
    [
        format!(
            "Reference data built into apaudit is valid: schema version {}, {} models.",
            db.schema_version,
            db.models.len()
        ),
        format!(
            "Last updated {} ({}). Status: {}.",
            report.updated,
            age(report.age_days, report.in_future),
            status(report.stale, report.in_future)
        ),
        String::new(),
        table.to_string(),
    ]
    .join("\n")
}

/// One warning per problem: the file's date first, then each stale entry.
fn warnings(report: &AgeReport) -> Vec<String> {
    let mut warnings = Vec::new();
    if report.in_future {
        warnings.push(format!(
            "the reference data's updated date {} is {}. Check the date.",
            report.updated,
            age(report.age_days, true)
        ));
    }
    if report.stale {
        warnings.push(format!(
            "the reference data was last updated {}, more than {STALE_AFTER_DAYS} days. \
             Re-check the models against the pages in their sources.",
            age(report.age_days, false)
        ));
    }
    for model in report.models.iter().filter(|m| m.stale) {
        warnings.push(format!(
            "{} was last reviewed {}, more than {STALE_AFTER_DAYS} days.",
            model.sku,
            age(model.age_days, false)
        ));
    }
    warnings
}

/// A plain ASCII table, so it displays the same in every terminal.
fn new_table() -> Table {
    let mut table = Table::new();
    table.load_style(presets::ASCII_FULL_CONDENSED);
    table
}

/// "today", "3 days ago" or "8 days in the future". An age of -1 counts as
/// today, because the dates are local and today is the UTC date.
fn age(age_days: i64, in_future: bool) -> String {
    if in_future {
        format!("{} in the future", days(-age_days))
    } else if age_days <= 0 {
        "today".to_string()
    } else {
        format!("{} ago", days(age_days))
    }
}

fn status(stale: bool, in_future: bool) -> &'static str {
    if in_future {
        "Check date"
    } else if stale {
        "Review due"
    } else {
        "OK"
    }
}

fn days(count: i64) -> String {
    if count == 1 {
        "1 day".to_string()
    } else {
        format!("{count} days")
    }
}

fn bands(model: &ModelEntry) -> String {
    let names: Vec<&str> = model.bands.iter().map(|band| band.as_str()).collect();
    names.join(", ")
}

fn optional_date(date: Option<NaiveDate>) -> String {
    match date {
        Some(date) => date.to_string(),
        None => "-".to_string(),
    }
}

fn firmware(model: &ModelEntry) -> String {
    match (&model.latest_firmware, model.latest_firmware_date) {
        (Some(version), Some(date)) => format!("{version} ({date})"),
        (Some(version), None) => version.to_string(),
        (None, _) => "-".to_string(),
    }
}

fn uplink(mbps: Option<u32>) -> String {
    match mbps {
        None => "-".to_string(),
        Some(mbps) if mbps >= 1000 => format!("{} GbE", f64::from(mbps) / 1000.0),
        Some(mbps) => format!("{mbps} Mbps"),
    }
}

fn power(watts: Option<f32>) -> String {
    match watts {
        Some(watts) => format!("{watts} W"),
        None => "-".to_string(),
    }
}

fn temperature(range: Option<[i16; 2]>) -> String {
    match range {
        Some([minimum, maximum]) => format!("{minimum} to {maximum}"),
        None => "-".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Days;

    /// Fixed test data, so these tests do not change when the bundled
    /// reference data is updated. The U7 Lite entry was reviewed 30 days
    /// before the file was last updated.
    const SAMPLE: &str = r#"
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
advisories = ["Community report: a test advisory."]
reviewed = "2026-11-28"

[[model]]
sku = "U7-Lite"
display_name = "UniFi U7 Lite"
wifi_generation = 7
bands = ["2.4", "5"]
lifecycle = "vintage"
latest_firmware = "8.8.14"
uplink_mbps = 2500
max_power_w = 13.0
reviewed = "2026-10-29"
"#;

    fn sample() -> RefDb {
        RefDb::parse(SAMPLE).unwrap()
    }

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).unwrap()
    }

    fn days_after_update(count: u64) -> NaiveDate {
        date(2026, 11, 28)
            .checked_add_days(Days::new(count))
            .unwrap()
    }

    #[test]
    fn show_lists_every_model_with_its_values() {
        let text = render_show(&sample());
        for expected in [
            "updated 2026-11-28, 2 models",
            "| UAP-AC-Pro ",
            "| UniFi U7 Lite ",
            "| 2.4, 5 ",
            "| 2015-09-02 ",
            "| 6.8.2 (2026-02-10) ",
            "| 8.8.14 ",
            "| Vintage ",
            "| 1 GbE ",
            "| 2.5 GbE ",
            "| 13 W ",
            "| -10 to 70 ",
            "  UAP-AC-Pro: AC Pro",
            "  UAP-AC-Pro: Community report: a test advisory.",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
        }
        // The U7 Lite has no aliases, launch date or temperature range.
        assert!(!text.contains("U7-Lite: "));
        assert!(text.contains("| - "));
    }

    #[test]
    fn show_lists_every_bundled_model() {
        let db = RefDb::bundled().unwrap();
        let text = render_show(&db);
        for model in &db.models {
            assert!(text.contains(&model.sku), "{}", model.sku);
        }
    }

    #[test]
    fn output_is_plain_ascii() {
        let db = RefDb::bundled().unwrap();
        assert!(render_show(&db).is_ascii());
        assert!(check_db(&db, db.updated).text.is_ascii());
    }

    #[test]
    fn check_on_the_day_of_the_update() {
        let output = check_db(&sample(), date(2026, 11, 28));
        assert!(
            output
                .text
                .contains("is valid: schema version 1, 2 models.")
        );
        assert!(
            output
                .text
                .contains("Last updated 2026-11-28 (today). Status: OK.")
        );
        assert!(output.text.contains("| 30 days ago "));
        assert!(output.warnings.is_empty());
    }

    #[test]
    fn one_day_ahead_counts_as_today() {
        let output = check_db(&sample(), date(2026, 11, 27));
        assert!(output.text.contains("(today). Status: OK."));
        assert!(output.warnings.is_empty());
    }

    #[test]
    fn check_warns_only_about_what_is_stale() {
        let output = check_db(&sample(), days_after_update(61));
        assert_eq!(
            output.warnings,
            ["U7-Lite was last reviewed 91 days ago, more than 90 days."]
        );
        assert!(output.text.contains("| 91 days ago | Review due "));
        assert!(output.text.contains("(61 days ago). Status: OK."));
    }

    #[test]
    fn check_warns_about_the_file_after_ninety_days() {
        let output = check_db(&sample(), days_after_update(91));
        assert_eq!(output.warnings.len(), 3);
        assert!(output.warnings[0].contains("last updated 91 days ago, more than 90 days"));
        assert!(output.text.contains("Status: Review due."));
    }

    #[test]
    fn check_warns_about_a_date_in_the_future() {
        let output = check_db(&sample(), date(2026, 11, 20));
        assert_eq!(
            output.warnings,
            [
                "the reference data's updated date 2026-11-28 is 8 days in the future. Check the date."
            ]
        );
        assert!(
            output
                .text
                .contains("(8 days in the future). Status: Check date.")
        );
    }

    #[test]
    fn check_succeeds_on_stale_bundled_data() {
        // Stale data is a warning, never an error, so `refdb check` exits 0.
        let updated = RefDb::bundled().unwrap().updated;
        for later in [91, 365] {
            let today = updated.checked_add_days(Days::new(later)).unwrap();
            let output = check(today).unwrap();
            assert!(!output.warnings.is_empty());
        }
    }

    #[test]
    fn formats_values_for_the_table() {
        assert_eq!(uplink(Some(1000)), "1 GbE");
        assert_eq!(uplink(Some(2500)), "2.5 GbE");
        assert_eq!(uplink(Some(100)), "100 Mbps");
        assert_eq!(uplink(None), "-");
        assert_eq!(power(Some(9.0)), "9 W");
        assert_eq!(power(Some(6.5)), "6.5 W");
        assert_eq!(temperature(Some([-10, 70])), "-10 to 70");
        assert_eq!(age(0, false), "today");
        assert_eq!(age(-1, false), "today");
        assert_eq!(age(1, false), "1 day ago");
        assert_eq!(age(91, false), "91 days ago");
        assert_eq!(age(-8, true), "8 days in the future");
    }
}
