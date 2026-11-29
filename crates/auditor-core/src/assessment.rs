//! The result of an audit: findings, scores and verdicts.
//!
//! The JSON export is the serialized [`Audit`], so the export format and the
//! storage format cannot drift apart.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::check_id::{Category, CheckId};
use crate::snapshot::ApIdentity;

/// Version of the [`Audit`] JSON format. Raise it when the format changes.
pub const AUDIT_SCHEMA_VERSION: u32 = 1;

/// Keep it, monitor it, or replace it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Keep,
    Monitor,
    Replace,
}

/// How much of the applicable checks could be evaluated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// How serious a finding is, from least to most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Minor,
    Major,
    Critical,
}

/// Something to try before replacing an AP, such as another PoE port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOutStep {
    pub text: String,
    /// Whether the user has marked this step done.
    pub done: bool,
}

/// One problem a check found, with the evidence behind it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub check_id: CheckId,
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    /// Numbers, dates and quoted log lines that support the finding.
    pub evidence: Vec<String>,
    /// Points taken off the category score.
    pub penalty: u8,
    /// What to try before replacing the AP.
    pub rule_out: Vec<RuleOutStep>,
    /// A verdict this finding imposes, if any.
    pub forces: Option<Verdict>,
}

/// What one check concluded about one AP.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Pass,
    Finding(Finding),
    /// The check's input was missing, so it could not run.
    NotEvaluated {
        reason: String,
    },
}

/// A check that could not run, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotEvaluated {
    pub check_id: CheckId,
    pub reason: String,
}

/// Score per category. `None` when the category had no evaluated check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryScores {
    pub hardware: Option<u8>,
    pub lifecycle: Option<u8>,
    pub performance: Option<u8>,
}

/// The verdict for one AP, with everything that produced it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApAssessment {
    pub identity: ApIdentity,
    /// 0 to 100. `None` when the AP is not online (check HW-01).
    pub score: Option<u8>,
    pub category_scores: CategoryScores,
    pub verdict: Verdict,
    pub confidence: Confidence,
    /// One generated sentence, such as "Monitor (score 63). ...".
    pub summary: String,
    /// Sorted by penalty, largest first.
    pub findings: Vec<Finding>,
    pub not_evaluated: Vec<NotEvaluated>,
}

/// One audit of one site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audit {
    /// Always [`AUDIT_SCHEMA_VERSION`] when written by this version.
    pub schema_version: u32,
    pub id: Uuid,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub site: String,
    pub controller_version: Option<String>,
    pub tool_version: String,
    pub refdb_version: String,
    pub assessments: Vec<ApAssessment>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::MacAddr;
    use chrono::NaiveDate;
    use serde_json::{Value, json};

    fn time(hour: u32, minute: u32) -> DateTime<Utc> {
        NaiveDate::from_ymd_opt(2026, 11, 28)
            .unwrap()
            .and_hms_opt(hour, minute, 0)
            .unwrap()
            .and_utc()
    }

    /// Two APs: one offline (no score), one healthy. Addresses are from the
    /// documentation ranges (RFC 7042 MACs, RFC 5737 IPs), never real ones.
    fn sample_audit() -> Audit {
        let offline = ApAssessment {
            identity: ApIdentity {
                mac: "00:00:5e:00:53:01".parse::<MacAddr>().unwrap(),
                name: Some("Hall".to_string()),
                model_raw: Some("UAP-AC-Pro".to_string()),
                model_sku: Some("UAP-AC-Pro".to_string()),
                serial: None,
                ip: Some("192.0.2.10".parse().unwrap()),
                site: Some("Default".to_string()),
                adopted: true,
            },
            score: None,
            category_scores: CategoryScores {
                hardware: None,
                lifecycle: None,
                performance: None,
            },
            verdict: Verdict::Monitor,
            confidence: Confidence::Low,
            summary: "Monitor (no score). Device not online.".to_string(),
            findings: vec![Finding {
                check_id: CheckId::Hw01,
                category: Category::Hardware,
                severity: Severity::Major,
                title: "Device not online".to_string(),
                evidence: vec!["state OFFLINE".to_string()],
                penalty: 0,
                rule_out: vec![RuleOutStep {
                    text: "Check the PoE port.".to_string(),
                    done: false,
                }],
                forces: Some(Verdict::Monitor),
            }],
            not_evaluated: vec![NotEvaluated {
                check_id: CheckId::Pf01,
                reason: "no radio statistics".to_string(),
            }],
        };
        let healthy = ApAssessment {
            identity: ApIdentity {
                mac: "00:00:5e:00:53:02".parse::<MacAddr>().unwrap(),
                name: None,
                model_raw: None,
                model_sku: None,
                serial: None,
                ip: None,
                site: None,
                adopted: false,
            },
            score: Some(100),
            category_scores: CategoryScores {
                hardware: Some(100),
                lifecycle: Some(100),
                performance: None,
            },
            verdict: Verdict::Keep,
            confidence: Confidence::High,
            summary: "Keep (score 100).".to_string(),
            findings: Vec::new(),
            not_evaluated: Vec::new(),
        };
        Audit {
            schema_version: AUDIT_SCHEMA_VERSION,
            id: Uuid::from_u128(0x67e5_5044_10b1_426f_9247_bb68_0e5f_e0c8),
            started_at: time(9, 0),
            finished_at: time(9, 1),
            site: "Default".to_string(),
            controller_version: Some("10.0.0".to_string()),
            tool_version: "0.1.0".to_string(),
            refdb_version: "2026-11-28".to_string(),
            assessments: vec![offline, healthy],
        }
    }

    #[test]
    fn audit_round_trips_through_json() {
        let audit = sample_audit();
        let text = serde_json::to_string_pretty(&audit).unwrap();
        let back: Audit = serde_json::from_str(&text).unwrap();
        assert_eq!(back, audit);
    }

    #[test]
    fn audit_json_uses_the_documented_spellings() {
        let value = serde_json::to_value(sample_audit()).unwrap();
        assert_eq!(value["schema_version"], json!(1));
        assert_eq!(value["id"], json!("67e55044-10b1-426f-9247-bb680e5fe0c8"));
        assert_eq!(value["started_at"], json!("2026-11-28T09:00:00Z"));

        let offline = &value["assessments"][0];
        assert_eq!(offline["score"], Value::Null);
        assert_eq!(offline["verdict"], json!("monitor"));
        assert_eq!(offline["confidence"], json!("low"));
        assert_eq!(offline["identity"]["mac"], json!("00:00:5e:00:53:01"));
        assert_eq!(offline["identity"]["ip"], json!("192.0.2.10"));
        assert_eq!(offline["findings"][0]["check_id"], json!("HW-01"));
        assert_eq!(offline["findings"][0]["category"], json!("hardware"));
        assert_eq!(offline["findings"][0]["severity"], json!("major"));
        assert_eq!(
            offline["not_evaluated"][0],
            json!({"check_id": "PF-01", "reason": "no radio statistics"})
        );

        let healthy = &value["assessments"][1];
        assert_eq!(healthy["score"], json!(100));
        assert_eq!(healthy["category_scores"]["performance"], Value::Null);
        assert_eq!(healthy["identity"]["model_raw"], Value::Null);
    }

    #[test]
    fn check_outcome_json_spelling() {
        assert_eq!(
            serde_json::to_value(CheckOutcome::Pass).unwrap(),
            json!("pass")
        );
        let outcome = CheckOutcome::NotEvaluated {
            reason: "no data".to_string(),
        };
        assert_eq!(
            serde_json::to_value(outcome).unwrap(),
            json!({"not_evaluated": {"reason": "no data"}})
        );
    }

    #[test]
    fn severity_and_verdict_order_from_mild_to_severe() {
        assert!(Severity::Info < Severity::Minor);
        assert!(Severity::Minor < Severity::Major);
        assert!(Severity::Major < Severity::Critical);
        assert!(Verdict::Keep < Verdict::Monitor);
        assert!(Verdict::Monitor < Verdict::Replace);
    }
}
