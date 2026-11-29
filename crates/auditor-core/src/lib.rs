//! The audit engine of UniFi AP Health Auditor.
//!
//! This crate holds the domain types, the reference database, the health
//! checks, scoring and verdict rules, and the report renderers.
//!
//! Rules for this crate:
//!
//! - No network or disk IO, and no clock reads. Every function takes data in
//!   and returns data out; callers pass in text, dates and "today". So
//!   everything here is unit-testable without hardware.
//! - No dependency on any other workspace crate.
//!
//! Modules:
//!
//! - [`mac`]: MAC addresses, the key for an access point everywhere.
//! - [`snapshot`]: what the collectors report about one AP.
//! - [`check_id`]: the identifiers of the health checks.
//! - [`discovery`]: what LAN discovery learns about a device.
//! - [`assessment`]: findings, scores, verdicts and the audit record.
//! - [`refdb`]: the reference database of AP models.
//!
//! The checks and scoring arrive in milestone M5, and the `Collector` trait
//! that `auditor-collect` implements arrives in M4 (see `docs/SPEC.md`).

pub mod assessment;
pub mod check_id;
pub mod discovery;
pub mod mac;
pub mod refdb;
pub mod snapshot;
