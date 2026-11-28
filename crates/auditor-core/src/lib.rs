//! The audit engine of UniFi AP Health Auditor.
//!
//! This crate holds the domain types, the reference database, the health
//! checks, scoring and verdict rules, and the report renderers.
//!
//! Rules for this crate:
//!
//! - No network or disk IO. Every function takes data in and returns data out,
//!   so everything here is unit-testable without hardware.
//! - No dependency on any other workspace crate.
//! - It defines the `Collector` trait that `auditor-collect` implements.
//!
//! The types arrive in milestone M1 (see `docs/SPEC.md`).
