//! Audit history and credential storage for UniFi AP Health Auditor.
//!
//! This is the only crate that writes to disk or to the OS keychain.
//!
//! - SQLite audit history with numbered migrations (milestone M7)
//! - Secrets in the OS keychain, never in the database or a file (v0.2)
