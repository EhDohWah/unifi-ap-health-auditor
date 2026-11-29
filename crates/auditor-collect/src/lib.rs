//! Discovery and data collection for UniFi AP Health Auditor.
//!
//! This is the only crate that opens network sockets.
//!
//! - [`discovery`]: LAN discovery on UDP 10001 (milestone M2). It finds
//!   devices; it is not a `Collector`.
//!
//! From M4 it implements the `Collector` trait from `auditor-core` once per
//! data source: the official Integration API (M4), the legacy controller API
//! (M8) and the SSH collector (M11).
//!
//! Rules for this crate:
//!
//! - Read-only. The only UDP datagrams sent are the two fixed discovery
//!   probes. The HTTP wrapper exposes `get` and nothing else. The single
//!   exception is the legacy API login `POST`, in its own function.
//! - SSH commands come only from a closed `enum`. No function accepts a command
//!   as a string.
//! - Every byte from the network is untrusted: cap sizes, check bounds, and
//!   never panic on bad input.

pub mod discovery;
