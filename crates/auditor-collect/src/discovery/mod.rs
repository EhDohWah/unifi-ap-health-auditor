//! LAN discovery: the Ubiquiti discovery protocol on UDP port 10001.
//!
//! - [`packet`]: the two probes, the reply parser and the fixture redactor.
//!   Pure functions, no IO.
//! - [`interfaces`]: which network interfaces to probe.
//! - [`scan`]: the async scan, one UDP socket per interface.
//!
//! LAN discovery is not a `Collector`: it finds devices, it does not audit them.

pub mod interfaces;
pub mod packet;
pub mod scan;
