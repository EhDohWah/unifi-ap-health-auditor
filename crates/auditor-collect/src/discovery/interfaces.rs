//! Choosing which network interfaces to probe.
//!
//! Only [`list_interfaces`] asks the operating system. The rules live in
//! [`check`] and [`select_targets`], which are pure functions tested on fixed
//! interface lists.

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use thiserror::Error;

use crate::discovery::packet::DISCOVERY_PORT;

/// One IPv4 address on one network interface, as the operating system
/// reports it. An interface with two addresses appears twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceAddress {
    /// The name the OS shows, such as "Ethernet" or "Wi-Fi" on Windows.
    pub name: String,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub up: bool,
    pub loopback: bool,
    pub point_to_point: bool,
}

/// An interface address the scan will probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    pub interface: String,
    /// The socket binds to this address, port 0.
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub prefix_len: u8,
    /// Where the probes go: the subnet broadcast address, port 10001.
    pub destination: SocketAddrV4,
}

/// Why an interface address cannot be probed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    Loopback,
    Down,
    PointToPoint,
    /// Not in 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16 (RFC 1918).
    NotPrivate,
    /// The network is /31 or smaller, or the netmask is not a valid prefix,
    /// so there is no broadcast address.
    NoBroadcast,
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Unusable::Loopback => "it is a loopback interface",
            Unusable::Down => "it is down",
            Unusable::PointToPoint => "it is a point-to-point link",
            Unusable::NotPrivate => {
                "its IPv4 address is not private (10.x, 172.16-31.x or 192.168.x)"
            }
            Unusable::NoBroadcast => "its network has no broadcast address",
        };
        f.write_str(text)
    }
}

/// Why no interface could be chosen.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SelectError {
    #[error(
        "no network interface can be probed: none is up with a private IPv4 address \
         (10.x, 172.16-31.x or 192.168.x) on a network that has a broadcast address"
    )]
    NoUsableInterface,
    #[error(
        "no network interface called {name:?} has an IPv4 address (check the name, and that the \
         interface is connected); interfaces that can be probed: {available}"
    )]
    UnknownInterface { name: String, available: String },
    #[error("interface {name:?} cannot be probed: {reason}")]
    NotUsable { name: String, reason: Unusable },
}

/// The IPv4 addresses of this computer's network interfaces.
pub fn list_interfaces() -> io::Result<Vec<InterfaceAddress>> {
    let mut addresses = Vec::new();
    for interface in if_addrs::get_if_addrs()? {
        if let if_addrs::IfAddr::V4(v4) = &interface.addr {
            addresses.push(InterfaceAddress {
                name: interface.name.clone(),
                address: v4.ip,
                netmask: v4.netmask,
                up: interface.is_oper_up(),
                loopback: interface.is_loopback(),
                point_to_point: interface.is_p2p(),
            });
        }
    }
    Ok(addresses)
}

/// Whether an interface address can be probed, and if so, how.
pub fn check(address: &InterfaceAddress) -> Result<ProbeTarget, Unusable> {
    if address.loopback || address.address.is_loopback() {
        return Err(Unusable::Loopback);
    }
    if !address.up {
        return Err(Unusable::Down);
    }
    if address.point_to_point {
        return Err(Unusable::PointToPoint);
    }
    if !address.address.is_private() {
        return Err(Unusable::NotPrivate);
    }
    let prefix_len = prefix_len(address.netmask).ok_or(Unusable::NoBroadcast)?;
    let broadcast =
        broadcast_address(address.address, address.netmask).ok_or(Unusable::NoBroadcast)?;
    Ok(ProbeTarget {
        interface: address.name.clone(),
        address: address.address,
        netmask: address.netmask,
        prefix_len,
        destination: SocketAddrV4::new(broadcast, DISCOVERY_PORT),
    })
}

/// The addresses to probe. With no `wanted` names, every usable interface;
/// otherwise only the named ones (letter case ignored).
pub fn select_targets(
    addresses: &[InterfaceAddress],
    wanted: &[String],
) -> Result<Vec<ProbeTarget>, SelectError> {
    let usable: Vec<ProbeTarget> = addresses
        .iter()
        .filter_map(|address| check(address).ok())
        .collect();

    let mut targets: Vec<ProbeTarget> = Vec::new();
    if wanted.is_empty() {
        targets = usable;
    } else {
        for name in wanted {
            let named: Vec<&InterfaceAddress> = addresses
                .iter()
                .filter(|address| same_name(&address.name, name))
                .collect();
            let Some(first) = named.first() else {
                return Err(SelectError::UnknownInterface {
                    name: name.clone(),
                    available: interface_names(&usable),
                });
            };
            let mut found = false;
            for target in usable.iter().filter(|t| same_name(&t.interface, name)) {
                found = true;
                if !targets.iter().any(|t| t.address == target.address) {
                    targets.push(target.clone());
                }
            }
            if !found {
                // Every address on this interface is unusable; report the first reason.
                let reason = check(first).err().unwrap_or(Unusable::NoBroadcast);
                return Err(SelectError::NotUsable {
                    name: name.clone(),
                    reason,
                });
            }
        }
    }

    if targets.is_empty() {
        return Err(SelectError::NoUsableInterface);
    }
    Ok(targets)
}

/// The prefix length of a netmask, or `None` when the mask is not a run of
/// ones followed by zeros.
pub fn prefix_len(netmask: Ipv4Addr) -> Option<u8> {
    let mask = u32::from(netmask);
    let ones = mask.leading_ones();
    if ones + mask.trailing_zeros() == 32 {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

/// The broadcast address of an address's network. `None` for /0 and for
/// /31 and /32, which have no broadcast address (RFC 3021).
pub fn broadcast_address(address: Ipv4Addr, netmask: Ipv4Addr) -> Option<Ipv4Addr> {
    let prefix = prefix_len(netmask)?;
    if !(1..=30).contains(&prefix) {
        return None;
    }
    Some(Ipv4Addr::from(u32::from(address) | !u32::from(netmask)))
}

/// Whether two addresses are on the same network, by this netmask.
pub fn same_subnet(a: Ipv4Addr, b: Ipv4Addr, netmask: Ipv4Addr) -> bool {
    let mask = u32::from(netmask);
    u32::from(a) & mask == u32::from(b) & mask
}

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.trim().to_lowercase()
}

fn interface_names(targets: &[ProbeTarget]) -> String {
    let mut names: Vec<&str> = targets.iter().map(|t| t.interface.as_str()).collect();
    names.dedup();
    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask(prefix: u32) -> Ipv4Addr {
        Ipv4Addr::from(u32::MAX.checked_shl(32 - prefix).unwrap_or(0))
    }

    fn interface(name: &str, address: [u8; 4], prefix: u32) -> InterfaceAddress {
        InterfaceAddress {
            name: name.to_string(),
            address: Ipv4Addr::from(address),
            netmask: mask(prefix),
            up: true,
            loopback: false,
            point_to_point: false,
        }
    }

    fn names(targets: &[ProbeTarget]) -> Vec<&str> {
        targets.iter().map(|t| t.interface.as_str()).collect()
    }

    #[test]
    fn broadcast_address_for_each_prefix() {
        let address = Ipv4Addr::new(192, 168, 1, 10);
        assert_eq!(
            broadcast_address(address, mask(24)),
            Some(Ipv4Addr::new(192, 168, 1, 255))
        );
        assert_eq!(
            broadcast_address(address, mask(16)),
            Some(Ipv4Addr::new(192, 168, 255, 255))
        );
        assert_eq!(
            broadcast_address(address, mask(30)),
            Some(Ipv4Addr::new(192, 168, 1, 11))
        );
        assert_eq!(broadcast_address(address, mask(31)), None);
        assert_eq!(broadcast_address(address, mask(32)), None);
        assert_eq!(broadcast_address(address, mask(0)), None);
        assert_eq!(
            broadcast_address(address, Ipv4Addr::new(255, 0, 255, 0)),
            None
        );
    }

    #[test]
    fn prefix_length_of_a_netmask() {
        assert_eq!(prefix_len(mask(24)), Some(24));
        assert_eq!(prefix_len(mask(0)), Some(0));
        assert_eq!(prefix_len(mask(32)), Some(32));
        assert_eq!(prefix_len(Ipv4Addr::new(255, 255, 0, 255)), None);
    }

    #[test]
    fn a_usable_interface_probes_its_broadcast_address_on_port_10001() {
        let target = check(&interface("Ethernet", [10, 1, 2, 3], 16)).unwrap();
        assert_eq!(target.interface, "Ethernet");
        assert_eq!(target.address, Ipv4Addr::new(10, 1, 2, 3));
        assert_eq!(target.prefix_len, 16);
        assert_eq!(
            target.destination,
            SocketAddrV4::new(Ipv4Addr::new(10, 1, 255, 255), 10001)
        );
    }

    #[test]
    fn every_private_range_is_usable() {
        for address in [
            [10, 0, 0, 5],
            [172, 16, 0, 5],
            [172, 31, 9, 5],
            [192, 168, 0, 5],
        ] {
            assert!(check(&interface("lan", address, 24)).is_ok(), "{address:?}");
        }
    }

    #[test]
    fn unusable_interfaces_say_why() {
        let mut down = interface("eth1", [192, 168, 1, 2], 24);
        down.up = false;
        let mut loopback = interface("lo", [127, 0, 0, 1], 8);
        loopback.loopback = true;
        let mut vpn = interface("wg0", [10, 8, 0, 2], 24);
        vpn.point_to_point = true;
        let cases = [
            (down, Unusable::Down),
            (loopback, Unusable::Loopback),
            (vpn, Unusable::PointToPoint),
            (interface("wan", [203, 0, 113, 5], 24), Unusable::NotPrivate),
            (
                interface("link", [169, 254, 1, 1], 16),
                Unusable::NotPrivate,
            ),
            (interface("p2p", [10, 0, 0, 1], 31), Unusable::NoBroadcast),
            (interface("host", [10, 0, 0, 1], 32), Unusable::NoBroadcast),
        ];
        for (address, reason) in cases {
            assert_eq!(check(&address), Err(reason), "{}", address.name);
        }
    }

    #[test]
    fn without_names_every_usable_interface_is_probed() {
        let addresses = [
            interface("Ethernet", [192, 168, 1, 10], 24),
            interface("Wi-Fi", [192, 168, 2, 10], 24),
            interface("wan", [203, 0, 113, 5], 24),
        ];
        let targets = select_targets(&addresses, &[]).unwrap();
        assert_eq!(names(&targets), ["Ethernet", "Wi-Fi"]);
    }

    #[test]
    fn named_interfaces_match_ignoring_letter_case() {
        let addresses = [
            interface("Ethernet", [192, 168, 1, 10], 24),
            interface("Wi-Fi", [192, 168, 2, 10], 24),
        ];
        let wanted = vec!["wi-fi".to_string()];
        let targets = select_targets(&addresses, &wanted).unwrap();
        assert_eq!(names(&targets), ["Wi-Fi"]);
    }

    #[test]
    fn an_unknown_name_lists_the_usable_interfaces() {
        let addresses = [interface("Ethernet", [192, 168, 1, 10], 24)];
        let wanted = vec!["eth9".to_string()];
        assert_eq!(
            select_targets(&addresses, &wanted),
            Err(SelectError::UnknownInterface {
                name: "eth9".to_string(),
                available: "Ethernet".to_string(),
            })
        );
        let message = select_targets(&addresses, &wanted).unwrap_err().to_string();
        assert!(message.contains("no network interface called \"eth9\" has an IPv4 address"));
        assert!(message.ends_with("interfaces that can be probed: Ethernet"));
    }

    #[test]
    fn a_named_but_unusable_interface_is_an_error() {
        let addresses = [
            interface("Ethernet", [192, 168, 1, 10], 24),
            interface("wan", [203, 0, 113, 5], 24),
        ];
        let wanted = vec!["wan".to_string()];
        assert_eq!(
            select_targets(&addresses, &wanted),
            Err(SelectError::NotUsable {
                name: "wan".to_string(),
                reason: Unusable::NotPrivate,
            })
        );
    }

    #[test]
    fn no_usable_interface_is_an_error() {
        let addresses = [interface("wan", [203, 0, 113, 5], 24)];
        assert_eq!(
            select_targets(&addresses, &[]),
            Err(SelectError::NoUsableInterface)
        );
        assert_eq!(
            select_targets(&[], &[]),
            Err(SelectError::NoUsableInterface)
        );
    }

    #[test]
    fn same_subnet_uses_the_netmask() {
        let a = Ipv4Addr::new(192, 168, 1, 10);
        assert!(same_subnet(a, Ipv4Addr::new(192, 168, 1, 200), mask(24)));
        assert!(!same_subnet(a, Ipv4Addr::new(192, 168, 2, 10), mask(24)));
    }

    #[test]
    fn listing_interfaces_does_not_fail() {
        // Reads the interface list only; sends nothing.
        assert!(list_interfaces().is_ok());
    }
}
