//! Routes in the container's main table that WireGuard's own routing does not add: the local
//! networks that must keep reaching the container directly, and Proton's DNS resolver.

use std::fs;
use std::io;
use std::net::Ipv4Addr;

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleHeader, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::constants::NETLINK_ROUTE;
use netlink_sys::{Socket, SocketAddr};

/// An IPv4 network such as `192.168.0.0/16`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network {
    pub address: Ipv4Addr,
    pub prefix: u8,
}

impl Network {
    /// Parses `a.b.c.d/n`; `None` when malformed or when host bits are set.
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = text.trim().split_once('/')?;
        let address: Ipv4Addr = address.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
        (u32::from(address) & !mask == 0).then_some(Self { address, prefix })
    }
}

/// Where a route sends its packets.
pub enum Via {
    Gateway(Ipv4Addr),
    Device(u32),
}

/// The gateway of the IPv4 default route, from the text of `/proc/net/route`.
pub fn default_gateway(table: &str) -> Option<Ipv4Addr> {
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (destination, gateway, mask) = (fields.get(1)?, fields.get(2)?, fields.get(7)?);
        if *destination != "00000000" || *mask != "00000000" {
            return None;
        }
        let value = u32::from_str_radix(gateway, 16).ok()?;
        Some(Ipv4Addr::from(value.to_le_bytes()))
    })
}

/// The kernel index of interface `name`.
pub fn interface_index(name: &str) -> io::Result<u32> {
    fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))?
        .trim()
        .parse()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Adds a route in the main table; an identical existing route is kept.
pub fn add(network: Network, via: &Via) -> io::Result<()> {
    add_route(network, via, u32::from(RouteHeader::RT_TABLE_MAIN))
}

fn add_route(network: Network, via: &Via, table: u32) -> io::Result<()> {
    let mut message = RouteMessage::default();
    message.header = RouteHeader {
        address_family: AddressFamily::Inet,
        destination_prefix_length: network.prefix,
        table: u8::try_from(table).unwrap_or_default(),
        scope: match via {
            Via::Gateway(_) => RouteScope::Universe,
            Via::Device(_) => RouteScope::Link,
        },
        kind: RouteType::Unicast,
        protocol: RouteProtocol::Boot,
        ..Default::default()
    };
    if table > u32::from(u8::MAX) {
        message.attributes.push(RouteAttribute::Table(table));
    }
    message
        .attributes
        .push(RouteAttribute::Destination(RouteAddress::Inet(
            network.address,
        )));
    message.attributes.push(match via {
        Via::Gateway(gateway) => RouteAttribute::Gateway(RouteAddress::Inet(*gateway)),
        Via::Device(index) => RouteAttribute::Oif(*index),
    });
    match request(RouteNetlinkMessage::NewRoute(message)) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

/// The control connection must use the main table before the WireGuard default rule.
pub fn control_egress(mark: u32) -> io::Result<()> {
    rule(
        u32::from(RouteHeader::RT_TABLE_MAIN),
        100,
        RuleFlags::empty(),
        vec![RuleAttribute::FwMark(mark), RuleAttribute::FwMask(u32::MAX)],
    )
}

/// Use explicit priorities after Tailscale's rules and before the ordinary main table.
pub fn tunnel_egress(mark: u32, interface_index: u32) -> io::Result<()> {
    add_route(
        Network {
            address: Ipv4Addr::UNSPECIFIED,
            prefix: 0,
        },
        &Via::Device(interface_index),
        mark,
    )?;
    rule(
        u32::from(RouteHeader::RT_TABLE_MAIN),
        32764,
        RuleFlags::empty(),
        vec![RuleAttribute::SuppressPrefixLen(0)],
    )?;
    rule(
        mark,
        32765,
        RuleFlags::Invert,
        vec![RuleAttribute::FwMark(mark), RuleAttribute::FwMask(u32::MAX)],
    )
}

fn rule(
    table: u32,
    priority: u32,
    flags: RuleFlags,
    attributes: Vec<RuleAttribute>,
) -> io::Result<()> {
    let mut message = RuleMessage::default();
    message.header = RuleHeader {
        family: AddressFamily::Inet,
        table: u8::try_from(table).unwrap_or_default(),
        action: RuleAction::ToTable,
        flags,
        ..RuleHeader::default()
    };
    message.attributes = attributes;
    message.attributes.push(RuleAttribute::Priority(priority));
    if table > u32::from(u8::MAX) {
        message.attributes.push(RuleAttribute::Table(table));
    }
    match request(RouteNetlinkMessage::NewRule(message)) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

fn request(message: RouteNetlinkMessage) -> io::Result<()> {
    let mut packet = NetlinkMessage::from(message);
    packet.header.flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    packet.finalize();
    let mut buffer = vec![0u8; packet.buffer_len()];
    packet.serialize(&mut buffer);

    let socket = Socket::new(NETLINK_ROUTE)?;
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.send(&buffer, 0)?;
    let mut reply = vec![0u8; 8192];
    let received = socket.recv(&mut &mut reply[..], 0)?;
    let answer = NetlinkMessage::<RouteNetlinkMessage>::deserialize(&reply[..received])
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    match answer.payload {
        NetlinkPayload::Error(error) if error.code.is_some() => Err(error.to_io()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";

    #[test]
    fn reads_the_default_gateway() {
        assert_eq!(default_gateway(ROUTE), Some(Ipv4Addr::new(172, 17, 0, 1)));
        assert_eq!(
            default_gateway(ROUTE.lines().take(1).collect::<String>().as_str()),
            None
        );
    }

    #[test]
    fn parses_networks() {
        assert_eq!(
            Network::parse("192.168.0.0/16"),
            Some(Network {
                address: Ipv4Addr::new(192, 168, 0, 0),
                prefix: 16
            })
        );
        assert_eq!(
            Network::parse("10.2.0.1/32").map(|network| network.prefix),
            Some(32)
        );
        assert_eq!(Network::parse("192.168.1.1/16"), None);
        assert_eq!(Network::parse("192.168.0.0/33"), None);
        assert_eq!(Network::parse("fd00::/8"), None);
        assert_eq!(Network::parse("192.168.0.0"), None);
    }
}
