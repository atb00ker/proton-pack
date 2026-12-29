//! Network namespace output policy. Every update is a single nftables transaction.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::thread;
use std::time::{Duration, Instant};

use netlink_packet_core::{
    DefaultNla, NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage,
    NetlinkPayload,
};
use netlink_packet_netfilter::nftables::{
    Bitwise, ChainAttribute, ChainMessage, Cmp, DataAttribute, Expressions, Hook, Immediate,
    InetHookNumber, ListAttribute, Lookup, Meta, MetaKey, NfTablesMessage, Operator, Payload,
    Register, RuleAttribute, RuleMessage, SetAttribute, SetDescription, SetElementAttribute,
    SetElementList, SetElementMessage, SetFlags, SetMessage, TableAttribute, TableMessage, Verdict,
    VerdictAttribute,
};
use netlink_packet_netfilter::none::ControlMessage;
use netlink_packet_netfilter::{
    NetfilterHeader, NetfilterMessage, NetfilterProtoFamily, NetfilterSubsystem,
};
use netlink_sys::constants::NETLINK_NETFILTER;
use netlink_sys::{Socket, SocketAddr};

use crate::routes::Network;

const TABLE: &str = "proton_pack";
const CHAIN: &str = "output";
const PEER_CHAIN: &str = "wireguard";
const FORWARD_CHAIN: &str = "tailscale_forward";
const TAILSCALE_INTERFACE: &str = "tailscale0";
// The bypass bit and mask are part of tailscaled's Linux policy-routing contract.
const TAILSCALE_BYPASS: u32 = 0x0008_0000;
const TAILSCALE_MARK_MASK: u32 = 0x00ff_0000;
const TAILNET: Network = Network {
    address: Ipv4Addr::new(100, 64, 0, 0),
    prefix: 10,
};
const PROTON_HOSTS: &str = "proton_hosts";
const ACCEPT: u32 = 1;
const DROP: u32 = 0;
const IPV4: u8 = 2;
const TCP: u8 = 6;
const UDP: u8 = 17;
const NETWORK_HEADER: u32 = 1;
const TRANSPORT_HEADER: u32 = 2;
const IPV4_DESTINATION: u32 = 16;
const DESTINATION_PORT: u32 = 2;
const DNS_PORT: u16 = 53;
const HTTPS_PORT: u16 = 443;
const DOCKER_DNS: [u8; 4] = [127, 0, 0, 11];
const HOST_TIMEOUT_MS: u64 = 300_000;

pub fn install(
    interface: &str,
    local_networks: &[Network],
    resolver: Ipv4Addr,
    tailscale_exit: bool,
) -> io::Result<bool> {
    match install_policy(interface, local_networks, resolver, tailscale_exit, true) {
        Ok(()) => Ok(true),
        // Packet logging can be supplied by a separate host kernel module.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported
            ) =>
        {
            install_policy(interface, local_networks, resolver, tailscale_exit, false)
                .map(|()| false)
        }
        Err(error) => Err(error),
    }
}

fn install_policy(
    interface: &str,
    local_networks: &[Network],
    resolver: Ipv4Addr,
    tailscale_exit: bool,
    log_dns: bool,
) -> io::Result<()> {
    let table = TableMessage {
        attributes: vec![TableAttribute::Name(TABLE.to_owned())],
    };
    let chain = ChainMessage {
        attributes: vec![
            ChainAttribute::Table(TABLE.to_owned()),
            ChainAttribute::Name(CHAIN.to_owned()),
            ChainAttribute::Type("filter".to_owned()),
            ChainAttribute::Hook(vec![
                Hook::Number(InetHookNumber::LocalOut.into()),
                Hook::Priority(0),
            ]),
            ChainAttribute::Policy(DROP),
        ],
    };
    let mut tunnel = vec![meta(MetaKey::Nfproto), equals(&[IPV4])];
    tunnel.extend(outgoing_interface(interface)?);
    let hosts = SetMessage {
        attributes: vec![
            SetAttribute::Table(TABLE.to_owned()),
            SetAttribute::Name(PROTON_HOSTS.to_owned()),
            SetAttribute::Flags(SetFlags::Timeout),
            SetAttribute::KeyType(7), // nftables ipv4_addr
            SetAttribute::KeyLen(4),
            SetAttribute::Timeout(HOST_TIMEOUT_MS),
            SetAttribute::Description(vec![SetDescription::Size(64)]),
            SetAttribute::Id(1),
        ],
    };
    let peer = ChainMessage {
        attributes: vec![
            ChainAttribute::Table(TABLE.to_owned()),
            ChainAttribute::Name(PEER_CHAIN.to_owned()),
        ],
    };
    let mut operations = vec![
        (
            NfTablesMessage::NewTable(table.clone()),
            NLM_F_CREATE | NLM_F_EXCL,
        ),
        (NfTablesMessage::NewChain(chain), NLM_F_CREATE | NLM_F_EXCL),
        (NfTablesMessage::NewChain(peer), NLM_F_CREATE | NLM_F_EXCL),
        (NfTablesMessage::NewSet(hosts), NLM_F_CREATE | NLM_F_EXCL),
    ];
    operations.extend(deny_dns(
        vec![
            meta(MetaKey::Nfproto),
            equals(&[IPV4]),
            payload(NETWORK_HEADER, IPV4_DESTINATION, 4),
            equals(&DOCKER_DNS),
        ],
        log_dns,
    ));
    operations.push(allow(CHAIN, outgoing_interface("lo")?.into()));
    for protocol in [UDP, TCP] {
        let mut dns = marked_port(crate::CONTROL_MARK, protocol, DNS_PORT);
        dns.extend([
            payload(NETWORK_HEADER, IPV4_DESTINATION, 4),
            equals(&resolver.octets()),
        ]);
        operations.push(allow(CHAIN, dns));
    }
    let mut https = marked_port(crate::CONTROL_MARK, TCP, HTTPS_PORT);
    https.extend([
        payload(NETWORK_HEADER, IPV4_DESTINATION, 4),
        Expressions::Lookup(vec![
            Lookup::Set(PROTON_HOSTS.to_owned()),
            Lookup::SetId(1),
            Lookup::SourceRegister(Register::Reg1),
        ]),
    ]);
    operations.push(allow(CHAIN, https));
    operations.push(rule(
        CHAIN,
        vec![
            meta(MetaKey::Mark),
            equals(&crate::CONTROL_MARK.to_ne_bytes()),
        ],
        vec![VerdictAttribute::Code(Verdict::Other(DROP))],
    ));
    operations.push(allow(CHAIN, tunnel));
    if tailscale_exit {
        operations.extend(tailscale_private()?);
    }
    for protocol in [UDP, TCP] {
        operations.extend(deny_dns(ipv4_port(protocol, DNS_PORT), log_dns));
    }
    if tailscale_exit {
        operations.extend(tailscale_underlay());
        operations.extend(tailscale_forward(interface)?);
    }
    operations.extend(local_networks.iter().map(|network| allow_network(*network)));
    operations.push(rule(
        CHAIN,
        Vec::new(),
        vec![
            VerdictAttribute::Code(Verdict::Jump),
            VerdictAttribute::Chain(PEER_CHAIN.to_owned()),
        ],
    ));

    match transaction(&operations) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            operations.insert(0, (NfTablesMessage::DeleteTable(table), 0));
            transaction(&operations)
        }
        result => result,
    }
}

fn tailscale_private() -> io::Result<Vec<(NfTablesMessage, u16)>> {
    let path = outgoing_interface(TAILSCALE_INTERFACE)?;
    let mut expressions = Vec::from(path);
    expressions.extend(network_destination(TAILNET));
    Ok(vec![allow(CHAIN, expressions)])
}

fn tailscale_underlay() -> [(NfTablesMessage, u16); 2] {
    [TCP, UDP].map(|protocol| {
        allow(
            CHAIN,
            vec![
                meta(MetaKey::Nfproto),
                equals(&[IPV4]),
                meta(MetaKey::SocketUserId),
                equals(&0_u32.to_ne_bytes()),
                meta(MetaKey::Mark),
                masked(&TAILSCALE_MARK_MASK.to_ne_bytes()),
                equals(&TAILSCALE_BYPASS.to_ne_bytes()),
                meta(MetaKey::L4Proto),
                equals(&[protocol]),
            ],
        )
    })
}

fn tailscale_forward(interface: &str) -> io::Result<[(NfTablesMessage, u16); 3]> {
    let chain = ChainMessage {
        attributes: vec![
            ChainAttribute::Table(TABLE.to_owned()),
            ChainAttribute::Name(FORWARD_CHAIN.to_owned()),
            ChainAttribute::Type("filter".to_owned()),
            ChainAttribute::Hook(vec![
                Hook::Number(InetHookNumber::Forward.into()),
                Hook::Priority(0),
            ]),
            ChainAttribute::Policy(ACCEPT),
        ],
    };
    let from_tailnet = [
        meta(MetaKey::Iifname),
        equals(&interface_name(TAILSCALE_INTERFACE)?),
    ];
    let mut through_proton = from_tailnet.to_vec();
    through_proton.extend([meta(MetaKey::Nfproto), equals(&[IPV4])]);
    through_proton.extend(outgoing_interface(interface)?);
    Ok([
        (NfTablesMessage::NewChain(chain), NLM_F_CREATE | NLM_F_EXCL),
        allow(FORWARD_CHAIN, through_proton),
        rule(
            FORWARD_CHAIN,
            from_tailnet.to_vec(),
            vec![VerdictAttribute::Code(Verdict::Other(DROP))],
        ),
    ])
}

fn deny_dns(expressions: Vec<Expressions>, log: bool) -> Vec<(NfTablesMessage, u16)> {
    let mut rules = Vec::new();
    if log {
        let mut logged = expressions.clone();
        logged.extend([
            Expressions::Other {
                expression_type: "limit".to_owned(),
                attributes: vec![
                    DefaultNla::new(1, 1_u64.to_be_bytes().to_vec()), // NFTA_LIMIT_RATE
                    DefaultNla::new(2, 60_u64.to_be_bytes().to_vec()), // NFTA_LIMIT_UNIT
                    DefaultNla::new(3, 1_u32.to_be_bytes().to_vec()), // NFTA_LIMIT_BURST
                ],
            },
            Expressions::Other {
                expression_type: "log".to_owned(),
                attributes: vec![
                    DefaultNla::new(2, b"proton-pack: direct DNS blocked \0".to_vec()), // NFTA_LOG_PREFIX
                ],
            },
        ]);
        rules.push(rule(CHAIN, logged, Vec::new()));
    }
    rules.push(rule(
        CHAIN,
        expressions,
        vec![VerdictAttribute::Code(Verdict::Other(DROP))],
    ));
    rules
}

pub fn configure_peer(peer: Option<(u32, SocketAddrV4)>) -> io::Result<()> {
    let flush = RuleMessage {
        attributes: vec![
            RuleAttribute::Table(TABLE.to_owned()),
            RuleAttribute::Chain(PEER_CHAIN.to_owned()),
        ],
    };
    let mut operations = vec![(NfTablesMessage::DeleteRule(flush), 0)];
    if let Some((mark, endpoint)) = peer {
        let mut expressions = marked_port(mark, UDP, endpoint.port());
        expressions.extend([
            payload(NETWORK_HEADER, IPV4_DESTINATION, 4),
            equals(&endpoint.ip().octets()),
        ]);
        operations.push(allow(PEER_CHAIN, expressions));
    }
    transaction(&operations)
}

pub fn authorize(addresses: &[Ipv4Addr]) -> io::Result<()> {
    let elements = addresses
        .iter()
        .map(|address| {
            ListAttribute::Element(vec![
                SetElementAttribute::Key(DataAttribute::Value(address.octets().to_vec())),
                SetElementAttribute::Timeout(HOST_TIMEOUT_MS),
            ])
        })
        .collect();
    let element = SetElementMessage {
        attributes: vec![
            SetElementList::Table(TABLE.to_owned()),
            SetElementList::Set(PROTON_HOSTS.to_owned()),
            SetElementList::Elements(elements),
        ],
    };
    transaction(&[(NfTablesMessage::NewSetElement(element), NLM_F_CREATE)])
}

fn outgoing_interface(name: &str) -> io::Result<[Expressions; 2]> {
    Ok([meta(MetaKey::Oifname), equals(&interface_name(name)?)])
}

fn interface_name(name: &str) -> io::Result<[u8; 16]> {
    let mut padded = [0; 16]; // Linux IFNAMSIZ, including the terminating NUL.
    if name.len() >= padded.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    padded[..name.len()].copy_from_slice(name.as_bytes());
    Ok(padded)
}

fn allow_network(network: Network) -> (NfTablesMessage, u16) {
    allow(CHAIN, network_destination(network))
}

fn network_destination(network: Network) -> Vec<Expressions> {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(network.prefix))
        .unwrap_or(0);
    vec![
        meta(MetaKey::Nfproto),
        equals(&[IPV4]),
        payload(NETWORK_HEADER, IPV4_DESTINATION, 4),
        masked(&mask.to_be_bytes()),
        equals(&network.address.octets()),
    ]
}

fn masked(mask: &[u8; 4]) -> Expressions {
    Expressions::Bitwise(vec![
        Bitwise::SourceRegister(Register::Reg1),
        Bitwise::DestinationRegister(Register::Reg1),
        Bitwise::Length(4),
        Bitwise::Mask(DataAttribute::Value(mask.to_vec())),
        Bitwise::Xor(DataAttribute::Value(vec![0; 4])),
    ])
}

fn ipv4_port(protocol: u8, port: u16) -> Vec<Expressions> {
    vec![
        meta(MetaKey::Nfproto),
        equals(&[IPV4]),
        meta(MetaKey::L4Proto),
        equals(&[protocol]),
        payload(TRANSPORT_HEADER, DESTINATION_PORT, 2),
        equals(&port.to_be_bytes()),
    ]
}

fn marked_port(mark: u32, protocol: u8, port: u16) -> Vec<Expressions> {
    let mut expressions = vec![meta(MetaKey::Mark), equals(&mark.to_ne_bytes())];
    expressions.extend(ipv4_port(protocol, port));
    expressions
}

fn allow(chain: &str, expressions: Vec<Expressions>) -> (NfTablesMessage, u16) {
    rule(
        chain,
        expressions,
        vec![VerdictAttribute::Code(Verdict::Other(ACCEPT))],
    )
}

fn rule(
    chain: &str,
    mut expressions: Vec<Expressions>,
    verdict: Vec<VerdictAttribute>,
) -> (NfTablesMessage, u16) {
    if !verdict.is_empty() {
        expressions.push(Expressions::Immediate(vec![
            Immediate::DestinationRegister(Register::Verdict),
            Immediate::Data(DataAttribute::Verdict(verdict)),
        ]));
    }
    let rule = RuleMessage {
        attributes: vec![
            RuleAttribute::Table(TABLE.to_owned()),
            RuleAttribute::Chain(chain.to_owned()),
            RuleAttribute::Expressions(expressions.into_iter().map(Into::into).collect()),
        ],
    };
    (NfTablesMessage::NewRule(rule), NLM_F_CREATE | NLM_F_APPEND)
}

fn meta(key: MetaKey) -> Expressions {
    Expressions::Meta(vec![
        Meta::Key(key),
        Meta::DestinationRegister(Register::Reg1),
    ])
}

fn equals(value: &[u8]) -> Expressions {
    Expressions::Cmp(vec![
        Cmp::SourceRegister(Register::Reg1),
        Cmp::Op(Operator::Equal),
        Cmp::Data(DataAttribute::Value(value.to_vec())),
    ])
}

fn payload(base: u32, offset: u32, length: u32) -> Expressions {
    Expressions::Payload(vec![
        Payload::DestinationRegister(Register::Reg1),
        Payload::Base(base),
        Payload::Offset(offset),
        Payload::Len(length),
    ])
}

fn transaction(operations: &[(NfTablesMessage, u16)]) -> io::Result<()> {
    let mut socket = Socket::new(NETLINK_NETFILTER)?;
    let address = socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.set_non_blocking(true)?;

    let subsystem = u16::from(u8::from(NetfilterSubsystem::NfTables));
    let batch = NetfilterHeader::new(NetfilterProtoFamily::Unspec, 0, subsystem);
    let nftables = NetfilterHeader::new(NetfilterProtoFamily::Inet, 0, 0);
    let mut bytes = Vec::new();
    let mut sequence = 1;
    let mut append = |message, flags| {
        let mut packet = NetlinkMessage::from(message);
        packet.header.flags = NLM_F_REQUEST | flags;
        packet.header.sequence_number = sequence;
        packet.header.port_number = address.port_number();
        packet.finalize();
        let offset = bytes.len();
        bytes.resize(offset + packet.buffer_len().next_multiple_of(4), 0);
        packet.serialize(&mut bytes[offset..]);
        sequence += 1;
    };
    append(
        NetfilterMessage::new(batch.clone(), ControlMessage::BatchBegin),
        0,
    );
    for (operation, flags) in operations {
        append(
            NetfilterMessage::new(nftables.clone(), operation.clone()),
            NLM_F_ACK | flags,
        );
    }
    append(NetfilterMessage::new(batch, ControlMessage::BatchEnd), 0);
    if socket.send(&bytes, 0)? != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete nftables transaction",
        ));
    }
    acknowledgements(&socket, operations.len())
}

fn acknowledgements(socket: &Socket, count: usize) -> io::Result<()> {
    let mut pending = vec![true; count];
    let mut remaining = count;
    let deadline = Instant::now() + Duration::from_secs(2);
    while remaining > 0 && Instant::now() < deadline {
        let (reply, sender) = match socket.recv_from_full() {
            Ok(reply) => reply,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            Err(error) => return Err(error),
        };
        if sender.port_number() != 0 {
            continue;
        }
        let mut bytes = reply.as_slice();
        while !bytes.is_empty() {
            let packet = NetlinkMessage::<NetfilterMessage>::deserialize(bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
            let length = (packet.header.length as usize).next_multiple_of(4);
            bytes = bytes.get(length..).ok_or(io::ErrorKind::InvalidData)?;
            let NetlinkPayload::Error(acknowledgement) = packet.payload else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected nftables reply",
                ));
            };
            if acknowledgement.code.is_some() {
                return Err(acknowledgement.to_io());
            }
            let sequence = packet.header.sequence_number as usize;
            if let Some(waiting) = sequence
                .checked_sub(2)
                .and_then(|index| pending.get_mut(index))
            {
                remaining -= usize::from(std::mem::take(waiting));
            }
        }
    }
    if remaining != 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "nftables acknowledgement timed out",
        ));
    }
    Ok(())
}
