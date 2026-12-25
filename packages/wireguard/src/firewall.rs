//! Network namespace output policy. Every update is a single nftables transaction.

use std::io;
use std::net::SocketAddrV4;
use std::thread;
use std::time::{Duration, Instant};

use netlink_packet_core::{
    NLM_F_ACK, NLM_F_APPEND, NLM_F_CREATE, NLM_F_EXCL, NLM_F_REQUEST, NetlinkMessage,
    NetlinkPayload,
};
use netlink_packet_netfilter::nftables::{
    Bitwise, ChainAttribute, ChainMessage, Cmp, DataAttribute, Expressions, Hook, Immediate,
    InetHookNumber, Meta, MetaKey, NfTablesMessage, Operator, Payload, Register, RuleAttribute,
    RuleMessage, TableAttribute, TableMessage, Verdict, VerdictAttribute,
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
const ACCEPT: u32 = 1;
const DROP: u32 = 0;
const IPV4: u8 = 2;
const UDP: u8 = 17;
const NETWORK_HEADER: u32 = 1;
const TRANSPORT_HEADER: u32 = 2;
const IPV4_DESTINATION: u32 = 16;
const UDP_DESTINATION: u32 = 2;

pub fn apply(
    interface: &str,
    local_networks: &[Network],
    wireguard: Option<(u32, SocketAddrV4)>,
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
    let mut operations = vec![
        (
            NfTablesMessage::NewTable(table.clone()),
            NLM_F_CREATE | NLM_F_EXCL,
        ),
        (NfTablesMessage::NewChain(chain), NLM_F_CREATE | NLM_F_EXCL),
        allow(outgoing_interface("lo")?.into()),
        allow(tunnel),
    ];
    operations.extend(local_networks.iter().map(|network| allow_network(*network)));
    if let Some((mark, endpoint)) = wireguard {
        operations.push(allow_peer(mark, endpoint));
    }

    match transaction(&operations) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            operations.insert(0, (NfTablesMessage::DeleteTable(table), 0));
            transaction(&operations)
        }
        result => result,
    }
}

fn outgoing_interface(name: &str) -> io::Result<[Expressions; 2]> {
    let mut padded = [0; 16]; // Linux IFNAMSIZ, including the terminating NUL.
    if name.len() >= padded.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    padded[..name.len()].copy_from_slice(name.as_bytes());
    Ok([meta(MetaKey::Oifname), equals(&padded)])
}

fn allow_network(network: Network) -> (NfTablesMessage, u16) {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(network.prefix))
        .unwrap_or(0);
    allow(vec![
        meta(MetaKey::Nfproto),
        equals(&[IPV4]),
        payload(NETWORK_HEADER, IPV4_DESTINATION, 4),
        Expressions::Bitwise(vec![
            Bitwise::SourceRegister(Register::Reg1),
            Bitwise::DestinationRegister(Register::Reg1),
            Bitwise::Length(4),
            Bitwise::Mask(DataAttribute::Value(mask.to_be_bytes().to_vec())),
            Bitwise::Xor(DataAttribute::Value(vec![0; 4])),
        ]),
        equals(&network.address.octets()),
    ])
}

fn allow_peer(mark: u32, endpoint: SocketAddrV4) -> (NfTablesMessage, u16) {
    allow(vec![
        meta(MetaKey::Mark),
        equals(&mark.to_ne_bytes()),
        meta(MetaKey::Nfproto),
        equals(&[IPV4]),
        meta(MetaKey::L4Proto),
        equals(&[UDP]),
        payload(NETWORK_HEADER, IPV4_DESTINATION, 4),
        equals(&endpoint.ip().octets()),
        payload(TRANSPORT_HEADER, UDP_DESTINATION, 2),
        equals(&endpoint.port().to_be_bytes()),
    ])
}

fn allow(mut expressions: Vec<Expressions>) -> (NfTablesMessage, u16) {
    expressions.push(Expressions::Immediate(vec![
        Immediate::DestinationRegister(Register::Verdict),
        Immediate::Data(DataAttribute::Verdict(vec![VerdictAttribute::Code(
            Verdict::Other(ACCEPT),
        )])),
    ]));
    let rule = RuleMessage {
        attributes: vec![
            RuleAttribute::Table(TABLE.to_owned()),
            RuleAttribute::Chain(CHAIN.to_owned()),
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
