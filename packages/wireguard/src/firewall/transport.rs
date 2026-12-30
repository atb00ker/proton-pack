//! Deliver an atomic nftables update and wait for every kernel acknowledgement.

use std::io;
use std::thread;
use std::time::{Duration, Instant};

use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};
use netlink_packet_netfilter::nftables::NfTablesMessage;
use netlink_packet_netfilter::none::ControlMessage;
use netlink_packet_netfilter::{
    NetfilterHeader, NetfilterMessage, NetfilterProtoFamily, NetfilterSubsystem,
};
use netlink_sys::constants::NETLINK_NETFILTER;
use netlink_sys::{Socket, SocketAddr};

pub(super) fn transaction(operations: &[(NfTablesMessage, u16)]) -> io::Result<()> {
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
