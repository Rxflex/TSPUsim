use super::{Packet, TcpFlags, Transport};
use etherparse::{IpNumber, IpSlice, TcpSlice, UdpSlice};
use thiserror::Error;

/// A packet the model cannot read at the IP or transport layer.
#[derive(Debug, Error)]
pub enum DecodeError {
    /// The IP header is malformed or truncated.
    #[error("invalid IP packet: {0}")]
    Ip(String),
    /// The TCP or UDP header is malformed or truncated.
    #[error("invalid transport header: {0}")]
    Transport(String),
}

/// Decodes a raw IPv4 or IPv6 packet (no link layer).
///
/// Fragments are reported with `Transport::Other` and no payload: the model
/// does not reassemble IP fragments yet.
///
/// # Errors
/// Returns [`DecodeError`] when the IP or transport header cannot be parsed.
pub fn decode(raw: &[u8]) -> Result<Packet<'_>, DecodeError> {
    let ip = IpSlice::from_slice(raw).map_err(|e| DecodeError::Ip(e.to_string()))?;
    let body = ip.payload();
    let mut packet = Packet {
        src: ip.source_addr(),
        dst: ip.destination_addr(),
        transport: Transport::Other(body.ip_number.0),
        payload: &[],
        raw,
        fragmented: body.fragmented,
    };
    if body.fragmented {
        return Ok(packet);
    }
    match body.ip_number {
        IpNumber::TCP => {
            let tcp =
                TcpSlice::from_slice(body.payload).map_err(|e| DecodeError::Transport(e.to_string()))?;
            packet.transport = Transport::Tcp {
                src_port: tcp.source_port(),
                dst_port: tcp.destination_port(),
                flags: TcpFlags { syn: tcp.syn(), ack: tcp.ack(), fin: tcp.fin(), rst: tcp.rst() },
            };
            packet.payload = tcp.payload();
        }
        IpNumber::UDP => {
            let udp =
                UdpSlice::from_slice(body.payload).map_err(|e| DecodeError::Transport(e.to_string()))?;
            packet.transport =
                Transport::Udp { src_port: udp.source_port(), dst_port: udp.destination_port() };
            packet.payload = udp.payload();
        }
        IpNumber::ICMP | IpNumber::IPV6_ICMP => packet.transport = Transport::Icmp,
        _ => {}
    }
    Ok(packet)
}
