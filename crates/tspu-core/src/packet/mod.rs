//! Decoded view of one IP packet and the flow key it belongs to.

mod decoder;
mod flow_key;
mod rewrite;

pub use decoder::{DecodeError, decode};
pub use flow_key::{Endpoint, FlowKey, Protocol};
pub use rewrite::{to_rst_ack, with_ttl};

use std::net::IpAddr;

/// TCP control flags the model cares about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TcpFlags {
    /// SYN: opens a connection.
    pub syn: bool,
    /// ACK: acknowledges data.
    pub ack: bool,
    /// FIN: closes one direction.
    pub fin: bool,
    /// RST: aborts the connection.
    pub rst: bool,
}

/// Transport layer of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// TCP segment with ports and flags.
    Tcp {
        /// Source port.
        src_port: u16,
        /// Destination port.
        dst_port: u16,
        /// Control flags.
        flags: TcpFlags,
    },
    /// UDP datagram with ports.
    Udp {
        /// Source port.
        src_port: u16,
        /// Destination port.
        dst_port: u16,
    },
    /// ICMP or ICMPv6 message.
    Icmp,
    /// Any other IP protocol, or a non-first IP fragment.
    Other(u8),
}

/// One decoded IP packet. Borrows the original bytes.
#[derive(Debug, Clone)]
pub struct Packet<'a> {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Transport header summary.
    pub transport: Transport,
    /// Transport payload (empty for ICMP and unknown protocols).
    pub payload: &'a [u8],
    /// The whole IP packet as received.
    pub raw: &'a [u8],
    /// True when the IP layer says this packet is a fragment.
    pub fragmented: bool,
}

impl Packet<'_> {
    /// Flow key of this packet, identical for both directions.
    pub fn flow_key(&self) -> FlowKey {
        let (proto, sp, dp) = match self.transport {
            Transport::Tcp { src_port, dst_port, .. } => (Protocol::Tcp, src_port, dst_port),
            Transport::Udp { src_port, dst_port } => (Protocol::Udp, src_port, dst_port),
            Transport::Icmp => (Protocol::Icmp, 0, 0),
            Transport::Other(n) => (Protocol::Other(n), 0, 0),
        };
        FlowKey::new(proto, Endpoint::new(self.src, sp), Endpoint::new(self.dst, dp))
    }

    /// Source endpoint (address and port; port 0 without one).
    pub fn source(&self) -> Endpoint {
        match self.transport {
            Transport::Tcp { src_port, .. } | Transport::Udp { src_port, .. } => {
                Endpoint::new(self.src, src_port)
            }
            _ => Endpoint::new(self.src, 0),
        }
    }

    /// Destination endpoint (address and port; port 0 without one).
    pub fn destination(&self) -> Endpoint {
        Endpoint::new(self.dst, self.dst_port().unwrap_or(0))
    }

    /// TCP flags, if this is a TCP packet.
    pub fn tcp_flags(&self) -> Option<TcpFlags> {
        match self.transport {
            Transport::Tcp { flags, .. } => Some(flags),
            _ => None,
        }
    }

    /// Destination port for TCP and UDP.
    pub fn dst_port(&self) -> Option<u16> {
        match self.transport {
            Transport::Tcp { dst_port, .. } | Transport::Udp { dst_port, .. } => Some(dst_port),
            _ => None,
        }
    }
}
