use serde::Serialize;
use std::fmt;
use std::net::IpAddr;

/// Transport protocol of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP or ICMPv6.
    Icmp,
    /// Another IP protocol number.
    Other(u8),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
            Self::Icmp => f.write_str("ICMP"),
            Self::Other(n) => write!(f, "IP/{n}"),
        }
    }
}

/// An address and port. The port is 0 for protocols without ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub struct Endpoint {
    /// IP address.
    pub ip: IpAddr,
    /// Port, or 0.
    pub port: u16,
}

impl Endpoint {
    /// Builds an endpoint.
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.ip, self.port) {
            (ip, 0) => write!(f, "{ip}"),
            (IpAddr::V6(ip), port) => write!(f, "[{ip}]:{port}"),
            (IpAddr::V4(ip), port) => write!(f, "{ip}:{port}"),
        }
    }
}

/// Direction-independent identity of a flow: both directions map to one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    protocol: Protocol,
    low: Endpoint,
    high: Endpoint,
}

impl FlowKey {
    /// Builds a key; the order of `a` and `b` does not matter.
    pub fn new(protocol: Protocol, a: Endpoint, b: Endpoint) -> Self {
        let (low, high) = if a <= b { (a, b) } else { (b, a) };
        Self { protocol, low, high }
    }

    /// Protocol of the flow.
    pub fn protocol(&self) -> Protocol {
        self.protocol
    }
}
