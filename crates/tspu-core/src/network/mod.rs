//! Which side of the modelled device an address is on.

use ipnet::IpNet;
use serde::Serialize;
use std::net::IpAddr;

/// Side of the TSPU an endpoint sits on. TSPU devices stand between
/// subscribers inside Russia ("local") and everything else ("remote").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    /// Subscriber side, inside the ISP.
    Local,
    /// Upstream side, the rest of the internet.
    Remote,
}

impl Side {
    /// The other side.
    #[must_use]
    pub fn opposite(self) -> Self {
        match self {
            Self::Local => Self::Remote,
            Self::Remote => Self::Local,
        }
    }
}

/// Classifies addresses into local and remote by a list of local prefixes.
#[derive(Debug, Clone, Default)]
pub struct NetworkMap {
    local: Vec<IpNet>,
}

impl NetworkMap {
    /// Builds a map from the subscriber-side prefixes.
    pub fn new(local: Vec<IpNet>) -> Self {
        Self { local }
    }

    /// Side the address belongs to.
    pub fn side_of(&self, ip: IpAddr) -> Side {
        if self.local.iter().any(|net| net.contains(&ip)) { Side::Local } else { Side::Remote }
    }
}
