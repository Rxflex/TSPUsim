use super::{Enforcer, PacketContext, Treatment};
use crate::network::Side;
use std::time::Duration;

/// SNI-I: remote packets are turned into RST/ACK, local packets pass.
#[derive(Debug)]
pub struct RstResponses {
    hold: Duration,
}

impl RstResponses {
    /// Builds the enforcer.
    pub fn new(hold_secs: u64) -> Self {
        Self { hold: Duration::from_secs(hold_secs) }
    }
}

impl Enforcer for RstResponses {
    fn apply(&mut self, p: &PacketContext) -> Treatment {
        match (p.sender, p.tcp) {
            (Side::Local, _) => Treatment::Pass,
            (Side::Remote, true) => Treatment::RstAck,
            (Side::Remote, false) => Treatment::Drop,
        }
    }

    fn hold(&self) -> Option<Duration> {
        Some(self.hold)
    }
}

/// SNI-II: a few packets pass after the trigger, then everything drops.
#[derive(Debug)]
pub struct DropAfter {
    remaining: u32,
    hold: Duration,
}

impl DropAfter {
    /// Builds the enforcer.
    pub fn new(packets: u32, hold_secs: u64) -> Self {
        Self { remaining: packets, hold: Duration::from_secs(hold_secs) }
    }
}

impl Enforcer for DropAfter {
    fn apply(&mut self, _: &PacketContext) -> Treatment {
        if self.remaining == 0 {
            return Treatment::Drop;
        }
        self.remaining -= 1;
        Treatment::Pass
    }

    fn hold(&self) -> Option<Duration> {
        Some(self.hold)
    }
}

/// SNI-IV and QUIC: every packet drops, starting with the trigger.
#[derive(Debug)]
pub struct DropAll {
    hold: Duration,
}

impl DropAll {
    /// Builds the enforcer.
    pub fn new(hold_secs: u64) -> Self {
        Self { hold: Duration::from_secs(hold_secs) }
    }
}

impl Enforcer for DropAll {
    fn apply(&mut self, _: &PacketContext) -> Treatment {
        Treatment::Drop
    }

    fn hold(&self) -> Option<Duration> {
        Some(self.hold)
    }

    fn covers_trigger(&self) -> bool {
        true
    }
}

/// Packets with payload drop, bare TCP control packets pass, so the
/// handshake completes and nothing else does.
#[derive(Debug)]
pub struct DropPayload {
    hold: Duration,
}

impl DropPayload {
    /// Builds the enforcer.
    pub fn new(hold_secs: u64) -> Self {
        Self { hold: Duration::from_secs(hold_secs) }
    }
}

impl Enforcer for DropPayload {
    fn apply(&mut self, p: &PacketContext) -> Treatment {
        if p.payload_len > 0 { Treatment::Drop } else { Treatment::Pass }
    }

    fn hold(&self) -> Option<Duration> {
        Some(self.hold)
    }

    fn covers_trigger(&self) -> bool {
        true
    }
}

/// IP blocking (IMC 2022, §5.2): local packets to the address drop, unless
/// the address opened the TCP connection, in which case local replies
/// become RST/ACK. ICMP drops unless allowed.
#[derive(Debug)]
pub struct AddressBlock {
    allow_icmp: bool,
}

impl AddressBlock {
    /// Builds the enforcer.
    pub fn new(allow_icmp: bool) -> Self {
        Self { allow_icmp }
    }
}

impl Enforcer for AddressBlock {
    fn apply(&mut self, p: &PacketContext) -> Treatment {
        if p.icmp {
            return if self.allow_icmp { Treatment::Pass } else { Treatment::Drop };
        }
        match (p.sender, p.initiator, p.tcp) {
            (Side::Local, Side::Remote, true) => Treatment::RstAck,
            (Side::Local, _, _) | (_, _, false) => Treatment::Drop,
            (Side::Remote, _, true) => Treatment::Pass,
        }
    }

    fn hold(&self) -> Option<Duration> {
        None
    }

    fn covers_trigger(&self) -> bool {
        true
    }
}
