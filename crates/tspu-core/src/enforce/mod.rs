//! Enforcers: what happens to the packets of a flow after a rule fired.

mod blocking;
mod rate;

pub use blocking::{AddressBlock, DropAfter, DropAll, DropPayload, RstResponses};
pub use rate::{FreezeAfter, Throttle};

use crate::network::Side;
use crate::policy::Action;
use serde::Serialize;
use std::time::Duration;

/// What the device does with one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Treatment {
    /// Forward unchanged.
    Pass,
    /// Silently discard.
    Drop,
    /// Forward with the payload removed and flags set to RST/ACK.
    RstAck,
}

/// The packet facts an enforcer decides on.
#[derive(Debug, Clone, Copy)]
pub struct PacketContext {
    /// Side that sent the packet.
    pub sender: Side,
    /// Side that opened the flow.
    pub initiator: Side,
    /// True for TCP.
    pub tcp: bool,
    /// True for ICMP.
    pub icmp: bool,
    /// Transport payload length.
    pub payload_len: usize,
    /// Whole IP packet length.
    pub wire_len: usize,
    /// Capture or wall-clock time of the packet.
    pub now: Duration,
}

/// Behaviour applied to every packet of a triggered flow.
pub trait Enforcer: std::fmt::Debug + Send {
    /// Decides what to do with one packet.
    fn apply(&mut self, packet: &PacketContext) -> Treatment;

    /// Idle time after which the device forgets the block; `None` keeps it
    /// for the life of the flow.
    fn hold(&self) -> Option<Duration>;

    /// True when the packet that fired the rule is itself subject to the
    /// enforcer (SNI-IV drops the ClientHello too).
    fn covers_trigger(&self) -> bool {
        false
    }
}

/// Builds the enforcer for an action.
pub fn for_action(action: &Action, now: Duration) -> Box<dyn Enforcer> {
    match *action {
        Action::RstResponse { hold_secs } => Box::new(RstResponses::new(hold_secs)),
        Action::DropAfter { packets, hold_secs } => Box::new(DropAfter::new(packets, hold_secs)),
        Action::Drop { hold_secs } => Box::new(DropAll::new(hold_secs)),
        Action::DropPayload { hold_secs } => Box::new(DropPayload::new(hold_secs)),
        Action::Throttle { direction, rate_bytes, burst_bytes, hold_secs } => {
            Box::new(Throttle::new(direction, rate_bytes, burst_bytes, hold_secs, now))
        }
        Action::FreezeAfter { bytes, packets, direction } => Box::new(match (bytes, packets) {
            (_, Some(n)) => FreezeAfter::packets(n, direction),
            (n, None) => FreezeAfter::bytes(n.unwrap_or(0), direction),
        }),
        Action::BlockAddress { allow_icmp } => Box::new(AddressBlock::new(allow_icmp)),
    }
}
