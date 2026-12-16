//! Device-level behaviour that sits above per-flow inspection: which
//! direction the box sees, its bypass switch, the exemption list kept by the
//! central operator and the box's packet-rate capacity.

mod link;

pub use link::{Link, LinkCommand, LinkPass, LinkState, ScheduledCommand};

use crate::clock::UtcOffset;
use crate::network::Side;
use crate::trace::{Event, EventKind};
use ipnet::IpNet;
use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;

/// What the device does with packets above its capacity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Overload {
    /// Excess packets pass unfiltered, as if the link were in bypass. Press
    /// reports from March 2026 describe this; the regulator denies it.
    #[default]
    FailOpen,
    /// Excess packets are dropped.
    FailClosed,
}

/// Which directions of a link pass through the box.
///
/// Asymmetric routing puts boxes on paths that carry only one direction
/// (IMC 2022 §7.1.1). Such a box takes the first packet it sees as the
/// start of the flow, so a local host answering with SYN/ACK becomes the
/// "client".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Sees {
    /// Both directions.
    #[default]
    Both,
    /// Only packets sent by local (subscriber) addresses.
    Upstream,
    /// Only packets sent to local addresses.
    Downstream,
}

impl Sees {
    /// True if a packet from `sender` passes through the box.
    pub fn sees(self, sender: Side) -> bool {
        match self {
            Self::Both => true,
            Self::Upstream => sender == Side::Local,
            Self::Downstream => sender == Side::Remote,
        }
    }
}

/// Settings of the box as a whole.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceSettings {
    /// Directions that pass through the box.
    pub sees: Sees,
    /// Packets per second the box can filter; 0 means unlimited.
    pub capacity_pps: u32,
    /// Behaviour above capacity.
    pub overload: Overload,
    /// Addresses whose traffic the box never filters, like the protocol
    /// exemption list run by the central operator.
    pub exempt: Vec<IpNet>,
    /// Seconds the link is down when it switches to or from bypass.
    pub flap_secs: f64,
    /// Link commands applied at fixed times.
    pub schedule: Vec<ScheduledCommand>,
    /// Offset of the box's local time from UTC, for rule hours.
    pub utc_offset: UtcOffset,
    /// Seed of the random choices (rule shares); the same seed and traffic
    /// give the same result.
    pub seed: u64,
}

impl Default for DeviceSettings {
    fn default() -> Self {
        Self {
            sees: Sees::Both,
            capacity_pps: 0,
            overload: Overload::FailOpen,
            exempt: Vec::new(),
            flap_secs: 3.0,
            schedule: Vec::new(),
            utc_offset: UtcOffset::MOSCOW,
            seed: 1,
        }
    }
}

impl DeviceSettings {
    /// True if either address is on the exemption list.
    pub fn exempts(&self, a: IpAddr, b: IpAddr) -> bool {
        self.exempt.iter().any(|n| n.contains(&a) || n.contains(&b))
    }
}

/// Whether a packet fits into the box's capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Filter the packet normally.
    Filter,
    /// Above capacity: apply the overload behaviour.
    Overloaded(Overload),
}

/// Counts packets per one-second window.
#[derive(Debug, Default)]
pub struct Load {
    window: u64,
    seen: u32,
    overloaded: bool,
}

impl Load {
    /// Counts one packet and decides whether the box can filter it.
    pub fn admit(&mut self, settings: &DeviceSettings, now: Duration, events: &mut Vec<Event>) -> Admission {
        if settings.capacity_pps == 0 {
            return Admission::Filter;
        }
        let window = now.as_secs();
        if window != self.window {
            self.window = window;
            self.seen = 0;
            if self.overloaded {
                self.overloaded = false;
                events.push(Event::new(now, "device", EventKind::Overload, "load back under capacity"));
            }
        }
        self.seen += 1;
        if self.seen <= settings.capacity_pps {
            return Admission::Filter;
        }
        if !self.overloaded {
            self.overloaded = true;
            let effect = match settings.overload {
                Overload::FailOpen => "packets pass unfiltered, as in bypass",
                Overload::FailClosed => "packets are dropped",
            };
            events.push(Event::new(
                now,
                "device",
                EventKind::Overload,
                format!("over {} packets/s: {effect}", settings.capacity_pps),
            ));
        }
        Admission::Overloaded(settings.overload)
    }
}
