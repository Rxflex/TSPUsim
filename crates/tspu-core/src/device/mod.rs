//! Device-level behaviour that sits above per-flow inspection: the exemption
//! list kept by the central operator and the box's packet-rate capacity.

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

/// Settings of the box as a whole.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeviceSettings {
    /// Packets per second the box can filter; 0 means unlimited.
    pub capacity_pps: u32,
    /// Behaviour above capacity.
    pub overload: Overload,
    /// Addresses whose traffic the box never filters, like the protocol
    /// exemption list run by the central operator.
    pub exempt: Vec<IpNet>,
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
