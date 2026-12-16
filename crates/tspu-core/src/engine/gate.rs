//! Device-level stages a packet passes before flow handling: the direction
//! the box sees, its link state, its capacity and the exemption list.

use super::{Engine, Verdict};
use crate::device::{Admission, LinkCommand, LinkPass, LinkState, Overload};
use crate::packet::{self, Packet};
use crate::trace::{Event, EventKind};
use std::time::Duration;

impl Engine {
    /// Applies a link command, such as one typed into the live control
    /// socket, and returns its events.
    pub fn command(&mut self, command: LinkCommand, now: Duration) -> Vec<Event> {
        let mut events = Vec::new();
        self.link.tick(now, &mut events);
        self.link.apply(command, now, &mut events);
        events
    }

    /// Current state of the link.
    pub fn link_state(&self) -> LinkState {
        self.link.state()
    }

    /// Returns the verdict when the packet never reaches flow handling.
    pub(super) fn gate(&mut self, raw: &[u8], now: Duration, events: &mut Vec<Event>) -> Option<Verdict> {
        self.link.tick(now, events);
        if let Ok(p) = packet::decode(raw)
            && !self.policy.device.sees.sees(self.policy.network.side_of(p.src))
        {
            // The other direction is routed around this box.
            return Some(Verdict::Accept);
        }
        match self.link.pass() {
            LinkPass::Lost => return Some(Verdict::Drop),
            LinkPass::Bypass => return Some(Verdict::Accept),
            LinkPass::Filter => {}
        }
        match self.load.admit(&self.policy.device, now, events) {
            Admission::Overloaded(Overload::FailOpen) => Some(Verdict::Accept),
            Admission::Overloaded(Overload::FailClosed) => Some(Verdict::Drop),
            Admission::Filter => None,
        }
    }

    pub(super) fn exempt(&mut self, p: &Packet<'_>, now: Duration, events: &mut Vec<Event>) -> Verdict {
        if self.exempt_seen.insert(p.flow_key()) {
            let label = format!("{} {} → {}", p.flow_key().protocol(), p.source(), p.destination());
            events.push(Event::new(
                now,
                &label,
                EventKind::Exempt,
                "address on the exemption list: not filtered",
            ));
        }
        Verdict::Accept
    }
}
