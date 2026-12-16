//! Connection tracking as the modelled device does it: who opened the flow,
//! which handshake state it is in, and when the device forgets it.

use crate::network::Side;
use crate::packet::TcpFlags;
use crate::policy::ConntrackTimeouts;
use serde::Serialize;
use std::time::Duration;

/// Tracker state of one flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConnState {
    /// TCP: the initiator sent SYN.
    SynSent,
    /// TCP: the other side answered with SYN/ACK, or also sent a SYN.
    SynReceived,
    /// TCP: handshake done or data seen.
    Established,
    /// TCP: FIN or RST seen.
    Closing,
    /// TCP flow first seen mid-stream, without a SYN. Never inspected.
    MidStream,
    /// UDP or another connectionless protocol.
    Datagram,
}

/// What the tracker knows about one flow.
#[derive(Debug, Clone)]
pub struct Connection {
    initiator: Side,
    state: ConnState,
    role_confused: bool,
    last_seen: Duration,
}

impl Connection {
    /// Starts tracking with the first packet of a flow. A box that sees only
    /// one direction (`one_way`) also takes a SYN/ACK as the opening packet,
    /// and its sender as the client (IMC 2022 §7.1.1).
    pub fn open(sender: Side, flags: Option<TcpFlags>, now: Duration, one_way: bool) -> Self {
        let state = match flags {
            None => ConnState::Datagram,
            Some(f) if f.syn && (!f.ack || one_way) => ConnState::SynSent,
            Some(_) => ConnState::MidStream,
        };
        Self { initiator: sender, state, role_confused: false, last_seen: now }
    }

    /// Side that sent the first packet.
    pub fn initiator(&self) -> Side {
        self.initiator
    }

    /// Current state.
    pub fn state(&self) -> ConnState {
        self.state
    }

    /// True once the responder sent a bare SYN (simultaneous open or split
    /// handshake), which leaves the device unsure who the client is.
    pub fn role_confused(&self) -> bool {
        self.role_confused
    }

    /// Feeds one packet. Returns true if it made the roles ambiguous.
    pub fn observe(
        &mut self,
        sender: Side,
        flags: Option<TcpFlags>,
        has_payload: bool,
        now: Duration,
    ) -> bool {
        self.last_seen = now;
        let Some(f) = flags else { return false };
        let from_initiator = sender == self.initiator;
        let before = self.role_confused;
        self.state = match self.state {
            _ if f.rst || f.fin => ConnState::Closing,
            ConnState::SynSent if !from_initiator && f.syn && !f.ack => {
                self.role_confused = true;
                ConnState::SynReceived
            }
            ConnState::SynSent if !from_initiator && f.syn => ConnState::SynReceived,
            ConnState::SynReceived if f.syn && !f.ack && !from_initiator => {
                self.role_confused = true;
                ConnState::SynReceived
            }
            ConnState::SynReceived if f.ack || has_payload => ConnState::Established,
            other => other,
        };
        !before && self.role_confused
    }

    /// True when the device has forgotten this flow by `now`.
    pub fn expired(&self, now: Duration, timeouts: &ConntrackTimeouts) -> bool {
        now.saturating_sub(self.last_seen) > self.timeout(timeouts)
    }

    fn timeout(&self, t: &ConntrackTimeouts) -> Duration {
        Duration::from_secs(match self.state {
            ConnState::SynSent => t.syn_sent,
            ConnState::SynReceived => t.syn_received,
            ConnState::Established | ConnState::MidStream => t.established,
            ConnState::Closing => t.closing,
            ConnState::Datagram => t.datagram,
        })
    }
}
