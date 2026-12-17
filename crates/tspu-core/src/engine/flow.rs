use crate::conntrack::{ConnState, Connection};
use crate::enforce::{Enforcer, Treatment};
use crate::inspect::CryptoStream;
use crate::inspect::{InspectionBudget, StopReason};
use crate::network::Side;
use serde::Serialize;
use std::time::Duration;

/// A rule's enforcer attached to a flow.
#[derive(Debug)]
pub(super) struct Enforcement {
    pub rule: String,
    pub enforcer: Box<dyn Enforcer>,
    pub last_seen: Duration,
    pub announced: Vec<Treatment>,
    /// True until the enforcer has seen the packet that fired the rule.
    pub fresh: bool,
    /// True for the block of a banned remote address.
    pub ban: bool,
}

impl Enforcement {
    pub fn expired(&self, now: Duration) -> bool {
        self.enforcer.hold().is_some_and(|hold| now.saturating_sub(self.last_seen) > hold)
    }
}

/// Packet and byte counters of one flow.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FlowStats {
    /// Packets forwarded unchanged.
    pub passed: u64,
    /// Packets discarded.
    pub dropped: u64,
    /// Packets rewritten to RST/ACK.
    pub rewritten: u64,
    /// Payload bytes sent by the local side.
    pub local_bytes: u64,
    /// Payload bytes sent by the remote side.
    pub remote_bytes: u64,
}

/// Everything the device keeps about one flow.
#[derive(Debug)]
pub(super) struct Flow {
    pub label: String,
    pub conn: Connection,
    pub budget: InspectionBudget,
    /// Enforcers of every rule that fired; flow-start rules and a DPI rule
    /// can stack (whitelist mode still runs the DPI).
    pub enforcements: Vec<Enforcement>,
    pub stats: FlowStats,
    pub observed: Option<String>,
    pub fired: Option<String>,
    /// Local payload kept to complete a ClientHello across segments.
    pub reassembly: Reassembly,
    /// CRYPTO data of QUIC Initials waiting for the rest of a ClientHello.
    pub crypto: CryptoStream,
    /// Outcome of each share-limited rule's draw for this flow.
    pub draws: Vec<(String, bool)>,
    /// Per-second byte meter for rate-triggered rules.
    pub meter: super::shaping::Meter,
    /// Last DPI observation, to avoid repeating it for every packet.
    pub last_note: Option<String>,
    /// Rule that fired with a ban, waiting to put the remote on the list.
    pub ban_due: Option<String>,
}

impl Flow {
    pub fn expired(&self, now: Duration, timeouts: &crate::policy::ConntrackTimeouts) -> bool {
        let block_alive = self.enforcements.iter().any(|e| !e.expired(now));
        self.conn.expired(now, timeouts) && !block_alive
    }

    pub fn summary(&self) -> FlowSummary {
        FlowSummary {
            flow: self.label.clone(),
            initiator: self.conn.initiator(),
            state: self.conn.state(),
            observed: self.observed.clone(),
            rule: self.fired.clone(),
            inspection: self.budget.stopped(),
            stats: self.stats.clone(),
        }
    }
}

/// Report line for one flow.
#[derive(Debug, Clone, Serialize)]
pub struct FlowSummary {
    /// Flow label.
    pub flow: String,
    /// Side that opened it.
    pub initiator: Side,
    /// Last tracker state.
    pub state: ConnState,
    /// What the DPI recognised, e.g. `TLS SNI example.com`.
    pub observed: Option<String>,
    /// Id of the rule that fired, if any.
    pub rule: Option<String>,
    /// Why inspection stopped, if it did.
    pub inspection: Option<StopReason>,
    /// Counters.
    pub stats: FlowStats,
}

/// Payload joined across segments, with the offset where each segment ended.
#[derive(Debug, Default)]
pub struct Reassembly {
    pub bytes: Vec<u8>,
    pub ends: Vec<usize>,
}

impl Reassembly {
    /// Appends one segment's payload.
    pub fn push(&mut self, payload: &[u8]) {
        self.bytes.extend_from_slice(payload);
        self.ends.push(self.bytes.len());
    }

    /// Forgets everything kept.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }
}
