use super::{Enforcer, PacketContext, Treatment};
use crate::network::Side;
use crate::policy::Direction;
use std::time::Duration;

/// SNI-III: a token-bucket policer. Packets that find the bucket empty are
/// dropped, not queued (IMC 2021, §6.1). Packets in the other direction
/// pass without spending tokens.
#[derive(Debug)]
pub struct Throttle {
    direction: Direction,
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Duration,
    hold: Duration,
}

impl Throttle {
    /// Builds a policer with a full bucket.
    #[allow(clippy::cast_precision_loss)]
    pub fn new(
        direction: Direction,
        rate_bytes: u64,
        burst_bytes: u64,
        hold_secs: u64,
        now: Duration,
    ) -> Self {
        let burst = burst_bytes as f64;
        Self {
            direction,
            rate: rate_bytes as f64,
            burst,
            tokens: burst,
            last: now,
            hold: Duration::from_secs(hold_secs),
        }
    }
}

impl Enforcer for Throttle {
    #[allow(clippy::cast_precision_loss)]
    fn apply(&mut self, p: &PacketContext) -> Treatment {
        if !self.direction.covers(p.sender == Side::Local) {
            return Treatment::Pass;
        }
        let elapsed = p.now.saturating_sub(self.last).as_secs_f64();
        self.last = self.last.max(p.now);
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        let cost = p.wire_len as f64;
        if self.tokens >= cost {
            self.tokens -= cost;
            Treatment::Pass
        } else {
            Treatment::Drop
        }
    }

    fn hold(&self) -> Option<Duration> {
        Some(self.hold)
    }
}

/// The "16 KB" freeze: `direction` passes up to a budget, then goes silent
/// for the rest of the connection. With the default, download, local
/// packets keep passing, so the client sees a hung transfer, not a reset.
#[derive(Debug)]
pub struct FreezeAfter {
    limit: u64,
    by_packets: bool,
    direction: Direction,
    passed: u64,
    frozen: bool,
}

impl FreezeAfter {
    /// Freezes after this many payload bytes in `direction`.
    pub fn bytes(limit: u64, direction: Direction) -> Self {
        Self { limit, by_packets: false, direction, passed: 0, frozen: false }
    }

    /// Freezes after this many packets with payload in `direction`.
    pub fn packets(limit: u64, direction: Direction) -> Self {
        Self { limit, by_packets: true, direction, passed: 0, frozen: false }
    }
}

impl Enforcer for FreezeAfter {
    fn apply(&mut self, p: &PacketContext) -> Treatment {
        if !self.direction.covers(p.sender == Side::Local) {
            return Treatment::Pass;
        }
        if self.frozen {
            return Treatment::Drop;
        }
        let len = match (self.by_packets, p.payload_len) {
            (_, 0) => 0,
            (true, _) => 1,
            (false, n) => n as u64,
        };
        if self.passed + len > self.limit {
            self.frozen = true;
            return Treatment::Drop;
        }
        self.passed += len;
        Treatment::Pass
    }

    fn hold(&self) -> Option<Duration> {
        None
    }
}
