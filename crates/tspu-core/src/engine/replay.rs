//! Offline replay: timed packets through an engine, swept once a second,
//! with held packets paired to their later verdicts.

use super::{Engine, FlowSummary};
use crate::fragment::Released;
use crate::trace::Event;
use std::time::Duration;

const SWEEP_EVERY: Duration = Duration::from_secs(1);
/// Far enough past the last packet for every timeout to run out.
const DRAIN: Duration = Duration::from_secs(3600);

/// What one step of a replay produced.
#[derive(Debug, Default)]
pub struct Step {
    /// Id the engine gave the packet; 0 for the final drain.
    pub id: u64,
    /// Explanations, in order.
    pub events: Vec<Event>,
    /// Packets whose verdict is now final: this one unless held, and held
    /// packets released by it or by the sweep before it.
    pub settled: Vec<Released>,
}

/// Feeds a capture or a crafted exchange through an engine.
#[derive(Debug)]
pub struct Replay {
    engine: Engine,
    last_sweep: Duration,
    now: Duration,
}

impl Replay {
    /// Starts a replay; `now` = 0 is the first packet.
    pub fn new(engine: Engine) -> Self {
        Self { engine, last_sweep: Duration::ZERO, now: Duration::ZERO }
    }

    /// The engine, e.g. for its local time.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Processes one raw IP packet at `now`.
    pub fn packet(&mut self, raw: &[u8], now: Duration) -> Step {
        let mut step = Step::default();
        self.now = now;
        if now.saturating_sub(self.last_sweep) >= SWEEP_EVERY {
            self.last_sweep = now;
            let sweep = self.engine.sweep(now);
            step.events.extend(sweep.events);
            step.settled.extend(sweep.released);
        }
        let d = self.engine.process(raw, now);
        step.id = d.id;
        step.events.extend(d.events);
        step.settled.extend(d.released);
        if d.verdict != super::Verdict::Hold {
            step.settled.push(Released { id: d.id, verdict: d.verdict });
        }
        step
    }

    /// Lets every timeout run out; held packets get their last verdicts.
    pub fn finish(&mut self) -> Step {
        let sweep = self.engine.sweep(self.now + DRAIN);
        Step { id: 0, events: sweep.events, settled: sweep.released }
    }

    /// Summaries of every flow seen.
    pub fn summaries(&self) -> Vec<FlowSummary> {
        self.engine.summaries()
    }
}
