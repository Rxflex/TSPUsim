use crate::cli::Format;
use crate::report::{self, RunInfo, Totals};
use anyhow::{Context, Result};
use std::time::{Duration, Instant};
use tspu_core::{Engine, Policy, Verdict};

const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Live mode: every packet the kernel queues gets the model's verdict.
pub struct Inline {
    pub queue: u16,
    pub policy: Policy,
    pub format: Format,
}

impl Inline {
    pub fn run(self) -> Result<()> {
        let mut q = nfq::Queue::open().context("cannot open NFQUEUE (are you root?)")?;
        q.bind(self.queue).with_context(|| format!("cannot bind queue {}", self.queue))?;
        // Packets must arrive as the wire sees them, not merged by GSO.
        q.set_recv_gso(self.queue, false)?;
        q.set_fail_open(self.queue, false)?;
        let mut reporter = report::for_format(self.format);
        let name = self.policy.info.name.clone();
        reporter.start(&RunInfo { profile: &name, source: format!("NFQUEUE {}", self.queue) });
        let mut engine = Engine::new(self.policy);
        let mut totals = Totals::default();
        let start = Instant::now();
        let mut last_sweep = Duration::ZERO;
        loop {
            let mut msg = q.recv().context("NFQUEUE receive failed")?;
            let now = start.elapsed();
            let decision = engine.process(msg.get_payload(), now);
            decision.events.iter().for_each(|e| reporter.event(e));
            totals.count(&decision.verdict);
            match decision.verdict {
                Verdict::Accept => msg.set_verdict(nfq::Verdict::Accept),
                Verdict::Drop => msg.set_verdict(nfq::Verdict::Drop),
                Verdict::Replace(bytes) => {
                    msg.set_payload(bytes);
                    msg.set_verdict(nfq::Verdict::Accept);
                }
            }
            q.verdict(msg).context("NFQUEUE verdict failed")?;
            if now.saturating_sub(last_sweep) >= SWEEP_EVERY {
                last_sweep = now;
                engine.sweep(now).iter().for_each(|e| reporter.event(e));
                engine.clear_finished();
            }
        }
    }
}
