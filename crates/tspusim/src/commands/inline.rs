use super::control::Control;
use crate::cli::Format;
use crate::report::{self, RunInfo, Totals};
use crate::stand;
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};
use tspu_core::clock::StartTime;
use tspu_core::{Engine, Policy, Released, Verdict};

const SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Live mode: every packet the kernel queues gets the model's verdict.
pub struct Inline {
    pub queue: u16,
    pub control: Option<PathBuf>,
    pub web: Option<std::net::SocketAddr>,
    pub policy: Policy,
    pub format: Format,
    pub clock: Option<StartTime>,
}

impl Inline {
    pub fn run(self) -> Result<()> {
        let mut q = nfq::Queue::open().context("cannot open NFQUEUE (are you root?)")?;
        q.bind(self.queue).with_context(|| format!("cannot bind queue {}", self.queue))?;
        // Packets must arrive as the wire sees them, not merged by GSO.
        q.set_recv_gso(self.queue, false)?;
        q.set_fail_open(self.queue, false)?;
        let mut reporter = report::for_format(self.format);
        if let Some(addr) = self.web {
            let hub = stand::serve(addr, &self.policy)?;
            eprintln!("stand: web view on http://{addr}/");
            reporter = Box::new(stand::Fanout { inner: reporter, hub });
        }
        let name = self.policy.info.name.clone();
        let offset = self.policy.device.utc_offset;
        let mut engine = Engine::new(self.policy);
        let wall = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        engine.set_clock(self.clock.map_or(wall, |c| c.unix(wall, offset)));
        let local = engine.local_time(Duration::ZERO);
        reporter.start(&RunInfo {
            profile: &name,
            source: format!("NFQUEUE {}, local time {local}", self.queue),
        });
        let mut totals = Totals::default();
        let mut last_sweep = Duration::ZERO;
        let start = Instant::now();
        let control = self.control.as_deref().map(|p| Control::bind(p, start)).transpose()?;
        let mut held: HashMap<u64, nfq::Message> = HashMap::new();
        loop {
            let msg = q.recv().context("NFQUEUE receive failed")?;
            let now = start.elapsed();
            for (command, at) in control.iter().flat_map(Control::pending) {
                engine.command(command, at).iter().for_each(|e| reporter.event(e));
            }
            let decision = engine.process(msg.get_payload(), now);
            decision.events.iter().for_each(|e| reporter.event(e));
            if decision.verdict == Verdict::Hold {
                held.insert(decision.id, msg);
            } else {
                totals.count(&decision.verdict);
                give(&mut q, msg, decision.verdict)?;
            }
            release(&mut q, &mut held, decision.released, &mut totals)?;
            if now.saturating_sub(last_sweep) >= SWEEP_EVERY {
                last_sweep = now;
                let sweep = engine.sweep(now);
                sweep.events.iter().for_each(|e| reporter.event(e));
                release(&mut q, &mut held, sweep.released, &mut totals)?;
                engine.clear_finished();
            }
        }
    }
}

fn release(
    q: &mut nfq::Queue,
    held: &mut HashMap<u64, nfq::Message>,
    released: Vec<Released>,
    totals: &mut Totals,
) -> Result<()> {
    for r in released {
        if let Some(msg) = held.remove(&r.id) {
            totals.count(&r.verdict);
            give(q, msg, r.verdict)?;
        }
    }
    Ok(())
}

fn give(q: &mut nfq::Queue, mut msg: nfq::Message, verdict: Verdict) -> Result<()> {
    match verdict {
        Verdict::Accept => msg.set_verdict(nfq::Verdict::Accept),
        Verdict::Drop | Verdict::Hold => msg.set_verdict(nfq::Verdict::Drop),
        Verdict::Replace(bytes) => {
            msg.set_payload(bytes);
            msg.set_verdict(nfq::Verdict::Accept);
        }
    }
    q.verdict(msg).context("NFQUEUE verdict failed")
}
