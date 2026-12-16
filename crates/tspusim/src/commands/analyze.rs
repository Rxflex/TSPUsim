use crate::capture;
use crate::cli::Format;
use crate::report::{self, Reporter, RunInfo, Totals};
use anyhow::{Context, Result};
use pcap_file::DataLink;
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;
use std::time::Duration;
use tspu_core::clock::StartTime;
use tspu_core::{Engine, Policy, Released, Verdict};

const SWEEP_EVERY: Duration = Duration::from_secs(1);
/// Far enough past the last packet for every timeout to run out.
const DRAIN: Duration = Duration::from_secs(3600);

/// Offline replay of a capture through the model.
pub struct Analyze {
    pub capture: PathBuf,
    pub after: Option<PathBuf>,
    pub policy: Policy,
    pub format: Format,
    pub clock: Option<StartTime>,
}

/// Run state: output file, held packets and counters.
struct Replay<'a> {
    out: Option<Writer>,
    held: HashMap<u64, &'a [u8]>,
    reporter: Box<dyn Reporter>,
    totals: Totals,
}

impl Analyze {
    pub fn run(self) -> Result<()> {
        let frames = capture::read_frames(&self.capture)?;
        let mut run = Replay {
            out: self.after.as_ref().map(open_writer).transpose()?,
            held: HashMap::new(),
            reporter: report::for_format(self.format),
            totals: Totals::default(),
        };
        let name = self.policy.info.name.clone();
        let start = frames.first().map(|f| f.at).unwrap_or_default();
        let offset = self.policy.device.utc_offset;
        let mut engine = Engine::new(self.policy);
        engine.set_clock(self.clock.map_or(start, |c| c.unix(start, offset)));
        run.reporter.start(&RunInfo {
            profile: &name,
            source: format!(
                "{} frames from {}, local time {}",
                frames.len(),
                self.capture.display(),
                engine.local_time(Duration::ZERO)
            ),
        });
        let mut last_sweep = Duration::ZERO;
        let mut now = Duration::ZERO;
        for frame in &frames {
            let Some(ip) = frame.ip() else {
                run.totals.skipped += 1;
                continue;
            };
            now = frame.at.saturating_sub(start);
            if now.saturating_sub(last_sweep) >= SWEEP_EVERY {
                last_sweep = now;
                let sweep = engine.sweep(now);
                run.settle(&sweep.events, &sweep.released, frame.at)?;
            }
            let decision = engine.process(ip, now);
            run.settle(&decision.events, &decision.released, frame.at)?;
            if decision.verdict == Verdict::Hold {
                run.held.insert(decision.id, ip);
            } else {
                run.write(frame.at, ip, &decision.verdict)?;
            }
        }
        let sweep = engine.sweep(now + DRAIN);
        run.settle(&sweep.events, &sweep.released, start + now)?;
        run.reporter.finish(&engine.summaries(), &run.totals);
        Ok(())
    }
}

impl Replay<'_> {
    fn settle(&mut self, events: &[tspu_core::Event], released: &[Released], at: Duration) -> Result<()> {
        for e in events {
            self.reporter.event(e);
        }
        for r in released {
            if let Some(ip) = self.held.remove(&r.id) {
                self.write(at, ip, &r.verdict)?;
            }
        }
        Ok(())
    }

    fn write(&mut self, at: Duration, ip: &[u8], verdict: &Verdict) -> Result<()> {
        self.totals.count(verdict);
        let bytes = match verdict {
            Verdict::Accept => ip,
            Verdict::Replace(b) => b,
            Verdict::Drop | Verdict::Hold => return Ok(()),
        };
        if let Some(w) = self.out.as_mut() {
            let len = u32::try_from(bytes.len())?;
            w.write_packet(&PcapPacket::new(at, len, bytes)?)?;
        }
        Ok(())
    }
}

type Writer = PcapWriter<BufWriter<File>>;

fn open_writer(path: &PathBuf) -> Result<Writer> {
    let file = File::create(path).with_context(|| format!("cannot create {}", path.display()))?;
    let header = PcapHeader { datalink: DataLink::RAW, ..PcapHeader::default() };
    Ok(PcapWriter::with_header(BufWriter::new(file), header)?)
}
