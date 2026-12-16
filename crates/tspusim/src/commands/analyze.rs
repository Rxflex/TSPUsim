use crate::capture::{self, Frame};
use crate::cli::Format;
use crate::report::{self, RunInfo, Totals};
use anyhow::{Context, Result};
use pcap_file::DataLink;
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapWriter};
use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;
use tspu_core::{Engine, Policy, Verdict};

/// Offline replay of a capture through the model.
pub struct Analyze {
    pub capture: PathBuf,
    pub after: Option<PathBuf>,
    pub policy: Policy,
    pub format: Format,
}

impl Analyze {
    pub fn run(self) -> Result<()> {
        let frames = capture::read_frames(&self.capture)?;
        let mut out = self.after.as_ref().map(open_writer).transpose()?;
        let mut reporter = report::for_format(self.format);
        let name = self.policy.info.name.clone();
        reporter.start(&RunInfo {
            profile: &name,
            source: format!("{} frames from {}", frames.len(), self.capture.display()),
        });
        let start = frames.first().map(|f| f.at).unwrap_or_default();
        let mut engine = Engine::new(self.policy);
        let mut totals = Totals::default();
        for frame in &frames {
            let Some(ip) = frame.ip() else {
                totals.skipped += 1;
                continue;
            };
            let decision = engine.process(ip, frame.at.saturating_sub(start));
            decision.events.iter().for_each(|e| reporter.event(e));
            if let Some(w) = out.as_mut() {
                write_after(w, frame, ip, &decision.verdict)?;
            }
            totals.count(&decision.verdict);
        }
        reporter.finish(&engine.summaries(), &totals);
        Ok(())
    }
}

type Writer = PcapWriter<BufWriter<File>>;

fn open_writer(path: &PathBuf) -> Result<Writer> {
    let file = File::create(path).with_context(|| format!("cannot create {}", path.display()))?;
    let header = PcapHeader { datalink: DataLink::RAW, ..PcapHeader::default() };
    Ok(PcapWriter::with_header(BufWriter::new(file), header)?)
}

fn write_after(w: &mut Writer, frame: &Frame, ip: &[u8], verdict: &Verdict) -> Result<()> {
    let bytes = match verdict {
        Verdict::Accept => ip,
        Verdict::Replace(b) => b,
        Verdict::Drop => return Ok(()),
    };
    let len = u32::try_from(bytes.len())?;
    w.write_packet(&PcapPacket::new(frame.at, len, bytes)?)?;
    Ok(())
}
