//! Running a capture or a crafted exchange and collecting what the page shows.

use serde::Serialize;
use std::collections::HashMap;
use std::time::Duration;
use tspu_core::clock::StartTime;
use tspu_core::engine::{FlowSummary, Replay, Step};
use tspu_core::network::Side;
use tspu_core::packet::{self, Transport};
use tspu_core::{Engine, Event, Policy, Verdict};

/// One packet and what the box did with it.
#[derive(Serialize)]
pub struct PacketRow {
    /// Seconds from the first packet.
    pub at: f64,
    /// True when the subscriber sent it.
    pub upstream: bool,
    /// What the packet is.
    pub note: String,
    /// Bytes on the wire.
    pub size: usize,
    /// `pass`, `drop`, `rewrite` or `held` (never released).
    pub verdict: &'static str,
}

/// Everything one run produced.
#[derive(Serialize)]
pub struct Report {
    /// Profile name.
    pub profile: String,
    /// The box's local time at the first packet.
    pub local_time: String,
    /// Explanations, in order.
    pub events: Vec<Event>,
    /// Packets in order.
    pub packets: Vec<PacketRow>,
    /// One line per flow.
    pub flows: Vec<FlowSummary>,
    /// Frames that held no IP packet.
    pub skipped: usize,
}

/// A packet to feed: time, bytes, and a note if the caller has one.
pub struct Input {
    pub at: Duration,
    pub raw: Vec<u8>,
    pub note: Option<String>,
}

/// Feeds `inputs` through a box built from `policy`. `unix_start` is the
/// wall-clock time of the first packet, unless `clock` moves it.
pub fn run(policy: Policy, inputs: Vec<Input>, unix_start: Duration, clock: Option<StartTime>) -> Report {
    let profile = policy.info.name.clone();
    let offset = policy.device.utc_offset;
    let network = policy.network.clone();
    let mut engine = Engine::new(policy);
    engine.set_clock(clock.map_or(unix_start, |c| c.unix(unix_start, offset)));
    let local_time = engine.local_time(Duration::ZERO).to_string();
    let mut replay = Replay::new(engine);
    let mut rows = Vec::with_capacity(inputs.len());
    let mut index = HashMap::new();
    let mut events = Vec::new();
    for input in inputs {
        let (note, upstream) = describe(&input.raw, &network);
        rows.push(PacketRow {
            at: input.at.as_secs_f64(),
            upstream,
            note: input.note.unwrap_or(note),
            size: input.raw.len(),
            verdict: "held",
        });
        let step = replay.packet(&input.raw, input.at);
        index.insert(step.id, rows.len() - 1);
        settle(step, &index, &mut rows, &mut events);
    }
    settle(replay.finish(), &index, &mut rows, &mut events);
    Report { profile, local_time, events, packets: rows, flows: replay.summaries(), skipped: 0 }
}

fn settle(step: Step, index: &HashMap<u64, usize>, rows: &mut [PacketRow], events: &mut Vec<Event>) {
    events.extend(step.events);
    for r in step.settled {
        if let Some(row) = index.get(&r.id).and_then(|i| rows.get_mut(*i)) {
            row.verdict = match r.verdict {
                Verdict::Accept => "pass",
                Verdict::Drop => "drop",
                Verdict::Replace(_) => "rewrite",
                Verdict::Hold => "held",
            };
        }
    }
}

/// A short description of a packet, and whether a subscriber sent it.
fn describe(raw: &[u8], network: &tspu_core::network::NetworkMap) -> (String, bool) {
    let Ok(p) = packet::decode(raw) else {
        return ("unparsed".to_owned(), false);
    };
    let upstream = network.side_of(p.src) == Side::Local;
    let what = match p.transport {
        Transport::Tcp { .. } => {
            let f = p.tcp_flags().unwrap_or_default();
            let flags: String = [(f.syn, 'S'), (f.ack, 'A'), (f.fin, 'F'), (f.rst, 'R')]
                .iter()
                .filter(|(on, _)| *on)
                .map(|(_, c)| *c)
                .collect();
            format!("TCP [{flags}] {} B", p.payload.len())
        }
        Transport::Udp { .. } => format!("UDP {} B", p.payload.len()),
        Transport::Icmp => "ICMP".to_owned(),
        Transport::Other(n) => format!("IP protocol {n}"),
    };
    let frag = if p.fragmented { ", fragment" } else { "" };
    (format!("{} → {}: {what}{frag}", p.source(), p.destination()), upstream)
}
