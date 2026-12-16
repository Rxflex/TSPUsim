//! Rate-triggered rules: the device meters each flow per second and fires
//! a rule once a direction stays above a rate for a window (upload shaping).

use super::dpi;
use super::flow::Flow;
use super::lottery::Lottery;
use super::matcher::{self, Hit};
use crate::network::Side;
use crate::packet::Packet;
use crate::policy::{Direction, Policy, Rule, Trigger};
use crate::trace::Event;
use std::time::Duration;

/// Per-second byte counts of one flow and the running streaks of each
/// rate rule.
#[derive(Debug, Default)]
pub(super) struct Meter {
    second: u64,
    upload: u64,
    download: u64,
    /// Rule id and the first second of its current streak.
    streaks: Vec<(String, u64)>,
}

impl Meter {
    /// Closes the current second if `now` is past it. Returns the rules
    /// whose streak now spans their window, with the closed second's rate.
    fn roll<'p>(&mut self, rules: &[&'p Rule], now: u64) -> Vec<(&'p Rule, u64)> {
        if now <= self.second {
            return Vec::new();
        }
        let mut due = Vec::new();
        for rule in rules {
            let Trigger::SustainedRate { direction, rate_bytes, window_secs } = rule.trigger else {
                continue;
            };
            let amount = match direction {
                Direction::Upload => self.upload,
                Direction::Download => self.download,
                Direction::Both => self.upload + self.download,
            };
            let pos = self.streaks.iter().position(|(id, _)| *id == rule.id);
            match (amount >= rate_bytes, pos) {
                (false, Some(i)) => {
                    self.streaks.swap_remove(i);
                }
                (true, Some(i)) if self.second + 1 - self.streaks[i].1 >= window_secs => {
                    self.streaks.swap_remove(i);
                    due.push((*rule, amount));
                }
                (false, None) | (true, Some(_)) => {}
                (true, None) if window_secs <= 1 => due.push((*rule, amount)),
                (true, None) => self.streaks.push((rule.id.clone(), self.second)),
            }
        }
        if now > self.second + 1 {
            // Idle seconds in between carried no bytes: every streak breaks.
            self.streaks.clear();
        }
        self.second = now;
        self.upload = 0;
        self.download = 0;
        due
    }
}

/// Counts the packet and fires rate rules whose window has filled.
pub(super) fn observe(
    policy: &Policy,
    lottery: &mut Lottery,
    flow: &mut Flow,
    p: &Packet<'_>,
    sender: Side,
    now: Duration,
    events: &mut Vec<Event>,
) {
    let opener = flow.conn.initiator();
    let remote = matcher::far_end(p, sender, opener);
    let protocol = p.flow_key().protocol();
    let rules: Vec<&Rule> = policy
        .rules
        .iter()
        .filter(|r| matches!(r.trigger, Trigger::SustainedRate { .. }))
        .filter(|r| matcher::in_scope(r, protocol, remote, opener))
        .filter(|r| !flow.enforcements.iter().any(|e| e.rule == r.id))
        .collect();
    let due = flow.meter.roll(&rules, now.as_secs());
    let wire = p.raw.len() as u64;
    match sender {
        Side::Local => flow.meter.upload += wire,
        Side::Remote => flow.meter.download += wire,
    }
    let pair = (p.src.min(p.dst), p.src.max(p.dst));
    for (rule, amount) in due {
        if !lottery.admit(rule, flow, pair, now, events) {
            continue;
        }
        let Trigger::SustainedRate { direction, rate_bytes, window_secs } = rule.trigger else {
            continue;
        };
        let way = match direction {
            Direction::Upload => "upload",
            Direction::Download => "download",
            Direction::Both => "traffic",
        };
        let matched =
            format!("{way} held at or above {rate_bytes} B/s for {window_secs} s (last second {amount} B)");
        dpi::install(policy, flow, &Hit { rule, matched }, now, events);
    }
}
