//! Whether a matched rule acts: its hours, then, for rules that act on a
//! share of flows, the draw, kept per flow and, for a sticky rule, per
//! client and server address pair.

use super::flow::Flow;
use crate::clock::LocalTime;
use crate::packet::Endpoint;
use crate::policy::{Rule, Trigger};
use crate::random::Rng;
use crate::trace::{Event, EventKind};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug)]
pub(super) struct Lottery {
    rng: Rng,
    sticky: HashMap<(IpAddr, IpAddr, String), (bool, Duration)>,
    recurring: HashMap<(String, Endpoint), Memory>,
    /// Local time of the packet being processed.
    pub local: Option<LocalTime>,
}

impl Lottery {
    pub fn new(seed: u64) -> Self {
        Self { rng: Rng::new(seed), sticky: HashMap::new(), recurring: HashMap::new(), local: None }
    }

    /// Whether `rule` acts on this flow: it must be within its hours. Draws
    /// once per flow; a spared flow gets an event.
    pub fn admit(
        &mut self,
        rule: &Rule,
        flow: &mut Flow,
        pair: (IpAddr, IpAddr),
        now: Duration,
        events: &mut Vec<Event>,
    ) -> bool {
        if self.local.is_some_and(|t| !rule.active_at(t)) {
            return false;
        }
        if rule.share >= 1.0 {
            return true;
        }
        if let Some((_, won)) = flow.draws.iter().find(|(id, _)| *id == rule.id) {
            return *won;
        }
        let key = (pair.0, pair.1, rule.id.clone());
        let kept = self.sticky.get(&key).filter(|(_, until)| now < *until).map(|(won, _)| *won);
        let won = kept.unwrap_or_else(|| {
            let won = self.rng.unit() < rule.share;
            if rule.sticky_secs > 0 {
                self.sticky.insert(key, (won, now + Duration::from_secs(rule.sticky_secs)));
            }
            won
        });
        flow.draws.push((rule.id.clone(), won));
        if !won {
            let pct = rule.share * 100.0;
            let why = match (kept, rule.sticky_secs) {
                (Some(_), _) => "this address pair was spared earlier and still is".to_owned(),
                (None, 0) => format!("it acts on {pct:.0}% of flows and this one was spared"),
                (None, s) => format!("it acts on {pct:.0}% of address pairs; this pair is spared for {s} s"),
            };
            events.push(
                Event::new(now, &flow.label, EventKind::Spared, format!("rule matched, but {why}"))
                    .with_rule(&rule.id, None),
            );
        }
        won
    }

    /// For a rule with `repeat`: counts this flow against the server port
    /// and tells whether the rule acts, i.e. the port is flagged or more
    /// than `after` matching flows reached it within the window.
    pub fn recurring(
        &mut self,
        rule: &Rule,
        server: Endpoint,
        flow: &Flow,
        now: Duration,
        events: &mut Vec<Event>,
    ) -> bool {
        let Trigger::Protocol { repeat: Some(r), .. } = rule.trigger else { return true };
        let m = self.recurring.entry((rule.id.clone(), server)).or_default();
        m.seen.retain(|t| now.saturating_sub(*t) < Duration::from_secs(r.window_secs));
        m.seen.push(now);
        let flagged = m.until.is_some_and(|u| now < u);
        if flagged || m.seen.len() > r.after as usize {
            m.until = Some(now + Duration::from_secs(r.hold_secs));
            return true;
        }
        let text = format!(
            "rule matched, but only flow {} of {} allowed to {}:{} within {} s",
            m.seen.len(),
            r.after,
            server.ip,
            server.port,
            r.window_secs
        );
        events.push(Event::new(now, &flow.label, EventKind::Spared, text).with_rule(&rule.id, None));
        false
    }

    /// Forgets server ports idle for an hour.
    pub fn sweep(&mut self, now: Duration) {
        let hour = Duration::from_secs(3600);
        self.recurring.retain(|_, m| {
            m.until.is_some_and(|u| now < u) || m.seen.last().is_some_and(|t| now.saturating_sub(*t) < hour)
        });
    }
}

/// Recent matching flows to one server port, and until when it is flagged.
#[derive(Debug, Default)]
struct Memory {
    seen: Vec<Duration>,
    until: Option<Duration>,
}
