//! The bypass switch of one link, from operator accounts (Vasiliev 2022-2023)
//! and the Yaroslavl incident of November 2023.
//!
//! A power loss or link fault takes the link down for a few seconds, then
//! leaves it in bypass: traffic flows and nothing is filtered. Only a
//! central command returns it to filtering, with another short outage. A
//! silent fault keeps filtering but loses a share of all traffic.

use crate::trace::{Event, EventKind};
use serde::Deserialize;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

/// A change to the link, from the profile's schedule or a live command.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case")]
pub enum LinkCommand {
    /// Power loss or a line fault: outage, then bypass.
    LinkDown,
    /// The central operator switches the link back to filtering.
    Restore,
    /// A silent fault: the box keeps filtering and loses this share (0-1)
    /// of all packets.
    Degrade {
        /// Share of packets lost.
        loss: f64,
    },
}

impl FromStr for LinkCommand {
    type Err = String;

    /// Parses `link-down`, `restore` or `degrade 0.9`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut words = s.split_whitespace();
        let command = match (words.next(), words.next()) {
            (Some("link-down"), None) => Self::LinkDown,
            (Some("restore"), None) => Self::Restore,
            (Some("degrade"), Some(loss)) => {
                let loss: f64 = loss.parse().map_err(|_| format!("bad loss `{loss}`"))?;
                Self::Degrade { loss }
            }
            _ => return Err(format!("unknown command `{s}`; use link-down, restore or degrade LOSS")),
        };
        if words.next().is_some() {
            return Err(format!("unexpected text after `{s}`"));
        }
        Ok(command)
    }
}

/// A command the profile applies at a fixed time.
#[derive(Debug, Clone, Deserialize)]
pub struct ScheduledCommand {
    /// Seconds from the start of the run.
    pub at_secs: f64,
    /// What happens then.
    #[serde(flatten)]
    pub command: LinkCommand,
}

/// State of the link.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LinkState {
    /// Normal operation.
    Filtering,
    /// The link is down until the given time; every packet is lost.
    Outage {
        /// When the outage ends.
        until: Duration,
        /// Whether the link comes back filtering or in bypass.
        then_filtering: bool,
    },
    /// Traffic flows unfiltered.
    Bypass,
    /// Filtering, but a share of all packets is lost.
    Degraded {
        /// Share of packets lost.
        loss: f64,
    },
}

impl fmt::Display for LinkState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Filtering => f.write_str("filtering"),
            Self::Outage { .. } => f.write_str("link down"),
            Self::Bypass => f.write_str("bypass"),
            Self::Degraded { loss } => write!(f, "degraded, {:.0}% loss", loss * 100.0),
        }
    }
}

/// What the link does with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPass {
    /// The box filters the packet.
    Filter,
    /// The packet passes the bypass switch unfiltered.
    Bypass,
    /// The packet is lost.
    Lost,
}

/// The link and its pending schedule.
#[derive(Debug)]
pub struct Link {
    state: LinkState,
    flap: Duration,
    schedule: Vec<ScheduledCommand>,
    next: usize,
    /// State of a fixed-seed xorshift generator: losses look random but a
    /// replay gives the same result.
    rng: u64,
}

impl Link {
    /// A filtering link with a schedule sorted by time.
    pub fn new(flap_secs: f64, mut schedule: Vec<ScheduledCommand>) -> Self {
        schedule.sort_by(|a, b| a.at_secs.total_cmp(&b.at_secs));
        let flap = Duration::from_secs_f64(flap_secs.max(0.0));
        Self { state: LinkState::Filtering, flap, schedule, next: 0, rng: 0x9E37_79B9_7F4A_7C15 }
    }

    /// Current state.
    pub fn state(&self) -> LinkState {
        self.state
    }

    /// Runs due scheduled commands, each at its own time, and ends finished
    /// outages.
    pub fn tick(&mut self, now: Duration, events: &mut Vec<Event>) {
        while let Some(due) = self.schedule.get(self.next).filter(|c| c.at_secs <= now.as_secs_f64()) {
            let (command, at) = (due.command, Duration::from_secs_f64(due.at_secs));
            self.next += 1;
            self.end_outage(at, events);
            self.apply(command, at, events);
        }
        self.end_outage(now, events);
    }

    fn end_outage(&mut self, now: Duration, events: &mut Vec<Event>) {
        if let LinkState::Outage { until, then_filtering } = self.state
            && now >= until
        {
            let next = if then_filtering { LinkState::Filtering } else { LinkState::Bypass };
            self.set(next, until, "link back up", events);
        }
    }

    /// Applies a command at time `now`.
    pub fn apply(&mut self, command: LinkCommand, now: Duration, events: &mut Vec<Event>) {
        let until = now + self.flap;
        match command {
            LinkCommand::LinkDown => self.set(
                LinkState::Outage { until, then_filtering: false },
                now,
                "power or line fault: the link goes down, then the bypass switch keeps traffic flowing",
                events,
            ),
            LinkCommand::Restore => self.set(
                LinkState::Outage { until, then_filtering: true },
                now,
                "central command: back to filtering, after a short link flap",
                events,
            ),
            LinkCommand::Degrade { loss } => self.set(
                LinkState::Degraded { loss: loss.clamp(0.0, 1.0) },
                now,
                "silent fault: still filtering, but losing traffic; the box does not notice",
                events,
            ),
        }
    }

    /// Decides what the link does with the next packet.
    pub fn pass(&mut self) -> LinkPass {
        match self.state {
            LinkState::Filtering => LinkPass::Filter,
            LinkState::Outage { .. } => LinkPass::Lost,
            LinkState::Bypass => LinkPass::Bypass,
            LinkState::Degraded { loss } => {
                if self.random() < loss {
                    LinkPass::Lost
                } else {
                    LinkPass::Filter
                }
            }
        }
    }

    /// A number in [0, 1).
    fn random(&mut self) -> f64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        #[allow(clippy::cast_precision_loss)]
        let unit = (self.rng >> 11) as f64 / (1u64 << 53) as f64;
        unit
    }

    fn set(&mut self, state: LinkState, now: Duration, why: &str, events: &mut Vec<Event>) {
        self.state = state;
        events.push(Event::new(now, "link", EventKind::Link, format!("{state}: {why}")));
    }
}
