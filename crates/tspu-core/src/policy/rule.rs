use super::ban::BanSpec;
use super::domain::DomainSet;
use super::trigger::Trigger;
use crate::clock::{LocalTime, Weekday, Window};
use crate::network::Side;
use ipnet::IpNet;
use serde::Deserialize;

/// One behaviour of the device: what triggers it and what it does then.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Short unique id, shown in traces.
    pub id: String,
    /// Human-readable name of the behaviour.
    pub title: String,
    /// Key into the profile's `references` table.
    #[serde(default)]
    pub reference: Option<String>,
    /// When the rule applies, relative to the connection tracker's view.
    #[serde(default)]
    pub when: Condition,
    /// What starts the behaviour.
    pub trigger: Trigger,
    /// What the device does once triggered.
    pub action: Action,
    /// Share of flows (0-1] the rule acts on once triggered; the rest are
    /// spared. Field reports put some blocks at 3-30% of connections.
    #[serde(default = "default_share")]
    pub share: f64,
    /// Keep the draw for a client and server address pair this long, so a
    /// chosen pair stays blocked (or spared) for hours; 0 draws per flow.
    #[serde(default)]
    pub sticky_secs: u64,
    /// Only flows to these service ports (the port of the side that
    /// accepted the connection); empty means all.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Only flows whose remote address is inside one of these prefixes;
    /// empty means all.
    #[serde(default)]
    pub remote: Vec<IpNet>,
    /// Only this transport.
    #[serde(default)]
    pub transport: Option<RuleTransport>,
    /// Local hours the rule is on, e.g. `["08:00-23:00"]`; empty means
    /// always. Operators switch whitelist mode and throttling by time of day.
    #[serde(default)]
    pub active: Vec<Window>,
    /// Weekdays the rule is on (a window counts for the day it starts);
    /// empty means every day.
    #[serde(default)]
    pub days: Vec<Weekday>,
    /// Also put the remote address on the device's ban list.
    #[serde(default)]
    pub ban: Option<BanSpec>,
    /// Which side must have opened the flow for the rule to apply.
    #[serde(default)]
    pub opened_by: Opener,
    /// Names that release a flow from the rule once its ClientHello (TLS or
    /// QUIC) or HTTP request shows one of them. In December 2026 the hosting
    /// freeze spared flows to names such as `*.samsung.com`.
    #[serde(default)]
    pub spare: Option<DomainSet>,
}

impl Rule {
    /// Whether the rule is on at local time `t`.
    pub fn active_at(&self, t: LocalTime) -> bool {
        if self.active.is_empty() {
            return self.days.is_empty() || self.days.contains(&t.weekday);
        }
        self.active.iter().any(|w| w.covers(t, &self.days))
    }

    /// True when the rule has hours or days.
    pub fn scheduled(&self) -> bool {
        !self.active.is_empty() || !self.days.is_empty()
    }
}

fn default_share() -> f64 {
    1.0
}

/// The side that opened a flow, as a rule condition. In December 2026 the
/// freeze and the SNI list applied only to flows opened from inside, while
/// the fully encrypted check applied both ways.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Opener {
    /// Either side.
    #[default]
    Any,
    /// The subscriber.
    Local,
    /// The far end.
    Remote,
}

impl Opener {
    /// Whether a flow opened by `side` qualifies.
    pub fn allows(self, side: Side) -> bool {
        match self {
            Self::Any => true,
            Self::Local => side == Side::Local,
            Self::Remote => side == Side::Remote,
        }
    }
}

/// Transport a rule is limited to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleTransport {
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
}

/// Direction of traffic, seen from the subscriber.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    /// Packets sent by the local (subscriber) side.
    Upload,
    /// Packets sent by the remote side.
    Download,
    /// Both directions.
    #[default]
    Both,
}

impl Direction {
    fn download() -> Self {
        Self::Download
    }

    /// True when a packet from `local_sender` (true for the local side)
    /// travels in this direction.
    pub fn covers(self, local_sender: bool) -> bool {
        match self {
            Self::Upload => local_sender,
            Self::Download => !local_sender,
            Self::Both => true,
        }
    }
}

/// Connection state a DPI rule requires.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Condition {
    /// The tracker saw a normal handshake started by the local side.
    #[default]
    Normal,
    /// The tracker saw a SYN from the remote side after the local one
    /// (simultaneous open or split handshake). SNI-IV only fires here.
    RoleConfused,
    /// Regardless of the handshake.
    Always,
}

/// What the device does to a flow once a rule fires.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Action {
    /// SNI-I: packets from the remote side lose their payload and become
    /// RST/ACK. Local packets still pass.
    RstResponse {
        /// Idle seconds before the device forgets the block.
        hold_secs: u64,
    },
    /// SNI-II: a few more packets pass, then both directions are dropped.
    DropAfter {
        /// Packets let through after the trigger.
        packets: u32,
        /// Idle seconds before the device forgets the block.
        hold_secs: u64,
    },
    /// SNI-IV, QUIC: every packet of the flow is dropped, the trigger too.
    Drop {
        /// Idle seconds before the device forgets the block.
        hold_secs: u64,
    },
    /// SNI-III: a policer drops packets above a byte rate, in both
    /// directions unless `direction` narrows it (upload shaping).
    Throttle {
        /// Direction policed; the other passes untouched.
        #[serde(default)]
        direction: Direction,
        /// Allowed rate in bytes per second.
        rate_bytes: u64,
        /// Bucket size in bytes.
        #[serde(default = "default_burst")]
        burst_bytes: u64,
        /// Idle seconds before the device forgets the limit.
        hold_secs: u64,
    },
    /// The "16 KB" behaviour: once `direction` has carried this much, its
    /// further packets are dropped. Reports disagree on whether the device
    /// counts payload bytes or packets, so either can be set (not both).
    FreezeAfter {
        /// Payload bytes that still pass.
        #[serde(default)]
        bytes: Option<u64>,
        /// Packets with payload that still pass.
        #[serde(default)]
        packets: Option<u64>,
        /// What is counted and then frozen: the remote side by default.
        #[serde(default = "Direction::download")]
        direction: Direction,
    },
    /// The TCP handshake passes, every packet that carries payload drops, in
    /// both directions. Measured in December 2026 towards a banned hosting
    /// address: TCP connects, no data gets through on any port.
    DropPayload {
        /// Idle seconds before the device forgets the block.
        hold_secs: u64,
    },
    /// IP blocking: local packets towards the address are dropped; local
    /// replies to a connection the address opened become RST/ACK.
    BlockAddress {
        /// Let ICMP through. IMC 2022 saw pings dropped; later community
        /// reports say pings to banned addresses often still answer.
        #[serde(default)]
        allow_icmp: bool,
    },
}

fn default_burst() -> u64 {
    3000
}
