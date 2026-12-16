use super::ban::BanSpec;
use super::domain::DomainSet;
use crate::clock::{LocalTime, Weekday, Window};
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
    /// Only flows to these remote ports; empty means all.
    #[serde(default)]
    pub ports: Vec<u16>,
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

/// What starts a behaviour.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Trigger {
    /// Server name in a TLS ClientHello.
    Sni {
        /// Domains that trigger.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// `Host` header of a plain HTTP request.
    HttpHost {
        /// Domains that trigger.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// Any ClientHello over TCP or QUIC, whatever its SNI, including the
    /// start of one that spans segments (the 2026 "Hello cut").
    ClientHello,
    /// JA3 or JA4 fingerprint of a ClientHello over TCP or QUIC. A pattern
    /// ending in `*` matches by prefix, e.g. `t13d1516h2_8daaf6152771_*`.
    TlsFingerprint {
        /// JA3 hashes (MD5, lowercase hex).
        #[serde(default)]
        ja3: Vec<String>,
        /// JA4 strings.
        #[serde(default)]
        ja4: Vec<String>,
    },
    /// Server name in the ClientHello of a decrypted QUIC v1 Initial
    /// (Heitmann et al., FOCI 2026).
    QuicSni {
        /// Domains that trigger.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// The plaintext QUIC version 1 fingerprint (IMC 2022, §5.2).
    QuicV1 {
        /// Destination UDP port.
        #[serde(default = "default_quic_port")]
        port: u16,
        /// Minimum UDP payload size.
        #[serde(default = "default_quic_min_len")]
        min_len: usize,
    },
    /// The flow's rate in one direction stayed at or above `rate_bytes` for
    /// `window_secs` whole seconds in a row (upload shaping, `BedolagaBD` B15).
    SustainedRate {
        /// Direction measured.
        #[serde(default)]
        direction: Direction,
        /// Bytes per second (whole IP packets) that count as sustained.
        rate_bytes: u64,
        /// Seconds in a row the rate must hold.
        window_secs: u64,
    },
    /// Remote address outside every one of these prefixes, checked at flow
    /// start. Models whitelist mode ("белые списки"): only listed networks
    /// stay reachable.
    Outside {
        /// Prefixes that stay reachable.
        subnets: Vec<IpNet>,
    },
    /// Remote address inside one of these prefixes, checked at flow start.
    Destination {
        /// Prefixes of the remote side.
        subnets: Vec<IpNet>,
        /// Only these remote ports; empty means all.
        #[serde(default)]
        ports: Vec<u16>,
    },
}

fn default_quic_port() -> u16 {
    443
}

fn default_quic_min_len() -> usize {
    1001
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
    /// The "16 KB" behaviour: once the remote side has sent this much, its
    /// further packets are dropped. Reports disagree on whether the device
    /// counts payload bytes or packets, so either can be set (not both).
    FreezeAfter {
        /// Payload bytes from the remote side that still pass.
        #[serde(default)]
        bytes: Option<u64>,
        /// Packets from the remote side that still pass.
        #[serde(default)]
        packets: Option<u64>,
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
