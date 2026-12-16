use super::rule::RuleTransport;
use serde::Deserialize;

/// Puts the remote address of a flow that fired the rule on the device's
/// ban list. Community reports from 2026 describe servers flagged by the
/// DPI and banned minutes to a day later, mostly per /32 (per /64 for
/// IPv6), sometimes widened to the /24 once a few of its addresses are
/// flagged, and lifted again after weeks.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BanSpec {
    /// Seconds between the trigger and the ban taking effect (the list
    /// reaches the boxes later than the DPI hit).
    #[serde(default)]
    pub after_secs: u64,
    /// Seconds the ban lasts.
    pub secs: u64,
    /// IPv4 prefix length banned.
    #[serde(default = "default_v4")]
    pub prefix_v4: u8,
    /// IPv6 prefix length banned.
    #[serde(default = "default_v6")]
    pub prefix_v6: u8,
    /// Only this transport is cut; empty cuts all. Reports say a ban set by
    /// a TCP handshake can leave UDP (Hysteria) working.
    #[serde(default)]
    pub transport: Option<RuleTransport>,
    /// Let ICMP through to the banned address.
    #[serde(default)]
    pub allow_icmp: bool,
    /// Ban the wider prefix once this many addresses inside it are banned
    /// by the same rule; 0 never widens.
    #[serde(default)]
    pub widen_after: u32,
    /// IPv4 prefix length of the widened ban.
    #[serde(default = "default_wide_v4")]
    pub widen_v4: u8,
    /// IPv6 prefix length of the widened ban.
    #[serde(default = "default_wide_v6")]
    pub widen_v6: u8,
}

impl BanSpec {
    /// Describes what is wrong with the spec, if anything.
    pub fn problem(&self) -> Option<&'static str> {
        if self.secs == 0 {
            return Some("a ban needs a non-zero `secs`");
        }
        if self.prefix_v4 > 32 || self.widen_v4 > 32 || self.prefix_v6 > 128 || self.widen_v6 > 128 {
            return Some("a ban prefix is longer than the address");
        }
        if self.widen_after > 0 && (self.widen_v4 >= self.prefix_v4 || self.widen_v6 >= self.prefix_v6) {
            return Some("a widened ban must be shorter than the first one");
        }
        None
    }
}

fn default_v4() -> u8 {
    32
}

fn default_v6() -> u8 {
    64
}

fn default_wide_v4() -> u8 {
    24
}

fn default_wide_v6() -> u8 {
    48
}
