//! The ban list: addresses a rule flagged, cut for every later flow until
//! the ban runs out.

use super::flow::{Enforcement, Flow};
use crate::enforce::AddressBlock;
use crate::packet::Protocol;
use crate::policy::{BanSpec, Rule, RuleTransport};
use crate::trace::{Event, EventKind};
use ipnet::IpNet;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone)]
struct Ban {
    net: IpNet,
    rule: String,
    from: Duration,
    until: Duration,
    secs: u64,
    transport: Option<RuleTransport>,
    allow_icmp: bool,
    wide: bool,
}

impl Ban {
    fn covers(&self, ip: IpAddr, protocol: Protocol, now: Duration) -> bool {
        let transport_ok = match self.transport {
            None => true,
            Some(RuleTransport::Tcp) => protocol == Protocol::Tcp,
            Some(RuleTransport::Udp) => protocol == Protocol::Udp,
        };
        (self.from..self.until).contains(&now) && self.net.contains(&ip) && transport_ok
    }
}

/// Addresses banned by rules, shared by all flows of the device.
#[derive(Debug, Default)]
pub(super) struct BanList {
    bans: Vec<Ban>,
}

impl BanList {
    /// Puts `ip` on the list for `rule`, and bans the wider prefix once
    /// enough of its addresses are on it.
    pub fn add(
        &mut self,
        rule: &Rule,
        spec: &BanSpec,
        ip: IpAddr,
        now: Duration,
        label: &str,
        events: &mut Vec<Event>,
    ) {
        let (len, wide_len) =
            if ip.is_ipv4() { (spec.prefix_v4, spec.widen_v4) } else { (spec.prefix_v6, spec.widen_v6) };
        let net = prefix(ip, len);
        if self.bans.iter().any(|b| b.rule == rule.id && b.net.contains(&net) && b.until > now) {
            return;
        }
        self.push(rule, spec, net, false, now, label, events);
        if spec.widen_after == 0 {
            return;
        }
        let wide = prefix(ip, wide_len);
        let inside = |b: &&Ban| b.rule == rule.id && !b.wide && b.until > now && wide.contains(&b.net);
        if self.bans.iter().filter(inside).count() >= spec.widen_after as usize {
            self.push(rule, spec, wide, true, now, label, events);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        rule: &Rule,
        spec: &BanSpec,
        net: IpNet,
        wide: bool,
        now: Duration,
        label: &str,
        events: &mut Vec<Event>,
    ) {
        let from = now + Duration::from_secs(spec.after_secs);
        let until = from + Duration::from_secs(spec.secs);
        let start = match spec.after_secs {
            0 => "now".to_owned(),
            s => format!("in {}", span(s)),
        };
        let scope = match spec.transport {
            Some(RuleTransport::Tcp) => "TCP only",
            Some(RuleTransport::Udp) => "UDP only",
            None => "all traffic",
        };
        let pings = if spec.allow_icmp { ", pings still answer" } else { "" };
        let why = if wide { ", widened: enough of its addresses are banned" } else { "" };
        let text = format!("{net} goes on the ban list {start} for {}{why}: {scope}{pings}", span(spec.secs));
        events.push(Event::new(now, label, EventKind::Banned, text).with_rule(&rule.id, None));
        self.bans.push(Ban {
            net,
            rule: rule.id.clone(),
            from,
            until,
            secs: spec.secs,
            transport: spec.transport,
            allow_icmp: spec.allow_icmp,
            wide,
        });
    }

    /// Blocks the flow while its remote address is banned, and lets it go
    /// once the ban ends.
    pub fn guard(
        &self,
        flow: &mut Flow,
        ip: IpAddr,
        protocol: Protocol,
        now: Duration,
        events: &mut Vec<Event>,
    ) {
        let hit = self.bans.iter().find(|b| b.covers(ip, protocol, now));
        let blocked = flow.enforcements.iter().any(|e| e.ban);
        match (hit, blocked) {
            (Some(b), false) => {
                let text = format!("remote {ip} is inside banned {}: its packets are cut", b.net);
                events.push(Event::new(now, &flow.label, EventKind::Banned, text).with_rule(&b.rule, None));
                flow.enforcements.push(Enforcement {
                    rule: b.rule.clone(),
                    enforcer: Box::new(AddressBlock::new(b.allow_icmp)),
                    last_seen: now,
                    announced: Vec::new(),
                    fresh: false,
                    ban: true,
                });
            }
            (None, true) => {
                for e in flow.enforcements.extract_if(.., |e| e.ban) {
                    let text = format!("ban on remote {ip} is over: the flow is let go");
                    events
                        .push(Event::new(now, &flow.label, EventKind::Banned, text).with_rule(&e.rule, None));
                }
            }
            _ => {}
        }
    }

    /// Forgets bans that ran out.
    pub fn sweep(&mut self, now: Duration, events: &mut Vec<Event>) {
        for b in self.bans.extract_if(.., |b| b.until <= now) {
            let text = format!("ban on {} ran out after {}", b.net, span(b.secs));
            events
                .push(Event::new(now, &b.net.to_string(), EventKind::Banned, text).with_rule(&b.rule, None));
        }
    }
}

fn prefix(ip: IpAddr, len: u8) -> IpNet {
    IpNet::new(ip, len).expect("prefix lengths are validated with the profile").trunc()
}

/// A duration in the largest whole unit: `30 d`, `6 h`, `90 s`.
fn span(secs: u64) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{} d", s / 86_400),
        s if s >= 3_600 && s % 3_600 == 0 => format!("{} h", s / 3_600),
        s if s >= 60 && s % 60 == 0 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}
