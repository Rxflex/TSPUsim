//! The engine: feeds packets through tracking, inspection and enforcement.

mod apply;
mod bans;
mod burst;
mod dpi;
mod flow;
mod gate;
mod lottery;
mod matcher;
mod narrate;
mod replay;
mod schedule;
mod shaping;

pub use flow::{FlowStats, FlowSummary};
pub use replay::{Replay, Step};

use crate::clock::LocalTime;
use crate::conntrack::{ConnState, Connection};
use crate::device::{Link, Load, Sees};
use crate::enforce::{PacketContext, Treatment};
use crate::fragment::{FragmentCache, Released};
use crate::inspect::{CryptoStream, InspectionBudget};
use crate::network::Side;
use crate::packet::{self, Endpoint, FlowKey, Packet, Transport};
use crate::policy::Policy;
use crate::trace::{Event, EventKind};
use bans::BanList;
use burst::Bursts;
use flow::Flow;
use lottery::Lottery;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// What to do with a packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Forward unchanged.
    Accept,
    /// Discard.
    Drop,
    /// Forward these bytes instead (a rewritten packet).
    Replace(Vec<u8>),
    /// Keep the packet; its verdict comes later as a [`Released`] entry.
    Hold,
}

/// The verdict for one packet and the events it caused.
#[derive(Debug, Clone)]
pub struct Decision {
    /// Id of the packet, used to match a later release.
    pub id: u64,
    /// What to do with the packet.
    pub verdict: Verdict,
    /// Explanations, in order.
    pub events: Vec<Event>,
    /// Packets held earlier that this packet settled.
    pub released: Vec<Released>,
}

/// What a periodic sweep changed.
#[derive(Debug, Clone, Default)]
pub struct Sweep {
    /// Explanations, in order.
    pub events: Vec<Event>,
    /// Held packets that now have a verdict.
    pub released: Vec<Released>,
}

/// A modelled TSPU device.
#[derive(Debug)]
pub struct Engine {
    policy: Policy,
    flows: HashMap<FlowKey, Flow>,
    finished: Vec<FlowSummary>,
    fragments: FragmentCache,
    load: Load,
    link: Link,
    lottery: Lottery,
    exempt_seen: HashSet<FlowKey>,
    bans: BanList,
    bursts: Bursts,
    next_id: u64,
    /// Unix time at `now` = 0.
    clock: Duration,
}

impl Engine {
    /// Builds a device from a validated profile.
    pub fn new(policy: Policy) -> Self {
        let lottery = Lottery::new(policy.device.seed);
        let link = Link::new(policy.device.flap_secs, policy.device.schedule.clone(), policy.device.seed);
        Self {
            policy,
            flows: HashMap::new(),
            finished: Vec::new(),
            fragments: FragmentCache::default(),
            load: Load::default(),
            link,
            lottery,
            exempt_seen: HashSet::new(),
            bans: BanList::default(),
            bursts: Bursts::default(),
            next_id: 0,
            clock: Duration::ZERO,
        }
    }

    /// Sets the Unix time that `now` = 0 stands for, so rule hours follow
    /// the wall clock. Without it, time starts at 1 January 1970 00:00 UTC.
    pub fn set_clock(&mut self, unix_at_zero: Duration) {
        self.clock = unix_at_zero;
    }

    /// The box's local time at `now`.
    pub fn local_time(&self, now: Duration) -> LocalTime {
        LocalTime::at(self.clock + now, self.policy.device.utc_offset)
    }

    /// The profile in use.
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Processes one raw IP packet seen at time `now`.
    pub fn process(&mut self, raw: &[u8], now: Duration) -> Decision {
        let id = self.next_id;
        self.next_id += 1;
        let mut events = Vec::new();
        let mut released = Vec::new();
        let verdict = match self.gate(raw, now, &mut events) {
            Some(verdict) => verdict,
            None => match packet::decode(raw) {
                Ok(p) if self.policy.device.exempts(p.src, p.dst) => self.exempt(&p, now, &mut events),
                Ok(p) if p.fragmented => {
                    let out = self.fragments.handle(&self.policy.fragments, id, raw, now, &mut events);
                    released = out.released;
                    out.verdict
                }
                Ok(p) => self.handle(&p, now, &mut events),
                Err(e) => {
                    events.push(Event::new(now, "-", EventKind::Malformed, format!("{e}; passed unparsed")));
                    Verdict::Accept
                }
            },
        };
        Decision { id, verdict, events, released }
    }

    /// How many packets wait in fragment queues.
    pub fn held(&self) -> usize {
        self.fragments.held()
    }

    /// Summaries of all flows, finished first, then the ones still tracked.
    pub fn summaries(&self) -> Vec<FlowSummary> {
        self.finished.iter().cloned().chain(self.flows.values().map(Flow::summary)).collect()
    }

    /// Forgets flows idle past their timeouts and discards stale fragment
    /// queues.
    pub fn sweep(&mut self, now: Duration) -> Sweep {
        let timeouts = &self.policy.conntrack;
        let stale: Vec<FlowKey> =
            self.flows.iter().filter(|(_, f)| f.expired(now, timeouts)).map(|(k, _)| *k).collect();
        let mut events: Vec<Event> = stale.into_iter().filter_map(|k| self.retire(k, now)).collect();
        self.bans.sweep(now, &mut events);
        self.bursts.sweep(now);
        self.lottery.sweep(now);
        self.link.tick(now, &mut events);
        let released = self.fragments.sweep(&self.policy.fragments, now, &mut events);
        Sweep { events, released }
    }

    /// Drops the summaries of finished flows, to bound memory in long runs.
    pub fn clear_finished(&mut self) {
        self.finished.clear();
    }

    fn retire(&mut self, key: FlowKey, now: Duration) -> Option<Event> {
        let flow = self.flows.remove(&key)?;
        self.finished.push(flow.summary());
        Some(Event::new(now, &flow.label, EventKind::Expired, "idle timeout: the device forgot this flow"))
    }

    fn handle(&mut self, p: &Packet<'_>, now: Duration, events: &mut Vec<Event>) -> Verdict {
        let key = p.flow_key();
        let sender = self.policy.network.side_of(p.src);
        let local = self.local_time(now);
        self.lottery.local = Some(local);
        if self.flows.get(&key).is_some_and(|f| f.expired(now, &self.policy.conntrack)) {
            events.extend(self.retire(key, now));
        }
        if !self.flows.contains_key(&key) {
            let flow = self.open(p, sender, now, events);
            self.flows.insert(key, flow);
        }
        let policy = &self.policy;
        let flow = self.flows.get_mut(&key).expect("flow inserted above");
        if flow.conn.observe(sender, p.tcp_flags(), !p.payload.is_empty(), now) {
            events.push(Event::new(
                now,
                &flow.label,
                EventKind::RoleConfused,
                "the responder sent its own SYN: the device can no longer tell client from server",
            ));
        }
        for e in flow.enforcements.extract_if(.., |e| e.expired(now)) {
            events.push(
                Event::new(now, &flow.label, EventKind::Expired, "block idle past its hold time: forgotten")
                    .with_rule(&e.rule, None),
            );
        }
        schedule::lift(policy, flow, local, now, events);
        schedule::engage(policy, &mut self.lottery, flow, p, sender, now, events);
        let remote = if sender == Side::Local { p.dst } else { p.src };
        self.bans.guard(flow, remote, p.flow_key().protocol(), now, events);
        if let Some(finding) = dpi::inspect(policy, &mut self.lottery, flow, p, sender, now, events) {
            self.bursts.observe(policy, &mut self.lottery, flow, &finding, p, remote, now, events);
        }
        shaping::observe(policy, &mut self.lottery, flow, p, sender, now, events);
        if let Some(rule) = flow.ban_due.take().and_then(|id| policy.rule(&id))
            && let Some(spec) = &rule.ban
        {
            self.bans.add(rule, spec, remote, now, &flow.label, events);
        }
        let ctx = PacketContext {
            sender,
            initiator: flow.conn.initiator(),
            tcp: matches!(p.transport, Transport::Tcp { .. }),
            icmp: p.transport == Transport::Icmp,
            payload_len: p.payload.len(),
            wire_len: p.raw.len(),
            now,
        };
        let treatment = apply::enforce(flow, &ctx, events);
        apply::count(flow, sender, p.payload.len(), treatment);
        match treatment {
            Treatment::Pass => Verdict::Accept,
            Treatment::Drop => Verdict::Drop,
            Treatment::RstAck => packet::to_rst_ack(p.raw).map_or(Verdict::Drop, Verdict::Replace),
        }
    }

    fn open(&mut self, p: &Packet<'_>, sender: Side, now: Duration, events: &mut Vec<Event>) -> Flow {
        let (from, to) = (p.source(), p.destination());
        let label = format!("{} {from} → {to}", p.flow_key().protocol());
        let one_way = self.policy.device.sees != Sees::Both;
        let conn = Connection::open(sender, p.tcp_flags(), now, one_way);
        let note = match conn.state() {
            ConnState::MidStream => "; no SYN seen, so this flow is never inspected",
            _ => "",
        };
        events.push(Event::new(
            now,
            &label,
            EventKind::FlowOpened,
            format!("opened by the {sender:?} side{note}"),
        ));
        let mut flow = Flow {
            label,
            conn,
            budget: InspectionBudget::new(&self.policy.inspection),
            enforcements: Vec::new(),
            stats: FlowStats::default(),
            observed: None,
            fired: None,
            reassembly: flow::Reassembly::default(),
            draws: Vec::new(),
            crypto: CryptoStream::default(),
            meter: shaping::Meter::default(),
            last_note: None,
            ban_due: None,
        };
        let remote = Endpoint { ip: if sender == Side::Local { to.ip } else { from.ip }, port: to.port };
        let pair = (p.src.min(p.dst), p.src.max(p.dst));
        let lottery = &mut self.lottery;
        let mut admit = |rule: &crate::policy::Rule| lottery.admit(rule, &mut flow, pair, now, events);
        let hits =
            matcher::flow_start_rules(&self.policy, remote, p.flow_key().protocol(), sender, &mut admit);
        for hit in hits {
            dpi::install(&self.policy, &mut flow, &hit, now, events);
        }
        flow
    }
}
