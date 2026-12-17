//! The inspection stage: what the DPI reads and which rule fires.

use super::flow::{Enforcement, Flow};
use super::lottery::Lottery;
use super::matcher::{self, Hit};
use super::narrate;
use crate::conntrack::ConnState;
use crate::enforce;
use crate::inspect::{self, Finding, Protocol, StopReason};
use crate::network::Side;
use crate::packet::{Packet, Transport};
use crate::policy::{DecideOn, Policy, Rule};
use crate::trace::{Event, EventKind};
use std::time::Duration;

/// Runs the DPI on one packet; a rule that fires attaches its enforcer.
pub(super) fn inspect(
    policy: &Policy,
    lottery: &mut Lottery,
    flow: &mut Flow,
    p: &Packet<'_>,
    sender: Side,
    now: Duration,
    events: &mut Vec<Event>,
) -> Option<Finding> {
    let s = &policy.inspection;
    let opener = flow.conn.initiator();
    let eligible = flow.budget.active()
        && !p.payload.is_empty()
        && flow.conn.state() != ConnState::MidStream
        && (sender == opener || s.inspect_remote)
        && (!s.local_initiator_only || opener == Side::Local);
    if !eligible {
        return None;
    }
    let finding = classify(flow, p, sender, s.reassembly_bytes);
    if let Some(text) = narrate::finding(&finding)
        && flow.last_note.as_ref() != Some(&text)
    {
        events.push(Event::new(now, &flow.label, EventKind::Observed, text.clone()));
        flow.last_note = Some(text);
    }
    if let Some(label) = narrate::observed_label(&finding) {
        flow.observed.get_or_insert(label);
    }
    release(policy, flow, &finding, now, events);
    let remote = matcher::far_end(p, sender, opener);
    let pair = (p.src.min(p.dst), p.src.max(p.dst));
    let confused = flow.conn.role_confused();
    let mut admit = |rule: &Rule| {
        lottery.recurring(rule, remote, flow, now, events) && lottery.admit(rule, flow, pair, now, events)
    };
    let hit = matcher::dpi_rule(policy, &finding, p, remote, opener, confused, &mut admit);
    if let Some(hit) = hit {
        flow.budget.stop(StopReason::Triggered);
        install(policy, flow, &hit, now, events);
        return Some(finding);
    }
    if s.decide_on == DecideOn::FirstHello && finding.settles() {
        flow.budget.stop(StopReason::Decided);
        events.push(Event::new(
            now,
            &flow.label,
            EventKind::InspectionStopped,
            narrate::stop(StopReason::Decided, s),
        ));
        return Some(finding);
    }
    if let Some(reason) = flow.budget.spend(&finding, s) {
        events.push(Event::new(now, &flow.label, EventKind::InspectionStopped, narrate::stop(reason, s)));
    }
    Some(finding)
}

/// Drops the enforcers of rules whose `spare` list holds the name the flow
/// asked for.
fn release(policy: &Policy, flow: &mut Flow, finding: &Finding, now: Duration, events: &mut Vec<Event>) {
    let Some(name) = finding.name() else { return };
    let label = &flow.label;
    flow.enforcements.retain(|e| {
        let rule = policy.rules.iter().find(|r| r.id == e.rule);
        let Some(pattern) = rule.and_then(|r| r.spare.as_ref()).and_then(|s| s.find(name)) else {
            return true;
        };
        let text = format!("`{name}` matches `{pattern}` on the rule's spare list: the flow is released");
        events.push(Event::new(now, label, EventKind::Spared, text).with_rule(&e.rule, None));
        false
    });
}

/// Classifies the payload, joined with earlier segments (or earlier QUIC
/// Initials) while a ClientHello is incomplete and the profile reassembles
/// hellos of that size.
fn classify(flow: &mut Flow, p: &Packet<'_>, sender: Side, limit: usize) -> Finding {
    let sent = if sender == Side::Local { flow.stats.local_bytes } else { flow.stats.remote_bytes };
    let first = sender == flow.conn.initiator() && sent == 0;
    let finding = if matches!(p.transport, Transport::Udp { .. }) {
        let finding = inspect::classify_datagram(p.payload, &mut flow.crypto);
        if !matches!(finding, Finding::QuicPartial { need, .. } if need <= limit) {
            flow.crypto.clear();
        }
        finding
    } else {
        flow.reassembly.push(p.payload);
        let finding = inspect::classify_segments(&flow.reassembly.bytes, &flow.reassembly.ends);
        if !matches!(finding, Finding::TlsPartial { need, .. } if need <= limit) {
            flow.reassembly.clear();
        }
        finding
    };
    match finding {
        Finding::Unknown { len } if first && inspect::looks_random(p.payload) => {
            Finding::Protocol { protocol: Protocol::FullyEncrypted, len }
        }
        other => other,
    }
}

/// Attaches the rule's enforcer to the flow and reports the trigger.
pub(super) fn install(
    policy: &Policy,
    flow: &mut Flow,
    hit: &Hit<'_>,
    now: Duration,
    events: &mut Vec<Event>,
) {
    let Rule { id, title, reference, action, .. } = hit.rule;
    let cite = reference.as_deref().and_then(|k| policy.references.get(k)).map(|r| r.title.as_str());
    let text = format!("{title}: {}; {}", hit.matched, narrate::action(action));
    events.push(Event::new(now, &flow.label, EventKind::Triggered, text).with_rule(id, cite));
    flow.fired = Some(id.clone());
    if hit.rule.ban.is_some() {
        flow.ban_due = Some(id.clone());
    }
    flow.enforcements.push(Enforcement {
        rule: id.clone(),
        enforcer: enforce::for_action(action, now),
        last_seen: now,
        announced: Vec::new(),
        fresh: true,
        ban: false,
    });
}
