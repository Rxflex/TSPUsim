//! The inspection stage: what the DPI reads and which rule fires.

use super::flow::{Enforcement, Flow};
use super::matcher::{self, Hit};
use super::narrate;
use crate::conntrack::ConnState;
use crate::enforce;
use crate::inspect::{self, Finding, StopReason};
use crate::network::Side;
use crate::packet::{Packet, Transport};
use crate::policy::{DecideOn, Policy, Rule};
use crate::trace::{Event, EventKind};
use std::time::Duration;

/// Runs the DPI on one packet; a rule that fires attaches its enforcer.
pub(super) fn inspect(
    policy: &Policy,
    flow: &mut Flow,
    p: &Packet<'_>,
    sender: Side,
    now: Duration,
    events: &mut Vec<Event>,
) {
    let s = &policy.inspection;
    let eligible = flow.budget.active()
        && !p.payload.is_empty()
        && flow.conn.state() != ConnState::MidStream
        && (sender == Side::Local || s.inspect_remote)
        && (!s.local_initiator_only || flow.conn.initiator() == Side::Local);
    if !eligible {
        return;
    }
    let finding = classify(flow, p, s.reassembly_bytes);
    if let Some(text) = narrate::finding(&finding)
        && flow.last_note.as_ref() != Some(&text)
    {
        events.push(Event::new(now, &flow.label, EventKind::Observed, text.clone()));
        flow.last_note = Some(text);
    }
    if let Some(label) = narrate::observed_label(&finding) {
        flow.observed.get_or_insert(label);
    }
    if let Some(hit) = matcher::dpi_rule(policy, &finding, p, flow.conn.role_confused()) {
        flow.budget.stop(StopReason::Triggered);
        install(policy, flow, &hit, now, events);
        return;
    }
    if s.decide_on == DecideOn::FirstHello && matches!(finding, Finding::TlsClientHello { .. }) {
        flow.budget.stop(StopReason::Decided);
        events.push(Event::new(
            now,
            &flow.label,
            EventKind::InspectionStopped,
            narrate::stop(StopReason::Decided, s),
        ));
        return;
    }
    if let Some(reason) = flow.budget.spend(&finding, s) {
        events.push(Event::new(now, &flow.label, EventKind::InspectionStopped, narrate::stop(reason, s)));
    }
}

/// Classifies the payload, joined with earlier segments while a TLS record
/// is incomplete and the profile reassembles records of that size.
fn classify(flow: &mut Flow, p: &Packet<'_>, limit: usize) -> Finding {
    if matches!(p.transport, Transport::Udp { .. }) {
        return inspect::classify(p.payload, true);
    }
    flow.reassembly.extend_from_slice(p.payload);
    let finding = inspect::classify(&flow.reassembly, false);
    if !matches!(finding, Finding::TlsPartial { need, .. } if need <= limit) {
        flow.reassembly.clear();
    }
    finding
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
    flow.enforcements.push(Enforcement {
        rule: id.clone(),
        enforcer: enforce::for_action(action, now),
        last_seen: now,
        announced: Vec::new(),
        fresh: true,
    });
}
