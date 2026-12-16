//! Rule hours: a rule out of its hours lets go of the flows it acts on, and
//! an address rule whose hours begin catches flows already open.

use super::dpi;
use super::flow::Flow;
use super::lottery::Lottery;
use super::matcher;
use crate::clock::LocalTime;
use crate::network::Side;
use crate::packet::Packet;
use crate::policy::{Policy, Rule, Trigger};
use crate::trace::{Event, EventKind};
use std::time::Duration;

/// Removes the enforcers of rules that are outside their hours at `local`.
pub(super) fn lift(
    policy: &Policy,
    flow: &mut Flow,
    local: LocalTime,
    now: Duration,
    events: &mut Vec<Event>,
) {
    let off = |id: &str| policy.rules.iter().any(|r| r.id == id && r.scheduled() && !r.active_at(local));
    for e in flow.enforcements.extract_if(.., |e| !e.ban && off(&e.rule)) {
        events.push(
            Event::new(
                now,
                &flow.label,
                EventKind::Lifted,
                format!("rule is off at {local}: the flow is let go"),
            )
            .with_rule(&e.rule, None),
        );
    }
}

/// Runs scheduled address rules on a flow that is already open, so a rule
/// whose hours begin (whitelist mode switched on) catches running flows,
/// not only new ones.
pub(super) fn engage(
    policy: &Policy,
    lottery: &mut Lottery,
    flow: &mut Flow,
    p: &Packet<'_>,
    sender: Side,
    now: Duration,
    events: &mut Vec<Event>,
) {
    let wanted = |r: &Rule| {
        r.scheduled()
            && matches!(r.trigger, Trigger::Destination { .. } | Trigger::Outside { .. })
            && !flow.enforcements.iter().any(|e| e.rule == r.id)
    };
    if !policy.rules.iter().any(wanted) {
        return;
    }
    let opener = flow.conn.initiator();
    let remote = matcher::far_end(p, sender, opener);
    let pair = (p.src.min(p.dst), p.src.max(p.dst));
    let installed: Vec<String> = flow.enforcements.iter().map(|e| e.rule.clone()).collect();
    let mut admit = |rule: &Rule| {
        rule.scheduled() && !installed.contains(&rule.id) && lottery.admit(rule, flow, pair, now, events)
    };
    let hits = matcher::flow_start_rules(policy, remote, p.flow_key().protocol(), opener, &mut admit);
    for hit in hits {
        dpi::install(policy, flow, &hit, now, events);
    }
}
