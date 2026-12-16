//! The enforcement stage: what happens to a packet of a triggered flow.

use super::flow::Flow;
use super::narrate;
use crate::enforce::{PacketContext, Treatment};
use crate::network::Side;
use crate::trace::{Event, EventKind};

/// Runs every enforcer of the flow on the packet; the harshest outcome wins.
pub(super) fn enforce(flow: &mut Flow, ctx: &PacketContext, events: &mut Vec<Event>) -> Treatment {
    let mut worst = Treatment::Pass;
    for e in &mut flow.enforcements {
        e.last_seen = ctx.now;
        if std::mem::take(&mut e.fresh) && !e.enforcer.covers_trigger() {
            continue;
        }
        let t = e.enforcer.apply(ctx);
        if t != Treatment::Pass && !e.announced.contains(&t) {
            e.announced.push(t);
            let text = format!("{} ({:?} → {:?})", narrate::treatment(t), ctx.sender, ctx.sender.opposite());
            events.push(Event::new(ctx.now, &flow.label, EventKind::Enforced, text).with_rule(&e.rule, None));
        }
        worst = harsher(worst, t);
    }
    worst
}

fn harsher(a: Treatment, b: Treatment) -> Treatment {
    let rank = |t| match t {
        Treatment::Pass => 0,
        Treatment::RstAck => 1,
        Treatment::Drop => 2,
    };
    if rank(b) > rank(a) { b } else { a }
}

/// Updates the flow's counters with one packet's outcome.
pub(super) fn count(flow: &mut Flow, sender: Side, payload: usize, t: Treatment) {
    let s = &mut flow.stats;
    match t {
        Treatment::Pass => s.passed += 1,
        Treatment::Drop => s.dropped += 1,
        Treatment::RstAck => s.rewritten += 1,
    }
    let bytes = if t == Treatment::Pass { payload as u64 } else { 0 };
    match sender {
        Side::Local => s.local_bytes += bytes,
        Side::Remote => s.remote_bytes += bytes,
    }
}
