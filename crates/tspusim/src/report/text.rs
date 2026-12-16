use super::{Reporter, RunInfo, Totals};
use tspu_core::engine::FlowSummary;
use tspu_core::{Event, EventKind};

/// A timeline followed by a flow table.
pub struct TextReporter;

impl Reporter for TextReporter {
    fn start(&mut self, info: &RunInfo<'_>) {
        println!("TSPUsim · profile {} · {}\n", info.profile, info.source);
    }

    fn event(&mut self, e: &Event) {
        let rule = e.rule.as_deref().map(|r| format!("[{r}] ")).unwrap_or_default();
        println!("{:>9.3}  {:<20} {}", e.at.as_secs_f64(), kind(e.kind), e.flow);
        println!("{:>9}  {:<20} {rule}{}", "", "", e.message);
        if let Some(src) = &e.reference {
            println!("{:>9}  {:<20} source: {src}", "", "");
        }
    }

    fn finish(&mut self, flows: &[FlowSummary], t: &Totals) {
        println!("\nFlows");
        for f in flows {
            let seen = f.observed.as_deref().unwrap_or("nothing recognised");
            let verdict =
                f.rule.as_deref().map_or_else(|| "no rule fired".to_owned(), |r| format!("rule {r}"));
            let s = &f.stats;
            println!("  {}", f.flow);
            println!(
                "    {seen} · {verdict} · passed {} dropped {} rewritten {} · local→ {} B, ←remote {} B",
                s.passed, s.dropped, s.rewritten, s.local_bytes, s.remote_bytes
            );
        }
        println!(
            "\nPackets: {} · accepted {} · dropped {} · rewritten {} · not IP {}",
            t.packets, t.accepted, t.dropped, t.rewritten, t.skipped
        );
    }
}

fn kind(k: EventKind) -> &'static str {
    match k {
        EventKind::FlowOpened => "flow opened",
        EventKind::Observed => "dpi saw",
        EventKind::RoleConfused => "roles confused",
        EventKind::InspectionStopped => "dpi gave up",
        EventKind::Triggered => "TRIGGERED",
        EventKind::Enforced => "ENFORCED",
        EventKind::Expired => "forgotten",
        EventKind::Malformed => "unparsed",
        EventKind::FragmentHeld => "fragments held",
        EventKind::FragmentReleased => "fragments out",
        EventKind::FragmentDropped => "FRAGMENTS DROPPED",
        EventKind::Overload => "OVERLOAD",
        EventKind::Exempt => "exempt",
        EventKind::Link => "LINK",
        EventKind::Spared => "spared",
        EventKind::Lifted => "lifted",
        EventKind::Banned => "BANNED",
    }
}
