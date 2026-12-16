use super::{Reporter, RunInfo, Totals};
use serde_json::json;
use tspu_core::Event;
use tspu_core::engine::FlowSummary;

/// One JSON object per line: `start`, `event`, `flow` and `totals` records.
pub struct JsonReporter;

impl Reporter for JsonReporter {
    fn start(&mut self, info: &RunInfo<'_>) {
        println!("{}", json!({ "type": "start", "profile": info.profile, "source": info.source }));
    }

    fn event(&mut self, event: &Event) {
        println!("{}", json!({ "type": "event", "event": event }));
    }

    fn finish(&mut self, flows: &[FlowSummary], t: &Totals) {
        for flow in flows {
            println!("{}", json!({ "type": "flow", "flow": flow }));
        }
        println!(
            "{}",
            json!({
                "type": "totals", "packets": t.packets, "accepted": t.accepted,
                "dropped": t.dropped, "rewritten": t.rewritten, "skipped": t.skipped,
            })
        );
    }
}
