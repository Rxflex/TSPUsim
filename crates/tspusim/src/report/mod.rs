//! Printing the event stream and flow summaries.

mod json;
mod text;

pub use json::JsonReporter;
pub use text::TextReporter;

use crate::cli::Format;
use tspu_core::Event;
use tspu_core::engine::FlowSummary;

/// Header of a run.
pub struct RunInfo<'a> {
    /// Profile name.
    pub profile: &'a str,
    /// What is being processed: a file name or a queue.
    pub source: String,
}

/// Totals of a finished run.
#[derive(Default)]
pub struct Totals {
    pub packets: u64,
    pub accepted: u64,
    pub dropped: u64,
    pub rewritten: u64,
    pub skipped: u64,
}

/// Writes a run to standard output.
pub trait Reporter {
    /// Called once before any event.
    fn start(&mut self, info: &RunInfo<'_>);
    /// Called for each event as it happens.
    fn event(&mut self, event: &Event);
    /// Called once at the end.
    fn finish(&mut self, flows: &[FlowSummary], totals: &Totals);
}

/// Builds the reporter for a format.
pub fn for_format(format: Format) -> Box<dyn Reporter> {
    match format {
        Format::Text => Box::new(TextReporter),
        Format::Json => Box::new(JsonReporter),
    }
}
