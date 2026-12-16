//! The explanation stream: what the device saw and why it acted.

use serde::Serialize;
use std::time::Duration;

/// Kind of a trace event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    /// The tracker started following a new flow.
    FlowOpened,
    /// The DPI recognised something in a payload.
    Observed,
    /// The tracker lost track of who the client is.
    RoleConfused,
    /// The DPI stopped inspecting the flow.
    InspectionStopped,
    /// A rule fired.
    Triggered,
    /// The enforcer changed how the flow's packets are handled.
    Enforced,
    /// The device forgot a block or a flow after an idle timeout.
    Expired,
    /// A packet the device could not parse.
    Malformed,
    /// The device started buffering an IP fragment queue.
    FragmentHeld,
    /// A complete fragment queue was forwarded.
    FragmentReleased,
    /// A fragment queue was discarded.
    FragmentDropped,
    /// The device went over or came back under its capacity.
    Overload,
    /// Traffic on the exemption list passed unfiltered.
    Exempt,
    /// A rule matched, but its share left this flow alone.
    Spared,
    /// A rule went out of its hours and stopped acting on a flow.
    Lifted,
    /// An address went on the ban list, or came off it.
    Banned,
    /// The link changed state (outage, bypass, fault, filtering).
    Link,
}

/// One line of the explanation stream.
#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// Packet time.
    #[serde(serialize_with = "as_secs")]
    pub at: Duration,
    /// Flow label, e.g. `TCP 10.0.0.2:51000 → 198.51.100.7:443`.
    pub flow: String,
    /// What happened.
    pub kind: EventKind,
    /// Plain-language explanation.
    pub message: String,
    /// Rule involved, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Source the behaviour comes from, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

impl Event {
    /// Builds an event without a rule.
    pub fn new(at: Duration, flow: &str, kind: EventKind, message: impl Into<String>) -> Self {
        Self { at, flow: flow.to_owned(), kind, message: message.into(), rule: None, reference: None }
    }

    /// Attaches the rule and its reference.
    #[must_use]
    pub fn with_rule(mut self, rule: &str, reference: Option<&str>) -> Self {
        self.rule = Some(rule.to_owned());
        self.reference = reference.map(str::to_owned);
        self
    }
}

fn as_secs<S: serde::Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_f64(d.as_secs_f64())
}
