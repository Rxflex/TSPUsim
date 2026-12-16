use super::Finding;
use crate::policy::InspectionSettings;
use serde::Serialize;

/// Why the DPI stopped looking at a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StopReason {
    /// An unrecognised payload larger than the abort threshold.
    UnknownPayload,
    /// The per-flow packet window ran out.
    WindowExhausted,
    /// A rule fired; the flow is now handled by the enforcer.
    Triggered,
    /// A ClientHello that matched no rule settled the flow.
    Decided,
}

/// Per-flow inspection state: how many packets the DPI still looks at.
#[derive(Debug, Clone)]
pub struct InspectionBudget {
    remaining: u32,
    stopped: Option<StopReason>,
}

impl InspectionBudget {
    /// A fresh budget for a new flow.
    pub fn new(settings: &InspectionSettings) -> Self {
        Self { remaining: settings.window, stopped: None }
    }

    /// True while the DPI still inspects this flow.
    pub fn active(&self) -> bool {
        self.stopped.is_none()
    }

    /// Why inspection stopped, if it did.
    pub fn stopped(&self) -> Option<StopReason> {
        self.stopped
    }

    /// Stops inspection for good.
    pub fn stop(&mut self, reason: StopReason) {
        self.stopped.get_or_insert(reason);
    }

    /// Spends one packet of the window on `finding`; returns the reason if
    /// this packet ends inspection.
    pub fn spend(&mut self, finding: &Finding, settings: &InspectionSettings) -> Option<StopReason> {
        if let Finding::Unknown { len } = finding
            && *len > settings.unknown_abort_bytes
        {
            self.stop(StopReason::UnknownPayload);
            return self.stopped;
        }
        self.remaining = self.remaining.saturating_sub(1);
        if self.remaining == 0 {
            self.stop(StopReason::WindowExhausted);
            return self.stopped;
        }
        None
    }
}
