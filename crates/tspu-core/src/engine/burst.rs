//! Handshake bursts: `ClientHellos` counted over all flows of the device, per
//! server address, SNI and JA4. Reports from 2025-2026 describe TLS to a
//! server frozen for about 120 s after more than three parallel handshakes
//! with the same name and fingerprint (Habr 1010336, 1044396).

use super::dpi;
use super::flow::Flow;
use super::lottery::Lottery;
use super::matcher::{Hit, in_scope};
use crate::inspect::Finding;
use crate::packet::{Endpoint, Packet};
use crate::policy::{Policy, Trigger};
use crate::trace::Event;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

type Key = (String, IpAddr, String, String);

/// Recent `ClientHello` times per rule, server, SNI and JA4.
#[derive(Debug, Default)]
pub(super) struct Bursts {
    seen: HashMap<Key, VecDeque<Duration>>,
}

impl Bursts {
    /// Counts a complete `ClientHello` and fires a burst rule once its count
    /// is reached within the window.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        policy: &Policy,
        lottery: &mut Lottery,
        flow: &mut Flow,
        finding: &Finding,
        p: &Packet<'_>,
        remote: IpAddr,
        now: Duration,
        events: &mut Vec<Event>,
    ) {
        let (Finding::TlsClientHello { sni: Some(sni), fingerprint }
        | Finding::QuicInitial { sni: Some(sni), fingerprint, .. }) = finding
        else {
            return;
        };
        let protocol = p.flow_key().protocol();
        let opener = flow.conn.initiator();
        let far = Endpoint { ip: remote, port: p.dst_port().unwrap_or(0) };
        let pair = (p.src.min(p.dst), p.src.max(p.dst));
        for rule in policy.rules.iter().filter(|r| in_scope(r, protocol, far, opener)) {
            let Trigger::HelloBurst { count, window_secs } = rule.trigger else { continue };
            let times =
                self.seen.entry((rule.id.clone(), remote, sni.clone(), fingerprint.ja4.clone())).or_default();
            let window = Duration::from_secs(window_secs);
            times.retain(|t| now.saturating_sub(*t) < window);
            times.push_back(now);
            if times.len() < count as usize || flow.enforcements.iter().any(|e| e.rule == rule.id) {
                continue;
            }
            if lottery.admit(rule, flow, pair, now, events) {
                let matched = format!(
                    "{} ClientHellos for `{sni}` with JA4 {} to {remote} within {window_secs} s",
                    times.len(),
                    fingerprint.ja4
                );
                dpi::install(policy, flow, &Hit { rule, matched }, now, events);
                return;
            }
        }
    }

    /// Forgets counters with no `ClientHello` in the last hour.
    pub fn sweep(&mut self, now: Duration) {
        let hour = Duration::from_secs(3600);
        self.seen.retain(|_, times| times.back().is_some_and(|t| now.saturating_sub(*t) < hour));
    }
}
