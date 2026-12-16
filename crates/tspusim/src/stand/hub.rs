use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use tspu_core::Event;

/// Events a slow visitor may fall behind by before new ones are skipped.
const BACKLOG: usize = 1024;
/// Streams one address may hold open.
const PER_ADDRESS: usize = 4;
/// Streams in all.
const TOTAL: usize = 256;

/// Open event streams, keyed by the visitor's address.
pub struct Hub {
    web: SocketAddr,
    subscribers: Mutex<Vec<(IpAddr, SyncSender<String>)>>,
}

impl Hub {
    pub fn new(web: SocketAddr) -> Self {
        Self { web, subscribers: Mutex::new(Vec::new()) }
    }

    /// Opens a stream for `ip`, unless it or the stand has too many.
    pub fn subscribe(&self, ip: IpAddr) -> Option<Receiver<String>> {
        let mut subs = self.subscribers.lock().ok()?;
        if subs.len() >= TOTAL || subs.iter().filter(|(a, _)| *a == ip).count() >= PER_ADDRESS {
            return None;
        }
        let (tx, rx) = sync_channel(BACKLOG);
        subs.push((ip, tx));
        Some(rx)
    }

    /// Sends a flow's event to the visitors at either end of it; device
    /// events go to everyone. Flows to the web view itself are left out.
    pub fn publish(&self, event: &Event) {
        let ends = endpoints(&event.flow);
        if ends.contains(&(self.web.ip(), Some(self.web.port()))) {
            return;
        }
        let Ok(json) = serde_json::to_string(event) else {
            return;
        };
        let Ok(mut subs) = self.subscribers.lock() else {
            return;
        };
        subs.retain(|(ip, tx)| {
            if !ends.is_empty() && !ends.iter().any(|(a, _)| a == ip) {
                return true;
            }
            !matches!(tx.try_send(json.clone()), Err(TrySendError::Disconnected(_)))
        });
    }
}

/// The two ends of a flow label such as `TCP 100.64.1.2:5000 → 1.1.1.1:443`
/// or `ICMP 100.64.1.2 → 1.1.1.1`; empty for device events.
fn endpoints(label: &str) -> Vec<(IpAddr, Option<u16>)> {
    let Some((from, to)) = label.split_once(" → ") else {
        return Vec::new();
    };
    let from = from.rsplit(' ').next().unwrap_or(from);
    [from, to]
        .iter()
        .filter_map(|s| {
            s.parse::<SocketAddr>()
                .map(|a| (a.ip(), Some(a.port())))
                .ok()
                .or_else(|| s.parse().ok().map(|ip| (ip, None)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::endpoints;

    #[test]
    fn reads_both_ends_of_a_label() {
        let ends = endpoints("TCP 100.64.1.2:5000 → 198.51.100.7:443");
        assert_eq!(ends.len(), 2);
        assert_eq!(ends[1].1, Some(443));
        assert_eq!(endpoints("ICMP 100.64.1.2 → 198.51.100.7").len(), 2);
        assert_eq!(endpoints("device"), Vec::new());
    }
}
