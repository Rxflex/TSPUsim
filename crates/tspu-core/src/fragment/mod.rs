//! IPv4 fragment handling, as measured by Xue et al. (IMC 2022, §5.3.1, §7.2).
//!
//! The device buffers fragments per (source, destination, protocol, IP id)
//! and forwards them one by one, without reassembly, once the last one has
//! arrived. Fragments after the first leave with the first fragment's TTL.
//! A duplicate or overlapping fragment, a queue longer than 45 fragments, or
//! 5 seconds without completion discards the whole queue.

mod queue;

use crate::engine::Verdict;
use crate::trace::{Event, EventKind};
use etherparse::Ipv4HeaderSlice;
use queue::{Piece, Queue, QueueKey};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;

/// How the device treats IP fragments.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FragmentSettings {
    /// Buffer fragments until the last one arrives. Off passes them at once.
    pub buffer: bool,
    /// The largest queue the device accepts; one more discards it.
    pub max_fragments: usize,
    /// Seconds an incomplete queue is kept before it is discarded.
    pub timeout_secs: u64,
    /// Forward fragments with the first fragment's TTL.
    pub ttl_rewrite: bool,
}

impl Default for FragmentSettings {
    fn default() -> Self {
        Self { buffer: true, max_fragments: 45, timeout_secs: 5, ttl_rewrite: true }
    }
}

/// A packet held earlier that now has a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    /// The id the engine gave the packet when it was held.
    pub id: u64,
    /// What to do with it now.
    pub verdict: Verdict,
}

/// The verdict for a fragment plus the held packets it settled.
#[derive(Debug)]
pub(crate) struct Outcome {
    pub verdict: Verdict,
    pub released: Vec<Released>,
}

impl Outcome {
    fn pass() -> Self {
        Self { verdict: Verdict::Accept, released: Vec::new() }
    }
}

/// Fragment queues waiting for their last piece.
#[derive(Debug, Default)]
pub struct FragmentCache {
    queues: HashMap<QueueKey, Queue>,
}

impl FragmentCache {
    /// Handles one fragment with engine id `id`. IPv6 fragments pass: no
    /// measurement of their handling has been published.
    pub(crate) fn handle(
        &mut self,
        settings: &FragmentSettings,
        id: u64,
        raw: &[u8],
        now: Duration,
        events: &mut Vec<Event>,
    ) -> Outcome {
        let Ok(ip) = Ipv4HeaderSlice::from_slice(raw) else { return Outcome::pass() };
        if !settings.buffer {
            return Outcome::pass();
        }
        let key = QueueKey::of(&ip);
        let timeout = Duration::from_secs(settings.timeout_secs);
        let mut released = Vec::new();
        if self.queues.get(&key).is_some_and(|q| q.stale(now, timeout)) {
            released = self.discard(key, now, "queue incomplete past the timeout: discarded", events);
        }
        let piece = Piece::of(id, &ip, raw);
        let queue = self.queues.entry(key).or_insert_with(|| {
            let q = Queue::new(&key, now);
            events.push(Event::new(
                now,
                &q.label,
                EventKind::FragmentHeld,
                "fragment buffered: nothing is forwarded until the last fragment arrives",
            ));
            q
        });
        let problem = if queue.overlaps(&piece) {
            Some("duplicate or overlapping fragment: the whole queue is discarded".to_owned())
        } else if queue.len() >= settings.max_fragments {
            Some(format!("more than {} fragments: the whole queue is discarded", settings.max_fragments))
        } else {
            None
        };
        if let Some(reason) = problem {
            released.extend(self.discard(key, now, &reason, events));
            return Outcome { verdict: Verdict::Drop, released };
        }
        queue.push(piece);
        if !queue.complete() {
            return Outcome { verdict: Verdict::Hold, released };
        }
        let queue = self.queues.remove(&key).expect("queue present");
        events.push(Event::new(
            now,
            &queue.label,
            EventKind::FragmentReleased,
            format!(
                "last fragment in: {} fragments forwarded one by one, not reassembled{}",
                queue.len(),
                if settings.ttl_rewrite { ", all with the first fragment's TTL" } else { "" }
            ),
        ));
        let mut verdict = Verdict::Accept;
        for done in queue.release(settings.ttl_rewrite) {
            if done.id == id {
                verdict = done.verdict;
            } else {
                released.push(done);
            }
        }
        Outcome { verdict, released }
    }

    /// Discards queues that waited past the timeout.
    pub(crate) fn sweep(
        &mut self,
        settings: &FragmentSettings,
        now: Duration,
        events: &mut Vec<Event>,
    ) -> Vec<Released> {
        let timeout = Duration::from_secs(settings.timeout_secs);
        let stale: Vec<QueueKey> =
            self.queues.iter().filter(|(_, q)| q.stale(now, timeout)).map(|(k, _)| *k).collect();
        stale
            .into_iter()
            .flat_map(|k| self.discard(k, now, "queue incomplete past the timeout: discarded", events))
            .collect()
    }

    /// How many packets are held.
    pub fn held(&self) -> usize {
        self.queues.values().map(Queue::len).sum()
    }

    fn discard(
        &mut self,
        key: QueueKey,
        now: Duration,
        reason: &str,
        events: &mut Vec<Event>,
    ) -> Vec<Released> {
        let Some(queue) = self.queues.remove(&key) else { return Vec::new() };
        events.push(Event::new(now, &queue.label, EventKind::FragmentDropped, reason));
        queue.ids().map(|id| Released { id, verdict: Verdict::Drop }).collect()
    }
}
