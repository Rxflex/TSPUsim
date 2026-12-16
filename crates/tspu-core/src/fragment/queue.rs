use crate::engine::Verdict;
use crate::packet::with_ttl;
use etherparse::Ipv4HeaderSlice;
use std::net::Ipv4Addr;
use std::time::Duration;

use super::Released;

/// Fragments that belong to one original packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct QueueKey {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    ident: u16,
}

impl QueueKey {
    pub(super) fn of(ip: &Ipv4HeaderSlice<'_>) -> Self {
        Self {
            src: ip.source_addr(),
            dst: ip.destination_addr(),
            protocol: ip.protocol().0,
            ident: ip.identification(),
        }
    }
}

/// One held fragment.
#[derive(Debug)]
pub(super) struct Piece {
    id: u64,
    start: u32,
    end: u32,
    last: bool,
    ttl: u8,
    raw: Vec<u8>,
}

impl Piece {
    pub(super) fn of(id: u64, ip: &Ipv4HeaderSlice<'_>, raw: &[u8]) -> Self {
        let start = u32::from(ip.fragments_offset().byte_offset());
        let body = u32::from(ip.total_len()).saturating_sub(u32::from(ip.ihl()) * 4);
        Self { id, start, end: start + body, last: !ip.more_fragments(), ttl: ip.ttl(), raw: raw.to_vec() }
    }
}

/// A fragment queue waiting for completion.
#[derive(Debug)]
pub(super) struct Queue {
    pub(super) label: String,
    opened: Duration,
    pieces: Vec<Piece>,
}

impl Queue {
    pub(super) fn new(key: &QueueKey, now: Duration) -> Self {
        let label = format!("IPv4 fragments {} → {} id {:#06x}", key.src, key.dst, key.ident);
        Self { label, opened: now, pieces: Vec::new() }
    }

    pub(super) fn stale(&self, now: Duration, timeout: Duration) -> bool {
        now.saturating_sub(self.opened) >= timeout
    }

    pub(super) fn len(&self) -> usize {
        self.pieces.len()
    }

    pub(super) fn overlaps(&self, new: &Piece) -> bool {
        self.pieces.iter().any(|p| p.start < new.end.max(new.start + 1) && new.start < p.end.max(p.start + 1))
    }

    pub(super) fn push(&mut self, piece: Piece) {
        self.pieces.push(piece);
        self.pieces.sort_by_key(|p| p.start);
    }

    /// True once the pieces cover the packet from offset 0 to the last one.
    pub(super) fn complete(&self) -> bool {
        let mut expected = 0;
        for p in &self.pieces {
            if p.start != expected {
                return false;
            }
            expected = p.end;
        }
        self.pieces.last().is_some_and(|p| p.last)
    }

    pub(super) fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.pieces.iter().map(|p| p.id)
    }

    /// Verdicts for every piece, in offset order.
    pub(super) fn release(self, ttl_rewrite: bool) -> Vec<Released> {
        let first_ttl = self.pieces.first().map_or(0, |p| p.ttl);
        self.pieces
            .into_iter()
            .map(|p| {
                let verdict = if ttl_rewrite && p.ttl != first_ttl {
                    with_ttl(&p.raw, first_ttl).map_or(Verdict::Accept, Verdict::Replace)
                } else {
                    Verdict::Accept
                };
                Released { id: p.id, verdict }
            })
            .collect()
    }
}
