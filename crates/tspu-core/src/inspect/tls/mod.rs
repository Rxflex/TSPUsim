//! A deliberately strict ClientHello reader.
//!
//! It models the DPI parser, not a TLS stack: the ClientHello must start the
//! first record, and every length field must be consistent. Xue et al. (IMC
//! 2021, §6.2) found that breaking any of these stops the throttler from
//! seeing the SNI. The one exception was measured in December 2026
//! (docs/field-study/parsing.md): a hello continues in the next record only
//! when the record before it ended exactly where a segment did.

mod hello;

pub use hello::ClientHello;
use hello::HANDSHAKE_CLIENT_HELLO;

use std::borrow::Cow;

use super::fingerprint::Fingerprint;
use super::{Finding, Protocol};

const RECORD_HANDSHAKE: u8 = 0x16;

/// Returns `None` if the payload does not start like a TLS record.
pub(super) fn classify(payload: &[u8], ends: &[usize]) -> Option<Finding> {
    // A segment shorter than the record header can still open a handshake
    // record; a reassembling DPI must wait for the rest.
    if payload.len() < 5
        && payload.first() == Some(&RECORD_HANDSHAKE)
        && payload.get(1).is_none_or(|&v| v == 3)
    {
        return Some(Finding::TlsPartial { have: payload.len(), need: 5 });
    }
    let mut r = Reader::new(payload);
    let content_type = r.u8()?;
    let major = r.u8()?;
    let _minor = r.u8()?;
    if !(0x14..=0x17).contains(&content_type) || major != 0x03 {
        return None;
    }
    let record_len = usize::from(r.u16()?);
    if content_type != RECORD_HANDSHAKE {
        return Some(Finding::TlsOther { reason: "first record is not a handshake" });
    }
    let Some(record) = r.take(record_len) else {
        return Some(Finding::TlsPartial { have: payload.len(), need: record_len + 5 });
    };
    if record.first().is_some_and(|&t| t != HANDSHAKE_CLIENT_HELLO) {
        return Some(Finding::Protocol { protocol: Protocol::BadHandshake, len: payload.len() });
    }
    let mut body = Cow::Borrowed(record);
    let mut at = 5 + record_len;
    while let Some(short) = missing(&body) {
        if !ends.contains(&at) {
            break;
        }
        if r.is_empty() {
            return Some(Finding::TlsPartial { have: payload.len(), need: at + 5 + short });
        }
        let (Some(RECORD_HANDSHAKE), Some(3), Some(_), Some(len)) = (r.u8(), r.u8(), r.u8(), r.u16()) else {
            break;
        };
        let Some(next) = r.take(usize::from(len)) else {
            return Some(Finding::TlsPartial { have: payload.len(), need: at + 5 + usize::from(len) });
        };
        body.to_mut().extend_from_slice(next);
        at += 5 + next.len();
    }
    Some(match ClientHello::parse(&body) {
        Ok(hello) => Finding::TlsClientHello { fingerprint: Fingerprint::of(&hello, false), sni: hello.sni },
        Err(reason) => Finding::TlsOther { reason },
    })
}

/// Bytes a handshake message still lacks, if its header is there to say.
fn missing(body: &[u8]) -> Option<usize> {
    let declared =
        body.get(1..4).map(|l| usize::from(l[0]) << 16 | usize::from(l[1]) << 8 | usize::from(l[2]))?;
    (declared + 4).checked_sub(body.len()).filter(|&n| n > 0)
}

pub(super) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(super) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.buf.len() {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }

    pub(super) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    pub(super) fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    pub(super) fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }
}
