//! QUIC as the DPI sees it: the plaintext version 1 long header (IMC 2022)
//! and, since 2022-2023, the server name inside the client's Initial
//! packet (Heitmann et al., FOCI 2026).
//!
//! Initial packets are encrypted with keys anyone can derive from the
//! destination connection ID (RFC 9001 §5.2), so a middlebox can read the
//! ClientHello. Draft-29 Initials are decrypted too, as measured in December
//! 2026 (docs/field-study/blocking.md#quic); v2 and greased versions are not
//! recognised.

mod frames;
mod initial;

pub use frames::CryptoStream;

use super::tls::ClientHello;
use super::{Finding, Fingerprint};

const LONG_HEADER: u8 = 0x80;
const VERSION_1: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
const DRAFT_29: [u8; 4] = [0xff, 0x00, 0x00, 0x1d];
/// A ClientHello larger than this is not waited for.
const MAX_HELLO: usize = 1 << 16;

/// Classifies a UDP payload. CRYPTO data of a client Initial goes into
/// `stream`, which may already hold data from earlier Initials of the flow.
pub(super) fn classify(payload: &[u8], stream: &mut CryptoStream) -> Option<Finding> {
    let first = *payload.first()?;
    if first & LONG_HEADER == 0 {
        return None;
    }
    let len = payload.len();
    // Draft-29 has no plaintext signature the box keys on: unreadable
    // packets of it are not recognised at all.
    let (salt, opaque) = match payload.get(1..5)? {
        v if v == VERSION_1 => (&initial::SALT_V1, Some(Finding::QuicV1 { len })),
        v if v == DRAFT_29 => (&initial::SALT_DRAFT_29, None),
        _ => return None,
    };
    let Some(plain) = initial::decrypt(payload, salt) else {
        return opaque;
    };
    stream.add_frames(&plain);
    let data = stream.contiguous();
    let need = match data.get(..4) {
        Some(head) => 4 + (usize::from(head[1]) << 16 | usize::from(head[2]) << 8 | usize::from(head[3])),
        None => 4,
    };
    if data.len() < need {
        return if need > MAX_HELLO {
            opaque
        } else {
            Some(Finding::QuicPartial { len, have: data.len(), need })
        };
    }
    Some(match ClientHello::parse(&data[..need]) {
        Ok(hello) => Finding::QuicInitial { len, fingerprint: Fingerprint::of(&hello, true), sni: hello.sni },
        Err(_) => return opaque,
    })
}
