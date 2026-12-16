//! Frames of a decrypted Initial packet and the CRYPTO stream they carry.

use std::collections::BTreeMap;

/// Bytes of CRYPTO data kept per flow at most.
const MAX_STREAM: usize = 1 << 16;

/// Reads a QUIC variable-length integer at `pos` and moves past it.
pub(super) fn varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos..*pos + len)?;
    *pos += len;
    Some(bytes[1..].iter().fold(u64::from(first & 0x3f), |acc, &b| acc << 8 | u64::from(b)))
}

/// CRYPTO data of the client's Initial packets, by offset.
#[derive(Debug, Default)]
pub struct CryptoStream {
    pieces: BTreeMap<u64, Vec<u8>>,
    held: usize,
}

impl CryptoStream {
    /// Forgets everything collected.
    pub fn clear(&mut self) {
        self.pieces.clear();
        self.held = 0;
    }

    /// Collects the CRYPTO frames of a decrypted Initial, in any order.
    /// Stops at the first frame type an Initial should not carry.
    pub(super) fn add_frames(&mut self, plain: &[u8]) {
        let mut pos = 0;
        while pos < plain.len() {
            let Some(kind) = varint(plain, &mut pos) else { return };
            let ok = match kind {
                0x00 | 0x01 => Some(()), // PADDING, PING
                0x02 | 0x03 => skip_ack(plain, &mut pos, kind == 0x03),
                0x06 => self.crypto(plain, &mut pos),
                _ => None,
            };
            if ok.is_none() {
                return;
            }
        }
    }

    fn crypto(&mut self, plain: &[u8], pos: &mut usize) -> Option<()> {
        let offset = varint(plain, pos)?;
        let len = usize::try_from(varint(plain, pos)?).ok()?;
        let data = plain.get(*pos..pos.checked_add(len)?)?;
        *pos += len;
        if self.held + len <= MAX_STREAM {
            self.held += len;
            self.pieces.insert(offset, data.to_vec());
        }
        Some(())
    }

    /// The stream from offset 0 up to the first gap.
    pub(super) fn contiguous(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        for (&offset, data) in &self.pieces {
            let Ok(start) = usize::try_from(offset) else { break };
            if start > out.len() {
                break;
            }
            if let Some(rest) = data.get(out.len() - start..) {
                out.extend_from_slice(rest);
            }
        }
        out
    }
}

fn skip_ack(plain: &[u8], pos: &mut usize, ecn: bool) -> Option<()> {
    varint(plain, pos)?; // largest acknowledged
    varint(plain, pos)?; // delay
    let ranges = varint(plain, pos)?;
    varint(plain, pos)?; // first range
    for _ in 0..ranges {
        varint(plain, pos)?;
        varint(plain, pos)?;
    }
    if ecn {
        for _ in 0..3 {
            varint(plain, pos)?;
        }
    }
    Some(())
}
