//! A deliberately strict ClientHello reader.
//!
//! It models the DPI parser, not a TLS stack: the ClientHello must be the
//! first record of the segment and fit in it whole, and every length field
//! must be consistent. Xue et al. (IMC 2021, §6.2) found that breaking any of
//! these stops the throttler from seeing the SNI.

use super::Finding;

const RECORD_HANDSHAKE: u8 = 0x16;
const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;

/// Returns `None` if the payload does not start like a TLS record.
pub(super) fn classify(payload: &[u8]) -> Option<Finding> {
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
    Some(match client_hello_sni(record) {
        Ok(sni) => Finding::TlsClientHello { sni },
        Err(reason) => Finding::TlsOther { reason },
    })
}

pub(super) fn client_hello_sni(record: &[u8]) -> Result<Option<String>, &'static str> {
    const MALFORMED: &str = "malformed ClientHello";
    let mut r = Reader::new(record);
    if r.u8() != Some(HANDSHAKE_CLIENT_HELLO) {
        return Err("handshake is not a ClientHello");
    }
    let len = r.u24().ok_or(MALFORMED)?;
    let mut body = Reader::new(r.take(len).ok_or("ClientHello is split across records")?);
    body.take(2 + 32).ok_or(MALFORMED)?; // legacy_version, random
    let sid = usize::from(body.u8().ok_or(MALFORMED)?);
    body.take(sid).ok_or(MALFORMED)?;
    let suites = usize::from(body.u16().ok_or(MALFORMED)?);
    body.take(suites).ok_or(MALFORMED)?;
    let comp = usize::from(body.u8().ok_or(MALFORMED)?);
    body.take(comp).ok_or(MALFORMED)?;
    let Some(ext_len) = body.u16() else {
        return Ok(None);
    };
    let mut exts = Reader::new(body.take(usize::from(ext_len)).ok_or(MALFORMED)?);
    while !exts.is_empty() {
        let kind = exts.u16().ok_or(MALFORMED)?;
        let len = usize::from(exts.u16().ok_or(MALFORMED)?);
        let data = exts.take(len).ok_or(MALFORMED)?;
        if kind == EXT_SERVER_NAME {
            return server_name(data).map(Some).ok_or(MALFORMED);
        }
    }
    Ok(None)
}

fn server_name(data: &[u8]) -> Option<String> {
    let mut r = Reader::new(data);
    let list_len = usize::from(r.u16()?);
    let mut list = Reader::new(r.take(list_len)?);
    if list.u8()? != 0 {
        return None; // only host_name is defined
    }
    let name_len = usize::from(list.u16()?);
    let name = list.take(name_len)?;
    String::from_utf8(name.to_vec()).ok()
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.buf.len() {
            return None;
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }
}
