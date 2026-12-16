//! ClientHello fingerprints: JA3 (Salesforce, 2017) and JA4 (`FoxIO`, 2023,
//! BSD-3-Clause), as DPI vendors and Wireshark compute them.
//!
//! JA3 keeps the wire order of ciphers and extensions, so browsers that
//! shuffle extensions (Chrome since 2023) change it on every connection.
//! JA4 sorts them and stays stable.

use super::tls::ClientHello;
use md5::{Digest, Md5};
use ring::digest::{SHA256, digest};
use serde::Serialize;
use std::fmt::Write;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;

/// Fingerprints of one ClientHello.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Fingerprint {
    /// MD5 of the JA3 string.
    pub ja3: String,
    /// JA4, e.g. `t13d1516h2_8daaf6152771_02713d6af862`.
    pub ja4: String,
    /// The hello offers Encrypted Client Hello (extension 0xfe0d).
    pub ech: bool,
}

impl Fingerprint {
    /// Computes both fingerprints. `quic` marks a hello carried in QUIC.
    pub fn of(hello: &ClientHello, quic: bool) -> Self {
        Self { ja3: ja3(hello), ja4: ja4(hello, quic), ech: hello.extensions.contains(&0xfe0d) }
    }
}

/// GREASE values (RFC 8701) are left out of every fingerprint.
fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn kept(values: &[u16]) -> Vec<u16> {
    values.iter().copied().filter(|v| !grease(*v)).collect()
}

fn join<T: ToString>(values: &[T]) -> String {
    values.iter().map(ToString::to_string).collect::<Vec<_>>().join("-")
}

fn ja3(h: &ClientHello) -> String {
    let text = format!(
        "{},{},{},{},{}",
        h.version,
        join(&kept(&h.ciphers)),
        join(&kept(&h.extensions)),
        join(&kept(&h.groups)),
        join(&h.point_formats)
    );
    Md5::digest(text.as_bytes()).iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn ja4(h: &ClientHello, quic: bool) -> String {
    let ciphers = kept(&h.ciphers);
    let extensions = kept(&h.extensions);
    let version = kept(&h.supported_versions).into_iter().max().unwrap_or(h.version);
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    };
    let a = format!(
        "{}{version}{}{:02}{:02}{}",
        if quic { 'q' } else { 't' },
        if h.sni.is_some() { 'd' } else { 'i' },
        ciphers.len().min(99),
        extensions.len().min(99),
        alpn(h.alpn.first())
    );
    let mut sorted = ciphers;
    sorted.sort_unstable();
    let b = short_hash(&hex_list(&sorted));
    let mut exts: Vec<u16> =
        extensions.into_iter().filter(|e| *e != EXT_SERVER_NAME && *e != EXT_ALPN).collect();
    exts.sort_unstable();
    let mut c_text = hex_list(&exts);
    if !h.signature_algorithms.is_empty() {
        let _ = write!(c_text, "_{}", hex_list(&h.signature_algorithms));
    }
    let c = if exts.is_empty() { "000000000000".to_owned() } else { short_hash(&c_text) };
    format!("{a}_{b}_{c}")
}

/// First and last character of the first ALPN value; hex when either is
/// not alphanumeric; `00` without ALPN.
fn alpn(first: Option<&Vec<u8>>) -> String {
    let Some(value) = first.filter(|v| !v.is_empty()) else { return "00".to_owned() };
    let (f, l) = (value[0], value[value.len() - 1]);
    if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() {
        format!("{}{}", char::from(f), char::from(l))
    } else {
        let hex = format!("{f:02x}{l:02x}");
        format!("{}{}", &hex[..1], &hex[3..])
    }
}

fn hex_list(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",")
}

fn short_hash(text: &str) -> String {
    if text.is_empty() {
        return "000000000000".to_owned();
    }
    digest(&SHA256, text.as_bytes()).as_ref()[..6].iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
