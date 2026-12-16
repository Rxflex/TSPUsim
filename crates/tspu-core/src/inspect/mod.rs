//! Payload classification: what the DPI recognises in a packet.

mod budget;
mod http;
mod quic;
mod tls;

pub use budget::{InspectionBudget, StopReason};

use serde::Serialize;

/// What the DPI recognised in one packet's payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Finding {
    /// A complete TLS ClientHello in a single record and segment.
    TlsClientHello {
        /// Server name from the SNI extension, if present.
        sni: Option<String>,
    },
    /// The start of a TLS handshake record that continues past this
    /// segment. Without reassembly the DPI cannot read its SNI.
    TlsPartial {
        /// Bytes of the record available so far.
        have: usize,
        /// Bytes the record needs, header included.
        need: usize,
    },
    /// A TLS record the DPI parses but does not act on (another record type,
    /// or a malformed or record-fragmented ClientHello).
    TlsOther {
        /// Why it is not an inspectable ClientHello.
        reason: &'static str,
    },
    /// A plain HTTP request.
    HttpRequest {
        /// Value of the `Host` header, if present.
        host: Option<String>,
    },
    /// A QUIC long-header packet with version 1 in plaintext.
    QuicV1 {
        /// UDP payload size.
        len: usize,
    },
    /// Nothing the DPI understands.
    Unknown {
        /// Payload size.
        len: usize,
    },
}

impl Finding {
    /// True for payloads of protocols the DPI parses.
    pub fn is_recognised(&self) -> bool {
        !matches!(self, Self::Unknown { .. })
    }
}

/// Classifies a transport payload. `udp` selects the datagram parsers.
pub fn classify(payload: &[u8], udp: bool) -> Finding {
    if udp {
        return quic::classify(payload).unwrap_or(Finding::Unknown { len: payload.len() });
    }
    tls::classify(payload)
        .or_else(|| http::classify(payload))
        .unwrap_or(Finding::Unknown { len: payload.len() })
}
