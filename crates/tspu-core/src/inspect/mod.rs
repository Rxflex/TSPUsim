//! Payload classification: what the DPI recognises in a packet.

mod budget;
mod fingerprint;
mod http;
mod quic;
mod tls;

pub use budget::{InspectionBudget, StopReason};
pub use fingerprint::Fingerprint;
pub use quic::CryptoStream;
pub use tls::ClientHello;

use serde::Serialize;

/// What the DPI recognised in one packet's payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Finding {
    /// A complete TLS ClientHello in a single record and segment.
    TlsClientHello {
        /// Server name from the SNI extension, if present.
        sni: Option<String>,
        /// JA3 and JA4 of the hello.
        fingerprint: Fingerprint,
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
    /// A QUIC long-header packet with version 1 in plaintext, not a
    /// readable client Initial.
    QuicV1 {
        /// UDP payload size.
        len: usize,
    },
    /// A decrypted QUIC v1 client Initial with a complete ClientHello.
    QuicInitial {
        /// UDP payload size.
        len: usize,
        /// Server name from the SNI extension, if present.
        sni: Option<String>,
        /// JA3 and JA4 of the hello.
        fingerprint: Fingerprint,
    },
    /// A decrypted QUIC v1 client Initial whose ClientHello continues in
    /// later Initial packets.
    QuicPartial {
        /// UDP payload size.
        len: usize,
        /// ClientHello bytes in hand.
        have: usize,
        /// ClientHello bytes needed.
        need: usize,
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

    /// UDP payload size, for any QUIC v1 finding.
    pub fn quic_len(&self) -> Option<usize> {
        match self {
            Self::QuicV1 { len } | Self::QuicInitial { len, .. } | Self::QuicPartial { len, .. } => {
                Some(*len)
            }
            _ => None,
        }
    }

    /// Fingerprints of a complete ClientHello, over TCP or QUIC.
    pub fn fingerprint(&self) -> Option<&Fingerprint> {
        match self {
            Self::TlsClientHello { fingerprint, .. } | Self::QuicInitial { fingerprint, .. } => {
                Some(fingerprint)
            }
            _ => None,
        }
    }

    /// True for a complete ClientHello, over TCP or QUIC.
    pub fn is_client_hello(&self) -> bool {
        matches!(self, Self::TlsClientHello { .. } | Self::QuicInitial { .. })
    }
}

/// Classifies a UDP payload. QUIC CRYPTO data goes into `stream`, which
/// may hold data from earlier packets of the flow.
pub fn classify_datagram(payload: &[u8], stream: &mut CryptoStream) -> Finding {
    quic::classify(payload, stream).unwrap_or(Finding::Unknown { len: payload.len() })
}

/// Classifies a TCP payload.
pub fn classify_stream(payload: &[u8]) -> Finding {
    tls::classify(payload)
        .or_else(|| http::classify(payload))
        .unwrap_or(Finding::Unknown { len: payload.len() })
}
