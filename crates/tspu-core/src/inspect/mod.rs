//! Payload classification: what the DPI recognises in a packet.

mod budget;
mod fingerprint;
mod http;
mod quic;
mod signature;
mod tls;

pub use budget::{InspectionBudget, StopReason};
pub use fingerprint::Fingerprint;
pub use quic::CryptoStream;
pub use signature::{Protocol, looks_random};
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
    /// A decrypted QUIC v1 or draft-29 client Initial with a complete ClientHello.
    QuicInitial {
        /// UDP payload size.
        len: usize,
        /// Server name from the SNI extension, if present.
        sni: Option<String>,
        /// JA3 and JA4 of the hello.
        fingerprint: Fingerprint,
    },
    /// A decrypted QUIC v1 or draft-29 client Initial whose ClientHello continues in
    /// later Initial packets.
    QuicPartial {
        /// UDP payload size.
        len: usize,
        /// ClientHello bytes in hand.
        have: usize,
        /// ClientHello bytes needed.
        need: usize,
    },
    /// A protocol recognised by its handshake bytes, or a first client
    /// payload that looks fully encrypted.
    Protocol {
        /// The protocol.
        protocol: Protocol,
        /// Payload size.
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

    /// Payload size of data the DPI cannot parse (unknown or fully
    /// encrypted), which may end inspection.
    pub fn opaque_len(&self) -> Option<usize> {
        match self {
            Self::Unknown { len } | Self::Protocol { protocol: Protocol::FullyEncrypted, len } => Some(*len),
            _ => None,
        }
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

    /// The name the client asked for: SNI of a ClientHello or HTTP Host.
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::TlsClientHello { sni, .. } | Self::QuicInitial { sni, .. } => sni.as_deref(),
            Self::HttpRequest { host } => host.as_deref(),
            _ => None,
        }
    }

    /// True for a complete ClientHello, over TCP or QUIC.
    pub fn is_client_hello(&self) -> bool {
        matches!(self, Self::TlsClientHello { .. } | Self::QuicInitial { .. })
    }

    /// True for the first message the DPI can settle a flow on: a complete
    /// `ClientHello` or an HTTP request.
    pub fn settles(&self) -> bool {
        self.is_client_hello() || matches!(self, Self::HttpRequest { .. })
    }
}

/// Classifies a UDP payload. QUIC CRYPTO data goes into `stream`, which
/// may hold data from earlier packets of the flow.
pub fn classify_datagram(payload: &[u8], stream: &mut CryptoStream) -> Finding {
    let len = payload.len();
    signature::datagram(payload)
        .map(|protocol| Finding::Protocol { protocol, len })
        .or_else(|| quic::classify(payload, stream))
        .unwrap_or(Finding::Unknown { len })
}

/// Classifies a TCP payload.
pub fn classify_stream(payload: &[u8]) -> Finding {
    classify_segments(payload, &[payload.len()])
}

/// Like [`classify_stream`], for payload joined from segments that ended at
/// the offsets in `ends`: a ClientHello may then continue in the next TLS
/// record when a record ended exactly where a segment did.
pub fn classify_segments(payload: &[u8], ends: &[usize]) -> Finding {
    tls::classify(payload, ends)
        .or_else(|| http::classify(payload))
        .or_else(|| {
            signature::stream(payload).map(|protocol| Finding::Protocol { protocol, len: payload.len() })
        })
        .unwrap_or(Finding::Unknown { len: payload.len() })
}
