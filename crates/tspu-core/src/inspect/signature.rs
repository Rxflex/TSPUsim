//! Fixed byte patterns of VPN handshakes. The first packet of these
//! protocols has a layout a DPI can match without any state; obfuscated
//! forks (`AmneziaWG`, `OpenVPN` with XOR patches) change exactly these bytes.

use serde::{Deserialize, Serialize};
use std::fmt;

/// A protocol recognised by its handshake bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    /// `WireGuard` handshake initiation: message type 1, three zero bytes,
    /// exactly 148 bytes (`WireGuard` whitepaper, §5.4.2).
    Wireguard,
    /// `OpenVPN` hard reset from the client (opcode 7 or 10, key id 0), over
    /// UDP or with the two-byte length prefix of TCP.
    Openvpn,
    /// A first client payload that matches no protocol and looks random
    /// (Shadowsocks, obfs4, `VMess`). Wu et al. (USENIX Security 2023)
    /// describe the rules the GFW exempts by; net4people/bbs#363 reports
    /// the same bypasses against the TSPU.
    FullyEncrypted,
    /// A TLS handshake record from the client whose message is not a
    /// `ClientHello`: random bytes behind a TLS header. Measured in December
    /// 2026: always dropped, while TLS application data passes.
    BadHandshake,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Wireguard => "WireGuard",
            Self::Openvpn => "OpenVPN",
            Self::FullyEncrypted => "fully encrypted",
            Self::BadHandshake => "broken TLS handshake",
        })
    }
}

const WG_INITIATION_LEN: usize = 148;
const OVPN_HARD_RESET_CLIENT_V2: u8 = 7;
const OVPN_HARD_RESET_CLIENT_V3: u8 = 10;
/// Opcode byte, session id and the empty ack array of a hard reset.
const OVPN_MIN_LEN: usize = 14;

/// Matches a UDP payload.
pub(super) fn datagram(payload: &[u8]) -> Option<Protocol> {
    if payload.len() == WG_INITIATION_LEN && payload[..4] == [1, 0, 0, 0] {
        return Some(Protocol::Wireguard);
    }
    openvpn_reset(payload).then_some(Protocol::Openvpn)
}

/// Matches the start of a TCP stream.
pub(super) fn stream(payload: &[u8]) -> Option<Protocol> {
    let (len, rest) = payload.split_first_chunk::<2>()?;
    let framed = usize::from(u16::from_be_bytes(*len));
    (framed == rest.len().min(framed) && framed <= rest.len() && openvpn_reset(&rest[..framed]))
        .then_some(Protocol::Openvpn)
}

/// True when a payload passes none of the exemptions of Wu et al. that the
/// TSPU was measured to apply: its bits are about half set, it is not mostly
/// printable and has no run of more than 20 printable bytes. The GFW's
/// six-printable-bytes exemption does not hold for the TSPU (measured in
/// December 2026); real protocol prefixes pass because they are parsed.
pub fn looks_random(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let printable = |b: &u8| (0x20..=0x7e).contains(b);
    let bits: u32 = payload.iter().map(|b| b.count_ones()).sum();
    #[allow(clippy::cast_precision_loss)]
    let per_byte = f64::from(bits) / payload.len() as f64;
    let count = payload.iter().filter(|b| printable(b)).count();
    let longest = payload.split(|b| !printable(b)).map(<[u8]>::len).max().unwrap_or(0);
    (3.4..=4.6).contains(&per_byte) && count * 2 <= payload.len() && longest <= 20
}

fn openvpn_reset(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else { return false };
    let (opcode, key_id) = (first >> 3, first & 0x07);
    packet.len() >= OVPN_MIN_LEN
        && key_id == 0
        && matches!(opcode, OVPN_HARD_RESET_CLIENT_V2 | OVPN_HARD_RESET_CLIENT_V3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wireguard_needs_the_exact_initiation() {
        let mut hello = vec![0u8; WG_INITIATION_LEN];
        hello[0] = 1;
        assert_eq!(datagram(&hello), Some(Protocol::Wireguard));
        hello[1] = 0x5a;
        assert_eq!(datagram(&hello), None, "a changed header (AmneziaWG) is not matched");
        assert_eq!(datagram(&[1, 0, 0, 0, 9]), None);
    }

    #[test]
    fn openvpn_reset_over_udp_and_tcp() {
        let mut reset = vec![0x38];
        reset.extend([0xaa; 8]);
        reset.extend([0, 0, 0, 0, 0]);
        assert_eq!(datagram(&reset), Some(Protocol::Openvpn));
        let mut framed = u16::try_from(reset.len()).expect("short").to_be_bytes().to_vec();
        framed.extend(&reset);
        assert_eq!(stream(&framed), Some(Protocol::Openvpn));
        reset[0] = 0x48;
        assert_eq!(datagram(&reset), None, "a data packet is not a reset");
    }

    #[test]
    fn random_bytes_look_random_and_a_prefix_exempts_them() {
        let mut state = 0x9e37_79b9_u32;
        let noise: Vec<u8> = (0..400)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state.to_be_bytes()[0]
            })
            .collect();
        assert!(looks_random(&noise));
        let mut text = noise.clone();
        text.extend(b"a printable run of more than twenty bytes");
        assert!(!looks_random(&text), "a long printable run exempts it");
        assert!(!looks_random(&[0u8; 400]), "zeros have too few set bits");
    }
}
