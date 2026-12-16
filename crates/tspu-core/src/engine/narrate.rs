//! Plain-language text for trace events.

use crate::enforce::Treatment;
use crate::inspect::{Finding, Protocol, StopReason};
use crate::policy::{Action, Direction, InspectionSettings};

pub(super) fn finding(f: &Finding) -> Option<String> {
    Some(match f {
        Finding::TlsClientHello { sni: Some(h), fingerprint } => {
            format!("TLS ClientHello, SNI `{h}`, JA4 {}, JA3 {}", fingerprint.ja4, fingerprint.ja3)
        }
        Finding::TlsClientHello { sni: None, fingerprint } => {
            format!("TLS ClientHello without SNI, JA4 {}, JA3 {}", fingerprint.ja4, fingerprint.ja3)
        }
        Finding::TlsPartial { have, need } => {
            format!("start of a TLS handshake record: {have} of {need} bytes in hand, SNI not readable yet")
        }
        Finding::TlsOther { reason } => format!("TLS record, no SNI read: {reason}"),
        Finding::HttpRequest { host: Some(h) } => format!("HTTP request, Host `{h}`"),
        Finding::HttpRequest { host: None } => "HTTP request without Host".into(),
        Finding::QuicV1 { len } => format!("QUIC v1 long header, {len} bytes, not a readable Initial"),
        Finding::QuicInitial { len, sni: Some(h), fingerprint } => {
            format!(
                "QUIC v1 Initial of {len} bytes, decrypted: SNI `{h}`, JA4 {}, JA3 {}",
                fingerprint.ja4, fingerprint.ja3
            )
        }
        Finding::QuicInitial { len, sni: None, fingerprint } => {
            format!(
                "QUIC v1 Initial of {len} bytes, decrypted: no SNI, JA4 {}, JA3 {}",
                fingerprint.ja4, fingerprint.ja3
            )
        }
        Finding::QuicPartial { have, need, .. } => {
            format!(
                "QUIC v1 Initial, decrypted: {have} of {need} ClientHello bytes, the rest is in later packets"
            )
        }
        Finding::Protocol { protocol: Protocol::FullyEncrypted, len } => {
            format!("first payload of {len} bytes matches no protocol and looks random: fully encrypted")
        }
        Finding::Protocol { protocol, len } => format!("{protocol} handshake, {len} bytes"),
        Finding::Unknown { .. } => return None,
    })
}

pub(super) fn observed_label(f: &Finding) -> Option<String> {
    match f {
        Finding::TlsClientHello { sni: Some(h), .. } => Some(format!("TLS SNI {h}")),
        Finding::HttpRequest { host: Some(h) } => Some(format!("HTTP Host {h}")),
        Finding::QuicInitial { sni: Some(h), .. } => Some(format!("QUIC SNI {h}")),
        Finding::Protocol { protocol, .. } => Some(protocol.to_string()),
        Finding::QuicV1 { .. } | Finding::QuicInitial { .. } | Finding::QuicPartial { .. } => {
            Some("QUIC v1".into())
        }
        _ => None,
    }
}

pub(super) fn stop(reason: StopReason, s: &InspectionSettings) -> String {
    match reason {
        StopReason::UnknownPayload => format!(
            "unrecognised payload over {} bytes: the DPI stops looking at this flow",
            s.unknown_abort_bytes
        ),
        StopReason::WindowExhausted => {
            format!("inspected {} payload packets without a trigger: the DPI gives up on this flow", s.window)
        }
        StopReason::Triggered => "a rule fired".into(),
        StopReason::Decided => {
            "the first ClientHello matched no rule: the flow is settled and later hellos are not read".into()
        }
    }
}

pub(super) fn action(a: &Action) -> String {
    match a {
        Action::RstResponse { hold_secs } => {
            format!("remote packets will be cut to RST/ACK; the block is forgotten after {hold_secs} s idle")
        }
        Action::DropAfter { packets, hold_secs } => {
            format!(
                "{packets} more packets pass, then both directions drop; forgotten after {hold_secs} s idle"
            )
        }
        Action::Drop { hold_secs } => {
            format!("every packet of the flow drops, this one too; forgotten after {hold_secs} s idle")
        }
        Action::DropPayload { hold_secs } => {
            format!(
                "packets with data drop, the handshake still completes; forgotten after {hold_secs} s idle"
            )
        }
        Action::Throttle { direction, rate_bytes, hold_secs, .. } => {
            let way = match direction {
                Direction::Upload => "on upload (downloads untouched)",
                Direction::Download => "on download (uploads untouched)",
                Direction::Both => "in both directions",
            };
            format!("packets above {rate_bytes} B/s are dropped {way}; forgotten after {hold_secs} s idle")
        }
        Action::FreezeAfter { bytes, packets, direction } => {
            let budget = match bytes {
                Some(n) => format!("{n} payload bytes"),
                None => format!("{} packets with data", packets.unwrap_or(0)),
            };
            match direction {
                Direction::Download => {
                    format!("after {budget} from the remote side, its packets stop arriving")
                }
                Direction::Upload => format!("after {budget} from the local side, its packets stop arriving"),
                Direction::Both => format!("after {budget} in both directions, the flow goes silent"),
            }
        }
        Action::BlockAddress { allow_icmp } => format!(
            "outgoing packets drop; replies to connections the address opened become RST/ACK; ICMP {}",
            if *allow_icmp { "passes" } else { "drops" }
        ),
    }
}

pub(super) fn treatment(t: Treatment) -> &'static str {
    match t {
        Treatment::Pass => "packet passed",
        Treatment::Drop => "first packet dropped",
        Treatment::RstAck => "first packet rewritten to RST/ACK",
    }
}
