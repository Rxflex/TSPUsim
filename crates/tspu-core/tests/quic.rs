//! QUIC Initial decryption and the `quic-sni` trigger.

mod support;

use support::{at, client_hello, engine, udp};
use tspu_core::craft;
use tspu_core::{EventKind, Verdict};

/// The protected client Initial of RFC 9001, Appendix A.2 (SNI example.com).
fn rfc_initial() -> Vec<u8> {
    let hex = include_str!("data/rfc9001-client-initial.hex").trim();
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

fn profile(trigger: &str, reassembly: usize) -> String {
    format!(
        "[profile]\nname = \"t\"\n[network]\nlocal = [\"100.64.0.0/10\"]\n[inspection]\nreassembly_bytes = {reassembly}\n\
         [[rule]]\nid = \"r\"\ntitle = \"r\"\n[rule.trigger]\n{trigger}\n[rule.action]\nkind = \"drop\"\nhold_secs = 420\n"
    )
}

const SNI: &str = "kind = \"quic-sni\"\ndomains = [\"example.com\"]";

#[test]
fn reads_the_sni_of_the_rfc_9001_initial() {
    let mut e = engine(&profile(SNI, 0));
    let d = e.process(&udp(&rfc_initial(), 443), at(0));
    assert_eq!(d.verdict, Verdict::Drop);
    assert!(d.events.iter().any(|ev| ev.kind == EventKind::Observed && ev.message.contains("`example.com`")));
}

/// A draft-29 client Initial (SNI example.com) built by tools/field/quic.py.
fn draft29_initial() -> Vec<u8> {
    let hex = include_str!("data/draft29-client-initial.hex").trim();
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn draft_29_initials_are_read_as_in_the_field() {
    let d = engine(&profile(SNI, 0)).process(&udp(&draft29_initial(), 443), at(0));
    assert_eq!(d.verdict, Verdict::Drop);
    let mut relabelled = rfc_initial();
    relabelled[1..5].copy_from_slice(&[0xff, 0x00, 0x00, 0x1d]);
    let blanket = profile("kind = \"quic-v1\"", 0);
    assert_eq!(engine(&blanket).process(&udp(&relabelled, 443), at(0)).verdict, Verdict::Accept);
}

#[test]
fn other_versions_and_names_pass() {
    let mut v2 = rfc_initial();
    v2[1..5].copy_from_slice(&[0x6b, 0x33, 0x43, 0xcf]);
    assert_eq!(engine(&profile(SNI, 0)).process(&udp(&v2, 443), at(0)).verdict, Verdict::Accept);
    let other = profile("kind = \"quic-sni\"\ndomains = [\"example.org\"]", 0);
    assert_eq!(engine(&other).process(&udp(&rfc_initial(), 443), at(0)).verdict, Verdict::Accept);
    let blanket = profile("kind = \"quic-v1\"", 0);
    assert_eq!(engine(&blanket).process(&udp(&rfc_initial(), 443), at(0)).verdict, Verdict::Drop);
}

#[test]
fn crypto_frames_out_of_order_in_one_packet_are_joined() {
    let hello = client_hello("example.com");
    let hs = &hello[5..];
    let packet = craft::initial(&[7; 8], &[(30, &hs[30..]), (0, &hs[..30])], 0);
    assert_eq!(engine(&profile(SNI, 0)).process(&udp(&packet, 443), at(0)).verdict, Verdict::Drop);
}

#[test]
fn a_hello_across_two_initials_needs_reassembly() {
    let hello = client_hello("example.com");
    let hs = &hello[5..];
    let first = craft::initial(&[9; 8], &[(0, &hs[..30])], 0);
    let second = craft::initial(&[9; 8], &[(30, &hs[30..])], 1);
    for (reassembly, expected) in [(0, Verdict::Accept), (4096, Verdict::Drop)] {
        let mut e = engine(&profile(SNI, reassembly));
        assert_eq!(e.process(&udp(&first, 443), at(0)).verdict, Verdict::Accept);
        assert_eq!(e.process(&udp(&second, 443), at(1)).verdict, expected, "reassembly {reassembly}");
    }
}
