//! Behaviour calibrated on the December 2026 datacenter measurements
//! (docs/field-study).

mod support;

use support::{at, client_hello, engine, handshake, tcp};
use tspu_core::{Engine, EventKind, Verdict};

const MEASURED: &str = include_str!("../../../profiles/datacenter-2026.toml");

const RULES: &str = r#"
[profile]
name = "t"
[network]
local = ["100.64.0.0/10"]
[[rule]]
id = "bad-handshake"
title = "broken handshake"
[rule.trigger]
kind = "protocol"
protocols = ["bad-handshake", "fully-encrypted"]
min_len = 100
[rule.action]
kind = "drop"
hold_secs = 60
[[rule]]
id = "data-ban"
title = "no data"
[rule.trigger]
kind = "destination"
subnets = ["198.51.100.7/32"]
ports = [22]
[rule.action]
kind = "drop-payload"
hold_secs = 60
"#;

fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_be_bytes()[0]
        })
        .collect()
}

fn first_payload(profile: &str, prefix: &[u8], port: u16) -> Verdict {
    let mut e = engine(profile);
    handshake(&mut e, port);
    let mut payload = prefix.to_vec();
    payload.extend(noise(400));
    e.process(&tcp(true, "A", &payload, port), at(1)).verdict
}

fn triggered(e: &mut Engine, raw: &[u8]) -> bool {
    e.process(raw, at(1)).events.iter().any(|ev| ev.kind == EventKind::Triggered)
}

#[test]
fn a_handshake_header_over_garbage_drops_and_application_data_passes() {
    assert_eq!(first_payload(RULES, &[0x16, 3, 1, 1, 0x90], 80), Verdict::Drop);
    assert_eq!(first_payload(RULES, &[0x17, 3, 3, 1, 0x90], 80), Verdict::Accept);
}

#[test]
fn a_short_printable_prefix_does_not_exempt_random_bytes_but_a_request_line_does() {
    assert_eq!(first_payload(RULES, b"abcdef", 80), Verdict::Drop);
    assert_eq!(first_payload(RULES, b"GET / HTTP/1.1\r\n", 80), Verdict::Accept);
}

#[test]
fn a_data_ban_lets_the_handshake_through_and_drops_the_data() {
    let mut e = engine(RULES);
    handshake(&mut e, 22);
    assert_eq!(e.process(&tcp(true, "A", b"SSH-2.0-OpenSSH_9.9\r\n", 22), at(1)).verdict, Verdict::Drop);
    assert_eq!(e.process(&tcp(true, "A", &[], 22), at(2)).verdict, Verdict::Accept, "bare ACKs pass");
}

#[test]
fn the_measured_profile_drops_listed_names_by_suffix_only() {
    let mut e = engine(MEASURED);
    handshake(&mut e, 443);
    assert!(triggered(&mut e, &tcp(true, "A", &client_hello("api.twitter.com"), 443)));
    let mut e = engine(MEASURED);
    handshake(&mut e, 443);
    assert!(!triggered(&mut e, &tcp(true, "A", &client_hello("wwwtwitter.com"), 443)));
}

#[test]
fn the_freeze_counts_data_packets_both_ways_and_then_silences_the_flow() {
    let mut e = engine(MEASURED);
    handshake(&mut e, 8080);
    for i in 0..12 {
        assert_eq!(e.process(&tcp(true, "A", b"ping", 8080), at(i)).verdict, Verdict::Accept);
        assert_eq!(e.process(&tcp(false, "A", b"pong", 8080), at(i)).verdict, Verdict::Accept);
    }
    assert_eq!(e.process(&tcp(true, "A", b"ping", 8080), at(20)).verdict, Verdict::Accept, "the 25th");
    assert_eq!(e.process(&tcp(false, "A", b"pong", 8080), at(21)).verdict, Verdict::Drop);
    assert_eq!(
        e.process(&tcp(true, "A", b"ping", 8080), at(22)).verdict,
        Verdict::Drop,
        "uploads freeze too"
    );
}

fn pong_after_hello(name: &str) -> Verdict {
    let mut e = engine(MEASURED);
    handshake(&mut e, 8443);
    assert_eq!(e.process(&tcp(true, "A", &client_hello(name), 8443), at(1)).verdict, Verdict::Accept);
    for i in 0..30 {
        e.process(&tcp(false, "A", b"pong", 8443), at(2 + i));
    }
    e.process(&tcp(false, "A", b"pong", 8443), at(40)).verdict
}

#[test]
fn names_on_the_spare_list_lift_the_freeze_but_only_as_sent() {
    assert_eq!(pong_after_hello("www.samsung.com"), Verdict::Accept);
    assert_eq!(pong_after_hello("img.samsung.com"), Verdict::Accept);
    assert_eq!(pong_after_hello("WWW.SAMSUNG.COM"), Verdict::Drop, "the spare list is case-sensitive");
    assert_eq!(pong_after_hello("vpn.example.net"), Verdict::Drop, "a server's own name stays frozen");
}
