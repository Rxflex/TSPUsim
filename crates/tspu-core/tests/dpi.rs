//! What the DPI recognises, and the published ways it fails to.

mod support;

use support::{at, client_hello, engine, handshake, tcp, udp};
use tspu_core::Verdict;

const PROFILE: &str = r#"
[profile]
name = "test"
[network]
local = ["100.64.0.0/10"]
[[rule]]
id = "sni-i"
title = "SNI-I"
[rule.trigger]
kind = "sni"
domains = ["blocked.example"]
[rule.action]
kind = "rst-response"
hold_secs = 75
[[rule]]
id = "quic"
title = "QUIC"
[rule.trigger]
kind = "quic-v1"
[rule.action]
kind = "drop"
hold_secs = 420
"#;

fn rewritten(v: &Verdict) -> bool {
    matches!(v, Verdict::Replace(bytes) if bytes.len() == 40 && bytes[33] & 0x04 != 0)
}

#[test]
fn rewrites_server_replies_to_rst_after_a_blocked_sni() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    let hello = e.process(&tcp(true, "A", &client_hello("www.blocked.example"), 443), at(1));
    assert_eq!(hello.verdict, Verdict::Accept, "SNI-I lets the ClientHello itself through");
    let reply = e.process(&tcp(false, "A", &[0x16; 300], 443), at(2));
    assert!(rewritten(&reply.verdict), "server data must become a bare RST/ACK: {:?}", reply.verdict);
}

#[test]
fn misses_a_client_hello_split_across_two_segments() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    let hello = client_hello("blocked.example");
    e.process(&tcp(true, "A", &hello[..20], 443), at(1));
    e.process(&tcp(true, "A", &hello[20..], 443), at(1));
    assert_eq!(e.process(&tcp(false, "A", &[1; 300], 443), at(2)).verdict, Verdict::Accept);
}

#[test]
fn stops_inspecting_after_an_unknown_payload_over_100_bytes() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    e.process(&tcp(true, "A", &[0xAB; 101], 443), at(1));
    e.process(&tcp(true, "A", &client_hello("blocked.example"), 443), at(1));
    assert_eq!(e.process(&tcp(false, "A", &[1; 300], 443), at(2)).verdict, Verdict::Accept);
}

#[test]
fn keeps_inspecting_after_an_unknown_payload_of_100_bytes() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    e.process(&tcp(true, "A", &[0xAB; 100], 443), at(1));
    e.process(&tcp(true, "A", &client_hello("blocked.example"), 443), at(1));
    assert!(rewritten(&e.process(&tcp(false, "A", &[1; 300], 443), at(2)).verdict));
}

#[test]
fn ignores_flows_opened_by_the_remote_side() {
    let mut e = engine(PROFILE);
    e.process(&tcp(false, "S", &[], 443), at(0));
    e.process(&tcp(true, "SA", &[], 443), at(0));
    e.process(&tcp(true, "A", &client_hello("blocked.example"), 443), at(1));
    assert_eq!(e.process(&tcp(false, "A", &[1; 300], 443), at(2)).verdict, Verdict::Accept);
}

#[test]
fn forgets_the_block_after_its_idle_hold_time() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    e.process(&tcp(true, "A", &client_hello("blocked.example"), 443), at(1_000));
    assert_eq!(e.process(&tcp(false, "A", &[1; 10], 443), at(77_000)).verdict, Verdict::Accept);
}

#[test]
fn drops_quic_v1_initials_of_1001_bytes_and_more_only() {
    let mut initial = vec![0xC0, 0, 0, 0, 1];
    initial.resize(1000, 0);
    let mut e = engine(PROFILE);
    assert_eq!(e.process(&udp(&initial, 443), at(0)).verdict, Verdict::Accept);
    initial.push(0);
    let mut e = engine(PROFILE);
    assert_eq!(e.process(&udp(&initial, 443), at(0)).verdict, Verdict::Drop);
    initial[1..5].copy_from_slice(&[0xff, 0, 0, 0x1d]);
    let mut e = engine(PROFILE);
    assert_eq!(e.process(&udp(&initial, 443), at(0)).verdict, Verdict::Accept, "draft-29 is not matched");
}

#[test]
fn reads_a_split_client_hello_when_the_profile_reassembles() {
    let profile = PROFILE.replacen("[network]", "[inspection]\nreassembly_bytes = 16384\n[network]", 1);
    let mut e = engine(&profile);
    handshake(&mut e, 443);
    let hello = client_hello("blocked.example");
    e.process(&tcp(true, "A", &hello[..20], 443), at(1));
    e.process(&tcp(true, "A", &hello[20..], 443), at(1));
    assert!(rewritten(&e.process(&tcp(false, "A", &[1; 300], 443), at(2)).verdict));
}

#[test]
fn reassembles_a_client_hello_split_after_its_first_byte() {
    let profile = PROFILE.replacen("[network]", "[inspection]\nreassembly_bytes = 16384\n[network]", 1);
    let mut e = engine(&profile);
    handshake(&mut e, 443);
    let hello = client_hello("blocked.example");
    e.process(&tcp(true, "A", &hello[..1], 443), at(1));
    e.process(&tcp(true, "A", &hello[1..], 443), at(1));
    assert!(rewritten(&e.process(&tcp(false, "A", &[1; 300], 443), at(2)).verdict));
}

#[test]
fn lets_a_fake_first_hello_settle_the_flow_when_the_first_hello_decides() {
    for (decide, blocked) in [("any-hello", true), ("first-hello", false)] {
        let profile =
            PROFILE.replacen("[network]", &format!("[inspection]\ndecide_on = \"{decide}\"\n[network]"), 1);
        let mut e = engine(&profile);
        handshake(&mut e, 443);
        e.process(&tcp(true, "A", &client_hello("www.google.com"), 443), at(1));
        e.process(&tcp(true, "A", &client_hello("blocked.example"), 443), at(1));
        let reply = e.process(&tcp(false, "A", &[1; 300], 443), at(2)).verdict;
        assert_eq!(rewritten(&reply), blocked, "decide_on = {decide}");
    }
}
