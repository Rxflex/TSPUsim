//! 2026 triggers: handshake signatures, fully encrypted payloads, handshake
//! bursts and SNI allow lists.

mod support;

use etherparse::PacketBuilder;
use support::{CLIENT, SERVER, at, client_hello, engine, handshake, tcp, udp};
use tspu_core::{Engine, EventKind, Verdict};

const PROFILE: &str = r#"
[profile]
name = "t"
[network]
local = ["100.64.0.0/10"]
[[rule]]
id = "vpn"
title = "VPN handshake"
[rule.trigger]
kind = "protocol"
protocols = ["wireguard", "openvpn", "fully-encrypted"]
min_len = 100
[rule.action]
kind = "drop"
hold_secs = 60
[[rule]]
id = "burst"
title = "parallel handshakes"
transport = "tcp"
[rule.trigger]
kind = "hello-burst"
count = 4
window_secs = 60
[rule.action]
kind = "drop"
hold_secs = 120
[rule.ban]
secs = 120
transport = "tcp"
"#;

const ALLOW: &str = r#"
[profile]
name = "t"
[network]
local = ["100.64.0.0/10"]
[[rule]]
id = "allow"
title = "SNI allow list"
[rule.trigger]
kind = "sni-outside"
domains = ["ok.ru"]
[rule.action]
kind = "freeze-after"
bytes = 16000
"#;

fn noise(len: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_be_bytes()[0]
        })
        .collect()
}

fn triggered(e: &mut Engine, raw: &[u8], ms: u64) -> bool {
    e.process(raw, at(ms)).events.iter().any(|ev| ev.kind == EventKind::Triggered)
}

#[test]
fn a_wireguard_initiation_matches_and_a_changed_header_still_looks_random() {
    let mut hello = vec![1, 0, 0, 0];
    hello.extend(noise(144));
    assert_eq!(engine(PROFILE).process(&udp(&hello, 51820), at(0)).verdict, Verdict::Drop);
    hello[1..4].copy_from_slice(&[0x5a, 0xc3, 0x91]);
    let d = engine(PROFILE).process(&udp(&hello, 51820), at(0));
    let fired = d.events.iter().find(|ev| ev.kind == EventKind::Triggered).expect("still caught");
    assert!(
        fired.message.contains("fully encrypted"),
        "a changed header escapes the signature, not the entropy check"
    );
}

#[test]
fn only_the_first_random_payload_counts_and_a_printable_prefix_exempts_it() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 8388);
    assert!(triggered(&mut e, &tcp(true, "A", &noise(400), 8388), 1), "Shadowsocks-like first payload");
    let mut e = engine(PROFILE);
    handshake(&mut e, 8388);
    let mut prefixed = b"POST / HTTP/1.1\r\n".to_vec();
    prefixed.extend(noise(400));
    assert!(!triggered(&mut e, &tcp(true, "A", &prefixed, 8388), 1));
    assert!(!triggered(&mut e, &tcp(true, "A", &noise(400), 8388), 2), "later payloads are not judged");
}

fn hello_from(e: &mut Engine, cport: u16, ms: u64) -> Verdict {
    let mut syn = Vec::new();
    PacketBuilder::ipv4(CLIENT, SERVER, 64)
        .tcp(cport, 443, 1, 65535)
        .syn()
        .write(&mut syn, &[])
        .expect("valid");
    e.process(&syn, at(ms));
    let mut out = Vec::new();
    let b = PacketBuilder::ipv4(CLIENT, SERVER, 64).tcp(cport, 443, 2, 65535).ack(1);
    b.write(&mut out, &client_hello("vpn.example.ru")).expect("valid");
    e.process(&out, at(ms + 1)).verdict
}

#[test]
fn the_fourth_parallel_handshake_freezes_the_server_for_a_while() {
    let mut e = engine(PROFILE);
    for (i, port) in (41000..41003).enumerate() {
        assert_eq!(hello_from(&mut e, port, i as u64 * 100), Verdict::Accept);
    }
    assert_eq!(hello_from(&mut e, 41003, 300), Verdict::Drop, "the fourth hello fires the rule");
    assert_eq!(hello_from(&mut e, 41004, 5_000), Verdict::Drop, "new connections are cut too");
    assert_eq!(hello_from(&mut e, 41005, 200_000), Verdict::Accept, "the freeze ends after 120 s");
}

#[test]
fn an_sni_outside_the_allow_list_freezes_and_a_listed_one_passes() {
    let mut e = engine(ALLOW);
    handshake(&mut e, 443);
    assert!(triggered(&mut e, &tcp(true, "A", &client_hello("example.org"), 443), 1));
    let mut e = engine(ALLOW);
    handshake(&mut e, 443);
    assert!(!triggered(&mut e, &tcp(true, "A", &client_hello("m.ok.ru"), 443), 1));
}

#[test]
fn a_rule_scoped_to_other_networks_leaves_the_flow_alone() {
    let scoped = ALLOW
        .replace("title = \"SNI allow list\"", "title = \"SNI allow list\"\nremote = [\"203.0.113.0/24\"]");
    let mut e = engine(&scoped);
    handshake(&mut e, 443);
    assert!(!triggered(&mut e, &tcp(true, "A", &client_hello("example.org"), 443), 1));
}
