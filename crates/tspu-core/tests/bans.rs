//! The ban list: a rule that fires bans the server for later flows.

mod support;

use etherparse::PacketBuilder;
use support::{CLIENT, at, client_hello, engine};
use tspu_core::{Engine, EventKind, Verdict};

const PROFILE: &str = r#"
[profile]
name = "t"
[network]
local = ["100.64.0.0/10"]
[[rule]]
id = "flag"
title = "flagged SNI"
[rule.trigger]
kind = "sni"
domains = ["vpn.example"]
[rule.action]
kind = "rst-response"
hold_secs = 60
[rule.ban]
after_secs = 600
secs = 86400
transport = "tcp"
allow_icmp = true
widen_after = 2
"#;

fn server(last: u8) -> [u8; 4] {
    [198, 51, 100, last]
}

fn tcp(to: [u8; 4], cport: u16, syn: bool, payload: &[u8]) -> Vec<u8> {
    let b = PacketBuilder::ipv4(CLIENT, to, 64).tcp(cport, 443, 1000, 65535);
    let b = if syn { b.syn() } else { b.ack(1) };
    let mut out = Vec::new();
    b.write(&mut out, payload).expect("valid packet");
    out
}

fn verdict(e: &mut Engine, raw: &[u8], secs: u64) -> Verdict {
    e.process(raw, at(secs * 1000)).verdict
}

/// Opens a connection to `to` and sends a ClientHello for `sni`.
fn visit(e: &mut Engine, to: [u8; 4], cport: u16, sni: &str, secs: u64) -> bool {
    let banned = verdict(e, &tcp(to, cport, true, &[]), secs) == Verdict::Drop;
    let d = e.process(&tcp(to, cport, false, &client_hello(sni)), at(secs * 1000));
    banned || d.events.iter().any(|ev| ev.kind == EventKind::Banned)
}

#[test]
fn a_flagged_server_is_banned_later_for_tcp_only() {
    let mut e = engine(PROFILE);
    visit(&mut e, server(7), 40000, "vpn.example", 0);
    assert!(!visit(&mut e, server(7), 40001, "example.org", 300), "the ban takes effect after 600 s");
    assert_eq!(verdict(&mut e, &tcp(server(7), 40002, true, &[]), 700), Verdict::Drop);
    let mut udp = Vec::new();
    PacketBuilder::ipv4(CLIENT, server(7), 64).udp(40003, 443).write(&mut udp, &[1; 1200]).expect("valid");
    assert_eq!(verdict(&mut e, &udp, 700), Verdict::Accept, "UDP still passes");
    let mut ping = Vec::new();
    PacketBuilder::ipv4(CLIENT, server(7), 64)
        .icmpv4_echo_request(1, 1)
        .write(&mut ping, &[])
        .expect("valid");
    assert_eq!(verdict(&mut e, &ping, 700), Verdict::Accept, "pings still answer");
}

#[test]
fn enough_banned_neighbours_widen_the_ban() {
    let mut e = engine(PROFILE);
    visit(&mut e, server(7), 40000, "vpn.example", 0);
    assert!(!visit(&mut e, server(9), 40001, "example.org", 700), "one ban is not enough to widen");
    visit(&mut e, server(8), 40002, "vpn.example", 800);
    assert_eq!(verdict(&mut e, &tcp(server(9), 40003, true, &[]), 1500), Verdict::Drop, "the /24 is banned");
}

#[test]
fn a_ban_runs_out() {
    let mut e = engine(PROFILE);
    visit(&mut e, server(7), 40000, "vpn.example", 0);
    assert_eq!(verdict(&mut e, &tcp(server(7), 40001, true, &[]), 700), Verdict::Drop);
    let sweep = e.sweep(at(87_000 * 1000));
    assert!(sweep.events.iter().any(|ev| ev.kind == EventKind::Banned && ev.message.contains("ran out")));
    assert_eq!(verdict(&mut e, &tcp(server(7), 40002, true, &[]), 87_001), Verdict::Accept);
}
