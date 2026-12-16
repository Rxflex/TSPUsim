//! Stateful behaviour from the December 2026 field study
//! (docs/field-study): per-port flags, who opened a flow, ECH and how far
//! into a flow the box looks.

mod support;

use support::{CLIENT, SERVER, at, client_hello_with, engine, segment};
use tspu_core::{Engine, EventKind, Verdict};

const MEASURED: &str = include_str!("../../../profiles/datacenter-2026.toml");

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

/// Opens a flow from `from` to `to` at `secs` and sends `payload` on it.
fn flow(e: &mut Engine, from: ([u8; 4], u16), to: ([u8; 4], u16), secs: u64, payload: &[u8]) -> Verdict {
    let t = at(secs * 1000);
    for (a, b, flags) in [(from, to, "S"), (to, from, "SA"), (from, to, "A")] {
        assert_eq!(e.process(&segment(a, b, flags, &[]), t).verdict, Verdict::Accept);
    }
    e.process(&segment(from, to, "A", payload), t).verdict
}

fn random_flows(e: &mut Engine, port: u16, times: &[u64]) -> Vec<Verdict> {
    let mut cport = 41000;
    times
        .iter()
        .map(|&secs| {
            cport += 1;
            flow(e, (CLIENT, cport), (SERVER, port), secs, &noise(400))
        })
        .collect()
}

#[test]
fn random_payloads_flag_a_server_port_after_two_flows() {
    let mut e = engine(MEASURED);
    let got = random_flows(&mut e, 9000, &[0, 1, 2, 3]);
    assert_eq!(got, [Verdict::Accept, Verdict::Accept, Verdict::Drop, Verdict::Drop]);
    let other = flow(&mut e, (CLIENT, 42000), (SERVER, 9001), 3, &noise(400));
    assert_eq!(other, Verdict::Accept, "the flag belongs to one port");
    let get = flow(&mut e, (CLIENT, 42001), (SERVER, 9000), 4, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    assert_eq!(get, Verdict::Accept, "only random payloads are refused");
}

#[test]
fn the_port_flag_holds_for_a_while_and_then_clears() {
    let mut e = engine(MEASURED);
    let got = random_flows(&mut e, 9000, &[0, 1, 2, 30, 120]);
    assert_eq!(got[3], Verdict::Drop, "still flagged 28 s later");
    assert_eq!(got[4], Verdict::Accept, "cleared after the hold");
}

#[test]
fn spaced_out_random_flows_are_never_flagged() {
    let mut e = engine(MEASURED);
    assert!(random_flows(&mut e, 9000, &[0, 20, 40, 60]).iter().all(|v| *v == Verdict::Accept));
}

#[test]
fn random_payloads_are_counted_on_flows_opened_from_outside() {
    let mut e = engine(MEASURED);
    let got: Vec<_> =
        (0..3).map(|i| flow(&mut e, (SERVER, 50000 + i), (CLIENT, 22), u64::from(i), &noise(400))).collect();
    assert_eq!(got, [Verdict::Accept, Verdict::Accept, Verdict::Drop]);
}

#[test]
fn flows_opened_from_outside_are_not_frozen() {
    let mut e = engine(MEASURED);
    let (local, remote) = ((CLIENT, 8080), (SERVER, 50000));
    assert_eq!(flow(&mut e, remote, local, 0, b"ping"), Verdict::Accept);
    for i in 0..40 {
        let (a, b) = if i % 2 == 0 { (local, remote) } else { (remote, local) };
        assert_eq!(e.process(&segment(a, b, "A", b"data"), at(i)).verdict, Verdict::Accept);
    }
}

#[test]
fn only_the_first_http_request_of_a_flow_is_checked() {
    let request = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
    let (c, s) = ((CLIENT, 43000), ([203, 0, 113, 200], 80));
    let mut e = engine(MEASURED);
    assert_eq!(flow(&mut e, c, s, 0, &request("example.com")), Verdict::Accept);
    assert_eq!(e.process(&segment(c, s, "A", &request("twitter.com")), at(1)).verdict, Verdict::Accept);
    let mut e = engine(MEASURED);
    assert_eq!(flow(&mut e, c, s, 0, &request("twitter.com")), Verdict::Drop);
}

#[test]
fn ech_with_a_listed_outer_name_is_dropped_and_a_plain_hello_is_not() {
    let (c, s) = ((CLIENT, 44000), ([203, 0, 113, 10], 443));
    let fired = |extra: &[u16]| {
        let mut e = engine(MEASURED);
        flow(&mut e, c, s, 0, &[]);
        let raw = segment(c, s, "A", &client_hello_with("cloudflare-ech.com", extra));
        e.process(&raw, at(1)).events.iter().any(|ev| ev.kind == EventKind::Triggered)
    };
    assert!(fired(&[0xfe0d]));
    assert!(!fired(&[]));
}
