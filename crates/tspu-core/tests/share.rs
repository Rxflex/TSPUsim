//! Rules limited to a share of flows, to ports and to a transport.

mod support;

use etherparse::PacketBuilder;
use support::{CLIENT, SERVER, at, client_hello, engine, udp};
use tspu_core::{EventKind, Verdict};

fn profile(scope: &str, trigger: &str) -> String {
    format!(
        "[profile]\nname = \"t\"\n[network]\nlocal = [\"100.64.0.0/10\"]\n\
         [[rule]]\nid = \"r\"\ntitle = \"r\"\n{scope}\n[rule.trigger]\n{trigger}\n\
         [rule.action]\nkind = \"drop\"\nhold_secs = 60\n"
    )
}

const HELLO: &str = "kind = \"client-hello\"";

fn segment(sport: u16, dport: u16, syn: bool, payload: &[u8]) -> Vec<u8> {
    let b = PacketBuilder::ipv4(CLIENT, SERVER, 64).tcp(sport, dport, 1, 65535);
    let b = if syn { b.syn() } else { b.ack(1) };
    let mut out = Vec::new();
    b.write(&mut out, payload).unwrap();
    out
}

/// Opens a flow from `sport` and returns the verdict on its ClientHello.
fn hello(e: &mut tspu_core::Engine, sport: u16, dport: u16) -> Verdict {
    e.process(&segment(sport, dport, true, &[]), at(0));
    e.process(&segment(sport, dport, false, &client_hello("example.org")), at(1)).verdict
}

#[test]
fn a_share_acts_on_about_that_many_flows() {
    let mut e = engine(&profile("share = 0.3", HELLO));
    let blocked = (0..1000).filter(|i| hello(&mut e, 20_000 + i, 443) == Verdict::Drop).count();
    assert!((250..=350).contains(&blocked), "{blocked} of 1000");
}

#[test]
fn a_sticky_draw_holds_for_the_address_pair() {
    for seed in 1..=4 {
        let p = profile("share = 0.5\nsticky_secs = 3600", HELLO)
            .replace("[[rule]]", &format!("[device]\nseed = {seed}\n[[rule]]"));
        let mut e = engine(&p);
        let first = hello(&mut e, 30_000, 443);
        assert!((1..20).all(|i| hello(&mut e, 30_000 + i, 443) == first), "seed {seed}");
    }
}

#[test]
fn a_spared_flow_is_explained() {
    let mut e = engine(&profile("share = 0.01", HELLO));
    e.process(&segment(40_000, 443, true, &[]), at(0));
    let d = e.process(&segment(40_000, 443, false, &client_hello("example.org")), at(1));
    assert_eq!(d.verdict, Verdict::Accept);
    assert!(d.events.iter().any(|ev| ev.kind == EventKind::Spared));
}

#[test]
fn ports_and_transport_scope_a_rule() {
    let mut e = engine(&profile("ports = [443]\ntransport = \"tcp\"", HELLO));
    assert_eq!(hello(&mut e, 41_000, 8443), Verdict::Accept);
    assert_eq!(hello(&mut e, 41_001, 443), Verdict::Drop);
    let udp_443 = profile(
        "ports = [443]\ntransport = \"udp\"",
        "kind = \"destination\"\nsubnets = [\"198.51.100.0/24\"]",
    );
    let mut e = engine(&udp_443);
    assert_eq!(e.process(&udp(b"x", 443), at(0)).verdict, Verdict::Drop);
    assert_eq!(e.process(&udp(b"x", 8443), at(0)).verdict, Verdict::Accept);
    assert_eq!(hello(&mut e, 41_002, 443), Verdict::Accept);
}

#[test]
fn a_share_outside_zero_to_one_is_rejected() {
    assert!(tspu_core::Policy::from_toml(&profile("share = 0.0", HELLO)).is_err());
    assert!(tspu_core::Policy::from_toml(&profile("share = 1.5", HELLO)).is_err());
}
