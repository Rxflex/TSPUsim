//! Crafted exchanges, as the playground sends them, through shipped profiles.

use std::path::Path;
use tspu_core::craft::{self, Carrier, Exchange};
use tspu_core::engine::Replay;
use tspu_core::{Engine, EventKind, Policy, Verdict};

fn run(profile: &str, x: &Exchange) -> (Vec<tspu_core::Event>, usize) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles").join(profile);
    let mut replay = Replay::new(Engine::new(Policy::load(&path).unwrap()));
    let mut events = Vec::new();
    let mut dropped = 0;
    for p in craft::build(x) {
        let step = replay.packet(&p.raw, p.at);
        dropped += step.settled.iter().filter(|r| r.verdict == Verdict::Drop).count();
        events.extend(step.events);
    }
    (events, dropped)
}

fn fired(events: &[tspu_core::Event]) -> Vec<&str> {
    events.iter().filter(|e| e.kind == EventKind::Triggered).filter_map(|e| e.rule.as_deref()).collect()
}

#[test]
fn a_crafted_hello_is_read_and_blocked() {
    let x = Exchange { sni: "twitter.com".into(), ..Exchange::default() };
    let (events, _) = run("tspu-2022.toml", &x);
    assert_eq!(fired(&events), ["sni-i"]);
    assert!(events.iter().any(|e| e.message.contains("SNI `twitter.com`") && e.message.contains("JA4 t13d")));
    let (events, _) = run("tspu-2022.toml", &Exchange::default());
    assert_eq!(fired(&events), Vec::<&str>::new());
}

#[test]
fn a_split_post_quantum_hello_needs_reassembly() {
    let x = Exchange { sni: "instagram.com".into(), post_quantum: true, split: 100, ..Exchange::default() };
    assert!(fired(&run("tspu-2022.toml", &x).0).is_empty(), "no reassembly: the SNI is never read");
    assert!(fired(&run("community-2026.toml", &x).0).contains(&"sni-block"), "reassembly reads it");
}

#[test]
fn a_quic_hello_over_two_initials_is_read_with_reassembly() {
    let x =
        Exchange { sni: "x.com".into(), carrier: Carrier::Quic, post_quantum: true, ..Exchange::default() };
    let (events, dropped) = run("community-2026.toml", &x);
    assert!(fired(&events).contains(&"quic-sni"));
    assert!(dropped > 0);
}

#[test]
fn a_decoy_first_hello_decides_the_flow() {
    let x = Exchange {
        sni: "x.com".into(),
        carrier: Carrier::Quic,
        fake_sni: "www.google.com".into(),
        server_bytes: 4096,
        ..Exchange::default()
    };
    assert!(!fired(&run("community-2026.toml", &x).0).contains(&"quic-sni"));
}
