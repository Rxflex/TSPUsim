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

/// The field study's bypasses, through the profile measured with them.
mod field {
    use super::{Exchange, fired, run};

    const DC: &str = "datacenter-2026.toml";

    fn untouched(x: &Exchange) -> bool {
        fired(&run(DC, x).0).is_empty()
    }

    fn hello(sni: &str) -> Exchange {
        Exchange {
            sni: sni.into(),
            server: [203, 0, 113, 200].into(),
            server_bytes: 4096,
            ..Exchange::default()
        }
    }

    #[test]
    fn a_split_hello_is_joined_unless_the_halves_arrive_out_of_order() {
        let split = Exchange { split: 100, post_quantum: true, ..hello("twitter.com") };
        assert_eq!(fired(&run(DC, &split).0), ["sni-block"]);
        let swapped = Exchange { out_of_order: true, ..split };
        assert!(untouched(&swapped));
    }

    #[test]
    fn two_tls_records_hide_the_name() {
        let x = Exchange { record_split: 40, ..hello("twitter.com") };
        assert!(untouched(&x));
    }

    #[test]
    fn records_are_joined_only_where_a_segment_ends_with_one() {
        let records = |cut: usize| Exchange { record_split: 40, split: cut, ..hello("twitter.com") };
        assert_eq!(fired(&run(DC, &records(45)).0), ["sni-block"], "each record in its own segment");
        assert!(untouched(&records(48)), "the segment ends inside the second record");
        let tiny = Exchange { record_split: 1, split: 6, ..hello("twitter.com") };
        assert!(untouched(&tiny), "a record too short to hold the handshake header");
        assert!(fired(&run("tspu-2022.toml", &records(45)).0).is_empty(), "no reassembly, no joining");
    }

    #[test]
    fn the_sni_list_stays_on_port_443() {
        let x = Exchange { port: 8443, ..hello("twitter.com") };
        assert!(untouched(&x));
    }

    #[test]
    fn ech_is_refused_only_with_cloudflares_outer_name() {
        let cf = |sni: &str, ech| Exchange { server: [203, 0, 113, 10].into(), ech, ..hello(sni) };
        assert_eq!(fired(&run(DC, &cf("cloudflare-ech.com", true)).0), ["ech"]);
        assert!(untouched(&cf("cloudflare-ech.com", false)));
        assert!(untouched(&cf("example.com", true)));
    }
}
