//! Upload shaping: a rule fired by a sustained rate, policing one direction.

mod support;

use support::{at, engine, handshake, tcp};
use tspu_core::{Engine, EventKind, Verdict};

const PROFILE: &str = r#"
[profile]
name = "t"
[network]
local = ["100.64.0.0/10"]
[[rule]]
id = "up"
title = "upload shaping"
[rule.trigger]
kind = "sustained-rate"
direction = "upload"
rate_bytes = 8000
window_secs = 5
[rule.action]
kind = "throttle"
direction = "upload"
rate_bytes = 2000
burst_bytes = 2000
hold_secs = 60
"#;

/// Sends ten 1000-byte segments in second `sec`, from the client when
/// `upload` is true; returns how many were dropped.
fn second(e: &mut Engine, sec: u64, upload: bool) -> usize {
    let data = [0u8; 1000];
    (0..10)
        .filter(|i| {
            e.process(&tcp(upload, "A", &data, 443), at(sec * 1000 + i * 100)).verdict == Verdict::Drop
        })
        .count()
}

fn fired(e: &mut Engine, sec: u64, upload: bool) -> bool {
    let d = e.process(&tcp(upload, "A", &[0u8; 1000], 443), at(sec * 1000));
    d.events.iter().any(|ev| ev.kind == EventKind::Triggered)
}

#[test]
fn a_sustained_upload_is_shaped_and_downloads_are_not() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    assert_eq!((1..=4).map(|s| second(&mut e, s, true)).sum::<usize>(), 0);
    assert!(!fired(&mut e, 5, true), "four full seconds are not five");
    second(&mut e, 5, true);
    assert!(fired(&mut e, 6, true), "the fifth full second fires the rule");
    let dropped = second(&mut e, 7, true);
    assert!(dropped >= 7, "only about 2000 B/s of upload pass, dropped {dropped}");
    assert_eq!(second(&mut e, 8, false), 0, "downloads keep full speed");
}

#[test]
fn a_dip_breaks_the_streak() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    for s in 1..=4 {
        second(&mut e, s, true);
    }
    e.process(&tcp(true, "A", &[0u8; 100], 443), at(5000));
    for s in 6..=9 {
        second(&mut e, s, true);
    }
    assert!(!fired(&mut e, 10, true));
}

#[test]
fn a_heavy_download_does_not_fire_an_upload_rule() {
    let mut e = engine(PROFILE);
    handshake(&mut e, 443);
    for s in 1..=10 {
        assert_eq!(second(&mut e, s, false), 0);
    }
    assert!(!fired(&mut e, 11, false));
}

#[test]
fn a_zero_window_is_rejected() {
    let bad = PROFILE.replace("window_secs = 5", "window_secs = 0");
    assert!(tspu_core::Policy::from_toml(&bad).is_err());
}
