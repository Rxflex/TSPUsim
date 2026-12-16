//! Rule hours, the box's clock, and profiles that extend a base.

mod support;

use std::time::Duration;
use support::{engine, udp};
use tspu_core::clock::{LocalTime, StartTime, UtcOffset, Weekday, Window};
use tspu_core::{EventKind, Policy, Verdict};

/// Wednesday 16 December 2026, 03:58 UTC: 10:58 in Novosibirsk.
const WED_0358_UTC: u64 = 1_797_393_480;
const NSK: &str = "+07:00";

fn local(unix: u64) -> LocalTime {
    LocalTime::at(Duration::from_secs(unix), NSK.parse().unwrap())
}

#[test]
fn local_time_follows_the_offset() {
    let t = local(WED_0358_UTC);
    assert_eq!((t.minute, t.weekday), (10 * 60 + 58, Weekday::Wed));
    let moscow = LocalTime::at(Duration::from_secs(WED_0358_UTC), UtcOffset::MOSCOW);
    assert_eq!(moscow.minute, 6 * 60 + 58);
    assert!("+15:00".parse::<UtcOffset>().is_err());
}

#[test]
fn a_window_past_midnight_belongs_to_the_day_it_starts() {
    let w: Window = "22:00-06:00".parse().unwrap();
    let sat_0100 = LocalTime { minute: 60, weekday: Weekday::Sat };
    assert!(w.covers(sat_0100, &[Weekday::Fri]));
    assert!(!w.covers(sat_0100, &[Weekday::Sat]));
    assert!(!w.covers(LocalTime { minute: 12 * 60, weekday: Weekday::Fri }, &[]));
    assert!("08:00-08:00".parse::<Window>().is_err());
}

#[test]
fn a_start_time_moves_the_clock() {
    let unix = "sat 23:58"
        .parse::<StartTime>()
        .unwrap()
        .unix(Duration::from_secs(WED_0358_UTC), NSK.parse().unwrap());
    let t = LocalTime::at(unix, NSK.parse().unwrap());
    assert_eq!((t.minute, t.weekday), (23 * 60 + 58, Weekday::Sat));
}

const WHITELIST: &str = r#"
[profile]
name = "t"
[network]
local = ["100.64.0.0/10"]
[device]
utc_offset = "+07:00"
[[rule]]
id = "whitelist"
title = "whitelist"
active = ["11:00-01:00"]
[rule.trigger]
kind = "outside"
subnets = ["203.0.113.0/24"]
[rule.action]
kind = "drop"
hold_secs = 420
"#;

#[test]
fn whitelist_hours_catch_a_running_flow_and_let_it_go() {
    let mut e = engine(WHITELIST);
    e.set_clock(Duration::from_secs(WED_0358_UTC));
    let mins = |m: u64| Duration::from_secs(m * 60);
    let send = |e: &mut tspu_core::Engine, m: u64| e.process(&udp(b"ping", 5000), mins(m));
    assert_eq!(send(&mut e, 0).verdict, Verdict::Accept, "10:58: whitelist is off");
    let on = send(&mut e, 3);
    assert_eq!(on.verdict, Verdict::Drop, "11:01: the running flow is caught");
    assert!(on.events.iter().any(|ev| ev.kind == EventKind::Triggered));
    for m in (5..=840).step_by(5) {
        assert_eq!(send(&mut e, m).verdict, Verdict::Drop, "minute {m}");
    }
    let off = send(&mut e, 843);
    assert_eq!(off.verdict, Verdict::Accept, "01:01: the rule is off");
    assert!(off.events.iter().any(|ev| ev.kind == EventKind::Lifted));
}

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("tspusim-{name}-{}", std::process::id()));
    std::fs::create_dir_all(d.join("base")).unwrap();
    d
}

#[test]
fn a_profile_extends_a_base_and_overrides_by_rule_id() {
    let d = dir("extends");
    std::fs::write(d.join("base/b.toml"), WHITELIST.replace("active = [\"11:00-01:00\"]\n", "")).unwrap();
    std::fs::write(
        d.join("child.toml"),
        "[profile]\nname = \"child\"\nextends = \"base/b.toml\"\nregion = \"r\"\n\
         [device]\nutc_offset = \"+03:00\"\n[[rule]]\nid = \"whitelist\"\nactive = [\"09:00-18:00\"]\n",
    )
    .unwrap();
    let p = Policy::load(&d.join("child.toml")).unwrap();
    assert_eq!(p.info.name, "child");
    assert_eq!(p.device.utc_offset, UtcOffset::MOSCOW);
    assert_eq!(p.rules.len(), 1);
    assert_eq!(p.rules[0].title, "whitelist");
    assert_eq!(p.rules[0].active.len(), 1);
    std::fs::write(
        d.join("drop.toml"),
        "[profile]\nname = \"d\"\nextends = \"base/b.toml\"\nwithout = [\"whitelist\"]\n",
    )
    .unwrap();
    assert!(Policy::load(&d.join("drop.toml")).unwrap().rules.is_empty());
    std::fs::write(d.join("loop.toml"), "[profile]\nname = \"l\"\nextends = \"loop.toml\"\n").unwrap();
    assert!(Policy::load(&d.join("loop.toml")).is_err());
    assert!(Policy::from_toml(&std::fs::read_to_string(d.join("child.toml")).unwrap()).is_err());
    std::fs::remove_dir_all(d).unwrap();
}
