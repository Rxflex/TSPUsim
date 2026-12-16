//! Address-based behaviours and rate enforcers.

mod support;

use support::{at, client_hello, engine, handshake, tcp};
use tspu_core::Verdict;

fn profile(trigger: &str, action: &str) -> String {
    format!(
        "[profile]\nname = \"t\"\n[network]\nlocal = [\"100.64.0.0/10\"]\n\
         [[rule]]\nid = \"r\"\ntitle = \"r\"\n[rule.trigger]\n{trigger}\n[rule.action]\n{action}\n"
    )
}

#[test]
fn freezes_the_server_side_after_the_packet_budget() {
    let p = profile(
        "kind = \"destination\"\nsubnets = [\"198.51.100.0/24\"]",
        "kind = \"freeze-after\"\npackets = 16",
    );
    let mut e = engine(&p);
    e.process(&tcp(true, "S", &[], 443), at(0));
    let passed =
        (0..20).filter(|_| e.process(&tcp(false, "A", &[1; 1000], 443), at(1)).verdict == Verdict::Accept);
    assert_eq!(passed.count(), 16);
    assert_eq!(
        e.process(&tcp(true, "A", &[2; 50], 443), at(2)).verdict,
        Verdict::Accept,
        "client keeps sending"
    );
}

#[test]
fn drops_connections_outside_the_whitelist_from_the_first_syn() {
    let p =
        profile("kind = \"outside\"\nsubnets = [\"198.51.100.0/25\"]", "kind = \"drop\"\nhold_secs = 420");
    let mut e = engine(&p);
    assert_eq!(
        e.process(&tcp(true, "S", &[], 443), at(0)).verdict,
        Verdict::Accept,
        "198.51.100.7 is listed"
    );
    let p = profile("kind = \"outside\"\nsubnets = [\"192.0.2.0/24\"]", "kind = \"drop\"\nhold_secs = 420");
    let mut e = engine(&p);
    assert_eq!(e.process(&tcp(true, "S", &[], 443), at(0)).verdict, Verdict::Drop);
}

#[test]
fn polices_a_throttled_flow_to_its_byte_rate() {
    let sni = "kind = \"sni\"\ndomains = [\"slow.example\"]";
    let p = profile(sni, "kind = \"throttle\"\nrate_bytes = 1000\nburst_bytes = 1000\nhold_secs = 600");
    let mut e = engine(&p);
    handshake(&mut e, 443);
    e.process(&tcp(true, "A", &client_hello("slow.example"), 443), at(0));
    // 10 packets of 540 bytes over 0.9 s: a 1000-byte bucket plus 900 bytes
    // of refill pays for three of them.
    let passed = (0..10u64)
        .filter(|i| e.process(&tcp(false, "A", &[1; 500], 443), at(i * 100)).verdict == Verdict::Accept)
        .count();
    assert_eq!(passed, 3);
}

#[test]
fn rejects_a_rule_citing_an_unknown_reference() {
    let p = profile("kind = \"quic-v1\"", "kind = \"drop\"\nhold_secs = 1")
        .replace("title = \"r\"", "title = \"r\"\nreference = \"nope\"");
    assert!(tspu_core::Policy::from_toml(&p).is_err());
}

#[test]
fn ships_profiles_that_load() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../profiles");
    for dir in [root.clone(), root.join("base")] {
        for entry in std::fs::read_dir(dir).expect("profiles directory exists") {
            let path = entry.expect("readable entry").path();
            if path.extension().is_some_and(|e| e == "toml") {
                tspu_core::Policy::load(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            }
        }
    }
}
