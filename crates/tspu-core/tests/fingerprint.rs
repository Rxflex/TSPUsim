//! JA3/JA4 of real ClientHello messages, checked against Wireshark 4.2, and the
//! `tls-fingerprint` trigger.

mod support;

use support::{at, client_hello, engine, handshake, tcp};
use tspu_core::Verdict;
use tspu_core::inspect::{ClientHello, Fingerprint};

fn hex(text: &str) -> Vec<u8> {
    let text = text.trim();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// Fingerprint of a TLS record captured from curl in the lab.
fn of(record: &str) -> Fingerprint {
    Fingerprint::of(&ClientHello::parse(&hex(record)[5..]).expect("valid ClientHello"), false)
}

#[test]
fn matches_wireshark_on_curl_tls13() {
    let fp = of(include_str!("data/curl-hello-example.org.hex"));
    assert_eq!(fp.ja4, "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6");
    assert_eq!(fp.ja3, "0149f47eabf9a20d0893e2a44e5a6323");
}

#[test]
fn matches_wireshark_on_curl_tls12() {
    let fp = of(include_str!("data/curl-hello-a.example.hex"));
    assert_eq!(fp.ja4, "t12d2807h1_d943125447b4_a44c6288192a");
    assert_eq!(fp.ja3, "87b9bfc7da97115ed2276737b09f8d74");
}

fn profile(trigger: &str) -> String {
    format!(
        "[profile]\nname = \"t\"\n[network]\nlocal = [\"100.64.0.0/10\"]\n\
         [[rule]]\nid = \"r\"\ntitle = \"r\"\n[rule.trigger]\nkind = \"tls-fingerprint\"\n{trigger}\n\
         [rule.action]\nkind = \"drop\"\nhold_secs = 60\n"
    )
}

#[test]
fn blocks_by_fingerprint_whatever_the_sni() {
    let curl = hex(include_str!("data/curl-hello-example.org.hex"));
    for (trigger, expected) in [
        ("ja4 = [\"t13d3112h2_e8f1e7e78f70_b26ce05bbdd6\"]", Verdict::Drop),
        ("ja4 = [\"t13d3112h2_e8f1e7e78f70_*\"]", Verdict::Drop),
        ("ja3 = [\"0149f47eabf9a20d0893e2a44e5a6323\"]", Verdict::Drop),
        ("ja4 = [\"t13d1516h2_8daaf6152771_*\"]", Verdict::Accept),
    ] {
        let mut e = engine(&profile(trigger));
        handshake(&mut e, 443);
        assert_eq!(e.process(&tcp(true, "A", &curl, 443), at(1)).verdict, expected, "{trigger}");
    }
    let mut e = engine(&profile("ja4 = [\"t13d3112h2_e8f1e7e78f70_*\"]"));
    handshake(&mut e, 443);
    let other = client_hello("example.org");
    assert_eq!(e.process(&tcp(true, "A", &other, 443), at(1)).verdict, Verdict::Accept, "minimal hello");
}

#[test]
fn a_rule_without_fingerprints_is_rejected() {
    assert!(tspu_core::Policy::from_toml(&profile("")).is_err());
}
