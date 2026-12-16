//! A box on an asymmetric path, and the link's bypass switch.

mod support;

use support::{at, client_hello, engine, tcp};
use tspu_core::Verdict;
use tspu_core::device::LinkCommand;

fn profile(device: &str, action: &str) -> String {
    format!(
        "[profile]\nname = \"t\"\n[network]\nlocal = [\"100.64.0.0/10\"]\n[device]\n{device}\n\
         [[rule]]\nid = \"r\"\ntitle = \"r\"\n[rule.trigger]\nkind = \"sni\"\ndomains = [\"blocked.example\"]\n\
         [rule.action]\n{action}\n"
    )
}

/// A remote client opens a connection to a local echo server on 443; the
/// server echoes the ClientHello back (IMC 2022 §7.2).
fn echo_server(sees: &str) -> Verdict {
    let mut e = engine(&profile(&format!("sees = \"{sees}\""), "kind = \"drop\"\nhold_secs = 60"));
    e.process(&tcp(false, "S", &[], 443), at(0));
    e.process(&tcp(true, "SA", &[], 443), at(1));
    e.process(&tcp(false, "A", &client_hello("blocked.example"), 443), at(2));
    e.process(&tcp(true, "A", &client_hello("blocked.example"), 443), at(3));
    e.process(&tcp(true, "A", b"echo", 443), at(4)).verdict
}

#[test]
fn an_upstream_only_box_blocks_a_local_echo_server() {
    assert_eq!(echo_server("both"), Verdict::Accept, "remote-opened flows are not inspected");
    assert_eq!(echo_server("upstream"), Verdict::Drop, "the SYN/ACK made the local host the client");
}

#[test]
fn an_upstream_only_box_cannot_rewrite_responses() {
    let run = |sees: &str| {
        let mut e =
            engine(&profile(&format!("sees = \"{sees}\""), "kind = \"rst-response\"\nhold_secs = 75"));
        e.process(&tcp(true, "S", &[], 443), at(0));
        e.process(&tcp(false, "SA", &[], 443), at(1));
        e.process(&tcp(true, "A", &client_hello("blocked.example"), 443), at(2));
        e.process(&tcp(false, "A", b"server hello", 443), at(3)).verdict
    };
    assert!(matches!(run("both"), Verdict::Replace(_)));
    assert_eq!(run("upstream"), Verdict::Accept);
}

#[test]
fn a_link_fault_ends_in_bypass_until_a_central_restore() {
    let device = "flap_secs = 3\n[[device.schedule]]\nat_secs = 1\ncommand = \"link-down\"\n\
                  [[device.schedule]]\nat_secs = 10\ncommand = \"restore\"";
    let mut e = engine(&profile(device, "kind = \"drop\"\nhold_secs = 600"));
    let hello = tcp(true, "A", &client_hello("blocked.example"), 443);
    e.process(&tcp(true, "S", &[], 443), at(0));
    let got: Vec<Verdict> =
        [500, 2_000, 4_500, 11_000, 14_000].iter().map(|&ms| e.process(&hello, at(ms)).verdict).collect();
    let (drop, pass) = (Verdict::Drop, Verdict::Accept);
    assert_eq!(
        got,
        [drop.clone(), drop.clone(), pass, drop.clone(), drop],
        "filter, outage, bypass, flap, filter"
    );
}

#[test]
fn a_degraded_link_loses_its_share_of_traffic() {
    let mut e = engine(&profile("", "kind = \"drop\"\nhold_secs = 1"));
    e.command("degrade 0.5".parse().expect("valid command"), at(0));
    let lost = (0..1000).filter(|i| e.process(&tcp(true, "S", &[], 80), at(*i)).verdict == Verdict::Drop);
    assert!((450..=550).contains(&lost.count()));
    assert!("degrade".parse::<LinkCommand>().is_err());
}
