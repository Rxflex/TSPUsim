//! Device-level behaviour: IP fragment queues, capacity and exemptions.

mod support;

use etherparse::{IpFragOffset, IpNumber, Ipv4Header};
use support::{CLIENT, SERVER, at, engine, tcp};
use tspu_core::{Released, Verdict};

const BASE: &str = "[profile]\nname = \"t\"\n[network]\nlocal = [\"100.64.0.0/10\"]\n";

/// Fragment `index` of an IPv4 UDP packet split into 8-byte pieces.
fn fragment(ident: u16, index: u16, last: bool, ttl: u8) -> Vec<u8> {
    let mut h = Ipv4Header::new(8, ttl, IpNumber::UDP, CLIENT, SERVER).expect("valid header");
    h.identification = ident;
    h.more_fragments = !last;
    h.fragment_offset = IpFragOffset::try_new(index).expect("offset fits");
    h.header_checksum = h.calc_header_checksum();
    let mut out = h.to_bytes().to_vec();
    out.extend([0xAB; 8]);
    out
}

fn ttl_of(v: &Verdict) -> Option<u8> {
    match v {
        Verdict::Replace(b) => Some(b[8]),
        _ => None,
    }
}

#[test]
fn fragments_wait_for_the_last_and_leave_with_the_first_ttl() {
    let mut e = engine(BASE);
    let middle = e.process(&fragment(7, 1, false, 3), at(0));
    let last = e.process(&fragment(7, 2, true, 5), at(1));
    assert_eq!((&middle.verdict, &last.verdict), (&Verdict::Hold, &Verdict::Hold));
    let first = e.process(&fragment(7, 0, false, 64), at(2));
    assert_eq!(first.verdict, Verdict::Accept);
    let ttls: Vec<_> = first.released.iter().map(|r| (r.id, ttl_of(&r.verdict))).collect();
    assert_eq!(ttls, vec![(middle.id, Some(64)), (last.id, Some(64))]);
}

#[test]
fn a_queue_of_46_fragments_is_discarded_but_45_pass() {
    for (count, passes) in [(45u16, true), (46, false)] {
        let mut e = engine(BASE);
        let mut out = Vec::new();
        for i in 0..count {
            out.push(e.process(&fragment(9, i, i + 1 == count, 64), at(0)));
        }
        let end = out.last().expect("sent fragments");
        let dropped = end.released.iter().filter(|r| r.verdict == Verdict::Drop).count();
        if passes {
            assert_eq!((end.verdict.clone(), dropped, end.released.len()), (Verdict::Accept, 0, 44));
        } else {
            assert_eq!((end.verdict.clone(), dropped), (Verdict::Drop, 45));
        }
    }
}

#[test]
fn a_duplicate_fragment_discards_the_queue() {
    let mut e = engine(BASE);
    let held = e.process(&fragment(3, 1, false, 64), at(0));
    let dup = e.process(&fragment(3, 1, false, 64), at(0));
    assert_eq!(dup.verdict, Verdict::Drop);
    assert_eq!(dup.released, vec![Released { id: held.id, verdict: Verdict::Drop }]);
}

#[test]
fn an_incomplete_queue_is_dropped_after_five_seconds() {
    let mut e = engine(BASE);
    let held = e.process(&fragment(4, 0, false, 64), at(0));
    assert_eq!(e.sweep(at(4_900)).released, Vec::new());
    assert_eq!(e.sweep(at(5_000)).released, vec![Released { id: held.id, verdict: Verdict::Drop }]);
    assert_eq!(e.held(), 0);
}

fn blocking(device: &str) -> String {
    format!(
        "{BASE}[device]\n{device}\n[[rule]]\nid = \"r\"\ntitle = \"r\"\n[rule.trigger]\n\
         kind = \"destination\"\nsubnets = [\"198.51.100.0/24\"]\n[rule.action]\nkind = \"drop\"\nhold_secs = 60\n"
    )
}

#[test]
fn over_capacity_the_box_fails_open_or_closed() {
    let mut open = engine(&blocking("capacity_pps = 2\noverload = \"fail-open\""));
    let verdicts: Vec<_> =
        [0, 1, 2, 1000].iter().map(|&ms| open.process(&tcp(true, "S", &[], 443), at(ms)).verdict).collect();
    assert_eq!(verdicts, [Verdict::Drop, Verdict::Drop, Verdict::Accept, Verdict::Drop]);
    let mut closed = engine(&blocking("capacity_pps = 1\noverload = \"fail-closed\""));
    closed.process(&tcp(true, "S", &[], 80), at(0));
    assert_eq!(closed.process(&tcp(false, "SA", &[], 80), at(1)).verdict, Verdict::Drop);
}

#[test]
fn exempt_addresses_are_never_filtered() {
    let mut e = engine(&blocking("exempt = [\"198.51.100.7/32\"]"));
    let d = e.process(&tcp(true, "S", &[], 443), at(0));
    assert_eq!(d.verdict, Verdict::Accept);
    assert_eq!(d.events.len(), 1);
}
