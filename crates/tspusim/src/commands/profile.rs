use tspu_core::Policy;
use tspu_core::device::{LinkCommand, Overload, Sees};
use tspu_core::policy::{
    Action, BanSpec, Condition, DecideOn, Direction, Opener, Rule, RuleTransport, Trigger,
};

/// Prints a profile's rules in plain language.
pub fn describe(p: &Policy) {
    println!("{} — {}\n", p.info.name, p.info.description);
    let info = &p.info;
    let tags: Vec<String> =
        [("operator", &info.operator), ("region", &info.region), ("access", &info.access)]
            .into_iter()
            .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k} {v}")))
            .chain(info.extends.as_ref().map(|b| format!("extends {b}")))
            .collect();
    if !tags.is_empty() {
        println!("{}.\n", tags.join("; "));
    }
    let i = &p.inspection;
    println!(
        "Inspection: {} payload packets per flow; unknown payload over {} B stops it; remote side {}; remote-opened flows {}; reassembly up to {} B; {} ClientHello decides.",
        i.window,
        i.unknown_abort_bytes,
        if i.inspect_remote { "inspected" } else { "not inspected" },
        if i.local_initiator_only { "ignored" } else { "inspected" },
        i.reassembly_bytes,
        if i.decide_on == DecideOn::FirstHello { "the first" } else { "any" },
    );
    let t = &p.conntrack;
    println!(
        "Timeouts: SYN-SENT {} s, SYN-RECEIVED {} s, ESTABLISHED {} s, closing {} s, datagram {} s.",
        t.syn_sent, t.syn_received, t.established, t.closing, t.datagram
    );
    device(p);
    for rule in &p.rules {
        println!("[{}] {}", rule.id, rule.title);
        println!("  when:    {}", trigger(&rule.trigger, rule.when));
        println!("  then:    {}", action(&rule.action));
        if let Some(scope) = scope(rule) {
            println!("  scope:   {scope}");
        }
        if let Some(spec) = &rule.ban {
            println!("  ban:     {}", ban(spec));
        }
        if let Some(r) = rule.reference.as_deref().and_then(|k| p.references.get(k)) {
            println!("  source:  {} <{}>", r.title, r.url);
        }
    }
}

fn device(p: &Policy) {
    let frag = &p.fragments;
    if frag.buffer {
        println!(
            "Fragments: buffered until the last arrives, at most {}, kept {} s; TTL rewrite {}.",
            frag.max_fragments,
            frag.timeout_secs,
            if frag.ttl_rewrite { "on" } else { "off" }
        );
    } else {
        println!("Fragments: passed through at once.");
    }
    let dev = &p.device;
    let capacity = match (dev.capacity_pps, dev.overload) {
        (0, _) => "unlimited".to_owned(),
        (n, Overload::FailOpen) => format!("{n} packets/s, then fail-open"),
        (n, Overload::FailClosed) => format!("{n} packets/s, then fail-closed"),
    };
    let sees = match dev.sees {
        Sees::Both => "both directions",
        Sees::Upstream => "only upstream (subscriber to internet)",
        Sees::Downstream => "only downstream (internet to subscriber)",
    };
    println!(
        "Device: sees {sees}; capacity {capacity}; {} exempt prefix(es); link flap {} s.",
        dev.exempt.len(),
        dev.flap_secs
    );
    println!("Clock: local time is UTC{}.", dev.utc_offset);
    for step in &dev.schedule {
        let what = match step.command {
            LinkCommand::LinkDown => "link down, then bypass".to_owned(),
            LinkCommand::Restore => "central restore to filtering".to_owned(),
            LinkCommand::Degrade { loss } => format!("silent fault, {:.0}% loss", loss * 100.0),
        };
        println!("  at {} s: {what}", step.at_secs);
    }
    println!();
}

fn ban(b: &BanSpec) -> String {
    let mut parts = vec![format!(
        "remote /{} (IPv6 /{}) for {} s, {} s after the trigger",
        b.prefix_v4, b.prefix_v6, b.secs, b.after_secs
    )];
    match b.transport {
        Some(RuleTransport::Tcp) => parts.push("TCP only".to_owned()),
        Some(RuleTransport::Udp) => parts.push("UDP only".to_owned()),
        None => {}
    }
    if b.allow_icmp {
        parts.push("pings pass".to_owned());
    }
    if b.widen_after > 0 {
        parts
            .push(format!("/{} (IPv6 /{}) once {} inside are banned", b.widen_v4, b.widen_v6, b.widen_after));
    }
    parts.join("; ")
}

fn scope(rule: &Rule) -> Option<String> {
    let mut parts = Vec::new();
    match rule.transport {
        Some(RuleTransport::Tcp) => parts.push("TCP only".to_owned()),
        Some(RuleTransport::Udp) => parts.push("UDP only".to_owned()),
        None => {}
    }
    if !rule.remote.is_empty() {
        let list: Vec<String> = rule.remote.iter().map(ToString::to_string).collect();
        parts.push(format!("remote in {}", list.join(", ")));
    }
    if !rule.ports.is_empty() {
        let list: Vec<String> = rule.ports.iter().map(u16::to_string).collect();
        parts.push(format!("service port {}", list.join(", ")));
    }
    if let Some(spare) = &rule.spare {
        parts.push(format!("not for flows to {} spared name(s)", spare.len()));
    }
    match rule.opened_by {
        Opener::Any => {}
        Opener::Local => parts.push("flows opened from inside".to_owned()),
        Opener::Remote => parts.push("flows opened from outside".to_owned()),
    }
    if rule.scheduled() {
        let hours: Vec<String> = rule.active.iter().map(ToString::to_string).collect();
        let days: Vec<String> = rule.days.iter().map(|d| format!("{d:?}").to_lowercase()).collect();
        match (hours.is_empty(), days.is_empty()) {
            (false, true) => parts.push(format!("on {} local time", hours.join(", "))),
            (true, false) => parts.push(format!("on {}", days.join(", "))),
            _ => parts.push(format!("on {} local time, {}", hours.join(", "), days.join(", "))),
        }
    }
    if rule.share < 1.0 {
        let what = if rule.sticky_secs > 0 {
            format!("{:.0}% of address pairs, kept {} s", rule.share * 100.0, rule.sticky_secs)
        } else {
            format!("{:.0}% of flows", rule.share * 100.0)
        };
        parts.push(what);
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn trigger(t: &Trigger, when: Condition) -> String {
    let base = match t {
        Trigger::Sni { .. } => "a TLS ClientHello carries a listed SNI".to_owned(),
        Trigger::ClientHello => "any ClientHello, whatever its SNI".to_owned(),
        Trigger::TlsFingerprint { ja3, ja4 } => {
            format!("a ClientHello has one of {} JA3 / {} JA4 fingerprint(s)", ja3.len(), ja4.len())
        }
        Trigger::QuicSni { .. } => "a decrypted QUIC v1 or draft-29 Initial carries a listed SNI".to_owned(),
        Trigger::SniOutside { .. } => "a ClientHello's SNI is missing or not on the allow list".to_owned(),
        Trigger::HelloBurst { count, window_secs } => {
            format!("{count} ClientHellos with one SNI and JA4 reach one server within {window_secs} s")
        }
        Trigger::Protocol { protocols, min_len, repeat } => {
            let names: Vec<String> = protocols.iter().map(ToString::to_string).collect();
            let base = match min_len {
                0 => format!("a {} payload", names.join(" / ")),
                n => format!("a {} payload of at least {n} B", names.join(" / ")),
            };
            match repeat {
                None => base,
                Some(r) => format!(
                    "{base}, after {} such flows to one server port within {} s (port flagged {} s)",
                    r.after, r.window_secs, r.hold_secs
                ),
            }
        }
        Trigger::Ech { .. } => "a ClientHello offers ECH with a listed outer SNI".to_owned(),
        Trigger::HttpHost { .. } => "an HTTP request carries a listed Host".to_owned(),
        Trigger::QuicV1 { port, min_len } => {
            format!("a QUIC v1 packet of at least {min_len} B goes to UDP/{port}")
        }
        Trigger::SustainedRate { direction, rate_bytes, window_secs } => {
            let way = format!("{direction:?}").to_lowercase();
            format!("{way} stays at or above {rate_bytes} B/s for {window_secs} s")
        }
        Trigger::Destination { subnets, .. } => {
            format!("a flow opens to {} listed prefix(es)", subnets.len())
        }
        Trigger::Outside { subnets } => {
            format!("a flow opens to anything outside {} allowed prefix(es)", subnets.len())
        }
    };
    match when {
        Condition::Normal => base,
        Condition::RoleConfused => format!("{base}, after the remote side sent its own SYN"),
        Condition::Always => format!("{base}, whatever the handshake"),
    }
}

fn action(a: &Action) -> String {
    match a {
        Action::RstResponse { hold_secs } => {
            format!("remote packets become RST/ACK ({hold_secs} s idle hold)")
        }
        Action::DropAfter { packets, hold_secs } => {
            format!("{packets} packets pass, then all drop ({hold_secs} s)")
        }
        Action::Drop { hold_secs } => format!("all packets drop ({hold_secs} s)"),
        Action::DropPayload { hold_secs } => {
            format!("packets with data drop, handshake passes ({hold_secs} s)")
        }
        Action::Throttle { direction, rate_bytes, .. } => {
            format!("policed to {rate_bytes} B/s ({})", format!("{direction:?}").to_lowercase())
        }
        Action::FreezeAfter { bytes, packets, direction } => {
            let budget =
                bytes.map_or_else(|| format!("{} packets", packets.unwrap_or(0)), |n| format!("{n} B"));
            let side = match direction {
                Direction::Download => "remote side",
                Direction::Upload => "local side",
                Direction::Both => "both directions",
            };
            format!("{side} frozen after {budget}")
        }
        Action::BlockAddress { allow_icmp } => {
            format!("address blocked (ICMP {})", if *allow_icmp { "passes" } else { "drops" })
        }
    }
}
