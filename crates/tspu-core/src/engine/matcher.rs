use crate::inspect::Finding;
use crate::network::Side;
use crate::packet::{Endpoint, Packet, Protocol};
use crate::policy::{Condition, Policy, Rule, RuleTransport, Trigger};

/// A rule that fired and what matched.
pub(super) struct Hit<'p> {
    pub rule: &'p Rule,
    pub matched: String,
}

/// Finds the first DPI rule that fires on a finding. `remote` is the far
/// end of the flow; `admit` draws for share-limited rules.
pub(super) fn dpi_rule<'p>(
    policy: &'p Policy,
    finding: &Finding,
    packet: &Packet<'_>,
    remote: Endpoint,
    opener: Side,
    role_confused: bool,
    admit: &mut dyn FnMut(&Rule) -> bool,
) -> Option<Hit<'p>> {
    let protocol = packet.flow_key().protocol();
    let candidates = policy.rules.iter().filter(|r| condition_holds(r.when, role_confused));
    candidates.filter(|r| in_scope(r, protocol, remote, opener)).find_map(|rule| {
        let matched = match (&rule.trigger, finding) {
            (Trigger::ClientHello, f) if is_hello_start(f) => {
                Some(format!("a ClientHello to port {} (any SNI)", remote.port))
            }
            (Trigger::Sni { domains }, Finding::TlsClientHello { sni: Some(host), .. }) => {
                domains.find(host).map(|p| format!("SNI `{host}` matches `{p}`"))
            }
            (Trigger::HttpHost { domains }, Finding::HttpRequest { host: Some(host) }) => {
                domains.find(host).map(|p| format!("Host `{host}` matches `{p}`"))
            }
            (
                Trigger::SniOutside { domains },
                Finding::TlsClientHello { sni, .. } | Finding::QuicInitial { sni, .. },
            ) => match sni {
                Some(host) if domains.find(host).is_some() => None,
                Some(host) => Some(format!("SNI `{host}` is not on the allow list")),
                None => Some("a ClientHello without SNI, so not on the allow list".to_owned()),
            },
            (Trigger::Protocol { protocols, min_len, .. }, Finding::Protocol { protocol, len }) => {
                (protocols.contains(protocol) && len >= min_len)
                    .then(|| format!("{protocol} payload of {len} bytes"))
            }
            (Trigger::Ech { domains }, f) => {
                let (Finding::TlsClientHello { sni: Some(host), fingerprint }
                | Finding::QuicInitial { sni: Some(host), fingerprint, .. }) = f
                else {
                    return None;
                };
                (fingerprint.ech)
                    .then(|| domains.find(host))
                    .flatten()
                    .map(|p| format!("a ClientHello offering ECH with outer SNI `{host}` (matches `{p}`)"))
            }
            (Trigger::QuicSni { domains }, Finding::QuicInitial { sni: Some(host), .. }) => {
                domains.find(host).map(|p| format!("QUIC Initial SNI `{host}` matches `{p}`"))
            }
            (Trigger::TlsFingerprint { ja3, ja4 }, f) => {
                let fp = f.fingerprint()?;
                if let Some(p) = ja4.iter().find(|p| fingerprint_matches(p, &fp.ja4)) {
                    Some(format!("JA4 `{}` matches `{p}`", fp.ja4))
                } else {
                    ja3.iter()
                        .find(|p| fingerprint_matches(p, &fp.ja3))
                        .map(|p| format!("JA3 `{}` matches `{p}`", fp.ja3))
                }
            }
            (Trigger::QuicV1 { port, min_len }, f) => {
                let len = f.quic_len()?;
                (packet.dst_port() == Some(*port) && len >= *min_len)
                    .then(|| format!("QUIC v1 packet of {len} bytes to UDP/{port} (threshold {min_len})"))
            }
            _ => None,
        }?;
        admit(rule).then_some(Hit { rule, matched })
    })
}

/// Finds every address rule that fires when a flow opens; their enforcers
/// stack and the harshest outcome wins.
pub(super) fn flow_start_rules<'p>(
    policy: &'p Policy,
    remote: Endpoint,
    protocol: Protocol,
    opener: Side,
    admit: &mut dyn FnMut(&Rule) -> bool,
) -> Vec<Hit<'p>> {
    policy
        .rules
        .iter()
        .filter(|r| in_scope(r, protocol, remote, opener))
        .filter_map(|rule| {
            let matched = match &rule.trigger {
                Trigger::Destination { subnets, ports } => {
                    let net = subnets.iter().find(|n| n.contains(&remote.ip))?;
                    let port_ok = ports.is_empty()
                        || (matches!(protocol, Protocol::Tcp | Protocol::Udp)
                            && ports.contains(&remote.port));
                    port_ok.then(|| format!("remote {} is inside {net}", remote.ip))
                }
                Trigger::Outside { subnets } => (!subnets.iter().any(|n| n.contains(&remote.ip)))
                    .then(|| format!("remote {} is not on the allow list", remote.ip)),
                _ => None,
            }?;
            admit(rule).then_some(Hit { rule, matched })
        })
        .collect()
}

/// The far end of a flow as rules see it: the remote address and the port
/// of the side that accepted the connection (the service port).
pub(super) fn far_end(p: &Packet<'_>, sender: Side, opener: Side) -> Endpoint {
    let ip = if sender == Side::Local { p.dst } else { p.src };
    let port = if sender == opener { p.destination().port } else { p.source().port };
    Endpoint { ip, port }
}

/// True when the rule's `remote`, `ports`, `transport` and `opened_by`
/// allow the flow.
pub(super) fn in_scope(rule: &Rule, protocol: Protocol, remote: Endpoint, opener: Side) -> bool {
    let transport_ok = match rule.transport {
        None => true,
        Some(RuleTransport::Tcp) => protocol == Protocol::Tcp,
        Some(RuleTransport::Udp) => protocol == Protocol::Udp,
    };
    transport_ok
        && rule.opened_by.allows(opener)
        && (rule.remote.is_empty() || rule.remote.iter().any(|n| n.contains(&remote.ip)))
        && (rule.ports.is_empty()
            || (matches!(protocol, Protocol::Tcp | Protocol::Udp) && rule.ports.contains(&remote.port)))
}

fn is_hello_start(f: &Finding) -> bool {
    matches!(
        f,
        Finding::TlsClientHello { .. }
            | Finding::TlsPartial { .. }
            | Finding::QuicInitial { .. }
            | Finding::QuicPartial { .. }
    )
}

/// Exact match, or a prefix match when the pattern ends with `*`.
fn fingerprint_matches(pattern: &str, value: &str) -> bool {
    pattern.strip_suffix('*').map_or(pattern == value, |prefix| value.starts_with(prefix))
}

fn condition_holds(when: Condition, role_confused: bool) -> bool {
    match when {
        Condition::Normal => !role_confused,
        Condition::RoleConfused => role_confused,
        Condition::Always => true,
    }
}
