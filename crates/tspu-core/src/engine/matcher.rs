use crate::inspect::Finding;
use crate::packet::{Endpoint, Packet, Protocol};
use crate::policy::{Condition, Policy, Rule, Trigger};

/// A rule that fired and what matched.
pub(super) struct Hit<'p> {
    pub rule: &'p Rule,
    pub matched: String,
}

/// Finds the first DPI rule that fires on a finding.
pub(super) fn dpi_rule<'p>(
    policy: &'p Policy,
    finding: &Finding,
    packet: &Packet<'_>,
    role_confused: bool,
) -> Option<Hit<'p>> {
    policy.rules.iter().filter(|r| condition_holds(r.when, role_confused)).find_map(|rule| {
        let matched = match (&rule.trigger, finding) {
            (Trigger::Sni { domains }, Finding::TlsClientHello { sni: Some(host) }) => {
                domains.find(host).map(|p| format!("SNI `{host}` matches `{p}`"))
            }
            (Trigger::HttpHost { domains }, Finding::HttpRequest { host: Some(host) }) => {
                domains.find(host).map(|p| format!("Host `{host}` matches `{p}`"))
            }
            (Trigger::QuicSni { domains }, Finding::QuicInitial { sni: Some(host), .. }) => {
                domains.find(host).map(|p| format!("QUIC Initial SNI `{host}` matches `{p}`"))
            }
            (Trigger::QuicV1 { port, min_len }, f) => {
                let len = f.quic_len()?;
                (packet.dst_port() == Some(*port) && len >= *min_len)
                    .then(|| format!("QUIC v1 packet of {len} bytes to UDP/{port} (threshold {min_len})"))
            }
            _ => None,
        }?;
        Some(Hit { rule, matched })
    })
}

/// Finds the first address rule that fires when a flow opens.
pub(super) fn flow_start_rule(policy: &Policy, remote: Endpoint, protocol: Protocol) -> Option<Hit<'_>> {
    policy.rules.iter().find_map(|rule| {
        let matched = match &rule.trigger {
            Trigger::Destination { subnets, ports } => {
                let net = subnets.iter().find(|n| n.contains(&remote.ip))?;
                let port_ok = ports.is_empty()
                    || (matches!(protocol, Protocol::Tcp | Protocol::Udp) && ports.contains(&remote.port));
                port_ok.then(|| format!("remote {} is inside {net}", remote.ip))
            }
            Trigger::Outside { subnets } => (!subnets.iter().any(|n| n.contains(&remote.ip)))
                .then(|| format!("remote {} is not on the allow list", remote.ip)),
            _ => None,
        }?;
        Some(Hit { rule, matched })
    })
}

fn condition_holds(when: Condition, role_confused: bool) -> bool {
    match when {
        Condition::Normal => !role_confused,
        Condition::RoleConfused => role_confused,
        Condition::Always => true,
    }
}
