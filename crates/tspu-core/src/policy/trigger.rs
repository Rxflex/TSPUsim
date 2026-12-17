use super::domain::DomainSet;
use super::rule::Direction;
use crate::inspect::Protocol;
use ipnet::IpNet;
use serde::Deserialize;

/// What starts a behaviour.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Trigger {
    /// Server name in a TLS `ClientHello`.
    Sni {
        /// Domains that trigger.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// `Host` header of a plain HTTP request.
    HttpHost {
        /// Domains that trigger.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// Any `ClientHello` over TCP or QUIC, whatever its SNI, including the
    /// start of one that spans segments (the 2026 "Hello cut").
    ClientHello,
    /// JA3 or JA4 fingerprint of a `ClientHello` over TCP or QUIC. A pattern
    /// ending in `*` matches by prefix, e.g. `t13d1516h2_8daaf6152771_*`.
    TlsFingerprint {
        /// JA3 hashes (MD5, lowercase hex).
        #[serde(default)]
        ja3: Vec<String>,
        /// JA4 strings.
        #[serde(default)]
        ja4: Vec<String>,
    },
    /// Server name in the `ClientHello` of a decrypted QUIC v1 or draft-29 Initial
    /// (Heitmann et al., FOCI 2026).
    QuicSni {
        /// Domains that trigger.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// The plaintext QUIC version 1 fingerprint (IMC 2022, §5.2).
    QuicV1 {
        /// Destination UDP port.
        #[serde(default = "default_quic_port")]
        port: u16,
        /// Minimum UDP payload size.
        #[serde(default = "default_quic_min_len")]
        min_len: usize,
    },
    /// A `ClientHello` whose SNI is missing or not on the list: SNI allow
    /// lists on mobile networks, where the same address passes with an
    /// allowed name and freezes otherwise.
    SniOutside {
        /// Domains that stay reachable.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// `count` complete `ClientHellos` with one SNI and one JA4 to one server
    /// address within `window_secs`, counted over all flows of the device
    /// (the 2025-2026 "parallel handshake" freeze). An empty SNI is not
    /// counted.
    HelloBurst {
        /// `ClientHellos` that fire the rule; the last of them fires it.
        count: u32,
        /// Seconds the hellos must fall within.
        window_secs: u64,
    },
    /// A protocol recognised by its handshake bytes, or a first client
    /// payload that looks fully encrypted.
    Protocol {
        /// Protocols that trigger.
        protocols: Vec<Protocol>,
        /// Minimum payload size.
        #[serde(default)]
        min_len: usize,
        /// Spare the first flows to a server port and remember it once
        /// flagged; unset fires on every match.
        #[serde(default)]
        repeat: Option<Repeat>,
    },
    /// A `ClientHello` that offers Encrypted Client Hello (extension
    /// 0xfe0d) with a listed outer SNI (net4people/bbs#417).
    Ech {
        /// Outer server names that trigger.
        #[serde(flatten)]
        domains: DomainSet,
    },
    /// The flow's rate in one direction stayed at or above `rate_bytes` for
    /// `window_secs` whole seconds in a row (upload shaping, `BedolagaBD` B15).
    SustainedRate {
        /// Direction measured.
        #[serde(default)]
        direction: Direction,
        /// Bytes per second (whole IP packets) that count as sustained.
        rate_bytes: u64,
        /// Seconds in a row the rate must hold.
        window_secs: u64,
    },
    /// Remote address outside every one of these prefixes, checked at flow
    /// start. Models whitelist mode ("белые списки"): only listed networks
    /// stay reachable.
    Outside {
        /// Prefixes that stay reachable.
        subnets: Vec<IpNet>,
    },
    /// Remote address inside one of these prefixes, checked at flow start.
    Destination {
        /// Prefixes of the remote side.
        subnets: Vec<IpNet>,
        /// Only these remote ports; empty means all.
        #[serde(default)]
        ports: Vec<u16>,
    },
}

fn default_quic_port() -> u16 {
    443
}

fn default_quic_min_len() -> usize {
    1001
}

/// Memory of the fully encrypted check, measured in December 2026: the
/// first flows with a random-looking payload to a server port pass, the
/// next one inside the window is dropped, and the port stays flagged for a
/// while, each new such flow renewing the flag.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repeat {
    /// Matching flows to one server port that pass before the rule acts.
    pub after: u32,
    /// Seconds within which those flows are counted.
    pub window_secs: u64,
    /// Seconds the server port stays flagged after the rule acts.
    pub hold_secs: u64,
}
