use serde::Deserialize;

/// Which ClientHello settles a flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DecideOn {
    /// Every ClientHello in the window is checked (IMC 2021: valid TLS keeps
    /// inspection going).
    #[default]
    AnyHello,
    /// The first complete ClientHello or HTTP request decides; later ones
    /// are not read. The fake-hello strategies of zapret-discord-youtube
    /// rely on this, and in December 2026 a blocked Host passed after one
    /// harmless request on the same connection.
    FirstHello,
}

/// Limits of the deep packet inspection stage.
///
/// Defaults follow Xue et al. (IMC 2021, §6.2): an unparseable packet over
/// 100 bytes stops inspection; otherwise a few more packets are inspected.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InspectionSettings {
    /// Payload-carrying packets inspected per flow before the DPI gives up.
    pub window: u32,
    /// An unrecognised payload longer than this stops inspection of the flow.
    pub unknown_abort_bytes: usize,
    /// Also look for triggers in packets sent by the remote side.
    pub inspect_remote: bool,
    /// Only flows whose first packet came from the local side can trigger.
    pub local_initiator_only: bool,
    /// Join consecutive local segments to complete a TLS record, up to this
    /// many bytes. 0 turns reassembly off, as measured in 2021-2022.
    pub reassembly_bytes: usize,
    /// Whether the first ClientHello settles the flow.
    pub decide_on: DecideOn,
}

impl Default for InspectionSettings {
    fn default() -> Self {
        Self {
            window: 8,
            unknown_abort_bytes: 100,
            inspect_remote: false,
            local_initiator_only: true,
            reassembly_bytes: 0,
            decide_on: DecideOn::AnyHello,
        }
    }
}

/// Idle timeouts of the connection tracker, in seconds.
///
/// Defaults are the values measured by Xue et al. (IMC 2022, Table 2).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConntrackTimeouts {
    /// After the first SYN.
    pub syn_sent: u64,
    /// After a SYN from the other side (simultaneous open, split handshake).
    pub syn_received: u64,
    /// After the handshake completed.
    pub established: u64,
    /// After FIN or RST. Not measured; a short assumed value.
    pub closing: u64,
    /// UDP and other connectionless flows. Not measured; assumed.
    pub datagram: u64,
}

impl Default for ConntrackTimeouts {
    fn default() -> Self {
        Self { syn_sent: 60, syn_received: 105, established: 480, closing: 10, datagram: 120 }
    }
}
