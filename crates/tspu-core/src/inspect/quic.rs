use super::Finding;

const LONG_HEADER: u8 = 0x80;
const VERSION_1: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Recognises the plaintext QUIC v1 long header. Other versions (draft-29,
/// v2, greased) are not recognised, as reported for TSPU in 2022.
pub(super) fn classify(payload: &[u8]) -> Option<Finding> {
    let first = *payload.first()?;
    let version = payload.get(1..5)?;
    (first & LONG_HEADER != 0 && version == VERSION_1).then_some(Finding::QuicV1 { len: payload.len() })
}
