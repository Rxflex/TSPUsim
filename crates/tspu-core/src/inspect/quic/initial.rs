//! Removing the protection of a client Initial packet (RFC 9001 §5).

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

use super::frames::varint;

/// Initial salt of QUIC version 1 (RFC 9001 §5.2).
pub(super) const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc,
    0xbb, 0x7f, 0x0a,
];
/// Initial salt of draft-29 (draft-ietf-quic-tls-29 §5.2); the labels are
/// those of version 1.
pub(super) const SALT_DRAFT_29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43,
    0x90, 0xa8, 0x99,
];

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label from TLS 1.3 with an empty context.
fn expand_label(prk: &Prk, label: &str, len: usize) -> Option<Vec<u8>> {
    let full = format!("tls13 {label}");
    let out_len = u16::try_from(len).ok()?.to_be_bytes();
    let label_len = [u8::try_from(full.len()).ok()?];
    let info: [&[u8]; 4] = [&out_len, &label_len, full.as_bytes(), &[0]];
    let okm = prk.expand(&info, Len(len)).ok()?;
    let mut out = vec![0; len];
    okm.fill(&mut out).ok()?;
    Some(out)
}

/// Keys protecting the client's Initial packets.
struct ClientKeys {
    key: LessSafeKey,
    iv: [u8; 12],
    hp: HeaderProtectionKey,
}

impl ClientKeys {
    fn derive(salt: &[u8], dcid: &[u8]) -> Option<Self> {
        let initial = Salt::new(HKDF_SHA256, salt).extract(dcid);
        let client = Prk::new_less_safe(HKDF_SHA256, &expand_label(&initial, "client in", 32)?);
        let key = UnboundKey::new(&AES_128_GCM, &expand_label(&client, "quic key", 16)?).ok()?;
        let iv = expand_label(&client, "quic iv", 12)?.try_into().ok()?;
        let hp = HeaderProtectionKey::new(&AES_128, &expand_label(&client, "quic hp", 16)?).ok()?;
        Some(Self { key: LessSafeKey::new(key), iv, hp })
    }
}

/// Decrypts a client Initial packet with the Initial `salt` of its version
/// and returns its frames. Returns `None` for any other packet or when
/// authentication fails.
pub(super) fn decrypt(packet: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
    const INITIAL: u8 = 0;
    let first = *packet.first()?;
    if first & 0xc0 != 0xc0 || (first >> 4) & 0x03 != INITIAL {
        return None;
    }
    let dcid_len = usize::from(*packet.get(5)?);
    let dcid = packet.get(6..6 + dcid_len)?;
    let mut pos = 6 + dcid_len;
    pos += 1 + usize::from(*packet.get(pos)?); // source connection ID
    let token_len = varint(packet, &mut pos)?;
    pos = pos.checked_add(usize::try_from(token_len).ok()?)?;
    let length = usize::try_from(varint(packet, &mut pos)?).ok()?;
    let pn_offset = pos;
    let end = pn_offset.checked_add(length)?;
    let keys = ClientKeys::derive(salt, dcid)?;
    let sample = packet.get(pn_offset + 4..pn_offset + 20)?;
    let mask = keys.hp.new_mask(sample).ok()?;
    let mut header = packet.get(..pn_offset + 4)?.to_vec();
    header[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(header[0] & 0x03) + 1;
    header.truncate(pn_offset + pn_len);
    let mut nonce = keys.iv;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        nonce[12 - pn_len + i] ^= header[pn_offset + i];
    }
    let mut payload = packet.get(pn_offset + pn_len..end)?.to_vec();
    let nonce = Nonce::assume_unique_for_key(nonce);
    let plain = keys.key.open_in_place(nonce, Aad::from(&header), &mut payload).ok()?;
    Some(plain.to_vec())
}
