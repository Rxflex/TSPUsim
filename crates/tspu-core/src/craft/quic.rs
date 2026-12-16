//! Protected QUIC v1 client Initial packets (RFC 9001 §5).

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc,
    0xbb, 0x7f, 0x0a,
];

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn label(prk: &Prk, name: &str, len: usize) -> Vec<u8> {
    let full = format!("tls13 {name}");
    let info: [&[u8]; 4] = [
        &u16::try_from(len).expect("short label").to_be_bytes(),
        &[u8::try_from(full.len()).expect("QUIC v1 key schedule")],
        full.as_bytes(),
        &[0],
    ];
    let mut out = vec![0; len];
    prk.expand(&info, Len(len)).expect("QUIC v1 key schedule").fill(&mut out).expect("QUIC v1 key schedule");
    out
}

/// A client Initial carrying the given CRYPTO frames (offset, data), padded
/// to 1200 bytes, with a 4-byte packet number.
///
/// # Panics
/// If a frame is 16 KiB or more, or `dcid` is longer than 255 bytes.
pub fn initial(dcid: &[u8], frames: &[(usize, &[u8])], pn: u32) -> Vec<u8> {
    let mut plain = Vec::new();
    for (offset, data) in frames {
        plain.push(0x06);
        plain.extend((0x8000_0000 | u32::try_from(*offset).expect("QUIC v1 key schedule")).to_be_bytes());
        plain.extend((0x4000 | u16::try_from(data.len()).expect("QUIC v1 key schedule")).to_be_bytes());
        plain.extend_from_slice(data);
    }
    let mut header = vec![0xc3, 0, 0, 0, 1, u8::try_from(dcid.len()).expect("QUIC v1 key schedule")];
    header.extend_from_slice(dcid);
    header.extend([0, 0]); // empty source connection ID and token
    let fixed = header.len() + 2 + 4 + 16;
    plain.resize(plain.len().max(1200 - fixed), 0);
    header
        .extend((0x4000 | u16::try_from(4 + plain.len() + 16).expect("QUIC v1 key schedule")).to_be_bytes());
    let pn_offset = header.len();
    header.extend(pn.to_be_bytes());

    let client = Prk::new_less_safe(
        HKDF_SHA256,
        &label(&Salt::new(HKDF_SHA256, &SALT_V1).extract(dcid), "client in", 32),
    );
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &label(&client, "quic key", 16)).expect("QUIC v1 key schedule"),
    );
    let mut nonce: [u8; 12] = label(&client, "quic iv", 12).try_into().expect("QUIC v1 key schedule");
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[8 + i] ^= b;
    }
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut plain)
        .expect("QUIC v1 key schedule");
    let hp =
        HeaderProtectionKey::new(&AES_128, &label(&client, "quic hp", 16)).expect("QUIC v1 key schedule");
    let mask = hp.new_mask(&plain[..16]).expect("QUIC v1 key schedule");
    header[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        header[pn_offset + i] ^= mask[1 + i];
    }
    header.extend(plain);
    header
}
