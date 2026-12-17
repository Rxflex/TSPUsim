//! A TLS 1.3 ClientHello shaped like a current browser's.

/// What the hello carries.
#[derive(Debug, Clone)]
pub struct HelloSpec {
    /// Server name; empty leaves the extension out.
    pub sni: String,
    /// ALPN protocols, e.g. `h2`, `http/1.1` or `h3`.
    pub alpn: Vec<String>,
    /// Add an X25519MLKEM768 key share (1216 bytes), as browsers have since
    /// 2024: the hello then no longer fits one packet.
    pub post_quantum: bool,
    /// Add QUIC transport parameters.
    pub quic: bool,
    /// Offer Encrypted Client Hello: the `sni` becomes the outer name and an
    /// `encrypted_client_hello` extension carries a stand-in inner hello.
    pub ech: bool,
}

const CIPHERS: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
    0x002f, 0x0035,
];
const SIGNATURES: [u16; 8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
const MLKEM: u16 = 0x11ec;
const X25519: u16 = 0x001d;

/// The handshake message (type, length, body), without a record header:
/// QUIC carries it in CRYPTO frames, TCP in a [`record`].
pub fn client_hello(spec: &HelloSpec) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend((0u8..32).map(|i| i.wrapping_mul(37)));
    body.push(32);
    body.extend((0u8..32).map(|i| i.wrapping_mul(11)));
    let ciphers: &[u16] = if spec.quic { &CIPHERS[..3] } else { &CIPHERS };
    body.extend(u16_len(ciphers.len() * 2));
    body.extend(ciphers.iter().flat_map(|c| c.to_be_bytes()));
    body.extend([1, 0]);
    let exts = extensions(spec);
    body.extend(u16_len(exts.len()));
    body.extend(exts);
    let mut msg = vec![1];
    msg.extend(&u32::try_from(body.len()).unwrap_or(0).to_be_bytes()[1..]);
    msg.extend(body);
    msg
}

/// A TLS handshake record around a handshake message.
pub fn record(handshake: &[u8]) -> Vec<u8> {
    let mut out = vec![0x16, 0x03, 0x01];
    out.extend(u16_len(handshake.len()));
    out.extend_from_slice(handshake);
    out
}

fn extensions(spec: &HelloSpec) -> Vec<u8> {
    let mut out = Vec::new();
    if !spec.sni.is_empty() {
        let name = spec.sni.as_bytes();
        let mut list = vec![0];
        list.extend(u16_len(name.len()));
        list.extend_from_slice(name);
        ext(&mut out, 0x0000, &with_u16_len(&list));
    }
    ext(&mut out, 0x0017, &[]);
    ext(&mut out, 0xff01, &[0]);
    let mut groups = Vec::new();
    if spec.post_quantum {
        groups.push(MLKEM);
    }
    groups.extend([X25519, 0x0017, 0x0018]);
    ext(&mut out, 0x000a, &with_u16_len(&groups.iter().flat_map(|g| g.to_be_bytes()).collect::<Vec<_>>()));
    ext(&mut out, 0x000b, &[1, 0]);
    if !spec.alpn.is_empty() {
        let mut list = Vec::new();
        for p in &spec.alpn {
            list.push(u8::try_from(p.len()).unwrap_or(0));
            list.extend_from_slice(p.as_bytes());
        }
        ext(&mut out, 0x0010, &with_u16_len(&list));
    }
    ext(&mut out, 0x0005, &[1, 0, 0, 0, 0]);
    ext(
        &mut out,
        0x000d,
        &with_u16_len(&SIGNATURES.iter().flat_map(|s| s.to_be_bytes()).collect::<Vec<_>>()),
    );
    let mut shares = Vec::new();
    if spec.post_quantum {
        shares.extend(MLKEM.to_be_bytes());
        shares.extend(u16_len(1216));
        shares.extend((0..1216u16).map(|i| i.to_be_bytes()[1] ^ 0x5a));
    }
    shares.extend(X25519.to_be_bytes());
    shares.extend(u16_len(32));
    shares.extend((0u8..32).map(|i| i ^ 0xa5));
    ext(&mut out, 0x0033, &with_u16_len(&shares));
    ext(&mut out, 0x002d, &[1, 1]);
    ext(&mut out, 0x002b, &[2, 0x03, 0x04]);
    if spec.ech {
        // Outer hello: HKDF-SHA256 with AES-128-GCM, config id 7, a 32-byte
        // key share and a stand-in ciphertext.
        let mut body = vec![0, 0x00, 0x01, 0x00, 0x01, 7];
        body.extend(u16_len(32));
        body.extend((0u8..32).map(|i| i ^ 0x3c));
        body.extend(u16_len(208));
        body.extend((0..208u16).map(|i| i.to_be_bytes()[1].wrapping_mul(29)));
        ext(&mut out, 0xfe0d, &body);
    }
    if spec.quic {
        // initial_max_data and an empty initial_source_connection_id.
        ext(&mut out, 0x0039, &[0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x0f, 0x00]);
    }
    out
}

fn ext(out: &mut Vec<u8>, kind: u16, data: &[u8]) {
    out.extend(kind.to_be_bytes());
    out.extend(u16_len(data.len()));
    out.extend_from_slice(data);
}

fn with_u16_len(data: &[u8]) -> Vec<u8> {
    let mut out = u16_len(data.len()).to_vec();
    out.extend_from_slice(data);
    out
}

fn u16_len(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_be_bytes()
}
