//! Packet builders shared by the integration tests.
#![allow(dead_code)]

use etherparse::PacketBuilder;
use std::time::Duration;
use tspu_core::{Engine, Policy, Verdict};

pub const CLIENT: [u8; 4] = [100, 64, 0, 2];
pub const SERVER: [u8; 4] = [198, 51, 100, 7];
pub const CPORT: u16 = 40000;

pub fn engine(profile: &str) -> Engine {
    Engine::new(Policy::from_toml(profile).expect("test profile is valid"))
}

pub fn at(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// One TCP segment. `outgoing` means client to server.
pub fn tcp(outgoing: bool, flags: &str, payload: &[u8], port: u16) -> Vec<u8> {
    if outgoing {
        segment((CLIENT, CPORT), (SERVER, port), flags, payload)
    } else {
        segment((SERVER, port), (CLIENT, CPORT), flags, payload)
    }
}

/// One TCP segment between any two endpoints.
pub fn segment(from: ([u8; 4], u16), to: ([u8; 4], u16), flags: &str, payload: &[u8]) -> Vec<u8> {
    let mut b = PacketBuilder::ipv4(from.0, to.0, 64).tcp(from.1, to.1, 1000, 65535);
    for f in flags.chars() {
        b = match f {
            'S' => b.syn(),
            'A' => b.ack(1),
            'F' => b.fin(),
            'R' => b.rst(),
            _ => b,
        };
    }
    let mut out = Vec::new();
    b.write(&mut out, payload).expect("valid packet");
    out
}

pub fn udp(payload: &[u8], port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    PacketBuilder::ipv4(CLIENT, SERVER, 64).udp(CPORT, port).write(&mut out, payload).expect("valid packet");
    out
}

/// Runs the client side of a TCP handshake to `port`.
pub fn handshake(e: &mut Engine, port: u16) {
    for (out, flags) in [(true, "S"), (false, "SA"), (true, "A")] {
        assert_eq!(e.process(&tcp(out, flags, &[], port), at(0)).verdict, Verdict::Accept);
    }
}

/// A minimal TLS 1.2 ClientHello record carrying `sni`.
pub fn client_hello(sni: &str) -> Vec<u8> {
    client_hello_with(sni, &[])
}

/// Like [`client_hello`], with extra empty extensions of the given types.
pub fn client_hello_with(sni: &str, extra: &[u16]) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_ext = Vec::new();
    sni_ext.extend(u16be(name.len() + 3));
    sni_ext.push(0);
    sni_ext.extend(u16be(name.len()));
    sni_ext.extend(name);
    let mut exts = vec![0, 0];
    exts.extend(u16be(sni_ext.len()));
    exts.extend(sni_ext);
    for kind in extra {
        exts.extend(kind.to_be_bytes());
        exts.extend([0, 0]);
    }
    let mut body = vec![3, 3];
    body.extend([0u8; 32]);
    body.push(0);
    body.extend([0, 2, 0x13, 0x01, 1, 0]);
    body.extend(u16be(exts.len()));
    body.extend(exts);
    let mut hs = vec![1, 0];
    hs.extend(u16be(body.len()));
    hs.extend(body);
    let mut record = vec![0x16, 3, 1];
    record.extend(u16be(hs.len()));
    record.extend(hs);
    record
}

fn u16be(n: usize) -> [u8; 2] {
    u16::try_from(n).expect("fits in u16").to_be_bytes()
}
