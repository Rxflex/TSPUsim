//! Crafted traffic: a whole TCP or QUIC exchange built from a few choices,
//! for the playground and the tests.

mod hello;
mod quic;

pub use hello::{HelloSpec, client_hello, record};
pub use quic::initial;

use etherparse::PacketBuilder;
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Transport of a crafted exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Carrier {
    /// TLS over TCP.
    Tcp,
    /// QUIC v1 over UDP.
    Quic,
}

/// What to send.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Exchange {
    /// Subscriber address.
    pub client: Ipv4Addr,
    /// Server address.
    pub server: Ipv4Addr,
    /// Server port.
    pub port: u16,
    /// TCP or QUIC.
    pub carrier: Carrier,
    /// Server name in the hello.
    pub sni: String,
    /// Add a post-quantum key share.
    pub post_quantum: bool,
    /// Over TCP, cut the hello into two segments after this many bytes;
    /// 0 sends it whole.
    pub split: usize,
    /// Send the second segment of a split hello before the first.
    pub out_of_order: bool,
    /// Cut the hello into two TLS records after this many bytes of the
    /// handshake message; 0 keeps one record.
    pub record_split: usize,
    /// Offer Encrypted Client Hello with `sni` as the outer name.
    pub ech: bool,
    /// Send a decoy hello with this server name first, as fake-hello tools
    /// do; empty sends none.
    pub fake_sni: String,
    /// Bytes the client sends after the hello.
    pub client_bytes: usize,
    /// Bytes the server sends back.
    pub server_bytes: usize,
}

impl Default for Exchange {
    fn default() -> Self {
        Self {
            client: Ipv4Addr::new(100, 64, 0, 2),
            server: Ipv4Addr::new(198, 51, 100, 7),
            port: 443,
            carrier: Carrier::Tcp,
            sni: "example.org".to_owned(),
            post_quantum: false,
            split: 0,
            out_of_order: false,
            record_split: 0,
            ech: false,
            fake_sni: String::new(),
            client_bytes: 0,
            server_bytes: 32_768,
        }
    }
}

/// One crafted packet.
#[derive(Debug, Clone)]
pub struct Crafted {
    /// Time from the first packet.
    pub at: Duration,
    /// The IP packet.
    pub raw: Vec<u8>,
    /// True when the client sent it.
    pub from_client: bool,
    /// What the packet is, e.g. `ClientHello, part 1 (40 B)`.
    pub note: String,
}

const CLIENT_PORT: u16 = 50_000;
const SEGMENT: usize = 1400;
const STEP: Duration = Duration::from_millis(2);

/// Builds the packets of the exchange, in order.
pub fn build(x: &Exchange) -> Vec<Crafted> {
    let mut b = Builder { x, out: Vec::new(), cseq: 1000, sseq: 9000 };
    match x.carrier {
        Carrier::Tcp => b.tcp(),
        Carrier::Quic => b.quic(),
    }
    b.out
}

struct Builder<'a> {
    x: &'a Exchange,
    out: Vec<Crafted>,
    cseq: u32,
    sseq: u32,
}

impl Builder<'_> {
    fn hello(&self, sni: &str, quic: bool) -> Vec<u8> {
        let alpn = if quic { vec!["h3".to_owned()] } else { vec!["h2".to_owned(), "http/1.1".to_owned()] };
        let ech = self.x.ech && sni == self.x.sni;
        client_hello(&HelloSpec { sni: sni.to_owned(), alpn, post_quantum: self.x.post_quantum, quic, ech })
    }

    fn push(&mut self, from_client: bool, raw: Vec<u8>, note: String) {
        let at = STEP * u32::try_from(self.out.len()).unwrap_or(u32::MAX);
        self.out.push(Crafted { at, raw, from_client, note });
    }

    fn segment(&mut self, from_client: bool, flags: &str, payload: &[u8], note: impl Into<String>) {
        let x = self.x;
        let (src, dst, sp, dp, seq, ack) = if from_client {
            (x.client, x.server, CLIENT_PORT, x.port, self.cseq, self.sseq)
        } else {
            (x.server, x.client, x.port, CLIENT_PORT, self.sseq, self.cseq)
        };
        let mut b = PacketBuilder::ipv4(src.octets(), dst.octets(), 64).tcp(sp, dp, seq, 64_240);
        if flags.contains('S') {
            b = b.syn();
        }
        if flags.contains('A') {
            b = b.ack(ack);
        }
        if flags.contains('P') {
            b = b.psh();
        }
        let mut raw = Vec::new();
        b.write(&mut raw, payload).expect("crafted TCP segment fits");
        let used = u32::try_from(payload.len()).unwrap_or(0) + u32::from(flags.contains('S'));
        if from_client {
            self.cseq = self.cseq.wrapping_add(used);
        } else {
            self.sseq = self.sseq.wrapping_add(used);
        }
        self.push(from_client, raw, note.into());
    }

    fn tcp(&mut self) {
        self.segment(true, "S", &[], "SYN");
        self.segment(false, "SA", &[], "SYN/ACK");
        self.segment(true, "A", &[], "ACK");
        if !self.x.fake_sni.is_empty() {
            let fake = record(&self.hello(&self.x.fake_sni, false));
            self.segment(
                true,
                "AP",
                &fake,
                format!("decoy ClientHello, SNI {} ({} B)", self.x.fake_sni, fake.len()),
            );
        }
        let message = self.hello(&self.x.sni, false);
        let at = self.x.record_split.min(message.len());
        let (real, records) = if at == 0 || at == message.len() {
            (record(&message), "")
        } else {
            ([record(&message[..at]), record(&message[at..])].concat(), " in 2 TLS records")
        };
        let cut = self.x.split.min(real.len());
        if cut == 0 || cut == real.len() {
            let note = format!("ClientHello{records}, SNI {} ({} B)", self.x.sni, real.len());
            self.segment(true, "AP", &real, note);
        } else if self.x.out_of_order {
            let base = self.cseq;
            self.cseq = base.wrapping_add(u32::try_from(cut).unwrap_or(0));
            self.segment(
                true,
                "AP",
                &real[cut..],
                format!("ClientHello part 2, sent first ({} B)", real.len() - cut),
            );
            self.cseq = base;
            self.segment(true, "AP", &real[..cut], format!("ClientHello part 1, sent second ({cut} B)"));
            self.cseq = base.wrapping_add(u32::try_from(real.len()).unwrap_or(0));
        } else {
            self.segment(true, "AP", &real[..cut], format!("ClientHello{records} part 1 ({cut} B)"));
            self.segment(true, "AP", &real[cut..], format!("ClientHello part 2 ({} B)", real.len() - cut));
        }
        self.data(true, self.x.client_bytes);
        self.data(false, self.x.server_bytes);
    }

    fn data(&mut self, from_client: bool, total: usize) {
        let who = if from_client { "client" } else { "server" };
        let chunk = vec![0x17; SEGMENT];
        let mut sent = 0;
        while sent < total {
            let n = SEGMENT.min(total - sent);
            sent += n;
            self.segment(from_client, "AP", &chunk[..n], format!("{who} data ({n} B, {sent} B so far)"));
            if sent % (SEGMENT * 2) == 0 || sent == total {
                self.segment(!from_client, "A", &[], "ACK");
            }
        }
    }

    fn datagram(&mut self, from_client: bool, payload: &[u8], note: String) {
        let x = self.x;
        let (src, dst, sp, dp) = if from_client {
            (x.client, x.server, CLIENT_PORT, x.port)
        } else {
            (x.server, x.client, x.port, CLIENT_PORT)
        };
        let mut raw = Vec::new();
        PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            .udp(sp, dp)
            .write(&mut raw, payload)
            .expect("crafted datagram fits");
        self.push(from_client, raw, note);
    }

    fn initials(&mut self, sni: &str, dcid: &[u8], what: &str) {
        let hello = self.hello(sni, true);
        // About 1100 bytes of CRYPTO fit one 1200-byte Initial.
        let parts: Vec<&[u8]> = hello.chunks(1100).collect();
        let count = parts.len();
        let mut offset = 0;
        for (i, part) in parts.into_iter().enumerate() {
            let packet = initial(dcid, &[(offset, part)], u32::try_from(i).unwrap_or(0));
            offset += part.len();
            let note = format!("{what} Initial {}/{count}, SNI {sni}", i + 1);
            self.datagram(true, &packet, note);
        }
    }

    fn quic(&mut self) {
        if !self.x.fake_sni.is_empty() {
            self.initials(
                &self.x.fake_sni.clone(),
                &[0xde, 0xc0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                "decoy",
            );
        }
        self.initials(&self.x.sni.clone(), &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08], "client");
        let short = vec![0x40; 1200];
        let mut sent = 0;
        while sent < self.x.server_bytes {
            let n = 1200.min(self.x.server_bytes - sent);
            sent += n;
            self.datagram(false, &short[..n], format!("server datagram ({n} B, {sent} B so far)"));
        }
        let mut sent = 0;
        while sent < self.x.client_bytes {
            let n = 1200.min(self.x.client_bytes - sent);
            sent += n;
            self.datagram(true, &short[..n], format!("client datagram ({n} B, {sent} B so far)"));
        }
    }
}
