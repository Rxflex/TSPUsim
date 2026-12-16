use etherparse::{IpHeaders, Ipv4Header, TcpHeader, TcpSlice};

/// Rewrites a TCP packet the way TSPU does for SNI-I and IP blocking: the
/// payload is cut off and the flags become RST/ACK, while addresses, TTL,
/// sequence and acknowledgement numbers stay as they were.
///
/// Returns `None` if the packet is not an unfragmented TCP packet.
pub fn to_rst_ack(raw: &[u8]) -> Option<Vec<u8>> {
    let (mut ip, ip_payload) = IpHeaders::from_slice(raw).ok()?;
    if ip_payload.fragmented {
        return None;
    }
    let tcp = TcpSlice::from_slice(ip_payload.payload).ok()?;
    let mut header: TcpHeader = tcp.to_header();
    header.syn = false;
    header.fin = false;
    header.psh = false;
    header.urg = false;
    header.rst = true;
    header.ack = true;
    header.checksum = match &ip {
        IpHeaders::Ipv4(v4, _) => header.calc_checksum_ipv4(v4, &[]).ok()?,
        IpHeaders::Ipv6(v6, _) => header.calc_checksum_ipv6(v6, &[]).ok()?,
    };
    ip.set_payload_len(header.header_len()).ok()?;
    if let IpHeaders::Ipv4(v4, _) = &mut ip {
        v4.header_checksum = v4.calc_header_checksum();
    }
    let mut out = Vec::with_capacity(ip.header_len() + header.header_len());
    ip.write(&mut out).ok()?;
    header.write(&mut out).ok()?;
    Some(out)
}

/// Copies an IPv4 packet with its TTL set to `ttl` and the header checksum
/// recomputed. Returns `None` for anything that is not IPv4.
pub fn with_ttl(raw: &[u8], ttl: u8) -> Option<Vec<u8>> {
    let (mut header, rest) = Ipv4Header::from_slice(raw).ok()?;
    header.time_to_live = ttl;
    header.header_checksum = header.calc_header_checksum();
    let mut out = Vec::with_capacity(raw.len());
    header.write(&mut out).ok()?;
    out.extend_from_slice(rest);
    Some(out)
}
