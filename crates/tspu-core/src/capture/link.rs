use etherparse::{NetSlice, SlicedPacket};
use pcap_file::DataLink;

/// Returns the IP packet inside a link-layer frame.
pub fn strip(link: DataLink, data: &[u8]) -> Option<&[u8]> {
    let sliced = match link {
        DataLink::RAW | DataLink::IPV4 | DataLink::IPV6 => return Some(data),
        DataLink::ETHERNET => SlicedPacket::from_ethernet(data).ok()?,
        DataLink::LINUX_SLL => SlicedPacket::from_linux_sll(data).ok()?,
        _ => return None,
    };
    let header = match sliced.net? {
        NetSlice::Ipv4(ip) => ip.header().slice().as_ptr(),
        NetSlice::Ipv6(ip) => ip.header().slice().as_ptr(),
        NetSlice::Arp(_) => return None,
    };
    // The header slice points into `data`; its distance from the start is
    // the link-layer length, whatever VLAN tags came before it.
    let offset = (header as usize).checked_sub(data.as_ptr() as usize)?;
    data.get(offset..)
}
