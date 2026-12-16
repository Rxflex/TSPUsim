//! Reading pcap and pcapng captures into IP packets with timestamps.

mod link;

use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::time::Duration;
use thiserror::Error;

/// A capture that cannot be read.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// The bytes start with neither pcap nor pcapng magic.
    #[error("the file is neither pcap nor pcapng")]
    Format,
    /// The file is damaged or uses an unsupported variant.
    #[error("cannot read the capture: {0}")]
    Read(String),
}

/// One captured frame.
pub struct Frame {
    /// Capture timestamp.
    pub at: Duration,
    /// Link layer of the frame.
    pub link: DataLink,
    /// Frame bytes, link layer included.
    pub data: Vec<u8>,
}

impl Frame {
    /// The IP packet inside the frame, if the link layer is supported
    /// (Ethernet, Linux cooked, raw IP).
    pub fn ip(&self) -> Option<&[u8]> {
        link::strip(self.link, &self.data)
    }
}

/// Reads every frame of a pcap or pcapng capture, in file order.
///
/// # Errors
/// Returns [`CaptureError`] if the bytes are not a readable capture.
pub fn read_frames(bytes: &[u8]) -> Result<Vec<Frame>, CaptureError> {
    match bytes.get(..4) {
        Some([0x0a, 0x0d, 0x0d, 0x0a]) => read_pcapng(bytes),
        Some(
            [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d],
        ) => read_pcap(bytes),
        _ => Err(CaptureError::Format),
    }
}

fn bad(e: impl std::fmt::Display) -> CaptureError {
    CaptureError::Read(e.to_string())
}

fn read_pcap(bytes: &[u8]) -> Result<Vec<Frame>, CaptureError> {
    let mut pcap = PcapReader::new(bytes).map_err(bad)?;
    let link = pcap.header().datalink;
    let mut frames = Vec::new();
    while let Some(packet) = pcap.next_packet() {
        let packet = packet.map_err(bad)?;
        frames.push(Frame { at: packet.timestamp(), link, data: packet.data().to_vec() });
    }
    Ok(frames)
}

fn read_pcapng(bytes: &[u8]) -> Result<Vec<Frame>, CaptureError> {
    let mut ng = PcapNgReader::new(bytes).map_err(bad)?;
    let mut frames = Vec::new();
    while let Some(block) = ng.next_block() {
        let (block, state) = block.map_err(bad)?;
        if let Block::EnhancedPacket(p) = block {
            let link =
                state.interfaces().get(p.interface_id as usize).map_or(DataLink::ETHERNET, |i| i.linktype);
            frames.push(Frame { at: p.timestamp, link, data: p.data.into_owned() });
        }
    }
    Ok(frames)
}
