//! Reading capture files into raw IP packets with relative timestamps.

mod link;

use anyhow::{Context, Result, bail};
use pcap_file::DataLink;
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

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
    /// The IP packet inside the frame, if the link layer is supported.
    pub fn ip(&self) -> Option<&[u8]> {
        link::strip(self.link, &self.data)
    }
}

/// Reads every frame of a pcap or pcapng file, in file order.
pub fn read_frames(path: &Path) -> Result<Vec<Frame>> {
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).context("capture is too short")?;
    file.seek(SeekFrom::Start(0))?;
    let reader = BufReader::new(file);
    match magic {
        [0x0a, 0x0d, 0x0d, 0x0a] => read_pcapng(reader),
        [0xd4, 0xc3, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0xc3, 0xd4]
        | [0x4d, 0x3c, 0xb2, 0xa1]
        | [0xa1, 0xb2, 0x3c, 0x4d] => read_pcap(reader),
        _ => bail!("{} is neither pcap nor pcapng", path.display()),
    }
}

fn read_pcap(reader: impl Read) -> Result<Vec<Frame>> {
    let mut pcap = PcapReader::new(reader)?;
    let link = pcap.header().datalink;
    let mut frames = Vec::new();
    while let Some(packet) = pcap.next_packet() {
        let packet = packet?;
        frames.push(Frame { at: packet.timestamp(), link, data: packet.data().to_vec() });
    }
    Ok(frames)
}

fn read_pcapng(reader: impl Read) -> Result<Vec<Frame>> {
    let mut ng = PcapNgReader::new(reader)?;
    let mut frames = Vec::new();
    while let Some(block) = ng.next_block() {
        let (block, state) = block?;
        if let Block::EnhancedPacket(p) = block {
            let link =
                state.interfaces().get(p.interface_id as usize).map_or(DataLink::ETHERNET, |i| i.linktype);
            frames.push(Frame { at: p.timestamp, link, data: p.data.into_owned() });
        }
    }
    Ok(frames)
}
