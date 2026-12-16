use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use tspu_core::clock::StartTime;

/// A research model of the Russian TSPU DPI: see what it sees and how it reacts.
#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Replay a pcap or pcapng capture through the model and explain each decision.
    Analyze {
        /// Capture file (pcap or pcapng; Ethernet, Linux SLL or raw IP).
        capture: PathBuf,
        /// Device profile (TOML).
        #[arg(short, long, default_value = "profiles/tspu-2022.toml")]
        profile: PathBuf,
        /// Output format.
        #[arg(short, long, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Also write the traffic as it leaves the device (raw IP pcap).
        #[arg(long, value_name = "PCAP")]
        after: Option<PathBuf>,
        /// Pretend the box's local clock showed this at the start, e.g. `23:58`
        /// or `sat 23:58`, to see rules with hours switch.
        #[arg(long, value_parser = parse_clock)]
        clock: Option<StartTime>,
    },
    /// Sit inline on live traffic through a Linux NFQUEUE (needs root).
    Inline {
        /// NFQUEUE number the iptables or nftables rule sends packets to.
        #[arg(short, long, default_value_t = 0)]
        queue: u16,
        /// Unix socket that takes link commands: link-down, restore, degrade LOSS.
        #[arg(long)]
        control: Option<PathBuf>,
        /// Serve the stand's web view here, e.g. 100.64.1.1:8080: a page and a
        /// live event stream in which each visitor sees only their own flows.
        #[arg(long, value_name = "ADDR")]
        web: Option<std::net::SocketAddr>,
        /// Pretend the box's local clock showed this at the start, e.g. `23:58`
        /// or `sat 23:58`, to see rules with hours switch.
        #[arg(long, value_parser = parse_clock)]
        clock: Option<StartTime>,
        /// Device profile (TOML).
        #[arg(short, long, default_value = "profiles/tspu-2022.toml")]
        profile: PathBuf,
        /// Output format of the event stream.
        #[arg(short, long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
    /// Check a profile and print its rules in plain language.
    Profile {
        /// Device profile (TOML).
        profile: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Format {
    /// Human-readable timeline and flow table.
    Text,
    /// One JSON object per line.
    Json,
}

fn parse_clock(s: &str) -> Result<StartTime, String> {
    s.parse()
}
