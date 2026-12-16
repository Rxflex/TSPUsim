//! One module per subcommand.

mod analyze;
#[cfg(target_os = "linux")]
mod control;
#[cfg(target_os = "linux")]
mod inline;
mod profile;

use crate::cli::Command;
use crate::report::Totals;
use anyhow::{Context, Result};
use std::path::Path;
use tspu_core::{Policy, Verdict};

/// Runs a parsed subcommand.
pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Analyze { capture, profile, format, after, clock } => {
            analyze::Analyze { capture, after, policy: load(&profile)?, format, clock }.run()
        }
        #[cfg(target_os = "linux")]
        Command::Inline { queue, control, web, profile, format, clock } => {
            inline::Inline { queue, control, web, policy: load(&profile)?, format, clock }.run()
        }
        #[cfg(not(target_os = "linux"))]
        Command::Inline { .. } => anyhow::bail!("inline mode needs Linux NFQUEUE"),
        Command::Profile { profile } => {
            profile::describe(&load(&profile)?);
            Ok(())
        }
    }
}

fn load(path: &Path) -> Result<Policy> {
    Policy::load(path).with_context(|| format!("profile {}", path.display()))
}

impl Totals {
    /// Counts one final verdict; a held packet is counted when released.
    pub fn count(&mut self, verdict: &Verdict) {
        if *verdict == Verdict::Hold {
            return;
        }
        self.packets += 1;
        match verdict {
            Verdict::Hold => {}
            Verdict::Accept => self.accepted += 1,
            Verdict::Drop => self.dropped += 1,
            Verdict::Replace(_) => self.rewritten += 1,
        }
    }
}
