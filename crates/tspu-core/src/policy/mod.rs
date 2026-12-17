//! Device profiles: the network layout, inspection limits, timeouts and the
//! behaviours (rules) a modelled TSPU applies.

mod ban;
mod domain;
mod inherit;
mod rule;
mod settings;
mod trigger;

pub use ban::BanSpec;
pub use domain::{DomainSet, MatchMode};
pub use rule::{Action, Condition, Direction, Opener, Rule, RuleTransport};
pub use settings::{ConntrackTimeouts, DecideOn, InspectionSettings};
pub use trigger::{Repeat, Trigger};

use crate::device::{DeviceSettings, LinkCommand};
use crate::fragment::FragmentSettings;
use crate::network::NetworkMap;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use thiserror::Error;

/// A profile that cannot be used.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// The file could not be read.
    #[error("cannot read profile {path}: {source}")]
    Io {
        /// Path of the profile.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The TOML is malformed or has unknown fields.
    #[error("invalid profile: {0}")]
    Syntax(#[from] toml::de::Error),
    /// The profile parses but breaks a rule of its own format.
    #[error("invalid profile: {0}")]
    Invalid(String),
}

/// A published source a rule reproduces.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// Title of the paper, report or thread.
    pub title: String,
    /// Where to read it.
    pub url: String,
    /// The section or detail the rule relies on.
    #[serde(default)]
    pub note: Option<String>,
}

/// Name and description of a profile.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInfo {
    /// Short name.
    pub name: String,
    /// What the profile models.
    #[serde(default)]
    pub description: String,
    /// Profile this one starts from, relative to its file.
    #[serde(default)]
    pub extends: Option<String>,
    /// Ids of inherited rules to leave out.
    #[serde(default)]
    pub without: Vec<String>,
    /// Operator the profile stands for.
    #[serde(default)]
    pub operator: Option<String>,
    /// Region the profile stands for.
    #[serde(default)]
    pub region: Option<String>,
    /// Access type, such as `mobile` or `fixed`.
    #[serde(default)]
    pub access: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    profile: ProfileInfo,
    network: NetworkFile,
    #[serde(default)]
    inspection: InspectionSettings,
    #[serde(default)]
    conntrack: ConntrackTimeouts,
    #[serde(default)]
    fragments: FragmentSettings,
    #[serde(default)]
    device: DeviceSettings,
    #[serde(default, rename = "rule")]
    rules: Vec<Rule>,
    #[serde(default)]
    references: BTreeMap<String, Reference>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkFile {
    local: Vec<IpNet>,
}

/// A validated profile, ready for the engine.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Name and description.
    pub info: ProfileInfo,
    /// Which addresses are subscribers.
    pub network: NetworkMap,
    /// DPI limits.
    pub inspection: InspectionSettings,
    /// Connection tracker timeouts.
    pub conntrack: ConntrackTimeouts,
    /// IP fragment handling.
    pub fragments: FragmentSettings,
    /// Capacity and exemptions of the box.
    pub device: DeviceSettings,
    /// Behaviours, in evaluation order.
    pub rules: Vec<Rule>,
    /// Sources cited by rules.
    pub references: BTreeMap<String, Reference>,
}

impl Policy {
    /// Reads and validates a TOML profile from disk, with the profiles it
    /// extends.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if a file cannot be read or is invalid.
    pub fn load(path: &Path) -> Result<Self, PolicyError> {
        let read = |p: &Path| {
            std::fs::read_to_string(p)
                .map_err(|source| PolicyError::Io { path: p.display().to_string(), source })
        };
        Self::load_with(path, &read)
    }

    /// Like [`Policy::load`], with files read by `read`: a browser or a test
    /// can serve profiles from memory. `path` and `extends` resolve as paths.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if a profile cannot be read or is invalid.
    pub fn load_with(
        path: &Path,
        read: &dyn Fn(&Path) -> Result<String, PolicyError>,
    ) -> Result<Self, PolicyError> {
        Self::build(inherit::resolve(path, read)?.try_into()?)
    }

    /// Parses and validates a TOML profile. `extends` needs a file; use
    /// [`Policy::load`].
    ///
    /// # Errors
    /// Returns [`PolicyError`] if the TOML is malformed or inconsistent.
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        let file: ProfileFile = toml::from_str(text)?;
        if file.profile.extends.is_some() {
            return Err(PolicyError::Invalid("`extends` works only for profiles loaded from a file".into()));
        }
        Self::build(file)
    }

    fn build(file: ProfileFile) -> Result<Self, PolicyError> {
        let mut policy = Self {
            info: file.profile,
            network: NetworkMap::new(file.network.local),
            inspection: file.inspection,
            conntrack: file.conntrack,
            fragments: file.fragments,
            device: file.device,
            rules: file.rules,
            references: file.references,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Finds a rule by id.
    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    fn validate(&mut self) -> Result<(), PolicyError> {
        for step in &self.device.schedule {
            if step.at_secs.is_nan() || step.at_secs < 0.0 {
                return Err(PolicyError::Invalid(format!(
                    "schedule time {} is not a positive number",
                    step.at_secs
                )));
            }
            if let LinkCommand::Degrade { loss } = step.command
                && !(0.0..=1.0).contains(&loss)
            {
                return Err(PolicyError::Invalid(format!("degrade loss {loss} is not between 0 and 1")));
            }
        }
        let mut seen = HashSet::new();
        for rule in &mut self.rules {
            if rule.share.is_nan() || rule.share <= 0.0 || rule.share > 1.0 {
                return Err(PolicyError::Invalid(format!("rule `{}` has a share outside (0, 1]", rule.id)));
            }
            if !seen.insert(rule.id.clone()) {
                return Err(PolicyError::Invalid(format!("duplicate rule id `{}`", rule.id)));
            }
            if let Some(problem) = rule.ban.as_ref().and_then(BanSpec::problem) {
                return Err(PolicyError::Invalid(format!("rule `{}`: {problem}", rule.id)));
            }
            if let Some(key) = &rule.reference
                && !self.references.contains_key(key)
            {
                return Err(PolicyError::Invalid(format!(
                    "rule `{}` cites unknown reference `{key}`",
                    rule.id
                )));
            }
            if let Some(spare) = &mut rule.spare {
                *spare = spare.clone().normalized();
            }
            match &mut rule.trigger {
                Trigger::Sni { domains }
                | Trigger::HttpHost { domains }
                | Trigger::QuicSni { domains }
                | Trigger::SniOutside { domains } => {
                    *domains = domains.clone().normalized();
                    if domains.is_empty() {
                        return Err(PolicyError::Invalid(format!("rule `{}` has no domains", rule.id)));
                    }
                }
                Trigger::TlsFingerprint { ja3, ja4 } if ja3.is_empty() && ja4.is_empty() => {
                    return Err(PolicyError::Invalid(format!("rule `{}` lists no fingerprints", rule.id)));
                }
                Trigger::SustainedRate { rate_bytes, window_secs, .. }
                    if *rate_bytes == 0 || *window_secs == 0 =>
                {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{}` needs a non-zero rate and window",
                        rule.id
                    )));
                }
                Trigger::HelloBurst { count, window_secs } if *count == 0 || *window_secs == 0 => {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{}` needs a non-zero count and window",
                        rule.id
                    )));
                }
                Trigger::Protocol { protocols, .. } if protocols.is_empty() => {
                    return Err(PolicyError::Invalid(format!("rule `{}` lists no protocols", rule.id)));
                }
                Trigger::Destination { subnets, .. } | Trigger::Outside { subnets } if subnets.is_empty() => {
                    return Err(PolicyError::Invalid(format!("rule `{}` has no subnets", rule.id)));
                }
                _ => {}
            }
            match rule.action {
                Action::Throttle { rate_bytes: 0, .. } => {
                    return Err(PolicyError::Invalid(format!("rule `{}` throttles to zero", rule.id)));
                }
                Action::FreezeAfter { bytes, packets, .. } if bytes.is_some() == packets.is_some() => {
                    return Err(PolicyError::Invalid(format!(
                        "rule `{}` must set exactly one of `bytes` and `packets`",
                        rule.id
                    )));
                }
                _ => {}
            }
        }
        Ok(())
    }
}
