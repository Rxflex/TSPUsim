use serde::Deserialize;

/// How a domain pattern is compared with a hostname.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MatchMode {
    /// The hostname equals the pattern.
    Exact,
    /// The hostname equals the pattern or is a subdomain of it.
    #[default]
    Suffix,
    /// The pattern appears anywhere in the hostname. Reproduces the loose
    /// matching seen in 2021, when `t.co` also hit `microsoft.com`.
    Substring,
}

/// A list of domain patterns with one matching mode.
#[derive(Debug, Clone, Deserialize)]
pub struct DomainSet {
    domains: Vec<String>,
    #[serde(default, rename = "match")]
    mode: MatchMode,
}

impl DomainSet {
    /// Builds a set; patterns are lowercased and trailing dots dropped.
    pub fn new(domains: Vec<String>, mode: MatchMode) -> Self {
        Self { domains, mode }.normalized()
    }

    /// Lowercases patterns so matching is case-insensitive, as DNS is.
    pub(crate) fn normalized(mut self) -> Self {
        for d in &mut self.domains {
            *d = d.trim_end_matches('.').to_ascii_lowercase();
        }
        self
    }

    /// Returns the pattern that matches `host`, if any.
    pub fn find(&self, host: &str) -> Option<&str> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.domains.iter().map(String::as_str).find(|p| self.matches(&host, p))
    }

    /// True when there are no patterns.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    fn matches(&self, host: &str, pattern: &str) -> bool {
        match self.mode {
            MatchMode::Exact => host == pattern,
            MatchMode::Suffix => {
                host == pattern || host.strip_suffix(pattern).is_some_and(|rest| rest.ends_with('.'))
            }
            MatchMode::Substring => host.contains(pattern),
        }
    }
}
