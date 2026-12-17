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
    /// Compare names as sent. The hosting freeze's spare list did this in
    /// December 2026 (`WWW.SAMSUNG.COM` was frozen), the SNI list did not.
    #[serde(default)]
    case_sensitive: bool,
}

impl DomainSet {
    /// Builds a set; patterns are lowercased and trailing dots dropped.
    pub fn new(domains: Vec<String>, mode: MatchMode) -> Self {
        Self { domains, mode, case_sensitive: false }.normalized()
    }

    /// Drops trailing dots and, unless the set is case-sensitive,
    /// lowercases patterns so matching ignores case, as DNS does.
    pub(crate) fn normalized(mut self) -> Self {
        for d in &mut self.domains {
            let trimmed = d.trim_end_matches('.');
            *d = if self.case_sensitive { trimmed.to_owned() } else { trimmed.to_ascii_lowercase() };
        }
        self
    }

    /// Returns the pattern that matches `host`, if any.
    pub fn find(&self, host: &str) -> Option<&str> {
        let host = host.trim_end_matches('.');
        let host = if self.case_sensitive { host.to_owned() } else { host.to_ascii_lowercase() };
        self.domains.iter().map(String::as_str).find(|p| self.matches(&host, p))
    }

    /// Number of patterns.
    pub fn len(&self) -> usize {
        self.domains.len()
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
