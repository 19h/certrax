use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Canonical A-label DNS name without a trailing root dot.
///
/// Equality is byte equality because construction applies IDNA ToASCII and
/// lower-casing. The 253-octet limit excludes the root-label terminator.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DomainName(String);

impl DomainName {
    pub fn parse(value: &str) -> Result<Self> {
        if value.is_empty() {
            return Err(invalid_domain(value, "the name is empty"));
        }
        if value.trim() != value {
            return Err(invalid_domain(
                value,
                "leading or trailing whitespace is not permitted",
            ));
        }
        if value.contains('\0') {
            return Err(invalid_domain(value, "NUL is not permitted"));
        }
        if value.contains('*') {
            return Err(invalid_domain(
                value,
                "wildcards are represented separately from the domain",
            ));
        }

        let without_root = value.strip_suffix('.').unwrap_or(value);
        if without_root.is_empty() || without_root.ends_with('.') {
            return Err(invalid_domain(value, "empty DNS label"));
        }

        let ascii = idna::domain_to_ascii_strict(without_root)
            .map_err(|error| invalid_domain(value, &format!("IDNA ToASCII failed: {error}")))?
            .to_ascii_lowercase();

        if ascii.len() > 253 {
            return Err(invalid_domain(value, "name exceeds 253 ASCII octets"));
        }
        if ascii
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
        {
            return Err(invalid_domain(
                value,
                "a label is empty or exceeds 63 octets",
            ));
        }

        Ok(Self(ascii))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[inline]
    pub fn label_count(&self) -> usize {
        self.0.bytes().filter(|byte| *byte == b'.').count() + 1
    }

    /// Returns proper suffixes from the nearest ancestor through the TLD.
    /// `www.a.example` becomes `a.example`, then `example`.
    pub fn proper_suffixes(&self) -> impl Iterator<Item = &str> {
        self.0
            .match_indices('.')
            .map(|(position, _)| &self.0[position + 1..])
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A normalized dNSName from a certificate. `wildcard` means the original SAN
/// was exactly `*.<base>`; embedded or multiple asterisks are rejected.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct NormalizedDnsName {
    pub base: DomainName,
    pub wildcard: bool,
}

impl NormalizedDnsName {
    pub fn parse_certificate_name(value: &str) -> Result<Self> {
        if let Some(base) = value.strip_prefix("*.") {
            if base.contains('*') {
                return Err(invalid_domain(value, "multiple or embedded wildcards"));
            }
            let base = DomainName::parse(base)?;
            if base.label_count() < 2 {
                return Err(invalid_domain(
                    value,
                    "wildcard base must contain at least two labels",
                ));
            }
            Ok(Self {
                base,
                wildcard: true,
            })
        } else {
            Ok(Self {
                base: DomainName::parse(value)?,
                wildcard: false,
            })
        }
    }

    pub fn canonical(&self) -> String {
        if self.wildcard {
            format!("*.{}", self.base)
        } else {
            self.base.to_string()
        }
    }

    /// Suffix-posting keys for descendant wildcard searches. A literal name is
    /// indexed under proper ancestors. A certificate wildcard is additionally
    /// indexed under its own base because it denotes descendants of that base.
    pub(crate) fn wildcard_postings(&self) -> BTreeSet<&str> {
        let mut suffixes: BTreeSet<&str> = self.base.proper_suffixes().collect();
        if self.wildcard {
            suffixes.insert(self.base.as_str());
        }
        suffixes
    }
}

/// Supported query grammar: `example.com` (exact SAN) or `*.example.com`
/// (strict descendants at any depth; the apex itself is excluded).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum NamePattern {
    Exact(DomainName),
    Descendants(DomainName),
}

impl NamePattern {
    pub fn parse(value: &str) -> Result<Self> {
        if let Some(base) = value.strip_prefix("*.") {
            if base.contains('*') {
                return Err(invalid_pattern(value, "multiple or embedded wildcards"));
            }
            let domain = DomainName::parse(base).map_err(|error| Error::InvalidPattern {
                value: value.to_owned(),
                reason: error.to_string(),
            })?;
            return Ok(Self::Descendants(domain));
        }
        if value.contains('*') {
            return Err(invalid_pattern(
                value,
                "only a leading `*.` wildcard is supported",
            ));
        }
        DomainName::parse(value)
            .map(Self::Exact)
            .map_err(|error| Error::InvalidPattern {
                value: value.to_owned(),
                reason: error.to_string(),
            })
    }

    pub fn domain(&self) -> &DomainName {
        match self {
            Self::Exact(domain) | Self::Descendants(domain) => domain,
        }
    }

    pub fn is_wildcard(&self) -> bool {
        matches!(self, Self::Descendants(_))
    }
}

impl fmt::Display for NamePattern {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(domain) => domain.fmt(formatter),
            Self::Descendants(domain) => write!(formatter, "*.{domain}"),
        }
    }
}

fn invalid_domain(value: &str, reason: &str) -> Error {
    Error::InvalidDomain {
        value: value.to_owned(),
        reason: reason.to_owned(),
    }
}

fn invalid_pattern(value: &str, reason: &str) -> Error {
    Error::InvalidPattern {
        value: value.to_owned(),
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_idna_case_and_root_dot() {
        assert_eq!(
            DomainName::parse("BÜCHER.Example.").unwrap().as_str(),
            "xn--bcher-kva.example"
        );
    }

    #[test]
    fn distinguishes_query_wildcard_from_certificate_wildcard() {
        let name = NormalizedDnsName::parse_certificate_name("*.API.Example.com").unwrap();
        assert!(name.wildcard);
        assert_eq!(name.canonical(), "*.api.example.com");
        assert_eq!(
            name.wildcard_postings().into_iter().collect::<Vec<_>>(),
            vec!["api.example.com", "com", "example.com"]
        );

        assert_eq!(
            NamePattern::parse("*.example.com").unwrap(),
            NamePattern::Descendants(DomainName::parse("example.com").unwrap())
        );
    }

    #[test]
    fn rejects_ambiguous_wildcards_and_empty_labels() {
        assert!(NamePattern::parse("foo.*.example").is_err());
        assert!(NormalizedDnsName::parse_certificate_name("*.*.example").is_err());
        assert!(DomainName::parse("a..example").is_err());
    }
}
