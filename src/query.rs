use std::fmt;

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::domain::NamePattern;
use crate::error::{Error, Result};
use crate::model::CertificateMetadata;

pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 10_000;
pub const DEFAULT_SCAN_MULTIPLIER: usize = 16;
pub const MAX_SCAN_BUDGET: usize = 1_000_000;
pub const DEFAULT_VALIDITY_BUCKET_BUDGET: usize = 4_096;
pub const MAX_VALIDITY_BUCKET_BUDGET: usize = 1_000_000;
const CURSOR_VERSION: u8 = 1;
const CURSOR_EXACT: u8 = 0;
const CURSOR_SUFFIX: u8 = 1;

/// Stable opaque continuation position. It records the last *scanned* posting,
/// not only the last returned posting, so selective filters always make
/// progress and never re-scan an unbounded rejected region.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryCursor(pub(crate) Vec<u8>);

impl QueryCursor {
    pub fn encode(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.0)
    }

    pub fn decode(encoded: &str) -> Result<Self> {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map(Self)
            .map_err(|error| Error::InvalidCursor(error.to_string()))
    }

    pub(crate) fn from_posting_key(wildcard: bool, posting_key: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(posting_key.len() + 2);
        bytes.push(CURSOR_VERSION);
        bytes.push(if wildcard {
            CURSOR_SUFFIX
        } else {
            CURSOR_EXACT
        });
        bytes.extend_from_slice(posting_key);
        Self(bytes)
    }

    pub(crate) fn posting_key(&self, wildcard: bool) -> Result<&[u8]> {
        let expected_kind = if wildcard {
            CURSOR_SUFFIX
        } else {
            CURSOR_EXACT
        };
        match self.0.as_slice() {
            [CURSOR_VERSION, kind, posting_key @ ..]
                if *kind == expected_kind && !posting_key.is_empty() =>
            {
                Ok(posting_key)
            }
            [CURSOR_VERSION, _, ..] => Err(Error::CursorPatternMismatch),
            _ => Err(Error::InvalidCursor(
                "unsupported version or empty posting position".to_owned(),
            )),
        }
    }
}

impl fmt::Display for QueryCursor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

#[derive(Clone, Debug)]
pub struct Query {
    pub pattern: NamePattern,
    pub limit: usize,
    pub scan_budget: usize,
    /// Maximum wildcard hierarchical validity summaries inspected in one page.
    pub validity_bucket_budget: usize,
    pub cursor: Option<QueryCursor>,
    /// Inclusive lower bound on X.509 `notBefore`, in Unix milliseconds.
    pub issued_after_ms: Option<i64>,
    /// Inclusive upper bound on X.509 `notBefore`, in Unix milliseconds.
    pub issued_before_ms: Option<i64>,
    /// Inclusive lower bound on X.509 `notAfter`, in Unix milliseconds.
    pub expires_after_ms: Option<i64>,
    /// Inclusive upper bound on X.509 `notAfter`, in Unix milliseconds.
    pub expires_before_ms: Option<i64>,
    /// Requires `notBefore <= valid_at <= notAfter` (inclusive RFC 5280 interval).
    pub valid_at_ms: Option<i64>,
}

impl Query {
    pub fn new(pattern: NamePattern) -> Self {
        Self {
            pattern,
            limit: DEFAULT_LIMIT,
            scan_budget: DEFAULT_LIMIT * DEFAULT_SCAN_MULTIPLIER,
            validity_bucket_budget: DEFAULT_VALIDITY_BUCKET_BUDGET,
            cursor: None,
            issued_after_ms: None,
            issued_before_ms: None,
            expires_after_ms: None,
            expires_before_ms: None,
            valid_at_ms: None,
        }
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.limit == 0 || self.limit > MAX_LIMIT {
            return Err(Error::InvalidLimit {
                actual: self.limit,
                maximum: MAX_LIMIT,
            });
        }
        if self.scan_budget < self.limit {
            return Err(Error::InvalidScanBudget {
                actual: self.scan_budget,
                minimum: self.limit,
                maximum: MAX_SCAN_BUDGET,
            });
        }
        if self.scan_budget > MAX_SCAN_BUDGET {
            return Err(Error::InvalidScanBudget {
                actual: self.scan_budget,
                minimum: self.limit,
                maximum: MAX_SCAN_BUDGET,
            });
        }
        if self.validity_bucket_budget == 0
            || self.validity_bucket_budget > MAX_VALIDITY_BUCKET_BUDGET
        {
            return Err(Error::InvalidValidityBucketBudget {
                actual: self.validity_bucket_budget,
                maximum: MAX_VALIDITY_BUCKET_BUDGET,
            });
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn matches_times(&self, not_before_ms: i64, not_after_ms: i64) -> bool {
        self.issued_after_ms
            .is_none_or(|bound| not_before_ms >= bound)
            && self
                .issued_before_ms
                .is_none_or(|bound| not_before_ms <= bound)
            && self
                .expires_after_ms
                .is_none_or(|bound| not_after_ms >= bound)
            && self
                .expires_before_ms
                .is_none_or(|bound| not_after_ms <= bound)
            && self
                .valid_at_ms
                .is_none_or(|instant| not_before_ms <= instant && instant <= not_after_ms)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    #[serde(flatten)]
    pub certificate: CertificateMetadata,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryPage {
    pub results: Vec<QueryResult>,
    pub next_cursor: Option<QueryCursor>,
    pub postings_scanned: usize,
    /// Wildcard not-before day buckets whose expiration synopsis was read.
    pub validity_buckets_checked: usize,
    /// Checked buckets skipped without scanning any of their postings.
    pub validity_buckets_skipped: usize,
    /// True means the result is intentionally bounded by `scan_budget` or
    /// `limit`; continue with `next_cursor` to inspect subsequent postings.
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_endpoints_are_inclusive() {
        let mut query = Query::new(NamePattern::parse("example.com").unwrap());
        query.valid_at_ms = Some(20);
        assert!(query.matches_times(20, 20));
        assert!(!query.matches_times(21, 30));
    }
}
