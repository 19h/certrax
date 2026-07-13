//! Fixed-width validity summaries used to skip impossible posting buckets.

use rocksdb::MergeOperands;

use crate::error::{Error, Result};

pub(crate) const VALIDITY_BUCKET_WIDTH_MS: i64 = 86_400_000;
pub(crate) const VALIDITY_BUCKET_MULTIPLIERS: [i64; 4] = [1, 32, 1_024, 32_768];
pub(crate) const VALIDITY_LEVELS: usize = VALIDITY_BUCKET_MULTIPLIERS.len();
pub(crate) const VALIDITY_SUMMARY_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ValiditySummary {
    pub(crate) minimum_not_after_ms: i64,
    pub(crate) maximum_not_after_ms: i64,
}

impl ValiditySummary {
    pub(crate) fn singleton(not_after_ms: i64) -> Self {
        Self {
            minimum_not_after_ms: not_after_ms,
            maximum_not_after_ms: not_after_ms,
        }
    }

    pub(crate) fn include(&mut self, other: Self) {
        self.minimum_not_after_ms = self.minimum_not_after_ms.min(other.minimum_not_after_ms);
        self.maximum_not_after_ms = self.maximum_not_after_ms.max(other.maximum_not_after_ms);
    }

    pub(crate) fn could_match(
        self,
        minimum_not_after_ms: Option<i64>,
        maximum_not_after_ms: Option<i64>,
    ) -> bool {
        minimum_not_after_ms.is_none_or(|minimum| self.maximum_not_after_ms >= minimum)
            && maximum_not_after_ms.is_none_or(|maximum| self.minimum_not_after_ms <= maximum)
    }

    pub(crate) fn encode(self) -> [u8; VALIDITY_SUMMARY_BYTES] {
        let mut encoded = [0_u8; VALIDITY_SUMMARY_BYTES];
        encoded[..8].copy_from_slice(&self.minimum_not_after_ms.to_be_bytes());
        encoded[8..].copy_from_slice(&self.maximum_not_after_ms.to_be_bytes());
        encoded
    }

    pub(crate) fn decode(column_family: &'static str, encoded: &[u8]) -> Result<Self> {
        decode_unchecked(encoded).ok_or_else(|| Error::CorruptValue {
            column_family,
            reason: format!(
                "validity summary has {} bytes or inverted extrema; expected {VALIDITY_SUMMARY_BYTES} valid bytes",
                encoded.len()
            ),
        })
    }
}

pub(crate) fn validity_bucket(not_before_ms: i64) -> i64 {
    validity_bucket_at_level(not_before_ms, 0)
}

pub(crate) fn validity_bucket_at_level(not_before_ms: i64, level: usize) -> i64 {
    not_before_ms.div_euclid(validity_bucket_width_ms(level))
}

pub(crate) fn validity_bucket_width_ms(level: usize) -> i64 {
    VALIDITY_BUCKET_WIDTH_MS
        .checked_mul(VALIDITY_BUCKET_MULTIPLIERS[level])
        .expect("configured validity bucket width fits i64")
}

/// Associative RocksDB merge operator. Every operand is already the summary of
/// one or more postings, so compaction can combine operands in any grouping.
pub(crate) fn merge_validity_summaries(
    _key: &[u8],
    existing: Option<&[u8]>,
    operands: &MergeOperands,
) -> Option<Vec<u8>> {
    let mut aggregate = match existing {
        Some(encoded) => Some(decode_unchecked(encoded)?),
        None => None,
    };
    for operand in operands {
        let summary = decode_unchecked(operand)?;
        match &mut aggregate {
            Some(current) => current.include(summary),
            None => aggregate = Some(summary),
        }
    }
    aggregate.map(|summary| summary.encode().to_vec())
}

fn decode_unchecked(encoded: &[u8]) -> Option<ValiditySummary> {
    if encoded.len() != VALIDITY_SUMMARY_BYTES {
        return None;
    }
    let summary = ValiditySummary {
        minimum_not_after_ms: i64::from_be_bytes(encoded[..8].try_into().ok()?),
        maximum_not_after_ms: i64::from_be_bytes(encoded[8..].try_into().ok()?),
    };
    (summary.minimum_not_after_ms <= summary.maximum_not_after_ms).then_some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_use_euclidean_days_across_the_unix_epoch() {
        assert_eq!(validity_bucket(0), 0);
        assert_eq!(validity_bucket(VALIDITY_BUCKET_WIDTH_MS - 1), 0);
        assert_eq!(validity_bucket(VALIDITY_BUCKET_WIDTH_MS), 1);
        assert_eq!(validity_bucket(-1), -1);
        assert_eq!(validity_bucket(-VALIDITY_BUCKET_WIDTH_MS), -1);
        assert_eq!(
            validity_bucket_at_level(31 * VALIDITY_BUCKET_WIDTH_MS, 1),
            0
        );
        assert_eq!(
            validity_bucket_at_level(32 * VALIDITY_BUCKET_WIDTH_MS, 1),
            1
        );
        assert_eq!(validity_bucket_at_level(-1, 3), -1);
    }

    #[test]
    fn summaries_bound_possible_expiration_matches() {
        let mut summary = ValiditySummary::singleton(20);
        summary.include(ValiditySummary::singleton(40));
        assert_eq!(
            ValiditySummary::decode("test", &summary.encode()).unwrap(),
            summary
        );
        assert!(summary.could_match(Some(30), None));
        assert!(!summary.could_match(Some(41), None));
        assert!(summary.could_match(None, Some(30)));
        assert!(!summary.could_match(None, Some(19)));
    }
}
