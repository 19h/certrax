use std::time::Duration;

use crate::model::LogId;

/// Errors are explicit because ingestion callers must distinguish malformed
/// external data from storage failures and cursor races.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid DNS name {value:?}: {reason}")]
    InvalidDomain { value: String, reason: String },

    #[error("invalid name pattern {value:?}: {reason}")]
    InvalidPattern { value: String, reason: String },

    #[error("query limit must be in 1..={maximum}, received {actual}")]
    InvalidLimit { actual: usize, maximum: usize },

    #[error("scan budget must be in {minimum}..={maximum}, received {actual}")]
    InvalidScanBudget {
        actual: usize,
        minimum: usize,
        maximum: usize,
    },

    #[error("validity bucket budget must be in 1..={maximum}, received {actual}")]
    InvalidValidityBucketBudget { actual: usize, maximum: usize },

    #[error("query cursor does not belong to this name pattern")]
    CursorPatternMismatch,

    #[error("bulk promotion for log {log_id} is in progress; retry from a new snapshot")]
    BulkPromotionInProgress { log_id: LogId },

    #[error("invalid query cursor: {0}")]
    InvalidCursor(String),

    #[error(
        "cursor conflict for log {log_id}: expected next index {expected}, durable next index is {actual}"
    )]
    CursorConflict {
        log_id: LogId,
        expected: u64,
        actual: u64,
    },

    #[error("non-contiguous batch for log {log_id}: expected leaf {expected}, received {actual}")]
    NonContiguousBatch {
        log_id: LogId,
        expected: u64,
        actual: u64,
    },

    #[error("batch entry belongs to log {actual}; transaction is for log {expected}")]
    MixedLogBatch { expected: LogId, actual: LogId },

    #[error("verified head for log {actual} cannot be committed to log {expected}")]
    MixedLogHead { expected: LogId, actual: LogId },

    #[error(
        "verified head size {head_size} does not equal the transaction's next leaf {next_leaf}"
    )]
    HeadCursorMismatch { head_size: u64, next_leaf: u64 },

    #[error(
        "tree-head regression for log {log_id}: durable size {durable_size}, proposed size {proposed_size}"
    )]
    TreeHeadRegression {
        log_id: LogId,
        durable_size: u64,
        proposed_size: u64,
    },

    #[error("conflicting verified roots for log {log_id} at tree size {tree_size}")]
    TreeHeadConflict { log_id: LogId, tree_size: u64 },

    #[error("certificate SHA-256 collision or inconsistent reparsing for {certificate_id}")]
    CertificateConflict {
        certificate_id: crate::model::CertificateId,
    },

    #[error("CT source protocol violation: {0}")]
    SourceProtocol(String),

    #[error("CT registry is invalid: {0}")]
    Registry(String),

    #[error("HTTP operation failed: {0}")]
    Http(String),

    #[error("HTTP operation failed: GET {url}: HTTP status {status}")]
    HttpStatus {
        url: String,
        status: u16,
        retry_after: Option<Duration>,
    },

    #[error("CT source request failed after {attempts} attempts: {message}")]
    SourceExhausted { attempts: usize, message: String },

    #[error("CT source request timed out after {milliseconds} ms")]
    SourceTimeout { milliseconds: u64 },

    #[error("stream shutdown requested")]
    Shutdown,

    #[error("asynchronous worker failed: {0}")]
    WorkerJoin(String),

    #[error("database column family {0:?} is unavailable")]
    MissingColumnFamily(&'static str),

    #[error("corrupt database value in {column_family}: {reason}")]
    CorruptValue {
        column_family: &'static str,
        reason: String,
    },

    #[error(transparent)]
    Database(#[from] rocksdb::Error),

    #[error("serialization failure: {0}")]
    Serialization(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl Error {
    pub(crate) const fn http_status(&self) -> Option<u16> {
        match self {
            Self::HttpStatus { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub(crate) fn is_rate_limited(&self) -> bool {
        self.http_status() == Some(429)
    }

    pub(crate) const fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::HttpStatus { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
