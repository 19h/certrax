#![forbid(unsafe_code)]

//! Durable certificate-transparency storage and a DNS/validity search index.
//!
//! The index key is deliberately the source of query ordering. A query never
//! loads and sorts all matching certificates in memory: RocksDB emits keys in
//! descending `not_before` and then descending `not_after` order.

mod bulk;
pub mod domain;
pub mod error;
mod http;
pub mod merkle;
pub mod model;
pub mod query;
pub mod registry;
pub mod rfc6962;
pub mod static_ct;
pub mod store;
pub mod stream;
#[cfg(test)]
mod test_support;
mod validity;

pub use domain::{DomainName, NamePattern, NormalizedDnsName};
pub use error::{Error, Result};
pub use merkle::{Hash32, MerkleFrontier, verify_consistency_proof, verify_inclusion_proof};
pub use model::{
    CertificateId, CertificateInput, CertificateMetadata, CtEntry, EntryType, LogId,
    VerifiedTreeHead,
};
pub use query::{Query, QueryCursor, QueryPage, QueryResult};
pub use registry::{
    ApiKind, LogDescriptor, Registry, RegistryAuthentication, RegistryClient, RegistryFilter,
    RegistryProgram, RegistrySnapshot,
};
pub use rfc6962::{Rfc6962Client, backfill_rfc6962, stream_rfc6962};
pub use static_ct::{StaticCtClient, backfill_static_ct, stream_static_ct};
pub use store::{
    ColumnFamilyMetrics, CommitOutcome, IndexConfig, LogIngestionProgress, RocksIndex,
    StorageMetrics, ValiditySummaryRebuildOutcome,
};
pub use stream::{
    BackfillConfig, BackfillOutcome, CtLogSource, ExternalSstConfig, GlobalFetchConcurrency,
    PromotionMode, StreamExit, backfill_head, stream_all, stream_log,
};
