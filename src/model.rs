use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::domain::NormalizedDnsName;

macro_rules! hash_id {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&hex::encode(self.0))
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                if serializer.is_human_readable() {
                    serializer.serialize_str(&hex::encode(self.0))
                } else {
                    self.0.serialize(serializer)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                if deserializer.is_human_readable() {
                    let encoded = String::deserialize(deserializer)?;
                    let bytes = hex::decode(&encoded).map_err(serde::de::Error::custom)?;
                    let bytes: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
                        serde::de::Error::custom(format!(
                            "hash identifier has {} bytes, expected 32",
                            bytes.len()
                        ))
                    })?;
                    Ok(Self(bytes))
                } else {
                    <[u8; 32]>::deserialize(deserializer).map(Self)
                }
            }
        }
    };
}

hash_id!(CertificateId);
hash_id!(LogId);

/// Parsed certificate material produced by an X.509 decoder. The store hashes
/// `der` itself, so a caller cannot accidentally provide a false identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CertificateInput {
    pub der: Vec<u8>,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub dns_names: Vec<String>,
}

impl CertificateInput {
    pub fn id(&self) -> CertificateId {
        CertificateId(Sha256::digest(&self.der).into())
    }
}

/// Compact query-side metadata. DER and raw CT payloads are deliberately kept
/// in separate column families to avoid polluting the block cache on searches.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CertificateMetadata {
    pub certificate_id: CertificateId,
    pub not_before_ms: i64,
    pub not_after_ms: i64,
    pub dns_names: Vec<NormalizedDnsName>,
    /// Malformed names are evidence and are retained, but are not indexed.
    pub rejected_dns_names: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EntryType {
    X509,
    Precertificate,
    Opaque,
}

/// One append-only CT log leaf. `certificate` may be absent when parsing fails;
/// raw evidence is still committed and the log cursor can still advance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CtEntry {
    pub log_id: LogId,
    pub leaf_index: u64,
    pub leaf_timestamp_ms: u64,
    pub entry_type: EntryType,
    pub leaf_input: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub certificate: Option<CertificateInput>,
    #[serde(default)]
    pub issuer_fingerprints: Vec<[u8; 32]>,
}

/// A protocol adapter may construct this type only after verifying the log's
/// signature and append-only consistency with its previous durable head.
/// Range methods are additionally required to authenticate returned leaves to
/// this root (Merkle frontier, inclusion proof, or authenticated static tiles).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerifiedTreeHead {
    pub log_id: LogId,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    /// Protocol-specific signed checkpoint/STH bytes retained for audit.
    pub signed_payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct StoredCtEntry {
    pub leaf_timestamp_ms: u64,
    pub entry_type: EntryType,
    pub certificate_id: Option<CertificateId>,
    pub leaf_input: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub issuer_fingerprints: Vec<[u8; 32]>,
}
