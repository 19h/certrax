//! Browser CT registry parsing, validation, and reconciliation by LogID.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::task::JoinSet;
use url::Url;
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::error::{Error, Result};
use crate::http::get_limited;
use crate::model::LogId;

pub const CHROME_LOG_LIST: &str = "https://www.gstatic.com/ct/log_list/v3/log_list.json";
pub const CHROME_LOG_LIST_SIGNATURE: &str = "https://www.gstatic.com/ct/log_list/v3/log_list.sig";
pub const APPLE_LOG_LIST: &str = "https://valid.apple.com/ct/log_list/current_log_list.json";
const MAX_REGISTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_REGISTRY_SIGNATURE_BYTES: usize = 8 * 1024;
// DER SubjectPublicKeyInfo published alongside Chrome's v3 CT log list. This
// pin makes detached verification independent of the TLS connection carrying
// the list and signature. A Chrome key rotation requires an explicit update.
const CHROME_LOG_LIST_PUBLIC_KEY_SPKI_BASE64: &str = concat!(
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAsu0BHGnQ++W2CTdyZyxv",
    "HHRALOZPlnu/VMVgo2m+JZ8MNbAOH2cgXb8mvOj8flsX/qPMuKIaauO+PwROMjiq",
    "fUpcFm80Kl7i97ZQyBDYKm3MkEYYpGN+skAR2OebX9G2DfDqFY8+jUpOOWtBNr3L",
    "rmVcwx+FcFdMjGDlrZ5JRmoJ/SeGKiORkbbu9eY1Wd0uVhz/xI5bQb0OgII7hEj+",
    "i/IPbJqOHgB8xQ5zWAJJ0DmG+FM6o7gk403v6W3S8qRYiR84c50KppGwe4YqSMkF",
    "bLDleGQWLoaDSpEWtESisb4JiLaY4H+Kk0EyAhPSb+49JfUozYl+lf7iFN3qRq/S",
    "IXXTh6z0S7Qa8EYDhKGCrpI03/+qprwy+my6fpWHi6aUIk4holUCmWvFxZDfixox",
    "K0RlqbFDl2JXMBquwlQpm8u5wrsic1ksIv9z8x9zh4PJqNpCah0ciemI3YGRQqSe",
    "/mRRXBiSn9YQBUPcaeqCYan+snGADFwHuXCd9xIAdFBolw9R9HTedHGUfVXPJDiF",
    "4VusfX6BRR/qaadB+bqEArF/TzuDUr6FvOR4o8lUUxgLuZ/7HO+bHnaPFKYHHSm+",
    "+z1lVDhhYuSZ8ax3T0C3FZpb7HMjZtpEorSV5ElKJEJwrhrBCMOD8L01EoSPrGlS",
    "1w22i9uGHMn/uGQKo28u7AsCAwEAAQ=="
);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum RegistryProgram {
    Chrome,
    Apple,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum ApiKind {
    Rfc6962,
    StaticCt,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RegistryAuthentication {
    /// Integrity and server authentication are supplied by the HTTPS fetch.
    TransportTls,
    /// The raw JSON passed Chrome's detached RSA PKCS#1 v1.5 / SHA-256
    /// signature under the pinned published v3 log-list key.
    ChromeDetachedRsaSha256 { signature_sha256: [u8; 32] },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryState {
    pub program: RegistryProgram,
    pub name: String,
    pub timestamp: Option<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct TemporalInterval {
    pub start_inclusive: String,
    pub end_exclusive: String,
}

/// Reconciled identity. Descriptions, operators, states, and endpoints are sets
/// because browser programs can legitimately publish different metadata for
/// the same key. The SPKI and derived LogID cannot differ.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LogDescriptor {
    pub log_id: LogId,
    pub public_key_spki: Vec<u8>,
    pub descriptions: BTreeSet<String>,
    pub operators: BTreeSet<String>,
    pub programs: BTreeSet<RegistryProgram>,
    pub states: Vec<RegistryState>,
    pub mmd_seconds: BTreeSet<u64>,
    pub temporal_intervals: BTreeSet<TemporalInterval>,
    pub rfc6962_urls: BTreeSet<String>,
    pub static_monitoring_urls: BTreeSet<String>,
    pub static_submission_urls: BTreeSet<String>,
}

impl LogDescriptor {
    pub fn api_kinds(&self) -> BTreeSet<ApiKind> {
        let mut kinds = BTreeSet::new();
        if !self.rfc6962_urls.is_empty() {
            kinds.insert(ApiKind::Rfc6962);
        }
        if !self.static_monitoring_urls.is_empty() {
            kinds.insert(ApiKind::StaticCt);
        }
        kinds
    }

    fn merge(&mut self, other: Self) -> Result<()> {
        if self.log_id != other.log_id || self.public_key_spki != other.public_key_spki {
            return Err(Error::Registry(format!(
                "conflicting public keys for LogID {}",
                self.log_id
            )));
        }
        self.descriptions.extend(other.descriptions);
        self.operators.extend(other.operators);
        self.programs.extend(other.programs);
        self.states.extend(other.states);
        self.states.sort_by(|left, right| {
            (left.program, &left.name, &left.timestamp).cmp(&(
                right.program,
                &right.name,
                &right.timestamp,
            ))
        });
        self.states.dedup();
        self.mmd_seconds.extend(other.mmd_seconds);
        self.temporal_intervals.extend(other.temporal_intervals);
        self.rfc6962_urls.extend(other.rfc6962_urls);
        self.static_monitoring_urls
            .extend(other.static_monitoring_urls);
        self.static_submission_urls
            .extend(other.static_submission_urls);
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrySnapshot {
    pub program: RegistryProgram,
    pub version: Option<String>,
    pub published_at: Option<String>,
    pub logs: Vec<LogDescriptor>,
    pub raw_sha256: [u8; 32],
    pub authentication: RegistryAuthentication,
    pub raw_json: Vec<u8>,
}

impl RegistrySnapshot {
    pub fn parse(program: RegistryProgram, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_REGISTRY_BYTES {
            return Err(Error::Registry(format!(
                "registry response has {} bytes; limit is {MAX_REGISTRY_BYTES}",
                bytes.len()
            )));
        }
        let raw: RawRegistry = serde_json::from_slice(bytes)?;
        let mut logs = Vec::new();
        for operator in raw.operators {
            for log in operator.logs {
                logs.push(parse_log(program, &operator.name, log, ApiKind::Rfc6962)?);
            }
            for log in operator.tiled_logs {
                logs.push(parse_log(program, &operator.name, log, ApiKind::StaticCt)?);
            }
        }
        Ok(Self {
            program,
            version: raw.version,
            published_at: raw.log_list_timestamp,
            logs,
            raw_sha256: Sha256::digest(bytes).into(),
            authentication: RegistryAuthentication::TransportTls,
            raw_json: bytes.to_vec(),
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Registry {
    pub logs: BTreeMap<LogId, LogDescriptor>,
    pub snapshots: Vec<RegistrySnapshot>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RegistryFilter {
    /// Empty sets mean no restriction for that dimension.
    pub log_ids: BTreeSet<LogId>,
    pub programs: BTreeSet<RegistryProgram>,
    pub api_kinds: BTreeSet<ApiKind>,
    pub states: BTreeSet<String>,
    pub operator_substring: Option<String>,
    pub description_substring: Option<String>,
}

impl RegistryFilter {
    pub fn matches(&self, descriptor: &LogDescriptor) -> bool {
        (self.log_ids.is_empty() || self.log_ids.contains(&descriptor.log_id))
            && (self.programs.is_empty()
                || self
                    .programs
                    .iter()
                    .any(|program| descriptor.programs.contains(program)))
            && (self.api_kinds.is_empty()
                || self
                    .api_kinds
                    .iter()
                    .any(|kind| descriptor.api_kinds().contains(kind)))
            && (self.states.is_empty()
                || descriptor.states.iter().any(|state| {
                    (self.programs.is_empty() || self.programs.contains(&state.program))
                        && self
                            .states
                            .iter()
                            .any(|wanted| state.name.eq_ignore_ascii_case(wanted))
                }))
            && contains_case_insensitive(
                descriptor.operators.iter().map(String::as_str),
                self.operator_substring.as_deref(),
            )
            && contains_case_insensitive(
                descriptor.descriptions.iter().map(String::as_str),
                self.description_substring.as_deref(),
            )
    }
}

impl Registry {
    pub fn reconcile(snapshots: Vec<RegistrySnapshot>) -> Result<Self> {
        let mut logs: BTreeMap<LogId, LogDescriptor> = BTreeMap::new();
        for snapshot in &snapshots {
            for descriptor in &snapshot.logs {
                match logs.get_mut(&descriptor.log_id) {
                    Some(existing) => existing.merge(descriptor.clone())?,
                    None => {
                        logs.insert(descriptor.log_id, descriptor.clone());
                    }
                }
            }
        }
        Ok(Self { logs, snapshots })
    }

    pub fn matching_logs(&self, filter: &RegistryFilter) -> Vec<&LogDescriptor> {
        self.logs
            .values()
            .filter(|descriptor| filter.matches(descriptor))
            .collect()
    }
}

fn contains_case_insensitive<'a>(
    mut values: impl Iterator<Item = &'a str>,
    needle: Option<&str>,
) -> bool {
    let Some(needle) = needle else {
        return true;
    };
    let needle = needle.to_lowercase();
    values.any(|value| value.to_lowercase().contains(&needle))
}

#[derive(Clone)]
pub struct RegistryClient {
    http: reqwest::Client,
    sources: Vec<RegistrySource>,
}

#[derive(Clone)]
struct RegistrySource {
    program: RegistryProgram,
    url: Url,
    detached_signature: Option<DetachedSignatureSource>,
}

#[derive(Clone)]
struct DetachedSignatureSource {
    url: Url,
    public_key_spki: Vec<u8>,
}

impl RegistryClient {
    pub fn browser_defaults(http: reqwest::Client) -> Result<Self> {
        Ok(Self {
            http,
            sources: vec![
                RegistrySource {
                    program: RegistryProgram::Chrome,
                    url: parse_url(CHROME_LOG_LIST)?,
                    detached_signature: Some(DetachedSignatureSource {
                        url: parse_url(CHROME_LOG_LIST_SIGNATURE)?,
                        public_key_spki: decode_base64(
                            "Chrome log-list public key",
                            CHROME_LOG_LIST_PUBLIC_KEY_SPKI_BASE64,
                        )?,
                    }),
                },
                RegistrySource {
                    program: RegistryProgram::Apple,
                    url: parse_url(APPLE_LOG_LIST)?,
                    detached_signature: None,
                },
            ],
        })
    }

    pub fn new(http: reqwest::Client, sources: Vec<(RegistryProgram, Url)>) -> Self {
        Self {
            http,
            sources: sources
                .into_iter()
                .map(|(program, url)| RegistrySource {
                    program,
                    url,
                    detached_signature: None,
                })
                .collect(),
        }
    }

    pub async fn fetch(&self) -> Result<Registry> {
        let mut workers = JoinSet::new();
        for source in &self.sources {
            let client = self.http.clone();
            let source = source.clone();
            workers.spawn(async move { fetch_source(&client, source).await });
        }

        let mut snapshots = Vec::with_capacity(self.sources.len());
        while let Some(joined) = workers.join_next().await {
            snapshots.push(joined.map_err(|error| Error::WorkerJoin(error.to_string()))??);
        }
        snapshots.sort_by_key(|snapshot| snapshot.program);
        Registry::reconcile(snapshots)
    }
}

async fn fetch_source(
    client: &reqwest::Client,
    source: RegistrySource,
) -> Result<RegistrySnapshot> {
    let (bytes, authentication) = match source.detached_signature {
        Some(detached) => {
            let (bytes, signature) = tokio::try_join!(
                get_limited(client, source.url, MAX_REGISTRY_BYTES),
                get_limited(client, detached.url, MAX_REGISTRY_SIGNATURE_BYTES),
            )?;
            verify_chrome_detached_signature(&bytes, &signature, &detached.public_key_spki)?;
            (
                bytes,
                RegistryAuthentication::ChromeDetachedRsaSha256 {
                    signature_sha256: Sha256::digest(&signature).into(),
                },
            )
        }
        None => (
            get_limited(client, source.url, MAX_REGISTRY_BYTES).await?,
            RegistryAuthentication::TransportTls,
        ),
    };
    let mut snapshot = RegistrySnapshot::parse(source.program, &bytes)?;
    snapshot.authentication = authentication;
    Ok(snapshot)
}

fn verify_chrome_detached_signature(
    document: &[u8],
    signature: &[u8],
    public_key_spki: &[u8],
) -> Result<()> {
    let (remaining, spki) = SubjectPublicKeyInfo::from_der(public_key_spki)
        .map_err(|error| Error::Registry(format!("invalid Chrome signing SPKI: {error}")))?;
    if !remaining.is_empty() || spki.subject_public_key.unused_bits != 0 {
        return Err(Error::Registry(
            "Chrome signing SPKI has trailing DER or nonzero unused key bits".to_owned(),
        ));
    }
    UnparsedPublicKey::new(
        &RSA_PKCS1_2048_8192_SHA256,
        spki.subject_public_key.data.as_ref(),
    )
    .verify(document, signature)
    .map_err(|_| Error::Registry("Chrome log-list detached signature is invalid".to_owned()))
}

#[derive(Debug, Deserialize)]
struct RawRegistry {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    log_list_timestamp: Option<String>,
    operators: Vec<RawOperator>,
}

#[derive(Debug, Deserialize)]
struct RawOperator {
    name: String,
    #[serde(default)]
    logs: Vec<RawLog>,
    #[serde(default)]
    tiled_logs: Vec<RawLog>,
}

#[derive(Debug, Deserialize)]
struct RawLog {
    #[serde(default)]
    description: Option<String>,
    key: String,
    log_id: String,
    mmd: u64,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    monitoring_url: Option<String>,
    #[serde(default)]
    submission_url: Option<String>,
    #[serde(default)]
    state: BTreeMap<String, RawState>,
    #[serde(default)]
    temporal_interval: Option<TemporalInterval>,
}

#[derive(Debug, Deserialize)]
struct RawState {
    #[serde(default)]
    timestamp: Option<String>,
}

fn parse_log(
    program: RegistryProgram,
    operator: &str,
    raw: RawLog,
    kind: ApiKind,
) -> Result<LogDescriptor> {
    let public_key_spki = decode_base64("key", &raw.key)?;
    let published_id = decode_base64("log_id", &raw.log_id)?;
    if published_id.len() != 32 {
        return Err(Error::Registry(format!(
            "LogID has {} bytes, expected 32",
            published_id.len()
        )));
    }
    let derived: [u8; 32] = Sha256::digest(&public_key_spki).into();
    if published_id.as_slice() != derived {
        return Err(Error::Registry(format!(
            "published LogID {} does not equal SHA-256(SPKI) {}",
            hex::encode(published_id),
            hex::encode(derived)
        )));
    }
    let log_id = LogId::from_bytes(derived);
    let states = raw
        .state
        .into_iter()
        .map(|(name, state)| RegistryState {
            program,
            name,
            timestamp: state.timestamp,
        })
        .collect();

    let mut descriptor = LogDescriptor {
        log_id,
        public_key_spki,
        descriptions: raw.description.into_iter().collect(),
        operators: [operator.to_owned()].into_iter().collect(),
        programs: [program].into_iter().collect(),
        states,
        mmd_seconds: [raw.mmd].into_iter().collect(),
        temporal_intervals: raw.temporal_interval.into_iter().collect(),
        rfc6962_urls: BTreeSet::new(),
        static_monitoring_urls: BTreeSet::new(),
        static_submission_urls: BTreeSet::new(),
    };
    match kind {
        ApiKind::Rfc6962 => {
            let url = raw
                .url
                .ok_or_else(|| Error::Registry(format!("RFC 6962 log {log_id} has no `url`")))?;
            descriptor.rfc6962_urls.insert(normalize_base_url(&url)?);
        }
        ApiKind::StaticCt => {
            let monitoring = raw.monitoring_url.ok_or_else(|| {
                Error::Registry(format!("static CT log {log_id} has no `monitoring_url`"))
            })?;
            descriptor
                .static_monitoring_urls
                .insert(normalize_base_url(&monitoring)?);
            if let Some(submission) = raw.submission_url {
                descriptor
                    .static_submission_urls
                    .insert(normalize_base_url(&submission)?);
            }
        }
    }
    Ok(descriptor)
}

fn decode_base64(field: &str, value: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(value))
        .map_err(|error| Error::Registry(format!("invalid base64 {field}: {error}")))
}

fn parse_url(value: &str) -> Result<Url> {
    Url::parse(value).map_err(|error| Error::Registry(format!("invalid URL {value:?}: {error}")))
}

fn normalize_base_url(value: &str) -> Result<String> {
    let mut url = parse_url(value)?;
    if url.scheme() != "https" {
        return Err(Error::Registry(format!(
            "registry endpoint must use HTTPS: {value}"
        )));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(Error::Registry(format!(
            "registry endpoint must not contain query or fragment: {value}"
        )));
    }
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(program_url: &str, tiled: bool) -> Vec<u8> {
        let key = base64::engine::general_purpose::STANDARD.encode(b"test-spki");
        let log_id = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(b"test-spki"));
        let endpoint = if tiled {
            format!(
                r#""monitoring_url":"{program_url}","submission_url":"https://submit.example/""#
            )
        } else {
            format!(r#""url":"{program_url}""#)
        };
        let (logs, tiled_logs) = if tiled {
            (
                "[]".to_owned(),
                format!(
                    "[{{\"description\":\"test\",\"key\":\"{key}\",\"log_id\":\"{log_id}\",\"mmd\":60,{endpoint},\"state\":{{\"usable\":{{\"timestamp\":\"2026-01-01T00:00:00Z\"}}}}}}]"
                ),
            )
        } else {
            (
                format!(
                    "[{{\"description\":\"test\",\"key\":\"{key}\",\"log_id\":\"{log_id}\",\"mmd\":60,{endpoint},\"state\":{{\"usable\":{{\"timestamp\":\"2026-01-01T00:00:00Z\"}}}}}}]"
                ),
                "[]".to_owned(),
            )
        };
        format!(
            r#"{{"version":"1","operators":[{{"name":"operator","logs":{logs},"tiled_logs":{tiled_logs}}}]}}"#
        )
        .into_bytes()
    }

    #[test]
    fn validates_log_id_and_reconciles_program_metadata() {
        let chrome = RegistrySnapshot::parse(
            RegistryProgram::Chrome,
            &fixture("https://ct.example/rfc", false),
        )
        .unwrap();
        let apple = RegistrySnapshot::parse(
            RegistryProgram::Apple,
            &fixture("https://ct.example/static", true),
        )
        .unwrap();
        let registry = Registry::reconcile(vec![chrome, apple]).unwrap();
        assert_eq!(registry.logs.len(), 1);
        let descriptor = registry.logs.values().next().unwrap();
        assert_eq!(
            descriptor.api_kinds(),
            [ApiKind::Rfc6962, ApiKind::StaticCt].into_iter().collect()
        );
        assert_eq!(descriptor.programs.len(), 2);
        assert!(descriptor.rfc6962_urls.contains("https://ct.example/rfc/"));
    }

    #[test]
    fn rejects_log_id_not_derived_from_spki() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&fixture("https://ct.example/", false)).unwrap();
        value["operators"][0]["logs"][0]["log_id"] =
            serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode([0_u8; 32]));
        assert!(matches!(
            RegistrySnapshot::parse(
                RegistryProgram::Chrome,
                &serde_json::to_vec(&value).unwrap()
            ),
            Err(Error::Registry(_))
        ));
    }

    #[test]
    fn rejects_invalid_chrome_detached_signature() {
        let public_key = decode_base64(
            "Chrome log-list public key",
            CHROME_LOG_LIST_PUBLIC_KEY_SPKI_BASE64,
        )
        .unwrap();
        assert!(verify_chrome_detached_signature(b"{}", &[0_u8; 512], &public_key).is_err());
    }

    #[test]
    fn filters_reconciled_logs_across_registry_dimensions() {
        let chrome = RegistrySnapshot::parse(
            RegistryProgram::Chrome,
            &fixture("https://ct.example/rfc", false),
        )
        .unwrap();
        let registry = Registry::reconcile(vec![chrome]).unwrap();
        let descriptor = registry.logs.values().next().unwrap();
        let filter = RegistryFilter {
            programs: [RegistryProgram::Chrome].into_iter().collect(),
            api_kinds: [ApiKind::Rfc6962].into_iter().collect(),
            states: ["USABLE".to_owned()].into_iter().collect(),
            operator_substring: Some("PERAT".to_owned()),
            description_substring: Some("TES".to_owned()),
            ..RegistryFilter::default()
        };
        assert_eq!(registry.matching_logs(&filter), vec![descriptor]);

        let mut rejected = filter;
        rejected.api_kinds = [ApiKind::StaticCt].into_iter().collect();
        assert!(registry.matching_logs(&rejected).is_empty());
    }
}
