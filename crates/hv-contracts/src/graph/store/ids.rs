//! The identifiers the graph store contract names (D31, D32), moved from
//! `throttle-observatory::ids` in C2 (BEY-7715). `throttle-observatory`
//! re-exports each of them from its `ids` module, so its callers keep their
//! paths.
//!
//! Every identifier is a validated newtype whose `Display` is its canonical
//! text and whose `parse` accepts exactly that text, so a value read back from
//! PostgreSQL, the wire or the host job store round-trips byte for byte.
//!
//! * [`ProviderId`] — `<workspace-ulid>/<stream>`: one provider per authorized
//!   workspace capture stream. The workspace part is the workspace's 128-bit
//!   platform id (a UUID) written in ULID text form ([`WorkspaceKey`]).
//!   A GraphLake projection provider, one per (access domain, owner store,
//!   record family), uses the same grammar with one canonical encoding,
//!   [`ProviderId::for_projection`]:
//!   `<domain workspace>/<family>.s<store digest>`. The workspace half is
//!   [`WorkspaceKey::for_access_domain`], the first 16 bytes of the SHA-256
//!   of [`PROJECTION_WORKSPACE_ENCODING`], `scope=<scope>` and `id=<id>`,
//!   each line ending in a line feed, so every provider of one domain shares
//!   it and no two domains do. The stream half is the family's wire name,
//!   `.s`, and the first [`PROJECTION_STORE_DIGEST_HEX`] lowercase hex
//!   digits of the SHA-256 of the store id: stable across restarts, and
//!   never derived from a display name. It is the projector's (J2)
//!   encoding, and the grammar above is unchanged.
//! * [`BatchId`] — 26-character Crockford base32 (ULID layout: 48-bit
//!   milliseconds then 80 bits of caller-supplied entropy; this crate owns no
//!   clock and no random source).
//! * [`PartitionId`] — `<entity_type>/<bucket:02x>`: 256 hash buckets per
//!   entity type, never one partition per commit (D32).
//! * [`ReadToken`] — `obs1.<service>.<incarnation>.<epoch>`; a malformed
//!   token is the typed [`GraphError::TokenInvalid`], never an empty read.
//! * [`SourceVersion`] — the opaque per-partition version a batch carries
//!   (D33). The producer's digest form stays in `throttle-observatory::run`.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{GraphError, MAX_SOURCE_VERSION_BYTES};
use crate::graph::fact::AccessDomain;
use crate::graph::vocab::RecordFamily;
use crate::ports::store::StoreId;

/// The version line of a projection provider's workspace digest
/// ([`WorkspaceKey::for_access_domain`]).
pub const PROJECTION_WORKSPACE_ENCODING: &str = "hv.graph.domain-workspace/1";
/// The hex digits of the store digest in a projection provider's stream
/// ([`ProviderId::for_projection`]).
pub const PROJECTION_STORE_DIGEST_HEX: usize = 12;

/// A typed identifier refusal.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// `text` is not a valid `kind`.
    #[error("{kind} `{text}` is not valid: {reason}")]
    Invalid {
        /// The identifier kind (`"provider id"`, `"partition id"`, …).
        kind: &'static str,
        /// The refused text.
        text: String,
        /// Why it was refused.
        reason: &'static str,
    },
}

fn invalid(kind: &'static str, text: &str, reason: &'static str) -> IdError {
    IdError::Invalid {
        kind,
        text: text.to_owned(),
        reason,
    }
}

/// Milliseconds since the Unix epoch, as supplied by the caller's clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnixMillis(pub u64);

/// A store epoch. Store-wide and monotonic; a read token selects exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Epoch(pub u64);

impl fmt::Display for Epoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ULID_LEN: usize = 26;

fn encode_crockford_128(value: u128) -> String {
    let mut out = String::with_capacity(ULID_LEN);
    for index in 0..26u32 {
        let shift = 5 * (25 - index);
        let digit = ((value >> shift) & 0x1f) as usize;
        out.push(char::from(CROCKFORD[digit]));
    }
    out
}

/// Canonical (uppercase) Crockford text only: a lowercase or ambiguous-letter
/// spelling is refused rather than folded, so one value has one spelling.
fn decode_crockford_128(text: &str) -> Option<u128> {
    if text.len() != ULID_LEN {
        return None;
    }
    let mut value: u128 = 0;
    for (index, byte) in text.bytes().enumerate() {
        let digit = CROCKFORD.iter().position(|c| *c == byte)? as u128;
        if index == 0 && digit > 7 {
            return None;
        }
        value = (value << 5) | digit;
    }
    Some(value)
}

fn ulid_value(unix_millis: u64, entropy: [u8; 10]) -> u128 {
    let mut value = u128::from(unix_millis & 0xFFFF_FFFF_FFFF);
    for byte in entropy {
        value = (value << 8) | u128::from(byte);
    }
    value
}

/// A workspace's 128-bit platform id in ULID text form (26 Crockford chars).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WorkspaceKey(String);

impl WorkspaceKey {
    /// Encode the workspace id's 16 bytes (a platform UUID's `as_bytes()`).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> WorkspaceKey {
        WorkspaceKey(encode_crockford_128(u128::from_be_bytes(bytes)))
    }

    /// Parse canonical ULID text.
    ///
    /// # Errors
    /// [`IdError::Invalid`] unless `text` is 26 canonical Crockford chars.
    pub fn parse(text: &str) -> Result<WorkspaceKey, IdError> {
        decode_crockford_128(text)
            .map(|_| WorkspaceKey(text.to_owned()))
            .ok_or_else(|| invalid("workspace key", text, "expected 26 Crockford base32 chars"))
    }

    /// The 16 bytes this key encodes.
    #[must_use]
    pub fn bytes(&self) -> [u8; 16] {
        decode_crockford_128(&self.0).unwrap_or(0).to_be_bytes()
    }

    /// Canonical text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The workspace half of every GraphLake projection provider of
    /// `domain`: the first 16 bytes of the SHA-256 of
    /// `hv.graph.domain-workspace/1\nscope=<scope>\nid=<id>\n`
    /// ([`PROJECTION_WORKSPACE_ENCODING`]), in ULID text.
    #[must_use]
    pub fn for_access_domain(domain: &AccessDomain) -> WorkspaceKey {
        let text = format!(
            "{PROJECTION_WORKSPACE_ENCODING}\nscope={}\nid={}\n",
            domain.scope,
            domain.id.as_str()
        );
        let digest = Sha256::digest(text.as_bytes());
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        WorkspaceKey::from_bytes(bytes)
    }
}

/// One capture stream of one workspace: `<workspace-ulid>/<stream>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderId(String);

const MAX_LABEL_LEN: usize = 64;

/// Longest [`EntityType`] name in bytes: `[a-z][a-z0-9_]{0,63}`. The
/// platform's `observatory_graph` partition CHECKs
/// (`^[a-z][a-z0-9_]{0,63}/[0-9a-f]{2}$`) are pinned to this number, so a
/// type the crate admits always fits the row its partition lands in.
pub const MAX_ENTITY_TYPE_BYTES: usize = MAX_LABEL_LEN;

fn valid_stream(stream: &str) -> bool {
    let bytes = stream.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_LABEL_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'.' || *b == b'_' || *b == b'-'
        })
}

impl ProviderId {
    /// Build the provider id of `stream` in `workspace`.
    ///
    /// # Errors
    /// [`IdError::Invalid`] unless `stream` is 1–64 chars of `[a-z0-9._-]`
    /// starting with a letter or digit.
    pub fn new(workspace: &WorkspaceKey, stream: &str) -> Result<ProviderId, IdError> {
        if !valid_stream(stream) {
            return Err(invalid(
                "provider stream",
                stream,
                "expected 1-64 chars of [a-z0-9._-] starting with [a-z0-9]",
            ));
        }
        Ok(ProviderId(format!("{}/{stream}", workspace.as_str())))
    }

    /// Parse `<workspace-ulid>/<stream>`.
    ///
    /// # Errors
    /// [`IdError::Invalid`] on any other shape.
    pub fn parse(text: &str) -> Result<ProviderId, IdError> {
        let Some((workspace, stream)) = text.split_once('/') else {
            return Err(invalid(
                "provider id",
                text,
                "expected <workspace-ulid>/<stream>",
            ));
        };
        let workspace = WorkspaceKey::parse(workspace)
            .map_err(|_| invalid("provider id", text, "workspace part is not ULID text"))?;
        ProviderId::new(&workspace, stream)
            .map_err(|_| invalid("provider id", text, "invalid stream"))
    }

    /// The provider id of the GraphLake projection of `family` from the
    /// owner store `store` into access domain `domain`:
    /// `<domain workspace>/<family>.s<store digest>`, the canonical
    /// encoding of a projection provider (module docs). Every family's wire
    /// name is at most 24 characters of `[a-z._]` starting with a letter,
    /// so the stream is always valid and at most 38 characters.
    #[must_use]
    pub fn for_projection(
        domain: &AccessDomain,
        store: &StoreId,
        family: RecordFamily,
    ) -> ProviderId {
        let digest = hex::encode(Sha256::digest(store.as_str().as_bytes()));
        let stream = format!("{family}.s{}", &digest[..PROJECTION_STORE_DIGEST_HEX]);
        ProviderId(format!(
            "{}/{stream}",
            WorkspaceKey::for_access_domain(domain).as_str()
        ))
    }

    /// The workspace half.
    #[must_use]
    pub fn workspace(&self) -> WorkspaceKey {
        WorkspaceKey(self.0[..ULID_LEN].to_owned())
    }

    /// The stream half.
    #[must_use]
    pub fn stream(&self) -> &str {
        &self.0[ULID_LEN + 1..]
    }

    /// Canonical text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An immutable publication batch (ULID text). Commit is idempotent by
/// batch id; results are retained 168 h (D34).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BatchId(String);

impl BatchId {
    /// Compose from caller-supplied time and entropy.
    #[must_use]
    pub fn from_parts(unix_millis: u64, entropy: [u8; 10]) -> BatchId {
        BatchId(encode_crockford_128(ulid_value(unix_millis, entropy)))
    }

    /// Parse canonical ULID text.
    ///
    /// # Errors
    /// [`IdError::Invalid`] unless `text` is 26 canonical Crockford chars.
    pub fn parse(text: &str) -> Result<BatchId, IdError> {
        decode_crockford_128(text)
            .map(|_| BatchId(text.to_owned()))
            .ok_or_else(|| invalid("batch id", text, "expected 26 Crockford base32 chars"))
    }

    /// Canonical text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An entity or relationship type name: `[a-z][a-z0-9_]{0,63}`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EntityType(String);

impl EntityType {
    /// Validate a type name.
    ///
    /// # Errors
    /// [`IdError::Invalid`] unless `name` matches `[a-z][a-z0-9_]{0,63}`.
    pub fn new(name: &str) -> Result<EntityType, IdError> {
        let bytes = name.as_bytes();
        let ok = !bytes.is_empty()
            && bytes.len() <= MAX_ENTITY_TYPE_BYTES
            && bytes[0].is_ascii_lowercase()
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
        if ok {
            Ok(EntityType(name.to_owned()))
        } else {
            Err(invalid(
                "entity type",
                name,
                "expected [a-z][a-z0-9_]{0,63}",
            ))
        }
    }

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A partition home: `<entity_type>/<bucket:02x>` (D32).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PartitionId(String);

/// Hash buckets per entity type.
pub const PARTITION_BUCKETS: usize = 256;

impl PartitionId {
    /// The partition `bucket` of `entity_type`.
    #[must_use]
    pub fn new(entity_type: &EntityType, bucket: u8) -> PartitionId {
        PartitionId(format!("{}/{bucket:02x}", entity_type.as_str()))
    }

    /// The home partition of `key`: bucket = first byte of `sha256(key)`.
    /// Producers place every node in its home; the store enforces that a key
    /// has exactly one home per provider.
    #[must_use]
    pub fn home(entity_type: &EntityType, key: &str) -> PartitionId {
        let digest = Sha256::digest(key.as_bytes());
        PartitionId::new(entity_type, digest[0])
    }

    /// Parse `<entity_type>/<bucket:02x>` (lowercase hex, exactly two chars).
    ///
    /// # Errors
    /// [`IdError::Invalid`] on any other shape.
    pub fn parse(text: &str) -> Result<PartitionId, IdError> {
        let Some((entity_type, bucket)) = text.split_once('/') else {
            return Err(invalid(
                "partition id",
                text,
                "expected <entity_type>/<bucket:02x>",
            ));
        };
        let entity_type = EntityType::new(entity_type)
            .map_err(|_| invalid("partition id", text, "invalid entity type"))?;
        let hex_ok = bucket.len() == 2
            && bucket
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !hex_ok {
            return Err(invalid(
                "partition id",
                text,
                "bucket must be two lowercase hex chars",
            ));
        }
        let value = u8::from_str_radix(bucket, 16).map_err(|_| {
            invalid(
                "partition id",
                text,
                "bucket must be two lowercase hex chars",
            )
        })?;
        Ok(PartitionId::new(&entity_type, value))
    }

    /// The entity type half.
    #[must_use]
    pub fn entity_type(&self) -> &str {
        match self.0.split_once('/') {
            Some((entity_type, _)) => entity_type,
            None => &self.0,
        }
    }

    /// The bucket.
    #[must_use]
    pub fn bucket(&self) -> u8 {
        self.0
            .rsplit_once('/')
            .and_then(|(_, bucket)| u8::from_str_radix(bucket, 16).ok())
            .unwrap_or(0)
    }

    /// Canonical text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An epoch-bound read token: `obs1.<service>.<incarnation>.<epoch>` (D31).
///
/// `service` and `incarnation` come from the store's service row; a changed
/// incarnation is [`GraphError::TokenReset`] and an expired epoch
/// [`GraphError::EpochExpired`] — never an empty result.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ReadToken {
    service: String,
    incarnation: String,
    epoch: Epoch,
}

fn valid_token_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_LEN
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl ReadToken {
    /// The token version prefix.
    pub const PREFIX: &'static str = "obs1";

    /// Build a token.
    ///
    /// # Errors
    /// [`GraphError::TokenInvalid`] unless `service` and `incarnation` are
    /// 1–64 chars of `[A-Za-z0-9_-]` (a `.` would break the token grammar).
    pub fn new(service: &str, incarnation: &str, epoch: Epoch) -> Result<ReadToken, GraphError> {
        if valid_token_label(service) && valid_token_label(incarnation) {
            Ok(ReadToken {
                service: service.to_owned(),
                incarnation: incarnation.to_owned(),
                epoch,
            })
        } else {
            Err(GraphError::TokenInvalid)
        }
    }

    /// Parse `obs1.<service>.<incarnation>.<epoch>`.
    ///
    /// # Errors
    /// [`GraphError::TokenInvalid`] on a wrong prefix, a part count other
    /// than four, an empty or out-of-alphabet label, or an epoch that is not
    /// a canonical decimal `u64` (no sign, no leading zero).
    pub fn parse(text: &str) -> Result<ReadToken, GraphError> {
        let parts: Vec<&str> = text.split('.').collect();
        let [prefix, service, incarnation, epoch] = parts.as_slice() else {
            return Err(GraphError::TokenInvalid);
        };
        if *prefix != Self::PREFIX {
            return Err(GraphError::TokenInvalid);
        }
        let canonical_digits = !epoch.is_empty()
            && epoch.bytes().all(|b| b.is_ascii_digit())
            && (epoch.len() == 1 || !epoch.starts_with('0'));
        if !canonical_digits {
            return Err(GraphError::TokenInvalid);
        }
        let epoch = epoch.parse::<u64>().map_err(|_| GraphError::TokenInvalid)?;
        ReadToken::new(service, incarnation, Epoch(epoch))
    }

    /// The store service.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// The store incarnation.
    #[must_use]
    pub fn incarnation(&self) -> &str {
        &self.incarnation
    }

    /// The epoch this token reads.
    #[must_use]
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
}

impl fmt::Display for WorkspaceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for BatchId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for EntityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for PartitionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for ReadToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            Self::PREFIX,
            self.service,
            self.incarnation,
            self.epoch
        )
    }
}

impl TryFrom<String> for WorkspaceKey {
    type Error = IdError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        WorkspaceKey::parse(&text)
    }
}

impl TryFrom<String> for ProviderId {
    type Error = IdError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        ProviderId::parse(&text)
    }
}

impl TryFrom<String> for BatchId {
    type Error = IdError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        BatchId::parse(&text)
    }
}

impl TryFrom<String> for EntityType {
    type Error = IdError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        EntityType::new(&text)
    }
}

impl TryFrom<String> for PartitionId {
    type Error = IdError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        PartitionId::parse(&text)
    }
}

impl TryFrom<String> for ReadToken {
    type Error = GraphError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        ReadToken::parse(&text)
    }
}

impl From<WorkspaceKey> for String {
    fn from(value: WorkspaceKey) -> String {
        value.0
    }
}

impl From<ProviderId> for String {
    fn from(value: ProviderId) -> String {
        value.0
    }
}

impl From<BatchId> for String {
    fn from(value: BatchId) -> String {
        value.0
    }
}

impl From<EntityType> for String {
    fn from(value: EntityType) -> String {
        value.0
    }
}

impl From<PartitionId> for String {
    fn from(value: PartitionId) -> String {
        value.0
    }
}

impl From<ReadToken> for String {
    fn from(value: ReadToken) -> String {
        value.to_string()
    }
}

/// An opaque per-partition source version (≤ 1024 bytes).
///
/// The store only compares versions for equality; what they mean is the
/// producer's business. The producer's form is `sv1.` and a hex digest,
/// computed by `throttle_observatory::run::SourceVersionDigest`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SourceVersion(String);

impl SourceVersion {
    /// Wrap an opaque version (validated by [`SourceVersion::validate`] when
    /// a batch is checked, so an oversized wire value is a typed refusal).
    #[must_use]
    pub fn from_opaque(text: impl Into<String>) -> SourceVersion {
        SourceVersion(text.into())
    }

    /// The opaque text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The store bound.
    ///
    /// # Errors
    /// [`GraphError::PayloadTooLarge`] above 1024 bytes.
    pub fn validate(&self) -> Result<(), GraphError> {
        if self.0.len() > MAX_SOURCE_VERSION_BYTES {
            return Err(GraphError::PayloadTooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use sha2::{Digest, Sha256};

    use super::{
        EntityType, Epoch, MAX_ENTITY_TYPE_BYTES, PARTITION_BUCKETS, PartitionId, ProviderId,
        ReadToken, WorkspaceKey,
    };
    use crate::graph::fact::{AccessDomain, DomainScope};
    use crate::graph::store::GraphError;
    use crate::graph::vocab::RecordFamily;
    use crate::ident::Id;
    use crate::model::WireEnum;
    use crate::ports::store::StoreId;

    fn install(scope: DomainScope) -> AccessDomain {
        AccessDomain {
            scope,
            id: Id::new("install-1").expect("domain id"),
        }
    }

    /// The projector's (J2) provider encoding, pinned: the workspace half
    /// is the domain digest in ULID text, the stream half the family and
    /// 12 hex digits of the store digest, and every family's id parses back
    /// under the unchanged grammar.
    #[test]
    fn a_projection_provider_id_is_the_canonical_encoding() {
        let domain = install(DomainScope::Personal);
        let store = StoreId::new("hv-control-1").expect("store id");
        let id = ProviderId::for_projection(&domain, &store, RecordFamily::WorkCommission);
        assert_eq!(
            id.as_str(),
            "1SP4ANMNTW4ZC981RV6X9MHGGW/work.commission.sdca7e7983ac1"
        );
        assert_eq!(id.workspace(), WorkspaceKey::for_access_domain(&domain));
        for family in RecordFamily::ALL.iter().copied() {
            let id = ProviderId::for_projection(&domain, &store, family);
            assert_eq!(ProviderId::parse(id.as_str()), Ok(id.clone()), "{family}");
            assert_eq!(id.stream(), format!("{family}.sdca7e7983ac1"));
            assert_eq!(id.workspace().as_str(), "1SP4ANMNTW4ZC981RV6X9MHGGW");
        }
        let team = ProviderId::for_projection(
            &install(DomainScope::Team),
            &store,
            RecordFamily::WorkCommission,
        );
        assert_ne!(team.workspace(), id.workspace(), "another domain");
        assert_eq!(team.stream(), id.stream());
        let other = ProviderId::for_projection(
            &domain,
            &StoreId::new("hv-control-2").expect("store id"),
            RecordFamily::WorkCommission,
        );
        assert_eq!(other.workspace(), id.workspace());
        assert_ne!(other.stream(), id.stream(), "another store");
    }

    #[test]
    fn read_token_parses_obs1_service_incarnation_epoch() {
        let token = ReadToken::parse("obs1.platform-graph.inc_7.42").expect("valid token");
        assert_eq!(token.service(), "platform-graph");
        assert_eq!(token.incarnation(), "inc_7");
        assert_eq!(token.epoch(), Epoch(42));
        assert_eq!(token.to_string(), "obs1.platform-graph.inc_7.42");
        let zero = ReadToken::parse("obs1.s.i.0").expect("epoch zero is canonical");
        assert_eq!(zero.epoch(), Epoch(0));
        let max = format!("obs1.s.i.{}", u64::MAX);
        assert_eq!(
            ReadToken::parse(&max).expect("u64::MAX").epoch(),
            Epoch(u64::MAX)
        );
    }

    #[test]
    fn malformed_tokens_are_typed_token_invalid() {
        let malformed = [
            "glt1.service.incarnation.1",                    // wrong prefix
            "OBS1.service.incarnation.1",                    // prefix is case-sensitive
            "obs1.service.1",                                // 3 parts
            "obs1.service.incarnation.1.2",                  // 5 parts
            "obs1.service.incarnation.x1",                   // non-numeric epoch
            "obs1.service.incarnation.-1",                   // signed epoch
            "obs1.service.incarnation.+1",                   // signed epoch
            "obs1.service.incarnation.01",                   // non-canonical epoch
            "obs1.service.incarnation.",                     // empty epoch
            "obs1..incarnation.1",                           // empty service
            "obs1.service..1",                               // empty incarnation
            "obs1.serv ice.incarnation.1",                   // out-of-alphabet service
            "obs1.service.incarnation.18446744073709551616", // u64 overflow
            "",
        ];
        for text in malformed {
            assert_eq!(
                ReadToken::parse(text),
                Err(GraphError::TokenInvalid),
                "`{text}` must be the typed TokenInvalid"
            );
        }
        assert_eq!(
            ReadToken::new("svc", "a.b", Epoch(1)),
            Err(GraphError::TokenInvalid),
            "a dot in a label would break the grammar"
        );
    }

    #[test]
    fn partition_home_is_entity_type_slash_two_hex_bucket() {
        let span = EntityType::new("span").expect("type");
        let mut buckets = BTreeSet::new();
        for index in 0..4096u32 {
            let key = format!("key-{index}");
            let home = PartitionId::home(&span, &key);
            let expected_bucket = Sha256::digest(key.as_bytes())[0];
            assert_eq!(home.as_str(), format!("span/{expected_bucket:02x}"));
            assert_eq!(home.entity_type(), "span");
            assert_eq!(home.bucket(), expected_bucket);
            assert_eq!(home, PartitionId::home(&span, &key), "deterministic");
            assert_eq!(PartitionId::parse(home.as_str()), Ok(home.clone()));
            buckets.insert(home.bucket());
        }
        assert_eq!(
            buckets.len(),
            PARTITION_BUCKETS,
            "4096 keys cover all 256 buckets: homes are hash buckets, not one partition per commit"
        );
        for text in [
            "span", "span/0", "span/000", "span/AB", "Span/ab", "span/zz", "/ab",
        ] {
            assert!(
                PartitionId::parse(text).is_err(),
                "`{text}` must be refused"
            );
        }
    }

    /// The entity-type bound is exact at its edge: 64 bytes is admitted and
    /// its partition renders `<64-byte type>/<xx>` (the platform's partition
    /// CHECK is pinned to [`MAX_ENTITY_TYPE_BYTES`]); 65 bytes is refused.
    #[test]
    fn an_entity_type_is_at_most_64_bytes_and_its_partition_renders_it_whole() {
        assert_eq!(MAX_ENTITY_TYPE_BYTES, 64);
        let longest = format!("a{}", "b".repeat(MAX_ENTITY_TYPE_BYTES - 1));
        let admitted = EntityType::new(&longest).expect("a 64-byte type is admitted");
        let partition = PartitionId::new(&admitted, 0xff);
        assert_eq!(partition.as_str(), format!("{longest}/ff"));
        assert_eq!(PartitionId::parse(partition.as_str()), Ok(partition));
        assert!(EntityType::new(&format!("{longest}c")).is_err());
        assert!(EntityType::new("").is_err());
        assert!(EntityType::new("9span").is_err());
    }
}
