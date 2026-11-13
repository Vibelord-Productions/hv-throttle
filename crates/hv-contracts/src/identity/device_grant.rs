//! Device grant decisions for one authenticated connection (BEY-8017).
//!
//! A record lists only decided grants. An id in neither list is undecided,
//! which means unknown. The lists preserve recorded order and never overlap.
//! A connection reference authenticates nobody; the adapter resolves it from
//! trusted authentication and checks its deployment and organization scope.

pub mod schema;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Name, Token};
use crate::model::{WireEnum, wire_enum};

/// The versioned schema of a device grant record. There is no version member.
pub const DEVICE_GRANT_RECORD_SCHEMA: &str = "hypervibe.device-grants/1";
/// Maximum encoded record size, checked before JSON parsing.
pub const DEVICE_GRANT_RECORD_MAX_BYTES: usize = 4096;
/// Maximum entries in either list, derived from the closed grant vocabulary.
pub const DEVICE_GRANT_LIST_MAX: usize = DeviceGrantId::ALL.len();
/// Length of each canonical UUID in a connection reference.
pub const DEVICE_CONNECTION_UUID_BYTES: usize = 36;

wire_enum! {
    /// The closed set of device grant ids. Unknown ids refuse the whole record.
    pub enum DeviceGrantId {
        /// Open PTY sessions and answer agents, subject to other admission checks.
        Interactive = "device:interactive",
    }
}

wire_enum! {
    /// Why a recorded decision withholds a device grant.
    pub enum DeviceGrantWithheldReason {
        /// The paired device has no recorded grant decision yet.
        PairingIncomplete = "pairing_incomplete",
        /// The desktop refused the grant at pairing.
        NotGrantedAtPairing = "not_granted_at_pairing",
        /// Team policy withholds the grant.
        TeamPolicy = "team_policy",
        /// The grant was revoked.
        Revoked = "revoked",
    }
}

/// Why no device grant record can be returned. No raw store error is carried.
///
/// `InvalidRecord` keeps the closed `invalid_record` wire spelling and adds a
/// short local detail for logs and tests. The detail never crosses the wire.
#[derive(Clone, Copy, Debug, PartialOrd, Ord)]
pub enum DeviceGrantReadError {
    /// No record exists for this connection, or the connection is invisible.
    NotRecorded,
    /// The required storage migration has not been applied.
    MigrationPending,
    /// Storage, transport, permissions, a timeout, or a lock prevented the read.
    Unavailable,
    /// The record is malformed, oversized, unsupported, or inconsistent.
    /// Adapters also use this for an embedded connection or revision mismatch.
    InvalidRecord { detail: &'static str },
}

impl DeviceGrantReadError {
    const INVALID_DEFAULT: Self = Self::InvalidRecord {
        detail: "invalid record",
    };

    fn invalid(detail: &'static str) -> Self {
        Self::InvalidRecord { detail }
    }

    /// The local refusal detail, when the record itself was invalid.
    pub fn detail(self) -> Option<&'static str> {
        match self {
            Self::InvalidRecord { detail } => Some(detail),
            _ => None,
        }
    }
}

impl PartialEq for DeviceGrantReadError {
    fn eq(&self, other: &Self) -> bool {
        self.wire() == other.wire()
    }
}

impl Eq for DeviceGrantReadError {}

impl WireEnum for DeviceGrantReadError {
    const ALL: &'static [Self] = &[
        Self::NotRecorded,
        Self::MigrationPending,
        Self::Unavailable,
        Self::INVALID_DEFAULT,
    ];

    fn wire(self) -> &'static str {
        match self {
            Self::NotRecorded => "not_recorded",
            Self::MigrationPending => "migration_pending",
            Self::Unavailable => "unavailable",
            Self::InvalidRecord { .. } => "invalid_record",
        }
    }
}

impl std::fmt::Display for DeviceGrantReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRecord { detail } => write!(f, "invalid_record: {detail}"),
            _ => f.write_str(self.wire()),
        }
    }
}

impl std::error::Error for DeviceGrantReadError {}

impl Serialize for DeviceGrantReadError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.wire())
    }
}

impl<'de> Deserialize<'de> for DeviceGrantReadError {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_wire(&text).ok_or_else(|| serde::de::Error::custom("unknown device grant error"))
    }
}

/// A canonical lowercase UUID used in a connection reference, exactly 36 bytes.
/// It imposes no UUID version restriction and grants no authority.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(
    try_from = "Token<DEVICE_CONNECTION_UUID_BYTES>",
    into = "Token<DEVICE_CONNECTION_UUID_BYTES>"
)]
pub struct DeviceConnectionUuid(Token<DEVICE_CONNECTION_UUID_BYTES>);

impl DeviceConnectionUuid {
    /// Parse lowercase hex groups separated by hyphens at the UUID positions.
    pub fn new(text: &str) -> Result<Self, DeviceGrantReadError> {
        let value =
            Token::new(text).map_err(|_| DeviceGrantReadError::invalid("connection uuid"))?;
        Self::try_from(value)
    }

    /// The canonical UUID text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<Token<DEVICE_CONNECTION_UUID_BYTES>> for DeviceConnectionUuid {
    type Error = DeviceGrantReadError;

    fn try_from(value: Token<DEVICE_CONNECTION_UUID_BYTES>) -> Result<Self, Self::Error> {
        let text = value.as_str();
        if text.len() == DEVICE_CONNECTION_UUID_BYTES
            && text.bytes().enumerate().all(|(index, byte)| match index {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            })
        {
            Ok(Self(value))
        } else {
            Err(DeviceGrantReadError::invalid("connection uuid"))
        }
    }
}

impl From<DeviceConnectionUuid> for Token<DEVICE_CONNECTION_UUID_BYTES> {
    fn from(value: DeviceConnectionUuid) -> Self {
        value.0
    }
}

/// A connection in one deployment and organization, resolved by authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConnectionRef {
    /// The deployment that serves the connection.
    pub deployment_id: DeviceConnectionUuid,
    /// The organization that contains the connection.
    pub organization_id: DeviceConnectionUuid,
    /// The authenticated device connection, never a session or user id.
    pub connection_id: DeviceConnectionUuid,
}

impl DeviceConnectionRef {
    /// Validate all three UUIDs without performing a lookup.
    pub fn new(
        deployment_id: &str,
        organization_id: &str,
        connection_id: &str,
    ) -> Result<Self, DeviceGrantReadError> {
        Ok(Self {
            deployment_id: DeviceConnectionUuid::new(deployment_id)?,
            organization_id: DeviceConnectionUuid::new(organization_id)?,
            connection_id: DeviceConnectionUuid::new(connection_id)?,
        })
    }
}

/// One recorded decision to withhold a grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WithheldDeviceGrant {
    /// The grant withheld.
    pub grant: DeviceGrantId,
    /// The closed reason for withholding it.
    pub reason: DeviceGrantWithheldReason,
}

/// One complete snapshot of the decisions recorded for a connection.
/// Empty lists are valid: every grant is then undecided, never implicitly granted.
/// Private fields and checked decoding preserve the invariants in Rust too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "DeviceGrantRecordWire", into = "DeviceGrantRecordWire")]
pub struct DeviceGrantRecord {
    connection: DeviceConnectionRef,
    revision: u64,
    grants: BoundedVec<DeviceGrantId, DEVICE_GRANT_LIST_MAX>,
    withheld: BoundedVec<WithheldDeviceGrant, DEVICE_GRANT_LIST_MAX>,
}

impl DeviceGrantRecord {
    /// Validate a snapshot: positive signed-64-bit revision, bounded, unique,
    /// disjoint lists, and at most [`DEVICE_GRANT_RECORD_MAX_BYTES`] encoded bytes.
    /// Neither list needs to contain every known id. Stored order is preserved.
    pub fn new(
        connection: DeviceConnectionRef,
        revision: u64,
        grants: Vec<DeviceGrantId>,
        withheld: Vec<WithheldDeviceGrant>,
    ) -> Result<Self, DeviceGrantReadError> {
        if revision == 0 || revision > i64::MAX as u64 {
            return Err(DeviceGrantReadError::invalid("revision"));
        }
        let grants =
            BoundedVec::new(grants).map_err(|_| DeviceGrantReadError::invalid("grants bound"))?;
        let withheld = BoundedVec::new(withheld)
            .map_err(|_| DeviceGrantReadError::invalid("withheld bound"))?;
        for (index, grant) in grants.iter().enumerate() {
            if grants[..index].contains(grant) {
                return Err(DeviceGrantReadError::invalid("duplicate grant"));
            }
        }
        for (index, entry) in withheld.iter().enumerate() {
            if grants.contains(&entry.grant)
                || withheld[..index]
                    .iter()
                    .any(|prior| prior.grant == entry.grant)
            {
                return Err(DeviceGrantReadError::invalid("duplicate grant"));
            }
        }
        let record = Self {
            connection,
            revision,
            grants,
            withheld,
        };
        let bytes =
            serde_json::to_vec(&record).map_err(|_| DeviceGrantReadError::invalid("encoding"))?;
        if bytes.len() > DEVICE_GRANT_RECORD_MAX_BYTES {
            return Err(DeviceGrantReadError::invalid("record byte bound"));
        }
        Ok(record)
    }

    /// The connection this snapshot describes.
    pub fn connection(&self) -> &DeviceConnectionRef {
        &self.connection
    }

    /// The positive revision, at most `i64::MAX` for both SQL dialects.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Recorded grants, in stored order.
    pub fn grants(&self) -> &[DeviceGrantId] {
        &self.grants
    }

    /// Recorded withheld grants, in stored order.
    pub fn withheld(&self) -> &[WithheldDeviceGrant] {
        &self.withheld
    }
}

/// The strict typed wire form rejects duplicate JSON members at every object.
/// Decode directly into it, never through a map that could discard duplicates.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceGrantRecordWire {
    schema: Name,
    connection: DeviceConnectionRef,
    revision: u64,
    grants: BoundedVec<DeviceGrantId, DEVICE_GRANT_LIST_MAX>,
    withheld: BoundedVec<WithheldDeviceGrant, DEVICE_GRANT_LIST_MAX>,
}

impl TryFrom<DeviceGrantRecordWire> for DeviceGrantRecord {
    type Error = DeviceGrantReadError;

    fn try_from(wire: DeviceGrantRecordWire) -> Result<Self, Self::Error> {
        if wire.schema.as_str() != DEVICE_GRANT_RECORD_SCHEMA {
            return Err(DeviceGrantReadError::invalid("schema"));
        }
        Self::new(
            wire.connection,
            wire.revision,
            wire.grants.into_inner(),
            wire.withheld.into_inner(),
        )
    }
}

impl From<DeviceGrantRecord> for DeviceGrantRecordWire {
    fn from(record: DeviceGrantRecord) -> Self {
        Self {
            schema: Name::new(DEVICE_GRANT_RECORD_SCHEMA).expect("bounded schema constant"),
            connection: record.connection,
            revision: record.revision,
            grants: record.grants,
            withheld: record.withheld,
        }
    }
}

/// Decode one record for both storage adapters. Oversized input is refused
/// before parsing; every syntax or validation failure maps to `InvalidRecord`.
/// Unknown ids, reasons, members, and duplicate members refuse the whole record.
pub fn decode(bytes: &[u8]) -> Result<DeviceGrantRecord, DeviceGrantReadError> {
    if bytes.len() > DEVICE_GRANT_RECORD_MAX_BYTES {
        return Err(DeviceGrantReadError::invalid("input byte bound"));
    }
    serde_json::from_slice(bytes).map_err(|_| DeviceGrantReadError::invalid("parse or validation"))
}
