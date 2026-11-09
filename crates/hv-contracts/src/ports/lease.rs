//! The credential lease port.
//!
//! Throttle owns the lease record and is the only authority that may mint,
//! renew or revoke one.  The port is deliberately synchronous and clock-free:
//! callers provide no time source and implementations return the timestamps
//! they observed.  A lease record carries a zero-sized [`Redacted`] marker;
//! credential material never crosses this contract.
//!
//! The imported Google integration path has one policy horizon,
//! `LEASE_CLAIMS_TTL_SECS = 600`, rather than separate 15-minute and 8-hour
//! settings.  That established behaviour is retained, so the typed default
//! and maximum below are both 600 seconds.  A future provider may choose a
//! wider range in a new contract version; it must not silently widen this one.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, Limit, Opaque, PAGE_MAX_ITEMS};
use crate::identity::PrincipalRef;
use crate::model::wire_enum;
use crate::tools::secret::LeaseId;

/// The default lifetime used when a caller does not provide one.
pub const LEASE_DEFAULT_TTL_SECS: u64 = 600;
/// The largest lifetime accepted by this port.
pub const LEASE_MAX_TTL_SECS: u64 = 600;

/// A typed lease lifetime in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseTtl(u64);

impl LeaseTtl {
    /// The established platform default (ten minutes).
    pub const DEFAULT: Self = Self(LEASE_DEFAULT_TTL_SECS);
    /// The established platform maximum (ten minutes).
    pub const MAX: Self = Self(LEASE_MAX_TTL_SECS);

    /// Construct a lifetime. Zero is accepted so callers can use it as the
    /// explicit "use the default" request; values are checked by
    /// [`LeaseTtl::resolve`].
    pub const fn seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    /// The number of seconds.
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// Apply the default and maximum rules. An over-maximum request is a
    /// typed refusal rather than a silent extension or truncation.
    pub fn resolve(requested: Option<Self>) -> Result<Self, LeaseRefusal> {
        let requested = requested.unwrap_or(Self::DEFAULT);
        if requested.0 == 0 {
            return Ok(Self::DEFAULT);
        }
        if requested > Self::MAX {
            return Err(LeaseRefusal::TtlOverMaximum {
                requested,
                maximum: Self::MAX,
            });
        }
        Ok(requested)
    }

    /// Clamp an observed provider lifetime to the requested lease lifetime.
    pub const fn clamp(self, observed_secs: u64) -> u64 {
        if self.0 < observed_secs {
            self.0
        } else {
            observed_secs
        }
    }
}

/// A timestamp supplied by the implementation, measured in Unix seconds.
/// Constructing one reads no clock; the caller supplies the value.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct LeaseTimestamp(u64);

impl LeaseTimestamp {
    /// Wrap a Unix-seconds timestamp.
    pub const fn unix_seconds(seconds: u64) -> Self {
        Self(seconds)
    }

    /// The Unix-seconds value.
    pub const fn as_unix_seconds(self) -> u64 {
        self.0
    }
}

wire_enum! {
    /// The closed scope classes a secret lease may cover.
    pub enum LeaseScope {
        /// A credential owned by one workspace.
        Workspace = "workspace",
        /// A coordinator-only credential.
        Coordinator = "coordinator",
        /// A Fleet-only credential.
        Fleet = "fleet",
    }
}

wire_enum! {
    /// The lifecycle state of a lease record.
    pub enum LeaseState {
        /// The lease may be presented until its expiry.
        Active = "active",
        /// The lease reached its expiry.
        Expired = "expired",
        /// The owner revoked the lease before expiry.
        Revoked = "revoked",
    }
}

wire_enum! {
    /// The closed reasons an owner may record when revoking a lease.
    pub enum LeaseRevokeReason {
        /// The caller no longer needs the lease.
        Requested = "requested",
        /// The lease reached its expiry and was closed by maintenance.
        Expired = "expired",
        /// A newer lease superseded this one.
        Superseded = "superseded",
        /// A security policy closed the lease.
        Security = "security",
        /// An operator closed the lease.
        Operator = "operator",
    }
}

/// The authenticated authority that owns a lease.  It is a reference only;
/// resolving it and checking its grants stay with the implementation.
pub type AuthorityRef = PrincipalRef;

/// The bound accepted by a lease list operation.
pub type LeasePageBound = Limit<PAGE_MAX_ITEMS>;

/// A marker proving that material was deliberately withheld from a record.
///
/// The type has no `Serialize` or `Deserialize` implementation.  It carries
/// no bytes and its debug form is always the literal marker.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Redacted;

impl Redacted {
    /// Construct the marker.
    pub const fn new() -> Self {
        Self
    }
}

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The lease record returned by a mint, renewal or list operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRecord {
    /// The opaque lease identity.
    pub lease_id: LeaseId,
    /// The service record or connector identity covered by the lease.
    pub record_id: Id,
    /// The authority that owns and may revoke this lease.
    pub authority: AuthorityRef,
    /// The secret scope covered by this lease.
    pub scope: LeaseScope,
    /// The implementation-provided issue time.
    pub issued_at: LeaseTimestamp,
    /// The implementation-provided expiry time.
    pub expires_at: LeaseTimestamp,
    /// Current lifecycle state.
    pub state: LeaseState,
    /// Material is intentionally absent from the wire record.
    #[serde(skip)]
    pub material: Redacted,
}

/// A bounded page returned by [`LeasePort::list`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeasePage {
    /// The records in this page.
    pub leases: BoundedVec<LeaseRecord, PAGE_MAX_ITEMS>,
    /// An opaque continuation supplied by the implementation, when present.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<Opaque>,
}

/// Why a lease operation was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LeaseRefusal {
    /// The requested lifetime exceeds [`LeaseTtl::MAX`].
    #[error("requested lease ttl {requested:?} exceeds maximum {maximum:?}")]
    TtlOverMaximum {
        /// The refused request.
        requested: LeaseTtl,
        /// The maximum accepted lifetime.
        maximum: LeaseTtl,
    },
    /// The authority is not allowed to operate on the record.
    #[error("lease authority is not allowed")]
    AuthorityForbidden,
    /// The lease or authority store is unavailable.
    #[error("lease authority is unavailable")]
    Unavailable,
    /// The requested lease does not exist.
    #[error("lease not found")]
    NotFound,
    /// The lease is already terminal.
    #[error("lease is already terminal")]
    AlreadyTerminal,
}

/// Throttle's owner-facing credential lease port.
pub trait LeasePort {
    /// Mint a lease for `authority` and `scope`.
    fn mint(
        &self,
        authority: &AuthorityRef,
        scope: LeaseScope,
        requested_ttl: Option<LeaseTtl>,
    ) -> Result<LeaseRecord, LeaseRefusal>;

    /// Renew an existing lease.
    fn renew(
        &self,
        lease_id: &LeaseId,
        requested_ttl: Option<LeaseTtl>,
    ) -> Result<LeaseRecord, LeaseRefusal>;

    /// Revoke an existing lease for a closed reason.
    fn revoke(
        &self,
        lease_id: &LeaseId,
        reason: LeaseRevokeReason,
    ) -> Result<LeaseRecord, LeaseRefusal>;

    /// List leases owned by `authority`, optionally narrowed to one scope.
    fn list(
        &self,
        authority: &AuthorityRef,
        scope: Option<LeaseScope>,
        page: LeasePageBound,
    ) -> Result<LeasePage, LeaseRefusal>;
}
