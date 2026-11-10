//! The credential lease port.
//!
//! Throttle owns the lease record and is the only authority that may mint,
//! renew or revoke one.  The port is deliberately synchronous and clock-free:
//! callers provide no time source and implementations return the timestamps
//! they observed.  A lease record carries a zero-sized [`Redacted`] marker;
//! credential material never crosses this contract.
//!
//! Requests have an absolute eight-hour ceiling. Each implementation declares
//! its own default and maximum through [`LeaseLimits`], within that ceiling.
//! An undeclared default is fifteen minutes. The Google integration declares
//! 600 seconds for both limits, retaining its established horizon.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, Limit, Opaque, PAGE_MAX_ITEMS};
use crate::identity::PrincipalRef;
use crate::model::wire_enum;
use crate::tools::secret::LeaseId;

/// The default lifetime when an implementation declares none (fifteen minutes).
pub const LEASE_DEFAULT_TTL: LeaseTtl = LeaseTtl::seconds(15 * 60);
/// The absolute lifetime ceiling for every implementation (eight hours).
pub const LEASE_TTL_CEILING: LeaseTtl = LeaseTtl::seconds(8 * 60 * 60);

/// A typed lease lifetime in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseTtl(u64);

impl LeaseTtl {
    /// The fallback default when an implementation declares none.
    pub const DEFAULT: Self = LEASE_DEFAULT_TTL;
    /// The absolute ceiling, independent of an implementation's maximum.
    pub const MAX: Self = LEASE_TTL_CEILING;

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

    /// Apply the contract fallback and absolute ceiling. An over-ceiling
    /// request is a typed refusal. Implementations use [`LeaseLimits::resolve`]
    /// to apply their declared default and maximum as well.
    pub fn resolve(requested: Option<Self>) -> Result<Self, LeaseRefusal> {
        LeaseLimits {
            default: Self::DEFAULT,
            max: Self::MAX,
        }
        .resolve(requested)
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

/// An implementation's lifetime policy, bounded by [`LEASE_TTL_CEILING`].
/// This is an implementation-supplied value, not a wire document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseLimits {
    /// The lifetime used for an absent or zero request.
    pub default: LeaseTtl,
    /// The implementation's maximum lifetime.
    pub max: LeaseTtl,
}

impl LeaseLimits {
    /// Construct limits, using [`LEASE_DEFAULT_TTL`] for an undeclared default.
    /// Refuse unless `default <= max <= LEASE_TTL_CEILING`.
    pub fn new(default: Option<LeaseTtl>, max: LeaseTtl) -> Result<Self, LeaseRefusal> {
        let default = default.unwrap_or(LEASE_DEFAULT_TTL);
        if default > max || max > LEASE_TTL_CEILING {
            return Err(LeaseRefusal::InvalidLimits { default, max });
        }
        Ok(Self { default, max })
    }

    /// Validate the declared limits, refuse requests above the absolute
    /// ceiling, then clamp to this implementation's maximum. Zero and absent
    /// requests use the implementation's default.
    pub fn resolve(self, requested: Option<LeaseTtl>) -> Result<LeaseTtl, LeaseRefusal> {
        Self::new(Some(self.default), self.max)?;
        let requested = match requested {
            None | Some(LeaseTtl(0)) => self.default,
            Some(ttl) => ttl,
        };
        if requested > LEASE_TTL_CEILING {
            return Err(LeaseRefusal::TtlOverMaximum {
                requested,
                maximum: LEASE_TTL_CEILING,
            });
        }
        Ok(LeaseTtl::seconds(self.max.clamp(requested.as_secs())))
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
    /// The requested lifetime exceeds [`LEASE_TTL_CEILING`].
    #[error("requested lease ttl {requested:?} exceeds maximum {maximum:?}")]
    TtlOverMaximum {
        /// The refused request.
        requested: LeaseTtl,
        /// The maximum accepted lifetime.
        maximum: LeaseTtl,
    },
    /// The implementation's limits violate `default <= max <= LEASE_TTL_CEILING`.
    #[error("invalid lease limits: default {default:?}, maximum {max:?}")]
    InvalidLimits {
        /// The declared or fallback default.
        default: LeaseTtl,
        /// The declared maximum.
        max: LeaseTtl,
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
    /// The implementation's declared default and maximum. Mint and renewal
    /// validate and apply these through [`LeaseLimits::resolve`].
    fn limits(&self) -> LeaseLimits;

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
