//! Node enrollment contracts for R2 C4 (BEY-7644), subject to platform review and AR-3 review.
//!
//! The R2 plan, section F, supplies these binding rulings:
//!
//! > The enrollment envelope comes on stdin, or from an operator-provided file at mode 0600 or stricter; any other mode is refused.
//!
//! > Never argv, a URL or the environment. The CLI never writes the code to disk.
//!
//! > Redemption returns standing, the machine principal, machine-team membership and the WorkerHost facts, never a bearer.
//!
//! > register the WorkerHost, with limits at or below the code's (over-limit is refused, never clipped).
//!
//! These types declare the contract; they do not qualify an endpoint or installer.
//! The reader enforces the file-mode rule from hypervibe PR 381 before decoding.
//! `hyper setup --use node --join` reads the JSON [`EnrollmentEnvelope`].
//! The CLI must never log its serialized form or persist its code.
//! The generated binding remains [`super::NodeBootstrap`], with its existing meaning.
//! Neither a bootstrap binding nor these public facts replace enrollment authority.
//!
//! Platform service controls minting, preview, redemption, and WorkerHost registration.
//! Minting requires `team.machine.enroll` for the selected human team.
//! Team admins hold that permission for their team; organization owners and admins hold it for every team.
//! The code grants machine authority only, never a human role.
//! Redemption grants `worker.ops` and `worker.usage` and joins the code's machine team.
//! The machine receives only its host-bound heartbeat, claim, and report operations.
//! The donor bootstrap route and owner/admin host registration authority remain unchanged.
//!
//! Throttle controls session leases and keys. Section F states:
//!
//! > Memory-only worker sessions: lease source `minted`, held only in the signer's lease map.
//!
//! Sessions come from `POST /api/v1/auth/sessions/machine` through the signer.
//! DPoP is a transport header for the node key, never a JSON member here.
//! The HTTP status selects a result document or [`EnrollmentRefusal`] for either endpoint.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ident::{BoundError, Id, OperationId, Revision, Token};
use crate::identity::{PrincipalKind, PrincipalRef};
use crate::model::wire_enum;
use crate::ports::execution::ExecutorId;
use crate::ports::store::OwnerEpoch;

/// The maximum encoded HTTPS origin length, in bytes.
pub const HTTPS_ORIGIN_MAX_BYTES: usize = 256;
/// The minimum enrollment code length, in ASCII bytes.
pub const ENROLLMENT_CODE_MIN_BYTES: usize = 16;
/// The platform's `device_token::MAX_TOKEN_BYTES`, including prefix and separators.
pub const ENROLLMENT_CODE_MAX_BYTES: usize = 256;
/// The largest slot count representable by the platform's WorkerHost row.
pub const HOST_SLOTS_MAX: u32 = i32::MAX as u32;
/// The largest byte ceiling representable by the platform's WorkerHost row.
pub const HOST_BYTES_MAX: u64 = i64::MAX as u64;

/// A static validation error. It never carries supplied text or secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnrollmentValueError {
    /// The origin does not satisfy [`HttpsOrigin`].
    #[error("invalid enrollment HTTPS origin")]
    Origin,
    /// The code does not satisfy [`EnrollmentCode`].
    #[error("invalid enrollment code")]
    Code,
}

/// An HTTPS origin, at most [`HTTPS_ORIGIN_MAX_BYTES`] ASCII bytes.
///
/// The scheme is exactly `https://`. The host is a DNS name, canonical IPv4
/// address, or bracketed IPv6 address. DNS labels contain ASCII letters,
/// digits, and interior hyphens; each label has at most 63 bytes.
/// A final DNS dot is allowed. International names use ASCII punycode.
/// A decimal port from 0 through 65535 is optional. Only an empty path or `/`
/// is allowed. Userinfo, queries, fragments, escapes, and IPv6 zones are refused.
/// The spelling is preserved; the transport must compare resolved origins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct HttpsOrigin(Token<HTTPS_ORIGIN_MAX_BYTES>);

impl HttpsOrigin {
    /// Validate an origin before copying its bytes.
    pub fn new(value: &str) -> Result<Self, EnrollmentValueError> {
        if value.len() > HTTPS_ORIGIN_MAX_BYTES || !valid_origin(value) {
            return Err(EnrollmentValueError::Origin);
        }
        Token::new(value)
            .map(Self)
            .map_err(|_| EnrollmentValueError::Origin)
    }

    /// The validated origin, with its original spelling.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

fn valid_origin(value: &str) -> bool {
    let Some(authority) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty()
        || !authority.is_ascii()
        || authority.bytes().any(|byte| {
            byte.is_ascii_whitespace()
                || byte.is_ascii_control()
                || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'\\' | b'%')
        })
    {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, suffix)) = rest.split_once(']') else {
            return false;
        };
        return host.parse::<Ipv6Addr>().is_ok()
            && (suffix.is_empty() || suffix.strip_prefix(':').is_some_and(valid_port));
    }
    let host = match authority.split_once(':') {
        Some((host, port)) if valid_port(port) => host,
        Some(_) => return false,
        None => authority,
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    // Refuse shorthand, octal, and hexadecimal IPv4 spellings that URL
    // parsers could resolve differently from a DNS name.
    if let Some(last) = host.rsplit('.').next()
        && (last.bytes().all(|byte| byte.is_ascii_digit())
            || last.starts_with("0x")
            || last.starts_with("0X"))
    {
        return host.parse::<Ipv4Addr>().is_ok();
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn valid_port(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u16>().is_ok()
}

struct OriginVisitor;

impl Visitor<'_> for OriginVisitor {
    type Value = HttpsOrigin;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded HTTPS origin")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        HttpsOrigin::new(value).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for HttpsOrigin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(OriginVisitor)
    }
}

/// An admin-issued, single-use secret of 16 through 256 ASCII bytes.
///
/// The alphabet is `A-Z`, `a-z`, `0-9`, `-`, and `_`, without padding.
/// The platform's `device_token.rs` uses `thr_dev_<UUID>_<base64url secret>`
/// and a 256-byte maximum. That spelling fits this alphabet and bound.
/// This contract treats the code as opaque; the platform verifies its contents.
///
/// Debug prints `EnrollmentCode(<redacted>)`. There is deliberately no Display.
///
/// ```compile_fail
/// use hv_contracts::installation::enrollment::EnrollmentCode;
/// fn display_code(code: EnrollmentCode) -> String {
///     format!("{code}")
/// }
/// ```
///
/// There is deliberately no Clone, so the secret has one owner.
///
/// ```compile_fail
/// use hv_contracts::installation::enrollment::EnrollmentCode;
/// fn copy_code(code: &EnrollmentCode) -> EnrollmentCode {
///     code.clone()
/// }
/// ```
///
/// Serialization exposes the code only for enrollment input and request bodies.
/// Callers must never log those bytes. Decode errors discard supplied values.
///
/// The owned bytes are held in `zeroize::Zeroizing` and erased on drop, as for
/// `PastedCode`. Copies outside this value, such as caller and serializer
/// buffers, are not cleared. There is no equality: compare serialized forms.
///
/// ```
/// use hv_contracts::installation::enrollment::EnrollmentCode;
/// fn same_code(a: &EnrollmentCode, b: &EnrollmentCode) -> bool {
///     serde_json::to_string(a).ok() == serde_json::to_string(b).ok()
/// }
/// ```
///
/// ```compile_fail
/// use hv_contracts::installation::enrollment::EnrollmentCode;
/// fn same_code(a: &EnrollmentCode, b: &EnrollmentCode) -> bool {
///     a == b
/// }
/// ```
pub struct EnrollmentCode(zeroize::Zeroizing<String>);

impl EnrollmentCode {
    /// Validate the length and alphabet before copying secret bytes.
    pub fn new(value: &str) -> Result<Self, EnrollmentValueError> {
        if !(ENROLLMENT_CODE_MIN_BYTES..=ENROLLMENT_CODE_MAX_BYTES).contains(&value.len())
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(EnrollmentValueError::Code);
        }
        Ok(Self(zeroize::Zeroizing::new(value.to_owned())))
    }
}

impl fmt::Debug for EnrollmentCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnrollmentCode(<redacted>)")
    }
}

impl Serialize for EnrollmentCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer
            .serialize_str(self.0.as_str())
            .map_err(|_| serde::ser::Error::custom("could not serialize enrollment code"))
    }
}

struct CodeVisitor;

impl Visitor<'_> for CodeVisitor {
    type Value = EnrollmentCode;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a bounded enrollment code")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        EnrollmentCode::new(value).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for EnrollmentCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_str(CodeVisitor)
            .map_err(|_| de::Error::custom(EnrollmentValueError::Code))
    }
}

wire_enum! {
    /// The only envelope schema supported by this contract.
    pub enum EnrollmentSchema {
        /// The JSON node enrollment envelope, version 1.
        V1 = "hypervibe.node-enrollment/1",
    }
}

// A secret can occur in a malformed member name or another field too. Replace
// all document decode errors, including unknown-field errors, with static text.
macro_rules! secret_document {
    ($(#[$doc:meta])* pub struct $name:ident { $( $(#[$field_doc:meta])* pub $field:ident: $ty:ty, )* }) => {
        $(#[$doc])*
        #[derive(Debug, Serialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            $( $(#[$field_doc])* pub $field: $ty, )*
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Wire { $( $field: $ty, )* }
                let wire = Wire::deserialize(deserializer)
                    .map_err(|_| de::Error::custom(concat!("invalid ", stringify!($name))))?;
                Ok(Self { $( $field: wire.$field, )* })
            }
        }
    };
}

secret_document! {
    /// The JSON input to `hyper setup --use node --join` under the PR 381 reader rule.
    pub struct EnrollmentEnvelope {
        /// The fixed schema, `hypervibe.node-enrollment/1`.
        pub schema: EnrollmentSchema,
        /// The HTTPS authority that receives the code.
        pub server: HttpsOrigin,
        /// The admin-issued secret. Never log the serialized envelope.
        pub code: EnrollmentCode,
    }
}

secret_document! {
    /// `POST /api/v1/worker-enrollments/preview`, with DPoP in a transport header.
    /// Preview is non-consuming, rate-limited, and never echoes the code.
    pub struct EnrollmentPreviewRequest {
        /// The admin-issued secret.
        pub code: EnrollmentCode,
    }
}

fn host_limit_error<T: Into<u64>>(value: T, max: T) -> BoundError {
    BoundError::OutOfRange {
        min: 0,
        max: max.into(),
        value: value.into(),
    }
}

macro_rules! host_limit {
    ($(#[$doc:meta])* $name:ident, $integer:ty, $max:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        #[serde(transparent)]
        pub struct $name($integer);

        impl $name {
            /// Validate a nonnegative platform limit without clipping it.
            pub fn new(value: $integer) -> Result<Self, BoundError> {
                if value > $max {
                    return Err(host_limit_error(value, $max));
                }
                Ok(Self(value))
            }

            /// The validated limit.
            pub fn get(self) -> $integer { self.0 }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::new(<$integer>::deserialize(deserializer)?).map_err(de::Error::custom)
            }
        }
    };
}

host_limit! {
    /// Maximum concurrent slots: JSON `u32`, bounded by the platform's nonnegative `i32` storage.
    HostSlots, u32, HOST_SLOTS_MAX
}
host_limit! {
    /// A byte ceiling: JSON `u64`, bounded by the platform's nonnegative `i64` storage.
    HostBytes, u64, HOST_BYTES_MAX
}

/// Capacity limits from platform `schema.rs::WorkerHost` and `execution::HostRegisterRequestDoc`.
///
/// The mirrored names are `max_slots`, `disk_limit_bytes`, and `memory_limit_bytes`.
/// Their unsigned wire widths preserve the registration document's `u32` and `u64`.
/// Their maxima preserve the persisted row's `i32` and `i64`; zero is allowed.
/// An absent byte ceiling means unbounded. Present null is refused.
/// Heartbeat timing, software pins, and isolation mechanisms are not capacity limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostLimits {
    /// Maximum concurrent attempt slots.
    pub max_slots: HostSlots,
    /// Optional disk ceiling, in bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub disk_limit_bytes: Option<HostBytes>,
    /// Optional memory ceiling, in bytes.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub memory_limit_bytes: Option<HostBytes>,
}

/// Whether every proposed capacity is at or below the code's permitted capacity.
/// An absent proposed ceiling exceeds any finite permitted ceiling.
/// No value is clipped. The platform returns `limits_exceeded` on failure.
pub fn limits_within(proposed: &HostLimits, permitted: &HostLimits) -> bool {
    fn bytes_within(proposed: Option<HostBytes>, permitted: Option<HostBytes>) -> bool {
        match (proposed, permitted) {
            (_, None) => true,
            (Some(proposed), Some(permitted)) => proposed <= permitted,
            (None, Some(_)) => false,
        }
    }
    proposed.max_slots <= permitted.max_slots
        && bytes_within(proposed.disk_limit_bytes, permitted.disk_limit_bytes)
        && bytes_within(proposed.memory_limit_bytes, permitted.memory_limit_bytes)
}

/// The code's server identity, fixed at mint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerIdentity {
    /// The server audience identifier, bounded by [`Id`].
    pub audience: Id,
    /// The public HTTPS origin. It must agree with the envelope's authority.
    pub public_base_url: HttpsOrigin,
}

/// A non-consuming preview of the bindings fixed at mint.
/// The machine team belongs to the named human team within the organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentPreview {
    /// The code's non-secret id, minted by the server at issue. It joins this
    /// node's records to the admin's issue receipt without anyone holding the code.
    pub enrollment_id: Id,
    /// The bound organization id.
    pub organization: Id,
    /// The bound human team id.
    pub human_team: Id,
    /// The target machine team id, never an organization default chosen by the node.
    pub machine_team: Id,
    /// The audience and public origin bound to the code.
    pub server: ServerIdentity,
    /// The code's maximum host capacities.
    pub permitted_limits: HostLimits,
    /// Expiry in Unix milliseconds. The platform checks time.
    pub expires_at_unix_ms: u64,
}

secret_document! {
    /// `POST /api/v1/worker-enrollments`, with DPoP in a transport header.
    /// The operation id remains stable across retries. The node cannot select an executor id:
    /// the platform derives it as UUIDv5(host id, `hypervibe.node-executor/1`), rendered as
    /// 32 lowercase hex characters without hyphens, and that rendering is persisted identity.
    pub struct EnrollmentRedeemRequest {
        /// The crate's canonical UUIDv7 logical invocation identity.
        pub operation_id: OperationId,
        /// The admin-issued single-use secret.
        pub code: EnrollmentCode,
        /// Requested capacities. Over-limit proposals are refused, never clipped.
        pub proposed_limits: HostLimits,
    }
}

/// Public evidence of membership in the code's selected machine team.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineTeamMembership {
    /// The machine team id, distinct from the human team id.
    pub machine_team_id: Id,
    /// The membership revision, using the shared revision vocabulary.
    pub revision: Revision,
}

/// Public facts about the WorkerHost registered in the redemption transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerHostFacts {
    /// The WorkerHost id, distinct from the machine, node, and executor ids.
    pub host_id: Id,
    /// Registered capacities at or below the code's capacities.
    pub limits: HostLimits,
}

/// The replayable result of one enrollment transaction, containing no credentials.
///
/// Section F specifies: "It is idempotent on (code id, operation_id, key jkt):
/// a same-operation, same-key replay returns the same result."
/// A different operation or key after redemption receives `enrollment_redeemed`.
/// The server fixes the WorkerHost-to-executor binding here, never the node.
/// The server persists the result with the operation so retries recover these same facts.
/// The installer uses the existing [`super::NodeBootstrap`] for generated node bindings.
/// Its public WorkerHost id and machine-team membership can appear in an
/// activation receipt. They do not reinterpret `node_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRedemption {
    /// The code's non-secret id, the same value the preview returned. The
    /// node's installation receipt carries it for audit, never the code.
    pub enrollment_id: Id,
    /// The logical invocation that redeemed the code.
    pub operation_id: OperationId,
    /// The worker standing id, never a session bearer.
    pub standing_id: Id,
    /// The machine principal in the bound organization. Other kinds are refused.
    #[serde(deserialize_with = "machine_principal")]
    pub machine_principal: PrincipalRef,
    /// Membership in the selected machine team.
    pub machine_team: MachineTeamMembership,
    /// The registered host and its accepted capacities.
    pub worker_host: WorkerHostFacts,
    /// The executor ledger bound by the server at redemption.
    pub executor_id: ExecutorId,
    /// The node's first fence epoch for the claim route.
    pub owner_epoch: OwnerEpoch,
}

fn machine_principal<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PrincipalRef, D::Error> {
    let principal = PrincipalRef::deserialize(deserializer)?;
    if principal.kind != PrincipalKind::Machine {
        return Err(de::Error::custom("enrollment requires a machine principal"));
    }
    Ok(principal)
}

wire_enum! {
    /// Closed refusals returned by preview or redemption. No refusal echoes the code.
    pub enum EnrollmentRefusalCode {
        /// The code has expired.
        EnrollmentExpired = "enrollment_expired",
        /// An authorized administrator revoked the code.
        EnrollmentRevoked = "enrollment_revoked",
        /// The code was redeemed; only its original operation and key may replay.
        EnrollmentRedeemed = "enrollment_redeemed",
        /// Proposed limits exceed the code's limits. They are refused, never clipped.
        LimitsExceeded = "limits_exceeded",
        /// The platform cannot resolve the supplied enrollment code.
        EnrollmentUnknown = "enrollment_unknown",
    }
}

/// A refusal body for either enrollment endpoint. It contains no submitted secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRefusal {
    /// The closed refusal reason.
    pub code: EnrollmentRefusalCode,
}
