//! ExecutionGrant/1 — the signed, short-lived, revocable execution authority a
//! worker attempt presents at the edge (Reality Refinery v1 contracts §4,
//! plan card P2.0).
//!
//! This module is the PLATFORM-FREE wire half of the execution seam: claims,
//! signer, verifier, the attempt-carrier header name, the §8 refusal codes and
//! document, and the `ExecutionAuthority` port the edge consults before supply
//! admission (its refusals are complete §8 documents).
//! No `throttle-platform` dependency, no database, no clock policy beyond the
//! bounded skew a verifier applies. Issuance (`POST /api/v1/execution/grants`)
//! and the fence feed live in the platform and RC crates (P2.2, P2.3).
//!
//! ExecutionGrant/2 (CAD-529) is the client-bearing carrier: the same claim
//! set plus `client_id` and `client_incarnation` (both required at version
//! 2, both forbidden at version 1) and a `revocation_ref` naming the
//! platform's attempt key. The verifier accepts versions 1 and 2 and refuses
//! every other; a clientless claim set stays byte-identical to version 1.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Wire schema name carried in every ExecutionGrant claim set (/1 and /2).
pub const EXECUTION_GRANT_SCHEMA: &str = "throttle.execution-grant";
/// Wire schema version of a CLIENTLESS carrier (ExecutionGrant/1). Adding,
/// removing or re-typing a claim is a bump.
pub const EXECUTION_GRANT_VERSION: u32 = 1;
/// Wire schema version of a CLIENT-BEARING carrier (ExecutionGrant/2,
/// CAD-529): the ExecutionGrant/1 claim set plus `client_id` and
/// `client_incarnation`, both required, and a `revocation_ref` that names the
/// platform's attempt key ([`EXECUTION_FENCE_REF_PREFIX`] + canonical UUID),
/// which is the key the edge's fence view looks a v2 carrier up by. Any other
/// version (0, 3, …) is refused.
pub const EXECUTION_GRANT_VERSION_CLIENT: u32 = 2;
/// The `revocation_ref` spelling the platform mints
/// (`execution.fences/<attempt key>`): the attempt's fence feed handle. On an
/// ExecutionGrant/2 carrier its suffix MUST be the canonical lowercase UUID of
/// the attempt row, because two clients may carry the same Worlds attempt id
/// and only the attempt key tells their fences apart.
pub const EXECUTION_FENCE_REF_PREFIX: &str = "execution.fences/";
/// Words the Worlds `refinery-client-ref/1` grammar reserves (scope words and
/// resource kinds that can never name a client; Worlds CAD-2131,
/// `refineryclient/ref.go` `reservedClientIDs` at worlds `26f84521b`): a v2
/// carrier naming one is refused.
pub const RESERVED_CLIENT_IDS: [&str; 4] = ["client", "general", "home", "control"];
/// The client incarnation prefix (`inc-<32 lowercase hex>`).
const CLIENT_INCARNATION_PREFIX: &str = "inc-";
/// The only audience this verifier admits. Tool grants say `tool-gateway`;
/// the two authorities never cross (contracts §4 "Model and tool grants have
/// different audiences").
pub const EXECUTION_GRANT_AUDIENCE: &str = "execution-gateway";
/// Hard ceiling on `exp - iat`. Renewal issues a new grant; it never stretches
/// one (v1 plan D10: renew extends expiry without changing the epoch).
pub const MAX_LIFETIME_SECS: u64 = 900;
/// The request header a worker relay injects with the grant token, declared
/// once in `hv_contracts::attempt` and re-exported here. The forwarder's Codex
/// allowlist (`forwarder.rs` `codex_header_allowed`) does not name it, so it is
/// dropped before upstream by construction.
pub use hv_contracts::attempt::ATTEMPT_CARRIER_HEADER;
/// Tolerated clock disagreement between issuer and verifier, in seconds.
pub const CLOCK_SKEW_SECS: u64 = 30;
/// Upper bound on `max_outstanding`; a grant asking for more is malformed.
pub const MAX_OUTSTANDING_CEILING: u32 = 256;
/// The `resource_class` of a QUALIFICATION PROBE (card P2.6): the one grant
/// the platform issues for a `(profile_digest, model)` that holds no `pass`
/// yet, so the qualifier can perform the single bounded request whose receipt
/// becomes the qualification's evidence. The platform bounds the class (one
/// lease of at most 300 s, never renewed, one outstanding dispatch, one open
/// probe per profile and model, an attempt under `rr-attempt/qualification/`);
/// the edge, which judges every other carrier against its qualification view,
/// exempts a carrier of this class from that one check — see
/// [`ExecutionGrant::is_qualification_probe`]. The platform spells the same
/// name (`throttle_platform::execution::grants::QUALIFICATION_RESOURCE_CLASS`);
/// the RC composition, which depends on both crates, pins the two equal.
pub const QUALIFICATION_RESOURCE_CLASS: &str = "qualification";

const MAX_GRANT_BYTES: usize = 64 * 1024;
const MAX_LIVE_NONCES: usize = 4_096;
const MAX_LIVE_NONCE_BYTES: usize = 1024 * 1024;
const NONCE_ENTRY_CHARGE: usize = 96;
/// The identifier bound of the grant grammar (principal, lane, workspace,
/// project, run, authority references). The aggregate paid ceiling
/// (`paid_ceiling::MAX_CEILING_IDENTIFIER_LEN`) shares it, so every project a
/// binding can name can also be given a ceiling.
pub(crate) const MAX_IDENTIFIER_LEN: usize = 200;
const MAX_RESOURCE_CLASS_LEN: usize = 64;
/// Worlds' attempt namespace (`refinerytypes/ids.go` `NamespaceAttempt`).
const ATTEMPT_NAMESPACE: &str = "rr-attempt/";
/// Worlds' `PrefixedSHA256` spelling (v1 plan D6).
const DIGEST_PREFIX: &str = "sha256:";

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

/// The closed set of model-route operations a grant may allow. Each maps to
/// exactly one Codex route the edge serves; anything else at the edge is not
/// an execution operation and a grant cannot name it.
///
/// Variant order is the wire sort order of `allowed_operations`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ExecutionOperation {
    #[serde(rename = "codex.responses")]
    CodexResponses,
    #[serde(rename = "codex.responses.compact")]
    CodexResponsesCompact,
    #[serde(rename = "codex.models")]
    CodexModels,
}

impl ExecutionOperation {
    /// Every operation, in wire sort order.
    pub const ALL: [Self; 3] = [
        Self::CodexResponses,
        Self::CodexResponsesCompact,
        Self::CodexModels,
    ];

    /// The `allowed_operations` spelling.
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::CodexResponses => "codex.responses",
            Self::CodexResponsesCompact => "codex.responses.compact",
            Self::CodexModels => "codex.models",
        }
    }

    /// The exact edge route path this operation authorizes.
    pub fn path(self) -> &'static str {
        match self {
            Self::CodexResponses => "/backend-api/codex/responses",
            Self::CodexResponsesCompact => "/backend-api/codex/responses/compact",
            Self::CodexModels => "/backend-api/codex/models",
        }
    }

    /// Exact-match a request path to an operation. Query strings, trailing
    /// slashes and every other route are `None`: not an execution operation.
    pub fn from_path(path: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|op| op.path() == path)
    }
}

impl std::fmt::Display for ExecutionOperation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.wire_name())
    }
}

// ---------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------

/// The ExecutionGrant/1 claim set (contracts §4 required claims). Public
/// fields so the issuing side (P2.2) constructs it directly; the signer and
/// verifier both run [`Self::validate`], so an issuer cannot mint what a
/// verifier would refuse.
///
/// `iss` is the deployment key id — the RFC 7638 thumbprint of the Ed25519
/// signing key (see [`deployment_key_id`]) — so a claim set always names the
/// exact key that signed it.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionGrantClaims {
    pub schema: String,
    pub version: u32,
    #[serde(rename = "iss")]
    pub issuer: String,
    #[serde(rename = "aud")]
    pub audience: String,
    /// Canonical lowercase UUID; the revocation and receipt correlation key.
    pub grant_id: String,
    /// Team/allocation UUID the attempt's supply is drawn from.
    pub team_id: String,
    /// Enrolled worker host (machine) UUID the grant was issued to.
    pub host_id: String,
    /// Worlds attempt id in the `rr-attempt/` namespace.
    pub attempt_id: String,
    /// Lease-tenure epoch; a fence advances it and old-epoch grants are refused.
    pub epoch: u64,
    /// `sha256:<hex>` naming the closure this grant authorizes.
    ///
    /// The convention fixed by card B1 of Refineries 0.6 P2 (P2-D2): a
    /// DESCRIPTOR digest is taken over the descriptor's
    /// `world.record-json/1` canonical bytes, and at `WorkerAttempt/2`
    /// (`hv_node_runtime::attempt::descriptor`) those bytes EMBED
    /// `semantic.input_manifest_digest`. The controller's input-manifest
    /// digest is therefore a MEMBER of the closure a descriptor digest
    /// covers and is never a substitute for it — the confusion `DEF-1377`
    /// records.
    ///
    /// What is carried in THIS field today is the controller's
    /// input-manifest digest: worlds `refinerycontrol/attempts.go:323` fills
    /// the grant request's `DescriptorDigest` with `a.InputManifestDigest`.
    /// The pod bridge accordingly admits this claim when it equals EITHER
    /// Worlds' launch-time manifest digest OR the descriptor digest the
    /// bridge recomputes for the attempt, and refuses anything else before
    /// it launches (`apps/throttle-rc/src/worker/bridge.rs`
    /// `verify_digest_convention`). Carrying the two digests as two claims —
    /// so that a descriptor digest can be asserted independently of the
    /// manifest digest it embeds — is the OPEN P2-D2 item; `DEF-1377` stays
    /// `mitigated` until it is decided.
    pub descriptor_digest: String,
    /// `sha256:<hex>` of the qualified worker profile.
    pub profile_digest: String,
    /// Supply class the grant draws on, e.g. `codex.subscription`.
    pub resource_class: String,
    /// Exact model-route operations; empty grants nothing and is refused.
    pub allowed_operations: BTreeSet<ExecutionOperation>,
    /// Maximum concurrently outstanding requests under this grant.
    pub max_outstanding: u32,
    #[serde(rename = "iat")]
    pub issued_at: u64,
    #[serde(rename = "nbf")]
    pub not_before: u64,
    #[serde(rename = "exp")]
    pub expires_at: u64,
    /// Controller generation that issued the grant; fences compare against it.
    pub controller_generation: u64,
    /// Where the current revocation state for this attempt is published.
    pub revocation_ref: String,
    /// Single-spend request nonce (see [`ExecutionGrantVerifier::admit`]).
    pub nonce: String,
    /// ExecutionGrant/2 only (CAD-529): the Worlds client the attempt belongs
    /// to, `^[a-z][a-z0-9-]{1,62}$` and not a [`RESERVED_CLIENT_IDS`] word.
    /// Absent (and never serialized) on an ExecutionGrant/1 carrier, so a
    /// clientless claim set is byte-identical to what P2.0 signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// ExecutionGrant/2 only: the client database incarnation
    /// (`inc-<32 lowercase hex>`), minted by the Worlds lifecycle owner per
    /// client-database (re)creation. Present exactly when `client_id` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_incarnation: Option<String>,
}

impl ExecutionGrantClaims {
    /// Validate every bounded claim against the expected issuer at `now`.
    /// Structural faults are [`ExecutionGrantError::Invalid`]; only the time
    /// window yields [`ExecutionGrantError::NotYetValid`] / [`ExecutionGrantError::Expired`].
    pub fn validate(&self, issuer: &str, now: u64) -> Result<(), ExecutionGrantError> {
        use ExecutionGrantError::Invalid;
        if self.schema != EXECUTION_GRANT_SCHEMA {
            return Err(Invalid(
                "schema or version is not ExecutionGrant/1 or ExecutionGrant/2",
            ));
        }
        match self.version {
            EXECUTION_GRANT_VERSION => {
                if self.client_id.is_some() || self.client_incarnation.is_some() {
                    return Err(Invalid("an ExecutionGrant/1 carrier carries no client"));
                }
            }
            EXECUTION_GRANT_VERSION_CLIENT => {
                let (Some(client_id), Some(incarnation)) = (
                    self.client_id.as_deref(),
                    self.client_incarnation.as_deref(),
                ) else {
                    return Err(Invalid(
                        "an ExecutionGrant/2 carrier carries client_id and client_incarnation",
                    ));
                };
                if !valid_client_id(client_id) {
                    return Err(Invalid(
                        "client id is outside the refinery-client-ref/1 grammar or reserved",
                    ));
                }
                if !valid_client_incarnation(incarnation) {
                    return Err(Invalid("client incarnation is not inc-<32 lowercase hex>"));
                }
                if fence_key(&self.revocation_ref).is_none() {
                    return Err(Invalid(
                        "an ExecutionGrant/2 revocation reference names no attempt key",
                    ));
                }
            }
            _ => {
                return Err(Invalid(
                    "schema or version is not ExecutionGrant/1 or ExecutionGrant/2",
                ));
            }
        }
        if self.audience != EXECUTION_GRANT_AUDIENCE {
            return Err(Invalid("audience is not execution-gateway"));
        }
        if self.issuer != issuer {
            return Err(Invalid("issuer is not the deployment key id"));
        }
        if !canonical_uuid(&self.grant_id)
            || !canonical_uuid(&self.team_id)
            || !canonical_uuid(&self.host_id)
        {
            return Err(Invalid(
                "grant, team and host ids must be canonical lowercase UUIDs",
            ));
        }
        if !worlds_attempt_id(&self.attempt_id) {
            return Err(Invalid("attempt id is outside the rr-attempt namespace"));
        }
        if !prefixed_sha256(&self.descriptor_digest) || !prefixed_sha256(&self.profile_digest) {
            return Err(Invalid(
                "descriptor and profile digests must be sha256:<hex>",
            ));
        }
        if !safe_resource_class(&self.resource_class) {
            return Err(Invalid("resource class is invalid"));
        }
        if self.allowed_operations.is_empty() {
            return Err(Invalid("allowed operations must not be empty"));
        }
        if self.max_outstanding == 0 || self.max_outstanding > MAX_OUTSTANDING_CEILING {
            return Err(Invalid("max outstanding is zero or above the ceiling"));
        }
        if self.issued_at == 0 || self.not_before == 0 || self.expires_at == 0 {
            return Err(Invalid("time claims must be nonzero"));
        }
        if self.not_before.abs_diff(self.issued_at) > CLOCK_SKEW_SECS {
            return Err(Invalid(
                "not-before must sit within clock skew of issued-at",
            ));
        }
        if self.expires_at <= self.not_before {
            return Err(Invalid("expiry must follow not-before"));
        }
        let lifetime = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or(Invalid("expiry precedes issued-at"))?;
        if lifetime > MAX_LIFETIME_SECS {
            return Err(Invalid("lifetime exceeds the 900 second ceiling"));
        }
        if !safe_identifier(&self.revocation_ref, MAX_IDENTIFIER_LEN) {
            return Err(Invalid("revocation reference is invalid"));
        }
        if !safe_identifier(&self.nonce, MAX_IDENTIFIER_LEN) {
            return Err(Invalid("nonce is invalid"));
        }
        if now.saturating_add(CLOCK_SKEW_SECS) < self.not_before {
            return Err(ExecutionGrantError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(ExecutionGrantError::Expired);
        }
        Ok(())
    }
}

/// A verified grant: signature checked, every claim validated, revocation
/// list consulted. Holding one does not mean its nonce was spent — see
/// [`ExecutionGrantVerifier::admit`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExecutionGrant {
    claims: ExecutionGrantClaims,
}

impl ExecutionGrant {
    pub fn claims(&self) -> &ExecutionGrantClaims {
        &self.claims
    }

    pub fn grant_id(&self) -> &str {
        &self.claims.grant_id
    }

    pub fn team_id(&self) -> &str {
        &self.claims.team_id
    }

    pub fn host_id(&self) -> &str {
        &self.claims.host_id
    }

    pub fn attempt_id(&self) -> &str {
        &self.claims.attempt_id
    }

    pub fn epoch(&self) -> u64 {
        self.claims.epoch
    }

    pub fn expires_at(&self) -> u64 {
        self.claims.expires_at
    }

    pub fn max_outstanding(&self) -> u32 {
        self.claims.max_outstanding
    }

    /// The Worlds client of an ExecutionGrant/2 carrier; `None` on v1.
    pub fn client_id(&self) -> Option<&str> {
        self.claims.client_id.as_deref()
    }

    /// The client incarnation of an ExecutionGrant/2 carrier; `None` on v1.
    pub fn client_incarnation(&self) -> Option<&str> {
        self.claims.client_incarnation.as_deref()
    }

    /// Whether this is an ExecutionGrant/2 (client-bearing) carrier.
    pub fn is_client_carrier(&self) -> bool {
        self.claims.version == EXECUTION_GRANT_VERSION_CLIENT
    }

    /// The platform attempt key an ExecutionGrant/2 carrier's signed
    /// `revocation_ref` names — the key the edge's fence view looks a v2
    /// carrier up by. `None` on a v1 carrier, which is fenced by its Worlds
    /// attempt id exactly as before.
    pub fn attempt_key(&self) -> Option<&str> {
        if !self.is_client_carrier() {
            return None;
        }
        fence_key(&self.claims.revocation_ref)
    }

    pub fn allows(&self, operation: ExecutionOperation) -> bool {
        self.claims.allowed_operations.contains(&operation)
    }

    /// Whether this grant is a qualification probe
    /// ([`QUALIFICATION_RESOURCE_CLASS`]). An authority admits such a carrier
    /// on the model routes without consulting its qualification view — the
    /// probe is how a qualification gets produced — and applies every other
    /// check (route, window, revocation, fences, epoch, nonce) unchanged.
    pub fn is_qualification_probe(&self) -> bool {
        self.claims.resource_class == QUALIFICATION_RESOURCE_CLASS
    }
}

// ---------------------------------------------------------------------------
// Errors and refusal codes
// ---------------------------------------------------------------------------

/// Why a carrier was not accepted. Structural faults carry a static, safe
/// detail string; the time, revocation and nonce outcomes are typed so the
/// authority can map them onto §8 codes without string matching.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutionGrantError {
    /// Malformed carrier or a claim outside its bound.
    Invalid(&'static str),
    /// The signature does not verify under the deployment key.
    Signature,
    /// `nbf` is still in the future beyond clock skew.
    NotYetValid,
    /// `exp` has passed.
    Expired,
    /// The grant id is on the revocation list.
    Revoked,
    /// The nonce was already spent in this verifier's generation.
    Replay,
    /// The live-nonce set is full; nothing is evicted, so the grant is refused.
    Capacity,
    /// The verifier's clock is before the Unix epoch.
    Clock,
}

impl ExecutionGrantError {
    /// The §8 refusal this error renders as at dispatch authorization.
    pub fn refusal(self) -> DispatchRefusal {
        match self {
            Self::Expired => DispatchRefusal::GrantExpired,
            Self::Revoked => DispatchRefusal::GrantRevoked,
            Self::Capacity | Self::Clock => DispatchRefusal::AuthorityUnavailable,
            Self::Invalid(_) | Self::Signature | Self::NotYetValid | Self::Replay => {
                DispatchRefusal::AuthorityForbidden
            }
        }
    }
}

impl std::fmt::Display for ExecutionGrantError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(detail) => write!(formatter, "execution grant is invalid: {detail}"),
            Self::Signature => formatter.write_str("execution grant signature is invalid"),
            Self::NotYetValid => formatter.write_str("execution grant is not yet valid"),
            Self::Expired => formatter.write_str("execution grant has expired"),
            Self::Revoked => formatter.write_str("execution grant is revoked"),
            Self::Replay => formatter.write_str("execution grant nonce was already used"),
            Self::Capacity => formatter.write_str("execution grant nonce capacity is exhausted"),
            Self::Clock => formatter.write_str("system clock is before the Unix epoch"),
        }
    }
}

impl std::error::Error for ExecutionGrantError {}

impl From<ExecutionGrantError> for DispatchRefusal {
    fn from(error: ExecutionGrantError) -> Self {
        error.refusal()
    }
}

/// The refusal codes of contracts §8 (the dispatch-authorization subset; the
/// bearer-level `unauthenticated` and the control-plane `revision_conflict`
/// are not dispatch refusals). Serializes as the wire `code`.
///
/// Not unified with the contracts taxonomy `hv_contracts::refusal::RefusalCode`:
/// the ten shared codes agree in wire spelling, status and retryability, but
/// this enum omits the two codes above, orders its variants (and so its `Ord`)
/// in §8 table order, and carries the edge's own methods. The test
/// `dispatch_refusal_delta_from_the_contracts_refusal_code_is_pinned` pins
/// that delta.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DispatchRefusal {
    /// 422 — capability blocked; no fallback.
    ProfileUnqualified,
    /// 403 — stop; owner/controller intervention.
    AuthorityForbidden,
    /// 409 — refresh authoritative state; never blind retry.
    StaleEpoch,
    /// 403 — stop the attempt's new requests.
    GrantExpired,
    /// 403 — stop the attempt's new requests.
    GrantRevoked,
    /// 503 — fail closed; retain lease/evidence truth.
    AuthorityUnavailable,
    /// 429 — durable requeue at the supplied earliest time.
    CapacityWait,
    /// 429 — wait for authorized replenishment/policy; no pool switch.
    BudgetExhausted,
    /// 409 — reconcile receipt/side effect before retry.
    OutcomeUnknown,
    /// 409 — quarantine competing evidence.
    ReceiptConflict,
}

impl DispatchRefusal {
    /// Every code, in §8 table order.
    pub const ALL: [Self; 10] = [
        Self::ProfileUnqualified,
        Self::AuthorityForbidden,
        Self::StaleEpoch,
        Self::GrantExpired,
        Self::GrantRevoked,
        Self::AuthorityUnavailable,
        Self::CapacityWait,
        Self::BudgetExhausted,
        Self::OutcomeUnknown,
        Self::ReceiptConflict,
    ];

    /// The wire `code`.
    pub fn code(self) -> &'static str {
        match self {
            Self::ProfileUnqualified => "profile_unqualified",
            Self::AuthorityForbidden => "authority_forbidden",
            Self::StaleEpoch => "stale_epoch",
            Self::GrantExpired => "grant_expired",
            Self::GrantRevoked => "grant_revoked",
            Self::AuthorityUnavailable => "authority_unavailable",
            Self::CapacityWait => "capacity_wait",
            Self::BudgetExhausted => "budget_exhausted",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::ReceiptConflict => "receipt_conflict",
        }
    }

    /// The §8 HTTP status.
    pub fn status_code(self) -> http::StatusCode {
        match self {
            Self::ProfileUnqualified => http::StatusCode::UNPROCESSABLE_ENTITY,
            Self::AuthorityForbidden | Self::GrantExpired | Self::GrantRevoked => {
                http::StatusCode::FORBIDDEN
            }
            Self::StaleEpoch | Self::OutcomeUnknown | Self::ReceiptConflict => {
                http::StatusCode::CONFLICT
            }
            Self::AuthorityUnavailable => http::StatusCode::SERVICE_UNAVAILABLE,
            Self::CapacityWait | Self::BudgetExhausted => http::StatusCode::TOO_MANY_REQUESTS,
        }
    }

    /// The §8 HTTP status as a number.
    pub fn http_status(self) -> u16 {
        self.status_code().as_u16()
    }

    /// Whether §8 permits the caller to retry the same request later without
    /// first reconciling state. Only the wait-shaped codes do.
    pub fn retryable(self) -> bool {
        matches!(
            self,
            Self::AuthorityUnavailable | Self::CapacityWait | Self::BudgetExhausted
        )
    }

    /// The §8 "required behavior" for the code, as the contracts table states
    /// it: the safe detail a refusal carries when the refusing party has
    /// nothing more specific to say. Never names graph or source facts.
    pub fn guidance(self) -> &'static str {
        match self {
            Self::ProfileUnqualified => "capability blocked; no fallback",
            Self::AuthorityForbidden => "stop; owner/controller intervention",
            Self::StaleEpoch => "refresh authoritative state; never blind retry",
            Self::GrantExpired | Self::GrantRevoked => "stop the attempt's new requests",
            Self::AuthorityUnavailable => "fail closed; retain lease/evidence truth",
            Self::CapacityWait => "durable requeue at supplied earliest time",
            Self::BudgetExhausted => "wait for authorized replenishment/policy; no pool switch",
            Self::OutcomeUnknown => "reconcile receipt/side effect before retry",
            Self::ReceiptConflict => "quarantine competing evidence",
        }
    }
}

impl std::fmt::Display for DispatchRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for DispatchRefusal {}

/// The §8 refusal envelope: `code`, `retryable`, `attempt_id`, `epoch`,
/// `receipt_id`, optional `retry_after` (seconds) and safe `detail`. Never
/// carries forbidden graph/source detail. Optional fields default so an
/// older reader tolerates omission; unknown fields are refused.
///
/// This is also the error type of [`ExecutionAuthority::authorize_dispatch`]:
/// the authority is the only party that has decoded the carrier, so it alone
/// can fill `attempt_id`/`epoch` and the `capacity_wait` earliest time, and
/// the edge renders what it receives without re-deriving anything.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DispatchRefusalDoc {
    pub code: DispatchRefusal,
    pub retryable: bool,
    #[serde(default)]
    pub attempt_id: Option<String>,
    #[serde(default)]
    pub epoch: Option<u64>,
    #[serde(default)]
    pub receipt_id: Option<String>,
    #[serde(default)]
    pub retry_after: Option<u64>,
    pub detail: String,
}

impl DispatchRefusalDoc {
    /// A refusal with the code's own §8 retryability and no correlation yet.
    pub fn new(code: DispatchRefusal, detail: impl Into<String>) -> Self {
        Self {
            code,
            retryable: code.retryable(),
            attempt_id: None,
            epoch: None,
            receipt_id: None,
            retry_after: None,
            detail: detail.into(),
        }
    }

    pub fn with_attempt(mut self, attempt_id: impl Into<String>, epoch: u64) -> Self {
        self.attempt_id = Some(attempt_id.into());
        self.epoch = Some(epoch);
        self
    }

    pub fn with_receipt_id(mut self, receipt_id: impl Into<String>) -> Self {
        self.receipt_id = Some(receipt_id.into());
        self
    }

    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }
}

impl From<DispatchRefusal> for DispatchRefusalDoc {
    /// A bare code with its §8 required behavior as the safe detail and no
    /// correlation yet: what a refusal looks like before the carrier is
    /// decoded (for example an unknown route).
    fn from(code: DispatchRefusal) -> Self {
        Self::new(code, code.guidance())
    }
}

impl From<ExecutionGrantError> for DispatchRefusalDoc {
    /// A verifier refusal keeps its static, safe detail and takes the mapped
    /// code's retryability. Correlation stays empty: the authority adds
    /// `attempt_id`/`epoch` with [`DispatchRefusalDoc::with_attempt`] once it
    /// has decoded the carrier far enough to know them.
    fn from(error: ExecutionGrantError) -> Self {
        Self::new(error.refusal(), error.to_string())
    }
}

impl std::fmt::Display for DispatchRefusalDoc {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for DispatchRefusalDoc {}

// ---------------------------------------------------------------------------
// The edge port
// ---------------------------------------------------------------------------

/// What dispatch authorization hands the serve path when a carrier is
/// admitted: the grant identities the receipt will correlate on, the
/// authorized operation and model, and the unique dispatch id the gateway
/// issues (contracts §4 "It issues a unique dispatch receipt"). In-process
/// only; the wire receipt is DispatchReceipt/1 (P2.4).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DispatchAuthorization {
    pub grant_id: String,
    pub team_id: String,
    pub host_id: String,
    pub attempt_id: String,
    pub epoch: u64,
    pub operation: ExecutionOperation,
    pub model: String,
    pub max_outstanding: u32,
    pub resource_class: String,
    pub profile_digest: String,
    /// Unique per authorization within `gateway_generation`.
    pub dispatch_id: String,
    /// The gateway generation that issued `dispatch_id`.
    pub gateway_generation: u64,
    /// The grant's `exp`, so the serve path can bound a long stream.
    pub expires_at: u64,
    /// The Worlds client of an ExecutionGrant/2 carrier (CAD-529), copied
    /// onto the DispatchReceipt/1 so the platform files it under the grant's
    /// client; `None` for a v1 carrier (the receipt then carries no pair).
    pub client_id: Option<String>,
    /// The client incarnation of an ExecutionGrant/2 carrier; `None` for v1.
    pub client_incarnation: Option<String>,
}

/// The authority the edge consults before pool admission and upstream
/// contact (contracts §4 "Throttle verifies current grant generation and
/// epoch at dispatch authorization"). The concrete implementation (P2.3)
/// combines an [`ExecutionGrantVerifier`] with the fence feed and the
/// profile qualification view; the edge never names it. A refusal is a
/// terminal answer for this request and arrives as the complete §8
/// [`DispatchRefusalDoc`]: the authority fills the correlation
/// (`attempt_id`, `epoch`) and, for `capacity_wait`, the supplied earliest
/// time, because only it has decoded the carrier; the serve path renders
/// the document verbatim with [`DispatchRefusal::status_code`] and returns
/// before account selection.
pub trait ExecutionAuthority: Send + Sync {
    /// Authorize one dispatch. `carrier` is the raw `x-throttle-attempt`
    /// value, `model` the requested model label, `route` the request path.
    fn authorize_dispatch(
        &self,
        carrier: &str,
        model: &str,
        route: &str,
    ) -> Result<DispatchAuthorization, DispatchRefusalDoc>;

    /// The fence generation this authority has applied. Monotonic within a
    /// gateway generation; a controller compares it with its own to know its
    /// fence was committed.
    fn fence_generation(&self) -> u64;

    /// Lanes 2.0 INT-04: admit a request's `x-throttle-lanes-grant` carrier
    /// (LanesGrant/1, see [`LanesGrantClaims`]). This is a SEPARATE grant kind
    /// from the `rr-attempt/` carrier above: its claims, audience and
    /// header differ and neither verifier accepts the other's token. The
    /// default refuses `authority_unavailable`, so an authority composed only
    /// for Refinery attempts (the RC `[execution]` authority) fails closed for
    /// a Lanes carrier instead of ignoring it.
    fn authorize_lanes_binding(
        &self,
        request: &LanesBindingRequest<'_>,
    ) -> Result<LanesDispatchBinding, DispatchRefusalDoc> {
        let _ = request;
        Err(DispatchRefusalDoc::new(
            DispatchRefusal::AuthorityUnavailable,
            "this execution authority verifies no Lanes grants; a Lanes binding is refused until one is composed",
        ))
    }

    /// Lanes 2.0 INT-04/INT-05: re-judge an admitted binding immediately
    /// before ONE irreversible upstream handoff (the initial attempt, a
    /// fallback, a retry, a child's request, a replacement session or a
    /// resumed continuation). Revocation, cancellation, pause, expiry and
    /// horizon, owner epoch, native generation, policy revision, route/model
    /// and the included-only spend posture are all current-state checks, so
    /// queue admission at the prologue is never dispatch permission. The
    /// default fails closed like [`Self::authorize_lanes_binding`].
    fn recheck_lanes_binding(
        &self,
        binding: &LanesDispatchBinding,
        attempt: &LanesAttempt<'_>,
    ) -> Result<(), DispatchRefusalDoc> {
        let _ = (binding, attempt);
        Err(DispatchRefusalDoc::new(
            DispatchRefusal::AuthorityUnavailable,
            "this execution authority verifies no Lanes grants; the binding cannot be re-checked",
        ))
    }
}

/// The shareable form the composition root stores.
pub type SharedExecutionAuthority = Arc<dyn ExecutionAuthority>;

// ---------------------------------------------------------------------------
// Key identity
// ---------------------------------------------------------------------------

/// The deployment key id for an Ed25519 public key: the RFC 7638 JWK
/// thumbprint of the OKP key, base64url without padding — the same derivation
/// the platform uses for machine `jkt`s, so one convention names every key.
pub fn deployment_key_id(public_key: &[u8; 32]) -> String {
    let canonical = format!(
        r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#,
        URL_SAFE_NO_PAD.encode(public_key)
    );
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

// ---------------------------------------------------------------------------
// Signer
// ---------------------------------------------------------------------------

/// Issues ExecutionGrant/1 carriers under one deployment key. Refuses to sign
/// any claim set its own verifier would refuse at `iat`.
#[derive(Clone)]
pub struct ExecutionGrantSigner {
    signing: SigningKey,
    key_id: String,
}

impl std::fmt::Debug for ExecutionGrantSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecutionGrantSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl ExecutionGrantSigner {
    pub fn from_signing_key(signing: SigningKey) -> Self {
        let key_id = deployment_key_id(signing.verifying_key().as_bytes());
        Self { signing, key_id }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self::from_signing_key(SigningKey::from_bytes(&seed))
    }

    /// The deployment key id every claim set signed here must carry as `iss`.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The public key as the base64url string a verifier's configuration carries.
    pub fn verifying_key_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.verifying_key_bytes())
    }

    /// Validate at `iat`, encode and sign. The token is two base64url
    /// segments, `payload.signature`, signed over the payload segment bytes —
    /// the same envelope as the tool-gateway team grant.
    pub fn sign(&self, claims: &ExecutionGrantClaims) -> Result<String, ExecutionGrantError> {
        claims.validate(&self.key_id, claims.issued_at)?;
        let payload = serde_json::to_vec(claims)
            .map_err(|_| ExecutionGrantError::Invalid("claims do not serialize"))?;
        if payload.len() > MAX_GRANT_BYTES {
            return Err(ExecutionGrantError::Invalid("payload is oversized"));
        }
        let body = URL_SAFE_NO_PAD.encode(payload);
        let signature = self.signing.sign(body.as_bytes());
        Ok(format!(
            "{body}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }
}

// ---------------------------------------------------------------------------
// Verifier
// ---------------------------------------------------------------------------

/// Verifies carriers under one deployment public key with the same two-phase
/// discipline as the tool-gateway team verifier: [`Self::verify_claims`]
/// checks signature and every claim WITHOUT consuming the nonce, so a
/// misrouted or unqualified request cannot burn live authority; [`Self::admit`]
/// spends the nonce once the authority has decided to dispatch.
///
/// The nonce set is process-generation scoped and fail-closed: at most 4,096
/// live entries / 1 MiB, expired entries purged before insertion, nothing
/// evicted to make room. The revocation list is fixed at construction; the
/// live fence feed belongs to the concrete authority.
#[derive(Clone)]
pub struct ExecutionGrantVerifier {
    public_key: VerifyingKey,
    key_id: String,
    nonces: Arc<Mutex<NonceSet>>,
    revoked_grants: Arc<BTreeSet<String>>,
}

impl std::fmt::Debug for ExecutionGrantVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExecutionGrantVerifier")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl ExecutionGrantVerifier {
    pub fn from_base64(public_key: &str) -> Result<Self, ExecutionGrantError> {
        let decoded = URL_SAFE_NO_PAD
            .decode(public_key.trim())
            .map_err(|_| ExecutionGrantError::Invalid("public key is not base64url"))?;
        Self::new(decoded)
    }

    pub fn new(public_key: impl AsRef<[u8]>) -> Result<Self, ExecutionGrantError> {
        Self::with_revocations(public_key, BTreeSet::new())
    }

    pub fn with_revocations(
        public_key: impl AsRef<[u8]>,
        revoked_grants: BTreeSet<String>,
    ) -> Result<Self, ExecutionGrantError> {
        if revoked_grants.iter().any(|grant| !canonical_uuid(grant)) {
            return Err(ExecutionGrantError::Invalid(
                "revoked grant id must be a canonical lowercase UUID",
            ));
        }
        Self::with_limits(
            public_key,
            MAX_LIVE_NONCES,
            MAX_LIVE_NONCE_BYTES,
            revoked_grants,
        )
    }

    #[cfg(test)]
    fn for_tests_at(
        public_key: impl AsRef<[u8]>,
        max_items: usize,
        max_bytes: usize,
    ) -> Result<Self, ExecutionGrantError> {
        Self::with_limits(public_key, max_items, max_bytes, BTreeSet::new())
    }

    fn with_limits(
        public_key: impl AsRef<[u8]>,
        max_items: usize,
        max_bytes: usize,
        revoked_grants: BTreeSet<String>,
    ) -> Result<Self, ExecutionGrantError> {
        let bytes: [u8; 32] = public_key
            .as_ref()
            .try_into()
            .map_err(|_| ExecutionGrantError::Invalid("public key must be 32 bytes"))?;
        let public_key = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| ExecutionGrantError::Invalid("public key is invalid"))?;
        Ok(Self {
            public_key,
            key_id: deployment_key_id(&bytes),
            nonces: Arc::new(Mutex::new(NonceSet {
                entries: BTreeMap::new(),
                charged_bytes: 0,
                max_items,
                max_bytes,
            })),
            revoked_grants: Arc::new(revoked_grants),
        })
    }

    /// The deployment key id a carrier must name as `iss`.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Both phases at the system clock: verify then spend.
    pub fn verify(&self, token: &str) -> Result<ExecutionGrant, ExecutionGrantError> {
        self.verify_at(token, unix_now()?)
    }

    /// Both phases at an explicit clock.
    pub fn verify_at(&self, token: &str, now: u64) -> Result<ExecutionGrant, ExecutionGrantError> {
        let grant = self.verify_claims_at(token, now)?;
        self.admit_at(&grant, now)?;
        Ok(grant)
    }

    /// Phase one at the system clock: signature, every claim, revocation —
    /// without consuming the nonce.
    pub fn verify_claims(&self, token: &str) -> Result<ExecutionGrant, ExecutionGrantError> {
        self.verify_claims_at(token, unix_now()?)
    }

    /// Phase one at an explicit clock.
    pub fn verify_claims_at(
        &self,
        token: &str,
        now: u64,
    ) -> Result<ExecutionGrant, ExecutionGrantError> {
        use ExecutionGrantError::Invalid;
        let token = token.trim();
        if token.is_empty() || token.len() > MAX_GRANT_BYTES {
            return Err(Invalid("carrier is empty or oversized"));
        }
        let mut parts = token.split('.');
        let body = parts.next().ok_or(Invalid("carrier payload is missing"))?;
        let signature = parts
            .next()
            .ok_or(Invalid("carrier signature is missing"))?;
        if body.is_empty() || signature.is_empty() || parts.next().is_some() {
            return Err(Invalid("carrier must contain exactly two segments"));
        }
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| Invalid("signature is not base64url"))?;
        let signature = Signature::from_slice(&signature)
            .map_err(|_| Invalid("signature length is invalid"))?;
        self.public_key
            .verify(body.as_bytes(), &signature)
            .map_err(|_| ExecutionGrantError::Signature)?;
        let payload = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| Invalid("payload is not base64url"))?;
        if payload.len() > MAX_GRANT_BYTES {
            return Err(Invalid("payload is oversized"));
        }
        let claims: ExecutionGrantClaims = serde_json::from_slice(&payload)
            .map_err(|_| Invalid("payload is not an ExecutionGrant/1 claim set"))?;
        claims.validate(&self.key_id, now)?;
        if self.revoked_grants.contains(&claims.grant_id) {
            return Err(ExecutionGrantError::Revoked);
        }
        Ok(ExecutionGrant { claims })
    }

    /// Phase two at the system clock: spend the nonce exactly once.
    pub fn admit(&self, grant: &ExecutionGrant) -> Result<(), ExecutionGrantError> {
        self.admit_at(grant, unix_now()?)
    }

    /// Phase two at an explicit clock. Expiry is re-checked so a grant
    /// verified moments ago cannot be spent after its window closed.
    pub fn admit_at(&self, grant: &ExecutionGrant, now: u64) -> Result<(), ExecutionGrantError> {
        if now >= grant.expires_at() {
            return Err(ExecutionGrantError::Expired);
        }
        let nonce_key = format!(
            "{}:{}:{}",
            grant.team_id(),
            grant.grant_id(),
            grant.claims.nonce
        );
        self.nonces
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admit(&nonce_key, grant.expires_at(), now)
    }
}

fn unix_now() -> Result<u64, ExecutionGrantError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| ExecutionGrantError::Clock)
}

struct NonceSet {
    entries: BTreeMap<String, NonceEntry>,
    charged_bytes: usize,
    max_items: usize,
    max_bytes: usize,
}

#[derive(Clone, Copy)]
struct NonceEntry {
    expires_at: u64,
    charged_bytes: usize,
}

impl NonceSet {
    fn admit(&mut self, nonce: &str, expires_at: u64, now: u64) -> Result<(), ExecutionGrantError> {
        let expired = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(nonce, _)| nonce.clone())
            .collect::<Vec<_>>();
        for nonce in expired {
            if let Some(entry) = self.entries.remove(&nonce) {
                self.charged_bytes = self.charged_bytes.saturating_sub(entry.charged_bytes);
            }
        }
        if self.entries.contains_key(nonce) {
            return Err(ExecutionGrantError::Replay);
        }
        let charge = NONCE_ENTRY_CHARGE
            .checked_add(nonce.len())
            .ok_or(ExecutionGrantError::Capacity)?;
        if self.entries.len() >= self.max_items
            || self.charged_bytes.saturating_add(charge) > self.max_bytes
        {
            return Err(ExecutionGrantError::Capacity);
        }
        self.entries.insert(
            nonce.to_owned(),
            NonceEntry {
                expires_at,
                charged_bytes: charge,
            },
        );
        self.charged_bytes += charge;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Claim shape helpers
// ---------------------------------------------------------------------------

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.hyphenated().to_string() == value)
}

/// The attempt key a `revocation_ref` names: the canonical lowercase UUID
/// after [`EXECUTION_FENCE_REF_PREFIX`], or `None`.
fn fence_key(revocation_ref: &str) -> Option<&str> {
    revocation_ref
        .strip_prefix(EXECUTION_FENCE_REF_PREFIX)
        .filter(|key| canonical_uuid(key))
}

/// The Worlds `refinery-client-ref/1` client id grammar
/// (`^[a-z][a-z0-9-]{1,62}$`) minus the [`RESERVED_CLIENT_IDS`] words.
pub fn valid_client_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=63).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && !RESERVED_CLIENT_IDS.contains(&value)
}

/// The Worlds client incarnation grammar (`^inc-[0-9a-f]{32}$`).
pub fn valid_client_incarnation(value: &str) -> bool {
    value
        .strip_prefix(CLIENT_INCARNATION_PREFIX)
        .is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// `rr-attempt/` followed by Worlds' id body: a lowercase alphanumeric first
/// character, then lowercase alphanumerics, dot, underscore, slash or dash.
fn worlds_attempt_id(value: &str) -> bool {
    let Some(body) = value.strip_prefix(ATTEMPT_NAMESPACE) else {
        return false;
    };
    value.len() <= MAX_IDENTIFIER_LEN
        && body
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && body.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'/' | b'-')
        })
}

fn prefixed_sha256(value: &str) -> bool {
    value.strip_prefix(DIGEST_PREFIX).is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn safe_resource_class(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_RESOURCE_CLASS_LEN
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn safe_identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
        })
}

// ---------------------------------------------------------------------------
// LanesGrant/1 — the run-bound Lanes execution binding (Lanes 2.0 TI §5,
// INT-04/INT-05, plan lane D4)
// ---------------------------------------------------------------------------
//
// A Lanes run's requests carry ONE signed carrier in `x-throttle-lanes-grant`.
// It is a separate grant kind from ExecutionGrant/1 above: a different schema,
// audience and header, and it never reuses or reinterprets the `rr-attempt/`
// claims. The edge consults it through the same `ExecutionAuthority` port
// (`authorize_lanes_binding` at the prologue, `recheck_lanes_binding` before
// every upstream handoff), so Lanes, Refinery and the Reserved booking stay
// three exclusive authorities on one request path.
//
// Lineage: a child grant embeds its parent's complete carrier in `parent`
// and names the ancestor chain in `lineage` (root first). The verifier checks
// every ancestor's signature and window and that the child is a SUBSET of its
// parent (same principal/workspace/project/run/owner epoch/policy revision,
// routes and models within the parent's, spend posture no wider, expiry and
// horizon no later). A child therefore inherits only permitted authority, and
// absent or ambiguous lineage cannot expand it. Revoking any ancestor fences
// every descendant.

/// Wire schema name carried in every LanesGrant/1 claim set.
pub const LANES_GRANT_SCHEMA: &str = "throttle.lanes-grant";
/// Wire schema version. Adding, removing or re-typing a claim is a bump.
pub const LANES_GRANT_VERSION: u32 = 1;
/// The only audience the Lanes verifier admits; never `execution-gateway`.
pub const LANES_GRANT_AUDIENCE: &str = "lanes-execution";
/// The request header a Lanes-managed harness presents its binding in. Neither
/// forwarder allowlist (`ALLOWED_REQUEST_HEADERS`, `codex_header_allowed`)
/// names it, so it is dropped before upstream by construction.
pub const LANES_BINDING_HEADER: &str = "x-throttle-lanes-grant";
/// Hard ceiling on `exp - iat` for one Lanes grant. Renewal issues a new one.
pub const LANES_MAX_LIFETIME_SECS: u64 = 3_600;
/// Maximum ancestor depth (`lineage.len()`) a child may carry.
pub const LANES_MAX_LINEAGE_DEPTH: usize = 4;
/// Upper bound on a complete carrier including every embedded ancestor.
pub const LANES_MAX_CARRIER_BYTES: usize = 32 * 1024;
/// Upper bound on `allowed_routes` / `allowed_models` entries.
pub const LANES_MAX_SET_ITEMS: usize = 64;
/// Upper bound on entries in each fence table of [`LanesBindingAuthority`].
/// Reaching it fails the authority closed (every binding refuses
/// `authority_unavailable`) rather than dropping a revocation or fence.
pub const LANES_MAX_FENCE_ENTRIES: usize = 16_384;
/// `Retry-After` a paused run's refusal carries.
pub const LANES_PAUSED_RETRY_AFTER_SECS: u64 = 30;
/// `Retry-After` an included-only refusal carries.
pub const LANES_INCLUDED_ONLY_RETRY_AFTER_SECS: u64 = 60;

/// The spend posture a binding grants. Variant order is "narrowest first":
/// a child's posture may never exceed its parent's.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[serde(rename_all = "snake_case")]
pub enum LanesSpendPosture {
    /// INT-05: included (subscription or local) routes only. Under overflow
    /// pressure the request waits or is refused; it never reaches a paid
    /// upstream, whatever the retry, child or model override.
    IncludedOnly,
    /// Paid routes are permitted under their existing owners' admission and
    /// money authority (overflow budget, Reserved booking). This posture
    /// grants no money by itself.
    PaidPermitted,
}

impl LanesSpendPosture {
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::IncludedOnly => "included_only",
            Self::PaidPermitted => "paid_permitted",
        }
    }
}

/// The LanesGrant/1 claim set (TI §3 ExecutionBinding). Public fields so the
/// issuing side constructs it directly; signer and verifier both validate.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LanesGrantClaims {
    pub schema: String,
    pub version: u32,
    #[serde(rename = "iss")]
    pub issuer: String,
    #[serde(rename = "aud")]
    pub audience: String,
    /// Canonical lowercase UUID; the revocation and lineage key.
    pub grant_id: String,
    /// Authenticated principal the run acts for.
    pub principal: String,
    /// The acting lane (stable lane id or `lanes/<ws>/<id>` trace).
    pub acting_lane: String,
    pub workspace_id: String,
    pub project_id: String,
    pub run_id: String,
    /// Workspace-owner epoch the grant was issued under; a fence advances it.
    pub owner_epoch: u64,
    /// The acting lane's native generation (session/process incarnation).
    pub native_generation: u64,
    /// Ancestor grant ids, root first. Empty for a root grant.
    pub lineage: Vec<String>,
    /// The parent's complete carrier; present exactly when `lineage` is not
    /// empty, so the edge can verify the chain without remembering it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Run policy revision the grant was issued under.
    pub policy_revision: u64,
    /// Unix seconds after which the policy revision must be refreshed.
    pub policy_horizon: u64,
    /// Exact request paths the binding admits.
    pub allowed_routes: BTreeSet<String>,
    /// Exact model labels the binding admits (judged at every attempt).
    pub allowed_models: BTreeSet<String>,
    pub spend: LanesSpendPosture,
    /// Reference to the owning spend authority (D5 aggregate ceiling).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend_authority_ref: Option<String>,
    /// Reference to the owning concurrency authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency_authority_ref: Option<String>,
    /// `sha256:<hex>` of the client credential the grant was issued to; the
    /// request must present exactly that credential.
    pub credential_ref: String,
    #[serde(rename = "iat")]
    pub issued_at: u64,
    #[serde(rename = "nbf")]
    pub not_before: u64,
    #[serde(rename = "exp")]
    pub expires_at: u64,
}

impl LanesGrantClaims {
    /// Every bounded claim against the expected issuer at `now`. Structural
    /// faults are [`ExecutionGrantError::Invalid`]; the token window yields
    /// `NotYetValid`/`Expired`. The policy horizon is judged by the authority
    /// (it is current state, not token shape).
    pub fn validate(&self, issuer: &str, now: u64) -> Result<(), ExecutionGrantError> {
        use ExecutionGrantError::Invalid;
        if self.schema != LANES_GRANT_SCHEMA || self.version != LANES_GRANT_VERSION {
            return Err(Invalid("schema or version is not LanesGrant/1"));
        }
        if self.audience != LANES_GRANT_AUDIENCE {
            return Err(Invalid("audience is not lanes-execution"));
        }
        if self.issuer != issuer {
            return Err(Invalid("issuer is not the deployment key id"));
        }
        if !canonical_uuid(&self.grant_id) {
            return Err(Invalid("grant id must be a canonical lowercase UUID"));
        }
        for value in [
            &self.principal,
            &self.acting_lane,
            &self.workspace_id,
            &self.project_id,
            &self.run_id,
        ] {
            if !safe_identifier(value, MAX_IDENTIFIER_LEN) {
                return Err(Invalid(
                    "principal, lane, workspace, project and run must be safe identifiers",
                ));
            }
        }
        if self.lineage.len() > LANES_MAX_LINEAGE_DEPTH {
            return Err(Invalid("lineage is deeper than the bound"));
        }
        let mut chain = BTreeSet::new();
        for ancestor in &self.lineage {
            if !canonical_uuid(ancestor) || !chain.insert(ancestor.as_str()) {
                return Err(Invalid(
                    "lineage entries must be distinct canonical lowercase UUIDs",
                ));
            }
        }
        if chain.contains(self.grant_id.as_str()) {
            return Err(Invalid("a grant cannot name itself in its lineage"));
        }
        if self.lineage.is_empty() != self.parent.is_none() {
            return Err(Invalid(
                "a parent carrier is required exactly when lineage is not empty",
            ));
        }
        if self.policy_horizon == 0 {
            return Err(Invalid("policy horizon must be nonzero"));
        }
        if self.allowed_routes.is_empty()
            || self.allowed_routes.len() > LANES_MAX_SET_ITEMS
            || !self.allowed_routes.iter().all(|route| safe_route(route))
        {
            return Err(Invalid("allowed routes must be 1..=64 exact paths"));
        }
        if self.allowed_models.is_empty()
            || self.allowed_models.len() > LANES_MAX_SET_ITEMS
            || !self.allowed_models.iter().all(|model| safe_model(model))
        {
            return Err(Invalid("allowed models must be 1..=64 exact labels"));
        }
        for reference in [&self.spend_authority_ref, &self.concurrency_authority_ref]
            .into_iter()
            .flatten()
        {
            if !safe_identifier(reference, MAX_IDENTIFIER_LEN) {
                return Err(Invalid("authority references must be safe identifiers"));
            }
        }
        if !prefixed_sha256(&self.credential_ref) {
            return Err(Invalid("credential reference must be sha256:<hex>"));
        }
        if self.issued_at == 0 || self.not_before == 0 || self.expires_at == 0 {
            return Err(Invalid("time claims must be nonzero"));
        }
        if self.not_before.abs_diff(self.issued_at) > CLOCK_SKEW_SECS {
            return Err(Invalid(
                "not-before must sit within clock skew of issued-at",
            ));
        }
        if self.expires_at <= self.not_before {
            return Err(Invalid("expiry must follow not-before"));
        }
        let lifetime = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or(Invalid("expiry precedes issued-at"))?;
        if lifetime > LANES_MAX_LIFETIME_SECS {
            return Err(Invalid("lifetime exceeds the 3600 second ceiling"));
        }
        if now.saturating_add(CLOCK_SKEW_SECS) < self.not_before {
            return Err(ExecutionGrantError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(ExecutionGrantError::Expired);
        }
        Ok(())
    }

    /// Whether this child claim set stays inside `parent` (INT-04: "A child
    /// inherits only permitted authority and must carry verifiable lineage").
    pub fn check_within_parent(&self, parent: &Self) -> Result<(), ExecutionGrantError> {
        use ExecutionGrantError::Invalid;
        let mut expected = parent.lineage.clone();
        expected.push(parent.grant_id.clone());
        if self.lineage != expected {
            return Err(Invalid("child lineage does not extend its parent's chain"));
        }
        if self.principal != parent.principal
            || self.workspace_id != parent.workspace_id
            || self.project_id != parent.project_id
            || self.run_id != parent.run_id
        {
            return Err(Invalid(
                "child is outside its parent's principal and run scope",
            ));
        }
        if self.owner_epoch != parent.owner_epoch || self.policy_revision != parent.policy_revision
        {
            return Err(Invalid(
                "child owner epoch or policy revision differs from its parent",
            ));
        }
        if self.expires_at > parent.expires_at || self.policy_horizon > parent.policy_horizon {
            return Err(Invalid("child outlives its parent's window or horizon"));
        }
        if !self.allowed_routes.is_subset(&parent.allowed_routes)
            || !self.allowed_models.is_subset(&parent.allowed_models)
        {
            return Err(Invalid("child widens its parent's routes or models"));
        }
        if self.spend > parent.spend {
            return Err(Invalid("child widens its parent's spend posture"));
        }
        // INT-04/INT-06: a child inherits its parent's spend and concurrency
        // authority EXACTLY. Dropping a reference is not a narrowing: the
        // aggregate ceiling (lane D5) and the concurrency owner count a child
        // against the authority its run holds, so a child without the
        // reference would escape them while keeping the same spend posture.
        // `None` is admitted only where the parent names none.
        if self.spend_authority_ref != parent.spend_authority_ref
            || self.concurrency_authority_ref != parent.concurrency_authority_ref
        {
            return Err(Invalid(
                "child does not inherit its parent's spend and concurrency authority exactly",
            ));
        }
        Ok(())
    }
}

/// A verified LanesGrant/1: every signature in the chain checked, every claim
/// validated, every child within its parent. Revocation and fences are the
/// authority's current-state checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LanesGrant {
    claims: LanesGrantClaims,
    parent: Option<Box<LanesGrant>>,
}

impl LanesGrant {
    pub fn claims(&self) -> &LanesGrantClaims {
        &self.claims
    }

    pub fn parent(&self) -> Option<&LanesGrant> {
        self.parent.as_deref()
    }

    /// `lineage` followed by this grant's own id: every id whose revocation
    /// fences this grant.
    pub fn chain(&self) -> Vec<String> {
        let mut chain = self.claims.lineage.clone();
        chain.push(self.claims.grant_id.clone());
        chain
    }
}

/// Issues LanesGrant/1 carriers. Refuses to sign a claim set its own verifier
/// would refuse at `iat` (shape and window; ancestors are verified by the
/// verifier, which holds only the public key).
#[derive(Clone)]
pub struct LanesGrantSigner {
    signing: SigningKey,
    key_id: String,
}

impl std::fmt::Debug for LanesGrantSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LanesGrantSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl LanesGrantSigner {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed);
        let key_id = deployment_key_id(signing.verifying_key().as_bytes());
        Self { signing, key_id }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn verifying_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Validate at `iat`, encode and sign: `payload.signature`, base64url.
    pub fn sign(&self, claims: &LanesGrantClaims) -> Result<String, ExecutionGrantError> {
        claims.validate(&self.key_id, claims.issued_at)?;
        let payload = serde_json::to_vec(claims)
            .map_err(|_| ExecutionGrantError::Invalid("claims do not serialize"))?;
        let body = URL_SAFE_NO_PAD.encode(payload);
        let signature = self.signing.sign(body.as_bytes());
        let token = format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));
        if token.len() > LANES_MAX_CARRIER_BYTES {
            return Err(ExecutionGrantError::Invalid("carrier is oversized"));
        }
        Ok(token)
    }
}

/// Verifies LanesGrant/1 carriers (and their embedded ancestors) under one
/// deployment public key. Stateless: no nonce, no clock policy beyond skew.
#[derive(Clone)]
pub struct LanesGrantVerifier {
    public_key: VerifyingKey,
    key_id: String,
}

impl std::fmt::Debug for LanesGrantVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LanesGrantVerifier")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl LanesGrantVerifier {
    pub fn new(public_key: impl AsRef<[u8]>) -> Result<Self, ExecutionGrantError> {
        let bytes: [u8; 32] = public_key
            .as_ref()
            .try_into()
            .map_err(|_| ExecutionGrantError::Invalid("public key must be 32 bytes"))?;
        let public_key = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| ExecutionGrantError::Invalid("public key is invalid"))?;
        Ok(Self {
            public_key,
            key_id: deployment_key_id(&bytes),
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Verify a carrier and its whole ancestor chain at `now`.
    pub fn verify_at(&self, token: &str, now: u64) -> Result<LanesGrant, ExecutionGrantError> {
        let token = token.trim();
        if token.is_empty() || token.len() > LANES_MAX_CARRIER_BYTES {
            return Err(ExecutionGrantError::Invalid(
                "carrier is empty or oversized",
            ));
        }
        self.verify_depth(token, now, 0)
    }

    fn verify_depth(
        &self,
        token: &str,
        now: u64,
        depth: usize,
    ) -> Result<LanesGrant, ExecutionGrantError> {
        use ExecutionGrantError::Invalid;
        if depth > LANES_MAX_LINEAGE_DEPTH {
            return Err(Invalid("lineage is deeper than the bound"));
        }
        let mut parts = token.split('.');
        let body = parts.next().ok_or(Invalid("carrier payload is missing"))?;
        let signature = parts
            .next()
            .ok_or(Invalid("carrier signature is missing"))?;
        if body.is_empty() || signature.is_empty() || parts.next().is_some() {
            return Err(Invalid("carrier must contain exactly two segments"));
        }
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| Invalid("signature is not base64url"))?;
        let signature = Signature::from_slice(&signature)
            .map_err(|_| Invalid("signature length is invalid"))?;
        self.public_key
            .verify(body.as_bytes(), &signature)
            .map_err(|_| ExecutionGrantError::Signature)?;
        let payload = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| Invalid("payload is not base64url"))?;
        let claims: LanesGrantClaims = serde_json::from_slice(&payload)
            .map_err(|_| Invalid("payload is not a LanesGrant/1 claim set"))?;
        claims.validate(&self.key_id, now)?;
        let parent = match claims.parent.as_deref() {
            Some(parent) => {
                let parent = self.verify_depth(parent, now, depth + 1)?;
                claims.check_within_parent(parent.claims())?;
                Some(Box::new(parent))
            }
            None => None,
        };
        Ok(LanesGrant { claims, parent })
    }
}

/// What the prologue asks the authority to judge for one request.
#[derive(Clone, Copy, Debug)]
pub struct LanesBindingRequest<'a> {
    /// The raw `x-throttle-lanes-grant` value.
    pub carrier: &'a str,
    /// `sha256:<hex>` of the client credential the request presented
    /// (`x-api-key` first, else `Authorization: Bearer`), if any.
    pub credential_ref: Option<&'a str>,
    /// The request path.
    pub route: &'a str,
    /// The effective model label (operator override applied where the
    /// dialect applies one).
    pub model: &'a str,
}

/// An admitted Lanes binding (in-process only; never serialized to a client
/// or upstream). Carries everything [`ExecutionAuthority::recheck_lanes_binding`]
/// needs to re-judge it before each handoff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LanesDispatchBinding {
    pub grant_id: String,
    /// Ancestor ids, root first.
    pub lineage: Vec<String>,
    pub principal: String,
    pub acting_lane: String,
    pub workspace_id: String,
    pub project_id: String,
    pub run_id: String,
    pub owner_epoch: u64,
    pub native_generation: u64,
    pub policy_revision: u64,
    pub policy_horizon: u64,
    pub expires_at: u64,
    pub spend: LanesSpendPosture,
    pub spend_authority_ref: Option<String>,
    pub concurrency_authority_ref: Option<String>,
    pub allowed_routes: BTreeSet<String>,
    pub allowed_models: BTreeSet<String>,
    /// Unique per admission within this authority's lifetime.
    pub binding_id: String,
}

impl LanesDispatchBinding {
    fn from_grant(grant: &LanesGrant, binding_id: String) -> Self {
        let claims = grant.claims();
        Self {
            grant_id: claims.grant_id.clone(),
            lineage: claims.lineage.clone(),
            principal: claims.principal.clone(),
            acting_lane: claims.acting_lane.clone(),
            workspace_id: claims.workspace_id.clone(),
            project_id: claims.project_id.clone(),
            run_id: claims.run_id.clone(),
            owner_epoch: claims.owner_epoch,
            native_generation: claims.native_generation,
            policy_revision: claims.policy_revision,
            policy_horizon: claims.policy_horizon,
            expires_at: claims.expires_at,
            spend: claims.spend,
            spend_authority_ref: claims.spend_authority_ref.clone(),
            concurrency_authority_ref: claims.concurrency_authority_ref.clone(),
            allowed_routes: claims.allowed_routes.clone(),
            allowed_models: claims.allowed_models.clone(),
            binding_id,
        }
    }

    /// Every grant id whose revocation fences this binding.
    pub fn chain(&self) -> impl Iterator<Item = &str> {
        self.lineage
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(self.grant_id.as_str()))
    }
}

/// One upstream handoff the dispatch owner is about to make.
#[derive(Clone, Copy, Debug)]
pub struct LanesAttempt<'a> {
    /// The client request path the binding was admitted for.
    pub route: &'a str,
    /// The model label this attempt sends upstream.
    pub model: &'a str,
    /// True when the attempt would reach a paid upstream: the overflow lane
    /// or a usage-billed provider (see `proxy::lanes_attempt_is_paid`).
    pub paid: bool,
}

/// A run's or project's operator/owner control state as the edge last heard
/// it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LanesRunControl {
    /// New dispatch is fenced until resumed; started effects finish.
    Paused,
    /// Terminal: new dispatch is fenced for good.
    Cancelled,
}

/// How long a revocation must be remembered: every grant carrying a revoked
/// id was issued before the revocation, and no grant lives longer than
/// [`LANES_MAX_LIFETIME_SECS`] (a child never outlives its parent), so after
/// this horizon the entry can refuse nothing a live grant presents. The same
/// horizon ages the other terminal or monotone fences (run and project
/// cancels, policy-revision floors, native-generation floors): every grant
/// issued before the fence has expired by then.
pub const LANES_REVOCATION_HORIZON_SECS: u64 = LANES_MAX_LIFETIME_SECS + CLOCK_SKEW_SECS;

/// One fence value and the unix second it was last recorded or raised.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Fenced<V> {
    value: V,
    at: u64,
}

/// Whether a fence recorded at `at` can no longer refuse a grant issued
/// before it ([`LANES_REVOCATION_HORIZON_SECS`]).
fn fence_aged(at: u64, now: u64) -> bool {
    at.saturating_add(LANES_REVOCATION_HORIZON_SECS) < now
}

/// Room for `key` in a bounded fence table. A full table first drops its
/// aged entries that `prunable` allows (never a live pause), so ordinary
/// churn — thousands of cancelled runs, per-run policy floors and replaced
/// lanes over a long-lived edge — never latches saturation; only a genuine
/// burst inside one grant lifetime does.
fn fence_room<K: Ord, V>(
    table: &mut BTreeMap<K, Fenced<V>>,
    key: &K,
    now: u64,
    prunable: impl Fn(&V) -> bool,
) -> bool {
    if table.contains_key(key) || table.len() < LANES_MAX_FENCE_ENTRIES {
        return true;
    }
    table.retain(|_, fence| !(prunable(&fence.value) && fence_aged(fence.at, now)));
    table.len() < LANES_MAX_FENCE_ENTRIES
}

/// Raise a monotone floor (never lowered) and stamp it.
fn raise_floor<K: Ord>(table: &mut BTreeMap<K, Fenced<u64>>, key: K, value: u64, now: u64) {
    let entry = table.entry(key).or_insert(Fenced { value: 0, at: now });
    entry.value = entry.value.max(value);
    entry.at = entry.at.max(now);
}

/// `(workspace_id, acting_lane)`: native generations are per lane IN its
/// workspace, so a same-named lane elsewhere is never fenced (D06).
type LaneKey = (String, String);
/// `(workspace_id, project_id)`.
type ProjectKey = (String, String);
/// `(workspace_id, project_id, run_id)`.
type RunKey = (String, String, String);

struct LanesFences {
    /// grant id → unix second the revocation was recorded (pruned after
    /// [`LANES_REVOCATION_HORIZON_SECS`]).
    revoked: BTreeMap<String, u64>,
    /// workspace → minimum live owner epoch. One entry per workspace this
    /// edge has heard of, never pruned: a zombie owner may still hold the
    /// platform's signing path, so its floor stays.
    owner_epochs: BTreeMap<String, Fenced<u64>>,
    /// (workspace, acting lane) → current native generation (pruned once
    /// aged, when the table is full).
    native_generations: BTreeMap<LaneKey, Fenced<u64>>,
    /// (workspace, project, run) → minimum live policy revision (pruned once
    /// aged, when the table is full).
    policy_revisions: BTreeMap<RunKey, Fenced<u64>>,
    /// A pause is live state until resumed and is never pruned; a cancel is
    /// pruned once aged, when the table is full.
    runs: BTreeMap<RunKey, Fenced<LanesRunControl>>,
    /// INT-05: a project pause/cancel fences every run of the project,
    /// including runs whose grants are issued during the pause.
    projects: BTreeMap<ProjectKey, Fenced<LanesRunControl>>,
    /// A fence could not be recorded because its table was full (after
    /// pruning aged entries). Cleared only by a new complete replay
    /// ([`LanesBindingAuthority::begin_fence_replay`]), because the dropped
    /// fence is lost until the feed sends it again.
    saturated: bool,
    /// The fence feed confirmed a complete replay into this authority. A new
    /// or restarted authority holds no revocations, so it refuses every
    /// binding until then instead of re-admitting revoked, unexpired grants.
    ready: bool,
    applied: u64,
}

impl LanesFences {
    fn new() -> Self {
        Self {
            revoked: BTreeMap::new(),
            owner_epochs: BTreeMap::new(),
            native_generations: BTreeMap::new(),
            policy_revisions: BTreeMap::new(),
            runs: BTreeMap::new(),
            projects: BTreeMap::new(),
            saturated: false,
            ready: false,
            applied: 0,
        }
    }

    /// Whether a table of `len` entries can take one more (or the key is
    /// already present). A refusal fails the authority closed until a new
    /// complete replay.
    fn room(&mut self, len: usize, present: bool) -> bool {
        if present || len < LANES_MAX_FENCE_ENTRIES {
            true
        } else {
            self.saturate();
            false
        }
    }

    /// A fence was lost: fail closed until the next complete replay.
    fn saturate(&mut self) {
        self.saturated = true;
        self.ready = false;
    }

    /// The control recorded for `key`, if any.
    fn control<K: Ord>(
        table: &BTreeMap<K, Fenced<LanesRunControl>>,
        key: &K,
    ) -> Option<LanesRunControl> {
        table.get(key).map(|fence| fence.value)
    }

    /// Drop revocations no live grant can present any more.
    fn prune_revocations(&mut self, now: u64) {
        self.revoked
            .retain(|_, recorded| recorded.saturating_add(LANES_REVOCATION_HORIZON_SECS) >= now);
    }
}

fn lane_key(workspace_id: &str, acting_lane: &str) -> LaneKey {
    (workspace_id.to_owned(), acting_lane.to_owned())
}

fn project_key(workspace_id: &str, project_id: &str) -> ProjectKey {
    (workspace_id.to_owned(), project_id.to_owned())
}

fn run_key(workspace_id: &str, project_id: &str, run_id: &str) -> RunKey {
    (
        workspace_id.to_owned(),
        project_id.to_owned(),
        run_id.to_owned(),
    )
}

/// Routes whose requests legitimately name no model (body-less model
/// listings). Every other route must name a model the binding admits.
fn lanes_route_names_no_model(route: &str) -> bool {
    route == "/backend-api/codex/models" || route == "/v1/models"
}

/// The platform-free Lanes binding authority: a [`LanesGrantVerifier`] plus
/// the current-state fences its feed applies (revocation, run and project
/// pause/cancel, owner epoch, native generation, policy revision). Every
/// table is bounded and keyed by the fenced target's full identity (workspace,
/// project, run or lane), so a fence never reaches a same-named target in
/// another workspace. Overflowing a table fails the authority closed until
/// the feed's next complete replay. A new authority is not ready: it refuses
/// every binding `authority_unavailable` until the feed calls
/// [`Self::complete_fence_replay`]. It verifies no Refinery attempt carriers
/// (`authorize_dispatch` refuses `authority_unavailable`).
pub struct LanesBindingAuthority {
    verifier: LanesGrantVerifier,
    fences: Mutex<LanesFences>,
    admissions: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for LanesBindingAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LanesBindingAuthority")
            .field("key_id", &self.verifier.key_id())
            .finish_non_exhaustive()
    }
}

impl LanesBindingAuthority {
    /// A not-ready authority: it refuses every binding until the fence feed
    /// completes a replay ([`Self::complete_fence_replay`]).
    pub fn new(verifier: LanesGrantVerifier) -> Self {
        Self {
            verifier,
            fences: Mutex::new(LanesFences::new()),
            admissions: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn with_fences<T>(&self, apply: impl FnOnce(&mut LanesFences) -> T) -> T {
        let mut fences = self
            .fences
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        fences.applied = fences.applied.saturating_add(1);
        apply(&mut fences)
    }

    /// Start a complete replay of the fence state: bindings are refused
    /// until [`Self::complete_fence_replay`], and a previous saturation is
    /// cleared because the replay re-sends every live fence.
    pub fn begin_fence_replay(&self) {
        self.with_fences(|fences| {
            fences.ready = false;
            fences.saturated = false;
            if let Ok(now) = unix_now() {
                fences.prune_revocations(now);
            }
        });
    }

    /// The fence feed sent its complete state. The authority becomes ready
    /// unless a fence could not be recorded during the replay; returns
    /// whether it is ready.
    pub fn complete_fence_replay(&self) -> bool {
        self.with_fences(|fences| {
            fences.ready = !fences.saturated;
            fences.ready
        })
    }

    /// Revoke one grant id; every descendant naming it in `lineage` is fenced.
    pub fn revoke(&self, grant_id: &str) {
        let now = unix_now().unwrap_or(u64::MAX);
        self.revoke_at(grant_id, now);
    }

    fn revoke_at(&self, grant_id: &str, now: u64) {
        self.with_fences(|fences| {
            let present = fences.revoked.contains_key(grant_id);
            if !present && fences.revoked.len() >= LANES_MAX_FENCE_ENTRIES {
                fences.prune_revocations(now);
            }
            let len = fences.revoked.len();
            if fences.room(len, present) {
                fences.revoked.insert(grant_id.to_owned(), now);
            }
        });
    }

    /// Advance a workspace's owner epoch; grants issued under an older one
    /// are stale. Monotonic: a lower value never rolls the fence back.
    pub fn fence_owner_epoch(&self, workspace_id: &str, epoch: u64) {
        let now = unix_now().unwrap_or(u64::MAX);
        self.with_fences(|fences| {
            let present = fences.owner_epochs.contains_key(workspace_id);
            let len = fences.owner_epochs.len();
            if fences.room(len, present) {
                raise_floor(
                    &mut fences.owner_epochs,
                    workspace_id.to_owned(),
                    epoch,
                    now,
                );
            }
        });
    }

    /// Record a lane's current native generation in its workspace; a binding
    /// naming an older generation (a replaced session) is stale. Monotonic.
    pub fn fence_native_generation(&self, workspace_id: &str, acting_lane: &str, generation: u64) {
        let now = unix_now().unwrap_or(u64::MAX);
        self.fence_native_generation_at(workspace_id, acting_lane, generation, now);
    }

    fn fence_native_generation_at(
        &self,
        workspace_id: &str,
        acting_lane: &str,
        generation: u64,
        now: u64,
    ) {
        let key = lane_key(workspace_id, acting_lane);
        self.with_fences(|fences| {
            if fence_room(&mut fences.native_generations, &key, now, |_| true) {
                raise_floor(&mut fences.native_generations, key, generation, now);
            } else {
                fences.saturate();
            }
        });
    }

    /// Advance a run's minimum live policy revision. Monotonic.
    pub fn fence_policy_revision(
        &self,
        workspace_id: &str,
        project_id: &str,
        run_id: &str,
        revision: u64,
    ) {
        let now = unix_now().unwrap_or(u64::MAX);
        self.fence_policy_revision_at(workspace_id, project_id, run_id, revision, now);
    }

    fn fence_policy_revision_at(
        &self,
        workspace_id: &str,
        project_id: &str,
        run_id: &str,
        revision: u64,
        now: u64,
    ) {
        let key = run_key(workspace_id, project_id, run_id);
        self.with_fences(|fences| {
            if fence_room(&mut fences.policy_revisions, &key, now, |_| true) {
                raise_floor(&mut fences.policy_revisions, key, revision, now);
            } else {
                fences.saturate();
            }
        });
    }

    /// Fence a run's NEW dispatch until [`Self::resume_run`]. Started
    /// upstream effects are not interrupted and settle with their evidence.
    pub fn pause_run(&self, workspace_id: &str, project_id: &str, run_id: &str) {
        let now = unix_now().unwrap_or(u64::MAX);
        let key = run_key(workspace_id, project_id, run_id);
        self.with_fences(|fences| {
            if !fence_room(&mut fences.runs, &key, now, |control| {
                *control == LanesRunControl::Cancelled
            }) {
                fences.saturate();
            } else if LanesFences::control(&fences.runs, &key) != Some(LanesRunControl::Cancelled) {
                fences.runs.insert(
                    key,
                    Fenced {
                        value: LanesRunControl::Paused,
                        at: now,
                    },
                );
            }
        });
    }

    /// Lift a run pause. A cancelled run stays cancelled.
    pub fn resume_run(&self, workspace_id: &str, project_id: &str, run_id: &str) {
        let key = run_key(workspace_id, project_id, run_id);
        self.with_fences(|fences| {
            if LanesFences::control(&fences.runs, &key) == Some(LanesRunControl::Paused) {
                fences.runs.remove(&key);
            }
        });
    }

    /// Cancel a run: terminal fence on new dispatch.
    pub fn cancel_run(&self, workspace_id: &str, project_id: &str, run_id: &str) {
        let now = unix_now().unwrap_or(u64::MAX);
        self.cancel_run_at(workspace_id, project_id, run_id, now);
    }

    fn cancel_run_at(&self, workspace_id: &str, project_id: &str, run_id: &str, now: u64) {
        let key = run_key(workspace_id, project_id, run_id);
        self.with_fences(|fences| {
            if fence_room(&mut fences.runs, &key, now, |control| {
                *control == LanesRunControl::Cancelled
            }) {
                fences.runs.insert(
                    key,
                    Fenced {
                        value: LanesRunControl::Cancelled,
                        at: now,
                    },
                );
            } else {
                fences.saturate();
            }
        });
    }

    /// INT-05: fence NEW dispatch of every run of a project until
    /// [`Self::resume_project`], including runs whose grants are issued
    /// while the project is paused. Started effects finish.
    pub fn pause_project(&self, workspace_id: &str, project_id: &str) {
        let now = unix_now().unwrap_or(u64::MAX);
        let key = project_key(workspace_id, project_id);
        self.with_fences(|fences| {
            if !fence_room(&mut fences.projects, &key, now, |control| {
                *control == LanesRunControl::Cancelled
            }) {
                fences.saturate();
            } else if LanesFences::control(&fences.projects, &key)
                != Some(LanesRunControl::Cancelled)
            {
                fences.projects.insert(
                    key,
                    Fenced {
                        value: LanesRunControl::Paused,
                        at: now,
                    },
                );
            }
        });
    }

    /// Lift a project pause. A cancelled project stays cancelled; a run
    /// paused or cancelled on its own keeps its own fence.
    pub fn resume_project(&self, workspace_id: &str, project_id: &str) {
        let key = project_key(workspace_id, project_id);
        self.with_fences(|fences| {
            if LanesFences::control(&fences.projects, &key) == Some(LanesRunControl::Paused) {
                fences.projects.remove(&key);
            }
        });
    }

    /// Cancel a project: terminal fence on every run's new dispatch.
    pub fn cancel_project(&self, workspace_id: &str, project_id: &str) {
        let now = unix_now().unwrap_or(u64::MAX);
        let key = project_key(workspace_id, project_id);
        self.with_fences(|fences| {
            if fence_room(&mut fences.projects, &key, now, |control| {
                *control == LanesRunControl::Cancelled
            }) {
                fences.projects.insert(
                    key,
                    Fenced {
                        value: LanesRunControl::Cancelled,
                        at: now,
                    },
                );
            } else {
                fences.saturate();
            }
        });
    }

    /// The current-state judgement shared by admission and every re-check.
    fn judge(&self, binding: &LanesDispatchBinding, now: u64) -> Result<(), DispatchRefusalDoc> {
        let fences = self
            .fences
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if fences.saturated {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::AuthorityUnavailable,
                "a Lanes fence table is full; bindings fail closed until the fence feed completes a new replay",
            ));
        }
        if !fences.ready {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::AuthorityUnavailable,
                "the Lanes fence feed has not completed a replay into this edge; bindings fail closed until it does",
            ));
        }
        if binding.chain().any(|id| {
            fences.revoked.get(id).is_some_and(|recorded| {
                recorded.saturating_add(LANES_REVOCATION_HORIZON_SECS) >= now
            })
        }) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::GrantRevoked,
                "the Lanes grant or one of its ancestors is revoked",
            ));
        }
        let run = run_key(&binding.workspace_id, &binding.project_id, &binding.run_id);
        let project = project_key(&binding.workspace_id, &binding.project_id);
        if LanesFences::control(&fences.projects, &project) == Some(LanesRunControl::Cancelled) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::GrantRevoked,
                "the project is cancelled; new dispatch is fenced",
            ));
        }
        if LanesFences::control(&fences.runs, &run) == Some(LanesRunControl::Cancelled) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::GrantRevoked,
                "the run is cancelled; new dispatch is fenced",
            ));
        }
        if now >= binding.expires_at {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::GrantExpired,
                "the Lanes grant has expired",
            ));
        }
        if now >= binding.policy_horizon {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::GrantExpired,
                "the run policy horizon has passed; refresh the policy before new dispatch",
            ));
        }
        if fences
            .owner_epochs
            .get(&binding.workspace_id)
            .is_some_and(|fenced| binding.owner_epoch < fenced.value)
        {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::StaleEpoch,
                "a newer workspace-owner epoch is committed",
            ));
        }
        if fences
            .native_generations
            .get(&lane_key(&binding.workspace_id, &binding.acting_lane))
            .is_some_and(|current| binding.native_generation < current.value)
        {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::StaleEpoch,
                "the acting lane's native generation was replaced",
            ));
        }
        if fences
            .policy_revisions
            .get(&run)
            .is_some_and(|floor| binding.policy_revision < floor.value)
        {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::StaleEpoch,
                "a newer run policy revision is committed",
            ));
        }
        if LanesFences::control(&fences.projects, &project) == Some(LanesRunControl::Paused) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::CapacityWait,
                "the project is paused; new dispatch is fenced until it resumes",
            )
            .with_retry_after(LANES_PAUSED_RETRY_AFTER_SECS));
        }
        if LanesFences::control(&fences.runs, &run) == Some(LanesRunControl::Paused) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::CapacityWait,
                "the run is paused; new dispatch is fenced until it resumes",
            )
            .with_retry_after(LANES_PAUSED_RETRY_AFTER_SECS));
        }
        Ok(())
    }

    /// Route/model scope and the included-only posture for one attempt. A
    /// request that names no model is admitted only on a body-less model
    /// listing route; elsewhere an empty model would let the dispatcher or
    /// upstream pick a default outside `allowed_models`.
    fn judge_attempt(
        binding: &LanesDispatchBinding,
        attempt: &LanesAttempt<'_>,
    ) -> Result<(), DispatchRefusalDoc> {
        if !binding.allowed_routes.contains(attempt.route) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::AuthorityForbidden,
                "the route is outside the Lanes binding's allowed routes",
            ));
        }
        if attempt.model.is_empty() {
            if !lanes_route_names_no_model(attempt.route) {
                return Err(DispatchRefusalDoc::new(
                    DispatchRefusal::AuthorityForbidden,
                    "the request names no model; a Lanes-bound request must name a model its binding admits",
                ));
            }
        } else if !binding.allowed_models.contains(attempt.model) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::AuthorityForbidden,
                "the model is outside the Lanes binding's allowed models",
            ));
        }
        if attempt.paid && binding.spend == LanesSpendPosture::IncludedOnly {
            return Err(Self::included_only_refusal());
        }
        Ok(())
    }

    /// The truthful included-only refusal (INT-05): no permitted included
    /// route is available now, and a paid upstream is never used.
    pub fn included_only_refusal() -> DispatchRefusalDoc {
        DispatchRefusalDoc::new(
            DispatchRefusal::CapacityWait,
            "included-only run: no permitted included route is available now and a paid upstream is never used; wait for included capacity",
        )
        .with_retry_after(LANES_INCLUDED_ONLY_RETRY_AFTER_SECS)
    }

    fn admit_at(
        &self,
        request: &LanesBindingRequest<'_>,
        now: u64,
    ) -> Result<LanesDispatchBinding, DispatchRefusalDoc> {
        let grant = self
            .verifier
            .verify_at(request.carrier, now)
            .map_err(|error| DispatchRefusalDoc::new(error.refusal(), format!("Lanes {error}")))?;
        if request.credential_ref != Some(grant.claims().credential_ref.as_str()) {
            return Err(DispatchRefusalDoc::new(
                DispatchRefusal::AuthorityForbidden,
                "the Lanes grant is bound to a different client credential",
            ));
        }
        let ordinal = self
            .admissions
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            .saturating_add(1);
        let binding = LanesDispatchBinding::from_grant(&grant, format!("lanes-binding-{ordinal}"));
        self.judge(&binding, now)?;
        Self::judge_attempt(
            &binding,
            &LanesAttempt {
                route: request.route,
                model: request.model,
                paid: false,
            },
        )?;
        Ok(binding)
    }
}

impl ExecutionAuthority for LanesBindingAuthority {
    fn authorize_dispatch(
        &self,
        _carrier: &str,
        _model: &str,
        _route: &str,
    ) -> Result<DispatchAuthorization, DispatchRefusalDoc> {
        Err(DispatchRefusalDoc::new(
            DispatchRefusal::AuthorityUnavailable,
            "this authority verifies Lanes grants only; attempt carriers are refused",
        ))
    }

    fn fence_generation(&self) -> u64 {
        self.fences
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .applied
    }

    fn authorize_lanes_binding(
        &self,
        request: &LanesBindingRequest<'_>,
    ) -> Result<LanesDispatchBinding, DispatchRefusalDoc> {
        let now = unix_now()
            .map_err(|error| DispatchRefusalDoc::new(error.refusal(), format!("Lanes {error}")))?;
        self.admit_at(request, now)
    }

    fn recheck_lanes_binding(
        &self,
        binding: &LanesDispatchBinding,
        attempt: &LanesAttempt<'_>,
    ) -> Result<(), DispatchRefusalDoc> {
        let now = unix_now()
            .map_err(|error| DispatchRefusalDoc::new(error.refusal(), format!("Lanes {error}")))?;
        self.judge(binding, now)?;
        Self::judge_attempt(binding, attempt)
    }
}

/// `sha256:<hex>` of a presented client credential: the form a LanesGrant/1
/// `credential_ref` and `[server.lanes_binding]` credential lists use, so no
/// credential bytes ever appear in a grant, a config file or a log.
pub fn lanes_credential_ref(credential: &[u8]) -> String {
    format!("{DIGEST_PREFIX}{:x}", Sha256::digest(credential))
}

/// An exact request path: leading `/`, safe identifier characters.
fn safe_route(value: &str) -> bool {
    value.starts_with('/') && safe_identifier(value, MAX_IDENTIFIER_LEN)
}

/// An exact model label: alphanumerics plus `. _ : @ / - [ ]`.
fn safe_model(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_LEN
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'.' | b'_' | b':' | b'@' | b'/' | b'-' | b'[' | b']')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRANT: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    const TEAM: &str = "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f";
    const HOST: &str = "11111111-2222-4333-8444-555555555555";
    const ATTEMPT: &str = "rr-attempt/2026-09-16/echo-0001";
    const NOW: u64 = 1_800_000_001;

    fn signing() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn signer() -> ExecutionGrantSigner {
        ExecutionGrantSigner::from_signing_key(signing())
    }

    fn verifier() -> ExecutionGrantVerifier {
        ExecutionGrantVerifier::new(signer().verifying_key_bytes()).unwrap()
    }

    fn claims(nonce: &str) -> ExecutionGrantClaims {
        ExecutionGrantClaims {
            schema: EXECUTION_GRANT_SCHEMA.to_owned(),
            version: EXECUTION_GRANT_VERSION,
            issuer: signer().key_id().to_owned(),
            audience: EXECUTION_GRANT_AUDIENCE.to_owned(),
            grant_id: GRANT.to_owned(),
            team_id: TEAM.to_owned(),
            host_id: HOST.to_owned(),
            attempt_id: ATTEMPT.to_owned(),
            epoch: 2,
            descriptor_digest: format!("sha256:{}", "a".repeat(64)),
            profile_digest: format!("sha256:{}", "b".repeat(64)),
            resource_class: "codex.subscription".to_owned(),
            allowed_operations: BTreeSet::from([
                ExecutionOperation::CodexResponses,
                ExecutionOperation::CodexModels,
            ]),
            max_outstanding: 4,
            issued_at: 1_800_000_000,
            not_before: 1_800_000_000,
            expires_at: 1_800_000_600,
            controller_generation: 3,
            revocation_ref: "execution/fences/rr-attempt/2026-09-16/echo-0001".to_owned(),
            nonce: nonce.to_owned(),
            client_id: None,
            client_incarnation: None,
        }
    }

    const CLIENT: &str = "northwind";
    const INCARNATION: &str = "inc-0123456789abcdef0123456789abcdef";
    const ATTEMPT_KEY: &str = "d3f0a2b4-8c6e-8f1a-9b2c-3d4e5f6a7b8c";

    /// The ExecutionGrant/2 shape the platform mints for a client-bearing
    /// grant with an envelope: v1's claims plus the pair, and a
    /// `revocation_ref` naming the attempt key.
    fn client_claims(nonce: &str) -> ExecutionGrantClaims {
        let mut claims = claims(nonce);
        claims.version = EXECUTION_GRANT_VERSION_CLIENT;
        claims.client_id = Some(CLIENT.to_owned());
        claims.client_incarnation = Some(INCARNATION.to_owned());
        claims.revocation_ref = format!("{EXECUTION_FENCE_REF_PREFIX}{ATTEMPT_KEY}");
        claims
    }

    #[test]
    fn v2_carrier_with_client_pair_verifies() {
        let v2 = client_claims("nonce-v2");
        let token = signer().sign(&v2).unwrap();
        let verified = verifier().verify_claims_at(&token, NOW).unwrap();
        assert_eq!(verified.claims(), &v2);
        assert!(verified.is_client_carrier());
        assert_eq!(verified.client_id(), Some(CLIENT));
        assert_eq!(verified.client_incarnation(), Some(INCARNATION));
        assert_eq!(verified.attempt_key(), Some(ATTEMPT_KEY));
        assert_eq!(verified.attempt_id(), ATTEMPT);

        // A v1 carrier names no pair and no attempt key: it is fenced by its
        // Worlds attempt id exactly as before.
        let v1 = verifier()
            .verify_claims_at(&signer().sign(&claims("nonce-v1")).unwrap(), NOW)
            .unwrap();
        assert!(!v1.is_client_carrier());
        assert_eq!(v1.client_id(), None);
        assert_eq!(v1.client_incarnation(), None);
        assert_eq!(v1.attempt_key(), None);
    }

    #[test]
    fn verifier_refuses_carrier_version_three() {
        for version in [0, 3, u32::MAX] {
            let mut claims = client_claims("nonce-v3");
            claims.version = version;
            assert!(
                signer().sign(&claims).is_err(),
                "signer minted version {version}"
            );
            let token = raw_token(&signing(), &serde_json::to_vec(&claims).unwrap());
            assert_eq!(
                verifier().verify_claims_at(&token, NOW).unwrap_err(),
                ExecutionGrantError::Invalid(
                    "schema or version is not ExecutionGrant/1 or ExecutionGrant/2"
                ),
                "verifier accepted version {version}"
            );
        }
    }

    #[test]
    fn verifier_refuses_v2_carrier_missing_client_fields() {
        type Mutation = Box<dyn Fn(&mut ExecutionGrantClaims)>;
        let cases: Vec<(&str, Mutation, &str)> = vec![
            (
                "both absent",
                Box::new(|c| {
                    c.client_id = None;
                    c.client_incarnation = None;
                }),
                "an ExecutionGrant/2 carrier carries client_id and client_incarnation",
            ),
            (
                "client_id absent",
                Box::new(|c| c.client_id = None),
                "an ExecutionGrant/2 carrier carries client_id and client_incarnation",
            ),
            (
                "incarnation absent",
                Box::new(|c| c.client_incarnation = None),
                "an ExecutionGrant/2 carrier carries client_id and client_incarnation",
            ),
            (
                "client_id uppercase",
                Box::new(|c| c.client_id = Some("Northwind".to_owned())),
                "client id is outside the refinery-client-ref/1 grammar or reserved",
            ),
            (
                "client_id one character",
                Box::new(|c| c.client_id = Some("n".to_owned())),
                "client id is outside the refinery-client-ref/1 grammar or reserved",
            ),
            (
                "client_id leading digit",
                Box::new(|c| c.client_id = Some("9north".to_owned())),
                "client id is outside the refinery-client-ref/1 grammar or reserved",
            ),
            (
                "client_id 64 characters",
                Box::new(|c| c.client_id = Some(format!("n{}", "a".repeat(63)))),
                "client id is outside the refinery-client-ref/1 grammar or reserved",
            ),
            (
                "client_id with a slash",
                Box::new(|c| c.client_id = Some("client/harbour".to_owned())),
                "client id is outside the refinery-client-ref/1 grammar or reserved",
            ),
            (
                "reserved home",
                Box::new(|c| c.client_id = Some("home".to_owned())),
                "client id is outside the refinery-client-ref/1 grammar or reserved",
            ),
            (
                "reserved general",
                Box::new(|c| c.client_id = Some("general".to_owned())),
                "client id is outside the refinery-client-ref/1 grammar or reserved",
            ),
            (
                "incarnation integer",
                Box::new(|c| c.client_incarnation = Some("3".to_owned())),
                "client incarnation is not inc-<32 lowercase hex>",
            ),
            (
                "incarnation uppercase hex",
                Box::new(|c| {
                    c.client_incarnation = Some("inc-0123456789ABCDEF0123456789abcdef".to_owned())
                }),
                "client incarnation is not inc-<32 lowercase hex>",
            ),
            (
                "incarnation short",
                Box::new(|c| c.client_incarnation = Some("inc-0123".to_owned())),
                "client incarnation is not inc-<32 lowercase hex>",
            ),
            (
                "revocation_ref without the attempt key",
                Box::new(|c| {
                    c.revocation_ref = "execution/fences/rr-attempt/2026-09-16/echo-0001".to_owned()
                }),
                "an ExecutionGrant/2 revocation reference names no attempt key",
            ),
            (
                "revocation_ref with an uppercase key",
                Box::new(|c| {
                    c.revocation_ref =
                        format!("{EXECUTION_FENCE_REF_PREFIX}{}", ATTEMPT_KEY.to_uppercase())
                }),
                "an ExecutionGrant/2 revocation reference names no attempt key",
            ),
        ];
        for (name, mutate, expected) in cases {
            let mut claims = client_claims("nonce-missing");
            mutate(&mut claims);
            assert!(signer().sign(&claims).is_err(), "signer minted {name}");
            let token = raw_token(&signing(), &serde_json::to_vec(&claims).unwrap());
            assert_eq!(
                verifier().verify_claims_at(&token, NOW).unwrap_err(),
                ExecutionGrantError::Invalid(expected),
                "{name}"
            );
        }
        for reserved in RESERVED_CLIENT_IDS {
            assert!(!valid_client_id(reserved), "{reserved} is reserved");
        }
        assert!(valid_client_id("ab"));
        assert!(valid_client_id(&format!("n{}", "a".repeat(62))));
        assert!(valid_client_id("north-wind-2"));
    }

    #[test]
    fn v1_carrier_carrying_client_fields_is_refused() {
        for (client_id, incarnation) in [
            (Some(CLIENT), Some(INCARNATION)),
            (Some(CLIENT), None),
            (None, Some(INCARNATION)),
        ] {
            let mut claims = claims("nonce-v1-client");
            claims.client_id = client_id.map(str::to_owned);
            claims.client_incarnation = incarnation.map(str::to_owned);
            assert!(signer().sign(&claims).is_err());
            let token = raw_token(&signing(), &serde_json::to_vec(&claims).unwrap());
            assert_eq!(
                verifier().verify_claims_at(&token, NOW).unwrap_err(),
                ExecutionGrantError::Invalid("an ExecutionGrant/1 carrier carries no client"),
                "{client_id:?} {incarnation:?}"
            );
        }
    }

    #[test]
    fn v1_claims_serialize_without_client_keys() {
        // A clientless claim set is the P2.0 wire byte for byte: the golden
        // bytes (no `client_id`/`client_incarnation` key at all) round-trip.
        let signer = signer();
        let golden = GOLDEN.replace("__KEY_ID__", signer.key_id());
        let rendered = serde_json::to_string(&claims("nonce-golden")).unwrap();
        assert_eq!(rendered, golden);
        assert!(!rendered.contains("client_id"), "{rendered}");
        assert!(!rendered.contains("client_incarnation"), "{rendered}");
        // A v2 claim set renders both keys.
        let v2 = serde_json::to_value(client_claims("nonce-v2-keys")).unwrap();
        assert_eq!(v2["client_id"], CLIENT);
        assert_eq!(v2["client_incarnation"], INCARNATION);
        assert_eq!(v2["version"], EXECUTION_GRANT_VERSION_CLIENT);
    }

    /// The exact bytes the signer puts under the signature for `claims("nonce-golden")`.
    /// Field order is the struct order; `allowed_operations` is sorted by the set.
    const GOLDEN: &str = concat!(
        "{\"schema\":\"throttle.execution-grant\",\"version\":1,",
        "\"iss\":\"__KEY_ID__\",\"aud\":\"execution-gateway\",",
        "\"grant_id\":\"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\",",
        "\"team_id\":\"4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f\",",
        "\"host_id\":\"11111111-2222-4333-8444-555555555555\",",
        "\"attempt_id\":\"rr-attempt/2026-09-16/echo-0001\",\"epoch\":2,",
        "\"descriptor_digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",",
        "\"profile_digest\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",",
        "\"resource_class\":\"codex.subscription\",",
        "\"allowed_operations\":[\"codex.responses\",\"codex.models\"],",
        "\"max_outstanding\":4,\"iat\":1800000000,\"nbf\":1800000000,\"exp\":1800000600,",
        "\"controller_generation\":3,",
        "\"revocation_ref\":\"execution/fences/rr-attempt/2026-09-16/echo-0001\",",
        "\"nonce\":\"nonce-golden\"}"
    );

    #[test]
    fn golden_claims_round_trip_through_sign_and_verify() {
        let signer = signer();
        let golden = GOLDEN.replace("__KEY_ID__", signer.key_id());
        let claims = claims("nonce-golden");
        assert_eq!(serde_json::to_string(&claims).unwrap(), golden);
        let decoded: ExecutionGrantClaims = serde_json::from_str(&golden).unwrap();
        assert_eq!(decoded, claims);

        let token = signer.sign(&claims).unwrap();
        let (body, _signature) = token.split_once('.').unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(body).unwrap(), golden.as_bytes());

        let verified = verifier().verify_claims_at(&token, NOW).unwrap();
        assert_eq!(verified.claims(), &claims);
        assert_eq!(verified.grant_id(), GRANT);
        assert_eq!(verified.team_id(), TEAM);
        assert_eq!(verified.host_id(), HOST);
        assert_eq!(verified.attempt_id(), ATTEMPT);
        assert_eq!(verified.epoch(), 2);
        assert_eq!(verified.expires_at(), 1_800_000_600);
        assert_eq!(verified.max_outstanding(), 4);
        assert!(verified.allows(ExecutionOperation::CodexResponses));
        assert!(verified.allows(ExecutionOperation::CodexModels));
        assert!(!verified.allows(ExecutionOperation::CodexResponsesCompact));
    }

    #[test]
    fn signer_key_id_is_the_okp_thumbprint_and_signer_refuses_foreign_issuer() {
        let signer = signer();
        assert_eq!(
            signer.key_id(),
            deployment_key_id(&signer.verifying_key_bytes())
        );
        assert_eq!(signer.key_id().len(), 43);
        assert_eq!(verifier().key_id(), signer.key_id());

        let mut foreign = claims("nonce-foreign");
        foreign.issuer = "somebody-else".to_owned();
        assert!(matches!(
            signer.sign(&foreign),
            Err(ExecutionGrantError::Invalid(_))
        ));
    }

    #[test]
    fn audience_other_than_execution_gateway_is_refused() {
        let signer = signer();
        for wrong in [
            "tool-gateway",
            "execution-gateway ",
            "Execution-Gateway",
            "",
        ] {
            let mut claims = claims("nonce-aud");
            claims.audience = wrong.to_owned();
            // The signer refuses to mint it, and a hand-signed token is refused too.
            assert!(
                signer.sign(&claims).is_err(),
                "signer accepted aud {wrong:?}"
            );
            let token = raw_token(&signing(), &serde_json::to_vec(&claims).unwrap());
            assert_eq!(
                verifier().verify_claims_at(&token, NOW).unwrap_err(),
                ExecutionGrantError::Invalid("audience is not execution-gateway"),
                "verifier accepted aud {wrong:?}"
            );
        }
    }

    #[test]
    fn lifetime_above_900_seconds_is_refused_and_exactly_900_is_accepted() {
        let signer = signer();
        let mut long = claims("nonce-long");
        long.expires_at = long.issued_at + MAX_LIFETIME_SECS + 1;
        assert!(signer.sign(&long).is_err());
        let token = raw_token(&signing(), &serde_json::to_vec(&long).unwrap());
        assert_eq!(
            verifier().verify_claims_at(&token, NOW).unwrap_err(),
            ExecutionGrantError::Invalid("lifetime exceeds the 900 second ceiling")
        );

        let mut exact = claims("nonce-exact");
        exact.expires_at = exact.issued_at + MAX_LIFETIME_SECS;
        let token = signer.sign(&exact).unwrap();
        assert!(verifier().verify_claims_at(&token, NOW).is_ok());
    }

    #[test]
    fn nonce_replay_is_refused_and_claims_verification_does_not_spend() {
        let verifier = verifier();
        let token = signer().sign(&claims("nonce-once")).unwrap();

        // Phase one never consumes the nonce: a misrouted request cannot burn authority.
        let first = verifier.verify_claims_at(&token, NOW).unwrap();
        let second = verifier.verify_claims_at(&token, NOW + 1).unwrap();
        assert_eq!(first, second);

        // Phase two spends it exactly once.
        verifier.admit_at(&first, NOW + 1).unwrap();
        assert_eq!(
            verifier.admit_at(&second, NOW + 2).unwrap_err(),
            ExecutionGrantError::Replay
        );
        assert_eq!(
            verifier.verify_at(&token, NOW + 3).unwrap_err(),
            ExecutionGrantError::Replay
        );

        // A different nonce on the same grant is a different spend.
        let other = signer().sign(&claims("nonce-twice")).unwrap();
        assert!(verifier.verify_at(&other, NOW + 4).is_ok());
    }

    #[test]
    fn expired_not_yet_valid_and_revoked_grants_are_typed_refusals() {
        let signer = signer();
        let token = signer.sign(&claims("nonce-time")).unwrap();
        assert_eq!(
            verifier()
                .verify_claims_at(&token, 1_800_000_600)
                .unwrap_err(),
            ExecutionGrantError::Expired
        );
        assert_eq!(
            verifier()
                .verify_claims_at(&token, 1_800_000_000 - CLOCK_SKEW_SECS - 1)
                .unwrap_err(),
            ExecutionGrantError::NotYetValid
        );
        let revoking = ExecutionGrantVerifier::with_revocations(
            signer.verifying_key_bytes(),
            BTreeSet::from([GRANT.to_owned()]),
        )
        .unwrap();
        assert_eq!(
            revoking.verify_claims_at(&token, NOW).unwrap_err(),
            ExecutionGrantError::Revoked
        );
        // Admission re-checks expiry so a grant verified moments ago cannot be spent late.
        let verified = verifier().verify_claims_at(&token, NOW).unwrap();
        assert_eq!(
            verifier().admit_at(&verified, 1_800_000_600).unwrap_err(),
            ExecutionGrantError::Expired
        );
    }

    #[test]
    fn tool_gateway_team_grant_is_refused_by_the_execution_verifier() {
        // A broker team grant signed by the SAME key: different schema, audience
        // and claim set. Neither the schema/audience check nor deny_unknown_fields
        // may let it through.
        let signer = signer();
        let team_grant = serde_json::json!({
            "schema": "throttle.tool-gateway-grant",
            "version": 1,
            "iss": "website3-fabric",
            "aud": "tool-gateway",
            "grant_id": GRANT,
            "team_id": TEAM,
            "actor": {"kind": "machine", "machine_id": HOST},
            "workspace_alias": "calm-river-owl",
            "workspace_key_sha256": "a".repeat(64),
            "session_id": "autoswarm-session-1",
            "allowed_servers": ["seta-lifecycle"],
            "allowed_tools": ["seta-lifecycle/seta_status"],
            "team_concurrency": 2,
            "actor_concurrency": 1,
            "iat": 1_800_000_000u64,
            "nbf": 1_800_000_000u64,
            "exp": 1_800_000_600u64,
            "nonce": "nonce-team",
        });
        let token = raw_token(&signing(), &serde_json::to_vec(&team_grant).unwrap());
        // Sanity: the team verifier recognises its own shape under this key. Its
        // deterministic clock entry point is private, so at the real clock the
        // only refusal it may give is the fixture's time window.
        let team_verifier =
            crate::tool_gateway::team::TeamGrantVerifier::new(signer.verifying_key_bytes())
                .unwrap();
        if let Err(error) = team_verifier.verify_claims(&token) {
            assert!(
                error.to_string().contains("time window"),
                "team verifier refused its own shape for another reason: {error}"
            );
        }
        assert_eq!(
            verifier().verify_claims_at(&token, NOW).unwrap_err(),
            ExecutionGrantError::Invalid("payload is not an ExecutionGrant/1 claim set")
        );

        // An execution grant with the team audience smuggled in is refused before anything else.
        let mut smuggled = claims("nonce-smuggle");
        smuggled.audience = "tool-gateway".to_owned();
        let token = raw_token(&signing(), &serde_json::to_vec(&smuggled).unwrap());
        assert_eq!(
            verifier().verify_claims_at(&token, NOW).unwrap_err(),
            ExecutionGrantError::Invalid("audience is not execution-gateway")
        );
    }

    #[test]
    fn execution_grant_is_refused_by_the_tool_gateway_verifier() {
        let signer = signer();
        let token = signer.sign(&claims("nonce-cross")).unwrap();
        let team_verifier =
            crate::tool_gateway::team::TeamGrantVerifier::new(signer.verifying_key_bytes())
                .unwrap();
        // The refusal must be the team verifier not recognising the claim set
        // (`team.rs` deserialization context, reached before its clock check).
        // The fixture's window is also closed at the real clock, so `is_err()`
        // alone would hold whether or not the shape was refused.
        let error = team_verifier.verify_claims(&token).unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("payload is invalid"),
            "team verifier refused for the wrong reason: {text}"
        );
        assert!(
            !text.contains("time window"),
            "team verifier reached its clock check: {text}"
        );
    }

    /// Card B1's "doc + test" for the digest claim (P2-D2): the closure a
    /// grant names is INSIDE the signature, so a carrier cannot be
    /// re-pointed at another closure after issuance, and the claim reaches
    /// the pod bridge byte for byte for `verify_digest_convention` to
    /// compare against the digests the bridge can derive at launch.
    #[test]
    fn the_descriptor_digest_claim_is_signed_and_cannot_be_repointed() {
        let claims = claims("nonce-digest");
        assert!(
            prefixed_sha256(&claims.descriptor_digest),
            "the claim is a `sha256:<hex>` digest: {}",
            claims.descriptor_digest
        );

        // It survives the wire unchanged.
        let token = signer().sign(&claims).unwrap();
        let verified = verifier().verify_claims_at(&token, NOW).unwrap();
        assert_eq!(
            verified.claims().descriptor_digest,
            claims.descriptor_digest
        );

        // Re-pointing the closure under the issued signature is not the
        // closure that was signed.
        let mut repointed = claims.clone();
        repointed.descriptor_digest = format!("sha256:{}", "b".repeat(64));
        let (_body, signature) = token.split_once('.').unwrap();
        let forged = format!(
            "{}.{signature}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&repointed).unwrap())
        );
        assert_eq!(
            verifier().verify_claims_at(&forged, NOW).unwrap_err(),
            ExecutionGrantError::Signature
        );
    }

    #[test]
    fn signature_issuer_unknown_field_and_unknown_operation_are_refused() {
        let signer = signer();
        let other = ExecutionGrantSigner::from_seed([9; 32]);
        let good = claims("nonce-sig");

        // Signed by a different deployment key: the signature fails before the
        // payload is even decoded.
        let forged = raw_token(
            &SigningKey::from_bytes(&[9; 32]),
            &serde_json::to_vec(&good).unwrap(),
        );
        assert_eq!(
            verifier().verify_claims_at(&forged, NOW).unwrap_err(),
            ExecutionGrantError::Signature
        );

        // Right key, wrong `iss`: the claim must name the key that signed it.
        let mut wrong_issuer = good.clone();
        wrong_issuer.issuer = other.key_id().to_owned();
        let token = raw_token(&signing(), &serde_json::to_vec(&wrong_issuer).unwrap());
        assert_eq!(
            verifier().verify_claims_at(&token, NOW).unwrap_err(),
            ExecutionGrantError::Invalid("issuer is not the deployment key id")
        );

        // deny_unknown_fields: an extra claim is a different wire shape.
        let mut with_extra = serde_json::to_value(&good).unwrap();
        with_extra["model"] = serde_json::Value::String("gpt-5".to_owned());
        let token = raw_token(&signing(), &serde_json::to_vec(&with_extra).unwrap());
        assert!(matches!(
            verifier().verify_claims_at(&token, NOW).unwrap_err(),
            ExecutionGrantError::Invalid(_)
        ));

        // An operation outside the closed set is refused, not ignored.
        let mut with_op = serde_json::to_value(&good).unwrap();
        with_op["allowed_operations"] =
            serde_json::json!(["codex.responses", "anthropic.messages"]);
        let token = raw_token(&signing(), &serde_json::to_vec(&with_op).unwrap());
        assert!(matches!(
            verifier().verify_claims_at(&token, NOW).unwrap_err(),
            ExecutionGrantError::Invalid(_)
        ));

        // An empty operation set grants nothing and is refused as such.
        let mut empty = good.clone();
        empty.allowed_operations.clear();
        assert!(signer.sign(&empty).is_err());

        // Malformed carriers.
        for token in ["", "only-one-segment", "a.b.c", "!!!.!!!"] {
            assert!(matches!(
                verifier().verify_claims_at(token, NOW).unwrap_err(),
                ExecutionGrantError::Invalid(_)
            ));
        }
    }

    #[test]
    fn bound_claims_are_validated_field_by_field() {
        type Mutation = Box<dyn Fn(&mut ExecutionGrantClaims)>;
        let signer = signer();
        let cases: Vec<(&str, Mutation)> = vec![
            (
                "schema",
                Box::new(|c| c.schema = "throttle.grant".to_owned()),
            ),
            ("version", Box::new(|c| c.version = 2)),
            ("grant_id", Box::new(|c| c.grant_id = GRANT.to_uppercase())),
            ("team_id", Box::new(|c| c.team_id = "not-a-uuid".to_owned())),
            ("host_id", Box::new(|c| c.host_id = String::new())),
            (
                "attempt_id",
                Box::new(|c| c.attempt_id = "rr-task/echo".to_owned()),
            ),
            (
                "attempt_id body",
                Box::new(|c| c.attempt_id = "rr-attempt/Echo".to_owned()),
            ),
            (
                "descriptor_digest",
                Box::new(|c| c.descriptor_digest = "a".repeat(64)),
            ),
            (
                "profile_digest",
                Box::new(|c| c.profile_digest = "sha256:abc".to_owned()),
            ),
            (
                "resource_class",
                Box::new(|c| c.resource_class = "Codex Subscription".to_owned()),
            ),
            ("max_outstanding zero", Box::new(|c| c.max_outstanding = 0)),
            (
                "max_outstanding ceiling",
                Box::new(|c| c.max_outstanding = MAX_OUTSTANDING_CEILING + 1),
            ),
            ("iat zero", Box::new(|c| c.issued_at = 0)),
            (
                "exp before nbf",
                Box::new(|c| c.expires_at = c.not_before - 1),
            ),
            (
                "nbf far after iat",
                Box::new(|c| c.not_before = c.issued_at + CLOCK_SKEW_SECS + 1),
            ),
            (
                "revocation_ref",
                Box::new(|c| c.revocation_ref = String::new()),
            ),
            ("nonce", Box::new(|c| c.nonce = "has space".to_owned())),
        ];
        for (label, mutate) in cases {
            let mut claims = claims("nonce-field");
            mutate(&mut claims);
            assert!(signer.sign(&claims).is_err(), "signer accepted bad {label}");
            let token = raw_token(&signing(), &serde_json::to_vec(&claims).unwrap());
            assert!(
                matches!(
                    verifier().verify_claims_at(&token, NOW).unwrap_err(),
                    ExecutionGrantError::Invalid(_)
                ),
                "verifier accepted bad {label}"
            );
        }
    }

    #[test]
    fn nonce_set_capacity_fails_closed_without_evicting_live_entries() {
        let verifier =
            ExecutionGrantVerifier::for_tests_at(signer().verifying_key_bytes(), 1, 1024 * 1024)
                .unwrap();
        let first = signer().sign(&claims("nonce-cap-1")).unwrap();
        let second = signer().sign(&claims("nonce-cap-2")).unwrap();
        verifier.verify_at(&first, NOW).unwrap();
        assert_eq!(
            verifier.verify_at(&second, NOW).unwrap_err(),
            ExecutionGrantError::Capacity
        );
        // The live entry was not evicted to make room: replay is still refused.
        assert_eq!(
            verifier.verify_at(&first, NOW).unwrap_err(),
            ExecutionGrantError::Replay
        );
        // Once the first grant's window closes its nonce is released and a
        // later grant admits into the freed slot.
        let mut later = claims("nonce-cap-3");
        later.issued_at = 1_800_000_600;
        later.not_before = 1_800_000_600;
        later.expires_at = 1_800_001_200;
        let later_token = signer().sign(&later).unwrap();
        assert!(verifier.verify_at(&later_token, 1_800_000_601).is_ok());
    }

    #[test]
    fn refusal_codes_mirror_contracts_section_8() {
        let table: [(DispatchRefusal, &str, u16, bool); 10] = [
            (
                DispatchRefusal::ProfileUnqualified,
                "profile_unqualified",
                422,
                false,
            ),
            (
                DispatchRefusal::AuthorityForbidden,
                "authority_forbidden",
                403,
                false,
            ),
            (DispatchRefusal::StaleEpoch, "stale_epoch", 409, false),
            (DispatchRefusal::GrantExpired, "grant_expired", 403, false),
            (DispatchRefusal::GrantRevoked, "grant_revoked", 403, false),
            (
                DispatchRefusal::AuthorityUnavailable,
                "authority_unavailable",
                503,
                true,
            ),
            (DispatchRefusal::CapacityWait, "capacity_wait", 429, true),
            (
                DispatchRefusal::BudgetExhausted,
                "budget_exhausted",
                429,
                true,
            ),
            (
                DispatchRefusal::OutcomeUnknown,
                "outcome_unknown",
                409,
                false,
            ),
            (
                DispatchRefusal::ReceiptConflict,
                "receipt_conflict",
                409,
                false,
            ),
        ];
        assert_eq!(DispatchRefusal::ALL.len(), table.len());
        for (refusal, code, status, retryable) in table {
            assert!(DispatchRefusal::ALL.contains(&refusal));
            assert_eq!(refusal.code(), code);
            assert_eq!(refusal.http_status(), status);
            assert_eq!(refusal.status_code().as_u16(), status);
            assert_eq!(refusal.retryable(), retryable, "{code}");
            assert_eq!(
                serde_json::to_value(refusal).unwrap(),
                serde_json::json!(code)
            );
            assert_eq!(
                serde_json::from_value::<DispatchRefusal>(serde_json::json!(code)).unwrap(),
                refusal
            );
            assert_eq!(refusal.to_string(), code);
        }
        assert!(
            serde_json::from_value::<DispatchRefusal>(serde_json::json!("unauthenticated"))
                .is_err()
        );
    }

    /// The edge's dispatch subset and the contracts taxonomy
    /// (`hv_contracts::refusal::RefusalCode`) are not unified (port-architecture
    /// worker.md §4). This pins the exact delta, so closing it is a reviewed
    /// change: the ten shared codes agree in wire spelling (both directions),
    /// status and retryability; `unauthenticated` and `revision_conflict` exist
    /// only in the contracts taxonomy and the edge refuses to decode them; and
    /// the two enums declare the shared codes in different orders, which is the
    /// order of the edge's derived `Ord`.
    #[test]
    fn dispatch_refusal_delta_from_the_contracts_refusal_code_is_pinned() {
        use hv_contracts::refusal::RefusalCode;

        // Both matches are exhaustive: a code added to either enum does not
        // compile until this delta is reviewed.
        fn edge_counterpart(code: RefusalCode) -> Option<DispatchRefusal> {
            match code {
                RefusalCode::Unauthenticated | RefusalCode::RevisionConflict => None,
                RefusalCode::AuthorityForbidden => Some(DispatchRefusal::AuthorityForbidden),
                RefusalCode::ProfileUnqualified => Some(DispatchRefusal::ProfileUnqualified),
                RefusalCode::StaleEpoch => Some(DispatchRefusal::StaleEpoch),
                RefusalCode::GrantExpired => Some(DispatchRefusal::GrantExpired),
                RefusalCode::GrantRevoked => Some(DispatchRefusal::GrantRevoked),
                RefusalCode::CapacityWait => Some(DispatchRefusal::CapacityWait),
                RefusalCode::BudgetExhausted => Some(DispatchRefusal::BudgetExhausted),
                RefusalCode::AuthorityUnavailable => Some(DispatchRefusal::AuthorityUnavailable),
                RefusalCode::OutcomeUnknown => Some(DispatchRefusal::OutcomeUnknown),
                RefusalCode::ReceiptConflict => Some(DispatchRefusal::ReceiptConflict),
            }
        }
        fn contracts_counterpart(refusal: DispatchRefusal) -> RefusalCode {
            match refusal {
                DispatchRefusal::ProfileUnqualified => RefusalCode::ProfileUnqualified,
                DispatchRefusal::AuthorityForbidden => RefusalCode::AuthorityForbidden,
                DispatchRefusal::StaleEpoch => RefusalCode::StaleEpoch,
                DispatchRefusal::GrantExpired => RefusalCode::GrantExpired,
                DispatchRefusal::GrantRevoked => RefusalCode::GrantRevoked,
                DispatchRefusal::AuthorityUnavailable => RefusalCode::AuthorityUnavailable,
                DispatchRefusal::CapacityWait => RefusalCode::CapacityWait,
                DispatchRefusal::BudgetExhausted => RefusalCode::BudgetExhausted,
                DispatchRefusal::OutcomeUnknown => RefusalCode::OutcomeUnknown,
                DispatchRefusal::ReceiptConflict => RefusalCode::ReceiptConflict,
            }
        }

        // Every contracts code, in its declaration order.
        let contracts = [
            RefusalCode::Unauthenticated,
            RefusalCode::AuthorityForbidden,
            RefusalCode::ProfileUnqualified,
            RefusalCode::RevisionConflict,
            RefusalCode::StaleEpoch,
            RefusalCode::GrantExpired,
            RefusalCode::GrantRevoked,
            RefusalCode::CapacityWait,
            RefusalCode::BudgetExhausted,
            RefusalCode::AuthorityUnavailable,
            RefusalCode::OutcomeUnknown,
            RefusalCode::ReceiptConflict,
        ];
        let mut contracts_only = Vec::new();
        let mut shared_in_contracts_order = Vec::new();
        for code in contracts {
            let wire = serde_json::to_value(code).unwrap();
            assert_eq!(wire, serde_json::json!(code.as_str()));
            let Some(refusal) = edge_counterpart(code) else {
                assert!(
                    serde_json::from_value::<DispatchRefusal>(wire).is_err(),
                    "the edge decoded the contracts-only code {code:?}"
                );
                contracts_only.push(code.as_str());
                continue;
            };
            assert_eq!(contracts_counterpart(refusal), code);
            assert_eq!(serde_json::to_value(refusal).unwrap(), wire, "{code:?}");
            assert_eq!(
                serde_json::from_value::<DispatchRefusal>(wire).unwrap(),
                refusal
            );
            assert_eq!(
                serde_json::from_value::<RefusalCode>(serde_json::to_value(refusal).unwrap())
                    .unwrap(),
                code
            );
            assert_eq!(refusal.code(), code.as_str());
            assert_eq!(refusal.http_status(), code.http_status(), "{code:?}");
            assert_eq!(refusal.retryable(), code.retryable(), "{code:?}");
            shared_in_contracts_order.push(refusal.code());
        }
        // The variant delta: two contracts codes the edge does not have, and no
        // edge code outside the contracts taxonomy.
        assert_eq!(contracts_only, ["unauthenticated", "revision_conflict"]);
        assert_eq!(shared_in_contracts_order.len(), DispatchRefusal::ALL.len());
        for refusal in DispatchRefusal::ALL {
            assert_eq!(
                edge_counterpart(contracts_counterpart(refusal)),
                Some(refusal)
            );
        }
        // The order delta: the same ten codes, declared in different orders.
        assert_eq!(
            shared_in_contracts_order,
            [
                "authority_forbidden",
                "profile_unqualified",
                "stale_epoch",
                "grant_expired",
                "grant_revoked",
                "capacity_wait",
                "budget_exhausted",
                "authority_unavailable",
                "outcome_unknown",
                "receipt_conflict",
            ]
        );
        assert_eq!(
            DispatchRefusal::ALL.map(DispatchRefusal::code),
            [
                "profile_unqualified",
                "authority_forbidden",
                "stale_epoch",
                "grant_expired",
                "grant_revoked",
                "authority_unavailable",
                "capacity_wait",
                "budget_exhausted",
                "outcome_unknown",
                "receipt_conflict",
            ]
        );
        assert!(DispatchRefusal::ProfileUnqualified < DispatchRefusal::AuthorityForbidden);
        assert!(DispatchRefusal::AuthorityUnavailable < DispatchRefusal::CapacityWait);
    }

    #[test]
    fn verifier_errors_map_onto_refusal_codes() {
        assert_eq!(
            ExecutionGrantError::Expired.refusal(),
            DispatchRefusal::GrantExpired
        );
        assert_eq!(
            ExecutionGrantError::Revoked.refusal(),
            DispatchRefusal::GrantRevoked
        );
        assert_eq!(
            ExecutionGrantError::Capacity.refusal(),
            DispatchRefusal::AuthorityUnavailable
        );
        assert_eq!(
            ExecutionGrantError::Clock.refusal(),
            DispatchRefusal::AuthorityUnavailable
        );
        for forbidden in [
            ExecutionGrantError::Signature,
            ExecutionGrantError::Replay,
            ExecutionGrantError::NotYetValid,
            ExecutionGrantError::Invalid("anything"),
        ] {
            assert_eq!(forbidden.refusal(), DispatchRefusal::AuthorityForbidden);
            assert_eq!(
                DispatchRefusal::from(forbidden),
                DispatchRefusal::AuthorityForbidden
            );
        }

        // The §8 document a verifier refusal renders as keeps the static, safe
        // detail and the code's retryability; correlation is the authority's.
        let doc = DispatchRefusalDoc::from(ExecutionGrantError::Invalid("nonce is empty"));
        assert_eq!(doc.code, DispatchRefusal::AuthorityForbidden);
        assert!(!doc.retryable);
        assert_eq!(doc.detail, "execution grant is invalid: nonce is empty");
        assert_eq!(
            (doc.attempt_id, doc.epoch, doc.receipt_id, doc.retry_after),
            (None, None, None, None)
        );
        let doc = DispatchRefusalDoc::from(ExecutionGrantError::Capacity);
        assert_eq!(doc.code, DispatchRefusal::AuthorityUnavailable);
        assert!(doc.retryable);
        assert_eq!(doc.detail, "execution grant nonce capacity is exhausted");
        let doc = DispatchRefusalDoc::from(ExecutionGrantError::Expired);
        assert_eq!(doc.code, DispatchRefusal::GrantExpired);
        assert_eq!(doc.detail, "execution grant has expired");

        // A bare code renders with its §8 required behavior as the detail.
        let doc = DispatchRefusalDoc::from(DispatchRefusal::CapacityWait);
        assert_eq!(doc.code, DispatchRefusal::CapacityWait);
        assert!(doc.retryable);
        assert_eq!(doc.detail, "durable requeue at supplied earliest time");
        assert_eq!(doc.detail, DispatchRefusal::CapacityWait.guidance());
        for code in DispatchRefusal::ALL {
            let doc = DispatchRefusalDoc::from(code);
            assert_eq!(doc.code, code);
            assert_eq!(doc.retryable, code.retryable());
            assert!(!code.guidance().is_empty(), "{code}");
            assert_eq!(doc.detail, code.guidance());
        }
    }

    #[test]
    fn refusal_doc_is_a_strict_wire_struct() {
        let doc = DispatchRefusalDoc::new(DispatchRefusal::StaleEpoch, "epoch 2 was fenced")
            .with_attempt(ATTEMPT, 3)
            .with_receipt_id("rcpt-1")
            .with_retry_after(30);
        let value = serde_json::to_value(&doc).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "code": "stale_epoch",
                "retryable": false,
                "attempt_id": ATTEMPT,
                "epoch": 3,
                "receipt_id": "rcpt-1",
                "retry_after": 30,
                "detail": "epoch 2 was fenced",
            })
        );
        assert_eq!(
            serde_json::from_value::<DispatchRefusalDoc>(value).unwrap(),
            doc
        );
        assert_eq!(doc.to_string(), "stale_epoch: epoch 2 was fenced");

        let minimal =
            DispatchRefusalDoc::new(DispatchRefusal::AuthorityUnavailable, "no authority");
        assert_eq!(
            serde_json::to_value(&minimal).unwrap(),
            serde_json::json!({
                "code": "authority_unavailable",
                "retryable": true,
                "attempt_id": null,
                "epoch": null,
                "receipt_id": null,
                "retry_after": null,
                "detail": "no authority",
            })
        );
        assert!(
            serde_json::from_value::<DispatchRefusalDoc>(serde_json::json!({
                "code": "stale_epoch", "retryable": false, "detail": "x", "message": "smuggled"
            }))
            .is_err()
        );
    }

    #[test]
    fn operations_map_to_the_three_codex_routes_and_nothing_else() {
        assert_eq!(ATTEMPT_CARRIER_HEADER, "x-throttle-attempt");
        assert_eq!(ExecutionOperation::ALL.len(), 3);
        for op in ExecutionOperation::ALL {
            assert_eq!(ExecutionOperation::from_path(op.path()), Some(op));
            assert_eq!(
                serde_json::to_value(op).unwrap(),
                serde_json::json!(op.wire_name())
            );
        }
        assert_eq!(
            ExecutionOperation::from_path("/backend-api/codex/responses"),
            Some(ExecutionOperation::CodexResponses)
        );
        assert_eq!(
            ExecutionOperation::from_path("/backend-api/codex/responses/compact"),
            Some(ExecutionOperation::CodexResponsesCompact)
        );
        assert_eq!(
            ExecutionOperation::from_path("/backend-api/codex/models"),
            Some(ExecutionOperation::CodexModels)
        );
        for other in [
            "/backend-api/codex/memories/trace_summarize",
            "/v1/messages",
            "/v1/chat/completions",
            "/backend-api/codex/responses/",
            "/backend-api/codex/responses?x=1",
            "",
        ] {
            assert_eq!(ExecutionOperation::from_path(other), None, "{other}");
        }
    }

    #[test]
    fn execution_authority_port_is_object_safe_and_shareable() {
        struct Fixed;
        impl ExecutionAuthority for Fixed {
            fn authorize_dispatch(
                &self,
                carrier: &str,
                model: &str,
                route: &str,
            ) -> Result<DispatchAuthorization, DispatchRefusalDoc> {
                let operation = ExecutionOperation::from_path(route)
                    .ok_or(DispatchRefusal::AuthorityForbidden)?;
                if carrier.is_empty() {
                    return Err(ExecutionGrantError::Invalid("carrier is empty").into());
                }
                // Past this point the authority has decoded the carrier, so every
                // refusal carries the attempt correlation §8 requires.
                if carrier == "wait" {
                    return Err(DispatchRefusalDoc::new(
                        DispatchRefusal::CapacityWait,
                        "no headroom in this resource class",
                    )
                    .with_attempt(ATTEMPT, 2)
                    .with_retry_after(15));
                }
                if model != "gpt-5-codex" {
                    return Err(DispatchRefusalDoc::new(
                        DispatchRefusal::ProfileUnqualified,
                        "model is not qualified for this profile",
                    )
                    .with_attempt(ATTEMPT, 2));
                }
                Ok(DispatchAuthorization {
                    grant_id: GRANT.to_owned(),
                    team_id: TEAM.to_owned(),
                    host_id: HOST.to_owned(),
                    attempt_id: ATTEMPT.to_owned(),
                    epoch: 2,
                    operation,
                    model: model.to_owned(),
                    max_outstanding: 4,
                    resource_class: "codex.subscription".to_owned(),
                    profile_digest: format!("sha256:{}", "b".repeat(64)),
                    dispatch_id: "d-1".to_owned(),
                    gateway_generation: 1,
                    expires_at: 1_800_000_600,
                    client_id: None,
                    client_incarnation: None,
                })
            }

            fn fence_generation(&self) -> u64 {
                7
            }
        }
        let shared: SharedExecutionAuthority = Arc::new(Fixed);
        assert_eq!(shared.fence_generation(), 7);
        let authorized = shared
            .authorize_dispatch("carrier", "gpt-5-codex", "/backend-api/codex/responses")
            .unwrap();
        assert_eq!(authorized.operation, ExecutionOperation::CodexResponses);

        // A refusal through the port is the complete §8 document: the
        // authority, the only party that decoded the carrier, fills the
        // correlation and the wait, and the edge renders it verbatim.
        let refused = shared
            .authorize_dispatch("carrier", "gpt-4o", "/backend-api/codex/responses")
            .unwrap_err();
        assert_eq!(refused.code, DispatchRefusal::ProfileUnqualified);
        assert!(!refused.retryable);
        assert_eq!(refused.attempt_id.as_deref(), Some(ATTEMPT));
        assert_eq!(refused.epoch, Some(2));
        assert_eq!(refused.retry_after, None);
        assert_eq!(refused.detail, "model is not qualified for this profile");

        let wait = shared
            .authorize_dispatch("wait", "gpt-5-codex", "/backend-api/codex/responses")
            .unwrap_err();
        assert_eq!(wait.code, DispatchRefusal::CapacityWait);
        assert!(wait.retryable);
        assert_eq!(wait.attempt_id.as_deref(), Some(ATTEMPT));
        assert_eq!(wait.epoch, Some(2));
        assert_eq!(wait.retry_after, Some(15));
        assert_eq!(
            serde_json::to_value(&wait).unwrap(),
            serde_json::json!({
                "code": "capacity_wait",
                "retryable": true,
                "attempt_id": ATTEMPT,
                "epoch": 2,
                "receipt_id": null,
                "retry_after": 15,
                "detail": "no headroom in this resource class",
            })
        );

        // Before the carrier is decoded there is nothing to correlate: a bare
        // code or a verifier error still renders a well-formed document.
        let route = shared
            .authorize_dispatch("carrier", "gpt-5-codex", "/v1/messages")
            .unwrap_err();
        assert_eq!(route.code, DispatchRefusal::AuthorityForbidden);
        assert_eq!(route.detail, DispatchRefusal::AuthorityForbidden.guidance());
        assert_eq!((route.attempt_id, route.epoch), (None, None));
        let empty = shared
            .authorize_dispatch("", "gpt-5-codex", "/backend-api/codex/responses")
            .unwrap_err();
        assert_eq!(empty.code, DispatchRefusal::AuthorityForbidden);
        assert!(!empty.retryable);
        assert_eq!(empty.detail, "execution grant is invalid: carrier is empty");
    }

    /// Sign arbitrary payload bytes with the signer's key in the two-segment
    /// carrier format, bypassing the signer's own claim validation.
    fn raw_token(key: &SigningKey, payload: &[u8]) -> String {
        let body = URL_SAFE_NO_PAD.encode(payload);
        let signature = key.sign(body.as_bytes());
        format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    // ------------------------------------------------------------------
    // LanesBindingAuthority fences (Lanes 2.0 plan lane D4 review fixes)
    // ------------------------------------------------------------------

    mod lanes_fences {
        use super::*;

        const T: u64 = 1_800_000_001;
        const CODEX: &str = "/backend-api/codex/responses";
        const MODELS: &str = "/backend-api/codex/models";

        fn ready_authority() -> LanesBindingAuthority {
            let authority = LanesBindingAuthority::new(
                LanesGrantVerifier::new(LanesGrantSigner::from_seed([5; 32]).verifying_key_bytes())
                    .unwrap(),
            );
            assert!(authority.complete_fence_replay());
            authority
        }

        fn binding(workspace: &str, project: &str, run: &str) -> LanesDispatchBinding {
            LanesDispatchBinding {
                grant_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                lineage: Vec::new(),
                principal: "principal".to_owned(),
                acting_lane: "lane-a".to_owned(),
                workspace_id: workspace.to_owned(),
                project_id: project.to_owned(),
                run_id: run.to_owned(),
                owner_epoch: 3,
                native_generation: 5,
                policy_revision: 7,
                policy_horizon: T + 600,
                expires_at: T + 600,
                spend: LanesSpendPosture::IncludedOnly,
                spend_authority_ref: None,
                concurrency_authority_ref: None,
                allowed_routes: [CODEX, MODELS].into_iter().map(str::to_owned).collect(),
                allowed_models: ["m".to_owned()].into_iter().collect(),
                binding_id: "lanes-binding-1".to_owned(),
            }
        }

        fn code(result: Result<(), DispatchRefusalDoc>) -> Option<DispatchRefusal> {
            result.err().map(|refusal| refusal.code)
        }

        /// D06: a fence binds the fenced target's full identity. The same lane,
        /// project and run names in another workspace stay admitted.
        #[test]
        fn fences_bind_the_workspace_project_and_run_they_name() {
            let a = binding("ws-a", "project", "run");
            let b = binding("ws-b", "project", "run");
            type Fence = (&'static str, fn(&LanesBindingAuthority), DispatchRefusal);
            let fences: [Fence; 4] = [
                (
                    "native generation",
                    |authority| authority.fence_native_generation("ws-a", "lane-a", 6),
                    DispatchRefusal::StaleEpoch,
                ),
                (
                    "policy revision",
                    |authority| authority.fence_policy_revision("ws-a", "project", "run", 8),
                    DispatchRefusal::StaleEpoch,
                ),
                (
                    "run pause",
                    |authority| authority.pause_run("ws-a", "project", "run"),
                    DispatchRefusal::CapacityWait,
                ),
                (
                    "run cancel",
                    |authority| authority.cancel_run("ws-a", "project", "run"),
                    DispatchRefusal::GrantRevoked,
                ),
            ];
            for (label, fence, expected) in fences {
                let authority = ready_authority();
                assert_eq!(code(authority.judge(&a, T)), None, "{label}: control");
                fence(&authority);
                assert_eq!(code(authority.judge(&a, T)), Some(expected), "{label}");
                assert_eq!(
                    code(authority.judge(&b, T)),
                    None,
                    "{label}: the same-named target in another workspace is admitted"
                );
                let other_project = binding("ws-a", "project-2", "run");
                if label != "native generation" {
                    assert_eq!(
                        code(authority.judge(&other_project, T)),
                        None,
                        "{label}: the same run id in another project is admitted"
                    );
                }
            }
        }

        /// INT-05: a project pause fences every run of the project (including a
        /// run first seen during the pause); resume lifts only the pause and a
        /// project cancel is terminal.
        #[test]
        fn a_project_pause_fences_every_run_and_a_cancel_is_terminal() {
            let authority = ready_authority();
            let first = binding("ws", "project", "run-1");
            let second = binding("ws", "project", "run-2");
            let elsewhere = binding("ws", "project-2", "run-1");
            authority.pause_project("ws", "project");
            for run in [&first, &second] {
                assert_eq!(
                    code(authority.judge(run, T)),
                    Some(DispatchRefusal::CapacityWait)
                );
            }
            assert_eq!(code(authority.judge(&elsewhere, T)), None);
            authority.pause_run("ws", "project", "run-2");
            authority.resume_project("ws", "project");
            assert_eq!(code(authority.judge(&first, T)), None);
            assert_eq!(
                code(authority.judge(&second, T)),
                Some(DispatchRefusal::CapacityWait),
                "the run's own pause outlives the project resume"
            );
            authority.cancel_project("ws", "project");
            authority.resume_project("ws", "project");
            assert_eq!(
                code(authority.judge(&first, T)),
                Some(DispatchRefusal::GrantRevoked),
                "a resume never lifts a project cancel"
            );
            authority.pause_project("ws", "project");
            assert_eq!(
                code(authority.judge(&first, T)),
                Some(DispatchRefusal::GrantRevoked),
                "a pause never downgrades a project cancel"
            );
        }

        /// A new (or restarted) authority holds no revocations, so it refuses
        /// until its feed completes a replay; a full table fails closed until the
        /// next complete replay, and expired revocations are pruned instead of
        /// saturating the table.
        #[test]
        fn readiness_saturation_and_revocation_pruning() {
            let fresh = LanesBindingAuthority::new(
                LanesGrantVerifier::new(LanesGrantSigner::from_seed([5; 32]).verifying_key_bytes())
                    .unwrap(),
            );
            let target = binding("ws", "project", "run");
            assert_eq!(
                code(fresh.judge(&target, T)),
                Some(DispatchRefusal::AuthorityUnavailable),
                "not ready before the first complete replay"
            );
            assert!(fresh.complete_fence_replay());
            assert_eq!(code(fresh.judge(&target, T)), None);

            // A table full of EXPIRED revocations is pruned, never saturated.
            let authority = ready_authority();
            for ordinal in 0..LANES_MAX_FENCE_ENTRIES {
                authority.revoke_at(&format!("old-{ordinal}"), T);
            }
            let later = T + LANES_REVOCATION_HORIZON_SECS + 1;
            authority.revoke_at("newest", later);
            assert_eq!(code(authority.judge(&target, later.min(T + 599))), None);
            assert_eq!(
                authority.with_fences(|fences| fences.revoked.len()),
                1,
                "expired revocations were pruned"
            );

            // A table full of LIVE revocations saturates and fails closed.
            let authority = ready_authority();
            for ordinal in 0..LANES_MAX_FENCE_ENTRIES {
                authority.revoke_at(&format!("live-{ordinal}"), T);
            }
            authority.revoke_at("one-too-many", T);
            assert_eq!(
                code(authority.judge(&target, T)),
                Some(DispatchRefusal::AuthorityUnavailable)
            );
            assert!(
                !authority.complete_fence_replay(),
                "completing without a new replay keeps the saturation"
            );
            authority.begin_fence_replay();
            assert_eq!(
                code(authority.judge(&target, T)),
                Some(DispatchRefusal::AuthorityUnavailable),
                "refused while the replay runs"
            );
            assert!(authority.complete_fence_replay());
            assert_eq!(code(authority.judge(&target, T)), None);
        }

        /// Ordinary churn never latches saturation: a table full of AGED run
        /// cancels, policy-revision floors or lane generations is pruned when
        /// the next fence needs room. A table full of LIVE ones still fails
        /// closed, and a pause (live state until resumed) is never pruned.
        #[test]
        fn aged_cancels_policy_floors_and_generations_are_pruned_never_saturated() {
            let target = binding("ws", "project", "run");
            let later = T + LANES_REVOCATION_HORIZON_SECS + 1;
            type Fill = fn(&LanesBindingAuthority, usize, u64);
            let tables: [(&str, Fill); 3] = [
                ("run cancels", |authority, ordinal, at| {
                    authority.cancel_run_at("ws", "project", &format!("old-{ordinal}"), at)
                }),
                ("policy floors", |authority, ordinal, at| {
                    authority.fence_policy_revision_at(
                        "ws",
                        "project",
                        &format!("old-{ordinal}"),
                        9,
                        at,
                    )
                }),
                ("lane generations", |authority, ordinal, at| {
                    authority.fence_native_generation_at("ws", &format!("old-{ordinal}"), 9, at)
                }),
            ];
            for (label, fill) in tables {
                let aged = ready_authority();
                for ordinal in 0..LANES_MAX_FENCE_ENTRIES {
                    fill(&aged, ordinal, T);
                }
                fill(&aged, LANES_MAX_FENCE_ENTRIES, later);
                assert_eq!(
                    code(aged.judge(&target, T + 1)),
                    None,
                    "{label}: aged entries were pruned, never saturated"
                );
                let live = ready_authority();
                for ordinal in 0..LANES_MAX_FENCE_ENTRIES {
                    fill(&live, ordinal, T);
                }
                fill(&live, LANES_MAX_FENCE_ENTRIES, T + 1);
                assert_eq!(
                    code(live.judge(&target, T + 1)),
                    Some(DispatchRefusal::AuthorityUnavailable),
                    "{label}: a burst inside one lifetime still fails closed"
                );
            }
            // Pauses are never pruned, however old: the next run fence finds
            // no room and fails closed.
            let paused = ready_authority();
            for ordinal in 0..LANES_MAX_FENCE_ENTRIES {
                paused.pause_run("ws", "project", &format!("paused-{ordinal}"));
            }
            let far = unix_now().unwrap() + LANES_REVOCATION_HORIZON_SECS + 10;
            paused.cancel_run_at("ws", "project", "one-more", far);
            assert_eq!(
                code(paused.judge(&target, T + 1)),
                Some(DispatchRefusal::AuthorityUnavailable),
                "a pause is live state and is never pruned"
            );
            // A cancel stays terminal while it can still refuse a live grant.
            let cancelled = ready_authority();
            cancelled.cancel_run_at("ws", "project", "run", T);
            assert_eq!(
                code(cancelled.judge(&target, T + 1)),
                Some(DispatchRefusal::GrantRevoked)
            );
        }

        /// A request naming no model passes only on a model-listing route.
        #[test]
        fn an_empty_model_is_admitted_only_on_a_model_listing_route() {
            let target = binding("ws", "project", "run");
            let attempt = |route, model| LanesAttempt {
                route,
                model,
                paid: false,
            };
            assert_eq!(
                code(LanesBindingAuthority::judge_attempt(
                    &target,
                    &attempt(CODEX, "")
                )),
                Some(DispatchRefusal::AuthorityForbidden)
            );
            assert_eq!(
                code(LanesBindingAuthority::judge_attempt(
                    &target,
                    &attempt(MODELS, "")
                )),
                None
            );
            assert_eq!(
                code(LanesBindingAuthority::judge_attempt(
                    &target,
                    &attempt(CODEX, "m")
                )),
                None
            );
            assert_eq!(
                code(LanesBindingAuthority::judge_attempt(
                    &target,
                    &LanesAttempt {
                        route: CODEX,
                        model: "m",
                        paid: true,
                    }
                )),
                Some(DispatchRefusal::CapacityWait)
            );
        }
    }
}
