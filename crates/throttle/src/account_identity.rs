//! Provider-backed physical-account identity evidence.
//!
//! This module classifies the live Codex, Anthropic, and Kimi identity evidence
//! consumed by status and provider-refresh paths:
//!
//! - **Authority keys** establish physical identity: the existing
//!   `codex_resources::physical_credential_key` digest (workspace id
//!   preferred — consumed verbatim, never re-derived) and the Kimi
//!   provider-asserted `/usages` `user.userId`.
//! - **Witness keys** propose but never force a merge: the Anthropic OAuth
//!   email digest. One email can own multiple organizations, so email
//!   equality groups aliases at witness rank only — an advisory overlap,
//!   never an entitlement claim, and never consulted for providers that
//!   hold an authority key.
//! - Six typed non-healthy evidence states (`Stale`, `MeterOnly`,
//!   `Unproven`, `ProviderOmitted`, `AccessFailed`, `SemanticFailure`) keep
//!   every negative control its own state — never healthy, and never a
//!   fabricated zero: evidence-less variants carry NO timestamp at all.
//!   Empty serde-default identity fields (`KimiUser.user_id == ""`, an
//!   absent email) map to non-joinable states, never to a joinable `""`
//!   key that would merge every unidentified account.
//!
//! The pure keys, [`KeyRank`] and [`PhysicalAccountKey`] with the email-witness
//! digest, live in `hv_contracts::account_identity` (HVT-EDGE-03) and are
//! re-exported here at their old paths. This module supplies the Codex
//! credential digest to [`PhysicalAccountKey::codex_credential`] through
//! [`CodexPhysicalCredential`] and keeps the evidence states and classifiers.
//!
//! Everything here is pure: no clock reads (`now_ms` is an input, per the
//! `throttle_base::clock` rule), no I/O, and no serving decision.

use crate::credential::Credential;
use crate::oauth::OAuthCredential;
use crate::state::{CodexAuthFreshness, CodexLimitSignal};

pub use hv_contracts::account_identity::{CodexPhysicalCredential, KeyRank, PhysicalAccountKey};

/// The owner type of throttle's [`CodexPhysicalCredential`] impl.
/// `OAuthCredential` is defined in `throttle-providers` and the digest here,
/// so the impl is coherent only through a type this crate owns. No caller
/// names it: `PhysicalAccountKey::codex_credential` infers it.
pub enum InventoryDigest {}

/// The Codex authority key's digest: the resource inventory's
/// `codex_resources::physical_credential_key`, which
/// [`PhysicalAccountKey::codex_credential`] consumes verbatim, so the
/// identity key and the inventory can never disagree about which credentials
/// are one account.
impl CodexPhysicalCredential<InventoryDigest> for OAuthCredential {
    fn physical_credential_key(&self) -> String {
        crate::codex_resources::physical_credential_key(self)
    }
}

/// Typed identity-evidence state for one config alias. Exactly one variant
/// (`Observed`) is healthy; each of the six negative controls renders as
/// its own variant, never as healthy and never as a fabricated zero —
/// evidence-less variants carry NO timestamp rather than a `0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityEvidence {
    /// Fresh physical identity, backed by provider assertion or by
    /// possession of provider-minted credential material.
    Observed {
        key: PhysicalAccountKey,
        observed_at_ms: u64,
    },
    /// Identity was established but the evidence aged past the freshness
    /// horizon. Still joinable — an aged identity is the SAME account, not
    /// a new one — but never healthy.
    Stale {
        key: PhysicalAccountKey,
        observed_at_ms: u64,
    },
    /// Usage meters without identity or enforcement authority: a Codex SSE
    /// meter frame, or a Kimi window body whose `user` object carries no
    /// id. Meters never establish or confirm a join.
    MeterOnly,
    /// No physical-identity evidence at all. Forms its own singleton group
    /// — never merged, never rendered identified.
    Unproven,
    /// The provider responded but omitted the identity field itself (a
    /// `/usages` body with no `user` object).
    ProviderOmitted,
    /// The evidence fetch failed (non-2xx, oversize, transport, reauth).
    /// The last-known key, when present, retains prior group membership —
    /// an access failure never resets identity to a "new" account — but
    /// the state is never healthy.
    AccessFailed {
        last_known: Option<PhysicalAccountKey>,
    },
    /// HTTP-200 semantic failure: the body parsed to a shape that cannot
    /// carry usage identity (an error envelope; `token_invalidated`).
    /// Never fresh evidence.
    SemanticFailure,
}

impl IdentityEvidence {
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Observed { .. })
    }

    /// Stable wire label (the future `/status` `physical_account.state`).
    pub fn state_label(&self) -> &'static str {
        match self {
            Self::Observed { .. } => "observed",
            Self::Stale { .. } => "stale",
            Self::MeterOnly => "meter_only",
            Self::Unproven => "unproven",
            Self::ProviderOmitted => "provider_omitted",
            Self::AccessFailed { .. } => "access_failed",
            Self::SemanticFailure => "semantic_failure",
        }
    }

    /// The key this evidence contributes to the join, if any.
    pub fn joinable_key(&self) -> Option<&PhysicalAccountKey> {
        match self {
            Self::Observed { key, .. } | Self::Stale { key, .. } => Some(key),
            Self::AccessFailed { last_known } => last_known.as_ref(),
            Self::MeterOnly | Self::Unproven | Self::ProviderOmitted | Self::SemanticFailure => {
                None
            }
        }
    }

    /// When the evidence was observed — `None` when it never was. `None`
    /// stays `None`; it is never rendered as `0`.
    pub fn observed_at_ms(&self) -> Option<u64> {
        match self {
            Self::Observed { observed_at_ms, .. } | Self::Stale { observed_at_ms, .. } => {
                Some(*observed_at_ms)
            }
            _ => None,
        }
    }
}

/// Observed-vs-stale split on one shared horizon rule: evidence older than
/// the freshness horizon is typed `Stale`, never silently fresh.
fn aged(
    key: PhysicalAccountKey,
    observed_at_ms: u64,
    now_ms: u64,
    freshness_horizon_ms: u64,
) -> IdentityEvidence {
    if now_ms.saturating_sub(observed_at_ms) > freshness_horizon_ms {
        IdentityEvidence::Stale {
            key,
            observed_at_ms,
        }
    } else {
        IdentityEvidence::Observed {
            key,
            observed_at_ms,
        }
    }
}

/// Codex identity evidence. The key derives from the stored credential
/// material (`physical_credential_key`, workspace id preferred) — the same
/// authority `codex_resources::credential_groups` dedups on — so it stays
/// joinable in every state including reauth; `observed_at_ms` is the
/// caller's best receipt for when that material or the latest resource
/// snapshot was provider-confirmed, and the horizon decides Observed vs
/// Stale. `CodexAuthFreshness::Unknown` (no auth probe yet) takes the aged
/// path: possession of the workspace-id-bearing credential is itself the
/// identity observation, and the timestamp does the honest freshness work.
pub fn codex_identity_evidence(
    credential: &OAuthCredential,
    auth: CodexAuthFreshness,
    observed_at_ms: u64,
    now_ms: u64,
    freshness_horizon_ms: u64,
) -> IdentityEvidence {
    let key = PhysicalAccountKey::codex_credential(credential);
    match auth {
        CodexAuthFreshness::ReauthRequired => IdentityEvidence::AccessFailed {
            last_known: Some(key),
        },
        CodexAuthFreshness::Valid | CodexAuthFreshness::Unknown => {
            aged(key, observed_at_ms, now_ms, freshness_horizon_ms)
        }
    }
}

/// A Codex SSE meter frame is usage-meter transport: whatever the signal
/// says — `Unknown`, `ExplicitNotLimited`, or `Limited` — it carries no
/// identity authority and never establishes or confirms a join.
pub fn codex_meter_frame_evidence(_signal: &CodexLimitSignal) -> IdentityEvidence {
    IdentityEvidence::MeterOnly
}

/// Map a Codex HTTP-200 resource-error code (the existing typed
/// `codex_resources` path) into the evidence contract: `token_invalidated`
/// is a semantic HTTP-200 failure; every other typed resource error is an
/// access failure that retains last-known membership.
pub fn codex_resource_error_evidence(
    error_code: &str,
    last_known: Option<PhysicalAccountKey>,
) -> IdentityEvidence {
    if error_code.eq_ignore_ascii_case("token_invalidated") {
        IdentityEvidence::SemanticFailure
    } else {
        IdentityEvidence::AccessFailed { last_known }
    }
}

/// Anthropic identity evidence: the OAuth email witness. Email is
/// credential material resolved from the identity endpoint at auth time,
/// not polled telemetry, so it does not age; a missing or empty email is
/// `Unproven`, never a joinable empty key. API-key credentials carry no
/// email and are always `Unproven`. Anthropic org-level AUTHORITY identity
/// needs a verified OAuth claim shape and stays an operator-gated
/// follow-up; until then the witness rank is the ceiling.
pub fn anthropic_identity_evidence(
    credential: &Credential,
    observed_at_ms: u64,
) -> IdentityEvidence {
    match credential
        .email()
        .and_then(PhysicalAccountKey::anthropic_email_witness)
    {
        Some(key) => IdentityEvidence::Observed {
            key,
            observed_at_ms,
        },
        None => IdentityEvidence::Unproven,
    }
}

/// Typed outcome of one Kimi `/usages` fetch — the publication-seam
/// contract for the poll loop. Today `fetch_usage` collapses non-2xx,
/// oversize, transport, and parse failure into one untyped `None`
/// (warn-log only); the poll-loop wiring that constructs these variants is
/// a recorded handoff (the poller and `StateStore` are owned by live
/// lanes this wave).
#[derive(Clone, Copy, Debug)]
pub enum KimiFetchOutcome<'a> {
    /// HTTP 200 with the raw body bytes. Identity classification inspects
    /// the body itself: with `#[serde(default)]` on `KimiUsage`, an error
    /// envelope and an identity-less meter body both "parse successfully",
    /// so the parsed struct alone cannot carry these distinctions.
    Http200 { body: &'a [u8] },
    /// Non-2xx status.
    HttpError { status: u16 },
    /// Body exceeded the declared limit.
    Oversize,
    /// Transport-level failure (connect/read).
    Transport,
}

/// Kimi identity evidence from one typed fetch outcome. Only an access
/// failure retains `last_known` membership; a semantic failure or an
/// identity-less 200 body never inherits a key it did not carry.
pub fn kimi_identity_evidence(
    outcome: KimiFetchOutcome<'_>,
    observed_at_ms: u64,
    now_ms: u64,
    freshness_horizon_ms: u64,
    last_known: Option<PhysicalAccountKey>,
) -> IdentityEvidence {
    match outcome {
        KimiFetchOutcome::Http200 { body } => {
            classify_kimi_identity_body(body, observed_at_ms, now_ms, freshness_horizon_ms)
        }
        KimiFetchOutcome::HttpError { .. }
        | KimiFetchOutcome::Oversize
        | KimiFetchOutcome::Transport => IdentityEvidence::AccessFailed { last_known },
    }
}

/// The Kimi wire keys that prove a 200 body is at least a usage-meter
/// payload (camelCase, per the captured wire shape).
const KIMI_METER_KEYS: [&str; 4] = ["usage", "limits", "parallel", "boosterWallet"];

/// Classify a `/usages` HTTP-200 body for IDENTITY purposes only. This is
/// key-presence inspection, not a second usage parser: window values,
/// string-typed quotas, and reset times stay owned by
/// `provider::kimi_usage`. The distinctions serde-default erases:
///
/// - `user.userId` non-empty → the provider asserted identity (aged split).
/// - `user` present, id empty/absent, meters present → `MeterOnly`.
/// - `user` absent, meters present → `ProviderOmitted`.
/// - neither identity nor meters (an error envelope, a non-object, or
///   unparseable bytes) → `SemanticFailure`, never fresh evidence.
fn classify_kimi_identity_body(
    body: &[u8],
    observed_at_ms: u64,
    now_ms: u64,
    freshness_horizon_ms: u64,
) -> IdentityEvidence {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return IdentityEvidence::SemanticFailure;
    };
    let Some(object) = value.as_object() else {
        return IdentityEvidence::SemanticFailure;
    };
    let meters_present = KIMI_METER_KEYS.iter().any(|key| object.contains_key(*key));
    match object.get("user") {
        Some(user) => {
            let user_id = user
                .get("userId")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            match PhysicalAccountKey::kimi_user_id(user_id) {
                Some(key) => aged(key, observed_at_ms, now_ms, freshness_horizon_ms),
                None if meters_present => IdentityEvidence::MeterOnly,
                None => IdentityEvidence::SemanticFailure,
            }
        }
        None if meters_present => IdentityEvidence::ProviderOmitted,
        None => IdentityEvidence::SemanticFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oauth(workspace: Option<&str>, email: Option<&str>) -> OAuthCredential {
        // SYNTHETIC credential shape: a key-derivation input, not a
        // provider response.
        OAuthCredential {
            access_token: "synthetic-access".to_owned(),
            refresh_token: "synthetic-refresh".to_owned(),
            expires_at: 0,
            email: email.map(str::to_owned),
            id_token: None,
            chatgpt_account_id: workspace.map(str::to_owned),
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }
    }

    fn real_kimi_capture() -> Vec<u8> {
        // The corpus real-bytes capture (read-only reuse; see
        // tests/fixtures/provider/README.md).
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/provider/kimi/usages-2026-07-29.body.json"
        ))
        .expect("corpus kimi capture readable")
    }

    #[test]
    fn codex_key_is_the_resource_inventory_key_verbatim() {
        let credential = oauth(Some("ws-alpha"), None);
        let key = PhysicalAccountKey::codex_credential(&credential);
        assert_eq!(
            key.as_str(),
            crate::codex_resources::physical_credential_key(&credential),
            "consumed verbatim, never re-derived"
        );
        assert_eq!(key.rank(), KeyRank::Authority);
    }

    #[test]
    fn aged_split_is_exact_at_the_horizon() {
        let key = PhysicalAccountKey::KimiUserId("k".to_owned());
        let at_horizon = aged(key.clone(), 1_000, 2_000, 1_000);
        assert_eq!(
            at_horizon.state_label(),
            "observed",
            "exactly at horizon is fresh"
        );
        let past = aged(key, 999, 2_000, 1_000);
        assert_eq!(past.state_label(), "stale");
    }

    #[test]
    fn real_capture_classifies_as_the_provider_asserted_identity() {
        let body = real_kimi_capture();
        let evidence = classify_kimi_identity_body(&body, 5, 5, 1_000);
        assert_eq!(
            evidence,
            IdentityEvidence::Observed {
                key: PhysicalAccountKey::KimiUserId("d9cj462e0m7fofju0p1g".to_owned()),
                observed_at_ms: 5,
            }
        );
    }

    #[test]
    fn unparseable_or_shapeless_bodies_are_semantic_failures() {
        assert_eq!(
            classify_kimi_identity_body(b"not json", 0, 0, 0).state_label(),
            "semantic_failure"
        );
        assert_eq!(
            classify_kimi_identity_body(b"[1,2,3]", 0, 0, 0).state_label(),
            "semantic_failure"
        );
        assert_eq!(
            classify_kimi_identity_body(br#"{"user":{"userId":""}}"#, 0, 0, 0).state_label(),
            "semantic_failure",
            "no meters and no identity is an error envelope, not meter-only"
        );
    }

    #[test]
    fn codex_resource_error_splits_semantic_from_access() {
        assert_eq!(
            codex_resource_error_evidence("token_invalidated", None).state_label(),
            "semantic_failure"
        );
        let key = PhysicalAccountKey::CodexCredential("codex-abc".to_owned());
        let other = codex_resource_error_evidence("rate_limited", Some(key.clone()));
        assert_eq!(other.state_label(), "access_failed");
        assert_eq!(other.joinable_key(), Some(&key), "membership retained");
    }
}
