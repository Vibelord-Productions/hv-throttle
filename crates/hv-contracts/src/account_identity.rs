//! Physical-account identity keys (HVT-EDGE-03).
//!
//! The pure key half of the donor's `account_identity.rs`, moved
//! behaviour-preserving with the `QuotaObservation` v1 types that name it
//! (port-architecture throttle-edge.md §4.1, the `quota_observation.rs` row):
//! the [`KeyRank`] confidence and the provider-tagged [`PhysicalAccountKey`]
//! with its pure constructors, among them the Anthropic email-witness digest,
//! whose domain tag and `email-` prefix are a persisted key format. The Codex
//! authority key is the credential owner's digest, supplied through
//! [`CodexPhysicalCredential`]. The typed identity-evidence states and their
//! classifiers read credential, OAuth and store state, so they stay in
//! `throttle::account_identity`, which re-exports every public item of this
//! module at its old path.
//!
//! - **Authority keys** establish physical identity: the Codex
//!   physical-credential digest and the Kimi provider-asserted `/usages`
//!   `user.userId`.
//! - **Witness keys** propose but never force a merge: the Anthropic OAuth
//!   email digest. One email can own multiple organizations, so email
//!   equality groups aliases at witness rank only.
//!
//! Everything here is pure: no clock reads, no I/O, and no serving decision.

use sha2::{Digest, Sha256};

use crate::ident::{BoundError, Opaque};

/// The account a provider artefact is bound to, as the inference port names
/// it (`ArtefactProvenance::account_ref`, L11 wave 1): an opaque,
/// Throttle-minted keyed digest, stable per account per install (L11 ruling
/// Q2). Custody holds the mapping to the platform account row. It never
/// carries an account name, an email, a credential, a key or any material a
/// reader could join across installs; equal references within one install
/// mean one account, and nothing else may be read from one. It is not a
/// [`PhysicalAccountKey`]: those are Throttle's internal identity evidence,
/// while this is the only account word that crosses the port.
///
/// ```
/// use hv_contracts::account_identity::AccountRef;
///
/// let account = AccountRef::new("acct-hmac-3f9a1c0e").unwrap();
/// assert_eq!(serde_json::to_string(&account).unwrap(), r#""acct-hmac-3f9a1c0e""#);
/// assert!(AccountRef::new("").is_err());
/// ```
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct AccountRef(Opaque);

impl AccountRef {
    /// Validate and wrap `value`: a token of at most
    /// [`crate::ident::OPAQUE_MAX_BYTES`] bytes.
    pub fn new(value: &str) -> Result<Self, BoundError> {
        Opaque::new(value).map(Self)
    }

    /// The reference, as text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// How strongly a physical-account key asserts identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRank {
    /// Establishes physical identity: equal keys ARE one account.
    Authority,
    /// Proposes identity: equal keys group aliases for review but never
    /// force an entitlement merge — one email can own many organizations.
    Witness,
}

/// The credential owner's half of the Codex authority key.
///
/// The digest is `codex_resources::physical_credential_key` in `throttle`
/// (domain-separated SHA-256, workspace id preferred), the same authority the
/// resource inventory dedups on; `throttle` implements this trait for
/// `OAuthCredential`. Contracts hold no credential type, so the owner supplies
/// the digest and [`PhysicalAccountKey::codex_credential`] consumes it
/// verbatim.
///
/// `Owner` is a type of the crate that implements the trait. The credential
/// type and its digest live in different crates (`OAuthCredential` in
/// `throttle-providers`, the digest in `throttle`), so the coherence rules
/// admit the digest owner's impl only through a type that crate owns. Callers
/// never name it: with one impl per credential type, the compiler infers it.
pub trait CodexPhysicalCredential<Owner> {
    /// The credential's physical-credential digest, never credential
    /// material.
    fn physical_credential_key(&self) -> String;
}

/// Provider-tagged physical-account key. Variants never compare equal
/// across providers, so a Kimi user id can never join a Codex digest.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PhysicalAccountKey {
    /// Codex: `codex_resources::physical_credential_key` verbatim —
    /// domain-separated SHA-256, workspace id preferred (authority).
    CodexCredential(String),
    /// Anthropic: domain-separated digest of the normalized OAuth email.
    /// WITNESS rank only — see [`KeyRank::Witness`].
    AnthropicEmailWitness(String),
    /// Kimi: the provider-asserted `/usages` `user.userId` (authority).
    KimiUserId(String),
}

impl PhysicalAccountKey {
    /// The Codex authority key: the existing physical-credential digest,
    /// consumed verbatim so this module and the resource inventory can
    /// never disagree about which credentials are one account. The
    /// credential owner supplies the digest through
    /// [`CodexPhysicalCredential`].
    pub fn codex_credential<Owner, C: CodexPhysicalCredential<Owner> + ?Sized>(
        credential: &C,
    ) -> Self {
        Self::CodexCredential(credential.physical_credential_key())
    }

    /// Witness key from an OAuth email. Normalization is trim plus ASCII
    /// lowercase; an empty or whitespace-only email yields `None` — a
    /// missing label must never become a joinable key. Only the
    /// domain-separated digest leaves this function, mirroring the codex
    /// key's redaction posture: the raw address never appears in a key.
    pub fn anthropic_email_witness(email: &str) -> Option<Self> {
        let normalized = email.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return None;
        }
        let mut digest = Sha256::new();
        digest.update(b"throttle/account-identity/email-witness/v1\0");
        digest.update(normalized.as_bytes());
        let encoded = hex::encode(digest.finalize());
        Some(Self::AnthropicEmailWitness(format!(
            "email-{}",
            &encoded[..24]
        )))
    }

    /// Authority key from the Kimi provider-asserted user id. An empty or
    /// whitespace-only id — the serde-default an omitted `user.userId`
    /// produces through `#[serde(default)]` — yields `None`: a joinable
    /// `""` key would merge every account whose payload omitted identity.
    pub fn kimi_user_id(user_id: &str) -> Option<Self> {
        let trimmed = user_id.trim();
        if trimmed.is_empty() {
            return None;
        }
        Some(Self::KimiUserId(trimmed.to_owned()))
    }

    pub fn rank(&self) -> KeyRank {
        match self {
            Self::CodexCredential(_) | Self::KimiUserId(_) => KeyRank::Authority,
            Self::AnthropicEmailWitness(_) => KeyRank::Witness,
        }
    }

    /// Stable kind token (the future `/status` `physical_account.kind`).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::CodexCredential(_) => "codex-credential",
            Self::AnthropicEmailWitness(_) => "anthropic-email-witness",
            Self::KimiUserId(_) => "kimi-user-id",
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::CodexCredential(key)
            | Self::AnthropicEmailWitness(key)
            | Self::KimiUserId(key) => key,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_witness_normalizes_and_never_keys_an_empty_label() {
        let upper = PhysicalAccountKey::anthropic_email_witness(" Owner@Example.com ");
        let lower = PhysicalAccountKey::anthropic_email_witness("owner@example.com");
        assert_eq!(upper, lower, "trim + ASCII lowercase normalization");
        assert!(upper.is_some());
        assert_ne!(
            lower,
            PhysicalAccountKey::anthropic_email_witness("other@example.com"),
            "different emails, different witnesses"
        );
        assert_eq!(PhysicalAccountKey::anthropic_email_witness(""), None);
        assert_eq!(PhysicalAccountKey::anthropic_email_witness("   "), None);
        // The raw address never appears in the key.
        let key = lower.expect("witness key");
        assert!(!key.as_str().contains("owner") && !key.as_str().contains('@'));
        assert_eq!(key.rank(), KeyRank::Witness, "email never ranks authority");
    }

    #[test]
    fn empty_kimi_user_id_never_forms_a_joinable_key() {
        assert_eq!(PhysicalAccountKey::kimi_user_id(""), None);
        assert_eq!(PhysicalAccountKey::kimi_user_id("  "), None);
        assert!(PhysicalAccountKey::kimi_user_id("d9cj462e0m7fofju0p1g").is_some());
    }

    #[test]
    fn keys_never_join_across_providers() {
        let kimi = PhysicalAccountKey::KimiUserId("same-string".to_owned());
        let codex = PhysicalAccountKey::CodexCredential("same-string".to_owned());
        let witness = PhysicalAccountKey::AnthropicEmailWitness("same-string".to_owned());
        assert_ne!(kimi, codex);
        assert_ne!(kimi, witness);
        assert_ne!(codex, witness);
    }

    /// The witness key is a persisted format: the platform's economics alias
    /// join stores it verbatim and compares an observation's key with it.
    /// This pins the domain tag, the normalization, the `email-` prefix and
    /// the 24-hex truncation to one known value (SHA-256 computed outside the
    /// crate), so a move or a refactor that changes any byte of the
    /// derivation reds here instead of silently splitting every alias.
    #[test]
    fn the_email_witness_derivation_is_pinned() {
        for email in ["owner@example.test", " Owner@Example.test "] {
            let key = PhysicalAccountKey::anthropic_email_witness(email).expect("a witness key");
            assert_eq!(
                key,
                PhysicalAccountKey::AnthropicEmailWitness(
                    "email-1c93ab7e95af74394018f86e".to_owned()
                ),
                "{email:?}"
            );
        }
    }

    /// The Codex constructor consumes the owner's digest verbatim.
    #[test]
    fn the_codex_key_is_the_owner_digest_verbatim() {
        struct Digested(&'static str);
        impl CodexPhysicalCredential<Digested> for Digested {
            fn physical_credential_key(&self) -> String {
                self.0.to_owned()
            }
        }
        let key = PhysicalAccountKey::codex_credential(&Digested("codex-0123456789abcdef01234567"));
        assert_eq!(
            key,
            PhysicalAccountKey::CodexCredential("codex-0123456789abcdef01234567".to_owned())
        );
        assert_eq!(
            (key.rank(), key.kind()),
            (KeyRank::Authority, "codex-credential")
        );
    }
}
