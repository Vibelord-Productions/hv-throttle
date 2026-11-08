//! `fallback_credit_token` provenance (Throttle 0.6.58 WP-2 step 5, BEY-7180).
//!
//! Claude Code 2.1.310 (SOURCE-OBSERVED in the reconstructed client, spec
//! §1.1/§8.1) receives a refusal-fallback credit as
//! `stop_details.fallback_credit_token` on a Messages response — on the
//! streaming `message_delta` event under `delta.stop_details`, on a buffered
//! message at the top level — strips it before rendering, and may re-send it
//! as the top-level request field `fallback_credit_token` (1..=2048 bytes).
//! Only the issuing organization honours it; the API answers a mismatch with
//! a 400 whose message starts `fallback_credit_token:` (`does not belong to
//! this organization`, `has expired`, `is not valid for model`, `invalid or
//! malformed`), which the client classifies and answers by stripping the
//! credit and retrying.
//!
//! Behind a pool, the issuer is the SERVING account. This module keeps the
//! only Throttle state about a credit:
//!
//! * **Opaque and protected.** A token is never stored, logged or compared in
//!   clear: the key is SHA-256 over a per-process random salt, the pool and
//!   the token. Nothing here parses token contents, and nothing guesses an
//!   issuer from them.
//! * **Bounded.** At most [`MAX_BINDINGS`] entries per process, each expiring
//!   after [`BINDING_TTL_MS`]; a full table evicts expired entries, then the
//!   oldest.
//! * **Explicitly lost on restart.** The table and its salt live only in this
//!   process. After a restart every credit has unknown provenance, which is
//!   refused locally with the client's native credit outcome (never replayed
//!   to a guessed organization).
//!
//! The serve loop uses [`resolve`] to restrict a credit-bearing request to its
//! issuer (no cross-organization replay) and [`refusal_response`] for an
//! unknown or unavailable issuer. An upstream credit refusal from the issuer
//! is a plain 400 returned unchanged; it never benches or cools the account.

use std::collections::HashMap;
use std::sync::OnceLock;

use axum::response::{IntoResponse, Response};
use parking_lot::Mutex;
use sha2::{Digest as _, Sha256};

/// The client's own bound on a credit it will re-send.
pub(crate) const MAX_TOKEN_BYTES: usize = 2048;
/// Process-wide bound on retained bindings (all pools).
pub(crate) const MAX_BINDINGS: usize = 1024;
/// How long a binding is retained. A local horizon only: the issuer's own
/// expiry still answers `fallback_credit_token: has expired`.
pub(crate) const BINDING_TTL_MS: u64 = 6 * 60 * 60_000;
/// Byte needle that gates JSON parsing of a buffered body.
const FIELD: &[u8] = b"fallback_credit_token";

/// Salted digest of one credit within one pool. Never the token itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CreditDigest([u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    account: String,
    model: String,
    minted_at_ms: u64,
}

/// Why a credit-bearing request is refused locally, before any upstream
/// attempt. Each renders as the client's native credit refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreditRefusal {
    /// Not observed through this process (never minted here, expired from the
    /// bounded record, or lost on restart).
    UnknownProvenance,
    /// The issuing account is gone from the pool or cannot serve this
    /// request's model right now.
    IssuerUnavailable,
}

/// The resolved provenance of a credit-bearing request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreditIssuer {
    /// The pool account that served the minting response.
    pub(crate) account: String,
    /// Whether this request's model is the minting request's model. A
    /// mismatch still routes to the issuer only; the issuer's own
    /// `is not valid for model` verdict is native and is not account health.
    pub(crate) same_model: bool,
}

/// One process's credit provenance table.
pub(crate) struct CreditLedger {
    salt: [u8; 32],
    bindings: Mutex<HashMap<CreditDigest, Binding>>,
}

impl Default for CreditLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl CreditLedger {
    pub(crate) fn new() -> Self {
        let mut salt = [0u8; 32];
        // A failed entropy read leaves a zero salt: provenance stays exact
        // and process-local; only the offline-confirmation hardening is lost.
        let _ = getrandom::getrandom(&mut salt);
        Self {
            salt,
            bindings: Mutex::new(HashMap::new()),
        }
    }

    fn digest(&self, pool: &str, token: &str) -> CreditDigest {
        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update(pool.as_bytes());
        hasher.update([0u8]);
        hasher.update(token.as_bytes());
        CreditDigest(hasher.finalize().into())
    }

    /// Bind a credit minted by `account` while serving `model`.
    pub(crate) fn record_mint(
        &self,
        pool: &str,
        account: &str,
        model: &str,
        token: &str,
        now_ms: u64,
    ) {
        if !valid_token(token) {
            return;
        }
        let digest = self.digest(pool, token);
        let mut bindings = self.bindings.lock();
        if !bindings.contains_key(&digest) && bindings.len() >= MAX_BINDINGS {
            bindings.retain(|_, binding| !expired(binding, now_ms));
            if bindings.len() >= MAX_BINDINGS {
                if let Some(oldest) = bindings
                    .iter()
                    .min_by_key(|(_, binding)| binding.minted_at_ms)
                    .map(|(digest, _)| *digest)
                {
                    bindings.remove(&oldest);
                }
            }
        }
        bindings.insert(
            digest,
            Binding {
                account: account.to_owned(),
                model: model.to_owned(),
                minted_at_ms: now_ms,
            },
        );
    }

    /// The issuer of a presented credit, or the local refusal for it.
    pub(crate) fn resolve(
        &self,
        pool: &str,
        token: &str,
        model: &str,
        now_ms: u64,
    ) -> Result<CreditIssuer, CreditRefusal> {
        let digest = self.digest(pool, token);
        let mut bindings = self.bindings.lock();
        match bindings.get(&digest) {
            Some(binding) if !expired(binding, now_ms) => Ok(CreditIssuer {
                account: binding.account.clone(),
                same_model: binding.model == model,
            }),
            Some(_) => {
                bindings.remove(&digest);
                Err(CreditRefusal::UnknownProvenance)
            }
            None => Err(CreditRefusal::UnknownProvenance),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.bindings.lock().len()
    }
}

fn expired(binding: &Binding, now_ms: u64) -> bool {
    now_ms.saturating_sub(binding.minted_at_ms) > BINDING_TTL_MS
}

fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= MAX_TOKEN_BYTES
}

/// The daemon's ledger.
pub(crate) fn ledger() -> &'static CreditLedger {
    static LEDGER: OnceLock<CreditLedger> = OnceLock::new();
    LEDGER.get_or_init(CreditLedger::default)
}

/// The credit a request presents: the top-level `fallback_credit_token`
/// string within the client's own length bound.
pub(crate) fn request_token(body: &serde_json::Value) -> Option<&str> {
    body.get("fallback_credit_token")
        .and_then(serde_json::Value::as_str)
        .filter(|token| valid_token(token))
}

/// A credit minted in one parsed response value: a buffered message's
/// top-level `stop_details`, or a streaming `message_delta`'s
/// `delta.stop_details`.
pub(crate) fn minted_token(value: &serde_json::Value) -> Option<&str> {
    [
        "/stop_details/fallback_credit_token",
        "/delta/stop_details/fallback_credit_token",
    ]
    .into_iter()
    .find_map(|pointer| value.pointer(pointer))
    .and_then(serde_json::Value::as_str)
    .filter(|token| valid_token(token))
}

/// Record a credit minted in a buffered Messages body. The body is parsed
/// only when it contains the field name, so ordinary responses pay a byte
/// scan and nothing else.
pub(crate) fn observe_buffered_mint(
    pool: &str,
    account: &str,
    model: &str,
    body: &[u8],
    now_ms: u64,
) {
    if !body.windows(FIELD.len()).any(|window| window == FIELD) {
        return;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return;
    };
    if let Some(token) = minted_token(&value) {
        ledger().record_mint(pool, account, model, token, now_ms);
    }
}

/// The client's native credit refusal: a 400 `invalid_request_error` whose
/// message starts `fallback_credit_token:`, which Claude Code answers by
/// stripping the credit and retrying without it. No `x-should-retry` header:
/// the strip-and-retry is the client's own credit path.
pub(crate) fn refusal_response(refusal: CreditRefusal) -> Response {
    let message = match refusal {
        CreditRefusal::UnknownProvenance => {
            "fallback_credit_token: issuing organization unknown to this proxy (not observed \
             here, expired from its bounded record, or lost on restart); retry without the credit"
        }
        CreditRefusal::IssuerUnavailable => {
            "fallback_credit_token: issuing organization is not available on this proxy; retry \
             without the credit"
        }
    };
    (
        axum::http::StatusCode::BAD_REQUEST,
        axum::Json(serde_json::json!({
            "type": "error",
            "error": {"type": "invalid_request_error", "message": message}
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;

    #[test]
    fn a_minted_credit_resolves_only_to_its_issuer_in_its_pool() {
        let ledger = CreditLedger::new();
        ledger.record_mint("claude", "org-a", "claude-opus-5", "fct-a", NOW);
        assert_eq!(
            ledger.resolve("claude", "fct-a", "claude-opus-5", NOW + 1),
            Ok(CreditIssuer {
                account: "org-a".into(),
                same_model: true
            })
        );
        // A different model still resolves to the issuer only.
        assert_eq!(
            ledger
                .resolve("claude", "fct-a", "claude-sonnet-5", NOW + 1)
                .unwrap(),
            CreditIssuer {
                account: "org-a".into(),
                same_model: false
            }
        );
        // Another pool or another token has no provenance.
        assert_eq!(
            ledger.resolve("kimi", "fct-a", "claude-opus-5", NOW + 1),
            Err(CreditRefusal::UnknownProvenance)
        );
        assert_eq!(
            ledger.resolve("claude", "fct-b", "claude-opus-5", NOW + 1),
            Err(CreditRefusal::UnknownProvenance)
        );
    }

    /// Restart explicitly loses provenance: a fresh ledger (new process, new
    /// salt) never resolves a credit the previous one bound, and no binding
    /// is derived from token contents.
    #[test]
    fn restart_loses_provenance_instead_of_guessing_it() {
        let before = CreditLedger::new();
        before.record_mint("claude", "org-a", "claude-opus-5", "fct-org-a-shaped", NOW);
        let after = CreditLedger::new();
        assert_eq!(
            after.resolve("claude", "fct-org-a-shaped", "claude-opus-5", NOW),
            Err(CreditRefusal::UnknownProvenance)
        );
        assert_ne!(
            before.digest("claude", "fct-org-a-shaped"),
            after.digest("claude", "fct-org-a-shaped"),
            "the per-process salt keys the table"
        );
    }

    #[test]
    fn bindings_expire_and_the_table_stays_bounded() {
        let ledger = CreditLedger::new();
        ledger.record_mint("claude", "org-a", "m", "old", NOW);
        assert_eq!(
            ledger.resolve("claude", "old", "m", NOW + BINDING_TTL_MS + 1),
            Err(CreditRefusal::UnknownProvenance)
        );
        assert_eq!(ledger.len(), 0, "an expired binding is dropped on lookup");
        for index in 0..(MAX_BINDINGS + 10) {
            ledger.record_mint(
                "claude",
                "org-a",
                "m",
                &format!("t{index}"),
                NOW + index as u64,
            );
        }
        assert_eq!(ledger.len(), MAX_BINDINGS);
        // The oldest were evicted; the newest survive.
        assert!(ledger.resolve("claude", "t0", "m", NOW + 5_000).is_err());
        assert!(ledger
            .resolve(
                "claude",
                &format!("t{}", MAX_BINDINGS + 9),
                "m",
                NOW + 5_000
            )
            .is_ok());
        // Out-of-bound tokens are never bound.
        ledger.record_mint("claude", "org-a", "m", "", NOW);
        ledger.record_mint(
            "claude",
            "org-a",
            "m",
            &"x".repeat(MAX_TOKEN_BYTES + 1),
            NOW,
        );
        assert_eq!(ledger.len(), MAX_BINDINGS);
    }

    #[test]
    fn mint_and_request_fields_follow_the_client_shapes() {
        let streamed = serde_json::json!({"type":"message_delta","delta":{"stop_reason":"refusal","stop_details":{"fallback_credit_token":"fct-s"}}});
        let buffered =
            serde_json::json!({"type":"message","stop_details":{"fallback_credit_token":"fct-b"}});
        assert_eq!(minted_token(&streamed), Some("fct-s"));
        assert_eq!(minted_token(&buffered), Some("fct-b"));
        assert_eq!(minted_token(&serde_json::json!({"stop_details":{}})), None);
        assert_eq!(
            minted_token(&serde_json::json!({"stop_details":{"fallback_credit_token":7}})),
            None
        );
        let request = serde_json::json!({"model":"m","fallback_credit_token":"fct-r"});
        assert_eq!(request_token(&request), Some("fct-r"));
        assert_eq!(
            request_token(&serde_json::json!({"fallback_credit_token":""})),
            None
        );
        assert_eq!(
            request_token(&serde_json::json!({"metadata":{"fallback_credit_token":"x"}})),
            None
        );
    }

    #[tokio::test]
    async fn local_refusals_are_the_native_credit_class_and_never_echo_a_token() {
        for refusal in [
            CreditRefusal::UnknownProvenance,
            CreditRefusal::IssuerUnavailable,
        ] {
            let response = refusal_response(refusal);
            assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
            assert!(response.headers().get("x-should-retry").is_none());
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["error"]["type"], "invalid_request_error");
            let message = value["error"]["message"].as_str().unwrap();
            // Claude Code's `credit_other` class: /\bfallback_credit_token\s*:/.
            assert!(message.starts_with("fallback_credit_token: "), "{message}");
            assert!(!message.contains("fct-"), "{message}");
        }
    }
}
