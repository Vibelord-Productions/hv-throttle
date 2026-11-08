//! Random primitives, PKCE (RFC 7636) derivation, and unverified JWT decoding.
//!
//! These are pure, network-free helpers shared by both OAuth stacks. The one
//! subtlety worth stating plainly: our S256 challenge hashes the base64url
//! *verifier string*, not the raw entropy bytes (see `derive_pkce`).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};

use super::now_ms;

const JWT_EXPIRY_SANITY_WINDOW_MS: u64 = 25 * 60 * 60 * 1_000;

/// A PKCE verifier/challenge pair.
pub(crate) struct Pkce {
    pub(crate) verifier: String,
    pub(crate) challenge: String,
}

/// Draw `N` bytes from the operating-system CSPRNG.
///
/// Panics if the OS entropy source is unavailable — in a credential-minting
/// context there is no safe way to proceed with weak randomness.
pub fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf)
        .expect("OS random number generator unavailable — cannot generate secure random bytes");
    buf
}

/// Build a fresh PKCE pair from 32 bytes of OS entropy.
pub(crate) fn generate_pkce() -> Pkce {
    pkce_from_verifier_bytes(rand_bytes::<32>())
}

/// Derive the PKCE pair from a fixed 32-byte seed.
///
/// Split out from [`generate_pkce`] so the exact derivation is pinnable by a
/// test vector. The verifier is `base64url(seed)`; the challenge is
/// `base64url(SHA-256(verifier_ascii))` — i.e. the digest is computed over the
/// encoded verifier *string*, which is the byte sequence a server re-derives.
pub(crate) fn pkce_from_verifier_bytes(seed: [u8; 32]) -> Pkce {
    let verifier = URL_SAFE_NO_PAD.encode(seed);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    Pkce {
        verifier,
        challenge,
    }
}

/// 32 lowercase hex characters of OS entropy, used as the OAuth `state` nonce.
pub(crate) fn random_state() -> String {
    hex::encode(rand_bytes::<16>())
}

/// Decode a base64url (no padding) segment; `None` on malformed input.
pub(crate) fn base64_url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// Parse the JSON payload of a JWT without verifying its signature.
fn jwt_payload(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64_url_decode(payload)?;
    serde_json::from_slice(&bytes).ok()
}

/// Read the `exp` claim from a JWT and convert it to Unix milliseconds.
///
/// Signature is never checked. A sanity window is applied: tokens already
/// expired, or claiming to live longer than 25 hours from now, return `None`
/// (a forged/absurd `exp` should not pin a credential open). Callers treat
/// `None` as "unknown" and fall back to `now + 1h`.
pub fn jwt_exp_ms(token: &str) -> Option<u64> {
    jwt_exp_ms_at(token, now_ms())
}

/// Injected-clock implementation of [`jwt_exp_ms`]. The wall-clock sentinel
/// and every composed millisecond value must be representable.
pub(crate) fn jwt_exp_ms_at(token: &str, now: u64) -> Option<u64> {
    if now == u64::MAX {
        return None;
    }
    let exp_secs = jwt_payload(token)?.get("exp")?.as_u64()?;
    let exp_ms = exp_secs.checked_mul(1_000)?;
    let ceiling = now.checked_add(JWT_EXPIRY_SANITY_WINDOW_MS)?;
    if exp_ms < now || exp_ms > ceiling {
        return None;
    }
    Some(exp_ms)
}

/// Read a JWT's own claimed lifetime as `(issued_at_ms, expires_at_ms)`.
///
/// Signature is never checked. This differs from [`jwt_exp_ms`] in the two ways
/// that matter for refresh **scheduling**:
///
/// 1. It returns `iat` as well, so a caller can express a refresh policy as a
///    *fraction of the token's own lifetime* rather than as an absolute margin
///    tuned to one provider's TTL. Access-token lifetimes in this tree span two
///    orders of magnitude (Anthropic: hours; Kimi: 900 s, measured), so a
///    constant that suits one is either a no-op or a refresh storm for the other.
/// 2. It does **not** hide an already-expired token. A token past `exp` is
///    maximally due for refresh, not unknown, and reporting it as unknown would
///    silently drop it out of a proactive schedule.
///
/// Sanity bounds still apply: `exp` must be strictly after `iat`, and the
/// claimed lifetime must not exceed the same 25-hour sanity window used by
/// [`jwt_exp_ms`].
pub fn jwt_lifetime_ms(token: &str) -> Option<(u64, u64)> {
    let payload = jwt_payload(token)?;
    let iat_secs = payload.get("iat")?.as_u64()?;
    let exp_secs = payload.get("exp")?.as_u64()?;
    let lifetime_secs = exp_secs.checked_sub(iat_secs)?;
    if lifetime_secs == 0 || lifetime_secs > JWT_EXPIRY_SANITY_WINDOW_MS / 1_000 {
        return None;
    }
    Some((iat_secs.checked_mul(1_000)?, exp_secs.checked_mul(1_000)?))
}

/// ChatGPT/Codex identity extracted from an OpenAI id_token.
pub(crate) struct ChatgptClaims {
    pub(crate) email: Option<String>,
    pub(crate) account_id: Option<String>,
    pub(crate) fedramp: bool,
}

/// Extract ChatGPT account identity from an OpenAI id_token's claims.
///
/// The email is read from the top-level `email` claim, falling back to the
/// `https://api.openai.com/profile` namespace; account id and the FedRAMP flag
/// come from the `https://api.openai.com/auth` namespace.
pub(crate) fn parse_chatgpt_claims(token: &str) -> Option<ChatgptClaims> {
    let claims = jwt_payload(token)?;
    let auth = claims.get("https://api.openai.com/auth");

    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .or_else(|| {
            claims
                .get("https://api.openai.com/profile")
                .and_then(|p| p.get("email"))
                .and_then(|v| v.as_str())
        })
        .map(ToOwned::to_owned);

    let account_id = auth
        .and_then(|a| a.get("chatgpt_account_id"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    let fedramp = auth
        .and_then(|a| a.get("chatgpt_account_is_fedramp"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    Some(ChatgptClaims {
        email,
        account_id,
        fedramp,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unsigned_jwt_with_exp(exp: u64) -> String {
        let payload = serde_json::json!({"exp": exp}).to_string();
        format!(
            "e30.{}.unsigned",
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        )
    }

    #[test]
    fn jwt_exp_ms_refuses_invalid_clock_and_arithmetic_boundaries() {
        let maximum_exp = unsigned_jwt_with_exp(u64::MAX);
        assert_eq!(jwt_exp_ms_at(&maximum_exp, u64::MAX), None);

        let overflowing_exp = unsigned_jwt_with_exp(u64::MAX / 1_000 + 1);
        assert_eq!(jwt_exp_ms_at(&overflowing_exp, 1), None);

        let near_overflow_now = u64::MAX - JWT_EXPIRY_SANITY_WINDOW_MS + 1;
        let representable_exp_secs = near_overflow_now.div_ceil(1_000);
        let representable_exp = unsigned_jwt_with_exp(representable_exp_secs);
        let representable_exp_ms = representable_exp_secs.checked_mul(1_000).unwrap();
        assert!(representable_exp_ms >= near_overflow_now);
        assert_eq!(jwt_exp_ms_at(&representable_exp, near_overflow_now), None);

        let ordinary = unsigned_jwt_with_exp(2);
        assert_eq!(jwt_exp_ms_at(&ordinary, 1_234), Some(2_000));
        assert_eq!(jwt_exp_ms_at(&ordinary, 2_001), None, "expired");

        let too_far = unsigned_jwt_with_exp(25 * 60 * 60 + 1);
        assert_eq!(jwt_exp_ms_at(&too_far, 0), None, "beyond the 25h cap");
    }

    #[test]
    fn jwt_exp_ms_source_binding_rejects_saturating_sabotage() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            let sentinel = production.find("if now == u64::MAX");
            let payload = production.find("let exp_secs = jwt_payload(token)?");
            production.contains("jwt_exp_ms_at(token, now_ms())")
                && sentinel
                    .zip(payload)
                    .is_some_and(|(sentinel, payload)| sentinel < payload)
                && production.contains("exp_secs.checked_mul(1_000)?")
                && production.contains("now.checked_add(JWT_EXPIRY_SANITY_WINDOW_MS)?")
                && !production.contains("exp_secs.saturating_mul(1_000)")
                && !production.contains("now.saturating_add(JWT_EXPIRY_SANITY_WINDOW_MS)")
        }

        let source = include_str!("pkce.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            ("jwt_exp_ms_at(token, now_ms())", "jwt_exp_ms_at(token, 0)"),
            ("if now == u64::MAX", "if false"),
            (
                "exp_secs.checked_mul(1_000)?",
                "exp_secs.saturating_mul(1_000)",
            ),
            (
                "now.checked_add(JWT_EXPIRY_SANITY_WINDOW_MS)?",
                "now.saturating_add(JWT_EXPIRY_SANITY_WINDOW_MS)",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(sabotaged, source, "sabotage premise missing: {needle}");
            assert!(
                !contract(&sabotaged),
                "saturating expiry sabotage must turn the detector red: {needle}"
            );
        }
    }
}
