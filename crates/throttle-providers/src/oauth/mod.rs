//! OAuth flows and credential import/export for pooled provider accounts.
//!
//! Three independent stacks live under this module: [`anthropic`] (claude.ai
//! PKCE authorization-code login and JSON client-scope refresh), [`openai`] (the Codex device-code flow) and
//! [`kimi`] (Kimi Code's RFC 8628 device-code flow), plus [`credfiles`] for
//! importing/exporting the real CLIs' on-disk credentials (including the
//! read-only Muse Code CLI key) and [`pkce`] for the
//! shared crypto/JWT primitives. Everything a caller needs is re-exported here
//! so the public path stays `oauth::*`.

use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

mod anthropic;
mod browser;
mod credfiles;
mod kimi;
mod openai;
mod pkce;

pub use anthropic::{
    bounded_plan_token, fetch_account_email, fetch_account_email_at, fetch_oauth_profile, fetch_oauth_profile_at,
    parse_error_evidence, refresh_scope_request, refresh_token, refresh_token_at, revoke_token,
    run_oauth_flow, AnthropicErrorEvidence, AnthropicProfile, AnthropicProfileError,
    AnthropicSubscriptionStatus, ConnectRefusal, PasteBackFlow, OAUTH_AUTHORIZE_URL,
    OAUTH_CLIENT_ID, OAUTH_NOT_ALLOWED_FOR_ORGANIZATION, OAUTH_PLUGINS_SCOPE, OAUTH_PROFILE_URL,
    OAUTH_REDIRECT_URI, OAUTH_REFRESH_BASE_SCOPES, OAUTH_REVOKE_URL, OAUTH_TOKEN_URL,
    PLAN_TOKEN_MAX_BYTES,
};
pub use browser::open_browser;
pub use credfiles::{
    claude_credentials_path, codex_credentials_path, muse_credentials_path,
    parse_claude_session_info_json, read_claude_credentials, read_claude_session_info,
    read_codex_credentials, read_muse_api_key, write_codex_auth_file, SessionInfo,
};
pub use kimi::{
    kimi_oauth_host, kimi_refresh_error_is_invalid_grant, kimi_refresh_error_is_transient,
    poll_device_token, refresh_kimi_token, refresh_kimi_token_at, run_kimi_oauth_flow,
    start_device_authorization, start_device_authorization_at, DeviceAuthorization,
    KimiRefreshError, KIMI_OAUTH_CLIENT_ID, KIMI_OAUTH_HOST_DEFAULT,
};
pub use openai::{
    fetch_openai_account_email, refresh_openai_token, run_openai_oauth_flow,
    OPENAI_DEVICE_CODE_URL, OPENAI_DEVICE_TOKEN_URL, OPENAI_OAUTH_CLIENT_ID,
    OPENAI_OAUTH_TOKEN_URL,
};
pub use pkce::{jwt_exp_ms, jwt_lifetime_ms, rand_bytes};

// Crate-internal helpers surfaced only for the characterization tests.
#[cfg(test)]
use anthropic::build_refreshed_anthropic;
#[cfg(test)]
use credfiles::parse_claude_credentials_json;
#[cfg(test)]
use openai::{build_openai_tokens, build_refreshed_openai};
#[cfg(test)]
use pkce::{generate_pkce, pkce_from_verifier_bytes};

// ---------------------------------------------------------------------------
// Shared control-plane HTTP client
// ---------------------------------------------------------------------------

/// Complete request lifetime for shared control-plane operations that do not
/// install a tighter per-request bound. This includes response-body consumption:
/// accepting a TCP connection is not permission to retain refresh/setup actors
/// indefinitely.
const OAUTH_CONTROL_PLANE_TIMEOUT: Duration = Duration::from_secs(30);

/// OAuth, identity, and other control-plane JSON responses are small. Bound the
/// decoded body independently from the time bound so a streaming peer cannot
/// turn account maintenance into unbounded process memory.
const OAUTH_RESPONSE_MAX_BYTES: usize = 1024 * 1024;
const OAUTH_RESPONSE_MAX_BYTES_U64: u64 = 1024 * 1024;

fn build_control_plane_http_client(total_timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .pool_max_idle_per_host(8)
        .tcp_keepalive(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(10))
        .timeout(total_timeout)
        .build()
        .expect("control-plane reqwest client")
}

/// A shared, connection-pooling HTTP client for short control-plane calls
/// (token refresh/exchange, identity lookups). Built once and cloned — under
/// many pooled accounts token refresh fires constantly, so a per-call
/// `Client::new()` would pay a fresh TCP+TLS handshake and churn the pool every
/// time.
/// The client owns a complete default deadline; tighter existing request-level
/// deadlines continue to override it. OAuth response bodies additionally enter
/// the bounded helpers below before text/JSON decoding.
pub fn http_client() -> reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| build_control_plane_http_client(OAUTH_CONTROL_PLANE_TIMEOUT))
        .clone()
}

/// Read one response body through a fixed byte owner. The declared length is a
/// cheap early refusal only; the running total is authoritative because a peer
/// may omit or lie about `Content-Length`.
async fn bounded_response_bytes(mut response: reqwest::Response, context: &str) -> Result<Vec<u8>> {
    if let Some(content_length) = response.content_length() {
        if content_length > OAUTH_RESPONSE_MAX_BYTES_U64 {
            bail!(
                "{context} declared {content_length} bytes, exceeding the {OAUTH_RESPONSE_MAX_BYTES}-byte control-plane limit"
            );
        }
    }

    let initial_capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(OAUTH_RESPONSE_MAX_BYTES);
    let mut body = Vec::with_capacity(initial_capacity);
    while let Some(chunk) = response
        .chunk()
        .await
        .with_context(|| format!("{context}: read response body"))?
    {
        let next_len = body
            .len()
            .checked_add(chunk.len())
            .with_context(|| format!("{context}: response length overflow"))?;
        if next_len > OAUTH_RESPONSE_MAX_BYTES {
            bail!("{context} exceeded the {OAUTH_RESPONSE_MAX_BYTES}-byte control-plane limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub(crate) async fn bounded_response_text(
    response: reqwest::Response,
    context: &str,
) -> Result<String> {
    let body = bounded_response_bytes(response, context).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

pub(crate) async fn bounded_response_json<T: DeserializeOwned>(
    response: reqwest::Response,
    context: &str,
) -> Result<T> {
    let body = bounded_response_bytes(response, context).await?;
    serde_json::from_slice(&body).with_context(|| format!("{context}: invalid JSON"))
}

// ---------------------------------------------------------------------------
// Credential type
// ---------------------------------------------------------------------------

/// A stored OAuth credential for one pooled account.
///
/// `ZeroizeOnDrop` wipes the three secret tokens on drop (e.g. after a
/// rotation). `Clone` is implemented by hand because the derive would conflict
/// with `ZeroizeOnDrop`, and `Debug` is hand-written to keep the tokens out of
/// logs.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
pub struct OAuthCredential {
    pub access_token: String,
    pub refresh_token: String,
    /// Expiry as Unix milliseconds.
    #[zeroize(skip)]
    pub expires_at: u64,
    /// Account email, resolved from the identity endpoint after auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub email: Option<String>,
    /// OpenAI id_token — required to write the Codex CLI's `~/.codex/auth.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// ChatGPT workspace/account the Codex backend routes to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub chatgpt_account_id: Option<String>,
    /// Whether that workspace needs the FedRAMP routing header.
    #[serde(default)]
    #[zeroize(skip)]
    pub chatgpt_account_is_fedramp: bool,
    /// Kimi per-account device identity (`X-Msh-Device-Id`), minted by throttle.
    ///
    /// Not a secret — it is a stable opaque installation id, so it is
    /// `zeroize(skip)`. It MUST be stable for the life of the account: Kimi
    /// binds the id into the access token's `device_id` claim and unbinds
    /// devices idle for 30+ days, so re-minting on every refresh would churn
    /// device slots. Any Kimi token-refresh builder must therefore **carry this
    /// field forward from the previous credential** rather than clearing it the
    /// way the Anthropic/OpenAI builders clear fields they do not own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub kimi_device_id: Option<String>,
}

impl Clone for OAuthCredential {
    fn clone(&self) -> Self {
        Self {
            access_token: self.access_token.clone(),
            refresh_token: self.refresh_token.clone(),
            expires_at: self.expires_at,
            email: self.email.clone(),
            id_token: self.id_token.clone(),
            chatgpt_account_id: self.chatgpt_account_id.clone(),
            chatgpt_account_is_fedramp: self.chatgpt_account_is_fedramp,
            kimi_device_id: self.kimi_device_id.clone(),
        }
    }
}

impl std::fmt::Debug for OAuthCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthCredential")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("email", &self.email)
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field("chatgpt_account_id", &self.chatgpt_account_id)
            .field(
                "chatgpt_account_is_fedramp",
                &self.chatgpt_account_is_fedramp,
            )
            .field("kimi_device_id", &self.kimi_device_id)
            .finish()
    }
}

impl OAuthCredential {
    /// True once the token is within 5 minutes of expiry (or already past it).
    ///
    /// An **absolute** margin, shared by every provider. Adequate for tokens
    /// that live for hours; for short-lived tokens use [`Self::refresh_due_ms`],
    /// which scales with the token's own lifetime.
    pub fn needs_refresh(&self) -> bool {
        now_ms() >= self.expires_at.saturating_sub(5 * 60 * 1000)
    }

    /// The instant, in Unix milliseconds, at which this credential becomes due
    /// for **proactive** refresh — given a policy stated as the fraction of the
    /// access token's own lifetime that may elapse first.
    ///
    /// # Why a fraction and not a margin
    ///
    /// Access-token lifetimes in this tree span two orders of magnitude:
    /// Anthropic's run for hours, Kimi's for 900 seconds (measured 2026-07-29).
    /// Any absolute constant is therefore wrong for one of them — a 30-minute
    /// margin never fires inside a 15-minute token's life, and a 6-minute margin
    /// applied to an hours-long token refreshes constantly. Expressing the policy
    /// as `elapsed_fraction` makes it a property of the token rather than of the
    /// provider, so a provider that later ships 300-second tokens is handled with
    /// no code change: at `0.60`, a 900 s token is refreshed with 360 s left and
    /// a 300 s token with 120 s left.
    ///
    /// # When this returns `None`
    ///
    /// Only when the token does not state its own lifetime — an opaque
    /// (non-JWT) token, or a JWT without `iat`, or one whose claims fail
    /// [`jwt_lifetime_ms`]'s sanity bounds. Callers must then fall back to
    /// [`Self::needs_refresh`], the shared absolute predicate, and **not** to a
    /// provider-specific constant: the point of this function is that no such
    /// constant exists anywhere in the refresh path.
    ///
    /// An already-expired token yields a due instant in the past, i.e. "due
    /// now" — never `None`. A schedule must be able to see a dead token.
    pub fn refresh_due_ms(&self, elapsed_fraction: f64) -> Option<u64> {
        let (issued_ms, expires_ms) = jwt_lifetime_ms(&self.access_token)?;
        let lifetime_ms = expires_ms.saturating_sub(issued_ms);
        let fraction = if elapsed_fraction.is_finite() {
            elapsed_fraction.clamp(0.0, 1.0)
        } else {
            // A NaN policy must not silently become "never refresh".
            0.0
        };
        let elapsed_allowance_ms = (lifetime_ms as f64 * fraction) as u64;
        Some(issued_ms.saturating_add(elapsed_allowance_ms))
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Convert an elapsed wall-clock duration without truncating its `u128`
/// millisecond representation into plausible recent credential authority.
fn duration_millis_u64(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// Current wall-clock time as Unix milliseconds, saturated at the public upper
/// boundary when the clock is before the epoch or the elapsed value cannot fit.
pub(crate) fn now_ms() -> u64 {
    wall_millis_at(SystemTime::now())
}

fn wall_millis_at(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map(duration_millis_u64)
        .unwrap_or(u64::MAX)
}

/// Compose provider-supplied lifetime seconds into Unix-millisecond credential
/// authority without letting multiplication/addition overflow become a
/// plausible earlier expiry. `u64::MAX` is reserved as the invalid-wall-clock
/// sentinel, so neither that input nor that exact output is a credential time.
fn checked_credential_expiry_ms(now_ms: u64, expires_in_secs: u64) -> Option<u64> {
    if now_ms == u64::MAX {
        return None;
    }
    let ttl_ms = expires_in_secs.checked_mul(1_000)?;
    let expires_at = now_ms.checked_add(ttl_ms)?;
    (expires_at != u64::MAX).then_some(expires_at)
}

/// Extract a human-readable message from an OAuth error response body,
/// preferring `error`, then `error_description`, else a generic fallback.
pub(crate) fn parse_error_body(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v["error"]
                .as_str()
                .or_else(|| v["error_description"].as_str())
                .map(String::from)
        })
        .unwrap_or_else(|| "unknown error".to_string())
}

#[cfg(test)]
use base64::Engine as _;
#[cfg(test)]
use sha2::{Digest, Sha256};

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Proactive-refresh scheduling: fraction of the token's own TTL
    // -----------------------------------------------------------------------

    /// Build an unsigned JWT carrying only `iat`/`exp`, in seconds.
    ///
    /// Deliberately synthetic and deliberately unsigned: `jwt_lifetime_ms` never
    /// verifies a signature, so a real token would add nothing except the risk of
    /// a credential in a fixture. Nothing here is a secret.
    fn jwt_with_lifetime(iat_secs: u64, exp_secs: u64) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
        let payload = URL_SAFE_NO_PAD.encode(
            serde_json::json!({ "iat": iat_secs, "exp": exp_secs, "scope": "kimi-code" })
                .to_string(),
        );
        format!("{header}.{payload}.not-a-real-signature")
    }

    fn cred_with_access(access_token: String, expires_at: u64) -> OAuthCredential {
        OAuthCredential {
            access_token,
            refresh_token: "r".to_owned(),
            expires_at,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }
    }

    /// The core requirement: the proactive-refresh trigger must fire strictly
    /// before expiry for BOTH a 900-second token (Kimi, measured) and a
    /// hypothetical 300-second one, using the same policy value and no
    /// provider-specific constant.
    #[test]
    fn test_kimi_refresh_due_scales_with_the_tokens_own_ttl() {
        const FRACTION: f64 = 0.60;
        // (ttl_secs, expected remaining seconds at the due instant)
        for (ttl_secs, expected_remaining) in [(900u64, 360u64), (300, 120), (60, 24)] {
            let iat = 1_700_000_000u64;
            let exp = iat + ttl_secs;
            let cred = cred_with_access(jwt_with_lifetime(iat, exp), exp * 1_000);

            let due_ms = cred
                .refresh_due_ms(FRACTION)
                .expect("a JWT with iat+exp states its own lifetime");
            let exp_ms = exp * 1_000;

            assert!(
                due_ms < exp_ms,
                "a {ttl_secs}s token must become due BEFORE it expires (due {due_ms}, exp {exp_ms})"
            );
            assert_eq!(
                (exp_ms - due_ms) / 1_000,
                expected_remaining,
                "at {FRACTION} elapsed, a {ttl_secs}s token must be refreshed with \
                 {expected_remaining}s left"
            );
            // And the margin really is proportional, not a constant that happens
            // to suit 900s: sabotage that flips this red is replacing the
            // fraction arithmetic with any fixed number of milliseconds.
            assert_eq!(
                (exp_ms - due_ms) as f64 / (ttl_secs * 1_000) as f64,
                1.0 - FRACTION,
                "the remaining margin must be a fixed FRACTION of the TTL"
            );
        }
    }

    #[test]
    fn test_kimi_refresh_due_edge_policies_and_unknown_ttl() {
        let iat = 1_700_000_000u64;
        let exp = iat + 900;
        let jwt = cred_with_access(jwt_with_lifetime(iat, exp), exp * 1_000);

        // 0.0 = refresh immediately on issue; 1.0 = only at expiry. Both are
        // representable, so the policy has no dead zone.
        assert_eq!(jwt.refresh_due_ms(0.0), Some(iat * 1_000));
        assert_eq!(jwt.refresh_due_ms(1.0), Some(exp * 1_000));
        // Out-of-range and non-finite policies clamp rather than producing an
        // absurd instant or, worse, "never".
        assert_eq!(jwt.refresh_due_ms(-5.0), Some(iat * 1_000));
        assert_eq!(jwt.refresh_due_ms(9.0), Some(exp * 1_000));
        assert_eq!(jwt.refresh_due_ms(f64::NAN), Some(iat * 1_000));

        // An ALREADY-EXPIRED token must be visibly due, not invisible. This is
        // the behaviour `jwt_exp_ms` cannot provide (it returns None past exp),
        // and it is why `jwt_lifetime_ms` exists separately.
        let past = cred_with_access(jwt_with_lifetime(1_600_000_000, 1_600_000_900), 0);
        let due = past
            .refresh_due_ms(0.60)
            .expect("expired is due, not unknown");
        assert!(due < now_ms(), "an expired token must read as already due");

        // Unknown TTL → None, so the caller falls back to the shared absolute
        // predicate rather than to a Kimi-shaped constant.
        assert_eq!(
            cred_with_access("opaque".to_owned(), 0).refresh_due_ms(0.60),
            None
        );
        // A JWT with exp but no iat states no lifetime.
        let no_iat = {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
            let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
            let p = URL_SAFE_NO_PAD.encode(br#"{"exp":1700000900}"#);
            format!("{h}.{p}.sig")
        };
        assert_eq!(cred_with_access(no_iat, 0).refresh_due_ms(0.60), None);
        // exp <= iat is nonsense and must not produce a schedule.
        assert_eq!(
            cred_with_access(jwt_with_lifetime(1_700_000_900, 1_700_000_000), 0)
                .refresh_due_ms(0.60),
            None
        );
        // A lifetime beyond the 25h sanity ceiling is not believed.
        assert_eq!(
            cred_with_access(jwt_with_lifetime(iat, iat + 26 * 60 * 60), 0).refresh_due_ms(0.60),
            None
        );
    }

    #[test]
    fn wall_milliseconds_saturate_instead_of_wrapping_credential_time() {
        let exact = Duration::from_millis(u64::MAX);
        let oversized = Duration::new(u64::MAX, 999_000_000);
        assert_eq!(duration_millis_u64(exact), u64::MAX);
        assert!(oversized.as_millis() > u128::from(u64::MAX));
        assert_eq!(duration_millis_u64(oversized), u64::MAX);
        assert_eq!(
            wall_millis_at(UNIX_EPOCH.checked_sub(Duration::from_millis(1)).unwrap()),
            u64::MAX,
            "an invalid credential clock must force conservative expiry handling"
        );
    }

    #[test]
    fn test_shared_http_client_initializes_and_is_reusable() {
        // First call lazily builds the shared client; the second returns a
        // clone of the same pooled client. Building requests must not panic
        // and must not require a Tokio runtime or network.
        let a = http_client();
        let b = http_client();
        assert!(a.get("http://127.0.0.1:0/").build().is_ok());
        assert!(b.post("http://127.0.0.1:0/").body("x").build().is_ok());
    }

    async fn local_response_server(
        response: Vec<u8>,
        stall_after_write: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 2048];
            let _ = socket.read(&mut request).await;
            if !response.is_empty() {
                let _ = socket.write_all(&response).await;
                let _ = socket.flush().await;
            }
            if stall_after_write {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });
        (format!("http://{address}/oauth-test"), handle)
    }

    fn contains_reqwest_timeout(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_timeout)
        })
    }

    #[tokio::test]
    async fn control_plane_deadline_covers_accepted_header_and_body_stalls() {
        let client = build_control_plane_http_client(Duration::from_millis(500));

        let (header_url, header_server) = local_response_server(Vec::new(), true).await;
        let header_result =
            tokio::time::timeout(Duration::from_secs(2), client.get(&header_url).send()).await;
        match header_result {
            Ok(Err(error)) => assert!(
                error.is_timeout(),
                "accepted header stall must fail at the client total deadline: {error:#}"
            ),
            Ok(Ok(_)) => panic!("accepted header stall unexpectedly returned a response"),
            Err(_) => panic!("outer detector fired: client total deadline is not load-bearing"),
        }
        header_server.abort();
        let _ = header_server.await;

        let partial = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{"
            .to_vec();
        let (body_url, body_server) = local_response_server(partial, true).await;
        let response = tokio::time::timeout(Duration::from_secs(2), client.get(&body_url).send())
            .await
            .expect("headers must arrive inside the detector envelope")
            .expect("partial response headers are valid");
        let body_result = tokio::time::timeout(
            Duration::from_secs(2),
            bounded_response_json::<serde_json::Value>(response, "stalled OAuth body"),
        )
        .await;
        match body_result {
            Ok(Err(error)) => assert!(
                contains_reqwest_timeout(&error),
                "body consumption must retain the client total deadline: {error:#}"
            ),
            Ok(Ok(_)) => panic!("partial stalled JSON unexpectedly decoded"),
            Err(_) => panic!("outer detector fired: response-body deadline is not load-bearing"),
        }
        body_server.abort();
        let _ = body_server.await;
    }

    #[tokio::test]
    async fn bounded_response_refuses_declared_and_streamed_oversize() {
        let client = build_control_plane_http_client(Duration::from_secs(5));

        let declared = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            OAUTH_RESPONSE_MAX_BYTES + 1
        )
        .into_bytes();
        let (declared_url, declared_server) = local_response_server(declared, true).await;
        let response = client.get(&declared_url).send().await.unwrap();
        let error = bounded_response_text(response, "declared oversize")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("declared") && error.to_string().contains("exceeding"),
            "declared oversize must refuse before reading a body: {error:#}"
        );
        declared_server.abort();
        let _ = declared_server.await;

        let mut streamed = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".to_vec();
        streamed.resize(streamed.len() + OAUTH_RESPONSE_MAX_BYTES + 1, b'x');
        let (streamed_url, streamed_server) = local_response_server(streamed, false).await;
        let response = client.get(&streamed_url).send().await.unwrap();
        let error = bounded_response_text(response, "streamed oversize")
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("exceeded"),
            "running byte ownership must reject a peer without Content-Length: {error:#}"
        );
        streamed_server.abort();
        let _ = streamed_server.await;
    }

    fn transport_source_contract(source: &str) -> bool {
        let production = source
            .split_once("\n#[cfg(test)]\nmod tests")
            .map_or(source, |(production, _)| production);
        production.contains("build_control_plane_http_client(OAUTH_CONTROL_PLANE_TIMEOUT)")
            && production.contains(".timeout(total_timeout)")
            && production.contains("if content_length > OAUTH_RESPONSE_MAX_BYTES_U64")
            && production.contains(".checked_add(chunk.len())")
            && production.contains("if next_len > OAUTH_RESPONSE_MAX_BYTES")
    }

    #[test]
    fn control_plane_transport_source_contract_turns_red_for_unbounded_sabotage() {
        let source = include_str!("mod.rs");
        assert!(transport_source_contract(source));

        for (needle, sabotage) in [
            (".timeout(total_timeout)", ".connect_timeout(total_timeout)"),
            (
                "if content_length > OAUTH_RESPONSE_MAX_BYTES_U64",
                "if false",
            ),
            (".checked_add(chunk.len())", ".wrapping_add(chunk.len())"),
            ("if next_len > OAUTH_RESPONSE_MAX_BYTES", "if false"),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "transport sabotage premise missing: {needle}"
            );
            assert!(
                !transport_source_contract(&sabotaged),
                "unbounded transport sabotage must turn the detector red: {needle}"
            );
        }
    }

    #[test]
    fn test_rand_bytes_correct_length() {
        let a: [u8; 16] = rand_bytes();
        assert_eq!(a.len(), 16);
        let b: [u8; 32] = rand_bytes();
        assert_eq!(b.len(), 32);
    }

    #[test]
    fn test_rand_bytes_not_all_zeros() {
        // The probability of 32 random bytes all being zero is 1/2^256 — effectively impossible.
        let bytes: [u8; 32] = rand_bytes();
        assert!(
            bytes.iter().any(|&b| b != 0),
            "rand_bytes must not return all-zero output"
        );
    }

    #[test]
    fn test_rand_bytes_unique() {
        // Two calls must not return the same value (probability 1/2^256 they'd collide).
        let a: [u8; 32] = rand_bytes();
        let b: [u8; 32] = rand_bytes();
        assert_ne!(a, b, "rand_bytes must return unique values each call");
    }

    #[test]
    fn test_jwt_exp_ms_sanity_cap() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use std::time::{SystemTime, UNIX_EPOCH};

        fn make_token(exp_offset_secs: i64) -> String {
            let exp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                + exp_offset_secs;
            let payload = serde_json::json!({"sub":"test","exp": exp as u64});
            let header = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"HS256\"}");
            let body = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
            format!("{header}.{body}.fakesig")
        }

        // Already expired: should return None
        assert!(
            jwt_exp_ms(&make_token(-3600)).is_none(),
            "expired token must return None"
        );
        // Valid 1h: should return Some
        assert!(
            jwt_exp_ms(&make_token(3600)).is_some(),
            "1h-future token must return Some"
        );
        // Valid 24h: should return Some
        assert!(
            jwt_exp_ms(&make_token(86400)).is_some(),
            "24h-future token must return Some"
        );
        // 26h in the future: exceeds 25h cap → None
        assert!(
            jwt_exp_ms(&make_token(26 * 3600)).is_none(),
            "26h-future token must return None (forged exp)"
        );
    }

    #[test]
    fn test_pkce_pair_properties() {
        let pkce = generate_pkce();
        // Verifier must be base64url-safe (no padding, only URL-safe chars)
        assert!(
            pkce.verifier
                .chars()
                .all(|c| c.is_alphanumeric() || c == '-' || c == '_'),
            "PKCE verifier must be base64url-safe"
        );
        // Challenge must differ from verifier (it's the SHA-256 hash)
        assert_ne!(
            pkce.verifier, pkce.challenge,
            "PKCE challenge must not equal verifier"
        );
        assert!(!pkce.challenge.is_empty());
        assert!(!pkce.verifier.is_empty());
    }

    // -- Added characterization coverage --------------------------------------

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Base64url-encode a JSON value as a JWT `header.payload.sig` (unsigned;
    /// jwt_exp_ms / parse_chatgpt_claims never verify the signature).
    fn make_jwt(payload: &serde_json::Value) -> String {
        let header = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"none\"}");
        let body = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        format!("{header}.{body}.sig")
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Run `f` with `$HOME` pointed at a fresh temp dir. Serialized behind a
    /// mutex because `$HOME` is process-global; no real network is touched.
    fn with_temp_home<R>(f: impl FnOnce(&std::path::Path) -> R) -> R {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Mutex;
        static HOME_LOCK: Mutex<()> = Mutex::new(());
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        let _guard = HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "throttle-oauth-test-{}-{}-{}",
            std::process::id(),
            n,
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let prev = std::env::var_os("HOME");
        std::env::set_var("HOME", &dir);
        let out = f(&dir);
        match prev {
            Some(v) => std::env::set_var("HOME", v),
            None => std::env::remove_var("HOME"),
        }
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    // (1) PKCE determinism -----------------------------------------------------

    #[test]
    fn test_pkce_deterministic_from_seed() {
        // Fixed entropy 0,1,2,...,31 → frozen verifier + challenge. This pins
        // the S256 derivation as hash-over-the-base64url-STRING (not raw bytes).
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        let pkce = pkce_from_verifier_bytes(seed);
        assert_eq!(pkce.verifier, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        assert_eq!(
            pkce.challenge,
            "6oZqdX5MOLq_qBJ8vppAnT4fk6AP8UiP9zX8-Rev_9A"
        );
        assert_eq!(pkce.verifier.len(), 43);
        assert_eq!(pkce.challenge.len(), 43);
        // And the value equals recomputing the documented formula directly.
        let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.verifier.as_bytes()));
        assert_eq!(pkce.challenge, expected);
    }

    // (2) Credential round-trips ----------------------------------------------

    #[test]
    fn test_parse_claude_credentials_camelcase() {
        let json = r#"{"claudeAiOauth":{"accessToken":"acc-1","refreshToken":"ref-1","expiresAt":1730000000000}}"#;
        let cred = parse_claude_credentials_json(json).expect("parse");
        assert_eq!(cred.access_token, "acc-1");
        assert_eq!(cred.refresh_token, "ref-1");
        assert_eq!(cred.expires_at, 1730000000000);
        // Claude import never carries OpenAI-only fields.
        assert_eq!(cred.email, None);
        assert_eq!(cred.id_token, None);
        assert_eq!(cred.chatgpt_account_id, None);
        assert!(!cred.chatgpt_account_is_fedramp);
        // Missing the outer key → None.
        assert!(parse_claude_credentials_json(r#"{"other":1}"#).is_none());
    }

    /// BEY-6913: the on-disk reader reports both plan fields honestly. An
    /// absent field is unknown (`None`), never the former invented `"pro"` /
    /// `"unknown"` placeholders, and the rate-limit tier is returned under its
    /// own name instead of the misnamed `email_or_id`.
    #[test]
    fn test_claude_session_info_defaults() {
        with_temp_home(|home| {
            let dir = home.join(".claude");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(".credentials.json");

            // No subscriptionType / rateLimitTier → both unknown.
            std::fs::write(
                &path,
                r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r","expiresAt":0}}"#,
            )
            .unwrap();
            let info = read_claude_session_info().expect("session info");
            assert_eq!(info.subscription_type, None);
            assert_eq!(info.rate_limit_tier, None);

            // The production shape Claude Code writes for a Max 20x login.
            std::fs::write(
                &path,
                r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r","expiresAt":0,"subscriptionType":"max","rateLimitTier":"default_claude_max_20x"}}"#,
            )
            .unwrap();
            let info = read_claude_session_info().expect("session info");
            assert_eq!(info.subscription_type.as_deref(), Some("max"));
            assert_eq!(
                info.rate_limit_tier.as_deref(),
                Some("default_claude_max_20x")
            );
        });
    }

    /// BEY-6913: field-level parse contract shared by the reader and setup.
    #[test]
    fn test_parse_claude_session_info_json_reads_each_plan_field_independently() {
        let both = parse_claude_session_info_json(
            r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r","expiresAt":0,"subscriptionType":"max","rateLimitTier":"default_claude_max_5x"}}"#,
        )
        .expect("an oauth object parses");
        assert_eq!(
            both,
            SessionInfo {
                subscription_type: Some("max".to_owned()),
                rate_limit_tier: Some("default_claude_max_5x".to_owned()),
            }
        );

        // Only the tier: the subscription stays unknown, the tier survives.
        let tier_only = parse_claude_session_info_json(
            r#"{"claudeAiOauth":{"accessToken":"a","refreshToken":"r","expiresAt":0,"rateLimitTier":"default_claude_max_20x"}}"#,
        )
        .expect("an oauth object parses");
        assert_eq!(tier_only.subscription_type, None);
        assert_eq!(
            tier_only.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );

        // Blank, null and non-string values are unknown and do not discard
        // the sibling field.
        let degenerate = parse_claude_session_info_json(
            r#"{"claudeAiOauth":{"subscriptionType":"  ","rateLimitTier":7}}"#,
        )
        .expect("an oauth object parses");
        assert_eq!(degenerate, SessionInfo::default());
        let null_type = parse_claude_session_info_json(
            r#"{"claudeAiOauth":{"subscriptionType":null,"rateLimitTier":"default_claude_ai"}}"#,
        )
        .expect("an oauth object parses");
        assert_eq!(null_type.subscription_type, None);
        assert_eq!(
            null_type.rate_limit_tier.as_deref(),
            Some("default_claude_ai")
        );

        // No Claude Code session object at all is not a session.
        assert_eq!(parse_claude_session_info_json(r#"{"other":1}"#), None);
        assert_eq!(
            parse_claude_session_info_json(r#"{"claudeAiOauth":null}"#),
            None
        );
        assert_eq!(parse_claude_session_info_json("not json"), None);
    }

    #[test]
    fn test_read_codex_credentials_import() {
        with_temp_home(|home| {
            let dir = home.join(".codex");
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("auth.json");

            let exp = now_secs() + 3600;
            let access = make_jwt(&serde_json::json!({"exp": exp}));
            // email only under the profile namespace → exercises the fallback;
            // fedramp true + account id present in the auth-namespace claim.
            let id_token = make_jwt(&serde_json::json!({
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": "acct-from-claim",
                    "chatgpt_account_is_fedramp": true
                },
                "https://api.openai.com/profile": { "email": "prof@example.com" }
            }));

            // account_id at the tokens level wins over the claim.
            let doc = serde_json::json!({
                "tokens": {
                    "access_token": access,
                    "refresh_token": "codex-refresh",
                    "id_token": id_token,
                    "account_id": "acct-from-tokens"
                }
            });
            std::fs::write(&path, doc.to_string()).unwrap();

            let cred = read_codex_credentials().expect("codex import");
            assert_eq!(cred.expires_at, exp * 1000); // JWT exp drives expiry
            assert_eq!(cred.refresh_token, "codex-refresh");
            assert_eq!(cred.email.as_deref(), Some("prof@example.com")); // profile fallback
            assert_eq!(cred.chatgpt_account_id.as_deref(), Some("acct-from-tokens")); // precedence
            assert!(cred.chatgpt_account_is_fedramp);
            assert!(cred.id_token.is_some());

            // With no tokens-level account_id, the claim supplies it. Also a
            // missing refresh_token defaults to empty.
            let doc2 = serde_json::json!({
                "tokens": { "access_token": access, "id_token": id_token }
            });
            std::fs::write(&path, doc2.to_string()).unwrap();
            let cred2 = read_codex_credentials().expect("codex import 2");
            assert_eq!(cred2.chatgpt_account_id.as_deref(), Some("acct-from-claim"));
            assert_eq!(cred2.refresh_token, "");
        });
    }

    #[test]
    fn test_write_codex_auth_file_shape() {
        with_temp_home(|home| {
            let path = home.join(".codex").join("auth.json");

            let cred = OAuthCredential {
                access_token: "acc-w".to_owned(),
                refresh_token: "ref-w".to_owned(),
                expires_at: 123,
                email: Some("w@example.com".to_owned()),
                id_token: Some("idt-w".to_owned()),
                chatgpt_account_id: Some("acct-w".to_owned()),
                chatgpt_account_is_fedramp: true,
                kimi_device_id: None,
            };
            write_codex_auth_file(&cred);

            let text = std::fs::read_to_string(&path).expect("written file");
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["tokens"]["access_token"], "acc-w");
            assert_eq!(v["tokens"]["refresh_token"], "ref-w");
            assert_eq!(v["tokens"]["id_token"], "idt-w");
            assert_eq!(v["tokens"]["account_id"], "acct-w");
            // No top-level expires_at in the Codex schema.
            assert!(v.get("expires_at").is_none());

            // id_token None → no-op, file left untouched (still the prior write).
            std::fs::remove_file(&path).unwrap();
            let no_id = OAuthCredential {
                access_token: cred.access_token.clone(),
                refresh_token: cred.refresh_token.clone(),
                expires_at: cred.expires_at,
                email: cred.email.clone(),
                id_token: None,
                chatgpt_account_id: cred.chatgpt_account_id.clone(),
                chatgpt_account_is_fedramp: cred.chatgpt_account_is_fedramp,
                kimi_device_id: None,
            };
            write_codex_auth_file(&no_id);
            assert!(!path.exists(), "id_token=None must not write the file");
        });
    }

    #[test]
    fn test_oauth_credential_serde_shape() {
        // skip_serializing_if drops the None optionals; fedramp is always present.
        let bare = OAuthCredential {
            access_token: "a".to_owned(),
            refresh_token: "r".to_owned(),
            expires_at: 42,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        };
        let v = serde_json::to_value(&bare).unwrap();
        assert!(v.get("email").is_none());
        assert!(v.get("id_token").is_none());
        assert!(v.get("chatgpt_account_id").is_none());
        assert!(v.get("kimi_device_id").is_none());
        assert_eq!(v["chatgpt_account_is_fedramp"], false); // always emitted
        assert_eq!(v["access_token"], "a");
        assert_eq!(v["expires_at"], 42);

        // A minted Kimi device id round-trips and survives a clone. `Clone` is
        // hand-written here (the derive conflicts with ZeroizeOnDrop), so a
        // field added to the struct but forgotten there is silently dropped on
        // every credential copy — which for the device id would burn a fresh
        // vendor device slot on each restart.
        let with_device = OAuthCredential {
            access_token: "a".to_owned(),
            refresh_token: "r".to_owned(),
            expires_at: 42,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: Some("2a1f0c4e-0000-4000-8000-000000000001".to_owned()),
        };
        assert_eq!(
            with_device.clone().kimi_device_id.as_deref(),
            Some("2a1f0c4e-0000-4000-8000-000000000001"),
            "Clone must carry kimi_device_id"
        );
        let dv = serde_json::to_value(&with_device).unwrap();
        assert_eq!(dv["kimi_device_id"], "2a1f0c4e-0000-4000-8000-000000000001");
        let back: OAuthCredential = serde_json::from_value(dv).unwrap();
        assert_eq!(
            back.kimi_device_id.as_deref(),
            Some("2a1f0c4e-0000-4000-8000-000000000001"),
            "kimi_device_id must survive a JSON round-trip through the store"
        );

        // Wrapped in the store's tagged Credential enum → "type":"oauth".
        let tagged = serde_json::to_string(&crate::credential::Credential::Oauth(bare)).unwrap();
        assert!(tagged.contains("\"type\":\"oauth\""));
        assert!(tagged.contains("chatgpt_account_is_fedramp"));

        // Legacy untagged records (no "type") still deserialize as a bare cred.
        let legacy: OAuthCredential =
            serde_json::from_str(r#"{"access_token":"x","refresh_token":"y","expires_at":7}"#)
                .unwrap();
        assert_eq!(legacy.access_token, "x");
        assert!(!legacy.chatgpt_account_is_fedramp);
    }

    // (3) Token-response parsing ----------------------------------------------

    fn sample_cred() -> OAuthCredential {
        OAuthCredential {
            access_token: "old-acc".to_owned(),
            refresh_token: "old-ref".to_owned(),
            expires_at: 0,
            email: Some("carried@example.com".to_owned()),
            id_token: Some("old-idt".to_owned()),
            chatgpt_account_id: Some("acct-old".to_owned()),
            chatgpt_account_is_fedramp: true,
            kimi_device_id: None,
        }
    }

    #[test]
    fn test_build_refreshed_anthropic_cases() {
        let cred = sample_cred();

        // Full rotation + expires_at math; email carried, OpenAI fields cleared.
        let body = serde_json::json!({
            "access_token": "new-acc", "refresh_token": "new-ref", "expires_in": 7200
        });
        let out = build_refreshed_anthropic(&body, &cred, 1_000_000).unwrap();
        assert_eq!(out.access_token, "new-acc");
        assert_eq!(out.refresh_token, "new-ref");
        assert_eq!(out.expires_at, 1_000_000 + 7200 * 1000);
        assert_eq!(out.email.as_deref(), Some("carried@example.com"));
        assert_eq!(out.id_token, None);
        assert_eq!(out.chatgpt_account_id, None);
        assert!(!out.chatgpt_account_is_fedramp);

        // Missing refresh_token → prior one preserved (rotation fallback).
        let body = serde_json::json!({"access_token": "n", "expires_in": 100});
        assert_eq!(
            build_refreshed_anthropic(&body, &cred, 0)
                .unwrap()
                .refresh_token,
            "old-ref"
        );

        // Missing expires_in → 3600s default.
        let body = serde_json::json!({"access_token": "n"});
        assert_eq!(
            build_refreshed_anthropic(&body, &cred, 0)
                .unwrap()
                .expires_at,
            3600 * 1000
        );

        // Missing access_token → error.
        assert!(build_refreshed_anthropic(&serde_json::json!({}), &cred, 0).is_err());
    }

    #[test]
    fn test_build_refreshed_openai_id_token_derivation() {
        let cred = sample_cred();

        // New id_token present → account/fedramp re-derived from its claims.
        let new_idt = make_jwt(&serde_json::json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-new",
                "chatgpt_account_is_fedramp": false
            }
        }));
        let body = serde_json::json!({
            "access_token": "acc2", "refresh_token": "ref2", "id_token": new_idt
        });
        let out = build_refreshed_openai(&body, &cred, 500).unwrap();
        assert_eq!(out.access_token, "acc2");
        assert_eq!(out.expires_at, 500 + 3600 * 1000); // default expires_in
        assert_eq!(out.chatgpt_account_id.as_deref(), Some("acct-new"));
        assert!(!out.chatgpt_account_is_fedramp);
        assert!(out.id_token.is_some());

        // No id_token in the body and none on the cred → account/fedramp fall
        // back to the credential's existing values; refresh rotates with fallback.
        let mut cred_no_idt = sample_cred();
        cred_no_idt.id_token = None;
        let body = serde_json::json!({"access_token": "acc3"});
        let out = build_refreshed_openai(&body, &cred_no_idt, 0).unwrap();
        assert_eq!(out.id_token, None);
        assert_eq!(out.refresh_token, "old-ref");
        assert_eq!(out.chatgpt_account_id.as_deref(), Some("acct-old"));
        assert!(out.chatgpt_account_is_fedramp);

        // Missing access_token → error.
        assert!(build_refreshed_openai(&serde_json::json!({}), &cred, 0).is_err());
    }

    /// DEF-2019 detector over the production import-to-refresh composition.
    /// Codex's `auth.json` selects a workspace at the token level that differs
    /// from its id_token's claim, and import keeps the explicit selection. A
    /// refresh body without `id_token` (the access-token-only rotation every
    /// refresh currently is, DEF-624) carries no new identity evidence, so the
    /// retained claim must not replace the selection across any number of
    /// rotations. Only a freshly issued id_token may move it.
    #[test]
    fn codex_import_then_access_token_only_refresh_preserves_selected_account() {
        with_temp_home(|home| {
            let dir = home.join(".codex");
            std::fs::create_dir_all(&dir).unwrap();
            let access = make_jwt(&serde_json::json!({"exp": now_secs() + 3600}));
            let retained_id_token = make_jwt(&serde_json::json!({
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": "acct-claim-old",
                    "chatgpt_account_is_fedramp": true
                }
            }));
            let doc = serde_json::json!({
                "tokens": {
                    "access_token": access,
                    "refresh_token": "codex-refresh",
                    "id_token": retained_id_token,
                    "account_id": "acct-selected"
                }
            });
            std::fs::write(dir.join("auth.json"), doc.to_string()).unwrap();
            let imported = read_codex_credentials().expect("codex import");

            // Non-vacuity: the stored claim really names another workspace,
            // and import kept the explicit token-level selection over it.
            let retained_claim = imported
                .id_token
                .as_deref()
                .and_then(super::pkce::parse_chatgpt_claims)
                .and_then(|claims| claims.account_id);
            assert_eq!(retained_claim.as_deref(), Some("acct-claim-old"));
            assert_eq!(
                imported.chatgpt_account_id.as_deref(),
                Some("acct-selected")
            );

            let access_only = serde_json::json!({
                "access_token": "rotated-access",
                "refresh_token": "rotated-refresh",
                "expires_in": 3600
            });
            let refreshed = build_refreshed_openai(&access_only, &imported, 1_000).unwrap();
            assert_eq!(
                refreshed.chatgpt_account_id.as_deref(),
                Some("acct-selected"),
                "a retained id_token is not new identity evidence"
            );
            assert_eq!(
                refreshed.chatgpt_account_is_fedramp,
                imported.chatgpt_account_is_fedramp
            );
            assert_eq!(refreshed.id_token, imported.id_token);
            assert_eq!(refreshed.access_token, "rotated-access");
            let again = build_refreshed_openai(&access_only, &refreshed, 2_000).unwrap();
            assert_eq!(again.chatgpt_account_id.as_deref(), Some("acct-selected"));

            // A freshly issued id_token is new signed identity evidence.
            let fresh_id_token = make_jwt(&serde_json::json!({
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": "acct-claim-new",
                    "chatgpt_account_is_fedramp": false
                }
            }));
            let with_identity = serde_json::json!({
                "access_token": "rotated-again",
                "id_token": fresh_id_token
            });
            let moved = build_refreshed_openai(&with_identity, &again, 3_000).unwrap();
            assert_eq!(moved.chatgpt_account_id.as_deref(), Some("acct-claim-new"));
            assert!(!moved.chatgpt_account_is_fedramp);
            assert_eq!(moved.id_token.as_deref(), Some(fresh_id_token.as_str()));
        });
    }

    /// DEF-2019 boundary: preserving a selection is not erasing evidence. A
    /// credential with no selected workspace still takes the retained claim on
    /// an access-token-only refresh, as import itself would; a retained claim
    /// that restates the selected account changes nothing.
    #[test]
    fn codex_access_token_only_refresh_fills_an_absent_selection_from_the_retained_claim() {
        let retained_id_token = make_jwt(&serde_json::json!({
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-claim",
                "chatgpt_account_is_fedramp": true
            }
        }));
        let mut unselected = sample_cred();
        unselected.id_token = Some(retained_id_token);
        unselected.chatgpt_account_id = None;
        unselected.chatgpt_account_is_fedramp = false;
        let access_only = serde_json::json!({"access_token": "rotated"});

        let filled = build_refreshed_openai(&access_only, &unselected, 0).unwrap();
        assert_eq!(filled.chatgpt_account_id.as_deref(), Some("acct-claim"));
        assert!(filled.chatgpt_account_is_fedramp);

        let mut agreeing = unselected;
        agreeing.chatgpt_account_id = Some("acct-claim".to_owned());
        let kept = build_refreshed_openai(&access_only, &agreeing, 0).unwrap();
        assert_eq!(kept.chatgpt_account_id.as_deref(), Some("acct-claim"));
        assert!(kept.chatgpt_account_is_fedramp);
    }

    #[test]
    fn test_build_openai_tokens_exchange() {
        // access_token absent → falls back to id_token; expiry from JWT exp;
        // identity derived from id_token claims.
        let sampled_now_ms = now_ms();
        let exp = sampled_now_ms / 1_000 + 3600;
        let idt = make_jwt(&serde_json::json!({
            "exp": exp,
            "email": "device@example.com",
            "https://api.openai.com/auth": { "chatgpt_account_id": "acct-dev" }
        }));
        let body = serde_json::json!({"id_token": idt, "refresh_token": "dev-ref"});
        let out = build_openai_tokens(&body, sampled_now_ms).unwrap();
        assert_eq!(out.access_token, idt); // access fell back to id_token
        assert_eq!(out.expires_at, exp * 1000);
        assert_eq!(out.email.as_deref(), Some("device@example.com"));
        assert_eq!(out.chatgpt_account_id.as_deref(), Some("acct-dev"));
        assert_eq!(out.refresh_token, "dev-ref");

        // Non-JWT access token → jwt_exp_ms fails → now + expires_in; no claims.
        let body = serde_json::json!({"access_token": "opaque", "expires_in": 100});
        let out = build_openai_tokens(&body, 500).unwrap();
        assert_eq!(out.expires_at, 500 + 100 * 1000);
        assert_eq!(out.id_token, None);
        assert_eq!(out.email, None);
        assert_eq!(out.chatgpt_account_id, None);
        assert!(!out.chatgpt_account_is_fedramp);

        // Neither access_token nor id_token → error.
        assert!(build_openai_tokens(&serde_json::json!({}), 0).is_err());
    }

    // (4) Expiry ---------------------------------------------------------------

    fn cred_expiring_at(expires_at: u64) -> OAuthCredential {
        OAuthCredential {
            access_token: "a".to_owned(),
            refresh_token: "r".to_owned(),
            expires_at,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }
    }

    #[test]
    fn test_needs_refresh_skew_boundary() {
        let now = now_ms();
        // 4 min out → inside the 5-min skew → refresh.
        assert!(cred_expiring_at(now + 4 * 60 * 1000).needs_refresh());
        // 6 min out → outside the skew → no refresh.
        assert!(!cred_expiring_at(now + 6 * 60 * 1000).needs_refresh());
        // Exactly 5 min out → boundary is inclusive (>=), and the internal clock
        // read is >= our captured `now`, so this refreshes.
        assert!(cred_expiring_at(now + 5 * 60 * 1000).needs_refresh());
    }

    #[test]
    fn test_jwt_exp_ms_exact_values() {
        // +1h and +24h → exact ms; -1h (expired) and +26h (over cap) → None.
        let exp1 = now_secs() + 3600;
        assert_eq!(
            jwt_exp_ms(&make_jwt(&serde_json::json!({"exp": exp1}))),
            Some(exp1 * 1000)
        );

        let exp24 = now_secs() + 24 * 3600;
        assert_eq!(
            jwt_exp_ms(&make_jwt(&serde_json::json!({"exp": exp24}))),
            Some(exp24 * 1000)
        );

        let past = now_secs() - 3600;
        assert_eq!(
            jwt_exp_ms(&make_jwt(&serde_json::json!({"exp": past}))),
            None
        );

        let far = now_secs() + 26 * 3600;
        assert_eq!(
            jwt_exp_ms(&make_jwt(&serde_json::json!({"exp": far}))),
            None
        );
    }
}
