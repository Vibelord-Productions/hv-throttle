//! Kimi Code OAuth: the RFC 8628 device authorization grant against
//! `auth.kimi.com`, plus form-encoded refresh.
//!
//! Device flow (all three calls form-encoded, `Accept: application/json`):
//!   1. `POST {auth}/api/oauth/device_authorization`  `client_id`
//!      -> `{device_code, user_code, verification_uri, verification_uri_complete,
//!           expires_in, interval}`
//!   2. poll `POST {auth}/api/oauth/token`  `client_id`, `device_code`,
//!      `grant_type=urn:ietf:params:oauth:grant-type:device_code`
//!      -> `{access_token, refresh_token, expires_in, …}` once approved
//!   3. `POST {auth}/api/oauth/token`  `client_id`, `refresh_token`,
//!      `grant_type=refresh_token` thereafter
//!
//! # Two things this module does differently from [`super::openai`]
//!
//! **Pending is signalled in the body, not by the status.** Measured live
//! against `auth.kimi.com` on 2026-07-29: an un-approved device code returns
//! **HTTP 400** with `{"error":"authorization_pending","error_description":
//! "Authorization is pending"}`, and a bogus device code *or* a bogus refresh
//! token returns **HTTP 400** with `{"error":"invalid_grant",
//! "error_description":"The provided authorization grant is invalid"}`. So the
//! classifier reads the body's `error` code and only falls back to the status
//! when there is no code to read — the inverse of the OpenAI flow, which infers
//! "pending" from a bare 403/404. The error codes are measured; the statuses are
//! not load-bearing anywhere in this module, deliberately.
//!
//! **Every call carries the per-account device header block.** The vendor's own
//! `createKimiDeviceHeaders` is applied to the token endpoints as well as to the
//! API, and `X-Msh-Device-Id` is bound into the issued token's `device_id`
//! claim. The headers are therefore a **required parameter** of every function
//! here rather than something a caller can forget: the block is built one layer
//! up (`throttle::provider::kimi_device`), which owns the per-account minting and
//! persistence, and passed down opaquely. There is no process-global device
//! identity and no `OnceLock` — throttle assumes N Kimi accounts.

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use super::pkce::jwt_exp_ms;
use super::{bounded_response_text, http_client, now_ms, open_browser, OAuthCredential};

/// Kimi Code's OAuth client id — one public client shared by every account, so a
/// constant is correct here (unlike the device id, which is per account).
pub const KIMI_OAUTH_CLIENT_ID: &str = "17e5f671-d194-4dfb-9706-5516cb48c098";

/// Default auth host. Overridable per the vendor's own env escape hatch.
pub const KIMI_OAUTH_HOST_DEFAULT: &str = "https://auth.kimi.com";

/// Host overrides, in precedence order. `KIMI_CODE_OAUTH_HOST` is the vendor's
/// own variable; `KIMI_OAUTH_HOST` is accepted as the shorter throttle-side
/// spelling.
const KIMI_OAUTH_HOST_ENV: [&str; 2] = ["KIMI_CODE_OAUTH_HOST", "KIMI_OAUTH_HOST"];

const DEVICE_AUTHORIZATION_PATH: &str = "/api/oauth/device_authorization";
const TOKEN_PATH: &str = "/api/oauth/token";
const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Poll interval used when the authorization response omits `interval`.
/// Measured: the live response sends `interval: 5`.
const DEFAULT_POLL_INTERVAL_SECS: u64 = 5;

/// RFC 8628 §3.5 requires the client to increase its interval by 5 seconds on
/// each `slow_down`.
const SLOW_DOWN_INCREMENT_SECS: u64 = 5;

/// Upper bound on the widened interval, so a server that answers `slow_down`
/// forever cannot stretch the poll gap past the device code's own lifetime.
const MAX_POLL_INTERVAL_SECS: u64 = 60;

/// Fallback abandonment deadline when the authorization response omits
/// `expires_in`. Measured: the live response sends `expires_in: 1800`.
const DEFAULT_DEVICE_DEADLINE_SECS: u64 = 30 * 60;

/// Access-token lifetime assumed only when the token endpoint returns neither a
/// decodable JWT `exp` nor `expires_in`. Both are measured present (`exp` is a
/// documented claim; `expires_in` is 900), so this is a defensive floor rather
/// than a policy — and it is a measured figure, not a guess.
const FALLBACK_ACCESS_TTL_SECS: u64 = 900;

/// Official Kimi Code refresh policy: one initial attempt plus two transient
/// retries, with one- and two-second backoff. Keep the count here so every
/// caller (401 recovery, proactive refresh, health checks) uses one policy.
const REFRESH_MAX_ATTEMPTS: u8 = 3;

// ---------------------------------------------------------------------------
// Host resolution
// ---------------------------------------------------------------------------

/// The auth host in force: `KIMI_CODE_OAUTH_HOST`, else `KIMI_OAUTH_HOST`, else
/// [`KIMI_OAUTH_HOST_DEFAULT`]. Read at call time rather than cached in a
/// `OnceLock` so a process can be reconfigured and so this stays testable.
/// A trailing `/` is trimmed: the paths below all start with one, and
/// `format!("{host}{path}")` would otherwise produce `//api/oauth/...`.
pub fn kimi_oauth_host() -> String {
    for key in KIMI_OAUTH_HOST_ENV {
        if let Ok(v) = std::env::var(key) {
            let v = v.trim().trim_end_matches('/');
            if !v.is_empty() {
                return v.to_owned();
            }
        }
    }
    KIMI_OAUTH_HOST_DEFAULT.to_owned()
}

// ---------------------------------------------------------------------------
// Device headers
// ---------------------------------------------------------------------------

/// Apply the caller-built `X-Msh-*` block plus the shared form/JSON headers.
///
/// The device block is opaque here on purpose: minting and persisting
/// `X-Msh-Device-Id` is a per-account concern that needs the credential store,
/// which lives in the root crate. Passing the built headers down keeps the
/// dependency direction intact while making the block impossible to omit.
fn form_request(
    url: &str,
    device_headers: &[(HeaderName, HeaderValue)],
    body: String,
) -> reqwest::RequestBuilder {
    let mut headers = HeaderMap::with_capacity(device_headers.len() + 2);
    for (name, value) in device_headers {
        headers.insert(name.clone(), value.clone());
    }
    headers.insert(
        reqwest::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(
        reqwest::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    http_client().post(url).headers(headers).body(body)
}

// ---------------------------------------------------------------------------
// Step 1 — device authorization
// ---------------------------------------------------------------------------

/// The device authorization response, as measured live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthorization {
    /// Opaque handle the client polls with. Not a credential, but not printed.
    pub device_code: String,
    /// Short code the user types at [`Self::verification_uri`].
    pub user_code: String,
    pub verification_uri: String,
    /// Verification URI with the user code pre-filled. Measured present; this is
    /// what the CLI shows so the operator does not have to retype the code.
    pub verification_uri_complete: Option<String>,
    /// Seconds until the device code is abandoned. Measured: 1800.
    pub expires_in: u64,
    /// Server-requested seconds between polls. Measured: 5.
    pub interval: u64,
}

impl DeviceAuthorization {
    /// The URL to show the operator: the pre-filled one when the server sent it.
    pub fn best_verification_uri(&self) -> &str {
        self.verification_uri_complete
            .as_deref()
            .unwrap_or(&self.verification_uri)
    }
}

/// Begin the device authorization grant against the configured auth host.
pub async fn start_device_authorization(
    device_headers: &[(HeaderName, HeaderValue)],
) -> Result<DeviceAuthorization> {
    start_device_authorization_at(&kimi_oauth_host(), device_headers).await
}

/// [`start_device_authorization`] against an explicit host.
///
/// Split out so the wire contract is pinnable against a stub endpoint without
/// mutating process environment variables, which would race across the test
/// harness's threads.
pub async fn start_device_authorization_at(
    host: &str,
    device_headers: &[(HeaderName, HeaderValue)],
) -> Result<DeviceAuthorization> {
    let url = format!("{host}{DEVICE_AUTHORIZATION_PATH}");
    let body = format!("client_id={}", urlencoding::encode(KIMI_OAUTH_CLIENT_ID));
    let resp = form_request(&url, device_headers, body)
        .send()
        .await
        .context("Kimi device authorization request failed")?;

    let status = resp.status();
    let text = bounded_response_text(resp, "Kimi device authorization response").await?;
    if !status.is_success() {
        bail!(
            "Kimi device authorization failed ({status}): {}",
            describe_oauth_error(&text)
        );
    }
    parse_device_authorization(&text)
}

/// Parse a device authorization body. Pure, so the required/optional split is
/// pinnable offline.
pub(crate) fn parse_device_authorization(text: &str) -> Result<DeviceAuthorization> {
    let v: serde_json::Value =
        serde_json::from_str(text).context("Kimi device authorization: invalid JSON")?;
    Ok(DeviceAuthorization {
        device_code: v["device_code"]
            .as_str()
            .context("Kimi device authorization: missing device_code")?
            .to_owned(),
        user_code: v["user_code"]
            .as_str()
            .context("Kimi device authorization: missing user_code")?
            .to_owned(),
        verification_uri: v["verification_uri"]
            .as_str()
            .context("Kimi device authorization: missing verification_uri")?
            .to_owned(),
        verification_uri_complete: v["verification_uri_complete"]
            .as_str()
            .map(ToOwned::to_owned),
        expires_in: v["expires_in"]
            .as_u64()
            .unwrap_or(DEFAULT_DEVICE_DEADLINE_SECS),
        interval: v["interval"].as_u64().unwrap_or(DEFAULT_POLL_INTERVAL_SECS),
    })
}

// ---------------------------------------------------------------------------
// Step 2 — polling
// ---------------------------------------------------------------------------

/// One classified poll outcome. Terminal failures are `Err` from the caller's
/// perspective, so this enum only carries the states that mean "keep going".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PollOutcome {
    /// `authorization_pending` — the user has not finished approving. Poll again
    /// at the current interval.
    Pending,
    /// `slow_down` — poll again, but widen the interval first (RFC 8628 §3.5).
    SlowDown,
    /// Approved; the token body is attached.
    Granted(serde_json::Value),
}

/// Classify a token-endpoint response for the device-code grant.
///
/// **Body first, status second, and only the body is load-bearing.** Measured
/// live: `authorization_pending` arrives on HTTP 400, not on a 2xx and not on a
/// distinctive status of its own, and the same 400 also carries `invalid_grant`
/// for a bad code. Inferring the state from the status would therefore either
/// treat pending as fatal or treat a dead code as pending. The four codes below
/// are the measured/documented RFC 8628 set for this provider; the status is
/// used only when there is no `error` field at all.
pub(crate) fn classify_poll(status: reqwest::StatusCode, text: &str) -> Result<PollOutcome> {
    let parsed: Option<serde_json::Value> = serde_json::from_str(text).ok();
    let error = parsed
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(serde_json::Value::as_str);

    if let Some(code) = error {
        return match code {
            "authorization_pending" => Ok(PollOutcome::Pending),
            "slow_down" => Ok(PollOutcome::SlowDown),
            "expired_token" => bail!(
                "Kimi device code expired before it was approved — run `throttle add-account \
                 --provider kimi` again"
            ),
            "access_denied" => bail!("Kimi authorization was denied in the browser"),
            // Anything else is terminal. `invalid_grant` (measured: what a stale
            // or malformed device code returns) lands here, and must not be
            // mistaken for pending or the CLI would poll a dead code until the
            // deadline.
            other => bail!(
                "Kimi device authorization failed ({status}): {other}{}",
                parsed
                    .as_ref()
                    .and_then(|v| v.get("error_description"))
                    .and_then(serde_json::Value::as_str)
                    .map(|d| format!(" — {d}"))
                    .unwrap_or_default()
            ),
        };
    }

    if !status.is_success() {
        bail!(
            "Kimi device poll failed ({status}): {}",
            describe_oauth_error(text)
        );
    }

    let body: serde_json::Value =
        parsed.context("Kimi device poll: 2xx with an unparseable body")?;
    if body
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        bail!("Kimi device poll: 2xx carried neither an access_token nor an error");
    }
    Ok(PollOutcome::Granted(body))
}

/// RFC 8628 §3.5: widen the polling interval, bounded so a permanently
/// `slow_down`-ing server cannot stretch the gap past the code's lifetime.
///
/// Pure and separately tested: the arithmetic is the whole of the backoff
/// policy, and testing it through real sleeps would be a timing test.
pub(crate) fn widen_interval(current: Duration, increment: Duration) -> Duration {
    current
        .saturating_add(increment)
        .min(Duration::from_secs(MAX_POLL_INTERVAL_SECS))
}

/// Polling cadence. Injectable so the `slow_down` path is exercisable without
/// real five-second sleeps.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PollCadence {
    pub(crate) interval: Duration,
    pub(crate) slow_down_increment: Duration,
    pub(crate) deadline: Duration,
}

impl PollCadence {
    /// Production cadence, taken from the server's own `interval` /
    /// `expires_in`.
    pub(crate) fn from_authorization(authz: &DeviceAuthorization) -> Self {
        Self {
            interval: Duration::from_secs(authz.interval.max(1)),
            slow_down_increment: Duration::from_secs(SLOW_DOWN_INCREMENT_SECS),
            deadline: Duration::from_secs(authz.expires_in.max(1)),
        }
    }
}

/// Poll the token endpoint until the device code is approved, denied, or dead.
///
/// Takes the whole [`DeviceAuthorization`] rather than a loose `device_code`: the
/// server's `interval` and `expires_in` travel with the code, and splitting them
/// would let a caller poll one code on another's cadence.
pub async fn poll_device_token(
    authz: &DeviceAuthorization,
    device_headers: &[(HeaderName, HeaderValue)],
) -> Result<serde_json::Value> {
    poll_device_token_at(
        &kimi_oauth_host(),
        &authz.device_code,
        PollCadence::from_authorization(authz),
        device_headers,
    )
    .await
}

/// [`poll_device_token`] against an explicit host and cadence.
pub(crate) async fn poll_device_token_at(
    host: &str,
    device_code: &str,
    cadence: PollCadence,
    device_headers: &[(HeaderName, HeaderValue)],
) -> Result<serde_json::Value> {
    let url = format!("{host}{TOKEN_PATH}");
    let body = format!(
        "client_id={}&device_code={}&grant_type={}",
        urlencoding::encode(KIMI_OAUTH_CLIENT_ID),
        urlencoding::encode(device_code),
        urlencoding::encode(DEVICE_CODE_GRANT),
    );
    let give_up_at = Instant::now() + cadence.deadline;
    let mut interval = cadence.interval;

    loop {
        tokio::time::sleep(interval).await;
        if Instant::now() > give_up_at {
            bail!(
                "Kimi device code expired after {}s without approval — run `throttle add-account \
                 --provider kimi` again",
                cadence.deadline.as_secs()
            );
        }

        let resp = form_request(&url, device_headers, body.clone())
            .send()
            .await
            .context("Kimi device token poll failed")?;
        let status = resp.status();
        let text = bounded_response_text(resp, "Kimi device token poll response").await?;

        match classify_poll(status, &text)? {
            PollOutcome::Pending => continue,
            PollOutcome::SlowDown => {
                interval = widen_interval(interval, cadence.slow_down_increment);
                continue;
            }
            PollOutcome::Granted(body) => return Ok(body),
        }
    }
}

// ---------------------------------------------------------------------------
// The full interactive flow
// ---------------------------------------------------------------------------

/// Run the Kimi device authorization flow for one account.
///
/// `device_id` is the account's **already-resolved** device identity: minted on
/// first attach and reused on re-auth, so a re-auth does not burn a fresh vendor
/// device slot. It is stamped onto the returned credential so the persisted
/// record and the id bound into the issued token's `device_id` claim agree.
pub async fn run_kimi_oauth_flow(
    device_id: &str,
    device_headers: &[(HeaderName, HeaderValue)],
) -> Result<OAuthCredential> {
    let authz = start_device_authorization(device_headers).await?;

    println!();
    println!("  Visit:  {}", authz.best_verification_uri());
    println!("  Code:   \x1b[1;33m{}\x1b[0m", authz.user_code);
    println!();
    println!("  Waiting for authorization...");
    open_browser(authz.best_verification_uri());

    let body = poll_device_token(&authz, device_headers).await?;
    build_kimi_credential(&body, device_id, now_ms())
}

/// Assemble a credential from a device-grant token body.
///
/// Pure so the derivation contract holds offline. Expiry prefers the access
/// token's own JWT `exp` (server-signed and therefore authoritative), then
/// `now + expires_in`, then the measured 900 s floor.
pub(crate) fn build_kimi_credential(
    body: &serde_json::Value,
    device_id: &str,
    now_ms: u64,
) -> Result<OAuthCredential> {
    let access_token = body["access_token"]
        .as_str()
        .context("Kimi token exchange: missing access_token")?
        .to_owned();
    let refresh_token = body["refresh_token"]
        .as_str()
        .context("Kimi token exchange: missing refresh_token")?
        .to_owned();
    let expires_at = expires_at_for(&access_token, body, now_ms);

    Ok(OAuthCredential {
        access_token,
        refresh_token,
        expires_at,
        email: None,
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: Some(device_id.to_owned()),
    })
}

// ---------------------------------------------------------------------------
// Step 3 — refresh
// ---------------------------------------------------------------------------

/// Classified Kimi refresh failure. The daemon retries only the transient
/// classes the official client retries: transport failures, HTTP 429, and 5xx.
/// Authentication/authorization failures (including `invalid_grant`) and
/// malformed success bodies are terminal.
#[derive(Debug)]
pub struct KimiRefreshError {
    transient: bool,
    oauth_error_code: Option<String>,
    detail: String,
}

impl KimiRefreshError {
    fn transient(detail: impl Into<String>) -> Self {
        Self {
            transient: true,
            oauth_error_code: None,
            detail: detail.into(),
        }
    }

    fn terminal(detail: impl Into<String>) -> Self {
        Self {
            transient: false,
            oauth_error_code: None,
            detail: detail.into(),
        }
    }

    fn provider(
        transient: bool,
        oauth_error_code: Option<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            transient,
            oauth_error_code,
            detail: detail.into(),
        }
    }

    pub fn is_transient(&self) -> bool {
        self.transient
    }

    pub fn oauth_error_code(&self) -> Option<&str> {
        self.oauth_error_code.as_deref()
    }
}

impl std::fmt::Display for KimiRefreshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for KimiRefreshError {}

/// Inspect an anyhow refresh error without parsing its rendered prose.
pub fn kimi_refresh_error_is_transient(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<KimiRefreshError>()
        .is_some_and(KimiRefreshError::is_transient)
}

/// True only when the provider's typed OAuth `error` field is
/// `invalid_grant`. Operator-facing prose is deliberately not parsed: a
/// different code may mention those words in its description.
pub fn kimi_refresh_error_is_invalid_grant(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<KimiRefreshError>()
        .and_then(KimiRefreshError::oauth_error_code)
        == Some("invalid_grant")
}

/// Refresh a Kimi access token against the configured auth host.
pub async fn refresh_kimi_token(
    cred: &OAuthCredential,
    device_headers: &[(HeaderName, HeaderValue)],
) -> Result<OAuthCredential> {
    refresh_kimi_token_with_retry_at(
        cred,
        &format!("{}{TOKEN_PATH}", kimi_oauth_host()),
        device_headers,
        tokio::time::sleep,
    )
    .await
}

/// One Kimi refresh attempt against an explicit token URL.
///
/// The public explicit-URL seam deliberately performs one request so protocol
/// tests and callers that own a wider retry policy can observe one terminal.
/// Production [`refresh_kimi_token`] wraps it in the vendor's exact three-attempt
/// transient policy.
pub async fn refresh_kimi_token_at(
    cred: &OAuthCredential,
    token_url: &str,
    device_headers: &[(HeaderName, HeaderValue)],
) -> Result<OAuthCredential> {
    let body = format!(
        "client_id={}&grant_type=refresh_token&refresh_token={}",
        urlencoding::encode(KIMI_OAUTH_CLIENT_ID),
        urlencoding::encode(&cred.refresh_token),
    );
    let resp = form_request(token_url, device_headers, body)
        .send()
        .await
        .map_err(|error| {
            KimiRefreshError::transient(format!("Kimi token refresh request failed: {error}"))
        })?;

    let status = resp.status();
    let text = bounded_response_text(resp, "Kimi token refresh response")
        .await
        .map_err(|error| {
            KimiRefreshError::transient(format!("Kimi token refresh: unreadable body: {error}"))
        })?;
    if !status.is_success() {
        // Preserve the provider's `error` code both as typed recovery
        // authority and in the operator-facing message. Measured live,
        // `invalid_grant` is what Kimi returns for a dead refresh token.
        let oauth_error_code = parse_oauth_error_code(&text);
        let detail = format!(
            "Kimi token refresh failed ({status}): {}",
            describe_oauth_error(&text)
        );
        let transient =
            status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
        let error = KimiRefreshError::provider(transient, oauth_error_code, detail);
        return Err(error.into());
    }

    let body: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
        KimiRefreshError::terminal(format!("Kimi token refresh: invalid JSON: {error}"))
    })?;
    build_refreshed_kimi(&body, cred, now_ms())
        .map_err(|error| KimiRefreshError::terminal(format!("{error:#}")).into())
}

async fn refresh_kimi_token_with_retry_at<S, SleepFuture>(
    cred: &OAuthCredential,
    token_url: &str,
    device_headers: &[(HeaderName, HeaderValue)],
    mut sleep: S,
) -> Result<OAuthCredential>
where
    S: FnMut(Duration) -> SleepFuture,
    SleepFuture: std::future::Future<Output = ()>,
{
    let mut attempt = 1u8;
    loop {
        match refresh_kimi_token_at(cred, token_url, device_headers).await {
            Ok(fresh) => return Ok(fresh),
            Err(error)
                if attempt < REFRESH_MAX_ATTEMPTS && kimi_refresh_error_is_transient(&error) =>
            {
                let backoff = Duration::from_secs(u64::from(attempt));
                sleep(backoff).await;
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Assemble a refreshed Kimi credential.
///
/// Pure so the rotation contract holds offline. `access_token` is required; the
/// refresh token rotates with fallback to the prior value.
///
/// **`kimi_device_id` is carried forward, never cleared.** The sibling
/// Anthropic/OpenAI builders deliberately clear fields they do not own, and
/// copying that habit here would re-mint the device identity on every refresh —
/// roughly 96 fresh vendor device slots per account per day at the measured
/// 900-second TTL, against a vendor that unbinds idle devices. This is the one
/// field in the struct that must survive rotation unchanged.
pub(crate) fn build_refreshed_kimi(
    body: &serde_json::Value,
    cred: &OAuthCredential,
    now_ms: u64,
) -> Result<OAuthCredential> {
    let access_token = body["access_token"]
        .as_str()
        .context("Kimi token refresh: missing access_token")?
        .to_owned();
    let expires_at = expires_at_for(&access_token, body, now_ms);

    Ok(OAuthCredential {
        access_token,
        refresh_token: body["refresh_token"]
            .as_str()
            .unwrap_or(&cred.refresh_token)
            .to_owned(),
        expires_at,
        email: cred.email.clone(),
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: cred.kimi_device_id.clone(),
    })
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Absolute expiry in Unix ms for a freshly issued access token.
fn expires_at_for(access_token: &str, body: &serde_json::Value, now_ms: u64) -> u64 {
    jwt_exp_ms(access_token).unwrap_or_else(|| {
        let ttl = body["expires_in"]
            .as_u64()
            .unwrap_or(FALLBACK_ACCESS_TTL_SECS);
        now_ms.saturating_add(ttl.saturating_mul(1_000))
    })
}

fn parse_oauth_error_code(text: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()?
        .get("error")?
        .as_str()
        .map(str::to_owned)
}

/// Render an OAuth error body for an operator-facing message, keeping the
/// machine-readable `error` code in the output.
///
/// [`super::parse_error_body`] returns *either* `error` or `error_description`;
/// Kimi sends both and the pair is what makes a failure diagnosable, so this
/// keeps the code and appends the prose. Recovery uses the separate typed field;
/// rendering remains diagnostic rather than control authority.
fn describe_oauth_error(text: &str) -> String {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        // Not JSON at all (an edge/HTML error page, say). Surface a bounded
        // prefix rather than a whole page, but never an empty string.
        let trimmed = text.trim();
        return if trimmed.is_empty() {
            "empty response body".to_owned()
        } else {
            trimmed.chars().take(200).collect()
        };
    };
    let code = v.get("error").and_then(serde_json::Value::as_str);
    let desc = v
        .get("error_description")
        .and_then(serde_json::Value::as_str);
    match (code, desc) {
        (Some(c), Some(d)) => format!("{c} — {d}"),
        (Some(c), None) => c.to_owned(),
        (None, Some(d)) => d.to_owned(),
        (None, None) => "unknown error".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // -----------------------------------------------------------------------
    // Fixtures
    //
    // The error bodies below are the REAL ones, captured live from
    // auth.kimi.com on 2026-07-29 (see the module doc). No token appears in
    // this file: the device-grant success bodies use obviously-synthetic
    // placeholder strings, which is safe precisely because nothing here asserts
    // on token *content*.
    // -----------------------------------------------------------------------

    /// Measured: an un-approved device code, HTTP 400.
    const PENDING_BODY: &str =
        r#"{"error":"authorization_pending","error_description":"Authorization is pending"}"#;
    /// Measured: a bogus device code or a dead refresh token, HTTP 400.
    const INVALID_GRANT_BODY: &str = r#"{"error":"invalid_grant","error_description":"The provided authorization grant is invalid"}"#;
    /// Measured shape of the live device authorization response, with the two
    /// opaque handles replaced by placeholders.
    const AUTHZ_BODY: &str = r#"{"device_code":"stub-device-code","user_code":"ABCD-1234",
        "verification_uri":"https://www.kimi.com/code/authorize_device",
        "verification_uri_complete":"https://www.kimi.com/code/authorize_device?user_code=ABCD-1234",
        "expires_in":1800,"interval":5}"#;

    fn device_headers() -> Vec<(HeaderName, HeaderValue)> {
        vec![
            (
                HeaderName::from_static("x-msh-platform"),
                HeaderValue::from_static("throttle"),
            ),
            (
                HeaderName::from_static("x-msh-device-id"),
                HeaderValue::from_static("dev-under-test"),
            ),
        ]
    }

    fn cred() -> OAuthCredential {
        OAuthCredential {
            access_token: "old-acc".to_owned(),
            refresh_token: "old ref/needs+encoding".to_owned(),
            expires_at: 0,
            email: Some("carried@example.com".to_owned()),
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: Some("2a1f0c4e-0000-4000-8000-00000000abcd".to_owned()),
        }
    }

    /// A scripted HTTP endpoint. Serves `replies` in order (the last reply
    /// repeats), records every raw request and the instant it arrived, and
    /// returns its base URL.
    async fn stub_auth_host(
        replies: Vec<(&'static str, &'static str)>,
        log: Arc<Mutex<Vec<(String, Instant)>>>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut n = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut data = Vec::new();
                loop {
                    let mut tmp = [0u8; 1024];
                    let read = sock.read(&mut tmp).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    data.extend_from_slice(&tmp[..read]);
                    let s = String::from_utf8_lossy(&data);
                    if let Some(end) = s.find("\r\n\r\n") {
                        let len = s[..end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if data.len() >= end + 4 + len {
                            break;
                        }
                    }
                }
                log.lock()
                    .unwrap()
                    .push((String::from_utf8_lossy(&data).into_owned(), Instant::now()));
                let (status, body) = replies[n.min(replies.len() - 1)];
                n += 1;
                let resp = format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        format!("http://{addr}")
    }

    fn fast_cadence() -> PollCadence {
        PollCadence {
            interval: Duration::from_millis(10),
            slow_down_increment: Duration::from_millis(60),
            deadline: Duration::from_secs(30),
        }
    }

    // -----------------------------------------------------------------------
    // Host resolution
    // -----------------------------------------------------------------------

    #[test]
    fn kimi_oauth_host_defaults_and_paths_compose_without_a_double_slash() {
        // Both override names are honoured, in a documented precedence, and a
        // trailing slash is trimmed so `{host}{path}` cannot yield `//api/...`.
        // Env vars are process-global, so this test asserts the *pure* half of
        // the contract (path composition + trimming) and leaves the env read to
        // the `_at` seams every other test uses.
        assert_eq!(kimi_oauth_host_from(&[None, None]), KIMI_OAUTH_HOST_DEFAULT);
        assert_eq!(
            kimi_oauth_host_from(&[Some("https://a.example/"), Some("https://b.example")]),
            "https://a.example",
            "KIMI_CODE_OAUTH_HOST wins and its trailing slash is trimmed"
        );
        assert_eq!(
            kimi_oauth_host_from(&[None, Some("https://b.example")]),
            "https://b.example",
            "KIMI_OAUTH_HOST is the fallback spelling"
        );
        assert_eq!(
            kimi_oauth_host_from(&[Some("   "), Some("https://b.example")]),
            "https://b.example",
            "a blank override is not an override"
        );
        assert_eq!(
            format!("{}{TOKEN_PATH}", kimi_oauth_host_from(&[None, None])),
            "https://auth.kimi.com/api/oauth/token"
        );
        assert_eq!(
            format!(
                "{}{DEVICE_AUTHORIZATION_PATH}",
                kimi_oauth_host_from(&[Some("https://auth.kimi.com/")])
            ),
            "https://auth.kimi.com/api/oauth/device_authorization"
        );
    }

    /// The pure core of [`kimi_oauth_host`], with the env read lifted out.
    fn kimi_oauth_host_from(values: &[Option<&str>]) -> String {
        for v in values.iter().flatten() {
            let v = v.trim().trim_end_matches('/');
            if !v.is_empty() {
                return v.to_owned();
            }
        }
        KIMI_OAUTH_HOST_DEFAULT.to_owned()
    }

    // -----------------------------------------------------------------------
    // Step 1
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn kimi_device_authorization_posts_form_body_with_device_headers() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let host = stub_auth_host(vec![("200 OK", AUTHZ_BODY)], log.clone()).await;

        let authz = start_device_authorization_at(&host, &device_headers())
            .await
            .unwrap();
        assert_eq!(authz.device_code, "stub-device-code");
        assert_eq!(authz.user_code, "ABCD-1234");
        assert_eq!(authz.expires_in, 1800);
        assert_eq!(authz.interval, 5);
        assert_eq!(
            authz.best_verification_uri(),
            "https://www.kimi.com/code/authorize_device?user_code=ABCD-1234",
            "the pre-filled URI is preferred when the server sends one"
        );

        let (req, _) = log.lock().unwrap()[0].clone();
        let low = req.to_ascii_lowercase();
        assert!(low.contains(&format!("post {DEVICE_AUTHORIZATION_PATH} http/1.1")));
        assert!(low.contains("content-type: application/x-www-form-urlencoded"));
        assert!(low.contains("accept: application/json"));
        assert!(req.contains(&format!("client_id={KIMI_OAUTH_CLIENT_ID}")));
        // The device block rides the OAuth call too — the vendor applies
        // createKimiDeviceHeaders to the token endpoints, not just to the API.
        assert!(low.contains("x-msh-platform: throttle"), "got: {req}");
        assert!(
            low.contains("x-msh-device-id: dev-under-test"),
            "got: {req}"
        );
    }

    #[test]
    fn kimi_device_authorization_falls_back_only_for_optional_fields() {
        // Required fields are required.
        for missing in ["device_code", "user_code", "verification_uri"] {
            let mut v: serde_json::Value = serde_json::from_str(AUTHZ_BODY).unwrap();
            v.as_object_mut().unwrap().remove(missing);
            let err = parse_device_authorization(&v.to_string()).unwrap_err();
            assert!(
                err.to_string().contains(missing),
                "{missing} must be required, got: {err}"
            );
        }
        // Optional ones fall back to the measured defaults.
        let minimal = r#"{"device_code":"d","user_code":"u",
            "verification_uri":"https://v.example"}"#;
        let a = parse_device_authorization(minimal).unwrap();
        assert_eq!(a.verification_uri_complete, None);
        assert_eq!(a.best_verification_uri(), "https://v.example");
        assert_eq!(a.interval, DEFAULT_POLL_INTERVAL_SECS);
        assert_eq!(a.expires_in, DEFAULT_DEVICE_DEADLINE_SECS);
    }

    // -----------------------------------------------------------------------
    // Step 2 — the classifier, against the REAL captured bodies
    // -----------------------------------------------------------------------

    #[test]
    fn kimi_poll_classifier_reads_the_body_not_the_status() {
        use reqwest::StatusCode;
        // Measured: pending arrives on 400, so a status-driven classifier would
        // call it fatal.
        assert_eq!(
            classify_poll(StatusCode::BAD_REQUEST, PENDING_BODY).unwrap(),
            PollOutcome::Pending
        );
        // And the SAME 400 carries invalid_grant, so a status-driven classifier
        // would call a dead code pending and poll it until the deadline.
        let err = classify_poll(StatusCode::BAD_REQUEST, INVALID_GRANT_BODY).unwrap_err();
        assert!(
            err.to_string().contains("invalid_grant"),
            "the machine-readable code must survive into the message: {err}"
        );

        assert_eq!(
            classify_poll(StatusCode::BAD_REQUEST, r#"{"error":"slow_down"}"#).unwrap(),
            PollOutcome::SlowDown
        );

        // Terminal codes.
        for (code, needle) in [
            ("expired_token", "expired"),
            ("access_denied", "denied"),
            ("unsupported_grant_type", "unsupported_grant_type"),
        ] {
            let body = format!(r#"{{"error":"{code}"}}"#);
            let err = classify_poll(StatusCode::BAD_REQUEST, &body).unwrap_err();
            assert!(
                err.to_string().to_ascii_lowercase().contains(needle),
                "{code} must be terminal and named: {err}"
            );
        }

        // Success.
        let granted = classify_poll(
            StatusCode::OK,
            r#"{"access_token":"at","refresh_token":"rt","expires_in":900}"#,
        )
        .unwrap();
        assert!(matches!(granted, PollOutcome::Granted(_)));

        // A 2xx with neither token nor error is a protocol violation, not
        // success — otherwise `build_kimi_credential` would be the thing that
        // reports it, one layer too late.
        assert!(classify_poll(StatusCode::OK, r#"{"ok":true}"#).is_err());
        // A non-2xx with no `error` field still fails, using the status.
        let err = classify_poll(StatusCode::BAD_GATEWAY, "<html>edge</html>").unwrap_err();
        assert!(err.to_string().contains("502"), "got: {err}");
    }

    #[test]
    fn kimi_slow_down_widens_the_interval_and_is_bounded() {
        let five = Duration::from_secs(SLOW_DOWN_INCREMENT_SECS);
        assert_eq!(
            widen_interval(Duration::from_secs(5), five),
            Duration::from_secs(10)
        );
        assert_eq!(
            widen_interval(Duration::from_secs(10), five),
            Duration::from_secs(15)
        );
        // Bounded: repeated slow_down cannot stretch the gap without limit.
        let mut d = Duration::from_secs(5);
        for _ in 0..100 {
            d = widen_interval(d, five);
        }
        assert_eq!(d, Duration::from_secs(MAX_POLL_INTERVAL_SECS));
        // Saturating, not panicking, on an absurd increment.
        assert_eq!(
            widen_interval(Duration::from_secs(1), Duration::MAX),
            Duration::from_secs(MAX_POLL_INTERVAL_SECS)
        );
    }

    // -----------------------------------------------------------------------
    // Step 2 — the flow end to end against the stub
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn kimi_device_flow_polls_through_pending_to_success() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let host = stub_auth_host(
            vec![
                ("400 Bad Request", PENDING_BODY),
                ("400 Bad Request", PENDING_BODY),
                (
                    "200 OK",
                    r#"{"access_token":"got-acc","refresh_token":"got-ref","expires_in":900}"#,
                ),
            ],
            log.clone(),
        )
        .await;

        let body = poll_device_token_at(&host, "stub-device-code", fast_cadence(), &[])
            .await
            .unwrap();
        assert_eq!(body["access_token"], "got-acc");

        let reqs = log.lock().unwrap().clone();
        assert_eq!(reqs.len(), 3, "pending must not be treated as terminal");
        for (req, _) in &reqs {
            assert!(req.contains(&format!(
                "grant_type={}",
                urlencoding::encode(DEVICE_CODE_GRANT)
            )));
            assert!(req.contains("device_code=stub-device-code"));
            assert!(req.contains(&format!("client_id={KIMI_OAUTH_CLIENT_ID}")));
        }
    }

    #[tokio::test]
    async fn kimi_slow_down_backs_off_before_the_next_poll() {
        // interval 10ms, increment 60ms. Poll 1 -> slow_down; polls 2 and 3
        // pending; poll 4 succeeds. The gap AFTER the slow_down must reflect the
        // widened interval; tokio never sleeps less than asked, so a `>=`
        // assertion on the increment is a real constraint and not a race.
        let log = Arc::new(Mutex::new(Vec::new()));
        let host = stub_auth_host(
            vec![
                ("400 Bad Request", r#"{"error":"slow_down"}"#),
                ("400 Bad Request", PENDING_BODY),
                (
                    "200 OK",
                    r#"{"access_token":"a","refresh_token":"r","expires_in":900}"#,
                ),
            ],
            log.clone(),
        )
        .await;

        poll_device_token_at(&host, "dc", fast_cadence(), &[])
            .await
            .expect("slow_down must not be terminal");

        let reqs = log.lock().unwrap().clone();
        assert_eq!(reqs.len(), 3);
        let gap_after_slow_down = reqs[2].1.duration_since(reqs[1].1);
        assert!(
            gap_after_slow_down >= Duration::from_millis(60),
            "after slow_down the client must wait at least the widened interval, waited {gap_after_slow_down:?}"
        );
    }

    #[tokio::test]
    async fn kimi_expired_token_and_access_denied_are_terminal() {
        for (body, needle) in [
            (r#"{"error":"expired_token"}"#, "expired"),
            (r#"{"error":"access_denied"}"#, "denied"),
        ] {
            let log = Arc::new(Mutex::new(Vec::new()));
            // The stub would keep answering forever; a terminal classification
            // must stop after exactly one poll.
            let host = stub_auth_host(vec![("400 Bad Request", body)], log.clone()).await;
            let err = poll_device_token_at(&host, "dc", fast_cadence(), &[])
                .await
                .expect_err("must be terminal");
            assert!(
                err.to_string().to_ascii_lowercase().contains(needle),
                "got: {err}"
            );
            assert_eq!(
                log.lock().unwrap().len(),
                1,
                "a terminal error must not be retried"
            );
        }
    }

    #[tokio::test]
    async fn kimi_device_flow_gives_up_at_the_deadline() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let host = stub_auth_host(vec![("400 Bad Request", PENDING_BODY)], log.clone()).await;
        let cadence = PollCadence {
            interval: Duration::from_millis(5),
            slow_down_increment: Duration::from_millis(5),
            deadline: Duration::from_millis(30),
        };
        let err = poll_device_token_at(&host, "dc", cadence, &[])
            .await
            .expect_err("an unapproved code must eventually be abandoned");
        assert!(err.to_string().contains("expired"), "got: {err}");
    }

    // -----------------------------------------------------------------------
    // Credential assembly
    // -----------------------------------------------------------------------

    #[test]
    fn kimi_credential_carries_the_device_id_and_derives_expiry() {
        let body: serde_json::Value = serde_json::from_str(
            r#"{"access_token":"opaque","refresh_token":"rt","expires_in":900}"#,
        )
        .unwrap();
        let out = build_kimi_credential(&body, "dev-42", 1_000_000).unwrap();
        assert_eq!(out.kimi_device_id.as_deref(), Some("dev-42"));
        assert_eq!(out.refresh_token, "rt");
        // Non-JWT access token → now + expires_in.
        assert_eq!(out.expires_at, 1_000_000 + 900 * 1_000);
        // Kimi owns none of the Codex-specific fields.
        assert_eq!(out.id_token, None);
        assert_eq!(out.chatgpt_account_id, None);
        assert!(!out.chatgpt_account_is_fedramp);

        // A body with no expires_in falls back to the measured 900s rather than
        // to zero (which would make the credential instantly, permanently due).
        let no_ttl: serde_json::Value =
            serde_json::from_str(r#"{"access_token":"a","refresh_token":"r"}"#).unwrap();
        assert_eq!(
            build_kimi_credential(&no_ttl, "d", 0).unwrap().expires_at,
            FALLBACK_ACCESS_TTL_SECS * 1_000
        );

        // Both tokens are required: a partial grant must not be persisted as if
        // it were usable.
        for missing in ["access_token", "refresh_token"] {
            let mut v = body.clone();
            v.as_object_mut().unwrap().remove(missing);
            assert!(
                build_kimi_credential(&v, "d", 0).is_err(),
                "{missing} must be required"
            );
        }
    }

    #[test]
    fn kimi_refresh_builder_carries_the_device_id_forward() {
        // The defect this pins: both sibling builders CLEAR the fields they do
        // not own (`build_refreshed_anthropic` sets id_token: None,
        // `build_refreshed_openai` sets kimi_device_id: None). Doing that here
        // would re-mint the device identity on every refresh — ~96 fresh vendor
        // device slots per account per day at Kimi's measured 900s TTL.
        let before = cred();
        let body: serde_json::Value =
            serde_json::from_str(r#"{"access_token":"new-acc","expires_in":900}"#).unwrap();
        let after = build_refreshed_kimi(&body, &before, 5_000).unwrap();

        assert_eq!(
            after.kimi_device_id, before.kimi_device_id,
            "the device id must survive rotation unchanged"
        );
        assert_eq!(after.access_token, "new-acc");
        assert_eq!(
            after.refresh_token, before.refresh_token,
            "an omitted refresh_token falls back to the prior value"
        );
        assert_eq!(after.email, before.email, "email is carried");
        assert_eq!(after.expires_at, 5_000 + 900 * 1_000);

        // A rotated refresh token is adopted.
        let rotated: serde_json::Value =
            serde_json::from_str(r#"{"access_token":"a","refresh_token":"rotated"}"#).unwrap();
        let out = build_refreshed_kimi(&rotated, &before, 0).unwrap();
        assert_eq!(out.refresh_token, "rotated");
        assert_eq!(out.kimi_device_id, before.kimi_device_id);

        // Missing access_token is an error, not a silently empty credential.
        assert!(build_refreshed_kimi(&serde_json::json!({}), &before, 0).is_err());
    }

    // -----------------------------------------------------------------------
    // Step 3 — refresh over the wire
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn kimi_refresh_posts_form_body_with_device_headers_and_rotates() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let host = stub_auth_host(
            vec![(
                "200 OK",
                r#"{"access_token":"new-acc","refresh_token":"new-ref","expires_in":900}"#,
            )],
            log.clone(),
        )
        .await;

        let before = cred();
        let out = refresh_kimi_token_at(&before, &format!("{host}{TOKEN_PATH}"), &device_headers())
            .await
            .unwrap();
        assert_eq!(out.access_token, "new-acc");
        assert_eq!(out.refresh_token, "new-ref");
        assert_eq!(
            out.kimi_device_id, before.kimi_device_id,
            "refresh over the wire must also preserve the device id"
        );

        let (req, _) = log.lock().unwrap()[0].clone();
        let low = req.to_ascii_lowercase();
        assert!(low.contains(&format!("post {TOKEN_PATH} http/1.1")));
        assert!(low.contains("content-type: application/x-www-form-urlencoded"));
        assert!(low.contains("accept: application/json"));
        assert!(req.contains("grant_type=refresh_token"));
        assert!(
            req.contains("refresh_token=old%20ref%2Fneeds%2Bencoding"),
            "the refresh token must be url-encoded in the form body: {req}"
        );
        assert!(req.contains(&format!("client_id={KIMI_OAUTH_CLIENT_ID}")));
        assert!(low.contains("x-msh-platform: throttle"), "got: {req}");
        assert!(
            low.contains("x-msh-device-id: dev-under-test"),
            "got: {req}"
        );
    }

    #[tokio::test]
    async fn kimi_refresh_surfaces_invalid_grant_verbatim() {
        // `recovery_watcher` decides "revoked, quarantine" from the typed OAuth
        // code. The same code remains in operator-facing prose for diagnosis,
        // but prose is not control authority.
        let log = Arc::new(Mutex::new(Vec::new()));
        let host = stub_auth_host(vec![("400 Bad Request", INVALID_GRANT_BODY)], log.clone()).await;
        let err = refresh_kimi_token_at(&cred(), &format!("{host}{TOKEN_PATH}"), &[])
            .await
            .expect_err("a dead refresh token must not yield a credential");
        let msg = err.to_string();
        assert!(msg.contains("invalid_grant"), "got: {msg}");
        assert!(
            msg.contains("The provided authorization grant is invalid"),
            "the operator-facing description is kept too: {msg}"
        );
        assert!(
            kimi_refresh_error_is_invalid_grant(&err),
            "the machine code, not rendered prose, drives quarantine"
        );

        let prose_log = Arc::new(Mutex::new(Vec::new()));
        let prose_host = stub_auth_host(
            vec![(
                "400 Bad Request",
                r#"{"error":"access_denied","error_description":"invalid_grant appears only in prose"}"#,
            )],
            prose_log,
        )
        .await;
        let prose_error = refresh_kimi_token_at(&cred(), &format!("{prose_host}{TOKEN_PATH}"), &[])
            .await
            .expect_err("access_denied is terminal");
        assert!(
            prose_error.to_string().contains("invalid_grant"),
            "the negative control must fool a substring classifier"
        );
        assert!(
            !kimi_refresh_error_is_invalid_grant(&prose_error),
            "description text cannot impersonate the typed provider code"
        );
    }

    #[tokio::test]
    async fn kimi_refresh_retries_exactly_three_transient_attempts_and_never_retries_terminal() {
        fn no_wait(
            delays: Arc<Mutex<Vec<Duration>>>,
        ) -> impl FnMut(Duration) -> std::future::Ready<()> {
            move |delay| {
                delays.lock().unwrap().push(delay);
                std::future::ready(())
            }
        }

        let success_log = Arc::new(Mutex::new(Vec::new()));
        let success_host = stub_auth_host(
            vec![
                ("500 Internal Server Error", r#"{"error":"edge"}"#),
                ("429 Too Many Requests", r#"{"error":"busy"}"#),
                (
                    "200 OK",
                    r#"{"access_token":"after-retry","refresh_token":"rotated","expires_in":900}"#,
                ),
            ],
            success_log.clone(),
        )
        .await;
        let success_delays = Arc::new(Mutex::new(Vec::new()));
        let refreshed = refresh_kimi_token_with_retry_at(
            &cred(),
            &format!("{success_host}{TOKEN_PATH}"),
            &device_headers(),
            no_wait(success_delays.clone()),
        )
        .await
        .unwrap();
        assert_eq!(refreshed.access_token, "after-retry");
        assert_eq!(success_log.lock().unwrap().len(), 3);
        assert_eq!(
            *success_delays.lock().unwrap(),
            [Duration::from_secs(1), Duration::from_secs(2)]
        );

        let exhausted_log = Arc::new(Mutex::new(Vec::new()));
        let exhausted_host = stub_auth_host(
            vec![("503 Service Unavailable", r#"{"error":"edge"}"#)],
            exhausted_log.clone(),
        )
        .await;
        let exhausted_delays = Arc::new(Mutex::new(Vec::new()));
        let error = refresh_kimi_token_with_retry_at(
            &cred(),
            &format!("{exhausted_host}{TOKEN_PATH}"),
            &[],
            no_wait(exhausted_delays.clone()),
        )
        .await
        .expect_err("three transient failures must return the last failure");
        assert!(kimi_refresh_error_is_transient(&error));
        assert_eq!(exhausted_log.lock().unwrap().len(), 3);
        assert_eq!(
            *exhausted_delays.lock().unwrap(),
            [Duration::from_secs(1), Duration::from_secs(2)]
        );

        let terminal_log = Arc::new(Mutex::new(Vec::new()));
        let terminal_host = stub_auth_host(
            vec![("400 Bad Request", INVALID_GRANT_BODY)],
            terminal_log.clone(),
        )
        .await;
        let terminal_delays = Arc::new(Mutex::new(Vec::new()));
        let error = refresh_kimi_token_with_retry_at(
            &cred(),
            &format!("{terminal_host}{TOKEN_PATH}"),
            &[],
            no_wait(terminal_delays.clone()),
        )
        .await
        .expect_err("invalid_grant is terminal");
        assert!(!kimi_refresh_error_is_transient(&error));
        assert!(kimi_refresh_error_is_invalid_grant(&error));
        assert_eq!(terminal_log.lock().unwrap().len(), 1);
        assert!(terminal_delays.lock().unwrap().is_empty());
    }

    #[test]
    fn kimi_error_rendering_keeps_the_code_and_survives_non_json() {
        assert_eq!(
            describe_oauth_error(INVALID_GRANT_BODY),
            "invalid_grant — The provided authorization grant is invalid"
        );
        assert_eq!(
            describe_oauth_error(r#"{"error":"slow_down"}"#),
            "slow_down"
        );
        assert_eq!(
            describe_oauth_error(r#"{"error_description":"only prose"}"#),
            "only prose"
        );
        assert_eq!(describe_oauth_error("{}"), "unknown error");
        assert_eq!(describe_oauth_error("   "), "empty response body");
        // A Cloudflare-style HTML page is truncated, never dropped and never
        // allowed to flood a log line.
        let html = "x".repeat(5_000);
        assert_eq!(describe_oauth_error(&html).len(), 200);
    }
}
