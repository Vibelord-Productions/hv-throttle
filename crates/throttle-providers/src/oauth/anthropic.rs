//! Anthropic (claude.ai) OAuth: PKCE authorization-code login with a
//! paste-back `CODE#STATE` step, JSON code exchange, JSON refresh with the
//! Claude Code client scopes and refresh-token rotation, revocation, and
//! account-email lookup.

use std::io::BufRead as _;

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use super::pkce::{generate_pkce, random_state};
use super::{
    bounded_response_bytes, bounded_response_json, bounded_response_text,
    checked_credential_expiry_ms, http_client, now_ms, open_browser, parse_error_body,
    OAuthCredential,
};

pub const OAUTH_CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
pub const OAUTH_AUTHORIZE_URL: &str = "https://claude.ai/oauth/authorize";
pub const OAUTH_TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
pub const OAUTH_REDIRECT_URI: &str = "https://platform.claude.com/oauth/code/callback";
pub const OAUTH_REVOKE_URL: &str = "https://platform.claude.com/v1/oauth/revoke";
pub const OAUTH_PROFILE_URL: &str = "https://api.anthropic.com/api/oauth/profile";

/// Anthropic's stable machine code for an OAuth credential whose organization
/// is not currently permitted to use inference. This is an authorization /
/// entitlement result, not an authentication failure and not quota exhaustion.
pub const OAUTH_NOT_ALLOWED_FOR_ORGANIZATION: &str = "oauth_not_allowed_for_organization";

/// Space-separated scopes requested for a Claude Code OAuth session.
const OAUTH_SCOPE: &str =
    "user:inference user:profile user:file_upload user:mcp_servers user:sessions:claude_code";

/// The scopes Claude Code 2.1.310 names on every subscription refresh,
/// excluding `user:plugins` (BEY-7182). SOURCE-OBSERVED in the reconstructed
/// client: its refresh body is JSON `{grant_type, refresh_token, client_id,
/// scope}` and `scope` is these five plus [`OAUTH_PLUGINS_SCOPE`]. They are
/// also exactly the scopes Throttle's own login requests (`OAUTH_SCOPE`).
pub const OAUTH_REFRESH_BASE_SCOPES: [&str; 5] = [
    "user:profile",
    "user:inference",
    "user:sessions:claude_code",
    "user:mcp_servers",
    "user:file_upload",
];

/// The plugins scope the client adds to every refresh. RFC 6749 section 6
/// forbids a refresh from widening the original grant, so a credential whose
/// grant lacks it is refused; how the provider words that refusal is
/// unobserved (no captured reply), so any client-error answer to the scoped
/// attempt repeats the refresh once without a `scope` parameter, which the
/// same section defines as the original grant. `user:plugins` is therefore
/// kept exactly where the credential already holds it.
pub const OAUTH_PLUGINS_SCOPE: &str = "user:plugins";

/// The space-separated `scope` value of the first refresh attempt.
pub fn refresh_scope_request() -> String {
    let mut scopes: Vec<&str> = OAUTH_REFRESH_BASE_SCOPES.to_vec();
    scopes.push(OAUTH_PLUGINS_SCOPE);
    scopes.join(" ")
}

const ANTHROPIC_VERSION: &str = "2023-06-01";
const ROLES_URL: &str = "https://api.anthropic.com/api/oauth/claude_cli/roles";

/// Redacted, machine-readable evidence from an Anthropic API error envelope.
/// Only provider-owned classification strings are retained; the raw body and
/// human message are deliberately excluded because they may contain account
/// or organization data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnthropicErrorEvidence {
    pub error_code: Option<String>,
    pub error_type: Option<String>,
}

impl AnthropicErrorEvidence {
    pub fn organization_oauth_blocked(&self) -> bool {
        self.error_code.as_deref() == Some(OAUTH_NOT_ALLOWED_FOR_ORGANIZATION)
    }

    /// Consume one provider error response through the shared OAuth byte bound
    /// before retaining only the typed, redacted classification fields.
    pub async fn from_bounded_response(response: reqwest::Response, context: &str) -> Result<Self> {
        let body = bounded_response_bytes(response, context).await?;
        Ok(parse_error_evidence(&body))
    }
}

#[derive(Deserialize)]
struct AnthropicErrorEnvelope {
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    error: Option<AnthropicErrorObject>,
}

#[derive(Deserialize)]
struct AnthropicErrorObject {
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default, rename = "type")]
    error_type: Option<String>,
    #[serde(default)]
    details: Option<AnthropicErrorDetails>,
}

#[derive(Deserialize)]
struct AnthropicErrorDetails {
    #[serde(default)]
    error_code: Option<String>,
}

/// Parse the production Anthropic error shape. The provider has emitted the
/// organization code both directly under `error` and under `error.details`, so
/// both typed locations are accepted; arbitrary substring matches are not.
pub fn parse_error_evidence(body: &[u8]) -> AnthropicErrorEvidence {
    let Ok(envelope) = serde_json::from_slice::<AnthropicErrorEnvelope>(body) else {
        return AnthropicErrorEvidence::default();
    };
    let nested = envelope.error.as_ref();
    AnthropicErrorEvidence {
        error_code: nested
            .and_then(|error| error.details.as_ref())
            .and_then(|details| details.error_code.clone())
            .or_else(|| nested.and_then(|error| error.error_code.clone()))
            .or(envelope.error_code),
        error_type: nested.and_then(|error| error.error_type.clone()),
    }
}

/// Subscription state returned by `/api/oauth/profile`. Unknown values remain
/// explicit rather than being coerced to paid or unpaid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AnthropicSubscriptionStatus {
    Active,
    PastDue,
    Inactive,
    #[default]
    Unknown,
}

impl AnthropicSubscriptionStatus {
    fn from_provider(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "active" | "trialing" => Self::Active,
            "past_due" | "past-due" => Self::PastDue,
            "inactive" | "canceled" | "cancelled" | "expired" | "unpaid" => Self::Inactive,
            _ => Self::Unknown,
        }
    }
}

/// Typed, deliberately narrow projection of Anthropic's OAuth profile. The
/// endpoint has moved subscription fields between top-level and organization
/// objects over time, so parsing accepts the known locations while exposing one
/// stable result to the daemon.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnthropicProfile {
    pub subscription_status: AnthropicSubscriptionStatus,
    pub plan: Option<String>,
    /// BEY-6913: `organization.rate_limit_tier`, for example
    /// `default_claude_max_20x`, as a [`bounded_plan_token`]. Claude Code
    /// 2.1.311 reads this exact field from the same profile and stores it as
    /// its credential's `rateLimitTier` (MEASURED in the client bundle).
    pub rate_limit_tier: Option<String>,
}

/// Longest provider plan token kept (BEY-6913). Real values are short words
/// such as `claude_max` or `default_claude_max_20x`.
pub const PLAN_TOKEN_MAX_BYTES: usize = 64;

/// A provider plan token, or `None` when it is blank, longer than
/// [`PLAN_TOKEN_MAX_BYTES`], or contains anything but ASCII letters, digits,
/// `_`, `-` and `.`. The charset keeps provider bytes out of terminal escape
/// sequences and TOML quoting wherever a token is printed or written to config.
pub fn bounded_plan_token(raw: &str) -> Option<String> {
    let token = raw.trim();
    let well_formed = !token.is_empty()
        && token.len() <= PLAN_TOKEN_MAX_BYTES
        && token.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        });
    well_formed.then(|| token.to_owned())
}

fn first_profile_string<'a>(value: &'a serde_json::Value, paths: &[&str]) -> Option<&'a str> {
    paths
        .iter()
        .find_map(|path| value.pointer(path).and_then(serde_json::Value::as_str))
}

fn parse_profile(value: &serde_json::Value) -> AnthropicProfile {
    let status = first_profile_string(
        value,
        &[
            "/subscription_status",
            "/subscription/status",
            "/organization/subscription_status",
            "/organization/subscription/status",
            "/organization/billing_status",
            "/billing/status",
        ],
    )
    .map(AnthropicSubscriptionStatus::from_provider)
    .unwrap_or_default();
    let plan = first_profile_string(
        value,
        &[
            "/plan",
            "/plan_type",
            "/subscription/type",
            "/organization/plan",
            "/organization/organization_type",
            "/organization/subscription/type",
        ],
    )
    .map(str::to_owned);
    let rate_limit_tier = value
        .pointer("/organization/rate_limit_tier")
        .and_then(serde_json::Value::as_str)
        .and_then(bounded_plan_token);
    AnthropicProfile {
        subscription_status: status,
        plan,
        rate_limit_tier,
    }
}

/// Profile request failure with the HTTP status and redacted provider evidence
/// preserved for the lifecycle state machine.
#[derive(Debug)]
pub enum AnthropicProfileError {
    Request(reqwest::Error),
    Http {
        status: reqwest::StatusCode,
        evidence: AnthropicErrorEvidence,
    },
    ResponseBody {
        status: reqwest::StatusCode,
        error: anyhow::Error,
    },
}

impl AnthropicProfileError {
    pub fn status(&self) -> Option<reqwest::StatusCode> {
        match self {
            Self::Http { status, .. } | Self::ResponseBody { status, .. } => Some(*status),
            Self::Request(_) => None,
        }
    }
}

impl std::fmt::Display for AnthropicProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Request(error) => write!(f, "profile request failed: {error}"),
            Self::Http { status, evidence } => write!(
                f,
                "profile request returned {status} ({})",
                evidence.error_code.as_deref().unwrap_or("unclassified")
            ),
            Self::ResponseBody { status, error } => write!(
                f,
                "profile response body for {status} could not be read or decoded: {error:#}"
            ),
        }
    }
}

impl std::error::Error for AnthropicProfileError {}

/// Query Anthropic's OAuth profile at the production endpoint.
pub async fn fetch_oauth_profile(
    access_token: &str,
) -> std::result::Result<AnthropicProfile, AnthropicProfileError> {
    fetch_oauth_profile_at(access_token, OAUTH_PROFILE_URL).await
}

/// Explicit-endpoint seam used by production-shaped lifecycle tests and custom
/// Anthropic upstreams. The wire contract is identical to the production call.
pub async fn fetch_oauth_profile_at(
    access_token: &str,
    profile_url: &str,
) -> std::result::Result<AnthropicProfile, AnthropicProfileError> {
    let response = http_client()
        .get(profile_url)
        .timeout(std::time::Duration::from_secs(10))
        .header("authorization", format!("Bearer {access_token}"))
        .header("anthropic-version", ANTHROPIC_VERSION)
        .header("anthropic-dangerous-direct-browser-access", "true")
        .send()
        .await
        .map_err(AnthropicProfileError::Request)?;
    let status = response.status();
    if !status.is_success() {
        let evidence = AnthropicErrorEvidence::from_bounded_response(
            response,
            "Anthropic OAuth profile error response",
        )
        .await
        .map_err(|error| AnthropicProfileError::ResponseBody { status, error })?;
        return Err(AnthropicProfileError::Http { status, evidence });
    }
    let value: serde_json::Value =
        bounded_response_json(response, "Anthropic OAuth profile response")
            .await
            .map_err(|error| AnthropicProfileError::ResponseBody { status, error })?;
    Ok(parse_profile(&value))
}

/// Interactive PKCE login. Opens the browser to claude.ai; the callback page
/// shows a `CODE#STATE` string which the user pastes back here.
pub async fn run_oauth_flow() -> Result<OAuthCredential> {
    use std::io::{self, Write};

    let flow = PasteBackFlow::begin();
    let auth_url = flow.authorization_url();
    println!("\nConnect a Claude account: open this link in a browser (another device is fine):");
    println!("  {auth_url}\n");
    if open_browser(auth_url) {
        println!("Asked your browser to open it…");
    }

    println!("After you authorize, the page will show an authorization code.");
    println!("Copy it and paste it here.");
    println!();
    print!("Paste code: ");
    io::stdout().flush()?;

    let pasted = zeroize::Zeroizing::new(read_pasted_code(
        rpassword::read_password,
        &mut io::stdin().lock(),
    )?);
    let pasted = pasted.trim();

    // The callback page renders "code#state"; a bare paste keeps the local state.
    let (code, exchanged_state) = match pasted.split_once('#') {
        Some((c, s)) => (c.trim(), s.trim()),
        None => (pasted, flow.state.as_str()),
    };
    if code.is_empty() {
        bail!("No code entered.");
    }

    exchange_code(code, exchanged_state, OAUTH_REDIRECT_URI, &flow.verifier).await
}

// Prefer the controlling terminal without echo. A headless CLI keeps its
// imported stdin contract. The daemon never calls this presenting helper.
fn read_pasted_code(
    tty: impl FnOnce() -> std::io::Result<String>,
    stdin: &mut impl std::io::BufRead,
) -> std::io::Result<String> {
    match tty() {
        Ok(value) => Ok(value),
        Err(_) => {
            let mut value = String::new();
            std::io::Read::take(stdin, 8193).read_line(&mut value)?;
            if value.len() > 8192 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "authorization code is too long",
                ));
            }
            Ok(value)
        }
    }
}

/// A paste-back session shared by the imported CLI and hv-inferenced's presenter.
/// The verifier never leaves the provider flow. Debug and serialization are absent.
pub struct PasteBackFlow {
    verifier: zeroize::Zeroizing<String>,
    state: String,
    authorization_url: String,
}

impl PasteBackFlow {
    /// Begin Throttle's own PKCE flow; never read a foreign CLI credential.
    pub fn begin() -> Self {
        let pkce = generate_pkce();
        let state = random_state();

        let auth_url = format!(
            "{OAUTH_AUTHORIZE_URL}?response_type=code\
             &client_id={client_id}\
             &redirect_uri={redirect}\
             &scope={scope}\
             &state={state}\
             &code_challenge={challenge}\
             &code_challenge_method=S256",
            client_id = OAUTH_CLIENT_ID,
            redirect = urlencoding::encode(OAUTH_REDIRECT_URI),
            scope = urlencoding::encode(OAUTH_SCOPE),
            state = state,
            challenge = pkce.challenge,
        );

        Self {
            verifier: zeroize::Zeroizing::new(pkce.verifier),
            state,
            authorization_url: auth_url,
        }
    }

    /// Public browser URL. It contains a challenge, never the verifier or code.
    pub fn authorization_url(&self) -> &str {
        &self.authorization_url
    }

    /// Validate the paste locally before sending its code to the token endpoint.
    pub fn accepts(&self, pasted: &str) -> bool {
        let Some((code, state)) = pasted.trim().split_once('#') else {
            return false;
        };
        !code.is_empty()
            && pasted.len() <= 4096
            && code
                .as_bytes()
                .iter()
                .all(|byte| byte.is_ascii_graphic() && *byte != b'#')
            && state == self.state
    }

    /// Exchange one validated paste. Errors expose only the closed refusal code.
    pub async fn finish(
        self,
        pasted: &str,
    ) -> std::result::Result<OAuthCredential, ConnectRefusal> {
        self.finish_at(pasted, OAUTH_TOKEN_URL).await
    }

    /// Explicit upstream seam for the same PKCE exchange. No automatic retry.
    pub async fn finish_at(
        self,
        pasted: &str,
        token_url: &str,
    ) -> std::result::Result<OAuthCredential, ConnectRefusal> {
        if pasted.trim().is_empty() {
            return Err(ConnectRefusal::NoCode);
        }
        if !self.accepts(pasted) {
            return Err(ConnectRefusal::CodeNotAccepted);
        }
        let (code, state) = pasted.trim().split_once('#').expect("validated paste");
        exchange_code_at(code, state, OAUTH_REDIRECT_URI, &self.verifier, token_url)
            .await
            .map_err(|error| {
                error
                    .downcast_ref::<ConnectRefusal>()
                    .copied()
                    .unwrap_or(ConnectRefusal::Unreachable)
            })
    }
}

/// Provider failures safe for a receipt. Never carry the provider's raw response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectRefusal {
    CodeNotAccepted,
    NoCode,
    OauthNotAllowedForOrganization,
    Unreachable,
}

impl std::fmt::Display for ConnectRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CodeNotAccepted => "code_not_accepted",
            Self::NoCode => "no_code",
            Self::OauthNotAllowedForOrganization => "oauth_not_allowed_for_organization",
            Self::Unreachable => "unreachable",
        })
    }
}

impl std::error::Error for ConnectRefusal {}

/// Exchange an authorization code for tokens. Anthropic's exchange takes a
/// **JSON** body, as refresh does.
async fn exchange_code(
    code: &str,
    state: &str,
    redirect_uri: &str,
    verifier: &str,
) -> Result<OAuthCredential> {
    exchange_code_at(code, state, redirect_uri, verifier, OAUTH_TOKEN_URL).await
}

async fn exchange_code_at(
    code: &str,
    state: &str,
    redirect_uri: &str,
    verifier: &str,
    token_url: &str,
) -> Result<OAuthCredential> {
    let resp = http_client()
        .post(token_url)
        .header("content-type", "application/json")
        .header("anthropic-version", ANTHROPIC_VERSION)
        .json(&serde_json::json!({
            "grant_type": "authorization_code",
            "code": code,
            "state": state,
            "redirect_uri": redirect_uri,
            "client_id": OAUTH_CLIENT_ID,
            "code_verifier": verifier,
        }))
        .send()
        .await
        .context("token exchange request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = bounded_response_text(resp, "Anthropic token exchange error").await;
        let detail = match &body {
            Ok(body) => parse_error_body(body),
            Err(error) => format!("unreadable bounded error body: {error:#}"),
        };
        // Retain imported CLI diagnostics, but redact reflected exchange secrets.
        let detail = [code, state, verifier]
            .into_iter()
            .filter(|value| !value.is_empty())
            .fold(detail, |detail, secret| {
                detail.replace(secret, "[REDACTED]")
            });
        let body = body.unwrap_or_default();
        let refusal = if parse_error_evidence(body.as_bytes()).organization_oauth_blocked() {
            ConnectRefusal::OauthNotAllowedForOrganization
        } else if judged_by_the_endpoint(status) {
            ConnectRefusal::CodeNotAccepted
        } else {
            ConnectRefusal::Unreachable
        };
        return Err(anyhow::Error::new(refusal)
            .context(format!("token exchange failed ({status}): {detail}")));
    }

    let body: serde_json::Value = bounded_response_json(resp, "Anthropic token exchange").await?;
    build_anthropic_tokens(&body, now_ms())
}

/// Assemble a newly exchanged Anthropic credential with checked expiry
/// authority. Kept pure so hostile provider lifetimes and wall-clock sentinels
/// are covered without a live OAuth endpoint.
fn build_anthropic_tokens(body: &serde_json::Value, now_ms: u64) -> Result<OAuthCredential> {
    let access_token = body["access_token"]
        .as_str()
        .context("token exchange: missing access_token")?
        .to_owned();
    let expires_in = body["expires_in"].as_u64().unwrap_or(3600);
    let expires_at = checked_credential_expiry_ms(now_ms, expires_in).context(
        "token exchange: invalid wall clock or expires_in exceeds Unix-millisecond credential authority",
    )?;
    Ok(OAuthCredential {
        access_token,
        refresh_token: body["refresh_token"].as_str().unwrap_or("").to_owned(),
        expires_at,
        email: None,
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    })
}

/// Refresh an Anthropic access token with Claude Code's JSON refresh body and
/// client scopes, rotating the refresh token and keeping the prior one if the
/// server omits a new one.
pub async fn refresh_token(cred: &OAuthCredential) -> Result<OAuthCredential> {
    refresh_token_at(cred, OAUTH_TOKEN_URL).await
}

/// Refresh against an explicit token endpoint — the injection seam behind
/// [`refresh_token`], which delegates here with the production
/// [`OAUTH_TOKEN_URL`] so its wire behaviour is byte-identical. Separated out
/// so the refresh HTTP contract (JSON body, scope request and its one
/// scopeless fallback, refresh-token rotation, status ladder) can be
/// characterized against a mock endpoint, and so the refresh authority can be
/// pointed at a test upstream without a hardcoded const.
///
/// The first attempt names [`refresh_scope_request`]. Any client-error answer
/// to it other than `429` (a `400 invalid_scope`, but equally an unobserved
/// `invalid_request` or a scope-worded `invalid_grant`) is retried, once,
/// without a `scope` parameter, and the outcome — revocation included — is
/// decided by that scopeless answer, which requests the original grant. A
/// truly revoked token therefore costs one extra request and still fails with
/// `invalid_grant`. A `429` or `5xx` to the scoped attempt is not retried here.
/// Every failure keeps the historical `token refresh failed (<status>):
/// <code>` message, whose `invalid_grant` text the recovery quarantine reads.
pub async fn refresh_token_at(cred: &OAuthCredential, token_url: &str) -> Result<OAuthCredential> {
    let scope = refresh_scope_request();
    let body = match post_refresh(cred, token_url, Some(&scope)).await? {
        RefreshReply::Issued(body) => body,
        RefreshReply::Refused(scoped) if scoped.retries_scopeless() => {
            match post_refresh(cred, token_url, None).await? {
                RefreshReply::Issued(body) => body,
                RefreshReply::Refused(scopeless) => return Err(scopeless.into_error()),
            }
        }
        RefreshReply::Refused(scoped) => return Err(scoped.into_error()),
    };
    build_refreshed_anthropic(&body, cred, now_ms())
}

/// One token-endpoint answer the refresh ladder distinguishes.
enum RefreshReply {
    Issued(serde_json::Value),
    Refused(RefreshRefusal),
}

/// A non-2xx token-endpoint answer: its status and the typed OAuth code (or a
/// prose fallback) of its bounded body.
struct RefreshRefusal {
    status: reqwest::StatusCode,
    detail: String,
}

impl RefreshRefusal {
    /// Whether a refusal of the scoped attempt earns the one scopeless retry:
    /// any client error except `429`, which describes the endpoint's load, not
    /// the request, and spends nothing.
    fn retries_scopeless(&self) -> bool {
        judged_by_the_endpoint(self.status)
    }

    fn into_error(self) -> anyhow::Error {
        anyhow::anyhow!("token refresh failed ({}): {}", self.status, self.detail)
    }
}

/// Whether a token-endpoint status judged the request itself: any client
/// error except `429`, which describes the endpoint's load, not the request.
/// The exchange reads it as `code_not_accepted` and the refresh ladder as the
/// one scopeless retry. This classifies an upstream answer; it emits no local
/// 429, and it is this file's one registered rate-limit comparison site.
fn judged_by_the_endpoint(status: reqwest::StatusCode) -> bool {
    status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS
}

/// The OAuth error code of a token-endpoint error body: a string `error`, or
/// the `type` of an object `error` (both shapes Claude Code's own parser
/// accepts).
fn oauth_error_code(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    match &value["error"] {
        serde_json::Value::String(code) => Some(code.clone()),
        serde_json::Value::Object(error) => error
            .get("type")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        _ => None,
    }
}

async fn post_refresh(
    cred: &OAuthCredential,
    token_url: &str,
    scope: Option<&str>,
) -> Result<RefreshReply> {
    let mut request = serde_json::json!({
        "grant_type": "refresh_token",
        "refresh_token": cred.refresh_token,
        "client_id": OAUTH_CLIENT_ID,
    });
    if let Some(scope) = scope {
        request["scope"] = serde_json::Value::String(scope.to_owned());
    }
    let resp = http_client()
        .post(token_url)
        .header("content-type", "application/json")
        .json(&request)
        .send()
        .await
        .context("token refresh request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let detail = match bounded_response_text(resp, "Anthropic token refresh error").await {
            // The typed OAuth code first (string `error` or object
            // `error.type`), so an object-shaped `invalid_grant` still reaches
            // the recovery quarantine; prose fallback otherwise.
            Ok(body) => oauth_error_code(&body).unwrap_or_else(|| parse_error_body(&body)),
            Err(error) => format!("unreadable bounded error body: {error:#}"),
        };
        return Ok(RefreshReply::Refused(RefreshRefusal { status, detail }));
    }

    let body: serde_json::Value = bounded_response_json(resp, "Anthropic token refresh").await?;
    Ok(RefreshReply::Issued(body))
}

/// Assemble a refreshed Anthropic credential from a token-endpoint body.
///
/// Pure, so the parsing contract holds without a live endpoint: `access_token`
/// is required; the refresh token rotates but falls back to the prior value;
/// `expires_in` defaults to 3600s; the email carries forward and the
/// OpenAI-only fields are cleared.
pub(crate) fn build_refreshed_anthropic(
    body: &serde_json::Value,
    cred: &OAuthCredential,
    now_ms: u64,
) -> Result<OAuthCredential> {
    let access_token = body["access_token"]
        .as_str()
        .context("token refresh: missing access_token")?
        .to_owned();
    let expires_in = body["expires_in"].as_u64().unwrap_or(3600);
    let expires_at = checked_credential_expiry_ms(now_ms, expires_in).context(
        "token refresh: invalid wall clock or expires_in exceeds Unix-millisecond credential authority",
    )?;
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
        kimi_device_id: None,
    })
}

/// Best-effort server-side revocation of a token. Returns whether it 2xx'd.
pub async fn revoke_token(access_token: &str) -> bool {
    http_client()
        .post(OAUTH_REVOKE_URL)
        .timeout(std::time::Duration::from_secs(8))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("anthropic-version", ANTHROPIC_VERSION)
        .body(format!("token={}", urlencoding::encode(access_token)))
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

/// Look up the account email via the Claude CLI roles endpoint. `None` on any
/// failure (non-fatal). Prefers a dedicated email field containing `@`, else
/// strips `"'s Organization"` off `organization_name`.
pub async fn fetch_account_email(access_token: &str) -> Option<String> {
    fetch_account_email_at(access_token, ROLES_URL).await
}

/// Explicit upstream seam for account observation after the PKCE exchange.
pub async fn fetch_account_email_at(access_token: &str, roles_url: &str) -> Option<String> {
    let resp = http_client()
        .get(roles_url)
        .timeout(std::time::Duration::from_secs(8))
        .header("authorization", format!("Bearer {access_token}"))
        .header("anthropic-version", ANTHROPIC_VERSION)
        .header("anthropic-dangerous-direct-browser-access", "true")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = bounded_response_json(resp, "Anthropic account roles")
        .await
        .ok()?;

    for field in ["email", "emailAddress", "email_address"] {
        if let Some(e) = body[field].as_str().filter(|s| s.contains('@')) {
            return Some(e.to_owned());
        }
    }

    let org = body["organization_name"].as_str()?;
    let email = org.strip_suffix("'s Organization").unwrap_or(org).trim();
    (!email.is_empty()).then(|| email.to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn paste_falls_back_to_piped_stdin_without_a_controlling_terminal() {
        let mut input = std::io::Cursor::new(b"test-code#test-state\n");
        let pasted = super::read_pasted_code(
            || Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
            &mut input,
        )
        .unwrap();
        assert_eq!(pasted.trim(), "test-code#test-state");
        let pasted = super::read_pasted_code(|| Ok("from-tty".into()), &mut input).unwrap();
        assert_eq!(pasted, "from-tty");
    }

    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn pkce_url_contains_challenge_and_state_but_never_verifier() {
        let flow = PasteBackFlow::begin();
        let auth_url = flow.authorization_url();
        assert!(auth_url.contains("code_challenge="));
        assert!(auth_url.contains(&format!("state={}", flow.state)));
        assert!(!auth_url.contains(flow.verifier.as_str()));
        assert!(!auth_url.contains("code_verifier"));
        assert!(flow.accepts(&format!("test-code#{}", flow.state)));
        for invalid in [
            String::new(),
            "bare-code".into(),
            "code#wrong-state".into(),
            format!("bad code#{}", flow.state),
            format!("{}#{}", "x".repeat(4096), flow.state),
        ] {
            assert!(!flow.accepts(&invalid));
        }
    }

    #[tokio::test]
    async fn real_pkce_exchange_classifies_provider_status_without_retry() {
        for (status, body, expected) in [
            (
                "400 Bad Request",
                r#"{"error":"invalid_grant"}"#,
                ConnectRefusal::CodeNotAccepted,
            ),
            (
                "403 Forbidden",
                r#"{"error":{"error_code":"oauth_not_allowed_for_organization","message":"blocked"}}"#,
                ConnectRefusal::OauthNotAllowedForOrganization,
            ),
            (
                "429 Too Many Requests",
                r#"{"error":"rate_limited"}"#,
                ConnectRefusal::Unreachable,
            ),
            (
                "500 Internal Server Error",
                r#"{"error":"upstream"}"#,
                ConnectRefusal::Unreachable,
            ),
        ] {
            let capture = Arc::new(Mutex::new(String::new()));
            let endpoint = mock_token_endpoint(status, body, capture.clone()).await;
            let flow = PasteBackFlow::begin();
            let paste = format!("test-code#{}", flow.state);
            let result = flow.finish_at(&paste, &endpoint).await;
            assert!(matches!(result, Err(refusal) if refusal == expected));
            let request = capture.lock().unwrap();
            assert!(request.starts_with("POST /v1/oauth/token "));
            assert!(request.contains("code_verifier"));
        }
    }

    #[tokio::test]
    async fn imported_login_keeps_status_and_body_detail_but_redacts_reflected_secrets() {
        let capture = Arc::new(Mutex::new(String::new()));
        let endpoint = mock_token_endpoint(
            "400 Bad Request",
            r#"{"error_description":"expired test-private-code"}"#,
            capture,
        )
        .await;
        let error = exchange_code_at(
            "test-private-code",
            "test-state",
            OAUTH_REDIRECT_URI,
            "test-verifier",
            &endpoint,
        )
        .await
        .err()
        .unwrap();
        let detail = error.to_string();
        assert!(detail.contains("token exchange failed (400 Bad Request)"));
        assert!(detail.contains("expired [REDACTED]"));
        assert!(!detail.contains("test-private-code"));
        assert_eq!(
            error.downcast_ref::<ConnectRefusal>(),
            Some(&ConnectRefusal::CodeNotAccepted)
        );
    }

    fn cred() -> OAuthCredential {
        OAuthCredential {
            access_token: "old-acc".to_owned(),
            refresh_token: "old ref/needs+encoding".to_owned(),
            expires_at: 0,
            email: Some("carried@example.com".to_owned()),
            id_token: Some("old-idt".to_owned()),
            chatgpt_account_id: Some("acct-old".to_owned()),
            chatgpt_account_is_fedramp: true,
            kimi_device_id: None,
        }
    }

    /// Minimal one-shot HTTP endpoint: captures the raw request (headers+body)
    /// and replies with a fixed status/body. Returns the endpoint URL.
    async fn mock_token_endpoint(
        status_line: &'static str,
        body: &'static str,
        captured: Arc<Mutex<String>>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut data = Vec::new();
                loop {
                    let mut tmp = [0u8; 1024];
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&tmp[..n]);
                    let s = String::from_utf8_lossy(&data);
                    if let Some(hdr_end) = s.find("\r\n\r\n") {
                        let cl = s[..hdr_end]
                            .lines()
                            .find_map(|l| {
                                let low = l.to_ascii_lowercase();
                                low.strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if data.len() >= hdr_end + 4 + cl {
                            break;
                        }
                    }
                }
                *captured.lock().unwrap() = String::from_utf8_lossy(&data).into_owned();
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        format!("http://{addr}/v1/oauth/token")
    }

    /// Accept one connection per scripted reply, in order, capturing each raw
    /// request. Returns the endpoint URL and the shared capture list.
    async fn mock_token_sequence(
        replies: Vec<(&'static str, &'static str)>,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let sink = captured.clone();
        tokio::spawn(async move {
            for (status_line, body) in replies {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut data = Vec::new();
                loop {
                    let mut tmp = [0u8; 1024];
                    let n = sock.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&data);
                    if let Some(hdr_end) = text.find("\r\n\r\n") {
                        let cl = text[..hdr_end]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if data.len() >= hdr_end + 4 + cl {
                            break;
                        }
                    }
                }
                sink.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&data).into_owned());
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });
        (format!("http://{addr}/v1/oauth/token"), captured)
    }

    fn json_body(request: &str) -> serde_json::Value {
        let (_, body) = request
            .split_once("\r\n\r\n")
            .expect("captured request has a header terminator");
        serde_json::from_str(body).expect("refresh body is JSON")
    }

    /// BEY-7182: the refresh HTTP contract through the injection seam is
    /// Claude Code's — a JSON body with `grant_type`, the raw refresh token,
    /// the client id and the six client scopes including `user:plugins` —
    /// and the 2xx JSON is assembled into a rotated credential (email
    /// carried, OpenAI-only fields cleared). The pre-BEY-7182 form-encoded,
    /// scopeless body fails every assertion on the request below.
    #[tokio::test]
    async fn refresh_token_at_posts_json_body_with_client_scopes_and_assembles_rotation() {
        let (url, captured) = mock_token_sequence(vec![(
            "200 OK",
            r#"{"access_token":"new-acc","refresh_token":"new-ref","expires_in":7200,"scope":"user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload user:plugins"}"#,
        )])
        .await;

        let out = refresh_token_at(&cred(), &url).await.unwrap();
        assert_eq!(out.access_token, "new-acc");
        assert_eq!(out.refresh_token, "new-ref");
        assert_eq!(out.email.as_deref(), Some("carried@example.com"));
        assert_eq!(out.id_token, None);
        assert_eq!(out.chatgpt_account_id, None);
        assert!(!out.chatgpt_account_is_fedramp);

        let requests = captured.lock().unwrap().clone();
        assert_eq!(requests.len(), 1, "a granted refresh is one request");
        let req = &requests[0];
        assert!(
            req.to_ascii_lowercase()
                .contains("content-type: application/json"),
            "refresh posts a JSON body, got: {req}"
        );
        let body = json_body(req);
        assert_eq!(
            body,
            serde_json::json!({
                "grant_type": "refresh_token",
                "refresh_token": "old ref/needs+encoding",
                "client_id": OAUTH_CLIENT_ID,
                "scope": "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload user:plugins",
            }),
            "the refresh body is exactly the client's JSON shape"
        );
    }

    /// BEY-7182: a credential that does not hold every requested scope
    /// answers `400 invalid_scope`; the refresh repeats exactly once without
    /// a `scope` parameter (the original grant) and adopts that rotation.
    #[tokio::test]
    async fn refresh_token_at_retries_once_without_scope_on_invalid_scope() {
        let (url, captured) = mock_token_sequence(vec![
            (
                "400 Bad Request",
                r#"{"error":"invalid_scope","error_description":"requested scope exceeds the grant"}"#,
            ),
            (
                "200 OK",
                r#"{"access_token":"granted-acc","refresh_token":"granted-ref","expires_in":3600}"#,
            ),
        ])
        .await;

        let out = refresh_token_at(&cred(), &url).await.unwrap();
        assert_eq!(out.access_token, "granted-acc");
        assert_eq!(out.refresh_token, "granted-ref");

        let requests = captured.lock().unwrap().clone();
        assert_eq!(requests.len(), 2, "exactly one scopeless retry");
        let first = json_body(&requests[0]);
        assert_eq!(first["scope"], serde_json::json!(refresh_scope_request()));
        let second = json_body(&requests[1]);
        assert!(
            second.get("scope").is_none(),
            "the retry names no scope, which is the original grant: {second}"
        );
        assert_eq!(second["refresh_token"], "old ref/needs+encoding");
        assert_eq!(second["grant_type"], "refresh_token");
    }

    /// BEY-7182 review: how the provider refuses a six-scope refresh of a
    /// five-scope grant is unobserved, so the scopeless retry is keyed on the
    /// status class, not on `invalid_scope`. A scoped attempt answered with
    /// `invalid_request`, or with a scope-worded `invalid_grant`, repeats once
    /// without `scope` and adopts that rotation. The pre-review ladder retried
    /// only `invalid_scope`, so it returned both refusals as errors here.
    #[tokio::test]
    async fn refresh_token_at_retries_scopeless_on_any_client_error_and_adopts_the_rotation() {
        for scoped_refusal in [
            r#"{"error":"invalid_request"}"#,
            r#"{"error":"invalid_grant","error_description":"requested scope is not granted"}"#,
        ] {
            let (url, captured) = mock_token_sequence(vec![
                ("400 Bad Request", scoped_refusal),
                (
                    "200 OK",
                    r#"{"access_token":"granted-acc","refresh_token":"granted-ref","expires_in":3600}"#,
                ),
            ])
            .await;

            let out = refresh_token_at(&cred(), &url)
                .await
                .unwrap_or_else(|error| panic!("{scoped_refusal}: {error:#}"));
            assert_eq!(out.access_token, "granted-acc", "{scoped_refusal}");
            assert_eq!(out.refresh_token, "granted-ref", "{scoped_refusal}");

            let requests = captured.lock().unwrap().clone();
            assert_eq!(requests.len(), 2, "one scopeless retry: {scoped_refusal}");
            assert_eq!(
                json_body(&requests[0])["scope"],
                serde_json::json!(refresh_scope_request())
            );
            let second = json_body(&requests[1]);
            assert!(
                second.get("scope").is_none(),
                "the retry names no scope, which is the original grant: {second}"
            );
            assert_eq!(second["refresh_token"], "old ref/needs+encoding");
        }
    }

    /// BEY-7182: revocation is decided by the scopeless answer. A revoked
    /// refresh token costs one extra request and keeps the `invalid_grant`
    /// text the recovery quarantine reads; a scoped `invalid_grant` whose
    /// scopeless retry answers otherwise is not revocation; the fallback is
    /// bounded to one retry; `429` and `5xx` to the scoped attempt are not
    /// retried (the scripted `200` after each would otherwise be adopted).
    #[tokio::test]
    async fn refresh_token_at_decides_revocation_from_the_scopeless_answer_and_bounds_the_fallback()
    {
        let (url, captured) = mock_token_sequence(vec![
            (
                "400 Bad Request",
                r#"{"error":"invalid_grant","error_description":"refresh token revoked"}"#,
            ),
            (
                "400 Bad Request",
                r#"{"error":"invalid_grant","error_description":"refresh token revoked"}"#,
            ),
        ])
        .await;
        let error = refresh_token_at(&cred(), &url).await.unwrap_err();
        assert!(
            error.to_string().contains("invalid_grant"),
            "revocation text survives for the quarantine: {error:#}"
        );
        let requests = captured.lock().unwrap().clone();
        assert_eq!(
            requests.len(),
            2,
            "both attempts fail: scoped, then scopeless"
        );
        assert!(json_body(&requests[1]).get("scope").is_none());

        let (url, captured) = mock_token_sequence(vec![
            ("400 Bad Request", r#"{"error":"invalid_grant"}"#),
            ("400 Bad Request", r#"{"error":"invalid_request"}"#),
        ])
        .await;
        let error = refresh_token_at(&cred(), &url).await.unwrap_err();
        assert!(
            !error.to_string().contains("invalid_grant")
                && error.to_string().contains("invalid_request"),
            "the scopeless answer, not the scoped one, decides revocation: {error:#}"
        );
        assert_eq!(captured.lock().unwrap().len(), 2);

        let (url, captured) = mock_token_sequence(vec![
            ("400 Bad Request", r#"{"error":{"type":"invalid_scope"}}"#),
            ("400 Bad Request", r#"{"error":{"type":"invalid_scope"}}"#),
            (
                "200 OK",
                r#"{"access_token":"never","refresh_token":"never","expires_in":3600}"#,
            ),
        ])
        .await;
        let error = refresh_token_at(&cred(), &url).await.unwrap_err();
        assert!(error.to_string().contains("invalid_scope"), "{error:#}");
        assert_eq!(
            captured.lock().unwrap().len(),
            2,
            "the scope fallback is bounded to one retry"
        );

        for (status_line, refusal) in [
            ("429 Too Many Requests", r#"{"error":"rate_limited"}"#),
            (
                "503 Service Unavailable",
                r#"{"error":"temporarily_unavailable"}"#,
            ),
        ] {
            let (url, captured) = mock_token_sequence(vec![
                (status_line, refusal),
                (
                    "200 OK",
                    r#"{"access_token":"never","refresh_token":"never","expires_in":3600}"#,
                ),
            ])
            .await;
            let error = refresh_token_at(&cred(), &url).await.unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains(status_line.split(' ').next().unwrap()),
                "{status_line}: {error:#}"
            );
            assert_eq!(
                captured.lock().unwrap().len(),
                1,
                "{status_line} to the scoped attempt is not retried"
            );
        }
    }

    /// BEY-7182: the refresh scope set is the client's six scopes, and its
    /// five base scopes are exactly the scopes Throttle's own login grants.
    #[test]
    fn refresh_scopes_match_the_client_set_and_the_login_grant() {
        assert_eq!(
            refresh_scope_request(),
            "user:profile user:inference user:sessions:claude_code user:mcp_servers user:file_upload user:plugins"
        );
        let mut login: Vec<&str> = OAUTH_SCOPE.split(' ').collect();
        let mut base: Vec<&str> = OAUTH_REFRESH_BASE_SCOPES.to_vec();
        login.sort_unstable();
        base.sort_unstable();
        assert_eq!(login, base);
        assert!(!OAUTH_REFRESH_BASE_SCOPES.contains(&OAUTH_PLUGINS_SCOPE));
        assert_eq!(
            oauth_error_code(r#"{"error":"invalid_scope"}"#).as_deref(),
            Some("invalid_scope")
        );
        assert_eq!(
            oauth_error_code(r#"{"error":{"type":"invalid_scope","message":"x"}}"#).as_deref(),
            Some("invalid_scope")
        );
        assert_eq!(
            oauth_error_code(r#"{"error_description":"invalid_scope"}"#),
            None
        );
        assert_eq!(oauth_error_code("invalid_scope"), None);
    }

    /// A non-2xx from the token endpoint surfaces as an error (the caller cools
    /// the account rather than adopting a bad token).
    #[tokio::test]
    async fn refresh_token_at_errors_on_non_success() {
        // A client error to the scoped attempt repeats once without `scope`,
        // so the endpoint scripts both refusals.
        let (url, captured) = mock_token_sequence(vec![
            ("401 Unauthorized", r#"{"error":"invalid_grant"}"#),
            ("401 Unauthorized", r#"{"error":"invalid_grant"}"#),
        ])
        .await;
        let error = refresh_token_at(&cred(), &url).await.unwrap_err();
        assert!(error.to_string().contains("invalid_grant"), "{error:#}");
        assert_eq!(captured.lock().unwrap().len(), 2);
    }

    #[test]
    fn production_organization_block_code_is_parsed_only_from_typed_fields() {
        let body = br#"{
            "type":"error",
            "error":{
                "type":"permission_error",
                "message":"oauth_not_allowed_for_organization is prose here too",
                "details":{"error_code":"oauth_not_allowed_for_organization"}
            }
        }"#;
        let evidence = parse_error_evidence(body);
        assert!(evidence.organization_oauth_blocked());
        assert_eq!(evidence.error_type.as_deref(), Some("permission_error"));

        let prose_only = br#"{
            "type":"error",
            "error":{
                "type":"permission_error",
                "message":"oauth_not_allowed_for_organization"
            }
        }"#;
        assert!(
            !parse_error_evidence(prose_only).organization_oauth_blocked(),
            "a message substring must not turn every 403 into a billing block"
        );
    }

    /// BEY-6913: `organization.rate_limit_tier` is optional and bounded. An
    /// absent, non-string or malformed tier is unknown; the plan and billing
    /// status still parse.
    #[test]
    fn oauth_profile_rate_limit_tier_is_optional_and_bounded() {
        let without = parse_profile(&serde_json::json!({
            "organization": {"organization_type": "claude_pro", "subscription_status": "active"}
        }));
        assert_eq!(without.plan.as_deref(), Some("claude_pro"));
        assert_eq!(without.rate_limit_tier, None);
        assert_eq!(
            without.subscription_status,
            AnthropicSubscriptionStatus::Active
        );

        let five = parse_profile(&serde_json::json!({
            "organization": {"organization_type": "claude_max", "rate_limit_tier": "default_claude_max_5x"}
        }));
        assert_eq!(
            five.rate_limit_tier.as_deref(),
            Some("default_claude_max_5x")
        );

        for hostile in [
            serde_json::json!(7),
            serde_json::json!("default\u{1b}[2J"),
            serde_json::json!("m".repeat(PLAN_TOKEN_MAX_BYTES + 1)),
        ] {
            let profile = parse_profile(&serde_json::json!({
                "organization": {"organization_type": "claude_max", "rate_limit_tier": hostile}
            }));
            assert_eq!(profile.plan.as_deref(), Some("claude_max"));
            assert_eq!(profile.rate_limit_tier, None);
        }
        assert_eq!(
            bounded_plan_token(&"m".repeat(PLAN_TOKEN_MAX_BYTES)).map(|token| token.len()),
            Some(PLAN_TOKEN_MAX_BYTES)
        );
        assert_eq!(bounded_plan_token("max\"\nplan_type = \"pro"), None);
        assert_eq!(bounded_plan_token(" max "), Some("max".to_owned()));
    }

    #[tokio::test]
    async fn oauth_profile_client_reads_real_subscription_shape_and_headers() {
        let captured = Arc::new(Mutex::new(String::new()));
        let url = mock_token_endpoint(
            "200 OK",
            r#"{"organization":{"organization_type":"claude_max","rate_limit_tier":"default_claude_max_20x","subscription_status":"past_due"}}"#,
            captured.clone(),
        )
        .await;

        let profile = fetch_oauth_profile_at("profile-token", &url).await.unwrap();
        assert_eq!(
            profile.subscription_status,
            AnthropicSubscriptionStatus::PastDue
        );
        assert_eq!(profile.plan.as_deref(), Some("claude_max"));
        // BEY-6913: the tier Claude Code reads from the same profile object.
        assert_eq!(
            profile.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );

        let request = captured.lock().unwrap().to_ascii_lowercase();
        assert!(request.starts_with("get "));
        assert!(request.contains("authorization: bearer profile-token"));
        assert!(request.contains("anthropic-version: 2023-06-01"));
        assert!(request.contains("anthropic-dangerous-direct-browser-access: true"));
    }

    #[tokio::test]
    async fn oauth_profile_http_error_preserves_status_and_machine_code() {
        let captured = Arc::new(Mutex::new(String::new()));
        let url = mock_token_endpoint(
            "403 Forbidden",
            r#"{"error":{"type":"permission_error","details":{"error_code":"oauth_not_allowed_for_organization"}}}"#,
            captured,
        )
        .await;
        let error = fetch_oauth_profile_at("profile-token", &url)
            .await
            .unwrap_err();
        assert_eq!(error.status(), Some(reqwest::StatusCode::FORBIDDEN));
        match error {
            AnthropicProfileError::Http { evidence, .. } => {
                assert!(evidence.organization_oauth_blocked());
            }
            other => panic!("expected typed HTTP error, got {other}"),
        }
    }

    #[tokio::test]
    async fn oauth_profile_refuses_oversized_success_and_error_bodies_with_status() {
        let oversized_body: &'static str = Box::leak(
            format!(
                r#"{{"plan":"{}"}}"#,
                "x".repeat(super::super::OAUTH_RESPONSE_MAX_BYTES)
            )
            .into_boxed_str(),
        );
        assert!(oversized_body.len() > super::super::OAUTH_RESPONSE_MAX_BYTES);

        for (status_line, expected_status) in [
            ("200 OK", reqwest::StatusCode::OK),
            ("403 Forbidden", reqwest::StatusCode::FORBIDDEN),
        ] {
            let captured = Arc::new(Mutex::new(String::new()));
            let url = mock_token_endpoint(status_line, oversized_body, captured).await;
            let error = fetch_oauth_profile_at("profile-token", &url)
                .await
                .unwrap_err();
            assert_eq!(error.status(), Some(expected_status));
            match error {
                AnthropicProfileError::ResponseBody { status, error } => {
                    assert_eq!(status, expected_status);
                    let detail = error.to_string();
                    assert!(
                        detail.contains("declared") && detail.contains("exceeding"),
                        "oversized {expected_status} profile body must fail at the byte owner: {error:#}"
                    );
                }
                other => panic!("expected bounded profile-body error, got {other}"),
            }
        }
    }

    fn assert_exchange_and_refresh_refuse(now_ms: u64, expires_in: u64) {
        let body = serde_json::json!({
            "access_token": "new-access",
            "expires_in": expires_in,
        });
        assert!(
            build_anthropic_tokens(&body, now_ms).is_err(),
            "exchange must refuse now_ms={now_ms}, expires_in={expires_in}"
        );
        assert!(
            build_refreshed_anthropic(&body, &cred(), now_ms).is_err(),
            "refresh must refuse now_ms={now_ms}, expires_in={expires_in}"
        );
    }

    #[test]
    fn anthropic_expiry_refuses_provider_overflow_near_max_and_invalid_clock() {
        assert_exchange_and_refresh_refuse(1, u64::MAX);
        assert_exchange_and_refresh_refuse(u64::MAX - 999, 1);
        assert_exchange_and_refresh_refuse(u64::MAX - 1_000, 1);
        assert_exchange_and_refresh_refuse(u64::MAX, 0);

        let body = serde_json::json!({"access_token": "new-access", "expires_in": 1});
        let now_ms = u64::MAX - 1_001;
        assert_eq!(
            build_anthropic_tokens(&body, now_ms).unwrap().expires_at,
            u64::MAX - 1
        );
        assert_eq!(
            build_refreshed_anthropic(&body, &cred(), now_ms)
                .unwrap()
                .expires_at,
            u64::MAX - 1
        );
    }

    fn expiry_source_contract(source: &str) -> bool {
        let production = source
            .split_once("\n#[cfg(test)]\nmod tests")
            .map_or(source, |(production, _)| production);
        production.contains("build_anthropic_tokens(&body, now_ms())")
            && production
                .matches("checked_credential_expiry_ms(now_ms, expires_in).context(")
                .count()
                == 2
            && !production.contains("now_ms() + expires_in * 1000")
            && !production.contains("now_ms + expires_in * 1000")
    }

    #[test]
    fn anthropic_expiry_source_contract_turns_red_for_unchecked_sabotage() {
        let source = include_str!("anthropic.rs");
        assert!(expiry_source_contract(source));

        for (needle, sabotage) in [
            (
                "build_anthropic_tokens(&body, now_ms())",
                "Ok(OAuthCredential { expires_at: now_ms().wrapping_add(body[\"expires_in\"].as_u64().unwrap_or(3600).wrapping_mul(1_000)), access_token: String::new(), refresh_token: String::new(), email: None, id_token: None, chatgpt_account_id: None, chatgpt_account_is_fedramp: false })",
            ),
            (
                "checked_credential_expiry_ms(now_ms, expires_in).context(",
                "Some(now_ms.wrapping_add(expires_in.wrapping_mul(1_000))).context(",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(sabotaged, source, "Anthropic sabotage premise missing: {needle}");
            assert!(
                !expiry_source_contract(&sabotaged),
                "Anthropic unchecked sabotage must turn the detector red: {needle}"
            );
        }
    }

    fn transport_source_contract(source: &str) -> bool {
        let production = source
            .split_once("\n#[cfg(test)]\nmod tests")
            .map_or(source, |(production, _)| production);
        production.matches("bounded_response_json(").count() == 4
            && production.matches("bounded_response_text(").count() == 2
            && production.matches("bounded_response_bytes(").count() == 1
            && production
                .matches("AnthropicErrorEvidence::from_bounded_response(")
                .count()
                == 1
            && !production.contains(".bytes()")
            && !production.contains(".text()")
            && !production.contains(".json()")
            && !production.contains(".json::<")
    }

    #[test]
    fn anthropic_transport_source_contract_rejects_unbounded_body_sabotage() {
        let source = include_str!("anthropic.rs");
        assert!(transport_source_contract(source));

        for (needle, sabotage) in [
            ("bounded_response_json(resp", "resp.json().await.and_then("),
            ("bounded_response_text(resp", "resp.text().await.and_then("),
            (
                "bounded_response_bytes(response, context)",
                "response.bytes().await.and_then(",
            ),
            (
                "AnthropicErrorEvidence::from_bounded_response(",
                "parse_error_evidence(&response.bytes().await.unwrap_or_default()).pipe(",
            ),
            (
                "bounded_response_json(response, \"Anthropic OAuth profile response\")",
                "response.json::<serde_json::Value>().await.and_then(",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "Anthropic transport sabotage premise missing: {needle}"
            );
            assert!(
                !transport_source_contract(&sabotaged),
                "unbounded Anthropic body sabotage must turn the detector red: {needle}"
            );
        }
    }
}
