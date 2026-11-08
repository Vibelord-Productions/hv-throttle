//! OpenAI / Codex OAuth: a custom 3-step device-code flow (not RFC 8628) where
//! the PKCE verifier is issued by the server during polling, plus form-encoded
//! refresh and a userinfo email lookup.
//!
//! Device flow:
//!   1. POST /deviceauth/usercode  {client_id} -> {device_auth_id, user_code, interval}
//!   2. poll POST /deviceauth/token {device_auth_id, user_code} until 2xx
//!      (403/404 mean "still pending") -> {authorization_code, code_verifier}
//!   3. POST /oauth/token  PKCE exchange -> {access_token, refresh_token, id_token}

use std::time::Duration;

use anyhow::{bail, Context, Result};

use super::pkce::{jwt_exp_ms_at, parse_chatgpt_claims, ChatgptClaims};
use super::{
    bounded_response_json, bounded_response_text, checked_credential_expiry_ms, http_client,
    now_ms, open_browser, parse_error_body, OAuthCredential,
};

pub const OPENAI_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";
pub const OPENAI_OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
pub const OPENAI_DEVICE_CODE_URL: &str = "https://auth.openai.com/api/accounts/deviceauth/usercode";
pub const OPENAI_DEVICE_TOKEN_URL: &str = "https://auth.openai.com/api/accounts/deviceauth/token";

/// Where the user enters the device code, and where the exchange redirect points.
const DEVICE_VERIFY_URI: &str = "https://auth.openai.com/codex/device";
const DEVICE_REDIRECT_URI: &str = "https://auth.openai.com/deviceauth/callback";
const USERINFO_URL: &str = "https://auth.openai.com/userinfo";
/// The device code is abandoned after 15 minutes of unsuccessful polling.
const DEVICE_DEADLINE_SECS: u64 = 15 * 60;

/// Accept only intervals that leave at least one second inside the device-code
/// lifetime for a poll attempt. The value is provider-controlled; accepting an
/// interval as long as (or longer than) the whole lifetime would let the first
/// sleep run beyond the overall deadline without ever polling.
fn checked_device_poll_interval(interval_secs: u64) -> Result<Duration> {
    if !(1..DEVICE_DEADLINE_SECS).contains(&interval_secs) {
        bail!(
            "Codex device code returned an invalid poll interval ({interval_secs}s); expected 1..{}s",
            DEVICE_DEADLINE_SECS - 1
        );
    }
    Ok(Duration::from_secs(interval_secs))
}

/// Run the Codex device authorization flow. No local HTTP listener is needed:
/// the user enters a short code at the verification URI while we poll.
pub async fn run_openai_oauth_flow() -> Result<OAuthCredential> {
    let (device_auth_id, user_code, interval) = request_device_code().await?;

    println!();
    println!("  Visit:  {DEVICE_VERIFY_URI}");
    println!("  Code:   \x1b[1;33m{user_code}\x1b[0m");
    println!();
    println!("  Waiting for authorization...");
    open_browser(DEVICE_VERIFY_URI);

    let (authorization_code, code_verifier) =
        poll_for_authorization(&device_auth_id, &user_code, interval).await?;

    let body = exchange_device_code(&authorization_code, &code_verifier).await?;
    build_openai_tokens(&body, now_ms())
}

/// Step 1: request a user code. Returns `(device_auth_id, user_code, interval)`.
async fn request_device_code() -> Result<(String, String, u64)> {
    let resp = http_client()
        .post(OPENAI_DEVICE_CODE_URL)
        .header("content-type", "application/json")
        .json(&serde_json::json!({ "client_id": OPENAI_OAUTH_CLIENT_ID }))
        .send()
        .await
        .context("Codex device code request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let detail = match bounded_response_text(resp, "Codex device-code error").await {
            Ok(body) => parse_error_body(&body),
            Err(error) => format!("unreadable bounded error body: {error:#}"),
        };
        bail!("Codex device code request failed ({status}): {detail}");
    }

    let info: serde_json::Value = bounded_response_json(resp, "Codex device-code response").await?;
    let device_auth_id = info["device_auth_id"]
        .as_str()
        .context("missing device_auth_id")?
        .to_owned();
    let user_code = info["user_code"]
        .as_str()
        .context("missing user_code")?
        .to_owned();
    let interval = info["interval"].as_u64().unwrap_or(5);
    Ok((device_auth_id, user_code, interval))
}

/// Step 2: poll until authorized. Sleeps before each poll; treats 403/404 as
/// "still pending", any other non-2xx as fatal, and a 2xx as approval carrying
/// the server-issued authorization code and PKCE verifier.
async fn poll_for_authorization(
    device_auth_id: &str,
    user_code: &str,
    interval_secs: u64,
) -> Result<(String, String)> {
    let interval = checked_device_poll_interval(interval_secs)?;
    let deadline = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(DEVICE_DEADLINE_SECS))
        .context("Codex device-code deadline exceeds the local timer domain")?;
    let poll_body = serde_json::json!({
        "device_auth_id": device_auth_id,
        "user_code": user_code,
    });

    loop {
        if tokio::time::timeout_at(deadline, tokio::time::sleep(interval))
            .await
            .is_err()
        {
            bail!("Device code expired (15 min). Run `throttle add-account` again.");
        }
        // `sleep` and its deadline can become ready on the same runtime turn.
        // Never start a request once the complete device lifetime is spent.
        if tokio::time::Instant::now() >= deadline {
            bail!("Device code expired (15 min). Run `throttle add-account` again.");
        }

        // Bound the complete attempt, including response-body decoding, by the
        // original deadline. A server that accepts a connection and then
        // stalls cannot extend this nominal 15-minute flow indefinitely.
        let attempt = poll_authorization_once(&poll_body);
        let result = match tokio::time::timeout_at(deadline, attempt).await {
            Ok(result) => result?,
            Err(_) => {
                bail!("Device code expired (15 min). Run `throttle add-account` again.")
            }
        };
        if let Some(authorization) = result {
            return Ok(authorization);
        }
    }
}

/// One complete device-token poll. `None` is the provider's pending response;
/// the caller owns the one fixed lifetime deadline around this whole future.
async fn poll_authorization_once(
    poll_body: &serde_json::Value,
) -> Result<Option<(String, String)>> {
    let resp = http_client()
        .post(OPENAI_DEVICE_TOKEN_URL)
        .header("content-type", "application/json")
        .json(poll_body)
        .send()
        .await
        .context("Codex device poll request failed")?;

    let status = resp.status();
    if matches!(status.as_u16(), 403 | 404) {
        return Ok(None);
    }
    if !status.is_success() {
        let detail = match bounded_response_text(resp, "Codex device-poll error").await {
            Ok(body) => parse_error_body(&body),
            Err(error) => format!("unreadable bounded error body: {error:#}"),
        };
        bail!("Codex device poll error ({status}): {detail}");
    }

    let body: serde_json::Value = bounded_response_json(resp, "Codex device-poll response").await?;
    let code = body["authorization_code"]
        .as_str()
        .context("missing authorization_code")?
        .to_owned();
    let verifier = body["code_verifier"]
        .as_str()
        .context("missing code_verifier")?
        .to_owned();
    Ok(Some((code, verifier)))
}

/// Step 3: exchange the authorization code (form-encoded) using the
/// server-issued verifier and the device callback redirect.
async fn exchange_device_code(code: &str, verifier: &str) -> Result<serde_json::Value> {
    let resp = http_client()
        .post(OPENAI_OAUTH_TOKEN_URL)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
            urlencoding::encode(code),
            urlencoding::encode(DEVICE_REDIRECT_URI),
            OPENAI_OAUTH_CLIENT_ID,
            urlencoding::encode(verifier),
        ))
        .send()
        .await
        .context("Codex token exchange failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let detail = match bounded_response_text(resp, "Codex token-exchange error").await {
            Ok(body) => parse_error_body(&body),
            Err(error) => format!("unreadable bounded error body: {error:#}"),
        };
        bail!("Codex token exchange failed ({status}): {detail}");
    }
    bounded_response_json(resp, "Codex token-exchange response").await
}

/// Assemble the credential from the device-flow exchange body.
///
/// Pure so the contract is pinnable: the access token falls back to `id_token`
/// when absent (else error); expiry prefers the access token's JWT `exp`,
/// otherwise `now + expires_in` (default 3600s); identity comes from the
/// id_token claims.
pub(crate) fn build_openai_tokens(
    body: &serde_json::Value,
    now_ms: u64,
) -> Result<OAuthCredential> {
    let access_token = body["access_token"]
        .as_str()
        .or_else(|| body["id_token"].as_str())
        .context("token exchange: missing access_token")?
        .to_owned();
    let id_token = body["id_token"].as_str().map(ToOwned::to_owned);
    let checked_now_ms = checked_credential_expiry_ms(now_ms, 0)
        .context("token exchange: invalid Unix-millisecond wall clock")?;
    let expires_at = match jwt_exp_ms_at(&access_token, checked_now_ms) {
        Some(value) => value,
        None => {
            let expires_in = body["expires_in"].as_u64().unwrap_or(3600);
            checked_credential_expiry_ms(checked_now_ms, expires_in).context(
                "token exchange: expires_in exceeds Unix-millisecond credential authority",
            )?
        }
    };
    let claims = id_token.as_deref().and_then(parse_chatgpt_claims);

    Ok(OAuthCredential {
        access_token,
        refresh_token: body["refresh_token"].as_str().unwrap_or("").to_owned(),
        expires_at,
        email: claims.as_ref().and_then(|c| c.email.clone()),
        chatgpt_account_id: claims.as_ref().and_then(|c| c.account_id.clone()),
        chatgpt_account_is_fedramp: claims.as_ref().map(|c| c.fedramp).unwrap_or(false),
        id_token,
        kimi_device_id: None,
    })
}

/// Refresh an OpenAI / Codex access token (form-encoded), rotating the refresh
/// and id tokens with fallback to the prior values.
pub async fn refresh_openai_token(cred: &OAuthCredential) -> Result<OAuthCredential> {
    let resp = http_client()
        .post(OPENAI_OAUTH_TOKEN_URL)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}",
            urlencoding::encode(&cred.refresh_token),
            OPENAI_OAUTH_CLIENT_ID,
        ))
        .send()
        .await
        .context("OpenAI token refresh request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let detail = match bounded_response_text(resp, "OpenAI token-refresh error").await {
            Ok(body) => parse_error_body(&body),
            Err(error) => format!("unreadable bounded error body: {error:#}"),
        };
        bail!("OpenAI token refresh failed ({status}): {detail}");
    }

    let body: serde_json::Value =
        bounded_response_json(resp, "OpenAI token-refresh response").await?;
    build_refreshed_openai(&body, cred, now_ms())
}

/// Assemble a refreshed OpenAI/Codex credential from a token-endpoint body.
///
/// Pure so the rotation/derivation contract holds offline: `access_token` is
/// required; the refresh and id tokens rotate with fallback to the prior
/// values; `expires_in` defaults to 3600s. Account id / FedRAMP follow a fresh
/// id_token's claims, falling back to the existing values (DEF-2019): an
/// access-token-only refresh carries no new identity evidence, so the retained
/// id_token may fill an absent selection or restate the same account but never
/// replaces the workspace the credential already selected (Codex import prefers
/// `auth.json`'s explicit token-level `account_id` over that same claim).
pub(crate) fn build_refreshed_openai(
    body: &serde_json::Value,
    cred: &OAuthCredential,
    now_ms: u64,
) -> Result<OAuthCredential> {
    let access_token = body["access_token"]
        .as_str()
        .context("OpenAI token refresh: missing access_token")?
        .to_owned();
    let fresh_id_token = body["id_token"].as_str().map(ToOwned::to_owned);
    let claims = match fresh_id_token.as_deref() {
        Some(fresh) => parse_chatgpt_claims(fresh),
        None => cred
            .id_token
            .as_deref()
            .and_then(parse_chatgpt_claims)
            .filter(|retained| retained_claims_describe_selection(retained, cred)),
    };
    let id_token = fresh_id_token.or_else(|| cred.id_token.clone());
    let expires_in = body["expires_in"].as_u64().unwrap_or(3600);
    let expires_at = checked_credential_expiry_ms(now_ms, expires_in).context(
        "OpenAI token refresh: invalid wall clock or expires_in exceeds Unix-millisecond credential authority",
    )?;

    Ok(OAuthCredential {
        access_token,
        refresh_token: body["refresh_token"]
            .as_str()
            .unwrap_or(&cred.refresh_token)
            .to_owned(),
        expires_at,
        email: cred.email.clone(),
        chatgpt_account_id: claims
            .as_ref()
            .and_then(|c| c.account_id.clone())
            .or_else(|| cred.chatgpt_account_id.clone()),
        chatgpt_account_is_fedramp: claims
            .as_ref()
            .map(|c| c.fedramp)
            .unwrap_or(cred.chatgpt_account_is_fedramp),
        kimi_device_id: None,
        id_token,
    })
}

/// DEF-2019: whether a retained (not freshly issued) id_token's claims still
/// describe the credential's selected workspace. They may fill an absent
/// selection or restate the same account; a claim naming a different account
/// is stale evidence and must not move an explicit selection.
fn retained_claims_describe_selection(retained: &ChatgptClaims, cred: &OAuthCredential) -> bool {
    match (
        cred.chatgpt_account_id.as_deref(),
        retained.account_id.as_deref(),
    ) {
        (Some(selected), Some(claimed)) => selected == claimed,
        _ => true,
    }
}

/// Look up the account email from OpenAI's userinfo endpoint. `None` on failure.
pub async fn fetch_openai_account_email(access_token: &str) -> Option<String> {
    let resp = http_client()
        .get(USERINFO_URL)
        .timeout(Duration::from_secs(8))
        .header("authorization", format!("Bearer {access_token}"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body: serde_json::Value = bounded_response_json(resp, "OpenAI account userinfo")
        .await
        .ok()?;
    body["email"].as_str().map(ToOwned::to_owned)
}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    #[test]
    fn openai_device_poll_interval_retains_exact_bounds_and_refuses_bypass_values() {
        assert_eq!(
            checked_device_poll_interval(1).unwrap(),
            Duration::from_secs(1)
        );
        assert_eq!(
            checked_device_poll_interval(DEVICE_DEADLINE_SECS - 1).unwrap(),
            Duration::from_secs(DEVICE_DEADLINE_SECS - 1)
        );
        assert!(checked_device_poll_interval(0).is_err());
        assert!(checked_device_poll_interval(DEVICE_DEADLINE_SECS).is_err());
        assert!(checked_device_poll_interval(u64::MAX).is_err());
    }

    fn device_poll_deadline_source_contract(openai: &str) -> bool {
        let production = openai
            .split_once("\n#[cfg(test)]\nmod expiry_tests")
            .map_or(openai, |(production, _)| production);
        production.contains("(1..DEVICE_DEADLINE_SECS).contains(&interval_secs)")
            && production.contains(".checked_add(Duration::from_secs(DEVICE_DEADLINE_SECS))")
            && production
                .contains("tokio::time::timeout_at(deadline, tokio::time::sleep(interval))")
            && production.contains("let attempt = poll_authorization_once(&poll_body);")
            && production
                .contains("let result = match tokio::time::timeout_at(deadline, attempt).await")
            && !production.contains("Instant::now() +")
            && !production.contains("tokio::time::sleep(interval).await")
    }

    #[test]
    fn openai_device_poll_deadline_source_contract_turns_red_for_bypass_sabotage() {
        let source = include_str!("openai.rs");
        assert!(device_poll_deadline_source_contract(source));

        for (needle, sabotage) in [
            (
                "(1..DEVICE_DEADLINE_SECS).contains(&interval_secs)",
                "interval_secs > 0",
            ),
            (
                ".checked_add(Duration::from_secs(DEVICE_DEADLINE_SECS))",
                " + Duration::from_secs(DEVICE_DEADLINE_SECS)",
            ),
            (
                "tokio::time::timeout_at(deadline, tokio::time::sleep(interval))",
                "tokio::time::timeout(Duration::from_secs(u64::MAX), tokio::time::sleep(interval))",
            ),
            (
                "tokio::time::timeout_at(deadline, attempt)",
                "tokio::time::timeout(Duration::from_secs(DEVICE_DEADLINE_SECS), attempt)",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(sabotaged, source, "sabotage premise missing: {needle}");
            assert!(
                !device_poll_deadline_source_contract(&sabotaged),
                "deadline-bypass sabotage must turn the detector red: {needle}"
            );
        }
    }

    fn prior_credential() -> OAuthCredential {
        OAuthCredential {
            access_token: "old-access".to_owned(),
            refresh_token: "old-refresh".to_owned(),
            expires_at: 0,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }
    }

    fn assert_exchange_and_refresh_refuse(now_ms: u64, expires_in: u64) {
        let body = serde_json::json!({
            "access_token": "opaque-access-token",
            "expires_in": expires_in,
        });
        assert!(
            build_openai_tokens(&body, now_ms).is_err(),
            "device exchange must refuse now_ms={now_ms}, expires_in={expires_in}"
        );
        assert!(
            build_refreshed_openai(&body, &prior_credential(), now_ms).is_err(),
            "refresh must refuse now_ms={now_ms}, expires_in={expires_in}"
        );
    }

    #[test]
    fn openai_expiry_refuses_provider_overflow_near_max_and_invalid_clock() {
        assert_exchange_and_refresh_refuse(1, u64::MAX);
        assert_exchange_and_refresh_refuse(u64::MAX - 999, 1);
        assert_exchange_and_refresh_refuse(u64::MAX - 1_000, 1);
        assert_exchange_and_refresh_refuse(u64::MAX, 0);

        let body = serde_json::json!({
            "access_token": "opaque-access-token",
            "expires_in": 1,
        });
        let now_ms = u64::MAX - 1_001;
        assert_eq!(
            build_openai_tokens(&body, now_ms).unwrap().expires_at,
            u64::MAX - 1
        );
        assert_eq!(
            build_refreshed_openai(&body, &prior_credential(), now_ms)
                .unwrap()
                .expires_at,
            u64::MAX - 1
        );
    }

    #[test]
    fn openai_jwt_expiry_uses_the_one_injected_wall_sample() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "exp": 2,
            }))
            .unwrap(),
        );
        let access_token = format!("e30.{payload}.unsigned");
        let body = serde_json::json!({
            "access_token": access_token,
            "expires_in": 10,
        });
        assert_eq!(
            build_openai_tokens(&body, 1_000).unwrap().expires_at,
            2_000,
            "JWT sanity and fallback composition must share the caller's wall sample"
        );
    }

    fn expiry_source_contract(shared: &str, openai: &str) -> bool {
        let shared_production = shared
            .split_once("\n#[cfg(test)]\nmod tests")
            .map_or(shared, |(production, _)| production);
        let production = openai
            .split_once("\n#[cfg(test)]\nmod expiry_tests")
            .map_or(openai, |(production, _)| production);
        shared_production.contains("if now_ms == u64::MAX")
            && shared_production.contains("expires_in_secs.checked_mul(1_000)?")
            && shared_production.contains("now_ms.checked_add(ttl_ms)?")
            && shared_production.contains("(expires_at != u64::MAX).then_some(expires_at)")
            && production.contains("checked_credential_expiry_ms(now_ms, 0)")
            && production.contains("checked_credential_expiry_ms(checked_now_ms, expires_in)")
            && production.contains("checked_credential_expiry_ms(now_ms, expires_in).context(")
            && production.contains("jwt_exp_ms_at(&access_token, checked_now_ms)")
            && !production.contains("jwt_exp_ms(&access_token)")
            && !production.contains("now_ms + expires_in * 1000")
            && !production.contains("now_ms + body[\"expires_in\"]")
    }

    #[test]
    fn openai_expiry_source_contract_turns_red_for_unchecked_sabotage() {
        let shared = include_str!("mod.rs");
        let openai = include_str!("openai.rs");
        assert!(expiry_source_contract(shared, openai));

        for (needle, sabotage) in [
            ("if now_ms == u64::MAX", "if false"),
            (
                "expires_in_secs.checked_mul(1_000)?",
                "expires_in_secs.wrapping_mul(1_000)",
            ),
            ("now_ms.checked_add(ttl_ms)?", "now_ms.wrapping_add(ttl_ms)"),
            (
                "(expires_at != u64::MAX).then_some(expires_at)",
                "Some(expires_at)",
            ),
        ] {
            let sabotaged = shared.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, shared,
                "shared sabotage premise missing: {needle}"
            );
            assert!(
                !expiry_source_contract(&sabotaged, openai),
                "shared unchecked sabotage must turn the detector red: {needle}"
            );
        }

        for (needle, sabotage) in [
            ("checked_credential_expiry_ms(now_ms, 0)", "Some(now_ms)"),
            (
                "jwt_exp_ms_at(&access_token, checked_now_ms)",
                "jwt_exp_ms(&access_token)",
            ),
            (
                "checked_credential_expiry_ms(checked_now_ms, expires_in)",
                "Some(checked_now_ms.wrapping_add(expires_in.wrapping_mul(1_000)))",
            ),
            (
                "checked_credential_expiry_ms(now_ms, expires_in).context(",
                "Some(now_ms.wrapping_add(expires_in.wrapping_mul(1_000))).context(",
            ),
        ] {
            let sabotaged = openai.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, openai,
                "OpenAI sabotage premise missing: {needle}"
            );
            assert!(
                !expiry_source_contract(shared, &sabotaged),
                "OpenAI unchecked sabotage must turn the detector red: {needle}"
            );
        }
    }

    fn transport_source_contract(source: &str) -> bool {
        let production = source
            .split_once("\n#[cfg(test)]\nmod expiry_tests")
            .map_or(source, |(production, _)| production);
        production.matches("bounded_response_json(resp").count() == 5
            && production.matches("bounded_response_text(resp").count() == 4
            && !production.contains("resp.text().await")
            && !production.contains("resp.json().await")
    }

    #[test]
    fn openai_transport_source_contract_rejects_unbounded_body_sabotage() {
        let source = include_str!("openai.rs");
        assert!(transport_source_contract(source));

        for needle in ["bounded_response_json(resp", "bounded_response_text(resp"] {
            let sabotaged = source.replacen(needle, "resp.json().await.and_then(", 1);
            assert_ne!(
                sabotaged, source,
                "OpenAI transport sabotage premise missing: {needle}"
            );
            assert!(
                !transport_source_contract(&sabotaged),
                "unbounded OpenAI body sabotage must turn the detector red: {needle}"
            );
        }
    }
}
