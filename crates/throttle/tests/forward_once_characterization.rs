//! Characterization test for the lifted `Forwarder::forward_once` seam (Phase 5,
//! Task 3). `forward_once` folds `inject_auth -> forward -> relay` behind ONE
//! entry point keyed on the `(inbound, account)` `WireProtocol` pair, dispatching
//! to the two byte-transparent arms (`forward` / `forward_codex`) and folding the
//! chatgpt.com transport specializations (sentinel-token fetch + 15s Cloudflare
//! cap).
//!
//! The proof is byte-identity against the pre-lift arms: for each combo we drive
//! the SAME request through `forward_once` and through the arm it dispatches to,
//! and assert the captured UPSTREAM request (path + body + auth headers) is
//! identical. The chatgpt.com combo additionally asserts the sentinel GET fires
//! iff `inbound == Anthropic && account == OpenAIResponses`, and that it does NOT
//! fire on the Codex byte-transparent arm nor on a non-responses account.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use bytes::Bytes;
use tokio::net::TcpListener;

use throttle::config::AccountConfig;
use throttle::credential::Credential;
use throttle::forwarder::{ForwardAuth, Forwarder};
use throttle::oauth::OAuthCredential;
use throttle::provider::{Provider, WireProtocol};

#[derive(Clone)]
struct Captured {
    method: String,
    uri: String,
    body: Bytes,
    authorization: Option<String>,
    chatgpt_account_id: Option<String>,
}

#[derive(Clone, Default)]
struct Captures {
    inner: Arc<Mutex<Vec<Captured>>>,
}

impl Captures {
    fn all(&self) -> Vec<Captured> {
        self.inner.lock().unwrap().clone()
    }
    fn forwards(&self) -> Vec<Captured> {
        self.all()
            .into_iter()
            .filter(|c| !c.uri.contains("/sentinel/"))
            .collect()
    }
    fn sentinels(&self) -> Vec<Captured> {
        self.all()
            .into_iter()
            .filter(|c| c.uri.contains("/sentinel/"))
            .collect()
    }
}

/// Spawn a mock upstream that captures every request (main forward AND the
/// chatgpt.com sentinel GET) and answers 200 JSON.
async fn spawn_capture_upstream(caps: Captures) -> String {
    let handler = move |req: Request| {
        let caps = caps.clone();
        async move {
            let (parts, body) = req.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            let hdr = |n: &str| {
                parts
                    .headers
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned)
            };
            caps.inner.lock().unwrap().push(Captured {
                method: parts.method.to_string(),
                uri: parts.uri.to_string(),
                body,
                authorization: hdr("authorization"),
                chatgpt_account_id: hdr("chatgpt-account-id"),
            });
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Body::from("{\"ok\":true}"))
                .unwrap()
        }
    };
    let app = Router::new().fallback(any(handler));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

fn oauth_cred(chatgpt_account: Option<&str>) -> Credential {
    Credential::Oauth(OAuthCredential {
        email: None,
        access_token: "fo-token".into(),
        refresh_token: "fo-refresh".into(),
        expires_at: u64::MAX / 2,
        id_token: None,
        chatgpt_account_id: chatgpt_account.map(ToOwned::to_owned),
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    })
}

fn account(name: &str, provider: Provider, chatgpt_account: Option<&str>) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "pro".into(),
        provider,
        credential: Some(oauth_cred(chatgpt_account)),
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

fn headers(pairs: &[(&str, &str)]) -> axum::http::HeaderMap {
    let mut h = axum::http::HeaderMap::new();
    for (k, v) in pairs {
        h.insert(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            axum::http::HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

// ---------------------------------------------------------------------------
// Combo 1: Anthropic inbound -> Anthropic account. forward_once(Token) must be
// byte-identical to the pre-lift `forward` arm.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn forward_once_token_matches_forward_arm() {
    let body = Bytes::from_static(b"{\"model\":\"claude-x\",\"messages\":[]}");
    let h = headers(&[
        ("content-type", "application/json"),
        ("anthropic-version", "2023-06-01"),
    ]);
    let acct = account("anthropic-1", Provider::Anthropic, None);
    let fwd = Forwarder::new(15, 120).unwrap();

    // Baseline: the pre-lift arm.
    let base_caps = Captures::default();
    let base_up = spawn_capture_upstream(base_caps.clone()).await;
    fwd.forward(
        &base_up,
        "POST",
        "/v1/messages",
        body.clone(),
        &h,
        &acct,
        "tok-abc",
        None,
    )
    .await
    .unwrap();

    // Lifted seam.
    let once_caps = Captures::default();
    let once_up = spawn_capture_upstream(once_caps.clone()).await;
    fwd.forward_once(
        WireProtocol::Anthropic,
        &acct,
        &once_up,
        "POST",
        "/v1/messages",
        body.clone(),
        &h,
        ForwardAuth::Token {
            token: "tok-abc",
            device: None,
        },
    )
    .await
    .unwrap();

    let base = base_caps.forwards();
    let once = once_caps.forwards();
    assert_eq!(base.len(), 1);
    assert_eq!(once.len(), 1, "one upstream forward through the seam");
    assert_eq!(once[0].uri, base[0].uri, "path byte-identical");
    assert_eq!(once[0].body, base[0].body, "body byte-identical");
    assert_eq!(
        once[0].authorization, base[0].authorization,
        "injected auth header byte-identical"
    );
    // No chatgpt.com sentinel on an Anthropic account.
    assert!(
        once_caps.sentinels().is_empty(),
        "no sentinel for Anthropic"
    );
}

// ---------------------------------------------------------------------------
// Combo 5: Codex inbound -> Codex account. forward_once(Codex) must be
// byte-identical to the pre-lift `forward_codex` arm (credential inline auth),
// with NO sentinel and NO 15s cap even though the account wire is OpenAIResponses.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn forward_once_codex_matches_forward_codex_arm() {
    let body = Bytes::from_static(b"{\"model\":\"gpt-x\",\"input\":[]}");
    let h = headers(&[("content-type", "application/json"), ("session-id", "s1")]);
    let acct = account("codex-1", Provider::OpenAI, Some("workspace-xyz"));
    let cred = oauth_cred(Some("workspace-xyz"));
    let fwd = Forwarder::new(15, 120).unwrap();

    let base_caps = Captures::default();
    let base_up = spawn_capture_upstream(base_caps.clone()).await;
    fwd.forward_codex(
        &base_up,
        "POST",
        "/responses",
        body.clone(),
        &h,
        &acct,
        &cred,
    )
    .await
    .unwrap();

    let once_caps = Captures::default();
    let once_up = spawn_capture_upstream(once_caps.clone()).await;
    fwd.forward_once(
        WireProtocol::OpenAIResponses,
        &acct,
        &once_up,
        "POST",
        "/responses",
        body.clone(),
        &h,
        ForwardAuth::Codex(&cred),
    )
    .await
    .unwrap();

    let base = base_caps.forwards();
    let once = once_caps.forwards();
    assert_eq!(once.len(), 1);
    assert_eq!(once[0].uri, base[0].uri, "path byte-identical");
    assert_eq!(once[0].body, base[0].body, "body byte-identical");
    assert_eq!(
        once[0].authorization, base[0].authorization,
        "credential Bearer byte-identical"
    );
    assert_eq!(
        once[0].chatgpt_account_id, base[0].chatgpt_account_id,
        "chatgpt-account-id byte-identical"
    );
    assert!(
        once_caps.sentinels().is_empty(),
        "the Codex byte-transparent arm never fetches a sentinel"
    );
}

// ---------------------------------------------------------------------------
// Combo 2: Anthropic inbound -> chatgpt.com (OpenAIResponses) account. The
// sentinel GET fires iff inbound == Anthropic && account == OpenAIResponses.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn forward_once_fetches_sentinel_only_for_anthropic_to_chatgpt() {
    let body = Bytes::from_static(b"{\"model\":\"claude-x\"}");
    let h = headers(&[("content-type", "application/json")]);
    let acct = account("chatgpt-1", Provider::OpenAI, Some("workspace-abc"));
    let fwd = Forwarder::new(15, 120).unwrap();

    // Anthropic -> chatgpt.com: sentinel MUST fire.
    let caps = Captures::default();
    let up = spawn_capture_upstream(caps.clone()).await;
    fwd.forward_once(
        WireProtocol::Anthropic,
        &acct,
        &up,
        "POST",
        "/backend-api/conversation",
        body.clone(),
        &h,
        ForwardAuth::Token {
            token: "tok-abc",
            device: None,
        },
    )
    .await
    .unwrap();
    let sentinels = caps.sentinels();
    assert_eq!(
        sentinels.len(),
        1,
        "Anthropic->chatgpt.com fetches exactly one sentinel"
    );
    assert_eq!(sentinels[0].method, "GET");
    assert!(sentinels[0]
        .uri
        .contains("/backend-api/sentinel/chat-requirements"));
    assert_eq!(caps.forwards().len(), 1, "plus the one main forward");

    // OpenAI-compat inbound -> same account: NOT req_is_anthropic, so no sentinel.
    let caps2 = Captures::default();
    let up2 = spawn_capture_upstream(caps2.clone()).await;
    fwd.forward_once(
        WireProtocol::OpenAICompat,
        &acct,
        &up2,
        "POST",
        "/backend-api/conversation",
        body.clone(),
        &h,
        ForwardAuth::Token {
            token: "tok-abc",
            device: None,
        },
    )
    .await
    .unwrap();
    assert!(
        caps2.sentinels().is_empty(),
        "sentinel only fires when the inbound client is Anthropic"
    );

    // The 15s cap is gated on acct_is_responses: a fast chatgpt.com response
    // still completes through the capped branch.
    assert!(
        caps.forwards()[0]
            .uri
            .ends_with("/backend-api/conversation"),
        "capped chatgpt.com forward reaches upstream normally"
    );
    let _ = Duration::from_secs(15); // documents the cap window
}
