//! Bounded, request-local presentation of a real Anthropic 429 diagnostic.
//! This supplies no quota, retry, account-selection or money authority. Raw
//! response bytes, credentials and diagnostics are never logged or persisted.

use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::credential::Credential;

const MAX_BODY_BYTES: usize = 8 * 1024;
const MAX_MESSAGE_BYTES: usize = 4096;
const MAX_TAG_BYTES: usize = 64;
const MAX_INSPECTION_TIME: Duration = Duration::from_millis(250);

#[derive(Serialize)]
pub(crate) struct Diagnostic {
    #[serde(rename = "type")]
    error_type: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}

impl Diagnostic {
    /// Whether the provider classified this 429 as a plain rate limit — the
    /// only type a local pool-exhaustion refusal may present (WP-2 step 2).
    pub(crate) fn is_rate_limit(&self) -> bool {
        self.error_type == "rate_limit_error"
    }

    #[cfg(test)]
    pub(crate) fn for_tests(error_type: &str, message: &str) -> Self {
        Self {
            error_type: error_type.to_owned(),
            message: message.to_owned(),
            code: None,
        }
    }
}

// ProxyError is Debug, but a provider's human message must not become log output
// through a nested error formatter. Only presence/length are diagnostic-safe.
impl std::fmt::Debug for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Anthropic429Diagnostic")
            .field("message_bytes", &self.message.len())
            .field("code_present", &self.code.is_some())
            .finish_non_exhaustive()
    }
}

/// Exact attempt identity without retaining another caller-controlled model
/// string. A fallback/speed change cannot misattribute an earlier refusal.
pub(crate) struct AttemptDiagnostic {
    model: [u8; 32],
    fast: bool,
    diagnostic: Diagnostic,
}

impl AttemptDiagnostic {
    pub(crate) fn new(model: &str, fast: bool, diagnostic: Diagnostic) -> Self {
        Self {
            model: Sha256::digest(model.as_bytes()).into(),
            fast,
            diagnostic,
        }
    }

    pub(crate) fn for_model(self, model: &str, fast: bool) -> Option<Diagnostic> {
        let fingerprint: [u8; 32] = Sha256::digest(model.as_bytes()).into();
        (self.model == fingerprint && self.fast == fast).then_some(self.diagnostic)
    }
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
    error: ErrorFields,
}

#[derive(Deserialize)]
struct ErrorFields {
    #[serde(rename = "type")]
    kind: String,
    message: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    details: Option<ErrorDetails>,
}

#[derive(Deserialize)]
struct ErrorDetails {
    #[serde(default)]
    error_code: Option<String>,
}

fn safe_tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TAG_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn contains_private_value(
    text: &str,
    credential: Option<&Credential>,
    headers: &HeaderMap,
) -> bool {
    let contains = |secret: &str| !secret.is_empty() && text.contains(secret);
    if let Some(credential) = credential {
        if contains(credential.bearer_token()) {
            return true;
        }
        if let Some(oauth) = credential.as_oauth() {
            if contains(&oauth.refresh_token) || oauth.id_token.as_deref().is_some_and(contains) {
                return true;
            }
        }
    }
    for name in ["authorization", "x-api-key", "api-key", "x-throttle-token"] {
        for value in headers.get_all(name) {
            if let Ok(value) = value.to_str() {
                if contains(value)
                    || value
                        .split_once(' ')
                        .is_some_and(|(_, token)| contains(token.trim()))
                {
                    return true;
                }
            }
        }
    }
    // Also refuse obvious credential-shaped reflections that do not equal the
    // selected snapshot (for example, a different stale token in an error).
    let lower = text.to_ascii_lowercase();
    if lower.contains("sk-ant-")
        || lower.contains("throttle_")
        || lower.match_indices("bearer").any(|(at, _)| {
            lower
                .as_bytes()
                .get(at + 6)
                .is_some_and(u8::is_ascii_whitespace)
        })
    {
        return true;
    }
    // Bounded, conservative JWT-shape defense for nonmatching/stale reflected
    // credentials. This is not a claim to recognize arbitrary secret encodings.
    text.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
        .any(|word| {
            let mut parts = word.trim_matches('.').split('.');
            (0..3).all(|_| parts.next().is_some_and(|part| part.len() >= 8))
                && parts.next().is_none()
        })
}

fn parse(body: &[u8], credential: Option<&Credential>, headers: &HeaderMap) -> Option<Diagnostic> {
    if body.len() > MAX_BODY_BYTES {
        return None;
    }
    // Conservatively refuse even plain-text credential reflections in discarded
    // metadata; projected fields are checked again AFTER JSON escape decoding.
    if contains_private_value(std::str::from_utf8(body).ok()?, credential, headers) {
        return None;
    }
    // Deserialize only the selected error fields; arbitrary echoed request/header
    // objects are ignored without constructing a whole Value tree.
    let envelope: Envelope = serde_json::from_slice(body).ok()?;
    if envelope.kind.as_deref().is_some_and(|kind| kind != "error") {
        return None;
    }
    let error = envelope.error;
    if !safe_tag(&error.kind)
        || error.message.trim().is_empty()
        || error.message.len() > MAX_MESSAGE_BYTES
        || error
            .message
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    let mut code: Option<String> = None;
    for candidate in [
        error.code,
        error.error_code,
        error.details.and_then(|v| v.error_code),
        envelope.error_code,
    ]
    .into_iter()
    .flatten()
    {
        if !safe_tag(&candidate) || code.as_ref().is_some_and(|prior| prior != &candidate) {
            return None;
        }
        code = Some(candidate);
    }
    if [&error.kind, &error.message]
        .into_iter()
        .chain(code.as_ref())
        .any(|value| contains_private_value(value, credential, headers))
    {
        return None;
    }
    Some(Diagnostic {
        error_type: error.kind,
        message: error.message,
        code,
    })
}

/// Called only for a selected Anthropic upstream HTTP 429. Inspection may not
/// extend the existing parking deadline; any read/shape/custody uncertainty
/// keeps the existing local-only error rather than truncating or inventing one.
pub(crate) async fn capture(
    body: Body,
    credential: Option<&Credential>,
    headers: &HeaderMap,
    request_deadline: tokio::time::Instant,
) -> Option<Diagnostic> {
    let budget = request_deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(MAX_INSPECTION_TIME);
    if budget.is_zero() {
        return None;
    }
    let bytes = tokio::time::timeout(budget, to_bytes(body, MAX_BODY_BYTES))
        .await
        .ok()?
        .ok()?;
    parse(&bytes, credential, headers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diagnostic_projects_only_expected_fields_and_never_formats_message_for_logs() {
        let input = json!({"type":"error","request_id":"private-request", "headers":{"authorization":"not-copied"},
            "error":{"type":"rate_limit_error","message":"diagnostic-429","code":"request_limit","extra":"not-copied"}});
        let diagnostic = parse(
            &serde_json::to_vec(&input).unwrap(),
            None,
            &HeaderMap::new(),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&diagnostic).unwrap(),
            json!({"type":"rate_limit_error","message":"diagnostic-429","code":"request_limit"})
        );
        assert!(!format!("{diagnostic:?}").contains("diagnostic-429"));
    }

    #[test]
    fn diagnostic_refuses_malformed_oversized_ambiguous_and_secret_bearing_fields() {
        let credential = Credential::Apikey {
            key: "native-fixture-secret".into(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            "Bearer client-fixture-secret".parse().unwrap(),
        );
        for body in [b"not json".to_vec(),vec![b' ';MAX_BODY_BYTES+1],
            serde_json::to_vec(&json!({"error":{"type":"rate_limit_error","message":"x".repeat(MAX_MESSAGE_BYTES+1)}})).unwrap(),
            serde_json::to_vec(&json!({"error":{"type":"rate_limit_error","message":"native-fixture-secret"}})).unwrap(),
            serde_json::to_vec(&json!({"error":{"type":"rate_limit_error","message":"client-fixture-secret"}})).unwrap(),
            serde_json::to_vec(&json!({"error":{"type":"rate_limit_error","message":"bad\u{001b}control"}})).unwrap(),
            serde_json::to_vec(&json!({"error":{"type":"rate_limit_error","message":"ok","code":"a","details":{"error_code":"b"}}})).unwrap(),
            serde_json::to_vec(&json!({"error":{"type":"rate_limit_error","message":"ok","code":"not a machine tag"}})).unwrap(),
        ] { assert!(parse(&body,Some(&credential),&headers).is_none()); }
        let nested=parse(br#"{"error":{"type":"rate_limit_error","message":"provider reason","details":{"error_code":"enforced_spend_limit_reached"}}}"#,None,&headers).unwrap();
        assert_eq!(nested.code.as_deref(), Some("enforced_spend_limit_reached"));
    }

    #[test]
    fn diagnostic_refuses_all_selected_oauth_secrets_and_each_local_auth_carrier() {
        let credential: Credential = serde_json::from_value(json!({
            "type":"oauth","access_token":"native-access-secret",
            "refresh_token":"native-refresh-secret","id_token":"native-id-secret",
            "expires_at":u64::MAX
        }))
        .unwrap();
        for secret in [
            "native-access-secret",
            "native-refresh-secret",
            "native-id-secret",
        ] {
            for field in ["type", "message", "code"] {
                let mut input =
                    json!({"error":{"type":"rate_limit_error","message":"diagnostic-429"}});
                input["error"][field] = secret.into();
                assert!(parse(
                    &serde_json::to_vec(&input).unwrap(),
                    Some(&credential),
                    &HeaderMap::new()
                )
                .is_none());
            }
        }
        for name in ["authorization", "x-api-key", "api-key", "x-throttle-token"] {
            let mut headers = HeaderMap::new();
            let value = if name == "authorization" {
                "Bearer client-private-value"
            } else {
                "client-private-value"
            };
            headers.insert(name, value.parse().unwrap());
            let input =
                json!({"error":{"type":"rate_limit_error","message":"echo client-private-value"}});
            assert!(parse(&serde_json::to_vec(&input).unwrap(), None, &headers).is_none());
        }
        for marker in [
            "sk-ant-unknown-reflection",
            "throttle_unknown-reflection",
            "Bearer other-secret",
        ] {
            let input = json!({"error":{"type":"rate_limit_error","message":marker}});
            assert!(parse(
                &serde_json::to_vec(&input).unwrap(),
                None,
                &HeaderMap::new()
            )
            .is_none());
        }
        for field in ["type", "message", "code"] {
            let mut input = json!({"error":{"type":"rate_limit_error","message":"diagnostic-429"}});
            input["error"][field] = "native-access-secret".into();
            let input = serde_json::to_string(&input)
                .unwrap()
                .replace("native-access-secret", r"native\u002daccess\u002dsecret");
            assert!(parse(input.as_bytes(), Some(&credential), &HeaderMap::new()).is_none());
        }
        assert!(parse(
            br#"{"error":{"type":"rate_limit_error","message":"native\u002daccess\u002dsecret"}}"#,
            Some(&credential),
            &HeaderMap::new()
        )
        .is_none());
        for message in [
            "authorization: bearer unselected-stale-value",
            "AUTHORIZATION: BEARER unselected-stale-value",
            "bearer\tunselected-stale-value",
            "eyJhbGciOiJub25lIn0.eyJzdWIiOiJmaXh0dXJlIn0.c3ludGhldGljc2lnbmF0dXJl",
        ] {
            let input = json!({"error":{"type":"rate_limit_error","message":message}});
            assert!(parse(
                &serde_json::to_vec(&input).unwrap(),
                Some(&credential),
                &HeaderMap::new()
            )
            .is_none());
        }
    }

    #[test]
    fn diagnostic_is_bound_to_exact_model_and_speed_not_a_family_or_name_prefix() {
        let make = || {
            parse(
                br#"{"error":{"type":"rate_limit_error","message":"diagnostic-429"}}"#,
                None,
                &HeaderMap::new(),
            )
            .unwrap()
        };
        assert!(AttemptDiagnostic::new("claude-opus-5-5", false, make())
            .for_model("claude-opus-5-5", false)
            .is_some());
        assert!(AttemptDiagnostic::new("claude-opus-5-5", false, make())
            .for_model("claude-opus-5-5", true)
            .is_none());
        assert!(AttemptDiagnostic::new("claude-opus-5-5", false, make())
            .for_model("claude-sonnet-5-5", false)
            .is_none());
    }

    #[tokio::test]
    async fn diagnostic_read_obeys_size_and_existing_deadline_without_propagating_failure() {
        let headers = HeaderMap::new();
        let valid =
            Body::from(r#"{"error":{"type":"rate_limit_error","message":"diagnostic-429"}}"#);
        assert!(capture(
            valid,
            None,
            &headers,
            tokio::time::Instant::now() + Duration::from_secs(1)
        )
        .await
        .is_some());
        assert!(capture(
            Body::from(vec![b' '; MAX_BODY_BYTES + 1]),
            None,
            &headers,
            tokio::time::Instant::now() + Duration::from_secs(1)
        )
        .await
        .is_none());
        let pending = Body::from_stream(futures_util::stream::pending::<
            Result<bytes::Bytes, std::io::Error>,
        >());
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            capture(
                pending,
                None,
                &headers,
                tokio::time::Instant::now() + Duration::from_millis(10),
            ),
        )
        .await
        .unwrap();
        assert!(result.is_none());
        assert!(
            capture(Body::empty(), None, &headers, tokio::time::Instant::now())
                .await
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn diagnostic_read_uses_the_shorter_request_deadline_not_only_its_own_ceiling() {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(10);
        let job = tokio::spawn(async move {
            let pending = Body::from_stream(futures_util::stream::pending::<
                Result<bytes::Bytes, std::io::Error>,
            >());
            capture(pending, None, &HeaderMap::new(), deadline).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        assert!(
            job.is_finished(),
            "capture ignored the existing shorter parking deadline"
        );
        assert!(job.await.unwrap().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn diagnostic_read_uses_its_own_ceiling_when_the_request_has_more_time() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let job = tokio::spawn(async move {
            let pending = Body::from_stream(futures_util::stream::pending::<
                Result<bytes::Bytes, std::io::Error>,
            >());
            capture(pending, None, &HeaderMap::new(), deadline).await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(250)).await;
        tokio::task::yield_now().await;
        assert!(
            job.is_finished(),
            "capture ignored its independent inspection ceiling"
        );
        assert!(job.await.unwrap().is_none());
    }
}
