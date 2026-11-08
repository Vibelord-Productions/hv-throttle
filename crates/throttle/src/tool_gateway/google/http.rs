//! The bounded HTTP leg every Drive call goes through.
//!
//! * The client is built once per runtime by [`super::GoogleMcp`]: 30 s
//!   timeout, `redirect::Policy::none()` — a redirect off googleapis.com would
//!   carry the bearer somewhere this module never reviewed.
//! * The bearer is exposed at exactly ONE site (the private
//!   `GoogleHttp::bearer`), read by the `Authorization` header and the scrub.
//! * Every response body is read through a byte cap; exceeding it is the typed
//!   `payload_too_large{max_bytes}` refusal, never a truncated success.
//! * An error body is truncated to 2 KiB and scrubbed of the bearer bytes
//!   BEFORE it reaches any `anyhow` message — a Google error page that echoes
//!   the `Authorization` header must not become a tool result or a capture
//!   row.
//! * `401` invalidates the cached lease and refuses typed and retryable, so
//!   the refresher mints a fresh one instead of the next call reusing a dead
//!   token.
//! * `429` is upstream evidence, classified at ONE comparison line that
//!   `src/refusal_taxonomy.rs` registers as a typed site. Nothing here mints a
//!   local 429.
//! * Drive also answers rate limits as `403` with a JSON body whose
//!   `error.errors[].reason` is `userRateLimitExceeded`, `rateLimitExceeded`
//!   or `sharingRateLimitExceeded`; those are the same typed
//!   `upstream_rate_limited` evidence. A `403 exportSizeLimitExceeded` from
//!   `files.export` is `payload_too_large{max_bytes: MAX_EXPORT_BYTES}`. Any
//!   other 403 stays the untyped [`GoogleStatusError`]. The reason strings
//!   are *(Google contract, measure at O-G3)*.
//!
//! Truth label: fixture-proven only. The real 401/429/403-reason shapes are
//! observed at O-G5 / W8 (receipt line).

use anyhow::Result;
use futures_util::StreamExt as _;

use super::super::credential::Redacted;
use super::super::integration::{IntegrationLeaseSource, IntegrationRefusal};

/// How much of an upstream error body may reach a message.
pub const MAX_ERROR_BODY_BYTES: usize = 2 * 1024;

/// A non-success Google answer that is neither 401 nor 429, carried typed so
/// the Drive layer can map a scope-shaped 404 without string matching. The
/// `body` is already truncated and scrubbed.
#[derive(Debug)]
pub struct GoogleStatusError {
    pub status: u16,
    pub body: String,
}

impl std::fmt::Display for GoogleStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "google answered HTTP {}: {}", self.status, self.body)
    }
}

impl std::error::Error for GoogleStatusError {}

/// One call's view of the client, the lease bearer and the source to
/// invalidate on a 401.
pub struct GoogleHttp<'a> {
    client: &'a reqwest::Client,
    bearer: &'a Redacted,
    source: &'a dyn IntegrationLeaseSource,
    base: &'a str,
}

impl<'a> GoogleHttp<'a> {
    #[must_use]
    pub fn new(
        client: &'a reqwest::Client,
        bearer: &'a Redacted,
        source: &'a dyn IntegrationLeaseSource,
        base: &'a str,
    ) -> Self {
        Self {
            client,
            bearer,
            source,
            base,
        }
    }

    /// `<base>/<path>`; `path` starts with `/`.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    pub fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.get(self.url(path))
    }

    pub fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.post(self.url(path))
    }

    pub fn patch(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.patch(self.url(path))
    }

    /// `DELETE` — added in W4 for `google__calendar_event_delete`, the one
    /// tool whose Google call removes a row rather than writing one.
    pub fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.client.delete(self.url(path))
    }

    /// The ONE site that exposes the bearer: the `Authorization` header and
    /// the scrub both read it through here.
    fn bearer(&self) -> &str {
        self.bearer.expose()
    }

    fn authorize(&self, request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        request.bearer_auth(self.bearer())
    }

    /// Send and classify. `Ok` only for a 2xx.
    pub async fn send(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let response = self.authorize(request).send().await.map_err(|error| {
            anyhow::anyhow!("google request failed: {}", self.scrub(&error.to_string()))
        })?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            // The cached lease is dead upstream: drop it so the refresher
            // mints a fresh one, and tell the agent to retry after status.
            self.source.invalidate("google");
            return Err(IntegrationRefusal::IntegrationLeaseRefused {
                retryable: true,
                state: "invalidated".to_owned(),
            }
            .into());
        }
        let retry_after_secs = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            return Err(IntegrationRefusal::UpstreamRateLimited { retry_after_secs }.into());
        }
        let body = self.error_body(response).await;
        if status == reqwest::StatusCode::FORBIDDEN {
            match forbidden_reason(&body) {
                Some(ForbiddenReason::RateLimited) => {
                    return Err(IntegrationRefusal::UpstreamRateLimited { retry_after_secs }.into());
                }
                Some(ForbiddenReason::ExportTooLarge) => {
                    return Err(IntegrationRefusal::PayloadTooLarge {
                        max_bytes: super::MAX_EXPORT_BYTES as u64,
                    }
                    .into());
                }
                None => {}
            }
        }
        Err(GoogleStatusError {
            status: status.as_u16(),
            body,
        }
        .into())
    }

    /// Read a success body under `cap`; exceeding it refuses typed.
    pub async fn read_capped(&self, response: reqwest::Response, cap: usize) -> Result<Vec<u8>> {
        let too_large = || IntegrationRefusal::PayloadTooLarge {
            max_bytes: cap as u64,
        };
        if response
            .content_length()
            .is_some_and(|length| length > cap as u64)
        {
            return Err(too_large().into());
        }
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|error| {
                anyhow::anyhow!(
                    "google response body failed: {}",
                    self.scrub(&error.to_string())
                )
            })?;
            if body.len() + chunk.len() > cap {
                return Err(too_large().into());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Read and parse a JSON success body under [`super::MAX_GOOGLE_RESPONSE_BYTES`].
    pub async fn json(&self, response: reqwest::Response) -> Result<serde_json::Value> {
        let bytes = self
            .read_capped(response, super::MAX_GOOGLE_RESPONSE_BYTES)
            .await?;
        serde_json::from_slice(&bytes)
            .map_err(|error| anyhow::anyhow!("google answered a non-JSON body: {error}"))
    }

    /// An error body: bounded read, scrubbed, then truncated.
    async fn error_body(&self, response: reqwest::Response) -> String {
        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        // Read a little past the message bound so a bearer straddling the
        // cut is still whole when the scrub runs; stop there either way.
        let read_bound = MAX_ERROR_BODY_BYTES + self.bearer().len() + 64;
        while let Some(Ok(chunk)) = stream.next().await {
            body.extend_from_slice(&chunk);
            if body.len() >= read_bound {
                break;
            }
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        truncate_at_char(&self.scrub(&text), MAX_ERROR_BODY_BYTES)
    }

    /// Remove every occurrence of the bearer from `text`.
    fn scrub(&self, text: &str) -> String {
        scrub_bearer(text, self.bearer())
    }
}

/// The 403 reasons this layer types. Everything else stays untyped.
#[derive(Debug, PartialEq, Eq)]
enum ForbiddenReason {
    RateLimited,
    ExportTooLarge,
}

/// Drive's documented 403 rate-limit reasons *(Google contract, measure at
/// O-G3)*.
const RATE_LIMIT_REASONS: [&str; 3] = [
    "userRateLimitExceeded",
    "rateLimitExceeded",
    "sharingRateLimitExceeded",
];

/// Classify a (bounded, scrubbed) 403 body by Google's
/// `{"error":{"errors":[{"reason": …}]}}` shape. A body that is not that
/// JSON, or names no reason typed here, is `None`.
fn forbidden_reason(body: &str) -> Option<ForbiddenReason> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    let errors = parsed.pointer("/error/errors")?.as_array()?;
    errors.iter().find_map(|entry| {
        let reason = entry.get("reason")?.as_str()?;
        if RATE_LIMIT_REASONS.contains(&reason) {
            Some(ForbiddenReason::RateLimited)
        } else if reason == "exportSizeLimitExceeded" {
            Some(ForbiddenReason::ExportTooLarge)
        } else {
            None
        }
    })
}

/// Remove every occurrence of the bearer's bytes from `text`. An empty
/// bearer scrubs nothing rather than interleaving the marker everywhere.
fn scrub_bearer(text: &str, bearer: &str) -> String {
    if bearer.is_empty() {
        return text.to_owned();
    }
    text.replace(bearer, "<redacted>")
}

fn truncate_at_char(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::super::super::integration::testing::FIXTURE_TOKEN;
    use super::super::super::runtime::google_test_support::*;
    use super::super::fixture::imp::{BodyFraming, DriveFixture, FixtureMode};
    use super::*;
    use serde_json::json;

    /// SABOTAGE-MARKER: google_results_and_capture_never_contain_bearer
    ///
    /// The fixture answers 500 with the bearer echoed in its body; the tool
    /// error, and the capture row the runtime writes for the failed call,
    /// carry none of its bytes.
    ///
    /// Arm: return the raw error body without `scrub` ⇒ red.
    #[tokio::test]
    async fn google_results_and_capture_never_contain_bearer() {
        let drive = DriveFixture::start().await;
        drive.set_mode(FixtureMode::EchoBearer500);
        let harness = runtime_harness(&drive, "bearer-scrub", claims_all("files")).await;
        let error = harness
            .call("google__drive_get", json!({"file_id": "file-created-1"}))
            .await
            .expect_err("a 500 is an error");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("HTTP 500"),
            "the error still says what happened: {rendered}"
        );
        assert!(
            !rendered.contains(FIXTURE_TOKEN),
            "the tool error carries the bearer: {rendered}"
        );
        let outbox = harness.shutdown().await;
        assert!(
            outbox.contains("google__drive_get"),
            "the call was captured, so the scan below is not vacuous"
        );
        assert!(
            !outbox.contains(FIXTURE_TOKEN),
            "the capture ledger carries the bearer"
        );
        // And the fixture DID receive it — the scrub is what hid it.
        assert!(drive.saw_bearer(FIXTURE_TOKEN));
    }

    /// SABOTAGE-MARKER: google_upstream_429_is_registered_upstream_evidence
    ///
    /// A Google 429 is upstream EVIDENCE: typed `upstream_rate_limited` with
    /// the provider's Retry-After preserved, never a locally minted rate
    /// limit. The registration arm is
    /// `refusal_site_registration_gate_every_emission_is_typed_or_registered`:
    /// delete the `RegisteredSite` row for `google/http.rs` ⇒ that test reds.
    #[tokio::test]
    async fn google_upstream_429_is_registered_upstream_evidence() {
        let drive = DriveFixture::start().await;
        drive.set_mode(FixtureMode::RateLimited { retry_after: 17 });
        let harness = runtime_harness(&drive, "upstream-429", claims_all("files")).await;
        let error = harness
            .call("google__drive_search", json!({"query": "weekly"}))
            .await
            .expect_err("429 refuses");
        let refusal = error
            .downcast_ref::<IntegrationRefusal>()
            .expect("a Google 429 is TYPED");
        assert_eq!(
            refusal,
            &IntegrationRefusal::UpstreamRateLimited {
                retry_after_secs: Some(17)
            }
        );
    }

    /// SABOTAGE-MARKER: google_403_rate_limit_reasons_are_upstream_evidence
    ///
    /// Drive's documented rate-limit answers are ALSO 403s carrying
    /// `error.errors[].reason`; each is the same typed
    /// `upstream_rate_limited`, while an unrelated 403 reason stays untyped.
    /// Arm: drop a reason from `RATE_LIMIT_REASONS` (or the 403 branch) ⇒
    /// that row is a `GoogleStatusError` ⇒ red.
    #[tokio::test]
    async fn google_403_rate_limit_reasons_are_upstream_evidence() {
        let drive = DriveFixture::start().await;
        let harness = runtime_harness(&drive, "upstream-403", claims_all("files")).await;
        for reason in [
            "userRateLimitExceeded",
            "rateLimitExceeded",
            "sharingRateLimitExceeded",
        ] {
            drive.set_mode(FixtureMode::RateLimited403 {
                reason: reason.to_owned(),
            });
            let error = harness
                .call("google__drive_search", json!({"query": "weekly"}))
                .await
                .expect_err("403 rate limit refuses");
            assert_eq!(
                error.downcast_ref::<IntegrationRefusal>(),
                Some(&IntegrationRefusal::UpstreamRateLimited {
                    retry_after_secs: None
                }),
                "{reason}: {error:#}"
            );
        }
        drive.set_mode(FixtureMode::RateLimited403 {
            reason: "insufficientFilePermissions".to_owned(),
        });
        let error = harness
            .call("google__drive_search", json!({"query": "weekly"}))
            .await
            .expect_err("a plain 403 refuses");
        assert!(error.downcast_ref::<IntegrationRefusal>().is_none());
        assert_eq!(
            error
                .downcast_ref::<super::GoogleStatusError>()
                .map(|status| status.status),
            Some(403)
        );
    }

    /// SABOTAGE-MARKER: google_401_invalidates_cached_lease_and_refuses_retryable
    ///
    /// Arm: drop the `invalidate` call ⇒ the dead lease stays cached ⇒ red.
    #[tokio::test]
    async fn google_401_invalidates_cached_lease_and_refuses_retryable() {
        let drive = DriveFixture::start().await;
        drive.set_mode(FixtureMode::Unauthorized);
        let harness = runtime_harness(&drive, "upstream-401", claims_all("files")).await;
        let error = harness
            .call("google__drive_get", json!({"file_id": "file-created-1"}))
            .await
            .expect_err("401 refuses");
        let refusal = error
            .downcast_ref::<IntegrationRefusal>()
            .expect("a Google 401 is TYPED");
        assert_eq!(
            refusal,
            &IntegrationRefusal::IntegrationLeaseRefused {
                retryable: true,
                state: "invalidated".to_owned()
            }
        );
        assert!(
            harness.source.cached("google").usable().is_none(),
            "the dead lease must be dropped from the cache"
        );
    }

    /// SABOTAGE-MARKER: google_response_over_cap_refuses
    ///
    /// The `Content-Length` branch of `read_capped`: the fixture announces
    /// 8 MiB + 1 bytes, so the refusal fires before any body is read and the
    /// fixture hands the transport only a few metered chunks. Arm: delete the
    /// `content_length()` check ⇒ the stream loop reads past the cap before
    /// refusing ⇒ the served-bytes assertion reds (the typed refusal alone
    /// would stay green, because the stream check still catches it).
    #[tokio::test]
    async fn google_response_over_cap_refuses() {
        let cap = super::super::MAX_GOOGLE_RESPONSE_BYTES;
        let drive = DriveFixture::start().await;
        drive.set_framing(BodyFraming::Sized);
        drive.set_mode(FixtureMode::OversizedJson { bytes: cap + 1 });
        let harness = runtime_harness(&drive, "response-cap", claims_all("files")).await;
        let error = harness
            .call("google__drive_search", json!({"query": "weekly"}))
            .await
            .expect_err("an oversized body refuses");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: (8 * 1024 * 1024) as u64
            })
        );
        let served = drive.served_body_bytes();
        assert!(
            served < cap / 2,
            "the header branch must refuse before reading the body; the fixture served {served} bytes"
        );
    }

    /// SABOTAGE-MARKER: google_response_over_cap_refuses_chunked
    ///
    /// The stream-accumulation branch of `read_capped`, on the framing
    /// Google's chunked JSON actually arrives in: no `Content-Length`, so the
    /// header check cannot fire. Arm: delete the
    /// `body.len() + chunk.len() > cap` check ⇒ the whole padded JSON parses
    /// and the search succeeds ⇒ red.
    #[tokio::test]
    async fn google_response_over_cap_refuses_chunked() {
        let cap = super::super::MAX_GOOGLE_RESPONSE_BYTES;
        let drive = DriveFixture::start().await;
        drive.set_framing(BodyFraming::Chunked);
        drive.set_mode(FixtureMode::OversizedJson { bytes: cap + 1 });
        let harness = runtime_harness(&drive, "response-cap-chunked", claims_all("files")).await;
        let error = harness
            .call("google__drive_search", json!({"query": "weekly"}))
            .await
            .expect_err("an oversized chunked body refuses");
        assert_eq!(
            error.downcast_ref::<IntegrationRefusal>(),
            Some(&IntegrationRefusal::PayloadTooLarge {
                max_bytes: (8 * 1024 * 1024) as u64
            })
        );
        let served = drive.served_body_bytes();
        assert!(
            served > cap,
            "the refusal must come from the stream loop, past the cap; the fixture served {served} bytes"
        );
    }

    #[test]
    fn scrub_removes_every_occurrence_and_truncation_keeps_char_boundaries() {
        let text = format!("a {FIXTURE_TOKEN} b {FIXTURE_TOKEN}");
        let scrubbed = scrub_bearer(&text, FIXTURE_TOKEN);
        assert!(!scrubbed.contains(FIXTURE_TOKEN));
        assert_eq!(truncate_at_char("ééé", 3), "é");
    }
}
