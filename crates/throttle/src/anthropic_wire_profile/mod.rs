//! Opted-in Anthropic OAuth wire compatibility, independent of the calling app.
//! The reference formatting is derived from ex-machina/opencode-anthropic-auth
//! 27e883afe139c1989bc1deb378fdba82f94dddf1 (MIT). It is explicitly selected
//! formatting, including attribution/system-text changes, not neutral encoding
//! or a claim that a generic caller actually uses the Agent SDK.
//!
//! Authentication, account selection, paid routing and retries remain outside
//! this module. A reverse map belongs to one actual attempt and its response.

mod json;
mod request;
mod response;

use std::fmt;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::http::HeaderValue;
use axum::response::Response;
use tokio::sync::Semaphore;

use crate::config::AnthropicOauthProfileMode;
use crate::credential::Credential;
use crate::provider::Provider;
use crate::translate::ForwardRequest;
use request::{Adaptation, Bypass};

pub(super) const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
pub(super) const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_NAMES: usize = 1024;
pub(super) const MAX_NAME_BYTES: usize = 64 * 1024;
/// The Claude Code release the profile reports in `user-agent` and in the
/// billing block's `cc_version`. Anthropic refuses an OAuth request for a model
/// that needs a newer client (400 `claude_code_version_too_old`), so this must
/// be at least the release each served Claude model requires.
pub(super) const CLAUDE_CODE_VERSION: &str = "2.1.332";
/// The profile's `user-agent`. It must name [`CLAUDE_CODE_VERSION`]; a test
/// pins the two together (a plain constant, not a macro: the RC11 scanner
/// refuses unreviewed production macros).
const USER_AGENT: &str = "claude-cli/2.1.332 (external, cli)";

// Only bounded formatting work uses these dedicated OS threads. In particular,
// it never queues bulk JSON work on Tokio's blocking pool shared with DNS. The
// permit moves INTO the worker: cancellation cannot advertise capacity while a
// still-running formatter owns its input/output allocations. This resource gate
// grants no provider admission, retry, credential or money authority. It is
// constructed once, by the first eligible attempt, from the pool's admission
// ceiling; only the Claude pool can select `reference`, so that is its sizing
// source. Like the pool controller's paid-lane semaphore, a config reload does
// not resize it.
static FORMAT_POOL: OnceLock<Result<Arc<FormatterPool>, ProfileError>> = OnceLock::new();

struct FormatterJob {
    body: bytes::Bytes,
    sender: tokio::sync::oneshot::Sender<Result<request::Adaptation, ProfileError>>,
    permit: tokio::sync::OwnedSemaphorePermit,
}

struct FormatterPool {
    permits: Arc<Semaphore>,
    sender: mpsc::Sender<FormatterJob>,
    /// How many threads this pool started. Compiled for tests only (the
    /// thread-count test is a Unix test): it reads this to know when every
    /// thread has named itself.
    #[cfg(all(test, unix))]
    size: usize,
}

impl FormatterPool {
    fn new(size: usize) -> Result<Self, ProfileError> {
        let (sender, receiver) = mpsc::channel::<FormatterJob>();
        let receiver = Arc::new(Mutex::new(receiver));
        for _ in 0..size {
            let receiver = Arc::clone(&receiver);
            std::thread::Builder::new()
                .name("claude-wire-profile".into())
                .spawn(move || loop {
                    let job = match receiver.lock() {
                        Ok(receiver) => receiver.recv(),
                        Err(_) => return,
                    };
                    let Ok(job) = job else { return };
                    let _permit = job.permit;
                    let result = request::adapt_request(job.body);
                    let _ = job.sender.send(result);
                })
                .map_err(|_| ProfileError::WorkUnavailable)?;
        }
        Ok(Self {
            permits: Arc::new(Semaphore::new(size)),
            sender,
            #[cfg(all(test, unix))]
            size,
        })
    }
}

/// Formatter permits follow pool admission exactly as the paid continuity lane
/// does in `pressure::PoolController::new`: a quarter of `max_in_flight`, never
/// fewer than four and never more than sixteen concurrently formatting threads.
pub(super) fn formatter_permits(max_in_flight: usize) -> usize {
    max_in_flight.div_ceil(4).clamp(4, 16)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProfileError {
    InvalidRequest,
    /// A JSON object repeats a key. The span scanner cannot know which occurrence
    /// a consumer honors, so it never edits such a body: a request bypasses the
    /// profile unchanged and a response is `InvalidResponse`. Never leaves the
    /// module as a refusal.
    DuplicateKey,
    UnsupportedTools,
    Limit,
    InvalidResponse,
    UnofferedTool,
    WorkUnavailable,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidRequest => "invalid Anthropic compatibility request",
            Self::DuplicateKey => "ambiguous duplicate JSON key in Anthropic compatibility data",
            Self::UnsupportedTools => "unsupported Anthropic compatibility tool shape",
            Self::Limit => "Anthropic compatibility byte or structure limit exceeded",
            Self::InvalidResponse => "invalid Anthropic compatibility response",
            Self::UnofferedTool => "Anthropic response names a tool not offered by this request",
            Self::WorkUnavailable => "Anthropic compatibility formatter temporarily unavailable",
        })
    }
}

impl std::error::Error for ProfileError {}

pub(crate) struct AppliedProfile {
    aliases: request::ToolAliases,
}

impl AppliedProfile {
    pub(crate) fn restore(self, response: Response) -> Result<Response, ProfileError> {
        response::restore(response, self.aliases)
    }
}

/// Borrow the exact selected live credential. Neither a provider/model spelling
/// nor the presence of a Bearer header can substitute for its actual type.
///
/// `max_in_flight` is the pool's configured admission ceiling; it sizes the
/// formatter gate once (see [`formatter_permits`]) and grants nothing else.
///
/// A body the formatter does not own (server/MCP tool shapes, a duplicate JSON
/// key) is a typed bypass, not an error: the attempt is returned exactly as the
/// unprofiled path would forward it, with no `AppliedProfile` and no decoder.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn prepare(
    mode: AnthropicOauthProfileMode,
    provider: &Provider,
    credential: Option<&Credential>,
    paid: bool,
    method: &str,
    original_path_and_query: &str,
    max_in_flight: usize,
    mut wire: ForwardRequest,
) -> Result<(ForwardRequest, Option<AppliedProfile>), ProfileError> {
    if mode != AnthropicOauthProfileMode::Reference
        || *provider != Provider::Anthropic
        || paid
        || !credential.is_some_and(|credential| credential.as_oauth().is_some())
        || method != "POST"
        || !matches!(
            wire.path.as_str(),
            "/v1/messages" | "/v1/messages?beta=true"
        )
    {
        return Ok((wire, None));
    }

    let permits = formatter_permits(max_in_flight);
    let pool = FORMAT_POOL
        .get_or_init(|| FormatterPool::new(permits).map(Arc::new))
        .as_ref()
        .map_err(|error| *error)?;
    let acquire = Arc::clone(&pool.permits).acquire_owned();
    let permit = tokio::time::timeout(Duration::from_secs(1), acquire)
        .await
        .map_err(|_| ProfileError::WorkUnavailable)?
        .map_err(|_| ProfileError::WorkUnavailable)?;
    let body = wire.body.clone();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    pool.sender
        .send(FormatterJob {
            body,
            sender,
            permit,
        })
        .map_err(|_| ProfileError::WorkUnavailable)?;
    let adapted = receiver
        .await
        .map_err(|_| ProfileError::WorkUnavailable)??;
    let adapted = match adapted {
        Adaptation::Profiled(adapted) => Some(adapted),
        // Native/previously formatted requests retain their own response owner.
        Adaptation::Bypass(Bypass::NativeOrFormatted) => None,
        // The canonical unprofiled wire, untouched: the same path, headers and
        // body bytes the native path forwards, and no decoder for the response.
        Adaptation::Bypass(Bypass::UnownedShape | Bypass::DuplicateKey) => return Ok((wire, None)),
    };

    // These are the pinned callers' two known generation-route forms. This
    // never copies a caller's origin, arbitrary path or credential-shaped query.
    if original_path_and_query == "/v1/messages?beta=true" {
        wire.path = original_path_and_query.to_owned();
    }
    let Some(adapted) = adapted else {
        return Ok((wire, None));
    };
    wire.body = adapted.body;
    let aliases = adapted.aliases;

    for name in [
        "content-length",
        "content-encoding",
        "content-digest",
        "content-md5",
        "digest",
        "etag",
        "content-range",
    ] {
        wire.headers.remove(name);
    }
    let mut betas = vec![
        "oauth-2025-04-20".to_owned(),
        "interleaved-thinking-2025-05-14".to_owned(),
    ];
    if let Some(existing) = wire.headers.get("anthropic-beta") {
        let existing = existing
            .to_str()
            .map_err(|_| ProfileError::InvalidRequest)?;
        for beta in existing
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if !betas.iter().any(|known| known == beta) {
                betas.push(beta.to_owned());
            }
        }
    }
    wire.headers.insert(
        "anthropic-beta",
        HeaderValue::from_str(&betas.join(",")).map_err(|_| ProfileError::InvalidRequest)?,
    );
    wire.headers
        .insert("user-agent", HeaderValue::from_static(USER_AGENT));
    if !wire.headers.contains_key("anthropic-version") {
        wire.headers
            .insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
    }
    Ok((wire, Some(AppliedProfile { aliases })))
}

#[cfg(test)]
mod tests {
    use super::{prepare, AnthropicOauthProfileMode, Credential, ForwardRequest, Provider};

    /// #1282: the `user-agent` and the billing block's `cc_version` report one
    /// Claude Code release; a bump of one without the other is red here.
    #[test]
    fn user_agent_names_the_reported_claude_code_version() {
        assert_eq!(
            super::USER_AGENT,
            format!("claude-cli/{} (external, cli)", super::CLAUDE_CODE_VERSION)
        );
    }
    use crate::oauth::OAuthCredential;
    use axum::http::{HeaderMap, Method};
    use bytes::Bytes;
    use sha2::{Digest, Sha256};

    const RECORDED_CORPUS: &[&[u8]] = &[
        br#"{"model":"claude-sonnet-4-6","max_tokens":8,"messages":[{"role":"user","content":"Hello"}]}"#,
        br#"{"model":"claude-sonnet-4-6","max_tokens":8,"tools":[{"name":"lookup","description":"fixture","input_schema":{"type":"object","properties":{"name":{"type":"string"}}}}],"tool_choice":{"type":"tool","name":"lookup"},"messages":[{"role":"user","content":"Hello"},{"role":"assistant","content":[{"type":"tool_use","id":"stable-call-id","name":"lookup","input":{"name":"lookup"}},{"type":"tool_use","id":"history-call-id","name":"retired_lookup","input":{"name":"retired-data"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"stable-call-id","content":[{"type":"text","text":"unchanged result"}],"name":"lookup"},{"type":"tool_result","tool_use_id":"history-call-id","content":"old result"}]}]}"#,
    ];

    fn oauth() -> Credential {
        Credential::Oauth(OAuthCredential {
            email: None,
            access_token: "synthetic-not-an-oauth-shaped-prefix".into(),
            refresh_token: "synthetic-refresh-never-used".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })
    }

    fn wire() -> ForwardRequest {
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", "synthetic-local-only".parse().unwrap());
        headers.insert("user-agent", "honest-generic-fixture".parse().unwrap());
        headers.insert("anthropic-beta", "caller-feature".parse().unwrap());
        ForwardRequest {
            path: "/v1/messages".into(),
            body: Bytes::from_static(
                br#"{"model":"claude-fixture","messages":[{"role":"user","content":"hello"}]}"#,
            ),
            headers,
            log_model: "claude-fixture".into(),
        }
    }

    #[tokio::test]
    async fn profile_preparation_requires_the_selected_typed_oauth_not_a_token_or_model_name() {
        let oauth = oauth();
        let api = Credential::Apikey {
            key: "sk-ant-oat01-synthetic-api-key-not-oauth".into(),
        };
        for (mode, provider, credential, paid, method, path) in [
            (
                AnthropicOauthProfileMode::None,
                Provider::Anthropic,
                Some(&oauth),
                false,
                Method::POST,
                "/v1/messages",
            ),
            (
                AnthropicOauthProfileMode::Reference,
                Provider::AnthropicApi,
                Some(&oauth),
                false,
                Method::POST,
                "/v1/messages",
            ),
            (
                AnthropicOauthProfileMode::Reference,
                Provider::Anthropic,
                Some(&api),
                false,
                Method::POST,
                "/v1/messages",
            ),
            (
                AnthropicOauthProfileMode::Reference,
                Provider::Anthropic,
                None,
                false,
                Method::POST,
                "/v1/messages",
            ),
            (
                AnthropicOauthProfileMode::Reference,
                Provider::Anthropic,
                Some(&oauth),
                true,
                Method::POST,
                "/v1/messages",
            ),
            (
                AnthropicOauthProfileMode::Reference,
                Provider::Kimi,
                Some(&oauth),
                false,
                Method::POST,
                "/v1/messages",
            ),
            (
                AnthropicOauthProfileMode::Reference,
                Provider::Anthropic,
                Some(&oauth),
                false,
                Method::GET,
                "/v1/messages",
            ),
            (
                AnthropicOauthProfileMode::Reference,
                Provider::Anthropic,
                Some(&oauth),
                false,
                Method::POST,
                "/v1/messages/count_tokens",
            ),
        ] {
            let mut input = wire();
            input.path = path.into();
            let original = input.body.clone();
            let original_headers = input.headers.clone();
            let (output, context) = prepare(
                mode,
                &provider,
                credential,
                paid,
                method.as_str(),
                path,
                64,
                input,
            )
            .await
            .unwrap();
            assert_eq!(output.body, original);
            assert_eq!(output.body.as_ptr(), original.as_ptr());
            assert_eq!(output.headers, original_headers);
            assert_eq!(output.path, path);
            assert!(context.is_none());
        }
    }

    #[tokio::test]
    async fn selected_oauth_profiles_wire_data_without_taking_over_authentication() {
        let credential = oauth();
        let (output, context) = prepare(
            AnthropicOauthProfileMode::Reference,
            &Provider::Anthropic,
            Some(&credential),
            false,
            "POST",
            "/v1/messages?beta=true",
            64,
            wire(),
        )
        .await
        .unwrap();
        assert!(context.is_some());
        assert_eq!(output.path, "/v1/messages?beta=true");
        assert_eq!(output.log_model, "claude-fixture");
        assert_eq!(output.headers["x-api-key"], "synthetic-local-only");
        assert!(!output.headers.contains_key("authorization"));
        assert_eq!(
            output.headers["user-agent"],
            "claude-cli/2.1.332 (external, cli)"
        );
        assert_eq!(output.headers["anthropic-version"], "2023-06-01");
        let betas = output.headers["anthropic-beta"].to_str().unwrap();
        assert_eq!(
            betas,
            "oauth-2025-04-20,interleaved-thinking-2025-05-14,caller-feature"
        );
        assert!(String::from_utf8(output.body.to_vec())
            .unwrap()
            .contains("x-anthropic-billing-header:"));
    }

    #[tokio::test]
    async fn native_profile_has_no_new_decoder_or_attribution_header_owner() {
        let credential = oauth();
        let mut input = wire();
        input.body = Bytes::from_static(br#"{"model":"claude-fixture","system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.280.abc; cc_entrypoint=sdk-cli; cch=12345;"},{"type":"text","text":"You are a Claude agent, built on Anthropic's Claude Agent SDK."}],"messages":[{"role":"user","content":"hello"}]}"#);
        let original = input.body.clone();
        let headers = input.headers.clone();
        let (output, context) = prepare(
            AnthropicOauthProfileMode::Reference,
            &Provider::Anthropic,
            Some(&credential),
            false,
            "POST",
            "/v1/messages",
            64,
            input,
        )
        .await
        .unwrap();
        assert_eq!(output.body, original);
        assert_eq!(output.body.as_ptr(), original.as_ptr());
        assert_eq!(output.headers, headers);
        assert!(context.is_none());
    }

    type Prepared = Result<(ForwardRequest, Option<super::AppliedProfile>), super::ProfileError>;

    /// Prepare one selected-OAuth reference attempt the way `proxy.rs` does.
    /// The proxy's only `ProxyError::Compatibility` producer is this `Err`.
    async fn reference_attempt(
        body: &'static [u8],
        path_and_query: &str,
    ) -> (Bytes, HeaderMap, Prepared) {
        let credential = oauth();
        let mut input = wire();
        input.body = Bytes::from_static(body);
        let original = input.body.clone();
        let headers = input.headers.clone();
        let result = prepare(
            AnthropicOauthProfileMode::Reference,
            &Provider::Anthropic,
            Some(&credential),
            false,
            "POST",
            path_and_query,
            64,
            input,
        )
        .await;
        (original, headers, result)
    }

    #[tokio::test]
    async fn server_tool_history_bypasses_on_the_canonical_wire_without_a_refusal() {
        // DEF-2088: one WebSearch turn must not make every later turn a 400.
        let bodies: [&[u8]; 4] = [
            br#"{"model":"claude-fixture","messages":[{"role":"user","content":"find it"},{"role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"q"}},{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[]},{"type":"text","text":"found"}]},{"role":"user","content":"thanks"}]}"#,
            br#"{"model":"claude-fixture","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t","content":[{"type":"web_search_tool_result","tool_use_id":"s","content":[]}]}]}]}"#,
            br#"{"model":"claude-fixture","tools":[{"type":"web_search_20250305","name":"web_search"}],"messages":[{"role":"user","content":"hello"}]}"#,
            br#"{"model":"claude-fixture","mcp_servers":[{"type":"url","url":"https://invalid.example/mcp","name":"remote"}],"messages":[{"role":"user","content":"hello"}]}"#,
        ];
        for body in bodies {
            for path in ["/v1/messages", "/v1/messages?beta=true"] {
                let (original, headers, result) = reference_attempt(body, path).await;
                let (output, context) = result.expect("bypass is never a compatibility refusal");
                assert!(context.is_none(), "no decoder for a bypassed attempt");
                assert_eq!(output.body, original);
                assert_eq!(output.body.as_ptr(), original.as_ptr());
                assert_eq!(output.headers, headers);
                assert_eq!(output.path, "/v1/messages");
            }
        }
    }

    #[tokio::test]
    async fn duplicate_json_key_bypasses_without_an_alias_edit() {
        // DEF-2076: never alias the occurrence the upstream ignores.
        let bodies: [&[u8]; 2] = [
            br#"{"model":"claude-fixture","tools":[{"name":"x","name":"lookup","input_schema":{}}],"messages":[{"role":"user","content":"hello"}]}"#,
            br#"{"model":"claude-fixture","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t","name":"x","na\u006de":"lookup","input":{}}]}]}"#,
        ];
        for body in bodies {
            let (original, headers, result) = reference_attempt(body, "/v1/messages").await;
            let (output, context) = result.expect("duplicate keys are a bypass, not a 400");
            assert!(context.is_none());
            assert_eq!(output.body, original);
            assert_eq!(output.body.as_ptr(), original.as_ptr());
            assert_eq!(output.headers, headers);
            assert!(!String::from_utf8(output.body.to_vec())
                .unwrap()
                .contains("mcp_T"));
        }
    }

    #[tokio::test]
    async fn malformed_tool_choice_still_refuses_before_dispatch() {
        let (_, _, result) = reference_attempt(
            br#"{"model":"claude-fixture","tools":[{"name":"lookup","input_schema":{}}],"tool_choice":{"type":"tool","name":"undeclared"},"messages":[{"role":"user","content":"hello"}]}"#,
            "/v1/messages",
        )
        .await;
        assert!(matches!(result, Err(super::ProfileError::UnsupportedTools)));
    }

    #[cfg(unix)]
    /// Linux stores a thread name in `comm` as at most `TASK_COMM_LEN - 1`
    /// (15) bytes, so a longer pool name is compared by its kernel-truncated
    /// prefix; the full name is still what the pool sets.
    const TASK_COMM_NAME_LEN: usize = 15;

    fn named_thread_count(name: &str) -> usize {
        let expected: String = name.chars().take(TASK_COMM_NAME_LEN).collect();
        std::fs::read_dir("/proc/self/task")
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                std::fs::read_to_string(entry.path().join("comm"))
                    .is_ok_and(|thread_name| thread_name.trim() == expected)
            })
            .count()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn formatter_pool_thread_count_is_constant_across_one_thousand_attempts() {
        let (_, _, result) = reference_attempt(RECORDED_CORPUS[0], "/v1/messages").await;
        result.unwrap();
        // The pool is built once, by the first eligible attempt of the
        // process. A new thread sets its own kernel name when it first runs,
        // so right after the pool is built some of its threads can still
        // carry the parent's name (seen as before=10, 12 and 14 against
        // after=16 on loaded workers, VIBE-2820). Wait, bounded, until every
        // thread has named itself: only then is the count taken before the
        // attempts the pool's own. The wait is on the OS clock, outside the
        // runtime's timers.
        let size = match super::FORMAT_POOL.get() {
            Some(Ok(pool)) => pool.size,
            _ => panic!("the first attempt did not build the formatter pool"),
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while named_thread_count("claude-wire-profile") < size
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let before = named_thread_count("claude-wire-profile");
        assert_eq!(
            before, size,
            "OBSERVED {before} threads named for the formatter pool 30 seconds after it was \
             built; EXPECTED the {size} it started"
        );
        for _ in 0..1_000 {
            let (_, _, result) = reference_attempt(RECORDED_CORPUS[1], "/v1/messages").await;
            result.unwrap();
        }
        let after = named_thread_count("claude-wire-profile");
        println!("formatter pool threads: before={before}, after={after}");
        assert_eq!(before, after);
        assert!(before > 0);
    }

    #[tokio::test]
    async fn formatter_pool_preserves_recorded_corpus_bytes() {
        let mut digest = Sha256::new();
        for body in RECORDED_CORPUS {
            let expected = match super::request::adapt_request(Bytes::from_static(body)).unwrap() {
                super::request::Adaptation::Profiled(adapted) => adapted.body,
                super::request::Adaptation::Bypass(_) => panic!("recorded corpus must be profiled"),
            };
            let (_, _, result) = reference_attempt(body, "/v1/messages").await;
            let actual = result.unwrap().0.body;
            assert_eq!(actual, expected);
            digest.update(&actual);
        }
        println!("recorded corpus output sha256: {:x}", digest.finalize());
    }

    #[test]
    fn formatter_permits_follow_pool_admission_within_the_clamp() {
        // DEF-2075: a quarter of the pool ceiling, floor 4, cap 16.
        for (max_in_flight, permits) in [
            (0, 4),
            (1, 4),
            (16, 4),
            (17, 5),
            (20, 5),
            (21, 6),
            (63, 16),
            (64, 16),
            (65, 16),
            (256, 16),
            (usize::MAX, 16),
        ] {
            assert_eq!(
                super::formatter_permits(max_in_flight),
                permits,
                "max_in_flight={max_in_flight}"
            );
        }
    }
}
