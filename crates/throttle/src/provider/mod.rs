//! Provider abstraction — encapsulates all per-provider protocol differences.
//!
//! Adding a new provider means adding a row to [`data::MATRIX`] plus any
//! protocol-specific behavior in [`headers`]/[`ratelimit`]. Everything else
//! (routing, quota, state, monitor) is provider-agnostic.

pub mod anthropic_refresh;
pub mod anthropic_usage;
pub mod claude_plan;
mod data;
#[cfg(test)]
mod fixture_corpus;
mod headers;
pub mod kimi_device;
pub mod kimi_usage;
pub mod muse_cli;
mod ratelimit;
pub mod zai_usage;
/// The ONE Anthropic unified-family parser for the Fable share fields
/// (0.3.2-A D3); the proxy's cooldown policy consumes the typed
/// `FableShareRejection` result.
pub(crate) use ratelimit::parse_fable_share;
/// The ONE shared Codex rate-limit definition, re-exported so the streamed
/// `codex.rate_limits` ingestion in `proxy.rs` uses the same rules as the
/// header parser (DEF-527/DEF-528).
pub(crate) use ratelimit::{codex_rate_limit_info, CodexWindow};

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::credential::Credential;
use crate::oauth::OAuthCredential;
use crate::state::RateLimitInfo;

fn duration_millis_u64(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

fn wall_millis_at(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map(duration_millis_u64)
        .unwrap_or(u64::MAX)
}

pub use kimi_device::{KimiDeviceIdentity, KIMI_DEVICE_HEADER_NAMES};

// ---------------------------------------------------------------------------
// AuthKind — how a provider authenticates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthKind {
    /// OAuth with access + refresh tokens (Anthropic, OpenAI chatgpt.com).
    OAuth,
    /// Static API key.
    ApiKey,
    /// No authentication (local servers).
    None,
}

// ---------------------------------------------------------------------------
// WireProtocol — request/response format
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireProtocol {
    /// Anthropic native Messages API format.
    Anthropic,
    /// OpenAI-compatible Chat Completions format.
    OpenAICompat,
    /// OpenAI Responses protocol used by stock Codex.
    OpenAIResponses,
}

// ---------------------------------------------------------------------------
// Provider enum
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    /// Anthropic claude.ai — OAuth, Anthropic wire format.
    #[default]
    Anthropic,
    /// Anthropic API (api.anthropic.com) — Console API key (Bearer), Anthropic wire format.
    #[serde(rename = "anthropic-api")]
    AnthropicApi,
    /// OpenAI chatgpt.com — OAuth, OpenAI Responses wire format.
    OpenAI,
    /// OpenAI API (api.openai.com) — API key, OpenAI-compat wire format.
    #[serde(rename = "openai-api")]
    OpenAIApi,
    /// Ollama Cloud (api.ollama.com) — API key, OpenAI-compat wire format.
    #[serde(rename = "ollama")]
    OllamaCloud,
    /// Groq (api.groq.com) — API key, OpenAI-compat wire format.
    Groq,
    /// Mistral AI (api.mistral.ai) — API key, OpenAI-compat wire format.
    Mistral,
    /// Together AI (api.together.xyz) — API key, OpenAI-compat wire format.
    Together,
    /// OpenRouter (openrouter.ai) — API key, OpenAI-compat wire format.
    OpenRouter,
    /// DeepSeek (api.deepseek.com) — API key, OpenAI-compat wire format.
    DeepSeek,
    /// Fireworks AI (api.fireworks.ai) — API key, OpenAI-compat wire format.
    Fireworks,
    /// Google Gemini (generativelanguage.googleapis.com) — API key, OpenAI-compat wire format.
    Gemini,
    /// Kimi Code (api.kimi.com) — OAuth device-code, Anthropic wire format.
    ///
    /// Anthropic Messages on the wire (measured: `POST /coding/v1/messages`
    /// returns an Anthropic `message` object and byte-identical Anthropic SSE),
    /// so it rides the existing forwarder, passthrough bridge and `SseScanner`
    /// unmodified. What it does NOT have is rate-limit response headers — see
    /// [`Provider::parse_rate_limits`].
    #[serde(rename = "kimi")]
    Kimi,
    /// Meta Muse Code (api.meta.ai) — API key (Bearer), Anthropic wire format.
    ///
    /// Anthropic Messages on the wire (`POST https://api.meta.ai/v1/messages`,
    /// documented at dev.meta.ai coding-agents), so like Kimi it rides the
    /// passthrough bridge unmodified. It is a subscription pool: no overflow,
    /// no daily budget, and no local-CLI import in this matrix.
    #[serde(rename = "muse-code")]
    MuseCode,
    /// Z.ai GLM Coding Plan (api.z.ai/api/anthropic) — API key (Bearer),
    /// Anthropic wire format. A subscription pool like Kimi: no overflow and no
    /// daily budget; the 5-hour/weekly quota is not carried in response headers.
    #[serde(rename = "zai")]
    Zai,
    /// Generic local OpenAI-compatible server (Ollama local, LM Studio, llama.cpp).
    Local,
}

impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(data::facts(self).display)
    }
}

impl Provider {
    /// Parse a provider name (case-insensitive, alias-aware). Unknown names
    /// fall back to the default provider.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        data::from_name(s)
    }

    /// Parse a provider name as [`Provider::from_str`] does (case-insensitive,
    /// alias-aware), but an unknown name is `None` rather than the default
    /// provider. A reader whose choice decides money refuses `None` by name
    /// (VIBE-3641).
    pub fn from_known_name(s: &str) -> Option<Self> {
        data::from_known_name(s)
    }

    /// Every provider the edge can serve, in matrix order — one per variant
    /// (`data::MATRIX` carries exactly one row per variant, and `facts()`
    /// panics otherwise). Composition crates that map the edge's provider
    /// vocabulary onto their own iterate this so a new variant cannot land
    /// without an explicit mapping decision.
    pub fn all() -> impl Iterator<Item = Provider> {
        data::MATRIX.iter().map(|facts| facts.provider.clone())
    }

    /// Whether `label` is exactly this crate's canonical `Display` spelling of
    /// some provider (`"anthropic-api"`, `"openai"`, …), returning that
    /// provider. Unlike [`Provider::from_str`] this accepts NO alias, NO case
    /// folding and has NO default fallback: an unknown label is `None`, so a
    /// caller normalizing a wire label can never mistake it for the default
    /// provider.
    pub fn from_display_label(label: &str) -> Option<Self> {
        data::MATRIX
            .iter()
            .find(|facts| facts.display == label)
            .map(|facts| facts.provider.clone())
    }

    /// The STATE ENGINE's stable provider label for this provider — the label
    /// `crate::cli::engine_account_labels` partitions accounts by, and the one
    /// every `EnginePayload` carries in its `provider` field.
    ///
    /// It is NOT the `Display` spelling: the engine collapses a family's
    /// subscription and API-key attachments onto one label
    /// (`Anthropic`/`AnthropicApi` → `"claude"`, `OpenAI`/`OpenAIApi` →
    /// `"codex"`) because an account's quota windows belong to the family, not
    /// to the attachment that reached them. Every other provider uses its
    /// canonical `Display` spelling.
    ///
    /// It lives HERE, beside `Display` and [`Provider::from_display_label`],
    /// so a composition crate mapping the engine's vocabulary onto its own
    /// reads ONE definition instead of restating the partition — the drift
    /// that let the RC fleet exporter put `"claude"` on a wire whose closed
    /// vocabulary is `anthropic|openai|kimi|deepseek`.
    pub fn engine_label(&self) -> &'static str {
        match self {
            Provider::Anthropic | Provider::AnthropicApi => "claude",
            Provider::OpenAI | Provider::OpenAIApi => "codex",
            other => data::facts(other).display,
        }
    }

    /// The provider whose [`Provider::engine_label`] is exactly `label`, or
    /// `None` for a label no provider carries (including the engine's
    /// pool-namespace fallback for an account absent from the config set).
    ///
    /// Ambiguous by construction on the family labels — `"claude"` is both
    /// `Anthropic` and `AnthropicApi` — and it answers the FIRST matrix row.
    /// That is deliberate and safe for its one purpose: every caller maps the
    /// answer onto a FAMILY, where the two attachments agree by definition.
    /// It is not a round trip and must never be used as one;
    /// [`Provider::from_display_label`] is the exact inverse of `Display`.
    pub fn from_engine_label(label: &str) -> Option<Self> {
        Provider::all().find(|provider| provider.engine_label() == label)
    }

    /// How this provider authenticates.
    pub fn auth_kind(&self) -> AuthKind {
        data::facts(self).auth.clone()
    }

    /// Wire protocol used for requests/responses.
    pub fn wire_protocol(&self) -> WireProtocol {
        data::facts(self).wire
    }

    /// Default model name to substitute when an incoming `claude-*` model isn't
    /// available here. `""` for `Local` (the model name passes through unchanged).
    pub fn default_model(&self) -> &'static str {
        data::facts(self).model
    }

    /// True when this provider understands `claude-*` model names natively.
    pub fn accepts_claude_models(&self) -> bool {
        data::facts(self).accepts_claude
    }

    /// Well-known environment variable holding this provider's API key, if any.
    pub fn api_key_env_var(&self) -> Option<&'static str> {
        data::facts(self).env
    }

    // Keep provider credentials and provider-selection controls out of
    // isolated Throttle children. The matrix half grows automatically when a
    // provider row is added. The non-matrix names cover the reserved v1 source,
    // direct credential aliases, credential file-descriptor authority, and the
    // Claude provider modes that can override the local Throttle attachment.
    //
    // Generic AWS SDK names are deliberately not exact members: they also carry
    // non-provider infrastructure authority. Removing every Claude provider-mode
    // selector prevents that ambient chain from selecting Bedrock, Mantle, or
    // Anthropic AWS, while the provider-specific Bedrock bearer remains scrubbed.
    // The Claude worker boundary separately removes every `AWS_` name because
    // Claude can interpret that whole credential chain; ordinary children may
    // still need generic AWS authority for non-provider infrastructure.
    #[cfg(feature = "swarm")]
    pub(crate) fn sensitive_environment_names() -> impl Iterator<Item = &'static str> {
        // HFI is retained as an exact member even though Claude Code 2.1.227
        // only declares it in credential tables: it is explicitly a bearer
        // token and the local Throttle attachment has no reason to inherit it.
        const NON_MATRIX_NAMES: [&str; 29] = [
            "ANTHROPIC_API_KEY2",
            "ANTHROPIC_AUTH_TOKEN",
            "AWS_BEARER_TOKEN_BEDROCK",
            "AZURE_OPENAI_API_KEY",
            "CLAUDE_BG_AUTH_SNAPSHOT_PATH",
            "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
            "CLAUDE_CODE_HFI_BEARER_TOKEN",
            "CLAUDE_CODE_HOST_AUTH_ENV_VAR",
            "CLAUDE_CODE_HOST_CREDS_FILE",
            "CLAUDE_CODE_MANAGED_SETTINGS_PATH",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
            "CLAUDE_CODE_REMOTE_SETTINGS_PATH",
            "CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH",
            "CLAUDE_CODE_SESSION_ACCESS_TOKEN",
            "CLAUDE_CODE_USE_ANTHROPIC_AWS",
            "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
            "CLAUDE_CODE_USE_BEDROCK",
            "CLAUDE_CODE_USE_FOUNDRY",
            "CLAUDE_CODE_USE_GATEWAY",
            "CLAUDE_CODE_USE_MANTLE",
            "CLAUDE_CODE_USE_VERTEX",
            "CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_SECURESTORAGE_CONFIG_DIR",
            "CLAUDE_SESSION_INGRESS_TOKEN_FILE",
            "GOOGLE_API_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "XDG_CONFIG_HOME",
        ];
        data::MATRIX
            .iter()
            .filter_map(|row| row.env)
            .chain(NON_MATRIX_NAMES)
    }

    // Prefix ownership catches future direct aliases in every provider-owned
    // namespace plus current Claude modes (Foundry, Anthropic AWS/Google, WIF,
    // and token-file variants) without turning the contract into an unbounded
    // inventory of one vendor release.
    #[cfg(feature = "swarm")]
    pub(crate) fn sensitive_environment_prefixes() -> impl Iterator<Item = &'static str> {
        [
            "ANTHROPIC_",
            "AZURE_OPENAI_",
            "CLAUDE_BG_",
            "CLAUDE_CODE_API_KEY_",
            "CLAUDE_CODE_HOST_",
            "CLAUDE_CODE_MANAGED_SETTINGS_",
            "CLAUDE_CODE_OAUTH_",
            "CLAUDE_CODE_REMOTE_SETTINGS_",
            "CLAUDE_CODE_SESSION_",
            "CLAUDE_CODE_USE_ANTHROPIC_",
            "CLAUDE_CODE_WEBSOCKET_",
            "CLAUDE_CONFIG_",
            "CLAUDE_SECURESTORAGE_",
            "CLAUDE_SESSION_",
            "DEEPSEEK_",
            "FIREWORKS_",
            "GEMINI_",
            "GOOGLE_",
            "GROQ_",
            "KIMI_",
            // Muse Code: `META_API_KEY` / models.dev `META_MODEL_API_KEY`, and the
            // muse CLI's credential-store selector `MUSE_AUTH_PATH`.
            "META_",
            "MISTRAL_",
            "MUSE_",
            "OLLAMA_",
            "OPENAI_",
            "OPENROUTER_",
            "TOGETHER_",
            // Z.ai (`ZAI_API_KEY`) and its mainland Zhipu/BigModel twin.
            "ZAI_",
            "ZHIPU_",
        ]
        .into_iter()
    }

    // Current Claude Code host-managed auth chooses the credential variable by
    // name. Callers must capture these selector values before removing the
    // selectors themselves, validate them as environment keys, and remove the
    // named variables without a value lookup by the nominated name. The scrub
    // boundary neither uses nor logs the discarded credential values.
    #[cfg(feature = "swarm")]
    pub(crate) fn indirect_sensitive_environment_name_sources() -> impl Iterator<Item = &'static str>
    {
        ["CLAUDE_CODE_HOST_AUTH_ENV_VAR"].into_iter()
    }

    #[cfg(feature = "swarm")]
    pub(crate) fn environment_name_is_sensitive(name: &str) -> bool {
        Self::sensitive_environment_names().any(|candidate| candidate == name)
            || Self::sensitive_environment_prefixes().any(|prefix| name.starts_with(prefix))
    }

    /// Default upstream API base URL.
    pub fn default_upstream_url(&self) -> &'static str {
        data::facts(self).upstream
    }

    /// Default local proxy port.
    pub fn default_port(&self) -> u16 {
        data::facts(self).port
    }

    /// Inject provider-specific auth and protocol headers into an upstream
    /// request. The live `token` has already been resolved by the caller.
    ///
    /// `device` carries the per-account Kimi device identity. It is required for
    /// [`Provider::Kimi`] and ignored by every other provider: a Kimi request
    /// without `X-Msh-Device-Id` would either be attributed to no device or, if
    /// the vendor later starts enforcing it, be attributed to the wrong one, so
    /// this **fails closed** rather than forwarding an unidentified request.
    /// Resolve it with [`KimiDeviceIdentity::for_credential`] against the
    /// account's stored credential.
    pub fn inject_auth_headers(
        &self,
        headers: &mut reqwest::header::HeaderMap,
        token: &str,
        device: Option<&KimiDeviceIdentity>,
    ) -> anyhow::Result<()> {
        headers::inject_auth_headers(self, headers, token, device)
    }

    /// Extra non-auth headers required for prefetch requests.
    pub fn prefetch_extra_headers(&self) -> &'static [(&'static str, &'static str)] {
        match self {
            Provider::Anthropic | Provider::AnthropicApi => &[("anthropic-version", "2023-06-01")],
            _ => &[],
        }
    }

    /// Path + minimal JSON body for a prefetch request that returns rate-limit
    /// headers, or `None` when the provider can't be prefetched cheaply.
    pub fn prefetch_request(&self) -> Option<(&'static str, serde_json::Value)> {
        match self {
            Provider::Anthropic | Provider::AnthropicApi => Some((
                "/v1/messages",
                serde_json::json!({
                    "model": "claude-haiku-4-5-20251001",
                    "max_tokens": 1,
                    "messages": [{"role": "user", "content": "hi"}]
                }),
            )),
            _ => None,
        }
    }

    /// GET path for a lightweight auth-validity check (no rate-limit data
    /// expected), for providers where `prefetch_request` is unavailable.
    pub fn auth_probe_get_path(&self) -> Option<&'static str> {
        data::facts(self).probe
    }

    /// Extract rate-limit utilization from an upstream response's headers, or
    /// `None` when the response carries no recognizable rate-limit data.
    pub fn parse_rate_limits(&self, headers: &HeaderMap) -> Option<RateLimitInfo> {
        let now_ms = wall_millis_at(SystemTime::now());

        self.parse_rate_limits_at(headers, now_ms)
    }

    pub(crate) fn parse_rate_limits_at(
        &self,
        headers: &HeaderMap,
        now_ms: u64,
    ) -> Option<RateLimitInfo> {
        match self {
            Provider::Anthropic | Provider::AnthropicApi => {
                ratelimit::parse_anthropic(headers, now_ms)
            }
            // Codex headers take precedence; fall back to generic OpenAI headers.
            Provider::OpenAI => ratelimit::parse_codex(headers, now_ms)
                .or_else(|| ratelimit::parse_openai(headers, now_ms)),
            Provider::OpenAIApi
            | Provider::OllamaCloud
            | Provider::Groq
            | Provider::Mistral
            | Provider::Together
            | Provider::OpenRouter
            | Provider::DeepSeek
            | Provider::Fireworks => ratelimit::parse_openai(headers, now_ms),
            // Gemini and Local don't return standard rate-limit headers.
            //
            // Kimi returns none either: a measured 200 from
            // `POST /coding/v1/messages` (and from `GET /coding/v1/usages`)
            // carries only date/content-type/server/set-cookie/vary/x-trace-id/
            // x-server-span-id/strict-transport-security/cf-cache-status/cf-ray
            // — no `anthropic-ratelimit-*`, no `x-ratelimit-*`. Its quota is
            // polled from `GET /coding/v1/usages` instead by the OAuth-only
            // managed-usage actor. That actor is a different ingestion and
            // authentication shape from both this parser and the generic auth
            // probe, so it is deliberately not folded into either one.
            Provider::Gemini | Provider::Kimi | Provider::Local => None,
            // Muse documents `x-ratelimit-{limit,remaining}-{requests,tokens}`,
            // but those are per-minute request/token counters. `parse_openai`
            // would project them onto the 5-hour utilization window, which
            // misstates the subscription window entirely, so Muse publishes no
            // header-derived window (no captured usage evidence exists yet).
            //
            // Z.ai documents no rate-limit headers; its 5-hour/weekly quota is
            // a separate `GET /api/monitor/usage/quota/limit` read.
            Provider::MuseCode | Provider::Zai => None,
        }
    }

    /// Read credentials from the provider's local CLI store or well-known env var.
    ///
    /// - OAuth providers: import from the provider's local CLI auth store.
    /// - Muse Code: read the Muse CLI key store (`providers.meta.api_key` in
    ///   `$MUSE_AUTH_PATH`, `$XDG_CONFIG_HOME/muse/auth.json` or
    ///   `~/.config/muse/auth.json`), then the well-known environment variable.
    ///   Nothing is copied into the Throttle store, so a `muse login` rotation
    ///   is seen on the next read (see [`muse_cli`]).
    /// - Other API-key providers: read the well-known environment variable.
    /// - Local: always `None`.
    pub fn read_local_credentials(&self) -> Option<Credential> {
        match self.auth_kind() {
            AuthKind::OAuth => match self {
                Provider::Anthropic => {
                    crate::oauth::read_claude_credentials().map(Credential::Oauth)
                }
                Provider::OpenAI => crate::oauth::read_codex_credentials().map(Credential::Oauth),
                // Kimi deliberately has no local-CLI import: `~/.kimi-code`
                // belongs to the Kimi CLI, and adopting its credential would
                // also adopt its device slot (see `kimi_device`). A Kimi
                // account authenticates through throttle's own device flow.
                Provider::Kimi => None,
                _ => None,
            },
            AuthKind::ApiKey => {
                let from_env = || {
                    self.api_key_env_var()
                        .and_then(|var| std::env::var(var).ok())
                        .map(|key| Credential::Apikey { key })
                };
                match self {
                    Provider::MuseCode => crate::oauth::read_muse_api_key()
                        .map(|key| Credential::Apikey { key })
                        .or_else(from_env),
                    _ => from_env(),
                }
            }
            AuthKind::None => None,
        }
    }

    /// Refresh an expired access token via the provider's token endpoint.
    /// Errors for API-key and Local providers.
    ///
    /// Kimi needs no extra parameter here even though its token endpoint
    /// requires the per-account device header block: the device id lives on the
    /// very credential being refreshed, so it is impossible to reach the token
    /// endpoint for an account without also having that account's identity to
    /// hand. That is why the id is stored on [`OAuthCredential`] rather than
    /// resolved separately.
    pub async fn refresh_token(&self, cred: &OAuthCredential) -> anyhow::Result<OAuthCredential> {
        match self {
            Provider::Anthropic => crate::oauth::refresh_token(cred).await,
            Provider::OpenAI => crate::oauth::refresh_openai_token(cred).await,
            Provider::Kimi => {
                // Fail closed, matching `inject_auth_headers`. A refresh sent
                // without `X-Msh-Device-Id` would ask the vendor to re-issue a
                // token whose `device_id` claim throttle cannot predict, which
                // is a worse outcome than a visible error: `add-account` always
                // mints the id, so a Kimi credential without one means the
                // record was written by something other than the attach path.
                let device = KimiDeviceIdentity::for_oauth(cred).ok_or_else(|| {
                    anyhow::anyhow!(
                        "kimi: credential has no device id — refusing to refresh without \
                         X-Msh-Device-Id; re-run `throttle add-account --provider kimi` for this \
                         account to mint one"
                    )
                })?;
                crate::oauth::refresh_kimi_token(cred, &device.headers()).await
            }
            _ => anyhow::bail!("provider {} does not support token refresh", self),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
use ratelimit::parse_reset_duration as parse_openai_reset_duration;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ProviderEnvironmentContract {
        schema: String,
        throttle_api_key_env_names: Vec<String>,
        reserved_v1_child_env_names: Vec<String>,
        additional_sensitive_env_names: Vec<String>,
        additional_sensitive_env_prefixes: Vec<String>,
        indirect_sensitive_env_name_sources: Vec<String>,
    }

    fn provider_environment_contract_matches(expected: &[String], actual: &[String]) -> bool {
        expected == actual
    }

    #[test]
    fn provider_api_key_inventory_matches_seta_launcher_contract() {
        let fixture = include_str!(
            "../../tests/fixtures/reserved_capacity/provider_credential_environment_v1.json"
        );
        let mut unknown_field: serde_json::Value =
            serde_json::from_str(fixture).expect("shared provider environment fixture JSON");
        unknown_field
            .as_object_mut()
            .expect("provider environment contract must be an object")
            .insert(
                "future_sensitive_environment_names".to_owned(),
                serde_json::json!(["FUTURE_PROVIDER_AUTHORITY"]),
            );
        assert!(
            serde_json::from_value::<ProviderEnvironmentContract>(unknown_field).is_err(),
            "an unowned provider-authority category must make the shared contract detector red"
        );
        assert!(
            serde_json::from_str::<ProviderEnvironmentContract>(&format!("{fixture}\n{{}}"))
                .is_err(),
            "trailing JSON must not let the shared contract detector accept only a prefix"
        );
        let contract: ProviderEnvironmentContract = serde_json::from_str(fixture)
            .expect("shared provider environment contract must be strict valid JSON");
        assert_eq!(
            contract.schema,
            "throttle.provider-credential-environment/v1"
        );
        assert_eq!(
            contract.reserved_v1_child_env_names,
            ["ANTHROPIC_API_KEY2", "OPENAI_API_KEY"]
        );
        assert_eq!(
            contract.additional_sensitive_env_names,
            [
                "ANTHROPIC_AUTH_TOKEN",
                "AWS_BEARER_TOKEN_BEDROCK",
                "AZURE_OPENAI_API_KEY",
                "CLAUDE_BG_AUTH_SNAPSHOT_PATH",
                "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
                "CLAUDE_CODE_HFI_BEARER_TOKEN",
                "CLAUDE_CODE_HOST_AUTH_ENV_VAR",
                "CLAUDE_CODE_HOST_CREDS_FILE",
                "CLAUDE_CODE_MANAGED_SETTINGS_PATH",
                "CLAUDE_CODE_OAUTH_TOKEN",
                "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
                "CLAUDE_CODE_REMOTE_SETTINGS_PATH",
                "CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH",
                "CLAUDE_CODE_SESSION_ACCESS_TOKEN",
                "CLAUDE_CODE_USE_ANTHROPIC_AWS",
                "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
                "CLAUDE_CODE_USE_BEDROCK",
                "CLAUDE_CODE_USE_FOUNDRY",
                "CLAUDE_CODE_USE_GATEWAY",
                "CLAUDE_CODE_USE_MANTLE",
                "CLAUDE_CODE_USE_VERTEX",
                "CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR",
                "CLAUDE_CONFIG_DIR",
                "CLAUDE_SECURESTORAGE_CONFIG_DIR",
                "CLAUDE_SESSION_INGRESS_TOKEN_FILE",
                "GOOGLE_API_KEY",
                "GOOGLE_APPLICATION_CREDENTIALS",
                "XDG_CONFIG_HOME"
            ]
        );
        assert_eq!(
            contract.additional_sensitive_env_prefixes,
            [
                "ANTHROPIC_",
                "AZURE_OPENAI_",
                "CLAUDE_BG_",
                "CLAUDE_CODE_API_KEY_",
                "CLAUDE_CODE_HOST_",
                "CLAUDE_CODE_MANAGED_SETTINGS_",
                "CLAUDE_CODE_OAUTH_",
                "CLAUDE_CODE_REMOTE_SETTINGS_",
                "CLAUDE_CODE_SESSION_",
                "CLAUDE_CODE_USE_ANTHROPIC_",
                "CLAUDE_CODE_WEBSOCKET_",
                "CLAUDE_CONFIG_",
                "CLAUDE_SECURESTORAGE_",
                "CLAUDE_SESSION_",
                "DEEPSEEK_",
                "FIREWORKS_",
                "GEMINI_",
                "GOOGLE_",
                "GROQ_",
                "KIMI_",
                "META_",
                "MISTRAL_",
                "MUSE_",
                "OLLAMA_",
                "OPENAI_",
                "OPENROUTER_",
                "TOGETHER_",
                "ZAI_",
                "ZHIPU_"
            ]
        );
        assert_eq!(
            contract.indirect_sensitive_env_name_sources,
            ["CLAUDE_CODE_HOST_AUTH_ENV_VAR"]
        );

        let mut actual = data::MATRIX
            .iter()
            .filter_map(|row| row.env.map(str::to_owned))
            .collect::<Vec<_>>();
        actual.sort();
        assert!(
            provider_environment_contract_matches(&contract.throttle_api_key_env_names, &actual),
            "Throttle's API-key provider matrix drifted from Seta's launcher contract"
        );

        let mut sabotage = actual.clone();
        sabotage.push("UNREGISTERED_API_KEY".to_owned());
        sabotage.sort();
        assert!(
            !provider_environment_contract_matches(&contract.throttle_api_key_env_names, &sabotage),
            "provider-matrix drift sabotage must turn the contract detector red"
        );

        #[cfg(feature = "swarm")]
        {
            let mut contracted_sensitive = contract.throttle_api_key_env_names.clone();
            contracted_sensitive.extend(contract.reserved_v1_child_env_names);
            contracted_sensitive.extend(contract.additional_sensitive_env_names);
            contracted_sensitive.sort();
            contracted_sensitive.dedup();

            let mut production_sensitive = Provider::sensitive_environment_names()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            production_sensitive.sort();
            production_sensitive.dedup();
            assert_eq!(
                production_sensitive, contracted_sensitive,
                "ordinary-child scrubbing drifted from the shared provider environment contract"
            );

            let production_prefixes = Provider::sensitive_environment_prefixes()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert_eq!(
                production_prefixes, contract.additional_sensitive_env_prefixes,
                "ordinary-child prefix scrubbing drifted from the shared provider environment contract"
            );

            let production_indirect_sources =
                Provider::indirect_sensitive_environment_name_sources()
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
            assert_eq!(
                production_indirect_sources, contract.indirect_sensitive_env_name_sources,
                "ordinary-child indirect-name scrubbing drifted from the shared provider environment contract"
            );

            for name in contracted_sensitive {
                assert!(
                    Provider::environment_name_is_sensitive(&name),
                    "contracted provider environment name {name} is not scrubbed"
                );
            }
            for prefix in &contract.additional_sensitive_env_prefixes {
                let sabotage = format!("{prefix}UNREGISTERED_PROVIDER_AUTHORITY");
                assert!(
                    Provider::environment_name_is_sensitive(&sabotage),
                    "provider-prefix drift sabotage {sabotage} did not reach production scrubbing"
                );
            }
            for current_direct_alias in [
                "ANTHROPIC_AWS_API_KEY",
                "ANTHROPIC_FOUNDRY_API_KEY",
                "ANTHROPIC_FOUNDRY_AUTH_TOKEN",
                "ANTHROPIC_IDENTITY_TOKEN",
                "CLAUDE_CODE_HOST_AUTH_REFRESH_TIMEOUT_MS",
                "CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
                "OPENAI_ORG_ID",
            ] {
                assert!(
                    Provider::environment_name_is_sensitive(current_direct_alias),
                    "current direct provider alias {current_direct_alias} escaped prefix ownership"
                );
            }
            for generic_cloud_name in [
                "AWS_ACCESS_KEY_ID",
                "AWS_CONFIG_FILE",
                "AWS_PROFILE",
                "AWS_ROLE_ARN",
                "AWS_SECRET_ACCESS_KEY",
                "AWS_SESSION_TOKEN",
                "AWS_SHARED_CREDENTIALS_FILE",
                "AWS_WEB_IDENTITY_TOKEN_FILE",
            ] {
                assert!(
                    !Provider::environment_name_is_sensitive(generic_cloud_name),
                    "generic cloud authority {generic_cloud_name} must not be reclassified as a Throttle provider environment name"
                );
            }
        }
    }

    #[test]
    fn provider_reset_wall_sample_saturates_instead_of_wrapping() {
        let exact = Duration::from_millis(u64::MAX);
        let oversized = Duration::new(u64::MAX, 999_000_000);
        assert_eq!(duration_millis_u64(exact), u64::MAX);
        assert!(oversized.as_millis() > u128::from(u64::MAX));
        assert_eq!(duration_millis_u64(oversized), u64::MAX);
        assert_eq!(
            wall_millis_at(UNIX_EPOCH.checked_sub(Duration::from_millis(1)).unwrap()),
            u64::MAX,
            "an invalid provider wall sample must not become plausible epoch time"
        );
    }

    #[test]
    fn provider_parse_rate_limits_uses_the_checked_wall_sample() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nuse ratelimit::parse_reset_duration")
                .map_or(source, |(production, _)| production);
            let Some(parse_rate_limits) = production
                .split_once("pub fn parse_rate_limits(&self, headers: &HeaderMap)")
                .and_then(|(_, tail)| {
                    tail.split_once("/// Read credentials")
                        .map(|(body, _)| body)
                })
            else {
                return false;
            };

            production.contains(
                "u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)",
            ) && production.contains(
                "now.duration_since(UNIX_EPOCH)\n        .map(duration_millis_u64)\n        .unwrap_or(u64::MAX)",
            ) && parse_rate_limits
                .contains("let now_ms = wall_millis_at(SystemTime::now());")
                && !parse_rate_limits.contains("as_millis() as u64")
        }

        let source = include_str!("mod.rs");
        assert!(
            contract(source),
            "the real provider parser must sample wall time through the checked boundary"
        );
        let sabotage = source.replacen(
            "let now_ms = wall_millis_at(SystemTime::now());",
            "let now_ms = SystemTime::now()\n            .duration_since(UNIX_EPOCH)\n            .unwrap_or_default()\n            .as_millis() as u64;",
            1,
        );
        assert_ne!(sabotage, source, "provider call-site sabotage must exist");
        assert!(
            !contract(&sabotage),
            "restoring a raw wall-millisecond cast at Provider::parse_rate_limits must turn the detector red"
        );
    }

    #[test]
    fn test_provider_from_str() {
        assert_eq!(Provider::from_str("anthropic"), Provider::Anthropic);
        assert_eq!(Provider::from_str("ANTHROPIC"), Provider::Anthropic);
        assert_eq!(Provider::from_str("openai"), Provider::OpenAI);
        assert_eq!(Provider::from_str("codex"), Provider::OpenAI);
        assert_eq!(Provider::from_str("openai-api"), Provider::OpenAIApi);
        assert_eq!(Provider::from_str("ollama"), Provider::OllamaCloud);
        assert_eq!(Provider::from_str("ollama-cloud"), Provider::OllamaCloud);
        assert_eq!(Provider::from_str("groq"), Provider::Groq);
        assert_eq!(Provider::from_str("mistral"), Provider::Mistral);
        assert_eq!(Provider::from_str("together"), Provider::Together);
        assert_eq!(Provider::from_str("openrouter"), Provider::OpenRouter);
        assert_eq!(Provider::from_str("deepseek"), Provider::DeepSeek);
        assert_eq!(Provider::from_str("fireworks"), Provider::Fireworks);
        assert_eq!(Provider::from_str("gemini"), Provider::Gemini);
        assert_eq!(Provider::from_str("kimi"), Provider::Kimi);
        assert_eq!(Provider::from_str("muse-code"), Provider::MuseCode);
        assert_eq!(Provider::from_str("zai"), Provider::Zai);
        assert_eq!(Provider::from_str("local"), Provider::Local);
        assert_eq!(Provider::from_str("unknown"), Provider::Anthropic);
    }

    #[test]
    fn test_provider_display() {
        assert_eq!(Provider::Anthropic.to_string(), "anthropic");
        assert_eq!(Provider::OpenAI.to_string(), "openai");
        assert_eq!(Provider::OpenAIApi.to_string(), "openai-api");
        assert_eq!(Provider::OllamaCloud.to_string(), "ollama");
        assert_eq!(Provider::Groq.to_string(), "groq");
        assert_eq!(Provider::Mistral.to_string(), "mistral");
        assert_eq!(Provider::Together.to_string(), "together");
        assert_eq!(Provider::OpenRouter.to_string(), "openrouter");
        assert_eq!(Provider::DeepSeek.to_string(), "deepseek");
        assert_eq!(Provider::Fireworks.to_string(), "fireworks");
        assert_eq!(Provider::Gemini.to_string(), "gemini");
        assert_eq!(Provider::Kimi.to_string(), "kimi");
        assert_eq!(Provider::MuseCode.to_string(), "muse-code");
        assert_eq!(Provider::Zai.to_string(), "zai");
        assert_eq!(Provider::Local.to_string(), "local");
    }

    #[test]
    fn test_auth_kind() {
        assert_eq!(Provider::Anthropic.auth_kind(), AuthKind::OAuth);
        assert_eq!(Provider::OpenAI.auth_kind(), AuthKind::OAuth);
        assert_eq!(Provider::Local.auth_kind(), AuthKind::None);
        assert_eq!(Provider::Groq.auth_kind(), AuthKind::ApiKey);
        assert_eq!(Provider::OpenAIApi.auth_kind(), AuthKind::ApiKey);
        assert_eq!(Provider::OllamaCloud.auth_kind(), AuthKind::ApiKey);
    }

    #[test]
    fn test_wire_protocol() {
        assert_eq!(Provider::Anthropic.wire_protocol(), WireProtocol::Anthropic);
        assert_eq!(
            Provider::OpenAI.wire_protocol(),
            WireProtocol::OpenAIResponses
        );
        assert_eq!(
            Provider::OpenAIApi.wire_protocol(),
            WireProtocol::OpenAICompat
        );
        assert_eq!(Provider::Groq.wire_protocol(), WireProtocol::OpenAICompat);
        assert_eq!(Provider::Local.wire_protocol(), WireProtocol::OpenAICompat);
    }

    #[test]
    fn test_api_key_env_var() {
        assert_eq!(Provider::Groq.api_key_env_var(), Some("GROQ_API_KEY"));
        assert_eq!(
            Provider::OpenAIApi.api_key_env_var(),
            Some("OPENAI_API_KEY")
        );
        assert_eq!(Provider::Gemini.api_key_env_var(), Some("GEMINI_API_KEY"));
        assert_eq!(Provider::Anthropic.api_key_env_var(), None);
        assert_eq!(
            Provider::AnthropicApi.api_key_env_var(),
            Some("ANTHROPIC_API_KEY")
        );
        assert_eq!(Provider::Local.api_key_env_var(), None);
    }

    #[test]
    fn test_anthropic_api_from_str_and_kind() {
        assert_eq!(Provider::from_str("anthropic-api"), Provider::AnthropicApi);
        assert_eq!(Provider::from_str("anthropic_api"), Provider::AnthropicApi);
        assert_eq!(Provider::AnthropicApi.auth_kind(), AuthKind::ApiKey);
        assert_eq!(
            Provider::AnthropicApi.wire_protocol(),
            WireProtocol::Anthropic
        );
        assert!(Provider::AnthropicApi.accepts_claude_models());
        assert_eq!(
            Provider::AnthropicApi.default_upstream_url(),
            "https://api.anthropic.com"
        );
    }

    #[test]
    fn test_anthropic_api_injects_bearer_and_scrubs_inbound_credentials() {
        use reqwest::header::HeaderName;
        let mut headers = reqwest::header::HeaderMap::new();
        // Simulate duplicate inbound credentials plus OAuth-only headers.
        // Only the selected account's credential may reach the paid provider.
        headers.append("authorization", "Bearer client-token".parse().unwrap());
        headers.append("authorization", "Bearer stale-oauth-token".parse().unwrap());
        headers.append("x-api-key", "client-api-token".parse().unwrap());
        headers.append("x-api-key", "stale-api-token".parse().unwrap());
        headers.insert(
            HeaderName::from_static("anthropic-beta"),
            "oauth-2025-04-20,fine-grained-tool-streaming-2025-05-14"
                .parse()
                .unwrap(),
        );
        headers.insert(
            HeaderName::from_static("anthropic-dangerous-direct-browser-access"),
            "true".parse().unwrap(),
        );

        Provider::AnthropicApi
            .inject_auth_headers(&mut headers, "sk-ant-test123", None)
            .unwrap();

        assert_eq!(
            headers.get("authorization").unwrap(),
            "Bearer sk-ant-test123"
        );
        assert_eq!(headers.get_all("authorization").iter().count(), 1);
        assert!(headers.get("authorization").unwrap().is_sensitive());
        assert!(headers.get("x-api-key").is_none());
        assert_eq!(headers.get("anthropic-version").unwrap(), "2023-06-01");
        assert!(headers
            .get("anthropic-dangerous-direct-browser-access")
            .is_none());
        // oauth beta scrubbed, other beta flags preserved.
        let beta = headers.get("anthropic-beta").unwrap().to_str().unwrap();
        assert!(!beta.contains("oauth-2025-04-20"));
        assert!(beta.contains("fine-grained-tool-streaming-2025-05-14"));
    }

    #[test]
    fn test_anthropic_api_invalid_key_is_redacted_and_refused() {
        let mut headers = reqwest::header::HeaderMap::new();
        let key = "sk-ant-private\r\nInjected: value";
        let error = Provider::AnthropicApi
            .inject_auth_headers(&mut headers, key, None)
            .unwrap_err();
        assert_eq!(error.to_string(), "invalid api key");
        assert!(!format!("{error:?}").contains("sk-ant-private"));
        assert!(headers.is_empty());
    }

    #[test]
    fn test_anthropic_oauth_still_uses_bearer() {
        let mut headers = reqwest::header::HeaderMap::new();
        Provider::Anthropic
            .inject_auth_headers(&mut headers, "oauth-token", None)
            .unwrap();
        assert_eq!(headers.get("authorization").unwrap(), "Bearer oauth-token");
        assert!(headers.get("x-api-key").is_none());
        assert!(headers
            .get("anthropic-beta")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("oauth-2025-04-20"));
    }

    /// Kimi's serve-path header contract: Bearer auth **plus** the complete
    /// per-account device block, and a hard error rather than a silent forward
    /// when no device identity was resolved.
    ///
    /// This is the test that makes the wiring real. Without it, `inject_auth_headers`
    /// could accept a Kimi provider, emit Bearer only, and forward a request that
    /// the vendor attributes to no device at all — with `kimi_device`'s own tests
    /// still green, because they only exercise the header *builder* and never the
    /// injector that has to call it.
    #[test]
    fn test_kimi_injects_bearer_plus_the_full_device_block() {
        let device = KimiDeviceIdentity::with_version("dev-abc", "1.2.3");
        let mut headers = reqwest::header::HeaderMap::new();
        Provider::Kimi
            .inject_auth_headers(&mut headers, "kimi-access", Some(&device))
            .expect("a resolved device identity must be accepted");

        assert_eq!(headers.get("authorization").unwrap(), "Bearer kimi-access");
        // Kimi uses Bearer authentication, never x-api-key.
        assert!(headers.get("x-api-key").is_none());
        // Nor does it inherit Anthropic's OAuth beta markers.
        assert!(headers.get("anthropic-beta").is_none());

        // Every documented device header is present. Asserting against the
        // module's own list rather than a hand-copied one means a header added to
        // the builder and forgotten here cannot pass.
        for name in kimi_device::KIMI_DEVICE_HEADER_NAMES {
            assert!(
                headers.get(*name).is_some(),
                "{name} must be injected on the serve path"
            );
        }
        assert_eq!(
            headers.get("x-msh-device-id").unwrap(),
            "dev-abc",
            "the per-ACCOUNT id must reach the wire verbatim"
        );
        assert_eq!(
            headers.get("x-msh-platform").unwrap(),
            kimi_device::KIMI_PLATFORM
        );
        assert_eq!(headers.get("x-msh-version").unwrap(), "1.2.3");

        // Fail closed: no device identity means no request, not an unidentified
        // one. Sabotage that flips this red is changing the Kimi arm's
        // `ok_or_else(...)?` to a `let Some(..) else { return Ok(()) }`.
        let mut bare = reqwest::header::HeaderMap::new();
        let err = Provider::Kimi
            .inject_auth_headers(&mut bare, "kimi-access", None)
            .expect_err("a Kimi request without a device identity must not be built");
        assert!(
            err.to_string().contains("X-Msh-Device-Id"),
            "the error must name the missing header: {err}"
        );
    }

    #[test]
    fn test_parse_openai_reset_duration_formats() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let r = parse_openai_reset_duration("1m30s").unwrap();
        assert!(
            r >= now + 89 && r <= now + 91,
            "1m30s should be ~90s from now"
        );

        let r = parse_openai_reset_duration("45s").unwrap();
        assert!(
            r >= now + 44 && r <= now + 46,
            "45s should be ~45s from now"
        );

        let r = parse_openai_reset_duration("2m").unwrap();
        assert!(
            r >= now + 119 && r <= now + 121,
            "2m should be ~120s from now"
        );

        let r = parse_openai_reset_duration("0s").unwrap();
        assert!(r >= now && r <= now + 1, "0s should be now");
    }

    #[test]
    fn test_parse_openai_reset_duration_milliseconds_are_not_minutes() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // The production shape that used to bench an account for the 60-minute
        // clamp: `find('m')` read the 'm' of "ms" as minutes (820m -> 49200s).
        let r = parse_openai_reset_duration("820ms").unwrap();
        assert!(
            r >= now && r <= now + 2,
            "820ms must round up to ~1s from now, not 820 minutes"
        );

        let r = parse_openai_reset_duration("16ms").unwrap();
        assert!(r >= now && r <= now + 2, "16ms should be ~1s from now");

        // Fractional seconds round UP (the reset is not over until second 8).
        let r = parse_openai_reset_duration("7.66s").unwrap();
        assert!(r >= now + 7 && r <= now + 9, "7.66s should be ~8s from now");
    }

    #[test]
    fn test_parse_openai_reset_duration_invalid() {
        assert!(parse_openai_reset_duration("bad").is_none());
        assert!(parse_openai_reset_duration("").is_none());
    }

    #[test]
    fn test_openai_utilization_computation() {
        use axum::http::HeaderMap;
        let mut headers = HeaderMap::new();
        headers.insert("x-ratelimit-limit-tokens", "100000".parse().unwrap());
        headers.insert("x-ratelimit-remaining-tokens", "75000".parse().unwrap());
        headers.insert("x-ratelimit-reset-tokens", "45s".parse().unwrap());

        let info = Provider::OpenAI.parse_rate_limits(&headers).unwrap();
        let util = info.utilization_5h.unwrap();
        assert!(
            (util - 0.25).abs() < 0.001,
            "utilization should be 0.25 (75k/100k remaining)"
        );
        assert_eq!(info.status_5h.as_deref(), Some("allowed"));
        assert!(info.reset_5h.is_some());
    }

    #[test]
    fn test_anthropic_rate_limits_absent() {
        let headers = axum::http::HeaderMap::new();
        assert!(Provider::Anthropic.parse_rate_limits(&headers).is_none());
    }

    #[test]
    fn test_openai_rate_limits_absent() {
        let headers = axum::http::HeaderMap::new();
        assert!(Provider::OpenAI.parse_rate_limits(&headers).is_none());
    }

    // -----------------------------------------------------------------------
    // Full DATA snapshot — every variant's static facts pinned in one table.
    // -----------------------------------------------------------------------

    #[test]
    fn test_provider_data_snapshot() {
        struct Row {
            provider: Provider,
            display: &'static str,
            auth: AuthKind,
            wire: WireProtocol,
            upstream: &'static str,
            model: &'static str,
            port: u16,
            env: Option<&'static str>,
            accepts_claude: bool,
            probe: Option<&'static str>,
        }
        let rows = [
            Row {
                provider: Provider::Anthropic,
                display: "anthropic",
                auth: AuthKind::OAuth,
                wire: WireProtocol::Anthropic,
                upstream: "https://api.anthropic.com",
                model: "claude-sonnet-4-6",
                port: 8082,
                env: None,
                accepts_claude: true,
                probe: None,
            },
            Row {
                provider: Provider::AnthropicApi,
                display: "anthropic-api",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::Anthropic,
                upstream: "https://api.anthropic.com",
                model: "claude-haiku-5-5",
                port: 8094,
                env: Some("ANTHROPIC_API_KEY"),
                accepts_claude: true,
                probe: None,
            },
            Row {
                provider: Provider::OpenAI,
                display: "openai",
                auth: AuthKind::OAuth,
                wire: WireProtocol::OpenAIResponses,
                upstream: "https://chatgpt.com",
                model: "gpt-5.4",
                port: 8083,
                env: None,
                accepts_claude: false,
                probe: Some("/backend-api/me"),
            },
            Row {
                provider: Provider::OpenAIApi,
                display: "openai-api",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://api.openai.com",
                model: "gpt-5.4",
                port: 8084,
                env: Some("OPENAI_API_KEY"),
                accepts_claude: false,
                probe: Some("/v1/models"),
            },
            Row {
                provider: Provider::OllamaCloud,
                display: "ollama",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://api.ollama.com",
                model: "llama3.3",
                port: 8085,
                env: Some("OLLAMA_API_KEY"),
                accepts_claude: false,
                probe: Some("/v1/models"),
            },
            Row {
                provider: Provider::Groq,
                display: "groq",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://api.groq.com",
                model: "llama-3.3-70b-versatile",
                port: 8086,
                env: Some("GROQ_API_KEY"),
                accepts_claude: false,
                probe: Some("/openai/v1/models"),
            },
            Row {
                provider: Provider::Mistral,
                display: "mistral",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://api.mistral.ai",
                model: "mistral-large-latest",
                port: 8087,
                env: Some("MISTRAL_API_KEY"),
                accepts_claude: false,
                probe: Some("/v1/models"),
            },
            Row {
                provider: Provider::Together,
                display: "together",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://api.together.xyz",
                model: "meta-llama/Llama-3.3-70B-Instruct-Turbo",
                port: 8088,
                env: Some("TOGETHER_API_KEY"),
                accepts_claude: false,
                probe: Some("/v1/models"),
            },
            Row {
                provider: Provider::OpenRouter,
                display: "openrouter",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://openrouter.ai",
                model: "meta-llama/llama-3.3-70b-instruct",
                port: 8089,
                env: Some("OPENROUTER_API_KEY"),
                accepts_claude: false,
                probe: Some("/api/v1/models"),
            },
            Row {
                provider: Provider::DeepSeek,
                display: "deepseek",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://api.deepseek.com",
                model: "deepseek-chat",
                port: 8090,
                env: Some("DEEPSEEK_API_KEY"),
                accepts_claude: false,
                probe: Some("/v1/models"),
            },
            Row {
                provider: Provider::Fireworks,
                display: "fireworks",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://api.fireworks.ai",
                model: "accounts/fireworks/models/llama-v3p3-70b-instruct",
                port: 8091,
                env: Some("FIREWORKS_API_KEY"),
                accepts_claude: false,
                probe: Some("/v1/models"),
            },
            Row {
                provider: Provider::Gemini,
                display: "gemini",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::OpenAICompat,
                upstream: "https://generativelanguage.googleapis.com",
                model: "gemini-2.0-flash",
                port: 8092,
                env: Some("GEMINI_API_KEY"),
                accepts_claude: false,
                probe: Some("/v1beta/models"),
            },
            Row {
                provider: Provider::Kimi,
                display: "kimi",
                auth: AuthKind::OAuth,
                wire: WireProtocol::Anthropic,
                upstream: "https://api.kimi.com/coding",
                model: "kimi-for-coding",
                port: 8095,
                env: Some("KIMI_API_KEY"),
                accepts_claude: true,
                probe: None,
            },
            Row {
                provider: Provider::MuseCode,
                display: "muse-code",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::Anthropic,
                upstream: "https://api.meta.ai",
                model: "muse-spark-1.3",
                port: 8097,
                env: Some("META_API_KEY"),
                accepts_claude: true,
                probe: Some("/v1/models"),
            },
            Row {
                provider: Provider::Zai,
                display: "zai",
                auth: AuthKind::ApiKey,
                wire: WireProtocol::Anthropic,
                upstream: "https://api.z.ai/api/anthropic",
                model: "glm-5.3",
                port: 8098,
                env: Some("ZAI_API_KEY"),
                accepts_claude: true,
                probe: None,
            },
            Row {
                provider: Provider::Local,
                display: "local",
                auth: AuthKind::None,
                wire: WireProtocol::OpenAICompat,
                upstream: "http://localhost:11434",
                model: "",
                port: 8093,
                env: None,
                accepts_claude: false,
                probe: None,
            },
        ];

        assert_eq!(rows.len(), 16, "all 16 variants must be in the snapshot");

        for r in rows {
            let p = &r.provider;
            assert_eq!(p.to_string(), r.display, "display for {:?}", p);
            assert_eq!(p.auth_kind(), r.auth, "auth_kind for {}", r.display);
            assert_eq!(p.wire_protocol(), r.wire, "wire_protocol for {}", r.display);
            assert_eq!(
                p.default_upstream_url(),
                r.upstream,
                "default_upstream_url for {}",
                r.display
            );
            assert_eq!(
                p.default_model(),
                r.model,
                "default_model for {}",
                r.display
            );
            assert_eq!(p.default_port(), r.port, "default_port for {}", r.display);
            assert_eq!(
                p.api_key_env_var(),
                r.env,
                "api_key_env_var for {}",
                r.display
            );
            assert_eq!(
                p.accepts_claude_models(),
                r.accepts_claude,
                "accepts_claude_models for {}",
                r.display
            );
            assert_eq!(
                p.auth_probe_get_path(),
                r.probe,
                "auth_probe_get_path for {}",
                r.display
            );
            // Display string parses back to the same variant.
            assert_eq!(
                Provider::from_str(r.display),
                r.provider,
                "from_str round-trip for {}",
                r.display
            );
            // serde rename round-trips through JSON (ser string == Display col).
            let json = serde_json::to_string(&r.provider).unwrap();
            assert_eq!(
                json,
                format!("\"{}\"", r.display),
                "serde serialize for {}",
                r.display
            );
            let back: Provider = serde_json::from_str(&json).unwrap();
            assert_eq!(back, r.provider, "serde deserialize for {}", r.display);
        }
    }

    #[test]
    fn test_from_str_aliases_and_case_insensitivity() {
        assert_eq!(Provider::from_str("CODEX"), Provider::OpenAI);
        assert_eq!(Provider::from_str("anthropic_api"), Provider::AnthropicApi);
        assert_eq!(Provider::from_str("Anthropic-API"), Provider::AnthropicApi);
        assert_eq!(Provider::from_str("openai_api"), Provider::OpenAIApi);
        assert_eq!(Provider::from_str("ollamacloud"), Provider::OllamaCloud);
        assert_eq!(Provider::from_str("together-ai"), Provider::Together);
        assert_eq!(Provider::from_str("open-router"), Provider::OpenRouter);
        assert_eq!(Provider::from_str("deep-seek"), Provider::DeepSeek);
        assert_eq!(Provider::from_str("fireworks-ai"), Provider::Fireworks);
        assert_eq!(Provider::from_str("google"), Provider::Gemini);
        // Kimi's declared aliases. Untested aliases are decorative: `--provider
        // moonshot` silently resolving to Anthropic (the `from_name` default)
        // would forward a Kimi bearer token to api.anthropic.com.
        assert_eq!(Provider::from_str("kimi-code"), Provider::Kimi);
        assert_eq!(Provider::from_str("moonshot"), Provider::Kimi);
        assert_eq!(Provider::from_str("KIMI"), Provider::Kimi);
        // `from_name` lowercases but does not fold `_` to `-`, so the underscore
        // spelling is NOT an alias unless declared (cf. `anthropic_api`, which is).
        assert_eq!(Provider::from_str("kimi_code"), Provider::Anthropic);
        // Muse Code and Z.ai aliases: same hazard, a key sent to the wrong host.
        assert_eq!(Provider::from_str("muse"), Provider::MuseCode);
        assert_eq!(Provider::from_str("musecode"), Provider::MuseCode);
        assert_eq!(Provider::from_str("meta-muse"), Provider::MuseCode);
        assert_eq!(Provider::from_str("Muse-Code"), Provider::MuseCode);
        assert_eq!(Provider::from_str("muse_code"), Provider::Anthropic);
        assert_eq!(Provider::from_str("z.ai"), Provider::Zai);
        assert_eq!(Provider::from_str("z-ai"), Provider::Zai);
        assert_eq!(Provider::from_str("zcode"), Provider::Zai);
        assert_eq!(Provider::from_str("zhipu"), Provider::Zai);
        assert_eq!(Provider::from_str("ZAI"), Provider::Zai);
        assert_eq!(Provider::from_str("z_ai"), Provider::Anthropic);
        // Anything unrecognised (incl. empty) falls back to the default.
        assert_eq!(Provider::from_str(""), Provider::Anthropic);
        assert_eq!(Provider::from_str("gpt-4"), Provider::Anthropic);
    }

    #[test]
    fn test_prefetch_headers_and_request_tables() {
        // Anthropic + AnthropicApi share the probe body & version header.
        for p in [Provider::Anthropic, Provider::AnthropicApi] {
            assert_eq!(
                p.prefetch_extra_headers(),
                &[("anthropic-version", "2023-06-01")],
                "prefetch_extra_headers for {p}"
            );
            let (path, body) = p.prefetch_request().expect("prefetch request present");
            assert_eq!(path, "/v1/messages");
            assert_eq!(body["model"], "claude-haiku-4-5-20251001");
            assert_eq!(body["max_tokens"], 1);
            assert_eq!(body["messages"][0]["role"], "user");
            assert_eq!(body["messages"][0]["content"], "hi");
        }
        // Everyone else: no extra headers, no prefetch body.
        for p in [
            Provider::OpenAI,
            Provider::OpenAIApi,
            Provider::Kimi,
            Provider::MuseCode,
            Provider::Zai,
            Provider::OllamaCloud,
            Provider::Groq,
            Provider::Mistral,
            Provider::Together,
            Provider::OpenRouter,
            Provider::DeepSeek,
            Provider::Fireworks,
            Provider::Gemini,
            Provider::Local,
        ] {
            let empty: &[(&str, &str)] = &[];
            assert_eq!(
                p.prefetch_extra_headers(),
                empty,
                "no extra headers for {p}"
            );
            assert!(p.prefetch_request().is_none(), "no prefetch body for {p}");
        }
    }

    // -----------------------------------------------------------------------
    // Anthropic rate-limit parsing — raw passthrough, partial-window guards.
    // -----------------------------------------------------------------------

    #[test]
    fn test_anthropic_rate_limits_full_populated_raw_passthrough() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            "0.42".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-5h-reset",
            "1700000000".parse().unwrap(),
        );
        // Status is passed through verbatim: "exhausted" even though util 0.42
        // would derive "allowed" — proves NO derivation happens for Anthropic.
        h.insert(
            "anthropic-ratelimit-unified-5h-status",
            "exhausted".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-7d-utilization",
            "0.9".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-7d-reset",
            "1700500000".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-7d-status",
            "allowed".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-overage-status",
            "rejected".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-overage-disabled-reason",
            "spend_cap".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-7d_oi-reset",
            "1700600000".parse().unwrap(),
        );
        h.insert(
            "anthropic-ratelimit-unified-representative-claim",
            "five_hour".parse().unwrap(),
        );

        let info = Provider::Anthropic.parse_rate_limits(&h).unwrap();
        assert_eq!(info.utilization_5h, Some(0.42));
        assert_eq!(info.reset_5h, Some(1_700_000_000));
        assert_eq!(info.status_5h.as_deref(), Some("exhausted"));
        assert_eq!(info.utilization_7d, Some(0.9));
        assert_eq!(info.reset_7d, Some(1_700_500_000));
        assert_eq!(info.status_7d.as_deref(), Some("allowed"));
        assert_eq!(info.overage_status.as_deref(), Some("rejected"));
        assert_eq!(info.overage_disabled_reason.as_deref(), Some("spend_cap"));
        assert_eq!(info.reset_7d_oi, Some(1_700_600_000));
        assert_eq!(info.representative_claim.as_deref(), Some("five_hour"));
    }

    #[test]
    fn test_anthropic_5h_utilization_only_is_some() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            "0.1".parse().unwrap(),
        );
        let info = Provider::Anthropic.parse_rate_limits(&h).unwrap();
        assert_eq!(info.utilization_5h, Some(0.1));
        assert!(info.utilization_7d.is_none());
        assert!(info.reset_5h.is_none());
        assert!(info.status_5h.is_none());
    }

    #[test]
    fn test_anthropic_7d_utilization_only_is_some() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert(
            "anthropic-ratelimit-unified-7d-utilization",
            "0.7".parse().unwrap(),
        );
        let info = Provider::AnthropicApi.parse_rate_limits(&h).unwrap();
        assert_eq!(info.utilization_7d, Some(0.7));
        assert!(info.utilization_5h.is_none());
    }

    // -----------------------------------------------------------------------
    // Codex rate-limit parsing — percent/100, clamp, derived status, and the
    // Codex-over-OpenAI `.or_else` precedence on the OpenAI provider.
    // -----------------------------------------------------------------------

    #[test]
    fn test_codex_percent_clamp_and_window_slotting() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        // 150% clamps to 1.0. DEF-527: a full METER is not exhaustion — without
        // `x-codex-rate-limit-reached-type` the account stays routable.
        h.insert("x-codex-primary-used-percent", "150".parse().unwrap());
        h.insert("x-codex-primary-reset-at", "1700000000".parse().unwrap());
        // 40% → 0.4 → "allowed".
        h.insert("x-codex-secondary-used-percent", "40".parse().unwrap());
        h.insert("x-codex-secondary-reset-at", "1700500000".parse().unwrap());

        let info = Provider::OpenAI.parse_rate_limits(&h).unwrap();
        assert_eq!(info.utilization_5h, Some(1.0));
        assert_eq!(
            info.status_5h.as_deref(),
            Some("allowed"),
            "DEF-527: used-percent alone must never bench a Codex account"
        );
        assert_eq!(info.reset_5h, Some(1_700_000_000));
        assert!((info.utilization_7d.unwrap() - 0.4).abs() < 1e-9);
        assert_eq!(info.status_7d.as_deref(), Some("allowed"));
        assert_eq!(info.reset_7d, Some(1_700_500_000));
        // Codex never sets overage/representative fields.
        assert!(info.overage_status.is_none());
        assert!(info.representative_claim.is_none());
    }

    /// DEF-527 positive leg: the provider's OWN limit-reached signal — the only
    /// thing upstream `openai/codex` blocks on
    /// (`codex-rs/memories/write/src/guard.rs:52`) — must bench the account.
    #[test]
    /// DEF-527 horizon guard: `RateLimitInfo::exhaustion_reset_at` drops an
    /// "exhausted" window whose reset is `None`, so a limit signal with no
    /// paired `reset-at` header would be INERT — status says benched, routing
    /// says available. The parser must synthesize a bounded horizon.
    fn codex_limit_signal_without_reset_header_still_benches() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert("x-codex-primary-used-percent", "100".parse().unwrap());
        h.insert(
            "x-codex-rate-limit-reached-type",
            "rate_limit_reached".parse().unwrap(),
        );
        // deliberately NO x-codex-primary-reset-at
        let info = Provider::OpenAI.parse_rate_limits(&h).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(info.status_5h.as_deref(), Some("exhausted"));
        let reset = info.reset_5h.expect("a bench needs a bounded horizon");
        assert!(
            reset > now && reset <= now + 5 * 60 * 60 + 60,
            "synthesized horizon {reset} must be bounded by the declared/default window"
        );
        assert!(
            info.is_exhausted_at(now),
            "a real limit signal with no reset header must still bench"
        );
    }

    #[test]
    fn codex_reached_type_header_is_the_only_thing_that_benches() {
        use axum::http::HeaderMap;
        let reached = |value: Option<&str>| {
            let mut h = HeaderMap::new();
            h.insert("x-codex-primary-used-percent", "100".parse().unwrap());
            h.insert("x-codex-primary-window-minutes", "300".parse().unwrap());
            if let Some(value) = value {
                h.insert("x-codex-rate-limit-reached-type", value.parse().unwrap());
            }
            Provider::OpenAI.parse_rate_limits(&h).unwrap()
        };

        // Sabotage leg / production shape: meter full, provider serving.
        let serving = reached(None);
        assert_eq!(serving.status_5h.as_deref(), Some("allowed"));
        assert_eq!(
            serving.codex_limit_signal,
            Some(crate::state::CodexLimitSignal::ExplicitNotLimited)
        );
        assert!(
            !serving.is_exhausted_at(1_700_000_000),
            "a 100% meter with no reached-type must stay routable"
        );

        // Real limit signals, each of the upstream RateLimitReachedType spellings.
        for value in [
            "rate_limit_reached",
            "workspace_owner_usage_limit_reached",
            "workspace_member_usage_limit_reached",
            "workspace_owner_credits_depleted",
            "workspace_member_credits_depleted",
        ] {
            let limited = reached(Some(value));
            assert_eq!(
                limited.status_5h.as_deref(),
                Some("exhausted"),
                "{value} must bench"
            );
            assert!(matches!(
                limited.codex_limit_signal,
                Some(crate::state::CodexLimitSignal::Limited(_))
            ));
        }

        // An unknown/garbage value is not a licence to bench (fail open on the
        // meter, closed on the real 429 the serve loop still handles).
        let unknown = reached(Some("something_new"));
        assert_ne!(unknown.status_5h.as_deref(), Some("exhausted"));
        assert_eq!(
            unknown.codex_limit_signal,
            Some(crate::state::CodexLimitSignal::Unknown)
        );
        assert!(
            !unknown.is_exhausted_at(1_700_000_000),
            "an unrecognized reached-type spelling must never bench"
        );
    }

    /// The critical regression the attribution rule introduced: ChatGPT Pro
    /// reports a WEEKLY primary with `secondary: null`, so "attribute the signal
    /// to the shortest window" selected the sole weekly window and froze a
    /// barely-used account for seven days. The conjunction cannot: an
    /// unsaturated window is never benched, whatever the signal says.
    #[test]
    fn codex_unsaturated_sole_weekly_window_is_never_benched_by_a_limit_signal() {
        let now_ms = 1_700_000_000_000_u64;
        let now = now_ms / 1_000;
        for util in [0.0, 0.6, 0.99] {
            let weekly = super::CodexWindow {
                util,
                window_secs: Some(7 * 24 * 60 * 60),
                reset_at: None,
            };
            let info = super::codex_rate_limit_info(
                Some(now_ms),
                now_ms,
                Some(weekly),
                None,
                crate::state::CodexLimitSignal::Limited(
                    crate::state::CodexLimitKind::RateLimitReached,
                ),
            );
            assert_eq!(
                info.status_7d.as_deref(),
                Some("allowed"),
                "util {util}: an unsaturated window must not be benched"
            );
            assert!(
                !info.is_exhausted_at(now),
                "util {util}: a limit signal must not freeze an unsaturated account"
            );
        }
        // The saturated case still benches, bounded by its own window.
        let full = super::CodexWindow {
            util: 1.0,
            window_secs: Some(7 * 24 * 60 * 60),
            reset_at: None,
        };
        let info = super::codex_rate_limit_info(
            Some(now_ms),
            now_ms,
            Some(full),
            None,
            crate::state::CodexLimitSignal::Limited(crate::state::CodexLimitKind::RateLimitReached),
        );
        assert_eq!(info.status_7d.as_deref(), Some("exhausted"));
        assert!(info.is_exhausted_at(now));
    }

    /// A zero declared duration is not a duration. Left as `Some(0)` it collapses
    /// the clamp cap and any synthesized horizon onto `now`, and
    /// `window_is_exhausted` requires `reset > now` — so a genuine limit signal
    /// was silently discarded.
    #[test]
    fn codex_zero_declared_window_still_yields_a_future_bench_horizon() {
        let now_ms = 1_700_000_000_000_u64;
        let now = now_ms / 1_000;
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-codex-primary-used-percent", "100".parse().unwrap());
        h.insert("x-codex-primary-window-minutes", "0".parse().unwrap());
        h.insert(
            "x-codex-rate-limit-reached-type",
            "rate_limit_reached".parse().unwrap(),
        );
        let info = super::ratelimit::parse_codex(&h, now_ms).unwrap();
        assert_eq!(info.status_5h.as_deref(), Some("exhausted"));
        let reset = info.reset_5h.expect("a bench needs a horizon");
        assert!(
            reset > now,
            "a zero declared window must fall back to the slot default, not collapse to now"
        );
        assert!(info.is_exhausted_at(now), "the bench must actually hold");
    }

    /// The horizon invariant is "strictly in the future", not merely "present".
    /// `clamp_window_reset` returns `Some` for an already-elapsed or zero reset,
    /// so the earlier `.or_else(|| ...is_none())` guard never fired for those and
    /// a real signal was reclassified as a 5-second burst 429.
    #[test]
    fn codex_elapsed_or_zero_reset_is_replaced_by_a_future_horizon_when_benched() {
        let now_ms = 1_700_000_000_000_u64;
        let now = now_ms / 1_000;
        for reset_at in [Some(0_u64), Some(now - 5), Some(now), None] {
            let full = super::CodexWindow {
                util: 1.0,
                window_secs: Some(5 * 60 * 60),
                reset_at,
            };
            let info = super::codex_rate_limit_info(
                Some(now_ms),
                now_ms,
                Some(full),
                None,
                crate::state::CodexLimitSignal::Limited(
                    crate::state::CodexLimitKind::RateLimitReached,
                ),
            );
            let reset = info
                .reset_5h
                .unwrap_or_else(|| panic!("reset_at {reset_at:?}: a bench needs a horizon"));
            assert!(
                reset > now && reset <= now + 5 * 60 * 60,
                "reset_at {reset_at:?}: horizon {reset} must be future and window-bounded"
            );
            assert!(
                info.is_exhausted_at(now),
                "reset_at {reset_at:?}: the bench must hold"
            );
        }
        // Not benched: a non-future provider reset is preserved, never invented.
        let idle = super::CodexWindow {
            util: 0.1,
            window_secs: Some(5 * 60 * 60),
            reset_at: Some(now - 5),
        };
        let info = super::codex_rate_limit_info(
            Some(now_ms),
            now_ms,
            Some(idle),
            None,
            crate::state::CodexLimitSignal::ExplicitNotLimited,
        );
        assert_eq!(info.reset_5h, Some(now - 5));
        assert!(!info.is_exhausted_at(now));
    }

    /// DEF-527 on the dominant meter path: the streamed `codex.rate_limits`
    /// event cannot carry the enforcement signal (upstream
    /// `parse_rate_limit_event` hardcodes `rate_limit_reached_type: None`).
    #[test]
    fn codex_sse_meter_never_benches_and_shares_the_header_definition() {
        let now_ms = 1_700_000_000_000_u64;
        let now = now_ms / 1_000;
        // The exact production shape: a saturated WEEKLY meter, no signal.
        let weekly = super::CodexWindow {
            util: 1.0,
            window_secs: Some(7 * 24 * 60 * 60),
            reset_at: Some(now + 5 * 24 * 60 * 60),
        };
        let sse = super::codex_rate_limit_info(
            Some(now_ms),
            now_ms,
            Some(weekly),
            None,
            crate::state::CodexLimitSignal::Unknown,
        );
        assert_eq!(sse.status_7d.as_deref(), Some("allowed"));
        assert_eq!(
            sse.codex_limit_signal,
            Some(crate::state::CodexLimitSignal::Unknown)
        );
        assert!(
            !sse.is_exhausted_at(now),
            "a 100% SSE meter with no enforcement signal must never bench"
        );
        assert_eq!(sse.utilization_7d, Some(1.0), "the meter is still recorded");
        assert!(
            sse.utilization_5h.is_none(),
            "a weekly window must not occupy the 5h slot"
        );

        // Same inputs through the header parser agree — one definition.
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-codex-primary-used-percent", "100".parse().unwrap());
        h.insert("x-codex-primary-window-minutes", "10080".parse().unwrap());
        h.insert(
            "x-codex-primary-reset-at",
            (now + 5 * 24 * 60 * 60).to_string().parse().unwrap(),
        );
        let header = Provider::OpenAI.parse_rate_limits(&h).unwrap();
        assert_eq!(header.status_7d.as_deref(), sse.status_7d.as_deref());
        assert_eq!(header.utilization_7d, sse.utilization_7d);
        assert_eq!(header.utilization_5h, sse.utilization_5h);
    }

    /// DEF-528 collision rule: when both windows bucket long, the genuinely
    /// LONGER one keeps the long slot. First-writer-wins would demote a weekly
    /// window under a daily one purely because of payload order.
    #[test]
    fn codex_same_slot_collision_keeps_the_longer_window_long() {
        let now_ms = 1_700_000_000_000_u64;
        let daily = super::CodexWindow {
            util: 0.2,
            window_secs: Some(24 * 60 * 60),
            reset_at: None,
        };
        let weekly = super::CodexWindow {
            util: 0.9,
            window_secs: Some(7 * 24 * 60 * 60),
            reset_at: None,
        };
        // Order must not matter: weekly always takes the long slot.
        for (primary, secondary) in [(daily, weekly), (weekly, daily)] {
            let info = super::codex_rate_limit_info(
                Some(now_ms),
                now_ms,
                Some(primary),
                Some(secondary),
                crate::state::CodexLimitSignal::ExplicitNotLimited,
            );
            assert_eq!(
                info.utilization_7d,
                Some(0.9),
                "the weekly window owns the long slot regardless of position"
            );
            assert_eq!(info.utilization_5h, Some(0.2));
        }
    }

    /// HVT-EDGE-07 (b): each slot records its window's DECLARED duration and
    /// the backend's own label, so the monitor names a daily or weekly window
    /// from the source. The labels follow their windows through the collision
    /// rule. Twin: an undeclared (or zero) duration stays `None`, never the
    /// 5h/7d default the clamp uses, and Anthropic records carry neither.
    #[test]
    fn codex_slots_record_declared_duration_and_backend_label() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert("x-codex-primary-used-percent", "70".parse().unwrap());
        h.insert("x-codex-primary-window-minutes", "1440".parse().unwrap());
        h.insert("x-codex-secondary-used-percent", "40".parse().unwrap());
        h.insert("x-codex-secondary-window-minutes", "10080".parse().unwrap());
        let info = Provider::OpenAI.parse_rate_limits(&h).unwrap();
        assert_eq!(info.utilization_5h, Some(0.7), "the shorter window");
        assert_eq!(info.window_secs_5h, Some(86_400));
        assert_eq!(info.window_label_5h.as_deref(), Some("primary"));
        assert_eq!(info.utilization_7d, Some(0.4), "the longer window");
        assert_eq!(info.window_secs_7d, Some(604_800));
        assert_eq!(info.window_label_7d.as_deref(), Some("secondary"));

        // Position does not matter: each label follows its window.
        let now_ms = 1_700_000_000_000_u64;
        let daily = super::CodexWindow {
            util: 0.2,
            window_secs: Some(86_400),
            reset_at: None,
        };
        let weekly = super::CodexWindow {
            util: 0.9,
            window_secs: Some(604_800),
            reset_at: None,
        };
        let swapped = super::codex_rate_limit_info(
            Some(now_ms),
            now_ms,
            Some(weekly),
            Some(daily),
            crate::state::CodexLimitSignal::ExplicitNotLimited,
        );
        assert_eq!(swapped.window_secs_7d, Some(604_800));
        assert_eq!(swapped.window_label_7d.as_deref(), Some("primary"));
        assert_eq!(swapped.window_secs_5h, Some(86_400));
        assert_eq!(swapped.window_label_5h.as_deref(), Some("secondary"));

        let mut undeclared = HeaderMap::new();
        undeclared.insert("x-codex-primary-used-percent", "50".parse().unwrap());
        undeclared.insert("x-codex-secondary-used-percent", "20".parse().unwrap());
        undeclared.insert("x-codex-secondary-window-minutes", "0".parse().unwrap());
        let info = Provider::OpenAI.parse_rate_limits(&undeclared).unwrap();
        assert_eq!(info.utilization_5h, Some(0.5));
        assert_eq!(info.window_secs_5h, None, "never the 5h default");
        assert_eq!(info.window_label_5h.as_deref(), Some("primary"));
        assert_eq!(info.utilization_7d, Some(0.2));
        assert_eq!(
            info.window_secs_7d, None,
            "a declared zero is no duration, never the 7d default"
        );
        assert_eq!(info.window_label_7d.as_deref(), Some("secondary"));

        let mut anthropic = HeaderMap::new();
        anthropic.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            "0.3".parse().unwrap(),
        );
        let info = Provider::Anthropic.parse_rate_limits(&anthropic).unwrap();
        assert_eq!(info.utilization_5h, Some(0.3));
        assert_eq!(info.window_secs_5h, None);
        assert_eq!(info.window_label_5h, None);
    }

    /// The reached-type header names no window. It must bench the SATURATED
    /// one, not freeze an account on a barely-used weekly window.
    #[test]
    fn codex_limit_signal_benches_the_saturated_window_only() {
        let now_ms = 1_700_000_000_000_u64;
        let now = now_ms / 1_000;
        let full_short = super::CodexWindow {
            util: 1.0,
            window_secs: Some(5 * 60 * 60),
            reset_at: None,
        };
        let idle_weekly = super::CodexWindow {
            util: 0.4,
            window_secs: Some(7 * 24 * 60 * 60),
            reset_at: None,
        };
        let info = super::codex_rate_limit_info(
            Some(now_ms),
            now_ms,
            Some(full_short),
            Some(idle_weekly),
            crate::state::CodexLimitSignal::Limited(crate::state::CodexLimitKind::RateLimitReached),
        );
        assert_eq!(info.status_5h.as_deref(), Some("exhausted"));
        assert_eq!(
            info.status_7d.as_deref(),
            Some("allowed"),
            "a 40%-used weekly window must not be benched by a 5h saturation"
        );
        let horizon = info.reset_5h.expect("a bench needs a horizon");
        assert!(
            horizon > now && horizon <= now + 5 * 60 * 60 + 60,
            "the bench horizon must be the SHORT window, not a 7-day freeze"
        );
        assert!(info.is_exhausted_at(now));
    }

    /// DEF-528: a window belongs to the slot its DECLARED DURATION names, not
    /// its position. ChatGPT Pro reports a WEEKLY primary with no secondary.
    #[test]
    fn codex_window_slots_key_on_declared_duration_not_position() {
        use axum::http::HeaderMap;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let weekly_reset = now + 5 * 24 * 60 * 60;
        let mut h = HeaderMap::new();
        // The exact production shape: primary IS the weekly window.
        h.insert("x-codex-primary-used-percent", "100".parse().unwrap());
        h.insert("x-codex-primary-window-minutes", "10080".parse().unwrap());
        h.insert(
            "x-codex-primary-reset-at",
            weekly_reset.to_string().parse().unwrap(),
        );

        let info = Provider::OpenAI.parse_rate_limits(&h).unwrap();
        assert_eq!(
            info.utilization_7d,
            Some(1.0),
            "a 10080-minute window is the WEEKLY slot"
        );
        assert_eq!(info.reset_7d, Some(weekly_reset));
        assert!(
            info.utilization_5h.is_none() && info.reset_5h.is_none(),
            "the 5h slot must stay empty rather than claim a weekly window"
        );

        // A genuine 5h primary still lands in the 5h slot.
        let mut short = HeaderMap::new();
        short.insert("x-codex-primary-used-percent", "50".parse().unwrap());
        short.insert("x-codex-primary-window-minutes", "300".parse().unwrap());
        let short = Provider::OpenAI.parse_rate_limits(&short).unwrap();
        assert_eq!(short.utilization_5h, Some(0.5));
        assert!(short.utilization_7d.is_none());
    }

    /// DEF-432's closure never covered the header path: it stored
    /// `x-codex-primary-reset-at` raw. A reset beyond its own declared window
    /// must be clamped to `now + window`, never trusted verbatim.
    #[test]
    fn codex_header_reset_is_clamped_to_its_declared_window() {
        use axum::http::HeaderMap;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let absurd = now + 400 * 24 * 60 * 60; // a year out on a 5h window
        let mut h = HeaderMap::new();
        h.insert("x-codex-primary-used-percent", "10".parse().unwrap());
        h.insert("x-codex-primary-window-minutes", "300".parse().unwrap());
        h.insert(
            "x-codex-primary-reset-at",
            absurd.to_string().parse().unwrap(),
        );

        let info = Provider::OpenAI.parse_rate_limits(&h).unwrap();
        let reset = info.reset_5h.expect("reset present");
        assert!(
            reset <= now + 5 * 60 * 60 + 60,
            "reset {reset} must clamp to now + the declared 5h window"
        );
    }

    #[test]
    fn test_openai_provider_prefers_codex_over_openai_headers() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        // Codex headers present → parsed first, so these win.
        h.insert("x-codex-primary-used-percent", "20".parse().unwrap());
        // Generic OpenAI token headers also present (would derive util 1.0 /
        // "exhausted"); they must be ignored because parse_codex returns Some.
        h.insert("x-ratelimit-limit-tokens", "100".parse().unwrap());
        h.insert("x-ratelimit-remaining-tokens", "0".parse().unwrap());

        let info = Provider::OpenAI.parse_rate_limits(&h).unwrap();
        assert!((info.utilization_5h.unwrap() - 0.2).abs() < 1e-9);
        assert_eq!(info.status_5h.as_deref(), Some("allowed"));
    }

    // -----------------------------------------------------------------------
    // OpenAI-compat rate-limit parsing — limit=0 guard, exhaustion, reset-only.
    // -----------------------------------------------------------------------

    #[test]
    fn test_openai_limit_zero_gives_no_util_but_reset_some() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert("x-ratelimit-limit-tokens", "0".parse().unwrap());
        h.insert("x-ratelimit-remaining-tokens", "0".parse().unwrap());
        h.insert("x-ratelimit-reset-tokens", "30s".parse().unwrap());

        let info = Provider::OpenAIApi.parse_rate_limits(&h).unwrap();
        assert!(info.utilization_5h.is_none(), "limit==0 → no utilization");
        assert!(info.status_5h.is_none());
        assert!(info.reset_5h.is_some(), "reset still parsed independently");
    }

    #[test]
    fn test_openai_full_utilization_is_exhausted() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert("x-ratelimit-limit-tokens", "1000".parse().unwrap());
        h.insert("x-ratelimit-remaining-tokens", "0".parse().unwrap());

        let info = Provider::Groq.parse_rate_limits(&h).unwrap();
        assert_eq!(info.utilization_5h, Some(1.0));
        assert_eq!(info.status_5h.as_deref(), Some("exhausted"));
        assert!(info.reset_5h.is_none());
    }

    #[test]
    fn test_openai_reset_only_is_some() {
        use axum::http::HeaderMap;
        let mut h = HeaderMap::new();
        h.insert("x-ratelimit-reset-tokens", "1m".parse().unwrap());

        let info = Provider::Mistral.parse_rate_limits(&h).unwrap();
        assert!(info.utilization_5h.is_none());
        assert!(info.status_5h.is_none());
        assert!(info.reset_5h.is_some());
    }

    #[test]
    fn test_parse_openai_reset_duration_edge_cases() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let r = parse_openai_reset_duration("5m").unwrap();
        assert!(
            r >= now + 299 && r <= now + 301,
            "5m should be ~300s from now"
        );

        // Minutes parsed but trailing remainder doesn't end in 's' → rejected.
        assert!(
            parse_openai_reset_duration("1m30").is_none(),
            "1m30 has a non-'s' remainder and must be None"
        );

        // Bare "s" parses (adds 0 seconds) → absolute now.
        let r = parse_openai_reset_duration("s").unwrap();
        assert!(r >= now && r <= now + 1, "bare 's' should resolve to now");
    }

    // -----------------------------------------------------------------------
    // inject_auth_headers — OpenRouter referer, Local no-op, AnthropicApi edges.
    // -----------------------------------------------------------------------

    #[test]
    fn test_openrouter_injects_referer_and_bearer() {
        let mut headers = reqwest::header::HeaderMap::new();
        Provider::OpenRouter
            .inject_auth_headers(&mut headers, "key123", None)
            .unwrap();
        assert_eq!(headers.get("authorization").unwrap(), "Bearer key123");
        assert_eq!(
            headers.get("http-referer").unwrap(),
            "https://github.com/throttle-proxy/throttle"
        );
    }

    #[test]
    fn muse_code_and_zai_inject_sensitive_bearer_and_default_anthropic_version() {
        for provider in [Provider::MuseCode, Provider::Zai] {
            // A bridged OpenAI request carries no version header: supply one.
            let mut headers = reqwest::header::HeaderMap::new();
            provider
                .inject_auth_headers(&mut headers, "key123", None)
                .unwrap();
            let authorization = headers.get("authorization").unwrap();
            assert_eq!(authorization, "Bearer key123", "{provider}");
            assert!(authorization.is_sensitive(), "{provider}");
            assert_eq!(
                headers.get("anthropic-version").unwrap(),
                "2023-06-01",
                "{provider}"
            );
            assert!(headers.get("x-msh-device-id").is_none(), "{provider}");

            // A Claude client's own version header is preserved verbatim.
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                "anthropic-version",
                reqwest::header::HeaderValue::from_static("2099-01-01"),
            );
            provider
                .inject_auth_headers(&mut headers, "key123", None)
                .unwrap();
            assert_eq!(
                headers.get("anthropic-version").unwrap(),
                "2099-01-01",
                "{provider}"
            );
        }
        // The default-version arm is limited to these two pools: other
        // Bearer providers still get no Anthropic header.
        let mut headers = reqwest::header::HeaderMap::new();
        Provider::Groq
            .inject_auth_headers(&mut headers, "key123", None)
            .unwrap();
        assert!(headers.get("anthropic-version").is_none());
    }

    #[test]
    fn muse_code_and_zai_publish_no_header_rate_limit_window() {
        // Muse's documented per-minute x-ratelimit-* counters must not be
        // projected onto the 5-hour window the way `parse_openai` would.
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in [
            ("x-ratelimit-limit-requests", "100"),
            ("x-ratelimit-remaining-requests", "1"),
            ("x-ratelimit-limit-tokens", "1000"),
            ("x-ratelimit-remaining-tokens", "1"),
            ("x-ratelimit-reset-requests", "1s"),
            ("x-ratelimit-reset-tokens", "1s"),
        ] {
            headers.insert(name, reqwest::header::HeaderValue::from_static(value));
        }
        assert!(Provider::OpenAIApi
            .parse_rate_limits_at(&headers, 1_000)
            .is_some());
        assert!(Provider::MuseCode
            .parse_rate_limits_at(&headers, 1_000)
            .is_none());
        assert!(Provider::Zai
            .parse_rate_limits_at(&headers, 1_000)
            .is_none());
    }

    #[test]
    fn test_local_inject_is_noop() {
        let mut headers = reqwest::header::HeaderMap::new();
        Provider::Local
            .inject_auth_headers(&mut headers, "ignored", None)
            .unwrap();
        assert!(
            headers.is_empty(),
            "Local auth injection must touch nothing"
        );
    }

    #[test]
    fn test_anthropic_api_beta_only_oauth_removes_header() {
        use reqwest::header::HeaderName;
        let mut headers = reqwest::header::HeaderMap::new();
        // Only the OAuth beta flag present → after scrubbing, header is empty and removed.
        headers.insert(
            HeaderName::from_static("anthropic-beta"),
            "oauth-2025-04-20".parse().unwrap(),
        );
        Provider::AnthropicApi
            .inject_auth_headers(&mut headers, "sk-ant-test", None)
            .unwrap();
        assert!(
            headers.get("anthropic-beta").is_none(),
            "beta header removed when only the oauth flag was present"
        );
    }

    /// The STATE ENGINE's provider partition is stated ONCE, here, and every
    /// variant round-trips back to a provider of the same family.
    ///
    /// A composition crate maps this vocabulary onto its own (the RC fleet
    /// exporter onto the platform's `capacity.provider`), and the label it
    /// reads must be the one `cli::engine_account_labels` actually writes —
    /// the drift that put `"claude"` on a wire whose closed vocabulary is
    /// `anthropic|openai|kimi|deepseek` (DEF-796).
    #[test]
    fn engine_labels_collapse_the_two_attachments_and_invert_to_the_same_family() {
        assert_eq!(Provider::Anthropic.engine_label(), "claude");
        assert_eq!(Provider::AnthropicApi.engine_label(), "claude");
        assert_eq!(Provider::OpenAI.engine_label(), "codex");
        assert_eq!(Provider::OpenAIApi.engine_label(), "codex");
        assert_eq!(Provider::Kimi.engine_label(), "kimi");
        assert_eq!(Provider::DeepSeek.engine_label(), "deepseek");
        // Every other provider keeps its canonical Display spelling, and NO
        // variant is left without a label.
        for provider in Provider::all() {
            let label = provider.engine_label();
            assert!(!label.is_empty(), "{provider:?} has no engine label");
            let back = Provider::from_engine_label(label)
                .unwrap_or_else(|| panic!("{label:?} must invert to some provider"));
            assert_eq!(
                back.engine_label(),
                label,
                "the inverse of {label:?} must carry the same label"
            );
            if !matches!(
                provider,
                Provider::Anthropic
                    | Provider::AnthropicApi
                    | Provider::OpenAI
                    | Provider::OpenAIApi
            ) {
                assert_eq!(
                    label,
                    provider.to_string(),
                    "only the two collapsed families differ from Display"
                );
            }
        }
        // An unknown label is None: no alias, no case folding, no default.
        assert_eq!(Provider::from_engine_label("anthropic-api"), None);
        assert_eq!(Provider::from_engine_label("Claude"), None);
        assert_eq!(Provider::from_engine_label(""), None);
        // The engine's pool-NAMESPACE fallback for an account outside the
        // config set is not a provider either.
        assert_eq!(Provider::from_engine_label("pool-a"), None);
    }

    #[test]
    fn test_anthropic_api_preserves_preexisting_version() {
        use reqwest::header::HeaderName;
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            HeaderName::from_static("anthropic-version"),
            "2099-01-01".parse().unwrap(),
        );
        Provider::AnthropicApi
            .inject_auth_headers(&mut headers, "sk-ant-test", None)
            .unwrap();
        assert_eq!(
            headers.get("anthropic-version").unwrap(),
            "2099-01-01",
            "a client-supplied anthropic-version must be preserved, not overwritten"
        );
    }

    /// VIBE-3155: the declared defaults the catalogue names for a connected
    /// Claude account: the API-key kind on the current Haiku, the subscription
    /// kind unchanged in this member.
    #[test]
    fn anthropic_defaults_name_the_current_haiku_for_api_keys() {
        assert_eq!(Provider::AnthropicApi.default_model(), "claude-haiku-5-5");
        assert_eq!(Provider::Anthropic.default_model(), "claude-sonnet-4-6");
    }
}
