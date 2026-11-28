//! Static per-provider facts — the provider matrix.
//!
//! This is a data table, not logic: every value here is a provider-owned fact
//! (public API base URL, default model id, well-known API-key env var, local
//! proxy port, auth-probe path) or an accepted spelling of the provider name.
//! `mod.rs` reads each accessor straight out of this table.

use super::{AuthKind, Provider, WireProtocol};

/// One row of the provider matrix.
pub(super) struct Facts {
    pub provider: Provider,
    /// Canonical lowercase name (also the serde/Display spelling).
    pub display: &'static str,
    /// Additional accepted spellings for `Provider::from_str` (besides `display`).
    pub aliases: &'static [&'static str],
    pub auth: AuthKind,
    pub wire: WireProtocol,
    pub upstream: &'static str,
    pub model: &'static str,
    pub port: u16,
    pub env: Option<&'static str>,
    pub accepts_claude: bool,
    /// GET path for a lightweight auth-validity probe, if any.
    pub probe: Option<&'static str>,
}

use AuthKind::{ApiKey, None as NoAuth, OAuth};
use WireProtocol::{Anthropic as WAnthropic, OpenAICompat, OpenAIResponses};

/// The provider matrix. One entry per `Provider` variant.
pub(super) const MATRIX: &[Facts] = &[
    Facts {
        provider: Provider::Anthropic,
        display: "anthropic",
        aliases: &[],
        auth: OAuth,
        wire: WAnthropic,
        upstream: "https://api.anthropic.com",
        model: "claude-sonnet-4-6",
        port: 8082,
        env: Option::None,
        accepts_claude: true,
        probe: Option::None,
    },
    Facts {
        provider: Provider::AnthropicApi,
        display: "anthropic-api",
        aliases: &["anthropic_api"],
        auth: ApiKey,
        wire: WAnthropic,
        upstream: "https://api.anthropic.com",
        // VIBE-3155 (15 Nov 2026): the current Haiku, off the dated
        // previous-generation id; the catalogue names it as the default for a
        // connected API-key account.
        model: "claude-haiku-5-5",
        port: 8094,
        env: Some("ANTHROPIC_API_KEY"),
        accepts_claude: true,
        probe: Option::None,
    },
    Facts {
        provider: Provider::OpenAI,
        display: "openai",
        aliases: &["codex"],
        auth: OAuth,
        wire: OpenAIResponses,
        upstream: "https://chatgpt.com",
        model: "gpt-5.4",
        port: 8083,
        env: Option::None,
        accepts_claude: false,
        probe: Some("/backend-api/me"),
    },
    Facts {
        provider: Provider::OpenAIApi,
        display: "openai-api",
        aliases: &["openai_api"],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://api.openai.com",
        model: "gpt-5.4",
        port: 8084,
        env: Some("OPENAI_API_KEY"),
        accepts_claude: false,
        probe: Some("/v1/models"),
    },
    Facts {
        provider: Provider::OllamaCloud,
        display: "ollama",
        aliases: &["ollama-cloud", "ollamacloud"],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://api.ollama.com",
        model: "llama3.3",
        port: 8085,
        env: Some("OLLAMA_API_KEY"),
        accepts_claude: false,
        probe: Some("/v1/models"),
    },
    Facts {
        provider: Provider::Groq,
        display: "groq",
        aliases: &[],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://api.groq.com",
        model: "llama-3.3-70b-versatile",
        port: 8086,
        env: Some("GROQ_API_KEY"),
        accepts_claude: false,
        probe: Some("/openai/v1/models"),
    },
    Facts {
        provider: Provider::Mistral,
        display: "mistral",
        aliases: &[],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://api.mistral.ai",
        model: "mistral-large-latest",
        port: 8087,
        env: Some("MISTRAL_API_KEY"),
        accepts_claude: false,
        probe: Some("/v1/models"),
    },
    Facts {
        provider: Provider::Together,
        display: "together",
        aliases: &["together-ai"],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://api.together.xyz",
        model: "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        port: 8088,
        env: Some("TOGETHER_API_KEY"),
        accepts_claude: false,
        probe: Some("/v1/models"),
    },
    Facts {
        provider: Provider::OpenRouter,
        display: "openrouter",
        aliases: &["open-router"],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://openrouter.ai",
        model: "meta-llama/llama-3.3-70b-instruct",
        port: 8089,
        env: Some("OPENROUTER_API_KEY"),
        accepts_claude: false,
        probe: Some("/api/v1/models"),
    },
    Facts {
        provider: Provider::DeepSeek,
        display: "deepseek",
        aliases: &["deep-seek"],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://api.deepseek.com",
        model: "deepseek-chat",
        port: 8090,
        env: Some("DEEPSEEK_API_KEY"),
        accepts_claude: false,
        probe: Some("/v1/models"),
    },
    Facts {
        provider: Provider::Fireworks,
        display: "fireworks",
        aliases: &["fireworks-ai"],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://api.fireworks.ai",
        model: "accounts/fireworks/models/llama-v3p3-70b-instruct",
        port: 8091,
        env: Some("FIREWORKS_API_KEY"),
        accepts_claude: false,
        probe: Some("/v1/models"),
    },
    Facts {
        provider: Provider::Gemini,
        display: "gemini",
        aliases: &["google"],
        auth: ApiKey,
        wire: OpenAICompat,
        upstream: "https://generativelanguage.googleapis.com",
        model: "gemini-2.0-flash",
        port: 8092,
        env: Some("GEMINI_API_KEY"),
        accepts_claude: false,
        probe: Some("/v1beta/models"),
    },
    Facts {
        provider: Provider::Kimi,
        display: "kimi",
        aliases: &["kimi-code", "moonshot"],
        auth: OAuth,
        wire: WAnthropic,
        // No `/v1`: the Anthropic passthrough bridge forwards the client's path
        // verbatim (`translate::WireBridge::Passthrough`) and `Forwarder::forward`
        // composes `format!("{upstream}{path}")` with no normalisation, so
        // `/v1/messages` completes this to `https://api.kimi.com/coding/v1/messages`.
        // A trailing `/` here would yield `…/coding//v1/messages`.
        upstream: "https://api.kimi.com/coding",
        model: "kimi-for-coding",
        port: 8095,
        env: Some("KIMI_API_KEY"),
        // Kimi speaks Anthropic Messages natively. Note this flag has no
        // production reader: the zero-translation property comes from
        // `wire: WAnthropic` selecting the passthrough bridge. It is here for
        // table honesty, not as a mechanism.
        accepts_claude: true,
        // Managed `/v1/usages` is not a generic auth probe. Kimi Code's
        // first-party contract gives that endpoint only to the OAuth usage
        // actor, which sends bearer + JSON Accept and deliberately omits the
        // device-bearing inference header block. Static keys remain valid for
        // inference but have no provider-usage authority.
        probe: Option::None,
    },
    Facts {
        provider: Provider::MuseCode,
        display: "muse-code",
        aliases: &["muse", "musecode", "meta-muse"],
        auth: ApiKey,
        wire: WAnthropic,
        // No `/v1` and no trailing `/`: the passthrough bridge forwards the
        // client's `/v1/messages` verbatim onto `format!("{upstream}{path}")`.
        upstream: "https://api.meta.ai",
        model: "muse-spark-1.3",
        port: 8097,
        // The muse CLI and opencode both honor `META_API_KEY`.
        env: Some("META_API_KEY"),
        accepts_claude: true,
        // Measured 2026-10-16: authenticated `GET /v1/models` answers 200.
        probe: Some("/v1/models"),
    },
    Facts {
        provider: Provider::Zai,
        display: "zai",
        aliases: &["z.ai", "z-ai", "zcode", "zhipu"],
        auth: ApiKey,
        wire: WAnthropic,
        // `/v1/messages` completes this to
        // `https://api.z.ai/api/anthropic/v1/messages`; no trailing `/`.
        upstream: "https://api.z.ai/api/anthropic",
        model: "glm-5.3",
        port: 8098,
        env: Some("ZAI_API_KEY"),
        accepts_claude: true,
        // The quota endpoint (`/api/monitor/usage/quota/limit`) belongs to the
        // usage poller only; it is not a generic auth probe.
        probe: Option::None,
    },
    Facts {
        provider: Provider::Local,
        display: "local",
        aliases: &[],
        auth: NoAuth,
        wire: OpenAICompat,
        upstream: "http://localhost:11434",
        model: "", // passthrough — the local server picks the model
        port: 8093,
        env: Option::None,
        accepts_claude: false,
        probe: Option::None,
    },
];

/// The matrix row for a given provider.
pub(super) fn facts(provider: &Provider) -> &'static Facts {
    MATRIX
        .iter()
        .find(|f| &f.provider == provider)
        .expect("every Provider variant has a matrix row")
}

/// Resolve a user-supplied provider name (case-insensitive, alias-aware).
/// Unknown names fall back to the default provider.
pub(super) fn from_name(name: &str) -> Provider {
    from_known_name(name).unwrap_or_default()
}

/// Resolve a user-supplied provider name (case-insensitive, alias-aware);
/// an unknown name is `None`, never the default provider (VIBE-3641).
pub(super) fn from_known_name(name: &str) -> Option<Provider> {
    let lower = name.to_ascii_lowercase();
    MATRIX
        .iter()
        .find(|f| f.display == lower || f.aliases.contains(&lower.as_str()))
        .map(|f| f.provider.clone())
}
