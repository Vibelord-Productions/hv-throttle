//! The fixed default of `tools.env.scrub_keys` (settings registry class 3,
//! PRD RKT-SF-8, RKT-SF-2; BEY-7555). Every executor shares this word set.
//!
//! Settings may only add patterns, narrowing what a child can receive.
//! [`additions_from_setting`] refuses a value missing any default;
//! executors store additions only and always apply the defaults as well.
//! [`matches_pattern`] compares names in ASCII upper case, with `*` only
//! at either end. The first matching entry determines [`ScrubClass`].
//!
//! Broad catch-alls follow specific entries, so `THROTTLE_TOKEN` reports
//! `ThrottleCredential`. The known over-match of `*AUTH*` includes
//! `GIT_AUTHOR_NAME` and `GIT_AUTHOR_EMAIL`; this is acceptable because git
//! reads identity from config. A root also removes variables whose values
//! name its protected paths (`hv_agent::child_env`).

use crate::model::wire_enum;

/// The settings key whose fixed default is this list.
pub const SCRUB_KEYS_KEY: &str = "tools.env.scrub_keys";

wire_enum! {
    /// Why a name is scrubbed. This classification carries no wire document.
    pub enum ScrubClass {
        /// A provider credential or provider configuration.
        ProviderCredential = "provider_credential",
        /// A Throttle credential or Throttle configuration.
        ThrottleCredential = "throttle_credential",
        /// An owner, service, engine or agent socket path.
        OwnerSocket = "owner_socket",
        /// Device-pairing or enrolment material.
        DevicePairing = "device_pairing",
        /// A grant token, token file, reference or relay capability.
        GrantToken = "grant_token",
        /// Another secret, password, private key or credential store.
        Secret = "secret",
        /// A product's own environment variable.
        ProductVariable = "product_variable",
        /// A tool's credential or configuration.
        ToolCredential = "tool_credential",
    }
}

/// One word of `tools.env.scrub_keys`: a pattern and its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubKey {
    /// ASCII upper case, with `*` only at either end.
    pub pattern: &'static str,
    /// Why a matching name is scrubbed.
    pub class: ScrubClass,
}

impl ScrubKey {
    const fn new(pattern: &'static str, class: ScrubClass) -> ScrubKey {
        ScrubKey { pattern, class }
    }

    /// Whether `name` matches, compared in ASCII upper case.
    pub fn matches(&self, name: &str) -> bool {
        matches_pattern(self.pattern, name)
    }
}

use ScrubClass::{
    DevicePairing, GrantToken, OwnerSocket, ProductVariable, ProviderCredential, Secret,
    ThrottleCredential, ToolCredential,
};

/// The fixed default, in match order. Specific entries precede broad
/// catch-alls so a more specific class is preserved.
pub const TOOLS_ENV_SCRUB_KEYS: &[ScrubKey] = &[
    ScrubKey::new("ANTHROPIC_*", ProviderCredential),
    ScrubKey::new("OPENAI_*", ProviderCredential),
    ScrubKey::new("AZURE_OPENAI_*", ProviderCredential),
    ScrubKey::new("CLAUDE_CODE_*", ProviderCredential),
    ScrubKey::new("CODEX_*", ProviderCredential),
    ScrubKey::new("GEMINI_*", ProviderCredential),
    ScrubKey::new("GOOGLE_GENAI_*", ProviderCredential),
    ScrubKey::new("GOOGLE_APPLICATION_CREDENTIALS", ProviderCredential),
    ScrubKey::new("OPENROUTER_*", ProviderCredential),
    ScrubKey::new("DEEPSEEK_*", ProviderCredential),
    ScrubKey::new("MOONSHOT_*", ProviderCredential),
    ScrubKey::new("KIMI_*", ProviderCredential),
    ScrubKey::new("XAI_*", ProviderCredential),
    ScrubKey::new("GROQ_*", ProviderCredential),
    ScrubKey::new("MISTRAL_*", ProviderCredential),
    ScrubKey::new("COHERE_*", ProviderCredential),
    ScrubKey::new("AWS_BEARER_TOKEN_BEDROCK", ProviderCredential),
    ScrubKey::new("AWS_ACCESS_KEY_ID", ProviderCredential),
    ScrubKey::new("AWS_SECRET_ACCESS_KEY", ProviderCredential),
    ScrubKey::new("AWS_SESSION_TOKEN", ProviderCredential),
    ScrubKey::new("THROTTLE_*", ThrottleCredential),
    ScrubKey::new("LANES_THROTTLE_*", ThrottleCredential),
    ScrubKey::new("HYPER_OWNER_*", OwnerSocket),
    ScrubKey::new("*_SOCKET*", OwnerSocket),
    ScrubKey::new("*_SOCK", OwnerSocket),
    ScrubKey::new("*_SOCKET", OwnerSocket),
    ScrubKey::new("*SOCKET_PATH*", OwnerSocket),
    ScrubKey::new("DBUS_SESSION_BUS_ADDRESS", OwnerSocket),
    ScrubKey::new("XDG_RUNTIME_DIR", OwnerSocket),
    ScrubKey::new("*PAIRING*", DevicePairing),
    ScrubKey::new("*ENROL*", DevicePairing),
    ScrubKey::new("*_DEVICE_KEY", DevicePairing),
    ScrubKey::new("*GRANT*", GrantToken),
    ScrubKey::new("*_AUTH_TOKEN", ProviderCredential),
    ScrubKey::new("*_TOKEN", GrantToken),
    ScrubKey::new("*_TOKEN_FILE", GrantToken),
    ScrubKey::new("*_TOKEN_REF", GrantToken),
    ScrubKey::new("*_CAPABILITY", GrantToken),
    ScrubKey::new("*_API_KEY", ProviderCredential),
    ScrubKey::new("*_PRIVATE_KEY", Secret),
    ScrubKey::new("HYPER_*", ProductVariable),
    ScrubKey::new("HV_*", ProductVariable),
    ScrubKey::new("LANES_*", ProductVariable),
    ScrubKey::new("ROCKET_*", ProductVariable),
    ScrubKey::new("DOPPLER_*", ToolCredential),
    ScrubKey::new("AWS_*", ToolCredential),
    ScrubKey::new("GH_*", ToolCredential),
    ScrubKey::new("GITHUB_*", ToolCredential),
    ScrubKey::new("NPM_CONFIG_*", ToolCredential),
    ScrubKey::new("SSH_*", ToolCredential),
    ScrubKey::new("GPG_*", ToolCredential),
    ScrubKey::new("*APIKEY*", ProviderCredential),
    ScrubKey::new("*PASSWORD*", Secret),
    ScrubKey::new("*PASSWD*", Secret),
    ScrubKey::new("*CREDENTIAL*", Secret),
    ScrubKey::new("*PRIVATE_KEY*", Secret),
    ScrubKey::new("*TOKEN*", GrantToken),
    ScrubKey::new("*AUTH*", GrantToken),
    ScrubKey::new("*API_KEY*", ProviderCredential),
    ScrubKey::new("*SECRET*", Secret),
];

/// Whether a well-formed pattern matches `name`, compared in ASCII upper
/// case. An invalid pattern never matches.
pub fn matches_pattern(pattern: &str, name: &str) -> bool {
    if !is_well_formed(pattern) {
        return false;
    }
    let leading = pattern.strip_prefix('*');
    let body = leading.unwrap_or(pattern);
    let trailing = body.strip_suffix('*');
    let core = trailing.unwrap_or(body);
    let upper = name.to_ascii_uppercase();
    match (leading.is_some(), trailing.is_some()) {
        (true, true) => upper.contains(core),
        (false, true) => upper.starts_with(core),
        (true, false) => upper.ends_with(core),
        (false, false) => upper == core,
    }
}

/// The first matching default's class, or `None` when a child may receive
/// `name`.
pub fn scrub_class(name: &str) -> Option<ScrubClass> {
    scrub_class_in(TOOLS_ENV_SCRUB_KEYS, name)
}

/// [`scrub_class`] over another list (the sabotage leg uses an empty one).
pub fn scrub_class_in(keys: &[ScrubKey], name: &str) -> Option<ScrubClass> {
    keys.iter()
        .find(|key| key.matches(name))
        .map(|key| key.class)
}

/// Whether a pattern has a non-empty core of ASCII upper case letters,
/// digits and `_`, with `*` only at either end.
pub fn is_well_formed(pattern: &str) -> bool {
    let body = pattern.strip_prefix('*').unwrap_or(pattern);
    let core = body.strip_suffix('*').unwrap_or(body);
    !core.is_empty()
        && core
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// A refused scrub setting. No invalid input is copied into the error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScrubKeysError {
    /// An addition is not a pattern this matcher accepts.
    #[error("tools.env.scrub_keys contains a malformed pattern")]
    MalformedPattern,
    /// A resolved setting tries to remove a fixed default.
    #[error("tools.env.scrub_keys cannot remove default {pattern}")]
    MissingDefault {
        /// The default the setting omitted.
        pattern: &'static str,
    },
}

/// Check configured additions before an executor starts.
///
/// # Errors
///
/// [`ScrubKeysError::MalformedPattern`] for an invalid pattern.
pub fn check_additions(patterns: &[String]) -> Result<(), ScrubKeysError> {
    if patterns.iter().all(|pattern| is_well_formed(pattern)) {
        Ok(())
    } else {
        Err(ScrubKeysError::MalformedPattern)
    }
}

/// Convert a resolved setting to additions only. A setting always includes
/// every default; its extras narrow the environment further.
///
/// # Errors
///
/// A malformed pattern or an omitted default, as a typed refusal.
pub fn additions_from_setting(patterns: &[String]) -> Result<Vec<String>, ScrubKeysError> {
    check_additions(patterns)?;
    for key in TOOLS_ENV_SCRUB_KEYS {
        if !patterns.iter().any(|pattern| pattern == key.pattern) {
            return Err(ScrubKeysError::MissingDefault {
                pattern: key.pattern,
            });
        }
    }
    Ok(patterns
        .iter()
        .filter(|pattern| {
            !TOOLS_ENV_SCRUB_KEYS
                .iter()
                .any(|key| key.pattern == pattern.as_str())
        })
        .cloned()
        .collect())
}
