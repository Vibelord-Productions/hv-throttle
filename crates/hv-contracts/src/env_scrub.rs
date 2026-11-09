//! The environment scrub: the variable names no process an agent starts may
//! receive, as the proposed contract prohibition `tools.env.scrub_keys`
//! (PRD RKT-SF-8 "The scrub", RKT-SF-2; HV-11; BEY-7555).
//!
//! An agent process never inherits the owner's authority (operator ruling and
//! coordinator ruling 6). Every process a Rocket! root starts (a tool command,
//! a hook, a verifier), and everything those processes start in turn, gets an
//! environment from which these names are gone:
//!
//! * [`ScrubClass::ProviderCredential`]: provider keys and provider
//!   configuration (`ANTHROPIC_*`, `OPENAI_*`, `*_API_KEY` and the like);
//!   every credential and all inference are Throttle's;
//! * [`ScrubClass::ThrottleCredential`]: every Throttle variable, the
//!   attachment Lanes carries for Throttle included;
//! * [`ScrubClass::OwnerSocket`]: every variable that names a socket, so no
//!   process learns the path of the owner's control socket, the service's
//!   session socket, an engine socket or an agent socket from its
//!   environment;
//! * [`ScrubClass::DevicePairing`]: device-pairing and enrolment material, so
//!   no process can pair a device;
//! * [`ScrubClass::GrantToken`]: grant tokens, token files and token
//!   references, and relay capabilities, so no process can widen a grant;
//! * [`ScrubClass::Secret`]: any other named secret, password, private key or
//!   credential store.
//!
//! The list is a fixed contract value (registry class 3): it has no settable
//! scope, and no setting widens or narrows it. Its words are glob patterns in
//! ASCII upper case: a `*` may open a pattern, close it or both, and nowhere
//! else. A name matches when its ASCII upper case does. [`scrub_class`] is the
//! one matcher, so every executor that starts a process (`hv-agent`'s spawn
//! path, and Reactor's executor under `ExecutionPort`) removes the same names.
//!
//! A variable can also carry the owner's socket path under an ordinary name.
//! Names alone cannot catch that, so the process root also removes every
//! variable whose value names a path it protects (its run tree); that rule
//! lives with the root that knows its paths (`hv_agent::child_env`).
//!
//! The words are proposed to the settings registry, which does not carry
//! `tools.env.scrub_keys` yet; the drift test in `tests/env_scrub.rs` goes red
//! when a re-pinned registry copy carries the key, so the two lists are then
//! compared instead of kept apart.

/// The registry key that names the list.
pub const SCRUB_KEYS_KEY: &str = "tools.env.scrub_keys";

/// Why a name is scrubbed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScrubClass {
    /// A provider credential or provider configuration.
    ProviderCredential,
    /// A Throttle credential or Throttle configuration.
    ThrottleCredential,
    /// A socket path: the owner socket, a service or engine socket, an agent
    /// socket.
    OwnerSocket,
    /// Device-pairing or enrolment material.
    DevicePairing,
    /// A grant token, a token file or reference, or a relay capability.
    GrantToken,
    /// Any other secret, password, private key or credential store.
    Secret,
}

impl ScrubClass {
    /// Every class, in list order.
    pub const ALL: [ScrubClass; 6] = [
        ScrubClass::ProviderCredential,
        ScrubClass::ThrottleCredential,
        ScrubClass::OwnerSocket,
        ScrubClass::DevicePairing,
        ScrubClass::GrantToken,
        ScrubClass::Secret,
    ];

    /// The class's word, for people and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            ScrubClass::ProviderCredential => "provider_credential",
            ScrubClass::ThrottleCredential => "throttle_credential",
            ScrubClass::OwnerSocket => "owner_socket",
            ScrubClass::DevicePairing => "device_pairing",
            ScrubClass::GrantToken => "grant_token",
            ScrubClass::Secret => "secret",
        }
    }
}

/// One word of `tools.env.scrub_keys`: a pattern and its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubKey {
    /// The glob pattern, in ASCII upper case, with `*` only at either end.
    pub pattern: &'static str,
    /// Why a matching name is scrubbed.
    pub class: ScrubClass,
}

impl ScrubKey {
    const fn new(pattern: &'static str, class: ScrubClass) -> ScrubKey {
        ScrubKey { pattern, class }
    }

    /// Whether `upper`, a name already in ASCII upper case, matches.
    fn matches_upper(&self, upper: &str) -> bool {
        let leading = self.pattern.strip_prefix('*');
        let body = leading.unwrap_or(self.pattern);
        let trailing = body.strip_suffix('*');
        let core = trailing.unwrap_or(body);
        match (leading.is_some(), trailing.is_some()) {
            (true, true) => upper.contains(core),
            (false, true) => upper.starts_with(core),
            (true, false) => upper.ends_with(core),
            (false, false) => upper == core,
        }
    }

    /// Whether `name` matches, compared in ASCII upper case.
    pub fn matches(&self, name: &str) -> bool {
        self.matches_upper(&name.to_ascii_uppercase())
    }
}

use ScrubClass::{
    DevicePairing, GrantToken, OwnerSocket, ProviderCredential, Secret, ThrottleCredential,
};

/// `tools.env.scrub_keys`, in match order: the first matching word gives the
/// class.
pub const TOOLS_ENV_SCRUB_KEYS: &[ScrubKey] = &[
    // Provider credentials and configuration (the operator ruling:
    // `ANTHROPIC_*`, `OPENAI_*`, `*_API_KEY`, `THROTTLE_*` and similar).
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
    ScrubKey::new("*_API_KEY", ProviderCredential),
    ScrubKey::new("*_AUTH_TOKEN", ProviderCredential),
    // Throttle: every name, configuration included, and Lanes' Throttle
    // attachment (its control endpoint and token file).
    ScrubKey::new("THROTTLE_*", ThrottleCredential),
    ScrubKey::new("LANES_THROTTLE_*", ThrottleCredential),
    // Socket paths: the owner's control socket, the service and engine
    // sockets, the build owner's socket, agent sockets and the session bus.
    ScrubKey::new("HYPER_OWNER_*", OwnerSocket),
    ScrubKey::new("*_SOCKET*", OwnerSocket),
    ScrubKey::new("*_SOCK", OwnerSocket),
    ScrubKey::new("DBUS_SESSION_BUS_ADDRESS", OwnerSocket),
    // Device pairing and enrolment.
    ScrubKey::new("*PAIRING*", DevicePairing),
    ScrubKey::new("*ENROL*", DevicePairing),
    ScrubKey::new("*_DEVICE_KEY", DevicePairing),
    // Grants: tokens, token files and references, grant carriers and relay
    // capabilities.
    ScrubKey::new("*GRANT*", GrantToken),
    ScrubKey::new("*_TOKEN", GrantToken),
    ScrubKey::new("*_TOKEN_FILE", GrantToken),
    ScrubKey::new("*_TOKEN_REF", GrantToken),
    ScrubKey::new("*_CAPABILITY", GrantToken),
    // Any other secret, and the credential stores.
    ScrubKey::new("*SECRET*", Secret),
    ScrubKey::new("*PASSWORD*", Secret),
    ScrubKey::new("*_PRIVATE_KEY", Secret),
    ScrubKey::new("*CREDENTIAL*", Secret),
];

/// The class of the first word of [`TOOLS_ENV_SCRUB_KEYS`] that `name`
/// matches, or `None` when a child may receive `name`.
pub fn scrub_class(name: &str) -> Option<ScrubClass> {
    scrub_class_in(TOOLS_ENV_SCRUB_KEYS, name)
}

/// [`scrub_class`] over another list (an executor's sabotage leg passes an
/// empty one).
pub fn scrub_class_in(keys: &[ScrubKey], name: &str) -> Option<ScrubClass> {
    let upper = name.to_ascii_uppercase();
    keys.iter()
        .find(|key| key.matches_upper(&upper))
        .map(|key| key.class)
}

/// Whether `pattern` is a well-formed word: a non-empty core of ASCII upper
/// case letters, digits and `_`, with `*` only at either end.
pub fn is_well_formed(pattern: &str) -> bool {
    let body = pattern.strip_prefix('*').unwrap_or(pattern);
    let core = body.strip_suffix('*').unwrap_or(body);
    !core.is_empty()
        && core
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}
