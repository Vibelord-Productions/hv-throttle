//! Provider-owned Codex credit inventory and earned-reset lifecycle.
//!
//! This module is deliberately part of the legacy actuator while legacy owns
//! production routing. It inventories one redacted physical credential once,
//! persists a same-key reset intent before POST, refetches authoritative usage
//! after every terminal outcome, and feeds the result through
//! [`StateStore::update_physical_rate_limits`] — the same store path as
//! [`StateStore::update_rate_limits`], once per alias, with the reading
//! captured once for the physical credential. Monitor/status reads only the resident
//! [`StateStore`] projection and never calls the provider.

use crate::account_identity::PhysicalAccountKey;
use crate::config::{AccountConfig, Config};
use crate::oauth::OAuthCredential;
use crate::provider::Provider;
use crate::proxy::LiveCredentials;
use crate::quota_observation::{
    DecimalTextKind, ObservationUnit, PhysicalAccountRef, RawMeterSamples, WhamRawWindow,
};
use crate::state::{
    CodexAuthFreshness, CodexPaidCredits, CodexRedemptionOutcome, CodexResetCredit,
    CodexResourceSnapshot, CodexResourceWindow, RateLimitInfo, StateStore,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

const USAGE_PATH: &str = "/backend-api/wham/usage";
const RESET_CREDITS_PATH: &str = "/backend-api/wham/rate-limit-reset-credits";
const CONSUME_PATH: &str = "/backend-api/wham/rate-limit-reset-credits/consume";
const MAX_PROVIDER_BODY_BYTES: usize = 256 * 1024;
const MAX_RESET_CREDIT_DETAILS: usize = 32;
const PAID_CREDIT_UNIT: &str = "provider_credit";

const TRIGGER_QUEUE_CAPACITY: usize = 64;
/// Suffix of the operator-set codex auto-reset switch; the product prefix
/// comes from the identity so the two products' switches are independent.
const AUTO_RESET_ENV_SUFFIX: &str = "CODEX_AUTO_RESET";

static TRIGGER: OnceLock<mpsc::Sender<String>> = OnceLock::new();
static IN_FLIGHT: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn wall_millis_at(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .filter(|&millis| millis != u64::MAX)
}

fn wall_secs_at(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
        .filter(|&seconds| seconds != u64::MAX)
}

/// Wake the installed manager after a Codex quota terminal or credential
/// replacement. The manager, not the request's possibly stale SSE state, makes
/// the authoritative exhaustion decision. A test app that did not install the
/// production manager performs no provider side effect through this seam.
pub fn trigger_account(account: &str) {
    if let Some(sender) = TRIGGER.get() {
        // Definitive 429s can arrive in a burst. One queued wake is enough:
        // the manager drains and deduplicates the bounded queue before each
        // reconciliation pass, and the periodic inventory remains the safety
        // net if the queue is already full.
        let _ = sender.try_send(account.to_owned());
    }
}

/// Run the one process-wide resource manager under composition-root ownership.
/// Provider-pool construction admits it only after the listener readiness
/// commit, retains its join handle, and cancels it with every other background
/// actor. Duplicate calls are harmless and do not create competing redemption
/// owners.
pub async fn run_manager(
    config: std::sync::Arc<Config>,
    state: StateStore,
    live_credentials: LiveCredentials,
    shutdown: tokio_util::sync::CancellationToken,
) {
    if !config
        .accounts
        .iter()
        .any(|account| account.provider == Provider::OpenAI)
    {
        return;
    }
    let (sender, receiver) = mpsc::channel(TRIGGER_QUEUE_CAPACITY);
    if TRIGGER.set(sender).is_err() {
        return;
    }
    manager_loop(config, state, live_credentials, receiver, shutdown).await;
}

/// Stable redacted accounting key for a physical credential. Workspace id is
/// preferred; refresh/access material is used only as a high-entropy fallback
/// and only its SHA-256 digest leaves this function.
pub fn physical_credential_key(credential: &OAuthCredential) -> String {
    let (kind, material) = credential
        .chatgpt_account_id
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(|value| ("workspace", value))
        .or_else(|| {
            (!credential.refresh_token.is_empty())
                .then_some(("refresh", credential.refresh_token.as_str()))
        })
        .unwrap_or(("access", credential.access_token.as_str()));
    let mut digest = Sha256::new();
    digest.update(b"throttle/codex-resource/v1\0");
    digest.update(kind.as_bytes());
    digest.update(b"\0");
    digest.update(material.as_bytes());
    let encoded = hex::encode(digest.finalize());
    format!("codex-{}", &encoded[..24])
}

/// Where a credential's plan/workspace claims were read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanClaimSource {
    IdToken,
    AccessToken,
}

impl PlanClaimSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IdToken => "id_token",
            Self::AccessToken => "access_token",
        }
    }
}

/// Plan and workspace claims carried by a Codex credential's OpenAI JWTs,
/// selected the way the pinned Codex 0.166.0 client selects them (BEY-7181,
/// C6): the retained id_token by default, and the rotating access token when
/// the id_token describes a different workspace than the credential's
/// selected `chatgpt_account_id` (or there is no id_token) and the access
/// token names that selected workspace for the same user
/// (`codex-rs/login/src/auth/manager/workspace_switching.rs`
/// `selected_workspace_tokens`).
///
/// Display and diagnostics only: `/wham/usage` stays the plan authority for
/// entitlement witnesses, and a claim never benches or un-benches an account.
/// Signatures are not verified; no token material leaves this function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialPlanClaims {
    pub plan_type: Option<String>,
    pub account_id: Option<String>,
    pub source: PlanClaimSource,
}

struct OpenAiAuthClaims {
    plan_type: Option<String>,
    account_id: Option<String>,
    user_id: Option<String>,
}

/// The `https://api.openai.com/auth` namespace of an unverified JWT, decoded
/// exactly as the pinned client decodes it (three non-empty segments,
/// base64url without padding).
fn openai_auth_claims(token: &str) -> Option<OpenAiAuthClaims> {
    use base64::Engine as _;
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let auth = claims.get("https://api.openai.com/auth");
    let text = |field: &str| {
        auth.and_then(|auth| auth.get(field))
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    Some(OpenAiAuthClaims {
        plan_type: text("chatgpt_plan_type"),
        account_id: text("chatgpt_account_id"),
        user_id: text("chatgpt_user_id").or_else(|| text("user_id")),
    })
}

/// See [`CredentialPlanClaims`].
pub fn credential_plan_claims(credential: &OAuthCredential) -> Option<CredentialPlanClaims> {
    let selected = credential
        .chatgpt_account_id
        .as_deref()
        .filter(|value| !value.is_empty());
    let id = credential.id_token.as_deref().and_then(openai_auth_claims);
    let id_describes_selection = id
        .as_ref()
        .is_some_and(|id| selected.is_none() || id.account_id.as_deref() == selected);
    if !id_describes_selection {
        if let Some(access) = openai_auth_claims(&credential.access_token) {
            let names_selection = selected.is_none() || access.account_id.as_deref() == selected;
            let same_user = id.as_ref().is_none_or(|id| id.user_id == access.user_id);
            if names_selection && same_user {
                return Some(CredentialPlanClaims {
                    plan_type: access.plan_type,
                    account_id: access.account_id,
                    source: PlanClaimSource::AccessToken,
                });
            }
        }
    }
    id.map(|id| CredentialPlanClaims {
        plan_type: id.plan_type,
        account_id: id.account_id,
        source: PlanClaimSource::IdToken,
    })
}

/// The pinned Codex 0.166.0 display name of a raw `plan_type`
/// (`KnownPlan::display_name`; note raw `pro` displays as "Pro (More)" and raw
/// `prolite` as "Pro"). An unknown name displays as itself, as in the client.
pub fn plan_display_name(plan_type: &str) -> &str {
    match plan_type.trim().to_ascii_lowercase().as_str() {
        "free" => "Free",
        "go" => "Go",
        "plus" => "Plus",
        "pro" => "Pro (More)",
        "prolite" => "Pro",
        "promax" => "Pro (Max)",
        "team" => "Team",
        "self_serve_business_prolite" => "Self Serve Business ProLite",
        "self_serve_business_usage_based" => "Self Serve Business Usage Based",
        "business" => "Business",
        "ent26" | "enterprise" | "hc" => "Enterprise",
        "enterprise_cbp_automation" => "Enterprise (Automation)",
        "enterprise_cbp_usage_based" => "Enterprise CBP Usage Based",
        "edu" | "education" => "Edu",
        "edu_plus" => "Edu Plus",
        "edu_pro" => "Edu Pro",
        "sci" => "Academic Researchers",
        "sci_plus" => "Academic Researchers Plus",
        _ => plan_type,
    }
}

#[derive(Clone)]
struct CredentialGroup {
    physical_key: String,
    aliases: Vec<String>,
    base_url: String,
    credential: OAuthCredential,
}

fn backend_root(account: &AccountConfig) -> String {
    let mut base = account
        .upstream_url
        .as_deref()
        .unwrap_or_else(|| account.provider.default_upstream_url())
        .trim_end_matches('/')
        .to_owned();
    for suffix in ["/backend-api/codex", "/backend-api"] {
        if base.ends_with(suffix) {
            base.truncate(base.len() - suffix.len());
            break;
        }
    }
    base
}

async fn credential_groups(
    config: &Config,
    live_credentials: &LiveCredentials,
) -> Vec<CredentialGroup> {
    let live = live_credentials.read().await.clone();
    let mut accounts: Vec<_> = config
        .accounts
        .iter()
        .filter(|account| account.provider == Provider::OpenAI)
        .collect();
    accounts.sort_by(|left, right| left.name.cmp(&right.name));

    let mut groups: BTreeMap<String, CredentialGroup> = BTreeMap::new();
    for account in accounts {
        let credential = live
            .get(&account.name)
            .map(|credential| &**credential)
            .or(account.credential.as_ref());
        let Some(oauth) = credential.and_then(|credential| credential.as_oauth()) else {
            continue;
        };
        let key = physical_credential_key(oauth);
        groups
            .entry(key.clone())
            .and_modify(|group| group.aliases.push(account.name.clone()))
            .or_insert_with(|| CredentialGroup {
                physical_key: key,
                aliases: vec![account.name.clone()],
                base_url: backend_root(account),
                credential: oauth.clone(),
            });
    }
    groups.into_values().collect()
}

async fn manager_loop(
    config: std::sync::Arc<Config>,
    state: StateStore,
    live_credentials: LiveCredentials,
    mut receiver: mpsc::Receiver<String>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let client = ResourceClient::new();
    // Fixed-per-process jitter keeps a fleet of daemons from polling in lockstep
    // while retaining a bounded five-minute safety cadence.
    let jitter = wall_secs_at(SystemTime::now())
        .map(|seconds| seconds % 61)
        .unwrap_or(0);
    let mut interval = tokio::time::interval(Duration::from_secs(270 + jitter));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let requested = tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            _ = interval.tick() => None,
            account = receiver.recv() => match account {
                Some(account) => {
                    let mut accounts = HashSet::from([account]);
                    while let Ok(account) = receiver.try_recv() {
                        accounts.insert(account);
                    }
                    Some(accounts)
                },
                None => return,
            },
        };
        reconcile_all_once(
            &client,
            &config,
            &state,
            &live_credentials,
            requested.as_ref(),
        )
        .await;
    }
}

async fn reconcile_all_once(
    client: &ResourceClient,
    config: &Config,
    state: &StateStore,
    live_credentials: &LiveCredentials,
    only_aliases: Option<&HashSet<String>>,
) {
    for group in credential_groups(config, live_credentials).await {
        if only_aliases
            .is_some_and(|aliases| !group.aliases.iter().any(|name| aliases.contains(name)))
        {
            continue;
        }
        if let Err(error) = reconcile_group_once(client, state, &group).await {
            tracing::warn!(
                physical_credential = %group.physical_key,
                error = %error,
                "Codex resource reconciliation failed"
            );
        }
    }
}

struct InFlightGuard {
    key: String,
}

impl InFlightGuard {
    fn acquire(key: &str) -> Option<Self> {
        let mut in_flight = IN_FLIGHT
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        in_flight.insert(key.to_owned()).then(|| Self {
            key: key.to_owned(),
        })
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.key);
    }
}

async fn reconcile_group_once(
    client: &ResourceClient,
    state: &StateStore,
    group: &CredentialGroup,
) -> Result<(), ResourceError> {
    let Some(_single_flight) = InFlightGuard::acquire(&group.physical_key) else {
        return Ok(());
    };

    let (snapshot, raw) = match client
        .fetch_inventory(&group.base_url, &group.credential)
        .await
    {
        Ok(inventory) => inventory,
        Err(ResourceError::TokenInvalidated) => {
            state.mark_codex_reauth_required(
                &group.physical_key,
                &group.aliases,
                "token_invalidated",
            );
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    apply_snapshot(state, group, snapshot.clone(), raw);

    let resource_state = state
        .codex_resource_snapshot()
        .remove(&group.physical_key)
        .unwrap_or_default();
    let pending = resource_state
        .redemption
        .as_ref()
        .is_some_and(|receipt| receipt.outcome == CodexRedemptionOutcome::Pending);

    if !pending && (!auto_reset_enabled() || !eligible_for_redemption(&snapshot)) {
        if !snapshot.authoritatively_exhausted() {
            state.mark_codex_redemption_reconciled(&group.physical_key, &group.aliases);
        }
        return Ok(());
    }

    let selected_credit_id = snapshot
        .reset_credits
        .iter()
        .find(|credit| credit.status.eq_ignore_ascii_case("available"))
        .map(|credit| credit.id.clone());
    let Some(intent) = state
        .begin_or_resume_codex_redemption(
            &group.physical_key,
            snapshot.observed_at_ms,
            selected_credit_id,
        )
        .map_err(|error| ResourceError::Durability(error.to_string()))?
    else {
        return Ok(());
    };

    let outcome = match client
        .consume_reset(
            &group.base_url,
            &group.credential,
            &intent.idempotency_key,
            intent.credit_id.as_deref(),
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(ResourceError::TokenInvalidated) => {
            state.mark_codex_reauth_required(
                &group.physical_key,
                &group.aliases,
                "token_invalidated",
            );
            state.note_codex_redemption_error(&group.physical_key, "token_invalidated");
            return Ok(());
        }
        Err(error) => {
            state.note_codex_redemption_error(&group.physical_key, error.code());
            return Err(error);
        }
    };
    state.complete_codex_redemption(&group.physical_key, outcome);

    // Every provider terminal is followed by a complete refetch. The consume
    // response never manufactures local quota or balance state.
    let (refreshed, refreshed_raw) = match client
        .fetch_inventory(&group.base_url, &group.credential)
        .await
    {
        Ok(inventory) => inventory,
        Err(ResourceError::TokenInvalidated) => {
            state.mark_codex_reauth_required(
                &group.physical_key,
                &group.aliases,
                "token_invalidated",
            );
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    apply_snapshot(state, group, refreshed.clone(), refreshed_raw);
    if outcome.is_success() && !refreshed.authoritatively_exhausted() {
        state.mark_codex_redemption_reconciled(&group.physical_key, &group.aliases);
    }
    Ok(())
}

fn eligible_for_redemption(snapshot: &CodexResourceSnapshot) -> bool {
    snapshot.auth_freshness == CodexAuthFreshness::Valid
        && snapshot.authoritatively_exhausted()
        && snapshot
            .reset_credits_available
            .is_some_and(|count| count > 0)
}

fn auto_reset_enabled() -> bool {
    std::env::var(crate::throttle_base::product::PRODUCTION_IDENTITY.env_var(AUTO_RESET_ENV_SUFFIX))
        .map(|value| {
            !matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off"
            )
        })
        .unwrap_or(true)
}

fn apply_snapshot(
    state: &StateStore,
    group: &CredentialGroup,
    snapshot: CodexResourceSnapshot,
    raw: Option<RawMeterSamples>,
) {
    let rate_limits = rate_limit_info(&snapshot, raw);
    state.update_codex_resource_snapshot(&group.physical_key, snapshot);
    // ONE provider reading of ONE physical credential, applied to every
    // alias. `update_physical_rate_limits` stores it for each alias through
    // the exact `update_rate_limits_at_inner` path request-time SSE ingestion
    // uses (`update_rate_limits`), so inventory and routing keep one
    // definition of exhaustion — and captures it ONCE (SEC-01, PRD §6), with
    // the group's redacted `physical_key` as its authority-rank reference,
    // instead of one unlinked observation per alias of the same sample.
    if let Some(physical) = PhysicalAccountRef::shared(
        PhysicalAccountKey::CodexCredential(group.physical_key.clone()),
        group.aliases.iter().cloned(),
    ) {
        state.update_physical_rate_limits(physical, rate_limits, ObservationUnit::Percent);
    }
    for alias in &group.aliases {
        state.clear_codex_reauth_required(alias);
    }
}

/// The poll snapshot as the shared rate-limit record. `raw` is the SEC-01
/// `/wham` sample [`wham_raw`] read from the same response body; it rides on
/// the record to the store's capture point and changes nothing below.
fn rate_limit_info(
    snapshot: &CodexResourceSnapshot,
    raw: Option<RawMeterSamples>,
) -> RateLimitInfo {
    // DEF-527/DEF-528: this poll is the THIRD Codex ingestion point, and it runs
    // every ~270s. When it kept its own slotting rule it re-applied positional
    // slots on a cadence, undoing the repair between requests. It now shares the
    // single definition with the header and streamed paths.
    //
    // `provider_limit_reached` is this transport's enforcement signal — the
    // equivalent of the response header's `x-codex-rate-limit-reached-type` —
    // and, as before, only a reached limit benches. The shared builder decides
    // WHICH window that applies to and slots each window by its declared
    // duration rather than its position.
    //
    // Without a valid wall sample the observation's own clock is unusable, so
    // fall back to a zero-`now` build that keeps the provider's raw reset
    // evidence rather than inventing the `u64::MAX` compatibility stamp, which
    // would turn a bounded window into an effectively permanent one.
    let window = |window: &Option<CodexResourceWindow>| {
        window.as_ref().map(|window| crate::provider::CodexWindow {
            util: (f64::from(window.used_percent) / 100.0).clamp(0.0, 1.0),
            window_secs: window.window_seconds,
            reset_at: window.reset_at,
        })
    };
    let mut info = crate::provider::codex_rate_limit_info(
        (snapshot.observed_at_ms != u64::MAX).then_some(snapshot.observed_at_ms),
        snapshot.observed_at_ms,
        window(&snapshot.primary),
        window(&snapshot.secondary),
        if snapshot.provider_limit_reached {
            crate::state::CodexLimitSignal::Limited(crate::state::CodexLimitKind::ProviderReported)
        } else {
            crate::state::CodexLimitSignal::ExplicitNotLimited
        },
    );
    info.raw = raw;
    info
}

/// The SEC-01 raw `/wham/usage` sample (D1, DEF-1611), read from the SAME
/// response body as [`UsagePayload`] but never consulted by enforcement:
/// `plan_type`, each window's `used_percent` as `serde_json::Number` text
/// (shortest round-trip of the parsed `f64` for a fractional value, so
/// labelled [`DecimalTextKind::F64RoundTrip`] — `42.5` and `123.4` survive
/// before [`resource_window`] floors and caps them), its declared
/// `limit_window_seconds`, raw `reset_at` and `reset_after_seconds`, and the
/// `limit_reached` boolean exactly as sent — `None` when the body carried no
/// boolean there, never a folded `false`. A body this cannot read yields
/// `None` (no raw evidence), never a failed inventory.
fn wham_raw(body: &[u8]) -> Option<RawMeterSamples> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let integer = |window: &serde_json::Value, field: &str| {
        window.get(field).and_then(serde_json::Value::as_i64)
    };
    let window = |name: &str| {
        let window = value.pointer(&format!("/rate_limit/{name}"))?;
        let used_percent = window.get("used_percent")?.as_number()?;
        Some(WhamRawWindow {
            used_percent_text: used_percent.to_string(),
            text_kind: DecimalTextKind::F64RoundTrip,
            limit_window_seconds: integer(window, "limit_window_seconds"),
            reset_at: integer(window, "reset_at"),
            reset_after_seconds: integer(window, "reset_after_seconds"),
        })
    };
    Some(RawMeterSamples::Wham {
        plan_type: value
            .get("plan_type")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        primary: window("primary_window"),
        secondary: window("secondary_window"),
        limit_reached: value
            .pointer("/rate_limit/limit_reached")
            .and_then(serde_json::Value::as_bool),
    })
}

#[derive(Debug)]
enum ResourceError {
    InvalidClock,
    TokenInvalidated,
    Transport,
    Http(u16),
    ResponseTooLarge,
    Malformed(&'static str),
    UnknownConsumeCode,
    Durability(String),
}

impl ResourceError {
    fn code(&self) -> &'static str {
        match self {
            Self::InvalidClock => "invalid_clock",
            Self::TokenInvalidated => "token_invalidated",
            Self::Transport => "transport",
            Self::Http(_) => "http_error",
            Self::ResponseTooLarge => "response_too_large",
            Self::Malformed(_) => "malformed_response",
            Self::UnknownConsumeCode => "unknown_consume_code",
            Self::Durability(_) => "durability_error",
        }
    }
}

impl fmt::Display for ResourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidClock => {
                formatter.write_str("system wall clock is outside the Unix domain")
            }
            Self::TokenInvalidated => formatter.write_str("provider token invalidated"),
            Self::Transport => formatter.write_str("provider transport failed"),
            Self::Http(status) => write!(formatter, "provider returned HTTP {status}"),
            Self::ResponseTooLarge => formatter.write_str("provider response exceeded bound"),
            Self::Malformed(field) => write!(formatter, "malformed provider field: {field}"),
            Self::UnknownConsumeCode => formatter.write_str("unknown provider consume outcome"),
            Self::Durability(error) => write!(formatter, "intent durability failed: {error}"),
        }
    }
}

impl std::error::Error for ResourceError {}

#[derive(Clone)]
struct ResourceClient {
    http: reqwest::Client,
}

impl ResourceClient {
    fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_default();
        Self { http }
    }

    fn request(
        &self,
        method: reqwest::Method,
        url: String,
        credential: &OAuthCredential,
    ) -> reqwest::RequestBuilder {
        let mut request = self
            .http
            .request(method, url)
            .bearer_auth(&credential.access_token);
        if let Some(account_id) = credential.chatgpt_account_id.as_deref() {
            request = request.header("chatgpt-account-id", account_id);
        }
        if credential.chatgpt_account_is_fedramp {
            request = request.header("x-openai-fedramp", "true");
        }
        request
    }

    /// One authoritative inventory: the snapshot, plus the SEC-01 raw
    /// `/wham/usage` sample read from the same body ([`wham_raw`]).
    async fn fetch_inventory(
        &self,
        base_url: &str,
        credential: &OAuthCredential,
    ) -> Result<(CodexResourceSnapshot, Option<RawMeterSamples>), ResourceError> {
        let body = self
            .send_body(self.request(
                reqwest::Method::GET,
                format!("{base_url}{USAGE_PATH}"),
                credential,
            ))
            .await?;
        let usage: UsagePayload =
            serde_json::from_slice(&body).map_err(|_| ResourceError::Malformed("json"))?;
        let raw = wham_raw(&body);
        let reset_count = usage
            .rate_limit_reset_credits
            .map(|summary| nonnegative(summary.available_count, "available_count"))
            .transpose()?;
        let reset_credits = if reset_count.is_some_and(|count| count > 0) {
            match self
                .send_json::<ResetCreditDetails>(self.request(
                    reqwest::Method::GET,
                    format!("{base_url}{RESET_CREDITS_PATH}"),
                    credential,
                ))
                .await
            {
                Ok(details) => details
                    .credits
                    .into_iter()
                    .take(MAX_RESET_CREDIT_DETAILS)
                    .filter(|credit| !credit.id.is_empty())
                    .map(|credit| CodexResetCredit {
                        id: credit.id,
                        reset_type: credit.reset_type,
                        status: credit.status,
                        granted_at: credit.granted_at,
                        expires_at: credit.expires_at,
                    })
                    .collect(),
                Err(ResourceError::TokenInvalidated) => {
                    return Err(ResourceError::TokenInvalidated)
                }
                Err(error) => {
                    tracing::warn!(error = %error, "Codex reset-credit details unavailable; preserving authoritative count");
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        let paid_credits = usage
            .credits
            .map(|credits| {
                if let Some(balance) = credits.balance.as_deref() {
                    if !is_exact_decimal(balance) {
                        return Err(ResourceError::Malformed("credits.balance"));
                    }
                }
                Ok(CodexPaidCredits {
                    has_credits: credits.has_credits,
                    unlimited: credits.unlimited,
                    balance: credits.balance,
                    unit: PAID_CREDIT_UNIT.to_owned(),
                })
            })
            .transpose()?;
        let rate_limit = usage.rate_limit.unwrap_or_default();
        let observed_at_ms =
            wall_millis_at(SystemTime::now()).ok_or(ResourceError::InvalidClock)?;
        let snapshot = CodexResourceSnapshot {
            plan_type: usage.plan_type,
            primary: rate_limit
                .primary_window
                .map(|window| resource_window(window, "primary_window"))
                .transpose()?,
            secondary: rate_limit
                .secondary_window
                .map(|window| resource_window(window, "secondary_window"))
                .transpose()?,
            paid_credits,
            reset_credits_available: reset_count,
            reset_credits,
            provider_limit_reached: rate_limit.limit_reached,
            observed_at_ms,
            auth_freshness: CodexAuthFreshness::Valid,
            last_error_code: None,
        };
        Ok((snapshot, raw))
    }

    async fn consume_reset(
        &self,
        base_url: &str,
        credential: &OAuthCredential,
        idempotency_key: &str,
        credit_id: Option<&str>,
    ) -> Result<CodexRedemptionOutcome, ResourceError> {
        let response: ConsumeResponse = self
            .send_json(
                self.request(
                    reqwest::Method::POST,
                    format!("{base_url}{CONSUME_PATH}"),
                    credential,
                )
                .json(&ConsumeRequest {
                    redeem_request_id: idempotency_key,
                    credit_id,
                }),
            )
            .await?;
        match response.code.as_str() {
            "reset" => Ok(CodexRedemptionOutcome::Reset),
            "already_redeemed" => Ok(CodexRedemptionOutcome::AlreadyRedeemed),
            "nothing_to_reset" => Ok(CodexRedemptionOutcome::NothingToReset),
            "no_credit" => Ok(CodexRedemptionOutcome::NoCredit),
            _ => Err(ResourceError::UnknownConsumeCode),
        }
    }

    async fn send_json<T: for<'de> Deserialize<'de>>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T, ResourceError> {
        let bytes = self.send_body(request).await?;
        serde_json::from_slice(&bytes).map_err(|_| ResourceError::Malformed("json"))
    }

    /// The bounded, status-checked response body of one provider call.
    async fn send_body(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<bytes::Bytes, ResourceError> {
        let response = request.send().await.map_err(|_| ResourceError::Transport)?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|_| ResourceError::Transport)?;
        if bytes.len() > MAX_PROVIDER_BODY_BYTES {
            return Err(ResourceError::ResponseTooLarge);
        }
        if status == reqwest::StatusCode::UNAUTHORIZED && contains_token_invalidated(&bytes) {
            return Err(ResourceError::TokenInvalidated);
        }
        if !status.is_success() {
            return Err(ResourceError::Http(status.as_u16()));
        }
        Ok(bytes)
    }
}

#[derive(Deserialize)]
struct UsagePayload {
    #[serde(default)]
    plan_type: Option<String>,
    #[serde(default)]
    rate_limit: Option<UsageRateLimit>,
    #[serde(default)]
    credits: Option<UsagePaidCredits>,
    #[serde(default)]
    rate_limit_reset_credits: Option<ResetCreditSummary>,
}

#[derive(Deserialize, Default)]
struct UsageRateLimit {
    #[serde(default)]
    limit_reached: bool,
    #[serde(default)]
    primary_window: Option<UsageWindow>,
    #[serde(default)]
    secondary_window: Option<UsageWindow>,
}

#[derive(Deserialize)]
struct UsageWindow {
    used_percent: serde_json::Number,
    #[serde(default)]
    reset_at: Option<i64>,
    #[serde(default)]
    limit_window_seconds: Option<i64>,
}

#[derive(Deserialize)]
struct UsagePaidCredits {
    has_credits: bool,
    unlimited: bool,
    #[serde(default)]
    balance: Option<String>,
}

#[derive(Deserialize)]
struct ResetCreditSummary {
    available_count: i64,
}

#[derive(Deserialize)]
struct ResetCreditDetails {
    #[serde(default)]
    credits: Vec<ResetCreditDetail>,
}

#[derive(Deserialize)]
struct ResetCreditDetail {
    id: String,
    reset_type: String,
    status: String,
    granted_at: String,
    #[serde(default)]
    expires_at: Option<String>,
}

#[derive(Deserialize)]
struct ConsumeResponse {
    code: String,
}

#[derive(serde::Serialize)]
struct ConsumeRequest<'a> {
    redeem_request_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    credit_id: Option<&'a str>,
}

fn resource_window(
    window: UsageWindow,
    field: &'static str,
) -> Result<CodexResourceWindow, ResourceError> {
    // Accept integer and fractional percentages, including values above 100.
    // Do not infer the cause of an overfull meter. Preserve the snapshot and
    // retain the integer inventory representation by rounding down. In
    // particular 99.x must stay below 100: rounding up would authorize an
    // earned-reset POST before the provider window is exhausted (DEF-689).
    let raw = window
        .used_percent
        .as_f64()
        .filter(|value| value.is_finite() && *value >= 0.0)
        .ok_or(ResourceError::Malformed(field))?;
    if raw > 100.0 {
        tracing::warn!(
            field,
            used_percent = raw,
            "Codex resource percentage clamped to 100"
        );
    }
    let used_percent = raw.floor().min(100.0) as u16;
    Ok(CodexResourceWindow {
        used_percent,
        reset_at: window.reset_at.and_then(|value| u64::try_from(value).ok()),
        window_seconds: window
            .limit_window_seconds
            .and_then(|value| u64::try_from(value).ok())
            .filter(|value| *value > 0),
    })
}

fn nonnegative(value: i64, field: &'static str) -> Result<u64, ResourceError> {
    u64::try_from(value).map_err(|_| ResourceError::Malformed(field))
}

fn is_exact_decimal(value: &str) -> bool {
    if value.is_empty() || value.trim() != value {
        return false;
    }
    let mut parts = value.split('.');
    let whole = parts.next().unwrap_or_default();
    let fraction = parts.next();
    parts.next().is_none()
        && !whole.is_empty()
        && whole.bytes().all(|byte| byte.is_ascii_digit())
        && fraction.is_none_or(|fraction| {
            !fraction.is_empty() && fraction.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn contains_token_invalidated(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .to_ascii_lowercase()
        .contains("token_invalidated")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AccountConfig, ServerConfig};
    use crate::credential::Credential;
    use crate::state::now_ms_pub;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use std::collections::{HashMap, VecDeque};
    use std::sync::Arc;

    #[derive(Clone)]
    struct Reply {
        status: StatusCode,
        body: Value,
    }

    impl Reply {
        fn ok(body: Value) -> Self {
            Self {
                status: StatusCode::OK,
                body,
            }
        }

        fn token_invalidated() -> Self {
            Self {
                status: StatusCode::UNAUTHORIZED,
                body: json!({"detail": {"code": "token_invalidated"}}),
            }
        }

        fn response(self) -> Response {
            (self.status, Json(self.body)).into_response()
        }
    }

    struct Scenario {
        usage: Mutex<VecDeque<Reply>>,
        details: Reply,
        consume: Reply,
        usage_calls: std::sync::atomic::AtomicUsize,
        detail_calls: std::sync::atomic::AtomicUsize,
        consume_bodies: Mutex<Vec<Value>>,
    }

    impl Scenario {
        fn new(usage: Vec<Reply>, consume_code: &str) -> Arc<Self> {
            Arc::new(Self {
                usage: Mutex::new(usage.into()),
                details: Reply::ok(json!({
                    "credits": [{
                        "id": "credit-1",
                        "reset_type": "codex_rate_limits",
                        "status": "available",
                        "granted_at": "2026-08-01T00:00:00Z",
                        "expires_at": "2026-09-01T00:00:00Z"
                    }],
                    "available_count": 1
                })),
                consume: Reply::ok(json!({"code": consume_code, "windows_reset": 2})),
                usage_calls: std::sync::atomic::AtomicUsize::new(0),
                detail_calls: std::sync::atomic::AtomicUsize::new(0),
                consume_bodies: Mutex::new(Vec::new()),
            })
        }

        fn consume_calls(&self) -> usize {
            self.consume_bodies
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .len()
        }
    }

    async fn usage_handler(State(scenario): State<Arc<Scenario>>) -> Response {
        scenario
            .usage_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut replies = scenario
            .usage
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reply = if replies.len() > 1 {
            replies.pop_front().expect("usage reply")
        } else {
            replies.front().cloned().expect("usage reply")
        };
        reply.response()
    }

    async fn details_handler(State(scenario): State<Arc<Scenario>>) -> Response {
        scenario
            .detail_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        scenario.details.clone().response()
    }

    async fn consume_handler(
        State(scenario): State<Arc<Scenario>>,
        Json(body): Json<Value>,
    ) -> Response {
        scenario
            .consume_bodies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(body);
        scenario.consume.clone().response()
    }

    async fn start_server(scenario: Arc<Scenario>) -> String {
        let app = Router::new()
            .route(USAGE_PATH, get(usage_handler))
            .route(RESET_CREDITS_PATH, get(details_handler))
            .route(CONSUME_PATH, post(consume_handler))
            .with_state(scenario);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind resource fixture");
        let address = listener.local_addr().expect("fixture address");
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve resource fixture");
        });
        format!("http://{address}")
    }

    fn credential(workspace: &str, token: &str) -> OAuthCredential {
        OAuthCredential {
            access_token: token.to_owned(),
            refresh_token: format!("refresh-{token}"),
            expires_at: u64::MAX,
            email: None,
            id_token: None,
            chatgpt_account_id: Some(workspace.to_owned()),
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }
    }

    fn group(base_url: String, aliases: &[&str]) -> CredentialGroup {
        let workspace = format!("workspace-{}", uuid::Uuid::new_v4());
        let credential = credential(&workspace, "token-1");
        CredentialGroup {
            physical_key: physical_credential_key(&credential),
            aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
            base_url,
            credential,
        }
    }

    fn usage(percent: u64, limit_reached: bool, reset_count: u64, balance: &str) -> Reply {
        // Corpus template: codex/resource-poll-exhausted.json — the payload
        // SHAPE (field names, nesting, types) always comes from the corpus;
        // only the scenario knobs and the now-relative resets are patched.
        let mut poll: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/provider/codex/resource-poll-exhausted.body.json"
        ))
        .expect("resource-poll corpus fixture parses");
        let now_secs = now_ms_pub() / 1_000;
        for (pointer, value) in [
            ("/rate_limit/allowed", json!(!limit_reached)),
            ("/rate_limit/limit_reached", json!(limit_reached)),
            ("/rate_limit/primary_window/used_percent", json!(percent)),
            ("/rate_limit/primary_window/reset_at", json!(now_secs + 300)),
            (
                "/rate_limit/secondary_window/reset_at",
                json!(now_secs + 604_800),
            ),
            ("/credits/has_credits", json!(balance != "0")),
            ("/credits/balance", json!(balance)),
            (
                "/rate_limit_reset_credits/available_count",
                json!(reset_count),
            ),
        ] {
            *poll
                .pointer_mut(pointer)
                .unwrap_or_else(|| panic!("corpus template carries {pointer}")) = value;
        }
        Reply::ok(poll)
    }

    fn account(name: &str, upstream_url: String, oauth: OAuthCredential) -> AccountConfig {
        AccountConfig {
            name: name.to_owned(),
            plan_type: "pro".to_owned(),
            provider: Provider::OpenAI,
            credential: Some(Credential::Oauth(oauth)),
            broker_lease: None,
            upstream_url: Some(upstream_url),
            model: None,
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
        }
    }

    fn config(accounts: Vec<AccountConfig>) -> Config {
        Config {
            server: ServerConfig::default(),
            accounts,
            config_file: "/dev/null".into(),
            model_mapping: Default::default(),
            api_overflow: Default::default(),
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            pools: Default::default(),
            secrets: Default::default(),
            classifier: Default::default(),
            bridge: Default::default(),
            capacity: Default::default(),
            budgets: Default::default(),
            context: Default::default(),
            tier_targets: Default::default(),
        }
    }

    #[test]
    fn physical_key_deduplicates_workspace_aliases_without_exposing_the_id() {
        let first = physical_credential_key(&credential("workspace-secret", "one"));
        let second = physical_credential_key(&credential("workspace-secret", "two"));
        assert_eq!(first, second);
        assert!(!first.contains("workspace-secret"));
    }

    #[test]
    fn exact_credit_decimal_rejects_float_and_exponent_shapes() {
        for accepted in ["0", "0.00", "125", "125.75"] {
            assert!(is_exact_decimal(accepted), "{accepted}");
        }
        for rejected in ["", " 1", "1 ", "1e2", "-1", ".5", "5.", "1.2.3"] {
            assert!(!is_exact_decimal(rejected), "{rejected}");
        }
    }

    #[test]
    fn resource_window_accepts_fractional_and_overfull_percentages_conservatively() {
        let fractional = resource_window(
            UsageWindow {
                used_percent: serde_json::from_str("42.5").unwrap(),
                reset_at: None,
                limit_window_seconds: Some(300),
            },
            "primary_window",
        )
        .expect("fractional provider percentages are valid");
        assert_eq!(fractional.used_percent, 42);

        let overfull = resource_window(
            UsageWindow {
                used_percent: serde_json::from_str("123.4").unwrap(),
                reset_at: None,
                limit_window_seconds: Some(300),
            },
            "primary_window",
        )
        .expect("overfull rollover percentages remain usable evidence");
        assert_eq!(overfull.used_percent, 100);
    }

    #[test]
    fn resource_window_rejects_negative_percentages() {
        let used_percent = serde_json::from_str("-1").unwrap();
        assert!(resource_window(
            UsageWindow {
                used_percent,
                reset_at: None,
                limit_window_seconds: None,
            },
            "primary_window"
        )
        .is_err());
        // JSON itself excludes non-finite numbers and nonnumeric values.
        for raw in ["null", "NaN", "1e400", "\"42.5\""] {
            assert!(
                serde_json::from_str::<UsageWindow>(&format!("{{\"used_percent\":{raw}}}"))
                    .is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn invalid_wall_time_never_becomes_codex_resource_authority() {
        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(wall_millis_at(before_epoch), None);
        assert_eq!(wall_secs_at(before_epoch), None);

        let snapshot = CodexResourceSnapshot {
            plan_type: Some("pro".to_owned()),
            primary: Some(CodexResourceWindow {
                used_percent: 100,
                reset_at: Some(1_234),
                window_seconds: Some(300),
            }),
            secondary: None,
            paid_credits: None,
            reset_credits_available: Some(1),
            reset_credits: Vec::new(),
            provider_limit_reached: true,
            observed_at_ms: u64::MAX,
            auth_freshness: CodexAuthFreshness::Valid,
            last_error_code: None,
        };
        assert_eq!(
            rate_limit_info(&snapshot, None).reset_5h,
            Some(1_234),
            "clockless projection must retain provider evidence, not clamp from a sentinel"
        );
    }

    #[test]
    fn production_resource_manager_does_not_consume_the_compatibility_clock_sentinel() {
        let source = include_str!("codex_resources.rs");
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("production source prefix");
        assert!(!production.contains("now_ms_pub"));
        assert!(production
            .contains("wall_millis_at(SystemTime::now()).ok_or(ResourceError::InvalidClock)?"));
    }

    #[test]
    fn ninety_nine_percent_is_not_authoritative_exhaustion() {
        let snapshot = CodexResourceSnapshot {
            plan_type: Some("pro".to_owned()),
            primary: Some(CodexResourceWindow {
                used_percent: 99,
                reset_at: Some(now_ms_pub() / 1_000 + 60),
                window_seconds: Some(300),
            }),
            secondary: None,
            paid_credits: None,
            reset_credits_available: Some(1),
            reset_credits: Vec::new(),
            provider_limit_reached: false,
            observed_at_ms: now_ms_pub(),
            auth_freshness: CodexAuthFreshness::Valid,
            last_error_code: None,
        };
        assert!(!snapshot.authoritatively_exhausted());
        assert!(!eligible_for_redemption(&snapshot));
    }

    #[test]
    fn resource_poll_boolean_is_explicit_codex_signal_authority() {
        let snapshot = |provider_limit_reached| CodexResourceSnapshot {
            plan_type: Some("pro".to_owned()),
            primary: Some(CodexResourceWindow {
                used_percent: 100,
                reset_at: Some(now_ms_pub() / 1_000 + 60),
                window_seconds: Some(300),
            }),
            secondary: None,
            paid_credits: None,
            reset_credits_available: Some(1),
            reset_credits: Vec::new(),
            provider_limit_reached,
            observed_at_ms: now_ms_pub(),
            auth_freshness: CodexAuthFreshness::Valid,
            last_error_code: None,
        };
        assert_eq!(
            rate_limit_info(&snapshot(false), None).codex_limit_signal,
            Some(crate::state::CodexLimitSignal::ExplicitNotLimited)
        );
        assert_eq!(
            rate_limit_info(&snapshot(true), None).codex_limit_signal,
            Some(crate::state::CodexLimitSignal::Limited(
                crate::state::CodexLimitKind::ProviderReported
            ))
        );
    }

    #[tokio::test]
    async fn fractional_inventory_preserves_reset_and_supplies_credential_bound_plan_witness() {
        let mut reply = usage(99, true, 1, "12.3400");
        reply.body["rate_limit"]["primary_window"]["used_percent"] = json!(99.9);
        let scenario = Scenario::new(vec![reply], "reset");
        let group = group(
            start_server(scenario.clone()).await,
            &["codex/a", "codex/alias"],
        );
        let dir = std::env::temp_dir().join(format!(
            "throttle-codex-resource-entitlement-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let state = StateStore::load(&path);
        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .unwrap();
        assert_eq!(
            scenario.consume_calls(),
            0,
            "99.9% cannot authorize redemption"
        );
        state.flush_sync();
        let state = StateStore::load(&path);
        for alias in &group.aliases {
            state.record_codex_serve(alias, "gpt-6-astra");
            assert!(!state
                .record_codex_entitlement_denial(alias, "gpt-6-astra", Some(&group.physical_key))
                .benches_account());
        }
        assert!(state
            .record_codex_entitlement_denial(
                "codex/a",
                "gpt-6-astra",
                Some("replacement-credential")
            )
            .benches_account());

        let snapshot = state.codex_resource_snapshot()[&group.physical_key]
            .snapshot
            .clone()
            .unwrap();
        let now = snapshot.observed_at_ms;
        for plan in [
            "plus",
            "pro",
            "prolite",
            "promax",
            "team",
            "self_serve_business_prolite",
            "self_serve_business_usage_based",
            "business",
            "ent26",
            "enterprise_cbp_automation",
            "enterprise_cbp_usage_based",
            "enterprise",
            "hc",
            "education",
            "edu",
            "edu_plus",
            "edu_pro",
            "sci",
            "sci_plus",
            " ProMax ",
        ] {
            let mut sample = snapshot.clone();
            sample.plan_type = Some(plan.into());
            assert!(sample.fresh_paid_plan(now), "{plan}");
        }
        for plan in [
            None,
            Some("free"),
            Some("go"),
            Some("unknown"),
            Some("future-plan"),
            Some(""),
        ] {
            let mut sample = snapshot.clone();
            sample.plan_type = plan.map(str::to_owned);
            state.update_codex_resource_snapshot(&group.physical_key, sample);
            assert!(
                state
                    .record_codex_entitlement_denial(
                        "codex/a",
                        "gpt-6-astra",
                        Some(&group.physical_key)
                    )
                    .benches_account(),
                "{plan:?}"
            );
        }
        assert!(snapshot.fresh_paid_plan(now + crate::state::CODEX_PLAN_EVIDENCE_FRESH_MS));
        assert!(!snapshot.fresh_paid_plan(now + crate::state::CODEX_PLAN_EVIDENCE_FRESH_MS + 1));
        assert!(
            !snapshot.fresh_paid_plan(now - 1),
            "future observation is not fresh"
        );
        let mut invalid = snapshot.clone();
        invalid.observed_at_ms = 0;
        assert!(!invalid.fresh_paid_plan(1));
        invalid = snapshot;
        invalid.auth_freshness = CodexAuthFreshness::ReauthRequired;
        assert!(!invalid.fresh_paid_plan(now));
        state.flush_sync();
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn overfull_inventory_is_retained_without_inventing_provider_enforcement() {
        let mut reply = usage(99, false, 1, "0");
        reply.body["rate_limit"]["primary_window"]["used_percent"] = json!(123.4);
        let scenario = Scenario::new(vec![reply], "reset");
        let group = group(start_server(scenario.clone()).await, &["codex/a"]);
        let state = StateStore::new_empty();
        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .unwrap();
        let snapshot = state.codex_resource_snapshot()[&group.physical_key]
            .snapshot
            .clone()
            .unwrap();
        assert_eq!(snapshot.primary.unwrap().used_percent, 100);
        assert_eq!(scenario.consume_calls(), 0);
        assert!(
            !state.is_exhausted("codex/a"),
            "meter-only evidence cannot bench"
        );
    }

    #[tokio::test]
    async fn production_usage_at_ninety_nine_inventories_exact_credits_without_consuming() {
        let scenario = Scenario::new(vec![usage(99, false, 1, "12.3400")], "reset");
        let group = group(start_server(scenario.clone()).await, &["codex/a"]);
        let state = StateStore::new_empty();
        state.disable_account("codex/a");

        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .expect("inventory succeeds");

        assert_eq!(scenario.consume_calls(), 0, "99% must preserve the reset");
        assert!(
            state.account_states()["codex/a"].disabled,
            "inventory must not re-enable an operator-disabled account"
        );
        let resources = state.codex_resource_snapshot();
        let snapshot = resources[&group.physical_key]
            .snapshot
            .as_ref()
            .expect("resource snapshot");
        assert_eq!(snapshot.reset_credits_available, Some(1));
        assert_eq!(
            snapshot
                .paid_credits
                .as_ref()
                .and_then(|credits| credits.balance.as_deref()),
            Some("12.3400"),
            "provider decimal must round-trip exactly"
        );
    }

    #[tokio::test]
    async fn exhausted_credit_consumes_once_refetches_and_immediately_routes_aliases() {
        let scenario = Scenario::new(
            vec![usage(100, true, 1, "0"), usage(0, false, 0, "0")],
            "reset",
        );
        let group = group(
            start_server(scenario.clone()).await,
            &["codex/a", "codex/alias"],
        );
        let state = StateStore::new_empty();
        for alias in &group.aliases {
            state.set_cooldown(alias, 60 * 60_000);
            assert!(!state.is_available(alias));
        }

        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .expect("redemption succeeds");

        assert_eq!(scenario.consume_calls(), 1);
        assert_eq!(
            scenario
                .usage_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            2,
            "terminal consume must refetch complete usage"
        );
        for alias in &group.aliases {
            assert!(
                state.is_available(alias),
                "post-reset provider state must clear the stale routing bench for {alias}"
            );
            assert_eq!(state.rate_limit_snapshot()[alias].utilization_5h, Some(0.0));
        }
        let resource = &state.codex_resource_snapshot()[&group.physical_key];
        assert_eq!(resource.resets_consumed_total, 1);
        assert_eq!(
            resource.redemption.as_ref().map(|receipt| receipt.outcome),
            Some(CodexRedemptionOutcome::Reset)
        );
        assert!(resource
            .redemption
            .as_ref()
            .and_then(|receipt| receipt.reconciled_at_ms)
            .is_some());
    }

    #[tokio::test]
    async fn restart_retries_the_persisted_idempotency_key_and_accepts_already_redeemed() {
        let path = std::env::temp_dir().join(format!(
            "throttle-codex-resource-restart-{}.json",
            uuid::Uuid::new_v4()
        ));
        let group = group("http://unused".to_owned(), &["codex/a"]);
        let original_key = {
            let state = StateStore::load(&path);
            let intent = state
                .begin_or_resume_codex_redemption(
                    &group.physical_key,
                    123,
                    Some("credit-1".to_owned()),
                )
                .expect("persist intent")
                .expect("new intent");
            state.flush_sync();
            intent.idempotency_key
        };

        let scenario = Scenario::new(
            vec![usage(0, false, 0, "0"), usage(0, false, 0, "0")],
            "already_redeemed",
        );
        let mut restarted_group = group.clone();
        restarted_group.base_url = start_server(scenario.clone()).await;
        let state = StateStore::load(&path);
        reconcile_group_once(&ResourceClient::new(), &state, &restarted_group)
            .await
            .expect("same-key retry succeeds");

        let bodies = scenario
            .consume_bodies
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["redeem_request_id"], original_key);
        assert_eq!(bodies[0]["credit_id"], "credit-1");
        let resource = &state.codex_resource_snapshot()[&group.physical_key];
        assert_eq!(resource.resets_consumed_total, 1);
        assert_eq!(
            resource.redemption.as_ref().map(|receipt| receipt.outcome),
            Some(CodexRedemptionOutcome::AlreadyRedeemed)
        );
    }

    #[tokio::test]
    async fn restart_after_terminal_success_reconciles_without_a_second_consume() {
        let path = std::env::temp_dir().join(format!(
            "throttle-codex-resource-terminal-restart-{}.json",
            uuid::Uuid::new_v4()
        ));
        let group = group("http://unused".to_owned(), &["codex/a"]);
        {
            let state = StateStore::load(&path);
            state
                .begin_or_resume_codex_redemption(
                    &group.physical_key,
                    123,
                    Some("credit-1".to_owned()),
                )
                .expect("persist intent")
                .expect("new intent");
            state.complete_codex_redemption(&group.physical_key, CodexRedemptionOutcome::Reset);
            state.set_cooldown("codex/a", 60 * 60_000);
            state.flush_sync();
        }

        let scenario = Scenario::new(vec![usage(0, false, 0, "0")], "reset");
        let mut restarted_group = group.clone();
        restarted_group.base_url = start_server(scenario.clone()).await;
        let state = StateStore::load(&path);
        reconcile_group_once(&ResourceClient::new(), &state, &restarted_group)
            .await
            .expect("post-terminal reconciliation succeeds");

        assert_eq!(
            scenario.consume_calls(),
            0,
            "a durable terminal success must never spend a second credit"
        );
        assert!(state.is_available("codex/a"));
        let resource = &state.codex_resource_snapshot()[&group.physical_key];
        assert_eq!(resource.resets_consumed_total, 1);
        assert!(resource
            .redemption
            .as_ref()
            .and_then(|receipt| receipt.reconciled_at_ms)
            .is_some());
    }

    #[tokio::test]
    async fn no_credit_and_nothing_to_reset_never_manufacture_routing_recovery() {
        for outcome in ["no_credit", "nothing_to_reset"] {
            let scenario = Scenario::new(
                vec![usage(100, true, 1, "0"), usage(0, false, 0, "0")],
                outcome,
            );
            let group = group(start_server(scenario.clone()).await, &["codex/a"]);
            let state = StateStore::new_empty();
            state.set_cooldown("codex/a", 60 * 60_000);

            reconcile_group_once(&ResourceClient::new(), &state, &group)
                .await
                .expect("terminal outcome is recorded");

            assert_eq!(scenario.consume_calls(), 1, "{outcome}");
            assert!(!state.is_available("codex/a"), "{outcome}");
            assert_eq!(
                state.codex_resource_snapshot()[&group.physical_key].resets_consumed_total,
                0,
                "{outcome} is not a consumed reset"
            );
        }
    }

    #[tokio::test]
    async fn token_invalidated_marks_every_physical_alias_reauth_required() {
        let scenario = Scenario::new(vec![Reply::token_invalidated()], "reset");
        let group = group(
            start_server(scenario.clone()).await,
            &["codex/a", "codex/alias"],
        );
        let state = StateStore::new_empty();

        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .expect("invalid token is a handled lifecycle state");

        assert_eq!(scenario.consume_calls(), 0);
        let accounts = state.account_states();
        for alias in &group.aliases {
            assert!(accounts[alias].auth_failed, "{alias}");
            assert!(accounts[alias].disabled, "{alias}");
        }
        let snapshot = state.codex_resource_snapshot()[&group.physical_key]
            .snapshot
            .clone()
            .expect("reauth snapshot");
        assert_eq!(snapshot.auth_freshness, CodexAuthFreshness::ReauthRequired);
        assert!(snapshot.paid_credits.is_none());
        assert_eq!(snapshot.reset_credits_available, None);
    }

    #[tokio::test]
    async fn token_invalidated_does_not_take_ownership_of_an_operator_disabled_alias() {
        let invalid = Scenario::new(vec![Reply::token_invalidated()], "reset");
        let mut group = group(start_server(invalid).await, &["codex/a"]);
        let state = StateStore::new_empty();
        state.disable_account("codex/a");

        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .expect("invalid token is recorded");
        let blocked = &state.account_states()["codex/a"];
        assert!(blocked.disabled);
        assert!(!blocked.auth_failed);
        assert_eq!(blocked.provider_error_code, None);

        let valid = Scenario::new(vec![usage(10, false, 0, "0")], "reset");
        group.base_url = start_server(valid).await;
        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .expect("fresh inventory succeeds");

        assert!(
            state.account_states()["codex/a"].disabled,
            "resource recovery must preserve an operator-owned disable"
        );
    }

    #[tokio::test]
    async fn duplicate_attachments_form_one_physical_inventory_group() {
        let first = credential("workspace-shared", "token-one");
        let second = credential("workspace-shared", "token-two");
        let config = config(vec![
            account("codex/a", "http://one".to_owned(), first),
            account("codex/b", "http://two".to_owned(), second),
        ]);
        let live: LiveCredentials = Arc::new(tokio::sync::RwLock::new(HashMap::new()));

        let groups = credential_groups(&config, &live).await;
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].aliases, vec!["codex/a", "codex/b"]);
    }

    // ---- SEC-01 (E1): the raw /wham sample beside the floored inventory ----

    /// Q01 (`/wham`): the decimal used-percent text and `plan_type` survive
    /// capture before `resource_window` floors and caps them, and reach the
    /// store's capture point ONCE per physical credential group — one
    /// observation naming the group's redacted physical key (authority rank)
    /// and every alias, while each alias still stores the reading — and the
    /// inventory keeps its conservative integer floor exactly as before.
    ///
    /// SABOTAGE ARM: restore the per-alias `update_rate_limits` loop in
    /// `apply_snapshot` and the one-reading leg reds (`left: 2`), the physical
    /// reference leg with it.
    #[tokio::test]
    async fn q01_wham_raw_keeps_the_decimal_and_plan_type() {
        use crate::quota_observation::{ObservationSource, RecordingSink};
        let mut reply = usage(99, false, 1, "0");
        reply.body["rate_limit"]["primary_window"]["used_percent"] = json!(42.5);
        reply.body["rate_limit"]["secondary_window"]["used_percent"] = json!(123.4);
        let body = serde_json::to_vec(&reply.body).expect("body serializes");
        let scenario = Scenario::new(vec![reply], "reset");
        let group = group(
            start_server(scenario.clone()).await,
            &["codex/a", "codex/alias"],
        );
        let state = StateStore::new_empty();
        let sink = Arc::new(RecordingSink::default());
        assert!(state.attach_quota_observation_sink(sink.clone()));
        reconcile_group_once(&ResourceClient::new(), &state, &group)
            .await
            .expect("inventory succeeds");

        // The inventory's conservative floor is unchanged (DEF-689).
        let snapshot = state.codex_resource_snapshot()[&group.physical_key]
            .snapshot
            .clone()
            .expect("snapshot stored");
        assert_eq!(snapshot.primary.expect("primary").used_percent, 42);
        assert_eq!(snapshot.secondary.expect("secondary").used_percent, 100);

        let expected = wham_raw(&body).expect("the corpus-shaped body yields a raw sample");
        let RawMeterSamples::Wham {
            plan_type,
            primary,
            secondary,
            limit_reached,
        } = &expected
        else {
            panic!("expected a /wham raw sample, got {expected:?}");
        };
        assert_eq!(plan_type.as_deref(), Some("pro"));
        let primary = primary.as_ref().expect("primary window captured");
        assert_eq!(primary.used_percent_text, "42.5");
        assert_eq!(primary.text_kind, DecimalTextKind::F64RoundTrip);
        assert_eq!(primary.limit_window_seconds, Some(18_000));
        assert_eq!(primary.reset_after_seconds, Some(300));
        let secondary = secondary.as_ref().expect("secondary window captured");
        assert_eq!(
            secondary.used_percent_text, "123.4",
            "the overfull reading survives before the cap at 100"
        );
        assert_eq!(secondary.limit_window_seconds, Some(604_800));
        assert_eq!(
            *limit_reached,
            Some(false),
            "the provider said not reached, and the sample says so"
        );

        let observations = sink.observations();
        assert_eq!(
            observations.len(),
            1,
            "one /wham reading of one physical credential is ONE observation, \
             never one unlinked copy per alias"
        );
        let observation = &observations[0];
        assert_eq!(observation.account, "codex/a", "the group's first alias");
        assert_eq!(observation.source, ObservationSource::ResourcePoll);
        assert_eq!(
            observation.provider,
            crate::quota_observation::ObservationProvider::Codex
        );
        assert_eq!(observation.raw, expected);
        let reference = observation
            .physical_account
            .as_ref()
            .expect("the poll holds the group's physical key");
        assert_eq!(
            reference.key,
            crate::account_identity::PhysicalAccountKey::CodexCredential(
                group.physical_key.clone()
            )
        );
        assert_eq!(reference.aliases, ["codex/a", "codex/alias"]);
        assert_eq!(
            reference.confidence(),
            crate::account_identity::KeyRank::Authority
        );
        // Every alias still stores the reading for enforcement; none keeps raw.
        let stored = state.rate_limit_snapshot();
        for alias in ["codex/a", "codex/alias"] {
            assert!(stored[alias].raw.is_none(), "{alias} must never carry raw");
            assert!(
                stored[alias].utilization_5h.is_some(),
                "{alias} must store the polled reading"
            );
        }
    }

    /// A body whose windows carry no number yields no raw window, an
    /// unreadable body yields no sample — never a fabricated `0` — and an
    /// absent or non-boolean `limit_reached` is `None`, never a folded
    /// `false`: "the provider did not say" stays distinct from "not reached".
    ///
    /// SABOTAGE ARM: restore `.unwrap_or(false)` on `limit_reached` and the
    /// absent-key leg reds (`left: Some(false)`).
    #[test]
    fn wham_raw_never_fabricates_a_missing_reading() {
        assert_eq!(wham_raw(b"not json"), None);
        let Some(RawMeterSamples::Wham {
            plan_type,
            primary,
            secondary,
            limit_reached,
        }) = wham_raw(br#"{"rate_limit":{"primary_window":{"used_percent":"42.5"}}}"#)
        else {
            panic!("an object body yields a sample");
        };
        assert_eq!(plan_type, None);
        assert_eq!(primary, None, "a string percentage is not a reading");
        assert_eq!(secondary, None);
        assert_eq!(
            limit_reached, None,
            "an absent limit_reached is unknown, never false"
        );
        for (body, expected) in [
            (&br#"{"rate_limit":{"limit_reached":true}}"#[..], Some(true)),
            (
                &br#"{"rate_limit":{"limit_reached":false}}"#[..],
                Some(false),
            ),
            (&br#"{"rate_limit":{"limit_reached":"true"}}"#[..], None),
            (&br#"{"rate_limit":{"limit_reached":null}}"#[..], None),
        ] {
            let Some(RawMeterSamples::Wham { limit_reached, .. }) = wham_raw(body) else {
                panic!("an object body yields a sample");
            };
            assert_eq!(limit_reached, expected, "{}", String::from_utf8_lossy(body));
        }
    }

    fn unsigned_jwt(auth: Value) -> String {
        use base64::Engine as _;
        let payload = json!({"https://api.openai.com/auth": auth}).to_string();
        format!(
            "e30.{}.unsigned",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes())
        )
    }

    /// BEY-7181 C6: plan and workspace claims are selected as the pinned
    /// Codex 0.166.0 client selects them — the retained id_token by default,
    /// the rotating access token when the id_token describes another
    /// workspace and the access token names the selected one for the same
    /// user. Mismatched or unreadable tokens fall back or yield nothing.
    #[test]
    fn plan_claims_follow_the_pinned_client_selection() {
        let id_a = unsigned_jwt(json!({
            "chatgpt_plan_type": "plus",
            "chatgpt_account_id": "workspace-a",
            "chatgpt_user_id": "user-1"
        }));
        let access_b = unsigned_jwt(json!({
            "chatgpt_plan_type": "promax",
            "chatgpt_account_id": "workspace-b",
            "chatgpt_user_id": "user-1"
        }));
        let mut oauth = credential("workspace-a", &access_b);
        oauth.id_token = Some(id_a.clone());
        // Same workspace: the id_token is the claim source.
        let claims = credential_plan_claims(&oauth).unwrap();
        assert_eq!(claims.source, PlanClaimSource::IdToken);
        assert_eq!(claims.plan_type.as_deref(), Some("plus"));

        // The selection moved to workspace-b: the rotating access token wins.
        oauth.chatgpt_account_id = Some("workspace-b".into());
        let claims = credential_plan_claims(&oauth).unwrap();
        assert_eq!(claims.source, PlanClaimSource::AccessToken);
        assert_eq!(claims.plan_type.as_deref(), Some("promax"));
        assert_eq!(claims.account_id.as_deref(), Some("workspace-b"));
        assert_eq!(claims.source.as_str(), "access_token");

        // A different user, or an access token for a third workspace, never
        // borrows the claim; the client keeps the id_token's.
        oauth.access_token = unsigned_jwt(json!({
            "chatgpt_plan_type": "pro",
            "chatgpt_account_id": "workspace-b",
            "chatgpt_user_id": "user-2"
        }));
        assert_eq!(
            credential_plan_claims(&oauth).unwrap().source,
            PlanClaimSource::IdToken
        );
        oauth.chatgpt_account_id = Some("workspace-c".into());
        oauth.access_token = access_b.clone();
        assert_eq!(
            credential_plan_claims(&oauth).unwrap().plan_type.as_deref(),
            Some("plus")
        );

        // No id_token: the access token is read when it names the selection.
        oauth.id_token = None;
        oauth.chatgpt_account_id = Some("workspace-b".into());
        assert_eq!(
            credential_plan_claims(&oauth).unwrap().plan_type.as_deref(),
            Some("promax")
        );
        oauth.chatgpt_account_id = Some("workspace-c".into());
        assert_eq!(credential_plan_claims(&oauth), None);

        // Opaque or malformed tokens carry no claims.
        for token in ["opaque-token", "a.b", "..", "e30.!!!.sig"] {
            let opaque = credential("workspace-a", token);
            assert_eq!(credential_plan_claims(&opaque), None, "{token}");
        }
    }

    #[test]
    fn plan_display_names_follow_the_pinned_client() {
        for (raw, display) in [
            ("pro", "Pro (More)"),
            ("prolite", "Pro"),
            ("promax", "Pro (Max)"),
            ("edu_plus", "Edu Plus"),
            ("sci_plus", "Academic Researchers Plus"),
            ("hc", "Enterprise"),
            ("future_plan", "future_plan"),
        ] {
            assert_eq!(plan_display_name(raw), display);
        }
    }
}
