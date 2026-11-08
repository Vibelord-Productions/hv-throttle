//! Anthropic subscription OAuth rotation authority (BEY-7182, WP-4).
//!
//! # Why
//!
//! Anthropic access tokens were refreshed only reactively: the first request
//! after expiry paid a `401`, a refresh and a retry, and an idle account had
//! no valid bearer for the usage poller at all. Five independent call sites
//! (the serve loop's `401` arm, the startup probe, the health check, the
//! recovery watcher and the CLI) each spent the refresh token on their own and
//! published the result unconditionally, so two of them racing on one account
//! could both rotate it and the slower one could write the older generation
//! back over the newer one — whose refresh token the provider had already
//! retired.
//!
//! # The authority
//!
//! Every daemon-side Anthropic refresh goes through [`coordinated_refresh`]
//! (or [`coordinated_refresh_holding_lock`] for the serve loop, which already
//! holds the per-account lock). The order mirrors the Kimi authority and is
//! load-bearing: per-account in-process lock -> cross-process refresh lock
//! (`CredentialRefreshGuard`) -> strict durable reread -> source selection ->
//! refresh -> compare-and-commit under the store's own mutation lock -> live
//! publication. The rotation runs in an owned task, so a waiter's timeout or a
//! client disconnect can stop waiting but cannot drop a rotated token.
//!
//! Source selection never restores an older generation: when the durable store
//! holds the observed access token (whatever its metadata), it is the same
//! generation and is refreshed; when it holds a different token that is not
//! older (by `expires_at`), that successor is adopted and the caller's stale
//! refresh token is never spent; when the store is older (a rotation whose
//! persistence failed) the live generation is the source. Commit replaces the
//! store only while it still holds what was read; live publication never
//! replaces a strictly newer live credential. A rotation whose commit fails
//! with a persistence error (a full disk, `EIO`) is still published live —
//! the provider has already retired the old refresh token — and the next
//! refresh re-commits it from the store-older-than-live branch.
//!
//! # Proactive schedule
//!
//! [`anthropic_token_refresh_loop`] refreshes each subscription account within
//! [`REFRESH_LEAD_MS`] (5 minutes) of expiry — Claude Code's own buffer — with
//! a stable per-account stagger of up to [`REFRESH_STAGGER_MS`] inside that
//! window, at most [`REFRESH_MAX_PER_PASS`] sequential refreshes per pass,
//! [`REFRESH_SPACING`] apart, and a [`REFRESH_RETRY_FLOOR_MS`] floor between
//! attempts on one account. Broker-leased accounts keep their own lease
//! lifecycle; `auth_failed` and quarantined accounts stay with the recovery
//! watcher. A transient proactive failure leaves the still-valid token
//! serving; only a revoked refresh token (`invalid_grant`) marks the account.
//!
//! # Authority boundary
//!
//! Credential custody only. Rotated tokens stay in the existing credential
//! store and live map; nothing here touches routing, admission or money.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::config::{AccountConfig, Config, CredentialsStore};
use crate::credential::Credential;
use crate::oauth::OAuthCredential;
use crate::provider::kimi_usage::stagger_offset_ms;
use crate::provider::Provider;
use crate::proxy::{LiveCredential, LiveCredentials, Runtime};
use crate::state::StateStore;

/// Refresh once an access token has this long or less to live (Claude Code's
/// own `rC` buffer, 300 000 ms, SOURCE-OBSERVED).
pub const REFRESH_LEAD_MS: u64 = 5 * 60 * 1_000;
/// Stable per-account stagger inside the lead window, so accounts that expire
/// together do not refresh together. Every due instant stays within
/// [`REFRESH_LEAD_MS`] of expiry.
pub const REFRESH_STAGGER_MS: u64 = 60_000;
/// Most proactive refreshes one pass performs; the rest wait for the next.
pub const REFRESH_MAX_PER_PASS: usize = 4;
/// Pause between two proactive refreshes in one pass.
pub const REFRESH_SPACING: Duration = Duration::from_secs(2);
/// Minimum time between two proactive attempts on one account.
pub const REFRESH_RETRY_FLOOR_MS: u64 = 60_000;
/// How long a proactive pass waits for one refresh authority. The owned task
/// continues past it; only the waiter stops.
pub const REFRESH_WAIT: Duration = Duration::from_secs(45);
const MIN_TICK: Duration = Duration::from_secs(5);
const MAX_TICK: Duration = Duration::from_secs(5 * 60);

/// What prompted one refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefreshTrigger {
    /// The schedule found the token inside its lead window. Re-checked against
    /// the post-lock durable credential, so a sibling's rotation is adopted.
    Proactive,
    /// A provider `401` (or an `auth_failed` recovery) rejected the token.
    Rejected,
}

/// The result of one refresh authority call.
#[derive(Debug)]
pub(crate) struct RefreshOutcome {
    /// The credential now current in custody and the live map.
    pub credential: OAuthCredential,
    /// Whether this call spent the refresh token.
    pub rotated_here: bool,
}

/// Token-endpoint port. Production binds the real endpoint through
/// [`crate::oauth::refresh_token_at`]; tests bind a loopback endpoint through
/// the same HTTP code.
#[derive(Clone, Debug)]
pub struct AnthropicRefresher {
    token_url: Arc<str>,
}

impl AnthropicRefresher {
    pub fn production() -> Self {
        Self {
            token_url: Arc::from(crate::oauth::OAUTH_TOKEN_URL),
        }
    }

    #[cfg(test)]
    pub(crate) fn at(token_url: &str) -> Self {
        Self {
            token_url: Arc::from(token_url),
        }
    }

    async fn refresh(&self, credential: &OAuthCredential) -> anyhow::Result<OAuthCredential> {
        crate::oauth::refresh_token_at(credential, &self.token_url).await
    }
}

/// Where rotated credentials are committed.
#[derive(Clone)]
pub(crate) enum Custody {
    /// The active product's credential store: the cross-process refresh lock,
    /// a strict reread, and compare-and-commit under the store's own
    /// mutation lock.
    Durable,
    /// Test-only in-memory store. Its mutex stands in for both locks; the
    /// commit runs the same [`commit_if_source_matches`]. While
    /// `failing_commits` is above zero each commit consumes one and fails
    /// with a persistence error before touching the store, as `ENOSPC` does.
    #[cfg(test)]
    Memory {
        store: Arc<tokio::sync::Mutex<CredentialsStore>>,
        failing_commits: Arc<std::sync::atomic::AtomicUsize>,
    },
}

enum CustodyHold {
    Durable(#[allow(dead_code)] crate::config::CredentialRefreshGuard),
    #[cfg(test)]
    Memory {
        store: tokio::sync::OwnedMutexGuard<CredentialsStore>,
        failing_commits: Arc<std::sync::atomic::AtomicUsize>,
    },
}

impl Custody {
    async fn hold(&self, name: &str) -> anyhow::Result<CustodyHold> {
        match self {
            Self::Durable => Ok(CustodyHold::Durable(
                crate::config::CredentialRefreshGuard::acquire(name.to_owned()).await?,
            )),
            #[cfg(test)]
            Self::Memory {
                store,
                failing_commits,
            } => Ok(CustodyHold::Memory {
                store: store.clone().lock_owned().await,
                failing_commits: failing_commits.clone(),
            }),
        }
    }
}

impl CustodyHold {
    async fn read(&self, name: &str) -> anyhow::Result<Option<Credential>> {
        match self {
            Self::Durable(_) => Ok(CredentialsStore::load_strict_async()
                .await?
                .get_resolved(name)
                .cloned()),
            #[cfg(test)]
            Self::Memory { store, .. } => Ok(store.get_resolved(name).cloned()),
        }
    }

    /// Compare-and-commit. An `Err` is either the deliberate
    /// [`CredentialDisappeared`] refusal or a persistence failure (lock,
    /// read, write, fsync or rename of the durable store).
    async fn commit(
        &mut self,
        name: String,
        expected: Option<Credential>,
        proposed: Credential,
    ) -> anyhow::Result<(Credential, bool)> {
        match self {
            Self::Durable(_) => {
                CredentialsStore::mutate_async(move |store| {
                    commit_if_source_matches(store, &name, expected.as_ref(), proposed)
                })
                .await
            }
            #[cfg(test)]
            Self::Memory {
                store,
                failing_commits,
            } => {
                use std::sync::atomic::Ordering;
                // A compare-exchange loop instead of `fetch_update`: the hosted
                // toolchain (1.99) deprecates it in favour of `try_update`,
                // which the managed worker's 1.97 does not have.
                let mut left = failing_commits.load(Ordering::SeqCst);
                let consumed = loop {
                    if left == 0 {
                        break false;
                    }
                    match failing_commits.compare_exchange(
                        left,
                        left - 1,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    ) {
                        Ok(_) => break true,
                        Err(now) => left = now,
                    }
                };
                if consumed {
                    anyhow::bail!(
                        "credential-store write failed: No space left on device (os error 28)"
                    );
                }
                commit_if_source_matches(store, &name, expected.as_ref(), proposed)
            }
        }
    }
}

/// Exact credential identity for the commit compare-and-swap and live
/// publication: every OAuth field, so an operator replacing the refresh token
/// or expiry under the same access token is a different source there. Source
/// selection keys on the access token instead (see `refresh_inner`).
fn same_oauth(left: &OAuthCredential, right: &OAuthCredential) -> bool {
    left.access_token == right.access_token
        && left.refresh_token == right.refresh_token
        && left.expires_at == right.expires_at
        && left.email == right.email
        && left.id_token == right.id_token
        && left.chatgpt_account_id == right.chatgpt_account_id
        && left.chatgpt_account_is_fedramp == right.chatgpt_account_is_fedramp
        && left.kimi_device_id == right.kimi_device_id
}

/// The deliberate refusal when the account left the store while its refresh
/// was in flight (an operator removed it): the rotated token is not
/// resurrected into custody or the live map. Typed so the authority can tell
/// it apart from a persistence failure, whose rotated token is still served.
#[derive(Debug)]
pub(crate) struct CredentialDisappeared {
    name: String,
}

impl std::fmt::Display for CredentialDisappeared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Anthropic credential {} disappeared from the store before refresh publication",
            self.name
        )
    }
}

impl std::error::Error for CredentialDisappeared {}

fn same_source(current: &Credential, expected: &Credential) -> bool {
    match (current.as_oauth(), expected.as_oauth()) {
        (Some(current), Some(expected)) => same_oauth(current, expected),
        _ => false,
    }
}

/// Compare-and-commit core: publish `proposed` only while the store still
/// holds exactly `expected` (or, for `None`, still holds nothing). Otherwise a
/// writer that does not take the refresh lock (an operator re-login) won, and
/// its credential is returned untouched.
pub(crate) fn commit_if_source_matches(
    store: &mut CredentialsStore,
    name: &str,
    expected: Option<&Credential>,
    proposed: Credential,
) -> anyhow::Result<(Credential, bool)> {
    let current = store.get_resolved(name);
    let matches = match (current, expected) {
        (None, None) => true,
        (Some(current), Some(expected)) => same_source(current, expected),
        _ => false,
    };
    if !matches {
        return match current {
            Some(current) => Ok((current.clone(), false)),
            None => Err(anyhow::Error::new(CredentialDisappeared {
                name: name.to_owned(),
            })),
        };
    }
    store.insert_resolved(name.to_owned(), proposed.clone());
    Ok((proposed, true))
}

/// Publish `candidate` to the live map unless a strictly newer generation is
/// already serving there; returns the credential that is live afterwards.
async fn publish_live(
    live: &LiveCredentials,
    account: &AccountConfig,
    candidate: OAuthCredential,
) -> OAuthCredential {
    let mut map = live.write().await;
    if let Some(newer) = map
        .get(&account.name)
        .and_then(|value| value.as_oauth())
        .filter(|current| {
            current.expires_at > candidate.expires_at && !same_oauth(current, &candidate)
        })
    {
        return newer.clone();
    }
    map.insert(
        account.name.clone(),
        LiveCredential::from_account(account, Credential::Oauth(candidate.clone())),
    );
    candidate
}

fn settle_success(state: &StateStore, account: &str) {
    state.clear_auth_failed(account);
    crate::proxy::observe_plan_health_transition(state, account);
    crate::codex_resources::trigger_account(account);
}

/// The instant this credential becomes due for proactive refresh: within
/// [`REFRESH_LEAD_MS`] of expiry, staggered per account.
pub(crate) fn refresh_due_ms(credential: &OAuthCredential, account: &str) -> u64 {
    credential
        .expires_at
        .saturating_sub(REFRESH_LEAD_MS)
        .saturating_add(stagger_offset_ms(
            account,
            Duration::from_millis(REFRESH_STAGGER_MS),
        ))
}

fn uses_anthropic_refresh(account: &AccountConfig) -> bool {
    account.provider == Provider::Anthropic && account.broker_lease.is_none()
}

/// A revoked refresh token, by the token endpoint's OAuth code. Anything else
/// (transport, timeout, 5xx) is transient for the proactive schedule.
pub(crate) fn refresh_error_is_revoked(error: &anyhow::Error) -> bool {
    error.to_string().contains("invalid_grant")
}

/// The single Anthropic credential-rotation authority for an account whose
/// caller does not hold the per-account refresh lock.
pub(crate) async fn coordinated_refresh(
    runtime: &Runtime,
    account: &AccountConfig,
    observed: &OAuthCredential,
    trigger: RefreshTrigger,
    live: &LiveCredentials,
    state: &StateStore,
) -> anyhow::Result<RefreshOutcome> {
    coordinated_refresh_with(
        Some(runtime.refresh_lock(&account.name)),
        account,
        observed,
        trigger,
        live,
        state,
        RefreshPorts::production(),
    )
    .await
}

/// The same authority for the serve loop's `401` arm, which already holds this
/// account's per-account refresh lock; taking it again would deadlock.
pub(crate) async fn coordinated_refresh_holding_lock(
    account: &AccountConfig,
    observed: &OAuthCredential,
    trigger: RefreshTrigger,
    live: &LiveCredentials,
    state: &StateStore,
) -> anyhow::Result<RefreshOutcome> {
    coordinated_refresh_with(
        None,
        account,
        observed,
        trigger,
        live,
        state,
        RefreshPorts::production(),
    )
    .await
}

async fn coordinated_refresh_with(
    account_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    account: &AccountConfig,
    observed: &OAuthCredential,
    trigger: RefreshTrigger,
    live: &LiveCredentials,
    state: &StateStore,
    ports: RefreshPorts,
) -> anyhow::Result<RefreshOutcome> {
    anyhow::ensure!(
        uses_anthropic_refresh(account),
        "Anthropic refresh authority received account {} it does not own",
        account.name
    );
    let operation = refresh_inner(
        account_lock,
        account.clone(),
        observed.clone(),
        trigger,
        live.clone(),
        state.clone(),
        ports,
    );
    // Owned task: dropping the waiter (client disconnect, outer timeout)
    // detaches it rather than cancelling a rotation the provider may already
    // have performed.
    tokio::spawn(operation)
        .await
        .map_err(|error| anyhow::anyhow!("Anthropic refresh authority task failed: {error}"))?
}

async fn refresh_inner(
    account_lock: Option<Arc<tokio::sync::Mutex<()>>>,
    account: AccountConfig,
    observed: OAuthCredential,
    trigger: RefreshTrigger,
    live: LiveCredentials,
    state: StateStore,
    ports: RefreshPorts,
) -> anyhow::Result<RefreshOutcome> {
    let _account_guard = match account_lock {
        Some(lock) => Some(lock.lock_owned().await),
        None => None,
    };
    let mut hold = ports.custody.hold(&account.name).await?;

    // The read happens only after both locks. A strict read: unreadable
    // durable state stops rotation instead of being replaced from memory.
    let durable = hold.read(&account.name).await?;
    if durable
        .as_ref()
        .is_some_and(|stored| stored.as_oauth().is_none())
    {
        anyhow::bail!(
            "Anthropic account {} no longer holds an OAuth credential in the store",
            account.name
        );
    }

    let source = match durable.as_ref().and_then(Credential::as_oauth) {
        // The same generation: the store holds the observed access token,
        // even when its metadata (email, id_token) differs from the live
        // copy. Adopting it would hand a rejected bearer back as a success;
        // it is refreshed instead, carrying the store's metadata forward.
        Some(stored) if stored.access_token == observed.access_token => stored.clone(),
        Some(stored) if stored.expires_at >= observed.expires_at => {
            // A sibling process, an operator or an earlier waiter rotated it.
            // Adopt that successor; the caller's refresh token is stale and is
            // never spent here.
            let credential = publish_live(&live, &account, stored.clone()).await;
            settle_success(&state, &account.name);
            return Ok(RefreshOutcome {
                credential,
                rotated_here: false,
            });
        }
        // The store is older than the generation the caller observed (an
        // earlier rotation whose persistence failed) or holds nothing: the
        // observed generation is the source, never the older store copy.
        _ => observed.clone(),
    };

    if trigger == RefreshTrigger::Proactive
        && refresh_due_ms(&source, &account.name) > (ports.clock)()
    {
        let credential = publish_live(&live, &account, source).await;
        return Ok(RefreshOutcome {
            credential,
            rotated_here: false,
        });
    }

    let fresh = ports.refresher.refresh(&source).await?;
    // The provider has now retired the source's refresh token: from here the
    // issued credential must reach the live map unless custody deliberately
    // refuses it.
    let (committed, rotated_here) = match hold
        .commit(
            account.name.clone(),
            durable,
            Credential::Oauth(fresh.clone()),
        )
        .await
    {
        Ok(result) => result,
        Err(error) if error.downcast_ref::<CredentialDisappeared>().is_some() => {
            return Err(error);
        }
        Err(error) => {
            // A persistence failure (ENOSPC, EIO, EDQUOT, an unreadable
            // store). Dropping `fresh` would leave the live map on a
            // generation whose refresh token is already spent, so it is
            // served from memory; the store keeps the older copy and the next
            // refresh takes the store-older-than-live branch and re-commits.
            tracing::warn!(
                account = %account.name,
                error = %error,
                "Anthropic credential rotated but persisting it failed; serving the rotated credential from memory"
            );
            let credential = publish_live(&live, &account, fresh).await;
            settle_success(&state, &account.name);
            return Ok(RefreshOutcome {
                credential,
                rotated_here: true,
            });
        }
    };
    let committed = committed.as_oauth().cloned().ok_or_else(|| {
        anyhow::anyhow!(
            "Anthropic account {} was replaced by a non-OAuth credential during refresh",
            account.name
        )
    })?;
    let credential = publish_live(&live, &account, committed).await;
    settle_success(&state, &account.name);
    Ok(RefreshOutcome {
        credential,
        rotated_here,
    })
}

/// One proactive pass's selection, computed from a fixture-able clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RefreshPlan {
    /// Accounts to refresh now, earliest due first, at most
    /// [`REFRESH_MAX_PER_PASS`].
    pub due_now: Vec<String>,
    /// The next instant any account becomes due (now when the pass budget
    /// deferred some), or `None` when nothing is scheduled.
    pub next_due_ms: Option<u64>,
}

/// Select the accounts a pass refreshes. `candidates` pairs each eligible
/// account with its [`refresh_due_ms`]; `last_attempt_ms` applies the
/// per-account retry floor.
pub(crate) fn plan_refresh_pass(
    now_ms: u64,
    candidates: &[(String, u64)],
    last_attempt_ms: &HashMap<String, u64>,
) -> RefreshPlan {
    let mut due: Vec<(u64, &String)> = Vec::new();
    let mut next_due_ms: Option<u64> = None;
    for (name, due_ms) in candidates {
        let floor = last_attempt_ms
            .get(name)
            .map_or(0, |last| last.saturating_add(REFRESH_RETRY_FLOOR_MS));
        let effective = (*due_ms).max(floor);
        if effective <= now_ms {
            due.push((effective, name));
        } else {
            next_due_ms = Some(next_due_ms.map_or(effective, |next| next.min(effective)));
        }
    }
    due.sort();
    if due.len() > REFRESH_MAX_PER_PASS {
        next_due_ms = Some(now_ms);
    }
    RefreshPlan {
        due_now: due
            .into_iter()
            .take(REFRESH_MAX_PER_PASS)
            .map(|(_, name)| name.clone())
            .collect(),
        next_due_ms,
    }
}

/// The ports the authority and the proactive actor use. Production binds the
/// durable store, the real token endpoint and the wall clock; tests bind an
/// in-memory store, a loopback endpoint and a fixture clock.
#[derive(Clone)]
pub(crate) struct RefreshPorts {
    pub custody: Custody,
    pub refresher: AnthropicRefresher,
    /// Epoch milliseconds, used for the post-lock proactive due recheck.
    pub clock: fn() -> u64,
    pub spacing: Duration,
}

impl RefreshPorts {
    pub(crate) fn production() -> Self {
        Self {
            custody: Custody::Durable,
            refresher: AnthropicRefresher::production(),
            clock: crate::state::now_ms_pub,
            spacing: REFRESH_SPACING,
        }
    }
}

/// What one proactive pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PassReport {
    pub refreshed: Vec<String>,
    pub adopted: Vec<String>,
    pub failed: Vec<String>,
    pub next_due_ms: Option<u64>,
}

/// One bounded proactive pass at `now_ms`: collect eligible subscription
/// accounts, plan, and run each due refresh through the authority.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn refresh_pass(
    config: &Config,
    state: &StateStore,
    live: &LiveCredentials,
    runtime: &Runtime,
    ports: &RefreshPorts,
    now_ms: u64,
    last_attempt_ms: &mut HashMap<String, u64>,
    shutdown: &CancellationToken,
) -> PassReport {
    let account_states = state.account_states();
    let mut candidates: Vec<(String, u64)> = Vec::new();
    let mut observed: HashMap<String, OAuthCredential> = HashMap::new();
    for account in config
        .accounts
        .iter()
        .filter(|account| uses_anthropic_refresh(account))
    {
        // `auth_failed` accounts belong to the recovery watcher's quarantine
        // ladder; a quarantined refresh token is never retried here.
        if account_states
            .get(&account.name)
            .is_some_and(|account_state| {
                account_state.auth_failed || account_state.quarantine_until_ms > now_ms
            })
        {
            continue;
        }
        let credential = {
            let map = live.read().await;
            map.get(&account.name)
                .and_then(|value| value.as_oauth())
                .cloned()
        }
        .or_else(|| {
            account
                .credential
                .as_ref()
                .and_then(Credential::as_oauth)
                .cloned()
        });
        let Some(credential) = credential.filter(|oauth| !oauth.refresh_token.is_empty()) else {
            continue;
        };
        candidates.push((
            account.name.clone(),
            refresh_due_ms(&credential, &account.name),
        ));
        observed.insert(account.name.clone(), credential);
    }

    let plan = plan_refresh_pass(now_ms, &candidates, last_attempt_ms);
    let mut report = PassReport {
        next_due_ms: plan.next_due_ms,
        ..PassReport::default()
    };
    for (index, name) in plan.due_now.iter().enumerate() {
        if shutdown.is_cancelled() {
            break;
        }
        if index > 0 && !ports.spacing.is_zero() {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(ports.spacing) => {},
            }
        }
        let (Some(account), Some(credential)) = (
            config.accounts.iter().find(|account| &account.name == name),
            observed.get(name),
        ) else {
            continue;
        };
        last_attempt_ms.insert(name.clone(), now_ms);
        tracing::info!(account = %name, "proactive Anthropic token refresh");
        let result = tokio::time::timeout(
            REFRESH_WAIT,
            coordinated_refresh_with(
                Some(runtime.refresh_lock(name)),
                account,
                credential,
                RefreshTrigger::Proactive,
                live,
                state,
                ports.clone(),
            ),
        )
        .await;
        match result {
            Ok(Ok(outcome)) if outcome.rotated_here => report.refreshed.push(name.clone()),
            Ok(Ok(_)) => report.adopted.push(name.clone()),
            Ok(Err(error)) => {
                if refresh_error_is_revoked(&error) {
                    state.set_auth_failed(name);
                }
                tracing::warn!(account = %name, error = %error, "proactive Anthropic refresh failed");
                report.failed.push(name.clone());
            }
            Err(_) => {
                tracing::warn!(
                    account = %name,
                    wait_secs = REFRESH_WAIT.as_secs(),
                    "proactive Anthropic refresh still running; the owned task keeps the rotation"
                );
                report.failed.push(name.clone());
            }
        }
        let floor = now_ms.saturating_add(REFRESH_RETRY_FLOOR_MS);
        report.next_due_ms = Some(report.next_due_ms.map_or(floor, |next| next.min(floor)));
    }
    report
}

fn next_sleep(next_due_ms: Option<u64>, now_ms: u64) -> Duration {
    next_due_ms
        .map(|due| Duration::from_millis(due.saturating_sub(now_ms)))
        .unwrap_or(MAX_TICK)
        .clamp(MIN_TICK, MAX_TICK)
}

/// Proactively refresh each Anthropic subscription account before its access
/// token expires. Spawned once per provider listener set by the composition
/// root and stopped by the daemon's level-triggered shutdown.
pub async fn anthropic_token_refresh_loop(
    config: Arc<Config>,
    state: StateStore,
    live_creds: LiveCredentials,
    runtime: Arc<Runtime>,
    shutdown: CancellationToken,
) {
    run_refresh_loop(
        config,
        state,
        live_creds,
        runtime,
        RefreshPorts::production(),
        shutdown,
    )
    .await;
}

async fn run_refresh_loop(
    config: Arc<Config>,
    state: StateStore,
    live_creds: LiveCredentials,
    runtime: Arc<Runtime>,
    ports: RefreshPorts,
    shutdown: CancellationToken,
) {
    if shutdown.is_cancelled() || !config.accounts.iter().any(uses_anthropic_refresh) {
        return;
    }
    tracing::info!(
        lead_ms = REFRESH_LEAD_MS,
        "anthropic proactive token refresh loop started"
    );
    let mut last_attempt_ms: HashMap<String, u64> = HashMap::new();
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let now_ms = crate::state::now_ms_pub();
        let next_due_ms = if now_ms == u64::MAX {
            None
        } else {
            refresh_pass(
                &config,
                &state,
                &live_creds,
                &runtime,
                &ports,
                now_ms,
                &mut last_attempt_ms,
                &shutdown,
            )
            .await
            .next_due_ms
        };
        let sleep = next_sleep(next_due_ms, crate::state::now_ms_pub());
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(sleep) => {},
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Fixture wall clock for the schedule and the post-lock due recheck. It
    /// lies before the real clock, so a token the loopback endpoint issues
    /// (stamped from the real clock) is always a newer generation than any
    /// fixture-dated one.
    const NOW: u64 = 1_700_000_000_000;

    fn fixture_clock() -> u64 {
        NOW
    }

    fn account(name: &str, provider: Provider) -> AccountConfig {
        AccountConfig {
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            name: name.to_owned(),
            plan_type: "max".to_owned(),
            provider,
            credential: None,
            broker_lease: None,
            upstream_url: None,
            model: None,
            team_id: None,
        }
    }

    fn config(accounts: Vec<AccountConfig>) -> Config {
        Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: Default::default(),
            accounts,
            config_file: "/dev/null".into(),
            model_mapping: Default::default(),
            api_overflow: Default::default(),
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

    /// Synthetic, non-secret token material.
    fn oauth(generation: u32, expires_at: u64) -> OAuthCredential {
        OAuthCredential {
            access_token: format!("access-{generation}"),
            refresh_token: format!("refresh-{generation}"),
            expires_at,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }
    }

    fn live(entries: &[(&str, OAuthCredential)]) -> LiveCredentials {
        Arc::new(tokio::sync::RwLock::new(
            entries
                .iter()
                .map(|(name, credential)| {
                    (
                        (*name).to_owned(),
                        LiveCredential::from(Credential::Oauth(credential.clone())),
                    )
                })
                .collect(),
        ))
    }

    fn memory(entries: &[(&str, OAuthCredential)]) -> Arc<tokio::sync::Mutex<CredentialsStore>> {
        let mut store = CredentialsStore::default();
        for (name, credential) in entries {
            store.insert_resolved((*name).to_owned(), Credential::Oauth(credential.clone()));
        }
        Arc::new(tokio::sync::Mutex::new(store))
    }

    fn ports(store: &Arc<tokio::sync::Mutex<CredentialsStore>>, token_url: &str) -> RefreshPorts {
        failing_ports(store, token_url, 0)
    }

    /// Ports whose custody fails its next `failing_commits` commits with a
    /// persistence error.
    fn failing_ports(
        store: &Arc<tokio::sync::Mutex<CredentialsStore>>,
        token_url: &str,
        failing_commits: usize,
    ) -> RefreshPorts {
        RefreshPorts {
            custody: Custody::Memory {
                store: store.clone(),
                failing_commits: Arc::new(std::sync::atomic::AtomicUsize::new(failing_commits)),
            },
            refresher: AnthropicRefresher::at(token_url),
            clock: fixture_clock,
            spacing: Duration::ZERO,
        }
    }

    async fn stored_access(
        store: &Arc<tokio::sync::Mutex<CredentialsStore>>,
        name: &str,
    ) -> String {
        store
            .lock()
            .await
            .get_resolved(name)
            .and_then(Credential::as_oauth)
            .map(|oauth| oauth.access_token.clone())
            .unwrap_or_default()
    }

    async fn live_access(live: &LiveCredentials, name: &str) -> String {
        live.read()
            .await
            .get(name)
            .and_then(|value| value.as_oauth())
            .map(|oauth| oauth.access_token.clone())
            .unwrap_or_default()
    }

    async fn live_oauth(live: &LiveCredentials, name: &str) -> OAuthCredential {
        live.read()
            .await
            .get(name)
            .and_then(|value| value.as_oauth())
            .cloned()
            .expect("a live OAuth credential")
    }

    struct TokenEndpoint {
        url: String,
        bodies: Arc<StdMutex<Vec<serde_json::Value>>>,
    }

    fn issued(generation: u32) -> (&'static str, String) {
        (
            "200 OK",
            format!(
                r#"{{"access_token":"access-{generation}","refresh_token":"refresh-{generation}","expires_in":28800}}"#
            ),
        )
    }

    /// A loopback token endpoint answering one scripted reply per
    /// connection after `delay`, capturing each JSON request body.
    async fn token_endpoint(
        replies: Vec<(&'static str, String)>,
        delay: Duration,
    ) -> TokenEndpoint {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let bodies = Arc::new(StdMutex::new(Vec::new()));
        let sink = bodies.clone();
        tokio::spawn(async move {
            for (status_line, body) in replies {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut data = Vec::new();
                let request_body = loop {
                    let mut chunk = [0u8; 2048];
                    let read = socket.read(&mut chunk).await.unwrap_or(0);
                    if read == 0 {
                        break String::new();
                    }
                    data.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&data).into_owned();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text[..end]
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|value| value.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if data.len() >= end + 4 + length {
                            break text[end + 4..].to_owned();
                        }
                    }
                };
                sink.lock()
                    .unwrap()
                    .push(serde_json::from_str(&request_body).unwrap_or_default());
                tokio::time::sleep(delay).await;
                let reply = format!(
                    "HTTP/1.1 {status_line}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        TokenEndpoint {
            url: format!("http://{address}/v1/oauth/token"),
            bodies,
        }
    }

    /// A loopback upstream that serves only `accepted` and answers every other
    /// bearer `401`, as the provider does for an expired access token.
    async fn upstream_accepting(accepted: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut data = Vec::new();
                while !data.windows(4).any(|window| window == b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    let read = socket.read(&mut chunk).await.unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    data.extend_from_slice(&chunk[..read]);
                }
                let request = String::from_utf8_lossy(&data).to_ascii_lowercase();
                let status = if request.contains(&format!("authorization: bearer {accepted}\r\n")) {
                    "200 OK"
                } else {
                    "401 Unauthorized"
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{{}}"
                );
                let _ = socket.write_all(reply.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        format!("http://{address}/v1/messages")
    }

    /// BEY-7182, fixture clock: every due instant lies within five minutes of
    /// expiry and inside the per-account stagger; a pass refreshes at most
    /// `REFRESH_MAX_PER_PASS` accounts, earliest first, and the retry floor
    /// defers a just-attempted account.
    #[test]
    fn proactive_plan_is_within_five_minutes_of_expiry_staggered_and_bounded() {
        for index in 0..64 {
            let name = format!("claude/account-{index}");
            let credential = oauth(0, NOW + 60 * 60 * 1_000);
            let lead = credential.expires_at - refresh_due_ms(&credential, &name);
            assert!(
                lead <= REFRESH_LEAD_MS && lead > REFRESH_LEAD_MS - REFRESH_STAGGER_MS,
                "{name} is due {lead} ms before expiry"
            );
        }
        let distinct: std::collections::HashSet<u64> = (0..16)
            .map(|index| refresh_due_ms(&oauth(0, NOW), &format!("claude/s{index}")))
            .collect();
        assert!(
            distinct.len() > 1,
            "accounts expiring together are staggered"
        );

        let idle = (
            "claude/idle".to_owned(),
            refresh_due_ms(&oauth(0, NOW + 3 * 60_000), "claude/idle"),
        );
        let later = (
            "claude/later".to_owned(),
            refresh_due_ms(&oauth(0, NOW + 10 * 60_000), "claude/later"),
        );
        let plan = plan_refresh_pass(NOW, &[idle.clone(), later.clone()], &HashMap::new());
        assert_eq!(plan.due_now, vec!["claude/idle".to_owned()]);
        assert_eq!(plan.next_due_ms, Some(later.1));
        assert!(later.1 >= NOW + 5 * 60_000 && later.1 < NOW + 6 * 60_000);

        let crowd: Vec<(String, u64)> = (0..6)
            .map(|index| (format!("claude/c{index}"), NOW - 1_000 * (6 - index)))
            .collect();
        let plan = plan_refresh_pass(NOW, &crowd, &HashMap::new());
        assert_eq!(plan.due_now.len(), REFRESH_MAX_PER_PASS);
        assert_eq!(plan.due_now[0], "claude/c0", "earliest due first");
        assert_eq!(
            plan.next_due_ms,
            Some(NOW),
            "the deferred remainder runs next"
        );

        let attempts = HashMap::from([("claude/idle".to_owned(), NOW - 10_000)]);
        let plan = plan_refresh_pass(NOW, &[idle], &attempts);
        assert!(
            plan.due_now.is_empty(),
            "the retry floor defers a just-attempted account"
        );
        assert_eq!(
            plan.next_due_ms,
            Some(NOW - 10_000 + REFRESH_RETRY_FLOOR_MS)
        );
    }

    /// BEY-7182 acceptance, live-path fixture: an idle account whose token is
    /// inside its lead window is refreshed by the proactive pass the daemon
    /// runs — through the real token-endpoint HTTP code and the authority's
    /// compare-and-commit — before any foreground request, so the first
    /// foreground request carries the rotated bearer and is not rejected.
    /// Removing the pass's refresh wiring leaves the expiring bearer live, and
    /// the foreground request below then fails with `401`.
    #[tokio::test]
    async fn idle_account_expiry_refreshes_without_foreground_failure() {
        let name = "claude/idle";
        let expiring = oauth(0, NOW + 3 * 60_000);
        let endpoint = token_endpoint(vec![issued(1)], Duration::ZERO).await;
        let store = memory(&[(name, expiring.clone())]);
        let live_creds = live(&[(name, expiring.clone())]);
        let state = StateStore::new_empty();
        let runtime = Runtime::new();
        let config = config(vec![account(name, Provider::Anthropic)]);
        let ports = ports(&store, &endpoint.url);
        let mut attempts = HashMap::new();

        let report = refresh_pass(
            &config,
            &state,
            &live_creds,
            &runtime,
            &ports,
            NOW,
            &mut attempts,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(report.refreshed, vec![name.to_owned()], "{report:?}");
        assert!(report.failed.is_empty());
        assert_eq!(stored_access(&store, name).await, "access-1");
        assert_eq!(live_access(&live_creds, name).await, "access-1");
        let bodies = endpoint.bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["refresh_token"], "refresh-0");
        assert_eq!(bodies[0]["grant_type"], "refresh_token");
        assert_eq!(bodies[0]["scope"], crate::oauth::refresh_scope_request());

        let upstream = upstream_accepting("access-1").await;
        let bearer = live_access(&live_creds, name).await;
        let foreground = reqwest::Client::new()
            .post(&upstream)
            .bearer_auth(&bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(
            foreground.status(),
            reqwest::StatusCode::OK,
            "the first foreground request after the idle expiry window must not pay a 401"
        );

        // The rotated token is far from its lead window: a later pass is idle.
        let report = refresh_pass(
            &config,
            &state,
            &live_creds,
            &runtime,
            &ports,
            NOW + REFRESH_RETRY_FLOOR_MS + 1,
            &mut attempts,
            &CancellationToken::new(),
        )
        .await;
        assert!(report.refreshed.is_empty() && report.adopted.is_empty());
        assert_eq!(endpoint.bodies.lock().unwrap().len(), 1);
    }

    /// BEY-7182 acceptance: duplicate refreshes racing on one account — one
    /// through the per-account lock and one through the holding-lock entry the
    /// serve loop uses — spend the refresh token exactly once and both end on
    /// the same newest generation. A stale observation adopts the newer
    /// durable successor without a token request; a store older than the live
    /// generation is never restored. On the pre-BEY-7182 code each caller
    /// refreshed independently and inserted its result unconditionally.
    #[tokio::test]
    async fn duplicate_refresh_races_cannot_restore_an_older_token() {
        let name = "claude/race";
        let account = account(name, Provider::Anthropic);
        let state = StateStore::new_empty();
        let runtime = Runtime::new();

        // (a) Two concurrent rejections of the same generation.
        let original = oauth(0, NOW + 60_000);
        let endpoint = token_endpoint(vec![issued(1), issued(9)], Duration::from_millis(200)).await;
        let store = memory(&[(name, original.clone())]);
        let live_creds = live(&[(name, original.clone())]);
        let ports_a = ports(&store, &endpoint.url);
        let first = coordinated_refresh_with(
            Some(runtime.refresh_lock(name)),
            &account,
            &original,
            RefreshTrigger::Rejected,
            &live_creds,
            &state,
            ports_a.clone(),
        );
        let second = coordinated_refresh_with(
            None,
            &account,
            &original,
            RefreshTrigger::Rejected,
            &live_creds,
            &state,
            ports_a.clone(),
        );
        let (first, second) = tokio::join!(first, second);
        let (first, second) = (first.unwrap(), second.unwrap());
        assert_eq!(endpoint.bodies.lock().unwrap().len(), 1, "one rotation");
        assert_eq!(first.credential.access_token, "access-1");
        assert_eq!(second.credential.access_token, "access-1");
        assert_eq!(
            u8::from(first.rotated_here) + u8::from(second.rotated_here),
            1,
            "exactly one caller spent the refresh token"
        );
        assert_eq!(stored_access(&store, name).await, "access-1");
        assert_eq!(live_access(&live_creds, name).await, "access-1");

        // (b) A caller that observed generation 0 after a sibling committed 2.
        let newer = oauth(2, NOW + 8 * 60 * 60_000);
        let endpoint = token_endpoint(vec![issued(7)], Duration::ZERO).await;
        let store = memory(&[(name, newer.clone())]);
        let live_creds = live(&[(name, original.clone())]);
        let outcome = coordinated_refresh_with(
            None,
            &account,
            &original,
            RefreshTrigger::Rejected,
            &live_creds,
            &state,
            ports(&store, &endpoint.url),
        )
        .await
        .unwrap();
        assert!(!outcome.rotated_here);
        assert_eq!(outcome.credential.access_token, "access-2");
        assert!(
            endpoint.bodies.lock().unwrap().is_empty(),
            "a stale refresh token is never spent"
        );
        assert_eq!(stored_access(&store, name).await, "access-2");
        assert_eq!(live_access(&live_creds, name).await, "access-2");

        // (c) The store kept generation 0 but generation 2 is live (an earlier
        // rotation whose persistence failed): 2 is the source, never 0.
        let endpoint = token_endpoint(vec![issued(3)], Duration::ZERO).await;
        let store = memory(&[(name, original.clone())]);
        let live_creds = live(&[(name, newer.clone())]);
        let outcome = coordinated_refresh_with(
            None,
            &account,
            &newer,
            RefreshTrigger::Rejected,
            &live_creds,
            &state,
            ports(&store, &endpoint.url),
        )
        .await
        .unwrap();
        assert!(outcome.rotated_here);
        assert_eq!(outcome.credential.access_token, "access-3");
        assert_eq!(
            endpoint.bodies.lock().unwrap()[0]["refresh_token"],
            "refresh-2",
            "the older store copy's refresh token is never restored or spent"
        );
        assert_eq!(stored_access(&store, name).await, "access-3");

        // (d) Commit and publication never move a newer generation back.
        let mut raw = CredentialsStore::default();
        raw.insert_resolved(name.to_owned(), Credential::Oauth(newer.clone()));
        let (kept, rotated) = commit_if_source_matches(
            &mut raw,
            name,
            Some(&Credential::Oauth(original.clone())),
            Credential::Oauth(oauth(1, NOW + 60 * 60_000)),
        )
        .unwrap();
        assert!(!rotated);
        assert_eq!(kept.as_oauth().unwrap().access_token, "access-2");
        assert_eq!(
            raw.get_resolved(name)
                .unwrap()
                .as_oauth()
                .unwrap()
                .access_token,
            "access-2"
        );
        let newest = oauth(3, NOW + 9 * 60 * 60_000);
        let live_creds = live(&[(name, newest.clone())]);
        let published = publish_live(&live_creds, &account, oauth(1, NOW + 60 * 60_000)).await;
        assert_eq!(published.access_token, "access-3");
        assert_eq!(live_access(&live_creds, name).await, "access-3");
    }

    /// The rotation runs in an owned task: dropping the waiter after the
    /// token request started (a client disconnect, an outer timeout) still
    /// commits the rotated token instead of losing it with a spent refresh
    /// token.
    #[tokio::test]
    async fn refresh_survives_waiter_cancellation_after_the_request_started() {
        let name = "claude/cancel";
        let original = oauth(0, NOW + 60_000);
        let endpoint = token_endpoint(vec![issued(1)], Duration::from_millis(300)).await;
        let store = memory(&[(name, original.clone())]);
        let live_creds = live(&[(name, original.clone())]);
        let account = account(name, Provider::Anthropic);
        let state = StateStore::new_empty();
        let ports = ports(&store, &endpoint.url);
        let waiter = {
            let (account, original, live_creds, state, ports) = (
                account.clone(),
                original.clone(),
                live_creds.clone(),
                state.clone(),
                ports.clone(),
            );
            tokio::spawn(async move {
                coordinated_refresh_with(
                    None,
                    &account,
                    &original,
                    RefreshTrigger::Rejected,
                    &live_creds,
                    &state,
                    ports,
                )
                .await
            })
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while endpoint.bodies.lock().unwrap().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the refresh never started"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        waiter.abort();
        let _ = waiter.await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while stored_access(&store, name).await != "access-1" {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the owned rotation must commit after its waiter is gone"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(live_access(&live_creds, name).await, "access-1");
    }

    /// BEY-7182 review: a commit that fails with a persistence error after the
    /// token endpoint issued generation 1 (a full disk) still serves
    /// generation 1 — the provider has already retired refresh-0 — and does
    /// not report the account failed; the store keeps generation 0, so the
    /// next refresh takes the store-older-than-live branch, spends refresh-1
    /// and re-commits. On the pre-review authority the commit's `?` dropped
    /// generation 1: the pass reported the account failed and the live map
    /// kept generation 0, whose refresh token was already spent.
    #[tokio::test]
    async fn persistence_failure_after_rotation_still_serves_the_rotated_token() {
        let name = "claude/enospc";
        let claude = account(name, Provider::Anthropic);
        let expiring = oauth(0, NOW + 3 * 60_000);
        let endpoint = token_endpoint(vec![issued(1), issued(2)], Duration::ZERO).await;
        let store = memory(&[(name, expiring.clone())]);
        let live_creds = live(&[(name, expiring.clone())]);
        let state = StateStore::new_empty();
        let runtime = Runtime::new();
        let config = config(vec![claude.clone()]);

        let report = refresh_pass(
            &config,
            &state,
            &live_creds,
            &runtime,
            &failing_ports(&store, &endpoint.url, 1),
            NOW,
            &mut HashMap::new(),
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(report.refreshed, vec![name.to_owned()], "{report:?}");
        assert!(
            report.failed.is_empty(),
            "a persistence failure after rotation is not an account failure: {report:?}"
        );
        assert!(!state
            .account_states()
            .get(name)
            .is_some_and(|account_state| account_state.auth_failed));
        assert_eq!(
            live_access(&live_creds, name).await,
            "access-1",
            "the issued generation is served from memory"
        );
        assert_eq!(
            stored_access(&store, name).await,
            "access-0",
            "the failed write left the older store copy"
        );

        let rotated = live_oauth(&live_creds, name).await;
        let outcome = coordinated_refresh_with(
            None,
            &claude,
            &rotated,
            RefreshTrigger::Rejected,
            &live_creds,
            &state,
            ports(&store, &endpoint.url),
        )
        .await
        .unwrap();
        assert!(outcome.rotated_here);
        assert_eq!(outcome.credential.access_token, "access-2");
        let bodies = endpoint.bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0]["refresh_token"], "refresh-0");
        assert_eq!(
            bodies[1]["refresh_token"], "refresh-1",
            "the next refresh spends the rotated token, never the retired refresh-0"
        );
        assert_eq!(stored_access(&store, name).await, "access-2");
        assert_eq!(live_access(&live_creds, name).await, "access-2");

        // The deliberate refusal stays a refusal: an account removed from the
        // store while its refresh was in flight is typed apart from a
        // persistence failure and is not resurrected.
        let mut emptied = CredentialsStore::default();
        let refused = commit_if_source_matches(
            &mut emptied,
            name,
            Some(&Credential::Oauth(expiring.clone())),
            Credential::Oauth(oauth(3, NOW)),
        )
        .unwrap_err();
        assert!(refused.downcast_ref::<CredentialDisappeared>().is_some());
        assert!(refused
            .context("credential-store mutation")
            .downcast_ref::<CredentialDisappeared>()
            .is_some());
        assert!(emptied.get_resolved(name).is_none());
    }

    /// BEY-7182 review: a store copy that holds the rejected access token but
    /// differs in metadata (here the account email the live copy lacks) is
    /// the same generation. A `401` on it is refreshed — not answered with
    /// the rejected bearer as a success — and the store's metadata is carried
    /// forward. The pre-review source selection adopted the store copy and
    /// returned `access-0` without a token request.
    #[tokio::test]
    async fn rejected_token_with_richer_store_metadata_is_refreshed_not_adopted() {
        let name = "claude/metadata";
        let observed = oauth(0, NOW + 60_000);
        let mut stored = observed.clone();
        stored.email = Some("seat@example.invalid".to_owned());
        let endpoint = token_endpoint(vec![issued(1)], Duration::ZERO).await;
        let store = memory(&[(name, stored)]);
        let live_creds = live(&[(name, observed.clone())]);

        let outcome = coordinated_refresh_with(
            None,
            &account(name, Provider::Anthropic),
            &observed,
            RefreshTrigger::Rejected,
            &live_creds,
            &StateStore::new_empty(),
            ports(&store, &endpoint.url),
        )
        .await
        .unwrap();
        assert!(outcome.rotated_here, "a token-identical copy is refreshed");
        assert_eq!(
            outcome.credential.access_token, "access-1",
            "the rejected bearer is never returned as a refresh"
        );
        assert_eq!(
            outcome.credential.email.as_deref(),
            Some("seat@example.invalid"),
            "the store's metadata is carried forward"
        );
        let bodies = endpoint.bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["refresh_token"], "refresh-0");
        assert_eq!(stored_access(&store, name).await, "access-1");
        assert_eq!(live_access(&live_creds, name).await, "access-1");
    }

    /// A transient proactive failure leaves the still-valid token serving and
    /// the account routable; only a revoked refresh token marks it
    /// `auth_failed` for the recovery watcher. Non-Anthropic accounts are
    /// never scheduled.
    #[tokio::test]
    async fn proactive_failures_mark_only_a_revoked_refresh_token() {
        let name = "claude/flaky";
        let expiring = oauth(0, NOW + 2 * 60_000);
        let config = config(vec![
            account(name, Provider::Anthropic),
            account("codex/other", Provider::OpenAI),
        ]);
        let runtime = Runtime::new();
        let shutdown = CancellationToken::new();

        let endpoint = token_endpoint(
            vec![(
                "503 Service Unavailable",
                r#"{"error":"temporarily_unavailable"}"#.to_owned(),
            )],
            Duration::ZERO,
        )
        .await;
        let store = memory(&[(name, expiring.clone())]);
        let live_creds = live(&[(name, expiring.clone()), ("codex/other", oauth(5, NOW))]);
        let state = StateStore::new_empty();
        let report = refresh_pass(
            &config,
            &state,
            &live_creds,
            &runtime,
            &ports(&store, &endpoint.url),
            NOW,
            &mut HashMap::new(),
            &shutdown,
        )
        .await;
        assert_eq!(report.failed, vec![name.to_owned()]);
        assert_eq!(
            endpoint.bodies.lock().unwrap().len(),
            1,
            "only the Claude account"
        );
        assert!(!state
            .account_states()
            .get(name)
            .is_some_and(|s| s.auth_failed));
        assert_eq!(live_access(&live_creds, name).await, "access-0");

        // Revocation is decided by the scopeless retry, so both answer it.
        let endpoint = token_endpoint(
            vec![
                ("400 Bad Request", r#"{"error":"invalid_grant"}"#.to_owned()),
                ("400 Bad Request", r#"{"error":"invalid_grant"}"#.to_owned()),
            ],
            Duration::ZERO,
        )
        .await;
        let report = refresh_pass(
            &config,
            &state,
            &live_creds,
            &runtime,
            &ports(&store, &endpoint.url),
            NOW,
            &mut HashMap::new(),
            &shutdown,
        )
        .await;
        assert_eq!(report.failed, vec![name.to_owned()]);
        assert!(state
            .account_states()
            .get(name)
            .is_some_and(|s| s.auth_failed));

        let refused = coordinated_refresh_with(
            None,
            &account("codex/other", Provider::OpenAI),
            &oauth(5, NOW),
            RefreshTrigger::Rejected,
            &live_creds,
            &state,
            ports(&store, &endpoint.url),
        )
        .await;
        assert!(
            refused.is_err(),
            "the authority owns Anthropic accounts only"
        );
    }

    fn production_section(source: &str) -> &str {
        source
            .split_once("\n#[cfg(test)]\nmod tests")
            .map_or(source, |(production, _)| production)
    }

    fn between<'a>(source: &'a str, start: &str, end: &str) -> Option<&'a str> {
        source
            .split_once(start)
            .and_then(|(_, tail)| tail.split_once(end))
            .map(|(section, _)| section)
    }

    /// The daemon-side wiring the behavioural fixtures above cannot reach:
    /// the composition root spawns the proactive actor with production
    /// ports, the actor runs the pass, the pass drives the authority, and the
    /// serve loop, startup probe, health check and recovery watcher route
    /// Anthropic refreshes through it.
    fn wiring_contract(edge_runtime: &str, module: &str, proxy: &str) -> bool {
        let edge = production_section(edge_runtime);
        let module = production_section(module);
        let proxy = production_section(proxy);
        let spawned = edge
            .split_once("staged_provider_backgrounds.drain(..)")
            .is_some_and(|(_, tail)| {
                tail.contains("crate::provider::anthropic_refresh::anthropic_token_refresh_loop(")
            });
        let actor = between(
            module,
            "pub async fn anthropic_token_refresh_loop(",
            "async fn run_refresh_loop(",
        )
        .is_some_and(|section| section.contains("RefreshPorts::production()"));
        let looped = module
            .split_once("async fn run_refresh_loop(")
            .is_some_and(|(_, tail)| tail.contains("refresh_pass("));
        let pass = between(
            module,
            "pub(crate) async fn refresh_pass(",
            "fn next_sleep(",
        )
        .is_some_and(|section| {
            section.contains("coordinated_refresh_with(")
                && section.contains("RefreshTrigger::Proactive")
        });
        let production_ports = between(module, "pub(crate) fn production() -> Self {", "}\n}")
            .is_some_and(|section| {
                section.contains("custody: Custody::Durable")
                    && section.contains("refresher: AnthropicRefresher::production()")
                    && section.contains("clock: crate::state::now_ms_pub")
            });
        let serve = proxy
            .matches("anthropic_refresh::coordinated_refresh_holding_lock(")
            .count()
            == 1;
        let background = proxy
            .matches("crate::provider::anthropic_refresh::coordinated_refresh(")
            .count()
            == 3;
        spawned && actor && looped && pass && production_ports && serve && background
    }

    /// Prove the detector: each removal of refresh wiring turns it red.
    #[test]
    fn refresh_wiring_detector_turns_red_when_any_wiring_is_removed() {
        let edge = include_str!("../edge_runtime.rs");
        let module = include_str!("anthropic_refresh.rs");
        let proxy = include_str!("../proxy.rs");
        assert!(wiring_contract(edge, module, proxy));

        let spawn = "crate::provider::anthropic_refresh::anthropic_token_refresh_loop(";
        let sabotaged_edge =
            edge.replacen(spawn, "crate::provider::anthropic_refresh::not_spawned(", 1);
        assert_ne!(sabotaged_edge, edge, "spawn premise missing");
        assert!(!wiring_contract(&sabotaged_edge, module, proxy));

        for (needle, sabotage) in [
            (
                "RefreshPorts::production(),\n        shutdown,",
                "RefreshPorts::unwired(),\n        shutdown,",
            ),
            ("            refresh_pass(\n", "            pass_skipped(\n"),
            (
                "                RefreshTrigger::Proactive,\n",
                "                RefreshTrigger::Rejected,\n",
            ),
            (
                "            custody: Custody::Durable,\n",
                "            custody: Custody::Unwired,\n",
            ),
        ] {
            let sabotaged = module.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, module,
                "module sabotage premise missing: {needle:?}"
            );
            assert!(
                !wiring_contract(edge, &sabotaged, proxy),
                "removing refresh wiring must turn the detector red: {needle:?}"
            );
        }

        for needle in [
            "anthropic_refresh::coordinated_refresh_holding_lock(",
            "crate::provider::anthropic_refresh::coordinated_refresh(",
        ] {
            let sabotaged = proxy.replacen(needle, "account.provider.refresh_token_unwired(", 1);
            assert_ne!(sabotaged, proxy, "proxy sabotage premise missing: {needle}");
            assert!(
                !wiring_contract(edge, module, &sabotaged),
                "a serve or background refresh bypassing the authority must turn red: {needle}"
            );
        }
    }
}
