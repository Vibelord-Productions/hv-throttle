//! Per-user integration leases at the tool-dispatch edge.
//!
//! # The off-path doctrine
//!
//! The platform server NEVER sits on a tool-dispatch serve path. That is the
//! constraint this module exists to make structural rather than remembered.
//! [`GatewayRuntime::call`](super::runtime::GatewayRuntime) reads
//! [`IntegrationLeaseSource::cached`] and nothing else: a non-blocking look at
//! a map. A cold cache is a TYPED RETRYABLE REFUSAL
//! ([`IntegrationRefusal::IntegrationLeaseRefused`]), never a network wait, so
//! a slow or unreachable platform can delay a tool call by exactly zero
//! milliseconds.
//!
//! Everything that talks to the network lives behind [`LeaseRefresher`]: one
//! task, woken by a [`tokio::sync::Notify`] or a 30-second tick, that calls
//! [`IntegrationLeaseSource::refresh_due`] on the blocking pool under a
//! single permit. Dispatch calls [`IntegrationLeaseSource::want`] to say a
//! provider is needed and returns; the refresher mints.
//!
//! ```text
//!   dispatch ──cached()──▶ [cache]            (never blocks, never refuses slowly)
//!      │
//!      └────want()──────▶ [wanted set] ──notify──▶ LeaseRefresher
//!                                                       │
//!                                             spawn_blocking(refresh_due)
//!                                                       │
//!                                                  platform HTTP
//! ```
//!
//! # Who implements the source
//!
//! Nothing in this crate. The trait is the seam: the RC composition's
//! `apps/throttle-rc/src/integration_lease.rs::PlatformIntegrationLeaseSource`
//! is the one production implementor, and it is injected through
//! [`crate::edge_runtime::IntegrationCredentialPolicy`]. The DEPLOYED
//! production daemon passes `None` — `establish_production` says so in as many
//! words — so on every installed host today this module builds no client,
//! spawns no task, and advertises no tool. That is a LANDED-BUT-INERT seam on
//! the classic daemon by design, and its driver in a real deployment is the RC
//! agent process after `throttle-rc login`, `init` and `tools init` — the
//! gateway the last of those generates is what makes `serve` spawn a refresher
//! at all, and is the only consumer of what it mints. More precisely: `serve`
//! spawns the refresher inside the `Ok` arm of the gateway's own
//! `TcpListener::bind`, so a BOUND gateway listener — not merely a registry
//! that loaded and cleared the listener fence — is the precondition. A gateway
//! whose listen is squatted is a warn-and-continue for the model pools, and it
//! must be a "no refresher" here: the `google__*` family is reachable only
//! through that listener, so a mint behind a failed bind has no consumer at
//! all (`DEF-1053`). `tools bind` / `tools grant` decide which WORKSPACE may
//! CALL the family, not whether a lease is minted (operator gates O-G4/O-G5).
//!
//! # Bounded primitives
//!
//! [`LeaseRefresher::spawn`] constructs exactly three: one `tokio::spawn`, one
//! `spawn_blocking` per refresh, and one `Semaphore::new(1)`. The census block
//! and the bounds table carry the row "Integration lease refresher".

use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

/// How often the refresher wakes on its own when nothing notified it.
pub const REFRESH_TICK: std::time::Duration = std::time::Duration::from_secs(30);

/// How long [`LeaseRefresher::join`] waits before it WARNS that the refresher
/// crossed the fast-shutdown envelope. A warning threshold, never an abort
/// boundary, exactly as for the Axum and background-actor joins beside it in
/// `edge_runtime::serve`: the in-flight `refresh_due` runs on a blocking
/// thread no timeout can cancel, and dropping the handle would only detach
/// it. What bounds the wait is [`IntegrationLeaseSource::halt`] — a pass that
/// honours it stops issuing requests at shutdown, so the join waits on at
/// most the ONE request already in flight, whose own client timeout is the
/// bound.
pub const REFRESHER_JOIN_WARN_AFTER: std::time::Duration = std::time::Duration::from_secs(3);

/// What a connection entitles this user's agent to do, already intersected by
/// the platform across the org ceiling, the team ceiling and the user's own
/// consent. The edge NEVER widens these; it only refuses against them.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct IntegrationClaims {
    /// Connected product names (`drive`, `gmail`, `calendar`).
    pub products: BTreeSet<String>,
    pub drive_read: bool,
    pub drive_write: bool,
    /// When `drive_write` is false for a connected Drive: who turned it off
    /// (`user` / `org` / `team`), as the platform computed it. `None` from a
    /// platform that predates the field; the edge then renders `unknown`
    /// rather than guessing (see [`write_disabled_by`]).
    pub drive_write_disabled_by: Option<String>,
    pub gmail_read: bool,
    pub gmail_draft: bool,
    pub gmail_send: bool,
    pub calendar_read: bool,
    pub calendar_write: bool,
    /// Which Drive scope profile the grant was minted under.
    pub drive_scope_profile: String,
}

/// The `by` an `integration_write_disabled` refusal renders: the platform's
/// provenance when it is one of the three owners it can name, else
/// `unknown` — never a guessed `user`, which would send the agent to ask the
/// human to flip a toggle an admin's ceiling overrides.
#[must_use]
pub fn write_disabled_by(provenance: Option<&str>) -> String {
    match provenance {
        Some(owner @ ("user" | "org" | "team")) => owner.to_owned(),
        _ => "unknown".to_owned(),
    }
}

/// One minted lease.
///
/// `access_token` is a [`super::credential::Redacted`], so it cannot reach a
/// `Debug` render, a log line, a tool result or the capture ledger, and its
/// buffer is wiped when a refresh replaces the entry. There is deliberately no
/// `Serialize` on this struct: a lease is never a document the edge emits.
#[derive(Clone, Debug)]
pub struct IntegrationLease {
    /// The `integration.lease.issued` event id the platform minted.
    pub lease_id: String,
    pub user_id: String,
    pub machine_id: String,
    pub external_email: Option<String>,
    /// Bumped by the platform whenever consent or policy changes; a change
    /// invalidates every cached lease for the connection.
    pub connection_revision: u64,
    pub claims: IntegrationClaims,
    pub access_token: super::credential::Redacted,
    /// Absolute expiry: capped by the platform at `now + 600 s`, and capped
    /// again by the RC source on its own clock (`edge_lease_horizon_capped_at_600s`).
    pub expires_at_ms: u64,
}

/// Every way an integration call can refuse, as a closed set.
///
/// Serialized `{"code": "...", ...}`. These are the EDGE's codes: the platform
/// answers in `ErrorDoc.details.reason` and the RC lease source maps one to
/// one. Nothing here is a 429 — the integration surface answers busy and
/// capacity refusals with a retryable `IntegrationLeaseRefused`, never a rate
/// limit (plan §"Closed error-code set").
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum IntegrationRefusal {
    /// No lease source is composed at all — the classic daemon's posture.
    IntegrationUnavailable,
    IntegrationUnauthenticated {
        hint: String,
    },
    IntegrationSessionExpired {
        hint: String,
    },
    IntegrationMachineNotEnrolled {
        hint: String,
    },
    IntegrationNotConnected {
        connect_url: String,
        products_required: Vec<String>,
    },
    IntegrationAgentAccessOff {
        connect_url: String,
    },
    IntegrationDisabledByPolicy {
        by: String,
        connect_url: String,
    },
    IntegrationProductNotConnected {
        connect_url: String,
        products_required: Vec<String>,
    },
    IntegrationWriteDisabled {
        by: String,
        connect_url: String,
    },
    IntegrationRevoked {
        revoked_by: String,
        connect_url: String,
    },
    IntegrationReconnectRequired {
        connect_url: String,
    },
    /// The retryable one: cold cache, in-flight mint, platform busy.
    IntegrationLeaseRefused {
        retryable: bool,
        state: String,
    },
    IntegrationDriveScopeInsufficient {
        profile: String,
    },
    PathOutsideWorkspace,
    PayloadTooLarge {
        max_bytes: u64,
    },
    UpstreamRateLimited {
        retry_after_secs: Option<u64>,
    },
    /// `google__drive_export` asked for a `format` the file cannot be
    /// exported as: `original` on a Google-native file (no original bytes),
    /// a format outside the native type's export table, or a conversion of a
    /// non-native file. `mime_type` is the file's Drive MIME type.
    ExportFormatUnavailable {
        mime_type: String,
        format: String,
    },
    /// `google__drive_import` asked for a `convert_to` target the source
    /// MIME type does not convert to; `supported` lists the sources that do.
    ConversionUnsupported {
        source_mime_type: String,
        convert_to: String,
        supported: Vec<String>,
    },
    /// A Calendar read named a `time_min`..`time_max` span wider than the
    /// tool's bound (W4: 62 days for `calendar_events`, 14 for
    /// `calendar_freebusy`). Refused BEFORE any request, so a wide window
    /// never becomes an unbounded upstream page walk. `argument` names the
    /// argument the agent narrows.
    WindowTooWide {
        argument: String,
        max_days: u32,
    },
    /// A list argument carried more entries than the tool admits
    /// (W4: `calendar_freebusy` takes at most 20 `emails`). Refused before
    /// any request.
    TooManyItems {
        argument: String,
        max: u32,
    },
    /// A Calendar write named an event that is recurring — an expanded
    /// instance, or a master carrying `recurrence` — without saying whether
    /// it means this instance or the whole series. Deliberately NOT a
    /// default: silently editing or deleting a whole series because the
    /// agent named one instance is the irreversible mistake this refusal
    /// exists to prevent.
    RecurringScopeRequired {
        event_id: String,
    },
}

impl IntegrationRefusal {
    /// The stable `code` string, for log fields and the `google__status`
    /// rendering. Derived from the same `Serialize` the wire uses, so the two
    /// cannot drift.
    #[must_use]
    pub fn code(&self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|value| {
                value
                    .get("code")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "integration_unavailable".to_owned())
    }

    /// The full wire document — `{"code": "...", <fields>}` — as the text an
    /// MCP client receives in a `tools/call` error. The `code` alone (the
    /// `Display` form) drops `max_bytes`, `retry_after_secs`, `by`,
    /// `connect_url`, `products_required` and `profile`, which are exactly
    /// the fields the bundled skills tell the agent to act on.
    #[must_use]
    pub fn wire_text(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| self.code())
    }

    /// A retryable refusal is one the agent should poll through rather than
    /// surface to the human as a dead end.
    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(self, Self::IntegrationLeaseRefused { retryable, .. } if *retryable)
    }
}

impl std::fmt::Display for IntegrationRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.code())
    }
}

impl std::error::Error for IntegrationRefusal {}

/// What the cache holds for one provider right now.
#[derive(Clone, Debug)]
pub enum LeaseState {
    /// Usable and not near expiry.
    Cached(Arc<IntegrationLease>),
    /// Nothing known; nobody has asked yet.
    Cold,
    /// Asked for, mint in flight.
    Warming,
    /// Usable, and a replacement mint is in flight.
    Refreshing(Arc<IntegrationLease>),
    /// Refused, with the millisecond the refusal stops being cached.
    Refused(IntegrationRefusal, u64),
}

impl LeaseState {
    /// The `lease_state` string the status document and the refusal carry.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cached(_) => "cached",
            Self::Cold => "cold",
            Self::Warming => "warming",
            Self::Refreshing(_) => "refreshing",
            Self::Refused(..) => "refused",
        }
    }

    /// The lease a dispatch may use, if any. `Cold`, `Warming` and `Refused`
    /// yield `None` — which is the whole admission rule in one accessor.
    #[must_use]
    pub fn usable(&self) -> Option<&Arc<IntegrationLease>> {
        match self {
            Self::Cached(lease) | Self::Refreshing(lease) => Some(lease),
            Self::Cold | Self::Warming | Self::Refused(..) => None,
        }
    }
}

/// What the per-pass integrations SELF DOCUMENT did.
///
/// A source that reaches the platform for its own `GET /api/v1/integrations`
/// hangs two mechanisms on that one call — WARM-UP (`want` every active,
/// agent-enabled provider before any tool call asks for one) and INVALIDATION
/// (a `connections.revision` this source has not seen means the cached lease
/// is no longer the one the human agreed to). Both are SILENT when they do
/// not run: a warm-up that never fires only looks like a slow first call, and
/// an invalidation that never fires leaves a WITHDRAWN consent spendable to
/// the end of its horizon — which is exactly the shape DEF-1054 had. So the
/// pass reports what the document did, [`LeaseRefresher`] logs a refusal, and
/// [`IntegrationStatus::self_document`] carries it to the one tool a stuck
/// agent can always call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SelfDocumentOutcome {
    /// This source consults no self document, so there is no leg to report
    /// on. The `Default`, so a source that does not set the field is never
    /// reported as healthy by omission.
    #[default]
    NotConsulted,
    /// The document was read. Warm-up and revision invalidation are LIVE.
    Ok,
    /// The document refused. Neither warm-up nor invalidation ran this pass,
    /// and a lease already cached stays cached on its own horizon.
    Refused(IntegrationRefusal),
}

impl SelfDocumentOutcome {
    /// The stable label for [`IntegrationStatus::self_document`].
    ///
    /// Three shapes and no overlap: `not_consulted`, `ok`, and
    /// `refused:<code>`. The prefix is what keeps the set unambiguous by
    /// construction — however the closed refusal set grows, no code of it can
    /// ever be mistaken for the healthy value.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::NotConsulted => "not_consulted".to_owned(),
            Self::Ok => "ok".to_owned(),
            Self::Refused(refusal) => format!("refused:{}", refusal.code()),
        }
    }
}

/// What one [`IntegrationLeaseSource::refresh_due`] pass did.
#[derive(Debug, Default)]
pub struct RefreshReceipt {
    /// Providers whose lease was replaced.
    pub refreshed: Vec<String>,
    /// Providers that refused, with the refusal cached for the caller.
    pub refused: Vec<(String, IntegrationRefusal)>,
    /// What this pass's self document did — see [`SelfDocumentOutcome`].
    pub self_document: SelfDocumentOutcome,
    /// When the source next wants to be woken, if it knows.
    pub next_due_ms: Option<u64>,
}

/// The `google__status` document.
#[derive(Clone, Debug, Serialize)]
pub struct IntegrationStatus {
    pub connected: bool,
    pub external_email: Option<String>,
    pub products: Vec<String>,
    pub claims: Option<IntegrationClaims>,
    /// `cached` | `cold` | `warming` | `refreshing` | `refused`.
    pub lease_state: String,
    pub lease_expires_at: Option<String>,
    pub connect_url: String,
    pub refusal: Option<IntegrationRefusal>,
    /// [`SelfDocumentOutcome::label`] for the source's LAST refresh pass.
    ///
    /// Here and not only in a log line because the two mechanisms that hang
    /// on the self document leave no other trace: with a lease already cached
    /// on a long horizon, a self document that has refused since boot renders
    /// a document identical to a healthy one in every other field. This is
    /// the field that tells them apart, and the field the composed proof
    /// asserts on to show the leg works against a REAL platform rather than
    /// only against a scripted transport.
    pub self_document: String,
}

/// The edge's whole view of per-user integration credentials.
///
/// Implemented by the RC composition, never by this crate. The method split is
/// the off-path doctrine expressed as a type:
///
/// * [`cached`](Self::cached) and [`status`](Self::status) are called FROM THE
///   DISPATCH PATH and must not block, must not do I/O and must not refuse
///   slowly.
/// * [`refresh_due`](Self::refresh_due) is called ONLY from
///   [`LeaseRefresher`], always inside `spawn_blocking`, and is the only method
///   allowed to touch the network.
/// * [`want`](Self::want) and [`invalidate`](Self::invalidate) are
///   fire-and-forget notes from the dispatch path to the refresher.
pub trait IntegrationLeaseSource: Send + Sync {
    /// Non-blocking read of the cache. NEVER mints.
    fn cached(&self, provider: &str) -> LeaseState;

    /// Record that a provider is needed and wake the refresher. Returns
    /// immediately.
    fn want(&self, provider: &str);

    /// Mint everything due. Blocking, network-touching, refresher-only.
    fn refresh_due(&self, now_ms: u64) -> RefreshReceipt;

    /// Render the status document. NEVER refuses — an absent connection is a
    /// `connected: false` document, not an error, because `google__status` is
    /// the tool a stuck agent calls to find out WHY it is stuck.
    fn status(&self, provider: &str) -> IntegrationStatus;

    /// Drop any cached lease and refusal for a provider.
    fn invalidate(&self, provider: &str);

    /// The handle [`LeaseRefresher`] waits on so `want`/`invalidate` wake it
    /// promptly instead of costing a full [`REFRESH_TICK`].
    ///
    /// ADDITIVE to the five methods above, and DEFAULTED: a source that
    /// returns `None` is driven by the tick alone and still behaves correctly,
    /// only more slowly. It exists because `spawn` receives the source and
    /// nothing else, so without an accessor the refresher has no way to reach
    /// the `Notify` that `want` signals.
    fn wake(&self) -> Option<Arc<Notify>> {
        None
    }

    /// Shutdown has begun: stop issuing requests, including in the rest of a
    /// [`refresh_due`](Self::refresh_due) pass that is IN FLIGHT right now.
    ///
    /// Called by [`LeaseRefresher`] from its async task the moment the boot
    /// token cancels, possibly while its `spawn_blocking` pass is mid-way
    /// through a self document and one mint per wanted provider. Must not
    /// block. A source honours it by checking a flag BETWEEN requests, which
    /// turns a shutdown that would otherwise wait out the whole pass (one
    /// client timeout per request) into one that waits on the single request
    /// already on the wire.
    ///
    /// ADDITIVE and DEFAULTED like [`wake`](Self::wake): a source that ignores
    /// it still joins, only as slowly as its pass.
    fn halt(&self) {}
}

/// The one task that talks to the platform.
///
/// Owns the three bounded primitives this module contributes to the census:
/// one `tokio::spawn` (the loop), one `spawn_blocking` per pass (the mint),
/// and one `Semaphore::new(1)` — the single-flight permit that makes eight
/// concurrent cold dispatches produce ONE mint rather than eight.
pub struct LeaseRefresher {
    handle: tokio::task::JoinHandle<()>,
}

impl LeaseRefresher {
    /// Start the refresher. It runs one pass IMMEDIATELY — which is what
    /// performs the source's warm-up (`GET /api/v1/integrations` → `want`
    /// every active provider with agent access on) — and then waits for a
    /// wake or a [`REFRESH_TICK`] before each subsequent pass.
    ///
    /// Cancelled by `shutdown` and joined by [`LeaseRefresher::join`], which
    /// `edge_runtime::serve` calls in its ordered cleanup arm.
    #[must_use]
    pub fn spawn(source: Arc<dyn IntegrationLeaseSource>, shutdown: CancellationToken) -> Self {
        // Single flight. Not `Semaphore::new(2)` and not a mutex: the permit
        // bounds concurrent MINTS to one across the whole process, so the
        // cold-cache stampede a fresh agent launch produces costs one platform
        // round trip.
        let permits = Arc::new(Semaphore::new(1));
        let wake = source.wake();
        let handle = tokio::spawn(async move {
            loop {
                if shutdown.is_cancelled() {
                    source.halt();
                    break;
                }
                // The pass runs BEFORE the wait, so the first tick is the
                // warm-up rather than something that happens 30 s after boot.
                //
                // Raced against the boot token, but never ABANDONED: the pass
                // is a blocking thread nothing can cancel, so on shutdown the
                // source is told to stop issuing requests and the pass is
                // still awaited to its end — no mint outlives this task, and
                // the task outlives no more than the one request in flight.
                let pass = Self::pass(&source, &permits);
                tokio::pin!(pass);
                tokio::select! {
                    biased;
                    () = &mut pass => {}
                    () = shutdown.cancelled() => {
                        source.halt();
                        pass.await;
                        break;
                    }
                }
                let tick = tokio::time::sleep(REFRESH_TICK);
                tokio::pin!(tick);
                match &wake {
                    Some(notify) => {
                        tokio::select! {
                            () = shutdown.cancelled() => break,
                            () = notify.notified() => {}
                            () = &mut tick => {}
                        }
                    }
                    None => {
                        tokio::select! {
                            () = shutdown.cancelled() => break,
                            () = &mut tick => {}
                        }
                    }
                }
            }
        });
        Self { handle }
    }

    /// One refresh pass, under the single-flight permit.
    ///
    /// `pub(crate)` and permit-parameterised so the bound is TESTABLE. The
    /// loop above is already serial, so inside this module the permit is
    /// defence in depth rather than the only thing standing between a cold
    /// launch and a mint stampede — and a bound nobody can drive concurrently
    /// is a bound nobody can prove. `edge_lease_single_flight_on_cold_cache`
    /// therefore drives THIS function from eight tasks at once, which is the
    /// exact shape the permit exists to survive.
    pub(crate) async fn pass(source: &Arc<dyn IntegrationLeaseSource>, permits: &Arc<Semaphore>) {
        let Ok(permit) = Arc::clone(permits).acquire_owned().await else {
            return;
        };
        let source = Arc::clone(source);
        let now_ms = crate::state::now_ms_pub();
        // `refresh_due` is blocking and network-touching. It never runs on a
        // serving thread.
        let joined = tokio::task::spawn_blocking(move || source.refresh_due(now_ms)).await;
        drop(permit);
        match joined {
            Ok(receipt) => {
                // WARN, not debug, and above the per-provider loop: a refused
                // self document is not one provider's bad luck, it is both
                // warm-up and consent invalidation off for the whole pass,
                // with every other surface still rendering a healthy-looking
                // document over the lease that is already cached.
                if let SelfDocumentOutcome::Refused(refusal) = &receipt.self_document {
                    tracing::warn!(
                        refusal = %refusal.code(),
                        "integration self document refused; warm-up and consent \
                         invalidation did not run this pass"
                    );
                }
                for (provider, refusal) in &receipt.refused {
                    tracing::debug!(
                        provider = %provider,
                        refusal = %refusal.code(),
                        "integration lease refresh refused"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(%error, "integration lease refresher worker failed");
            }
        }
    }

    /// Await the loop's exit. Call after cancelling the boot token.
    ///
    /// Retains join ownership past `warn_after` (the serve arms pass
    /// [`REFRESHER_JOIN_WARN_AFTER`]) and says so on the log, in the shape of
    /// `join_background_actors_without_detaching`: an abort would detach the
    /// in-flight blocking pass rather than stop it.
    pub async fn join(self, warn_after: std::time::Duration) {
        let mut handle = self.handle;
        let joined = match tokio::time::timeout(warn_after, &mut handle).await {
            Ok(joined) => joined,
            Err(_) => {
                tracing::warn!(
                    warn_after_ms = u64::try_from(warn_after.as_millis()).unwrap_or(u64::MAX),
                    "integration lease refresher did not join inside the fast-shutdown \
                     envelope; retaining join ownership of its in-flight pass"
                );
                handle.await
            }
        };
        if let Err(error) = joined {
            if !error.is_cancelled() {
                tracing::warn!(%error, "integration lease refresher did not join cleanly");
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A source fixture the runtime and refresher tests drive.
    //!
    //! It is deliberately NOT a miniature platform client: it records what the
    //! edge asked for and answers from a script. Its whole job is to make the
    //! OFF-PATH property observable — in particular
    //! [`FakeLeaseSource::panic_on_refresh_from_dispatch`], which turns "the
    //! dispatch path called the network" from a subtle latency regression into
    //! a panic.

    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;

    pub const FIXTURE_TOKEN: &str = "fixture-google-access-token-canary";

    pub fn lease(provider_user: &str, expires_at_ms: u64) -> IntegrationLease {
        IntegrationLease {
            lease_id: format!("lease-{provider_user}"),
            user_id: provider_user.to_owned(),
            machine_id: "machine-1".to_owned(),
            external_email: Some("person@example.test".to_owned()),
            connection_revision: 1,
            claims: IntegrationClaims {
                products: ["drive".to_owned()].into_iter().collect(),
                drive_read: true,
                drive_scope_profile: "drive.file".to_owned(),
                ..IntegrationClaims::default()
            },
            access_token: crate::tool_gateway::credential::Redacted::new(FIXTURE_TOKEN),
            expires_at_ms,
        }
    }

    #[derive(Default)]
    pub struct FakeLeaseSource {
        pub cache: Mutex<BTreeMap<String, LeaseState>>,
        pub wanted: Mutex<BTreeSet<String>>,
        pub refresh_calls: AtomicUsize,
        pub mints: AtomicUsize,
        pub status_calls: AtomicUsize,
        /// When set, `refresh_due` panics — used to prove no dispatch path
        /// reaches it.
        pub panic_on_refresh_from_dispatch: AtomicBool,
        /// When set, `status` would like to fail; the tool must not let it.
        pub status_is_absent: AtomicBool,
        pub notify: Mutex<Option<Arc<Notify>>>,
        /// When non-zero, `refresh_due` behaves like a pass against a
        /// black-holed platform: it spends up to this many milliseconds "on
        /// the wire", in 10 ms steps, and gives up early only when `halted`
        /// is set — the shape of a real source checking its flag between
        /// requests.
        pub slow_pass_ms: AtomicUsize,
        /// Set by `halt`.
        pub halted: AtomicBool,
    }

    impl FakeLeaseSource {
        pub fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        pub fn with_wake() -> Arc<Self> {
            let source = Self::default();
            *source.notify.lock().unwrap() = Some(Arc::new(Notify::new()));
            Arc::new(source)
        }

        pub fn put(&self, provider: &str, state: LeaseState) {
            self.cache
                .lock()
                .unwrap()
                .insert(provider.to_owned(), state);
        }

        pub fn wanted_providers(&self) -> BTreeSet<String> {
            self.wanted.lock().unwrap().clone()
        }
    }

    impl IntegrationLeaseSource for FakeLeaseSource {
        fn cached(&self, provider: &str) -> LeaseState {
            self.cache
                .lock()
                .unwrap()
                .get(provider)
                .cloned()
                .unwrap_or(LeaseState::Cold)
        }

        fn want(&self, provider: &str) {
            self.wanted.lock().unwrap().insert(provider.to_owned());
            if let Some(notify) = self.notify.lock().unwrap().as_ref() {
                notify.notify_one();
            }
        }

        fn refresh_due(&self, now_ms: u64) -> RefreshReceipt {
            assert!(
                !self.panic_on_refresh_from_dispatch.load(Ordering::SeqCst),
                "refresh_due reached from a dispatch path: the edge must read \
                 cached() only and never mint inline"
            );
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            let slow_ms = self.slow_pass_ms.load(Ordering::SeqCst);
            let mut waited_ms = 0;
            while waited_ms < slow_ms && !self.halted.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
                waited_ms += 10;
            }
            let mut receipt = RefreshReceipt::default();
            let wanted = self.wanted_providers();
            for provider in wanted {
                let needs = !matches!(self.cached(&provider), LeaseState::Cached(_));
                if needs {
                    self.mints.fetch_add(1, Ordering::SeqCst);
                    self.put(
                        &provider,
                        LeaseState::Cached(Arc::new(lease("user-1", now_ms + 600_000))),
                    );
                    receipt.refreshed.push(provider);
                }
            }
            receipt
        }

        fn status(&self, provider: &str) -> IntegrationStatus {
            self.status_calls.fetch_add(1, Ordering::SeqCst);
            let state = self.cached(provider);
            let absent = self.status_is_absent.load(Ordering::SeqCst);
            let lease = state.usable().cloned();
            IntegrationStatus {
                connected: !absent && lease.is_some(),
                external_email: lease.as_ref().and_then(|l| l.external_email.clone()),
                products: lease
                    .as_ref()
                    .map(|l| l.claims.products.iter().cloned().collect())
                    .unwrap_or_default(),
                claims: lease.as_ref().map(|l| l.claims.clone()),
                lease_state: state.label().to_owned(),
                lease_expires_at: None,
                connect_url: "http://rc.test/user".to_owned(),
                refusal: match &state {
                    LeaseState::Refused(refusal, _) => Some(refusal.clone()),
                    _ => None,
                },
                // The fixture consults no self document, and says so rather
                // than borrowing the healthy label it has not earned.
                self_document: SelfDocumentOutcome::NotConsulted.label(),
            }
        }

        fn invalidate(&self, provider: &str) {
            self.cache.lock().unwrap().remove(provider);
        }

        fn wake(&self) -> Option<Arc<Notify>> {
            self.notify.lock().unwrap().clone()
        }

        fn halt(&self) {
            self.halted.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{lease, FakeLeaseSource, FIXTURE_TOKEN};
    use super::*;
    use std::sync::atomic::Ordering;

    /// SABOTAGE-MARKER: edge_lease_cache_replaces_and_zeroizes
    ///
    /// Replacing a cached lease must RELEASE the old one, not retain it.
    /// Retention is what would leave a live upstream bearer readable for the
    /// process's lifetime even with `Redacted`'s wipe in place, because the
    /// wipe only runs when the last `Arc` drops.
    ///
    /// Arm: keep the old `Arc` alive in the cache (a `Vec` of history rather
    /// than a replacing `insert`) ⇒ `Arc::strong_count` stays above one and
    /// this reds.
    #[test]
    fn edge_lease_cache_replaces_and_zeroizes() {
        let source = FakeLeaseSource::new();
        let first = Arc::new(lease("user-1", 1_000));
        let watch = Arc::downgrade(&first);
        source.put("google", LeaseState::Cached(Arc::clone(&first)));
        assert_eq!(
            source.cached("google").usable().map(|l| l.lease_id.clone()),
            Some(first.lease_id.clone())
        );

        source.put(
            "google",
            LeaseState::Cached(Arc::new(lease("user-2", 2_000))),
        );
        drop(first);

        assert!(
            watch.upgrade().is_none(),
            "replacing a cached lease must release the previous one so its \
             Redacted material is wiped"
        );
        let current = source.cached("google");
        let current = current.usable().expect("the replacement is cached");
        assert_eq!(current.user_id, "user-2");
        assert_eq!(current.access_token.expose(), FIXTURE_TOKEN);
    }

    /// The refusal codes are a CLOSED set and none of them is a rate limit.
    /// The integration surface answers busy/capacity with a retryable
    /// `integration_lease_refused` and never a 429-shaped code, so a caller
    /// cannot learn to back off on the wrong signal.
    #[test]
    fn refusal_codes_are_snake_case_and_carry_no_rate_limit_for_busy() {
        let busy = IntegrationRefusal::IntegrationLeaseRefused {
            retryable: true,
            state: "cold".to_owned(),
        };
        assert_eq!(busy.code(), "integration_lease_refused");
        assert!(busy.retryable());
        let rendered = serde_json::to_value(&busy).expect("serialize");
        assert_eq!(rendered["code"], "integration_lease_refused");
        assert_eq!(rendered["retryable"], true);
        assert_eq!(rendered["state"], "cold");

        let expired = IntegrationRefusal::IntegrationSessionExpired {
            hint: "throttle-rc login <server>".to_owned(),
        };
        assert_eq!(expired.code(), "integration_session_expired");
        assert!(
            !expired.retryable(),
            "an expired session is a human repair, not a poll"
        );
    }

    /// A lease carries a secret, so it must not be renderable. `Debug` on the
    /// whole struct goes through `Redacted`'s redacting `Debug`.
    #[test]
    fn lease_debug_never_renders_the_access_token() {
        let rendered = format!("{:?}", lease("user-1", 1));
        assert!(
            !rendered.contains(FIXTURE_TOKEN),
            "the lease Debug leaked its access token: {rendered}"
        );
        assert!(rendered.contains("Redacted"));
    }

    /// SABOTAGE-MARKER: edge_dispatch_never_touches_network_on_cold_cache
    ///
    /// The off-path doctrine, made observable. The fixture PANICS if
    /// `refresh_due` is reached, so an implementation that "just mints inline
    /// when the cache is cold" fails loudly instead of quietly adding a
    /// platform round trip to every first tool call.
    ///
    /// Arm: call `source.refresh_due(..)` from the dispatch path ⇒ panic ⇒ red.
    #[test]
    fn edge_dispatch_never_touches_network_on_cold_cache() {
        let source = FakeLeaseSource::new();
        source
            .panic_on_refresh_from_dispatch
            .store(true, Ordering::SeqCst);

        // Exactly what the runtime's pre-capture step does on a cold cache.
        let state = source.cached("google");
        assert!(matches!(state, LeaseState::Cold));
        assert!(state.usable().is_none());
        source.want("google");

        assert_eq!(
            source.refresh_calls.load(Ordering::SeqCst),
            0,
            "the dispatch path must not have minted"
        );
        assert_eq!(
            source.wanted_providers(),
            ["google".to_owned()].into_iter().collect::<BTreeSet<_>>(),
            "it must instead have asked the refresher for one"
        );
    }

    /// SABOTAGE-MARKER: edge_lease_single_flight_on_cold_cache
    ///
    /// Eight concurrent cold refresh passes must produce ONE mint. A fresh
    /// agent launch is exactly this shape: every tool call finds a cold cache
    /// and says `want`, and without the permit each wake would cost the
    /// platform its own refresh grant for one connection.
    ///
    /// It drives [`LeaseRefresher::pass`] directly rather than through the
    /// loop ON PURPOSE. The loop is serial, so going through it would make
    /// this test pass with the permit REMOVED — a gate that cannot go red.
    /// Driving the permitted function concurrently tests the bound itself.
    ///
    /// Arm: delete the `acquire_owned` permit from `pass` ⇒ all eight passes
    /// observe a cold cache before any of them writes ⇒ eight mints ⇒ red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn edge_lease_single_flight_on_cold_cache() {
        let source = FakeLeaseSource::new();
        source.want("google");
        let permits = Arc::new(Semaphore::new(1));
        let shared: Arc<dyn IntegrationLeaseSource> = Arc::clone(&source) as _;

        let mut passes = Vec::new();
        for _ in 0..8 {
            let shared = Arc::clone(&shared);
            let permits = Arc::clone(&permits);
            passes.push(tokio::spawn(async move {
                LeaseRefresher::pass(&shared, &permits).await;
            }));
        }
        for pass in passes {
            pass.await.expect("pass");
        }

        assert!(
            matches!(source.cached("google"), LeaseState::Cached(_)),
            "the lease must be cached after the passes"
        );
        assert_eq!(
            source.mints.load(Ordering::SeqCst),
            1,
            "eight concurrent cold passes must cost ONE mint, not eight"
        );
        assert_eq!(
            source.refresh_calls.load(Ordering::SeqCst),
            8,
            "every pass still RAN — the permit serialises them, it does not \
             drop them, so this is a single-flight assertion and not a \
             vacuous 'only one pass happened' one"
        );
    }

    /// SABOTAGE-MARKER: edge_refresher_warms_wanted_providers_at_start
    ///
    /// The first pass happens at START, not one tick later. `REFRESH_TICK` is
    /// 30 s, so a refresher that waited before its first pass would leave
    /// every agent launch's first half-minute of tool calls refusing cold.
    ///
    /// It uses a source with NO wake handle deliberately. A wake-capable
    /// source hides the defect: `want` leaves a permit on the `Notify`, so
    /// even a wait-first loop returns from `notified()` immediately and warms
    /// anyway. This arm was OBSERVED GREEN under a wake-capable source before
    /// the test was narrowed — the tick-only source is what makes it a
    /// detector rather than a description.
    ///
    /// Arm: move the pass below the `select!` ⇒ the first pass waits a full
    /// `REFRESH_TICK` ⇒ nothing is minted inside the bounded window ⇒ red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn edge_refresher_warms_wanted_providers_at_start() {
        let source = FakeLeaseSource::new();
        source.want("google");
        let started = std::time::Instant::now();
        let shutdown = CancellationToken::new();
        let refresher = LeaseRefresher::spawn(
            Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>,
            shutdown.clone(),
        );

        for _ in 0..100 {
            if source.refresh_calls.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        shutdown.cancel();
        refresher.join(REFRESHER_JOIN_WARN_AFTER).await;

        assert!(
            source.refresh_calls.load(Ordering::SeqCst) > 0,
            "the refresher's FIRST pass must run at start"
        );
        assert!(
            started.elapsed() < REFRESH_TICK,
            "and it must not have waited a full {REFRESH_TICK:?} tick to do it"
        );
        assert!(matches!(source.cached("google"), LeaseState::Cached(_)));
    }

    /// The boot token stops the loop and `join` observes it. An unjoined
    /// refresher would outlive `serve` and keep minting against a platform the
    /// daemon has already stopped talking to.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn edge_refresher_is_cancelled_and_joined_by_shutdown() {
        let source = FakeLeaseSource::with_wake();
        let shutdown = CancellationToken::new();
        let refresher = LeaseRefresher::spawn(
            Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>,
            shutdown.clone(),
        );
        shutdown.cancel();
        // A bounded join: if the loop ignored cancellation this times out
        // rather than hanging the suite forever.
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            refresher.join(REFRESHER_JOIN_WARN_AFTER),
        )
        .await
        .expect("a cancelled refresher must join promptly");
    }

    /// SABOTAGE-MARKER: edge_refresher_halts_an_in_flight_pass_on_shutdown
    ///
    /// The shutdown that matters is the one that lands MID-PASS against a
    /// black-holed platform: the pass is a `spawn_blocking` thread no timeout
    /// can cancel, running one bounded request per step. The instant fixture
    /// above cannot see that; this one's pass would sit "on the wire" for
    /// 60 s unless the refresher tells the source to stop — and the join must
    /// return inside the serve arms' warning envelope, having awaited the
    /// pass rather than detached it.
    ///
    /// Arm: drop the `source.halt()` call from the cancelled arm of
    /// `LeaseRefresher::spawn` ⇒ the join waits the full 60 s pass ⇒ the
    /// bounded wait below expires ⇒ red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn edge_refresher_halts_an_in_flight_pass_on_shutdown() {
        let source = FakeLeaseSource::with_wake();
        source.slow_pass_ms.store(60_000, Ordering::SeqCst);
        let shutdown = CancellationToken::new();
        let refresher = LeaseRefresher::spawn(
            Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>,
            shutdown.clone(),
        );
        // Wait until the first pass is genuinely in flight on its blocking
        // thread, so the cancel lands MID-pass rather than between passes.
        let in_flight = async {
            while source.refresh_calls.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), in_flight)
            .await
            .expect("the warm-up pass starts at spawn");
        shutdown.cancel();
        let started = std::time::Instant::now();
        tokio::time::timeout(
            REFRESHER_JOIN_WARN_AFTER,
            refresher.join(REFRESHER_JOIN_WARN_AFTER),
        )
        .await
        .expect("a pass in flight at shutdown must be halted, and joined inside the envelope");
        assert!(
            source.halted.load(Ordering::SeqCst),
            "the source was told to stop issuing requests"
        );
        assert!(
            started.elapsed() < REFRESHER_JOIN_WARN_AFTER,
            "joined in {:?}",
            started.elapsed()
        );
    }

    /// `LeaseState::usable` IS the admission rule, so it is pinned directly:
    /// only `Cached` and `Refreshing` yield a lease. A `Refreshing` entry is
    /// usable on purpose — the old lease is still valid while its replacement
    /// is in flight, and refusing there would make every refresh a visible
    /// outage.
    #[test]
    fn only_cached_and_refreshing_states_admit_a_dispatch() {
        let held = Arc::new(lease("user-1", 10));
        assert!(LeaseState::Cached(Arc::clone(&held)).usable().is_some());
        assert!(LeaseState::Refreshing(Arc::clone(&held)).usable().is_some());
        assert!(LeaseState::Cold.usable().is_none());
        assert!(LeaseState::Warming.usable().is_none());
        assert!(
            LeaseState::Refused(IntegrationRefusal::IntegrationUnavailable, 0)
                .usable()
                .is_none()
        );

        assert_eq!(LeaseState::Cold.label(), "cold");
        assert_eq!(LeaseState::Warming.label(), "warming");
        assert_eq!(LeaseState::Cached(held).label(), "cached");
    }
}
