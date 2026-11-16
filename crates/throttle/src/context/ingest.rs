//! Daemon-side observation-ingress actor (plan
//! `docs/plans/workspace-session-registry-native-resume.md` §7.2): ONE tokio
//! task owns the [`ContextStore`] write path — the daemon's sole
//! `context.sqlite` writer — serving the bounded observer endpoint and the
//! periodic durable-inbox drain through the same idempotent
//! `observe_native` path.
//!
//! Clock and randomness discipline: this actor IS the daemon edge, so it
//! reads wall time once per message/tick and passes `now_ms` down, and feeds
//! `observe_native` OS randomness; nothing below this module touches either.
//!
//! Backpressure contract: the submission channel is bounded at
//! [`INGEST_CHANNEL_CAP`]. A full channel is a CALLER-VISIBLE refusal
//! (`try_submit` returns `None`) — the client then publishes to the durable
//! inbox itself (plan §7.2 outage path) and this actor picks the record up on
//! a later drain tick. The actor shuts down when every [`IngestHandle`]
//! clone has dropped, running one final bounded drain on the way out.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{mpsc, oneshot};

use crate::context::inbox::{drain, InboxBounds};
use crate::context::observation::{parse_wire, ParsedObservation, WireError};
use crate::context::store::{ContextStore, StoreError, TmuxHintObservation};
use crate::context::types::validate_event_id;
use crate::tmux_topology::{self, TmuxError, PANE_OPT_RESUME_REF, PANE_OPT_SESSION_ULID};

/// Bounded submissions in flight between the endpoint and the actor.
pub const INGEST_CHANNEL_CAP: usize = 256;

/// Inbox drain cadence.
pub const DRAIN_TICK: Duration = Duration::from_secs(2);

/// Records consumed per drain tick, bounding per-tick store work.
pub const DRAIN_MAX_PER_TICK: usize = 256;

/// Drain ticks between periodic tmux reconcile passes (30 × [`DRAIN_TICK`]
/// ≈ 60 s); one extra pass runs at actor startup.
pub const RECONCILE_EVERY_TICKS: u32 = 30;

/// Ceiling on pane rows parsed per socket per reconcile enumeration; more is
/// hostile or corrupt tmux output, and the truncation marks the enumeration
/// incomplete so no generation is ended on it.
const MAX_PANES_PER_SOCKET: usize = 1024;

/// Ceiling on best-effort pane-option repairs per reconcile pass, bounding
/// the projector subprocess count; unrepaired panes wait for the next pass.
const MAX_REPAIRS_PER_PASS: u32 = 32;

/// Durable cumulative observation-gap counter (plan §7.2 rule 5), stored in
/// the context store's `settings` table and surfaced by
/// `doctor`'s `context-observer` check.
pub const SETTING_OBSERVER_GAP_COUNT: &str = "observer_gap_count";

/// Wall instant of the last completed drain tick, stored in `settings`.
pub const SETTING_OBSERVER_LAST_DRAIN_MS: &str = "observer_last_drain_ms";

/// Successful ingest of one observation, serialized camelCase for the
/// `throttle.session-observation-reply` wire shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserveReply {
    pub session_ulid: String,
    pub alias: String,
    /// True iff THIS submission created the session (redeliveries of the same
    /// `eventId` report false while returning the same ulid/alias).
    pub minted: bool,
}

/// Typed ingest refusal returned through the reply oneshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestRefusal {
    /// The wire payload refused ([`parse_wire`]); carries field NAMES at
    /// most, never payload content. A client retrying through the inbox
    /// cannot succeed — this is a caller bug, not backpressure.
    Wire(WireError),
    /// The store refused, reduced to the [`StoreError`] variant label —
    /// message text (which can quote caller input) is deliberately dropped.
    /// Potentially transient, so clients MAY fall back to the inbox.
    Store(&'static str),
}

impl std::fmt::Display for IngestRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wire(e) => write!(f, "{e}"),
            Self::Store(kind) => write!(f, "context store refused: {kind}"),
        }
    }
}

impl std::error::Error for IngestRefusal {}

struct IngestMsg {
    wire_bytes: Vec<u8>,
    reply: oneshot::Sender<Result<ObserveReply, IngestRefusal>>,
}

/// Cloneable submission handle. The actor exits (after one final bounded
/// drain) when the last clone drops.
#[derive(Clone)]
pub struct IngestHandle {
    tx: mpsc::Sender<IngestMsg>,
}

impl std::fmt::Debug for IngestHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IngestHandle").finish_non_exhaustive()
    }
}

impl IngestHandle {
    /// Submit one wire observation without waiting. `None` means the channel
    /// is full (or the actor is gone) — the caller-visible refusal after
    /// which the CLIENT writes the durable inbox itself.
    pub fn try_submit(
        &self,
        wire_bytes: Vec<u8>,
    ) -> Option<oneshot::Receiver<Result<ObserveReply, IngestRefusal>>> {
        let (reply, rx) = oneshot::channel();
        match self.tx.try_send(IngestMsg { wire_bytes, reply }) {
            Ok(()) => Some(rx),
            Err(_) => None,
        }
    }
}

/// Spawn the single-writer ingest actor onto the current tokio runtime with
/// the PRODUCTION tmux wiring (install-id host identity, real socket
/// enumeration, real pane-option projection). `store` must be THE process's
/// context-store write handle — spawning a second actor over the same
/// directory would break the sole-writer discipline the plan assigns to the
/// daemon.
pub fn spawn_ingest(store: ContextStore, inbox_dir: PathBuf, bounds: InboxBounds) -> IngestHandle {
    spawn_ingest_with(store, inbox_dir, bounds, Some(TmuxWiring::production()))
}

/// [`spawn_ingest`] with explicit tmux wiring. `None` runs the actor with no
/// tmux machinery at all — no install-id read, no socket enumeration, no
/// projection — which is what tests use so no test ever touches the real
/// install identity or probes the host's live tmux servers.
pub fn spawn_ingest_with(
    store: ContextStore,
    inbox_dir: PathBuf,
    bounds: InboxBounds,
    tmux: Option<TmuxWiring>,
) -> IngestHandle {
    let (tx, rx) = mpsc::channel(INGEST_CHANNEL_CAP);
    let store = Arc::new(store);
    drop(tokio::spawn(run_ingest(store, inbox_dir, bounds, rx, tmux)));
    IngestHandle { tx }
}

async fn run_ingest(
    store: Arc<ContextStore>,
    inbox_dir: PathBuf,
    bounds: InboxBounds,
    mut rx: mpsc::Receiver<IngestMsg>,
    tmux: Option<TmuxWiring>,
) {
    let mut tmux_rt = activate_tmux(tmux).await;
    let tmux_ctx = tmux_rt.as_ref().map(|rt| rt.ctx.clone());
    // Startup reconcile (plan §7.3): end generations that died while the
    // daemon was down and repair projections before the first drain.
    tmux_rt = reconcile_blocking(&store, tmux_rt).await;
    let mut ticks_since_reconcile: u32 = 0;
    let mut tick = tokio::time::interval(DRAIN_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(IngestMsg { wire_bytes, reply }) => {
                    let store = Arc::clone(&store);
                    let ctx = tmux_ctx.clone();
                    let outcome = tokio::task::spawn_blocking(move || {
                        observe_wire(&store, &wire_bytes, wall_now_ms(), ctx.as_ref())
                    })
                    .await
                    .unwrap_or(Err(IngestRefusal::Store("Panic")));
                    // A dropped receiver (endpoint reply-budget timeout) is
                    // fine: the commit stands and a redelivery is idempotent.
                    let _ = reply.send(outcome);
                }
                None => break,
            },
            _ = tick.tick() => {
                drain_blocking(&store, &inbox_dir, &bounds, tmux_ctx.clone()).await;
                ticks_since_reconcile += 1;
                if ticks_since_reconcile >= RECONCILE_EVERY_TICKS {
                    ticks_since_reconcile = 0;
                    tmux_rt = reconcile_blocking(&store, tmux_rt).await;
                }
            }
        }
    }
    // Every handle dropped (daemon shutdown): one final bounded drain so a
    // just-published inbox record is not stranded until the next start.
    drain_blocking(&store, &inbox_dir, &bounds, tmux_ctx).await;
}

async fn drain_blocking(
    store: &Arc<ContextStore>,
    inbox_dir: &Path,
    bounds: &InboxBounds,
    tmux_ctx: Option<TmuxIngestContext>,
) {
    let store = Arc::clone(store);
    let inbox_dir = inbox_dir.to_owned();
    let bounds = bounds.clone();
    let joined = tokio::task::spawn_blocking(move || {
        run_drain_tick_with_tmux(
            &store,
            &inbox_dir,
            &bounds,
            wall_now_ms(),
            tmux_ctx.as_ref(),
        )
    })
    .await;
    if joined.is_err() {
        tracing::error!("context ingest drain tick panicked");
    }
}

/// The daemon-edge wall clock (clock rule: read here once, passed down).
fn wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Reduce a [`StoreError`] to its variant label — the only store detail an
/// ingest reply or log line may carry (messages can quote caller input).
fn store_refusal_label(error: &StoreError) -> &'static str {
    match error {
        StoreError::NetworkedFilesystem { .. } => "NetworkedFilesystem",
        StoreError::WrongKey => "WrongKey",
        StoreError::KeyNotApplied => "KeyNotApplied",
        StoreError::Custody(_) => "Custody",
        StoreError::Io(_) => "Io",
        StoreError::Sqlite(_) => "Sqlite",
        StoreError::Corrupt(_) => "Corrupt",
        StoreError::InvalidInput(_) => "InvalidInput",
        StoreError::AliasExhausted => "AliasExhausted",
    }
}

/// Parse and commit one wire observation through the store's idempotent
/// `event_id` path. OS randomness is probed first so a broken entropy source
/// is a typed refusal, not a low-entropy identity mint. With a tmux ingest
/// context, a committed observation's tmux hint is recorded as a hint-grade
/// `tmux_observations` row — best-effort, after the identity commit.
fn observe_wire(
    store: &ContextStore,
    wire_bytes: &[u8],
    now_ms: u64,
    tmux: Option<&TmuxIngestContext>,
) -> Result<ObserveReply, IngestRefusal> {
    let parsed = parse_wire(wire_bytes).map_err(IngestRefusal::Wire)?;
    let mut probe = [0u8; 1];
    if getrandom::getrandom(&mut probe).is_err() {
        return Err(IngestRefusal::Store("Randomness"));
    }
    let mut rng = |buf: &mut [u8]| {
        getrandom::getrandom(buf).expect("OS randomness vanished between probe and mint")
    };
    let outcome = store
        .observe_native(&parsed.observation, now_ms, &mut rng)
        .map_err(|e| IngestRefusal::Store(store_refusal_label(&e)))?;
    if let Some(ctx) = tmux {
        record_tmux_hint(store, ctx, &parsed, now_ms);
    }
    Ok(ObserveReply {
        session_ulid: outcome.session_ulid,
        alias: outcome.alias,
        minted: outcome.minted,
    })
}

/// Outcome of one ingest drain tick, distinguishing records the STORE
/// committed from records this layer classified as gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IngestDrainReport {
    /// Records committed through `observe_native` and deleted.
    pub committed: u32,
    /// Records left in place for the next tick (transient store refusals or
    /// I/O; also the beyond-`max_per_tick` tail as a hint).
    pub retry_hint: u32,
    /// Observation gaps this tick: inbox-level poison (bad name, oversize,
    /// stale) plus records whose bytes refuse `parse_wire` or draw a
    /// permanent store refusal. Added durably to `observer_gap_count`.
    pub gaps: u32,
}

/// One drain tick over the durable inbox — the EXACT code the actor runs
/// every [`DRAIN_TICK`], without tmux hint recording (kept for callers and
/// tests that carry no tmux context). The actor itself runs
/// [`run_drain_tick_with_tmux`].
pub fn run_drain_tick(
    store: &ContextStore,
    inbox_dir: &Path,
    bounds: &InboxBounds,
    now_ms: u64,
) -> IngestDrainReport {
    run_drain_tick_with_tmux(store, inbox_dir, bounds, now_ms, None)
}

/// One drain tick over the durable inbox — the EXACT code the actor runs
/// every [`DRAIN_TICK`] (public so tests drive a deterministic tick).
///
/// Consume semantics per record: `parse_wire` failure or a PERMANENT store
/// refusal (`InvalidInput` / `AliasExhausted` / `Corrupt`) is an observation
/// GAP — the record is deleted and counted durably, because replaying it can
/// never succeed. Transient refusals (`Sqlite`, `Io`, and the rest) leave
/// the record for the next tick. The refusal text itself is deliberately
/// dropped, never logged or copied (it may quote record content).
///
/// With a tmux ingest context, each COMMITTED observation that carries a
/// tmux hint additionally records a hint-grade `tmux_observations` row —
/// best-effort and pure-parse only (no tmux subprocess in the drain hot
/// path); a hint failure never affects the record's consume semantics.
pub fn run_drain_tick_with_tmux(
    store: &ContextStore,
    inbox_dir: &Path,
    bounds: &InboxBounds,
    now_ms: u64,
    tmux: Option<&TmuxIngestContext>,
) -> IngestDrainReport {
    let mut report = IngestDrainReport::default();
    let mut parse_gaps: u32 = 0;
    let drained = drain(inbox_dir, bounds, now_ms, DRAIN_MAX_PER_TICK, |_, bytes| {
        match parse_wire(bytes) {
            Err(_) => {
                // Unreplayable: count the gap and let drain delete the file.
                parse_gaps = parse_gaps.saturating_add(1);
                Ok(())
            }
            Ok(parsed) => {
                let mut probe = [0u8; 1];
                if getrandom::getrandom(&mut probe).is_err() {
                    return Err(String::new());
                }
                let mut rng = |buf: &mut [u8]| {
                    getrandom::getrandom(buf)
                        .expect("OS randomness vanished between probe and mint")
                };
                match store.observe_native(&parsed.observation, now_ms, &mut rng) {
                    Ok(_) => {
                        if let Some(ctx) = tmux {
                            record_tmux_hint(store, ctx, &parsed, now_ms);
                        }
                        Ok(())
                    }
                    Err(
                        StoreError::InvalidInput(_)
                        | StoreError::AliasExhausted
                        | StoreError::Corrupt(_),
                    ) => {
                        parse_gaps = parse_gaps.saturating_add(1);
                        Ok(())
                    }
                    Err(_) => Err(String::new()),
                }
            }
        }
    });
    match drained {
        Ok(drain_report) => {
            report.committed = drain_report.consumed.saturating_sub(parse_gaps);
            report.retry_hint = drain_report.remaining_hint;
            report.gaps = drain_report.gap_dropped.saturating_add(parse_gaps);
        }
        Err(error) => {
            // Inbox-level failure (custody/I-O): nothing moved; records are
            // still durable on disk and the next tick retries.
            tracing::warn!(%error, "context observation inbox drain failed");
            return report;
        }
    }
    if report.gaps > 0 {
        if let Err(error) =
            store.add_setting_counter(SETTING_OBSERVER_GAP_COUNT, u64::from(report.gaps))
        {
            tracing::error!(%error, "observer gap counter update failed");
        }
    }
    if let Err(error) = store.put_setting(SETTING_OBSERVER_LAST_DRAIN_MS, &now_ms.to_string()) {
        tracing::warn!(%error, "observer last-drain stamp update failed");
    }
    report
}

// ---------------------------------------------------------------------------
// tmux wiring (plan §7.3): the ingest actor is the daemon path that turns the
// wire's tmux hints into durable `tmux_observations` rows and runs the
// bounded periodic reconcile — stale-generation ending, binding-matched
// session↔pane links, and best-effort pane-option repair. Everything below
// is seam-injected so tests run tmux-server-free and never read the real
// install identity.
// ---------------------------------------------------------------------------

/// Host identity the tmux recording and reconcile paths stamp on every row:
/// resolved ONCE at actor startup (production: throttle-base install id +
/// effective uid), then passed down — never re-read per observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxIngestContext {
    pub host_instance_id: String,
    pub uid: u32,
}

/// One live pane as the reconcile enumeration reports it — full measured
/// coordinates from a real (or injected) per-socket `list-panes` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePane {
    pub socket_path: String,
    pub socket_name: String,
    /// `"<socket_name>:<server_pid>"` — `tmux_topology::server_generation`.
    pub server_generation: String,
    pub session_name: String,
    /// `"%N"`.
    pub pane_id: String,
    /// The pane's `@throttle_session_ulid` user option when set to a valid
    /// session ULID; anything else reads as absent (and is repaired).
    pub session_ulid: Option<String>,
}

/// One reconcile enumeration across every socket of the per-uid tmux dir.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaneEnumeration {
    pub panes: Vec<LivePane>,
    /// False when any socket probe was INCONCLUSIVE (spawn failure, timeout,
    /// malformed or truncated output): the live-generation set is then not
    /// authoritative and the stale-generation pass is skipped. A cleanly
    /// failed invocation (dead socket) is conclusive and does NOT clear this.
    pub complete: bool,
}

/// A pane-option projection seam: `(socket_path, pane_id, options)`,
/// best-effort by the pane-option contract.
pub type PaneProjector<'a> =
    dyn FnMut(&str, &str, &[(String, String)]) -> Result<(), TmuxError> + 'a;

/// [`PaneProjector`] as an actor-owned (`Send`) box.
pub type BoxedPaneProjector =
    Box<dyn FnMut(&str, &str, &[(String, String)]) -> Result<(), TmuxError> + Send>;

/// Injected tmux machinery for one ingest actor. [`TmuxWiring::production`]
/// wires the real install identity, socket enumeration, and pane-option
/// projection; tests inject closures so no tmux server or install state is
/// ever touched.
pub struct TmuxWiring {
    /// Resolve the host identity once at actor startup; `None` disables the
    /// tmux paths for this actor (logged, never fatal).
    pub resolve_context: Box<dyn FnOnce() -> Option<TmuxIngestContext> + Send>,
    /// One bounded live-pane enumeration per reconcile pass.
    pub enumerate: Box<dyn FnMut() -> PaneEnumeration + Send>,
    /// Best-effort pane-option projection: `(socket_path, pane_id, options)`.
    pub project: BoxedPaneProjector,
}

impl std::fmt::Debug for TmuxWiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TmuxWiring").finish_non_exhaustive()
    }
}

impl TmuxWiring {
    /// The production wiring: throttle-base install id + effective uid as the
    /// host identity, the per-uid socket-dir enumeration with the shared
    /// 500 ms per-invocation budget, and `tmux_topology::set_pane_options`
    /// as the projector.
    pub fn production() -> Self {
        Self {
            resolve_context: Box::new(|| match throttle_base::get_or_create_install_id() {
                Ok(id) => Some(TmuxIngestContext {
                    host_instance_id: id,
                    uid: current_uid(),
                }),
                Err(error) => {
                    tracing::error!(%error, "no install identity; tmux ingest wiring disabled");
                    None
                }
            }),
            enumerate: Box::new(enumerate_live_panes),
            project: Box::new(|socket_path, pane_id, opts| {
                let pairs: Vec<(&str, &str)> =
                    opts.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
                tmux_topology::set_pane_options(socket_path, pane_id, &pairs)
            }),
        }
    }
}

/// The activated (context-resolved) tmux machinery the actor loop owns.
struct TmuxRuntime {
    ctx: TmuxIngestContext,
    enumerate: Box<dyn FnMut() -> PaneEnumeration + Send>,
    project: BoxedPaneProjector,
}

/// Resolve the wiring's host context off-thread (production reads the
/// install-id file). A missing context disables the tmux paths for this
/// actor; ingest itself is unaffected.
async fn activate_tmux(wiring: Option<TmuxWiring>) -> Option<TmuxRuntime> {
    let TmuxWiring {
        resolve_context,
        enumerate,
        project,
    } = wiring?;
    let ctx = tokio::task::spawn_blocking(resolve_context)
        .await
        .unwrap_or_else(|_| {
            tracing::error!("tmux context resolution panicked; tmux ingest wiring disabled");
            None
        })?;
    Some(TmuxRuntime {
        ctx,
        enumerate,
        project,
    })
}

/// Run one reconcile pass on the blocking pool, returning the runtime for
/// the next pass (a panicked pass forfeits the wiring rather than looping a
/// poisoned closure).
async fn reconcile_blocking(
    store: &Arc<ContextStore>,
    rt: Option<TmuxRuntime>,
) -> Option<TmuxRuntime> {
    let mut rt = rt?;
    let store = Arc::clone(store);
    let joined = tokio::task::spawn_blocking(move || {
        let ctx = rt.ctx.clone();
        let report = run_tmux_reconcile(
            &store,
            &ctx,
            wall_now_ms(),
            &mut || (rt.enumerate)(),
            &mut |socket, pane, opts| (rt.project)(socket, pane, opts),
        );
        (report, rt)
    })
    .await;
    match joined {
        Ok((report, rt)) => {
            if report != TmuxReconcileReport::default() {
                tracing::debug!(?report, "tmux reconcile pass");
            }
            Some(rt)
        }
        Err(_) => {
            tracing::error!("tmux reconcile pass panicked; tmux wiring disabled for this actor");
            None
        }
    }
}

/// Outcome of one reconcile pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TmuxReconcileReport {
    /// Observations ended by the stale-generation pass.
    pub generations_ended: u32,
    /// NEW session↔binding link rows inserted (replays count zero).
    pub links_recorded: u32,
    /// Panes whose `@throttle_*` options were re-projected.
    pub panes_repaired: u32,
    /// True when the enumeration was incomplete and the stale-generation
    /// pass was skipped: generations are never ended on partial evidence.
    pub end_skipped_incomplete: bool,
}

/// One bounded reconcile pass — the EXACT code the actor runs at startup and
/// every [`RECONCILE_EVERY_TICKS`] drain ticks (public so tests drive it
/// with injected enumeration/projection seams and no tmux server):
///
/// (a) end every still-live generation of this host absent from the
///     enumerated live set — only when the enumeration is COMPLETE;
/// (b) for each live pane whose `@throttle_session_ulid` option names the
///     session the store last observed in that `(generation, pane)` AND
///     whose `(socket, session name)` matches exactly ONE active imported
///     binding (identity rule 6), persist the link — idempotent via the
///     store's derived `link_id`;
/// (c) for live panes with a known latest session but NO valid
///     `@throttle_session_ulid` option, re-project the pane options
///     (best-effort, capped at [`MAX_REPAIRS_PER_PASS`] per pass).
///
/// Bounded by construction: one enumeration, two store reads
/// (`latest_live_tmux_panes`, `active_terminal_bindings`), and no
/// subprocesses beyond the enumeration's per-socket `list-panes` calls plus
/// the capped repair projections.
pub fn run_tmux_reconcile(
    store: &ContextStore,
    ctx: &TmuxIngestContext,
    now_ms: u64,
    enumerate: &mut dyn FnMut() -> PaneEnumeration,
    project: &mut PaneProjector<'_>,
) -> TmuxReconcileReport {
    let mut report = TmuxReconcileReport::default();
    let enumeration = enumerate();

    if enumeration.complete {
        let mut generations: Vec<String> = enumeration
            .panes
            .iter()
            .map(|p| p.server_generation.clone())
            .collect();
        generations.sort();
        generations.dedup();
        match store.end_stale_tmux_generations(&ctx.host_instance_id, &generations, now_ms) {
            Ok(ended) => report.generations_ended = ended,
            Err(error) => tracing::warn!(
                kind = store_refusal_label(&error),
                "stale tmux generation pass refused"
            ),
        }
    } else {
        report.end_skipped_incomplete = true;
    }
    if enumeration.panes.is_empty() {
        return report;
    }

    let latest = match store.latest_live_tmux_panes(&ctx.host_instance_id) {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(
                kind = store_refusal_label(&error),
                "live tmux pane read refused; skipping link/repair pass"
            );
            return report;
        }
    };
    let by_pane: std::collections::HashMap<
        (&str, &str),
        &crate::context::store::LivePaneObservationRow,
    > = latest
        .iter()
        .map(|row| {
            (
                (row.server_generation.as_str(), row.tmux_pane_id.as_str()),
                row,
            )
        })
        .collect();
    let bindings = match store.active_terminal_bindings() {
        Ok(rows) => rows,
        Err(error) => {
            tracing::warn!(
                kind = store_refusal_label(&error),
                "active terminal binding read refused; skipping link/repair pass"
            );
            return report;
        }
    };

    for pane in &enumeration.panes {
        let observed = by_pane
            .get(&(pane.server_generation.as_str(), pane.pane_id.as_str()))
            .copied();
        // Identity rule 6: exactly ONE unambiguous (socket, session) match.
        let mut matched = bindings
            .iter()
            .filter(|b| {
                b.declared_socket_name == pane.socket_name
                    && b.declared_session_name == pane.session_name
            })
            .fuse();
        let binding = match (matched.next(), matched.next()) {
            (Some(one), None) => Some(one),
            (Some(_), Some(_)) => {
                tracing::debug!(
                    "ambiguous (socket, session) terminal-binding match; refusing to link"
                );
                None
            }
            _ => None,
        };
        match pane
            .session_ulid
            .as_deref()
            .filter(|u| validate_event_id(u).is_ok())
        {
            Some(option_ulid) => {
                // (b) link: the pane names a session; anchor on the latest
                // live observation of this exact (generation, pane) and
                // require agreement — a disagreement is stale projection
                // state, repaired by the launcher's next write, never a link.
                let (Some(obs), Some(binding)) = (observed, binding) else {
                    continue;
                };
                if obs.session_ulid.as_deref() != Some(option_ulid) {
                    tracing::debug!(
                        "pane option session disagrees with the latest observation; not linking"
                    );
                    continue;
                }
                match store.link_session_pane(
                    option_ulid,
                    &obs.observation_id,
                    Some(&binding.workspace_key),
                    Some(&binding.binding_id),
                    "reconcile",
                    now_ms,
                ) {
                    Ok(true) => report.links_recorded += 1,
                    Ok(false) => {}
                    Err(error) => tracing::warn!(
                        kind = store_refusal_label(&error),
                        "session-pane link refused"
                    ),
                }
            }
            None => {
                // (c) repair: the option is missing (or invalid); re-project
                // from the store's latest observation of this pane.
                if report.panes_repaired >= MAX_REPAIRS_PER_PASS {
                    continue;
                }
                let Some(obs) = observed else { continue };
                let (Some(ulid), Some(alias)) = (obs.session_ulid.as_deref(), obs.alias.as_deref())
                else {
                    continue;
                };
                let mut opts = vec![
                    (PANE_OPT_SESSION_ULID.to_string(), ulid.to_string()),
                    (PANE_OPT_RESUME_REF.to_string(), alias.to_string()),
                ];
                if let Some(binding) = binding {
                    // Binding coordinates ride along only when they fit the
                    // projector's safe charset — one unsafe value would
                    // refuse the whole batch and sink the ulid repair.
                    if is_safe_option_value(&binding.workspace_key)
                        && is_safe_option_value(&binding.binding_id)
                    {
                        opts.push((
                            tmux_topology::PANE_OPT_WORKSPACE.to_string(),
                            binding.workspace_key.clone(),
                        ));
                        opts.push((
                            tmux_topology::PANE_OPT_TERMINAL_BINDING.to_string(),
                            binding.binding_id.clone(),
                        ));
                    }
                }
                match project(&pane.socket_path, &pane.pane_id, &opts) {
                    Ok(()) => report.panes_repaired += 1,
                    Err(error) => {
                        // Best-effort by the pane-option contract: log, move on.
                        tracing::debug!(%error, "pane option repair failed");
                    }
                }
            }
        }
    }
    report
}

/// Record the tmux hint carried by a COMMITTED observation as a hint-grade
/// `tmux_observations` row. Pure parse only — the `$TMUX` value carries
/// socket path + server pid, so the generation derives without a subprocess.
/// Best-effort: any refusal logs (variant label only) and never affects the
/// already-committed identity row.
fn record_tmux_hint(
    store: &ContextStore,
    ctx: &TmuxIngestContext,
    parsed: &ParsedObservation,
    now_ms: u64,
) {
    let Some(hint) = parsed.tmux.as_ref() else {
        return;
    };
    let (Some(env), Some(pane_id)) = (hint.environment.as_deref(), hint.pane_id.as_deref()) else {
        return; // a half hint cannot place a pane on a server generation
    };
    let Some(env) = parse_hint_env(env) else {
        tracing::debug!("tmux hint environment did not parse; no tmux row recorded");
        return;
    };
    let row = TmuxHintObservation {
        observation_id: parsed.observation.event_id.clone(),
        host_instance_id: ctx.host_instance_id.clone(),
        uid: ctx.uid,
        server_generation: tmux_topology::server_generation(&env.socket_name, env.server_pid),
        socket_name: env.socket_name,
        tmux_session_id: format!("${}", env.session_index),
        tmux_pane_id: pane_id.to_string(),
        socket_path: env.socket_path,
        observed_ms: parsed.observation.observed_ms,
    };
    if let Err(error) = store.record_tmux_hint_observation(&row, now_ms) {
        tracing::warn!(
            kind = store_refusal_label(&error),
            "tmux hint observation record refused"
        );
    }
}

/// The pure `$TMUX` coordinates: `<socket_path>,<server_pid>,<session_id>`.
struct HintEnv {
    socket_path: String,
    socket_name: String,
    server_pid: u32,
    session_index: u32,
}

/// Strict pure parse of a `$TMUX` value, mirroring `tmux_topology`'s
/// environment rules (that parser is private and subprocess-adjacent; this
/// one is pure by contract): `rsplitn` keeps commas inside the socket path,
/// the path must be bounded and absolute, and both numeric fields must
/// parse (`session_index` is tmux's numeric session id — the `$N` digits).
fn parse_hint_env(env: &str) -> Option<HintEnv> {
    let mut rev = env.rsplitn(3, ',');
    let (idx, pid, path) = match (rev.next(), rev.next(), rev.next()) {
        (Some(idx), Some(pid), Some(path)) => (idx, pid, path),
        _ => return None,
    };
    if path.is_empty() || !path.starts_with('/') || path.len() > 256 {
        return None;
    }
    let session_index: u32 = idx.parse().ok()?;
    let server_pid: u32 = pid.parse().ok().filter(|p| *p != 0)?;
    let socket_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())?
        .to_string();
    Some(HintEnv {
        socket_path: path.to_string(),
        socket_name,
        server_pid,
        session_index,
    })
}

/// The effective uid stamped on tmux observation rows (the per-uid socket
/// dir is keyed the same way).
fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: geteuid takes no arguments and cannot fail.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// `%N` pane-id shape check for enumeration output.
fn is_pane_id(value: &str) -> bool {
    let digits = value.strip_prefix('%').unwrap_or("");
    !digits.is_empty() && digits.len() <= 10 && digits.bytes().all(|b| b.is_ascii_digit())
}

/// The projector's safe option-value charset (`tmux_topology`'s rule),
/// checked here so an unsafe ride-along value never sinks a whole batch.
fn is_safe_option_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
        })
}

/// Reconcile-grade per-socket pane format: server pid, pane id, and the
/// session-ulid option are strictly positional; the free-text session name
/// is LAST so `splitn` keeps any interior separator inside it.
const RECONCILE_PANE_FORMAT: &str =
    "#{pid}\t#{pane_id}\t#{@throttle_session_ulid}\t#{session_name}";

/// PRODUCTION enumeration: walk the per-uid tmux socket dir and issue ONE
/// bounded `list-panes -a` per socket (the reconcile's only subprocesses
/// besides repairs). Inconclusive probes — spawn failure, timeout, malformed
/// or truncated output — clear `complete` so no generation is ended on
/// partial evidence; a cleanly failed invocation is a dead socket and stays
/// conclusive.
///
/// Surface boundary (deliberate, matching the monitor's long-standing key):
/// only sockets under `/tmp/tmux-<uid>/` are enumerated. A server on a
/// custom `-S` path outside that dir is invisible here, so its generation
/// ends as stale and re-records live on that session's next observation;
/// liveness probes treat such generations as inconclusive, never a refusal.
fn enumerate_live_panes() -> PaneEnumeration {
    let mut out = PaneEnumeration {
        panes: Vec::new(),
        complete: true,
    };
    let Some(dir) = tmux_topology::tmux_socket_dir() else {
        return out;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return out; // no socket dir at all: conclusively no live server
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(is_socket_file).unwrap_or(false) {
            continue;
        }
        let sock = entry.path();
        let (Some(socket_path), Some(socket_name)) = (
            sock.to_str().map(str::to_owned),
            sock.file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .map(str::to_owned),
        ) else {
            out.complete = false; // unaddressable socket: inconclusive
            continue;
        };
        match run_tmux_bounded(&sock, &["list-panes", "-a", "-F", RECONCILE_PANE_FORMAT]) {
            Ok(stdout) => {
                if !parse_reconcile_panes(&stdout, &socket_path, &socket_name, &mut out.panes) {
                    out.complete = false;
                }
            }
            Err(TmuxError::Failed { .. }) => {} // dead socket: conclusive
            Err(_) => out.complete = false,
        }
    }
    out
}

/// Strict parse of one socket's [`RECONCILE_PANE_FORMAT`] output. Returns
/// false (inconclusive) on any malformed or over-cap line; panes parsed
/// before the refusal are kept — they are real — while the incomplete flag
/// keeps the generation pass honest.
fn parse_reconcile_panes(
    out: &str,
    socket_path: &str,
    socket_name: &str,
    panes: &mut Vec<LivePane>,
) -> bool {
    let mut rows = 0usize;
    for line in out.lines() {
        if line.is_empty() {
            continue;
        }
        rows += 1;
        if rows > MAX_PANES_PER_SOCKET {
            return false;
        }
        let fields: Vec<&str> = line.splitn(4, '\t').collect();
        let [pid, pane_id, ulid_opt, session_name] = fields[..] else {
            return false;
        };
        let Some(pid) = pid.parse::<u32>().ok().filter(|p| *p != 0) else {
            return false;
        };
        if !is_pane_id(pane_id) {
            return false;
        }
        if session_name.is_empty()
            || session_name.len() > 256
            || session_name.chars().any(char::is_control)
        {
            return false;
        }
        // A non-ULID option value reads as absent (and gets repaired); the
        // option is user-editable state, never trusted topology.
        let session_ulid = match ulid_opt {
            "" => None,
            value => validate_event_id(value).ok().map(|()| value.to_string()),
        };
        panes.push(LivePane {
            socket_path: socket_path.to_owned(),
            socket_name: socket_name.to_owned(),
            server_generation: tmux_topology::server_generation(socket_name, pid),
            session_name: session_name.to_owned(),
            pane_id: pane_id.to_owned(),
            session_ulid,
        });
    }
    true
}

#[cfg(unix)]
fn is_socket_file(t: std::fs::FileType) -> bool {
    std::os::unix::fs::FileTypeExt::is_socket(&t)
}

#[cfg(not(unix))]
fn is_socket_file(_t: std::fs::FileType) -> bool {
    false
}

/// Bounded synchronous tmux invocation for the reconcile enumeration —
/// `tmux_topology`'s shell-out discipline verbatim (data-only args, hard
/// 500 ms poll-kill deadline, stdout only after a successful exit, stderr
/// discarded).
///
/// `LC_ALL=C.UTF-8` is pinned for the same measured tmux 3.4 reason as
/// `tmux_topology`'s runner: without a UTF-8 locale (a daemon started from a
/// minimal environment) tmux substitutes `_` for the `\t` separators in
/// [`RECONCILE_PANE_FORMAT`], every socket parses as malformed, and the whole
/// reconcile silently degrades to a permanent `end_skipped_incomplete` pass.
/// Hosts without `C.UTF-8` keep exactly that honest degraded behavior.
fn run_tmux_bounded(socket: &Path, args: &[&str]) -> Result<String, TmuxError> {
    use std::io::Read as _;
    use std::process::Stdio;
    use std::time::Instant;
    let mut child = throttle_base::ordinary_child_command("tmux")
        .env("LC_ALL", "C.UTF-8")
        .arg("-S")
        .arg(socket)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(TmuxError::Spawn)?;
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(TmuxError::Failed {
                        code: status.code(),
                    });
                }
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut out);
                }
                return Ok(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TmuxError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TmuxError::Spawn(e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::inbox::deposit;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const EVT_1: &str = "01arz3ndektsv4rrffq69g5fb0";
    const EVT_2: &str = "01arz3ndektsv4rrffq69g5fb1";

    fn scratch(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "throttle_context_ingest_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create scratch");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod scratch");
        }
        dir
    }

    fn wire(event_id: &str, native_id: &str) -> Vec<u8> {
        serde_json::json!({
            "schema": crate::context::observation::WIRE_SCHEMA,
            "version": 1,
            "eventId": event_id,
            "harness": "claude",
            "nativeSessionId": native_id,
            "eventKind": "startup",
            "origin": "hook",
            "cwd": "/tmp/project",
            "clientVersion": "2.1.232",
            "observedMs": 1_755_200_000_000u64
        })
        .to_string()
        .into_bytes()
    }

    const NATIVE_A: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";

    /// Read one settings value the way production readers do: through a
    /// SEPARATE read-only connection, never the write handle.
    fn read_setting(dir: &Path, key: &str) -> Option<String> {
        let conn = ContextStore::open_read_only(dir).expect("read-only open");
        conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
            row.get(0)
        })
        .ok()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn submit_commits_and_redelivery_is_idempotent() {
        let dir = scratch("submit");
        let store = ContextStore::open(&dir, 1_000).expect("open store");
        let handle = spawn_ingest_with(
            store,
            dir.join("observation-inbox"),
            InboxBounds::default(),
            None,
        );

        let rx = handle.try_submit(wire(EVT_1, NATIVE_A)).expect("submit");
        let first = rx.await.expect("reply").expect("ok");
        assert!(first.minted);

        let rx = handle.try_submit(wire(EVT_1, NATIVE_A)).expect("submit");
        let second = rx.await.expect("reply").expect("ok");
        assert_eq!(second.session_ulid, first.session_ulid);
        assert_eq!(second.alias, first.alias);
        assert!(!second.minted, "redelivery must not mint a second session");

        drop(handle);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wire_refusal_names_the_field_and_persists_nothing() {
        let dir = scratch("refuse");
        let store = ContextStore::open(&dir, 1_000).expect("open store");
        let handle = spawn_ingest_with(
            store,
            dir.join("observation-inbox"),
            InboxBounds::default(),
            None,
        );

        let mut planted: serde_json::Value =
            serde_json::from_slice(&wire(EVT_1, NATIVE_A)).expect("wire json");
        planted["prompt"] = serde_json::json!("SECRET-CONTENT");
        let rx = handle
            .try_submit(planted.to_string().into_bytes())
            .expect("submit");
        match rx.await.expect("reply") {
            Err(IngestRefusal::Wire(WireError::Field(name))) => assert_eq!(name, "prompt"),
            other => panic!("expected a field-named wire refusal, got {other:?}"),
        }
        drop(handle);

        let read = ContextStore::open_read_only(&dir).expect("read-only");
        let sessions: u32 = read
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .expect("count");
        assert_eq!(sessions, 0, "a refused observation persists nothing");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn drain_tick_commits_counts_gaps_and_stamps_settings() {
        let dir = scratch("drain");
        let store = ContextStore::open(&dir, 1_000).expect("open store");
        let inbox = dir.join("observation-inbox");
        let bounds = InboxBounds::default();
        deposit(&inbox, &bounds, EVT_1, &wire(EVT_1, NATIVE_A)).expect("publish good");
        deposit(&inbox, &bounds, EVT_2, b"{\"not\":\"an observation\"}").expect("publish poison");

        let report = run_drain_tick(&store, &inbox, &bounds, 10_000);
        assert_eq!(
            report,
            IngestDrainReport {
                committed: 1,
                retry_hint: 0,
                gaps: 1
            }
        );
        assert_eq!(
            read_setting(&dir, SETTING_OBSERVER_GAP_COUNT),
            Some("1".to_owned())
        );
        assert_eq!(
            read_setting(&dir, SETTING_OBSERVER_LAST_DRAIN_MS),
            Some("10000".to_owned())
        );

        // The tick is idempotent once the queue is empty: no new gaps.
        let report = run_drain_tick(&store, &inbox, &bounds, 12_000);
        assert_eq!(report, IngestDrainReport::default());
        assert_eq!(
            read_setting(&dir, SETTING_OBSERVER_GAP_COUNT),
            Some("1".to_owned())
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_every_handle_stops_the_actor_after_a_final_drain() {
        let dir = scratch("shutdown");
        let store = ContextStore::open(&dir, 1_000).expect("open store");
        let inbox = dir.join("observation-inbox");
        let bounds = InboxBounds::default();
        deposit(&inbox, &bounds, EVT_1, &wire(EVT_1, NATIVE_A)).expect("publish");

        let handle = spawn_ingest_with(store, inbox.clone(), bounds, None);
        let clone = handle.clone();
        drop(handle);
        drop(clone);

        // The final drain must consume the published record without waiting
        // for a 2 s tick.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = std::fs::read_dir(&inbox)
                .map(|entries| entries.count())
                .unwrap_or(0);
            if remaining == 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "final drain never consumed the inbox record"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let read = ContextStore::open_read_only(&dir).expect("read-only");
        let sessions: u32 = read
            .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .expect("count");
        assert_eq!(sessions, 1, "the final drain committed the record");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hint_env_parse_is_pure_strict_and_keeps_path_commas() {
        let env = parse_hint_env("/tmp/tmux-1000/throttle-dev,41213,3").expect("parse");
        assert_eq!(env.socket_path, "/tmp/tmux-1000/throttle-dev");
        assert_eq!(env.socket_name, "throttle-dev");
        assert_eq!(env.server_pid, 41213);
        assert_eq!(env.session_index, 3);
        // rsplitn keeps the numeric fields positional from the right, so a
        // comma inside the socket path never shifts them.
        let env = parse_hint_env("/tmp/tmux-1000/odd,name,99,0").expect("parse");
        assert_eq!(env.socket_name, "odd,name");
        assert_eq!(env.server_pid, 99);
        for bad in [
            "",
            "/tmp/tmux-1000/default",         // no fields
            "/tmp/tmux-1000/default,41213",   // missing session index
            "/tmp/tmux-1000/default,pid,3",   // non-numeric pid
            "/tmp/tmux-1000/default,0,3",     // zero pid
            "/tmp/tmux-1000/default,41213,x", // non-numeric index
            "relative/socket,41213,3",        // relative socket path
            ",41213,3",                       // empty path
        ] {
            assert!(parse_hint_env(bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn reconcile_pane_parse_is_strict_and_treats_non_ulid_options_as_absent() {
        let mut panes = Vec::new();
        let conclusive = parse_reconcile_panes(
            "4242\t%7\t\tagent alpha\n4242\t%8\t01arz3ndektsv4rrffq69g5fav\tmain\n",
            "/tmp/tmux-1000/s",
            "s",
            &mut panes,
        );
        assert!(conclusive);
        assert_eq!(panes.len(), 2);
        assert_eq!(panes[0].server_generation, "s:4242");
        assert_eq!(panes[0].session_name, "agent alpha");
        assert_eq!(panes[0].session_ulid, None);
        assert_eq!(
            panes[1].session_ulid.as_deref(),
            Some("01arz3ndektsv4rrffq69g5fav")
        );

        // A user-mangled option value reads as absent (repair overwrites it).
        let mut panes = Vec::new();
        assert!(parse_reconcile_panes(
            "1\t%1\tgarbage\tmain\n",
            "/tmp/s",
            "s",
            &mut panes
        ));
        assert_eq!(panes[0].session_ulid, None);

        // Malformed rows are INCONCLUSIVE, never silently skipped.
        for bad in [
            "x\t%1\t\tmain\n",       // non-numeric server pid
            "0\t%1\t\tmain\n",       // zero server pid
            "1\tp1\t\tmain\n",       // pane id not %N
            "1\t%1\t\t\n",           // empty session name
            "1\t%1\tmain\n",         // three fields
            "1\t%1\t\ta\tb\u{7}c\n", // control char inside the name
        ] {
            let mut panes = Vec::new();
            assert!(
                !parse_reconcile_panes(bad, "/tmp/s", "s", &mut panes),
                "accepted {bad:?}"
            );
        }
    }
}
