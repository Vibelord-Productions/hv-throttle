//! Application state + every derivation the monitor UI renders.
//!
//! `App::apply` is the single ingestion point: each poller message mutates raw
//! caches (latest snapshots, counter rings, histories), runs transition
//! detection for the events feed, and then recomputes every view struct. The
//! `view()` methods called per frame only clone/borrow precomputed data — no
//! math, no I/O, no locks on the render path.
//!
//! All non-trivial logic lives in free functions so it is unit-testable with
//! synthetic [`client::Fetched`] payloads (see the tests at the bottom).
//!
//! # The Operations dock read model
//!
//! The Operations section of the Lanes cockpit reads two row types from this
//! module: [`PoolCapacityRow`] for each pool and [`AccountRow`] for each
//! account. It never reads [`FleetCapacity`]'s sums: pools are separately
//! routable and are never added together. The dock reads these fields:
//!
//! - Quota per account: `AccountRow::limiting`, an [`AccountWindowLeft`]
//!   naming the reported window with the least quota left, its whole percent
//!   left, its reset in epoch milliseconds, whether it is stale (R2 below),
//!   and, when the source declared them, the window's duration in seconds and
//!   the backend's own label for it (Codex `primary` / `secondary`). A Codex
//!   window that declares 86 400 s is [`BindingWindow::Daily`] and one that
//!   declares 604 800 s is [`BindingWindow::Weekly`], so the dock can say
//!   "daily (24 h)" from the source. `None` is Unknown, never 0% or 100%
//!   left, and an undeclared duration stays `None`, never a constant.
//! - State per account: `AccountRow::availability`, an
//!   [`AccountAvailability`] (Available, Cooling until a known reset,
//!   Unavailable with no known reset, or Failed). Unavailable is the same
//!   predicate the capacity-returns curve counts as
//!   [`CapacityReturnsView::blocked_unknown`].
//! - Subscription per account and per pool: `AccountRow::subscription` and
//!   `PoolCapacityRow::subscription`, both answered by the one rule
//!   [`provider_is_subscription`] (Claude, Codex, Kimi, Muse Code and Z.ai
//!   plans). The paid overflow account is never a subscription account.
//! - Pool window: `PoolCapacityRow::worst_window`, carried by consumers as
//!   [`BindingWindow::id`].
//! - Money per pool: [`PaidLaneView`] with settled, held, budget, ceiling and
//!   effective budget, its [`MoneyPeriod`], and `PaidLaneView::remaining_usd`.
//!   The paid account row's `$y left` is that same `remaining_usd`: the
//!   effective budget (the ceiling can only lower it), minus settled, minus
//!   held, never below 0.
//!
//! Window evidence is the provider's `rate_limit` slot only. A slot the
//! transport omitted (a null utilization) reads Unknown, and an account is
//! available only on the daemon's `available` verdict. This read model is
//! not a persisted schema.
//!
//! ## Rulings (@hypervibe.coordinator, 8 November 2026)
//!
//! - R1, readiness: an account's state comes from the daemon's verdicts
//!   (`available`, `quota_exhausted` with `exhaustion_reset`, and the hard
//!   failures), classified into the states [`AccountAvailability`] defines.
//!   The model never re-derives readiness from utilization thresholds or from
//!   staleness.
//! - R2, staleness is source-declared first: a window whose snapshot carries
//!   `stale: true` is stale at any age, and one carrying `stale: false` is
//!   fresh at any age. Only a window whose source says nothing folds stale by
//!   age: its `rate_limit.updated_ms` (the only stamp on the wire) more than
//!   [`CAPACITY_STALE_AFTER_MS`] behind the clock. Decided, not proposed: the
//!   snapshot reads the flag as `Option<bool>`, so `None` is silence and
//!   `Some(false)` is a declared fresh window. Today only Anthropic windows
//!   declare (`account_usage.five_hour` / `seven_day`). R2 sets
//!   `AccountWindowLeft::stale` and `PoolCapacityRow::stale_age_ms`. It never
//!   changes availability (R1), and it never removes evidence from the fold:
//!   `reported` and `unreported` count evidence present, fresh or stale.
//! - R3, LOW: a pool is LOW at [`CAPACITY_LOW_UTIL`] = 0.90 of its worst
//!   binding window (or with no free account).

use std::collections::{HashMap, VecDeque};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::monitor::client::{
    self, AccountStatus, Fetched, ReqLog, StatusResponse, ThroughputResponse, WireBucket,
    WireSession,
};
use crate::monitor::enrich::{Enricher, Enrichment};
use crate::monitor::util;

// ---------------------------------------------------------------------------
// Small enums
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Cockpit,
    Sessions,
    Accounts,
    Traffic,
    Events,
    /// Fleet-wide 7-day capacity-returns curve: how many subscription
    /// accounts are usable now and when each exhausted window resets.
    Capacity,
    /// Local-v1 API money/slot/start bookings. This feed is deliberately
    /// independent of Fleet availability and remains read-only.
    Reserved,
}

impl Tab {
    pub const COUNT: usize = 7;

    pub fn title(&self) -> &'static str {
        match self {
            Tab::Cockpit => "cockpit",
            Tab::Sessions => "sessions",
            Tab::Accounts => "accounts",
            Tab::Traffic => "traffic",
            Tab::Events => "events",
            Tab::Capacity => "capacity",
            Tab::Reserved => "reserved",
        }
    }

    pub fn index(&self) -> usize {
        match self {
            Tab::Cockpit => 0,
            Tab::Sessions => 1,
            Tab::Accounts => 2,
            Tab::Traffic => 3,
            Tab::Events => 4,
            Tab::Capacity => 5,
            Tab::Reserved => 6,
        }
    }

    /// Clamping constructor: indices past the last tab yield [`Tab::Reserved`].
    pub fn from_index(i: usize) -> Tab {
        match i {
            0 => Tab::Cockpit,
            1 => Tab::Sessions,
            2 => Tab::Accounts,
            3 => Tab::Traffic,
            4 => Tab::Events,
            5 => Tab::Capacity,
            _ => Tab::Reserved,
        }
    }
}

/// Which capacity window the cockpit gauge uses; `w` cycles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapWindow {
    FiveHour,
    SevenDay,
    /// Per-account min of the 5h and 7d sustainable rates — the real limit.
    Binding,
}

impl CapWindow {
    fn next(self) -> CapWindow {
        match self {
            CapWindow::FiveHour => CapWindow::SevenDay,
            CapWindow::SevenDay => CapWindow::Binding,
            CapWindow::Binding => CapWindow::FiveHour,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    Connecting,
    Live,
    Lost { since_ms: u64 },
}

/// Monitor-client transport/schema truth for the authoritative Fleet stream.
/// A successful legacy `/status` poll cannot erase a lost Fleet connection,
/// and a disconnect cannot rewrite last-good Fleet data into a local fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FleetTransportState {
    Connecting,
    Current { received_ms: u64 },
    Disconnected { since_ms: u64 },
    Incompatible { message: String },
}

/// Visible monitor scope. Claude, Codex, Kimi, DeepSeek, Muse Code, and Z.ai
/// remain independently routable pools; Fleet is the authoritative
/// observability projection over all six.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorScope {
    Fleet,
    Claude,
    Codex,
    Kimi,
    DeepSeek,
    MuseCode,
    Zai,
}

impl MonitorScope {
    pub fn label(self) -> &'static str {
        match self {
            MonitorScope::Fleet => "Fleet",
            MonitorScope::Claude => "Claude",
            MonitorScope::Codex => "Codex",
            MonitorScope::Kimi => "Kimi",
            MonitorScope::DeepSeek => "DeepSeek",
            MonitorScope::MuseCode => "Muse Code",
            MonitorScope::Zai => "Z.ai",
        }
    }

    /// The wire pool name this scope selects (`Fleet` reads the Claude pool
    /// panel, as it always has).
    pub fn pool_name(self) -> &'static str {
        match self {
            MonitorScope::Fleet | MonitorScope::Claude => "claude",
            MonitorScope::Codex => "codex",
            MonitorScope::Kimi => "kimi",
            MonitorScope::DeepSeek => "deepseek",
            MonitorScope::MuseCode => "muse-code",
            MonitorScope::Zai => "zai",
        }
    }

    fn next(self) -> Self {
        match self {
            MonitorScope::Fleet => MonitorScope::Claude,
            MonitorScope::Claude => MonitorScope::Codex,
            MonitorScope::Codex => MonitorScope::Kimi,
            MonitorScope::Kimi => MonitorScope::DeepSeek,
            MonitorScope::DeepSeek => MonitorScope::MuseCode,
            MonitorScope::MuseCode => MonitorScope::Zai,
            MonitorScope::Zai => MonitorScope::Fleet,
        }
    }

    pub fn includes_pool(self, pool: &str) -> bool {
        matches!(self, MonitorScope::Fleet)
            || matches!(
                (self, pool),
                (MonitorScope::Claude, "claude")
                    | (MonitorScope::Codex, "codex")
                    | (MonitorScope::Kimi, "kimi")
                    | (MonitorScope::DeepSeek, "deepseek")
                    | (MonitorScope::MuseCode, "muse-code")
                    | (MonitorScope::Zai, "zai")
            )
    }
}

/// Every native pool the monitor can render a column for, in display order.
pub const MONITOR_POOLS: [&str; 6] = ["claude", "codex", "kimi", "deepseek", "muse-code", "zai"];

/// Pools whose Fleet-scope column appears only once the pool has accounts, so
/// an install without them keeps its four-column layout.
const OPTIONAL_FLEET_COLUMNS: [&str; 2] = ["muse-code", "zai"];

/// Whether `pool` gets a per-pool column under `scope`. A pool scope shows
/// exactly its own column; Fleet shows the four historical pools always and
/// Muse Code / Z.ai only when the snapshot carries accounts for them.
pub fn pool_column_visible(
    scope: MonitorScope,
    pool: &str,
    snapshot: &client::FleetMonitorSnapshot,
) -> bool {
    if !scope.includes_pool(pool) {
        return false;
    }
    if scope != MonitorScope::Fleet || !OPTIONAL_FLEET_COLUMNS.contains(&pool) {
        return true;
    }
    snapshot
        .pools
        .get(pool)
        .is_some_and(|pool| !pool.status.accounts.is_empty())
}

/// Traffic-tab history window; `[`/`]`/`t` cycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficWindow {
    W15m,
    H1,
    H6,
    H24,
    D3,
    D7,
}

impl TrafficWindow {
    const ALL: [TrafficWindow; 6] = [
        TrafficWindow::W15m,
        TrafficWindow::H1,
        TrafficWindow::H6,
        TrafficWindow::H24,
        TrafficWindow::D3,
        TrafficWindow::D7,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            TrafficWindow::W15m => "15m",
            TrafficWindow::H1 => "1h",
            TrafficWindow::H6 => "6h",
            TrafficWindow::H24 => "24h",
            TrafficWindow::D3 => "3d",
            TrafficWindow::D7 => "7d",
        }
    }

    pub fn secs(&self) -> u64 {
        match self {
            TrafficWindow::W15m => 900,
            TrafficWindow::H1 => 3_600,
            TrafficWindow::H6 => 21_600,
            TrafficWindow::H24 => 86_400,
            TrafficWindow::D3 => 259_200,
            TrafficWindow::D7 => 604_800,
        }
    }

    fn from_secs(secs: u64) -> Option<TrafficWindow> {
        Self::ALL.iter().copied().find(|w| w.secs() == secs)
    }

    fn next(self) -> TrafficWindow {
        let i = Self::ALL.iter().position(|w| *w == self).unwrap_or(1);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }

    fn prev(self) -> TrafficWindow {
        let i = Self::ALL.iter().position(|w| *w == self).unwrap_or(1);
        Self::ALL[(i + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// What `on_key` asks the event loop to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Quit,
    None,
    /// `r`: clear per-endpoint due times so everything refetches now.
    ForceRefresh,
    /// Pool or traffic window changed — push the new PollerConfig.
    PollerChanged,
}

// ---------------------------------------------------------------------------
// View structs (the exact ui/* surface — see the implementation contract)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct StripView {
    pub version: String,
    pub pool: String,
    pub uptime_ms: u64,
    pub pressure: f64,
    pub pressure_spark: Vec<f64>,
    pub spill_pct: f64,
    pub clock: String,
    pub conn_note: Option<String>,
    /// Active operator overrides (key=value, sorted) — e.g. `speed=fast`,
    /// `effort=xhigh`. Empty when nothing is overridden or on older servers.
    pub overrides: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct PipelineView {
    pub sessions_active: usize,
    pub sessions_by_pool: Vec<(String, usize)>,
    pub degraded: usize,
    pub req_per_min: f64,
    pub parked: usize,
    pub shed_per_min: f64,
    pub timeouts_per_min: f64,
    pub in_flight: usize,
    pub max_in_flight: usize,
    pub subs_pct: f64,
    pub paid_pct: f64,
    pub ovf_in_flight: usize,
    pub ovf_max: usize,
    pub attempts_per_min: f64,
    pub r429_per_min: f64,
    pub r5xx_per_min: f64,
    pub ttfb_p50_ms: u64,
    pub tok_per_min: f64,
    pub tok_in_per_min: f64,
    pub tok_out_per_min: f64,
    /// Total tokens/min per pool, all four classes and both lanes, newest
    /// 5-minute rate. Sorted by pool name so the row order is stable frame to
    /// frame. Empty when only a single pool's throughput is available.
    pub tok_per_min_by_pool: Vec<(String, f64)>,
    pub paid_usd_per_hour: f64,
}

#[derive(Debug, Clone)]
pub struct BudgetRow {
    pub name: &'static str,
    pub consumed: f64,
    pub budget: f64,
    /// e.g. `"2.1% / 5%"` or `"$3.10/$500"`.
    pub display: String,
    /// Remaining budget fraction 0..1 (1 = untouched).
    pub remaining_frac: f64,
    pub burn: f64,
    /// e.g. `"0.9x"` or `"$0.42/h → ~$13/day"`.
    pub burn_display: String,
}

#[derive(Debug, Clone)]
pub struct CapacityView {
    pub window: CapWindow,
    /// Only meaningful when `window == Binding`: which side binds fleet-wide.
    pub binding_is_7d: bool,
    pub theoretical_tok_min: f64,
    pub usable_tok_min: f64,
    pub measured_tok_min: f64,
    pub cooling_count: usize,
    pub cooling_loss_tok_min: f64,
    pub next_recovery_secs: Option<u64>,
    pub headroom_frac: f64,
    pub measured_of_usable_frac: f64,
    /// Always true — capacity is a calibrated model, rendered with `~`.
    pub approx: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PoolCapView {
    pub learned_sum: f64,
    pub learned_avg: f64,
    pub in_flight: usize,
    pub max_in_flight: usize,
    pub free_accounts: usize,
    pub total_accounts: usize,
    pub cooling: usize,
    pub next_recovery_secs: Option<u64>,
    pub exhausted: usize,
}

/// Pool-wide capacity for a single model family (the Fable-5 bar). Counts
/// subscription accounts whose bucket for that family is not cooling.
#[derive(Debug, Clone, Default)]
pub struct ModelPoolCap {
    /// Human label ("Fable 5").
    pub label: String,
    /// Subscription accounts with the family's bucket open right now.
    pub available: usize,
    /// Total subscription accounts (the bar denominator).
    pub total: usize,
    /// Soonest epoch-ms any cooling family bucket reopens.
    pub next_recovery_secs: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct OverflowView {
    pub spill_pct: f64,
    pub spill_spark: Vec<f64>,
    pub streams: usize,
    pub streams_max: usize,
    pub spend_today: f64,
    pub reserved: f64,
    pub budget_left: f64,
    pub budget_left_frac: f64,
    pub warm_start_pct: f64,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub key: String,
    pub display: String,
    pub agent: String,
    pub pool: String,
    pub model: String,
    pub req_count: u64,
    pub tok_per_min: f64,
    pub usd_per_hour: f64,
    pub state: SessionState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Ok,
    /// Red: requested fable/sonnet, served opus (safety-classifier downgrade).
    Down,
    Paid,
    Clf,
    Cooling,
}

#[derive(Debug, Clone, Default)]
pub struct SessionDetail {
    pub title: String,
    pub worktree: Option<String>,
    pub tmux: Option<String>,
    pub last_prompt: Option<String>,
    pub warn: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AccountRow {
    pub glyph: AccountGlyph,
    pub name: String,
    pub model_tag: String,
    /// (learned limit, per-account max).
    pub conc: Option<(f64, f64)>,
    pub rpm: Option<f64>,
    pub r429_spark: Vec<f64>,
    pub in_flight: u32,
    pub tok_per_min: f64,
    pub spend_display: Option<String>,
    /// `"burst→ 3s"` | `"5h reset 44m"`.
    pub cool_note: Option<String>,
    pub quarantine_note: Option<String>,
    pub paid_lane: bool,
    /// Provider-reported five-hour utilization (`rate_limit.utilization_5h`).
    /// `None` means the provider sent no reading: Unknown, never 0. The flat
    /// `AccountStatus::utilization_5h` zero-fills an unreported window on the
    /// wire and is never read here.
    pub util_5h: Option<f64>,
    /// Epoch SECONDS the five-hour window resets (`rate_limit.reset_5h`).
    pub reset_5h: Option<u64>,
    /// Provider-reported seven-day utilization; see [`Self::util_5h`].
    pub util_7d: Option<f64>,
    /// Epoch SECONDS the seven-day window resets (`rate_limit.reset_7d`).
    pub reset_7d: Option<u64>,
    /// The window that limits this account now: the reported window with the
    /// least quota left, chosen by the rule the pool fold uses for its binding
    /// window. `None` when no window reported a utilization: Unknown, never
    /// 0% or 100% left.
    pub limiting: Option<AccountWindowLeft>,
    /// Whether the account can serve now, from the daemon's verdicts only
    /// (classified against the row's own clock).
    pub availability: AccountAvailability,
    /// Whether the account holds a subscription plan:
    /// [`provider_is_subscription`] for its provider, the rule the pool rows
    /// use, and never for the paid overflow account.
    pub subscription: bool,
}

/// The Accounts tab's glyph rule, kept as drawn. The dock's account state is
/// [`AccountAvailability`], which adds the Unavailable state this glyph
/// folds into Cooling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountGlyph {
    Ok,
    Cooling,
    Failed,
    Paid,
}

/// One account's limiting window: the reported window with the highest
/// utilization, so the least quota left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountWindowLeft {
    pub window: BindingWindow,
    /// Whole percent of the window's allowance left, `0..=100`:
    /// `100 - round(utilization * 100)` with the utilization clamped to
    /// `[0, 1]`, so it and the bar's rounded used percent sum to 100. A
    /// reading at or past the limit is 0.
    pub percent_left: u8,
    /// Epoch MILLISECONDS the window resets, when the provider reported a
    /// reset. The wire carries epoch seconds; this converts them once.
    pub reset_ms: Option<u64>,
    /// The window's duration in SECONDS as the source declared it (Codex
    /// `window_minutes` / `limit_window_seconds`, carried on the snapshot as
    /// `rate_limit.window_secs_5h` / `window_secs_7d`). `None` when the
    /// source declared none: Unknown, never a constant such as 18 000.
    pub duration_secs: Option<u64>,
    /// The backend's own label for the window (Codex `primary` /
    /// `secondary`); `None` when the source sent none.
    pub provider_label: Option<ProviderWindowLabel>,
    /// R2: the source's `stale` declaration for this window when it made one,
    /// else whether the account's `rate_limit.updated_ms` trails the row's
    /// clock by more than [`CAPACITY_STALE_AFTER_MS`]. A silent, unstamped
    /// window is not stale. Staleness never changes
    /// [`AccountRow::availability`] (R1).
    pub stale: bool,
}

impl AccountWindowLeft {
    /// From one binding selection and its R2 verdict. A non-finite
    /// utilization is no reading, so it yields `None` rather than a
    /// percentage.
    fn from_binding(reading: WindowReading, stale: bool) -> Option<AccountWindowLeft> {
        if !reading.util.is_finite() {
            return None;
        }
        let used = (reading.util.clamp(0.0, 1.0) * 100.0).round() as u8;
        Some(AccountWindowLeft {
            window: reading.window,
            percent_left: 100u8.saturating_sub(used),
            reset_ms: reading.reset_secs.map(|secs| secs.saturating_mul(1_000)),
            duration_secs: reading.duration_secs,
            provider_label: reading.label,
            stale,
        })
    }
}

/// Whether one account can serve now, read from the daemon's canonical
/// verdicts (`available`, `quota_exhausted` with `exhaustion_reset`, and the
/// hard failures), never from window utilization.
///
/// One predicate, `account_availability`, classifies every account row and
/// every account the capacity-returns curve examines, so the two always
/// agree: Available is counted in [`CapacityReturnsView::available_now`],
/// Cooling in [`CapacityReturnsView::returns`], Unavailable in
/// [`CapacityReturnsView::blocked_unknown`] and Failed in
/// [`CapacityReturnsView::excluded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Rule (coordinator decision on #69, 8 November): `Cooling` requires a
/// known reset time; an account blocked without one is `Unavailable`, which
/// is exactly the returns curve's `blocked_unknown` (a burst cooldown with
/// no retry-after included). If burst cooldowns later carry a retry-after,
/// they move to `Cooling { reset }` in the curve and the rows together.
pub enum AccountAvailability {
    /// The daemon's `available` verdict: usable right now.
    Available,
    /// Out of routing until a known future window reset: `quota_exhausted`
    /// with an `exhaustion_reset` after the clock.
    Cooling {
        /// Epoch SECONDS of the reset, verbatim from `exhaustion_reset`.
        reset_secs: u64,
    },
    /// Not usable now, not hard-failed, and with no known future reset:
    /// exhausted with no reset or an elapsed one, exhausted only in the flat
    /// legacy window fields, or held by a burst cooldown with no exhausted
    /// window. Never folded into Cooling, which needs a known reset, or into
    /// Failed, which needs a hard failure.
    Unavailable,
    /// A hard, operator-gated failure (authentication, billing, disable or a
    /// blocking access state) that never returns on its own.
    Failed,
}

#[derive(Debug, Clone)]
pub struct TrafficView {
    pub window: TrafficWindow,
    pub buckets: Vec<TrafficBucket>,
    pub peak_tok_min: f64,
    pub peak_at_ms: u64,
    pub totals: TrafficTotals,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrafficBucket {
    /// Bucket start, epoch secs, minute aligned.
    pub ts: u64,
    pub sub_tok: u64,
    pub paid_tok: u64,
    /// n429 / attempts within the bucket (0 when no attempts).
    pub r429_rate: f64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TrafficTotals {
    pub tok: u64,
    pub sub_tok: u64,
    pub paid_tok: u64,
    pub paid_usd: f64,
    pub r429_rate: f64,
}

#[derive(Debug, Clone)]
pub struct EventRow {
    pub ts_ms: u64,
    pub level: EventLevel,
    pub scope: String,
    pub msg: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLevel {
    Info,
    Warn,
    Error,
}

// ---------------------------------------------------------------------------
// Capacity cockpit (operator-approved 2026-08-23 contract)
// ---------------------------------------------------------------------------

/// A pool is LOW when it has no free account or its worst binding
/// utilization reaches this fraction (R3: it stays 0.90).
pub const CAPACITY_LOW_UTIL: f64 = 0.90;

/// The age fold of R2: a window whose source does not declare its staleness
/// is stale once its `rate_limit.updated_ms` trails the clock (the
/// snapshot's `generated_ms` for a pool, the row clock for an account) by
/// more than this. A source declaration wins at any age.
pub const CAPACITY_STALE_AFTER_MS: u64 = 10 * 60 * 1_000;

/// Subscription pools bundled into the FLEET line, in the approved row
/// order. DeepSeek is a prepaid api-key lane and stays out of every fleet
/// capacity sum (its spend meter is PLANNED, DS-2). Muse Code and Z.ai are
/// flat-rate subscription plans and join the fleet line.
pub const SUBSCRIPTION_POOLS: [&str; 5] = ["claude", "codex", "kimi", "muse-code", "zai"];

/// The provider label (`Provider`'s display spelling, the wire
/// `accounts[].provider`) of the accounts that hold each native pool's plan.
/// `None` for a pool this monitor does not know.
fn pool_plan_provider(pool: &str) -> Option<&'static str> {
    match pool {
        "claude" => Some("anthropic"),
        "codex" => Some("openai"),
        "kimi" => Some("kimi"),
        "deepseek" => Some("deepseek"),
        "muse-code" => Some("muse-code"),
        "zai" => Some("zai"),
        _ => None,
    }
}

/// THE subscription rule, shared by pool rows and account rows so the two
/// cannot drift: whether accounts of `provider` hold the plan of a
/// [`SUBSCRIPTION_POOLS`] pool. A pool row asks it for the provider of its
/// plan accounts ([`PoolCapacityRow::subscription`]); an account row asks it
/// for its own provider unless it is the paid overflow account
/// ([`AccountRow::subscription`]). API-key providers (`anthropic-api`,
/// `openai-api`, `deepseek` and the rest) are never subscription providers.
pub fn provider_is_subscription(provider: &str) -> bool {
    SUBSCRIPTION_POOLS
        .iter()
        .any(|pool| pool_plan_provider(pool) == Some(provider))
}

/// Which provider window binds a meter: the reported window with the highest
/// use, so the least quota left.
///
/// The monitor snapshot carries window evidence in two `rate_limit` slots,
/// 5h and 7d. A slot names [`FiveHour`](Self::FiveHour) or
/// [`SevenDay`](Self::SevenDay) unless the source declared the window's
/// duration: a declared 86 400 s window is [`Daily`](Self::Daily) and a
/// declared 604 800 s window is [`Weekly`](Self::Weekly), whichever slot the
/// edge placed it in. Today only Codex declares (`window_minutes` /
/// `limit_window_seconds`, on the snapshot as `rate_limit.window_secs_5h` /
/// `window_secs_7d`). [`Requests`](Self::Requests) names a provider window
/// that reaches the edge but not this snapshot, so a consumer has one id for
/// it; it is not selected until the snapshot carries its evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingWindow {
    /// The five-hour window: the `rate_limit` 5h slot when it declares no
    /// daily or weekly duration.
    FiveHour,
    /// The seven-day window: the `rate_limit` 7d slot when it declares no
    /// daily or weekly duration (every Anthropic and Kimi reading).
    SevenDay,
    /// A window that resets daily: a slot declaring 86 400 s, the Codex daily
    /// window (`window_minutes = 1440`). The DeepSeek daily budget shares the
    /// id but is not selected: the DeepSeek pool's whole-pool
    /// `daily_budget_usd` is not on the pool status.
    Daily,
    /// The weekly window: a slot declaring 604 800 s, the Codex weekly window
    /// (`window_minutes = 10080`). A 7d slot that declares no duration stays
    /// [`SevenDay`](Self::SevenDay).
    Weekly,
    /// The Kimi request window (request-denominated `/usages` limits). Not
    /// selected: Kimi's five-hour and weekly request windows reach the
    /// snapshot in the 5h and 7d slots without their unit, and the parser
    /// keeps no other `limits[]` window.
    Requests,
}

impl BindingWindow {
    /// Every window in selection order. On equal use the later window binds,
    /// so 7d outranks 5h, as the pool fold has always ranked them.
    pub const ALL: [BindingWindow; 5] = [
        BindingWindow::FiveHour,
        BindingWindow::SevenDay,
        BindingWindow::Daily,
        BindingWindow::Weekly,
        BindingWindow::Requests,
    ];

    /// The short label the monitor draws.
    pub fn label(self) -> &'static str {
        match self {
            BindingWindow::FiveHour => "5h",
            BindingWindow::SevenDay => "7d",
            BindingWindow::Daily => "1d",
            BindingWindow::Weekly => "1w",
            BindingWindow::Requests => "req",
        }
    }

    /// The stable lowercase id a consumer carries, such as the Lanes capacity
    /// row's `worst_window`. The 5h and 7d ids are the server's
    /// `representative_claim` spellings.
    pub fn id(self) -> &'static str {
        match self {
            BindingWindow::FiveHour => "five_hour",
            BindingWindow::SevenDay => "seven_day",
            BindingWindow::Daily => "daily",
            BindingWindow::Weekly => "weekly",
            BindingWindow::Requests => "requests",
        }
    }
}

/// Seconds in a declared daily window (Codex `window_minutes = 1440`).
const DAILY_WINDOW_SECS: u64 = 24 * 60 * 60;

/// Seconds in a declared weekly window (Codex `window_minutes = 10080`).
const WEEKLY_WINDOW_SECS: u64 = 7 * DAILY_WINDOW_SECS;

/// The backend's own label for a window it reported: the Codex payload's
/// `primary` and `secondary` (headers, stream and usage poll alike). The
/// edge places each in the 5h or 7d slot by its declared duration, so the
/// label says where the backend put the window, never how long it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderWindowLabel {
    Primary,
    Secondary,
}

impl ProviderWindowLabel {
    /// The backend's spelling, as the snapshot carries it.
    pub fn id(self) -> &'static str {
        match self {
            ProviderWindowLabel::Primary => "primary",
            ProviderWindowLabel::Secondary => "secondary",
        }
    }

    /// The label a snapshot carries. An unknown spelling is no label, never
    /// a guess.
    fn from_wire(label: &str) -> Option<ProviderWindowLabel> {
        match label {
            "primary" => Some(ProviderWindowLabel::Primary),
            "secondary" => Some(ProviderWindowLabel::Secondary),
            _ => None,
        }
    }
}

/// The two `rate_limit` slots the snapshot carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateSlot {
    FiveHour,
    SevenDay,
}

/// One reported `rate_limit` slot, as the pool fold and the account rows
/// read it.
#[derive(Debug, Clone, Copy, PartialEq)]
struct WindowReading {
    /// The slot's own window unless the source declared a daily or weekly
    /// duration (see [`BindingWindow`]).
    window: BindingWindow,
    /// The slot that carried the reading: the key of the source's staleness
    /// declaration for it (R2).
    slot: RateSlot,
    util: f64,
    /// Epoch SECONDS the window resets.
    reset_secs: Option<u64>,
    /// The declared duration in seconds; `None` when the source declared
    /// none.
    duration_secs: Option<u64>,
    label: Option<ProviderWindowLabel>,
}

/// One slot's evidence, or `None` for a slot the transport left null (no
/// utilization).
fn slot_reading(rate: &client::RateLimit, slot: RateSlot) -> Option<WindowReading> {
    let (slot_window, util, reset_secs, duration_secs, label) = match slot {
        RateSlot::FiveHour => (
            BindingWindow::FiveHour,
            rate.utilization_5h?,
            rate.reset_5h,
            rate.window_secs_5h,
            rate.window_label_5h.as_deref(),
        ),
        RateSlot::SevenDay => (
            BindingWindow::SevenDay,
            rate.utilization_7d?,
            rate.reset_7d,
            rate.window_secs_7d,
            rate.window_label_7d.as_deref(),
        ),
    };
    // A declared zero is no duration; the edge drops it the same way.
    let duration_secs = duration_secs.filter(|secs| *secs > 0);
    let window = match duration_secs {
        Some(DAILY_WINDOW_SECS) => BindingWindow::Daily,
        Some(WEEKLY_WINDOW_SECS) => BindingWindow::Weekly,
        _ => slot_window,
    };
    Some(WindowReading {
        window,
        slot,
        util,
        reset_secs,
        duration_secs,
        label: label.and_then(ProviderWindowLabel::from_wire),
    })
}

/// One window's provider evidence on an account's `rate_limit`: the reported
/// slot that names `window` (the higher use if both do). `None` for a window
/// no reported slot names, so [`BindingWindow::Requests`] and an undeclared
/// daily or weekly window are never invented here.
fn rate_limit_window(rate: &client::RateLimit, window: BindingWindow) -> Option<WindowReading> {
    [RateSlot::FiveHour, RateSlot::SevenDay]
        .into_iter()
        .filter_map(|slot| slot_reading(rate, slot))
        .filter(|reading| reading.window == window)
        .reduce(|held, next| if next.util >= held.util { next } else { held })
}

/// The binding window of one account's evidence: the highest utilization,
/// with ties going to the window later in [`BindingWindow::ALL`]. The reset,
/// the declared duration and the backend label travel WITH the window that
/// binds. The pool fold and the account rows both select through here, so an
/// account and its pool name the same window.
fn binding_window(rate: &client::RateLimit) -> Option<WindowReading> {
    let mut binding: Option<WindowReading> = None;
    for window in BindingWindow::ALL {
        if let Some(reading) = rate_limit_window(rate, window) {
            if binding.is_none_or(|bound| reading.util >= bound.util) {
                binding = Some(reading);
            }
        }
    }
    binding
}

/// One account's evidence freshness under R2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowFreshness {
    stale: bool,
    /// Milliseconds from the evidence's stamp to the clock, floored at 0.
    age_ms: u64,
}

/// The source's own staleness declaration for the window in `slot`, with
/// that reading's `observed_ms`: today the Anthropic `account_usage`
/// `five_hour` / `seven_day` windows. `None` is silence: no usage object, no
/// window, or a daemon that sends no `stale`.
fn declared_staleness(account: &AccountStatus, slot: RateSlot) -> Option<(bool, u64)> {
    let usage = account.account_usage.as_ref()?;
    let window = match slot {
        RateSlot::FiveHour => usage.five_hour.as_ref(),
        RateSlot::SevenDay => usage.seven_day.as_ref(),
    }?;
    window.stale.map(|stale| (stale, window.observed_ms))
}

/// R2 against `now_ms` (epoch MILLISECONDS). A declaration wins at any age;
/// its age runs from the declared reading's `observed_ms` (the record stamp
/// when that is 0). A silent source folds by age: stale once `updated_ms`
/// trails `now_ms` by more than [`CAPACITY_STALE_AFTER_MS`]. `None` when the
/// source is silent and the record carries no stamp, so nothing is judged.
fn window_freshness(
    declared: Option<(bool, u64)>,
    updated_ms: u64,
    now_ms: u64,
) -> Option<WindowFreshness> {
    match declared {
        Some((stale, observed_ms)) => {
            let stamp = if observed_ms > 0 {
                observed_ms
            } else {
                updated_ms
            };
            Some(WindowFreshness {
                stale,
                age_ms: now_ms.saturating_sub(stamp),
            })
        }
        None => (updated_ms > 0).then(|| {
            let age_ms = now_ms.saturating_sub(updated_ms);
            WindowFreshness {
                stale: age_ms > CAPACITY_STALE_AFTER_MS,
                age_ms,
            }
        }),
    }
}

/// R2 for the evidence the folds read from one account: the declaration for
/// its binding window's slot, else its `rate_limit` record stamp (also when
/// no window reported a utilization).
fn account_evidence_freshness(
    account: &AccountStatus,
    rate: &client::RateLimit,
    binding: Option<&WindowReading>,
    now_ms: u64,
) -> Option<WindowFreshness> {
    let declared = binding.and_then(|reading| declared_staleness(account, reading.slot));
    window_freshness(declared, rate.updated_ms, now_ms)
}

/// Countdown until the binding window's reset. Provider resets are epoch
/// SECONDS on the wire; this is derived against the snapshot's `generated_ms`
/// (epoch MILLISECONDS) exactly once, in [`compute_capacity_cockpit`] — the
/// two units are never compared directly (cooldowns elsewhere are ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryCountdown {
    pub window: BindingWindow,
    pub remaining_ms: u64,
}

/// An operator-actionable plan interruption that replaces the SUB cell with
/// words. Severity order: billing beats reauth beats an edge block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanInterruption {
    BillingSuspended,
    ReauthRequired { count: usize },
    EdgeBlocked { until_ms: u64 },
}

/// Codex provider-owned paid-credit chip (`credits ∞|<balance>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexCreditsChip {
    pub unlimited: bool,
    /// Provider-formatted balance string; `None` when the provider sent none.
    pub balance: Option<String>,
    pub unit: String,
}

/// Kimi prepaid booster wallet chip. Cents plus the provider's currency code
/// — the renderer derives the symbol from the field, never assumes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoosterChip {
    pub balance_cents: Option<i64>,
    pub total_cents: i64,
    pub currency: Option<String>,
}

/// The period a paid lane's money figures cover.
///
/// The snapshot carries no period boundary, so the model names the rule
/// instead of a start time. The server keys `spend_today_usd`,
/// `reserved_today_usd` and the daily budget on one budget day: the UTC
/// calendar day, 00:00 to 24:00 UTC, unless the operator set
/// `pools.<pool>.overflow.budget_reset_offset_secs`, which shifts that one
/// boundary for every pool. The offset is not on the wire, so a consumer says
/// "UTC day" and does not compute a start of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoneyPeriod {
    UtcDay,
}

/// One pool's paid/API overflow lane. Present only when the lane is real:
/// `enabled || account.is_some()` — the kimi/deepseek wire carries a fake
/// disabled default struct that must never render as a $0/$X meter.
#[derive(Debug, Clone, PartialEq)]
pub struct PaidLaneView {
    pub enabled: bool,
    pub account: Option<String>,
    /// Settled dollars today: final spend from receipts (`spend_today_usd`).
    pub settled_usd: f64,
    /// Held dollars today: money reserved on active holds
    /// (`reserved_today_usd`).
    pub held_usd: f64,
    /// Settled + held dollars today (the committed figure the bar fills with).
    pub committed_usd: f64,
    /// The bar denominator: the server's enforced `effective_daily_budget_usd`
    /// when present, else the configured `daily_budget_usd`.
    pub budget_usd: f64,
    /// The operator's emergency ceiling (`emergency_ceiling_usd`). It can only
    /// lower the budget, and `Some(0.0)` turns paid dispatch off. `None` when
    /// unset or on older servers.
    pub ceiling_usd: Option<f64>,
    /// Today's limit, the lower of the budget and the ceiling: the server's
    /// `effective_daily_budget_usd` when it reports one. An older server that
    /// omits it gets the server's own rule applied to the figures it does
    /// send: `min(daily_budget_usd, ceiling)` for a finite, non-negative
    /// ceiling, else `daily_budget_usd`.
    pub effective_budget_usd: f64,
    /// The period every figure above covers.
    pub period: MoneyPeriod,
    /// Highest 50/80/100% threshold already alerted today (0 = none); the
    /// ok/WARN word comes from this, never from color alone.
    pub alert_level_pct: u8,
}

impl PaidLaneView {
    /// What is left of today's limit:
    /// `max(0, effective_budget_usd - settled_usd - held_usd)`. Surfaces show
    /// it as remaining (the vocabulary's settled, held and remaining). It is
    /// never negative, and a non-finite input reads 0.
    pub fn remaining_usd(&self) -> f64 {
        (self.effective_budget_usd - self.settled_usd - self.held_usd).max(0.0)
    }
}

/// One CAPACITY row. Every fold input is per-account provider evidence
/// (`rate_limit: Some`); utilization is NEVER summed across accounts or
/// pools. `worst_util == None` means UNKNOWN and renders as a word, never 0.
#[derive(Debug, Clone, PartialEq)]
pub struct PoolCapacityRow {
    pub pool: String,
    /// False for the deepseek api-key lane (no plan meter, by design). The
    /// rule account rows share: [`provider_is_subscription`] asked for the
    /// provider of the pool's plan accounts.
    pub subscription: bool,
    pub effective_free: usize,
    pub accounts: usize,
    /// Accounts contributing window evidence to the fold.
    pub reported: usize,
    /// Accounts excluded from the fold for lack of provider evidence —
    /// renders `no window evidence yet (n unreported)` when `reported == 0`.
    pub unreported: usize,
    /// Worst account's binding utilization (max of its 5h/7d windows).
    pub worst_util: Option<f64>,
    /// Which window binds on that worst account.
    pub worst_window: Option<BindingWindow>,
    /// Countdown to the worst account's binding-window reset.
    pub recovery: Option<RecoveryCountdown>,
    /// LOW iff `effective_free == 0` or `worst_util >= CAPACITY_LOW_UTIL`.
    pub low: bool,
    /// Accounts with a still-cooling model-family bucket (the server
    /// pre-filters `model_cooldowns` to still-cooling entries) — the claude
    /// `fable-cd n` chip.
    pub model_cooldown_accounts: usize,
    pub codex_credits: Option<CodexCreditsChip>,
    /// Provider-observed parallel sessions vs entitlement, summed over
    /// accounts reporting both figures (session counts are one unit).
    pub kimi_parallel: Option<(u32, u32)>,
    pub booster: Option<BoosterChip>,
    pub interruption: Option<PlanInterruption>,
    /// R2: `Some(age_ms)` when no folded account's window evidence is fresh,
    /// carrying the youngest stale evidence's age. A source declaration
    /// decides first; a silent source is stale once its
    /// `rate_limit.updated_ms` is more than [`CAPACITY_STALE_AFTER_MS`]
    /// behind the snapshot clock. With every source silent this is exactly
    /// the newest `updated_ms` trailing by more than the threshold.
    pub stale_age_ms: Option<u64>,
    pub paid: Option<PaidLaneView>,
}

/// One segment of the FLEET sub strip: width ∝ `accounts`, fill = that
/// pool's own worst binding utilization. No cross-pool blended percentage
/// exists anywhere.
#[derive(Debug, Clone, PartialEq)]
pub struct FleetSegment {
    pub pool: String,
    pub accounts: usize,
    pub worst_util: Option<f64>,
}

/// The FLEET bundle. Dollars and request counts are single units and
/// summable; utilization is not — segments carry each pool's own worst.
/// The Operations dock never reads these sums; it reads [`PoolCapacityRow`]
/// and [`AccountRow`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FleetCapacity {
    /// Σ `effective_free` over subscription pools only.
    pub effective_free: usize,
    /// Σ accounts over subscription pools only.
    pub accounts: usize,
    pub segments: Vec<FleetSegment>,
    /// Σ committed (settled + reserved) dollars over real paid lanes on
    /// subscription pools.
    pub api_committed_usd: f64,
    /// Σ effective budgets over the same lanes.
    pub api_budget_usd: f64,
    /// How many real lanes entered the sums.
    pub api_lanes: usize,
    /// Σ `throughput_1h.totals.paid_reqs` across every pool.
    pub today_paid_reqs: u64,
    /// Σ `throughput_1h.totals.attempts` across every pool.
    pub today_attempts: u64,
}

impl FleetCapacity {
    /// Fraction of today's requests served on the paid/API lane. `None` when
    /// no attempts landed yet — the split is unknown and renders as a word,
    /// never as `0%`.
    pub fn api_share(&self) -> Option<f64> {
        (self.today_attempts > 0).then(|| self.today_paid_reqs as f64 / self.today_attempts as f64)
    }
}

/// The strip token carrier: the worst pool of the LOW set (ties go to the
/// pool recovering LATEST). `None` renders the dim `capacity ok`.
#[derive(Debug, Clone, PartialEq)]
pub struct LowStrip {
    pub pool: String,
    pub window: Option<BindingWindow>,
    pub worst_util: Option<f64>,
}

/// The CAPACITY panel, folded from one authoritative Fleet snapshot.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CapacityCockpitView {
    /// Approved row order: claude, codex, kimi, then deepseek (then any
    /// future pool, name-ordered).
    pub pools: Vec<PoolCapacityRow>,
    pub fleet: FleetCapacity,
    pub low: Option<LowStrip>,
}

/// Fold the authoritative Fleet snapshot into the CAPACITY cockpit panel.
///
/// Evidence discipline: only `rate_limit: Some(..)` carrying at least one
/// utilization window enters the fold. The flat `AccountStatus`
/// `utilization_*`/`reset_*` fields zero-fill on the wire and are
/// compatibility residue, not evidence — reading them would manufacture a
/// green 0% bar for an account the provider never reported (the
/// fixtures-more-capable-than-reality defect class).
pub fn compute_capacity_cockpit(fleet: &client::FleetMonitorSnapshot) -> CapacityCockpitView {
    let generated_ms = fleet.generated_ms;
    let mut ordered: Vec<&str> = SUBSCRIPTION_POOLS
        .iter()
        .copied()
        .filter(|name| fleet.pools.contains_key(*name))
        .collect();
    for name in fleet.pools.keys() {
        if !ordered.contains(&name.as_str()) {
            ordered.push(name);
        }
    }
    let pools: Vec<PoolCapacityRow> = ordered
        .into_iter()
        .map(|name| fold_capacity_pool(name, &fleet.pools[name], generated_ms))
        .collect();

    let mut fleet_cap = FleetCapacity::default();
    for row in &pools {
        if !SUBSCRIPTION_POOLS.contains(&row.pool.as_str()) {
            // The deepseek api-key lane never enters fleet capacity sums
            // until its DS-2 spend meter exists.
            continue;
        }
        fleet_cap.effective_free += row.effective_free;
        fleet_cap.accounts += row.accounts;
        fleet_cap.segments.push(FleetSegment {
            pool: row.pool.clone(),
            accounts: row.accounts,
            worst_util: row.worst_util,
        });
        if let Some(paid) = &row.paid {
            fleet_cap.api_committed_usd += paid.committed_usd;
            fleet_cap.api_budget_usd += paid.budget_usd;
            fleet_cap.api_lanes += 1;
        }
    }
    for pool in fleet.pools.values() {
        // Requests are one unit — summable across every pool.
        fleet_cap.today_paid_reqs = fleet_cap
            .today_paid_reqs
            .saturating_add(pool.throughput_1h.totals.paid_reqs);
        fleet_cap.today_attempts = fleet_cap
            .today_attempts
            .saturating_add(pool.throughput_1h.totals.attempts);
    }

    let low = select_low_strip(&pools);
    CapacityCockpitView {
        pools,
        fleet: fleet_cap,
        low,
    }
}

/// One currently-exhausted subscription account scheduled to return: the
/// absolute epoch-SECONDS reset of its binding window, its pool, and a compact
/// display label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReturnEvent {
    /// Epoch SECONDS the account's binding window resets, taken verbatim from
    /// the canonical `exhaustion_reset`. Absolute — the UI subtracts the
    /// snapshot clock to render a countdown.
    pub reset_secs: u64,
    pub pool: String,
    pub label: String,
}

/// The forward-looking capacity-returns curve, folded from one authoritative
/// Fleet snapshot: how many subscription accounts are usable right now and when
/// each currently-exhausted window resets.
///
/// Evidence discipline mirrors [`compute_capacity_cockpit`]: the fold reads
/// only the canonical `available` / `quota_exhausted` / `exhaustion_reset`
/// verdicts, never the zero-filling `utilization_*`/`reset_*` residue, so a
/// window the provider never reported can never manufacture a phantom return
/// (the fixtures-more-capable-than-reality defect class). Only the subscription
/// pools have weekly windows, so the paid/API lanes never enter the curve.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapacityReturnsView {
    /// The snapshot clock (epoch MILLISECONDS) every countdown is measured
    /// against — the same clock `compute_capacity_cockpit` uses.
    pub generated_ms: u64,
    /// Subscription accounts usable right now: the curve's baseline at t=0.
    pub available_now: u32,
    /// Currently-exhausted accounts with a known future reset, ascending by
    /// `reset_secs`. Each is a +1 step up in usable capacity at its reset.
    pub returns: Vec<ReturnEvent>,
    /// Unavailable, not hard-failed, and with no known future reset (exhausted
    /// with no reported reset, or briefly cooling) — unusable now with no
    /// scheduled return to draw.
    pub blocked_unknown: u32,
    /// Hard-failed accounts (auth/billing/disabled) needing operator action;
    /// they never auto-return, so they sit outside the curve entirely.
    pub excluded: u32,
    /// Every subscription account examined =
    /// `available_now + returns.len() + blocked_unknown + excluded`.
    pub total: u32,
}

impl CapacityReturnsView {
    /// The ceiling the curve climbs to once every scheduled window has reset:
    /// the baseline plus one seat per return event.
    pub fn plateau(&self) -> u32 {
        self.available_now.saturating_add(self.returns.len() as u32)
    }

    /// Milliseconds from the snapshot clock until `reset_secs`, floored at 0.
    pub fn remaining_ms(&self, reset_secs: u64) -> u64 {
        reset_secs
            .saturating_mul(1_000)
            .saturating_sub(self.generated_ms)
    }

    /// The span the curve covers: the furthest scheduled return. `None` when
    /// nothing is scheduled to return (the curve is flat at the baseline).
    pub fn horizon_ms(&self) -> Option<u64> {
        self.returns
            .iter()
            .map(|event| self.remaining_ms(event.reset_secs))
            .max()
    }
}

/// Strip a leading `"{pool}-"` / `"{pool}_"` prefix from an account name for a
/// compact returns-list label; falls back to the raw name, then `"account"`.
fn account_return_label(pool: &str, name: &str) -> String {
    for sep in ['-', '_', '/'] {
        let prefix = format!("{pool}{sep}");
        if let Some(rest) = name.strip_prefix(&prefix) {
            if !rest.is_empty() {
                return rest.to_owned();
            }
        }
    }
    if name.is_empty() {
        "account".to_owned()
    } else {
        name.to_owned()
    }
}

/// A hard, operator-gated failure that never auto-returns within the curve's
/// horizon: authentication, billing, disable, or a blocking access state. Reads
/// the canonical verdicts (`status` string plus `plan_health`), never the
/// utilization residue.
fn account_hard_failed(account: &client::AccountStatus) -> bool {
    use crate::plan_health::PlanHealth;
    account.auth_failed
        || account.disabled
        || account.access_blocked
        || matches!(
            account.status.as_str(),
            "reauth_required"
                | "disabled"
                | "billing_past_due"
                | "billing_inactive"
                | "organization_blocked"
                | "unhealthy"
        )
        || matches!(
            account.plan_health,
            Some(PlanHealth::BillingSuspended { .. }) | Some(PlanHealth::ReauthRequired)
        )
}

/// The one availability predicate (see [`AccountAvailability`]): the account
/// rows and the capacity-returns curve both classify through here. `now_secs`
/// is epoch SECONDS; a reset at or before it is no known future reset.
fn account_availability(account: &client::AccountStatus, now_secs: u64) -> AccountAvailability {
    if account_hard_failed(account) {
        return AccountAvailability::Failed;
    }
    if account.available {
        // The daemon's authoritative "usable right now" verdict wins over any
        // stale reset left from an earlier window.
        return AccountAvailability::Available;
    }
    // Not usable now and not hard-failed: is there a canonical future reset
    // to schedule? `exhaustion_reset` is only meaningful while
    // `quota_exhausted` holds.
    match account
        .exhaustion_reset
        .filter(|_| account.quota_exhausted)
        .filter(|&reset| reset > now_secs)
    {
        Some(reset_secs) => AccountAvailability::Cooling { reset_secs },
        None => AccountAvailability::Unavailable,
    }
}

/// Fold the authoritative Fleet snapshot into the forward-looking
/// capacity-returns curve. A pure function of the snapshot, mirroring
/// [`compute_capacity_cockpit`]'s evidence discipline: classification and the
/// countdown clock both come from `fleet.generated_ms`, never wall-clock time.
pub fn compute_capacity_returns(fleet: &client::FleetMonitorSnapshot) -> CapacityReturnsView {
    let generated_ms = fleet.generated_ms;
    let now_secs = generated_ms / 1_000;

    let mut view = CapacityReturnsView {
        generated_ms,
        ..CapacityReturnsView::default()
    };

    // Only the subscription pools reset on a weekly window; the deepseek
    // api-key lane is dollar-metered and never returns on a clock.
    for pool_name in SUBSCRIPTION_POOLS {
        let Some(pool) = fleet.pools.get(pool_name) else {
            continue;
        };
        let status = &pool.status;
        // The paid/API overflow lane lives inside a subscription pool's status
        // but is metered by dollars, not a weekly reset — skip it by name.
        let overflow_account = status.overflow.as_ref().and_then(|o| o.account.as_deref());
        for account in &status.accounts {
            if !account.name.is_empty() && Some(account.name.as_str()) == overflow_account {
                continue;
            }
            view.total += 1;
            // The account rows classify through the same predicate, so each
            // count below is exactly the rows in that state.
            match account_availability(account, now_secs) {
                AccountAvailability::Failed => view.excluded += 1,
                AccountAvailability::Available => view.available_now += 1,
                AccountAvailability::Cooling { reset_secs } => view.returns.push(ReturnEvent {
                    reset_secs,
                    pool: pool_name.to_owned(),
                    label: account_return_label(pool_name, &account.name),
                }),
                AccountAvailability::Unavailable => view.blocked_unknown += 1,
            }
        }
    }

    view.returns.sort_by(|a, b| {
        a.reset_secs
            .cmp(&b.reset_secs)
            .then_with(|| a.pool.cmp(&b.pool))
            .then_with(|| a.label.cmp(&b.label))
    });
    view
}

/// Per-pool fold: binding window per evidenced account, pool worst, recovery
/// countdown, chips, interruptions, staleness, and the gated paid lane.
fn fold_capacity_pool(
    name: &str,
    pool: &client::FleetPoolSnapshot,
    generated_ms: u64,
) -> PoolCapacityRow {
    use crate::plan_health::PlanHealth;

    let status = &pool.status;
    let accounts = status.accounts.len();
    let mut reported = 0usize;
    // (binding util, binding window, that window's reset in epoch SECONDS)
    let mut worst: Option<(f64, BindingWindow, Option<u64>)> = None;
    // R2 over the folded evidence: whether any account's evidence is fresh,
    // and the age of the youngest stale evidence.
    let mut any_fresh = false;
    let mut youngest_stale_ms: Option<u64> = None;
    let mut model_cooldown_accounts = 0usize;
    let mut codex_credits: Option<CodexCreditsChip> = None;
    let mut kimi_parallel: Option<(u32, u32)> = None;
    let mut booster: Option<BoosterChip> = None;
    let mut billing = false;
    let mut reauth = 0usize;
    let mut edge_until: Option<u64> = None;

    for account in &status.accounts {
        if !account.model_cooldowns.is_empty() {
            model_cooldown_accounts += 1;
        }
        match &account.plan_health {
            Some(PlanHealth::BillingSuspended { .. }) => billing = true,
            Some(PlanHealth::ReauthRequired) => reauth += 1,
            Some(PlanHealth::EdgeBlocked { until_ms }) => {
                edge_until = Some(edge_until.map_or(*until_ms, |t| t.max(*until_ms)));
            }
            _ => {}
        }
        if codex_credits.is_none() {
            if let Some(credits) = account
                .codex_resources
                .as_ref()
                .and_then(|r| r.paid_credits.as_ref())
            {
                codex_credits = Some(CodexCreditsChip {
                    unlimited: credits.unlimited,
                    balance: credits.balance.clone(),
                    unit: credits.unit.clone(),
                });
            }
        }
        // Only `rate_limit: Some` is provider window evidence.
        let Some(rate) = account.rate_limit.as_ref() else {
            continue;
        };
        let binding = binding_window(rate);
        match account_evidence_freshness(account, rate, binding.as_ref(), generated_ms) {
            Some(WindowFreshness { stale: false, .. }) => any_fresh = true,
            Some(WindowFreshness {
                stale: true,
                age_ms,
            }) => {
                youngest_stale_ms = Some(youngest_stale_ms.map_or(age_ms, |age| age.min(age_ms)));
            }
            None => {}
        }
        if let (Some(in_flight), Some(limit)) = (rate.parallel_in_flight, rate.parallel_limit) {
            // Session counts are one unit — summable over reporting accounts.
            let (acc_in, acc_limit) = kimi_parallel.unwrap_or((0, 0));
            kimi_parallel = Some((
                acc_in.saturating_add(in_flight),
                acc_limit.saturating_add(limit),
            ));
        }
        if booster.is_none() {
            if let Some(wallet) = rate.booster_wallet.as_ref() {
                booster = Some(BoosterChip {
                    balance_cents: wallet.balance_cents,
                    total_cents: wallet.total_cents,
                    currency: wallet.currency.clone(),
                });
            }
        }
        // Binding = the tighter of the account's reported windows; the reset
        // travels WITH the window that binds.
        let Some(reading) = binding else {
            continue;
        };
        reported += 1;
        if worst.as_ref().is_none_or(|(w, _, _)| reading.util > *w) {
            worst = Some((reading.util, reading.window, reading.reset_secs));
        }
    }

    let (worst_util, worst_window, recovery) = match worst {
        Some((util, window, reset_secs)) => {
            // Provider resets are epoch SECONDS; the snapshot clock is epoch
            // MILLISECONDS. Convert exactly once, here.
            let recovery = reset_secs.map(|secs| RecoveryCountdown {
                window,
                remaining_ms: secs.saturating_mul(1_000).saturating_sub(generated_ms),
            });
            (Some(util), Some(window), recovery)
        }
        None => (None, None, None),
    };

    let interruption = if billing {
        Some(PlanInterruption::BillingSuspended)
    } else if reauth > 0 {
        Some(PlanInterruption::ReauthRequired { count: reauth })
    } else {
        edge_until.map(|until_ms| PlanInterruption::EdgeBlocked { until_ms })
    };

    // R2: stale when no folded account's evidence is fresh, aged by the
    // youngest stale evidence.
    let stale_age_ms = if any_fresh { None } else { youngest_stale_ms };

    let low =
        status.effective_free == 0 || worst_util.is_some_and(|util| util >= CAPACITY_LOW_UTIL);

    PoolCapacityRow {
        pool: name.to_owned(),
        subscription: pool_plan_provider(name).is_some_and(provider_is_subscription),
        effective_free: status.effective_free,
        accounts,
        reported,
        unreported: accounts.saturating_sub(reported),
        worst_util,
        worst_window,
        recovery,
        low,
        model_cooldown_accounts,
        codex_credits,
        kimi_parallel,
        booster,
        interruption,
        stale_age_ms,
        paid: capacity_paid_lane(status),
    }
}

/// The gated paid-lane view. The kimi/deepseek wire serves a fake disabled
/// default `Overflow` struct — only a lane that is enabled or actually names
/// an account is real; everything else is absence, not a $0 meter.
fn capacity_paid_lane(status: &StatusResponse) -> Option<PaidLaneView> {
    let o = status.overflow.as_ref()?;
    if !o.enabled && o.account.is_none() {
        return None;
    }
    // The server's figure wins. An older server that omits it gets the
    // server's own rule (`ApiOverflowConfig::effective_daily_budget_usd`)
    // applied to the figures it does send.
    let effective_budget_usd = match (o.effective_daily_budget_usd, o.emergency_ceiling_usd) {
        (Some(effective), _) => effective,
        (None, Some(ceiling)) if ceiling.is_finite() && ceiling >= 0.0 => {
            ceiling.min(o.daily_budget_usd)
        }
        (None, _) => o.daily_budget_usd,
    };
    Some(PaidLaneView {
        enabled: o.enabled,
        account: o.account.clone(),
        settled_usd: o.spend_today_usd,
        held_usd: o.reserved_today_usd,
        committed_usd: o.spend_today_usd + o.reserved_today_usd,
        budget_usd: o.effective_daily_budget_usd.unwrap_or(o.daily_budget_usd),
        ceiling_usd: o.emergency_ceiling_usd,
        effective_budget_usd,
        period: MoneyPeriod::UtcDay,
        alert_level_pct: o.budget_alert_level_pct,
    })
}

/// Worst pool of the LOW set carries the strip token; a tie on binding
/// utilization goes to the pool recovering LATEST.
fn select_low_strip(pools: &[PoolCapacityRow]) -> Option<LowStrip> {
    let mut carrier: Option<&PoolCapacityRow> = None;
    for row in pools.iter().filter(|row| row.low) {
        match carrier {
            None => carrier = Some(row),
            Some(current) if low_strip_outranks(row, current) => carrier = Some(row),
            Some(_) => {}
        }
    }
    carrier.map(|row| LowStrip {
        pool: row.pool.clone(),
        window: row.worst_window,
        worst_util: row.worst_util,
    })
}

/// Strict "worse than": higher binding utilization first (a measured pool
/// outranks a no-evidence one); equal utilization → the later recovery wins.
fn low_strip_outranks(candidate: &PoolCapacityRow, current: &PoolCapacityRow) -> bool {
    let by_util = match (candidate.worst_util, current.worst_util) {
        (Some(a), Some(b)) => a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal),
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (None, None) => std::cmp::Ordering::Equal,
    };
    match by_util {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            candidate.recovery.map(|r| r.remaining_ms) > current.recovery.map(|r| r.remaining_ms)
        }
    }
}

// ---------------------------------------------------------------------------
// Internal state
// ---------------------------------------------------------------------------

/// One sample of the monotonic pressure counters, timestamped monitor-side.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct CounterSample {
    t_ms: u64,
    attempts: u64,
    n429: u64,
    rejected: u64,
    timeouts: u64,
}

impl CounterSample {
    fn from_status(s: &StatusResponse, t_ms: u64) -> CounterSample {
        CounterSample {
            t_ms,
            attempts: s.pressure.upstream_attempts_total,
            n429: s.pressure.upstream_429_total,
            rejected: s.pressure.queue_rejected_total,
            timeouts: s.pressure.queue_timeout_total,
        }
    }

    /// Any counter going backwards means the server restarted.
    fn decreased_vs(&self, prev: &CounterSample) -> bool {
        self.attempts < prev.attempts
            || self.n429 < prev.n429
            || self.rejected < prev.rejected
            || self.timeouts < prev.timeouts
    }
}

/// The slice of the previous /status snapshot needed for event detection.
#[derive(Debug, Clone, Default)]
struct PrevStatus {
    /// account name -> (cooling, auth_failed, provider-access-blocked).
    accounts: HashMap<String, (bool, bool, bool)>,
    phase: String,
    spill_fraction: f64,
}

impl PrevStatus {
    fn from_status(s: &StatusResponse) -> PrevStatus {
        PrevStatus {
            accounts: s
                .accounts
                .iter()
                .map(|a| {
                    (
                        a.name.clone(),
                        (
                            a.status == "cooling" || account_exhausted(a),
                            a.auth_failed,
                            a.access_blocked,
                        ),
                    )
                })
                .collect(),
            phase: s.pressure.phase.clone(),
            spill_fraction: s.pressure.spill_fraction,
        }
    }
}

/// Keep counter samples for up to 1h — the queue-timeout budget window.
const COUNTER_RING_MS: u64 = 3_600_000;
/// Sparkline history depth (samples ≈ seconds at the 1s status cadence).
const SPARK_LEN: usize = 30;
const EVENTS_CAP: usize = 500;
/// Budget-crossing thresholds for the paid daily budget.
const BUDGET_STEPS: [f64; 3] = [0.5, 0.8, 0.95];

/// Display-only server-minus-monitor wall-clock offset. Compute the complete
/// `u64 - u64` domain in `i128`, then saturate only where the monitor's cached
/// display offset is represented as `i64`. This value never schedules work or
/// authorizes a serve-side decision.
fn throughput_clock_skew_ms(server_now_ms: u64, monitor_now_ms: u64) -> i64 {
    let exact = i128::from(server_now_ms) - i128::from(monitor_now_ms);
    let saturated = exact.clamp(i128::from(i64::MIN), i128::from(i64::MAX));
    i64::try_from(saturated).expect("throughput clock skew is clamped to i64")
}

/// Reconstruct the server-anchored display clock without signed overflow.
/// Negative epochs saturate to zero and values beyond the wire clock's `u64`
/// range saturate to `u64::MAX`; the result is presentation/bucket-selection
/// state only, never deadline or admission authority.
fn throughput_server_now_ms(monitor_now_ms: u64, skew_ms: i64) -> u64 {
    let exact = i128::from(monitor_now_ms) + i128::from(skew_ms);
    let saturated = exact.clamp(0, i128::from(u64::MAX));
    u64::try_from(saturated).expect("throughput display clock is clamped to u64")
}

pub struct App {
    pub tab: Tab,
    pub cap_window: CapWindow,
    pub scope: MonitorScope,
    /// Selected provider pool used by legacy test paths and scoped mutations.
    pub pool: String,
    pub conn: ConnState,
    /// Latest raw /status snapshot (the UI reads accounts etc. through views).
    pub status: Option<client::StatusResponse>,
    pub sessions_sel: usize,
    pub sessions_expanded: bool,
    pub accounts_scroll: usize,
    pub events_scroll: usize,
    pub reserved_scroll: usize,
    pub sessions_scroll: usize,
    pub traffic_window: TrafficWindow,
    pub show_help: bool,
    /// Transcript/tmux enrichment is disabled when monitoring a remote base.
    pub remote: bool,
    /// Team filter from `throttle monitor --team <slug>`: account-keyed
    /// cockpit views (pool cap, account rows, capacity) are restricted to
    /// accounts whose `/status` entry carries this `team_id`. Daemon-level
    /// views (pipeline, overflow money, sessions, traffic) are NOT filtered —
    /// they are not per-account data and splitting them per team would be
    /// reconstruction, not measurement (strategy doc §3.5 stage 1).
    pub team_filter: Option<String>,

    // -- raw caches -------------------------------------------------------
    now_ms: u64,
    fleet: Option<client::FleetMonitorSnapshot>,
    fleet_transport: FleetTransportState,
    reserved_capacity: Option<client::ReservedCapacitySnapshot>,
    reserved_conn: ConnState,
    reserved_error: Option<String>,
    reserved_received_ms: Option<u64>,
    /// When the last COMPLETE Fleet snapshot was received (DEF-552 staleness
    /// input, mirroring `reserved_received_ms`): the shadow-health banner ages
    /// against this so a stalled poller renders STALE CACHE instead of posing
    /// as a live daemon verdict.
    fleet_received_ms: Option<u64>,
    ready: Option<client::ReadyResponse>,
    /// Always-fresh 1h throughput (error budgets, pipeline, capacity).
    thr_1h: Option<ThroughputResponse>,
    /// Traffic-tab window throughput when it differs from 1h.
    thr_tab: Option<ThroughputResponse>,
    /// server_now - monitor_now (ms), learned from /throughput's now_ms.
    /// Buckets are stamped with the server clock; anchoring bucket-minute
    /// math to it keeps rates correct under monitor↔server clock skew.
    thr_skew_ms: i64,
    sessions_wire: Option<client::SessionsResponse>,
    /// Latest session counts sampled from every NON-selected pool (pool name,
    /// active sessions) — feeds the cockpit's per-pool session split.
    sessions_other: Vec<(String, usize)>,
    /// False after /sessions answered non-2xx (old server) → fall back to
    /// grouping `recent_requests` monitor-side.
    sessions_supported: bool,

    // -- histories / rings --------------------------------------------------
    counter_ring: VecDeque<CounterSample>,
    pressure_hist: VecDeque<f64>,
    spill_hist: VecDeque<f64>,
    acct_429_hist: HashMap<String, VecDeque<f64>>,

    // -- event detection ----------------------------------------------------
    prev_status: Option<PrevStatus>,
    prev_downgrades: HashMap<String, u64>,
    /// (newest bucket ts, client_errors in that bucket) — see
    /// [`count_new_client_errors`].
    client_err_mark: Option<(u64, u64)>,
    budget_crossed: [bool; BUDGET_STEPS.len()],
    /// Newest first; capped at [`EVENTS_CAP`].
    events_ring: Vec<EventRow>,

    // -- enrichment ----------------------------------------------------------
    /// Worker-thread handle: filesystem/tmux enrichment must never run on the
    /// UI thread (a hung mount or busy tmux server would freeze input/render).
    enrich: Option<EnrichHandle>,
    /// Latest enrichment results received from the worker, by session key.
    enrich_cache: HashMap<String, Enrichment>,

    // -- precomputed views (rebuilt in apply / on_key) -----------------------
    strip_v: StripView,
    pipeline_v: Option<PipelineView>,
    budgets_v: Vec<BudgetRow>,
    capacity_v: Option<CapacityView>,
    /// The operator-approved CAPACITY cockpit panel (2026-08-23 contract),
    /// folded from the authoritative Fleet snapshot.
    capacity_cockpit_v: Option<CapacityCockpitView>,
    /// Precomputed forward-looking capacity-returns curve, folded from the same
    /// authoritative Fleet snapshot.
    capacity_returns_v: Option<CapacityReturnsView>,
    pool_cap_v: Option<PoolCapView>,
    fable_cap_v: Option<ModelPoolCap>,
    overflow_v: Option<OverflowView>,
    session_rows_v: Vec<SessionRow>,
    session_details_v: Vec<SessionDetail>,
    account_rows_v: Vec<AccountRow>,
    traffic_v: Option<TrafficView>,
}

/// Channel pair to the enrichment worker thread. The UI thread sends the
/// current session key list; the worker (which owns the [`Enricher`] and all
/// of its blocking filesystem + `tmux` subprocess work) sends back completed
/// [`Enrichment`] maps. Dropping the handle (App drop) disconnects the
/// request channel and the worker exits.
struct EnrichHandle {
    tx: std::sync::mpsc::Sender<Vec<(String, String)>>,
    rx: std::sync::mpsc::Receiver<HashMap<String, Enrichment>>,
}

/// Cache key shared between the App-side result cache and the worker.
fn enrich_key(trace: &str, session_id: &str) -> String {
    format!("{trace}\u{1f}{session_id}")
}

/// Spawn the enrichment worker thread. Requests are coalesced (only the
/// newest key list is served) so a slow lookup can never queue up a backlog.
fn spawn_enrich_worker() -> EnrichHandle {
    let (req_tx, req_rx) = std::sync::mpsc::channel::<Vec<(String, String)>>();
    let (res_tx, res_rx) = std::sync::mpsc::channel::<HashMap<String, Enrichment>>();
    let _ = std::thread::Builder::new()
        .name("monitor-enrich".to_owned())
        .spawn(move || {
            let mut enricher = Enricher::new(true);
            while let Ok(mut keys) = req_rx.recv() {
                // Coalesce: only the newest request matters.
                while let Ok(newer) = req_rx.try_recv() {
                    keys = newer;
                }
                enricher.refresh_tmux();
                let mut out = HashMap::with_capacity(keys.len());
                for (trace, session_id) in &keys {
                    out.insert(
                        enrich_key(trace, session_id),
                        enricher.lookup(trace, session_id),
                    );
                }
                enricher.evict_stale();
                if res_tx.send(out).is_err() {
                    break; // App gone
                }
            }
        });
    EnrichHandle {
        tx: req_tx,
        rx: res_rx,
    }
}

/// True when `base_url` points at a non-local host (remote monitor →
/// transcript/tmux enrichment would read the wrong machine's files).
fn is_remote_base(base_url: &str) -> bool {
    let rest = base_url
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let host = rest
        .split(['/', '?'])
        .next()
        .unwrap_or("")
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or_else(|| rest.split(['/', '?']).next().unwrap_or(""));
    let host = host.trim_start_matches('[').trim_end_matches(']');
    !(host.is_empty()
        || host == "localhost"
        || host == "127.0.0.1"
        || host == "0.0.0.0"
        || host == "::1")
}

impl App {
    pub fn new(base_url: &str) -> Self {
        let remote = is_remote_base(base_url);
        App {
            tab: Tab::Cockpit,
            cap_window: CapWindow::Binding,
            scope: MonitorScope::Fleet,
            pool: "claude".to_owned(),
            conn: ConnState::Connecting,
            status: None,
            sessions_sel: 0,
            sessions_expanded: false,
            accounts_scroll: 0,
            events_scroll: 0,
            reserved_scroll: 0,
            sessions_scroll: 0,
            traffic_window: TrafficWindow::H1,
            show_help: false,
            remote,
            team_filter: None,
            now_ms: util::now_ms_pub(),
            fleet: None,
            fleet_transport: FleetTransportState::Connecting,
            reserved_capacity: None,
            reserved_conn: ConnState::Connecting,
            reserved_error: None,
            reserved_received_ms: None,
            fleet_received_ms: None,
            ready: None,
            thr_1h: None,
            thr_tab: None,
            thr_skew_ms: 0,
            sessions_wire: None,
            sessions_other: Vec::new(),
            sessions_supported: true,
            counter_ring: VecDeque::new(),
            pressure_hist: VecDeque::new(),
            spill_hist: VecDeque::new(),
            acct_429_hist: HashMap::new(),
            prev_status: None,
            prev_downgrades: HashMap::new(),
            client_err_mark: None,
            budget_crossed: [false; BUDGET_STEPS.len()],
            events_ring: Vec::new(),
            enrich: (!remote).then(spawn_enrich_worker),
            enrich_cache: HashMap::new(),
            strip_v: StripView::default(),
            pipeline_v: None,
            budgets_v: Vec::new(),
            capacity_v: None,
            capacity_cockpit_v: None,
            capacity_returns_v: None,
            pool_cap_v: None,
            fable_cap_v: None,
            overflow_v: None,
            session_rows_v: Vec::new(),
            session_details_v: Vec::new(),
            account_rows_v: Vec::new(),
            traffic_v: None,
        }
    }

    pub fn set_scope(&mut self, scope: MonitorScope) {
        self.scope = scope;
        self.pool = scope.pool_name().to_owned();
        self.load_scope_from_fleet();
        if self.fleet.is_none() {
            self.recompute_views();
        }
    }

    pub fn set_team_filter(&mut self, team: Option<String>) {
        self.team_filter = team;
        self.recompute_views();
    }

    /// The /status snapshot restricted to the team filter's accounts, when a
    /// filter is active. Returns a cloned response so the raw snapshot (which
    /// sessions, traffic, and event detection still read fleet-wide) is never
    /// mutated. Account-keyed cockpit views derive from this; everything else
    /// keeps the unfiltered snapshot.
    fn team_scoped_status(&self) -> Option<client::StatusResponse> {
        match (&self.status, &self.team_filter) {
            (Some(s), Some(team)) => {
                let mut filtered = s.clone();
                filtered
                    .accounts
                    .retain(|a| a.team_id.as_deref() == Some(team.as_str()));
                Some(filtered)
            }
            _ => self.status.clone(),
        }
    }

    /// Test-only constructor: a remote base so enrichment (fs/tmux) never runs.
    #[cfg(test)]
    pub fn new_for_test() -> Self {
        App::new("http://10.99.99.99:8484")
    }

    /// Test-only key helper: dispatch a bare character key press.
    #[cfg(test)]
    pub fn handle_key(&mut self, c: char) -> Action {
        self.on_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE))
    }

    // -----------------------------------------------------------------------
    // Key handling
    // -----------------------------------------------------------------------

    pub fn on_key(&mut self, key: KeyEvent) -> Action {
        // Ctrl-C always quits, regardless of overlay state.
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
        {
            return Action::Quit;
        }
        // With the help overlay open, any dismissal key just closes it.
        if self.show_help {
            match key.code {
                KeyCode::Char('q') => return Action::Quit,
                _ => {
                    self.show_help = false;
                    return Action::None;
                }
            }
        }
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => Action::Quit,
            KeyCode::Char('?') => {
                self.show_help = true;
                Action::None
            }
            KeyCode::Char(c @ '1'..='7') => {
                self.tab = Tab::from_index(c as usize - '1' as usize);
                Action::None
            }
            KeyCode::Tab => {
                self.tab = self.cycle_tab(1);
                Action::None
            }
            KeyCode::BackTab => {
                self.tab = self.cycle_tab(Tab::COUNT - 1);
                Action::None
            }
            KeyCode::Char('r') => Action::ForceRefresh,
            KeyCode::Char('w') => {
                self.cap_window = self.cap_window.next();
                if self.fleet.is_none() {
                    self.recompute_views();
                }
                Action::None
            }
            KeyCode::Char('p') => {
                self.scope = self.scope.next();
                self.pool = self.scope.pool_name().to_owned();
                self.load_scope_from_fleet();
                Action::PollerChanged
            }
            KeyCode::Char(']') | KeyCode::Char('t') => {
                self.traffic_window = self.traffic_window.next();
                self.thr_tab = None;
                self.recompute_views();
                Action::PollerChanged
            }
            KeyCode::Char('[') => {
                self.traffic_window = self.traffic_window.prev();
                self.thr_tab = None;
                self.recompute_views();
                Action::PollerChanged
            }
            KeyCode::Char('j') | KeyCode::Down => {
                self.scroll(1);
                Action::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.scroll(-1);
                Action::None
            }
            KeyCode::Enter => {
                if self.tab == Tab::Sessions {
                    self.sessions_expanded = !self.sessions_expanded;
                }
                Action::None
            }
            _ => Action::None,
        }
    }

    fn scroll(&mut self, delta: isize) {
        fn step(v: usize, delta: isize, max: usize) -> usize {
            if delta > 0 {
                (v + 1).min(max)
            } else {
                v.saturating_sub(1)
            }
        }
        match self.tab {
            Tab::Sessions => {
                let max = self.session_rows_v.len().saturating_sub(1);
                self.sessions_sel = step(self.sessions_sel, delta, max);
                // Keep the offset trailing the selection so it stays visible
                // even without knowing the viewport height.
                if self.sessions_sel < self.sessions_scroll {
                    self.sessions_scroll = self.sessions_sel;
                }
            }
            Tab::Accounts => {
                let max = super::ui::accounts_scroll_limit(self);
                self.accounts_scroll = step(self.accounts_scroll, delta, max);
            }
            Tab::Events => {
                let max = self.events_ring.len().saturating_sub(1);
                self.events_scroll = step(self.events_scroll, delta, max);
            }
            Tab::Reserved => {
                let max = self
                    .reserved_capacity
                    .as_ref()
                    .map(|snapshot| snapshot.bookings.len().saturating_sub(1))
                    .unwrap_or(0);
                self.reserved_scroll = step(self.reserved_scroll, delta, max);
            }
            Tab::Cockpit | Tab::Traffic | Tab::Capacity => {}
        }
    }

    // -----------------------------------------------------------------------
    // Ingestion — ALL state mutation and derivation happens here
    // -----------------------------------------------------------------------

    /// Next tab in cycle order, stepping `delta` (1 forward or
    /// `Tab::COUNT - 1` backward).
    fn cycle_tab(&self, delta: usize) -> Tab {
        Tab::from_index((self.tab.index() + delta) % Tab::COUNT)
    }

    pub fn apply(&mut self, msg: Fetched, now_ms: u64) {
        self.now_ms = now_ms;
        let authoritative_snapshot = matches!(
            &msg,
            Fetched::FleetSnapshot(_) | Fetched::IncompatibleDaemon { .. }
        );
        match msg {
            Fetched::FleetSnapshot(snapshot) => {
                if snapshot.schema != "throttle.fleet.v1"
                    || snapshot.version != 1
                    || !snapshot.pools.contains_key("claude")
                    || !snapshot.pools.contains_key("codex")
                {
                    self.conn = ConnState::Live;
                    self.fleet_transport = FleetTransportState::Incompatible {
                        message: "daemon returned an incomplete Fleet snapshot; upgrade throttle"
                            .to_owned(),
                    };
                } else {
                    self.conn = ConnState::Live;
                    self.fleet_received_ms = Some(now_ms);
                    self.fleet_transport = FleetTransportState::Current {
                        received_ms: now_ms,
                    };
                    let new_events = snapshot
                        .events
                        .iter()
                        .map(|event| EventRow {
                            ts_ms: event.at_ms,
                            level: match event.level.as_str() {
                                "error" => EventLevel::Error,
                                "warn" => EventLevel::Warn,
                                _ => EventLevel::Info,
                            },
                            scope: if event.pool.is_empty() {
                                "fleet".to_owned()
                            } else {
                                event.pool.clone()
                            },
                            msg: format!("{} · {} · {}", event.kind, event.lane, event.message),
                        })
                        .collect::<Vec<_>>();
                    self.fleet = Some(*snapshot);
                    for event in new_events.into_iter().rev() {
                        self.push_event(event);
                    }
                    self.load_scope_from_fleet();
                }
            }
            Fetched::ReservedSnapshot(snapshot) => {
                self.reserved_conn = ConnState::Live;
                if let Some(message) = client::reserved_snapshot_incompatibility(&snapshot) {
                    self.reserved_error = Some(format!(
                        "Throttle daemon is incompatible with Reserved monitor: {message}"
                    ));
                } else {
                    self.reserved_scroll = self
                        .reserved_scroll
                        .min(snapshot.bookings.len().saturating_sub(1));
                    self.reserved_capacity = Some(*snapshot);
                    self.reserved_received_ms = Some(now_ms);
                    self.reserved_error = None;
                }
            }
            Fetched::ReservedIncompatible { status, message } => {
                // The server answered, but its body cannot be authoritative for
                // this client. Keep any last-good projection visible and make
                // its cached status explicit; never turn absent fields into
                // zero-valued reserved capacity.
                self.reserved_conn = ConnState::Live;
                self.reserved_error = Some(match status {
                    Some(status) => format!(
                        "Throttle daemon is incompatible with Reserved monitor (HTTP {status}): {message}"
                    ),
                    None => format!(
                        "Throttle daemon is incompatible with Reserved monitor: {message}"
                    ),
                });
            }
            Fetched::IncompatibleDaemon { status, message } => {
                self.conn = ConnState::Live;
                let message = match status {
                    Some(status) => format!(
                        "Throttle daemon is incompatible with Fleet monitor (HTTP {status}): {message}"
                    ),
                    None => format!("Throttle daemon is incompatible with Fleet monitor: {message}"),
                };
                self.fleet_transport = FleetTransportState::Incompatible { message };
            }
            Fetched::Status(s) => {
                // Late responses for the previously-selected pool are dropped.
                if !s.pool.is_empty() && s.pool != self.pool {
                    return;
                }
                self.conn = ConnState::Live;
                self.ingest_status(*s, now_ms);
            }
            Fetched::Sessions(s) => {
                if !s.pool.is_empty() && s.pool != self.pool {
                    // The poller also samples non-selected pools so the
                    // cockpit can show the per-pool session split.
                    let count = s.sessions.len();
                    if let Some((_, existing)) = self
                        .sessions_other
                        .iter_mut()
                        .find(|(pool, _)| *pool == s.pool)
                    {
                        *existing = count;
                    } else {
                        self.sessions_other.push((s.pool.clone(), count));
                        self.sessions_other
                            .sort_by(|left, right| left.0.cmp(&right.0));
                    }
                } else {
                    self.conn = ConnState::Live;
                    self.sessions_supported = true;
                    self.sessions_wire = Some(s);
                    self.rebuild_session_rows(now_ms);
                }
            }
            Fetched::Throughput(t) => {
                if !t.pool.is_empty() && t.pool != self.pool {
                    return;
                }
                self.conn = ConnState::Live;
                self.ingest_throughput(t, now_ms);
            }
            Fetched::Ready(r) => {
                self.conn = ConnState::Live;
                self.ready = Some(r);
            }
            Fetched::Error { endpoint, connect } => {
                if endpoint == client::Endpoint::ReservedSnapshot {
                    if connect {
                        if !matches!(self.reserved_conn, ConnState::Lost { .. }) {
                            self.reserved_conn = ConnState::Lost { since_ms: now_ms };
                        }
                        self.reserved_error =
                            Some("reserved-capacity snapshot connection lost".to_owned());
                    } else {
                        // The daemon answered, so distinguish an endpoint or
                        // schema failure from a network disconnection. A last
                        // good projection remains visible but is marked stale.
                        self.reserved_conn = ConnState::Live;
                        self.reserved_error =
                            Some("reserved-capacity snapshot request failed".to_owned());
                    }
                } else if endpoint == client::Endpoint::FleetSnapshot {
                    if connect {
                        let since_ms = match &self.fleet_transport {
                            FleetTransportState::Disconnected { since_ms } => *since_ms,
                            _ => now_ms,
                        };
                        self.fleet_transport = FleetTransportState::Disconnected { since_ms };
                        if !matches!(self.conn, ConnState::Lost { .. }) {
                            self.conn = ConnState::Lost { since_ms: now_ms };
                        }
                    } else {
                        self.conn = ConnState::Live;
                        self.fleet_transport = FleetTransportState::Incompatible {
                            message: "Fleet snapshot request failed; last-good data retained"
                                .to_owned(),
                        };
                    }
                } else if connect {
                    // Keep the original outage start across repeated errors.
                    if !matches!(self.conn, ConnState::Lost { .. }) {
                        self.conn = ConnState::Lost { since_ms: now_ms };
                    }
                } else {
                    // The server answered (e.g. 404 on an older build) — the
                    // connection itself is fine.
                    self.conn = ConnState::Live;
                    if endpoint == client::Endpoint::Sessions {
                        self.sessions_supported = false;
                        self.rebuild_session_rows(now_ms);
                    }
                }
            }
        }
        if !authoritative_snapshot {
            self.recompute_views();
        }
    }

    fn load_scope_from_fleet(&mut self) {
        let Some(fleet) = self.fleet.as_ref() else {
            return;
        };
        let selected = self.scope.pool_name();
        let Some(pool) = fleet.pools.get(selected) else {
            return;
        };
        self.strip_v = StripView {
            version: pool.status.version.clone(),
            pool: self.scope.label().to_owned(),
            uptime_ms: self.now_ms.saturating_sub(pool.status.started_ms),
            clock: util::fmt_clock(self.now_ms),
            conn_note: None,
            overrides: sorted_overrides(&pool.status.overrides),
            ..Default::default()
        };
        self.status = Some(pool.status.clone());
        self.sessions_wire = Some(client::SessionsResponse {
            pool: pool.pool.clone(),
            now_ms: pool.sessions.now_ms,
            sessions: pool.sessions.sessions.clone(),
        });
        self.sessions_other = fleet
            .pools
            .iter()
            .filter(|(name, _)| name.as_str() != selected)
            .map(|(name, value)| (name.clone(), value.sessions.sessions.len()))
            .collect();
        self.thr_1h = Some(pool.throughput_1h.clone());
        self.thr_tab = pool.throughput.clone();
        self.rebuild_fleet_session_rows();
        self.recompute_views();
    }

    fn rebuild_fleet_session_rows(&mut self) {
        let Some(fleet) = self.fleet.as_ref() else {
            return;
        };
        let mut wire = Vec::new();
        for (pool_name, pool) in &fleet.pools {
            if !self.scope.includes_pool(pool_name) {
                continue;
            }
            for session in &pool.sessions.sessions {
                wire.push((pool_name.clone(), session.clone()));
            }
        }
        wire.sort_by(|a, b| {
            b.1.tok_per_min
                .partial_cmp(&a.1.tok_per_min)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        self.session_rows_v = wire
            .iter()
            .map(|(pool, session)| SessionRow {
                key: session.key.clone(),
                display: session_display(&session.trace, &session.session_id),
                agent: agent_display(&session.agent_id, &session.trace),
                pool: pool.clone(),
                model: short_model(&session.model),
                req_count: session.req_count,
                tok_per_min: session.tok_per_min,
                usd_per_hour: session.usd_per_hour,
                state: session_state(
                    session.downgraded_5m,
                    false,
                    session.paid_count,
                    session.classifier_count,
                    session.req_count,
                ),
            })
            .collect();
        self.session_details_v = wire
            .iter()
            .map(|(pool, session)| SessionDetail {
                title: format!(
                    "{} · {} · whole-pool fair scheduling",
                    session_display(&session.trace, &session.session_id),
                    pool
                ),
                warn: (session.downgraded_5m > 0).then(|| {
                    format!(
                        "{} downgraded requests in the last 5m",
                        session.downgraded_5m
                    )
                }),
                ..Default::default()
            })
            .collect();
        self.sessions_sel = self
            .sessions_sel
            .min(self.session_rows_v.len().saturating_sub(1));
    }

    fn ingest_status(&mut self, s: StatusResponse, now_ms: u64) {
        // Counter ring with server-restart guard: any decrease resets the
        // baseline so rates never go negative / absurd after a restart.
        let sample = CounterSample::from_status(&s, now_ms);
        if let Some(last) = self.counter_ring.back() {
            if sample.decreased_vs(last) {
                self.counter_ring.clear();
            }
        }
        self.counter_ring.push_back(sample);
        while let Some(front) = self.counter_ring.front() {
            if front.t_ms + COUNTER_RING_MS < now_ms {
                self.counter_ring.pop_front();
            } else {
                break;
            }
        }

        push_capped(&mut self.pressure_hist, s.pressure.pressure, SPARK_LEN);
        push_capped(
            &mut self.spill_hist,
            s.pressure.spill_fraction * 100.0,
            SPARK_LEN,
        );
        for a in &s.accounts {
            if let Some(adm) = &a.admission {
                let ring = self.acct_429_hist.entry(a.name.clone()).or_default();
                push_capped(ring, adm.recent_429, SPARK_LEN);
            }
        }

        let evs = self
            .prev_status
            .as_ref()
            .map(|prev| detect_status_events(prev, &s, now_ms))
            .unwrap_or_default();
        for e in evs {
            self.push_event(e);
        }

        // Paid-budget threshold crossings (50/80/95%). Admission binds on the
        // committed amount (settled spend + in-flight holds), but the event
        // names both components so a temporary reservation is never presented
        // as already-billed spend. Flags reset when the committed fraction
        // falls back below a threshold (settlement/refund or daily reset).
        if let Some(o) = &s.overflow {
            if o.daily_budget_usd > 0.0 {
                let committed = o.spend_today_usd + o.reserved_today_usd;
                let frac = committed / o.daily_budget_usd;
                for (i, t) in BUDGET_STEPS.iter().enumerate() {
                    if frac >= *t && !self.budget_crossed[i] {
                        self.budget_crossed[i] = true;
                        let level = if *t >= 0.95 {
                            EventLevel::Error
                        } else {
                            EventLevel::Warn
                        };
                        self.push_event(EventRow {
                            ts_ms: now_ms,
                            level,
                            scope: "budget".to_owned(),
                            msg: format!(
                                "paid daily budget {:.0}% committed (${:.2} settled + ${:.2} held = ${:.2} of ${:.0})",
                                t * 100.0,
                                o.spend_today_usd,
                                o.reserved_today_usd,
                                committed,
                                o.daily_budget_usd
                            ),
                        });
                    } else if frac < *t {
                        self.budget_crossed[i] = false;
                    }
                }
            }
        }

        self.prev_status = Some(PrevStatus::from_status(&s));
        self.status = Some(s);
        if !self.sessions_supported {
            self.rebuild_session_rows(now_ms);
        }
    }

    fn ingest_throughput(&mut self, t: ThroughputResponse, now_ms: u64) {
        // Learn the monitor↔server clock skew from the server's own stamp
        // (0 on older servers → keep whatever we had, default 0).
        if t.now_ms > 0 {
            self.thr_skew_ms = throughput_clock_skew_ms(t.now_ms, now_ms);
        }
        let is_1h = t.window_secs == 3_600;
        if is_1h {
            // Client-visible 429s are only observable through the aggregate;
            // count what's genuinely new (per-bucket high-water mark).
            let new_errs = count_new_client_errors(&mut self.client_err_mark, &t.buckets);
            if new_errs > 0 {
                self.push_event(EventRow {
                    ts_ms: now_ms,
                    level: EventLevel::Error,
                    scope: "client".to_owned(),
                    msg: format!("client-visible 429 ×{new_errs}"),
                });
            }
            self.thr_1h = Some(t);
        } else if TrafficWindow::from_secs(t.window_secs) == Some(self.traffic_window) {
            self.thr_tab = Some(t);
        }
        // Responses for a window the user has already switched away from are
        // dropped (the poller will fetch the new window promptly).
    }

    /// Rebuild the sessions tab rows from `/sessions` (preferred) or, when
    /// the server predates that endpoint, by grouping `recent_requests`
    /// monitor-side with the same rules.
    fn rebuild_session_rows(&mut self, now_ms: u64) {
        let mut wire: Vec<WireSession> = match (&self.sessions_wire, self.sessions_supported) {
            (Some(s), true) => s.sessions.clone(),
            _ => self
                .status
                .as_ref()
                .map(|st| group_recent_requests(&st.recent_requests, now_ms))
                .unwrap_or_default(),
        };
        sort_wire_sessions(&mut wire);

        // Downgrade transitions → ERROR events (count increases only).
        for w in &wire {
            let prev = self.prev_downgrades.get(&w.key).copied().unwrap_or(0);
            if w.downgraded_5m > prev {
                self.push_event(EventRow {
                    ts_ms: now_ms,
                    level: EventLevel::Error,
                    scope: session_display(&w.trace, &w.session_id),
                    msg: format!(
                        "downgraded {} → {} (×{} in last 5m)",
                        short_model(&w.requested_model),
                        short_model(&w.model),
                        w.downgraded_5m
                    ),
                });
            }
        }
        self.prev_downgrades = wire
            .iter()
            .map(|w| (w.key.clone(), w.downgraded_5m))
            .collect();

        let pool = self.pool.clone();
        let status = self.status.as_ref();
        let is_cooling = |account: &str| -> bool {
            status
                .map(|s| {
                    s.accounts.iter().any(|a| {
                        a.name == account && (a.status == "cooling" || account_exhausted(a))
                    })
                })
                .unwrap_or(false)
        };

        // Enrichment is asynchronous: merge whatever the worker finished since
        // the last rebuild, render from the cache, then request the current
        // key set. The UI thread never touches the filesystem or tmux.
        if let Some(h) = &self.enrich {
            while let Ok(m) = h.rx.try_recv() {
                self.enrich_cache.extend(m);
            }
        }
        let wanted: Vec<(String, String)> = wire
            .iter()
            .map(|w| (w.trace.clone(), w.session_id.clone()))
            .collect();

        let mut rows = Vec::with_capacity(wire.len());
        let mut details = Vec::with_capacity(wire.len());
        for w in &wire {
            let display = session_display(&w.trace, &w.session_id);
            let agent = agent_display(&w.agent_id, &w.trace);
            let state = session_state(
                w.downgraded_5m,
                is_cooling(&w.account),
                w.paid_count,
                w.classifier_count,
                w.req_count,
            );
            rows.push(SessionRow {
                key: w.key.clone(),
                display: display.clone(),
                agent: agent.clone(),
                pool: pool.clone(),
                model: short_model(&w.model),
                req_count: w.req_count,
                tok_per_min: w.tok_per_min,
                usd_per_hour: w.usd_per_hour,
                state,
            });

            let enr = self
                .enrich_cache
                .get(&enrich_key(&w.trace, &w.session_id))
                .cloned()
                .unwrap_or_default();
            let worktree = enr.cwd.clone().or_else(|| trace_worktree(&w.trace));
            let warn = if w.downgraded_5m > 0 {
                Some(format!(
                    "{} requests downgraded {} → {} in last 5m (safety classifier)",
                    w.downgraded_5m,
                    short_model(&w.requested_model),
                    short_model(&w.model)
                ))
            } else {
                None
            };
            details.push(SessionDetail {
                title: format!(
                    "{display} · {}",
                    if agent.is_empty() {
                        "—"
                    } else {
                        agent.as_str()
                    }
                ),
                worktree,
                tmux: enr.tmux_session,
                last_prompt: enr.last_prompt,
                warn,
            });
        }
        self.session_rows_v = rows;
        self.session_details_v = details;
        if self.sessions_sel >= self.session_rows_v.len() {
            self.sessions_sel = self.session_rows_v.len().saturating_sub(1);
        }
        // Keep the result cache bounded to the sessions currently displayed
        // and kick off enrichment for them on the worker thread.
        if let Some(h) = &self.enrich {
            let keys: std::collections::HashSet<String> =
                wanted.iter().map(|(t, s)| enrich_key(t, s)).collect();
            self.enrich_cache.retain(|k, _| keys.contains(k));
            let _ = h.tx.send(wanted);
        }
    }

    fn push_event(&mut self, e: EventRow) {
        self.events_ring.insert(0, e);
        self.events_ring.truncate(EVENTS_CAP);
    }

    // -----------------------------------------------------------------------
    // View recomputation (cheap; runs once per applied message)
    // -----------------------------------------------------------------------

    fn recompute_views(&mut self) {
        let now_ms = self.now_ms;
        self.strip_v = self.build_strip(now_ms);
        self.pipeline_v = self.build_pipeline(now_ms);
        self.budgets_v = self.build_budgets(now_ms);
        let thr_now_secs = self.thr_now_secs(now_ms);
        let measured = self
            .thr_1h
            .as_ref()
            .map(|t| bucket_rate_per_min(&t.buckets, thr_now_secs, 5, |b| b.sub_tokens()))
            .unwrap_or(0.0);
        // Account-keyed cockpit views honor the team filter (§3.5 stage 1);
        // daemon-level views (pipeline, overflow, sessions, traffic) do not —
        // they are not per-account data.
        let acct_status = self.team_scoped_status();
        self.capacity_v = acct_status
            .as_ref()
            .and_then(|s| compute_capacity(&s.accounts, self.cap_window, now_ms, measured));
        self.pool_cap_v = acct_status.as_ref().map(|s| compute_pool_cap(s, now_ms));
        self.fable_cap_v = acct_status
            .as_ref()
            .map(|s| compute_model_pool_cap(s, "fable", "Fable 5", now_ms));
        self.overflow_v = self.build_overflow();
        // The CAPACITY panel folds the whole authoritative Fleet snapshot;
        // it is a pure function of the snapshot (recovery counts down against
        // the snapshot's own generated_ms, staleness against its updated_ms).
        self.capacity_cockpit_v = self.fleet.as_ref().map(compute_capacity_cockpit);
        self.capacity_returns_v = self.fleet.as_ref().map(compute_capacity_returns);
        self.account_rows_v = acct_status
            .as_ref()
            .map(|s| build_account_rows(s, &self.acct_429_hist, now_ms))
            .unwrap_or_default();
        self.traffic_v = self.build_traffic();
    }

    fn build_strip(&self, now_ms: u64) -> StripView {
        let (version, uptime_ms, pressure, spill_pct) = match &self.status {
            Some(s) => (
                s.version.clone(),
                now_ms.saturating_sub(s.started_ms),
                s.pressure.pressure,
                s.pressure.spill_fraction * 100.0,
            ),
            None => (
                // Before the first /status lands, /ready can already name the
                // server version.
                self.ready
                    .as_ref()
                    .map(|r| r.version.clone())
                    .unwrap_or_default(),
                0,
                0.0,
                0.0,
            ),
        };
        let conn_note = match self.conn {
            ConnState::Live => None,
            ConnState::Connecting => Some("connecting…".to_owned()),
            ConnState::Lost { since_ms } => Some(format!(
                "CONNECTION LOST {}",
                util::fmt_dur_short(now_ms.saturating_sub(since_ms))
            )),
        };
        StripView {
            version,
            pool: self.pool.clone(),
            uptime_ms,
            pressure,
            pressure_spark: self.pressure_hist.iter().copied().collect(),
            spill_pct,
            clock: util::fmt_clock(now_ms),
            conn_note,
            overrides: self
                .status
                .as_ref()
                .map(|s| sorted_overrides(&s.overrides))
                .unwrap_or_default(),
        }
    }

    /// Server-anchored wall clock (secs) for bucket-minute math. /throughput
    /// buckets are stamped with the SERVER's clock; using the monitor's own
    /// clock under skew would drop or mis-classify completed buckets.
    fn thr_now_secs(&self, now_ms: u64) -> u64 {
        throughput_server_now_ms(now_ms, self.thr_skew_ms) / 1_000
    }

    /// Span (secs) actually covered by the rolling 1h aggregate: the server's
    /// uptime, capped at the window. The bucket list can NOT be used for this
    /// — idle minutes are omitted from the wire, so after a traffic gap the
    /// oldest present bucket marks the start of the burst, not the window.
    fn thr_elapsed_secs(&self, now_ms: u64) -> f64 {
        let started = self.status.as_ref().map(|s| s.started_ms).unwrap_or(0);
        if started == 0 || now_ms <= started {
            return 3_600.0; // unknown (old server) → assume a full window
        }
        (((now_ms - started) / 1000) as f64).clamp(60.0, 3_600.0)
    }

    /// Total tokens/min for EVERY pool in the fleet snapshot, not just the
    /// selected one, so every visible native pool can be compared directly.
    ///
    /// Uses the same 5-minute bucket rate as `tok_per_min` and the same
    /// all-classes basis, which is the whole point: comparing Anthropic's
    /// uncached `input_tokens` against OpenAI's full `prompt_tokens` made the
    /// busier pool read ~179x smaller (DEF-137). Falls back to the single
    /// selected pool when no fleet snapshot is attached.
    fn tok_per_min_by_pool(&self, now_secs: u64) -> Vec<(String, f64)> {
        match self.fleet.as_ref() {
            Some(fleet) => fleet
                .pools
                .iter()
                .map(|(name, pool)| {
                    (
                        name.clone(),
                        bucket_rate_per_min(&pool.throughput_1h.buckets, now_secs, 5, |b| {
                            b.total_tokens()
                        }),
                    )
                })
                .collect(),
            None => self
                .thr_1h
                .as_ref()
                .map(|t| {
                    vec![(
                        self.scope.label().to_owned(),
                        bucket_rate_per_min(&t.buckets, now_secs, 5, |b| b.total_tokens()),
                    )]
                })
                .unwrap_or_default(),
        }
    }

    fn build_pipeline(&self, now_ms: u64) -> Option<PipelineView> {
        let s = self.status.as_ref()?;
        let p = &s.pressure;
        let now_secs = self.thr_now_secs(now_ms);

        // Arrival rate: 2-minute average from the throughput aggregate when
        // available (covers the last full + current minute); otherwise count
        // the request ring over the last 60s. Documented + unit-tested.
        let req_per_min = match &self.thr_1h {
            Some(t) if has_recent_bucket(&t.buckets, now_secs, 2) => {
                bucket_rate_per_min(&t.buckets, now_secs, 2, |b| b.reqs)
            }
            _ => s
                .recent_requests
                .iter()
                .filter(|r| r.ts_ms + 60_000 >= now_ms)
                .count() as f64,
        };

        let (subs_pct, paid_pct) = paid_split_pct(&s.recent_requests, now_ms);

        let (r5xx_per_min, ttfb_p50_ms, tok_in, tok_out, paid_usd_per_hour) = match &self.thr_1h {
            Some(t) => (
                bucket_rate_per_min(&t.buckets, now_secs, 2, |b| b.n5xx),
                latest_bucket(&t.buckets)
                    .map(|b| b.ttfb_p50_ms)
                    .filter(|&v| v > 0)
                    .unwrap_or(t.totals.ttfb_p50_ms),
                bucket_rate_per_min(&t.buckets, now_secs, 5, |b| b.total_in()),
                bucket_rate_per_min(&t.buckets, now_secs, 5, |b| b.total_out()),
                // The "1h" totals cover only the elapsed span on a server
                // younger than an hour — normalize to a true hourly rate.
                t.totals.paid_usd * 3_600.0 / self.thr_elapsed_secs(now_ms),
            ),
            None => (0.0, 0, 0.0, 0.0, 0.0),
        };

        // Per-pool session split: use the selected pool's wire count (the Fleet
        // Sessions tab may contain all visible pools) plus every independently
        // sampled non-selected pool.
        let selected_sessions = self
            .sessions_wire
            .as_ref()
            .map(|sessions| sessions.sessions.len())
            .unwrap_or(self.session_rows_v.len());
        let mut sessions_by_pool = vec![(self.pool.clone(), selected_sessions)];
        sessions_by_pool.extend(
            self.sessions_other
                .iter()
                .filter(|(pool, _)| *pool != self.pool)
                .cloned(),
        );
        let sessions_active = sessions_by_pool.iter().map(|(_, n)| n).sum();

        Some(PipelineView {
            sessions_active,
            sessions_by_pool,
            degraded: self
                .session_rows_v
                .iter()
                .filter(|r| r.state == SessionState::Down)
                .count(),
            req_per_min,
            parked: p.queue_depth,
            shed_per_min: ring_rate_per_min(&self.counter_ring, now_ms, 60_000, |c| c.rejected),
            timeouts_per_min: ring_rate_per_min(&self.counter_ring, now_ms, 60_000, |c| c.timeouts),
            in_flight: p.in_flight,
            max_in_flight: p.max_in_flight,
            subs_pct,
            paid_pct,
            ovf_in_flight: p.overflow_in_flight,
            ovf_max: p.overflow_max_in_flight,
            attempts_per_min: ring_rate_per_min(&self.counter_ring, now_ms, 60_000, |c| c.attempts),
            r429_per_min: ring_rate_per_min(&self.counter_ring, now_ms, 60_000, |c| c.n429),
            r5xx_per_min,
            ttfb_p50_ms,
            tok_per_min: tok_in + tok_out,
            tok_in_per_min: tok_in,
            tok_out_per_min: tok_out,
            tok_per_min_by_pool: self.tok_per_min_by_pool(now_secs),
            paid_usd_per_hour,
        })
    }

    fn build_budgets(&self, now_ms: u64) -> Vec<BudgetRow> {
        let Some(s) = &self.status else {
            return Vec::new();
        };
        let b = &s.budgets;
        let mut rows = Vec::with_capacity(4);

        // Rolling-1h span actually covered by the aggregate: server uptime
        // capped at the window (bucket timestamps can't be used — idle
        // minutes are omitted, so after a traffic gap the oldest bucket is
        // recent even on a long-running server).
        let thr_elapsed_secs = self.thr_elapsed_secs(now_ms);
        let (client_errs, r429_rate) = match &self.thr_1h {
            Some(t) => (
                t.totals.client_errors as f64,
                if t.totals.attempts > 0 {
                    t.totals.n429 as f64 / t.totals.attempts as f64
                } else {
                    0.0
                },
            ),
            None => (0.0, 0.0),
        };

        let burn = burn_rate(
            client_errs,
            b.client_errors_per_hour,
            thr_elapsed_secs,
            3_600.0,
        );
        rows.push(BudgetRow {
            name: "client-visible errors",
            consumed: client_errs,
            budget: b.client_errors_per_hour,
            display: format!("{:.0} / {:.0}", client_errs, b.client_errors_per_hour),
            remaining_frac: remaining_frac(client_errs, b.client_errors_per_hour),
            burn,
            burn_display: fmt_burn(burn),
        });

        // A *rate* budget is already normalized over its own window — the
        // elapsed scaling does not apply (burn = rate / budget-rate).
        let burn = burn_rate(r429_rate, b.upstream_429_rate, 3_600.0, 3_600.0);
        rows.push(BudgetRow {
            name: "upstream 429 rate",
            consumed: r429_rate,
            budget: b.upstream_429_rate,
            display: format!(
                "{:.1}% / {:.0}%",
                r429_rate * 100.0,
                b.upstream_429_rate * 100.0
            ),
            remaining_frac: remaining_frac(r429_rate, b.upstream_429_rate),
            burn,
            burn_display: fmt_burn(burn),
        });

        // Queue timeouts come from the counter ring: window = min(1h, time
        // this monitor has been sampling since the last server restart).
        let (timeouts, ring_elapsed_ms) = ring_delta(&self.counter_ring, |c| c.timeouts);
        let timeouts = timeouts as f64;
        let burn = burn_rate(
            timeouts,
            b.queue_timeouts_per_hour,
            (ring_elapsed_ms / 1000) as f64,
            3_600.0,
        );
        rows.push(BudgetRow {
            name: "queue timeouts",
            consumed: timeouts,
            budget: b.queue_timeouts_per_hour,
            display: format!("{:.0} / {:.0}", timeouts, b.queue_timeouts_per_hour),
            remaining_frac: remaining_frac(timeouts, b.queue_timeouts_per_hour),
            burn,
            burn_display: fmt_burn(burn),
        });

        if let Some(o) = &s.overflow {
            let committed = o.spend_today_usd + o.reserved_today_usd;
            // Normalize to a true hourly pace: on a server younger than 1h the
            // "1h" totals cover only the elapsed span (same correction the
            // client-errors row applies).
            let usd_per_hour = self
                .thr_1h
                .as_ref()
                .map(|t| t.totals.paid_usd * 3_600.0 / thr_elapsed_secs)
                .unwrap_or(0.0);
            // Burn for spend: today's hourly pace vs the pace that exactly
            // exhausts the daily budget.
            let burn = if o.daily_budget_usd > 0.0 {
                usd_per_hour * 24.0 / o.daily_budget_usd
            } else if committed <= 0.0 && usd_per_hour <= 0.0 {
                0.0
            } else {
                f64::INFINITY
            };
            rows.push(BudgetRow {
                name: "paid budget committed",
                consumed: committed,
                budget: o.daily_budget_usd,
                display: format!(
                    "${:.2} settled + ${:.2} held = ${:.2}/${:.0}",
                    o.spend_today_usd, o.reserved_today_usd, committed, o.daily_budget_usd
                ),
                remaining_frac: remaining_frac(committed, o.daily_budget_usd),
                burn,
                burn_display: format!("${:.2}/h → ~${:.0}/day", usd_per_hour, usd_per_hour * 24.0),
            });
        }
        rows
    }

    fn build_overflow(&self) -> Option<OverflowView> {
        let s = self.status.as_ref()?;
        let o = s.overflow.as_ref()?;
        if !o.enabled && o.account.is_none() {
            return None;
        }
        let budget_left = (o.daily_budget_usd - o.spend_today_usd - o.reserved_today_usd).max(0.0);
        let warm_start_pct = self
            .thr_1h
            .as_ref()
            .map(|t| {
                if t.totals.paid_reqs > 0 {
                    t.totals.warm_paid_reqs as f64 / t.totals.paid_reqs as f64 * 100.0
                } else {
                    0.0
                }
            })
            .unwrap_or(0.0);
        Some(OverflowView {
            spill_pct: s.pressure.spill_fraction * 100.0,
            spill_spark: self.spill_hist.iter().copied().collect(),
            streams: s.pressure.overflow_in_flight,
            streams_max: s.pressure.overflow_max_in_flight,
            spend_today: o.spend_today_usd,
            reserved: o.reserved_today_usd,
            budget_left,
            budget_left_frac: if o.daily_budget_usd > 0.0 {
                budget_left / o.daily_budget_usd
            } else {
                0.0
            },
            warm_start_pct,
        })
    }

    fn build_traffic(&self) -> Option<TrafficView> {
        let t = if self.traffic_window == TrafficWindow::H1 {
            self.thr_1h.as_ref()?
        } else {
            let t = self.thr_tab.as_ref()?;
            if t.window_secs != self.traffic_window.secs() {
                return None;
            }
            t
        };
        Some(build_traffic_view(t, self.traffic_window))
    }

    // -----------------------------------------------------------------------
    // Views (called per frame — clones/borrows of precomputed data only)
    // -----------------------------------------------------------------------

    pub fn strip(&self) -> StripView {
        self.strip_v.clone()
    }

    pub fn fleet_snapshot(&self) -> Option<&client::FleetMonitorSnapshot> {
        self.fleet.as_ref()
    }

    pub fn incompatible_daemon(&self) -> Option<&str> {
        match &self.fleet_transport {
            FleetTransportState::Incompatible { message } => Some(message),
            _ => None,
        }
    }

    pub fn fleet_transport_state(&self) -> &FleetTransportState {
        &self.fleet_transport
    }

    pub fn fleet_transport_outage_age_ms(&self) -> Option<u64> {
        match &self.fleet_transport {
            FleetTransportState::Disconnected { since_ms } => {
                Some(self.now_ms.saturating_sub(*since_ms))
            }
            _ => None,
        }
    }

    /// Latest bounded local-v1 reserved-capacity projection, independent of
    /// the Fleet projection above.
    pub fn reserved_capacity_snapshot(&self) -> Option<&client::ReservedCapacitySnapshot> {
        self.reserved_capacity.as_ref()
    }

    pub fn reserved_capacity_conn(&self) -> ConnState {
        self.reserved_conn
    }

    pub fn reserved_capacity_error(&self) -> Option<&str> {
        self.reserved_error.as_deref()
    }

    /// Current age of the source data: the server-reported lag at receipt plus
    /// wall time since that receipt. A disconnected cached projection therefore
    /// keeps aging instead of posing as current.
    pub fn reserved_capacity_source_age_ms(&self) -> Option<u64> {
        let snapshot = self.reserved_capacity.as_ref()?;
        let received_ms = self.reserved_received_ms?;
        Some(
            snapshot
                .stale_ms
                .saturating_add(self.now_ms.saturating_sub(received_ms)),
        )
    }

    pub fn reserved_capacity_last_success_age_ms(&self) -> Option<u64> {
        self.reserved_received_ms
            .map(|received_ms| self.now_ms.saturating_sub(received_ms))
    }

    pub fn reserved_capacity_outage_age_ms(&self) -> Option<u64> {
        match self.reserved_conn {
            ConnState::Lost { since_ms } => Some(self.now_ms.saturating_sub(since_ms)),
            ConnState::Connecting | ConnState::Live => None,
        }
    }

    pub fn reserved_capacity_scroll(&self) -> usize {
        self.reserved_scroll
    }

    /// Age of the last COMPLETE Fleet snapshot (DEF-552 staleness input for
    /// the shadow-health banner). `None` until the first good snapshot.
    pub fn fleet_received_age_ms(&self) -> Option<u64> {
        self.fleet_received_ms
            .map(|received_ms| self.now_ms.saturating_sub(received_ms))
    }

    pub fn pipeline(&self) -> Option<PipelineView> {
        self.pipeline_v.clone()
    }

    pub fn error_budgets(&self) -> Vec<BudgetRow> {
        self.budgets_v.clone()
    }

    pub fn capacity(&self) -> Option<CapacityView> {
        self.capacity_v.clone()
    }

    /// The operator-approved CAPACITY cockpit panel (2026-08-23 contract).
    /// `None` until the first complete Fleet snapshot lands — absence is
    /// rendered as absence, never as an all-zero panel.
    pub fn capacity_cockpit(&self) -> Option<&CapacityCockpitView> {
        self.capacity_cockpit_v.as_ref()
    }

    /// The precomputed forward-looking capacity-returns curve. `None` until the
    /// first Fleet snapshot, rendered as absence rather than an empty curve.
    pub fn capacity_returns(&self) -> Option<&CapacityReturnsView> {
        self.capacity_returns_v.as_ref()
    }

    pub fn pool_capacity(&self) -> Option<PoolCapView> {
        self.pool_cap_v.clone()
    }

    /// Pool-wide capacity for the prioritized model family (Fable 5).
    pub fn fable_pool_capacity(&self) -> Option<ModelPoolCap> {
        self.fable_cap_v.clone()
    }

    pub fn overflow_lane(&self) -> Option<OverflowView> {
        self.overflow_v.clone()
    }

    pub fn session_rows(&self) -> &[SessionRow] {
        &self.session_rows_v
    }

    /// Detail pane content for the currently selected session row.
    pub fn session_detail(&self) -> Option<&SessionDetail> {
        self.session_details_v.get(self.sessions_sel)
    }

    pub fn account_rows(&self) -> Vec<AccountRow> {
        self.account_rows_v.clone()
    }

    pub fn traffic(&self) -> Option<TrafficView> {
        self.traffic_v.clone()
    }

    pub fn events(&self) -> &[EventRow] {
        &self.events_ring
    }
}

// ---------------------------------------------------------------------------
// Derivation free functions (unit-tested below)
// ---------------------------------------------------------------------------

fn push_capped(ring: &mut VecDeque<f64>, v: f64, cap: usize) {
    ring.push_back(v);
    while ring.len() > cap {
        ring.pop_front();
    }
}

/// Per-minute rate of a monotonic counter over up to the last `span_ms` of
/// samples. Returns 0 with fewer than two in-window samples. The ring itself
/// is reset on counter decrease (restart guard), so deltas are always ≥ 0.
fn ring_rate_per_min(
    ring: &VecDeque<CounterSample>,
    now_ms: u64,
    span_ms: u64,
    f: impl Fn(&CounterSample) -> u64,
) -> f64 {
    let lo = now_ms.saturating_sub(span_ms);
    let mut first: Option<&CounterSample> = None;
    let mut last: Option<&CounterSample> = None;
    for s in ring {
        if s.t_ms < lo {
            continue;
        }
        if first.is_none() {
            first = Some(s);
        }
        last = Some(s);
    }
    match (first, last) {
        (Some(a), Some(b)) if b.t_ms > a.t_ms => {
            f(b).saturating_sub(f(a)) as f64 / (b.t_ms - a.t_ms) as f64 * 60_000.0
        }
        _ => 0.0,
    }
}

/// Total counter delta across the whole ring plus the time it spans (ms).
fn ring_delta(ring: &VecDeque<CounterSample>, f: impl Fn(&CounterSample) -> u64) -> (u64, u64) {
    match (ring.front(), ring.back()) {
        (Some(a), Some(b)) => (f(b).saturating_sub(f(a)), b.t_ms.saturating_sub(a.t_ms)),
        _ => (0, 0),
    }
}

/// SLO burn rate: consumption speed ÷ the steady speed that would exactly
/// exhaust `budget` over `window_secs`. `budget == 0` is the strict SLO: any
/// consumption at all is an infinite burn (rendered "∞").
fn burn_rate(consumed: f64, budget: f64, elapsed_secs: f64, window_secs: f64) -> f64 {
    if budget <= 0.0 {
        return if consumed <= 0.0 { 0.0 } else { f64::INFINITY };
    }
    let elapsed = elapsed_secs.clamp(60.0, window_secs.max(60.0));
    (consumed / budget) / (elapsed / window_secs)
}

fn remaining_frac(consumed: f64, budget: f64) -> f64 {
    if budget <= 0.0 {
        return if consumed <= 0.0 { 1.0 } else { 0.0 };
    }
    util::clamp01(1.0 - consumed / budget)
}

fn fmt_burn(burn: f64) -> String {
    if burn.is_infinite() {
        "∞".to_owned()
    } else {
        format!("{burn:.1}x")
    }
}

/// Average per-minute value of `f` over the last `mins` *completed* minute
/// buckets (the partial current minute is excluded so rates don't sag).
/// Absent (all-zero, omitted) buckets count as zero — no density is assumed.
fn bucket_rate_per_min(
    buckets: &[WireBucket],
    now_secs: u64,
    mins: u64,
    f: impl Fn(&WireBucket) -> u64,
) -> f64 {
    if mins == 0 {
        return 0.0;
    }
    let cur = now_secs / 60;
    let lo = cur.saturating_sub(mins);
    let sum: u64 = buckets
        .iter()
        .filter(|b| {
            let m = b.ts / 60;
            m >= lo && m < cur
        })
        .map(f)
        .sum();
    sum as f64 / mins as f64
}

/// True when a COMPLETED minute bucket exists in the last `mins` minutes —
/// the same filter [`bucket_rate_per_min`] uses. The in-progress current
/// minute must not count: it would satisfy this check while contributing
/// nothing to the rate, showing 0/min for up to 60s after an idle spell
/// instead of letting the ring fallback engage.
fn has_recent_bucket(buckets: &[WireBucket], now_secs: u64, mins: u64) -> bool {
    let cur = now_secs / 60;
    let lo = cur.saturating_sub(mins);
    buckets.iter().any(|b| {
        let m = b.ts / 60;
        m >= lo && m < cur
    })
}

fn latest_bucket(buckets: &[WireBucket]) -> Option<&WireBucket> {
    buckets.iter().max_by_key(|b| b.ts)
}

/// (subs%, paid%) of requests served in the last 60s. With no traffic the
/// split is reported as fully-subscription (100, 0).
fn paid_split_pct(reqs: &[ReqLog], now_ms: u64) -> (f64, f64) {
    let lo = now_ms.saturating_sub(60_000);
    let (mut n, mut paid) = (0u64, 0u64);
    for r in reqs {
        if r.ts_ms >= lo {
            n += 1;
            if r.paid {
                paid += 1;
            }
        }
    }
    if n == 0 {
        return (100.0, 0.0);
    }
    let paid_pct = paid as f64 / n as f64 * 100.0;
    (100.0 - paid_pct, paid_pct)
}

/// How many client-visible errors are new since the last observation of the
/// rolling 1h aggregate. `mark` is (newest bucket ts, its count at that time);
/// newer buckets count in full, the marked bucket counts only its growth.
/// The first observation is a baseline and reports 0.
fn count_new_client_errors(mark: &mut Option<(u64, u64)>, buckets: &[WireBucket]) -> u64 {
    let Some(newest) = latest_bucket(buckets) else {
        return 0;
    };
    let new = match *mark {
        None => 0,
        Some((mark_ts, mark_count)) => buckets
            .iter()
            .map(|b| {
                if b.ts > mark_ts {
                    b.client_errors
                } else if b.ts == mark_ts {
                    b.client_errors.saturating_sub(mark_count)
                } else {
                    0
                }
            })
            .sum(),
    };
    *mark = Some((newest.ts, newest.client_errors));
    new
}

fn account_exhausted(a: &AccountStatus) -> bool {
    a.quota_exhausted
        || a.status_5h.as_deref() == Some("exhausted")
        || a.status_7d.as_deref() == Some("exhausted")
}

/// Transitions between two consecutive /status snapshots → event rows.
fn detect_status_events(prev: &PrevStatus, cur: &StatusResponse, now_ms: u64) -> Vec<EventRow> {
    let mut out = Vec::new();
    for a in &cur.accounts {
        let (was_cooling, was_failed, was_access_blocked) = prev
            .accounts
            .get(&a.name)
            .copied()
            .unwrap_or((false, false, false));
        let cooling = a.status == "cooling" || account_exhausted(a);
        if cooling && !was_cooling {
            let reason = if account_exhausted(a) {
                "exhausted"
            } else {
                "burst"
            };
            let wake_ms = if account_exhausted(a) {
                a.exhaustion_reset
                    .map(|reset| reset.saturating_mul(1_000))
                    .unwrap_or(a.cooldown_until_ms)
            } else {
                a.cooldown_until_ms
            };
            let dur = wake_ms.saturating_sub(now_ms);
            out.push(EventRow {
                ts_ms: now_ms,
                level: EventLevel::Warn,
                scope: a.name.clone(),
                msg: if dur > 0 {
                    format!("cooldown entered ({reason}, {})", util::fmt_dur_short(dur))
                } else {
                    format!("cooldown entered ({reason})")
                },
            });
        } else if !cooling && was_cooling {
            out.push(EventRow {
                ts_ms: now_ms,
                level: EventLevel::Info,
                scope: a.name.clone(),
                msg: "cooldown ended".to_owned(),
            });
        }
        if a.auth_failed && !was_failed {
            out.push(EventRow {
                ts_ms: now_ms,
                level: EventLevel::Error,
                scope: a.name.clone(),
                msg: "quarantined (invalid_grant)".to_owned(),
            });
        } else if !a.auth_failed && was_failed {
            out.push(EventRow {
                ts_ms: now_ms,
                level: EventLevel::Info,
                scope: a.name.clone(),
                msg: "quarantine cleared".to_owned(),
            });
        }
        if a.access_blocked && !was_access_blocked {
            let authority = if a.billing_status == "past_due" {
                "billing past_due"
            } else if a.billing_status == "inactive" {
                "subscription inactive"
            } else {
                "organization policy"
            };
            out.push(EventRow {
                ts_ms: now_ms,
                level: EventLevel::Error,
                scope: a.name.clone(),
                msg: format!("provider access blocked ({authority})"),
            });
        } else if !a.access_blocked && was_access_blocked {
            out.push(EventRow {
                ts_ms: now_ms,
                level: EventLevel::Info,
                scope: a.name.clone(),
                msg: "provider access restored".to_owned(),
            });
        }
    }
    if cur.pressure.phase != prev.phase && !prev.phase.is_empty() {
        out.push(EventRow {
            ts_ms: now_ms,
            level: if cur.pressure.phase == "spilling" {
                EventLevel::Warn
            } else {
                EventLevel::Info
            },
            scope: "pressure".to_owned(),
            msg: format!("phase {} → {}", prev.phase, cur.pressure.phase),
        });
    }
    if (cur.pressure.spill_fraction - prev.spill_fraction).abs() > 0.05 {
        out.push(EventRow {
            ts_ms: now_ms,
            level: EventLevel::Warn,
            scope: "pressure".to_owned(),
            msg: format!(
                "spill {:.1}% → {:.1}%",
                prev.spill_fraction * 100.0,
                cur.pressure.spill_fraction * 100.0
            ),
        });
    }
    out
}

/// Sustainable tok/min for one account in the selected window. `Binding` is
/// the per-account min of the two window rates — the real limit.
fn account_cap_rate(cap_5h: Option<f64>, cap_7d: Option<f64>, w: CapWindow) -> Option<f64> {
    let r5 = cap_5h.filter(|c| *c > 0.0).map(|c| c / 300.0);
    let r7 = cap_7d.filter(|c| *c > 0.0).map(|c| c / 10_080.0);
    match w {
        CapWindow::FiveHour => r5,
        CapWindow::SevenDay => r7,
        CapWindow::Binding => match (r5, r7) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        },
    }
}

/// The fleet-level capacity gauge. `None` when no subscription account has a
/// cap estimate (pre-v2 server or empty pool).
fn compute_capacity(
    accounts: &[AccountStatus],
    window: CapWindow,
    now_ms: u64,
    measured_tok_min: f64,
) -> Option<CapacityView> {
    let mut theoretical = 0.0_f64;
    let mut usable = 0.0_f64;
    let mut sum_5h = 0.0_f64;
    let mut sum_7d = 0.0_f64;
    let mut cooling_count = 0usize;
    let mut next_recovery: Option<u64> = None;
    let mut any = false;

    for a in accounts {
        let Some(cap) = &a.capacity else { continue };
        let Some(rate) = account_cap_rate(cap.est_cap_5h, cap.est_cap_7d, window) else {
            continue;
        };
        any = true;
        theoretical += rate;
        sum_5h +=
            account_cap_rate(cap.est_cap_5h, cap.est_cap_7d, CapWindow::FiveHour).unwrap_or(0.0);
        sum_7d +=
            account_cap_rate(cap.est_cap_5h, cap.est_cap_7d, CapWindow::SevenDay).unwrap_or(0.0);
        if a.available {
            usable += rate;
        } else {
            if !a.disabled && !a.auth_failed && !a.access_blocked {
                cooling_count += 1;
            }
            // Time until this account contributes again: cooldown end, or the
            // window reset when a quota window is exhausted.
            let mut candidates: Vec<u64> = Vec::new();
            if a.cooldown_until_ms > now_ms {
                candidates.push((a.cooldown_until_ms - now_ms) / 1000);
            }
            let legacy_exhaustion_reset = [
                (a.status_5h.as_deref() == Some("exhausted")).then_some(a.reset_5h),
                (a.status_7d.as_deref() == Some("exhausted")).then_some(a.reset_7d),
            ]
            .into_iter()
            .flatten()
            .flatten()
            .max();
            if let Some(reset) = a.exhaustion_reset.or(legacy_exhaustion_reset) {
                candidates.push(reset.saturating_mul(1_000).saturating_sub(now_ms) / 1_000);
            }
            if let Some(min) = candidates.into_iter().min() {
                next_recovery = Some(next_recovery.map_or(min, |v| v.min(min)));
            }
        }
    }
    if !any {
        return None;
    }
    Some(CapacityView {
        window,
        binding_is_7d: sum_7d > 0.0 && sum_7d < sum_5h,
        theoretical_tok_min: theoretical,
        usable_tok_min: usable,
        measured_tok_min,
        cooling_count,
        cooling_loss_tok_min: (theoretical - usable).max(0.0),
        next_recovery_secs: next_recovery,
        headroom_frac: if theoretical > 0.0 {
            util::clamp01(1.0 - measured_tok_min / theoretical)
        } else {
            0.0
        },
        measured_of_usable_frac: if usable > 0.0 {
            util::clamp01(measured_tok_min / usable)
        } else {
            0.0
        },
        approx: true,
    })
}

fn compute_pool_cap(s: &StatusResponse, now_ms: u64) -> PoolCapView {
    let accounts = &s.accounts;
    let learned: Vec<f64> = accounts
        .iter()
        .filter_map(|a| a.admission.as_ref().map(|adm| adm.limit))
        .collect();
    let learned_sum: f64 = learned.iter().sum();
    let cooling: Vec<&AccountStatus> = accounts
        .iter()
        .filter(|a| a.status == "cooling" || account_exhausted(a))
        .collect();
    let next_recovery_secs = cooling
        .iter()
        .filter_map(|a| {
            let until_ms = a
                .exhaustion_reset
                .map(|reset| reset.saturating_mul(1_000))
                .unwrap_or(a.cooldown_until_ms);
            (until_ms > now_ms).then_some((until_ms - now_ms) / 1_000)
        })
        .min();
    PoolCapView {
        learned_sum,
        learned_avg: if learned.is_empty() {
            0.0
        } else {
            learned_sum / learned.len() as f64
        },
        in_flight: s.pressure.in_flight,
        max_in_flight: s.pressure.max_in_flight,
        free_accounts: accounts.iter().filter(|a| a.available).count(),
        total_accounts: accounts.len(),
        cooling: cooling.len(),
        next_recovery_secs,
        exhausted: accounts.iter().filter(|a| account_exhausted(a)).count(),
    }
}

/// Pool-wide capacity for one model `family` across subscription (Anthropic)
/// accounts: an account counts as available when it is account-wide usable AND
/// its per-family bucket is not cooling. This is what the Fable-5 pool bar shows
/// — Fable can keep flowing on subscriptions while any account's Fable bucket
/// still has headroom (its ~50% weekly envelope), before it spills to overflow.
fn compute_model_pool_cap(
    s: &StatusResponse,
    family: &str,
    label: &str,
    now_ms: u64,
) -> ModelPoolCap {
    let mut total = 0usize;
    let mut available = 0usize;
    let mut next: Option<u64> = None;
    for a in &s.accounts {
        // Fable is a Claude model — only subscription Anthropic accounts have a
        // Fable bucket (the API-overflow lane serves any model and is separate).
        // /status reports the provider lower-cased ("anthropic" vs "anthropic-api").
        if !a.provider.eq_ignore_ascii_case("anthropic") {
            continue;
        }
        total += 1;
        let acct_ok = a.available && !a.disabled && !a.auth_failed && !a.access_blocked;
        let family_until = a.model_cooldowns.get(family).copied().unwrap_or(0);
        let family_cooling = family_until > now_ms;
        if acct_ok && !family_cooling {
            available += 1;
        }
        if family_cooling {
            let secs = (family_until - now_ms) / 1000;
            next = Some(next.map_or(secs, |n| n.min(secs)));
        }
    }
    ModelPoolCap {
        label: label.to_owned(),
        available,
        total,
        next_recovery_secs: next,
    }
}

/// Server-side capacity of the recent-request ring (see `state::MAX_RECENT`).
const SERVER_RING_CAP: usize = 200;

/// Span (ms) the recent-request ring actually covers. When the ring is full
/// it has evicted older rows, so averaging over a fixed window would silently
/// under-read exactly when the fleet is busy; a non-full ring is not
/// truncated and covers any window (`u64::MAX`).
fn ring_covered_ms(reqs: &[ReqLog], now_ms: u64) -> u64 {
    if reqs.len() < SERVER_RING_CAP {
        return u64::MAX;
    }
    reqs.iter()
        .map(|r| now_ms.saturating_sub(r.ts_ms.saturating_add(r.duration_ms)))
        .max()
        .unwrap_or(u64::MAX)
}

/// Tokens/min an account delivered over the last 5 minutes of the ring, across
/// all four provider token classes — averaged over the ring's actual coverage
/// when it spans less than 5m.
fn account_tok_per_min(reqs: &[ReqLog], account: &str, now_ms: u64) -> f64 {
    let window_ms = 300_000.min(ring_covered_ms(reqs, now_ms)).max(60_000);
    let lo = now_ms.saturating_sub(window_ms);
    let sum: u64 = reqs
        .iter()
        .filter(|r| r.account == account && r.ts_ms >= lo)
        .map(|r| r.token_spend().total_tokens())
        .sum();
    sum as f64 / (window_ms as f64 / 60_000.0)
}

/// Sort the wire override map (key -> value) into a stable list for the
/// status-strip rendering (e.g. `effort=xhigh`, `speed=fast`).
fn sorted_overrides(
    overrides: &std::collections::HashMap<String, String>,
) -> Vec<(String, String)> {
    let mut list: Vec<(String, String)> = overrides
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    list.sort();
    list
}

fn build_account_rows(
    s: &StatusResponse,
    hist: &HashMap<String, VecDeque<f64>>,
    now_ms: u64,
) -> Vec<AccountRow> {
    let overflow_account = s
        .overflow
        .as_ref()
        .and_then(|o| o.account.as_deref())
        .unwrap_or("");
    let mut rows: Vec<AccountRow> = s
        .accounts
        .iter()
        .map(|a| {
            let paid_lane = !overflow_account.is_empty() && a.name == overflow_account;
            // One rule with the pool rows; the paid overflow account is never
            // a subscription account.
            let subscription = !paid_lane && provider_is_subscription(&a.provider);
            let failed = a.auth_failed
                || a.disabled
                || a.access_blocked
                || matches!(
                    a.status.as_str(),
                    "reauth_required"
                        | "disabled"
                        | "billing_past_due"
                        | "billing_inactive"
                        | "organization_blocked"
                        | "unhealthy"
                );
            let glyph = if failed {
                AccountGlyph::Failed
            } else if paid_lane {
                AccountGlyph::Paid
            } else if a.status == "cooling" || account_exhausted(a) {
                AccountGlyph::Cooling
            } else {
                AccountGlyph::Ok
            };

            let model_tag = s
                .recent_requests
                .iter()
                .find(|r| r.account == a.name && !r.classifier)
                .map(|r| short_model(&r.model))
                // DEF-625: a loader-defaulted plan is a placeholder, not a tag.
                .or_else(|| {
                    a.plan_type
                        .clone()
                        .filter(|_| a.plan_type_source.as_deref() != Some("default"))
                })
                .unwrap_or_default();

            let cool_note = if a.status == "cooling" || account_exhausted(a) {
                Some(cooling_note(a, now_ms))
            } else {
                None
            };
            let quarantine_note = if a.auth_failed {
                // The invalid_grant re-check backoff lives in its own field;
                // cooldown_until_ms is the unrelated 429/exhaustion cooldown
                // and must not be shown as a quarantine duration.
                Some(if a.quarantine_until_ms > now_ms {
                    format!(
                        "invalid_grant · quarantined {}",
                        util::fmt_dur_short(a.quarantine_until_ms - now_ms)
                    )
                } else {
                    "invalid_grant".to_owned()
                })
            } else {
                None
            };

            // `$y left` is the pool row's remaining: the effective budget (the
            // ceiling can only lower it), minus settled, minus held, never
            // below 0.
            let spend_display = if paid_lane {
                capacity_paid_lane(s).map(|lane| {
                    format!(
                        "${:.2} today · ${:.0} left",
                        lane.settled_usd,
                        lane.remaining_usd()
                    )
                })
            } else {
                None
            };

            // Window evidence is the provider's `rate_limit` slot, as the pool
            // fold and the Accounts tab read it. The flat `utilization_*`
            // fields zero-fill an unreported window on the wire, so reading
            // them would turn a slot with a reset but no readable utilization
            // into "0% used", that is 100% left.
            let rate = a.rate_limit.as_ref();
            let limiting = rate.and_then(|rate| {
                let reading = binding_window(rate)?;
                // R2 against the row's own clock, the clock availability uses.
                let stale = account_evidence_freshness(a, rate, Some(&reading), now_ms)
                    .is_some_and(|freshness| freshness.stale);
                AccountWindowLeft::from_binding(reading, stale)
            });

            AccountRow {
                glyph,
                name: a.name.clone(),
                model_tag,
                conc: a
                    .admission
                    .as_ref()
                    .map(|adm| (adm.limit, s.pressure.max_in_flight_per_trace as f64)),
                rpm: a.admission.as_ref().map(|adm| adm.rpm),
                r429_spark: hist
                    .get(&a.name)
                    .map(|r| r.iter().copied().collect())
                    .unwrap_or_default(),
                in_flight: a.admission.as_ref().map(|adm| adm.in_flight).unwrap_or(0),
                tok_per_min: account_tok_per_min(&s.recent_requests, &a.name, now_ms),
                spend_display,
                cool_note,
                quarantine_note,
                paid_lane,
                util_5h: rate.and_then(|r| r.utilization_5h),
                reset_5h: rate.and_then(|r| r.reset_5h),
                util_7d: rate.and_then(|r| r.utilization_7d),
                reset_7d: rate.and_then(|r| r.reset_7d),
                limiting,
                availability: account_availability(a, now_ms / 1_000),
                subscription,
            }
        })
        .collect();
    // Paid lane sinks to the bottom (visually separated); otherwise keep the
    // server's ordering.
    rows.sort_by_key(|r| r.paid_lane);
    rows
}

/// `"burst→ 3s"` for burst cooldowns, `"5h reset 44m"`/`"7d reset 2h"` when a
/// quota window is exhausted.
fn cooling_note(a: &AccountStatus, now_ms: u64) -> String {
    if a.quota_exhausted {
        if let Some(reset) = a.exhaustion_reset {
            return format!(
                "quota reset {}",
                util::fmt_dur_short(reset.saturating_mul(1_000).saturating_sub(now_ms))
            );
        }
    }
    // Backward compatibility for older servers that derived `exhausted` but do
    // not publish the canonical additive fields.
    if a.status_5h.as_deref() == Some("exhausted") {
        if let Some(r) = a.reset_5h {
            return format!(
                "5h reset {}",
                util::fmt_dur_short((r * 1000).saturating_sub(now_ms))
            );
        }
    }
    if a.status_7d.as_deref() == Some("exhausted") {
        if let Some(r) = a.reset_7d {
            return format!(
                "7d reset {}",
                util::fmt_dur_short((r * 1000).saturating_sub(now_ms))
            );
        }
    }
    format!(
        "burst→ {}",
        util::fmt_dur_short(a.cooldown_until_ms.saturating_sub(now_ms))
    )
}

/// Normalize a `/throughput` response for the traffic tab: per-bucket token
/// stacks + 429 rate, plus the window totals line.
fn build_traffic_view(t: &ThroughputResponse, window: TrafficWindow) -> TrafficView {
    let buckets: Vec<TrafficBucket> = t
        .buckets
        .iter()
        .map(|b| TrafficBucket {
            ts: b.ts,
            sub_tok: b.sub_tokens(),
            paid_tok: b.paid_tokens(),
            r429_rate: if b.attempts > 0 {
                b.n429 as f64 / b.attempts as f64
            } else {
                0.0
            },
        })
        .collect();
    let (peak_tok_min, peak_at_ms) = buckets
        .iter()
        .map(|b| ((b.sub_tok + b.paid_tok) as f64, b.ts * 1000))
        .fold(
            (0.0_f64, 0u64),
            |acc, (v, ts)| {
                if v > acc.0 {
                    (v, ts)
                } else {
                    acc
                }
            },
        );
    let sub_tok = t.totals.sub_tokens();
    let paid_tok = t.totals.paid_tokens();
    TrafficView {
        window,
        buckets,
        peak_tok_min,
        peak_at_ms,
        totals: TrafficTotals {
            tok: sub_tok + paid_tok,
            sub_tok,
            paid_tok,
            paid_usd: t.totals.paid_usd,
            r429_rate: if t.totals.attempts > 0 {
                t.totals.n429 as f64 / t.totals.attempts as f64
            } else {
                0.0
            },
        },
    }
}

// ---------------------------------------------------------------------------
// Session derivation
// ---------------------------------------------------------------------------

/// State precedence: Down > Cooling > Paid > Clf > Ok.
fn session_state(
    downgraded_5m: u64,
    account_cooling: bool,
    paid_count: u64,
    classifier_count: u64,
    req_count: u64,
) -> SessionState {
    if downgraded_5m > 0 {
        SessionState::Down
    } else if account_cooling {
        SessionState::Cooling
    } else if paid_count > 0 {
        SessionState::Paid
    } else if req_count > 0 && classifier_count == req_count {
        SessionState::Clf
    } else {
        SessionState::Ok
    }
}

/// Degraded sessions first, then tokens/min descending.
fn sort_wire_sessions(sessions: &mut [WireSession]) {
    sessions.sort_by(|a, b| {
        let ad = u8::from(a.downgraded_5m > 0);
        let bd = u8::from(b.downgraded_5m > 0);
        bd.cmp(&ad).then(
            b.tok_per_min
                .partial_cmp(&a.tok_per_min)
                .unwrap_or(std::cmp::Ordering::Equal),
        )
    });
}

/// Human row label: `<worktree>/<session>` from a `host/worktree/session[/agent]`
/// trace, else the first 8 chars of the session id, else `"(untraced)"`.
fn session_display(trace: &str, session_id: &str) -> String {
    if trace == "(untraced)" {
        return trace.to_owned();
    }
    if !trace.is_empty() {
        let segs: Vec<&str> = trace.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 3 {
            return format!("{}/{}", segs[1], segs[2]);
        }
        return trace.to_owned();
    }
    if !session_id.is_empty() {
        return session_id.chars().take(8).collect();
    }
    "(untraced)".to_owned()
}

/// Agent label: explicit agent id, else the trace's 4th segment.
fn agent_display(agent_id: &str, trace: &str) -> String {
    if !agent_id.is_empty() {
        return agent_id.to_owned();
    }
    trace
        .split('/')
        .filter(|s| !s.is_empty())
        .nth(3)
        .unwrap_or("")
        .to_owned()
}

/// The worktree segment of a `host/worktree/session[/agent]` trace.
fn trace_worktree(trace: &str) -> Option<String> {
    trace
        .split('/')
        .filter(|s| !s.is_empty())
        .nth(1)
        .map(str::to_owned)
}

/// Compact model tag: strips the `claude-` prefix and a trailing `-YYYYMMDD`
/// date stamp (`claude-fable-5` → `fable-5`).
fn short_model(model: &str) -> String {
    let m = model.strip_prefix("claude-").unwrap_or(model);
    if let Some((head, tail)) = m.rsplit_once('-') {
        if tail.len() == 8 && tail.bytes().all(|b| b.is_ascii_digit()) {
            return head.to_owned();
        }
    }
    m.to_owned()
}

/// Monitor-side fallback for servers without `GET /sessions`: group the
/// request ring with the same rules the server uses. Group key:
/// (session_id if non-empty else trace; agent_id); rows with neither collapse
/// into a single `"(untraced)"` row.
fn group_recent_requests(reqs: &[ReqLog], now_ms: u64) -> Vec<WireSession> {
    let mut order: Vec<(String, String)> = Vec::new();
    let mut groups: HashMap<(String, String), Vec<&ReqLog>> = HashMap::new();
    for r in reqs {
        let sk = if !r.session_id.is_empty() {
            r.session_id.clone()
        } else if !r.trace.is_empty() {
            r.trace.clone()
        } else {
            "(untraced)".to_owned()
        };
        let agent = if sk == "(untraced)" {
            String::new()
        } else {
            r.agent_id.clone()
        };
        let key = (sk, agent);
        if !groups.contains_key(&key) {
            order.push(key.clone());
        }
        groups.entry(key).or_default().push(r);
    }

    let covered_ms = ring_covered_ms(reqs, now_ms);
    let win_5m_ms = 300_000.min(covered_ms).max(60_000);
    let win_60m_ms = 3_600_000.min(covered_ms).max(60_000);
    let mins_5m = win_5m_ms as f64 / 60_000.0;
    let hourly_scale = 3_600_000.0 / win_60m_ms as f64;
    // Window membership uses COMPLETION time — rows are logged at stream end,
    // so a >5-minute stream keyed on its start would never count.
    let done_ms = |r: &ReqLog| r.ts_ms.saturating_add(r.duration_ms);
    let lo_5m = now_ms.saturating_sub(win_5m_ms);
    let lo_60m = now_ms.saturating_sub(win_60m_ms);
    let mut out = Vec::with_capacity(order.len());
    for key in order {
        let rows = &groups[&key];
        // The ring is newest-first; the freshest row names the session.
        let newest = rows
            .iter()
            .max_by_key(|r| r.ts_ms)
            .expect("group is non-empty");
        // Session throughput is provider-agnostic only when cached prompt
        // classes participate alongside uncached input and output.
        let tok_5m: u64 = rows
            .iter()
            .filter(|r| done_ms(r) >= lo_5m)
            .map(|r| r.token_spend().total_tokens())
            .sum();
        let usd_per_hour: f64 = rows
            .iter()
            .filter(|r| r.paid && done_ms(r) >= lo_60m)
            .map(|r| crate::pricing::api_cost_usd_at(&r.model, r.fast, r.token_spend()))
            .sum::<f64>()
            * hourly_scale;
        let downgraded_5m = rows
            .iter()
            .filter(|r| {
                done_ms(r) >= lo_5m && crate::state::is_downgrade(&r.requested_model, &r.model)
            })
            .count() as u64;
        out.push(WireSession {
            key: format!("{}\u{1f}{}", key.0, key.1),
            trace: if key.0 == "(untraced)" {
                "(untraced)".to_owned()
            } else {
                newest.trace.clone()
            },
            session_id: newest.session_id.clone(),
            agent_id: key.1.clone(),
            parent_agent_id: newest.parent_agent_id.clone(),
            account: newest.account.clone(),
            model: newest.model.clone(),
            requested_model: newest.requested_model.clone(),
            req_count: rows.len() as u64,
            input_tokens: rows.iter().map(|r| r.input_tokens).sum(),
            output_tokens: rows.iter().map(|r| r.output_tokens).sum(),
            tok_per_min: tok_5m as f64 / mins_5m,
            usd_per_hour,
            paid_count: rows.iter().filter(|r| r.paid).count() as u64,
            classifier_count: rows.iter().filter(|r| r.classifier).count() as u64,
            downgraded_5m,
            first_ts_ms: rows.iter().map(|r| r.ts_ms).min().unwrap_or(0),
            last_ts_ms: newest.ts_ms,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::client::{Admission, Capacity, Overflow, Pressure, SessionsResponse};

    /// Remote base → enrichment disabled, so tests never touch the local fs.
    fn app() -> App {
        App::new("http://10.99.99.99:8484")
    }

    const NOW: u64 = 1_784_011_200_000; // ms, minute aligned

    fn status(f: impl FnOnce(&mut StatusResponse)) -> Box<StatusResponse> {
        let mut status = StatusResponse {
            version: "0.6.41".to_owned(),
            started_ms: NOW - 3_600_000,
            pool: "claude".to_owned(),
            ..Default::default()
        };
        f(&mut status);
        Box::new(status)
    }

    /// DEF-625: with no recent request to name a model, an account row falls
    /// back to its plan label only when that label was declared. A loader
    /// default (`plan_type_source = "default"`) leaves the tag empty; an older
    /// server that reports no provenance keeps its previous rendering.
    #[test]
    fn status_account_row_tag_omits_a_loader_defaulted_plan_type() {
        let response = status(|s| {
            s.accounts = vec![
                AccountStatus {
                    name: "codex/undeclared".to_owned(),
                    provider: "openai".to_owned(),
                    plan_type: Some("pro".to_owned()),
                    plan_type_source: Some("default".to_owned()),
                    ..Default::default()
                },
                AccountStatus {
                    name: "codex/declared".to_owned(),
                    provider: "openai".to_owned(),
                    plan_type: Some("plus".to_owned()),
                    plan_type_source: Some("declared".to_owned()),
                    ..Default::default()
                },
                AccountStatus {
                    name: "codex/older-server".to_owned(),
                    provider: "openai".to_owned(),
                    plan_type: Some("pro".to_owned()),
                    ..Default::default()
                },
            ];
        });
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        let tag = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .map(|row| row.model_tag.clone())
        };
        assert_eq!(tag("codex/undeclared"), Some(String::new()));
        assert_eq!(tag("codex/declared"), Some("plus".to_owned()));
        assert_eq!(tag("codex/older-server"), Some("pro".to_owned()));
    }

    fn fleet_snapshot(snapshot_id: &str) -> client::FleetMonitorSnapshot {
        let mut snapshot = client::FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".to_owned(),
            version: 1,
            snapshot_id: snapshot_id.to_owned(),
            ..Default::default()
        };
        for pool_name in ["claude", "codex"] {
            let mut pool = client::FleetPoolSnapshot {
                pool: pool_name.to_owned(),
                ..Default::default()
            };
            pool.status.pool = pool_name.to_owned();
            pool.sessions.pool = pool_name.to_owned();
            pool.throughput_1h.pool = pool_name.to_owned();
            snapshot.pools.insert(pool_name.to_owned(), pool);
        }
        snapshot
    }

    fn sub_account(name: &str, cap_5h: f64, cap_7d: f64, available: bool) -> AccountStatus {
        AccountStatus {
            name: name.to_owned(),
            provider: "anthropic".to_owned(),
            status: if available { "available" } else { "cooling" }.to_owned(),
            available,
            capacity: Some(Capacity {
                est_cap_5h: (cap_5h > 0.0).then_some(cap_5h),
                est_cap_7d: (cap_7d > 0.0).then_some(cap_7d),
                calibrated_5h: true,
                calibrated_7d: true,
                window_secs_5h: 18_000,
                window_secs_7d: 604_800,
            }),
            ..Default::default()
        }
    }

    fn bucket(ts: u64, f: impl FnOnce(&mut WireBucket)) -> WireBucket {
        let mut bucket = WireBucket {
            ts,
            ..Default::default()
        };
        f(&mut bucket);
        bucket
    }

    /// D9: the pure banner precedence — client-local transport truth outranks
    /// daemon truth, daemon states map to their tones, and an absent object
    /// renders a dim explainer rather than a verdict.
    #[test]
    fn throughput_skew_extremes_saturate_only_at_display_boundaries() {
        let exact_i64_max = i64::MAX.unsigned_abs();
        let exact_i64_min_magnitude = i64::MIN.unsigned_abs();
        assert_eq!(
            throughput_clock_skew_ms(exact_i64_max, 0),
            i64::MAX,
            "the exact positive i64 boundary is retained"
        );
        assert_eq!(
            throughput_clock_skew_ms(0, exact_i64_min_magnitude),
            i64::MIN,
            "the exact negative i64 boundary is retained"
        );
        assert_eq!(throughput_clock_skew_ms(u64::MAX, 0), i64::MAX);
        assert_eq!(throughput_clock_skew_ms(0, u64::MAX), i64::MIN);

        let mut a = app();
        let response = |server_now_ms| ThroughputResponse {
            pool: "claude".to_owned(),
            now_ms: server_now_ms,
            window_secs: 3_600,
            ..Default::default()
        };
        a.ingest_throughput(response(u64::MAX), 0);
        assert_eq!(a.thr_skew_ms, i64::MAX);
        // `now_ms == 0` is the legacy missing-stamp sentinel, so use the
        // smallest real server stamp to exercise the complete negative range.
        a.ingest_throughput(response(1), u64::MAX);
        assert_eq!(a.thr_skew_ms, i64::MIN);

        assert_eq!(
            throughput_server_now_ms(exact_i64_min_magnitude, i64::MIN),
            0,
            "the exact lower u64 boundary is retained"
        );
        assert_eq!(throughput_server_now_ms(0, i64::MIN), 0);
        assert_eq!(
            throughput_server_now_ms(u64::MAX, i64::MIN),
            exact_i64_max,
            "in-range reconstruction remains exact"
        );
        assert_eq!(
            throughput_server_now_ms(u64::MAX, i64::MAX),
            u64::MAX,
            "positive reconstruction overflow saturates at the display boundary"
        );

        a.thr_skew_ms = i64::MIN;
        assert_eq!(a.thr_now_secs(0), 0);
        a.thr_skew_ms = i64::MAX;
        assert_eq!(a.thr_now_secs(u64::MAX), u64::MAX / 1_000);
    }

    #[test]
    fn throughput_skew_source_binding_rejects_truncation_and_overflow_sabotage() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production
                .contains("let exact = i128::from(server_now_ms) - i128::from(monitor_now_ms);")
                && production.contains("exact.clamp(i128::from(i64::MIN), i128::from(i64::MAX))")
                && production
                    .contains("let exact = i128::from(monitor_now_ms) + i128::from(skew_ms);")
                && production.contains("exact.clamp(0, i128::from(u64::MAX))")
                && production
                    .contains("self.thr_skew_ms = throughput_clock_skew_ms(t.now_ms, now_ms);")
                && production.contains("throughput_server_now_ms(now_ms, self.thr_skew_ms) / 1_000")
                && !production.contains("t.now_ms as i64 - now_ms as i64")
                && !production.contains("now_ms as i64 + self.thr_skew_ms")
        }

        let source = include_str!("model.rs");
        assert!(contract(source));

        let ingest_sabotage = source.replacen(
            "self.thr_skew_ms = throughput_clock_skew_ms(t.now_ms, now_ms);",
            "self.thr_skew_ms = t.now_ms as i64 - now_ms as i64;",
            1,
        );
        assert_ne!(
            ingest_sabotage, source,
            "ingest truncation sabotage premise is present"
        );
        assert!(
            !contract(&ingest_sabotage),
            "restoring pre-subtraction u64-to-i64 casts must turn the detector red"
        );

        let reconstruction_sabotage = source.replacen(
            "throughput_server_now_ms(now_ms, self.thr_skew_ms) / 1_000",
            "((now_ms as i64 + self.thr_skew_ms).max(0) as u64) / 1_000",
            1,
        );
        assert_ne!(
            reconstruction_sabotage, source,
            "display reconstruction overflow sabotage premise is present"
        );
        assert!(
            !contract(&reconstruction_sabotage),
            "restoring signed display-clock addition must turn the detector red"
        );
    }

    fn wire_session(key: &str, downgraded: u64, tok_per_min: f64) -> WireSession {
        WireSession {
            key: key.to_owned(),
            trace: format!("host/wt/{key}"),
            downgraded_5m: downgraded,
            tok_per_min,
            req_count: 1,
            ..Default::default()
        }
    }

    // -- burn math -----------------------------------------------------------

    #[test]
    fn burn_math_including_zero_budget() {
        // Zero budget: clean state burns 0, ANY consumption is infinite.
        assert_eq!(burn_rate(0.0, 0.0, 3_600.0, 3_600.0), 0.0);
        assert!(burn_rate(1.0, 0.0, 3_600.0, 3_600.0).is_infinite());
        // Half the budget consumed over the full window = 0.5x.
        assert!((burn_rate(2.5, 5.0, 3_600.0, 3_600.0) - 0.5).abs() < 1e-9);
        // Same consumption in half the time = 1.0x (on pace to exhaust).
        assert!((burn_rate(2.5, 5.0, 1_800.0, 3_600.0) - 1.0).abs() < 1e-9);
        // Elapsed clamps at 60s so a fresh monitor can't divide by ~0.
        assert!(burn_rate(1.0, 10.0, 0.0, 3_600.0).is_finite());

        assert_eq!(fmt_burn(f64::INFINITY), "∞");
        assert_eq!(fmt_burn(0.94), "0.9x");

        assert_eq!(remaining_frac(0.0, 0.0), 1.0);
        assert_eq!(remaining_frac(1.0, 0.0), 0.0);
        assert!((remaining_frac(2.0, 8.0) - 0.75).abs() < 1e-9);
        assert_eq!(remaining_frac(20.0, 8.0), 0.0);
    }

    // -- counter ring / restart guard ----------------------------------------

    fn status_attempts(attempts: u64) -> Box<StatusResponse> {
        status(|s| {
            s.pressure = Pressure {
                phase: "closed".to_owned(),
                upstream_attempts_total: attempts,
                ..Default::default()
            };
        })
    }

    #[test]
    fn counter_rates_and_restart_guard() {
        let mut a = app();
        a.apply(Fetched::Status(status_attempts(100)), NOW);
        a.apply(Fetched::Status(status_attempts(160)), NOW + 30_000);
        let p = a.pipeline().expect("pipeline after status");
        // 60 attempts over 30s → 120/min.
        assert!((p.attempts_per_min - 120.0).abs() < 1e-6);

        // Counter went backwards → server restarted → baseline resets, the
        // rate reads 0 instead of a huge negative/wrapped value.
        a.apply(Fetched::Status(status_attempts(10)), NOW + 60_000);
        let p = a.pipeline().unwrap();
        assert_eq!(p.attempts_per_min, 0.0);

        // And starts counting again from the new baseline.
        a.apply(Fetched::Status(status_attempts(40)), NOW + 90_000);
        let p = a.pipeline().unwrap();
        assert!((p.attempts_per_min - 60.0).abs() < 1e-6);
    }

    // -- capacity binding selection -------------------------------------------

    #[test]
    fn capacity_binding_picks_per_account_min() {
        // rate_5h = 3M/300 = 10k tok/min; rate_7d = 50.4M/10080 = 5k tok/min.
        let a = sub_account("claude/a", 3_000_000.0, 50_400_000.0, true);
        let accounts = vec![a];
        let five = compute_capacity(&accounts, CapWindow::FiveHour, NOW, 0.0).unwrap();
        assert!((five.theoretical_tok_min - 10_000.0).abs() < 1e-6);
        let seven = compute_capacity(&accounts, CapWindow::SevenDay, NOW, 0.0).unwrap();
        assert!((seven.theoretical_tok_min - 5_000.0).abs() < 1e-6);
        let binding = compute_capacity(&accounts, CapWindow::Binding, NOW, 0.0).unwrap();
        assert!((binding.theoretical_tok_min - 5_000.0).abs() < 1e-6);
        assert!(binding.binding_is_7d);
    }

    #[test]
    fn capacity_cooling_loss_and_recovery() {
        let mut cooling = sub_account("claude/b", 3_000_000.0, 0.0, false);
        cooling.cooldown_until_ms = NOW + 4_000;
        let accounts = vec![sub_account("claude/a", 3_000_000.0, 0.0, true), cooling];
        let v = compute_capacity(&accounts, CapWindow::Binding, NOW, 5_000.0).unwrap();
        assert!((v.theoretical_tok_min - 20_000.0).abs() < 1e-6);
        assert!((v.usable_tok_min - 10_000.0).abs() < 1e-6);
        assert_eq!(v.cooling_count, 1);
        assert!((v.cooling_loss_tok_min - 10_000.0).abs() < 1e-6);
        assert_eq!(v.next_recovery_secs, Some(4));
        assert!((v.measured_of_usable_frac - 0.5).abs() < 1e-6);
        assert!((v.headroom_frac - 0.75).abs() < 1e-6);
        assert!(v.approx);

        // API-lane accounts (no capacity block / null caps) are invisible.
        let api_only = vec![AccountStatus {
            name: "claude/api-overflow".to_owned(),
            provider: "anthropic-api".to_owned(),
            available: true,
            ..Default::default()
        }];
        assert!(compute_capacity(&api_only, CapWindow::Binding, NOW, 0.0).is_none());
    }

    // -- session state precedence + sorting -----------------------------------

    #[test]
    fn session_state_precedence() {
        // Down beats everything.
        assert_eq!(session_state(1, true, 5, 5, 5), SessionState::Down);
        // Cooling beats Paid/Clf.
        assert_eq!(session_state(0, true, 5, 5, 5), SessionState::Cooling);
        // Paid beats Clf.
        assert_eq!(session_state(0, false, 2, 5, 5), SessionState::Paid);
        // Clf only when EVERY request was a classifier side-call.
        assert_eq!(session_state(0, false, 0, 5, 5), SessionState::Clf);
        assert_eq!(session_state(0, false, 0, 4, 5), SessionState::Ok);
        assert_eq!(session_state(0, false, 0, 0, 0), SessionState::Ok);
    }

    #[test]
    fn session_sorting_downgraded_first_then_tokens() {
        let mut ws = vec![
            wire_session("fast", 0, 9_000.0),
            wire_session("slow-down", 2, 100.0),
            wire_session("slow", 0, 50.0),
            wire_session("fast-down", 1, 500.0),
        ];
        sort_wire_sessions(&mut ws);
        let keys: Vec<&str> = ws.iter().map(|w| w.key.as_str()).collect();
        assert_eq!(keys, vec!["fast-down", "slow-down", "fast", "slow"]);
    }

    // -- event transition detection -------------------------------------------

    #[test]
    fn events_cooldown_enter_leave_and_phase_change() {
        let mut a = app();
        // Snapshot 1: healthy account, closed phase.
        a.apply(
            Fetched::Status(status(|s| {
                s.accounts = vec![sub_account("claude/a", 3e6, 0.0, true)];
                s.pressure.phase = "closed".to_owned();
            })),
            NOW,
        );
        assert!(a.events().is_empty());

        // Snapshot 2: account cooling (exhausted 5h), phase → spilling,
        // spill fraction stepped by > 0.05.
        a.apply(
            Fetched::Status(status(|s| {
                let mut acct = sub_account("claude/a", 3e6, 0.0, false);
                acct.status_5h = Some("exhausted".to_owned());
                acct.cooldown_until_ms = NOW + 44 * 60_000;
                s.accounts = vec![acct];
                s.pressure.phase = "spilling".to_owned();
                s.pressure.spill_fraction = 0.10;
            })),
            NOW + 1_000,
        );
        let msgs: Vec<String> = a.events().iter().map(|e| e.msg.clone()).collect();
        assert!(
            msgs.iter()
                .any(|m| m.contains("cooldown entered (exhausted")),
            "missing cooldown event in {msgs:?}"
        );
        assert!(msgs.iter().any(|m| m.contains("phase closed → spilling")));
        assert!(msgs.iter().any(|m| m.contains("spill 0.0% → 10.0%")));
        let cooldown = a
            .events()
            .iter()
            .find(|e| e.msg.contains("cooldown entered"))
            .unwrap();
        assert_eq!(cooldown.level, EventLevel::Warn);
        assert_eq!(cooldown.scope, "claude/a");

        // Snapshot 3: back to available → cooldown ended (INFO).
        a.apply(
            Fetched::Status(status(|s| {
                s.accounts = vec![sub_account("claude/a", 3e6, 0.0, true)];
                s.pressure.phase = "spilling".to_owned();
                s.pressure.spill_fraction = 0.10;
            })),
            NOW + 2_000,
        );
        let newest = &a.events()[0];
        assert_eq!(newest.msg, "cooldown ended");
        assert_eq!(newest.level, EventLevel::Info);
    }

    #[test]
    fn events_quarantine_set_and_cleared() {
        let mut a = app();
        let healthy = || {
            status(|s| {
                s.accounts = vec![AccountStatus {
                    name: "claude/q".to_owned(),
                    provider: "anthropic".to_owned(),
                    status: "available".to_owned(),
                    available: true,
                    ..Default::default()
                }];
            })
        };
        a.apply(Fetched::Status(healthy()), NOW);
        a.apply(
            Fetched::Status(status(|s| {
                s.accounts = vec![AccountStatus {
                    name: "claude/q".to_owned(),
                    provider: "anthropic".to_owned(),
                    status: "reauth_required".to_owned(),
                    auth_failed: true,
                    ..Default::default()
                }];
            })),
            NOW + 1_000,
        );
        assert_eq!(a.events()[0].msg, "quarantined (invalid_grant)");
        assert_eq!(a.events()[0].level, EventLevel::Error);
        a.apply(Fetched::Status(healthy()), NOW + 2_000);
        assert_eq!(a.events()[0].msg, "quarantine cleared");
    }

    #[test]
    fn events_budget_crossings_fire_once() {
        let mut a = app();
        let with_spend = |spend: f64| {
            status(move |s| {
                s.overflow = Some(Overflow {
                    enabled: true,
                    account: Some("claude/api".to_owned()),
                    daily_budget_usd: 100.0,
                    spend_today_usd: spend,
                    reserved_today_usd: 0.0,
                    spent_fraction: 0.0,
                    budget_alert_level_pct: 0,
                    // The four budget-authority fields stay absent: these
                    // fixtures model the pre-additive wire.
                    ..Default::default()
                });
            })
        };
        a.apply(Fetched::Status(with_spend(10.0)), NOW);
        assert!(a.events().is_empty());
        a.apply(Fetched::Status(with_spend(60.0)), NOW + 1_000);
        assert_eq!(a.events().len(), 1);
        assert!(a.events()[0].msg.contains("50% committed"));
        assert!(a.events()[0]
            .msg
            .contains("$60.00 settled + $0.00 held = $60.00 of $100"));
        // Same fraction again → no duplicate.
        a.apply(Fetched::Status(with_spend(60.0)), NOW + 2_000);
        assert_eq!(a.events().len(), 1);
        // 80 and 95 cross in one step → two more events, 95% is ERROR.
        a.apply(Fetched::Status(with_spend(96.0)), NOW + 3_000);
        assert_eq!(a.events().len(), 3);
        assert!(a.events().iter().any(|e| e.level == EventLevel::Error));
        // Daily reset (spend back to 0) re-arms the thresholds.
        a.apply(Fetched::Status(with_spend(0.0)), NOW + 4_000);
        a.apply(Fetched::Status(with_spend(55.0)), NOW + 5_000);
        assert_eq!(a.events().len(), 4);
    }

    #[test]
    fn events_downgrade_and_client_errors() {
        let mut a = app();
        // Downgraded session appears → ERROR event with the session scope.
        a.apply(
            Fetched::Sessions(SessionsResponse {
                pool: "claude".to_owned(),
                now_ms: NOW,
                sessions: vec![WireSession {
                    key: "k1".to_owned(),
                    trace: "host/throttle/claude-2/main".to_owned(),
                    model: "claude-opus-4-8".to_owned(),
                    requested_model: "claude-fable-5".to_owned(),
                    downgraded_5m: 3,
                    req_count: 3,
                    ..Default::default()
                }],
            }),
            NOW,
        );
        let e = &a.events()[0];
        assert_eq!(e.level, EventLevel::Error);
        assert_eq!(e.scope, "throttle/claude-2");
        assert!(e.msg.contains("downgraded fable-5 → opus-4-8"));
        // Same count re-observed → no duplicate event.
        let n = a.events().len();
        a.apply(
            Fetched::Sessions(SessionsResponse {
                pool: "claude".to_owned(),
                now_ms: NOW + 2_000,
                sessions: vec![WireSession {
                    key: "k1".to_owned(),
                    trace: "host/throttle/claude-2/main".to_owned(),
                    model: "claude-opus-4-8".to_owned(),
                    requested_model: "claude-fable-5".to_owned(),
                    downgraded_5m: 3,
                    req_count: 4,
                    ..Default::default()
                }],
            }),
            NOW + 2_000,
        );
        assert_eq!(a.events().len(), n);

        // Client-visible errors: first throughput is a baseline, growth in
        // the newest bucket and later buckets count.
        let now_secs = NOW / 1000;
        let m0 = now_secs / 60 * 60;
        let thr = |buckets: Vec<WireBucket>| ThroughputResponse {
            pool: "claude".to_owned(),
            bucket_secs: 60,
            window_secs: 3_600,
            buckets,
            ..Default::default()
        };
        a.apply(
            Fetched::Throughput(thr(vec![bucket(m0, |b| b.client_errors = 2)])),
            NOW,
        );
        let n = a.events().len(); // baseline: no event for pre-existing errors
        a.apply(
            Fetched::Throughput(thr(vec![
                bucket(m0, |b| b.client_errors = 3),
                bucket(m0 + 60, |b| b.client_errors = 4),
            ])),
            NOW + 5_000,
        );
        assert_eq!(a.events().len(), n + 1);
        assert!(a.events()[0].msg.contains("client-visible 429 ×5"));
    }

    #[test]
    fn client_error_counter_helper() {
        let mut mark = None;
        let b1 = vec![bucket(600, |b| b.client_errors = 2)];
        assert_eq!(count_new_client_errors(&mut mark, &b1), 0); // baseline
        let b2 = vec![
            bucket(600, |b| b.client_errors = 5),
            bucket(660, |b| b.client_errors = 1),
        ];
        assert_eq!(count_new_client_errors(&mut mark, &b2), 4); // +3 grown, +1 new
        assert_eq!(count_new_client_errors(&mut mark, &b2), 0); // steady
                                                                // Old buckets aging out of the window never count negative.
        let b3 = vec![bucket(660, |b| b.client_errors = 1)];
        assert_eq!(count_new_client_errors(&mut mark, &b3), 0);
    }

    // -- traffic normalization -------------------------------------------------

    #[test]
    fn traffic_view_normalization() {
        let t = ThroughputResponse {
            pool: "claude".to_owned(),
            bucket_secs: 60,
            window_secs: 3_600,
            now_ms: 0,
            buckets: vec![
                bucket(600, |b| {
                    b.sub_in = 1_000;
                    b.sub_cache_in = 1_500;
                    b.sub_out = 500;
                    b.attempts = 10;
                    b.n429 = 1;
                }),
                bucket(660, |b| {
                    b.sub_in = 2_000;
                    b.sub_cache_in = 3_000;
                    b.sub_out = 1_000;
                    b.paid_in = 400;
                    b.paid_cache_in = 500;
                    b.paid_out = 100;
                }),
            ],
            totals: bucket(0, |b| {
                b.sub_in = 3_000;
                b.sub_cache_in = 4_500;
                b.sub_out = 1_500;
                b.paid_in = 400;
                b.paid_cache_in = 500;
                b.paid_out = 100;
                b.attempts = 10;
                b.n429 = 1;
                b.paid_usd = 0.25;
            }),
        };
        let v = build_traffic_view(&t, TrafficWindow::H1);
        assert_eq!(v.buckets.len(), 2);
        assert_eq!(v.buckets[0].sub_tok, 3_000);
        assert!((v.buckets[0].r429_rate - 0.1).abs() < 1e-9);
        assert_eq!(v.buckets[1].paid_tok, 1_000);
        assert_eq!(v.buckets[1].r429_rate, 0.0);
        // Peak = tallest stacked bucket (sub+paid), timestamp in ms.
        assert!((v.peak_tok_min - 7_000.0).abs() < 1e-9);
        assert_eq!(v.peak_at_ms, 660_000);
        assert_eq!(v.totals.tok, 10_000);
        assert_eq!(v.totals.sub_tok, 9_000);
        assert_eq!(v.totals.paid_tok, 1_000);
        assert!((v.totals.r429_rate - 0.1).abs() < 1e-9);
        assert!((v.totals.paid_usd - 0.25).abs() < 1e-9);
    }

    // -- fallback session grouping ----------------------------------------------

    fn req(ts_ms: u64, session_id: &str, trace: &str, f: impl FnOnce(&mut ReqLog)) -> ReqLog {
        let mut r = ReqLog {
            ts_ms,
            account: "claude/main".to_owned(),
            model: "claude-fable-5".to_owned(),
            requested_model: "claude-fable-5".to_owned(),
            session_id: session_id.to_owned(),
            trace: trace.to_owned(),
            input_tokens: 100,
            output_tokens: 50,
            ..Default::default()
        };
        f(&mut r);
        r
    }

    #[test]
    fn group_recent_requests_groups_and_detects_downgrade() {
        let reqs = vec![
            // Newest first, like the server ring.
            req(NOW - 1_000, "sess-1", "host/wt/s1/main", |r| {
                r.model = "claude-opus-4-8".to_owned(); // downgraded
                r.cache_read_tokens = 500;
                r.cache_creation_tokens = 50;
            }),
            req(NOW - 2_000, "sess-1", "host/wt/s1/main", |r| {
                r.cache_read_tokens = 500;
                r.cache_creation_tokens = 50;
            }),
            req(NOW - 3_000, "", "", |r| r.classifier = true), // untraced
            req(NOW - 4_000, "", "", |_| {}),                  // untraced
        ];
        let groups = group_recent_requests(&reqs, NOW);
        assert_eq!(groups.len(), 2);
        let s1 = groups.iter().find(|g| g.session_id == "sess-1").unwrap();
        assert_eq!(s1.req_count, 2);
        assert_eq!(s1.downgraded_5m, 1);
        // 2 cache-heavy rows × 700 total tokens over the 5m window → 280
        // tok/min. The old uncached-input-plus-output basis yielded only 60.
        assert!((s1.tok_per_min - 280.0).abs() < 1e-9);
        // Newest row names the session's served model.
        assert_eq!(s1.model, "claude-opus-4-8");
        let untraced = groups.iter().find(|g| g.trace == "(untraced)").unwrap();
        assert_eq!(untraced.req_count, 2);
        assert_eq!(untraced.classifier_count, 1);
    }

    #[test]
    fn sessions_fallback_kicks_in_after_404() {
        let mut a = app();
        a.apply(
            Fetched::Status(status(|s| {
                s.recent_requests = vec![req(NOW - 1_000, "sess-9", "host/wt/s9/main", |_| {})];
            })),
            NOW,
        );
        // /sessions answered 404 (older server) → connection stays Live and
        // the rows come from the request ring.
        a.apply(
            Fetched::Error {
                endpoint: client::Endpoint::Sessions,
                connect: false,
            },
            NOW + 100,
        );
        assert_eq!(a.conn, ConnState::Live);
        assert_eq!(a.session_rows().len(), 1);
        assert_eq!(a.session_rows()[0].display, "wt/s9");
    }

    // -- pipeline: arrival rate + paid split -------------------------------------

    #[test]
    fn req_per_min_prefers_throughput_then_ring() {
        let mut a = app();
        // No throughput yet → fall back to counting the ring over 60s.
        a.apply(
            Fetched::Status(status(|s| {
                s.recent_requests = vec![
                    req(NOW - 1_000, "x", "", |_| {}),
                    req(NOW - 30_000, "x", "", |r| r.paid = true),
                    req(NOW - 120_000, "x", "", |_| {}), // outside 60s
                ];
            })),
            NOW,
        );
        let p = a.pipeline().unwrap();
        assert!((p.req_per_min - 2.0).abs() < 1e-9);
        assert!((p.paid_pct - 50.0).abs() < 1e-9);
        assert!((p.subs_pct - 50.0).abs() < 1e-9);

        // With fresh 1h throughput: 2-minute bucket average wins.
        let cur_min = NOW / 60_000 * 60; // bucket ts in secs
        a.apply(
            Fetched::Throughput(ThroughputResponse {
                pool: "claude".to_owned(),
                bucket_secs: 60,
                window_secs: 3_600,
                buckets: vec![
                    bucket(cur_min - 60, |b| b.reqs = 10),
                    bucket(cur_min - 120, |b| b.reqs = 30),
                ],
                ..Default::default()
            }),
            NOW,
        );
        let p = a.pipeline().unwrap();
        assert!((p.req_per_min - 20.0).abs() < 1e-9);
    }

    #[test]
    fn paid_split_defaults_to_all_subscription() {
        assert_eq!(paid_split_pct(&[], NOW), (100.0, 0.0));
    }

    #[test]
    fn partial_current_bucket_does_not_defeat_ring_fallback() {
        let mut a = app();
        a.apply(
            Fetched::Status(status(|s| {
                s.recent_requests = vec![
                    req(NOW - 1_000, "x", "", |_| {}),
                    req(NOW - 5_000, "x", "", |_| {}),
                ];
            })),
            NOW,
        );
        // The only bucket is the in-progress current minute (a burst just
        // started after an idle spell). It must NOT satisfy the "recent
        // bucket" check — the ring fallback shows the real arrival rate.
        let cur_min = NOW / 60_000 * 60;
        a.apply(
            Fetched::Throughput(ThroughputResponse {
                pool: "claude".to_owned(),
                bucket_secs: 60,
                window_secs: 3_600,
                buckets: vec![bucket(cur_min, |b| b.reqs = 2)],
                ..Default::default()
            }),
            NOW + 1_000,
        );
        let p = a.pipeline().unwrap();
        assert!(
            (p.req_per_min - 2.0).abs() < 1e-9,
            "expected ring fallback 2.0, got {}",
            p.req_per_min
        );
    }

    #[test]
    fn sessions_by_pool_includes_the_other_pool() {
        let mut a = app();
        a.apply(Fetched::Status(status(|_| {})), NOW);
        a.apply(
            Fetched::Sessions(SessionsResponse {
                pool: "claude".to_owned(),
                now_ms: NOW,
                sessions: vec![wire_session("a", 0, 1.0), wire_session("b", 0, 1.0)],
            }),
            NOW,
        );
        // A payload for the NON-selected pool feeds the cockpit split
        // instead of being dropped.
        a.apply(
            Fetched::Sessions(SessionsResponse {
                pool: "codex".to_owned(),
                now_ms: NOW,
                sessions: vec![
                    wire_session("c", 0, 1.0),
                    wire_session("d", 0, 1.0),
                    wire_session("e", 0, 1.0),
                ],
            }),
            NOW + 100,
        );
        let p = a.pipeline().unwrap();
        assert_eq!(p.sessions_active, 5);
        assert_eq!(
            p.sessions_by_pool,
            vec![("claude".to_owned(), 2), ("codex".to_owned(), 3)]
        );
        // The other pool's rows never leak into the Sessions tab itself.
        assert_eq!(a.session_rows().len(), 2);
    }

    #[test]
    fn sessions_by_pool_includes_every_other_native_pool() {
        let mut a = app();
        a.apply(Fetched::Status(status(|_| {})), NOW);
        for (pool, count) in [
            ("claude", 1usize),
            ("codex", 2),
            ("kimi", 3),
            ("deepseek", 4),
        ] {
            a.apply(
                Fetched::Sessions(SessionsResponse {
                    pool: pool.to_owned(),
                    now_ms: NOW,
                    sessions: (0..count)
                        .map(|index| wire_session(&format!("{pool}-{index}"), 0, 1.0))
                        .collect(),
                }),
                NOW + count as u64,
            );
        }

        let pipeline = a.pipeline().expect("status builds the cockpit pipeline");
        assert_eq!(pipeline.sessions_active, 10);
        assert_eq!(
            pipeline.sessions_by_pool,
            vec![
                ("claude".to_owned(), 1),
                ("codex".to_owned(), 2),
                ("deepseek".to_owned(), 4),
                ("kimi".to_owned(), 3),
            ],
            "adding a native pool must retain every non-selected pool count"
        );
        assert_eq!(
            a.session_rows().len(),
            1,
            "non-selected session payloads feed only the split, not the selected tab"
        );
    }

    #[test]
    fn budgets_elapsed_comes_from_server_uptime_not_bucket_presence() {
        let mut a = app();
        // Server up for a full hour (status fixture: started NOW-1h), quiet
        // for 55 minutes, then 2 client errors in the last 5 minutes. The
        // burn must read consumption over the covered hour (0.5x of a
        // 4/hour budget), not over the burst span.
        a.apply(
            Fetched::Status(status(|s| {
                s.budgets.client_errors_per_hour = 4.0;
            })),
            NOW,
        );
        let cur_min = NOW / 60_000 * 60;
        a.apply(
            Fetched::Throughput(ThroughputResponse {
                pool: "claude".to_owned(),
                bucket_secs: 60,
                window_secs: 3_600,
                buckets: vec![bucket(cur_min - 120, |b| b.client_errors = 2)],
                totals: bucket(0, |b| b.client_errors = 2),
                ..Default::default()
            }),
            NOW,
        );
        let row = &a.error_budgets()[0];
        assert_eq!(row.name, "client-visible errors");
        assert!(
            (row.burn - 0.5).abs() < 1e-9,
            "expected 0.5x burn, got {}",
            row.burn
        );
    }

    #[test]
    fn paid_rate_scales_to_server_uptime() {
        let mut a = app();
        // Server up only 20 minutes with $3 paid spend → true pace $9/h.
        a.apply(
            Fetched::Status(status(|s| {
                s.started_ms = NOW - 20 * 60_000;
                s.overflow = Some(Overflow {
                    enabled: true,
                    account: Some("claude/api".to_owned()),
                    daily_budget_usd: 100.0,
                    spend_today_usd: 3.0,
                    reserved_today_usd: 0.0,
                    spent_fraction: 0.0,
                    budget_alert_level_pct: 0,
                    // The four budget-authority fields stay absent: these
                    // fixtures model the pre-additive wire.
                    ..Default::default()
                });
            })),
            NOW,
        );
        a.apply(
            Fetched::Throughput(ThroughputResponse {
                pool: "claude".to_owned(),
                bucket_secs: 60,
                window_secs: 3_600,
                totals: bucket(0, |b| b.paid_usd = 3.0),
                ..Default::default()
            }),
            NOW,
        );
        let row = a
            .error_budgets()
            .into_iter()
            .find(|r| r.name == "paid budget committed")
            .unwrap();
        assert!(
            row.burn_display.starts_with("$9.00/h"),
            "expected $9.00/h pace, got {}",
            row.burn_display
        );
        assert!((row.burn - 9.0 * 24.0 / 100.0).abs() < 1e-9);
        let p = a.pipeline().unwrap();
        assert!((p.paid_usd_per_hour - 9.0).abs() < 1e-9);
    }

    #[test]
    fn account_tok_per_min_scales_to_ring_coverage() {
        // A full 200-entry ring spanning only 2 minutes: tokens must be
        // averaged over the 2 covered minutes, not a fictional 5.
        let reqs: Vec<ReqLog> = (0..200)
            .map(|i| {
                req(NOW - (i as u64) * 600, "x", "", |r| {
                    r.input_tokens = 1;
                    r.cache_read_tokens = 98;
                    r.cache_creation_tokens = 1;
                    r.output_tokens = 0;
                    r.duration_ms = 0;
                })
            })
            .collect();
        assert_eq!(reqs[0].token_spend().total_tokens(), 100);
        let rate = account_tok_per_min(&reqs, "claude/main", NOW);
        // 200 rows × 100 tokens over 119.4s of coverage (min window 60s →
        // window = max(60s, 119.4s) = 119.4s ⇒ ~10,050 tok/min).
        let covered_min = (199.0 * 600.0) / 60_000.0;
        let expected = 20_000.0 / covered_min;
        assert!(
            (rate - expected).abs() < 1e-6,
            "expected {expected}, got {rate}"
        );

        // Non-full ring: the full 5-minute window applies.
        let reqs: Vec<ReqLog> = (0..10)
            .map(|i| {
                req(NOW - (i as u64) * 600, "x", "", |r| {
                    r.input_tokens = 1;
                    r.cache_read_tokens = 98;
                    r.cache_creation_tokens = 1;
                    r.output_tokens = 0;
                    r.duration_ms = 0;
                })
            })
            .collect();
        let rate = account_tok_per_min(&reqs, "claude/main", NOW);
        assert!((rate - 1_000.0 / 5.0).abs() < 1e-9);
    }

    // -- account rows -------------------------------------------------------------

    #[test]
    fn account_rows_glyphs_and_paid_lane_last() {
        let mut a = app();
        a.apply(
            Fetched::Status(status(|s| {
                s.overflow = Some(Overflow {
                    enabled: true,
                    account: Some("claude/api-overflow".to_owned()),
                    daily_budget_usd: 500.0,
                    spend_today_usd: 3.10,
                    reserved_today_usd: 0.85,
                    spent_fraction: 0.0,
                    budget_alert_level_pct: 0,
                    // The four budget-authority fields stay absent: these
                    // fixtures model the pre-additive wire.
                    ..Default::default()
                });
                s.accounts = vec![
                    AccountStatus {
                        name: "claude/api-overflow".to_owned(),
                        provider: "anthropic-api".to_owned(),
                        status: "available".to_owned(),
                        available: true,
                        admission: Some(Admission {
                            in_flight: 4,
                            limit: 4.0,
                            recent_429: 0.0,
                            rpm: 9.0,
                        }),
                        ..Default::default()
                    },
                    sub_account("claude/main", 3e6, 0.0, true),
                    {
                        let mut c = sub_account("claude/cool", 3e6, 0.0, false);
                        c.cooldown_until_ms = NOW + 3_000;
                        c
                    },
                    AccountStatus {
                        name: "claude/quarantined".to_owned(),
                        provider: "anthropic".to_owned(),
                        status: "reauth_required".to_owned(),
                        auth_failed: true,
                        ..Default::default()
                    },
                ];
            })),
            NOW,
        );
        let rows = a.account_rows();
        assert_eq!(rows.len(), 4);
        // Paid lane sorted last, flagged, with spend.
        let last = rows.last().unwrap();
        assert_eq!(last.name, "claude/api-overflow");
        assert!(last.paid_lane);
        assert!(!last.subscription);
        assert_eq!(last.glyph, AccountGlyph::Paid);
        assert!(last.spend_display.as_deref().unwrap().contains("$3.10"));

        let by_name = |n: &str| rows.iter().find(|r| r.name == n).unwrap();
        assert_eq!(by_name("claude/main").glyph, AccountGlyph::Ok);
        assert!(by_name("claude/main").subscription);
        let cool = by_name("claude/cool");
        assert_eq!(cool.glyph, AccountGlyph::Cooling);
        assert_eq!(cool.cool_note.as_deref(), Some("burst→ 3s"));
        let quar = by_name("claude/quarantined");
        assert_eq!(quar.glyph, AccountGlyph::Failed);
        assert!(quar.quarantine_note.is_some());
    }

    #[test]
    fn cooling_note_prefers_exhausted_window() {
        let mut a = sub_account("claude/x", 3e6, 0.0, false);
        a.cooldown_until_ms = NOW + 3_000;
        a.status_5h = Some("exhausted".to_owned());
        a.reset_5h = Some((NOW + 44 * 60_000) / 1000);
        assert_eq!(cooling_note(&a, NOW), "5h reset 44m");
        a.status_5h = None;
        assert_eq!(cooling_note(&a, NOW), "burst→ 3s");
        a.quota_exhausted = true;
        a.exhaustion_reset = Some((NOW + 35 * 60 * 60_000) / 1_000);
        assert_eq!(cooling_note(&a, NOW), "quota reset 1d11h");
    }

    // -- display helpers ------------------------------------------------------------

    #[test]
    fn display_and_model_helpers() {
        assert_eq!(
            session_display("host/throttle/claude-1/main", ""),
            "throttle/claude-1"
        );
        assert_eq!(session_display("", "0123456789abcdef"), "01234567");
        assert_eq!(session_display("", ""), "(untraced)");
        assert_eq!(session_display("short", ""), "short");
        assert_eq!(agent_display("explore-a3f", "host/w/s/main"), "explore-a3f");
        assert_eq!(agent_display("", "host/w/s/main"), "main");
        assert_eq!(agent_display("", "host/w/s"), "");
        assert_eq!(
            trace_worktree("host/throttle/claude-1"),
            Some("throttle".to_owned())
        );
        assert_eq!(trace_worktree(""), None);
        assert_eq!(short_model("claude-fable-5"), "fable-5");
        assert_eq!(short_model("claude-opus-4-8-20250915"), "opus-4-8");
        assert_eq!(short_model("gpt-5-codex"), "gpt-5-codex");
    }

    // -- key handling ------------------------------------------------------------------

    fn key(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }

    #[test]
    fn capacity_tab_is_sixth() {
        assert_eq!(Tab::from_index(5), Tab::Capacity);
        let mut app = App::new_for_test();
        app.handle_key('6'); // number-key 6 selects the 6th tab
        assert_eq!(app.tab, Tab::Capacity);
    }

    #[test]
    fn reserved_tab_is_seventh_and_wraps_in_both_directions() {
        assert_eq!(Tab::from_index(6), Tab::Reserved);
        let mut app = App::new_for_test();
        app.handle_key('7');
        assert_eq!(app.tab, Tab::Reserved);
        app.on_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Cockpit);
        app.on_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT));
        assert_eq!(app.tab, Tab::Reserved);
    }

    #[test]
    fn tab_order_has_exactly_seven_reconciler_free_entries() {
        let expected = [
            Tab::Cockpit,
            Tab::Sessions,
            Tab::Accounts,
            Tab::Traffic,
            Tab::Events,
            Tab::Capacity,
            Tab::Reserved,
        ];
        let mut app = App::new_for_test();
        for (index, tab) in expected.into_iter().enumerate() {
            app.handle_key(char::from(b'1' + index as u8));
            assert_eq!(app.tab, tab);
            assert_eq!(Tab::from_index(index), tab);
        }
        assert_eq!(Tab::COUNT, 7);
    }

    #[test]
    fn sessions_priority_controls_are_retired() {
        let mut a = app();
        a.on_key(key('2')); // -> Sessions tab
        assert_eq!(a.tab, Tab::Sessions);
        a.session_rows_v = vec![SessionRow {
            key: "cc-session/abc".into(),
            display: "abc".into(),
            agent: String::new(),
            pool: "claude".into(),
            model: "fable-5".into(),
            req_count: 1,
            tok_per_min: 0.0,
            usd_per_hour: 0.0,
            state: SessionState::Ok,
        }];
        a.sessions_sel = 0;
        assert_eq!(a.on_key(key('+')), Action::None);
        assert_eq!(a.on_key(key('-')), Action::None);
        assert_eq!(a.on_key(key('0')), Action::None);
    }

    #[test]
    fn key_map_tabs_scope_window_quit() {
        let mut a = app();
        assert_eq!(a.on_key(key('2')), Action::None);
        assert_eq!(a.tab, Tab::Sessions);
        assert_eq!(
            a.on_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE)),
            Action::None
        );
        assert_eq!(a.tab, Tab::Accounts);
        assert_eq!(
            a.on_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::NONE)),
            Action::None
        );
        assert_eq!(a.tab, Tab::Sessions);

        assert_eq!(a.on_key(key('p')), Action::PollerChanged);
        assert_eq!(a.scope, MonitorScope::Claude);
        assert_eq!(a.pool, "claude");
        assert_eq!(a.on_key(key('p')), Action::PollerChanged);
        assert_eq!(a.scope, MonitorScope::Codex);
        assert_eq!(a.pool, "codex");

        assert_eq!(a.on_key(key(']')), Action::PollerChanged);
        assert_eq!(a.traffic_window, TrafficWindow::H6);
        assert_eq!(a.on_key(key('[')), Action::PollerChanged);
        assert_eq!(a.traffic_window, TrafficWindow::H1);

        assert_eq!(a.on_key(key('w')), Action::None);
        assert_eq!(a.cap_window, CapWindow::FiveHour); // Binding → FiveHour

        assert_eq!(a.on_key(key('r')), Action::ForceRefresh);

        // Help overlay swallows the next key.
        assert_eq!(a.on_key(key('?')), Action::None);
        assert!(a.show_help);
        assert_eq!(a.on_key(key('w')), Action::None);
        assert!(!a.show_help);
        assert_eq!(a.cap_window, CapWindow::FiveHour, "key only closed help");

        assert_eq!(a.on_key(key('q')), Action::Quit);
        assert_eq!(
            a.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)),
            Action::Quit
        );
        assert_eq!(
            a.on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Action::Quit
        );
    }

    #[test]
    fn fleet_snapshot_is_authoritative_and_scope_cycles_without_refetch() {
        let mut a = app();
        let mut snapshot = client::FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".into(),
            version: 1,
            snapshot_id: "rv-1-obs-0".into(),
            ..Default::default()
        };
        for pool_name in ["claude", "codex", "kimi", "deepseek"] {
            let mut pool = client::FleetPoolSnapshot {
                pool: pool_name.into(),
                ..Default::default()
            };
            pool.status.pool = pool_name.into();
            pool.sessions.pool = pool_name.into();
            pool.throughput_1h.pool = pool_name.into();
            snapshot.pools.insert(pool_name.into(), pool);
        }
        a.apply(Fetched::FleetSnapshot(Box::new(snapshot)), NOW);
        assert_eq!(a.scope, MonitorScope::Fleet);
        assert!(a.fleet_snapshot().is_some());
        assert!(a.incompatible_daemon().is_none());

        a.on_key(key('p'));
        assert_eq!(a.scope, MonitorScope::Claude);
        assert!(
            a.fleet_snapshot().is_some(),
            "scope filters one cached snapshot"
        );
        a.on_key(key('p'));
        assert_eq!(a.scope, MonitorScope::Codex);
        a.on_key(key('p'));
        assert_eq!(
            a.scope,
            MonitorScope::Kimi,
            "the kimi pool joins the scope cycle"
        );
        a.on_key(key('p'));
        assert_eq!(
            a.scope,
            MonitorScope::DeepSeek,
            "the deepseek pool joins the scope cycle after kimi"
        );
        assert_eq!(a.pool, "deepseek", "the poller follows the deepseek scope");
        a.on_key(key('p'));
        assert_eq!(a.scope, MonitorScope::MuseCode);
        assert_eq!(
            a.pool, "muse-code",
            "the poller follows the muse-code scope"
        );
        a.on_key(key('p'));
        assert_eq!(a.scope, MonitorScope::Zai);
        assert_eq!(a.pool, "zai", "the poller follows the zai scope");
        a.on_key(key('p'));
        assert_eq!(
            a.scope,
            MonitorScope::Fleet,
            "the cycle must CLOSE: a scope added without a `next` arm back to \
             Fleet would strand the operator on the last pool"
        );
    }

    #[test]
    fn accounts_scroll_reaches_model_evidence_and_respects_the_visible_pool() {
        let mut a = app();
        let mut snapshot = fleet_snapshot("model-usage");
        snapshot.pools.get_mut("claude").unwrap().status.accounts = vec![AccountStatus {
            provider: "anthropic".into(),
            model_usage: ["claude-fable-5", "claude-fable-5-1"]
                .into_iter()
                .map(|model| crate::model_usage::ModelUsage {
                    model: model.into(),
                    requests: 1,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }];
        a.apply(Fetched::FleetSnapshot(Box::new(snapshot)), NOW);
        a.scope = MonitorScope::Claude;
        a.tab = Tab::Accounts;
        for _ in 0..100 {
            a.scroll(1);
        }
        // Four base rows, allowance, and two lines per model, below a header.
        // The final token line must remain reachable even in a short viewport.
        assert_eq!(a.accounts_scroll, 9);
        a.scroll(-1);
        assert_eq!(a.accounts_scroll, 8);
        a.scope = MonitorScope::Codex;
        a.scroll(1);
        assert_eq!(a.accounts_scroll, 0);
    }

    #[test]
    fn deepseek_scope_labels_and_pool_membership_are_exact() {
        assert_eq!(MonitorScope::DeepSeek.label(), "DeepSeek");
        assert!(MonitorScope::DeepSeek.includes_pool("deepseek"));
        assert!(!MonitorScope::DeepSeek.includes_pool("claude"));
        assert!(!MonitorScope::DeepSeek.includes_pool("codex"));
        assert!(!MonitorScope::DeepSeek.includes_pool("kimi"));
        assert!(
            MonitorScope::Fleet.includes_pool("deepseek"),
            "Fleet is the projection over every native pool"
        );
        for other in [
            MonitorScope::Claude,
            MonitorScope::Codex,
            MonitorScope::Kimi,
        ] {
            assert!(
                !other.includes_pool("deepseek"),
                "{:?} must not absorb the deepseek pool",
                other
            );
        }
    }

    #[test]
    fn muse_code_and_zai_scopes_are_exact_and_their_fleet_columns_need_accounts() {
        assert_eq!(MonitorScope::MuseCode.label(), "Muse Code");
        assert_eq!(MonitorScope::Zai.label(), "Z.ai");
        assert_eq!(MonitorScope::MuseCode.pool_name(), "muse-code");
        assert_eq!(MonitorScope::Zai.pool_name(), "zai");
        for (scope, own) in [
            (MonitorScope::MuseCode, "muse-code"),
            (MonitorScope::Zai, "zai"),
        ] {
            for pool in MONITOR_POOLS {
                assert_eq!(
                    scope.includes_pool(pool),
                    pool == own,
                    "{scope:?} vs {pool}"
                );
            }
            assert!(MonitorScope::Fleet.includes_pool(own));
        }
        assert!(SUBSCRIPTION_POOLS.contains(&"muse-code"));
        assert!(SUBSCRIPTION_POOLS.contains(&"zai"));
        assert!(!SUBSCRIPTION_POOLS.contains(&"deepseek"));

        let mut snapshot = client::FleetMonitorSnapshot::default();
        for pool_name in MONITOR_POOLS {
            let mut pool = client::FleetPoolSnapshot {
                pool: pool_name.into(),
                ..Default::default()
            };
            pool.status.pool = pool_name.into();
            snapshot.pools.insert(pool_name.into(), pool);
        }
        // Without accounts the Fleet layout keeps its historical four columns.
        let fleet = |snapshot: &client::FleetMonitorSnapshot| {
            MONITOR_POOLS
                .into_iter()
                .filter(|pool| pool_column_visible(MonitorScope::Fleet, pool, snapshot))
                .collect::<Vec<_>>()
        };
        assert_eq!(fleet(&snapshot), ["claude", "codex", "kimi", "deepseek"]);
        // A scoped view always shows its own column.
        assert!(pool_column_visible(MonitorScope::Zai, "zai", &snapshot));
        snapshot
            .pools
            .get_mut("zai")
            .unwrap()
            .status
            .accounts
            .push(client::AccountStatus {
                name: "zai/main".into(),
                ..Default::default()
            });
        assert_eq!(
            fleet(&snapshot),
            ["claude", "codex", "kimi", "deepseek", "zai"]
        );
    }

    #[test]
    fn fleet_session_rows_ignore_legacy_priority_labels() {
        let mut a = app();
        let mut snapshot = client::FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".into(),
            version: 1,
            ..Default::default()
        };
        let mut pool = client::FleetPoolSnapshot {
            pool: "claude".into(),
            ..Default::default()
        };
        pool.sessions.sessions = vec![
            wire_session("overridden", 0, 10.0),
            wire_session("automatic", 0, 5.0),
        ];
        pool.sessions
            .tiers
            .insert("overridden".into(), "AutoSwarm".into());
        pool.sessions
            .slot_overrides
            .insert("overridden".into(), "background".into());
        snapshot.pools.insert("claude".into(), pool);
        snapshot.pools.insert(
            "codex".into(),
            client::FleetPoolSnapshot {
                pool: "codex".into(),
                ..Default::default()
            },
        );

        a.apply(Fetched::FleetSnapshot(Box::new(snapshot)), NOW);
        assert_eq!(a.session_rows()[0].key, "overridden");
        assert_eq!(a.session_rows()[1].key, "automatic");
    }

    #[test]
    fn incompatible_daemon_fails_loud() {
        let mut a = app();
        a.apply(
            Fetched::IncompatibleDaemon {
                status: Some(404),
                message: "snapshot endpoint missing".into(),
            },
            NOW,
        );
        assert!(a.incompatible_daemon().unwrap().contains("HTTP 404"));
        assert!(a.fleet_snapshot().is_none());
    }

    #[test]
    fn legacy_status_cannot_clear_disconnected_fleet_or_last_good_snapshot() {
        let mut a = app();
        a.apply(
            Fetched::FleetSnapshot(Box::new(fleet_snapshot("generation-7"))),
            NOW,
        );
        a.apply(
            Fetched::Error {
                endpoint: client::Endpoint::FleetSnapshot,
                connect: true,
            },
            NOW + 100,
        );

        assert_eq!(
            a.fleet_transport_state(),
            &FleetTransportState::Disconnected {
                since_ms: NOW + 100
            }
        );
        assert_eq!(
            a.fleet_snapshot()
                .map(|snapshot| snapshot.snapshot_id.as_str()),
            Some("generation-7")
        );
        assert_eq!(
            a.fleet_snapshot().map(|snapshot| snapshot.schema.as_str()),
            Some("throttle.fleet.v1"),
            "a client transport failure must not rewrite the last-good schema"
        );

        a.apply(Fetched::Status(status(|_| {})), NOW + 200);

        assert_eq!(
            a.conn,
            ConnState::Live,
            "the independent legacy status transport did recover"
        );
        assert_eq!(
            a.fleet_transport_state(),
            &FleetTransportState::Disconnected {
                since_ms: NOW + 100
            },
            "a successful legacy /status response cannot clear Fleet disconnection"
        );
        assert_eq!(
            a.fleet_snapshot()
                .map(|snapshot| snapshot.snapshot_id.as_str()),
            Some("generation-7"),
            "last-good Fleet data remains visible through the outage"
        );
    }

    #[test]
    fn fleet_incompatibility_retains_last_good_until_a_compatible_successor_arrives() {
        let mut a = app();
        a.apply(
            Fetched::FleetSnapshot(Box::new(fleet_snapshot("generation-7"))),
            NOW,
        );
        a.apply(
            Fetched::IncompatibleDaemon {
                status: Some(200),
                message: "projection version 2 is unsupported".to_owned(),
            },
            NOW + 100,
        );

        assert!(matches!(
            a.fleet_transport_state(),
            FleetTransportState::Incompatible { message }
                if message.contains("projection version 2")
        ));
        assert_eq!(
            a.fleet_snapshot()
                .map(|snapshot| snapshot.snapshot_id.as_str()),
            Some("generation-7"),
            "an incompatible response cannot replace the last authoritative generation"
        );
        assert_eq!(a.fleet_snapshot().map(|snapshot| snapshot.version), Some(1));

        let successor = fleet_snapshot("generation-8");
        a.apply(Fetched::FleetSnapshot(Box::new(successor)), NOW + 200);

        assert_eq!(
            a.fleet_transport_state(),
            &FleetTransportState::Current {
                received_ms: NOW + 200
            }
        );
        assert_eq!(
            a.fleet_snapshot()
                .map(|snapshot| snapshot.snapshot_id.as_str()),
            Some("generation-8")
        );
    }

    #[test]
    fn reserved_feed_remains_independent_when_fleet_is_unavailable() {
        let mut a = app();
        a.apply(
            Fetched::IncompatibleDaemon {
                status: Some(404),
                message: "fleet snapshot endpoint missing".into(),
            },
            NOW,
        );
        let snapshot = client::ReservedCapacitySnapshot {
            schema: "throttle.reserved-capacity.v1".into(),
            projection_version: 1,
            generation: 8,
            generated_at: "2026-08-10T12:00:00.100Z".into(),
            source_updated_at: "2026-08-10T12:00:00.025Z".into(),
            stale_ms: 75,
            ..Default::default()
        };
        a.apply(Fetched::ReservedSnapshot(Box::new(snapshot)), NOW + 100);

        assert!(a.incompatible_daemon().is_some());
        assert_eq!(a.conn, ConnState::Live);
        assert_eq!(a.reserved_capacity_conn(), ConnState::Live);
        assert_eq!(
            a.reserved_capacity_snapshot().map(|value| value.generation),
            Some(8)
        );
        assert_eq!(a.reserved_capacity_source_age_ms(), Some(75));

        a.apply(
            Fetched::Error {
                endpoint: client::Endpoint::ReservedSnapshot,
                connect: true,
            },
            NOW + 1_025,
        );
        assert_eq!(
            a.conn,
            ConnState::Live,
            "reserved failure must not poison /v2"
        );
        assert_eq!(
            a.reserved_capacity_conn(),
            ConnState::Lost {
                since_ms: NOW + 1_025
            }
        );
        assert_eq!(a.reserved_capacity_source_age_ms(), Some(1_000));
        assert!(
            a.reserved_capacity_snapshot().is_some(),
            "last good stays visible"
        );
    }

    #[test]
    fn reserved_schema_incompatibility_retains_and_stales_last_good_snapshot() {
        let mut a = app();
        a.apply(
            Fetched::ReservedSnapshot(Box::new(client::ReservedCapacitySnapshot {
                schema: "throttle.reserved-capacity.v1".into(),
                projection_version: 1,
                generation: 9,
                generated_at: "2026-08-10T12:00:00.100Z".into(),
                source_updated_at: "2026-08-10T12:00:00.000Z".into(),
                stale_ms: 100,
                ..Default::default()
            })),
            NOW,
        );

        a.apply(
            Fetched::ReservedIncompatible {
                status: Some(200),
                message: "daemon snapshot schema is not throttle.reserved-capacity.v1".into(),
            },
            NOW + 900,
        );

        assert_eq!(a.reserved_capacity_conn(), ConnState::Live);
        assert_eq!(
            a.reserved_capacity_snapshot()
                .map(|snapshot| snapshot.generation),
            Some(9),
            "schema failure must retain the last authoritative projection"
        );
        assert_eq!(a.reserved_capacity_source_age_ms(), Some(1_000));
        let error = a
            .reserved_capacity_error()
            .expect("schema failure must mark the retained snapshot stale");
        assert!(error.contains("incompatible with Reserved monitor"));
        assert!(error.contains("HTTP 200"));
    }

    #[test]
    fn reserved_projection_v2_is_rejected_at_model_boundary_without_poisoning_other_state() {
        let mut a = app();
        a.apply(
            Fetched::IncompatibleDaemon {
                status: Some(404),
                message: "fleet snapshot endpoint missing".into(),
            },
            NOW - 100,
        );
        a.apply(
            Fetched::ReservedSnapshot(Box::new(client::ReservedCapacitySnapshot {
                schema: "throttle.reserved-capacity.v1".into(),
                projection_version: 1,
                generation: 9,
                generated_at: "2026-08-10T12:00:00.100Z".into(),
                source_updated_at: "2026-08-10T12:00:00.000Z".into(),
                stale_ms: 100,
                ..Default::default()
            })),
            NOW,
        );

        a.apply(
            Fetched::ReservedSnapshot(Box::new(client::ReservedCapacitySnapshot {
                schema: "throttle.reserved-capacity.v1".into(),
                projection_version: 2,
                generation: 10,
                generated_at: "2026-08-10T12:00:01.000Z".into(),
                source_updated_at: "2026-08-10T12:00:00.900Z".into(),
                stale_ms: 100,
                ..Default::default()
            })),
            NOW + 900,
        );

        assert_eq!(a.reserved_capacity_conn(), ConnState::Live);
        assert_eq!(
            a.reserved_capacity_snapshot()
                .map(|snapshot| snapshot.generation),
            Some(9),
            "future projection must not replace the last authoritative v1"
        );
        assert_eq!(a.reserved_capacity_source_age_ms(), Some(1_000));
        assert_eq!(a.reserved_capacity_last_success_age_ms(), Some(900));
        let error = a
            .reserved_capacity_error()
            .expect("future projection must mark the retained snapshot stale");
        assert!(error.contains("projection version 2"));
        assert!(error.contains("expected 1"));
        assert!(
            a.incompatible_daemon().is_some(),
            "reserved incompatibility must not clear independent Fleet state"
        );
        assert_eq!(a.conn, ConnState::Live);

        a.apply(
            Fetched::ReservedSnapshot(Box::new(client::ReservedCapacitySnapshot {
                schema: "throttle.reserved-capacity.v1".into(),
                projection_version: 1,
                generation: 11,
                generated_at: "2026-08-10T12:00:01.100Z".into(),
                source_updated_at: "2026-08-10T12:00:01.050Z".into(),
                stale_ms: 50,
                ..Default::default()
            })),
            NOW + 1_000,
        );
        assert_eq!(
            a.reserved_capacity_snapshot()
                .map(|snapshot| snapshot.generation),
            Some(11)
        );
        assert!(a.reserved_capacity_error().is_none());
        assert!(a.incompatible_daemon().is_some());
    }

    #[test]
    fn selection_follows_session_rows() {
        let mut a = app();
        a.tab = Tab::Sessions;
        a.apply(
            Fetched::Sessions(SessionsResponse {
                pool: "claude".to_owned(),
                now_ms: NOW,
                sessions: vec![wire_session("a", 0, 10.0), wire_session("b", 0, 5.0)],
            }),
            NOW,
        );
        assert_eq!(a.session_rows().len(), 2);
        a.on_key(key('j'));
        assert_eq!(a.sessions_sel, 1);
        a.on_key(key('j'));
        assert_eq!(a.sessions_sel, 1, "clamped to last row");
        a.on_key(key('k'));
        assert_eq!(a.sessions_sel, 0);
        assert!(a.session_detail().is_some());

        // Rows shrinking clamps the selection.
        a.sessions_sel = 1;
        a.apply(
            Fetched::Sessions(SessionsResponse {
                pool: "claude".to_owned(),
                now_ms: NOW,
                sessions: vec![wire_session("a", 0, 10.0)],
            }),
            NOW + 2_000,
        );
        assert_eq!(a.sessions_sel, 0);
    }

    #[test]
    fn wrong_pool_payloads_are_dropped_and_conn_tracks_errors() {
        let mut a = app();
        a.apply(
            Fetched::Status(status(|s| s.pool = "codex".to_owned())),
            NOW,
        );
        assert!(a.status.is_none());
        assert_eq!(a.conn, ConnState::Connecting);

        a.apply(
            Fetched::Error {
                endpoint: client::Endpoint::Status,
                connect: true,
            },
            NOW + 1_000,
        );
        assert_eq!(
            a.conn,
            ConnState::Lost {
                since_ms: NOW + 1_000
            }
        );
        // Outage start is preserved across repeated failures.
        a.apply(
            Fetched::Error {
                endpoint: client::Endpoint::Status,
                connect: true,
            },
            NOW + 9_000,
        );
        assert_eq!(
            a.conn,
            ConnState::Lost {
                since_ms: NOW + 1_000
            }
        );
        assert!(a.strip().conn_note.unwrap().contains("CONNECTION LOST"));

        a.apply(Fetched::Status(status(|_| {})), NOW + 10_000);
        assert_eq!(a.conn, ConnState::Live);
        assert!(a.strip().conn_note.is_none());
    }

    #[test]
    fn overflow_and_budget_rows() {
        let mut a = app();
        a.apply(
            Fetched::Status(status(|s| {
                s.pressure.spill_fraction = 0.056;
                s.pressure.overflow_in_flight = 4;
                s.pressure.overflow_max_in_flight = 16;
                s.overflow = Some(Overflow {
                    enabled: true,
                    account: Some("claude/api".to_owned()),
                    daily_budget_usd: 500.0,
                    spend_today_usd: 3.10,
                    reserved_today_usd: 0.85,
                    spent_fraction: 0.0,
                    budget_alert_level_pct: 0,
                    // The four budget-authority fields stay absent: these
                    // fixtures model the pre-additive wire.
                    ..Default::default()
                });
            })),
            NOW,
        );
        let o = a.overflow_lane().expect("overflow view");
        assert!((o.spill_pct - 5.6).abs() < 1e-9);
        assert_eq!(o.streams, 4);
        assert_eq!(o.streams_max, 16);
        assert!((o.budget_left - 496.05).abs() < 1e-9);

        let rows = a.error_budgets();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].name, "client-visible errors");
        // Default budget 0 and nothing consumed → full budget, zero burn.
        assert_eq!(rows[0].remaining_frac, 1.0);
        assert_eq!(rows[0].burn, 0.0);
        assert_eq!(rows[3].name, "paid budget committed");
        assert_eq!(rows[3].display, "$3.10 settled + $0.85 held = $3.95/$500");
        assert!(rows[3].burn_display.contains("/day"));
    }

    #[test]
    fn traffic_window_routing() {
        let mut a = app();
        let thr = |window_secs: u64| ThroughputResponse {
            pool: "claude".to_owned(),
            bucket_secs: 60,
            window_secs,
            buckets: vec![bucket(600, |b| b.sub_in = 42)],
            ..Default::default()
        };
        // 1h feed also powers the traffic tab while the window is 1h.
        a.apply(Fetched::Throughput(thr(3_600)), NOW);
        assert_eq!(a.traffic().unwrap().window, TrafficWindow::H1);

        // Switching to 6h: no matching data yet → None until it arrives.
        a.on_key(key(']'));
        assert!(a.traffic().is_none());
        a.apply(Fetched::Throughput(thr(21_600)), NOW + 1_000);
        let v = a.traffic().unwrap();
        assert_eq!(v.window, TrafficWindow::H6);
        assert_eq!(v.buckets[0].sub_tok, 42);
        // A stale response for a window we've moved past is ignored.
        a.apply(Fetched::Throughput(thr(900)), NOW + 2_000);
        assert_eq!(a.traffic().unwrap().window, TrafficWindow::H6);
    }

    #[test]
    fn team_filter_scopes_account_keyed_views_only() {
        // §3.5 stage 1: `monitor --team <slug-or-UUID>` resolves the slug
        // through the broker and restricts the cockpit by canonical team id.
        // account-keyed views (account rows, pool cap) to accounts carrying
        // that team_id; daemon-level views (pipeline) stay fleet-wide.
        let mut a = app();
        a.apply(
            Fetched::Status(status(|s| {
                let mut team_acct = sub_account("claude/team-a", 100.0, 100.0, true);
                team_acct.team_id = Some("4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f".to_owned());
                let teamless = sub_account("claude/solo", 100.0, 100.0, true);
                let mut other_team = sub_account("claude/team-b", 100.0, 100.0, true);
                other_team.team_id = Some("5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a".to_owned());
                s.accounts = vec![team_acct, teamless, other_team];
            })),
            NOW,
        );
        assert_eq!(a.account_rows().len(), 3, "unfiltered baseline");
        assert_eq!(a.pool_capacity().unwrap().total_accounts, 3);

        a.set_team_filter(Some("4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f".to_owned()));
        let rows = a.account_rows();
        assert_eq!(rows.len(), 1, "filter keeps only the team's accounts");
        assert_eq!(rows[0].name, "claude/team-a");
        assert_eq!(a.pool_capacity().unwrap().total_accounts, 1);
        assert_eq!(a.pool_capacity().unwrap().free_accounts, 1);

        // An unknown team matches nothing (never falls back to unfiltered).
        a.set_team_filter(Some("no-such-team".to_owned()));
        assert!(a.account_rows().is_empty());
        assert_eq!(a.pool_capacity().unwrap().total_accounts, 0);

        // The raw snapshot is never mutated: clearing the filter restores
        // every account.
        a.set_team_filter(None);
        assert_eq!(a.account_rows().len(), 3);
        assert_eq!(a.status.as_ref().unwrap().accounts.len(), 3);
    }

    // ------------------------------------------- capacity cockpit (2026-08-23)

    /// Four-pool Fleet snapshot fixture for the CAPACITY panel fold.
    fn capacity_fleet(
        f: impl FnOnce(&mut client::FleetMonitorSnapshot),
    ) -> client::FleetMonitorSnapshot {
        let mut snapshot = client::FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".into(),
            version: 1,
            snapshot_id: "rv-1-obs-0".into(),
            generated_ms: NOW,
            ..Default::default()
        };
        for pool_name in ["claude", "codex", "kimi", "deepseek"] {
            let mut pool = client::FleetPoolSnapshot {
                pool: pool_name.into(),
                ..Default::default()
            };
            pool.status.pool = pool_name.into();
            pool.sessions.pool = pool_name.into();
            pool.throughput_1h.pool = pool_name.into();
            snapshot.pools.insert(pool_name.into(), pool);
        }
        f(&mut snapshot);
        snapshot
    }

    /// An account whose provider window evidence arrives on `rate_limit` —
    /// the only place evidence is real. Resets are epoch SECONDS.
    fn windowed_account(
        name: &str,
        u5: Option<f64>,
        u7: Option<f64>,
        reset_5h: Option<u64>,
        reset_7d: Option<u64>,
    ) -> AccountStatus {
        AccountStatus {
            name: name.to_owned(),
            provider: "anthropic".to_owned(),
            rate_limit: Some(client::RateLimit {
                utilization_5h: u5,
                reset_5h,
                utilization_7d: u7,
                reset_7d,
                updated_ms: NOW,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn cockpit_row<'v>(view: &'v CapacityCockpitView, pool: &str) -> &'v PoolCapacityRow {
        view.pools
            .iter()
            .find(|row| row.pool == pool)
            .unwrap_or_else(|| panic!("{pool} row missing"))
    }

    #[test]
    fn capacity_cockpit_ignores_flat_zero_fill_utilization_without_rate_limit() {
        // The zero-fill trap: the flat legacy AccountStatus fields carry
        // numbers, but `rate_limit` is None. Those flat fields are wire
        // residue, not provider evidence — folding them would paint a meter
        // the provider never reported.
        let fleet = capacity_fleet(|s| {
            let claude = s.pools.get_mut("claude").unwrap();
            let mut account = AccountStatus {
                name: "claude/a".into(),
                provider: "anthropic".into(),
                ..Default::default()
            };
            account.utilization_5h = 0.97;
            account.utilization_7d = 0.99;
            account.reset_7d = Some(NOW / 1_000 + 3_600);
            claude.status.accounts = vec![account];
            claude.status.effective_free = 1;
        });
        let view = compute_capacity_cockpit(&fleet);
        let claude = cockpit_row(&view, "claude");
        assert_eq!(
            claude.worst_util, None,
            "flat fields are not evidence: Unknown, never 0.97 and never 0"
        );
        assert_eq!(claude.worst_window, None);
        assert_eq!(claude.recovery, None);
        assert_eq!(claude.reported, 0);
        assert_eq!(claude.unreported, 1, "the account is counted as unreported");
        assert!(
            !claude.low,
            "a no-evidence pool with free accounts is not LOW"
        );
        assert_eq!(claude.stale_age_ms, None, "no evidence → no staleness age");
    }

    #[test]
    fn capacity_cockpit_excludes_unknown_accounts_and_keeps_unknown_a_word() {
        let fleet = capacity_fleet(|s| {
            let claude = s.pools.get_mut("claude").unwrap();
            claude.status.accounts = vec![
                windowed_account("claude/a", Some(0.42), Some(0.31), None, None),
                // No provider evidence at all: excluded from the fold.
                AccountStatus {
                    name: "claude/b".into(),
                    provider: "anthropic".into(),
                    ..Default::default()
                },
            ];
            claude.status.effective_free = 2;
            // codex: accounts exist but NONE report a window → the row must
            // say so instead of rendering a 0% green bar.
            let codex = s.pools.get_mut("codex").unwrap();
            codex.status.accounts = vec![
                AccountStatus {
                    name: "codex/a".into(),
                    provider: "openai".into(),
                    ..Default::default()
                },
                AccountStatus {
                    name: "codex/b".into(),
                    provider: "openai".into(),
                    ..Default::default()
                },
            ];
            codex.status.effective_free = 0;
        });
        let view = compute_capacity_cockpit(&fleet);
        let claude = cockpit_row(&view, "claude");
        assert_eq!(claude.reported, 1);
        assert_eq!(claude.unreported, 1);
        assert_eq!(claude.worst_util, Some(0.42));
        assert_eq!(claude.worst_window, Some(BindingWindow::FiveHour));

        let codex = cockpit_row(&view, "codex");
        assert_eq!(codex.worst_util, None, "never a fabricated 0%");
        assert_eq!(codex.reported, 0);
        assert_eq!(
            codex.unreported, 2,
            "renders `no window evidence yet (2 unreported)`"
        );
        assert_eq!(
            codex.recovery, None,
            "RECOVERY renders `—`, not a countdown"
        );
        assert!(codex.low, "effective_free == 0 is the LOW free-leg");

        // No attempts anywhere → the today split is UNKNOWN, never 0%.
        assert_eq!(view.fleet.api_share(), None);
    }

    #[test]
    fn capacity_cockpit_reads_window_resets_as_epoch_seconds_never_ms() {
        // 44 minutes after the snapshot, expressed in epoch SECONDS as the
        // provider sends it. An implementation that read the reset as epoch
        // MILLISECONDS would see it in the distant past and collapse the
        // countdown to 0.
        let reset_secs = NOW / 1_000 + 44 * 60;
        let fleet = capacity_fleet(|s| {
            let kimi = s.pools.get_mut("kimi").unwrap();
            kimi.status.accounts = vec![windowed_account(
                "kimi/main",
                Some(0.31),
                None,
                Some(reset_secs),
                None,
            )];
            kimi.status.effective_free = 1;
        });
        let view = compute_capacity_cockpit(&fleet);
        let kimi = cockpit_row(&view, "kimi");
        let recovery = kimi.recovery.expect("binding window carries its reset");
        assert_eq!(recovery.window, BindingWindow::FiveHour);
        assert_eq!(
            recovery.remaining_ms,
            44 * 60 * 1_000,
            "epoch-seconds reset × 1000 minus generated_ms"
        );
        assert_eq!(BindingWindow::FiveHour.label(), "5h");
        assert_eq!(BindingWindow::SevenDay.label(), "7d");
    }

    #[test]
    fn capacity_cockpit_low_rule_and_latest_recovery_tie_break() {
        let hour = 3_600u64;
        let fleet = capacity_fleet(|s| {
            // claude: saturated, recovers in 1h.
            let claude = s.pools.get_mut("claude").unwrap();
            claude.status.accounts = vec![windowed_account(
                "claude/a",
                Some(0.60),
                Some(1.0),
                None,
                Some(NOW / 1_000 + hour),
            )];
            claude.status.effective_free = 0;
            // codex: equally saturated, recovers in 2h → carries the strip.
            let codex = s.pools.get_mut("codex").unwrap();
            codex.status.accounts = vec![windowed_account(
                "codex/a",
                Some(0.55),
                Some(1.0),
                None,
                Some(NOW / 1_000 + 2 * hour),
            )];
            codex.status.effective_free = 0;
            // kimi: free accounts remain but the util-leg fires at 0.91.
            let kimi = s.pools.get_mut("kimi").unwrap();
            kimi.status.accounts = vec![windowed_account(
                "kimi/a",
                Some(0.91),
                None,
                Some(NOW / 1_000 + hour / 2),
                None,
            )];
            kimi.status.effective_free = 2;
            // deepseek: free capacity → not LOW.
            let deepseek = s.pools.get_mut("deepseek").unwrap();
            deepseek.status.accounts = vec![AccountStatus {
                name: "deepseek/main".into(),
                provider: "deepseek".into(),
                ..Default::default()
            }];
            deepseek.status.effective_free = 1;
        });
        let view = compute_capacity_cockpit(&fleet);
        assert!(cockpit_row(&view, "claude").low, "free-leg: 0/1 free");
        assert!(cockpit_row(&view, "codex").low);
        assert!(
            cockpit_row(&view, "kimi").low,
            "util-leg: worst 0.91 >= 0.90 despite free accounts"
        );
        assert!(!cockpit_row(&view, "deepseek").low);

        let strip = view
            .low
            .clone()
            .expect("a LOW set produces the strip token");
        assert_eq!(
            strip.pool, "codex",
            "worst utilization ties at 1.0 → the pool recovering LATEST carries the token"
        );
        assert_eq!(strip.window, Some(BindingWindow::SevenDay));
        assert_eq!(strip.worst_util, Some(1.0));

        // Binding-window tag follows the tighter window per account.
        assert_eq!(
            cockpit_row(&view, "claude").worst_window,
            Some(BindingWindow::SevenDay)
        );
        assert_eq!(
            cockpit_row(&view, "kimi").worst_window,
            Some(BindingWindow::FiveHour)
        );
    }

    #[test]
    fn capacity_cockpit_gates_default_struct_paid_lanes() {
        let fleet = capacity_fleet(|s| {
            // claude: a real enabled lane with the server's enforced budget.
            s.pools.get_mut("claude").unwrap().status.overflow = Some(Overflow {
                enabled: true,
                daily_budget_usd: 1_500.0,
                effective_daily_budget_usd: Some(300.0),
                spend_today_usd: 100.0,
                reserved_today_usd: 12.0,
                budget_alert_level_pct: 50,
                ..Default::default()
            });
            // codex: disabled but attached — still a real lane.
            s.pools.get_mut("codex").unwrap().status.overflow = Some(Overflow {
                enabled: false,
                account: Some("api/codex".into()),
                daily_budget_usd: 1_500.0,
                spend_today_usd: 4.0,
                ..Default::default()
            });
            // kimi + deepseek: the wire's fake disabled default struct.
            s.pools.get_mut("kimi").unwrap().status.overflow = Some(Overflow::default());
            s.pools.get_mut("deepseek").unwrap().status.overflow = Some(Overflow::default());
        });
        let view = compute_capacity_cockpit(&fleet);
        let claude = cockpit_row(&view, "claude").paid.clone().unwrap();
        assert_eq!(
            claude.budget_usd, 300.0,
            "the enforced effective budget outranks the configured figure"
        );
        assert_eq!(claude.committed_usd, 112.0, "settled + reserved");
        assert_eq!(claude.alert_level_pct, 50);
        let codex = cockpit_row(&view, "codex").paid.clone();
        let codex = codex.expect("an attached lane is real even while disabled");
        assert_eq!(
            codex.budget_usd, 1_500.0,
            "older servers omit the effective figure → fall back to daily_budget_usd"
        );
        assert!(
            cockpit_row(&view, "kimi").paid.is_none(),
            "the default-struct trap must not render a $0/$0 lane"
        );
        assert!(
            cockpit_row(&view, "deepseek").paid.is_none(),
            "deepseek never invents a $0/$X meter (DS-2 is PLANNED)"
        );
        assert_eq!(view.fleet.api_committed_usd, 116.0);
        assert_eq!(view.fleet.api_budget_usd, 1_800.0);
        assert_eq!(view.fleet.api_lanes, 2);
    }

    #[test]
    fn capacity_cockpit_fleet_sums_exclude_deepseek() {
        let fleet = capacity_fleet(|s| {
            for (pool, free, count) in [
                ("claude", 3usize, 6usize),
                ("codex", 0, 6),
                ("kimi", 2, 3),
                ("deepseek", 2, 2),
            ] {
                let p = s.pools.get_mut(pool).unwrap();
                p.status.effective_free = free;
                p.status.accounts = (0..count)
                    .map(|i| AccountStatus {
                        name: format!("{pool}/{i}"),
                        ..Default::default()
                    })
                    .collect();
            }
            // Even a hypothetically real deepseek lane stays OUT of the
            // fleet api burn until the DS-2 meter exists.
            s.pools.get_mut("deepseek").unwrap().status.overflow = Some(Overflow {
                enabled: true,
                daily_budget_usd: 25.0,
                spend_today_usd: 1.0,
                ..Default::default()
            });
            // Requests are one unit: the today split sums across pools.
            let claude = s.pools.get_mut("claude").unwrap();
            claude.throughput_1h.totals.attempts = 80;
            claude.throughput_1h.totals.paid_reqs = 4;
            let codex = s.pools.get_mut("codex").unwrap();
            codex.throughput_1h.totals.attempts = 20;
            codex.throughput_1h.totals.paid_reqs = 4;
        });
        let view = compute_capacity_cockpit(&fleet);
        assert_eq!(view.fleet.effective_free, 5, "claude+codex+kimi only");
        assert_eq!(view.fleet.accounts, 15, "6+6+3; deepseek's 2 stay out");
        assert_eq!(view.fleet.segments.len(), 3);
        assert!(view.fleet.segments.iter().all(|seg| seg.pool != "deepseek"));
        assert_eq!(
            view.fleet.segments[0].pool, "claude",
            "segments keep the approved pool order"
        );
        assert_eq!(view.fleet.segments[0].accounts, 6);
        assert_eq!(
            view.fleet.api_lanes, 0,
            "deepseek's lane never enters the fleet api burn"
        );
        assert_eq!(view.fleet.api_committed_usd, 0.0);
        assert_eq!(view.fleet.today_attempts, 100);
        assert_eq!(view.fleet.today_paid_reqs, 8);
        let share = view.fleet.api_share().unwrap();
        assert!((share - 0.08).abs() < 1e-12);
        // The deepseek ROW itself stays honest-real.
        let deepseek = cockpit_row(&view, "deepseek");
        assert_eq!(deepseek.effective_free, 2);
        assert_eq!(deepseek.accounts, 2);
        assert!(
            !deepseek.subscription,
            "api-key lane, no plan meter by design"
        );
        assert!(
            deepseek.paid.is_some(),
            "the per-row lane stays visible; only the FLEET sum excludes it"
        );
    }

    #[test]
    fn capacity_cockpit_chips_interruptions_and_staleness() {
        let fleet = capacity_fleet(|s| {
            // claude: one of two accounts has a still-cooling family bucket;
            // one account needs reauth.
            let claude = s.pools.get_mut("claude").unwrap();
            let mut cooling = windowed_account("claude/a", Some(0.5), Some(0.4), None, None);
            cooling.model_cooldowns.insert("fable".into(), NOW + 60_000);
            let mut reauth = windowed_account("claude/b", Some(0.2), None, None, None);
            reauth.plan_health = Some(crate::plan_health::PlanHealth::ReauthRequired);
            claude.status.accounts = vec![cooling, reauth];
            claude.status.effective_free = 1;
            // codex: billing outranks reauth; unlimited paid credits.
            let codex = s.pools.get_mut("codex").unwrap();
            let mut billing = windowed_account("codex/a", Some(0.1), None, None, None);
            billing.plan_health = Some(crate::plan_health::PlanHealth::BillingSuspended {
                since_ms: NOW - 1_000,
                hits: 3,
            });
            billing.codex_resources = Some(client::CodexResourceStatus {
                paid_credits: Some(client::CodexPaidCreditStatus {
                    has_credits: true,
                    unlimited: true,
                    balance: None,
                    unit: "USD".into(),
                }),
                ..Default::default()
            });
            let mut reauth_too = windowed_account("codex/b", Some(0.1), None, None, None);
            reauth_too.plan_health = Some(crate::plan_health::PlanHealth::ReauthRequired);
            codex.status.accounts = vec![billing, reauth_too];
            codex.status.effective_free = 1;
            // kimi: parallel evidence sums over reporting accounts; wallet
            // chip carries the provider's own currency; evidence is stale.
            let kimi = s.pools.get_mut("kimi").unwrap();
            let mut par_a = windowed_account("kimi/a", Some(0.31), None, None, None);
            {
                let rate = par_a.rate_limit.as_mut().unwrap();
                rate.parallel_in_flight = Some(3);
                rate.parallel_limit = Some(30);
                rate.booster_wallet = Some(client::BoosterWalletStatus {
                    balance_cents: Some(1_240),
                    total_cents: 5_000,
                    currency: Some("CNY".into()),
                    ..Default::default()
                });
                rate.updated_ms = NOW - 11 * 60 * 1_000;
            }
            let mut par_b = windowed_account("kimi/b", Some(0.10), None, None, None);
            {
                let rate = par_b.rate_limit.as_mut().unwrap();
                rate.parallel_in_flight = Some(4);
                rate.parallel_limit = None; // no entitlement figure → excluded
                rate.updated_ms = NOW - 12 * 60 * 1_000;
            }
            kimi.status.accounts = vec![par_a, par_b];
            kimi.status.effective_free = 2;
        });
        let view = compute_capacity_cockpit(&fleet);

        let claude = cockpit_row(&view, "claude");
        assert_eq!(claude.model_cooldown_accounts, 1, "the fable-cd chip count");
        assert_eq!(
            claude.interruption,
            Some(PlanInterruption::ReauthRequired { count: 1 })
        );
        assert_eq!(
            claude.stale_age_ms, None,
            "fresh updated_ms → no stale chip"
        );

        let codex = cockpit_row(&view, "codex");
        assert_eq!(
            codex.interruption,
            Some(PlanInterruption::BillingSuspended),
            "billing outranks reauth"
        );
        let credits = codex.codex_credits.clone().unwrap();
        assert!(credits.unlimited, "renders `credits ∞`");
        assert_eq!(credits.balance, None);

        let kimi = cockpit_row(&view, "kimi");
        assert_eq!(
            kimi.kimi_parallel,
            Some((3, 30)),
            "only accounts reporting BOTH figures enter the par chip"
        );
        let booster = kimi.booster.clone().unwrap();
        assert_eq!(booster.balance_cents, Some(1_240));
        assert_eq!(booster.total_cents, 5_000);
        assert_eq!(booster.currency.as_deref(), Some("CNY"));
        assert_eq!(
            kimi.stale_age_ms,
            Some(11 * 60 * 1_000),
            "staleness ages against the NEWEST updated_ms, past the 10m bound"
        );
    }

    #[test]
    fn capacity_cockpit_view_is_precomputed_from_the_fleet_snapshot() {
        let mut a = app();
        assert!(
            a.capacity_cockpit().is_none(),
            "absence before the first snapshot, never an all-zero panel"
        );
        a.apply(
            Fetched::FleetSnapshot(Box::new(capacity_fleet(|_| {}))),
            NOW,
        );
        let view = a
            .capacity_cockpit()
            .expect("first snapshot builds the panel");
        assert_eq!(view.pools.len(), 4);
        assert_eq!(view.pools[0].pool, "claude", "approved row order");
        assert_eq!(view.pools[1].pool, "codex");
        assert_eq!(view.pools[2].pool, "kimi");
        assert_eq!(view.pools[3].pool, "deepseek");
        assert!(
            view.low.is_some(),
            "zero free accounts everywhere is honestly LOW"
        );
    }

    // ---- capacity-returns curve --------------------------------------------

    /// A bare subscription account with no window evidence — every classifying
    /// field is set per test.
    fn bare_account(name: &str) -> AccountStatus {
        AccountStatus {
            name: name.to_owned(),
            provider: "anthropic".to_owned(),
            ..Default::default()
        }
    }

    /// An account usable right now.
    fn available_account(name: &str) -> AccountStatus {
        let mut a = bare_account(name);
        a.available = true;
        a
    }

    /// An exhausted account with a canonical future reset (epoch SECONDS).
    fn returning_account(name: &str, reset_secs: u64) -> AccountStatus {
        let mut a = bare_account(name);
        a.available = false;
        a.quota_exhausted = true;
        a.exhaustion_reset = Some(reset_secs);
        a
    }

    #[test]
    fn capacity_returns_all_available_has_empty_flat_curve() {
        let fleet = capacity_fleet(|s| {
            s.pools.get_mut("claude").unwrap().status.accounts =
                vec![available_account("claude-a"), available_account("claude-b")];
            s.pools.get_mut("codex").unwrap().status.accounts = vec![available_account("codex-a")];
        });
        let view = compute_capacity_returns(&fleet);
        assert_eq!(view.available_now, 3);
        assert!(view.returns.is_empty(), "nothing exhausted → no steps");
        assert_eq!(view.blocked_unknown, 0);
        assert_eq!(view.excluded, 0);
        assert_eq!(view.total, 3);
        assert_eq!(view.plateau(), 3, "baseline is already the ceiling");
        assert_eq!(view.horizon_ms(), None, "a flat curve has no horizon");
    }

    #[test]
    fn capacity_returns_schedules_exhausted_accounts_ascending_by_reset() {
        let now_secs = NOW / 1_000;
        let fleet = capacity_fleet(|s| {
            s.pools.get_mut("claude").unwrap().status.accounts = vec![
                available_account("claude-a"),
                returning_account("claude-late", now_secs + 6 * 24 * 3600),
            ];
            s.pools.get_mut("codex").unwrap().status.accounts =
                vec![returning_account("codex-soon", now_secs + 3600)];
        });
        let view = compute_capacity_returns(&fleet);
        assert_eq!(view.available_now, 1);
        assert_eq!(view.returns.len(), 2);
        // Ascending by reset: codex-soon (1h) before claude-late (6d).
        assert_eq!(view.returns[0].label, "soon");
        assert_eq!(view.returns[0].pool, "codex");
        assert_eq!(view.returns[1].label, "late");
        assert_eq!(view.returns[1].pool, "claude");
        assert_eq!(view.plateau(), 3, "one baseline + two returning seats");
        assert_eq!(
            view.remaining_ms(view.returns[0].reset_secs),
            3600 * 1_000,
            "countdown measured against the snapshot clock"
        );
        assert_eq!(view.horizon_ms(), Some(6 * 24 * 3600 * 1_000));
    }

    #[test]
    fn capacity_returns_excludes_hard_failed_accounts() {
        let now_secs = NOW / 1_000;
        let fleet = capacity_fleet(|s| {
            let mut auth = bare_account("claude-auth");
            auth.auth_failed = true;
            let mut billing = bare_account("claude-billing");
            billing.status = "billing_past_due".to_owned();
            s.pools.get_mut("claude").unwrap().status.accounts = vec![
                auth,
                billing,
                returning_account("claude-ok", now_secs + 3600),
            ];
        });
        let view = compute_capacity_returns(&fleet);
        assert_eq!(view.excluded, 2, "auth + billing failures excluded");
        assert_eq!(
            view.returns.len(),
            1,
            "only the healthy exhausted one steps"
        );
        assert_eq!(view.available_now, 0);
        assert_eq!(view.total, 3);
        assert_eq!(view.plateau(), 1, "failed seats never rejoin the curve");
    }

    #[test]
    fn capacity_returns_ignores_zero_fill_utilization_residue() {
        // The zero-fill trap: an unavailable account that is NOT quota-exhausted
        // but carries flat legacy window residue. The fold must never read that
        // residue as a scheduled return.
        let now_secs = NOW / 1_000;
        let fleet = capacity_fleet(|s| {
            let mut residue = bare_account("claude-residue");
            residue.available = false;
            residue.quota_exhausted = false;
            residue.utilization_7d = 0.99;
            residue.reset_7d = Some(now_secs + 4 * 24 * 3600);
            residue.status_7d = Some("exhausted".to_owned());
            s.pools.get_mut("claude").unwrap().status.accounts = vec![residue];
        });
        let view = compute_capacity_returns(&fleet);
        assert!(
            view.returns.is_empty(),
            "flat reset residue must not manufacture a phantom return"
        );
        assert_eq!(view.blocked_unknown, 1);
        assert_eq!(view.available_now, 0);
        assert_eq!(view.plateau(), 0);
    }

    #[test]
    fn capacity_returns_past_reset_is_blocked_unknown_not_a_step() {
        let now_secs = NOW / 1_000;
        let fleet = capacity_fleet(|s| {
            s.pools.get_mut("claude").unwrap().status.accounts = vec![returning_account(
                "claude-stale",
                now_secs.saturating_sub(10),
            )];
        });
        let view = compute_capacity_returns(&fleet);
        assert!(view.returns.is_empty(), "a past reset is not a future step");
        assert_eq!(view.blocked_unknown, 1);
    }

    #[test]
    fn capacity_returns_skips_the_paid_overflow_lane_account() {
        let now_secs = NOW / 1_000;
        let fleet = capacity_fleet(|s| {
            let claude = s.pools.get_mut("claude").unwrap();
            claude.status.overflow = Some(client::Overflow {
                enabled: true,
                account: Some("claude-paid".to_owned()),
                ..Default::default()
            });
            claude.status.accounts = vec![
                available_account("claude-sub"),
                // The paid lane, exhausted-looking, must be invisible to the
                // subscription curve — it is dollar-metered, not window-reset.
                returning_account("claude-paid", now_secs + 3600),
            ];
        });
        let view = compute_capacity_returns(&fleet);
        assert_eq!(view.total, 1, "the paid lane account is not examined");
        assert_eq!(view.available_now, 1);
        assert!(view.returns.is_empty());
    }

    #[test]
    fn capacity_returns_ignores_non_subscription_pools() {
        let now_secs = NOW / 1_000;
        let fleet = capacity_fleet(|s| {
            // deepseek is not a weekly-window subscription pool.
            s.pools.get_mut("deepseek").unwrap().status.accounts =
                vec![returning_account("deepseek-a", now_secs + 3600)];
            s.pools.get_mut("claude").unwrap().status.accounts =
                vec![available_account("claude-a")];
        });
        let view = compute_capacity_returns(&fleet);
        assert_eq!(view.total, 1, "only subscription pools are examined");
        assert_eq!(view.available_now, 1);
        assert!(view.returns.is_empty());
    }

    #[test]
    fn capacity_returns_view_is_precomputed_from_the_fleet_snapshot() {
        let mut a = app();
        assert!(
            a.capacity_returns().is_none(),
            "absence before the first snapshot, never an empty curve"
        );
        let now_secs = NOW / 1_000;
        a.apply(
            Fetched::FleetSnapshot(Box::new(capacity_fleet(|s| {
                s.pools.get_mut("claude").unwrap().status.accounts = vec![
                    available_account("claude-a"),
                    returning_account("claude-b", now_secs + 3600),
                ];
            }))),
            NOW,
        );
        let view = a
            .capacity_returns()
            .expect("first snapshot builds the curve");
        assert_eq!(view.available_now, 1);
        assert_eq!(view.returns.len(), 1);
        assert_eq!(view.generated_ms, NOW);
    }

    // ---- Operations dock read model ----------------------------------------

    #[test]
    fn binding_window_labels_ids_and_declared_only_variants() {
        let expected = [
            (BindingWindow::FiveHour, "5h", "five_hour"),
            (BindingWindow::SevenDay, "7d", "seven_day"),
            (BindingWindow::Daily, "1d", "daily"),
            (BindingWindow::Weekly, "1w", "weekly"),
            (BindingWindow::Requests, "req", "requests"),
        ];
        assert_eq!(BindingWindow::ALL.len(), expected.len());
        for (window, (want, label, id)) in BindingWindow::ALL.into_iter().zip(expected) {
            assert_eq!(window, want, "selection order");
            assert_eq!(window.label(), label);
            assert_eq!(window.id(), id);
            assert!(
                id.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{id}: the id is lowercase"
            );
        }
        // A fully reported record that declares no duration never selects a
        // daily, weekly or request window: its slots stay 5h and 7d.
        let rate = client::RateLimit {
            utilization_5h: Some(0.2),
            reset_5h: Some(1),
            utilization_7d: Some(0.9),
            reset_7d: Some(2),
            parallel_limit: Some(30),
            parallel_in_flight: Some(29),
            updated_ms: NOW,
            ..Default::default()
        };
        for window in [
            BindingWindow::Daily,
            BindingWindow::Weekly,
            BindingWindow::Requests,
        ] {
            assert_eq!(rate_limit_window(&rate, window), None, "{window:?}");
        }
        assert_eq!(
            binding_window(&rate).map(|reading| (reading.util, reading.window, reading.reset_secs)),
            Some((0.9, BindingWindow::SevenDay, Some(2)))
        );
        let binding = binding_window(&rate).expect("the 7d slot binds");
        assert_eq!(binding.duration_secs, None, "no duration is invented");
        assert_eq!(binding.label, None);
    }

    #[test]
    fn account_row_limiting_window_has_the_least_quota_left() {
        let reset_5h = NOW / 1_000 + 2 * 3_600;
        let reset_7d = NOW / 1_000 + 3 * 24 * 3_600;
        let accounts = vec![
            windowed_account(
                "claude/seven-day-binds",
                Some(0.30),
                Some(0.62),
                Some(reset_5h),
                Some(reset_7d),
            ),
            windowed_account(
                "claude/five-hour-binds",
                Some(0.81),
                Some(0.40),
                Some(reset_5h),
                Some(reset_7d),
            ),
            windowed_account(
                "claude/tie",
                Some(0.50),
                Some(0.50),
                Some(reset_5h),
                Some(reset_7d),
            ),
            windowed_account("claude/five-hour-only", Some(0.10), None, None, None),
            windowed_account(
                "claude/past-limit",
                Some(1.20),
                Some(0.30),
                Some(reset_5h),
                Some(reset_7d),
            ),
        ];
        let response = status(|s| s.accounts = accounts.clone());
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        let limiting = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .unwrap_or_else(|| panic!("{name} row missing"))
                .limiting
        };
        assert_eq!(
            limiting("claude/seven-day-binds"),
            Some(AccountWindowLeft {
                window: BindingWindow::SevenDay,
                percent_left: 38,
                reset_ms: Some(reset_7d * 1_000),
                duration_secs: None,
                provider_label: None,
                stale: false,
            }),
            "62% used in 7d is the least quota left; the reset travels with it in ms"
        );
        assert_eq!(
            limiting("claude/five-hour-binds"),
            Some(AccountWindowLeft {
                window: BindingWindow::FiveHour,
                percent_left: 19,
                reset_ms: Some(reset_5h * 1_000),
                duration_secs: None,
                provider_label: None,
                stale: false,
            })
        );
        assert_eq!(
            limiting("claude/five-hour-only"),
            Some(AccountWindowLeft {
                window: BindingWindow::FiveHour,
                percent_left: 90,
                reset_ms: None,
                duration_secs: None,
                provider_label: None,
                stale: false,
            }),
            "an unreported reset stays None"
        );
        assert_eq!(
            limiting("claude/past-limit").map(|left| left.percent_left),
            Some(0),
            "a reading past the limit is 0% left, never negative"
        );

        // An account row and its pool row name the same window, ties included.
        let tie = limiting("claude/tie").expect("both windows reported");
        assert_eq!(tie.window, BindingWindow::SevenDay, "on equal use 7d binds");
        let fleet = capacity_fleet(|s| {
            s.pools.get_mut("claude").unwrap().status.accounts = vec![accounts[2].clone()];
        });
        assert_eq!(
            cockpit_row(&compute_capacity_cockpit(&fleet), "claude").worst_window,
            Some(tie.window)
        );
    }

    #[test]
    fn account_unavailable_is_exactly_the_returns_curve_blocked_unknown() {
        let now_secs = NOW / 1_000;
        let mut exhausted_no_reset = bare_account("claude-no-reset");
        exhausted_no_reset.quota_exhausted = true;
        let mut residue = bare_account("claude-residue");
        residue.status_7d = Some("exhausted".to_owned());
        residue.reset_7d = Some(now_secs + 4 * 24 * 3_600);
        let mut burst = bare_account("claude-burst");
        burst.status = "cooling".to_owned();
        burst.cooldown_until_ms = NOW + 3_000;
        let mut auth = bare_account("claude-auth");
        auth.auth_failed = true;
        auth.status = "reauth_required".to_owned();
        let mut plan_reauth = bare_account("claude-plan-reauth");
        plan_reauth.plan_health = Some(crate::plan_health::PlanHealth::ReauthRequired);
        let accounts = vec![
            available_account("claude-ok"),
            returning_account("claude-returns", now_secs + 3_600),
            returning_account("claude-stale", now_secs.saturating_sub(10)),
            exhausted_no_reset,
            residue,
            burst,
            auth,
            plan_reauth,
        ];
        let fleet = capacity_fleet(|s| {
            s.pools.get_mut("claude").unwrap().status.accounts = accounts;
        });
        let curve = compute_capacity_returns(&fleet);
        let rows = build_account_rows(&fleet.pools["claude"].status, &HashMap::new(), NOW);
        let row = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .unwrap_or_else(|| panic!("{name} row missing"))
        };

        assert_eq!(
            row("claude-ok").availability,
            AccountAvailability::Available
        );
        assert_eq!(
            row("claude-returns").availability,
            AccountAvailability::Cooling {
                reset_secs: now_secs + 3_600
            },
            "Cooling needs a known future reset"
        );
        assert_eq!(curve.blocked_unknown, 4);
        for name in [
            "claude-stale",
            "claude-no-reset",
            "claude-residue",
            "claude-burst",
        ] {
            assert_eq!(
                row(name).availability,
                AccountAvailability::Unavailable,
                "{name} is counted in blocked_unknown, so it is Unavailable"
            );
        }
        for name in ["claude-auth", "claude-plan-reauth"] {
            assert_eq!(
                row(name).availability,
                AccountAvailability::Failed,
                "{name}: a hard failure is Failed, never Unavailable"
            );
        }
        assert_eq!(row("claude-auth").glyph, AccountGlyph::Failed);
        assert_eq!(
            row("claude-burst").glyph,
            AccountGlyph::Cooling,
            "the Accounts tab's glyph rule is unchanged; the dock reads availability"
        );

        // Account for account, the states and the curve's counts agree.
        let count = |want: AccountAvailability| {
            rows.iter().filter(|row| row.availability == want).count() as u32
        };
        assert_eq!(
            count(AccountAvailability::Unavailable),
            curve.blocked_unknown
        );
        assert_eq!(count(AccountAvailability::Failed), curve.excluded);
        assert_eq!(count(AccountAvailability::Available), curve.available_now);
        let cooling = rows
            .iter()
            .filter(|row| matches!(row.availability, AccountAvailability::Cooling { .. }))
            .count();
        assert_eq!(cooling, curve.returns.len());
        assert_eq!(rows.len() as u32, curve.total);
    }

    #[test]
    fn paid_lane_carries_settled_held_ceiling_period_and_headroom() {
        let fleet = capacity_fleet(|s| {
            // claude: the ceiling lowers the 1,500 budget to 300.
            s.pools.get_mut("claude").unwrap().status.overflow = Some(Overflow {
                enabled: true,
                daily_budget_usd: 1_500.0,
                emergency_ceiling_usd: Some(300.0),
                effective_daily_budget_usd: Some(300.0),
                spend_today_usd: 100.0,
                reserved_today_usd: 12.0,
                ..Default::default()
            });
            // codex: settled + held already exceed today's limit.
            s.pools.get_mut("codex").unwrap().status.overflow = Some(Overflow {
                enabled: true,
                daily_budget_usd: 50.0,
                effective_daily_budget_usd: Some(50.0),
                spend_today_usd: 41.0,
                reserved_today_usd: 13.5,
                ..Default::default()
            });
            // kimi: an older server that reports the ceiling but not the
            // enforced figure.
            s.pools.get_mut("kimi").unwrap().status.overflow = Some(Overflow {
                enabled: true,
                daily_budget_usd: 500.0,
                emergency_ceiling_usd: Some(200.0),
                spend_today_usd: 20.0,
                reserved_today_usd: 5.0,
                ..Default::default()
            });
        });
        let view = compute_capacity_cockpit(&fleet);
        let paid = |pool: &str| {
            cockpit_row(&view, pool)
                .paid
                .clone()
                .unwrap_or_else(|| panic!("{pool} lane is real"))
        };

        let claude = paid("claude");
        assert_eq!(claude.settled_usd, 100.0);
        assert_eq!(claude.held_usd, 12.0);
        assert_eq!(claude.committed_usd, 112.0, "kept for the bar");
        assert_eq!(claude.budget_usd, 300.0, "kept for the bar");
        assert_eq!(claude.ceiling_usd, Some(300.0));
        assert_eq!(claude.effective_budget_usd, 300.0);
        assert_eq!(claude.period, MoneyPeriod::UtcDay);
        assert_eq!(
            claude.remaining_usd(),
            188.0,
            "the ceiling, not the 1,500 budget, bounds what is left"
        );

        let codex = paid("codex");
        assert_eq!(codex.committed_usd, 54.5);
        assert_eq!(codex.remaining_usd(), 0.0, "clamped at zero, never -4.5");

        let kimi = paid("kimi");
        assert_eq!(
            kimi.effective_budget_usd, 200.0,
            "the server's rule lowers the budget to the reported ceiling"
        );
        assert_eq!(
            kimi.budget_usd, 500.0,
            "the bar keeps its existing older-server fallback"
        );
        assert_eq!(kimi.remaining_usd(), 175.0);

        // A zero ceiling turns paid dispatch off: nothing is left.
        let off = capacity_paid_lane(&status(|s| {
            s.overflow = Some(Overflow {
                enabled: true,
                daily_budget_usd: 500.0,
                emergency_ceiling_usd: Some(0.0),
                effective_daily_budget_usd: Some(0.0),
                ..Default::default()
            });
        }))
        .expect("an enabled lane is real");
        assert_eq!(off.effective_budget_usd, 0.0);
        assert_eq!(off.remaining_usd(), 0.0);
    }

    #[test]
    fn omitted_window_slot_never_counts_toward_quota_left_or_available() {
        use crate::quota_observation::{SentUtilization, SlotEvidence};

        // What the SEC-01 observation contract records as
        // `SlotEvidence::Omitted` reaches this snapshot as a null `rate_limit`
        // slot beside the flat zero-fill (`utilization_5h: 0`). A slot whose
        // utilization was unreadable is a reading with no number: a null
        // utilization beside a real reset and status.
        let now_secs = NOW / 1_000;
        let omitted = windowed_account("claude/omitted", None, None, None, None);
        let omitted_7d_reported = windowed_account(
            "claude/omitted-5h",
            None,
            Some(0.40),
            None,
            Some(now_secs + 3_600),
        );
        let mut unreadable = windowed_account(
            "claude/unreadable-5h",
            None,
            None,
            Some(now_secs + 600),
            None,
        );
        if let Some(rate) = unreadable.rate_limit.as_mut() {
            rate.status_5h = Some("allowed".to_owned());
        }
        unreadable.reset_5h = Some(now_secs + 600);
        unreadable.status_5h = Some("allowed".to_owned());

        let slot = |account: &AccountStatus, sent: SentUtilization| {
            let rate = account.rate_limit.as_ref().expect("rate_limit present");
            SlotEvidence::from_window(sent, rate.reset_5h, rate.status_5h.as_deref())
        };
        assert!(
            slot(&omitted, SentUtilization::of(None, false)).is_omitted(),
            "the null slot is the shape the observation contract calls Omitted"
        );
        assert!(!slot(&unreadable, SentUtilization::Unreadable).is_omitted());

        let fleet = capacity_fleet(|s| {
            let claude = s.pools.get_mut("claude").unwrap();
            claude.status.accounts = vec![omitted, omitted_7d_reported, unreadable];
            claude.status.effective_free = 0;
        });

        let pool = compute_capacity_cockpit(&fleet);
        let claude = cockpit_row(&pool, "claude");
        assert_eq!(claude.reported, 1, "only the 7d reading enters the fold");
        assert_eq!(claude.unreported, 2);
        assert_eq!(claude.worst_util, Some(0.40));
        assert_eq!(claude.worst_window, Some(BindingWindow::SevenDay));

        let rows = build_account_rows(&fleet.pools["claude"].status, &HashMap::new(), NOW);
        let row = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .unwrap_or_else(|| panic!("{name} row missing"))
        };
        for name in ["claude/omitted", "claude/unreadable-5h"] {
            assert_eq!(row(name).util_5h, None, "{name}: no reading, never 0% used");
            assert_eq!(row(name).limiting, None, "{name}: Unknown, never 100% left");
        }
        assert_eq!(
            row("claude/omitted-5h")
                .limiting
                .map(|left| (left.window, left.percent_left)),
            Some((BindingWindow::SevenDay, 60))
        );

        // No window evidence makes an account available; only the daemon's
        // verdict does.
        for row in &rows {
            assert_eq!(
                row.availability,
                AccountAvailability::Unavailable,
                "{}",
                row.name
            );
        }
        let curve = compute_capacity_returns(&fleet);
        assert_eq!(curve.available_now, 0);
        assert_eq!(curve.blocked_unknown, 3);
    }

    // ---- Dock-fold rulings (HVT-EDGE-07, 8 November) ----------------------

    /// One Anthropic `account_usage` window with the source's staleness
    /// declaration; `None` is a document without the `stale` key.
    fn usage_window(stale: Option<bool>, observed_ms: u64) -> client::UsageWindowStatus {
        client::UsageWindowStatus {
            used_percent: 30.0,
            observed_ms,
            source: "usage_endpoint".to_owned(),
            stale,
            ..Default::default()
        }
    }

    /// An available Claude account whose 7d window (50% used) binds, stamped
    /// `age_ms` before `NOW`. `declared` is `None` for no `account_usage` at
    /// all, `Some(None)` for usage windows without a `stale` key, and
    /// `Some(Some(stale))` for a source declaration on both windows.
    fn aged_account(name: &str, age_ms: u64, declared: Option<Option<bool>>) -> AccountStatus {
        let mut account = windowed_account(name, Some(0.30), Some(0.50), None, None);
        account.available = true;
        if let Some(rate) = account.rate_limit.as_mut() {
            rate.updated_ms = NOW - age_ms;
        }
        if let Some(stale) = declared {
            account.account_usage = Some(client::AccountUsageStatus {
                scope: "serving_account".to_owned(),
                five_hour: Some(usage_window(stale, NOW - age_ms)),
                seven_day: Some(usage_window(stale, NOW - age_ms)),
                ..Default::default()
            });
        }
        account
    }

    /// The Claude pool row folded from `accounts` at `NOW`.
    fn claude_pool_row(accounts: Vec<AccountStatus>) -> PoolCapacityRow {
        let fleet = capacity_fleet(|s| {
            s.pools.get_mut("claude").unwrap().status.accounts = accounts;
        });
        cockpit_row(&compute_capacity_cockpit(&fleet), "claude").clone()
    }

    /// R2: a source declaration wins at any age. A window stamped one minute
    /// ago that the source declares stale is stale; one stamped fifteen
    /// minutes ago that the source declares fresh (`stale: false`, explicit)
    /// follows the source. Neither verdict changes availability (R1) or
    /// removes the window from the fold.
    #[test]
    fn r2_source_declared_staleness_wins_over_age() {
        let declared_stale = aged_account("claude/declared-stale", 60_000, Some(Some(true)));
        let declared_fresh = aged_account("claude/declared-fresh", 900_000, Some(Some(false)));
        let response = status(|s| {
            s.accounts = vec![declared_stale.clone(), declared_fresh.clone()];
        });
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        let row = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .unwrap_or_else(|| panic!("{name} row missing"))
        };
        let stale = row("claude/declared-stale")
            .limiting
            .expect("the 7d window binds");
        assert_eq!(stale.window, BindingWindow::SevenDay);
        assert!(stale.stale, "declared stale at one minute old");
        let fresh = row("claude/declared-fresh")
            .limiting
            .expect("the 7d window binds");
        assert!(
            !fresh.stale,
            "declared fresh at fifteen minutes old: the source wins over the 10-minute fold"
        );
        for name in ["claude/declared-stale", "claude/declared-fresh"] {
            assert_eq!(
                row(name).availability,
                AccountAvailability::Available,
                "{name}: staleness never changes the daemon's verdict (R1)"
            );
        }

        let only_stale = claude_pool_row(vec![declared_stale.clone()]);
        assert_eq!(
            only_stale.stale_age_ms,
            Some(60_000),
            "declared stale: aged from its own observation"
        );
        assert_eq!(
            only_stale.reported, 1,
            "a stale window still enters the fold"
        );
        assert_eq!(only_stale.worst_util, Some(0.50));
        assert_eq!(
            claude_pool_row(vec![declared_fresh.clone()]).stale_age_ms,
            None,
            "declared fresh: the 10-minute fold does not apply"
        );
        assert_eq!(
            claude_pool_row(vec![declared_stale, declared_fresh]).stale_age_ms,
            None,
            "one fresh account keeps the pool fresh"
        );
    }

    /// R2 twin: a silent source folds by age. Fifteen minutes old with no
    /// declaration is stale and two minutes old is fresh; a usage window
    /// without a `stale` key is silence, never a declared fresh window.
    #[test]
    fn r2_silent_source_folds_stale_by_age() {
        let old = aged_account("claude/silent-old", 900_000, None);
        let young = aged_account("claude/silent-young", 120_000, None);
        let keyless = aged_account("claude/keyless-old", 900_000, Some(None));
        let response = status(|s| {
            s.accounts = vec![old.clone(), young.clone(), keyless.clone()];
        });
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        let stale = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .and_then(|row| row.limiting)
                .map(|left| left.stale)
        };
        assert_eq!(
            stale("claude/silent-old"),
            Some(true),
            "15 minutes is past the 10-minute fold"
        );
        assert_eq!(stale("claude/silent-young"), Some(false));
        assert_eq!(
            stale("claude/keyless-old"),
            Some(true),
            "an absent key is silence: the age fold decides"
        );

        assert_eq!(
            claude_pool_row(vec![old.clone()]).stale_age_ms,
            Some(900_000)
        );
        assert_eq!(claude_pool_row(vec![keyless]).stale_age_ms, Some(900_000));
        assert_eq!(
            claude_pool_row(vec![old, young]).stale_age_ms,
            None,
            "the newest silent evidence is fresh"
        );
    }

    /// A Codex account as the edge records `window_minutes` 1440 (primary)
    /// and 10080 (secondary): the collision rule puts the daily window in the
    /// 5h slot and the weekly window in the 7d slot, each with its declared
    /// seconds and backend label.
    fn codex_account(name: &str, daily_util: f64, weekly_util: f64) -> AccountStatus {
        AccountStatus {
            name: name.to_owned(),
            provider: "openai".to_owned(),
            available: true,
            rate_limit: Some(client::RateLimit {
                utilization_5h: Some(daily_util),
                reset_5h: Some(NOW / 1_000 + 3_600),
                window_secs_5h: Some(1_440 * 60),
                window_label_5h: Some("primary".to_owned()),
                utilization_7d: Some(weekly_util),
                reset_7d: Some(NOW / 1_000 + 3 * 86_400),
                window_secs_7d: Some(10_080 * 60),
                window_label_7d: Some("secondary".to_owned()),
                updated_ms: NOW,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// (b): declared Codex durations and labels reach the rows. A snapshot
    /// with `window_minutes` 1440 and 10080 yields Daily 86 400 s and Weekly
    /// 604 800 s, and the pool names the same window as its worst account.
    #[test]
    fn codex_declared_daily_and_weekly_windows_reach_the_rows() {
        let daily_binds = codex_account("codex/daily-binds", 0.70, 0.40);
        let weekly_binds = codex_account("codex/weekly-binds", 0.20, 0.60);

        let rate = daily_binds.rate_limit.clone().expect("rate_limit present");
        let daily = rate_limit_window(&rate, BindingWindow::Daily).expect("a declared day");
        assert_eq!(daily.duration_secs, Some(86_400));
        assert_eq!(daily.label, Some(ProviderWindowLabel::Primary));
        let weekly = rate_limit_window(&rate, BindingWindow::Weekly).expect("a declared week");
        assert_eq!(weekly.duration_secs, Some(604_800));
        assert_eq!(weekly.label, Some(ProviderWindowLabel::Secondary));
        for slot_name in [BindingWindow::FiveHour, BindingWindow::SevenDay] {
            assert_eq!(
                rate_limit_window(&rate, slot_name),
                None,
                "{slot_name:?}: a declared duration names the window, not the slot"
            );
        }

        let response = status(|s| {
            s.pool = "codex".to_owned();
            s.accounts = vec![daily_binds.clone(), weekly_binds.clone()];
        });
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        let limiting = |name: &str| {
            rows.iter()
                .find(|row| row.name == name)
                .unwrap_or_else(|| panic!("{name} row missing"))
                .limiting
        };
        assert_eq!(
            limiting("codex/daily-binds"),
            Some(AccountWindowLeft {
                window: BindingWindow::Daily,
                percent_left: 30,
                reset_ms: Some((NOW / 1_000 + 3_600) * 1_000),
                duration_secs: Some(86_400),
                provider_label: Some(ProviderWindowLabel::Primary),
                stale: false,
            })
        );
        assert_eq!(
            limiting("codex/weekly-binds"),
            Some(AccountWindowLeft {
                window: BindingWindow::Weekly,
                percent_left: 40,
                reset_ms: Some((NOW / 1_000 + 3 * 86_400) * 1_000),
                duration_secs: Some(604_800),
                provider_label: Some(ProviderWindowLabel::Secondary),
                stale: false,
            })
        );
        assert_eq!(ProviderWindowLabel::Primary.id(), "primary");
        assert_eq!(ProviderWindowLabel::Secondary.id(), "secondary");

        let fleet = capacity_fleet(|s| {
            s.pools.get_mut("codex").unwrap().status.accounts = vec![daily_binds, weekly_binds];
        });
        let view = compute_capacity_cockpit(&fleet);
        let codex = cockpit_row(&view, "codex");
        assert_eq!(codex.worst_window, Some(BindingWindow::Daily));
        assert_eq!(
            codex.recovery.map(|recovery| recovery.window),
            Some(BindingWindow::Daily)
        );
    }

    /// (b) twin: a Codex window that declares no duration keeps its slot's
    /// name and reads `None`, never a guessed 18 000 or 604 800; an unknown
    /// label spelling is no label; a declared duration that is neither a day
    /// nor a week keeps the slot's name and its declared seconds.
    #[test]
    fn codex_window_without_a_declared_duration_stays_unknown() {
        let mut account = codex_account("codex/undeclared", 0.30, 0.80);
        if let Some(rate) = account.rate_limit.as_mut() {
            rate.window_secs_5h = None;
            rate.window_secs_7d = None;
            rate.window_label_7d = Some("tertiary".to_owned());
        }
        let response = status(|s| s.accounts = vec![account.clone()]);
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        assert_eq!(
            rows[0].limiting,
            Some(AccountWindowLeft {
                window: BindingWindow::SevenDay,
                percent_left: 20,
                reset_ms: Some((NOW / 1_000 + 3 * 86_400) * 1_000),
                duration_secs: None,
                provider_label: None,
                stale: false,
            })
        );
        let mut rate = account.rate_limit.expect("rate_limit present");
        let five = rate_limit_window(&rate, BindingWindow::FiveHour).expect("the 5h slot");
        assert_eq!(five.duration_secs, None, "never the 18 000 s default");
        assert_eq!(five.label, Some(ProviderWindowLabel::Primary));
        assert_eq!(rate_limit_window(&rate, BindingWindow::Daily), None);
        assert_eq!(rate_limit_window(&rate, BindingWindow::Weekly), None);

        rate.window_secs_7d = Some(30 * 86_400);
        let monthly = rate_limit_window(&rate, BindingWindow::SevenDay).expect("the 7d slot");
        assert_eq!(monthly.duration_secs, Some(2_592_000));
        rate.window_secs_7d = Some(0);
        assert_eq!(
            rate_limit_window(&rate, BindingWindow::SevenDay).map(|r| r.duration_secs),
            Some(None),
            "a declared zero is no duration"
        );
    }

    /// (c): one subscription rule. For every pool the pool rule marks
    /// subscription (Kimi, Muse Code and Z.ai included), an account of that
    /// pool's plan provider is a subscription account, and the rule is the
    /// daemon's own `is_subscription_provider` for every provider it knows.
    #[test]
    fn account_subscription_follows_the_pool_rule_for_every_subscription_pool() {
        let fleet = capacity_fleet(|s| {
            for name in ["muse-code", "zai"] {
                let mut pool = client::FleetPoolSnapshot {
                    pool: name.into(),
                    ..Default::default()
                };
                pool.status.pool = name.into();
                s.pools.insert(name.into(), pool);
            }
        });
        let cockpit = compute_capacity_cockpit(&fleet);
        let subscription_pools: Vec<&str> = cockpit
            .pools
            .iter()
            .filter(|row| row.subscription)
            .map(|row| row.pool.as_str())
            .collect();
        assert_eq!(subscription_pools, SUBSCRIPTION_POOLS.to_vec());
        assert!(!cockpit_row(&cockpit, "deepseek").subscription);

        let providers: Vec<&str> = subscription_pools
            .iter()
            .map(|pool| pool_plan_provider(pool).expect("a subscription pool names its provider"))
            .collect();
        assert_eq!(
            providers,
            vec!["anthropic", "openai", "kimi", "muse-code", "zai"]
        );
        let response = status(|s| {
            s.accounts = providers
                .iter()
                .map(|provider| AccountStatus {
                    name: format!("{provider}/main"),
                    provider: (*provider).to_owned(),
                    ..Default::default()
                })
                .collect();
        });
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        assert_eq!(rows.len(), providers.len());
        for row in &rows {
            assert!(row.subscription, "{} holds a subscription plan", row.name);
        }
        assert!(!provider_is_subscription("deepseek"));

        for provider in crate::provider::Provider::all() {
            assert_eq!(
                provider_is_subscription(&provider.to_string()),
                crate::proxy::is_subscription_provider(&provider),
                "{provider}: the monitor rule is the daemon's"
            );
        }
    }

    /// (c) twin: the paid overflow account is never a subscription account,
    /// whatever its provider; a plan account of the same provider still is.
    #[test]
    fn paid_overflow_account_is_never_subscription() {
        for provider in [
            "anthropic",
            "openai",
            "kimi",
            "muse-code",
            "zai",
            "anthropic-api",
        ] {
            let response = status(|s| {
                s.accounts = vec![
                    AccountStatus {
                        name: "pool/overflow".to_owned(),
                        provider: provider.to_owned(),
                        ..Default::default()
                    },
                    AccountStatus {
                        name: "pool/plan".to_owned(),
                        provider: provider.to_owned(),
                        ..Default::default()
                    },
                ];
                s.overflow = Some(Overflow {
                    enabled: true,
                    account: Some("pool/overflow".to_owned()),
                    daily_budget_usd: 10.0,
                    ..Default::default()
                });
            });
            let rows = build_account_rows(&response, &HashMap::new(), NOW);
            let row = |name: &str| rows.iter().find(|row| row.name == name).unwrap();
            assert!(row("pool/overflow").paid_lane, "{provider}");
            assert!(!row("pool/overflow").subscription, "{provider}");
            assert_eq!(
                row("pool/plan").subscription,
                provider != "anthropic-api",
                "{provider}"
            );
        }
    }

    /// The paid account row's `$y left` for one overflow lane.
    fn paid_row_display(overflow: Overflow) -> (Option<String>, f64) {
        let response = status(|s| {
            s.accounts = vec![AccountStatus {
                name: "claude/api-overflow".to_owned(),
                provider: "anthropic-api".to_owned(),
                ..Default::default()
            }];
            s.overflow = Some(overflow);
        });
        let remaining = capacity_paid_lane(&response)
            .expect("an enabled lane is real")
            .remaining_usd();
        let rows = build_account_rows(&response, &HashMap::new(), NOW);
        (rows[0].spend_display.clone(), remaining)
    }

    /// (d): with a ceiling below the daily budget, `$y left` is
    /// `remaining_usd()` (200 - 3.10 - 0.85), lower than the daily-budget
    /// arithmetic it replaced (500 - 3.10 - 0.85). An older server that
    /// reports the ceiling but not the enforced figure gets the same answer.
    #[test]
    fn paid_row_left_is_remaining_usd_under_a_ceiling() {
        let lane = Overflow {
            enabled: true,
            account: Some("claude/api-overflow".to_owned()),
            daily_budget_usd: 500.0,
            emergency_ceiling_usd: Some(200.0),
            spend_today_usd: 3.10,
            reserved_today_usd: 0.85,
            ..Default::default()
        };
        let current = Overflow {
            effective_daily_budget_usd: Some(200.0),
            ..lane.clone()
        };
        for overflow in [current, lane] {
            let replaced = (overflow.daily_budget_usd
                - overflow.spend_today_usd
                - overflow.reserved_today_usd)
                .max(0.0);
            let (display, remaining) = paid_row_display(overflow);
            assert!((remaining - 196.05).abs() < 1e-9, "{remaining}");
            assert!(remaining < replaced, "the ceiling bounds what is left");
            assert_eq!(
                display.as_deref(),
                Some(format!("$3.10 today · ${remaining:.0} left").as_str())
            );
            assert_eq!(display.as_deref(), Some("$3.10 today · $196 left"));
        }
    }

    /// (d) twin: with no ceiling the effective budget is the daily budget, so
    /// `remaining_usd()` and the arithmetic it replaced agree.
    #[test]
    fn paid_row_left_matches_the_daily_budget_without_a_ceiling() {
        let overflow = Overflow {
            enabled: true,
            account: Some("claude/api-overflow".to_owned()),
            daily_budget_usd: 500.0,
            spend_today_usd: 3.10,
            reserved_today_usd: 0.85,
            ..Default::default()
        };
        let replaced =
            (overflow.daily_budget_usd - overflow.spend_today_usd - overflow.reserved_today_usd)
                .max(0.0);
        let (display, remaining) = paid_row_display(overflow);
        assert_eq!(remaining, replaced);
        assert_eq!(display.as_deref(), Some("$3.10 today · $496 left"));
    }

    /// R3: LOW stays at 0.90 of the worst binding window.
    #[test]
    fn r3_low_threshold_stays_at_ninety_percent() {
        let low_at = |util: f64| {
            let fleet = capacity_fleet(|s| {
                let claude = s.pools.get_mut("claude").unwrap();
                claude.status.accounts =
                    vec![windowed_account("claude/a", Some(util), None, None, None)];
                claude.status.effective_free = 1;
            });
            cockpit_row(&compute_capacity_cockpit(&fleet), "claude").low
        };
        assert!(low_at(0.90), "0.90 is LOW");
        assert!(!low_at(0.89), "0.89 is not LOW");
    }
}
