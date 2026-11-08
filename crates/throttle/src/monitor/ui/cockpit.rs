//! Fleet-first cockpit. Live state comes from the server's generation-stamped
//! Fleet v1 snapshot; static labels explain which authority owns each row.
//! The top panel is the operator-approved CAPACITY cockpit: pools ranked by
//! remaining headroom, when the tight one recovers, sub vs API burn side by
//! side. Below it, one class-neutral pool-pressure market per provider pool.
//!
//! The panel renders `model::CapacityCockpitView` — the fold from wire
//! evidence to view lives in `model::compute_capacity_cockpit`, this module
//! only draws it (and owns the approved layout strings, both widths).

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::monitor::client::{FleetMonitorSnapshot, FleetPoolSnapshot};
use crate::monitor::model::{
    App, BoosterChip, CapacityCockpitView, FleetCapacity, PaidLaneView, PlanInterruption,
    PoolCapacityRow,
};
use crate::monitor::util;

use super::{bold, fg, AMBER, DIM, GREEN, PAID_SHADE, RED, WHITE};

/// Below this width the CAPACITY panel switches to the approved compact
/// two-line LOW-first form (semantic degrade, never clip — the
/// `reserved_capacity.rs` precedent). Measured from the rendered rows: the
/// widest full-layout row is the deepseek one (the honest `armed · spend
/// meter PLANNED (DS-2)` cell is 7 cells wider than the mock's
/// invented-number cell) at 106 cells inside borders, 108 with them. The
/// ~100 target would clip it, so the constant is the measured 108;
/// `full_layout_fits_at_the_declared_minimum_width` pins the fit.
pub(super) const FULL_LAYOUT_MIN_WIDTH: u16 = 108;

// ---------------------------------------------------------------------------
// Strip token
// ---------------------------------------------------------------------------

/// The strip capacity token: `▼ LOW: <pool> (<window> <pct>)` for the worst
/// pool of the LOW set, or — when the LOW pool has no window evidence — its
/// truthful free count instead of a fabricated percentage. `None` means no
/// pool is LOW and the caller renders the dim `capacity ok` word.
pub(crate) fn strip_low(view: &CapacityCockpitView) -> Option<String> {
    let low = view.low.as_ref()?;
    Some(match (low.window, low.worst_util) {
        (Some(window), Some(util)) => {
            format!("▼ LOW: {} ({} {}%)", low.pool, window.label(), pct(util))
        }
        _ => match view.pools.iter().find(|row| row.pool == low.pool) {
            Some(row) => format!(
                "▼ LOW: {} (free {}/{})",
                low.pool, row.effective_free, row.accounts
            ),
            None => format!("▼ LOW: {}", low.pool),
        },
    })
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

fn pct(util: f64) -> u32 {
    (util.max(0.0) * 100.0).round() as u32
}

/// Countdown in the approved shape: `2d04h`, `4d11h`, `0h44m`, `0h00m`.
pub(crate) fn fmt_countdown(ms: u64) -> String {
    let mins = ms / 60_000;
    let hours = mins / 60;
    if hours >= 24 {
        format!("{}d{:02}h", hours / 24, hours % 24)
    } else {
        format!("{}h{:02}m", hours, mins % 60)
    }
}

/// Paid-lane bar: `▒` fill on `░` — never the subscription `█`.
fn paid_bar(frac: f64, width: usize) -> String {
    util::bar(frac, width).replace('█', "▒")
}

fn fmt_usd(v: f64) -> String {
    format!("${v:.0}")
}

fn sub_bar_color(util: f64) -> ratatui::style::Color {
    if util >= 0.90 {
        RED
    } else if util >= 0.70 {
        AMBER
    } else {
        GREEN
    }
}

/// Word for the wire `budget_alert_level_pct` (0/50/80/100 thresholds).
fn alert_word(level_pct: u8) -> &'static str {
    match level_pct {
        0 => "ok",
        50 => "WARN",
        80 => "HIGH",
        _ => "MAX",
    }
}

fn currency_symbol(code: Option<&str>) -> String {
    match code {
        Some("CNY") | Some("RMB") => "¥".to_owned(),
        Some("USD") | None => "$".to_owned(),
        Some("EUR") => "€".to_owned(),
        Some(other) => format!("{other} "),
    }
}

fn fmt_cents(symbol: &str, cents: i64) -> String {
    if cents % 100 == 0 {
        format!("{symbol}{}", cents / 100)
    } else {
        format!("{symbol}{:.2}", cents as f64 / 100.0)
    }
}

/// `booster ¥12.40/¥50` — currency from the wire field, absence a word.
fn booster_display(chip: &BoosterChip) -> String {
    let symbol = currency_symbol(chip.currency.as_deref());
    let balance = chip
        .balance_cents
        .map(|cents| fmt_cents(&symbol, cents))
        .unwrap_or_else(|| "Unknown".to_owned());
    format!("{balance}/{}", fmt_cents(&symbol, chip.total_cents))
}

fn interruption_words(interruption: &PlanInterruption, now_ms: u64) -> String {
    match interruption {
        PlanInterruption::BillingSuspended => "billing suspended".to_owned(),
        PlanInterruption::ReauthRequired { count } => format!("reauth required ×{count}"),
        PlanInterruption::EdgeBlocked { until_ms } if *until_ms > now_ms => format!(
            "edge-blocked {}",
            util::fmt_dur_short(until_ms.saturating_sub(now_ms))
        ),
        PlanInterruption::EdgeBlocked { .. } => "edge-blocked".to_owned(),
    }
}

/// Chips in approved order: claude `fable-cd n`, codex `credits ∞|<balance>`,
/// kimi `par a/b`. Absence of a fact is absence of the chip — never 0.
fn chips(row: &PoolCapacityRow) -> Vec<String> {
    let mut chips = Vec::new();
    if row.pool == "claude" && row.model_cooldown_accounts > 0 {
        chips.push(format!("fable-cd {}", row.model_cooldown_accounts));
    }
    if let Some(credits) = &row.codex_credits {
        if credits.unlimited {
            chips.push("credits ∞".to_owned());
        } else if let Some(balance) = &credits.balance {
            chips.push(format!("credits {balance}"));
        }
    }
    if let Some((in_flight, limit)) = row.kimi_parallel {
        chips.push(format!("par {in_flight}/{limit}"));
    }
    chips
}

/// What the PAID / API LANE column shows for a row: the booster wallet where
/// one exists (kimi), else the gated overflow lane, else the DS-2 honesty
/// cell for the non-subscription api-key pool, else absence.
enum PaidRender<'a> {
    Lane(&'a PaidLaneView),
    Wallet(String),
    Planned,
    Absent,
}

fn paid_render(row: &PoolCapacityRow) -> PaidRender<'_> {
    if !row.subscription {
        // DeepSeek: the budget is not on the wire today — never invent a
        // number, never render the fake disabled default as a $0 meter.
        return PaidRender::Planned;
    }
    if let Some(booster) = &row.booster {
        return PaidRender::Wallet(booster_display(booster));
    }
    if let Some(lane) = &row.paid {
        return PaidRender::Lane(lane);
    }
    PaidRender::Absent
}

// ---------------------------------------------------------------------------
// CAPACITY panel — full layout (>= FULL_LAYOUT_MIN_WIDTH cols)
// ---------------------------------------------------------------------------

const SUB_BAR_W: usize = 10;
const PAID_BAR_W: usize = 8;
const FREE_BAR_W: usize = 12;
const BURN_BAR_W: usize = 8;
/// Fixed width of the SUBSCRIPTION column (bar + pct + LOW + chips).
const SUB_COL_W: usize = 42;

fn today_split(fleet: &FleetCapacity) -> Option<(u8, u8)> {
    fleet.api_share().map(|share| {
        let api = (share * 100.0).round() as u8;
        (100_u8.saturating_sub(api), api)
    })
}

fn fleet_lines_full(fleet: &FleetCapacity) -> Vec<Line<'static>> {
    let mut top = vec![
        Span::styled(format!(" {:<10}", "FLEET"), bold(WHITE)),
        Span::styled(
            format!("{}/{} free ", fleet.effective_free, fleet.accounts),
            fg(WHITE),
        ),
        Span::styled(
            util::bar(
                if fleet.accounts > 0 {
                    fleet.effective_free as f64 / fleet.accounts as f64
                } else {
                    0.0
                },
                FREE_BAR_W,
            ),
            fg(GREEN),
        ),
        Span::styled("  ·  sub [", fg(DIM)),
    ];
    for (i, seg) in fleet.segments.iter().enumerate() {
        if i > 0 {
            top.push(Span::styled("|", fg(DIM)));
        }
        top.push(Span::styled(format!("{} ", seg.pool), fg(WHITE)));
        let w = ((seg.accounts * 3).div_ceil(2)).max(2);
        match seg.worst_util {
            Some(u) => top.push(Span::styled(util::bar(u, w), fg(sub_bar_color(u)))),
            None => top.push(Span::styled("no-evid".to_owned(), fg(DIM))),
        }
    }
    top.push(Span::styled("]", fg(DIM)));

    let mut second = vec![Span::styled(format!(" {:<10}", ""), fg(DIM))];
    match today_split(fleet) {
        Some((sub, api)) => second.push(Span::styled(
            format!("today: {sub}% subscription · {api}% api"),
            fg(WHITE),
        )),
        None => second.push(Span::styled("today: no requests yet", fg(DIM))),
    }
    if fleet.api_lanes > 0 {
        second.push(Span::styled("  ·  api burn ", fg(DIM)));
        let frac = if fleet.api_budget_usd > 0.0 {
            fleet.api_committed_usd / fleet.api_budget_usd
        } else {
            0.0
        };
        second.push(Span::styled(paid_bar(frac, BURN_BAR_W), fg(PAID_SHADE)));
        second.push(Span::styled(
            format!(
                " {}/{} across lanes",
                fmt_usd(fleet.api_committed_usd),
                fmt_usd(fleet.api_budget_usd)
            ),
            fg(PAID_SHADE),
        ));
    } else {
        second.push(Span::styled("  ·  no api lanes armed", fg(DIM)));
    }
    vec![Line::from(top), Line::from(second)]
}

/// Column budget (inside borders): marker 1 + pool 9 + free 7 + sub 42 +
/// recovery 11 + paid (rest).
fn pool_line_full(row: &PoolCapacityRow, now_ms: u64) -> Line<'static> {
    let mut spans = Vec::new();
    let (marker, marker_style) = if row.low {
        ("▼", bold(RED))
    } else {
        (" ", fg(DIM))
    };
    spans.push(Span::styled(marker.to_owned(), marker_style));
    spans.push(Span::styled(
        format!("{:<9}", row.pool),
        if row.low { bold(RED) } else { bold(WHITE) },
    ));
    spans.push(Span::styled(
        format!("{:<7}", format!("{}/{}", row.effective_free, row.accounts)),
        fg(WHITE),
    ));

    // SUB cell, padded to its fixed column.
    let mut sub_spans: Vec<Span<'static>> = Vec::new();
    let mut sub_width = 0usize;
    let push_sub = |spans: &mut Vec<Span<'static>>,
                    width: &mut usize,
                    text: String,
                    style: ratatui::style::Style| {
        *width += text.chars().count();
        spans.push(Span::styled(text, style));
    };
    if !row.subscription {
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            "api-key lane · no plan meter (by design)".to_owned(),
            fg(DIM),
        );
    } else if let (Some(window), Some(util)) = (row.worst_window, row.worst_util) {
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            format!("{} ", window.label()),
            fg(DIM),
        );
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            util::bar(util, SUB_BAR_W),
            fg(sub_bar_color(util)),
        );
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            format!(" {:>3}%", pct(util)),
            fg(WHITE),
        );
        if row.low {
            push_sub(&mut sub_spans, &mut sub_width, " LOW".to_owned(), bold(RED));
        }
    } else if let Some(interruption) = &row.interruption {
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            interruption_words(interruption, now_ms),
            bold(RED),
        );
    } else {
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            format!("no window evidence yet ({} unreported)", row.unreported),
            fg(DIM),
        );
    }
    for chip in chips(row) {
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            format!(" · {chip}"),
            fg(DIM),
        );
    }
    if let Some(age) = row.stale_age_ms {
        push_sub(
            &mut sub_spans,
            &mut sub_width,
            format!(" ∙stale {}", util::fmt_dur_short(age)),
            bold(AMBER),
        );
    }
    spans.extend(sub_spans);
    if sub_width < SUB_COL_W {
        spans.push(Span::styled(" ".repeat(SUB_COL_W - sub_width), fg(DIM)));
    }

    // RECOVERY column (11 cells).
    let recovery = match row.recovery {
        Some(r) => format!("{} {}", r.window.label(), fmt_countdown(r.remaining_ms)),
        None => "—".to_owned(),
    };
    spans.push(Span::styled(format!(" {recovery:<10}"), fg(WHITE)));

    // PAID / API LANE column.
    match paid_render(row) {
        PaidRender::Lane(lane) => {
            let frac = if lane.budget_usd > 0.0 {
                lane.committed_usd / lane.budget_usd
            } else {
                0.0
            };
            spans.push(Span::styled(paid_bar(frac, PAID_BAR_W), fg(PAID_SHADE)));
            spans.push(Span::styled(
                format!(
                    " {}/{}",
                    fmt_usd(lane.committed_usd),
                    fmt_usd(lane.budget_usd)
                ),
                fg(PAID_SHADE),
            ));
            let word = alert_word(lane.alert_level_pct);
            if word != "ok" {
                spans.push(Span::styled(
                    format!(" {word}"),
                    bold(if word == "WARN" { AMBER } else { RED }),
                ));
            }
        }
        PaidRender::Wallet(display) => {
            spans.push(Span::styled(format!("booster {display}"), fg(PAID_SHADE)));
        }
        PaidRender::Planned => {
            spans.push(Span::styled(
                "armed · spend meter PLANNED (DS-2)".to_owned(),
                fg(DIM),
            ));
        }
        PaidRender::Absent => {
            spans.push(Span::styled("—".to_owned(), fg(DIM)));
        }
    }
    Line::from(spans)
}

fn capacity_lines_full(
    view: &CapacityCockpitView,
    inner_width: usize,
    now_ms: u64,
) -> Vec<Line<'static>> {
    let mut lines = fleet_lines_full(&view.fleet);
    lines.push(Line::from(Span::styled("─".repeat(inner_width), fg(DIM))));
    lines.push(Line::from(vec![
        Span::styled(format!(" {:<9}", "POOL"), fg(DIM)),
        Span::styled(format!("{:<7}", "FREE"), fg(DIM)),
        Span::styled(
            format!(
                "{:<SUB_COL_W$}",
                "SUBSCRIPTION (worst account, binding window)"
            ),
            fg(DIM),
        ),
        Span::styled(format!(" {:<10}", "RECOVERY"), fg(DIM)),
        Span::styled("PAID / API LANE", fg(DIM)),
    ]));
    for row in &view.pools {
        lines.push(pool_line_full(row, now_ms));
    }
    lines
}

// ---------------------------------------------------------------------------
// CAPACITY panel — compact layout (< FULL_LAYOUT_MIN_WIDTH cols), LOW-first
// ---------------------------------------------------------------------------

/// Strict "worse than" for the compact LOW-first ordering — the same rule the
/// model uses to pick the strip carrier: higher binding utilization first (a
/// measured pool outranks a no-evidence one), equal → later recovery first.
fn low_outranks(candidate: &PoolCapacityRow, current: &PoolCapacityRow) -> bool {
    use std::cmp::Ordering;
    let by_util = match (candidate.worst_util, current.worst_util) {
        (Some(a), Some(b)) => a.partial_cmp(&b).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => Ordering::Equal,
    };
    match by_util {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => {
            candidate.recovery.map(|r| r.remaining_ms) > current.recovery.map(|r| r.remaining_ms)
        }
    }
}

fn capacity_lines_compact(view: &CapacityCockpitView, now_ms: u64) -> Vec<Line<'static>> {
    let mut lines = Vec::new();

    let fleet = &view.fleet;
    let mut top = vec![
        Span::styled(" FLEET ", bold(WHITE)),
        Span::styled(
            format!("{}/{} free", fleet.effective_free, fleet.accounts),
            fg(WHITE),
        ),
    ];
    match today_split(fleet) {
        Some((sub, api)) => top.push(Span::styled(
            format!(" · {sub}% sub / {api}% api"),
            fg(WHITE),
        )),
        None => top.push(Span::styled(" · no requests yet", fg(DIM))),
    }
    if fleet.api_lanes > 0 {
        top.push(Span::styled(
            format!(
                " · {}/{}",
                fmt_usd(fleet.api_committed_usd),
                fmt_usd(fleet.api_budget_usd)
            ),
            fg(PAID_SHADE),
        ));
    }
    lines.push(Line::from(top));

    // LOW-first: the LOW set (worst first), then the rest in canonical order.
    let mut order: Vec<&PoolCapacityRow> = view.pools.iter().filter(|r| r.low).collect();
    order.sort_by(|a, b| {
        if low_outranks(a, b) {
            std::cmp::Ordering::Less
        } else if low_outranks(b, a) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    });
    order.extend(view.pools.iter().filter(|r| !r.low));

    for row in order {
        let mut spans = Vec::new();
        let (marker, style) = if row.low {
            ("▼", bold(RED))
        } else {
            (" ", fg(DIM))
        };
        spans.push(Span::styled(marker.to_owned(), style));
        spans.push(Span::styled(
            format!("{:<8} ", row.pool),
            if row.low { bold(RED) } else { bold(WHITE) },
        ));
        spans.push(Span::styled(
            format!("{}/{} free", row.effective_free, row.accounts),
            fg(WHITE),
        ));
        let render = paid_render(row);
        let two_line = matches!(render, PaidRender::Lane(_));
        if row.subscription {
            if let (Some(window), Some(util)) = (row.worst_window, row.worst_util) {
                spans.push(Span::styled(
                    format!(" · {} {:>3}%", window.label(), pct(util)),
                    fg(sub_bar_color(util)),
                ));
                if row.low {
                    spans.push(Span::styled(" LOW".to_owned(), bold(RED)));
                }
            } else if let Some(interruption) = &row.interruption {
                spans.push(Span::styled(
                    format!(" · {}", interruption_words(interruption, now_ms)),
                    bold(RED),
                ));
            } else {
                spans.push(Span::styled(
                    format!(" · no window evidence yet ({} unreported)", row.unreported),
                    fg(DIM),
                ));
            }
        }
        if !two_line {
            for chip in chips(row) {
                spans.push(Span::styled(format!(" · {chip}"), fg(DIM)));
            }
        }
        if let Some(age) = row.stale_age_ms {
            spans.push(Span::styled(
                format!(" ∙stale {}", util::fmt_dur_short(age)),
                bold(AMBER),
            ));
        }
        match (&render, row.recovery) {
            // Two-line pools spell out `reset`; single-line pools carry the
            // bare countdown (the approved compact mock's shape).
            (PaidRender::Lane(_), Some(r)) => spans.push(Span::styled(
                format!(" · reset {}", fmt_countdown(r.remaining_ms)),
                fg(WHITE),
            )),
            (PaidRender::Lane(_), None) => {}
            (_, Some(r)) => spans.push(Span::styled(
                format!(" · {}", fmt_countdown(r.remaining_ms)),
                fg(WHITE),
            )),
            (_, None) => {}
        }
        if let PaidRender::Planned = render {
            spans.push(Span::styled(
                " · armed · spend meter PLANNED (DS-2)".to_owned(),
                fg(DIM),
            ));
        }
        lines.push(Line::from(spans));

        if let PaidRender::Lane(lane) = render {
            let frac = if lane.budget_usd > 0.0 {
                lane.committed_usd / lane.budget_usd
            } else {
                0.0
            };
            let word = alert_word(lane.alert_level_pct);
            let mut second = vec![
                Span::styled(" ".repeat(10), fg(DIM)),
                Span::styled("api ".to_owned(), fg(DIM)),
                Span::styled(paid_bar(frac, PAID_BAR_W), fg(PAID_SHADE)),
                Span::styled(
                    format!(
                        " {}/{}",
                        fmt_usd(lane.committed_usd),
                        fmt_usd(lane.budget_usd)
                    ),
                    fg(PAID_SHADE),
                ),
                Span::styled(
                    format!(" {word}"),
                    match word {
                        "ok" => fg(DIM),
                        "WARN" => bold(AMBER),
                        _ => bold(RED),
                    },
                ),
            ];
            for chip in chips(row) {
                second.push(Span::styled(format!(" · {chip}"), fg(DIM)));
            }
            lines.push(Line::from(second));
        }
    }
    lines
}

// ---------------------------------------------------------------------------
// Panel + tab assembly
// ---------------------------------------------------------------------------

fn draw_capacity(
    f: &mut Frame,
    area: Rect,
    view: &CapacityCockpitView,
    snapshot_age_ms: u64,
    now_ms: u64,
    compact: bool,
) {
    let age = util::fmt_dur_short(snapshot_age_ms);
    let title = if compact {
        format!(" CAPACITY · {age} ago ")
    } else {
        format!(" CAPACITY · subscriptions + paid lanes · snapshot {age} ago ")
    };
    let inner_width = area.width.saturating_sub(2) as usize;
    let lines = if compact {
        capacity_lines_compact(view, now_ms)
    } else {
        capacity_lines_full(view, inner_width, now_ms)
    };
    f.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(DIM))
                .title(title),
        ),
        area,
    );
}

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let (Some(snapshot), Some(view)) = (app.fleet_snapshot(), app.capacity_cockpit()) else {
        f.render_widget(
            Paragraph::new("waiting for authoritative Fleet snapshot…").style(fg(DIM)),
            area,
        );
        return;
    };
    let now_ms = util::now_ms_pub();
    let snapshot_age_ms = now_ms.saturating_sub(snapshot.generated_ms);
    let compact = area.width < FULL_LAYOUT_MIN_WIDTH;
    let cap_lines = if compact {
        capacity_lines_compact(view, now_ms).len()
    } else {
        capacity_lines_full(view, area.width.saturating_sub(2) as usize, now_ms).len()
    } as u16;
    // Borders (2) + header + one row per visible pool + the fairness line:
    // eight rows for the historical four pools.
    let market_lines = 4 + capacity_market_pools(snapshot).len() as u16;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(cap_lines + 2),
            Constraint::Length(market_lines),
            Constraint::Min(0),
        ])
        .split(area);

    draw_capacity(f, rows[0], view, snapshot_age_ms, now_ms, compact);
    draw_capacity_market(f, rows[1], snapshot);
    let pools = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[2]);
    draw_pool(f, pools[0], snapshot.pools.get("claude"), "Claude");
    draw_pool(f, pools[1], snapshot.pools.get("codex"), "Codex");
}

/// The pool rows of the pressure panel: the four historical pools always,
/// Muse Code and Z.ai once they carry accounts.
fn capacity_market_pools(snapshot: &FleetMonitorSnapshot) -> Vec<(&'static str, &'static str)> {
    [
        ("claude", "Claude"),
        ("codex", "Codex"),
        ("kimi", "Kimi"),
        ("deepseek", "DeepSeek"),
        ("muse-code", "Muse Code"),
        ("zai", "Z.ai"),
    ]
    .into_iter()
    .filter(|(pool, _)| {
        crate::monitor::model::pool_column_visible(
            crate::monitor::model::MonitorScope::Fleet,
            pool,
            snapshot,
        )
    })
    .collect()
}

fn draw_capacity_market(f: &mut Frame, area: Rect, snapshot: &FleetMonitorSnapshot) {
    // Workload labels never rank dispatch. Live serving is one per-pool
    // round-robin queue across flows; the shadow host adds quota-weighted DRR.
    // Historical class metadata is intentionally absent from the live monitor.
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{:<10}", "POOL"), fg(DIM)),
        Span::styled(format!("{:>9}", "QUEUED"), fg(DIM)),
        Span::styled(format!("{:>13}", "IN FLIGHT"), fg(DIM)),
        Span::styled("   SCHEDULING", fg(DIM)),
    ])];
    for (pool_name, label) in capacity_market_pools(snapshot) {
        let pressure = snapshot
            .pools
            .get(pool_name)
            .map(|pool| &pool.status.pressure);
        let queued = pressure
            .map(|value| value.queue_depth.to_string())
            .unwrap_or_else(|| "?".to_owned());
        let in_flight = pressure
            .map(|value| format!("{}/{}", value.in_flight, value.max_in_flight))
            .unwrap_or_else(|| "?/?".to_owned());
        lines.push(Line::from(vec![
            Span::styled(format!("{label:<10}"), bold(WHITE)),
            Span::styled(format!("{queued:>9}"), fg(WHITE)),
            Span::styled(format!("{in_flight:>13}"), fg(WHITE)),
            Span::styled("   one fair queue · round-robin by flow", fg(DIM)),
        ]));
    }

    lines.push(Line::from(vec![
        Span::styled("fairness      ", bold(AMBER)),
        Span::styled(
            "workload labels do not rank, reserve, or reroute capacity",
            fg(AMBER),
        ),
    ]));

    f.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(DIM))
                .title(" POOL PRESSURE · queue / in-flight "),
        ),
        area,
    );
}

fn draw_pool(f: &mut Frame, area: Rect, pool: Option<&FleetPoolSnapshot>, label: &str) {
    let Some(pool) = pool else {
        f.render_widget(
            Paragraph::new("Unknown — pool evidence absent").block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(fg(RED))
                    .title(format!(" {label} ")),
            ),
            area,
        );
        return;
    };
    let accounts = &pool.status.accounts;
    let available = accounts.iter().filter(|a| a.available).count();
    let sessions = pool.sessions.sessions.len();
    let evidence = &pool.capacity_evidence;
    let goodput = evidence.delivered_goodput.tok_per_min;
    let totals = &pool.throughput_1h.totals;
    let rate_429 = if totals.attempts > 0 {
        totals.n429 as f64 / totals.attempts as f64 * 100.0
    } else {
        0.0
    };
    let admission = evidence
        .admission
        .as_ref()
        .map(|t| {
            format!(
                "{} concurrency/account · {} starts/min/account",
                t.account_concurrency, t.starts_per_min_per_account
            )
        })
        .unwrap_or_else(|| "Per-account live AIMD — no pool-wide target".to_owned());
    let quota_evidence = if evidence
        .quota_sustainability
        .iter()
        .any(|account| account.state == "observed")
    {
        let known = evidence
            .quota_sustainability
            .iter()
            .filter(|account| account.state == "observed")
            .count();
        format!(
            "{known}/{} accounts reporting provider windows",
            evidence.quota_sustainability.len()
        )
    } else {
        "Unknown — provider window evidence absent".to_owned()
    };
    let overflow = pool.status.overflow.as_ref();
    let spend = overflow
        .map(|o| {
            let committed = o.spend_today_usd + o.reserved_today_usd;
            format!(
                "${:.2} settled · ${:.2} held · ${:.2}/${:.0} committed",
                o.spend_today_usd, o.reserved_today_usd, committed, o.daily_budget_usd
            )
        })
        .unwrap_or_else(|| "disabled / unavailable".to_owned());
    let peak = evidence.demonstrated_peak.tok_per_min;
    let burst = evidence
        .burst_range
        .upper_tok_per_min
        .map(|upper| {
            format!(
                "{}–{} tok/min",
                util::fmt_rate(evidence.burst_range.lower_tok_per_min),
                util::fmt_rate(upper)
            )
        })
        .unwrap_or_else(|| {
            format!(
                "≥{} tok/min · upper Unknown",
                util::fmt_rate(evidence.burst_range.lower_tok_per_min)
            )
        });
    let lines = vec![
        Line::from(vec![
            Span::styled("accounts       ", fg(DIM)),
            Span::styled(
                format!("{available}/{} available", accounts.len()),
                fg(WHITE),
            ),
            Span::styled(format!("   sessions {sessions}"), fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("delivered      ", fg(DIM)),
            Span::styled(
                goodput
                    .map(|rate| format!("{} tok/min", util::fmt_rate(rate)))
                    .unwrap_or_else(|| "Unknown".to_owned()),
                bold(GREEN),
            ),
            Span::styled(
                format!("   observed peak {} tok/min", util::fmt_rate(peak)),
                fg(WHITE),
            ),
        ]),
        Line::from(vec![
            Span::styled("burst range    ", fg(DIM)),
            Span::styled(burst, fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("upstream       ", fg(DIM)),
            Span::styled(
                format!(
                    "{rate_429:.1}% 429 ({} / {} attempts)",
                    totals.n429, totals.attempts
                ),
                fg(if rate_429 > 2.0 { AMBER } else { GREEN }),
            ),
        ]),
        Line::from(vec![
            Span::styled("admission      ", fg(DIM)),
            Span::styled(admission, fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("quota evidence ", fg(DIM)),
            Span::styled(quota_evidence, fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("paid budget    ", fg(DIM)),
            Span::styled(spend, fg(PAID_SHADE)),
        ]),
    ];
    f.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(DIM))
                .title(format!(" {label} · non-fungible pool ")),
        ),
        area,
    );
}

#[cfg(test)]
mod tests {
    use super::{draw_pool, fmt_countdown, strip_low, FULL_LAYOUT_MIN_WIDTH};
    use crate::monitor::client::{
        AccountStatus, BoosterWalletStatus, CodexPaidCreditStatus, CodexResourceStatus,
        FleetMonitorSnapshot, FleetPoolSnapshot, Overflow, RateLimit,
    };
    use crate::monitor::model::compute_capacity_cockpit;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    /// Fixed snapshot clock — the model folds countdowns and staleness
    /// against `generated_ms`, so every derived figure is deterministic.
    const NOW_MS: u64 = 1_700_000_000_000;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn buffer_rows(terminal: &Terminal<TestBackend>) -> Vec<String> {
        let buffer = terminal.backend().buffer();
        let width = buffer.area.width as usize;
        let cells: Vec<&str> = buffer.content().iter().map(|cell| cell.symbol()).collect();
        cells.chunks(width).map(|row| row.concat()).collect()
    }

    fn rate_limit_at(
        updated_ms: u64,
        u5: Option<f64>,
        u7: Option<f64>,
        r5: Option<u64>,
        r7: Option<u64>,
    ) -> RateLimit {
        RateLimit {
            utilization_5h: u5,
            utilization_7d: u7,
            reset_5h: r5,
            reset_7d: r7,
            updated_ms,
            ..Default::default()
        }
    }

    fn account(name: &str, rl: Option<RateLimit>) -> AccountStatus {
        AccountStatus {
            name: name.into(),
            available: true,
            rate_limit: rl,
            ..Default::default()
        }
    }

    /// The contract's approved fixture: codex LOW (0/6 free, 7d 100%),
    /// claude 3/6 (7d 82%, one fable cooldown, api lane), kimi 2/3 (5h 31%,
    /// par 7/30, booster wallet), deepseek 2/2 (api-key lane). Resets carry a
    /// 30s slack past the labeled offset so the countdown rounds down onto
    /// the labeled hour/minute.
    fn contract_snapshot() -> FleetMonitorSnapshot {
        let mut snapshot = FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".into(),
            version: 1,
            snapshot_id: "cap-1".into(),
            generated_ms: NOW_MS,
            ..Default::default()
        };

        let day = 86_400_u64;
        let now_secs = NOW_MS / 1000 + 30;

        // claude: 6 accounts, 3 free, worst 7d 82%, reset in 2d04h.
        let mut claude = FleetPoolSnapshot {
            pool: "claude".into(),
            ..Default::default()
        };
        claude.status.pool = "claude".into();
        claude.status.effective_free = 3;
        for i in 0..6 {
            let mut a = account(
                &format!("claude/a{i}"),
                Some(rate_limit_at(
                    NOW_MS,
                    Some(0.40),
                    Some(if i == 0 { 0.82 } else { 0.50 }),
                    Some(now_secs + 3_600),
                    Some(now_secs + 2 * day + 4 * 3_600),
                )),
            );
            if i == 1 {
                a.model_cooldowns.insert("fable".into(), NOW_MS + 60_000);
            }
            claude.status.accounts.push(a);
        }
        claude.status.overflow = Some(Overflow {
            enabled: true,
            account: Some("claude/api-overflow".into()),
            daily_budget_usd: 1_500.0,
            spend_today_usd: 300.0,
            reserved_today_usd: 12.0,
            budget_alert_level_pct: 0,
            ..Default::default()
        });
        claude.throughput_1h.totals.attempts = 1_000;
        claude.throughput_1h.totals.paid_reqs = 80;
        snapshot.pools.insert("claude".into(), claude);

        // codex: 6 accounts, 0 free, worst 7d 100%, reset in 4d11h,
        // credits ∞, WARN api lane.
        let mut codex = FleetPoolSnapshot {
            pool: "codex".into(),
            ..Default::default()
        };
        codex.status.pool = "codex".into();
        codex.status.effective_free = 0;
        for i in 0..6 {
            let mut a = account(
                &format!("codex/a{i}"),
                Some(rate_limit_at(
                    NOW_MS,
                    Some(0.75),
                    Some(if i == 2 { 1.0 } else { 0.91 }),
                    Some(now_secs + 3_600),
                    Some(now_secs + 4 * day + 11 * 3_600),
                )),
            );
            if i == 2 {
                a.codex_resources = Some(CodexResourceStatus {
                    paid_credits: Some(CodexPaidCreditStatus {
                        has_credits: true,
                        unlimited: true,
                        ..Default::default()
                    }),
                    ..Default::default()
                });
            }
            codex.status.accounts.push(a);
        }
        codex.status.overflow = Some(Overflow {
            enabled: true,
            account: Some("codex/api-overflow".into()),
            daily_budget_usd: 1_500.0,
            spend_today_usd: 1_000.0,
            reserved_today_usd: 104.0,
            budget_alert_level_pct: 50,
            ..Default::default()
        });
        snapshot.pools.insert("codex".into(), codex);

        // kimi: 3 accounts, 2 free, worst 5h 31%, reset 0h44m, par 7/30,
        // booster wallet ¥12.40/¥50.
        let mut kimi = FleetPoolSnapshot {
            pool: "kimi".into(),
            ..Default::default()
        };
        kimi.status.pool = "kimi".into();
        kimi.status.effective_free = 2;
        for i in 0..3 {
            let mut rl = rate_limit_at(
                NOW_MS,
                Some(if i == 0 { 0.31 } else { 0.10 }),
                None,
                Some(now_secs + 44 * 60),
                None,
            );
            if i == 0 {
                rl.parallel_in_flight = Some(7);
                rl.parallel_limit = Some(30);
                rl.booster_wallet = Some(BoosterWalletStatus {
                    balance_cents: Some(1_240),
                    total_cents: 5_000,
                    currency: Some("CNY".into()),
                    ..Default::default()
                });
            }
            kimi.status
                .accounts
                .push(account(&format!("kimi/a{i}"), Some(rl)));
        }
        snapshot.pools.insert("kimi".into(), kimi);

        // deepseek: 2 accounts, api-key lane; overflow is the fake disabled
        // default the gate must reject.
        let mut deepseek = FleetPoolSnapshot {
            pool: "deepseek".into(),
            ..Default::default()
        };
        deepseek.status.pool = "deepseek".into();
        deepseek.status.effective_free = 2;
        deepseek.status.accounts.push(account("deepseek/a0", None));
        deepseek.status.accounts.push(account("deepseek/a1", None));
        deepseek.status.overflow = Some(Overflow::default());
        snapshot.pools.insert("deepseek".into(), deepseek);

        snapshot
    }

    fn render_goodput(tok_per_min: Option<f64>) -> String {
        let mut pool = FleetPoolSnapshot::default();
        pool.capacity_evidence.delivered_goodput.tok_per_min = tok_per_min;
        let mut terminal = Terminal::new(TestBackend::new(90, 12)).unwrap();
        terminal
            .draw(|frame| {
                let area = frame.area();
                draw_pool(frame, area, Some(&pool), "Claude");
            })
            .unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn delivered_goodput_renders_unknown_zero_and_numeric_distinctly() {
        let unknown = render_goodput(None);
        assert!(unknown.contains("delivered      Unknown"), "{unknown}");
        assert!(!unknown.contains("delivered      0 tok/min"), "{unknown}");

        let zero = render_goodput(Some(0.0));
        assert!(zero.contains("delivered      0 tok/min"), "{zero}");

        let numeric = render_goodput(Some(1_234.5));
        assert!(numeric.contains("delivered      1.2k tok/min"), "{numeric}");
    }

    #[test]
    fn countdown_matches_approved_shapes() {
        assert_eq!(fmt_countdown((2 * 24 + 4) * 3_600 * 1_000), "2d04h");
        assert_eq!(fmt_countdown((4 * 24 + 11) * 3_600 * 1_000), "4d11h");
        assert_eq!(fmt_countdown(44 * 60 * 1_000), "0h44m");
        assert_eq!(fmt_countdown(0), "0h00m");
    }

    #[test]
    fn strip_low_names_worst_pool_with_binding_window_and_pct() {
        let view = compute_capacity_cockpit(&contract_snapshot());
        assert_eq!(strip_low(&view).as_deref(), Some("▼ LOW: codex (7d 100%)"));

        // No pool LOW → None (the strip renders dim `capacity ok`).
        let mut snapshot = contract_snapshot();
        {
            let codex = snapshot.pools.get_mut("codex").unwrap();
            codex.status.effective_free = 2;
            for a in &mut codex.status.accounts {
                let rl = a.rate_limit.as_mut().unwrap();
                rl.utilization_7d = Some(0.40);
                rl.utilization_5h = Some(0.30);
            }
        }
        let view = compute_capacity_cockpit(&snapshot);
        assert_eq!(strip_low(&view), None);
    }

    #[test]
    fn strip_low_without_window_evidence_says_free_counts_not_a_fake_pct() {
        // A pool LOW purely on free-slot exhaustion, with no provider window
        // evidence, must not fabricate a percentage.
        let mut snapshot = contract_snapshot();
        {
            // Heal every other pool so the evidence-free one carries the token.
            let codex = snapshot.pools.get_mut("codex").unwrap();
            codex.status.effective_free = 2;
            for a in &mut codex.status.accounts {
                let rl = a.rate_limit.as_mut().unwrap();
                rl.utilization_5h = Some(0.30);
                rl.utilization_7d = Some(0.40);
            }
            let deepseek = snapshot.pools.get_mut("deepseek").unwrap();
            deepseek.status.effective_free = 0;
        }
        let view = compute_capacity_cockpit(&snapshot);
        assert_eq!(
            strip_low(&view).as_deref(),
            Some("▼ LOW: deepseek (free 0/2)")
        );
    }

    fn draw_app_at(width: u16, height: u16) -> Terminal<TestBackend> {
        use crate::monitor::client::Fetched;
        use crate::monitor::model::App;
        let mut app = App::new_for_test();
        app.apply(Fetched::FleetSnapshot(Box::new(contract_snapshot())), 1_000);
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal
            .draw(|frame| super::super::draw(frame, &app))
            .unwrap();
        terminal
    }

    #[test]
    fn full_layout_renders_header_cells_fleet_rows_and_honest_deepseek() {
        let terminal = draw_app_at(140, 35);
        let text = buffer_text(&terminal);

        // Panel + header cells.
        assert!(text.contains("CAPACITY · subscriptions + paid lanes · snapshot"));
        assert!(text.contains("POOL"));
        assert!(text.contains("FREE"));
        assert!(text.contains("SUBSCRIPTION (worst account, binding window)"));
        assert!(text.contains("RECOVERY"));
        assert!(text.contains("PAID / API LANE"));

        // FLEET bundle rows.
        assert!(text.contains("FLEET"));
        assert!(text.contains("5/15 free"));
        assert!(text.contains("sub ["));
        assert!(text.contains("today: 92% subscription · 8% api"));
        assert!(text.contains("api burn"));
        assert!(text.contains("$1416/$3000 across lanes"));

        // Pool rows: glyph + word, never color-only.
        assert!(text.contains("▼"));
        assert!(text.contains("100% LOW"));
        assert!(text.contains("82%"));
        assert!(text.contains("7d 4d11h"));
        assert!(text.contains("7d 2d04h"));
        assert!(text.contains("5h 0h44m"));
        assert!(text.contains("credits ∞"));
        assert!(text.contains("fable-cd 1"));
        assert!(text.contains("par 7/30"));
        assert!(text.contains("booster ¥12.40/¥50"));
        assert!(text.contains("$312/$1500"));
        assert!(text.contains("$1104/$1500 WARN"));

        // DeepSeek honesty: no invented meter, no fabricated $0 budget.
        assert!(text.contains("api-key lane · no plan meter (by design)"));
        assert!(text.contains("armed · spend meter PLANNED (DS-2)"));
        assert!(!text.contains("$0/$"));

        // Deleted panels stay deleted.
        assert!(!text.contains("RECONCILER"));
        assert!(!text.contains("GOAL DIFF"));
        assert!(!text.contains("shadow divergences"));
        assert!(!text.contains("WHOLE-POOL FAIRNESS"));

        // The market panel replacement, extended to all four pools.
        assert!(text.contains("POOL PRESSURE · queue / in-flight"));
        assert!(text.contains("Kimi"));
        assert!(text.contains("DeepSeek"));
    }

    #[test]
    fn full_layout_fits_at_the_declared_minimum_width() {
        // The constant is measured, not aspirational: at exactly MIN width
        // every approved row must render uncut (semantic degrade happens
        // below the threshold, clipping never).
        let terminal = draw_app_at(FULL_LAYOUT_MIN_WIDTH, 35);
        let text = buffer_text(&terminal);
        assert!(text.contains("SUBSCRIPTION (worst account, binding window)"));
        assert!(text.contains("$1104/$1500 WARN"));
        assert!(text.contains("booster ¥12.40/¥50"));
        assert!(
            text.contains("armed · spend meter PLANNED (DS-2)"),
            "the widest (deepseek honesty) row must fit uncut at MIN width"
        );

        // One cell narrower → the compact form, not a clipped full layout.
        let terminal = draw_app_at(FULL_LAYOUT_MIN_WIDTH - 1, 35);
        let text = buffer_text(&terminal);
        assert!(!text.contains("SUBSCRIPTION (worst account, binding window)"));
        assert!(text.contains("FLEET 5/15 free"));
    }

    #[test]
    fn compact_layout_is_low_first_with_two_line_paid_pools() {
        let terminal = draw_app_at(80, 24);
        let rows = buffer_rows(&terminal);
        let text = rows.concat();

        assert!(text.contains("CAPACITY ·"));
        assert!(text.contains("FLEET 5/15 free"));
        assert!(text.contains("92% sub / 8% api"));
        assert!(text.contains("$1416/$3000"));

        // LOW-first ordering: the codex row precedes claude's.
        let row_of = |needle: &str| {
            rows.iter()
                .position(|row| row.contains(needle))
                .unwrap_or_else(|| panic!("missing {needle:?} in {rows:#?}"))
        };
        assert!(row_of("▼codex") < row_of("claude"), "LOW pool leads");
        assert!(text.contains("100% LOW"));
        assert!(text.contains("reset 4d11h"));
        assert!(text.contains("reset 2d04h"));

        // Two-line pools: the api lane renders under its pool row.
        assert_eq!(row_of("▼codex") + 1, row_of("$1104/$1500 WARN"));
        assert!(rows[row_of("$1104/$1500 WARN")].contains("api "));
        assert_eq!(row_of("claude") + 1, row_of("$312/$1500 ok"));
        assert!(rows[row_of("$312/$1500 ok")].contains("fable-cd 1"));

        // Single-line pools.
        assert!(text.contains("par 7/30"));
        assert!(text.contains("0h44m"));
        assert!(text.contains("armed · spend meter PLANNED (DS-2)"));

        assert!(!text.contains("RECONCILER"));
        assert!(!text.contains("GOAL DIFF"));

        // The compact threshold really covers this terminal.
        const { assert!(80 < FULL_LAYOUT_MIN_WIDTH) };
    }

    #[test]
    fn plan_health_interruption_replaces_the_sub_cell_with_words() {
        let mut snapshot = contract_snapshot();
        {
            let codex = snapshot.pools.get_mut("codex").unwrap();
            for a in &mut codex.status.accounts {
                a.rate_limit = None;
                a.plan_health = Some(crate::plan_health::PlanHealth::ReauthRequired);
            }
        }
        use crate::monitor::client::Fetched;
        use crate::monitor::model::App;
        let mut app = App::new_for_test();
        app.apply(Fetched::FleetSnapshot(Box::new(snapshot)), 1_000);
        let mut terminal = Terminal::new(TestBackend::new(140, 35)).unwrap();
        terminal
            .draw(|frame| super::super::draw(frame, &app))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("reauth required ×6"), "{text}");
        assert!(
            !text.contains("codex    0/6    7d"),
            "the interruption replaces the window meter"
        );
    }

    #[test]
    fn no_evidence_pool_renders_words_and_recovery_dash_not_zeros() {
        let mut snapshot = contract_snapshot();
        {
            let kimi = snapshot.pools.get_mut("kimi").unwrap();
            for a in &mut kimi.status.accounts {
                a.rate_limit = None;
            }
        }
        use crate::monitor::client::Fetched;
        use crate::monitor::model::App;
        let mut app = App::new_for_test();
        app.apply(Fetched::FleetSnapshot(Box::new(snapshot)), 1_000);
        let mut terminal = Terminal::new(TestBackend::new(140, 35)).unwrap();
        terminal
            .draw(|frame| super::super::draw(frame, &app))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            text.contains("no window evidence yet (3 unreported)"),
            "{text}"
        );
        assert!(
            !text.contains("5h   0%"),
            "absence must not paint a 0% meter"
        );
    }

    #[test]
    fn stale_window_evidence_gets_the_stale_chip() {
        let mut snapshot = contract_snapshot();
        {
            let kimi = snapshot.pools.get_mut("kimi").unwrap();
            for a in &mut kimi.status.accounts {
                if let Some(rl) = a.rate_limit.as_mut() {
                    rl.updated_ms = NOW_MS - 12 * 60 * 1000;
                }
            }
        }
        use crate::monitor::client::Fetched;
        use crate::monitor::model::App;
        let mut app = App::new_for_test();
        app.apply(Fetched::FleetSnapshot(Box::new(snapshot)), 1_000);
        let mut terminal = Terminal::new(TestBackend::new(140, 35)).unwrap();
        terminal
            .draw(|frame| super::super::draw(frame, &app))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("∙stale 12m"), "{text}");
    }
}
