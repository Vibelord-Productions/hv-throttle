//! Forward-looking capacity-returns curve: how many subscription accounts are
//! usable right now and when each currently-exhausted 7-day window reopens.
//!
//! Fleet-wide and read-only. Every value comes from the precomputed
//! [`CapacityReturnsView`], itself a pure fold of one authoritative Fleet
//! snapshot — this module only shapes it into a chart, a staggered
//! least-first returns list, and a summary. Nothing here reads raw account
//! evidence, so the zero-fill residue trap cannot reach the screen.

use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::monitor::model::{App, CapacityReturnsView};
use crate::monitor::util;

use super::{bold, fg, AMBER, DIM, GREEN, RED, WHITE};

/// Vertical eighth blocks for the partial top cell of a bar column
/// (index = filled eighths, 0 = empty; a full cell renders `█`).
const EIGHTHS: [char; 8] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇'];

/// Rows the step-curve chart occupies when the terminal is tall enough to draw
/// it above the returns list.
const CHART_ROWS: usize = 6;
/// Left gutter width for the chart's y-axis labels (`"{:>3} ┤"`).
const GUTTER_W: usize = 5;

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(fg(DIM))
        .title(" CAPACITY RETURNS · when exhausted windows reopen ");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(view) = app.capacity_returns() else {
        f.render_widget(
            Paragraph::new(Span::styled(
                "waiting for Fleet capacity evidence…",
                fg(DIM),
            )),
            inner,
        );
        return;
    };
    f.render_widget(
        Paragraph::new(render(view, inner.width, inner.height)),
        inner,
    );
}

/// Shape the whole panel into styled lines. Pure — a function of the view and
/// the available box only — so the chart and list are unit-testable without a
/// terminal.
fn render(view: &CapacityReturnsView, width: u16, height: u16) -> Vec<Line<'static>> {
    let plateau = view.plateau();
    let mut lines: Vec<Line> = vec![
        summary_now_line(view, plateau, width),
        summary_recovery_line(view),
        summary_excluded_line(view),
        Line::from(""),
    ];

    let chart_w = (width as usize).saturating_sub(GUTTER_W + 1).min(120);
    if height >= 18 && plateau > 0 && !view.returns.is_empty() && chart_w >= 8 {
        let horizon = view.horizon_ms().unwrap_or(0);
        lines.push(Line::from(vec![
            Span::styled("cumulative usable accounts · next ", fg(DIM)),
            Span::styled(util::fmt_dur_short(horizon), fg(WHITE)),
        ]));
        let samples = curve_samples(view, chart_w);
        lines.extend(chart_lines(&samples, plateau, CHART_ROWS));
        lines.push(axis_rule(chart_w));
        lines.push(axis_labels(horizon, chart_w));
        lines.push(Line::from(""));
    }

    lines.push(Line::from(Span::styled(
        "UPCOMING RETURNS · least first",
        bold(WHITE),
    )));
    if view.returns.is_empty() {
        lines.push(Line::from(Span::styled(
            " none — every subscription account is usable now",
            fg(GREEN),
        )));
    } else {
        for (i, event) in view.returns.iter().enumerate() {
            let running = view.available_now + i as u32 + 1;
            lines.push(return_row(view, event, running, plateau));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "fleet-wide · subscription pools only · paid API lanes excluded",
        fg(DIM),
    )));
    lines
}

// ---------------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------------

fn summary_now_line(view: &CapacityReturnsView, plateau: u32, width: u16) -> Line<'static> {
    let mut spans = vec![
        Span::styled("usable now    ", fg(DIM)),
        Span::styled(
            format!("{}/{} accounts", view.available_now, plateau),
            bold(WHITE),
        ),
    ];
    if let Some(frac) = fraction(view.available_now, plateau) {
        let bar_w = (width as usize).saturating_sub(30).min(30);
        if bar_w >= 4 {
            let filled = (frac * bar_w as f64).round() as usize;
            let color = health_color(frac);
            spans.push(Span::styled("  ", fg(DIM)));
            spans.push(Span::styled("█".repeat(filled), fg(color)));
            spans.push(Span::styled("░".repeat(bar_w - filled), fg(DIM)));
            spans.push(Span::styled(
                format!(" {}%", (frac * 100.0).round() as u32),
                fg(color),
            ));
        }
    }
    Line::from(spans)
}

fn summary_recovery_line(view: &CapacityReturnsView) -> Line<'static> {
    // `returns` is ascending, so the last event is when the plateau is reached.
    match view.returns.last() {
        Some(last) => {
            let remaining = view.remaining_ms(last.reset_secs);
            Line::from(vec![
                Span::styled("full recovery ", fg(DIM)),
                Span::styled(format!("{} accounts", view.plateau()), fg(GREEN)),
                Span::styled(" in ", fg(DIM)),
                Span::styled(util::fmt_dur_short(remaining), bold(GREEN)),
                Span::styled(
                    format!("  ({})", util::fmt_utc_date_minute(last.reset_secs)),
                    fg(DIM),
                ),
            ])
        }
        None => Line::from(vec![
            Span::styled("full recovery ", fg(DIM)),
            Span::styled("all subscription capacity usable now", fg(GREEN)),
        ]),
    }
}

fn summary_excluded_line(view: &CapacityReturnsView) -> Line<'static> {
    let flag = |n: u32| if n > 0 { AMBER } else { DIM };
    Line::from(vec![
        Span::styled("outside curve ", fg(DIM)),
        Span::styled(
            format!("{} excluded", view.excluded),
            fg(flag(view.excluded)),
        ),
        Span::styled(" (operator) · ", fg(DIM)),
        Span::styled(
            format!("{} blocked", view.blocked_unknown),
            fg(flag(view.blocked_unknown)),
        ),
        Span::styled(" (no eta)", fg(DIM)),
    ])
}

// ---------------------------------------------------------------------------
// Step-curve chart
// ---------------------------------------------------------------------------

/// Cumulative usable accounts sampled across the return horizon: `width` points
/// from now (baseline `available_now`) to the furthest reset (`plateau`). A
/// flat curve — nothing scheduled — samples the baseline everywhere.
fn curve_samples(view: &CapacityReturnsView, width: usize) -> Vec<u32> {
    if width == 0 {
        return Vec::new();
    }
    let Some(horizon) = view.horizon_ms() else {
        return vec![view.available_now; width];
    };
    let resets: Vec<u64> = view
        .returns
        .iter()
        .map(|event| view.remaining_ms(event.reset_secs))
        .collect();
    (0..width)
        .map(|i| {
            let t = if width == 1 {
                horizon
            } else {
                horizon.saturating_mul(i as u64) / (width as u64 - 1)
            };
            let returned = resets.iter().filter(|&&r| r <= t).count() as u32;
            view.available_now + returned
        })
        .collect()
}

/// Build the chart body as `rows` styled lines (top-to-bottom), each column a
/// vertical bar of `usable/ceiling`, colored by its own fraction so the curve
/// visibly greens up as capacity returns. A left gutter carries the y-axis.
fn chart_lines(samples: &[u32], ceiling: u32, rows: usize) -> Vec<Line<'static>> {
    let mut out = Vec::with_capacity(rows);
    if rows == 0 || ceiling == 0 {
        return out;
    }
    let cols: Vec<(usize, Color)> = samples
        .iter()
        .map(|&usable| {
            let frac = (usable as f64 / ceiling as f64).clamp(0.0, 1.0);
            let eighths = (frac * rows as f64 * 8.0).round() as usize;
            (eighths, health_color(frac))
        })
        .collect();

    for row_from_top in 0..rows {
        let row_from_bottom = rows - 1 - row_from_top;
        let gutter = if row_from_top == 0 {
            format!("{ceiling:>3} ┤")
        } else if row_from_top == rows - 1 {
            format!("{:>3} ┤", 0)
        } else {
            "    │".to_owned()
        };
        let mut spans = vec![Span::styled(gutter, fg(DIM))];

        // Group adjacent identical cells into one Span so a wide flat band is
        // not one Span per column.
        let mut run: Option<(char, Color, usize)> = None;
        for &(eighths, color) in &cols {
            let filled = eighths.saturating_sub(row_from_bottom * 8);
            let ch = if filled >= 8 { '█' } else { EIGHTHS[filled] };
            match run.as_mut() {
                Some((rc, rcolor, count)) if *rc == ch && *rcolor == color => *count += 1,
                _ => {
                    if let Some((rc, rcolor, count)) = run.take() {
                        spans.push(Span::styled(rc.to_string().repeat(count), fg(rcolor)));
                    }
                    run = Some((ch, color, 1));
                }
            }
        }
        if let Some((rc, rcolor, count)) = run.take() {
            spans.push(Span::styled(rc.to_string().repeat(count), fg(rcolor)));
        }
        out.push(Line::from(spans));
    }
    out
}

fn axis_rule(chart_w: usize) -> Line<'static> {
    Line::from(Span::styled(
        format!(
            "{}└{}",
            " ".repeat(GUTTER_W.saturating_sub(1)),
            "─".repeat(chart_w)
        ),
        fg(DIM),
    ))
}

fn axis_labels(horizon: u64, chart_w: usize) -> Line<'static> {
    let left = "now";
    let right = format!("+{}", util::fmt_dur_short(horizon));
    let span = GUTTER_W + chart_w;
    let pad = span.saturating_sub(GUTTER_W + left.len() + right.len());
    Line::from(Span::styled(
        format!(
            "{}{}{}{}",
            " ".repeat(GUTTER_W),
            left,
            " ".repeat(pad),
            right
        ),
        fg(DIM),
    ))
}

// ---------------------------------------------------------------------------
// Returns list
// ---------------------------------------------------------------------------

fn return_row(
    view: &CapacityReturnsView,
    event: &crate::monitor::model::ReturnEvent,
    running: u32,
    plateau: u32,
) -> Line<'static> {
    let remaining = view.remaining_ms(event.reset_secs);
    Line::from(vec![
        Span::styled(
            format!(" +{:<8}", util::fmt_dur_short(remaining)),
            fg(GREEN),
        ),
        Span::styled(format!("{:<7}", event.pool), fg(WHITE)),
        Span::styled(
            format!("{:<16}", super::truncate(&event.label, 15)),
            fg(WHITE),
        ),
        Span::styled(format!("→ {running}/{plateau}"), fg(GREEN)),
        Span::styled(
            format!("   {}", util::fmt_utc_date_minute(event.reset_secs)),
            fg(DIM),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Shared math
// ---------------------------------------------------------------------------

/// `usable / ceiling`; `None` when there is no capacity to speak of.
fn fraction(usable: u32, ceiling: u32) -> Option<f64> {
    (ceiling > 0).then(|| usable as f64 / ceiling as f64)
}

/// Capacity health color: red below half, amber below three-quarters, else
/// green. The same thresholds color the summary bar and every chart column.
fn health_color(frac: f64) -> Color {
    if frac < 0.5 {
        RED
    } else if frac < 0.75 {
        AMBER
    } else {
        GREEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::model::{CapacityReturnsView, ReturnEvent};

    fn text(lines: &[Line]) -> String {
        lines
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A view whose snapshot clock is 0, so `remaining_ms == reset_secs * 1000`.
    fn view_at_zero(available_now: u32, resets: &[(&str, &str, u64)]) -> CapacityReturnsView {
        CapacityReturnsView {
            generated_ms: 0,
            available_now,
            returns: resets
                .iter()
                .map(|(pool, label, reset_secs)| ReturnEvent {
                    reset_secs: *reset_secs,
                    pool: (*pool).to_owned(),
                    label: (*label).to_owned(),
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn curve_steps_from_baseline_to_plateau_monotonically() {
        let view = view_at_zero(1, &[("codex", "soon", 3_600), ("claude", "late", 21_600)]);
        let samples = curve_samples(&view, 5);
        assert_eq!(
            samples.first().copied(),
            Some(1),
            "baseline is available_now"
        );
        assert_eq!(samples.last().copied(), Some(3), "ends at the plateau");
        assert!(
            samples.windows(2).all(|w| w[1] >= w[0]),
            "capacity only returns, never drops: {samples:?}"
        );
    }

    #[test]
    fn curve_is_flat_when_nothing_is_scheduled() {
        let view = view_at_zero(4, &[]);
        assert_eq!(curve_samples(&view, 6), vec![4; 6]);
        assert!(view.horizon_ms().is_none());
    }

    #[test]
    fn health_color_uses_half_and_three_quarter_thresholds() {
        assert_eq!(health_color(0.49), RED);
        assert_eq!(health_color(0.50), AMBER);
        assert_eq!(health_color(0.74), AMBER);
        assert_eq!(health_color(0.75), GREEN);
        assert_eq!(health_color(1.0), GREEN);
    }

    #[test]
    fn render_lists_returns_least_first_with_running_totals() {
        let view = view_at_zero(
            1,
            &[("codex", "work", 3_600), ("claude", "personal", 21_600)],
        );
        let out = text(&render(&view, 90, 30));
        assert!(out.contains("usable now    1/3 accounts"), "{out}");
        assert!(out.contains("UPCOMING RETURNS · least first"), "{out}");
        // Ascending: the 1h codex return is listed before the 6h claude one,
        // and each row shows the capacity level it restores to.
        let codex_at = out.find("work").expect("codex row");
        let claude_at = out.find("personal").expect("claude row");
        assert!(codex_at < claude_at, "least first ordering");
        assert!(out.contains("→ 2/3"), "first return restores to 2/3: {out}");
        assert!(
            out.contains("→ 3/3"),
            "second return restores to 3/3: {out}"
        );
        assert!(out.contains("full recovery 3 accounts in 6h"), "{out}");
    }

    #[test]
    fn render_empty_curve_reports_full_capacity() {
        let mut view = view_at_zero(5, &[]);
        view.excluded = 1;
        let out = text(&render(&view, 90, 30));
        assert!(out.contains("usable now    5/5 accounts"), "{out}");
        assert!(
            out.contains("every subscription account is usable now"),
            "{out}"
        );
        assert!(
            out.contains("1 excluded"),
            "excluded seats disclosed: {out}"
        );
    }
}
