//! Comparative provider traffic evidence. Values remain pool-scoped and are
//! never added into a synthetic cross-provider utilization percentage.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::monitor::client::FleetPoolSnapshot;
use crate::monitor::model::App;
use crate::monitor::util;

use super::{bold, fg, AMBER, CYAN, DIM, GREEN, PAID_SHADE, WHITE};

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let Some(snapshot) = app.fleet_snapshot() else {
        f.render_widget(Paragraph::new("waiting for Fleet traffic evidence…"), area);
        return;
    };
    let visible = crate::monitor::model::MONITOR_POOLS
        .into_iter()
        .filter(|pool| crate::monitor::model::pool_column_visible(app.scope, pool, snapshot))
        .collect::<Vec<_>>();
    let constraints = traffic_column_constraints(visible.len());
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(constraints)
        .split(area);
    // Total tokens/min per pool, all four token classes. Computed once in the
    // model so both columns use the identical basis (DEF-137).
    let rates = app
        .pipeline()
        .map(|p| p.tok_per_min_by_pool)
        .unwrap_or_default();
    for (index, pool) in visible.into_iter().enumerate() {
        let rate = rates
            .iter()
            .find(|(name, _)| name == pool)
            .map(|(_, value)| *value);
        draw_pool(f, cols[index], snapshot.pools.get(pool), pool, rate);
    }
}

fn traffic_column_constraints(visible_count: usize) -> Vec<Constraint> {
    match visible_count {
        0 => Vec::new(),
        1 => vec![Constraint::Percentage(100)],
        count => vec![Constraint::Ratio(1, count as u32); count],
    }
}

fn draw_pool(
    f: &mut Frame,
    area: Rect,
    pool: Option<&FleetPoolSnapshot>,
    pool_name: &str,
    tok_per_min: Option<f64>,
) {
    let label = match pool_name {
        "claude" => "Claude",
        "codex" => "Codex",
        "kimi" => "Kimi",
        "deepseek" => "DeepSeek",
        "muse-code" => "Muse Code",
        "zai" => "Z.ai",
        _ => "Unknown",
    };
    let Some(pool) = pool else {
        f.render_widget(
            Paragraph::new("Unknown").block(Block::default().borders(Borders::ALL)),
            area,
        );
        return;
    };
    let throughput = pool.throughput.as_ref().unwrap_or(&pool.throughput_1h);
    let totals = &throughput.totals;
    let series = throughput
        .buckets
        .iter()
        .map(|bucket| bucket.total_tokens() as f64)
        .collect::<Vec<_>>();
    let peak = pool.capacity_evidence.demonstrated_peak.tok_per_min;
    let current_goodput = pool.capacity_evidence.delivered_goodput.tok_per_min;
    let r429 = if totals.attempts > 0 {
        totals.n429 as f64 / totals.attempts as f64 * 100.0
    } else {
        0.0
    };
    let lines = vec![
        Line::from(vec![
            Span::styled("total throughput   ", fg(DIM)),
            Span::styled(
                match tok_per_min {
                    Some(rate) => format!("{} tok/min", util::fmt_rate(rate)),
                    None => "—".to_owned(),
                },
                bold(CYAN),
            ),
            Span::styled("  (all token classes)", fg(DIM)),
        ]),
        Line::from(vec![
            Span::styled("delivered goodput  ", fg(DIM)),
            Span::styled(
                current_goodput
                    .map(|rate| format!("{} tok/min", util::fmt_rate(rate)))
                    .unwrap_or_else(|| "Unknown".to_owned()),
                bold(GREEN),
            ),
        ]),
        Line::from(vec![
            Span::styled("observed peak      ", fg(DIM)),
            Span::styled(format!("{} tok/min", util::fmt_rate(peak)), fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("history            ", fg(DIM)),
            Span::styled(util::sparkline(&series), fg(CYAN)),
        ]),
        Line::from(vec![
            Span::styled("subscription tokens ", fg(DIM)),
            Span::styled(totals.sub_tokens().to_string(), fg(GREEN)),
        ]),
        Line::from(vec![
            Span::styled("paid tokens         ", fg(DIM)),
            Span::styled(totals.paid_tokens().to_string(), fg(PAID_SHADE)),
            Span::styled(format!(" · ${:.2}", totals.paid_usd), fg(PAID_SHADE)),
        ]),
        Line::from(vec![
            Span::styled("upstream outcomes   ", fg(DIM)),
            Span::styled(
                format!(
                    "{} attempts · {} 429 ({r429:.1}%) · {} 5xx",
                    totals.attempts, totals.n429, totals.n5xx
                ),
                fg(if r429 > 2.0 { AMBER } else { WHITE }),
            ),
        ]),
        Line::from(vec![
            Span::styled("window              ", fg(DIM)),
            Span::styled(
                format!(
                    "{} · {} buckets",
                    app_window_label(throughput.window_secs),
                    throughput.buckets.len()
                ),
                fg(WHITE),
            ),
        ]),
    ];
    f.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(DIM))
                .title(format!(" {label} TRAFFIC · independent evidence ")),
        ),
        area,
    );
}

fn app_window_label(seconds: u64) -> String {
    match seconds {
        900 => "15m".to_owned(),
        3_600 => "1h".to_owned(),
        21_600 => "6h".to_owned(),
        86_400 => "24h".to_owned(),
        259_200 => "3d".to_owned(),
        604_800 => "7d".to_owned(),
        other => format!("{other}s"),
    }
}

#[cfg(test)]
mod tests {
    use super::{draw_pool, traffic_column_constraints};
    use crate::monitor::client::FleetPoolSnapshot;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn fleet_traffic_layout_allocates_one_column_per_native_pool() {
        assert_eq!(traffic_column_constraints(4).len(), 4);
        assert_eq!(traffic_column_constraints(3).len(), 3);
        assert_eq!(traffic_column_constraints(2).len(), 2);
        assert_eq!(traffic_column_constraints(1).len(), 1);
        assert!(traffic_column_constraints(0).is_empty());
    }

    fn render_goodput(tok_per_min: Option<f64>) -> String {
        let mut pool = FleetPoolSnapshot::default();
        pool.capacity_evidence.delivered_goodput.tok_per_min = tok_per_min;
        let mut terminal = Terminal::new(TestBackend::new(90, 12)).unwrap();
        terminal
            .draw(|frame| {
                let area = frame.area();
                draw_pool(frame, area, Some(&pool), "claude", Some(1.0));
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
        assert!(unknown.contains("delivered goodput  Unknown"), "{unknown}");
        assert!(
            !unknown.contains("delivered goodput  0 tok/min"),
            "{unknown}"
        );

        let zero = render_goodput(Some(0.0));
        assert!(zero.contains("delivered goodput  0 tok/min"), "{zero}");

        let numeric = render_goodput(Some(1_234.5));
        assert!(
            numeric.contains("delivered goodput  1.2k tok/min"),
            "{numeric}"
        );
    }
}
