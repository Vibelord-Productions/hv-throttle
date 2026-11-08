//! Unified Fleet sessions table. Every eligible session shares its provider
//! pool's fair queue; historical priority tags are intentionally not rendered
//! because serving no longer consults them.

use ratatui::layout::{Constraint, Rect};
use ratatui::style::Modifier;
use ratatui::text::Span;
use ratatui::widgets::{Block, Borders, Cell, Row, Table, TableState};
use ratatui::Frame;

use crate::monitor::client::WireSession;
use crate::monitor::model::App;
use crate::monitor::util;

use super::{bold, fg, truncate, AMBER, DIM, GREEN, PAID_SHADE};

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let Some(snapshot) = app.fleet_snapshot() else {
        f.render_widget(
            Block::default()
                .borders(Borders::ALL)
                .title(" waiting for Fleet sessions… "),
            area,
        );
        return;
    };
    let mut rows: Vec<(&str, &WireSession)> = Vec::new();
    for (pool_name, pool) in &snapshot.pools {
        if !app.scope.includes_pool(pool_name) {
            continue;
        }
        for session in &pool.sessions.sessions {
            rows.push((pool_name, session));
        }
    }
    rows.sort_by(|a, b| {
        b.1.tok_per_min
            .partial_cmp(&a.1.tok_per_min)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let header = Row::new([
        Cell::from("pool"),
        Cell::from("session / flow"),
        Cell::from("agent"),
        Cell::from("model"),
        Cell::from("req"),
        Cell::from("tok/min"),
        Cell::from("$/h"),
        Cell::from("state"),
    ])
    .style(fg(DIM));
    let table_rows = rows.iter().map(|(pool, session)| {
        let state = if session.downgraded_5m > 0 {
            Span::styled("DOWN", bold(AMBER))
        } else if session.paid_count > 0 {
            Span::styled("paid", fg(PAID_SHADE))
        } else {
            Span::styled("ok", fg(GREEN))
        };
        Row::new(vec![
            Cell::from((*pool).to_string()),
            Cell::from(truncate(
                if session.session_id.is_empty() {
                    &session.key
                } else {
                    &session.session_id
                },
                28,
            )),
            Cell::from(truncate(&session.agent_id, 12)),
            Cell::from(truncate(&session.model, 20)),
            Cell::from(session.req_count.to_string()),
            Cell::from(util::fmt_rate(session.tok_per_min)),
            Cell::from(format!("{:.2}", session.usd_per_hour)),
            Cell::from(state),
        ])
    });
    let table = Table::new(
        table_rows,
        [
            Constraint::Length(7),
            Constraint::Min(20),
            Constraint::Length(13),
            Constraint::Length(21),
            Constraint::Length(6),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Length(7),
        ],
    )
    .header(header)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(fg(DIM))
            .title(format!(
                " SESSIONS · {} · one fair queue per eligible provider pool ",
                app.scope.label()
            )),
    )
    .row_highlight_style(
        ratatui::style::Style::default()
            .bg(ratatui::style::Color::Indexed(236))
            .add_modifier(Modifier::BOLD),
    );
    let selected = app.sessions_sel.min(rows.len().saturating_sub(1));
    let mut state = TableState::default()
        .with_offset(app.sessions_scroll)
        .with_selected((!rows.is_empty()).then_some(selected));
    f.render_stateful_widget(table, area, &mut state);
}
