//! Pool-tagged live provider and client-side transition events.

use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::monitor::model::{App, EventLevel};
use crate::monitor::util;

use super::{bold, fg, truncate, AMBER, CYAN, DIM, GREEN, RED, WHITE};

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let mut lines = Vec::new();
    for event in app.events() {
        let (label, color) = match event.level {
            EventLevel::Info => ("INFO ", GREEN),
            EventLevel::Warn => ("WARN ", AMBER),
            EventLevel::Error => ("ERROR", RED),
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", util::fmt_clock(event.ts_ms)), fg(DIM)),
            Span::styled(format!("{label} "), bold(color)),
            Span::styled(format!("{:<14} ", truncate(&event.scope, 13)), fg(CYAN)),
            Span::styled(event.msg.clone(), fg(WHITE)),
        ]));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "No recorded live transitions",
            fg(DIM),
        )));
    }
    f.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(fg(DIM))
                    .title(" EVENTS · pool-tagged "),
            )
            .scroll((app.events_scroll as u16, 0)),
        area,
    );
}
