//! Read-only local-v1 reserved API capacity dashboard.
//!
//! The operator decision is whether already-booked capacity can accept more
//! work and whether a booking/accounting state needs investigation. Final
//! provider usage and provisional worst-case consumption are never combined
//! into one authoritative-looking number. There are deliberately no row,
//! release, or bulk actions on this monitor surface.

use std::collections::BTreeMap;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::monitor::client::{
    ReservedBookingSnapshot, ReservedBurnBucket, ReservedCapacitySnapshot, ReservedPoolSnapshot,
};
use crate::monitor::model::{App, ConnState};
use crate::monitor::util;

use super::{bold, fg, truncate, AMBER, CYAN, DIM, GREEN, RED, WHITE};

const FULL_LAYOUT_MIN_WIDTH: u16 = 168;
const FULL_LAYOUT_MIN_HEIGHT: u16 = 30;
const BEST_EFFORT_TITLE: &str = "BEST EFFORT / NO SLA";
const BEST_EFFORT_WARNING: &str =
    "Provider fulfillment is best effort; no quota, throughput, latency, availability, or SLA guarantee.";

pub(super) fn draw(f: &mut Frame, area: Rect, app: &App) {
    let Some(snapshot) = app.reserved_capacity_snapshot() else {
        draw_unavailable(f, area, app);
        return;
    };

    // The full table needs 168 columns to keep its distinct accounting columns
    // legible. Below 168x32 for the complete terminal (30 rows reach this body
    // after shared chrome), switch to a semantic compact projection instead of
    // allowing Ratatui to silently clip money cells and lower panels.
    if area.width < FULL_LAYOUT_MIN_WIDTH || area.height < FULL_LAYOUT_MIN_HEIGHT {
        draw_compact(f, area, app, snapshot);
        return;
    }

    let alerts_height = if snapshot.alerts.is_empty() {
        0
    } else {
        (snapshot.alerts.len() as u16 + 2).min(5)
    };
    let pools_height = if area.width < 100 && snapshot.pools.len() > 1 {
        16
    } else {
        9
    };
    // The projection has exactly two fixed pools. Give every observed pool six
    // rows so none of the conserved money categories is hidden behind a
    // combined "remaining" series. The terminal layout may compress on a
    // genuinely small viewport, but it must never make one category stand in
    // for another.
    let burn_pool_count = snapshot
        .burn
        .iter()
        .map(|bucket| bucket.pool_id.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let burn_height = u16::try_from(burn_pool_count)
        .unwrap_or(u16::MAX)
        .saturating_mul(BURN_SERIES.len() as u16)
        .saturating_add(2)
        .max(3);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(pools_height),
            Constraint::Length(alerts_height),
            Constraint::Min(6),
            Constraint::Length(burn_height),
        ])
        .split(area);

    draw_feed(f, rows[0], app, snapshot);
    draw_pools(f, rows[1], snapshot);
    if alerts_height > 0 {
        draw_alerts(f, rows[2], snapshot);
    }
    draw_bookings(f, rows[3], app, snapshot);
    draw_burn_down(f, rows[4], snapshot);
}

struct CompactSection {
    label: &'static str,
    lines: Vec<Line<'static>>,
}

fn draw_compact(f: &mut Frame, area: Rect, app: &App, snapshot: &ReservedCapacitySnapshot) {
    let stale = app.reserved_capacity_error().is_some()
        || matches!(app.reserved_capacity_conn(), ConnState::Lost { .. });
    let border_color = if stale { RED } else { GREEN };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(fg(border_color))
        .title(format!(
            " RESERVED · COMPACT · {BEST_EFFORT_TITLE} · read-only "
        ));
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let width = usize::from(inner.width);
    let height = usize::from(inner.height);
    let sections = compact_sections(app, snapshot, width);
    let complete_len = sections
        .iter()
        .map(|section| section.lines.len())
        .sum::<usize>()
        .saturating_add(1);
    let mut lines = Vec::new();
    if complete_len <= height {
        for section in sections {
            lines.extend(section.lines);
        }
        lines.push(styled_compact_line(
            clip_text(
                "compact view: model lists and burn history hidden; enlarge terminal",
                width,
            ),
            DIM,
            false,
        ));
    } else {
        let content_limit = height.saturating_sub(1);
        let mut hidden = Vec::new();
        for (index, section) in sections.iter().enumerate() {
            if lines.len().saturating_add(section.lines.len()) <= content_limit {
                lines.extend(section.lines.iter().cloned());
                continue;
            }
            hidden.extend(sections[index..].iter().map(|remaining| remaining.label));
            break;
        }
        hidden.sort_unstable();
        hidden.dedup();
        let detail = if hidden.is_empty() {
            String::new()
        } else {
            format!(" · {}", hidden.join("/"))
        };
        lines.push(styled_compact_line(
            clip_text(&format!("rows hidden; enlarge terminal{detail}"), width),
            AMBER,
            true,
        ));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn compact_sections(
    app: &App,
    snapshot: &ReservedCapacitySnapshot,
    width: usize,
) -> Vec<CompactSection> {
    let stale = app.reserved_capacity_error().is_some()
        || matches!(app.reserved_capacity_conn(), ConnState::Lost { .. });
    let state = if stale { "STALE CACHE" } else { "LIVE" };
    let source_age = app
        .reserved_capacity_source_age_ms()
        .map(util::fmt_dur_short)
        .unwrap_or_else(|| "unknown".to_owned());
    let last_good = app
        .reserved_capacity_last_success_age_ms()
        .map(util::fmt_dur_short)
        .unwrap_or_else(|| "unknown".to_owned());
    let mut feed = pack_exact_entries(
        vec![
            state.to_owned(),
            format!("source age {source_age}"),
            format!("last good {last_good} ago"),
            format!("generation {}", snapshot.generation),
        ],
        width,
        if stale { RED } else { GREEN },
        true,
    );
    if snapshot.events_truncated {
        feed.push(styled_compact_line(
            clip_text("event tail truncated", width),
            AMBER,
            true,
        ));
    }
    if let Some(error) = app.reserved_capacity_error() {
        feed.push(styled_compact_line(
            clip_text(&format!("ERROR {error}"), width),
            RED,
            true,
        ));
    }
    let mut sections = vec![CompactSection {
        label: "feed",
        lines: feed,
    }];

    if let Some(alert) = snapshot.alerts.first() {
        let resource = alert
            .booking_id
            .as_deref()
            .or(alert.pool_id.as_deref())
            .unwrap_or("fleet");
        sections.push(CompactSection {
            label: "alerts",
            lines: vec![styled_compact_line(
                clip_text(
                    &format!(
                        "ALERT 1/{} {} {} · {}",
                        snapshot.alerts.len(),
                        alert.code.to_uppercase(),
                        resource,
                        alert.message
                    ),
                    width,
                ),
                RED,
                true,
            )],
        });
    }

    if snapshot.pools.is_empty() {
        sections.push(CompactSection {
            label: "pools",
            lines: vec![styled_compact_line(
                clip_text("No reserved pools are configured in this snapshot.", width),
                DIM,
                false,
            )],
        });
    } else {
        for (index, pool) in snapshot.pools.iter().enumerate() {
            sections.push(compact_pool_section(
                pool,
                index,
                snapshot.pools.len(),
                width,
            ));
        }
    }

    if snapshot.bookings.is_empty() {
        sections.push(CompactSection {
            label: "bookings",
            lines: vec![styled_compact_line(
                clip_text("No capacity bookings in the bounded snapshot.", width),
                DIM,
                false,
            )],
        });
    } else {
        let index = app
            .reserved_capacity_scroll()
            .min(snapshot.bookings.len().saturating_sub(1));
        sections.push(compact_booking_section(
            &snapshot.bookings[index],
            index,
            snapshot.bookings.len(),
            width,
        ));
    }

    if snapshot.burn.is_empty() {
        sections.push(CompactSection {
            label: "burn",
            lines: vec![styled_compact_line(
                clip_text(
                    "No burn buckets recorded — history is missing, not $0.",
                    width,
                ),
                DIM,
                false,
            )],
        });
    } else {
        let mut by_pool = BTreeMap::<&str, Vec<&ReservedBurnBucket>>::new();
        for bucket in &snapshot.burn {
            by_pool
                .entry(bucket.pool_id.as_str())
                .or_default()
                .push(bucket);
        }
        for (pool_id, buckets) in by_pool {
            if let Some(latest) = buckets.iter().max_by(|left, right| {
                left.bucket_start_ms
                    .cmp(&right.bucket_start_ms)
                    .then_with(|| left.bucket_start.cmp(&right.bucket_start))
            }) {
                sections.push(compact_burn_section(pool_id, latest, width));
            }
        }
    }

    sections
}

fn compact_pool_section(
    pool: &ReservedPoolSnapshot,
    index: usize,
    count: usize,
    width: usize,
) -> CompactSection {
    let color = capability_color(&pool.status);
    let mut lines = vec![styled_compact_line(
        clip_text(
            &format!(
                "POOL {}/{} {} {} · {}",
                index + 1,
                count,
                pool.status.to_uppercase(),
                pool.pool_id,
                pool.provider
            ),
            width,
        ),
        color,
        true,
    )];
    lines.extend(pack_exact_entries(
        vec![
            format!("generation {}", pool.generation),
            format!("slots {}/{}", pool.booked_slots, pool.concurrency_ceiling),
            format!("starts {}/{}", pool.booked_starts, pool.starts_ceiling),
            format!("authorized {}", fmt_micros(pool.authorized_micros)),
        ],
        width,
        WHITE,
        false,
    ));
    lines.extend(pack_money_fields(
        [
            ("available", pool.unbooked_available_micros),
            ("booked remaining", pool.booking_remaining_micros),
            ("active hold", pool.active_holds_micros),
            ("authoritative final", pool.committed_final_micros),
            ("provisional", pool.provisional_micros),
            ("released history", pool.released_history_micros),
        ],
        width,
    ));
    CompactSection {
        label: "pools",
        lines,
    }
}

fn compact_booking_section(
    booking: &ReservedBookingSnapshot,
    index: usize,
    count: usize,
    width: usize,
) -> CompactSection {
    let mut lines = vec![styled_compact_line(
        clip_text(
            &format!(
                "BOOKING {}/{} {} {}",
                index + 1,
                count,
                booking.state,
                booking.booking_id
            ),
            width,
        ),
        booking_state_color(&booking.state),
        true,
    )];
    lines.push(styled_compact_line(
        clip_text(
            &format!("pool {} · model {}", booking.pool_id, booking.model),
            width,
        ),
        DIM,
        false,
    ));
    lines.extend(pack_exact_entries(
        vec![
            format!("ends {}", short_utc_time(&booking.end_at)),
            format!(
                "run/slot {}/{}",
                booking.active_dispatches, booking.concurrency_slots
            ),
            format!("conditions {}", booking.conditions.len()),
        ],
        width,
        WHITE,
        false,
    ));
    lines.extend(pack_money_fields(
        [
            ("remaining", booking.remaining_micros),
            ("active hold", booking.active_dispatch_holds_micros),
            ("authoritative final", booking.committed_final_micros),
            ("provisional", booking.provisional_consumed_micros),
        ],
        width,
    ));
    CompactSection {
        label: "bookings",
        lines,
    }
}

fn compact_burn_section(
    pool_id: &str,
    latest: &ReservedBurnBucket,
    width: usize,
) -> CompactSection {
    let mut lines = vec![styled_compact_line(
        clip_text(&format!("BURN latest (history hidden) · {pool_id}"), width),
        CYAN,
        true,
    )];
    lines.extend(pack_money_fields(
        [
            ("unbooked available", latest.unbooked_available_micros),
            ("booking remaining", latest.booking_remaining_micros),
            ("active dispatch holds", latest.active_holds_micros),
            ("committed final", latest.committed_final_micros),
            ("provisional consumed", latest.provisional_micros),
            ("released history", latest.released_history_micros),
        ],
        width,
    ));
    CompactSection {
        label: "burn",
        lines,
    }
}

fn pack_money_fields<const N: usize>(
    fields: [(&'static str, u64); N],
    width: usize,
) -> Vec<Line<'static>> {
    pack_exact_entries(
        fields
            .into_iter()
            .map(|(label, value)| format!("{label} {}", fmt_micros(value)))
            .collect(),
        width,
        WHITE,
        false,
    )
}

/// Pack at semantic boundaries only. Entries are never truncated: this helper
/// owns all compact money/count rows, so an exact value either appears whole or
/// the row is omitted with the dashboard's explicit hidden-row notice.
fn pack_exact_entries(
    entries: Vec<String>,
    width: usize,
    color: ratatui::style::Color,
    strong: bool,
) -> Vec<Line<'static>> {
    if width == 0 {
        return Vec::new();
    }
    let mut packed = Vec::new();
    let mut current = String::new();
    for entry in entries {
        if entry.chars().count() > width {
            if !current.is_empty() {
                packed.push(std::mem::take(&mut current));
            }
            // The supported compact floor is far wider than every individual
            // u64 money/count entry. Preserve truthful behavior below that
            // floor instead of emitting a clipped number.
            packed.push(clip_text("exact value hidden; widen terminal", width));
            continue;
        }
        let candidate_len = if current.is_empty() {
            entry.chars().count()
        } else {
            current.chars().count() + 3 + entry.chars().count()
        };
        if candidate_len <= width {
            if !current.is_empty() {
                current.push_str(" · ");
            }
            current.push_str(&entry);
        } else {
            packed.push(std::mem::take(&mut current));
            current = entry;
        }
    }
    if !current.is_empty() {
        packed.push(current);
    }
    packed
        .into_iter()
        .map(|text| styled_compact_line(text, color, strong))
        .collect()
}

fn styled_compact_line(text: String, color: ratatui::style::Color, strong: bool) -> Line<'static> {
    Line::from(Span::styled(
        text,
        if strong { bold(color) } else { fg(color) },
    ))
}

fn clip_text(text: &str, width: usize) -> String {
    if width == 0 {
        String::new()
    } else {
        truncate(text, width)
    }
}

fn draw_unavailable(f: &mut Frame, area: Rect, app: &App) {
    let (title, color, body) = match (
        app.reserved_capacity_conn(),
        app.reserved_capacity_error(),
    ) {
        (ConnState::Connecting, _) => (
            " CONNECTING · RESERVED CAPACITY ",
            AMBER,
            "Waiting for the independent /v1/reserved-capacity/snapshot feed…".to_owned(),
        ),
        (ConnState::Lost { .. }, _) => (
            " DISCONNECTED · RESERVED CAPACITY ",
            RED,
            "No reserved-capacity snapshot has been received. Fleet availability does not supply a fallback.".to_owned(),
        ),
        (ConnState::Live, Some(error)) => (
            " RESERVED SNAPSHOT ERROR ",
            RED,
            format!("{error}. Press r to retry; no missing value is treated as zero."),
        ),
        (ConnState::Live, None) => (
            " EMPTY · RESERVED CAPACITY ",
            AMBER,
            "The reserved-capacity feed is live but has not published a usable snapshot.".to_owned(),
        ),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(fg(color))
        .title(Span::styled(title, bold(color)));
    let inner = block.inner(area);
    f.render_widget(block, area);
    f.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(body, fg(WHITE))),
            Line::from(""),
            Line::from(Span::styled(
                "Read-only local v1 · bookings, money, slots, starts, and burn-down",
                fg(DIM),
            )),
            Line::from(Span::styled(BEST_EFFORT_WARNING, bold(AMBER))),
        ])
        .wrap(Wrap { trim: true }),
        inner,
    );
}

fn draw_feed(f: &mut Frame, area: Rect, app: &App, snapshot: &ReservedCapacitySnapshot) {
    let cached_stale = app.reserved_capacity_error().is_some()
        || matches!(app.reserved_capacity_conn(), ConnState::Lost { .. });
    let (state, color) = if cached_stale {
        ("STALE CACHE", RED)
    } else {
        ("LIVE", GREEN)
    };
    let age = app
        .reserved_capacity_source_age_ms()
        .map(util::fmt_dur_short)
        .unwrap_or_else(|| "unknown".to_owned());
    let last_good = app
        .reserved_capacity_last_success_age_ms()
        .map(util::fmt_dur_short)
        .unwrap_or_else(|| "unknown".to_owned());
    let mut line = vec![
        Span::styled(format!("{state} "), bold(color)),
        Span::styled(format!("source age {age}"), fg(WHITE)),
        Span::styled(format!(" · last good {last_good} ago"), fg(DIM)),
        Span::styled(format!(" · generation {}", snapshot.generation), fg(DIM)),
        Span::styled(
            format!(" · source {}", truncate(&snapshot.source_updated_at, 24)),
            fg(DIM),
        ),
    ];
    if snapshot.events_truncated {
        line.push(Span::styled(" · event tail truncated", bold(AMBER)));
    }
    if let Some(error) = app.reserved_capacity_error() {
        line.push(Span::styled(format!(" · {error}"), bold(RED)));
    }
    f.render_widget(
        Paragraph::new(Line::from(line)).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(color))
                .title(format!(
                    " RESERVED FEED · {BEST_EFFORT_TITLE} · independent of Fleet · read-only "
                )),
        ),
        area,
    );
}

fn draw_pools(f: &mut Frame, area: Rect, snapshot: &ReservedCapacitySnapshot) {
    if snapshot.pools.is_empty() {
        f.render_widget(
            Paragraph::new("No reserved pools are configured in this snapshot.")
                .style(fg(DIM))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(fg(DIM))
                        .title(" POOLS · empty "),
                ),
            area,
        );
        return;
    }

    let direction = if area.width < 100 && snapshot.pools.len() > 1 {
        Direction::Vertical
    } else {
        Direction::Horizontal
    };
    let count = snapshot.pools.len() as u32;
    let constraints = (0..snapshot.pools.len())
        .map(|_| Constraint::Ratio(1, count))
        .collect::<Vec<_>>();
    let columns = Layout::default()
        .direction(direction)
        .constraints(constraints)
        .split(area);
    for (index, pool) in snapshot.pools.iter().enumerate() {
        draw_pool_card(f, columns[index], pool);
    }
}

fn draw_pool_card(f: &mut Frame, area: Rect, pool: &ReservedPoolSnapshot) {
    let status_color = capability_color(&pool.status);
    let total_remaining = pool
        .unbooked_available_micros
        .saturating_add(pool.booking_remaining_micros);
    let remaining_fraction = if pool.authorized_micros == 0 {
        0.0
    } else {
        total_remaining as f64 / pool.authorized_micros as f64
    };
    let remaining_value = fmt_micros(total_remaining);
    let authorized_value = fmt_micros(pool.authorized_micros);
    let remaining_fixed_width = "remaining visual ".chars().count()
        + 1
        + remaining_value.chars().count()
        + " / ".chars().count()
        + authorized_value.chars().count();
    let remaining_bar_width = usize::from(area.width.saturating_sub(2))
        .saturating_sub(remaining_fixed_width)
        .min(20);
    let models = if pool.allowed_models.is_empty() {
        "models missing".to_owned()
    } else {
        truncate(&pool.allowed_models.join(", "), 54)
    };
    let lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{} ", pool.status.to_uppercase()),
                bold(status_color),
            ),
            Span::styled(format!("generation {}", pool.generation), fg(DIM)),
        ]),
        Line::from(vec![
            Span::styled("available ", fg(DIM)),
            Span::styled(fmt_micros(pool.unbooked_available_micros), bold(WHITE)),
            Span::styled(" · booked remaining ", fg(DIM)),
            Span::styled(fmt_micros(pool.booking_remaining_micros), bold(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("active holds ", fg(DIM)),
            Span::styled(fmt_micros(pool.active_holds_micros), fg(CYAN)),
            Span::styled(" · authoritative final ", fg(DIM)),
            Span::styled(fmt_micros(pool.committed_final_micros), fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled("provisional ", fg(DIM)),
            Span::styled(fmt_micros(pool.provisional_micros), bold(AMBER)),
            Span::styled(" · released history ", fg(DIM)),
            Span::styled(fmt_micros(pool.released_history_micros), fg(WHITE)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("slots {}/{}", pool.booked_slots, pool.concurrency_ceiling),
                fg(WHITE),
            ),
            Span::styled(
                format!(" · starts {}/{}", pool.booked_starts, pool.starts_ceiling),
                fg(WHITE),
            ),
        ]),
        Line::from(vec![
            Span::styled("remaining visual ", fg(DIM)),
            Span::styled(
                util::bar(remaining_fraction, remaining_bar_width),
                fg(GREEN),
            ),
            Span::styled(
                format!(" {remaining_value} / {authorized_value}"),
                fg(WHITE),
            ),
        ]),
        Line::from(Span::styled(models, fg(DIM))),
    ];
    f.render_widget(
        Paragraph::new(lines).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(status_color))
                .title(format!(
                    " {} · {} ",
                    truncate(&pool.pool_id, 30),
                    pool.provider
                )),
        ),
        area,
    );
}

fn draw_alerts(f: &mut Frame, area: Rect, snapshot: &ReservedCapacitySnapshot) {
    let visible = area.height.saturating_sub(2) as usize;
    let lines = snapshot.alerts.iter().take(visible).map(|alert| {
        let resource = alert
            .booking_id
            .as_deref()
            .or(alert.pool_id.as_deref())
            .unwrap_or("fleet");
        Line::from(vec![
            Span::styled(format!("{} ", alert.code.to_uppercase()), bold(RED)),
            Span::styled(format!("{} · ", truncate(resource, 24)), fg(CYAN)),
            Span::styled(alert.message.clone(), fg(WHITE)),
        ])
    });
    f.render_widget(
        Paragraph::new(lines.collect::<Vec<_>>()).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(RED))
                .title(format!(
                    " ALERTS · showing {} of {} ",
                    visible.min(snapshot.alerts.len()),
                    snapshot.alerts.len()
                )),
        ),
        area,
    );
}

fn draw_bookings(f: &mut Frame, area: Rect, app: &App, snapshot: &ReservedCapacitySnapshot) {
    if snapshot.bookings.is_empty() {
        f.render_widget(
            Paragraph::new("No capacity bookings in the bounded snapshot.")
                .style(fg(DIM))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(fg(DIM))
                        .title(" BOOKINGS · empty · read-only "),
                ),
            area,
        );
        return;
    }

    // Fixed columns are useful only while every exact integer-micro-dollar
    // value fits. Large values switch this panel to a selected-row detail
    // without sacrificing precision; j/k keeps the same selection contract.
    if snapshot.bookings.iter().any(|booking| {
        [
            booking.remaining_micros,
            booking.active_dispatch_holds_micros,
            booking.committed_final_micros,
            booking.provisional_consumed_micros,
        ]
        .into_iter()
        .any(|value| fmt_micros(value).chars().count() > 14)
    }) {
        let index = app
            .reserved_capacity_scroll()
            .min(snapshot.bookings.len().saturating_sub(1));
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(fg(DIM))
            .title(" BOOKING DETAIL · exact money exceeds table columns · j/k · read-only ");
        let inner = block.inner(area);
        f.render_widget(block, area);
        let lines = compact_booking_section(
            &snapshot.bookings[index],
            index,
            snapshot.bookings.len(),
            usize::from(inner.width),
        )
        .lines;
        f.render_widget(Paragraph::new(lines), inner);
        return;
    }

    let header = Row::new([
        Cell::from("booking"),
        Cell::from("pool"),
        Cell::from("model"),
        Cell::from("state"),
        Cell::from("ends (UTC)"),
        Cell::from("remaining"),
        Cell::from("active hold"),
        Cell::from("final"),
        Cell::from("provisional"),
        Cell::from("run/slot"),
        Cell::from("conditions"),
    ])
    .style(fg(DIM));
    let rows = snapshot.bookings.iter().map(booking_row);
    let table = Table::new(
        rows,
        [
            Constraint::Length(18),
            Constraint::Length(20),
            Constraint::Min(18),
            Constraint::Length(11),
            Constraint::Length(11),
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(14),
            Constraint::Length(9),
            Constraint::Length(11),
        ],
    )
    .header(header)
    .column_spacing(1)
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(fg(DIM))
            .title(format!(
                " BOOKINGS · bounded {} · final and provisional are distinct · read-only ",
                snapshot.bookings.len()
            )),
    );
    let mut state = TableState::default().with_offset(app.reserved_capacity_scroll());
    f.render_stateful_widget(table, area, &mut state);
}

fn booking_row(booking: &ReservedBookingSnapshot) -> Row<'static> {
    let state_color = booking_state_color(&booking.state);
    let (final_micros, provisional_micros) = booking_accounting_cells(booking);
    let conditions = if booking.conditions.is_empty() {
        Span::styled("—", fg(DIM))
    } else {
        Span::styled(format!("!{}", booking.conditions.len()), bold(RED))
    };
    Row::new(vec![
        Cell::from(truncate(&booking.booking_id, 17)),
        Cell::from(truncate(&booking.pool_id, 19)),
        Cell::from(truncate(&booking.model, 28)),
        Cell::from(Span::styled(booking.state.clone(), bold(state_color))),
        Cell::from(short_utc_time(&booking.end_at)),
        Cell::from(fmt_micros(booking.remaining_micros)),
        Cell::from(fmt_micros(booking.active_dispatch_holds_micros)),
        Cell::from(final_micros),
        Cell::from(Span::styled(
            provisional_micros,
            if booking.provisional_consumed_micros > 0 {
                bold(AMBER)
            } else {
                fg(DIM)
            },
        )),
        Cell::from(format!(
            "{}/{}",
            booking.active_dispatches, booking.concurrency_slots
        )),
        Cell::from(conditions),
    ])
}

fn booking_accounting_cells(booking: &ReservedBookingSnapshot) -> (String, String) {
    (
        fmt_micros(booking.committed_final_micros),
        fmt_micros(booking.provisional_consumed_micros),
    )
}

fn short_utc_time(value: &str) -> String {
    let time = value.chars().skip(11).take(8).collect::<String>();
    if time.len() == 8 {
        format!("{time}Z")
    } else if value.is_empty() {
        "missing".to_owned()
    } else {
        truncate(value, 10)
    }
}

fn draw_burn_down(f: &mut Frame, area: Rect, snapshot: &ReservedCapacitySnapshot) {
    if snapshot.burn.is_empty() {
        f.render_widget(
            Paragraph::new("No burn buckets recorded — history is missing, not $0.")
                .style(fg(DIM))
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(fg(DIM))
                        .title(" BURN-DOWN · empty "),
                ),
            area,
        );
        return;
    }

    let mut by_pool = BTreeMap::<&str, Vec<_>>::new();
    for bucket in &snapshot.burn {
        by_pool
            .entry(bucket.pool_id.as_str())
            .or_default()
            .push(bucket);
    }
    let lines = by_pool.into_iter().flat_map(|(pool, mut buckets)| {
        buckets.sort_by(|left, right| {
            left.bucket_start_ms
                .cmp(&right.bucket_start_ms)
                .then_with(|| left.bucket_start.cmp(&right.bucket_start))
        });
        let latest = buckets.last().copied();
        BURN_SERIES.into_iter().map(move |series| {
            let mut spans = vec![
                Span::styled(format!("{:<22}", truncate(pool, 21)), bold(WHITE)),
                Span::styled(format!("{:<20}", series.label()), fg(DIM)),
            ];
            let Some(latest) = latest else {
                spans.push(Span::styled("missing", bold(AMBER)));
                return Line::from(spans);
            };
            spans.push(Span::styled(
                format!("{:<14}", fmt_micros(series.value(latest))),
                bold(series.color()),
            ));
            let history = burn_history(&buckets, snapshot.burn_bucket_secs, series);
            if let Some(cells) = history.cells {
                spans.push(Span::styled(cells, fg(series.color())));
                spans.push(Span::styled(
                    format!(
                        " {}/{} observed · {} missing",
                        history.observed, history.slots, history.missing
                    ),
                    fg(DIM),
                ));
            } else {
                spans.push(Span::styled(
                    "history timing unavailable; no adjacency inferred",
                    fg(DIM),
                ));
            }
            Line::from(spans)
        })
    });
    f.render_widget(
        Paragraph::new(lines.collect::<Vec<_>>()).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(fg(DIM))
                .title(
                    " BURN-DOWN · six separate series · latest 20 slots · '·' missing · numerics authoritative ",
                ),
        ),
        area,
    );
}

const BURN_HISTORY_SLOTS: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BurnSeries {
    UnbookedAvailable,
    BookingRemaining,
    ActiveDispatchHolds,
    CommittedFinal,
    ProvisionalConsumed,
    ReleasedHistory,
}

const BURN_SERIES: [BurnSeries; 6] = [
    BurnSeries::UnbookedAvailable,
    BurnSeries::BookingRemaining,
    BurnSeries::ActiveDispatchHolds,
    BurnSeries::CommittedFinal,
    BurnSeries::ProvisionalConsumed,
    BurnSeries::ReleasedHistory,
];

impl BurnSeries {
    const fn label(self) -> &'static str {
        match self {
            Self::UnbookedAvailable => "unbooked available",
            Self::BookingRemaining => "booking remaining",
            Self::ActiveDispatchHolds => "active dispatch holds",
            Self::CommittedFinal => "committed final",
            Self::ProvisionalConsumed => "provisional consumed",
            Self::ReleasedHistory => "released history",
        }
    }

    const fn value(self, bucket: &ReservedBurnBucket) -> u64 {
        match self {
            Self::UnbookedAvailable => bucket.unbooked_available_micros,
            Self::BookingRemaining => bucket.booking_remaining_micros,
            Self::ActiveDispatchHolds => bucket.active_holds_micros,
            Self::CommittedFinal => bucket.committed_final_micros,
            Self::ProvisionalConsumed => bucket.provisional_micros,
            Self::ReleasedHistory => bucket.released_history_micros,
        }
    }

    const fn color(self) -> ratatui::style::Color {
        match self {
            Self::UnbookedAvailable | Self::BookingRemaining => GREEN,
            Self::ActiveDispatchHolds => CYAN,
            Self::CommittedFinal | Self::ReleasedHistory => WHITE,
            Self::ProvisionalConsumed => AMBER,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct BurnHistory {
    cells: Option<String>,
    observed: usize,
    missing: usize,
    slots: usize,
}

/// Render the latest fixed-width wall-time window without joining observations
/// across a missing bucket. Timing metadata is additive on the wire, so an old
/// daemon that does not provide it gets no visual series: exact latest values
/// remain visible, but the client refuses to invent adjacency.
fn burn_history(
    buckets: &[&ReservedBurnBucket],
    bucket_secs: u64,
    series: BurnSeries,
) -> BurnHistory {
    let unavailable = || BurnHistory {
        cells: None,
        observed: 0,
        missing: 0,
        slots: 0,
    };
    let Some(bucket_ms) = bucket_secs
        .checked_mul(1_000)
        .filter(|bucket_ms| *bucket_ms > 0)
    else {
        return unavailable();
    };
    if buckets.is_empty() || buckets.iter().any(|bucket| bucket.bucket_start_ms == 0) {
        return unavailable();
    }

    let latest_ms = buckets
        .iter()
        .map(|bucket| bucket.bucket_start_ms)
        .max()
        .unwrap_or(0);
    let mut values_by_offset = BTreeMap::<usize, f64>::new();
    for bucket in buckets {
        let Some(delta_ms) = latest_ms.checked_sub(bucket.bucket_start_ms) else {
            continue;
        };
        if delta_ms % bucket_ms != 0 {
            return unavailable();
        }
        let Ok(offset) = usize::try_from(delta_ms / bucket_ms) else {
            continue;
        };
        if offset < BURN_HISTORY_SLOTS {
            values_by_offset.insert(offset, series.value(bucket) as f64);
        }
    }

    let observed_values = (0..BURN_HISTORY_SLOTS)
        .rev()
        .filter_map(|offset| values_by_offset.get(&offset).copied())
        .collect::<Vec<_>>();
    let observed_cells = util::sparkline(&observed_values)
        .chars()
        .collect::<Vec<_>>();
    let mut next_observed = 0;
    let mut cells = String::with_capacity(BURN_HISTORY_SLOTS * 3);
    for offset in (0..BURN_HISTORY_SLOTS).rev() {
        if values_by_offset.contains_key(&offset) {
            cells.push(observed_cells[next_observed]);
            next_observed += 1;
        } else {
            cells.push('·');
        }
    }
    let observed = values_by_offset.len();
    BurnHistory {
        cells: Some(cells),
        observed,
        missing: BURN_HISTORY_SLOTS - observed,
        slots: BURN_HISTORY_SLOTS,
    }
}

fn capability_color(status: &str) -> ratatui::style::Color {
    match status {
        "ready" => GREEN,
        "degraded" | "credential_generation_mismatch" => AMBER,
        _ => RED,
    }
}

fn booking_state_color(state: &str) -> ratatui::style::Color {
    match state {
        "ACTIVE" => GREEN,
        "RESERVED" => CYAN,
        "EXHAUSTED" | "EXPIRED" => AMBER,
        "RELEASED" => DIM,
        _ => RED,
    }
}

/// Exact integer-micro-dollar display; no floating-point accounting is used.
fn fmt_micros(micros: u64) -> String {
    let whole = micros / 1_000_000;
    let fractional = micros % 1_000_000;
    if fractional == 0 {
        return format!("${whole}");
    }
    let mut fraction = format!("{fractional:06}");
    while fraction.ends_with('0') {
        fraction.pop();
    }
    format!("${whole}.{fraction}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_micros_formatting_keeps_micro_precision() {
        assert_eq!(fmt_micros(0), "$0");
        assert_eq!(fmt_micros(1), "$0.000001");
        assert_eq!(fmt_micros(1_230_000), "$1.23");
        assert_eq!(fmt_micros(9_000_000), "$9");
        assert_eq!(short_utc_time("2026-08-10T12:34:56.000Z"), "12:34:56Z");
        assert_eq!(short_utc_time(""), "missing");
    }

    #[test]
    fn booking_rows_do_not_merge_final_and_provisional_consumption() {
        let booking = ReservedBookingSnapshot {
            booking_id: "bk-12345678901234567890".to_owned(),
            state: "ACTIVE".to_owned(),
            committed_final_micros: 1_250_000,
            provisional_consumed_micros: 750_000,
            ..Default::default()
        };
        let (final_micros, provisional_micros) = booking_accounting_cells(&booking);
        assert_eq!(final_micros, "$1.25");
        assert_eq!(provisional_micros, "$0.75");
        assert_ne!(final_micros, provisional_micros);
    }

    fn burn_bucket(bucket_start_ms: u64, remaining_micros: u64) -> ReservedBurnBucket {
        ReservedBurnBucket {
            bucket_start_ms,
            booking_remaining_micros: remaining_micros,
            ..Default::default()
        }
    }

    #[test]
    fn burn_history_keeps_a_missing_middle_bucket_visible() {
        let older = burn_bucket(1_000_000, 4_000_000);
        let latest = burn_bucket(1_600_000, 2_000_000);
        let history = burn_history(&[&older, &latest], 300, BurnSeries::BookingRemaining);
        let cells = history.cells.expect("timed buckets render");

        assert_eq!(cells.chars().count(), BURN_HISTORY_SLOTS);
        assert_eq!(cells.chars().nth(18), Some('·'));
        assert_ne!(cells.chars().nth(17), Some('·'));
        assert_ne!(cells.chars().nth(19), Some('·'));
        assert_eq!(history.observed, 2);
        assert_eq!(history.missing, 18);
    }

    #[test]
    fn burn_history_is_bounded_to_the_latest_twenty_slots() {
        let buckets = (0..50)
            .map(|index| burn_bucket(1_000_000 + index * 300_000, index + 1))
            .collect::<Vec<_>>();
        let refs = buckets.iter().collect::<Vec<_>>();
        let history = burn_history(&refs, 300, BurnSeries::BookingRemaining);
        let cells = history.cells.expect("timed buckets render");

        assert_eq!(cells.chars().count(), BURN_HISTORY_SLOTS);
        assert_eq!(history.observed, BURN_HISTORY_SLOTS);
        assert_eq!(history.missing, 0);
    }

    #[test]
    fn burn_history_refuses_to_infer_timing_from_legacy_buckets() {
        let bucket = burn_bucket(0, 2_000_000);
        let history = burn_history(&[&bucket], 0, BurnSeries::BookingRemaining);

        assert_eq!(history.cells, None);
        assert_eq!(history.slots, 0);
    }

    #[test]
    fn all_six_burn_series_read_their_own_authoritative_field() {
        let bucket = ReservedBurnBucket {
            unbooked_available_micros: 1,
            booking_remaining_micros: 2,
            active_holds_micros: 3,
            committed_final_micros: 4,
            provisional_micros: 5,
            released_history_micros: 6,
            ..Default::default()
        };

        let labels = BURN_SERIES.map(BurnSeries::label);
        let values = BURN_SERIES.map(|series| series.value(&bucket));
        assert_eq!(
            labels,
            [
                "unbooked available",
                "booking remaining",
                "active dispatch holds",
                "committed final",
                "provisional consumed",
                "released history",
            ]
        );
        assert_eq!(values, [1, 2, 3, 4, 5, 6]);
    }
}
