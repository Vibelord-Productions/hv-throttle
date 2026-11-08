//! Shared UI chrome: tab dispatch, palette, status strip, footer, help
//! overlay. Every tab body renders between a one-line strip (top) and a
//! one-line key footer (bottom). All draw functions are pure — they read
//! `&App` and write to the frame; no I/O, no unwraps on missing data.

mod accounts;
mod capacity;
mod cockpit;
mod events;
mod reserved_capacity;
mod sessions;
mod traffic;

pub(crate) use accounts::scroll_limit as accounts_scroll_limit;

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};
use ratatui::Frame;

use crate::monitor::model::{App, ConnState, FleetTransportState, Tab};

// ---------------------------------------------------------------------------
// Palette (256-color indexed; one consistent legend across tabs).
// ---------------------------------------------------------------------------

/// Brand accent / healthy / subscription lane. Indexed 28 (`#008700`) keeps
/// the green identity while remaining legible on both light and dark terminal
/// backgrounds; the former lime 154 washed out badly on light themes.
pub(crate) const GREEN: Color = Color::Indexed(28);
/// Chrome, labels, idle values.
pub(crate) const DIM: Color = Color::Indexed(240);
/// Warning: burn > 1x, cooling, elevated pressure.
pub(crate) const AMBER: Color = Color::Indexed(220);
/// Error: burn > 2x, client-visible failures, downgrades, quarantine.
pub(crate) const RED: Color = Color::Indexed(196);
/// Primary text. Use the terminal's configured foreground so this remains
/// legible on both light and dark themes instead of assuming a dark background.
pub(crate) const WHITE: Color = Color::Reset;
/// Overlays (429 dotted line).
pub(crate) const CYAN: Color = Color::Indexed(51);
/// Paid overflow lane — always rendered with `▒` shading + this color.
pub(crate) const PAID_SHADE: Color = Color::Indexed(245);

pub(crate) fn fg(color: Color) -> Style {
    Style::default().fg(color)
}

pub(crate) fn bold(color: Color) -> Style {
    Style::default().fg(color).add_modifier(Modifier::BOLD)
}

// ---------------------------------------------------------------------------
// Top-level dispatch
// ---------------------------------------------------------------------------

pub(crate) fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    draw_strip(f, chunks[0], app);
    if let Some(message) = app
        .incompatible_daemon()
        .filter(|_| app.tab != Tab::Reserved && app.fleet_snapshot().is_none())
    {
        draw_incompatible(f, chunks[1], message);
        draw_footer(f, chunks[2], app);
        return;
    }
    match app.tab {
        Tab::Cockpit => cockpit::draw(f, chunks[1], app),
        Tab::Sessions => sessions::draw(f, chunks[1], app),
        Tab::Accounts => accounts::draw(f, chunks[1], app),
        Tab::Traffic => traffic::draw(f, chunks[1], app),
        Tab::Events => events::draw(f, chunks[1], app),
        Tab::Capacity => capacity::draw(f, chunks[1], app),
        Tab::Reserved => reserved_capacity::draw(f, chunks[1], app),
    }
    draw_footer(f, chunks[2], app);

    if app.show_help {
        draw_help(f, area);
    }
}

// ---------------------------------------------------------------------------
// Status strip
// ---------------------------------------------------------------------------

fn draw_strip(f: &mut Frame, area: Rect, app: &App) {
    let s = app.strip();
    let connection = if app.tab == Tab::Reserved {
        app.reserved_capacity_conn()
    } else {
        app.conn
    };
    let reserved_error = app.tab == Tab::Reserved && app.reserved_capacity_error().is_some();
    let conn_color = if app.tab == Tab::Reserved {
        match connection {
            ConnState::Live if reserved_error => RED,
            ConnState::Live => GREEN,
            ConnState::Connecting => AMBER,
            ConnState::Lost { .. } => RED,
        }
    } else {
        match app.fleet_transport_state() {
            FleetTransportState::Current { .. } => GREEN,
            FleetTransportState::Connecting => AMBER,
            FleetTransportState::Disconnected { .. } | FleetTransportState::Incompatible { .. } => {
                RED
            }
        }
    };
    let mut spans = vec![
        Span::styled("◆ ", fg(conn_color)),
        Span::styled(format!("throttle v{}", s.version), bold(WHITE)),
        Span::styled(
            format!(
                "  {}",
                if app.tab == Tab::Reserved {
                    "local v1"
                } else {
                    app.scope.label()
                }
            ),
            fg(GREEN),
        ),
        Span::styled(format!(" · {}", app.tab.title()), fg(WHITE)),
    ];
    if app.tab != Tab::Reserved {
        spans.push(Span::styled(
            format!("   up {}", crate::term::fmt_duration_ms(s.uptime_ms)),
            fg(DIM),
        ));
    }
    if app.tab == Tab::Reserved {
        if let Some(snapshot) = app.reserved_capacity_snapshot() {
            spans.push(Span::styled(
                format!("   reserved gen {}", snapshot.generation),
                fg(DIM),
            ));
        }
    }
    // Capacity token, every tab: the worst LOW pool (glyph + word, never
    // color-only), or dim `capacity ok` when no pool is LOW. Rendered only
    // from real Fleet evidence — no snapshot, no token.
    if let Some(view) = app.capacity_cockpit() {
        match cockpit::strip_low(view) {
            Some(token) => spans.push(Span::styled(format!("   {token}"), bold(RED))),
            None => spans.push(Span::styled("   capacity ok", fg(DIM))),
        }
    }
    // Active operator overrides (model/effort/thinking/speed/…): amber so a
    // fleet-wide mutation — e.g. fast mode at doubled Opus 5 pricing — is
    // never invisible while it is in force.
    if app.tab != Tab::Reserved && !s.overrides.is_empty() {
        let rendered = s
            .overrides
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ");
        spans.push(Span::styled(format!("   override {rendered}"), fg(AMBER)));
    }
    let conn_note = if app.tab == Tab::Reserved {
        match connection {
            ConnState::Connecting => Some("connecting…".to_owned()),
            ConnState::Lost { .. } => Some(format!(
                "RESERVED FEED LOST {}",
                crate::monitor::util::fmt_dur_short(
                    app.reserved_capacity_outage_age_ms().unwrap_or(0)
                )
            )),
            ConnState::Live if reserved_error => Some("RESERVED FEED ERROR".to_owned()),
            ConnState::Live => None,
        }
    } else {
        match app.fleet_transport_state() {
            FleetTransportState::Connecting => Some("FLEET CONNECTING…".to_owned()),
            FleetTransportState::Current { .. } => None,
            FleetTransportState::Disconnected { .. } => Some(format!(
                "FLEET FEED LOST {} · LAST-GOOD RETAINED",
                crate::monitor::util::fmt_dur_short(
                    app.fleet_transport_outage_age_ms().unwrap_or(0)
                )
            )),
            FleetTransportState::Incompatible { .. } => {
                Some("FLEET SCHEMA INCOMPATIBLE · LAST-GOOD RETAINED".to_owned())
            }
        }
    };
    if let Some(note) = conn_note {
        spans.push(Span::styled(format!("   {note}"), bold(RED)));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);

    // Right-aligned clock, drawn over the same row (Paragraph only writes the
    // cells its text occupies, so this composes with the left spans).
    let clock = Paragraph::new(Line::from(Span::styled(s.clock.clone(), fg(DIM))))
        .alignment(Alignment::Right);
    f.render_widget(clock, area);
}

fn draw_incompatible(f: &mut Frame, area: Rect, message: &str) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(fg(RED))
        .title(Span::styled(" UPGRADE REQUIRED ", bold(RED)));
    let inner = block.inner(area);
    f.render_widget(block, area);
    f.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                "Fleet truth is unavailable. The monitor will not reconstruct it from legacy endpoints.",
                bold(WHITE),
            )),
            Line::from(""),
            Line::from(Span::styled(message.to_owned(), fg(RED))),
            Line::from(""),
            Line::from(Span::styled(
                "Update and restart the throttle daemon, then press r.",
                fg(DIM),
            )),
        ])
        .alignment(Alignment::Center),
        inner,
    );
}

// ---------------------------------------------------------------------------
// Footer
// ---------------------------------------------------------------------------

fn draw_footer(f: &mut Frame, area: Rect, app: &App) {
    let mut keys: Vec<(&str, &str)> = vec![("1-7", "tabs"), ("tab", "cycle")];
    match app.tab {
        Tab::Cockpit => {
            keys.push(("p", "scope"));
        }
        Tab::Sessions => {
            keys.push(("j/k", "select"));
            keys.push(("enter", "detail"));
            keys.push(("p", "scope"));
        }
        Tab::Accounts => {
            keys.push(("j/k", "scroll"));
            keys.push(("p", "scope"));
        }
        Tab::Traffic => {
            keys.push(("[/]", "window"));
            keys.push(("p", "scope"));
        }
        Tab::Events => {
            keys.push(("j/k", "scroll"));
        }
        Tab::Reserved => {
            keys.push(("j/k", "bookings"));
        }
        Tab::Capacity => {}
    }
    keys.push(("r", "refresh"));
    keys.push(("?", "help"));
    keys.push(("q", "quit"));

    let mut spans = Vec::with_capacity(keys.len() * 3);
    for (i, (k, label)) in keys.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" · ", fg(DIM)));
        }
        spans.push(Span::styled((*k).to_string(), fg(GREEN)));
        spans.push(Span::styled(format!(" {label}"), fg(DIM)));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

// ---------------------------------------------------------------------------
// Help overlay
// ---------------------------------------------------------------------------

fn draw_help(f: &mut Frame, area: Rect) {
    const ROWS: [(&str, &str); 9] = [
        ("1-7", "jump to tab"),
        ("tab / shift-tab", "cycle tabs"),
        ("p", "scope (Fleet / Claude / Codex / Kimi / DeepSeek)"),
        ("[ ] / t", "traffic window"),
        ("j/k or up/down", "scroll / select"),
        ("enter", "toggle session detail"),
        ("r", "force refresh"),
        ("?", "toggle this help"),
        ("q / esc / ctrl-c", "quit"),
    ];

    let w = 60.min(area.width.saturating_sub(2));
    let h = (ROWS.len() as u16 + 2).min(area.height.saturating_sub(2));
    if w < 20 || h < 3 {
        return;
    }
    let popup = Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, popup);

    let lines: Vec<Line> = ROWS
        .iter()
        .map(|(k, d)| {
            Line::from(vec![
                Span::styled(format!(" {k:<18}"), fg(GREEN)),
                Span::styled((*d).to_string(), fg(WHITE)),
            ])
        })
        .collect();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(fg(GREEN))
        .title(Span::styled(" keys ", bold(WHITE)));
    f.render_widget(Paragraph::new(lines).block(block), popup);
}

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

/// Truncate to at most `max` chars, appending `…` when truncated.
pub(crate) fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let keep: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{keep}…")
    }
}

#[cfg(test)]
mod tests {
    use super::{draw, truncate};
    use crate::monitor::client::{
        Fetched, FleetMonitorSnapshot, FleetPoolSnapshot, Overflow, ReservedBookingSnapshot,
        ReservedBurnBucket, ReservedCapacityAlert, ReservedCapacitySnapshot, ReservedPoolSnapshot,
        WireSession,
    };
    use crate::monitor::model::App;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn fleet_snapshot(snapshot_id: &str) -> FleetMonitorSnapshot {
        let mut snapshot = FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".into(),
            version: 1,
            snapshot_id: snapshot_id.into(),
            generated_ms: 1_000,
            ..Default::default()
        };
        for name in ["claude", "codex"] {
            let mut pool = FleetPoolSnapshot {
                pool: name.into(),
                ..Default::default()
            };
            pool.status.pool = name.into();
            pool.status.version = "0.7.0".into();
            // A healthy fleet: a pool with zero free accounts is LOW by the
            // approved capacity rule, and these fixtures assert the
            // `capacity ok` strip state.
            pool.status.effective_free = 1;
            pool.sessions.pool = name.into();
            pool.throughput_1h.pool = name.into();
            snapshot.pools.insert(name.into(), pool);
        }
        snapshot
    }

    fn compact_reserved_fixture() -> ReservedCapacitySnapshot {
        let anthropic_pool = ReservedPoolSnapshot {
            pool_id: "reserved-anthropic-api".into(),
            provider: "anthropic".into(),
            status: "ready".into(),
            generation: 2,
            allowed_models: vec!["claude-sonnet-4-5".into()],
            day_key: "2026-08-10".into(),
            epoch_start: "2026-08-10T12:00:00.000Z".into(),
            authorized_micros: 10_000_000,
            unbooked_available_micros: 2_000_000,
            booking_remaining_micros: 4_000_000,
            active_holds_micros: 500_000,
            committed_final_micros: 1_250_000,
            provisional_micros: 750_000,
            released_history_micros: 125_000,
            concurrency_ceiling: 8,
            booked_slots: 2,
            starts_ceiling: 20,
            booked_starts: 5,
        };
        let openai_pool = ReservedPoolSnapshot {
            pool_id: "reserved-openai-api".into(),
            provider: "openai".into(),
            status: "ready".into(),
            generation: 4,
            allowed_models: vec!["gpt-5.6-codex".into()],
            day_key: "2026-08-10".into(),
            epoch_start: "2026-08-10T12:00:00.000Z".into(),
            authorized_micros: 20_000_000,
            unbooked_available_micros: 8_000_000,
            booking_remaining_micros: 6_000_000,
            active_holds_micros: 250_000,
            committed_final_micros: 3_000_000,
            provisional_micros: 1_000_000,
            released_history_micros: 1_750_000,
            concurrency_ceiling: 6,
            booked_slots: 1,
            starts_ceiling: 16,
            booked_starts: 3,
        };
        let burn = [
            (&anthropic_pool, 1_786_362_600_000_u64, 4_500_000_u64),
            (&anthropic_pool, 1_786_363_200_000_u64, 4_000_000_u64),
            (&openai_pool, 1_786_362_600_000_u64, 6_500_000_u64),
            (&openai_pool, 1_786_363_200_000_u64, 6_000_000_u64),
        ]
        .into_iter()
        .map(
            |(pool, bucket_start_ms, booking_remaining_micros)| ReservedBurnBucket {
                pool_id: pool.pool_id.clone(),
                day_key: pool.day_key.clone(),
                bucket_start: "2026-08-10T12:00:00.000Z".into(),
                bucket_start_ms,
                unbooked_available_micros: pool.unbooked_available_micros,
                booking_remaining_micros,
                active_holds_micros: pool.active_holds_micros,
                committed_final_micros: pool.committed_final_micros,
                provisional_micros: pool.provisional_micros,
                released_history_micros: pool.released_history_micros,
            },
        )
        .collect();
        ReservedCapacitySnapshot {
            schema: "throttle.reserved-capacity.v1".into(),
            projection_version: 1,
            generation: 3,
            generated_at: "2026-08-10T12:00:00.100Z".into(),
            source_updated_at: "2026-08-10T12:00:00.000Z".into(),
            stale_ms: 100,
            event_cursor: 8,
            events_truncated: false,
            burn_bucket_secs: 300,
            pools: vec![anthropic_pool, openai_pool],
            bookings: vec![ReservedBookingSnapshot {
                booking_id: "booking-0000000001-with-a-long-suffix".into(),
                pool_id: "reserved-anthropic-api".into(),
                provider: "anthropic".into(),
                model: "claude-sonnet-4-5-with-a-long-priced-alias".into(),
                day_key: "2026-08-10".into(),
                epoch_start: "2026-08-10T12:00:00.000Z".into(),
                end_at: "2026-08-10T12:05:00.000Z".into(),
                state: "ACTIVE".into(),
                remaining_micros: 4_000_000,
                active_dispatch_holds_micros: 500_000,
                committed_final_micros: 1_250_000,
                provisional_consumed_micros: 750_000,
                concurrency_slots: 2,
                active_dispatches: 1,
                conditions: vec!["ACCOUNTING_PROVISIONAL".into()],
                ..Default::default()
            }],
            burn,
            alerts: vec![ReservedCapacityAlert {
                code: "accounting_provisional".into(),
                booking_id: Some("booking-0000000001-with-a-long-suffix".into()),
                message: "provider usage remains provisional".into(),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn compact_reserved_contract(text: &str) -> bool {
        [
            "RESERVED",
            "COMPACT",
            "BEST EFFORT / NO SLA",
            "source age",
            "POOL 1/2",
            "POOL 2/2",
            "authorized $10",
            "authorized $20",
            "authoritative final",
            "provisional",
        ]
        .into_iter()
        .all(|required| text.contains(required))
            && (text.contains("BOOKING") || text.contains("rows hidden; enlarge terminal"))
            && (text.contains("BURN latest") || text.contains("rows hidden; enlarge terminal"))
    }

    #[test]
    fn truncate_short_passthrough() {
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcde", 5), "abcde");
    }

    #[test]
    fn truncate_long_adds_ellipsis() {
        assert_eq!(truncate("abcdef", 5), "abcd…");
        assert_eq!(truncate("héllo world", 6), "héllo…");
    }

    #[test]
    fn truncate_zero_width() {
        assert_eq!(truncate("abc", 0), "…");
    }

    #[test]
    fn cockpit_shows_whole_pool_fairness_and_hides_retired_priority_metadata() {
        let mut snapshot = FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".into(),
            version: 1,
            snapshot_id: "rv-3-obs-9".into(),
            generated_ms: 1_000,
            ..Default::default()
        };
        for name in ["claude", "codex", "kimi", "deepseek"] {
            // Claude's status starts as an older daemon's document that still
            // carries the retired `priority_accounts` key.
            let retired: &[&str] = if name == "claude" {
                &["claude/reserve"]
            } else {
                &[]
            };
            let mut pool = FleetPoolSnapshot {
                pool: name.into(),
                status: serde_json::from_value(serde_json::json!({ "priority_accounts": retired }))
                    .unwrap(),
                ..Default::default()
            };
            pool.status.pool = name.into();
            pool.status.version = "0.7.0".into();
            pool.status.pressure.queue_depth = if name == "claude" { 3 } else { 1 };
            pool.status.pressure.in_flight = 4;
            pool.status.pressure.max_in_flight = 8;
            if name == "claude" {
                pool.status
                    .accounts
                    .push(crate::monitor::client::AccountStatus {
                        name: "claude/reserve".into(),
                        ..Default::default()
                    });
                pool.status.overflow = Some(Overflow {
                    enabled: true,
                    account: Some("claude/api-overflow".into()),
                    daily_budget_usd: 300.0,
                    spend_today_usd: 8.59,
                    reserved_today_usd: 36.79,
                    ..Default::default()
                });
            }
            pool.sessions.pool = name.into();
            pool.throughput_1h.pool = name.into();
            snapshot.pools.insert(name.into(), pool);
        }
        let mut app = App::new_for_test();
        app.apply(Fetched::FleetSnapshot(Box::new(snapshot)), 1_000);
        let mut terminal = Terminal::new(TestBackend::new(140, 35)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        // Red observed 2026-08-23 before moving this pin (operator-approved
        // capacity cockpit): `assertion failed: text.contains("WHOLE-POOL
        // FAIRNESS")` — the market panel was retitled.
        assert!(text.contains("POOL PRESSURE · queue / in-flight"));
        assert!(text.contains("CAPACITY"));
        assert!(text.contains("one fair queue"));
        assert!(text.contains("round-robin by flow"));
        assert!(text.contains("workload labels do not rank, reserve, or reroute capacity"));
        assert!(text.contains("Claude"));
        assert!(text.contains("Codex"));
        assert!(text.contains("Kimi"));
        assert!(text.contains("DeepSeek"));
        assert!(text.contains("$8.59 settled"));
        assert!(text.contains("$36.79 held"));
        assert!(text.contains("$45.38/$300 committed"));
        assert!(text.contains("Unknown"));
        assert!(!text.contains("RECONCILER"));
        assert!(!text.contains("GOAL DIFF"));
        assert!(!text.contains("OBSERVE-ONLY / WOULD AUTHORIZE"));
        assert!(!text.contains("shadow divergences"));
        assert!(!text.contains("WHOLE-POOL FAIRNESS"));
        assert!(!text.contains("LIVE PARKED-SLOT ORDER"));
        assert!(!text.contains("PRIORITY: 1 AutoSwarm"));
        assert!(!text.contains("acct reserve"));
        assert!(!text.contains("AutoSwarm"));
        assert!(!text.contains("PrioritySessions"));
    }

    #[test]
    fn sessions_show_fair_pool_and_ignore_legacy_priority_fields() {
        let mut snapshot = FleetMonitorSnapshot {
            schema: "throttle.fleet.v1".into(),
            version: 1,
            generated_ms: 1_000,
            ..Default::default()
        };
        let mut pool = FleetPoolSnapshot {
            pool: "claude".into(),
            ..Default::default()
        };
        pool.status.pool = "claude".into();
        pool.sessions.pool = "claude".into();
        pool.sessions.sessions = vec![
            WireSession {
                key: "cc-session/overridden".into(),
                tok_per_min: 42.0,
                ..Default::default()
            },
            WireSession {
                key: "cc-session/automatic".into(),
                tok_per_min: 21.0,
                ..Default::default()
            },
        ];
        // Deprecated fields deliberately carry old priority labels. The
        // current UI must not render or act on them.
        pool.sessions
            .tiers
            .insert("cc-session/overridden".into(), "AutoSwarm".into());
        pool.sessions
            .slot_overrides
            .insert("cc-session/overridden".into(), "background".into());
        snapshot.pools.insert("claude".into(), pool);
        snapshot.pools.insert(
            "codex".into(),
            FleetPoolSnapshot {
                pool: "codex".into(),
                ..Default::default()
            },
        );

        let mut app = App::new_for_test();
        app.apply(Fetched::FleetSnapshot(Box::new(snapshot)), 1_000);
        app.handle_key('2');
        let mut terminal = Terminal::new(TestBackend::new(160, 25)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("one fair queue per eligible provider pool"));
        assert!(!text.contains("slot override"));
        assert!(!text.contains("background"));
        assert!(!text.contains("service tier"));
        assert!(!text.contains("AutoSwarm"));
    }

    #[test]
    fn strip_carries_the_capacity_token_in_both_states_on_every_tab() {
        // LOW state: codex 0/1 free with a saturated 7d binding window.
        let mut snapshot = fleet_snapshot("cap-strip");
        {
            let codex = snapshot.pools.get_mut("codex").unwrap();
            codex.status.effective_free = 0;
            codex
                .status
                .accounts
                .push(crate::monitor::client::AccountStatus {
                    name: "codex/a0".into(),
                    rate_limit: Some(crate::monitor::client::RateLimit {
                        utilization_5h: Some(0.75),
                        utilization_7d: Some(1.0),
                        reset_7d: Some(crate::monitor::util::now_ms_pub() / 1000 + 3_600),
                        updated_ms: crate::monitor::util::now_ms_pub(),
                        ..Default::default()
                    }),
                    ..Default::default()
                });
        }
        let mut app = App::new_for_test();
        app.apply(Fetched::FleetSnapshot(Box::new(snapshot)), 1_000);
        let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("▼ LOW: codex (7d 100%)"), "{text}");

        // The token follows the operator to every tab, not just the cockpit.
        app.handle_key('5'); // Events tab
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("▼ LOW: codex (7d 100%)"));
        assert!(!text.contains("capacity ok"));

        // No pool LOW → the dim `capacity ok` word (a word, never color-only,
        // and never silently absent while fleet evidence exists).
        let mut app = App::new_for_test();
        app.apply(
            Fetched::FleetSnapshot(Box::new(fleet_snapshot("cap-strip-ok"))),
            1_000,
        );
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("capacity ok"));
        assert!(!text.contains("▼ LOW:"));
    }

    #[test]
    fn incompatible_daemon_renders_upgrade_required_without_fallback() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::IncompatibleDaemon {
                status: Some(404),
                message: "snapshot endpoint missing".into(),
            },
            1_000,
        );
        let mut terminal = Terminal::new(TestBackend::new(100, 20)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("UPGRADE REQUIRED"));
        assert!(text.contains("will not reconstruct"));
    }

    #[test]
    fn incompatible_successor_keeps_last_good_dashboard_instead_of_full_screen_failure() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::FleetSnapshot(Box::new(fleet_snapshot("generation-7"))),
            1_000,
        );
        app.apply(
            Fetched::IncompatibleDaemon {
                status: Some(200),
                message: "projection version 2 is unsupported".into(),
            },
            1_100,
        );

        let mut terminal = Terminal::new(TestBackend::new(180, 30)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        // Red observed 2026-08-23 before moving this pin: `assertion failed:
        // text.contains("WHOLE-POOL FAIRNESS")` — retitled, and the strip now
        // carries the capacity token.
        assert!(text.contains("POOL PRESSURE · queue / in-flight"));
        assert!(text.contains("FLEET SCHEMA INCOMPATIBLE"));
        assert!(text.contains("capacity ok"));
        assert!(!text.contains("shadow lagging"));
        assert!(!text.contains("gen generation-7"));
        assert!(!text.contains("reconciler observe-only"));
        assert!(
            !text.contains("UPGRADE REQUIRED"),
            "full-screen incompatibility is reserved for the no-last-good case"
        );
    }

    #[test]
    fn fleet_transport_and_last_good_capacity_render_as_independent_axes() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::FleetSnapshot(Box::new(fleet_snapshot("generation-7"))),
            1_000,
        );

        let mut terminal = Terminal::new(TestBackend::new(180, 30)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let current_text = buffer_text(&terminal);
        // Red observed 2026-08-23 before moving this pin: `assertion failed:
        // current_text.contains("shadow faulted")` — the strip now carries the
        // live capacity token instead.
        assert!(current_text.contains("capacity ok"));
        assert!(!current_text.contains("shadow faulted"));
        assert!(!current_text.contains("gen generation-7"));
        assert!(!current_text.contains("reconciler observe-only"));
        assert!(!current_text.contains("FLEET FEED LOST"));

        app.apply(
            Fetched::Error {
                endpoint: crate::monitor::client::Endpoint::FleetSnapshot,
                connect: true,
            },
            2_000,
        );
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let disconnected_text = buffer_text(&terminal);
        assert!(disconnected_text.contains("FLEET FEED LOST"));
        assert!(disconnected_text.contains("LAST-GOOD RETAINED"));
        assert!(
            disconnected_text.contains("capacity ok"),
            "a client disconnect must preserve the last-good daemon-owned capacity verdict"
        );
    }

    #[test]
    fn reserved_dashboard_survives_incompatible_fleet_and_separates_burn_authority() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::IncompatibleDaemon {
                status: Some(404),
                message: "fleet snapshot unavailable".into(),
            },
            1_000,
        );
        let snapshot = ReservedCapacitySnapshot {
            schema: "throttle.reserved-capacity.v1".into(),
            projection_version: 1,
            generation: 3,
            generated_at: "2026-08-10T12:00:00.100Z".into(),
            source_updated_at: "2026-08-10T12:00:00.000Z".into(),
            burn_bucket_secs: 300,
            pools: vec![ReservedPoolSnapshot {
                pool_id: "reserved-anthropic-api".into(),
                provider: "anthropic".into(),
                status: "ready".into(),
                generation: 2,
                allowed_models: vec!["claude-sonnet-4-5".into()],
                day_key: "2026-08-10".into(),
                epoch_start: "2026-08-10T12:00:00.000Z".into(),
                authorized_micros: 10_000_000,
                unbooked_available_micros: 2_000_000,
                booking_remaining_micros: 4_000_000,
                committed_final_micros: 1_250_000,
                provisional_micros: 750_000,
                concurrency_ceiling: 8,
                booked_slots: 2,
                starts_ceiling: 20,
                booked_starts: 5,
                ..Default::default()
            }],
            bookings: vec![ReservedBookingSnapshot {
                booking_id: "booking-0000000001".into(),
                pool_id: "reserved-anthropic-api".into(),
                provider: "anthropic".into(),
                model: "claude-sonnet-4-5".into(),
                day_key: "2026-08-10".into(),
                epoch_start: "2026-08-10T12:00:00.000Z".into(),
                end_at: "2026-08-10T12:05:00.000Z".into(),
                state: "ACTIVE".into(),
                remaining_micros: 4_000_000,
                committed_final_micros: 1_250_000,
                provisional_consumed_micros: 750_000,
                concurrency_slots: 2,
                active_dispatches: 1,
                conditions: vec!["ACCOUNTING_PROVISIONAL".into()],
                ..Default::default()
            }],
            burn: vec![ReservedBurnBucket {
                pool_id: "reserved-anthropic-api".into(),
                day_key: "2026-08-10".into(),
                bucket_start: "2026-08-10T12:00:00.000Z".into(),
                bucket_start_ms: 1_786_363_200_000,
                unbooked_available_micros: 2_000_000,
                booking_remaining_micros: 4_000_000,
                active_holds_micros: 500_000,
                committed_final_micros: 1_250_000,
                provisional_micros: 750_000,
                released_history_micros: 125_000,
            }],
            alerts: vec![ReservedCapacityAlert {
                code: "accounting_provisional".into(),
                booking_id: Some("booking-0000000001".into()),
                message: "provider usage remains provisional".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        app.apply(Fetched::ReservedSnapshot(Box::new(snapshot)), 1_100);
        app.handle_key('7');

        let mut terminal = Terminal::new(TestBackend::new(180, 36)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("RESERVED FEED"));
        assert!(text.contains("independent of Fleet"));
        assert!(text.contains("authoritative final"));
        assert!(text.contains("provisional"));
        assert!(text.contains("$1.25"));
        assert!(text.contains("$0.75"));
        for label in [
            "unbooked available",
            "booking remaining",
            "active dispatch holds",
            "committed final",
            "provisional consumed",
            "released history",
        ] {
            assert!(text.contains(label), "missing separate {label} series");
        }
        assert!(text.contains("six separate series"));
        assert!(text.contains("numerics authoritative"));
        assert!(text.contains("BEST EFFORT / NO SLA"));
        assert!(text.contains("read-only"));
        assert!(!text.contains("UPGRADE REQUIRED"));

        app.apply(
            Fetched::Error {
                endpoint: crate::monitor::client::Endpoint::ReservedSnapshot,
                connect: true,
            },
            2_100,
        );
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("STALE CACHE"));
        assert!(text.contains("snapshot connection lost"));
        assert!(
            text.contains("$1.25"),
            "cached values remain visible and stale"
        );
    }

    #[test]
    fn reserved_dashboard_uses_truthful_compact_layout_at_eighty_by_twenty_four() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::ReservedSnapshot(Box::new(compact_reserved_fixture())),
            1_100,
        );
        app.handle_key('7');

        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);

        assert!(compact_reserved_contract(&text));
        assert!(text.contains("reserved-anthropic-api"));
        assert!(text.contains("reserved-openai-api"));
        assert!(text.contains("$1.25"));
        assert!(text.contains("$0.75"));
        assert!(text.contains("ALERT 1/1"));
        assert!(text.contains("rows hidden; enlarge terminal"));

        // Output-contract sabotage: the detector must go red when a semantic
        // authority label disappears, even though all numeric cells remain.
        let sabotaged = text.replace("authoritative final", "combined usage");
        assert!(!compact_reserved_contract(&sabotaged));
        let sabotaged = text.replace("BEST EFFORT / NO SLA", "GUARANTEED CAPACITY");
        assert!(!compact_reserved_contract(&sabotaged));
        let sabotaged = text.replace("authorized $10", "available $10");
        assert!(!compact_reserved_contract(&sabotaged));
    }

    #[test]
    fn reserved_dashboard_discloses_omitted_detail_on_narrow_terminal() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::ReservedSnapshot(Box::new(compact_reserved_fixture())),
            1_100,
        );
        app.handle_key('7');

        let mut terminal = Terminal::new(TestBackend::new(60, 20)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);

        assert!(text.contains("COMPACT"));
        assert!(text.contains("POOL 1/2"));
        assert!(text.contains("POOL 2/2"));
        assert!(text.contains("BEST EFFORT / NO SLA"));
        assert!(text.contains("authorized $10"));
        assert!(text.contains("authorized $20"));
        assert!(text.contains("authoritative final"));
        assert!(text.contains("provisional"));
        assert!(text.contains("rows hidden; enlarge terminal"));
    }

    #[test]
    fn reserved_dashboard_preserves_large_exact_money_in_wide_layout() {
        let mut snapshot = compact_reserved_fixture();
        snapshot.pools.truncate(1);
        let retained_pool = snapshot.pools[0].pool_id.clone();
        snapshot
            .burn
            .retain(|bucket| bucket.pool_id == retained_pool);
        let exact = u64::MAX;
        let pool = &mut snapshot.pools[0];
        pool.authorized_micros = exact;
        pool.unbooked_available_micros = exact;
        pool.booking_remaining_micros = exact;
        pool.active_holds_micros = exact;
        pool.committed_final_micros = exact;
        pool.provisional_micros = exact;
        pool.released_history_micros = exact;
        let booking = &mut snapshot.bookings[0];
        booking.remaining_micros = exact;
        booking.active_dispatch_holds_micros = exact;
        booking.committed_final_micros = exact;
        booking.provisional_consumed_micros = exact;
        for bucket in &mut snapshot.burn {
            bucket.unbooked_available_micros = exact;
            bucket.booking_remaining_micros = exact;
            bucket.active_holds_micros = exact;
            bucket.committed_final_micros = exact;
            bucket.provisional_micros = exact;
            bucket.released_history_micros = exact;
        }

        let mut app = App::new_for_test();
        app.apply(Fetched::ReservedSnapshot(Box::new(snapshot)), 1_100);
        app.handle_key('7');
        let mut terminal = Terminal::new(TestBackend::new(180, 36)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);

        assert!(text.contains("$18446744073709.551615"));
        assert!(text.contains("BOOKING DETAIL"));
        assert!(text.contains("exact money exceeds table columns"));
        assert!(text.contains("authoritative final"));
        assert!(text.contains("provisional"));
    }

    #[test]
    fn reserved_dashboard_marks_typed_schema_failure_as_stale_cache() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::ReservedSnapshot(Box::new(compact_reserved_fixture())),
            1_100,
        );
        app.apply(
            Fetched::ReservedIncompatible {
                status: Some(200),
                message: "daemon snapshot schema is not throttle.reserved-capacity.v1".into(),
            },
            2_100,
        );
        app.handle_key('7');
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);

        assert!(text.contains("STALE CACHE"));
        assert!(text.contains("incompatible with Reserved monitor"));
        assert!(text.contains("$1.25"), "last-good money remains visible");
    }

    #[test]
    fn reserved_dashboard_distinguishes_empty_collections_from_zero() {
        let mut app = App::new_for_test();
        app.apply(
            Fetched::ReservedSnapshot(Box::new(ReservedCapacitySnapshot {
                schema: "throttle.reserved-capacity.v1".into(),
                projection_version: 1,
                generated_at: "2026-08-10T12:00:00.100Z".into(),
                source_updated_at: "2026-08-10T12:00:00.000Z".into(),
                ..Default::default()
            })),
            1_000,
        );
        app.handle_key('7');
        let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("No reserved pools are configured"));
        assert!(text.contains("No capacity bookings"));
        assert!(text.contains("history is missing, not $0"));
    }
}
