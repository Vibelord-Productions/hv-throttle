//! Monitor v2 — the throttle cockpit (docs/monitor-v2.md).
//!
//! Module layout:
//! - [`client`]: typed control-API client + background poller task
//! - [`model`]: application state and every derivation the UI renders
//! - [`util`]: formatting helpers (bars, sparklines, token/rate strings)
//! - [`enrich`]: local-only transcript/tmux enrichment
//! - `ui`: pure rendering — tab dispatch plus one file per tab
//!
//! This file owns the terminal lifecycle and the event loop: raw mode and the
//! alternate screen are entered exactly once, and restored on *every* exit
//! path — clean quit, `?` error propagation (via [`TerminalGuard`]'s `Drop`)
//! and panics (via the panic hook installed before entering raw mode).

pub mod client;
pub mod enrich;
pub mod model;
mod ui;
// Existing std::mem::zeroed and libc::localtime_r calls format local timestamps.
#[allow(unsafe_code)]
pub mod util;

use std::io::stdout;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::{cursor, event, execute, terminal};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

/// Target frame budget: draw at most once per 100ms (≤10fps).
const FRAME: Duration = Duration::from_millis(100);

/// Restores the terminal when dropped so that error paths (`?` inside the
/// loop) cannot leave the user's shell in raw mode on the alternate screen.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        terminal::enable_raw_mode().context("enable raw mode")?;
        // Construct the guard IMMEDIATELY after raw mode succeeds: if
        // entering the alternate screen fails (e.g. stdout write error while
        // stdin is a tty), the `?` drops the guard and raw mode is restored
        // instead of leaking into the user's shell.
        let guard = TerminalGuard;
        execute!(stdout(), terminal::EnterAlternateScreen, cursor::Hide)
            .context("enter alternate screen")?;
        Ok(guard)
    }

    /// Idempotent teardown; shared by `Drop` and the panic hook.
    fn restore() {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(stdout(), terminal::LeaveAlternateScreen, cursor::Show);
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        TerminalGuard::restore();
    }
}

/// Entry point used by `throttle monitor` (cli.rs). `base_url` is the control
/// API base, e.g. `http://127.0.0.1:8484`. `token`, when present, is sent as the
/// `x-api-key` on every control request so the guarded control plane (N1) admits
/// the poller.
pub async fn run_monitor(
    base_url: &str,
    token: Option<String>,
    initial_scope: model::MonitorScope,
    team: Option<String>,
) -> Result<()> {
    // Install the panic hook *before* touching the terminal: if anything in
    // the loop panics, the terminal is restored first so the panic message is
    // actually readable in a sane shell.
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        TerminalGuard::restore();
        original_hook(info);
    }));

    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout())).context("create terminal")?;

    let mut app = model::App::new(base_url);
    app.set_scope(initial_scope);
    app.set_team_filter(team);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let poller = client::spawn_poller(base_url.to_string(), token, tx);

    // Force an immediate first draw.
    let mut last_draw = Instant::now()
        .checked_sub(FRAME)
        .unwrap_or_else(Instant::now);

    let result = (|| -> Result<()> {
        loop {
            // Drain everything the poller produced since the last iteration;
            // all ingestion + derivation lives in App::apply.
            while let Ok(msg) = rx.try_recv() {
                app.apply(msg, crate::state::now_ms_pub());
            }

            if last_draw.elapsed() >= FRAME {
                terminal.draw(|f| ui::draw(f, &app))?;
                last_draw = Instant::now();
            }

            // crossterm 0.27 without the event-stream feature: poll + read.
            // The 100ms timeout doubles as the frame pacing sleep.
            if event::poll(FRAME)? {
                if let event::Event::Key(key) = event::read()? {
                    if !matches!(
                        key.kind,
                        event::KeyEventKind::Press | event::KeyEventKind::Repeat
                    ) {
                        continue;
                    }
                    match app.on_key(key) {
                        model::Action::Quit => return Ok(()),
                        model::Action::ForceRefresh => {
                            poller.config.lock().force_refresh = true;
                        }
                        model::Action::PollerChanged => {
                            let mut cfg = poller.config.lock();
                            cfg.pool = app.pool.clone();
                            cfg.window = app.traffic_window.label();
                            // A pool/window switch should refetch promptly so
                            // the UI doesn't show the previous selection's
                            // data for a full poll interval.
                            cfg.force_refresh = true;
                        }
                        model::Action::None => {}
                    }
                }
            }
        }
    })();

    poller.abort();
    result
    // _guard drops here → terminal restored (also on the ? paths above).
}
