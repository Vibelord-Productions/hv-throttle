//! Terminal formatting helpers: ANSI color, layout chrome, status glyphs, and a
//! small arrow-key select menu.
//!
//! Color is emitted only when stdout is an interactive TTY; piped or redirected
//! output stays plain so logs and captures don't accumulate escape codes.

use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// TTY detection
// ---------------------------------------------------------------------------

/// True when stdout (fd 1) is attached to a terminal. Cached on first call.
fn is_tty() -> bool {
    static TTY: OnceLock<bool> = OnceLock::new();
    *TTY.get_or_init(|| {
        #[cfg(unix)]
        {
            // SAFETY: `isatty` reads only the fd table entry for fd 1.
            unsafe { libc::isatty(1) != 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
    })
}

// ---------------------------------------------------------------------------
// ANSI codes
// ---------------------------------------------------------------------------

/// Wrap `s` in an SGR sequence with the given parameter, or return it unchanged
/// when not writing to a TTY.
fn paint(sgr: &str, s: &str) -> String {
    if is_tty() {
        format!("\x1b[{sgr}m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}

pub fn dim(s: &str) -> String {
    paint("2", s)
}

pub fn green(s: &str) -> String {
    paint("32", s)
}

pub fn yellow(s: &str) -> String {
    paint("33", s)
}

pub fn red(s: &str) -> String {
    paint("31", s)
}

pub fn cyan(s: &str) -> String {
    paint("36", s)
}

pub fn bold_white(s: &str) -> String {
    // Bold the terminal's configured foreground instead of forcing bright
    // white, which washes out on light themes.
    paint("1;39", s)
}

/// 256-colour dark forest green — used for borders and decorative chrome.
pub fn dark_green(s: &str) -> String {
    paint("38;5;28", s)
}

/// Bold bright green — used for account names in the routing diagram.
pub fn green_bold(s: &str) -> String {
    paint("1;32", s)
}

/// Bold forest green — readable on both light and dark terminal backgrounds.
pub fn brand_green(s: &str) -> String {
    paint("1;38;5;28", s)
}

// ---------------------------------------------------------------------------
// Symbols
// ---------------------------------------------------------------------------

pub const CHECK: &str = "✓";
pub const CROSS: &str = "✗";
pub const DOT: &str = "●";
pub const EMPTY: &str = "○";
pub const DASH: &str = "—";
pub const ARROW: &str = "→";
pub const DIAMOND: &str = "◆";

// ---------------------------------------------------------------------------
// Layout helpers
// ---------------------------------------------------------------------------

/// `[y/N]` prompt. Returns true only on an explicit yes; empty input is No.
pub fn confirm(prompt: &str) -> bool {
    use std::io::Write;
    print!("  {} {} [y/N]: ", crate::term::dim("·"), prompt);
    std::io::stdout().flush().ok();
    let mut buf = String::new();
    std::io::stdin().read_line(&mut buf).ok();
    matches!(buf.trim().to_lowercase().as_str(), "y" | "yes")
}

/// A dimmed horizontal rule `width` columns wide.
pub fn rule(width: usize) -> String {
    dim(&"─".repeat(width))
}

/// Print a section header of the form `◆ Accounts  ─────────`, padding the rule
/// so the header occupies a consistent 44-column band.
pub fn section(label: &str) {
    let fill = 44usize.saturating_sub(label.len() + 4);
    println!(
        "  {}  {}  {}",
        bold_white("◆"),
        bold(label),
        dim(&"─".repeat(fill))
    );
}

/// Render a millisecond duration at coarse, human granularity:
///   `< 1m` → `Xs`; `< 1h` → `Xm`; `< 24h` → `Xh` / `Xh Ym`; else `Xd` / `Xd Yh`.
/// Sub-unit remainders are shown only for the hour and day bands.
pub fn fmt_duration_ms(ms: u64) -> String {
    let secs = ms / 1000;
    if secs == 0 {
        return "0s".into();
    }
    let mins = secs / 60;
    if mins == 0 {
        return format!("{secs}s");
    }
    let hours = mins / 60;
    if hours == 0 {
        return format!("{mins}m");
    }
    let days = hours / 24;
    if days == 0 {
        let rem_mins = mins % 60;
        return if rem_mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h {rem_mins}m")
        };
    }
    let rem_hours = hours % 24;
    if rem_hours == 0 {
        format!("{days}d")
    } else {
        format!("{days}d {rem_hours}h")
    }
}

// ---------------------------------------------------------------------------
// Interactive select menu
// ---------------------------------------------------------------------------

/// An item in the interactive select menu.
pub struct SelectItem {
    /// What the user sees (may contain ANSI codes)
    pub label: String,
    /// Value returned on selection
    pub value: String,
}

/// Show an interactive, arrow-key-navigable menu and return the chosen value.
///
/// Controls:
///   ↑ / k      — move up
///   ↓ / j      — move down
///   1–9        — jump to item N
///   Enter      — confirm selection
///   Esc / q    — cancel (returns None)
pub fn select(prompt: &str, items: &[SelectItem], initial: usize) -> Option<String> {
    use crossterm::{
        cursor,
        event::{self, Event, KeyCode, KeyModifiers},
        execute,
        terminal::{self, ClearType},
    };
    use std::io::{stdout, Write};

    if items.is_empty() {
        return None;
    }

    let mut selected = initial.min(items.len() - 1);
    let mut out = stdout();

    // header + blank + one line per item + blank + hint
    let block_lines = (items.len() + 5) as u16;

    // Draw the whole menu block at the cursor's current row.
    let draw = |sel: usize, out: &mut dyn Write| {
        let _ = write!(out, "\r\n  {prompt}\r\n\r\n");
        for (i, item) in items.iter().enumerate() {
            if i == sel {
                let _ = write!(
                    out,
                    "  \x1b[1;32m◆\x1b[0m  \x1b[1m{}\x1b[0m\r\n",
                    item.label
                );
            } else {
                let _ = write!(out, "     {}\r\n", item.label);
            }
        }
        let _ = write!(
            out,
            "\r\n  \x1b[2m↑ ↓  navigate  ·  enter  select  ·  esc  cancel\x1b[0m\r\n",
        );
        let _ = out.flush();
    };

    terminal::enable_raw_mode().ok()?;
    execute!(out, cursor::Hide).ok();

    // Rewind to the top of the block and wipe it, ready for a redraw.
    let clear_block = |out: &mut std::io::Stdout| {
        execute!(
            out,
            cursor::MoveUp(block_lines),
            cursor::MoveToColumn(0),
            terminal::Clear(ClearType::FromCursorDown),
        )
        .ok();
    };

    draw(selected, &mut out);

    let result = loop {
        let Ok(Event::Key(key)) = event::read() else {
            continue;
        };
        clear_block(&mut out);

        match (key.code, key.modifiers) {
            (KeyCode::Char('c'), KeyModifiers::CONTROL)
            | (KeyCode::Esc, _)
            | (KeyCode::Char('q'), _) => break None,
            (KeyCode::Up, _) | (KeyCode::Char('k'), _) => {
                selected = if selected == 0 {
                    items.len() - 1
                } else {
                    selected - 1
                };
                draw(selected, &mut out);
            }
            (KeyCode::Down, _) | (KeyCode::Char('j'), _) => {
                selected = (selected + 1) % items.len();
                draw(selected, &mut out);
            }
            (KeyCode::Char(c), _) if c.is_ascii_digit() => {
                let n = (c as usize) - ('0' as usize);
                if (1..=items.len()).contains(&n) {
                    selected = n - 1;
                }
                draw(selected, &mut out);
            }
            (KeyCode::Enter, _) => {
                // Second wipe (the loop-top clear already ran) scrubs the rows
                // above the menu too, leaving a clean line for any confirmation.
                clear_block(&mut out);
                break Some(items[selected].value.clone());
            }
            _ => draw(selected, &mut out),
        }
    };

    execute!(out, cursor::Show).ok();
    terminal::disable_raw_mode().ok();
    println!();
    result
}

/// Format a large token count compactly: `1.2k`, `34k`, `1.1M`, or the raw count.
pub fn fmt_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 10_000 {
        format!("{}k", n / 1_000)
    } else if n >= 1_000 {
        format!("{:.1}k", n as f64 / 1_000.0)
    } else {
        format!("{n}")
    }
}

#[cfg(test)]
mod tests {
    use super::fmt_duration_ms;

    #[test]
    fn test_fmt_duration_ms() {
        assert_eq!(fmt_duration_ms(0), "0s");
        assert_eq!(fmt_duration_ms(500), "0s");
        assert_eq!(fmt_duration_ms(1_000), "1s");
        assert_eq!(fmt_duration_ms(45_000), "45s");
        assert_eq!(fmt_duration_ms(59_000), "59s");
        assert_eq!(fmt_duration_ms(60_000), "1m");
        assert_eq!(fmt_duration_ms(90_000), "1m"); // 1m 30s → "1m"
        assert_eq!(fmt_duration_ms(30 * 60_000), "30m");
        assert_eq!(fmt_duration_ms(60 * 60_000), "1h");
        assert_eq!(fmt_duration_ms(90 * 60_000), "1h 30m");
        assert_eq!(fmt_duration_ms(5 * 3_600_000), "5h");
        assert_eq!(fmt_duration_ms(5 * 3_600_000 + 30 * 60_000), "5h 30m");
        assert_eq!(fmt_duration_ms(24 * 3_600_000), "1d");
        assert_eq!(fmt_duration_ms(48 * 3_600_000), "2d");
        assert_eq!(fmt_duration_ms(25 * 3_600_000), "1d 1h");
        assert_eq!(fmt_duration_ms(7 * 24 * 3_600_000), "7d");
    }
}
