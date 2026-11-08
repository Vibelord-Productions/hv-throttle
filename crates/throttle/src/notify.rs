//! Desktop and terminal alerting.
//!
//! Two escalating surfaces are used together:
//! - a terminal bell plus an iTerm2 "Growl" OSC-9 sequence, written straight to
//!   the controlling `/dev/tty` so it lands even while stdout/stderr are captured
//!   into a log file (the daemon's usual shape);
//! - on macOS, a real Notification Center banner via `osascript`.

use std::io::Write;

/// One line for the terminal bell + OSC-9 popup: `title` alone, or `title: body`.
fn compose(title: &str, body: &str) -> String {
    let raw = if body.is_empty() {
        title.to_owned()
    } else {
        format!("{title}: {body}")
    };
    // Control bytes would let a caller-supplied string smuggle its own escape
    // sequences into the OSC payload; drop them before we frame the message.
    raw.chars().filter(|c| !c.is_control()).collect()
}

/// Ring the controlling terminal and raise an iTerm2 notification popup.
///
/// The bell (`\x07`) is honoured by essentially every emulator (Terminal.app,
/// iTerm2, Warp, …); Warp additionally turns it into a tab badge. The trailing
/// `\x1b]9;…\x07` OSC-9 sequence is what iTerm2 renders as a native banner.
///
/// Output goes to `/dev/tty` rather than stdout so it survives redirection.
pub fn terminal_notify(title: &str, body: &str) {
    let msg = compose(title, body);
    if let Ok(mut tty) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
        let _ = write!(tty, "\x07\x1b]9;{msg}\x07");
    }
}

/// Alert on every available surface: the terminal (always) plus, on macOS, a
/// Notification Center banner. `sound` names a macOS system alert sound such as
/// "Basso", "Ping", or "Glass"; it is ignored off macOS.
pub fn notify(title: &str, body: &str, sound: &str) {
    terminal_notify(title, body);

    #[cfg(target_os = "macos")]
    {
        // AppleScript string literals are double-quoted, so backslash and quote
        // are the only two bytes we must escape. Rust's `{:?}` is *not* a safe
        // substitute here — it does not neutralise AppleScript's own syntax.
        fn as_literal(s: &str) -> String {
            s.replace('\\', "\\\\").replace('"', "\\\"")
        }
        let script = format!(
            r#"display notification "{}" with title "{}" sound name "{}""#,
            as_literal(body),
            as_literal(title),
            as_literal(sound),
        );
        let mut command = throttle_base::ordinary_child_command("osascript");
        let _ = command.args(["-e", &script]).status();
    }
    #[cfg(not(target_os = "macos"))]
    let _ = sound;
}
