//! Shared, read-mostly tmux topology surface (plan
//! `docs/plans/workspace-session-registry-native-resume.md` §7.3).
//!
//! Three consumers, one bounded shell-out discipline:
//!
//! - the monitor's socket-dir pane enumeration, moved verbatim from
//!   `monitor::enrich` (behavior unchanged);
//! - session-registry self-observation ([`observe_self`]) for the
//!   launcher/hook ingress; and
//! - best-effort pane-option projection ([`set_pane_options`]).
//!
//! Every tmux invocation passes data-only `Command` args (no shell, no
//! interpolation), is bounded by a hard 500 ms timeout, and treats tmux
//! output as untrusted input: parsing is strict and refuses any deviation.
//! This module is deliberately feature-ungated — the monitor consumes it
//! without `sqlite`, the daemon ingress consumes it without `monitor` — so
//! nothing here may depend on optional features or reach the control plane.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Hard timeout for each external `tmux` invocation.
const TMUX_CMD_TIMEOUT: Duration = Duration::from_millis(500);

/// Per-field ceiling on tmux-reported coordinates; tmux output beyond this is
/// hostile or corrupt, never legitimate topology.
const MAX_FIELD_LEN: usize = 256;

/// Pane user options are projections, so their values are capped small.
const MAX_OPTION_VALUE_LEN: usize = 128;
const MAX_OPTION_NAME_LEN: usize = 64;

/// Pane-option names projected by the session registry (plan §7.3). Values
/// are repairable projections: deleting or editing them never alters the
/// durable registry, and the native session id is never projected.
pub const PANE_OPT_SESSION_ULID: &str = "@throttle_session_ulid";
pub const PANE_OPT_RESUME_REF: &str = "@throttle_resume_ref";
pub const PANE_OPT_HARNESS: &str = "@throttle_harness";
pub const PANE_OPT_WORKSPACE: &str = "@throttle_workspace";
pub const PANE_OPT_TERMINAL_BINDING: &str = "@throttle_terminal_binding";
/// The native subscription pool a `sessions start --claude --pool <pool>`
/// launch attached Claude Code to (`muse-code` or `zai`). Absent for an
/// ordinary launch, which uses the harness's own pool.
pub const PANE_OPT_POOL: &str = "@throttle_pool";

/// One monitor-facing pane row: `(session_name, pane_current_path)`. The
/// tuple shape is the moved `monitor::enrich` contract; richer coordinates
/// live in [`SelfPane`].
pub type PanePathRow = (String, String);

/// Typed failure for every tmux shell-out and parse in this module.
#[derive(Debug)]
pub enum TmuxError {
    /// `$TMUX` / `$TMUX_PANE` absent or empty: the caller is not inside tmux.
    NotInTmux,
    /// `$TMUX` or `$TMUX_PANE` present but not in the documented shape.
    MalformedEnv(String),
    /// The tmux binary could not be spawned.
    Spawn(std::io::Error),
    /// The invocation exceeded the hard 500 ms budget and was killed.
    Timeout,
    /// tmux exited unsuccessfully (dead socket, unknown pane, ...).
    Failed { code: Option<i32> },
    /// tmux produced output the strict parser refuses.
    MalformedOutput(String),
    /// A pane-option name or value failed the safe-charset validation; the
    /// refusal happens before any invocation.
    InvalidOption(String),
}

impl std::fmt::Display for TmuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotInTmux => write!(f, "not inside tmux ($TMUX/$TMUX_PANE empty)"),
            Self::MalformedEnv(msg) => write!(f, "malformed tmux environment: {msg}"),
            Self::Spawn(e) => write!(f, "tmux spawn failed: {e}"),
            Self::Timeout => write!(f, "tmux invocation exceeded its 500 ms budget"),
            Self::Failed { code } => match code {
                Some(c) => write!(f, "tmux exited with status {c}"),
                None => write!(f, "tmux terminated without an exit status"),
            },
            Self::MalformedOutput(msg) => write!(f, "malformed tmux output: {msg}"),
            Self::InvalidOption(msg) => write!(f, "refused pane option: {msg}"),
        }
    }
}

impl std::error::Error for TmuxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(e) => Some(e),
            _ => None,
        }
    }
}

/// The exact tmux coordinates of the calling process's own pane (plan §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfPane {
    pub socket_path: String,
    pub socket_name: String,
    pub server_pid: u32,
    /// `"<socket_name>:<server_pid>"` — one tmux server lifetime. A restarted
    /// server on the same socket mints a new generation.
    pub server_generation: String,
    /// tmux session id, `"$N"`.
    pub session_id: String,
    pub session_name: String,
    /// tmux window id, `"@N"`.
    pub window_id: String,
    pub window_index: u32,
    /// tmux pane id, `"%N"`.
    pub pane_id: String,
    pub pane_index: u32,
    pub pane_tty: Option<String>,
    pub pane_pid: Option<u32>,
}

/// The one server-generation spelling every consumer (store rows, drain
/// reconciliation, `SelfPane`) shares.
pub fn server_generation(socket_name: &str, server_pid: u32) -> String {
    format!("{socket_name}:{server_pid}")
}

/// Injectable bounded runner: `(socket_path, args) -> stdout`. Production
/// uses [`run_tmux`]; tests inject canned outputs so no tmux server is ever
/// required.
pub type TmuxRunner<'a> = dyn FnMut(&Path, &[&str]) -> Result<String, TmuxError> + 'a;

/// Observe the calling process's own pane from its inherited `$TMUX` /
/// `$TMUX_PANE` values: parse the environment strictly, then issue ONE
/// bounded `tmux -S <socket_path> display-message -p -t <pane>` carrying a
/// tab-separated format over all coordinates. Everything is data — the pane
/// Currently exercised by tests and reserved for launcher-side exact
/// self-observation; the production daemon derives coordinates from wire
/// hints and its bounded enumeration instead (DEF-558 wiring).
/// id and format string travel as `Command` args, never through a shell.
pub fn observe_self(env_tmux: &str, env_tmux_pane: &str) -> Result<SelfPane, TmuxError> {
    observe_self_with(env_tmux, env_tmux_pane, &mut run_tmux)
}

/// [`observe_self`] with an injected runner (tests; no live server).
pub fn observe_self_with(
    env_tmux: &str,
    env_tmux_pane: &str,
    runner: &mut TmuxRunner<'_>,
) -> Result<SelfPane, TmuxError> {
    let env = parse_tmux_env(env_tmux)?;
    let pane = parse_pane_ref(env_tmux_pane)?;
    let out = runner(
        Path::new(&env.socket_path),
        &["display-message", "-p", "-t", pane, SELF_PANE_FORMAT],
    )?;
    parse_self_pane_line(&out, pane, &env)
}

/// Session name deliberately LAST: it is the only free-text field, so
/// `splitn` keeps any interior separator inside it while the seven
/// structured fields stay strictly positional.
const SELF_PANE_FORMAT: &str = "#{session_id}\t#{window_id}\t#{window_index}\t#{pane_id}\t\
                                #{pane_index}\t#{pane_tty}\t#{pane_pid}\t#{session_name}";

struct TmuxEnv {
    socket_path: String,
    socket_name: String,
    server_pid: u32,
}

/// Strictly parse `$TMUX`: `"<socket_path>,<server_pid>,<session_idx>"`.
/// The path is split off with `rsplitn` so a comma inside the socket path
/// cannot shift the numeric fields; it must be absolute because it is handed
/// straight to `tmux -S`.
fn parse_tmux_env(env_tmux: &str) -> Result<TmuxEnv, TmuxError> {
    if env_tmux.is_empty() {
        return Err(TmuxError::NotInTmux);
    }
    let mut rev = env_tmux.rsplitn(3, ',');
    let (idx, pid, path) = match (rev.next(), rev.next(), rev.next()) {
        (Some(idx), Some(pid), Some(path)) => (idx, pid, path),
        _ => {
            return Err(TmuxError::MalformedEnv(
                "$TMUX is not <socket_path>,<server_pid>,<session_idx>".to_string(),
            ))
        }
    };
    if path.is_empty() || !path.starts_with('/') || path.len() > MAX_FIELD_LEN {
        return Err(TmuxError::MalformedEnv(
            "$TMUX socket path is not a bounded absolute path".to_string(),
        ));
    }
    if idx.is_empty() || !idx.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TmuxError::MalformedEnv(
            "$TMUX session index is not numeric".to_string(),
        ));
    }
    let server_pid: u32 = pid
        .parse()
        .map_err(|_| TmuxError::MalformedEnv("$TMUX server pid is not a u32".to_string()))?;
    if server_pid == 0 {
        return Err(TmuxError::MalformedEnv(
            "$TMUX server pid is zero".to_string(),
        ));
    }
    let socket_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| TmuxError::MalformedEnv("$TMUX socket path has no basename".to_string()))?
        .to_string();
    Ok(TmuxEnv {
        socket_path: path.to_string(),
        socket_name,
        server_pid,
    })
}

/// `$TMUX_PANE` must be `%N` — anything else is refused before any shell-out.
fn parse_pane_ref(env_tmux_pane: &str) -> Result<&str, TmuxError> {
    if env_tmux_pane.is_empty() {
        return Err(TmuxError::NotInTmux);
    }
    let digits = env_tmux_pane.strip_prefix('%').unwrap_or("");
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TmuxError::MalformedEnv(format!(
            "$TMUX_PANE {env_tmux_pane:?} is not %N"
        )));
    }
    Ok(env_tmux_pane)
}

fn prefixed_id(field: &str, prefix: char, what: &str) -> Result<String, TmuxError> {
    let digits = field.strip_prefix(prefix).unwrap_or("");
    if digits.is_empty()
        || field.len() > MAX_FIELD_LEN
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(TmuxError::MalformedOutput(format!(
            "{what} {field:?} is not {prefix}N"
        )));
    }
    Ok(field.to_string())
}

fn parse_index(field: &str, what: &str) -> Result<u32, TmuxError> {
    field
        .parse()
        .map_err(|_| TmuxError::MalformedOutput(format!("{what} {field:?} is not a u32")))
}

/// Strict parse of the single `display-message -p` line produced by
/// [`SELF_PANE_FORMAT`]. Exactly one line, exactly eight fields, every
/// structured field in its pinned shape, and the reported pane id must equal
/// the pane the query targeted.
fn parse_self_pane_line(
    out: &str,
    expected_pane: &str,
    env: &TmuxEnv,
) -> Result<SelfPane, TmuxError> {
    let line = out.strip_suffix('\n').unwrap_or(out);
    if line.contains('\n') {
        return Err(TmuxError::MalformedOutput(
            "display-message emitted more than one line".to_string(),
        ));
    }
    let fields: Vec<&str> = line.splitn(8, '\t').collect();
    let [session_id, window_id, window_index, pane_id, pane_index, pane_tty, pane_pid, session_name] =
        fields[..]
    else {
        return Err(TmuxError::MalformedOutput(format!(
            "expected 8 tab-separated fields, got {}",
            fields.len()
        )));
    };
    let session_id = prefixed_id(session_id, '$', "session id")?;
    let window_id = prefixed_id(window_id, '@', "window id")?;
    let window_index = parse_index(window_index, "window index")?;
    let pane_id = prefixed_id(pane_id, '%', "pane id")?;
    if pane_id != expected_pane {
        return Err(TmuxError::MalformedOutput(format!(
            "queried pane {expected_pane} but tmux answered for {pane_id}"
        )));
    }
    let pane_index = parse_index(pane_index, "pane index")?;
    let pane_tty = match pane_tty {
        "" => None,
        tty if tty.len() <= MAX_FIELD_LEN && !tty.chars().any(char::is_control) => {
            Some(tty.to_string())
        }
        _ => {
            return Err(TmuxError::MalformedOutput(
                "pane tty is unbounded or contains control characters".to_string(),
            ))
        }
    };
    let pane_pid = match pane_pid {
        "" => None,
        pid => Some(parse_index(pid, "pane pid")?),
    };
    if session_name.is_empty()
        || session_name.len() > MAX_FIELD_LEN
        || session_name.chars().any(char::is_control)
    {
        return Err(TmuxError::MalformedOutput(
            "session name is empty, unbounded, or contains control characters".to_string(),
        ));
    }
    Ok(SelfPane {
        socket_path: env.socket_path.clone(),
        socket_name: env.socket_name.clone(),
        server_pid: env.server_pid,
        server_generation: server_generation(&env.socket_name, env.server_pid),
        session_id,
        session_name: session_name.to_string(),
        window_id,
        window_index,
        pane_id,
        pane_index,
        pane_tty,
        pane_pid,
    })
}

/// Both generations relevant to one STORED pane hint: the generation the
/// hint's `$TMUX` value recorded, and the generation of whichever server is
/// answering on that socket path RIGHT NOW. tmux reuses `%N` pane ids across
/// server restarts on the same socket, so a pane's existence proves nothing
/// about the recorded attachment unless these two generations are equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaneGenerationProbe {
    pub socket_name: String,
    /// `"<socket_name>:<pid>"` parsed from the stored `$TMUX` value.
    pub hinted_generation: String,
    /// `"<socket_name>:<pid>"` of the live server that answered the probe.
    pub live_generation: String,
    /// The answering pane id — verified equal to the queried pane.
    pub pane_id: String,
}

/// `#{pid}` is the SERVER pid — the generation discriminant — and the echoed
/// pane id guards against tmux resolving `-t` to a different pane.
const PANE_GENERATION_FORMAT: &str = "#{pid}\t#{pane_id}";

/// Probe a stored `$TMUX` / `$TMUX_PANE` hint against the server that is
/// live on its socket now: strict env parse, then ONE bounded
/// `tmux -S <socket_path> display-message -p -t <pane>` carrying
/// [`PANE_GENERATION_FORMAT`]. Errors mean INCONCLUSIVE (malformed hint,
/// dead socket, absent pane, timeout) — callers deciding a duplicate-live
/// refusal must fail open on them, and must compare the two generations
/// before treating a successful answer as the recorded attachment.
pub fn probe_hinted_pane(
    env_tmux: &str,
    env_tmux_pane: &str,
) -> Result<PaneGenerationProbe, TmuxError> {
    probe_hinted_pane_with(env_tmux, env_tmux_pane, &mut run_tmux)
}

/// [`probe_hinted_pane`] with an injected runner (tests; no live server).
pub fn probe_hinted_pane_with(
    env_tmux: &str,
    env_tmux_pane: &str,
    runner: &mut TmuxRunner<'_>,
) -> Result<PaneGenerationProbe, TmuxError> {
    let env = parse_tmux_env(env_tmux)?;
    let pane = parse_pane_ref(env_tmux_pane)?;
    let out = runner(
        Path::new(&env.socket_path),
        &["display-message", "-p", "-t", pane, PANE_GENERATION_FORMAT],
    )?;
    let line = out.strip_suffix('\n').unwrap_or(&out);
    if line.contains('\n') {
        return Err(TmuxError::MalformedOutput(
            "display-message emitted more than one line".to_string(),
        ));
    }
    let fields: Vec<&str> = line.splitn(2, '\t').collect();
    let [server_pid, pane_id] = fields[..] else {
        return Err(TmuxError::MalformedOutput(format!(
            "expected 2 tab-separated fields, got {}",
            fields.len()
        )));
    };
    let live_pid: u32 = parse_index(server_pid, "server pid")?;
    if live_pid == 0 {
        return Err(TmuxError::MalformedOutput("server pid is zero".to_string()));
    }
    let pane_id = prefixed_id(pane_id, '%', "pane id")?;
    if pane_id != pane {
        return Err(TmuxError::MalformedOutput(format!(
            "queried pane {pane} but tmux answered for {pane_id}"
        )));
    }
    Ok(PaneGenerationProbe {
        hinted_generation: server_generation(&env.socket_name, env.server_pid),
        live_generation: server_generation(&env.socket_name, live_pid),
        socket_name: env.socket_name,
        pane_id,
    })
}

/// Project registry state onto pane user options, one bounded
/// `tmux -S <socket> set-option -p -t <pane> <name> <value>` per pair.
///
/// Best-effort by contract: pane options are repairable projections, so
/// CALLERS MUST NEVER FAIL on an `Err` from this function — log and move on.
/// Every name and value is validated against the safe charset
/// (`[a-zA-Z0-9._:@/-]`, value ≤ 128 bytes, `@`-prefixed name) BEFORE any
/// invocation, so an invalid pair refuses the whole batch with nothing
/// applied; after validation every pair is attempted even when an earlier
/// invocation fails, and the first invocation error is returned at the end.
pub fn set_pane_options(
    socket_path: &str,
    pane_id: &str,
    opts: &[(&str, &str)],
) -> Result<(), TmuxError> {
    set_pane_options_with(socket_path, pane_id, opts, &mut run_tmux)
}

/// [`set_pane_options`] with an injected runner (tests; no live server).
pub fn set_pane_options_with(
    socket_path: &str,
    pane_id: &str,
    opts: &[(&str, &str)],
    runner: &mut TmuxRunner<'_>,
) -> Result<(), TmuxError> {
    let pane = parse_pane_ref(pane_id)?;
    for (name, value) in opts {
        validate_option_name(name)?;
        validate_option_value(name, value)?;
    }
    let mut first_err = None;
    for (name, value) in opts {
        if let Err(e) = runner(
            Path::new(socket_path),
            &["set-option", "-p", "-t", pane, name, value],
        ) {
            first_err.get_or_insert(e);
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn is_safe_option_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
}

/// Option names are `@`-prefixed pane user options in the safe charset.
fn validate_option_name(name: &str) -> Result<(), TmuxError> {
    if !name.starts_with('@')
        || name.len() < 2
        || name.len() > MAX_OPTION_NAME_LEN
        || !name.bytes().all(is_safe_option_byte)
    {
        return Err(TmuxError::InvalidOption(format!(
            "name {name:?} is not a bounded @-prefixed option in [a-zA-Z0-9._:@/-]"
        )));
    }
    Ok(())
}

fn validate_option_value(name: &str, value: &str) -> Result<(), TmuxError> {
    if value.is_empty()
        || value.len() > MAX_OPTION_VALUE_LEN
        || !value.bytes().all(is_safe_option_byte)
    {
        return Err(TmuxError::InvalidOption(format!(
            "value for {name} is empty, over {MAX_OPTION_VALUE_LEN} bytes, \
             or outside [a-zA-Z0-9._:@/-]"
        )));
    }
    Ok(())
}

/// Bounded synchronous tmux invocation: spawn with data-only args, poll to
/// the 500 ms deadline, kill on overrun, read stdout only after a successful
/// exit. stderr is discarded — tmux diagnostics are not machine input.
///
/// `LC_ALL=C.UTF-8` is pinned on the child because the `\t` field separators
/// in every `-F` format here are control characters: measured on tmux 3.4, a
/// client running under a non-UTF-8 locale (`LANG` unset — e.g. a daemon
/// started from a minimal environment) has tmux substitute `_` for the tab,
/// so every strict parse refuses and probes read as inconclusive. On a host
/// without `C.UTF-8` the substitution simply persists and the callers keep
/// their honest inconclusive/fail-open handling — never a false parse.
fn run_tmux(socket: &Path, args: &[&str]) -> Result<String, TmuxError> {
    use std::process::Stdio;
    let mut child = throttle_base::ordinary_child_command("tmux")
        .env("LC_ALL", "C.UTF-8")
        .arg("-S")
        .arg(socket)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(TmuxError::Spawn)?;
    let deadline = Instant::now() + TMUX_CMD_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(TmuxError::Failed {
                        code: status.code(),
                    });
                }
                let mut out = String::new();
                if let Some(mut stdout) = child.stdout.take() {
                    let _ = stdout.read_to_string(&mut out);
                }
                return Ok(out);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(TmuxError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TmuxError::Spawn(e));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Monitor pane enumeration, moved verbatim from `monitor::enrich`. Behavior
// is unchanged: silent best-effort, tuple rows, 500 ms per-socket budget.
// ---------------------------------------------------------------------------

/// Enumerate live tmux sockets under /tmp/tmux-<uid>/ and list panes on each.
pub fn enumerate_tmux_panes() -> Vec<PanePathRow> {
    let mut panes = Vec::new();
    let Some(dir) = tmux_socket_dir() else {
        return panes;
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return panes; // no tmux dir at all — fine
    };
    for entry in entries.flatten() {
        let sock = entry.path();
        // Sockets only; skip regular files that may live there.
        if !entry.file_type().map(is_socket_file_type).unwrap_or(false) {
            continue;
        }
        if let Some(out) = run_tmux_list_panes(&sock) {
            for line in out.lines() {
                let mut parts = line.splitn(2, '\t');
                let session = parts.next().unwrap_or("").trim();
                let path = parts.next().unwrap_or("").trim();
                if !session.is_empty() {
                    panes.push((session.to_string(), path.to_string()));
                }
            }
        }
    }
    panes
}

/// The per-uid tmux socket directory, `/tmp/tmux-<uid>` (uid of the home
/// directory's owner, matching what the monitor has always keyed on).
pub fn tmux_socket_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let home = dirs::home_dir()?;
        let uid = fs::metadata(&home).ok()?.uid();
        Some(PathBuf::from(format!("/tmp/tmux-{uid}")))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// `tmux -S <sock> list-panes -a -F "#{session_name}\t#{pane_current_path}"`
/// with a hard 500ms timeout. Dead sockets and errors return None silently.
pub fn run_tmux_list_panes(sock: &Path) -> Option<String> {
    run_tmux(
        sock,
        &[
            "list-panes",
            "-a",
            "-F",
            "#{session_name}\t#{pane_current_path}",
        ],
    )
    .ok()
}

/// Lowercase with '-' and '_' collapsed to one character, for fuzzy matching
/// of tmux session names (which often use '_') against worktree dirs ('-').
pub fn normalize_name(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '-' | '_' => '-',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// Match a worktree segment against cached tmux panes: the pane's current path
/// ends with the worktree (last component, -/_ normalized), or the session
/// name equals the worktree (-/_ normalized). Returns the session name.
pub fn match_tmux_session(panes: &[PanePathRow], worktree: &str) -> Option<String> {
    let want = normalize_name(worktree);
    if want.is_empty() {
        return None;
    }
    for (session, path) in panes {
        if normalize_name(session) == want {
            return Some(session.clone());
        }
        let last = path.rsplit('/').next().unwrap_or("");
        if normalize_name(last) == want {
            return Some(session.clone());
        }
    }
    None
}

#[cfg(unix)]
fn is_socket_file_type(t: std::fs::FileType) -> bool {
    std::os::unix::fs::FileTypeExt::is_socket(&t)
}

#[cfg(not(unix))]
fn is_socket_file_type(_t: std::fs::FileType) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_TMUX: &str = "/tmp/tmux-1000/throttle-dev,41213,3";
    const GOOD_LINE: &str = "$3\t@7\t2\t%11\t0\t/dev/pts/4\t52001\tthrottle_wave4\n";

    #[test]
    fn tmux_env_parses_the_documented_shape() {
        let env = parse_tmux_env(GOOD_TMUX).expect("parse");
        assert_eq!(env.socket_path, "/tmp/tmux-1000/throttle-dev");
        assert_eq!(env.socket_name, "throttle-dev");
        assert_eq!(env.server_pid, 41213);
    }

    #[test]
    fn tmux_env_socket_path_may_contain_commas() {
        // rsplitn keeps the numeric fields positional from the right.
        let env = parse_tmux_env("/tmp/tmux-1000/odd,name,99,0").expect("parse");
        assert_eq!(env.socket_path, "/tmp/tmux-1000/odd,name");
        assert_eq!(env.socket_name, "odd,name");
        assert_eq!(env.server_pid, 99);
    }

    #[test]
    fn tmux_env_malformed_shapes_are_refused() {
        assert!(matches!(parse_tmux_env(""), Err(TmuxError::NotInTmux)));
        for bad in [
            "/tmp/tmux-1000/default",         // no fields
            "/tmp/tmux-1000/default,41213",   // missing session index
            "/tmp/tmux-1000/default,pid,3",   // non-numeric pid
            "/tmp/tmux-1000/default,0,3",     // zero pid
            "/tmp/tmux-1000/default,41213,x", // non-numeric index
            "relative/socket,41213,3",        // relative socket path
            ",41213,3",                       // empty path
        ] {
            assert!(
                matches!(parse_tmux_env(bad), Err(TmuxError::MalformedEnv(_))),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn pane_ref_shape_is_enforced() {
        assert_eq!(parse_pane_ref("%0").expect("ok"), "%0");
        assert_eq!(parse_pane_ref("%11").expect("ok"), "%11");
        assert!(matches!(parse_pane_ref(""), Err(TmuxError::NotInTmux)));
        for bad in ["11", "%", "%1a", "%-1", "%99999999999"] {
            assert!(
                matches!(parse_pane_ref(bad), Err(TmuxError::MalformedEnv(_))),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn generation_string_is_socket_name_colon_pid() {
        assert_eq!(
            server_generation("throttle-dev", 41213),
            "throttle-dev:41213"
        );
    }

    #[test]
    fn observe_self_parses_a_full_display_line() {
        let mut calls = Vec::new();
        let mut runner = |socket: &Path, args: &[&str]| {
            calls.push((
                socket.to_path_buf(),
                args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            ));
            Ok(GOOD_LINE.to_string())
        };
        let pane = observe_self_with(GOOD_TMUX, "%11", &mut runner).expect("observe");
        assert_eq!(
            pane,
            SelfPane {
                socket_path: "/tmp/tmux-1000/throttle-dev".to_string(),
                socket_name: "throttle-dev".to_string(),
                server_pid: 41213,
                server_generation: "throttle-dev:41213".to_string(),
                session_id: "$3".to_string(),
                session_name: "throttle_wave4".to_string(),
                window_id: "@7".to_string(),
                window_index: 2,
                pane_id: "%11".to_string(),
                pane_index: 0,
                pane_tty: Some("/dev/pts/4".to_string()),
                pane_pid: Some(52001),
            }
        );
        // Exactly ONE bounded invocation, addressed to the inherited socket
        // and pane, everything as data args.
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, Path::new("/tmp/tmux-1000/throttle-dev"));
        assert_eq!(
            calls[0].1,
            vec!["display-message", "-p", "-t", "%11", SELF_PANE_FORMAT]
        );
    }

    #[test]
    fn observe_self_optional_tty_and_pid_may_be_empty() {
        let mut runner = |_: &Path, _: &[&str]| Ok("$0\t@0\t0\t%2\t1\t\t\tmain\n".to_string());
        let pane = observe_self_with(GOOD_TMUX, "%2", &mut runner).expect("observe");
        assert_eq!(pane.pane_tty, None);
        assert_eq!(pane.pane_pid, None);
        assert_eq!(pane.session_name, "main");
    }

    #[test]
    fn observe_self_refuses_malformed_display_output() {
        for (bad, why) in [
            ("$3\t@7\t2\t%11\t0\t/dev/pts/4\t52001", "seven fields"),
            ("$3\t@7\t2\t%12\t0\t\t\tname\n", "answered for another pane"),
            ("x3\t@7\t2\t%11\t0\t\t\tname\n", "session id not $N"),
            ("$3\tw7\t2\t%11\t0\t\t\tname\n", "window id not @N"),
            ("$3\t@7\tx\t%11\t0\t\t\tname\n", "non-numeric window index"),
            ("$3\t@7\t2\t%11\t0\t\tpid\tname\n", "non-numeric pane pid"),
            ("$3\t@7\t2\t%11\t0\t\t\t\n", "empty session name"),
            ("$3\t@7\t2\t%11\t0\t\t\ta\tb\n", "tab inside session name"),
            ("$3\t@7\t2\t%11\t0\t\t\tname\nextra\n", "second line"),
        ] {
            let mut runner = |_: &Path, _: &[&str]| Ok(bad.to_string());
            assert!(
                matches!(
                    observe_self_with(GOOD_TMUX, "%11", &mut runner),
                    Err(TmuxError::MalformedOutput(_))
                ),
                "accepted {why}"
            );
        }
    }

    #[test]
    fn observe_self_propagates_runner_failures() {
        let mut runner = |_: &Path, _: &[&str]| Err(TmuxError::Timeout);
        assert!(matches!(
            observe_self_with(GOOD_TMUX, "%11", &mut runner),
            Err(TmuxError::Timeout)
        ));
    }

    #[test]
    fn hinted_pane_probe_reports_both_generations_from_one_invocation() {
        let mut calls = Vec::new();
        let mut runner = |socket: &Path, args: &[&str]| {
            calls.push((
                socket.to_path_buf(),
                args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            ));
            // A RESTARTED server answers: same socket, different pid.
            Ok("52999\t%11\n".to_string())
        };
        let probe = probe_hinted_pane_with(GOOD_TMUX, "%11", &mut runner).expect("probe");
        assert_eq!(
            probe,
            PaneGenerationProbe {
                socket_name: "throttle-dev".to_string(),
                hinted_generation: "throttle-dev:41213".to_string(),
                live_generation: "throttle-dev:52999".to_string(),
                pane_id: "%11".to_string(),
            }
        );
        // Exactly ONE bounded invocation, addressed to the hinted socket and
        // pane, everything as data args.
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, Path::new("/tmp/tmux-1000/throttle-dev"));
        assert_eq!(
            calls[0].1,
            vec!["display-message", "-p", "-t", "%11", PANE_GENERATION_FORMAT]
        );
    }

    #[test]
    fn hinted_pane_probe_refuses_malformed_answers() {
        for (bad, why) in [
            ("52999", "one field"),
            ("52999\t%12\n", "answered for another pane"),
            ("pid\t%11\n", "non-numeric server pid"),
            ("0\t%11\n", "zero server pid"),
            ("52999\t11\n", "pane id not %N"),
            ("52999\t%11\nextra\n", "second line"),
        ] {
            let mut runner = |_: &Path, _: &[&str]| Ok(bad.to_string());
            assert!(
                matches!(
                    probe_hinted_pane_with(GOOD_TMUX, "%11", &mut runner),
                    Err(TmuxError::MalformedOutput(_))
                ),
                "accepted {why}"
            );
        }
    }

    #[test]
    fn hinted_pane_probe_refuses_bad_hints_before_any_invocation() {
        for (env, pane) in [
            ("relative/socket,41213,3", "%11"),  // unparseable environment
            ("/tmp/tmux-1000/dev,pid,3", "%11"), // generation unknowable
            (GOOD_TMUX, "eleven"),               // pane ref not %N
        ] {
            let mut invoked = 0u32;
            let mut runner = |_: &Path, _: &[&str]| {
                invoked += 1;
                Ok("52999\t%11\n".to_string())
            };
            assert!(
                matches!(
                    probe_hinted_pane_with(env, pane, &mut runner),
                    Err(TmuxError::MalformedEnv(_))
                ),
                "accepted ({env:?}, {pane:?})"
            );
            assert_eq!(
                invoked, 0,
                "invoked tmux for refused hint ({env:?}, {pane:?})"
            );
        }
    }

    #[test]
    fn hinted_pane_probe_propagates_runner_failures() {
        // A dead socket surfaces as Failed/Spawn from the runner; the probe
        // passes it through untouched so callers can treat it as
        // inconclusive.
        let mut runner = |_: &Path, _: &[&str]| Err(TmuxError::Failed { code: Some(1) });
        assert!(matches!(
            probe_hinted_pane_with(GOOD_TMUX, "%11", &mut runner),
            Err(TmuxError::Failed { code: Some(1) })
        ));
    }

    #[test]
    fn set_pane_options_projects_one_invocation_per_pair() {
        let mut calls = Vec::new();
        let mut runner = |socket: &Path, args: &[&str]| {
            calls.push((
                socket.to_path_buf(),
                args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            ));
            Ok(String::new())
        };
        set_pane_options_with(
            "/tmp/tmux-1000/throttle-dev",
            "%11",
            &[
                (PANE_OPT_SESSION_ULID, "01arz3ndektsv4rrffq69g5fav"),
                (PANE_OPT_HARNESS, "claude"),
            ],
            &mut runner,
        )
        .expect("projection");
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].1,
            vec![
                "set-option",
                "-p",
                "-t",
                "%11",
                PANE_OPT_SESSION_ULID,
                "01arz3ndektsv4rrffq69g5fav"
            ]
        );
        assert_eq!(
            calls[1].1,
            vec!["set-option", "-p", "-t", "%11", PANE_OPT_HARNESS, "claude"]
        );
    }

    #[test]
    fn set_pane_options_refuses_unsafe_input_before_any_invocation() {
        let cases: &[&[(&str, &str)]] = &[
            &[("@ok", "has space")],
            &[("@ok", "semi;colon")],
            &[("@ok", "")],
            &[("@ok", "dollar$")],
            &[("no_at_prefix", "value")],
            &[("@", "value")],
            &[(PANE_OPT_HARNESS, "claude"), ("@ok", "bad\tvalue")],
        ];
        for opts in cases {
            let mut invoked = 0u32;
            let mut runner = |_: &Path, _: &[&str]| {
                invoked += 1;
                Ok(String::new())
            };
            let out = set_pane_options_with("/tmp/sock", "%1", opts, &mut runner);
            assert!(
                matches!(out, Err(TmuxError::InvalidOption(_))),
                "accepted {opts:?}"
            );
            assert_eq!(invoked, 0, "invoked tmux for refused batch {opts:?}");
        }
        let long = "x".repeat(MAX_OPTION_VALUE_LEN + 1);
        let mut runner = |_: &Path, _: &[&str]| Ok(String::new());
        assert!(matches!(
            set_pane_options_with("/tmp/sock", "%1", &[("@ok", &long)], &mut runner),
            Err(TmuxError::InvalidOption(_))
        ));
    }

    #[test]
    fn set_pane_options_attempts_every_pair_and_returns_first_error() {
        let mut invoked = 0u32;
        let mut runner = |_: &Path, _: &[&str]| {
            invoked += 1;
            if invoked == 1 {
                Err(TmuxError::Failed { code: Some(1) })
            } else {
                Ok(String::new())
            }
        };
        let out = set_pane_options_with(
            "/tmp/sock",
            "%1",
            &[("@a", "one"), ("@b", "two")],
            &mut runner,
        );
        assert!(matches!(out, Err(TmuxError::Failed { code: Some(1) })));
        assert_eq!(invoked, 2, "later pairs must still be attempted");
    }

    #[test]
    fn moved_matcher_behavior_is_unchanged() {
        // Mirror of the monitor's dash/underscore contract so this coverage
        // survives builds without the `monitor` feature.
        let panes = vec![
            (
                "throttle_wave_4".to_string(),
                "/home/coder/other".to_string(),
            ),
            (
                "misc".to_string(),
                "/home/coder/wt/some-other-tree".to_string(),
            ),
        ];
        assert_eq!(
            match_tmux_session(&panes, "throttle-wave-4").as_deref(),
            Some("throttle_wave_4")
        );
        assert_eq!(
            match_tmux_session(&panes, "some_other_tree").as_deref(),
            Some("misc")
        );
        assert_eq!(match_tmux_session(&panes, "absent"), None);
        assert_eq!(match_tmux_session(&panes, ""), None);
        assert_eq!(normalize_name("A_b-C"), "a-b-c");
    }
}
