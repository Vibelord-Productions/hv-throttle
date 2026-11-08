use anyhow::Result;
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, SystemTime};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

/// Default basename used when the configured log path has no file component.
const DEFAULT_LOG_NAME: &str = "proxy.log";

/// Hard size bound on the LIVE log file (the daemon's redirected stderr, e.g.
/// `proxy.log`), enforced by [`spawn_live_log_bound`]'s periodic check on top of
/// the daily truncate-on-rotate. Generous — the live fleet wrote ~10 MB/day —
/// so it only fires on a pathological burst (a crash-loop spraying stderr) or
/// on the FIRST daemon start after this fix, where it reclaims the legacy
/// unbounded backlog (178 MB / 17 days observed) without waiting for midnight.
const LIVE_LOG_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// How often the live-log bounding thread re-checks day-roll and size.
const LIVE_LOG_CHECK_SECS: u64 = 60;

/// Initialise logging: structured JSON lines to a daily-rotated file plus a
/// human-readable mirror on stderr.
///
/// The returned [`WorkerGuard`] owns the background writer thread; it must be
/// held for the lifetime of the process, because dropping it flushes and
/// closes the file appender.
pub fn setup(log_file: &Path, level: &str) -> Result<WorkerGuard> {
    // The daily appender needs its directory to already exist.
    let dir = log_file.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;

    let basename = log_file
        .file_name()
        .unwrap_or_else(|| OsStr::new(DEFAULT_LOG_NAME));
    let (writer, guard) =
        tracing_appender::non_blocking(tracing_appender::rolling::daily(dir, basename));

    // Honour RUST_LOG when present, otherwise fall back to the caller's level.
    let env_filter = || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    let file_layer = tracing_subscriber::fmt::layer()
        .json()
        .with_writer(writer)
        .with_filter(env_filter());
    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_filter(env_filter());

    tracing_subscriber::registry()
        .with(file_layer)
        .with(stderr_layer)
        .init();

    // WHY the live file needs bounding at all (v0.6.12). Every tracing event is
    // written TWICE by design: once as JSON to the daily-rotated file
    // (`proxy.log.YYYY-MM-DD`, pruned by `prune_old_logs`) and once
    // human-readable to stderr. A detached daemon's stderr IS `proxy.log`
    // (`prepare_detached_daemon` opens it O_APPEND) — and that copy had no
    // rotation, no truncation, and an explicit exemption in `prune_old_logs`
    // (`name == prefix` is never pruned). Live evidence: 178 MB / 17 days of
    // duplicate lines. The stderr mirror itself must stay: `throttle logs`
    // tails exactly this file for live output. So the fix is
    // truncate-on-rotate of the live file, daemon-side, and only when stderr
    // really is that file (a foreground run's stderr is the terminal, and
    // truncating a file no one is writing would destroy the LAST daemon's
    // diagnostics for nothing).
    #[cfg(unix)]
    if stderr_is_file(log_file) {
        spawn_live_log_bound(log_file.to_owned());
    }

    Ok(guard)
}

/// True when this process's stderr is `log_file` itself (same device + inode) —
/// i.e. we are a detached daemon whose stderr `prepare_detached_daemon`
/// redirected into the live log, so bounding that file bounds OUR OWN output
/// and no one else's.
#[cfg(unix)]
fn stderr_is_file(log_file: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(target) = std::fs::metadata(log_file) else {
        return false;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(libc::STDERR_FILENO, &mut st) } != 0 {
        return false;
    }
    st.st_dev as u64 == target.dev() && st.st_ino as u64 == target.ino()
}

/// Days since the Unix epoch (UTC) — the same day boundary
/// `tracing_appender::rolling::daily` rotates the JSON file on.
fn utc_day(now: SystemTime) -> u64 {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 86_400
}

/// One bounding decision for the live log: truncate it in place when the UTC
/// day rolled since `last_day` (truncate-on-rotate — history lives in the daily
/// JSON files) or when it exceeds [`LIVE_LOG_MAX_BYTES`]. Returns whether it
/// truncated. `last_day` is updated to `today`.
///
/// Truncation is `set_len(0)` on the SAME inode — never rename/recreate: the
/// daemon's redirected stderr fd stays attached to the inode for the process
/// lifetime, so a renamed file would keep growing invisibly while a fresh
/// `proxy.log` stayed empty. Because that fd is opened `O_APPEND`
/// (`prepare_detached_daemon`), every write after a truncate lands at the new
/// EOF — no sparse gap. `throttle logs` keeps tailing the same path; a
/// `--follow` running across the midnight truncate skips back like any
/// copytruncate-style logrotate.
fn bound_live_log(log_file: &Path, last_day: &mut u64, today: u64) -> bool {
    let rolled = today != *last_day;
    *last_day = today;
    let too_big = std::fs::metadata(log_file)
        .map(|m| m.len() > LIVE_LOG_MAX_BYTES)
        .unwrap_or(false);
    if !(rolled || too_big) {
        return false;
    }
    match std::fs::OpenOptions::new().write(true).open(log_file) {
        Ok(f) => f.set_len(0).is_ok(),
        Err(_) => false,
    }
}

/// Spawn the daemon-lifetime thread that keeps the live log bounded: at start
/// (reclaims a legacy over-cap backlog immediately, but leaves a normal-sized
/// file so crash-loop evidence survives restarts), then every
/// [`LIVE_LOG_CHECK_SECS`].
fn spawn_live_log_bound(log_file: std::path::PathBuf) {
    std::thread::spawn(move || {
        // Initialised to today: startup never counts as a day-roll, so only the
        // size cap can truncate an inherited file.
        let mut last_day = utc_day(SystemTime::now());
        loop {
            bound_live_log(&log_file, &mut last_day, utc_day(SystemTime::now()));
            std::thread::sleep(Duration::from_secs(LIVE_LOG_CHECK_SECS));
        }
    });
}

/// Delete daily-rotated log files older than `keep_days` days so they don't
/// accumulate without bound.
///
/// Rotated files are recognised by the current log's basename prefix (e.g.
/// `proxy.log.2020-01-01`). The live log file itself — whose name equals the
/// prefix exactly — is always kept, regardless of age.
pub fn prune_old_logs(log_file: &Path, keep_days: u64) {
    let Some(dir) = log_file.parent() else {
        return;
    };
    let Some(prefix) = log_file.file_name().and_then(OsStr::to_str) else {
        return;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(keep_days * 24 * 3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        // Skip anything that isn't a rotated sibling of the live log, and never
        // touch the live log itself (name == prefix).
        if name == prefix || !name.starts_with(prefix) {
            continue;
        }
        let is_stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .map(|modified| modified < cutoff)
            .unwrap_or(false);
        if is_stale {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::path::PathBuf;

    /// A fresh, empty directory under the system temp dir, made unique by the
    /// current nanosecond clock so parallel test runs never collide.
    fn scratch_dir(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("throttle_log_{tag}_{stamp}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Write `body` to `dir/name`, then stamp its modification time `age_secs`
    /// into the past. Uses the std `File::set_modified` API rather than any
    /// platform FFI, so the age-based branches run identically on every target.
    fn write_aged(dir: &Path, name: &str, body: &[u8], age_secs: u64) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        let when = SystemTime::now() - Duration::from_secs(age_secs);
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(when)
            .unwrap();
        path
    }

    #[test]
    fn prunes_only_stale_rotated_siblings() {
        let dir = scratch_dir("prune");
        let live = dir.join("proxy.log");
        fs::write(&live, b"live").unwrap();

        let stale = write_aged(&dir, "proxy.log.2020-01-01", b"x", 10 * 24 * 3600);
        let fresh = write_aged(&dir, "proxy.log.2024-12-31", b"x", 24 * 3600);
        // Different basename prefix: never a rotation of our log.
        let foreign = write_aged(&dir, "other.log", b"x", 30 * 24 * 3600);

        prune_old_logs(&live, 7);

        assert!(live.exists(), "the live log is exempt from pruning");
        assert!(
            !stale.exists(),
            "a 10-day-old sibling is past the 7-day cutoff"
        );
        assert!(fresh.exists(), "a 1-day-old sibling is within the cutoff");
        assert!(
            foreign.exists(),
            "a non-sibling file is untouched regardless of age"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn live_log_survives_even_when_ancient() {
        let dir = scratch_dir("keep");
        // The current log itself is back-dated well past the cutoff; it must
        // still be kept because its name equals the prefix exactly.
        let live = write_aged(&dir, "proxy.log", b"live", 30 * 24 * 3600);

        prune_old_logs(&live, 1);

        assert!(live.exists(), "name == prefix is never age-pruned");
        fs::remove_dir_all(&dir).ok();
    }

    // -- v0.6.12 live-log bounding (truncate-on-rotate + size cap) -----------

    /// Same day, small file: untouched — the live tail `throttle logs` follows
    /// is not churned outside a rotation.
    #[test]
    fn bound_live_log_leaves_a_small_same_day_file_alone() {
        let dir = scratch_dir("bound_noop");
        let live = dir.join("proxy.log");
        fs::write(&live, b"today's lines").unwrap();

        let mut last_day = 20_000;
        assert!(!bound_live_log(&live, &mut last_day, 20_000));
        assert_eq!(fs::read(&live).unwrap(), b"today's lines");
        assert_eq!(last_day, 20_000);
        fs::remove_dir_all(&dir).ok();
    }

    /// Day roll: truncate-on-rotate. The dated JSON sibling holds the history;
    /// the live file starts the new day empty, exactly like the JSON appender.
    #[test]
    fn bound_live_log_truncates_on_day_roll() {
        let dir = scratch_dir("bound_roll");
        let live = dir.join("proxy.log");
        fs::write(&live, b"yesterday's lines").unwrap();

        let mut last_day = 20_000;
        assert!(bound_live_log(&live, &mut last_day, 20_001));
        assert_eq!(fs::metadata(&live).unwrap().len(), 0, "rotated to empty");
        assert_eq!(last_day, 20_001, "the observed day advances");

        // The SAME day never re-truncates (new lines accumulate all day).
        fs::write(&live, b"new day's lines").unwrap();
        assert!(!bound_live_log(&live, &mut last_day, 20_001));
        assert_eq!(fs::read(&live).unwrap(), b"new day's lines");
        fs::remove_dir_all(&dir).ok();
    }

    /// Size cap: an over-cap file is truncated even mid-day — this is what
    /// reclaims the legacy unbounded backlog on the first post-fix start, and
    /// what bounds a crash-loop burst.
    #[test]
    fn bound_live_log_truncates_an_over_cap_file_within_the_day() {
        let dir = scratch_dir("bound_cap");
        let live = dir.join("proxy.log");
        // Sparse-extend past the cap rather than writing 64 MB in a unit test.
        let f = fs::File::create(&live).unwrap();
        f.set_len(LIVE_LOG_MAX_BYTES + 1).unwrap();
        drop(f);

        let mut last_day = 20_000;
        assert!(bound_live_log(&live, &mut last_day, 20_000));
        assert_eq!(fs::metadata(&live).unwrap().len(), 0);
        fs::remove_dir_all(&dir).ok();
    }

    /// A missing live file (foreground run that never redirected stderr) is a
    /// quiet no-op, not an error or a create.
    #[test]
    fn bound_live_log_is_a_noop_for_a_missing_file() {
        let dir = scratch_dir("bound_missing");
        let live = dir.join("proxy.log");
        let mut last_day = 20_000;
        assert!(!bound_live_log(&live, &mut last_day, 20_001));
        assert!(!live.exists(), "bounding never CREATES the live log");
        fs::remove_dir_all(&dir).ok();
    }

    /// The whole point of `set_len(0)` on the same inode: an already-open
    /// O_APPEND handle (the daemon's redirected stderr) keeps writing to the
    /// SAME file, and its next write lands at the new EOF — the bound is
    /// effective without any writer cooperation.
    #[cfg(unix)]
    #[test]
    fn an_open_append_handle_survives_truncation_and_lands_at_new_eof() {
        use std::io::Write;
        let dir = scratch_dir("bound_append");
        let live = dir.join("proxy.log");
        let mut appender = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&live)
            .unwrap();
        appender.write_all(b"old old old old\n").unwrap();

        let mut last_day = 20_000;
        assert!(bound_live_log(&live, &mut last_day, 20_001));

        appender.write_all(b"fresh\n").unwrap();
        assert_eq!(
            fs::read(&live).unwrap(),
            b"fresh\n",
            "post-truncate writes start at offset 0 — no sparse hole, no stale bytes"
        );
        fs::remove_dir_all(&dir).ok();
    }
}
