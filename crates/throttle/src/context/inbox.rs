//! Durable observation inbox — the outage path of plan
//! `docs/plans/workspace-session-registry-native-resume.md` §7.2.
//!
//! When the daemon's bounded observer endpoint is unavailable, an adapter
//! publishes one private file per observation to
//! `<user context dir>/observation-inbox/` (sibling of `context.sqlite`; the
//! caller passes the directory) and returns success after the bounded local
//! write. The daemon later drains files oldest-first, commits each through
//! the store's idempotent `event_id` path, and deletes only after the commit
//! — the queue is an ingest buffer, never a competing identity authority.
//!
//! Publication is crash-atomic: create-exclusive `.<event_id>.pending` temp
//! (0600, `O_NOFOLLOW`), write, fsync, rename to `<event_id>.json`, fsync the
//! parent directory. A reader therefore never observes a torn final file.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::context::observation::MAX_WIRE_BYTES;
use crate::context::types::validate_event_id;

/// Independent inbox bounds (plan §7.2 rule 5: item count, aggregate bytes,
/// record bytes, and age each bind on their own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxBounds {
    /// 4096 — mirrors the shadow-observation item family
    /// from the retired observation transport: the largest backlog one
    /// outage is allowed to accumulate, cleared in 16 drain ticks at the
    /// 256-per-tick default.
    pub max_items: usize,
    /// 64 MiB — mirrors the shadow-observation aggregate byte permit
    /// from the retired observation transport, and equals
    /// `max_items` × 16 KiB of headroom per record on average.
    pub max_total_bytes: u64,
    /// One record is one wire observation, so the record bound IS the wire
    /// bound ([`MAX_WIRE_BYTES`]).
    pub max_record_bytes: usize,
    /// 7 days in ms — an identity observation older than the clients' own
    /// resume horizons is stale; replaying it could resurrect dead identity,
    /// so age bounds replay rather than letting records queue forever.
    pub max_age_ms: u64,
}

impl Default for InboxBounds {
    fn default() -> Self {
        Self {
            max_items: 4096,
            max_total_bytes: 64 * 1024 * 1024,
            max_record_bytes: MAX_WIRE_BYTES,
            max_age_ms: 7 * 24 * 60 * 60 * 1000,
        }
    }
}

/// Directory name of the durable observation inbox under the per-user
/// context directory (plan §7.2:
/// `<state-dir>/context/<user>/observation-inbox/`).
pub const INBOX_DIRNAME: &str = "observation-inbox";

/// One readdir pass over the inbox: entry count and aggregate bytes, pending
/// temps included (they hold real space). A missing directory is an empty
/// inbox, not an error — nothing was ever published there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InboxUsage {
    pub items: usize,
    pub total_bytes: u64,
}

impl InboxUsage {
    /// Whether this usage is at (or beyond) either capacity bound.
    pub fn saturated(&self, bounds: &InboxBounds) -> bool {
        self.items >= bounds.max_items || self.total_bytes >= bounds.max_total_bytes
    }
}

/// Measure the inbox with one bounded readdir pass. `deposit` uses this for
/// its capacity refusal; `doctor` uses it to surface saturation.
pub fn usage(dir: &Path) -> std::io::Result<InboxUsage> {
    let mut usage = InboxUsage::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(usage),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        usage.items += 1;
        // DirEntry::metadata does not traverse symlinks, so a planted link
        // contributes its own size, never its target's.
        if let Ok(md) = entry.metadata() {
            usage.total_bytes = usage.total_bytes.saturating_add(md.len());
        }
    }
    Ok(usage)
}

/// Typed inbox refusal. Error text never carries record content — event-id
/// validator messages are content-free by construction, and byte counts are
/// sizes, not payload.
#[derive(Debug)]
pub enum InboxError {
    /// The event id fails the ULID shape, so it may not become a filename.
    InvalidEventId(String),
    /// The record exceeds `max_record_bytes`.
    RecordTooLarge {
        len: usize,
        max: usize,
    },
    /// The inbox is at item or byte capacity (plan §7.2 rule 5: reject and
    /// let the caller count the gap durably).
    Saturated,
    /// The inbox directory is unusable: not private, not a directory, or an
    /// entry is not the regular file it must be.
    Custody(String),
    Io(std::io::Error),
}

impl std::fmt::Display for InboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEventId(msg) => write!(f, "inbox event id refused: {msg}"),
            Self::RecordTooLarge { len, max } => {
                write!(
                    f,
                    "inbox record of {len} bytes exceeds the {max}-byte bound"
                )
            }
            Self::Saturated => write!(f, "observation inbox is at capacity"),
            Self::Custody(msg) => write!(f, "observation inbox custody refused: {msg}"),
            Self::Io(e) => write!(f, "observation inbox I/O: {e}"),
        }
    }
}

impl std::error::Error for InboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for InboxError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Outcome of one drain tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DrainReport {
    /// Records committed by `consume` and durably deleted.
    pub consumed: u32,
    /// Records whose `consume` refused; left in place for the next tick.
    pub failed: u32,
    /// Poison records (malformed name, oversize, stale, non-regular) deleted
    /// without consumption — each is an observation gap.
    pub gap_dropped: u32,
    /// Records still eligible after this tick (failed plus beyond
    /// `max_per_tick`). A hint: concurrent activity can move it.
    pub remaining_hint: u32,
}

/// Atomically deposit one observation record as `<event_id>.json`.
///
/// The event id is validated first so the filename is attacker-inert, and
/// folded to lowercase (Crockford base32 is case-insensitive; the store keys
/// lowercase). Re-publishing an event id that already has a final file is
/// idempotent success — the record IS durably queued.
pub fn deposit(
    dir: &Path,
    bounds: &InboxBounds,
    event_id: &str,
    bytes: &[u8],
) -> Result<(), InboxError> {
    validate_event_id(event_id).map_err(InboxError::InvalidEventId)?;
    if bytes.len() > bounds.max_record_bytes {
        return Err(InboxError::RecordTooLarge {
            len: bytes.len(),
            max: bounds.max_record_bytes,
        });
    }
    ensure_private_inbox_dir(dir)?;
    let file_id = event_id.to_ascii_lowercase();
    let final_path = dir.join(format!("{file_id}.json"));
    match std::fs::symlink_metadata(&final_path) {
        Ok(md) if md.is_file() => return Ok(()),
        Ok(_) => {
            return Err(InboxError::Custody(format!(
                "inbox entry {file_id}.json exists and is not a regular file"
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    // Cheap capacity scan: one readdir pass counting entries and bytes.
    // Pending temps count too — they hold real space.
    let current = usage(dir)?;
    if current.items >= bounds.max_items
        || current.total_bytes.saturating_add(bytes.len() as u64) > bounds.max_total_bytes
    {
        return Err(InboxError::Saturated);
    }

    let temp_path = dir.join(format!(".{file_id}.pending"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    // create_new is O_CREAT|O_EXCL: a live concurrent publisher of the same
    // event id surfaces as AlreadyExists and the caller retries; a temp
    // orphaned by a crash is quarantined by `drain` once it exceeds the age
    // bound, so the id is never blocked forever.
    let mut file = options.open(&temp_path)?;
    let written = write_record(&mut file, bytes);
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp_path);
        return Err(e.into());
    }
    if let Err(e) = std::fs::rename(&temp_path, &final_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(e.into());
    }
    fsync_dir(dir)?;
    Ok(())
}

fn write_record(file: &mut std::fs::File, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    file.write_all(bytes)?;
    file.sync_all()
}

/// One drain tick: consume eligible records oldest-first, at most
/// `max_per_tick`, deleting each only after `consume` reports success.
/// Poison entries — malformed names, oversize records, records older than
/// `max_age_ms`, non-regular files, and pending temps past the age bound —
/// are deleted exactly once with the gap counter incremented, so a poison
/// record can never wedge the queue. `now_ms` is injected (clock rule);
/// `consume` receives the event id and the raw record bytes and its error
/// text is deliberately dropped.
pub fn drain(
    dir: &Path,
    bounds: &InboxBounds,
    now_ms: u64,
    max_per_tick: usize,
    mut consume: impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<DrainReport, InboxError> {
    let mut report = DrainReport::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // No directory yet means nothing was ever published.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(e.into()),
    };

    struct Candidate {
        path: PathBuf,
        name: String,
        mtime_ms: u64,
    }
    let mut candidates: Vec<Candidate> = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let Ok(name) = entry.file_name().into_string() else {
            // A non-UTF-8 name was never written by deposit.
            quarantine(dir, &path, &mut report);
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue; // Transient; retry next tick.
        };
        if file_type.is_dir() {
            // Not removable as a record; operator interference, not ours.
            continue;
        }
        if !file_type.is_file() {
            // Symlinks and other non-regular entries are hostile here;
            // remove_file deletes the link itself, never the target.
            quarantine(dir, &path, &mut report);
            continue;
        }
        let Ok(md) = entry.metadata() else {
            continue; // Transient; retry next tick.
        };
        let mtime_ms = mtime_ms(&md);
        let stale = now_ms.saturating_sub(mtime_ms) > bounds.max_age_ms;
        if let Some(rest) = name.strip_prefix('.') {
            // A pending temp is not yet published: skip it while fresh, but a
            // crash-orphaned temp past the age bound would block its event id
            // forever, so it quarantines like any other poison entry.
            if stale && rest.ends_with(".pending") {
                quarantine(dir, &path, &mut report);
            }
            continue;
        }
        let valid_name = name
            .strip_suffix(".json")
            .is_some_and(|stem| validate_event_id(stem).is_ok());
        if !valid_name || stale || md.len() > bounds.max_record_bytes as u64 {
            quarantine(dir, &path, &mut report);
            continue;
        }
        candidates.push(Candidate {
            path,
            name,
            mtime_ms,
        });
    }

    // Oldest first; the name (a ULID) breaks mtime ties deterministically.
    candidates.sort_by(|a, b| (a.mtime_ms, a.name.as_str()).cmp(&(b.mtime_ms, b.name.as_str())));

    let mut processed = 0usize;
    for cand in &candidates {
        if processed == max_per_tick {
            break;
        }
        processed += 1;
        let Some(event_id) = cand.name.strip_suffix(".json") else {
            continue; // Unreachable: candidates carry validated names.
        };
        let bytes = match read_record(&cand.path, bounds.max_record_bytes) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                // Grew past the bound between scan and read.
                quarantine(dir, &cand.path, &mut report);
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                continue; // A concurrent drain already consumed it.
            }
            Err(_) => {
                report.failed = report.failed.saturating_add(1);
                report.remaining_hint = report.remaining_hint.saturating_add(1);
                continue;
            }
        };
        match consume(event_id, &bytes) {
            Ok(()) => {
                // The commit happened; a failed delete only means one
                // harmless idempotent redelivery next tick.
                if std::fs::remove_file(&cand.path).is_ok() {
                    let _ = fsync_dir(dir);
                } else {
                    report.remaining_hint = report.remaining_hint.saturating_add(1);
                }
                report.consumed = report.consumed.saturating_add(1);
            }
            Err(_) => {
                report.failed = report.failed.saturating_add(1);
                report.remaining_hint = report.remaining_hint.saturating_add(1);
            }
        }
    }
    let tail = candidates.len().saturating_sub(processed);
    report.remaining_hint = report
        .remaining_hint
        .saturating_add(u32::try_from(tail).unwrap_or(u32::MAX));
    Ok(report)
}

/// Delete a poison entry; the gap is counted only when the delete actually
/// happened, so a temporarily undeletable entry is retried, never
/// double-counted.
fn quarantine(dir: &Path, path: &Path, report: &mut DrainReport) {
    if std::fs::remove_file(path).is_ok() {
        report.gap_dropped = report.gap_dropped.saturating_add(1);
        let _ = fsync_dir(dir);
    }
}

/// Bounded no-follow read of one record. `Ok(None)` means the file exceeded
/// `max` at read time.
fn read_record(path: &Path, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    let mut bytes = Vec::new();
    // One byte of headroom converts "at the bound" vs "past it" into a
    // length check without trusting the pre-open stat.
    file.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn mtime_ms(md: &std::fs::Metadata) -> u64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Create the inbox directory 0700 and verify it stayed private — the same
/// refusal discipline as the store directory (`store.rs`
/// `ensure_private_dir`, private to that module): a pre-existing loose mode
/// refuses rather than silently tightening.
fn ensure_private_inbox_dir(dir: &Path) -> Result<(), InboxError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
        let md = std::fs::metadata(dir)?;
        if !md.is_dir() {
            return Err(InboxError::Custody(format!(
                "{} exists and is not a directory",
                dir.display()
            )));
        }
        let mode = md.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(InboxError::Custody(format!(
                "inbox directory {} mode {:o} grants group/other access; require 0700",
                dir.display(),
                mode & 0o777
            )));
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    Ok(())
}

/// Make a rename or delete durable by syncing the directory that names it.
fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    // Valid 26-char Crockford ULIDs for inbox event ids.
    const EVT_1: &str = "01arz3ndektsv4rrffq69g5fa0";
    const EVT_2: &str = "01arz3ndektsv4rrffq69g5fa1";
    const EVT_3: &str = "01arz3ndektsv4rrffq69g5fa2";

    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir()
            .join(format!(
                "throttle_context_inbox_{tag}_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ))
            .join("observation-inbox")
    }

    fn cleanup(dir: &Path) {
        if let Some(parent) = dir.parent() {
            std::fs::remove_dir_all(parent).ok();
        }
    }

    fn set_mtime(path: &Path, ms: u64) {
        let t = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(ms);
        let f = std::fs::File::options()
            .append(true)
            .open(path)
            .expect("open for mtime");
        f.set_modified(t).expect("set mtime");
    }

    fn final_path(dir: &Path, event_id: &str) -> PathBuf {
        dir.join(format!("{event_id}.json"))
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A drain consumer that records every delivery and always succeeds.
    fn collecting<'a>(
        seen: &'a mut Vec<(String, Vec<u8>)>,
    ) -> impl FnMut(&str, &[u8]) -> Result<(), String> + 'a {
        |id, bytes| {
            seen.push((id.to_string(), bytes.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn deposit_then_drain_round_trips_oldest_first() {
        let dir = test_dir("roundtrip");
        let bounds = InboxBounds::default();
        deposit(&dir, &bounds, EVT_2, b"record-two").expect("publish 2");
        deposit(&dir, &bounds, EVT_1, b"record-one").expect("publish 1");
        // EVT_2 was published first but EVT_1 gets the older mtime: order
        // must follow mtime, not publication call order or name order.
        set_mtime(&final_path(&dir, EVT_1), 1_000);
        set_mtime(&final_path(&dir, EVT_2), 2_000);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dmode = std::fs::metadata(&dir)
                .expect("dir md")
                .permissions()
                .mode();
            assert_eq!(dmode & 0o777, 0o700);
            let fmode = std::fs::metadata(final_path(&dir, EVT_1))
                .expect("file md")
                .permissions()
                .mode();
            assert_eq!(fmode & 0o777, 0o600);
        }

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, 10_000, 256, collecting(&mut seen)).expect("drain");
        assert_eq!(
            report,
            DrainReport {
                consumed: 2,
                failed: 0,
                gap_dropped: 0,
                remaining_hint: 0
            }
        );
        assert_eq!(
            seen,
            vec![
                (EVT_1.to_string(), b"record-one".to_vec()),
                (EVT_2.to_string(), b"record-two".to_vec()),
            ]
        );
        assert!(entries(&dir).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn duplicate_deposit_is_idempotent_including_case_folds() {
        let dir = test_dir("dup");
        let bounds = InboxBounds::default();
        deposit(&dir, &bounds, EVT_1, b"first").expect("publish");
        deposit(&dir, &bounds, EVT_1, b"second-delivery").expect("duplicate");
        // Crockford is case-insensitive: the uppercase spelling is the same
        // event and must not create a second file.
        deposit(&dir, &bounds, &EVT_1.to_uppercase(), b"third").expect("case dup");
        assert_eq!(entries(&dir), vec![format!("{EVT_1}.json")]);

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, 10_000, 256, collecting(&mut seen)).expect("drain");
        assert_eq!(report.consumed, 1);
        // The first durable record wins; later duplicates never overwrite.
        assert_eq!(seen, vec![(EVT_1.to_string(), b"first".to_vec())]);
        cleanup(&dir);
    }

    #[test]
    fn deposit_refuses_bad_ids_and_oversize_records() {
        let dir = test_dir("refuse");
        let bounds = InboxBounds::default();
        for bad in [
            "",
            "evt-1",
            "../../etc/passwd",
            "8zzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            assert!(
                matches!(
                    deposit(&dir, &bounds, bad, b"x"),
                    Err(InboxError::InvalidEventId(_))
                ),
                "accepted event id {bad:?}"
            );
        }
        let fat = vec![0u8; bounds.max_record_bytes + 1];
        assert!(matches!(
            deposit(&dir, &bounds, EVT_1, &fat),
            Err(InboxError::RecordTooLarge { .. })
        ));
        // Refusals happen before any write: nothing was created.
        assert!(!dir.exists() || entries(&dir).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn saturation_refuses_at_max_items_but_duplicates_still_succeed() {
        let dir = test_dir("sat_items");
        let bounds = InboxBounds {
            max_items: 2,
            ..InboxBounds::default()
        };
        deposit(&dir, &bounds, EVT_1, b"one").expect("publish 1");
        deposit(&dir, &bounds, EVT_2, b"two").expect("publish 2");
        assert!(matches!(
            deposit(&dir, &bounds, EVT_3, b"three"),
            Err(InboxError::Saturated)
        ));
        // The saturated record was refused, not partially written.
        assert_eq!(entries(&dir).len(), 2);
        // A duplicate of a queued record is already durable: still Ok.
        deposit(&dir, &bounds, EVT_1, b"one-again").expect("duplicate at capacity");
        cleanup(&dir);
    }

    #[test]
    fn saturation_refuses_at_max_total_bytes() {
        let dir = test_dir("sat_bytes");
        let bounds = InboxBounds {
            max_total_bytes: 10,
            ..InboxBounds::default()
        };
        deposit(&dir, &bounds, EVT_1, b"123456").expect("publish 1");
        assert!(matches!(
            deposit(&dir, &bounds, EVT_2, b"123456"),
            Err(InboxError::Saturated)
        ));
        // A record that still fits is accepted.
        deposit(&dir, &bounds, EVT_3, b"1234").expect("publish 3");
        cleanup(&dir);
    }

    #[test]
    fn poison_records_drop_exactly_once_with_gap_counted() {
        let dir = test_dir("poison");
        let bounds = InboxBounds::default();
        deposit(&dir, &bounds, EVT_1, b"good").expect("publish good");
        // Bad name: not a ULID stem.
        std::fs::write(dir.join("not-a-ulid.json"), b"junk").expect("plant bad name");
        // Bad name: no .json suffix.
        std::fs::write(dir.join(format!("{EVT_3}.txt")), b"junk").expect("plant bad suffix");
        // Oversize: valid name, bytes past the record bound.
        std::fs::write(
            dir.join(format!("{EVT_2}.json")),
            vec![0u8; bounds.max_record_bytes + 1],
        )
        .expect("plant oversize");

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, 10_000, 256, collecting(&mut seen)).expect("drain");
        assert_eq!(report.consumed, 1);
        assert_eq!(report.gap_dropped, 3);
        assert_eq!(report.failed, 0);
        assert_eq!(seen.len(), 1, "poison records never reach consume");
        assert!(entries(&dir).is_empty());

        // Exactly once: a second tick finds nothing to drop.
        let report = drain(&dir, &bounds, 10_000, 256, |_, _| Ok(())).expect("drain 2");
        assert_eq!(report, DrainReport::default());
        cleanup(&dir);
    }

    #[test]
    fn stale_records_and_stale_pendings_drop_while_fresh_pendings_survive() {
        let dir = test_dir("stale");
        let bounds = InboxBounds::default();
        deposit(&dir, &bounds, EVT_1, b"old").expect("publish old");
        set_mtime(&final_path(&dir, EVT_1), 1_000);
        deposit(&dir, &bounds, EVT_2, b"fresh").expect("publish fresh");
        let now = 1_000 + bounds.max_age_ms + 1;
        set_mtime(&final_path(&dir, EVT_2), now);
        // A crash-orphaned temp past the age bound, and a live fresh one.
        let stale_pending = dir.join(format!(".{EVT_3}.pending"));
        std::fs::write(&stale_pending, b"orphan").expect("plant stale pending");
        set_mtime(&stale_pending, 1_000);
        let fresh_pending = dir.join(format!(".{EVT_2}.pending"));
        std::fs::write(&fresh_pending, b"in-flight").expect("plant fresh pending");
        set_mtime(&fresh_pending, now);

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, now, 256, collecting(&mut seen)).expect("drain");
        assert_eq!(report.consumed, 1);
        assert_eq!(report.gap_dropped, 2, "stale record and stale pending");
        assert_eq!(seen, vec![(EVT_2.to_string(), b"fresh".to_vec())]);
        // The fresh pending is neither consumed, dropped, nor counted as
        // remaining — it is not yet a published record.
        assert_eq!(report.remaining_hint, 0);
        assert_eq!(entries(&dir), vec![format!(".{EVT_2}.pending")]);
        cleanup(&dir);
    }

    #[test]
    fn consume_failure_leaves_the_record_for_the_next_tick() {
        let dir = test_dir("retry");
        let bounds = InboxBounds::default();
        deposit(&dir, &bounds, EVT_1, b"payload").expect("publish");

        let report = drain(&dir, &bounds, 10_000, 256, |_, _| Err("store busy".into()))
            .expect("drain refusing");
        assert_eq!(
            report,
            DrainReport {
                consumed: 0,
                failed: 1,
                gap_dropped: 0,
                remaining_hint: 1
            }
        );
        assert_eq!(entries(&dir), vec![format!("{EVT_1}.json")]);

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, 10_000, 256, collecting(&mut seen)).expect("drain ok");
        assert_eq!(report.consumed, 1);
        assert_eq!(seen, vec![(EVT_1.to_string(), b"payload".to_vec())]);
        assert!(entries(&dir).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn drain_honors_max_per_tick_and_reports_the_remainder() {
        let dir = test_dir("tick");
        let bounds = InboxBounds::default();
        for (i, evt) in [EVT_1, EVT_2, EVT_3].iter().enumerate() {
            deposit(&dir, &bounds, evt, format!("r{i}").as_bytes()).expect("publish");
            set_mtime(&final_path(&dir, evt), 1_000 + i as u64);
        }

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, 10_000, 2, collecting(&mut seen)).expect("tick 1");
        assert_eq!(report.consumed, 2);
        assert_eq!(report.remaining_hint, 1);
        assert_eq!(
            seen.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            vec![EVT_1, EVT_2],
            "the two oldest go first"
        );

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, 10_000, 2, collecting(&mut seen)).expect("tick 2");
        assert_eq!(report.consumed, 1);
        assert_eq!(report.remaining_hint, 0);
        assert_eq!(seen[0].0, EVT_3);
        assert!(entries(&dir).is_empty());
        cleanup(&dir);
    }

    #[test]
    fn drain_of_a_never_created_inbox_is_empty_not_an_error() {
        let dir = test_dir("absent");
        let report = drain(&dir, &InboxBounds::default(), 10_000, 256, |_, _| {
            Err("must not be called".into())
        })
        .expect("drain absent");
        assert_eq!(report, DrainReport::default());
        cleanup(&dir);
    }

    #[test]
    fn default_bounds_carry_the_derived_values() {
        let b = InboxBounds::default();
        assert_eq!(b.max_items, 4096);
        assert_eq!(b.max_total_bytes, 64 * 1024 * 1024);
        assert_eq!(b.max_record_bytes, MAX_WIRE_BYTES);
        assert_eq!(b.max_age_ms, 7 * 24 * 60 * 60 * 1000);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_quarantined_without_following() {
        let dir = test_dir("symlink");
        let bounds = InboxBounds::default();
        deposit(&dir, &bounds, EVT_1, b"real").expect("publish");
        // A link with a valid-looking name pointing at a file that must
        // survive the drain untouched.
        let target = dir.parent().expect("parent").join("target-secret");
        std::fs::write(&target, b"do not consume").expect("write target");
        std::os::unix::fs::symlink(&target, final_path(&dir, EVT_2)).expect("plant symlink");

        let mut seen = Vec::new();
        let report = drain(&dir, &bounds, 10_000, 256, collecting(&mut seen)).expect("drain");
        assert_eq!(report.consumed, 1);
        assert_eq!(report.gap_dropped, 1);
        assert_eq!(seen, vec![(EVT_1.to_string(), b"real".to_vec())]);
        assert!(target.exists(), "the symlink target must survive");
        cleanup(&dir);
    }
}
