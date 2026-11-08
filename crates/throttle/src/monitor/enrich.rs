//! Local, read-only session enrichment for the monitor.
//!
//! Looks up transcript tails (Claude Code / Codex) and tmux pane locations to
//! decorate session rows with "what is this session doing" context. Everything
//! here is best-effort: missing directories, dead sockets, and malformed JSONL
//! lines are skipped silently. No network access, ever. When the monitor points
//! at a remote throttle (`enabled == false`) every lookup returns the default
//! (empty) enrichment.
//!
//! All filesystem/process work happens inside `lookup`/`refresh_tmux`, which
//! run on the monitor's dedicated enrichment worker thread (see
//! `model::spawn_enrich_worker`) — never on the input/render thread, so a
//! hung mount or a busy tmux server can degrade enrichment but not the UI.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// The pane-enumeration machinery (socket-dir scan, bounded `tmux list-panes`
// runner, worktree matcher) moved to the shared, feature-ungated
// `crate::tmux_topology`; these imports keep this module's behavior and its
// unit tests byte-identical.
use crate::tmux_topology::{enumerate_tmux_panes, match_tmux_session};

/// How much of the transcript tail we read when hunting for the last prompt.
const TAIL_BYTES: u64 = 64 * 1024;
/// Per-key enrichment cache TTL.
const CACHE_TTL: Duration = Duration::from_secs(5);
/// Entries untouched for this long are evicted (see [`Enricher::evict_stale`]).
const CACHE_EVICT: Duration = Duration::from_secs(60);
/// Cap on the cached `last_prompt` text — the detail pane truncates to the
/// viewport anyway, and uncapped prompts would pin pasted megabytes forever.
const MAX_PROMPT_CHARS: usize = 2_048;
/// Minimum interval between tmux socket enumerations.
const TMUX_THROTTLE: Duration = Duration::from_secs(5);
/// Minimum interval between rescans of ~/.claude/projects for unknown sessions.
const INDEX_THROTTLE: Duration = Duration::from_secs(5);

/// What we learned about one session, all fields best-effort.
#[derive(Debug, Clone, Default)]
pub struct Enrichment {
    pub last_prompt: Option<String>,
    pub cwd: Option<String>,
    pub git_branch: Option<String>,
    pub tmux_session: Option<String>,
}

/// Caching enrichment source. Cheap to poll; internally throttled.
pub struct Enricher {
    enabled: bool,
    /// (trace, session_id) -> cached result.
    cache: HashMap<String, (Instant, Enrichment)>,
    /// session_id -> Claude Code transcript path.
    claude_index: HashMap<String, PathBuf>,
    claude_index_at: Option<Instant>,
    /// (session_name, pane_current_path) rows from all live tmux sockets.
    tmux_panes: Vec<(String, String)>,
    tmux_at: Option<Instant>,
}

impl Enricher {
    /// `enabled == false` (remote monitor) makes every lookup return defaults.
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            cache: HashMap::new(),
            claude_index: HashMap::new(),
            claude_index_at: None,
            tmux_panes: Vec::new(),
            tmux_at: None,
        }
    }

    /// Enumerate tmux sockets under /tmp/tmux-<uid>/ and cache the pane list.
    /// Throttled to at most once per `TMUX_THROTTLE`; dead sockets are skipped.
    pub fn refresh_tmux(&mut self) {
        if !self.enabled {
            return;
        }
        if let Some(at) = self.tmux_at {
            if at.elapsed() < TMUX_THROTTLE {
                return;
            }
        }
        self.tmux_at = Some(Instant::now());
        self.tmux_panes = enumerate_tmux_panes();
    }

    /// Cached (5s TTL) enrichment for one session row.
    pub fn lookup(&mut self, trace: &str, session_id: &str) -> Enrichment {
        if !self.enabled {
            return Enrichment::default();
        }
        let key = format!("{trace}\u{1f}{session_id}");
        if let Some((at, cached)) = self.cache.get(&key) {
            if at.elapsed() < CACHE_TTL {
                return cached.clone();
            }
        }
        let mut out = Enrichment::default();

        if !session_id.is_empty() {
            if let Some(path) = self.find_claude_transcript(session_id) {
                if let Some(tail) = read_tail(&path, TAIL_BYTES) {
                    let scan = scan_transcript_tail(&tail);
                    out.last_prompt = scan.last_prompt;
                    out.cwd = scan.cwd;
                    out.git_branch = scan.git_branch;
                }
            }
            if out.cwd.is_none() && out.last_prompt.is_none() {
                if let Some(cwd) = codex_rollout_cwd(session_id) {
                    out.cwd = Some(cwd);
                }
            }
        }
        // Cap the cached prompt so one pasted blob doesn't pin megabytes.
        if let Some(p) = out.last_prompt.as_mut() {
            if p.chars().count() > MAX_PROMPT_CHARS {
                *p = p.chars().take(MAX_PROMPT_CHARS).collect();
            }
        }

        if let Some(worktree) = trace_worktree(trace) {
            self.refresh_tmux();
            out.tmux_session = match_tmux_session(&self.tmux_panes, worktree);
        }

        self.cache.insert(key, (Instant::now(), out.clone()));
        out
    }

    /// Drop cache entries that have not been refreshed for [`CACHE_EVICT`].
    /// Sessions mint new UUIDs constantly; without eviction the map (and the
    /// prompt text it pins) grows for the life of the process.
    pub fn evict_stale(&mut self) {
        self.cache.retain(|_, (at, _)| at.elapsed() < CACHE_EVICT);
    }

    /// session_id -> transcript path via a cached listing of
    /// ~/.claude/projects/<slug>/. Rescans only when the id is unknown and the
    /// last scan is older than `INDEX_THROTTLE`.
    fn find_claude_transcript(&mut self, session_id: &str) -> Option<PathBuf> {
        if let Some(path) = self.claude_index.get(session_id) {
            if path.exists() {
                return Some(path.clone());
            }
        }
        let stale = self
            .claude_index_at
            .map(|at| at.elapsed() >= INDEX_THROTTLE)
            .unwrap_or(true);
        if stale {
            self.claude_index_at = Some(Instant::now());
            self.claude_index = index_claude_transcripts();
        }
        self.claude_index.get(session_id).cloned()
    }
}

/// Claude Code project-dir slug for a working directory: '/' and '.' → '-'.
pub fn slug_for_cwd(cwd: &str) -> String {
    cwd.chars()
        .map(|c| if c == '/' || c == '.' { '-' } else { c })
        .collect()
}

/// Scan ~/.claude/projects/*/<uuid>.jsonl and build session_id -> path.
fn index_claude_transcripts() -> HashMap<String, PathBuf> {
    let mut index = HashMap::new();
    let Some(home) = dirs::home_dir() else {
        return index;
    };
    let projects = home.join(".claude").join("projects");
    let Ok(dirs) = fs::read_dir(&projects) else {
        return index;
    };
    for dir in dirs.flatten() {
        let Ok(entries) = fs::read_dir(dir.path()) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                index.insert(stem.to_string(), path.clone());
            }
        }
    }
    index
}

/// Read the last `max` bytes of a file as a lossy UTF-8 string. If we seek into
/// the middle of the file the first (possibly partial) line is dropped.
fn read_tail(path: &Path, max: u64) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(max);
    if start > 0 {
        file.seek(SeekFrom::Start(start)).ok()?;
    }
    let mut buf = Vec::with_capacity(max.min(len) as usize);
    file.read_to_end(&mut buf).ok()?;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        // Drop the partial first line so the JSONL scan only sees whole lines.
        let nl = text.find('\n')?;
        text.drain(..=nl);
    }
    Some(text)
}

#[derive(Debug, Default, PartialEq)]
struct TailScan {
    last_prompt: Option<String>,
    cwd: Option<String>,
    git_branch: Option<String>,
}

/// Walk the tail newest-first. The newest `"type":"last-prompt"` line supplies
/// `lastPrompt`; the newest user/assistant line supplies `cwd`/`gitBranch`.
/// Malformed lines are skipped silently.
fn scan_transcript_tail(tail: &str) -> TailScan {
    let mut scan = TailScan::default();
    for line in tail.lines().rev() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let ty = val.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if scan.last_prompt.is_none() && ty == "last-prompt" {
            if let Some(p) = val.get("lastPrompt").and_then(|p| p.as_str()) {
                scan.last_prompt = Some(p.to_string());
            }
        }
        if scan.cwd.is_none() && (ty == "user" || ty == "assistant") {
            if let Some(cwd) = val.get("cwd").and_then(|c| c.as_str()) {
                scan.cwd = Some(cwd.to_string());
            }
            if let Some(branch) = val.get("gitBranch").and_then(|b| b.as_str()) {
                scan.git_branch = Some(branch.to_string());
            }
        }
        if scan.last_prompt.is_some() && scan.cwd.is_some() {
            break;
        }
    }
    scan
}

/// Codex: ~/.codex/sessions/YYYY/MM/DD/rollout-*-<session_id>.jsonl in today's
/// and yesterday's directories; first line's payload.cwd.
fn codex_rollout_cwd(session_id: &str) -> Option<String> {
    let home = dirs::home_dir()?;
    let sessions = home.join(".codex").join("sessions");
    let now_days = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64 / 86_400;
    for days in [now_days, now_days - 1] {
        let (y, m, d) = civil_from_days(days);
        let dir = sessions
            .join(format!("{y:04}"))
            .join(format!("{m:02}"))
            .join(format!("{d:02}"));
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.starts_with("rollout-") || !name.ends_with(".jsonl") {
                continue;
            }
            if !name.contains(session_id) {
                continue;
            }
            if let Some(cwd) = rollout_first_line_cwd(&path) {
                return Some(cwd);
            }
        }
    }
    None
}

fn rollout_first_line_cwd(path: &Path) -> Option<String> {
    // First line only; rollout headers are small.
    let mut file = fs::File::open(path).ok()?;
    let mut buf = vec![0u8; 16 * 1024];
    let n = file.read(&mut buf).ok()?;
    buf.truncate(n);
    let text = String::from_utf8_lossy(&buf);
    let first = text.lines().next()?;
    let val = serde_json::from_str::<serde_json::Value>(first).ok()?;
    val.get("payload")
        .and_then(|p| p.get("cwd"))
        .and_then(|c| c.as_str())
        .map(|s| s.to_string())
}

/// Days-since-epoch → (year, month, day). Howard Hinnant's civil-date
/// algorithm; avoids pulling in a chrono dependency for two directory names.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Worktree segment from a `<host>/<worktree>/<session>[/<agent>]` trace.
fn trace_worktree(trace: &str) -> Option<&str> {
    let seg = trace.split('/').nth(1)?;
    if seg.is_empty() {
        None
    } else {
        Some(seg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "throttle-enrich-test-{}-{}",
            std::process::id(),
            name
        ));
        p
    }

    #[test]
    fn slug_derivation() {
        assert_eq!(
            slug_for_cwd("/home/coder/my.project/wt-1"),
            "-home-coder-my-project-wt-1"
        );
        assert_eq!(slug_for_cwd("/"), "-");
        assert_eq!(slug_for_cwd(""), "");
        assert_eq!(slug_for_cwd("/a/b_c"), "-a-b_c");
    }

    #[test]
    fn backward_jsonl_scan_finds_newest_entries() {
        let path = temp_path("scan.jsonl");
        {
            let mut f = fs::File::create(&path).unwrap();
            writeln!(f, r#"{{"type":"user","cwd":"/old/cwd","gitBranch":"old"}}"#).unwrap();
            writeln!(f, "this line is not json at all").unwrap();
            writeln!(f, r#"{{"type":"last-prompt","lastPrompt":"stale prompt"}}"#).unwrap();
            writeln!(
                f,
                r#"{{"type":"assistant","cwd":"/new/cwd","gitBranch":"main"}}"#
            )
            .unwrap();
            writeln!(f, r#"{{"type":"last-prompt","lastPrompt":"fix the bug"}}"#).unwrap();
            writeln!(f, r#"{{"broken json"#).unwrap();
        }
        let tail = read_tail(&path, TAIL_BYTES).unwrap();
        let scan = scan_transcript_tail(&tail);
        assert_eq!(scan.last_prompt.as_deref(), Some("fix the bug"));
        assert_eq!(scan.cwd.as_deref(), Some("/new/cwd"));
        assert_eq!(scan.git_branch.as_deref(), Some("main"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn read_tail_drops_partial_first_line_when_seeking() {
        let path = temp_path("tail.jsonl");
        {
            let mut f = fs::File::create(&path).unwrap();
            // A long junk first line so a small tail window starts mid-line.
            writeln!(f, "{}", "x".repeat(200)).unwrap();
            writeln!(f, r#"{{"type":"last-prompt","lastPrompt":"hello"}}"#).unwrap();
        }
        let tail = read_tail(&path, 64).unwrap();
        // Partial junk line must be gone; remaining content parses cleanly.
        assert!(tail.starts_with('{'), "tail was: {tail:?}");
        let scan = scan_transcript_tail(&tail);
        assert_eq!(scan.last_prompt.as_deref(), Some("hello"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dash_underscore_worktree_matching() {
        let panes = vec![
            (
                "throttle_vibeversion_claude_2".to_string(),
                "/home/coder/other".to_string(),
            ),
            (
                "misc".to_string(),
                "/home/coder/wt/some-other-tree".to_string(),
            ),
        ];
        // Session name match with -/_ normalization.
        assert_eq!(
            match_tmux_session(&panes, "throttle-vibeversion-claude-2").as_deref(),
            Some("throttle_vibeversion_claude_2")
        );
        // Pane path last-component match with -/_ normalization.
        assert_eq!(
            match_tmux_session(&panes, "some_other_tree").as_deref(),
            Some("misc")
        );
        assert_eq!(match_tmux_session(&panes, "no-such-tree"), None);
        assert_eq!(match_tmux_session(&panes, ""), None);
    }

    #[test]
    fn trace_worktree_extraction() {
        assert_eq!(
            trace_worktree("host/throttle-vibeversion-claude-2/sess/agent"),
            Some("throttle-vibeversion-claude-2")
        );
        assert_eq!(trace_worktree("host"), None);
        assert_eq!(trace_worktree("host//sess"), None);
        assert_eq!(trace_worktree(""), None);
    }

    #[test]
    fn civil_from_days_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1)); // 2024-01-01
        assert_eq!(civil_from_days(20_282), (2025, 7, 13)); // leap-year carryover
    }

    #[test]
    fn disabled_enricher_returns_defaults() {
        let mut e = Enricher::new(false);
        let out = e.lookup("host/wt/sess", "some-session-id");
        assert!(out.last_prompt.is_none());
        assert!(out.cwd.is_none());
        assert!(out.git_branch.is_none());
        assert!(out.tmux_session.is_none());
    }
}
