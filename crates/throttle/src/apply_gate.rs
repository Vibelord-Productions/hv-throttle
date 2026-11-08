//! The ONE apply-gate (Phase 7 Task 17).
//!
//! The bridge can mutate a user's real checkout from machine-produced bytes.
//! This module owns that mutation's independent-approval marker, exact parent
//! base, dirty-path exclusion, configured checks, `git diff --check`, and
//! `git apply --check` under the repository apply lock. Prefix-aware overlap,
//! NUL-safe dirty parsing, and the final HEAD re-check stay centralized here.
//!
//! Order of operations, exactly once, in this order:
//!
//! 1. take the repository apply lock (`throttle-apply.lock` in the common git
//!    dir), released on drop;
//! 2. parent `HEAD == recorded_base`;
//! 3. `changed_paths ∩ dirty_paths == ∅`;
//! 4. the independent-approval marker (an approver disjoint from the authors);
//! 5. the configured checks + `git diff --check`;
//! 6. `git apply --check`, a final HEAD re-check still under the lock, then
//!    `git apply`.
//!
//! Shadow posture: this is an already-actuating bridge Git path. It
//! touches no v2 plan, grant, budget, domain, offer, or lease, and no serve
//! loop actuates on it.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use throttle_base::OrdinaryTokioChildCommand;

/// How long a single configured check may run before the gate gives up.
const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(600);

/// A stale apply lock older than this is reclaimed (a crashed holder must not
/// wedge the repository forever).
const STALE_LOCK_AFTER: Duration = Duration::from_secs(10 * 60);

/// Every apply-gate child crosses a repository- or operator-controlled
/// execution boundary. In particular, Git may run hooks, fsmonitor, or diff
/// helpers, so it must not inherit local reserved-provider authority.
fn reserved_safe_command(program: impl AsRef<OsStr>) -> OrdinaryTokioChildCommand {
    throttle_base::ordinary_tokio_child_command(program)
}

// ---------------------------------------------------------------------------
// 1. The repository apply lock — the ONE definition.
// ---------------------------------------------------------------------------

/// Exclusive hold on a repository's apply lock file. Released on drop.
#[derive(Debug)]
pub struct FileLockGuard(PathBuf);

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Take the apply lock at `path`, reclaiming a lock left behind by a crashed
/// holder more than [`STALE_LOCK_AFTER`] ago.
///
/// This is the single `acquire_apply_lock` used by the bridge.
pub fn acquire_apply_lock(path: &Path) -> Result<FileLockGuard> {
    let create = || {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    };
    match create() {
        Ok(_) => Ok(FileLockGuard(path.to_owned())),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let stale = std::fs::metadata(path)
                .ok()
                .and_then(|metadata| metadata.modified().ok())
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age > STALE_LOCK_AFTER);
            if !stale {
                bail!("another Throttle patch apply is in progress");
            }
            std::fs::remove_file(path).context("failed to remove stale Throttle apply lock")?;
            create().context("another Throttle patch apply is in progress")?;
            Ok(FileLockGuard(path.to_owned()))
        }
        Err(error) => Err(error).context("failed to create Throttle apply lock"),
    }
}

/// `<common git dir>/throttle-apply.lock` for `repo` — the lock every apply
/// path in this crate contends on, so linked worktrees of one repository
/// serialize against each other and against the main checkout.
pub async fn apply_lock_path(repo: &Path) -> Result<PathBuf> {
    Ok(common_git_dir(repo).await?.join("throttle-apply.lock"))
}

/// The repository's common git dir, absolutised against `repo`.
pub async fn common_git_dir(repo: &Path) -> Result<PathBuf> {
    let dir = git_output(repo, &["rev-parse", "--git-common-dir"]).await?;
    Ok(if Path::new(&dir).is_absolute() {
        PathBuf::from(dir)
    } else {
        repo.join(dir)
    })
}

// ---------------------------------------------------------------------------
// Inputs / outputs.
// ---------------------------------------------------------------------------

/// The evidence that somebody OTHER than the change's author approved it.
///
/// The bridge fills this from its opposite-provider reviewing agent (authors =
/// the working provider, approvers = the reviewing provider, `marker_present`
/// = the exact `THROTTLE_REVIEW_APPROVED` final marker).
/// `Default` is deliberately the INERT shape (`required: false`): a caller
/// that forgets to fill this in gets no approval check rather than a silently
/// satisfied one.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApprovalEvidence<'a> {
    /// When false the gate skips invariant 4 entirely.
    pub required: bool,
    /// Whether the caller observed its approval marker / passing review set.
    pub marker_present: bool,
    /// Who produced the change.
    pub authors: &'a [String],
    /// Who approved it.
    pub approvers: &'a [String],
}

/// Why an independent-approval check refused — kept distinct so callers can
/// map each onto their own historical error string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDefect {
    /// No approval marker / no passing review set was observed.
    MarkerAbsent,
    /// Nobody is recorded as having approved.
    NoApprovers,
    /// An approver also authored the change.
    SelfApproved,
}

/// Everything the gate needs. Build with [`ApplySpec::new`] and override only
/// what the caller actually has.
#[derive(Debug)]
pub struct ApplySpec<'a> {
    /// The parent checkout the patch is applied to.
    pub repo_root: &'a Path,
    /// The verified patch, already materialised on disk by the caller.
    pub patch_path: &'a Path,
    /// The commit the change was produced against; parent HEAD must equal it.
    pub recorded_base: &'a str,
    /// Repo-relative paths the patch touches.
    pub changed_paths: &'a [String],
    /// Extra `git status --porcelain` LINES the caller captured earlier (the
    /// bridge snapshots the parent's dirty set before the agent runs, so a
    /// file the user has since reverted still blocks the apply).
    pub extra_dirty_porcelain: &'a [String],
    /// Optional strictness applied to every repo-relative path the gate reads
    /// back — both the parent's dirty paths and the paths derived from the
    /// patch. The bridge passes `None` because it has always tolerated whatever
    /// the parent checkout contains.
    pub dirty_path_validator: Option<fn(&str) -> Result<()>>,
    /// Invariant 4.
    pub approval: ApprovalEvidence<'a>,
    /// Run `git diff --check` here. `Some` only when the caller owns a scratch
    /// tree whose ENTIRE diff is the change under review (the bridge's
    /// isolated worktree).
    pub whitespace_check_dir: Option<&'a Path>,
    /// Argv-form checks to run in [`ApplySpec::check_dir`].
    pub configured_checks: &'a [Vec<String>],
    /// Where configured checks run; defaults to `repo_root`.
    pub check_dir: Option<&'a Path>,
    /// Per-check wall-clock ceiling.
    pub check_timeout: Duration,
}

impl<'a> ApplySpec<'a> {
    /// A spec with no checks, no approval requirement and no extra dirty
    /// snapshot — invariants 1, 2, 3 and 6 always apply.
    pub fn new(repo_root: &'a Path, patch_path: &'a Path, recorded_base: &'a str) -> Self {
        Self {
            repo_root,
            patch_path,
            recorded_base,
            changed_paths: &[],
            extra_dirty_porcelain: &[],
            dirty_path_validator: None,
            approval: ApprovalEvidence::default(),
            whitespace_check_dir: None,
            configured_checks: &[],
            check_dir: None,
            check_timeout: DEFAULT_CHECK_TIMEOUT,
        }
    }
}

/// What a successful gate run did.
#[derive(Debug, Clone, Default)]
pub struct AppliedReport {
    /// The base the apply was validated against (the parent HEAD throughout).
    pub base: String,
    /// Repo-relative paths the patch changed, derived from the patch itself.
    pub applied_paths: Vec<String>,
    /// Combined stdout/stderr of the configured checks, in order.
    pub check_log: String,
}

/// Every way the gate refuses. A refusal ALWAYS means the parent checkout was
/// left untouched.
#[derive(Debug)]
pub enum ApplyRefusal {
    /// Invariant 1: another apply holds the repository lock.
    LockHeld { source: anyhow::Error },
    /// Invariant 2: the parent moved. `during_validation` marks the re-check
    /// taken under the lock immediately before the mutation.
    BaseMoved {
        head: String,
        recorded: String,
        during_validation: bool,
    },
    /// Invariant 3: the patch touches paths the parent has uncommitted work in.
    DirtyOverlap { paths: Vec<String> },
    /// Invariant 4.
    MissingApproval { defect: ApprovalDefect },
    /// Invariant 5: a configured check exited non-zero (or timed out).
    CheckFailed { cmd: String, log: String },
    /// Invariant 5: `git diff --check` flagged the reviewed tree.
    WhitespaceCheckFailed { detail: String },
    /// Invariant 6: `git apply --check` refused.
    PatchInapplicable { detail: String },
    /// Invariant 6: `git apply` itself failed after `--check` passed.
    ApplyFailed { detail: String },
    /// The gate could not evaluate an invariant (git/IO error).
    Io { source: anyhow::Error },
}

impl std::fmt::Display for ApplyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LockHeld { source } => write!(f, "{source}"),
            Self::BaseMoved {
                head,
                recorded,
                during_validation,
            } => write!(
                f,
                "parent HEAD {head} does not match the recorded base {recorded}{}",
                if *during_validation {
                    " (moved during apply validation)"
                } else {
                    ""
                }
            ),
            Self::DirtyOverlap { paths } => {
                write!(f, "patch overlaps dirty parent paths: {}", paths.join(", "))
            }
            Self::MissingApproval { defect } => match defect {
                ApprovalDefect::MarkerAbsent => f.write_str("independent review did not approve"),
                ApprovalDefect::NoApprovers => f.write_str("no independent approver recorded"),
                ApprovalDefect::SelfApproved => {
                    f.write_str("a worker cannot approve its own change")
                }
            },
            Self::CheckFailed { cmd, .. } => write!(f, "configured check failed: {cmd}"),
            Self::WhitespaceCheckFailed { .. } => f.write_str("git diff --check failed"),
            Self::PatchInapplicable { .. } => f.write_str("git apply --check failed"),
            Self::ApplyFailed { .. } => f.write_str("git apply failed"),
            Self::Io { source } => write!(f, "{source}"),
        }
    }
}

impl std::error::Error for ApplyRefusal {}

impl From<anyhow::Error> for ApplyRefusal {
    fn from(source: anyhow::Error) -> Self {
        Self::Io { source }
    }
}

// ---------------------------------------------------------------------------
// The individual invariants — each exported so a caller that must enforce one
// at a different point in its own flow still runs THIS implementation.
// ---------------------------------------------------------------------------

/// Invariant 4, standalone: somebody other than an author approved.
pub fn verify_independent_approval(evidence: &ApprovalEvidence<'_>) -> Result<(), ApplyRefusal> {
    if !evidence.required {
        return Ok(());
    }
    if !evidence.marker_present {
        return Err(ApplyRefusal::MissingApproval {
            defect: ApprovalDefect::MarkerAbsent,
        });
    }
    if evidence.approvers.is_empty() {
        return Err(ApplyRefusal::MissingApproval {
            defect: ApprovalDefect::NoApprovers,
        });
    }
    let authors: BTreeSet<&str> = evidence.authors.iter().map(String::as_str).collect();
    if evidence
        .approvers
        .iter()
        .any(|approver| authors.contains(approver.as_str()))
    {
        return Err(ApplyRefusal::MissingApproval {
            defect: ApprovalDefect::SelfApproved,
        });
    }
    Ok(())
}

/// Invariant 5's fixed half: `git diff --check` in `dir`.
pub async fn git_diff_check(dir: &Path) -> Result<(), ApplyRefusal> {
    let out = reserved_safe_command("git")
        .arg("-C")
        .arg(dir)
        .args(["diff", "--check"])
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|error| ApplyRefusal::Io {
            source: anyhow::Error::new(error).context("failed to run git diff --check"),
        })?;
    if out.status.success() {
        return Ok(());
    }
    Err(ApplyRefusal::WhitespaceCheckFailed {
        detail: String::from_utf8_lossy(&out.stdout).trim().to_owned(),
    })
}

/// Invariant 5's configurable half: run each argv check in `dir`, in order,
/// returning the combined log. The first non-zero exit (or timeout) refuses.
pub async fn run_configured_checks(
    dir: &Path,
    checks: &[Vec<String>],
    timeout: Duration,
) -> Result<String, ApplyRefusal> {
    let mut log = String::new();
    for check in checks {
        let Some((program, args)) = check.split_first() else {
            continue;
        };
        let rendered = check.join(" ");
        let run = tokio::time::timeout(
            timeout,
            reserved_safe_command(program)
                .args(args)
                .current_dir(dir)
                .stdin(Stdio::null())
                .output(),
        )
        .await;
        let out = match run {
            Ok(Ok(out)) => out,
            Ok(Err(error)) => {
                return Err(ApplyRefusal::CheckFailed {
                    cmd: rendered,
                    log: error.to_string(),
                })
            }
            Err(_) => {
                return Err(ApplyRefusal::CheckFailed {
                    cmd: rendered,
                    log: "configured check timed out".to_owned(),
                })
            }
        };
        let captured = format!(
            "$ {rendered}\n{}{}\n",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        log.push_str(&captured);
        if !out.status.success() {
            return Err(ApplyRefusal::CheckFailed {
                cmd: format!("{rendered} :: {}", captured.trim()),
                log,
            });
        }
    }
    Ok(log)
}

/// The parent checkout's dirty paths (tracked modifications, staged changes and
/// every untracked file), NUL-separated so no path shape can be mis-parsed.
/// Rename/copy records contribute BOTH of their paths.
pub async fn dirty_paths(
    repo: &Path,
    validator: Option<fn(&str) -> Result<()>>,
) -> Result<BTreeSet<String>> {
    let output = reserved_safe_command("git")
        .arg("-C")
        .arg(repo)
        .args(["status", "--porcelain=v1", "-z", "--untracked-files=all"])
        .stdin(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        bail!("failed to inspect parent checkout");
    }
    let mut paths = BTreeSet::new();
    let records: Vec<&[u8]> = output.stdout.split(|byte| *byte == 0).collect();
    let mut index = 0;
    while index < records.len() {
        let record = records[index];
        index += 1;
        if record.is_empty() {
            continue;
        }
        let text = std::str::from_utf8(record).context("dirty path is not UTF-8")?;
        let status = text.get(..2).unwrap_or("");
        let path = text.get(3..).unwrap_or(text);
        if let Some(validate) = validator {
            validate(path)?;
        }
        paths.insert(path.to_owned());
        if status.contains('R') || status.contains('C') {
            if let Some(next) = records.get(index).filter(|next| !next.is_empty()) {
                let next = std::str::from_utf8(next).context("dirty rename path is not UTF-8")?;
                if let Some(validate) = validator {
                    validate(next)?;
                }
                paths.insert(next.to_owned());
                index += 1;
            }
        }
    }
    Ok(paths)
}

/// Repo-relative paths a patch changes, from `git apply --numstat -z`.
/// Rename/copy records contribute both the old and new path.
pub async fn patch_paths(
    repo: &Path,
    patch_path: &Path,
    validator: Option<fn(&str) -> Result<()>>,
) -> Result<BTreeSet<String>> {
    let output = reserved_safe_command("git")
        .arg("-C")
        .arg(repo)
        .args(["apply", "--numstat", "-z"])
        .arg(patch_path)
        .stdin(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        bail!("proposal patch is not a valid Git patch");
    }
    let mut paths = BTreeSet::new();
    let records: Vec<&[u8]> = output.stdout.split(|byte| *byte == 0).collect();
    let mut index = 0;
    while index < records.len() {
        let record = records[index];
        index += 1;
        if record.is_empty() {
            continue;
        }
        let record = std::str::from_utf8(record).context("proposal patch path is not UTF-8")?;
        let path = record
            .splitn(3, '\t')
            .nth(2)
            .context("proposal patch numstat is malformed")?;
        if path.is_empty() {
            // With --numstat -z, a rename/copy uses an empty pathname in the
            // count record followed by NUL-separated old and new paths.
            for _ in 0..2 {
                let renamed = records
                    .get(index)
                    .context("proposal rename record is incomplete")?;
                index += 1;
                let renamed =
                    std::str::from_utf8(renamed).context("proposal rename path is not UTF-8")?;
                if let Some(validate) = validator {
                    validate(renamed)?;
                }
                paths.insert(renamed.to_owned());
            }
        } else {
            if let Some(validate) = validator {
                validate(path)?;
            }
            paths.insert(path.to_owned());
        }
    }
    if paths.is_empty() {
        bail!("proposal patch contains no file changes");
    }
    Ok(paths)
}

/// Whether two repo-relative paths collide — equal, or one inside the other.
/// Strictly stronger than the exact-equality test the bridge used to run.
pub fn paths_overlap(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|suffix| suffix.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

/// The path a `git status --porcelain` LINE refers to (rename lines carry
/// `old -> new`; both sides count as dirty).
fn porcelain_line_paths(line: &str) -> impl Iterator<Item = &str> {
    line.get(3..)
        .unwrap_or(line)
        .trim()
        .split(" -> ")
        .map(str::trim)
}

// ---------------------------------------------------------------------------
// The gate.
// ---------------------------------------------------------------------------

/// Run every apply invariant, in order, under the repository apply lock, and
/// apply the patch iff all of them hold.
///
/// A refusal always leaves the parent checkout untouched.
pub async fn run_apply_gate(spec: &ApplySpec<'_>) -> Result<AppliedReport, ApplyRefusal> {
    let repo = spec.repo_root;

    // 1. the repository apply lock (released when `_lock` drops, on every exit
    //    path below, refusals included).
    let lock_path = apply_lock_path(repo).await?;
    let _lock =
        acquire_apply_lock(&lock_path).map_err(|source| ApplyRefusal::LockHeld { source })?;

    // 2. parent HEAD == the recorded base.
    let head = git_output(repo, &["rev-parse", "HEAD"]).await?;
    if head != spec.recorded_base {
        return Err(ApplyRefusal::BaseMoved {
            head,
            recorded: spec.recorded_base.to_owned(),
            during_validation: false,
        });
    }

    // 3. changed paths disjoint from every dirty parent path, present now or
    //    recorded in the caller's earlier snapshot.
    let live_dirty = dirty_paths(repo, spec.dirty_path_validator).await?;
    let snapshot_dirty: BTreeSet<String> = spec
        .extra_dirty_porcelain
        .iter()
        .flat_map(|line| porcelain_line_paths(line).map(ToOwned::to_owned))
        .filter(|path| !path.is_empty())
        .collect();
    let collisions: Vec<String> = live_dirty
        .iter()
        .chain(snapshot_dirty.iter())
        .filter(|dirty| {
            spec.changed_paths
                .iter()
                .any(|changed| paths_overlap(dirty, changed))
        })
        .cloned()
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    if !collisions.is_empty() {
        return Err(ApplyRefusal::DirtyOverlap { paths: collisions });
    }

    // 4. the independent-approval marker.
    verify_independent_approval(&spec.approval)?;

    // 5. the configured checks + `git diff --check`.
    if let Some(dir) = spec.whitespace_check_dir {
        git_diff_check(dir).await?;
    }
    let check_dir = spec.check_dir.unwrap_or(repo);
    let check_log =
        run_configured_checks(check_dir, spec.configured_checks, spec.check_timeout).await?;

    // 6. `git apply --check`, a final HEAD re-check still under the lock, then
    //    the mutation.
    let check = reserved_safe_command("git")
        .arg("-C")
        .arg(repo)
        .args(["apply", "--check"])
        .arg(spec.patch_path)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|error| ApplyRefusal::Io {
            source: anyhow::Error::new(error).context("failed to run git apply --check"),
        })?;
    if !check.status.success() {
        return Err(ApplyRefusal::PatchInapplicable {
            detail: String::from_utf8_lossy(&check.stderr).trim().to_owned(),
        });
    }
    let applied_paths: Vec<String> = patch_paths(repo, spec.patch_path, spec.dirty_path_validator)
        .await?
        .into_iter()
        .collect();

    let head_now = git_output(repo, &["rev-parse", "HEAD"]).await?;
    if head_now != spec.recorded_base {
        return Err(ApplyRefusal::BaseMoved {
            head: head_now,
            recorded: spec.recorded_base.to_owned(),
            during_validation: true,
        });
    }
    let applied = reserved_safe_command("git")
        .arg("-C")
        .arg(repo)
        .arg("apply")
        .arg(spec.patch_path)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|error| ApplyRefusal::Io {
            source: anyhow::Error::new(error).context("failed to run git apply"),
        })?;
    if !applied.status.success() {
        return Err(ApplyRefusal::ApplyFailed {
            detail: String::from_utf8_lossy(&applied.stderr).trim().to_owned(),
        });
    }

    Ok(AppliedReport {
        base: head,
        applied_paths,
        check_log,
    })
}

/// `git -C <workspace> <args>`, trimmed stdout, erroring on a non-zero exit.
async fn git_output(workspace: &Path, args: &[&str]) -> Result<String> {
    let output = reserved_safe_command("git")
        .arg("-C")
        .arg(workspace)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_lock_is_exclusive_and_released_by_its_guard() {
        let root =
            std::env::temp_dir().join(format!("throttle-lock-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("apply.lock");
        let first = acquire_apply_lock(&path).unwrap();
        assert!(acquire_apply_lock(&path).is_err());
        drop(first);
        let second = acquire_apply_lock(&path).unwrap();
        drop(second);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn path_overlap_is_prefix_aware() {
        assert!(paths_overlap("src/main.rs", "src/main.rs"));
        assert!(paths_overlap("src", "src/main.rs"));
        assert!(paths_overlap("src/main.rs", "src"));
        assert!(!paths_overlap("src/main.rs", "srcx/main.rs"));
        assert!(!paths_overlap("README.md", "docs/README.md"));
    }

    #[test]
    fn porcelain_lines_yield_both_sides_of_a_rename() {
        let paths: Vec<&str> = porcelain_line_paths("R  old/name.rs -> new/name.rs").collect();
        assert_eq!(paths, vec!["old/name.rs", "new/name.rs"]);
        let paths: Vec<&str> = porcelain_line_paths(" M src/lib.rs").collect();
        assert_eq!(paths, vec!["src/lib.rs"]);
    }

    #[test]
    fn independent_approval_requires_a_marker_and_a_non_author_approver() {
        let authors = vec!["codex".to_owned()];
        let approvers = vec!["claude".to_owned()];
        let ok = ApprovalEvidence {
            required: true,
            marker_present: true,
            authors: &authors,
            approvers: &approvers,
        };
        assert!(verify_independent_approval(&ok).is_ok());

        // Not required at all: nothing to prove.
        let mut skipped = ok;
        skipped.required = false;
        skipped.marker_present = false;
        assert!(verify_independent_approval(&skipped).is_ok());

        let mut no_marker = ok;
        no_marker.marker_present = false;
        assert!(matches!(
            verify_independent_approval(&no_marker),
            Err(ApplyRefusal::MissingApproval {
                defect: ApprovalDefect::MarkerAbsent
            })
        ));

        let mut nobody = ok;
        nobody.approvers = &[];
        assert!(matches!(
            verify_independent_approval(&nobody),
            Err(ApplyRefusal::MissingApproval {
                defect: ApprovalDefect::NoApprovers
            })
        ));

        let mut selfsame = ok;
        selfsame.approvers = &authors;
        assert!(matches!(
            verify_independent_approval(&selfsame),
            Err(ApplyRefusal::MissingApproval {
                defect: ApprovalDefect::SelfApproved
            })
        ));
    }
}
