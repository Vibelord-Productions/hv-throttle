//! Managed client executable identity and version gate for the session
//! launcher (plan `docs/plans/workspace-session-registry-native-resume.md`
//! §8: executable discovery is managed integration state, never a hard-coded
//! basename; measured per-harness facts from
//! `docs/plans/workspace-session-registry-sr0-fixtures-2026-08-14.md`).
//!
//! The version floors below are the SR0 measured pins treated as same-major
//! MINIMUMS: below the pin, a different major, or an unparseable probe all
//! refuse, and above the pin on the same major proceeds with a warning
//! (`NewerThanPinned`). The vendor drift pipeline (Milestone G+,
//! `docs/design/context-restore-and-resume.md` §6) will own real validated
//! ranges; until it lands, nothing here guesses at compatibility beyond the
//! measured generation.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::context::types::Harness;

/// SR0 measured Claude Code generation (`claude --version` prints
/// `2.1.232 (Claude Code)`).
pub const CLAUDE_PIN: &str = "2.1.232";
/// SR0 measured Codex CLI generation (`codex --version` prints
/// `codex-cli 0.147.0`).
pub const CODEX_PIN: &str = "0.147.0";
/// SR0 measured OpenCode generation (`opencode --version` prints `1.2.27`).
pub const OPENCODE_PIN: &str = "1.2.27";
/// SR0 measured Kimi Code generation (`kimi --version` prints `0.36.0`).
pub const KIMI_PIN: &str = "0.36.0";
/// Measured DeepSeek Harness generation (`dsh --version` prints
/// `0.1.0-rc.8`; `tests/fixtures/rc/deepseek/pinned-cli-facts.json`
/// `binary.version_line`). D6: this pin, the `vendors/deepseek-harness`
/// submodule, and the facts fixture move together in one commit or not at
/// all — dsh's npm cadence has been a breaking change every 1-3 days.
pub const DEEPSEEK_PIN: &str = "0.1.0-rc.8";

/// Kimi installs a self-contained binary OUTSIDE the noninteractive `PATH`
/// (measured SR0 fact), so its default is an absolute home-relative path.
pub const KIMI_DEFAULT_BIN: &str = "~/.kimi-code/bin/kimi";

/// Hard ceiling on one version probe; a client that cannot print `--version`
/// inside it is not launchable interactively either.
pub const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Probe stdout is one short line; anything past this bound is not version
/// output and is never buffered.
const MAX_PROBE_OUTPUT_BYTES: u64 = 4096;

/// Version scanning looks at leading whitespace-separated tokens only, each
/// label-sized, so hostile probe output cannot make parsing unbounded.
const MAX_VERSION_TOKENS: usize = 16;
const MAX_VERSION_TOKEN_LEN: usize = 32;

/// Bound on the caller-supplied version text echoed inside a refusal reason.
const MAX_REASON_ECHO_CHARS: usize = 32;

/// Injected `--version` transport: `(bin, args) -> stdout`. Production is
/// [`probe_runner`]; tests inject deterministic outputs and failures.
pub type VersionRunner<'a> = dyn Fn(&Path, &[&str]) -> Result<String, String> + 'a;

/// One resolved managed client: the harness, the executable the launcher will
/// exec, and the probed version when a probe has run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSpec {
    pub harness: Harness,
    pub bin: PathBuf,
    pub version: Option<String>,
}

/// Typed client-identity refusal. Text carries the runner's own bounded
/// diagnostics or a harness label — never raw probe output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// The injected runner failed (spawn error, non-zero exit, timeout).
    Probe(String),
    /// The probe ran but its output carried no `x.y.z` token.
    Unparseable { harness: Harness },
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Probe(msg) => write!(f, "client version probe failed: {msg}"),
            Self::Unparseable { harness } => {
                write!(f, "no x.y.z version token in {harness} --version output")
            }
        }
    }
}

impl std::error::Error for ClientError {}

/// Verdict of the launcher's version gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionVerdict {
    /// Exactly the measured pin.
    Validated,
    /// Same major, above the pin: the caller warns but proceeds. Real
    /// validated ranges arrive with the Milestone G+ drift pipeline.
    NewerThanPinned,
    /// Below the pin, a different major, or unparseable: the launcher
    /// refuses rather than exec a generation nothing has measured.
    Refused { reason: String },
}

/// The SR0 measured pin for one harness.
pub fn pinned_version(harness: Harness) -> &'static str {
    match harness {
        Harness::Claude => CLAUDE_PIN,
        Harness::Codex => CODEX_PIN,
        Harness::Opencode => OPENCODE_PIN,
        Harness::Kimi => KIMI_PIN,
        Harness::Deepseek => DEEPSEEK_PIN,
    }
}

/// Resolve the managed executable for one harness. A configured value always
/// wins; the defaults are the measured install shapes — `claude`, `codex`,
/// and `opencode` on `PATH`, Kimi at [`KIMI_DEFAULT_BIN`] because its binary
/// is NOT on `PATH`. A leading `~/` expands through the real home directory;
/// with no resolvable home the literal path is kept so the failure surfaces
/// at spawn, visibly, instead of silently rewriting the operator's intent.
pub fn resolve_bin(harness: Harness, configured: Option<&str>) -> PathBuf {
    let raw = match configured {
        Some(path) => path,
        None => match harness {
            Harness::Claude => "claude",
            Harness::Codex => "codex",
            Harness::Opencode => "opencode",
            Harness::Kimi => KIMI_DEFAULT_BIN,
            // The npm package installs bin `dsh` on PATH (pinned-cli-facts
            // `binary.npm_package` / `bin_entry`).
            Harness::Deepseek => "dsh",
        },
    };
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(raw)
}

/// Run `<bin> --version` through the injected runner and extract the
/// version token. Every measured client prints the leftmost `x.y.z` token as
/// its version (`2.1.232 (Claude Code)`, `codex-cli 0.147.0`, `1.2.27`,
/// `0.36.0`), so one bounded leftmost-token scan covers all four; `harness`
/// keeps the seam ready for a client whose format diverges.
pub fn probe_version(
    bin: &Path,
    harness: Harness,
    runner: &VersionRunner<'_>,
) -> Result<String, ClientError> {
    let output = runner(bin, &["--version"]).map_err(ClientError::Probe)?;
    match harness {
        // dsh is the one measured client whose version is NOT a bare triple:
        // `dsh --version` prints exactly `0.1.0-rc.8\n` (pinned-cli-facts
        // `binary.version_line`), so its scan admits the `-rc.N` suffix.
        Harness::Deepseek => leftmost_deepseek_version(&output),
        _ => leftmost_triple(&output),
    }
    .ok_or(ClientError::Unparseable { harness })
}

/// Gate a probed version against the harness floor (module doc: measured
/// pins as same-major minimums until the Milestone G+ drift pipeline owns
/// real ranges).
pub fn check_version(harness: Harness, version: &str) -> VersionVerdict {
    if harness == Harness::Deepseek {
        return check_deepseek_version(version);
    }
    let shown: String = version.trim().chars().take(MAX_REASON_ECHO_CHARS).collect();
    let Some(got) = parse_triple(version.trim()) else {
        return VersionVerdict::Refused {
            reason: format!("version {shown:?} is not x.y.z"),
        };
    };
    let pin_text = pinned_version(harness);
    let Some(pin) = parse_triple(pin_text) else {
        return VersionVerdict::Refused {
            reason: format!("pinned floor {pin_text} is not x.y.z"),
        };
    };
    if got.0 != pin.0 {
        return VersionVerdict::Refused {
            reason: format!(
                "major {} differs from the validated {harness} major {} (pin {pin_text})",
                got.0, pin.0
            ),
        };
    }
    if (got.1, got.2) < (pin.1, pin.2) {
        return VersionVerdict::Refused {
            reason: format!("{shown} is below the validated {harness} floor {pin_text}"),
        };
    }
    if (got.1, got.2) == (pin.1, pin.2) {
        VersionVerdict::Validated
    } else {
        VersionVerdict::NewerThanPinned
    }
}

/// Production version-probe runner: bounded synchronous capture mirroring
/// `tmux_topology::run_tmux` — spawn through the custody-scrubbed ordinary
/// child constructor (RC11), poll to the [`VERSION_PROBE_TIMEOUT`] deadline,
/// kill on overrun, and read at most [`MAX_PROBE_OUTPUT_BYTES`] of stdout
/// only after a successful exit. stderr is discarded — client diagnostics
/// are not machine input.
pub fn probe_runner(bin: &Path, args: &[&str]) -> Result<String, String> {
    use std::io::Read;
    use std::process::Stdio;

    let mut child = throttle_base::ordinary_child_command(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;
    let deadline = Instant::now() + VERSION_PROBE_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(format!("probe exited with status {:?}", status.code()));
                }
                let mut bytes = Vec::new();
                if let Some(stdout) = child.stdout.take() {
                    let _ = stdout.take(MAX_PROBE_OUTPUT_BYTES).read_to_end(&mut bytes);
                }
                return Ok(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "probe exceeded the {}s bound",
                        VERSION_PROBE_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("probe wait failed: {e}"));
            }
        }
    }
}

/// The leftmost whitespace-separated `x.y.z` token, scanning a bounded
/// number of label-sized tokens only.
fn leftmost_triple(output: &str) -> Option<String> {
    output
        .split_whitespace()
        .take(MAX_VERSION_TOKENS)
        .filter(|token| token.len() <= MAX_VERSION_TOKEN_LEN)
        .find(|token| parse_triple(token).is_some())
        .map(str::to_string)
}

/// [`check_version`]'s DeepSeek arm: same floor semantics, over the dsh
/// version shape. The measured pin is a release CANDIDATE (`0.1.0-rc.8`), so
/// ordering must place the eventual final `0.1.0` ABOVE every `0.1.0-rc.N`
/// (npm/semver pre-release rule) rather than refusing it as unparseable.
fn check_deepseek_version(version: &str) -> VersionVerdict {
    let shown: String = version.trim().chars().take(MAX_REASON_ECHO_CHARS).collect();
    let harness = Harness::Deepseek;
    let Some(got) = parse_deepseek_version(version.trim()) else {
        return VersionVerdict::Refused {
            reason: format!("version {shown:?} is not x.y.z or x.y.z-rc.N"),
        };
    };
    let pin_text = DEEPSEEK_PIN;
    let Some(pin) = parse_deepseek_version(pin_text) else {
        return VersionVerdict::Refused {
            reason: format!("pinned floor {pin_text} is not x.y.z or x.y.z-rc.N"),
        };
    };
    if got.0 != pin.0 {
        return VersionVerdict::Refused {
            reason: format!(
                "major {} differs from the validated {harness} major {} (pin {pin_text})",
                got.0, pin.0
            ),
        };
    }
    // (minor, patch, final?, rc): a final release outranks its candidates.
    let rank = |v: (u64, u64, u64, Option<u64>)| match v.3 {
        Some(rc) => (v.1, v.2, 0u8, rc),
        None => (v.1, v.2, 1u8, 0),
    };
    match rank(got).cmp(&rank(pin)) {
        std::cmp::Ordering::Less => VersionVerdict::Refused {
            reason: format!("{shown} is below the validated {harness} floor {pin_text}"),
        },
        std::cmp::Ordering::Equal => VersionVerdict::Validated,
        std::cmp::Ordering::Greater => VersionVerdict::NewerThanPinned,
    }
}

/// The leftmost whitespace-separated dsh version token (`x.y.z` or
/// `x.y.z-rc.N`), under the same token bounds as [`leftmost_triple`].
fn leftmost_deepseek_version(output: &str) -> Option<String> {
    output
        .split_whitespace()
        .take(MAX_VERSION_TOKENS)
        .filter(|token| token.len() <= MAX_VERSION_TOKEN_LEN)
        .find(|token| parse_deepseek_version(token).is_some())
        .map(str::to_string)
}

/// `x.y.z` (final) or `x.y.z-rc.N` — the two shapes the dsh release line
/// uses (`@deepseek-ai/dsh` dist-tags at capture: next `0.1.0-rc.8`, latest
/// `0.1.0-rc.7`). Any other pre-release label is unmeasured and refuses.
fn parse_deepseek_version(token: &str) -> Option<(u64, u64, u64, Option<u64>)> {
    let digits = |s: &str| -> Option<u64> {
        if s.is_empty() || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let (triple, rc) = match token.split_once("-rc.") {
        Some((triple, rc)) => (triple, Some(digits(rc)?)),
        None => (token, None),
    };
    let (major, minor, patch) = parse_triple(triple)?;
    Some((major, minor, patch, rc))
}

/// Exactly three dot-separated all-digit components; anything else (missing
/// patch, fourth component, `v` prefix, pre-release suffix) is not a version
/// this gate has measured and returns `None`.
fn parse_triple(token: &str) -> Option<(u64, u64, u64)> {
    let component = |s: &str| -> Option<u64> {
        if s.is_empty() || s.len() > 6 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    };
    let mut parts = token.split('.');
    let major = component(parts.next()?)?;
    let minor = component(parts.next()?)?;
    let patch = component(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_bin_defaults_match_the_measured_install_shapes() {
        assert_eq!(resolve_bin(Harness::Claude, None), PathBuf::from("claude"));
        assert_eq!(resolve_bin(Harness::Codex, None), PathBuf::from("codex"));
        assert_eq!(
            resolve_bin(Harness::Opencode, None),
            PathBuf::from("opencode")
        );
        // dsh installs on PATH (pinned-cli-facts binary.npm_package).
        assert_eq!(resolve_bin(Harness::Deepseek, None), PathBuf::from("dsh"));
        // Kimi is not on PATH: the default is the expanded absolute home path.
        let home = dirs::home_dir().expect("test host has a home directory");
        assert_eq!(
            resolve_bin(Harness::Kimi, None),
            home.join(".kimi-code/bin/kimi")
        );
    }

    #[test]
    fn configured_bin_always_wins_and_expands_home() {
        for harness in [
            Harness::Claude,
            Harness::Codex,
            Harness::Kimi,
            Harness::Opencode,
            Harness::Deepseek,
        ] {
            assert_eq!(
                resolve_bin(harness, Some("/opt/clients/bin/tool")),
                PathBuf::from("/opt/clients/bin/tool")
            );
        }
        let home = dirs::home_dir().expect("test host has a home directory");
        assert_eq!(
            resolve_bin(Harness::Claude, Some("~/bin/claude")),
            home.join("bin/claude")
        );
        // A lone `~` without the slash is a literal name, not an expansion.
        assert_eq!(resolve_bin(Harness::Claude, Some("~")), PathBuf::from("~"));
    }

    #[test]
    fn probe_version_parses_every_measured_output_shape() {
        let cases = [
            (Harness::Claude, "2.1.232 (Claude Code)\n", "2.1.232"),
            (Harness::Codex, "codex-cli 0.147.0\n", "0.147.0"),
            (Harness::Opencode, "1.2.27\n", "1.2.27"),
            (Harness::Kimi, "0.36.0\n", "0.36.0"),
            // The exact measured stdout: 11 bytes, trailing newline
            // (pinned-cli-facts binary.version_line/version_stdout_bytes).
            (Harness::Deepseek, "0.1.0-rc.8\n", "0.1.0-rc.8"),
        ];
        for (harness, printed, want) in cases {
            let runner = move |bin: &Path, args: &[&str]| {
                assert_eq!(bin, Path::new("/fake/bin"));
                assert_eq!(args, ["--version"]);
                Ok(printed.to_string())
            };
            let got = probe_version(Path::new("/fake/bin"), harness, &runner)
                .unwrap_or_else(|e| panic!("{harness}: {e}"));
            assert_eq!(got, want, "{harness}");
        }
    }

    #[test]
    fn probe_version_refuses_runner_failure_and_garbage_output() {
        let failing = |_: &Path, _: &[&str]| Err("spawn failed: ENOENT".to_string());
        match probe_version(Path::new("/missing"), Harness::Claude, &failing) {
            Err(ClientError::Probe(msg)) => assert!(msg.contains("ENOENT")),
            other => panic!("expected Probe, got {other:?}"),
        }
        for garbage in [
            "",
            "not a version at all",
            "v2.1.232",
            "2.1",
            "2.1.232.1",
            "codex-cli",
            "2.1.232-beta",
        ] {
            let runner = move |_: &Path, _: &[&str]| Ok(garbage.to_string());
            match probe_version(Path::new("/fake"), Harness::Codex, &runner) {
                Err(ClientError::Unparseable { harness }) => assert_eq!(harness, Harness::Codex),
                other => panic!("{garbage:?}: expected Unparseable, got {other:?}"),
            }
        }
        // An oversize token or an endless token stream never yields a match.
        let hostile = format!("{} 9.9.9", "a".repeat(64));
        let runner = move |_: &Path, _: &[&str]| Ok(format!("{} {hostile}", "x ".repeat(64)));
        assert!(matches!(
            probe_version(Path::new("/fake"), Harness::Kimi, &runner),
            Err(ClientError::Unparseable { .. })
        ));
    }

    #[test]
    fn check_version_validates_the_exact_pins() {
        for (harness, pin) in [
            (Harness::Claude, CLAUDE_PIN),
            (Harness::Codex, CODEX_PIN),
            (Harness::Opencode, OPENCODE_PIN),
            (Harness::Kimi, KIMI_PIN),
            (Harness::Deepseek, DEEPSEEK_PIN),
        ] {
            assert_eq!(pinned_version(harness), pin);
            assert_eq!(check_version(harness, pin), VersionVerdict::Validated);
        }
    }

    #[test]
    fn check_version_warns_but_proceeds_above_pin_same_major() {
        for (harness, newer) in [
            (Harness::Claude, "2.1.233"),
            (Harness::Claude, "2.2.0"),
            (Harness::Codex, "0.148.0"),
            (Harness::Opencode, "1.3.0"),
            (Harness::Kimi, "0.36.1"),
            // dsh line: a later candidate, a later patch, and the eventual
            // FINAL 0.1.0 (semver: a release outranks its candidates) all
            // proceed-with-warning on the same major.
            (Harness::Deepseek, "0.1.0-rc.9"),
            (Harness::Deepseek, "0.1.1-rc.1"),
            (Harness::Deepseek, "0.1.0"),
            (Harness::Deepseek, "0.2.0"),
        ] {
            assert_eq!(
                check_version(harness, newer),
                VersionVerdict::NewerThanPinned,
                "{harness} {newer}"
            );
        }
    }

    #[test]
    fn check_version_refuses_below_pin_other_major_and_garbage() {
        let refused = |harness: Harness, version: &str| match check_version(harness, version) {
            VersionVerdict::Refused { reason } => reason,
            other => panic!("{harness} {version:?}: expected Refused, got {other:?}"),
        };
        // Below the floor on the same major.
        assert!(refused(Harness::Claude, "2.1.231").contains("below"));
        assert!(refused(Harness::Claude, "2.0.999").contains("below"));
        assert!(refused(Harness::Codex, "0.146.9").contains("below"));
        assert!(refused(Harness::Kimi, "0.35.0").contains("below"));
        // dsh floor: earlier candidates and earlier triples refuse.
        assert!(refused(Harness::Deepseek, "0.1.0-rc.7").contains("below"));
        assert!(refused(Harness::Deepseek, "0.0.9").contains("below"));
        assert!(refused(Harness::Deepseek, "0.0.9-rc.20").contains("below"));
        // A different major refuses in BOTH directions.
        assert!(refused(Harness::Claude, "3.0.0").contains("major"));
        assert!(refused(Harness::Claude, "1.9.9").contains("major"));
        assert!(refused(Harness::Codex, "1.0.0").contains("major"));
        assert!(refused(Harness::Opencode, "2.0.0").contains("major"));
        assert!(refused(Harness::Deepseek, "1.1.0-rc.8").contains("major"));
        // Unparseable text refuses and never echoes more than a label.
        for garbage in ["", "abc", "2.1", "2.1.232.1", "v2.1.232", "2.1.x"] {
            let reason = refused(Harness::Claude, garbage);
            assert!(reason.contains("not x.y.z"), "{garbage:?}: {reason}");
        }
        // Only the two measured dsh shapes parse: any other pre-release
        // label, a bare `-rc` suffix, or a `v` prefix refuses.
        for garbage in [
            "0.1.0-rc",
            "0.1.0-rc.",
            "0.1.0-beta.1",
            "0.1.0-rc.8.1",
            "v0.1.0-rc.8",
            "0.1-rc.8",
        ] {
            let reason = refused(Harness::Deepseek, garbage);
            assert!(
                reason.contains("not x.y.z or x.y.z-rc.N"),
                "{garbage:?}: {reason}"
            );
        }
        let reason = refused(Harness::Claude, &"9".repeat(300));
        assert!(reason.len() < 128, "reason must stay label-sized: {reason}");
    }

    #[test]
    fn probe_runner_captures_success_and_reports_failures() {
        // A real successful capture through the production runner.
        let out = probe_runner(Path::new("/bin/echo"), &["7.8.9", "trailer"])
            .expect("echo probe succeeds");
        assert_eq!(leftmost_triple(&out).as_deref(), Some("7.8.9"));
        // A missing executable surfaces the spawn error.
        let err = probe_runner(
            Path::new("/nonexistent/throttle-probe-test"),
            &["--version"],
        )
        .expect_err("missing binary must fail");
        assert!(err.contains("spawn failed"), "{err}");
        // A non-zero exit is a probe failure, not silent empty output.
        let err = probe_runner(Path::new("false"), &[]).expect_err("false exits non-zero");
        assert!(err.contains("status"), "{err}");
    }

    #[test]
    fn probe_runner_kills_an_overrunning_client_at_the_deadline() {
        let started = Instant::now();
        let err = probe_runner(Path::new("sleep"), &["30"]).expect_err("sleep must time out");
        assert!(err.contains("bound"), "{err}");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= VERSION_PROBE_TIMEOUT && elapsed < VERSION_PROBE_TIMEOUT * 3,
            "kill must land near the deadline, took {elapsed:?}"
        );
    }
}
