//! Build-commit resolution shared by `build.rs` and the root library's unit
//! tests (`src/lib.rs` includes this file under `cfg(test)`), so the rule the
//! build script applies and the rule the tests pin cannot drift apart.
//!
//! Order: a NON-EMPTY explicit override (release CI, the deploy script's
//! `THROTTLE_BUILD_COMMIT` build-arg), then the git probe, then `unknown`. An
//! empty or whitespace-only override is treated as absent: a compose file that
//! interpolates an unset variable to `""`, or a Dockerfile `ARG` passed an
//! empty value, must not erase the probe.

/// Resolve the commit the binary reports. `probe` runs only when the override
/// is absent or blank. Either source is trimmed and normalized to at most 12
/// characters, so dev and release binaries report the same identity shape.
pub fn resolve_build_commit(
    explicit: Option<String>,
    probe: impl FnOnce() -> Option<String>,
) -> String {
    fn non_blank(value: String) -> Option<String> {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.chars().take(12).collect())
    }
    explicit
        .and_then(non_blank)
        .or_else(|| probe().and_then(non_blank))
        .unwrap_or_else(|| "unknown".into())
}

/// Watch Git identity without handing Cargo a perpetually missing input.
/// A packed branch has no loose ref; watch its nearest existing parent so a
/// later commit creating that loose ref still invalidates the embedded ID.
pub fn git_watch_paths(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let git = |args: &[&str]| {
        hv_sys::command::child_command("git")
            .current_dir(root)
            .args(args)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let resolve = |value: String| {
        let path = std::path::PathBuf::from(value);
        if path.is_absolute() {
            path
        } else {
            root.join(path)
        }
    };
    let mut paths = Vec::new();
    if let Some(dir) = git(&["rev-parse", "--git-dir"]) {
        let head = resolve(dir).join("HEAD");
        if head.exists() {
            paths.push(head);
        }
    }
    if let Some(common) = git(&["rev-parse", "--git-common-dir"]) {
        let common = resolve(common);
        let packed = common.join("packed-refs");
        if packed.exists() {
            paths.push(packed);
        }
        if let Some(reference) = git(&["symbolic-ref", "-q", "HEAD"]) {
            let mut path = common.join(reference);
            while !path.exists() && path != common {
                if !path.pop() {
                    break;
                }
            }
            if path.exists() {
                paths.push(path);
            }
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::resolve_build_commit;

    #[test]
    fn a_set_override_wins_without_running_the_probe() {
        let commit = resolve_build_commit(Some("0123456789abcdef".into()), || {
            panic!("the probe must not run when an override is set")
        });
        assert_eq!(commit, "0123456789ab");
    }

    #[test]
    fn an_empty_override_does_not_erase_the_probe() {
        assert_eq!(
            resolve_build_commit(Some(String::new()), || Some("fedcba987654\n".into())),
            "fedcba987654"
        );
        assert_eq!(
            resolve_build_commit(Some("  \t".into()), || Some("fedcba987654".into())),
            "fedcba987654"
        );
    }

    #[test]
    fn no_override_and_no_probe_is_unknown() {
        assert_eq!(resolve_build_commit(None, || None), "unknown");
        assert_eq!(
            resolve_build_commit(Some(String::new()), || None),
            "unknown"
        );
        assert_eq!(
            resolve_build_commit(None, || Some(String::new())),
            "unknown"
        );
    }

    #[test]
    fn cargo_keeps_git_identity_fresh_without_rebuilding_unchanged_checkouts() {
        use std::{fs, path::Path, process::Command};

        fn output(command: &mut Command) -> String {
            // A nested fixture must not inherit the outer checkout's Git scope.
            for key in [
                "GIT_DIR",
                "GIT_COMMON_DIR",
                "GIT_WORK_TREE",
                "GIT_INDEX_FILE",
            ] {
                command.env_remove(key);
            }
            let result = command.output().expect("start fixture command");
            assert!(
                result.status.success(),
                "{command:?}: {}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8(result.stdout).unwrap().trim().to_owned()
        }
        fn git(root: &Path, args: &[&str]) -> String {
            output(
                Command::new("git")
                    .current_dir(root)
                    .args([
                        "-c",
                        "core.hooksPath=/dev/null",
                        "-c",
                        "commit.gpgsign=false",
                    ])
                    .args(args)
                    .env("GIT_AUTHOR_NAME", "Build identity test")
                    .env("GIT_AUTHOR_EMAIL", "build-identity@example.invalid")
                    .env("GIT_COMMITTER_NAME", "Build identity test")
                    .env("GIT_COMMITTER_EMAIL", "build-identity@example.invalid"),
            )
        }
        fn check(root: &Path, target: &Path, expected: &str) {
            let build = || {
                let cargo = fs::canonicalize(env!("CARGO")).expect("declared Cargo executable");
                let mut command = Command::new(cargo);
                command
                    .current_dir(root)
                    .args(["build", "--offline", "--quiet", "--target-dir"])
                    .arg(target)
                    .env_remove("THROTTLE_BUILD_COMMIT");
                if let Some(rustc) = option_env!("BAZEL_CARGO_RUSTC") {
                    // Keep the runfiles sysroot: resolving its symlink would
                    // lose the separately declared standard library files.
                    let rustc = std::env::current_dir().unwrap().join(rustc);
                    let sysroot = rustc.parent().unwrap().parent().unwrap();
                    command.env("RUSTC", &rustc).env(
                        "CARGO_ENCODED_RUSTFLAGS",
                        format!("--sysroot\x1f{}", sysroot.display()),
                    );
                }
                output(&mut command);
                let stamp = output(&mut Command::new(target.join("debug").join(format!(
                    "git-identity-probe{}",
                    std::env::consts::EXE_SUFFIX
                ))));
                assert_eq!(stamp, expected, "stale embedded identity in {root:?}");
                fs::read_to_string(root.join(".build-runs")).unwrap()
            };
            let first = build();
            assert_eq!(
                first,
                build(),
                "unchanged checkout reran the Cargo build script in {root:?}"
            );
        }

        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("source");
        let target = temporary.path().join("target");
        fs::create_dir_all(root.join("src")).unwrap();
        git(&root, &["init", "--initial-branch=main"]);
        assert!(!super::git_watch_paths(&root).is_empty());
        fs::write(
            root.join("Cargo.toml"),
            format!(
                "[package]\nname='git-identity-probe'\nversion='0.0.0'\nedition='2021'\n[workspace]\n[build-dependencies]\nhv-sys={{path={:?}}}\n",
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../hv-sys")
            ),
        )
        .unwrap();
        fs::write(root.join(".gitignore"), ".build-runs\nCargo.lock\n").unwrap();
        fs::write(
            root.join("src/main.rs"),
            "fn main() { println!(\"{}\", env!(\"PROBE_COMMIT\")); }\n",
        )
        .unwrap();
        let helper = fs::canonicalize(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("build_support/build_commit.rs"),
        )
        .unwrap();
        fs::write(
            root.join("build.rs"),
            format!(
                r##"#[path = {helper:?}]
mod build_commit;
fn main() {{
    use std::io::Write;
    let mut runs = std::fs::OpenOptions::new().create(true).append(true)
        .open(".build-runs").unwrap();
    writeln!(runs, "build").unwrap();
    let commit = build_commit::resolve_build_commit(None, || {{
        std::process::Command::new("git").args(["rev-parse", "--short=12", "HEAD"])
            .output().ok().filter(|o| o.status.success())
            .map(|o| String::from_utf8(o.stdout).unwrap())
    }});
    println!("cargo:rustc-env=PROBE_COMMIT={{commit}}");
    println!("cargo:rerun-if-changed=build.rs");
    for path in build_commit::git_watch_paths(std::path::Path::new(".")) {{
        println!("cargo:rerun-if-changed={{}}", path.display());
    }}
}}
"##
            ),
        )
        .unwrap();

        // Unborn, loose, packed, recreated loose, and packed-only movement.
        check(&root, &target, "unknown");
        git(
            &root,
            &["add", "Cargo.toml", "build.rs", "src", ".gitignore"],
        );
        git(&root, &["commit", "-m", "initial"]);
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );
        git(&root, &["commit", "--allow-empty", "-m", "loose"]);
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );
        git(&root, &["pack-refs", "--all"]);
        assert!(!root.join(".git/refs/heads/main").exists());
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );
        git(&root, &["commit", "--allow-empty", "-m", "recreated loose"]);
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );
        git(&root, &["pack-refs", "--all"]);
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );
        git(&root, &["commit", "--allow-empty", "-m", "packed movement"]);
        git(&root, &["pack-refs", "--all"]);
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );

        // Detached HEAD and linked worktrees must keep their distinct HEADs.
        git(&root, &["checkout", "--detach", "HEAD~1"]);
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );
        git(&root, &["commit", "--allow-empty", "-m", "detached"]);
        check(
            &root,
            &target,
            &git(&root, &["rev-parse", "--short=12", "HEAD"]),
        );
        let linked = temporary.path().join("linked");
        git(
            &root,
            &[
                "worktree",
                "add",
                "-b",
                "nested/topic",
                linked.to_str().unwrap(),
            ],
        );
        git(&root, &["pack-refs", "--all"]);
        check(
            &linked,
            &target,
            &git(&linked, &["rev-parse", "--short=12", "HEAD"]),
        );
        git(&linked, &["commit", "--allow-empty", "-m", "linked"]);
        check(
            &linked,
            &target,
            &git(&linked, &["rev-parse", "--short=12", "HEAD"]),
        );
    }
}
