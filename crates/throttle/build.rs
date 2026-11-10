// build.rs
use hv_sys::command::child_command;

#[path = "build_support/build_commit.rs"]
mod build_commit;
#[path = "build_support/envelope_provenance.rs"]
mod envelope_provenance;

fn main() {
    // Prefer a non-empty explicit override (release CI, the image build-arg),
    // then git, then "unknown". An empty override is absent, never a value
    // that skips the probe (build_support/build_commit.rs pins the rule).
    let commit =
        build_commit::resolve_build_commit(std::env::var("THROTTLE_BUILD_COMMIT").ok(), || {
            child_command("git")
                .args(["rev-parse", "--short=12", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        });
    println!("cargo:rustc-env=THROTTLE_BUILD_COMMIT={commit}");
    println!("cargo:rerun-if-env-changed=THROTTLE_BUILD_COMMIT");

    // A Cargo integration test's `CARGO_BIN_EXE_throttle` build is not the
    // same evidence subject as an ordinary debug or release build, even when
    // their source/features happen to agree. The measurement command and the
    // pinned release workflow each opt in with their own exact marker; every
    // ordinary build stamps `ordinary` and therefore fails closed.
    let build_context = match std::env::var(envelope_provenance::BUILD_CONTEXT_ENV) {
        Ok(value)
            if value == envelope_provenance::MEASUREMENT_BUILD_CONTEXT
                || value == envelope_provenance::RELEASE_BUILD_CONTEXT =>
        {
            value
        }
        Ok(_) => "invalid".to_owned(),
        Err(_) => "ordinary".to_owned(),
    };
    println!("cargo:rustc-env=THROTTLE_ENVELOPE_BUILD_CONTEXT={build_context}");
    println!(
        "cargo:rerun-if-env-changed={}",
        envelope_provenance::BUILD_CONTEXT_ENV
    );

    // Expanded Cargo feature set for this exact binary. The D3 measurement was
    // taken with the production `--features sqlite` shape (default expands to
    // full/monitor/swarm); a differently compiled binary must not inherit that
    // evidence merely because its source bytes match.
    let build_features = envelope_provenance::enabled_cargo_features(std::path::Path::new("."))
        .unwrap_or_else(|| vec!["unavailable".to_owned()]);
    println!(
        "cargo:rustc-env=THROTTLE_BUILD_FEATURE_PROFILE={}",
        build_features.join(",")
    );
    let build_profile_rev =
        envelope_provenance::envelope_build_profile_key(std::path::Path::new("."), &build_features)
            .unwrap_or_else(|| "unavailable".into());
    println!("cargo:rustc-env=THROTTLE_ENVELOPE_BUILD_PROFILE_REV={build_profile_rev}");
    for (source, target) in [
        ("PROFILE", "THROTTLE_BUILD_CARGO_PROFILE"),
        ("OPT_LEVEL", "THROTTLE_BUILD_OPT_LEVEL"),
        ("TARGET", "THROTTLE_BUILD_TARGET"),
    ] {
        println!(
            "cargo:rustc-env={target}={}",
            std::env::var(source).unwrap_or_else(|_| "unavailable".into())
        );
    }
    let rustc_version = std::env::var("RUSTC")
        .ok()
        .and_then(|rustc| child_command(rustc).arg("--version").output().ok())
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .unwrap_or_else(|| "unavailable".into());
    println!("cargo:rustc-env=THROTTLE_BUILD_RUSTC_VERSION={rustc_version}");
    let cargo_version = std::env::var("CARGO")
        .ok()
        .and_then(|cargo| child_command(cargo).arg("--version").output().ok())
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .unwrap_or_else(|| "unavailable".into());
    println!("cargo:rustc-env=THROTTLE_BUILD_CARGO_VERSION={cargo_version}");

    // The D3 measuring harness and its canonical proving target were retired
    // with the reconciler cohort. Keep the non-overridable stamp so the
    // embedded historical register fails closed in `doctor --production`;
    // manufacturing a replacement key from unrelated tests would fabricate
    // freshness.
    let repo_root = std::path::Path::new(".");
    let harness_rev =
        envelope_provenance::harness_content_key(repo_root).unwrap_or_else(|| "unavailable".into());
    println!("cargo:rustc-env=THROTTLE_ENVELOPE_HARNESS_REV={harness_rev}");

    // Retain the broad manifest-selected subject key as a diagnostic over the
    // current source. It cannot qualify the register without the independent
    // harness key above.
    let subject = envelope_provenance::measurement_subject(repo_root);
    let subject_rev = subject
        .as_ref()
        .map(|subject| subject.key.clone())
        .unwrap_or_else(|| "unavailable".into());
    println!("cargo:rustc-env=THROTTLE_ENVELOPE_SUBJECT_REV={subject_rev}");

    // Both keys are content-derived. Watch every selected path (directories
    // catch newly added files) plus every currently enumerated file so an
    // incremental build cannot retain an older stamp.
    println!(
        "cargo:rerun-if-changed={}",
        envelope_provenance::SUBJECT_PATHS_REL
    );
    if let Some(pathspecs) = envelope_provenance::measurement_subject_pathspecs(repo_root) {
        for path in pathspecs {
            let selected = repo_root.join(&path);
            // A missing optional toolchain/config root is still represented by
            // the authoritative manifest, but Cargo treats a watched missing
            // path as perpetually dirty. Watch it only once it exists; the
            // manifest/source inventory remains the fail-closed authority.
            if selected.exists() || selected.is_symlink() {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }
    if let Some(subject) = subject {
        for file in subject.files {
            println!("cargo:rerun-if-changed={}", file.display());
        }
        // Reading entries here is intentional: it keeps the shared helper's
        // selected-file inventory exercised by the build as well as the gate.
        let _ = subject.entries;
    }
    // Re-stamp when HEAD moves. .git may be absent (packaged source) — ignore.
    //
    // Watching only `<git-dir>/HEAD` was NOT enough, and the gap was a real
    // release defect: on a branch, `HEAD` holds `ref: refs/heads/<branch>` and
    // that file's CONTENT does not change when you commit — only the ref it
    // points at moves. So an incremental build after `git commit` kept the
    // PREVIOUS commit baked in, and `throttle --version`, `/health`'s `commit`
    // and the install-identity sidecar all reported a commit the binary was not
    // built from. `gate_p0_release_identity` is what catches it, and is how this
    // was found while staging 0.6.9. CI builds from a fresh checkout and was
    // never affected; local and release-staging builds were.
    //
    // The helper watches the resolved loose ref or its existing parent, plus
    // packed-refs when present. Missing watched files make Cargo rebuild on
    // every invocation (BEY-7089); ignoring a missing loose ref entirely would
    // instead retain a stale ID when the next commit recreates it.
    for path in build_commit::git_watch_paths(repo_root) {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}
