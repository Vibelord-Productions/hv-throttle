// src/provenance.rs
//! Build/schema identity. `BUILD_COMMIT` is stamped by build.rs from git
//! (fallback: the THROTTLE_BUILD_COMMIT env at compile time, else "unknown").

/// Short git commit of the source this binary was built from.
pub const BUILD_COMMIT: &str = env!("THROTTLE_BUILD_COMMIT");
/// Sorted, comma-separated expanded Cargo feature set for this binary.
pub const BUILD_FEATURE_PROFILE: &str = env!("THROTTLE_BUILD_FEATURE_PROFILE");
/// Cargo profile used to compile this binary.
pub const BUILD_CARGO_PROFILE: &str = env!("THROTTLE_BUILD_CARGO_PROFILE");
/// Resolved optimization level used to compile this binary.
pub const BUILD_OPT_LEVEL: &str = env!("THROTTLE_BUILD_OPT_LEVEL");
/// Rust target triple used to compile this binary.
pub const BUILD_TARGET: &str = env!("THROTTLE_BUILD_TARGET");
/// Rust compiler version used to compile this binary.
pub const BUILD_RUSTC_VERSION: &str = env!("THROTTLE_BUILD_RUSTC_VERSION");
/// Cargo version that orchestrated this build.
pub const BUILD_CARGO_VERSION: &str = env!("THROTTLE_BUILD_CARGO_VERSION");
/// Explicit build-purpose marker. Ordinary builds stamp `ordinary`; only the
/// integration-test command used by the D3 runner stamps its measurement id.
pub const ENVELOPE_BUILD_CONTEXT: &str = env!("THROTTLE_ENVELOPE_BUILD_CONTEXT");
/// Whether this crate was compiled with debug assertions enabled.
pub const BUILD_DEBUG_ASSERTIONS: bool = cfg!(debug_assertions);
/// Content key of the resolved Cargo/toolchain/target/rustflags build shape.
pub const ENVELOPE_BUILD_PROFILE_REV: &str = env!("THROTTLE_ENVELOPE_BUILD_PROFILE_REV");
/// Content key of the retired D3 measuring harness. This is deliberately
/// `"unavailable"` after reconciler retirement, so `doctor` fails closed rather
/// than certifying a historical register whose producer no longer exists.
pub const ENVELOPE_HARNESS_REV: &str = env!("THROTTLE_ENVELOPE_HARNESS_REV");
/// Content key of every production/build/harness input selected by
/// `tests/support/envelope-subject-paths.txt` as of this build. This binds the
/// D3 decision register to the daemon behavior that was measured, not merely
/// to the load-driver bytes. `"unavailable"` fails closed in production doctor.
pub const ENVELOPE_SUBJECT_REV: &str = env!("THROTTLE_ENVELOPE_SUBJECT_REV");
/// Version of the control-plane wire contract (goals/plans/lanes schema era).
pub const CONTROL_SCHEMA_VERSION: u32 = 1;
/// Persisted state schema — re-exported from state.rs (single source of truth).
pub use crate::state::STATE_SCHEMA_VERSION;

pub fn identity_json() -> serde_json::Value {
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "commit": BUILD_COMMIT,
        "control_schema": CONTROL_SCHEMA_VERSION,
        "state_schema": STATE_SCHEMA_VERSION,
    })
}

/// Identity of the installed npm wrapper, read from a `throttle-install.json`
/// sidecar adjacent to the running executable (see Task 8 for the install
/// shapes that place it there). Returns `"source build"` when no readable
/// sidecar is present (dev / `cargo run` binaries).
pub fn install_identity() -> serde_json::Value {
    install_identity_at(
        &crate::throttle_base::product::PRODUCTION_IDENTITY,
        &std::env::current_exe().unwrap_or_default(),
    )
}

/// Read the npm wrapper's install sidecar for an EXPLICIT product identity.
///
/// The sidecar name is identity-bearing (`throttle-install.json` vs
/// `throttle-rc-install.json`), so a candidate install dropped beside the
/// production binary is not provenance for the production binary: it reports
/// "source build" rather than adopting a foreign product's install record.
fn install_identity_at(
    identity: &'static crate::throttle_base::product::ProductIdentity,
    exe: &std::path::Path,
) -> serde_json::Value {
    let sidecar = match exe.parent() {
        Some(dir) => dir.join(identity.install_sidecar_name),
        None => return serde_json::json!("source build"),
    };
    let raw = match std::fs::read_to_string(&sidecar) {
        Ok(s) => s,
        Err(_) => return serde_json::json!("source build"),
    };
    let mut parsed: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return serde_json::json!("source build"),
    };
    let version_ok =
        parsed.get("version").and_then(|v| v.as_str()) == Some(env!("CARGO_PKG_VERSION"));
    let commit_ok = parsed.get("commit").and_then(|v| v.as_str()) == Some(BUILD_COMMIT);
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert(
            "valid".to_string(),
            serde_json::Value::Bool(version_ok && commit_ok),
        );
    }
    parsed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::throttle_base::product::{PRODUCTION_IDENTITY, RC_IDENTITY};

    #[test]
    fn commit_is_nonempty_and_identity_is_complete() {
        assert!(!BUILD_COMMIT.is_empty());
        let id = identity_json();
        assert_eq!(id["version"], env!("CARGO_PKG_VERSION"));
        assert!(id["commit"].is_string());
        assert_eq!(id["control_schema"], CONTROL_SCHEMA_VERSION);
        assert_eq!(id["state_schema"], STATE_SCHEMA_VERSION);
        assert_ne!(BUILD_FEATURE_PROFILE, "unavailable");
        assert!(
            ENVELOPE_BUILD_PROFILE_REV.len() == 40
                && ENVELOPE_BUILD_PROFILE_REV
                    .chars()
                    .all(|ch| ch.is_ascii_hexdigit()),
            "compiled envelope profile key is {:?} (features {:?})",
            ENVELOPE_BUILD_PROFILE_REV,
            BUILD_FEATURE_PROFILE,
        );
    }

    #[test]
    fn install_identity_reads_and_validates_sidecar() {
        let dir = std::env::temp_dir().join(format!("prov-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sidecar = dir.join(PRODUCTION_IDENTITY.install_sidecar_name);
        std::fs::write(
            &sidecar,
            format!(
                r#"{{"package":"@vibelord/throttle","version":"{}","commit":"{}"}}"#,
                env!("CARGO_PKG_VERSION"),
                BUILD_COMMIT
            ),
        )
        .unwrap();
        let id = install_identity_at(
            &PRODUCTION_IDENTITY,
            &dir.join(PRODUCTION_IDENTITY.process_name),
        );
        assert_eq!(id["package"], "@vibelord/throttle");
        assert_eq!(id["valid"], true);
        std::fs::write(
            &sidecar,
            r#"{"package":"@vibelord/throttle","version":"0.0.1","commit":"deadbeef0000"}"#,
        )
        .unwrap();
        assert_eq!(
            install_identity_at(
                &PRODUCTION_IDENTITY,
                &dir.join(PRODUCTION_IDENTITY.process_name)
            )["valid"],
            false
        );
        assert_eq!(
            install_identity_at(
                &PRODUCTION_IDENTITY,
                &std::path::PathBuf::from("/nonexistent").join(PRODUCTION_IDENTITY.process_name)
            ),
            serde_json::json!("source build")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Phase 0.4 — a sibling product's install sidecar is not our provenance.
    ///
    /// The RC candidate installs beside production. Both npm wrappers drop an
    /// install sidecar next to their binary, and before Phase 0.4 the name
    /// was a bare `"throttle-install.json"` literal, so whichever wrapper
    /// wrote last would have been reported as THIS binary's provenance.
    /// Reading an identity-named sidecar makes the two records unable to
    /// impersonate each other, in both directions.
    #[test]
    fn install_sidecars_do_not_cross_product_boundaries() {
        let dir = std::env::temp_dir().join(format!("prov-rc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let body = format!(
            r#"{{"package":"@vibelord/throttle-rc","version":"{}","commit":"{}"}}"#,
            env!("CARGO_PKG_VERSION"),
            BUILD_COMMIT
        );

        // Only the RC sidecar exists: production must NOT adopt it.
        std::fs::write(dir.join(RC_IDENTITY.install_sidecar_name), &body).unwrap();
        assert_eq!(
            install_identity_at(
                &PRODUCTION_IDENTITY,
                &dir.join(PRODUCTION_IDENTITY.process_name)
            ),
            serde_json::json!("source build"),
            "production adopted the RC candidate's install sidecar"
        );
        // …while the RC identity reads its own.
        assert_eq!(
            install_identity_at(&RC_IDENTITY, &dir.join(RC_IDENTITY.process_name))["package"],
            "@vibelord/throttle-rc"
        );

        // Symmetric: a stale production sidecar is not RC provenance.
        std::fs::remove_file(dir.join(RC_IDENTITY.install_sidecar_name)).unwrap();
        std::fs::write(
            dir.join(PRODUCTION_IDENTITY.install_sidecar_name),
            format!(
                r#"{{"package":"@vibelord/throttle","version":"{}","commit":"{}"}}"#,
                env!("CARGO_PKG_VERSION"),
                BUILD_COMMIT
            ),
        )
        .unwrap();
        assert_eq!(
            install_identity_at(&RC_IDENTITY, &dir.join(RC_IDENTITY.process_name)),
            serde_json::json!("source build"),
            "the RC candidate adopted production's install sidecar"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
