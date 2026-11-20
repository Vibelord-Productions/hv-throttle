//! Checks a built release-set manifest (`hypervibe.release-set/1`, JSON)
//! against the P1 contract, in the managed job that built its artifacts, and
//! checks an artifact folder published for one deployment profile.
//!
//! ```text
//! cargo run --locked -p hv-contracts --example release_set_check -- MANIFEST ARTIFACT_DIR
//! cargo run --locked -p hv-contracts --example release_set_check -- --published PROFILE MANIFEST ARTIFACT_DIR
//! ```
//!
//! Both forms parse the manifest (unknown fields are refused) and run
//! [`ReleaseSet::check_unsigned`]. Each shipped settings layer (revision 3,
//! S6) is read beside the manifest and checked by
//! [`hv_contracts::installation::check_settings_layer`]: its digest and its
//! `hypervibe.settings-layer/1` envelope.
//!
//! The first form reads every artifact from `ARTIFACT_DIR/sha256-<hex>` and
//! compares the file's sha256 with the digest the manifest names. The
//! packaging recipe, `build/release-set.mjs`, runs it
//! (`docs/operations/release-packaging.md`).
//!
//! The second form is for the folder a publishing step leaves for `PROFILE`:
//! the set is written once with every closure, and the files the offered
//! closure does not name are left out at publication. It lists `ARTIFACT_DIR`
//! and passes every entry to [`ReleaseSet::check_published_folder`]: every
//! file of `PROFILE`'s closure is there and equal, and any other entry is
//! refused by name. A link is not followed: it is an entry that is no regular
//! file.
//!
//! Exit 0 accepted, 1 refused, 2 usage.

use std::path::Path;
use std::process::ExitCode;

use hv_contracts::installation::{
    FolderEntry, ReleaseSet, SHA256_DIGEST_PREFIX, check_settings_layer, sha256_digest,
};
use sha2::{Digest, Sha256};

/// The manifest, parsed and passed through the unsigned set's own check.
fn read_set(manifest: &Path) -> Result<ReleaseSet, String> {
    let text =
        std::fs::read_to_string(manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let set: ReleaseSet =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", manifest.display()))?;
    set.check_unsigned().map_err(|e| e.to_string())?;
    Ok(set)
}

/// Every artifact of the set is in `artifacts` under its digest's name, with
/// the manifest's size and bytes.
fn check_every_artifact(set: &ReleaseSet, artifacts: &Path) -> Result<(), String> {
    for artifact in &set.artifacts {
        let hex = artifact
            .digest
            .strip_prefix(SHA256_DIGEST_PREFIX)
            .ok_or_else(|| format!("{}: digest without its prefix", artifact.id))?;
        let path = artifacts.join(format!("sha256-{hex}"));
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(size) = artifact.size
            && bytes.len() as u64 != size
        {
            return Err(format!(
                "{}: the file is {} bytes, the manifest names {}",
                artifact.id,
                bytes.len(),
                size
            ));
        }
        let actual = hex::encode(Sha256::digest(&bytes));
        if actual != hex {
            return Err(format!(
                "{}: the file's sha256 is {actual}, the manifest names {hex}",
                artifact.id
            ));
        }
    }
    Ok(())
}

/// Every settings layer the set ships is beside the manifest and passes its
/// own check.
fn check_layers(set: &ReleaseSet, manifest: &Path) -> Result<(), String> {
    let dir = manifest.parent().unwrap_or(Path::new("."));
    for layer in &set.settings_layers {
        let path = dir.join(&layer.file);
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        check_settings_layer(layer, &bytes)?;
    }
    Ok(())
}

/// What `artifacts` holds, one entry for each name: for a regular file its
/// length and digest, for anything else no measure. A link is not followed.
fn folder_listing(artifacts: &Path) -> Result<Vec<FolderEntry>, String> {
    let read = |e: std::io::Error| format!("{}: {e}", artifacts.display());
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(artifacts).map_err(read)? {
        let entry = entry.map_err(read)?;
        let path = entry.path();
        let name = entry.file_name().into_string().map_err(|name| {
            format!(
                "{}: the entry {} has a name that is not UTF-8",
                artifacts.display(),
                name.to_string_lossy()
            )
        })?;
        let kind =
            std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file = if kind.is_file() {
            let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            Some((bytes.len() as u64, sha256_digest(&bytes)))
        } else {
            None
        };
        entries.push(FolderEntry { name, file });
    }
    Ok(entries)
}

/// The published-folder rule over what `artifacts` holds: the number of
/// files `profile`'s closure names, or the refusal.
fn check_published(set: &ReleaseSet, profile: &str, artifacts: &Path) -> Result<usize, String> {
    set.check_published_folder(profile, &folder_listing(artifacts)?)
}

/// The first form: the whole set beside its manifest.
fn check(manifest: &Path, artifacts: &Path) -> Result<String, String> {
    let set = read_set(manifest)?;
    check_every_artifact(&set, artifacts)?;
    check_layers(&set, manifest)?;
    let mut lines = format!(
        "release set {} accepted: unsigned, resolved, {} artifact digest(s) match their files, {} settings layer(s) checked",
        set.id,
        set.artifacts.len(),
        set.settings_layers.len()
    );
    for closure in &set.closures {
        if let Some(digest) = set.closure_digest(&closure.deployment_profile) {
            lines.push_str(&format!(
                "\nclosure {}: {digest}",
                closure.deployment_profile
            ));
        }
    }
    Ok(lines)
}

/// The second form: the folder published for one profile.
fn published(profile: &str, manifest: &Path, artifacts: &Path) -> Result<String, String> {
    let set = read_set(manifest)?;
    let files = check_published(&set, profile, artifacts)?;
    check_layers(&set, manifest)?;
    let digest = set
        .closure_digest(profile)
        .ok_or_else(|| format!("{profile}: the closure has no digest"))?;
    Ok(format!(
        "release set {} accepted as published for {profile}: unsigned, resolved, {files} file(s) of the closure match the manifest, the folder holds nothing else, {} settings layer(s) checked\nclosure {profile}: {digest}",
        set.id,
        set.settings_layers.len()
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match args.as_slice() {
        [manifest, artifacts] if manifest != "--published" => {
            check(Path::new(manifest), Path::new(artifacts))
        }
        [flag, profile, manifest, artifacts] if flag == "--published" => {
            published(profile, Path::new(manifest), Path::new(artifacts))
        }
        _ => {
            eprintln!(
                "usage: release_set_check MANIFEST ARTIFACT_DIR\n       release_set_check --published PROFILE MANIFEST ARTIFACT_DIR"
            );
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(lines) => {
            println!("{lines}");
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            eprintln!("release set refused: {refusal}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// A folder of this test's own under the system's temporary folder,
    /// empty at the start.
    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("release-set-check-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch folder is made");
        dir
    }

    const HYPER: &[u8] = b"the hyper program";
    const AGENT: &[u8] = b"the agent program";
    const TEAM: &[u8] = b"the team server's program";

    fn file_name(bytes: &[u8]) -> String {
        hv_contracts::installation::artifact_file_name(&sha256_digest(bytes))
            .expect("a digest with its prefix")
    }

    /// A set of three artifacts; `integrated-local`'s closure names the first
    /// two. Only the members the folder rule reads are meaningful.
    fn set() -> ReleaseSet {
        let artifact = |id: &str, bytes: &[u8]| {
            serde_json::json!({
                "id": id,
                "component": "component",
                "target": "x86_64-unknown-linux-gnu",
                "digest": sha256_digest(bytes),
                "source_revision": "revision",
                "platform_requirements": "none",
                "provenance": "test"
            })
        };
        serde_json::from_value(serde_json::json!({
            "schema": "hypervibe.release-set/1",
            "id": "release:test",
            "provenance": "test",
            "qualification": "test",
            "deployment_profiles": ["integrated-local"],
            "signing": {
                "signer_key": "unsigned",
                "format": "unsigned",
                "canonicalization": "unsigned",
                "issued_at": "unsigned",
                "expires_at": "unsigned",
                "security_generation": "unsigned"
            },
            "compatibility": {"qualified_peer_matrix": "test", "dependency_contracts": "test"},
            "closures": [{
                "deployment_profile": "integrated-local",
                "artifacts": ["artifact:hyper", "artifact:agent"],
                "basis": "test"
            }],
            "artifacts": [
                artifact("artifact:hyper", HYPER),
                artifact("artifact:agent", AGENT),
                artifact("artifact:service-team", TEAM)
            ]
        }))
        .expect("the test's set parses")
    }

    /// The folder as a publishing step leaves it for `integrated-local`.
    fn published_folder(name: &str) -> PathBuf {
        let dir = scratch(name);
        for bytes in [HYPER, AGENT] {
            std::fs::write(dir.join(file_name(bytes)), bytes).expect("an artifact file is written");
        }
        dir
    }

    fn refusal(dir: &Path) -> String {
        match check_published(&set(), "integrated-local", dir) {
            Ok(files) => panic!("OBSERVED accepted with {files} file(s); EXPECTED a refusal"),
            Err(refusal) => refusal,
        }
    }

    #[test]
    fn a_folder_of_exactly_the_closures_files_is_accepted_and_any_other_entry_is_refused_by_name() {
        let dir = published_folder("exact");
        assert_eq!(check_published(&set(), "integrated-local", &dir), Ok(2));

        std::fs::write(dir.join(file_name(TEAM)), TEAM).expect("the outside file is written");
        assert_eq!(
            refusal(&dir),
            format!(
                "artifact:service-team: its file {} is in the folder and the artifact is outside integrated-local's closure",
                file_name(TEAM)
            )
        );
        std::fs::remove_file(dir.join(file_name(TEAM))).expect("the outside file is removed");

        std::fs::write(dir.join("notes.txt"), b"a note").expect("a stray file is written");
        assert_eq!(
            refusal(&dir),
            "notes.txt: it is in the folder and no artifact of the set names it"
        );
        std::fs::remove_file(dir.join("notes.txt")).expect("the stray file is removed");

        std::fs::create_dir(dir.join("old")).expect("a folder is made");
        assert_eq!(
            refusal(&dir),
            "old: it is in the folder and no artifact of the set names it"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_closure_file_that_is_missing_or_holds_other_bytes_is_refused_by_what_was_read() {
        let dir = published_folder("bytes");
        std::fs::write(dir.join(file_name(AGENT)), b"other bytes").expect("the file is rewritten");
        assert_eq!(
            refusal(&dir),
            format!(
                "artifact:agent: {} has the digest {}, the manifest names {}",
                file_name(AGENT),
                sha256_digest(b"other bytes"),
                sha256_digest(AGENT)
            )
        );
        std::fs::remove_file(dir.join(file_name(AGENT))).expect("the file is removed");
        assert_eq!(
            refusal(&dir),
            format!(
                "artifact:agent: its file {} is not in the folder",
                file_name(AGENT)
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_the_right_bytes_is_not_followed() {
        let dir = published_folder("link");
        let elsewhere = scratch("link-target");
        std::fs::write(elsewhere.join("agent"), AGENT).expect("the target is written");
        std::fs::remove_file(dir.join(file_name(AGENT))).expect("the file is removed");
        std::os::unix::fs::symlink(elsewhere.join("agent"), dir.join(file_name(AGENT)))
            .expect("the link is made");
        assert_eq!(
            refusal(&dir),
            format!(
                "artifact:agent: {} is in the folder and is no regular file",
                file_name(AGENT)
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    /// The first form, which the packaging recipe runs on the whole set: it
    /// asks for every artifact of the set and looks at no other entry.
    #[test]
    fn the_first_form_reads_every_artifact_of_the_set_and_no_other_entry() {
        let dir = published_folder("whole");
        let refusal = match check_every_artifact(&set(), &dir) {
            Ok(()) => panic!("OBSERVED accepted; EXPECTED the team server's file asked for"),
            Err(refusal) => refusal,
        };
        assert!(
            refusal.starts_with(&format!("{}: ", dir.join(file_name(TEAM)).display())),
            "OBSERVED {refusal}; EXPECTED the missing file's path and the read's own error"
        );
        std::fs::write(dir.join(file_name(TEAM)), TEAM).expect("the third file is written");
        std::fs::write(dir.join("notes.txt"), b"a note").expect("a stray file is written");
        assert_eq!(check_every_artifact(&set(), &dir), Ok(()));
        std::fs::write(dir.join(file_name(TEAM)), b"other bytes").expect("the file is rewritten");
        assert_eq!(
            check_every_artifact(&set(), &dir),
            Err(format!(
                "artifact:service-team: the file's sha256 is {}, the manifest names {}",
                &sha256_digest(b"other bytes")["sha256:".len()..],
                &sha256_digest(TEAM)["sha256:".len()..]
            ))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_folder_that_cannot_be_listed_is_refused_with_its_path() {
        let dir = scratch("absent");
        std::fs::remove_dir_all(&dir).expect("the folder is removed");
        let refusal = refusal(&dir);
        assert!(
            refusal.starts_with(&format!("{}: ", dir.display())),
            "OBSERVED {refusal}; EXPECTED the folder's path and the read's own error"
        );
    }
}
