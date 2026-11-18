//! Checks a built release-set manifest (`hypervibe.release-set/1`, JSON)
//! against the P1 contract, in the managed job that built its artifacts.
//!
//! ```text
//! cargo run --locked -p hv-contracts --example release_set_check -- MANIFEST ARTIFACT_DIR
//! ```
//!
//! It parses the manifest (unknown fields are refused), runs
//! [`ReleaseSet::check_unsigned`], then reads every artifact from
//! `ARTIFACT_DIR/sha256-<hex>` and compares the file's sha256 with the digest
//! the manifest names. Each shipped settings layer (revision 3, S6) is read
//! beside the manifest and checked by
//! [`hv_contracts::installation::check_settings_layer`]: its digest and its
//! `hypervibe.settings-layer/1` envelope. The packaging recipe,
//! `build/release-set.mjs`, runs it
//! (`docs/operations/release-packaging.md`). Exit 0 accepted, 1 refused,
//! 2 usage.

use std::path::Path;
use std::process::ExitCode;

use hv_contracts::installation::{ReleaseSet, SHA256_DIGEST_PREFIX, check_settings_layer};
use sha2::{Digest, Sha256};

fn check(manifest: &Path, artifacts: &Path) -> Result<ReleaseSet, String> {
    let text =
        std::fs::read_to_string(manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let set: ReleaseSet =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", manifest.display()))?;
    set.check_unsigned().map_err(|e| e.to_string())?;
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
    let dir = manifest.parent().unwrap_or(Path::new("."));
    for layer in &set.settings_layers {
        let path = dir.join(&layer.file);
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        check_settings_layer(layer, &bytes)?;
    }
    Ok(set)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [manifest, artifacts] = args.as_slice() else {
        eprintln!("usage: release_set_check MANIFEST ARTIFACT_DIR");
        return ExitCode::from(2);
    };
    match check(Path::new(manifest), Path::new(artifacts)) {
        Ok(set) => {
            println!(
                "release set {} accepted: unsigned, resolved, {} artifact digest(s) match their files, {} settings layer(s) checked",
                set.id,
                set.artifacts.len(),
                set.settings_layers.len()
            );
            for closure in &set.closures {
                if let Some(digest) = set.closure_digest(&closure.deployment_profile) {
                    println!("closure {}: {digest}", closure.deployment_profile);
                }
            }
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            eprintln!("release set refused: {refusal}");
            ExitCode::FAILURE
        }
    }
}
