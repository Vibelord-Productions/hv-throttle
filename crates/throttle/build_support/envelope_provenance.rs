//! Content-addressed provenance shared by `build.rs` and the D3 envelope gate.
//!
//! This module uses the standard library and hv-sys's child constructor. The build script and the
//! integration test include the same source so their path selection and hash
//! grammar cannot drift into mutually green implementations.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use hv_sys::command::child_command;

pub const SUBJECT_PATHS_REL: &str = "tests/support/envelope-subject-paths.txt";
pub const BUILD_CONTEXT_ENV: &str = "THROTTLE_ENVELOPE_BUILD_CONTEXT";
pub const MEASUREMENT_BUILD_CONTEXT: &str = "cargo-test-cargo-bin-exe-v1";
#[allow(dead_code)] // build.rs uses this; the shared integration-test include does not.
pub const RELEASE_BUILD_CONTEXT: &str = "github-release-v1";
const REQUIRED_SUBJECT_PATHS: &[&str] = &[
    ".cargo",
    "Cargo.lock",
    "Cargo.toml",
    "apps",
    "build.rs",
    "build_support",
    "src",
    "crates",
    "examples",
    "rust-toolchain",
    "rust-toolchain.toml",
    "scripts/measure-decision-envelopes.sh",
    "tests/support",
];
const OPTIONAL_SUBJECT_PATHS: &[&str] = &[".cargo", "rust-toolchain", "rust-toolchain.toml"];
const REQUIRED_SUBJECT_FILES: &[&str] = &[
    "Cargo.lock",
    "Cargo.toml",
    "build.rs",
    "build_support/envelope_provenance.rs",
    "src/lib.rs",
    "src/main.rs",
    "src/cli.rs",
    "src/config.rs",
    "src/proxy.rs",
    "crates/throttle-base/Cargo.toml",
    "crates/throttle-base/src/lib.rs",
    "crates/hv-inference/Cargo.toml",
    "crates/hv-inference/src/lib.rs",
    "crates/throttle-providers/Cargo.toml",
    "crates/throttle-providers/src/lib.rs",
    "examples/classifier-harness-prompt.txt",
    "scripts/measure-decision-envelopes.sh",
    SUBJECT_PATHS_REL,
    "tests/support/mod.rs",
];

#[derive(Debug)]
pub struct MeasurementSubject {
    pub key: String,
    pub files: Vec<PathBuf>,
    pub entries: Vec<(String, String)>,
}

fn is_hex40(value: &str) -> bool {
    value.len() == 40 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn git_hash_stdin(repo_root: &Path, bytes: &[u8]) -> Option<String> {
    let mut child = child_command("git")
        .current_dir(repo_root)
        .args(["hash-object", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(bytes).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let key = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    is_hex40(&key).then_some(key)
}

fn file_blob_hash(repo_root: &Path, relative: &str) -> Option<String> {
    let path = Path::new(relative);
    if relative.starts_with('-')
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return None;
    }
    let full_path = repo_root.join(path);
    let metadata = std::fs::symlink_metadata(&full_path).ok()?;
    if metadata.file_type().is_symlink() {
        let target = std::fs::read_link(full_path).ok()?;
        let target = target.to_str()?;
        let mut tagged = b"symlink\0".to_vec();
        tagged.extend_from_slice(target.as_bytes());
        return git_hash_stdin(repo_root, &tagged);
    }
    if !metadata.is_file() {
        return None;
    }
    let output = child_command("git")
        .current_dir(repo_root)
        .args(["hash-object", "--no-filters", relative])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let hash = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    is_hex40(&hash).then_some(hash)
}

/// The canonical load driver was retired with the reconciler proving cohort.
/// Returning `None` is deliberate: shipped readiness must report the retained
/// envelope as unmeasurable instead of deriving a new key from unrelated test
/// support and silently blessing historical numbers.
pub fn harness_content_key(repo_root: &Path) -> Option<String> {
    let _ = repo_root;
    None
}

/// Exact enabled root-package Cargo features, preserving manifest spelling.
/// Cargo maps both `-` and `_` to `_` in `CARGO_FEATURE_*`; two declared names
/// with the same environment spelling are therefore ambiguous and fail closed.
pub fn enabled_cargo_features(repo_root: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(repo_root.join("Cargo.toml")).ok()?;
    let mut in_features = false;
    let mut by_env = std::collections::BTreeMap::<String, String>::new();
    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_features = line == "[features]";
            continue;
        }
        if !in_features || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, _) = line.split_once('=')?;
        let key = key.trim();
        let key = if (key.starts_with('"') && key.ends_with('"'))
            || (key.starts_with('\'') && key.ends_with('\''))
        {
            &key[1..key.len().checked_sub(1)?]
        } else {
            key
        };
        if key.is_empty()
            || !key
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        {
            return None;
        }
        let env_name = format!(
            "CARGO_FEATURE_{}",
            key.to_ascii_uppercase().replace('-', "_")
        );
        if by_env.insert(env_name, key.to_owned()).is_some() {
            return None;
        }
    }
    let mut enabled = Vec::new();
    for (name, value) in std::env::vars().filter(|(name, _)| name.starts_with("CARGO_FEATURE_")) {
        if value != "1" {
            return None;
        }
        enabled.push(by_env.get(&name)?.clone());
    }
    enabled.sort_unstable();
    enabled.dedup();
    Some(enabled)
}

pub fn measurement_subject_pathspecs(repo_root: &Path) -> Option<Vec<String>> {
    let raw = std::fs::read_to_string(repo_root.join(SUBJECT_PATHS_REL)).ok()?;
    let mut paths: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();
    paths.sort_unstable();
    paths.dedup();
    let mut required: Vec<String> = REQUIRED_SUBJECT_PATHS
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    required.sort_unstable();
    (paths == required).then_some(paths)
}

pub fn measurement_subject_entries(repo_root: &Path) -> Option<Vec<(String, String)>> {
    let pathspecs = measurement_subject_pathspecs(repo_root)?;
    let mut files = Vec::new();
    for pathspec in &pathspecs {
        let path = Path::new(&pathspec);
        let full_path = repo_root.join(path);
        if !full_path.exists() && !full_path.is_symlink() {
            if OPTIONAL_SUBJECT_PATHS.contains(&pathspec.as_str()) {
                continue;
            }
            return None;
        }
        collect_subject_files(repo_root, path, &mut files)?;
    }
    files.sort_unstable();
    files.dedup();
    if files.is_empty()
        || !REQUIRED_SUBJECT_FILES
            .iter()
            .all(|required| files.iter().any(|file| file == required))
    {
        return None;
    }
    local_manifest_paths_are_covered(repo_root, &pathspecs, &files)?;
    files
        .into_iter()
        .map(|path| file_blob_hash(repo_root, &path).map(|hash| (path, hash)))
        .collect()
}

/// Walk one authoritative root without consulting Git ignore/index state.
/// Ignored generated modules and untracked source therefore cannot change
/// compiled behavior while remaining invisible to the key. Symlinks fail
/// closed because following them can escape the authority root.
fn collect_subject_files(repo_root: &Path, relative: &Path, files: &mut Vec<String>) -> Option<()> {
    let full_path = repo_root.join(relative);
    let metadata = std::fs::symlink_metadata(&full_path).ok()?;
    // Rust follows source/dependency symlinks. Hashing only a link target name
    // would therefore let bytes outside the authority roots change invisibly;
    // following the link would let the roots escape. Refuse either ambiguity.
    if metadata.file_type().is_symlink() {
        return None;
    }
    if metadata.is_file() {
        files.push(relative.to_str()?.replace(std::path::MAIN_SEPARATOR, "/"));
        return Some(());
    }
    if !metadata.is_dir() {
        return None;
    }
    let mut children: Vec<PathBuf> = std::fs::read_dir(full_path)
        .ok()?
        .map(|entry| entry.ok().map(|entry| relative.join(entry.file_name())))
        .collect::<Option<Vec<_>>>()?;
    children.sort_unstable();
    for child in children {
        collect_subject_files(repo_root, &child, files)?;
    }
    Some(())
}

/// Refuse a Cargo `path = ...` or package `build = ...` input unless its
/// resolved file/directory is
/// already below one of the complete authority roots. This is deliberately a
/// small fail-closed lexer rather than a best-effort substring search: comments
/// and quoted prose cannot invent dependencies. Escaped/multiline prose is
/// skipped correctly, while an ambiguous path key/value fails closed.
fn local_manifest_paths_are_covered(
    repo_root: &Path,
    authority_paths: &[String],
    files: &[String],
) -> Option<()> {
    let canonical_root = repo_root.canonicalize().ok()?;
    let covered_roots: Vec<PathBuf> = authority_paths
        .iter()
        .filter_map(|relative| repo_root.join(relative).canonicalize().ok())
        .collect();
    for relative in files.iter().filter(|path| path.ends_with("Cargo.toml")) {
        let manifest = repo_root.join(relative);
        let raw = std::fs::read_to_string(&manifest).ok()?;
        for local_path in toml_path_values(&raw)? {
            let resolved = manifest.parent()?.join(local_path).canonicalize().ok()?;
            // The exact workspace root is the measured root package itself:
            // every one of its build inputs (Cargo.toml/.lock, build.rs,
            // build_support, src, crates, apps, tests/support, examples) is a
            // required authority root of this same manifest, so a `path`
            // dependency naming the root cannot smuggle uncovered bytes.
            // Anything else must resolve inside one covered root; ancestors,
            // siblings, and uncovered subdirectories still fail closed.
            if resolved == canonical_root {
                continue;
            }
            if !resolved.starts_with(&canonical_root)
                || !covered_roots.iter().any(|root| resolved.starts_with(root))
            {
                return None;
            }
        }
    }
    Some(())
}

fn toml_path_values(raw: &str) -> Option<Vec<String>> {
    let bytes = raw.as_bytes();
    let mut values = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'#' => {
                index += 1;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'"' | b'\'' => {
                let key = take_toml_string(bytes, &mut index)?;
                let mut cursor = index;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if bytes.get(cursor) == Some(&b'=') {
                    let Some(key) = key else {
                        // An escaped key could decode to `path`; do not guess.
                        return None;
                    };
                    if matches!(key.as_str(), "path" | "build") {
                        cursor += 1;
                        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                            cursor += 1;
                        }
                        if !matches!(bytes.get(cursor), Some(b'"' | b'\'')) {
                            return None;
                        }
                        values.push(take_toml_string(bytes, &mut cursor)??);
                        index = cursor;
                    }
                }
            }
            byte if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') => {
                let start = index;
                index += 1;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'_' | b'-'))
                {
                    index += 1;
                }
                if !matches!(&bytes[start..index], b"path" | b"build") {
                    continue;
                }
                let mut cursor = index;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if bytes.get(cursor) != Some(&b'=') {
                    continue;
                }
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if !matches!(bytes.get(cursor), Some(b'"' | b'\'')) {
                    return None;
                }
                values.push(take_toml_string(bytes, &mut cursor)??);
                index = cursor;
            }
            _ => index += 1,
        }
    }
    Some(values)
}

/// Consume one TOML string. `Some(None)` means the string was valid enough to
/// skip but used multiline/escape syntax that is deliberately not decoded.
fn take_toml_string(bytes: &[u8], index: &mut usize) -> Option<Option<String>> {
    let quote = *bytes.get(*index)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    if bytes.get(*index + 1) == Some(&quote) && bytes.get(*index + 2) == Some(&quote) {
        *index += 3;
        while *index + 2 < bytes.len() {
            if bytes[*index] == quote && bytes[*index + 1] == quote && bytes[*index + 2] == quote {
                *index += 3;
                return Some(None);
            }
            if bytes[*index] == b'\\' && quote == b'"' {
                *index = (*index).saturating_add(2);
            } else {
                *index += 1;
            }
        }
        return None;
    }
    *index += 1;
    let start = *index;
    let mut simple = true;
    while *index < bytes.len() {
        match bytes[*index] {
            byte if byte == quote => {
                let value = simple
                    .then(|| {
                        std::str::from_utf8(&bytes[start..*index])
                            .ok()
                            .map(str::to_owned)
                    })
                    .flatten();
                *index += 1;
                return Some(value);
            }
            b'\\' if quote == b'"' => {
                simple = false;
                *index = (*index).saturating_add(2);
            }
            b'\n' | b'\r' => return None,
            _ => *index += 1,
        }
    }
    None
}

/// Exact compiled-shape key used alongside the source subject. The resolved
/// profile, target, toolchain, encoded rustflags, and Cargo cfg values are all
/// included; debug assertions are additionally compared at runtime because
/// that `cfg!` belongs to the measured crate, not its build script.
#[allow(dead_code)] // included by the integration test; used by build.rs
pub fn envelope_build_profile_key(repo_root: &Path, features: &[String]) -> Option<String> {
    let mut entries = Vec::<(String, String)>::new();
    for name in [
        "PROFILE",
        "OPT_LEVEL",
        "TARGET",
        "HOST",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_INCREMENTAL",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        BUILD_CONTEXT_ENV,
    ] {
        entries.push((name.to_owned(), std::env::var(name).unwrap_or_default()));
    }
    for (name, value) in std::env::vars()
        .filter(|(name, _)| name.starts_with("CARGO_CFG_") || name.starts_with("CARGO_PROFILE_"))
    {
        entries.push((name, value));
    }
    entries.push(("CARGO_FEATURES".to_owned(), features.join(",")));
    let rustc = std::env::var("RUSTC").ok()?;
    let output = child_command(rustc).arg("-vV").output().ok()?;
    if !output.status.success() {
        return None;
    }
    entries.push((
        "RUSTC_VERBOSE_VERSION".to_owned(),
        String::from_utf8(output.stdout).ok()?,
    ));
    let cargo = std::env::var("CARGO").ok()?;
    let output = child_command(cargo).arg("-vV").output().ok()?;
    if !output.status.success() {
        return None;
    }
    entries.push((
        "CARGO_VERBOSE_VERSION".to_owned(),
        String::from_utf8(output.stdout).ok()?,
    ));
    entries.sort_unstable();
    let mut canonical = b"throttle-envelope-build-profile-v1\0".to_vec();
    for (name, value) in entries {
        canonical.extend_from_slice(name.len().to_string().as_bytes());
        canonical.push(b':');
        canonical.extend_from_slice(name.as_bytes());
        canonical.push(b'=');
        canonical.extend_from_slice(value.len().to_string().as_bytes());
        canonical.push(b':');
        canonical.extend_from_slice(value.as_bytes());
        canonical.push(b'\n');
    }
    git_hash_stdin(repo_root, &canonical)
}

/// Hash the canonical `(path NUL blob-hash LF)` stream. Including paths makes
/// an equal-byte rename visible; sorted input makes the key clone/order stable.
pub fn measurement_subject_key_from_entries(
    repo_root: &Path,
    entries: &[(String, String)],
) -> Option<String> {
    let mut entries = entries.to_vec();
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    if entries.is_empty()
        || entries.windows(2).any(|pair| pair[0].0 == pair[1].0)
        || entries
            .iter()
            .any(|(path, hash)| path.contains('\0') || path.contains('\n') || !is_hex40(hash))
    {
        return None;
    }
    let mut canonical = b"throttle-envelope-subject-v1\0".to_vec();
    for (path, hash) in &entries {
        canonical.extend_from_slice(path.as_bytes());
        canonical.push(0);
        canonical.extend_from_slice(hash.as_bytes());
        canonical.push(b'\n');
    }
    git_hash_stdin(repo_root, &canonical)
}

/// Content key over every filesystem input selected by `SUBJECT_PATHS_REL`,
/// including ignored and untracked files. The decision-register JSON and
/// receipt documentation are intentionally outside that manifest: they are
/// measurement outputs, and including them would create an impossible
/// self-referential key.
pub fn measurement_subject(repo_root: &Path) -> Option<MeasurementSubject> {
    let entries = measurement_subject_entries(repo_root)?;
    let key = measurement_subject_key_from_entries(repo_root, &entries)?;
    let files = entries
        .iter()
        .map(|(path, _)| PathBuf::from(path))
        .collect();
    Some(MeasurementSubject {
        key,
        files,
        entries,
    })
}
