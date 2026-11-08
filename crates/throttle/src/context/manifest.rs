//! Bounded DM-WORKSPACE-TERMINALS v1 manifest reader and digest model
//! (`docs/master-datamodel.md` §8.2.1; plan
//! `docs/plans/workspace-session-registry-native-resume.md` §4).
//!
//! The manifest is the extension-owned `.vscode/terminals.json`, a JSONC
//! file. The measured extension facts
//! (`tests/fixtures/context/terminals-extension/parser-tolerance.json`) are
//! binding: the runtime parser tolerates `//`/`/* */` comments and trailing
//! commas, a parse failure silently drops the WHOLE file, and the terminal
//! display name is the extension's own identity key. This reader therefore
//! strips comments and trailing commas string-aware and bounded before strict
//! `serde_json` parsing, and it NEVER rewrites the file — annotation writing
//! is the separate offline `scripts/propose-terminal-annotations.py` tool.
//!
//! Reads are bounded, regular/no-follow, strict-versioned,
//! duplicate-refusing, and path-contained (§8.2.1). Opaque
//! `terminals[].command` strings are neither parsed nor executed (plan §3
//! boundary 5).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::context::types::Harness;

/// Workspace-relative location of the terminal manifest (plan §6.2 step 2:
/// locate exactly this path, nothing else).
pub const MANIFEST_RELPATH: &str = ".vscode/terminals.json";

/// Size bound enforced BEFORE the manifest is read. The observed estate's
/// manifests are a few KiB; 256 KiB is generous and refuses hostile input.
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;

/// The one supported `terminalBindingsVersion`. Unknown higher versions
/// refuse import (§4.2).
pub const TERMINAL_BINDINGS_VERSION: u32 = 1;

/// §4.2: binding ids are 1-64 chars of `[a-z0-9._-]`.
const MAX_BINDING_ID: usize = 64;
/// §4.2: tmux socket/session names are 1-64 chars of `[A-Za-z0-9._-]`;
/// validated as data, never shell-interpolated.
const MAX_TMUX_NAME: usize = 64;
/// Ceiling on a declared workspace-relative working directory.
const MAX_WORKING_DIRECTORY: usize = 4096;
/// Ceiling on a terminal display name (the manifest-local join key).
const MAX_TERMINAL_NAME: usize = 512;

#[derive(Debug)]
pub enum ManifestError {
    /// `.vscode/terminals.json` (or its `.vscode` parent) does not exist.
    Missing(PathBuf),
    /// The supplied workspace root is not its own canonical path.
    NotCanonicalRoot {
        given: PathBuf,
        canonical: PathBuf,
    },
    /// The manifest file or its `.vscode` parent is a symlink.
    Symlink(PathBuf),
    /// The manifest path exists but is not a regular file (or `.vscode` is
    /// not a directory).
    NotRegular(PathBuf),
    /// The manifest exceeds [`MAX_MANIFEST_BYTES`]; checked before reading.
    TooLarge {
        len: u64,
        max: usize,
    },
    Io(std::io::Error),
    /// Not UTF-8, or not JSON after the tolerant JSONC strip.
    Parse(String),
    /// A root `throttle` object with a `terminalBindingsVersion` this build
    /// does not support.
    UnsupportedVersion(u64),
    /// A §4.2 field-rule or join-key violation.
    Invalid(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(path) => write!(f, "terminal manifest {} does not exist", path.display()),
            Self::NotCanonicalRoot { given, canonical } => write!(
                f,
                "workspace root {} is not canonical (resolves to {})",
                given.display(),
                canonical.display()
            ),
            Self::Symlink(path) => write!(
                f,
                "refusing symlink at {} (manifest reads never follow links)",
                path.display()
            ),
            Self::NotRegular(path) => write!(
                f,
                "{} is not a regular file/directory of the expected kind",
                path.display()
            ),
            Self::TooLarge { len, max } => {
                write!(f, "terminal manifest is {len} bytes; the bound is {max}")
            }
            Self::Io(e) => write!(f, "terminal manifest I/O: {e}"),
            Self::Parse(msg) => write!(f, "terminal manifest does not parse: {msg}"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "terminalBindingsVersion {v} is not supported \
                 (this build understands {TERMINAL_BINDINGS_VERSION})"
            ),
            Self::Invalid(msg) => write!(f, "invalid terminal manifest: {msg}"),
        }
    }
}

impl std::error::Error for ManifestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ManifestError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Whole-file and per-entry digest model (plan §6.2 step 3). The manifest
/// digest covers the raw file bytes exactly as read; each entry digest covers
/// the canonical compact sorted-key JSON of that binding's annotation object,
/// so comment/whitespace edits move only the file digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDigests {
    /// SHA-256 (lowercase hex) over the raw manifest bytes.
    pub manifest_sha256: String,
    /// `binding_id` → SHA-256 (lowercase hex) of the canonical compact
    /// sorted-key JSON of that binding's annotation object.
    pub entries: BTreeMap<String, String>,
}

/// v1 presentation roles (§4.2). A role grants nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalRole {
    Agent,
    Shell,
}

impl TerminalRole {
    pub fn as_str(self) -> &'static str {
        match self {
            TerminalRole::Agent => "agent",
            TerminalRole::Shell => "shell",
        }
    }
}

impl std::str::FromStr for TerminalRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "agent" => Ok(TerminalRole::Agent),
            "shell" => Ok(TerminalRole::Shell),
            other => Err(format!("unknown role {other:?}; v1 accepts agent|shell")),
        }
    }
}

/// One fully validated terminal annotation, joined to its display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBinding {
    /// The manifest-local join key (the extension's identity key). Never a
    /// durable identity — `binding_id` is.
    pub terminal_name: String,
    pub binding_id: String,
    pub role: Option<TerminalRole>,
    /// Sorted, duplicate-free subset of the closed harness enum.
    pub expected_harnesses: Vec<Harness>,
    /// Normalized workspace-relative path (`.` allowed), when declared.
    pub working_directory: Option<String>,
    pub socket_name: String,
    pub session_name: String,
    /// SHA-256 of the canonical compact sorted-key JSON of the annotation
    /// object; equals the [`ManifestDigests::entries`] value for this id.
    pub entry_sha256: String,
    /// True when read from the deprecated per-terminal in-place form (§4.1
    /// chose the root-level object; per-terminal survives as read compat).
    pub deprecated: bool,
}

impl ValidatedBinding {
    /// Re-run the §4.2 field rules on this record. The reader constructs only
    /// valid records; the store re-checks so a hand-built record cannot smuggle
    /// divergent rows into the registry.
    pub fn validate(&self) -> Result<(), String> {
        validate_terminal_name(&self.terminal_name)?;
        validate_binding_id(&self.binding_id)?;
        if let Some(dir) = self.working_directory.as_deref() {
            validate_working_directory(dir)?;
        }
        validate_tmux_name("socketName", &self.socket_name)?;
        validate_tmux_name("sessionName", &self.session_name)?;
        let mut seen = BTreeSet::new();
        for harness in &self.expected_harnesses {
            if !seen.insert(harness.as_str()) {
                return Err(format!("expectedHarnesses repeats {harness}"));
            }
        }
        if !is_sha256_hex(&self.entry_sha256) {
            return Err("entry digest is not 64 lowercase hex chars".to_string());
        }
        Ok(())
    }

    /// Canonical JSON array for the `expected_harnesses_json` column: sorted
    /// closed-enum tokens, built without serde so it cannot fail.
    pub fn expected_harnesses_json(&self) -> String {
        let mut names: Vec<&str> = self.expected_harnesses.iter().map(|h| h.as_str()).collect();
        names.sort_unstable();
        let mut out = String::from("[");
        for (i, name) in names.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(name);
            out.push('"');
        }
        out.push(']');
        out
    }
}

/// The annotated result of one manifest read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestAnnotations {
    pub digests: ManifestDigests,
    /// Sorted by `binding_id`.
    pub bindings: Vec<ValidatedBinding>,
    /// Terminals present in the array without an annotation — listed, not an
    /// error (the join-key check refuses only the reverse direction).
    pub unannotated_terminals: Vec<String>,
    /// True when any binding came from the deprecated per-terminal form.
    pub deprecated_inplace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedManifest {
    /// The manifest exists and parses but carries no Throttle annotations.
    Unannotated,
    Annotated(ManifestAnnotations),
}

/// Read and validate `.vscode/terminals.json` under the canonical workspace
/// root. Path containment is enforced structurally: the relpath is a
/// compile-time constant joined onto a root that must equal its own
/// canonicalization, and both the `.vscode` directory and the file refuse
/// symlinks (`symlink_metadata` pre-check plus `O_NOFOLLOW` open).
pub fn read_manifest(workspace_root: &Path) -> Result<ParsedManifest, ManifestError> {
    let canonical = match std::fs::canonicalize(workspace_root) {
        Ok(path) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ManifestError::Missing(workspace_root.to_path_buf()))
        }
        Err(e) => return Err(ManifestError::Io(e)),
    };
    if canonical != workspace_root {
        return Err(ManifestError::NotCanonicalRoot {
            given: workspace_root.to_path_buf(),
            canonical,
        });
    }
    let manifest_path = canonical.join(MANIFEST_RELPATH);
    let vscode_dir = manifest_path
        .parent()
        .ok_or_else(|| ManifestError::NotRegular(manifest_path.clone()))?;
    match std::fs::symlink_metadata(vscode_dir) {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(ManifestError::Symlink(vscode_dir.to_path_buf()))
        }
        Ok(md) if !md.is_dir() => return Err(ManifestError::NotRegular(vscode_dir.to_path_buf())),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ManifestError::Missing(manifest_path))
        }
        Err(e) => return Err(ManifestError::Io(e)),
    }
    let raw = read_bounded_no_follow(&manifest_path)?;
    parse_manifest_bytes(&raw)
}

/// Bounded no-follow read: symlink and size refusal from `symlink_metadata`
/// BEFORE opening, then an `O_NOFOLLOW` open with fd-based re-verification so
/// a swap between check and open cannot widen the read.
fn read_bounded_no_follow(path: &Path) -> Result<Vec<u8>, ManifestError> {
    let max = u64::try_from(MAX_MANIFEST_BYTES).unwrap_or(u64::MAX);
    match std::fs::symlink_metadata(path) {
        Ok(md) if md.file_type().is_symlink() => {
            return Err(ManifestError::Symlink(path.to_path_buf()))
        }
        Ok(md) if !md.is_file() => return Err(ManifestError::NotRegular(path.to_path_buf())),
        Ok(md) if md.len() > max => {
            return Err(ManifestError::TooLarge {
                len: md.len(),
                max: MAX_MANIFEST_BYTES,
            })
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ManifestError::Missing(path.to_path_buf()))
        }
        Err(e) => return Err(ManifestError::Io(e)),
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(ManifestError::Symlink(path.to_path_buf()))
            }
            Err(e) => return Err(ManifestError::Io(e)),
        }
    };
    #[cfg(not(unix))]
    let mut file = std::fs::File::open(path)?;
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(ManifestError::NotRegular(path.to_path_buf()));
    }
    if md.len() > max {
        return Err(ManifestError::TooLarge {
            len: md.len(),
            max: MAX_MANIFEST_BYTES,
        });
    }
    let mut bytes = Vec::new();
    file.by_ref().take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge {
            len: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            max: MAX_MANIFEST_BYTES,
        });
    }
    Ok(bytes)
}

/// Parse already-read manifest bytes. Split from [`read_manifest`] so tests
/// exercise the full validation surface without a workspace on disk.
fn parse_manifest_bytes(raw: &[u8]) -> Result<ParsedManifest, ManifestError> {
    let text =
        std::str::from_utf8(raw).map_err(|e| ManifestError::Parse(format!("not UTF-8: {e}")))?;
    let manifest_sha256 = hex::encode(Sha256::digest(raw));
    // Mirror the extension's tiny-jsonc: comment-stripped strict parse first,
    // then a trailing-comma-stripped retry.
    let stripped = strip_jsonc_comments(text);
    let value: Value = match serde_json::from_str(&stripped) {
        Ok(value) => value,
        Err(_) => serde_json::from_str(&strip_trailing_commas(&stripped))
            .map_err(|e| ManifestError::Parse(e.to_string()))?,
    };
    let root = value
        .as_object()
        .ok_or_else(|| ManifestError::Parse("manifest root is not an object".to_string()))?;

    // The terminals array: display-name counts for the join-key check, plus
    // any deprecated per-terminal in-place annotations. A terminal without a
    // string name is dropped by the extension itself; it cannot join.
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut legacy: Vec<(String, Value)> = Vec::new();
    if let Some(terminals) = root.get("terminals").and_then(Value::as_array) {
        for terminal in terminals {
            let Some(obj) = terminal.as_object() else {
                continue;
            };
            let name = obj.get("name").and_then(Value::as_str);
            if let Some(name) = name {
                *name_counts.entry(name.to_string()).or_insert(0) += 1;
            }
            if let Some(annotation) = obj.get("throttle") {
                let Some(name) = name else {
                    return Err(ManifestError::Invalid(
                        "a terminal carries an in-place throttle annotation \
                         but has no string name"
                            .to_string(),
                    ));
                };
                legacy.push((name.to_string(), annotation.clone()));
            }
        }
    }

    let (entries, deprecated) = match (root.get("throttle"), legacy.is_empty()) {
        (None, true) => return Ok(ParsedManifest::Unannotated),
        (Some(_), false) => {
            return Err(ManifestError::Invalid(
                "both a root-level throttle object and per-terminal throttle \
                 annotations are present; the root object is the only \
                 writable authority"
                    .to_string(),
            ))
        }
        (Some(throttle), true) => (root_annotation_entries(throttle)?, false),
        (None, false) => (legacy, true),
    };

    let mut bindings = Vec::with_capacity(entries.len());
    let mut entry_digests = BTreeMap::new();
    let mut binding_ids = BTreeSet::new();
    let mut annotated_names = BTreeSet::new();
    for (terminal_name, annotation) in &entries {
        match name_counts.get(terminal_name).copied().unwrap_or(0) {
            1 => {}
            0 => {
                return Err(ManifestError::Invalid(format!(
                    "annotation {terminal_name:?} names no terminal in the \
                     terminals array"
                )))
            }
            n => {
                return Err(ManifestError::Invalid(format!(
                    "annotated terminal {terminal_name:?} appears {n} times in \
                     the terminals array; the join key must be unique"
                )))
            }
        }
        if !annotated_names.insert(terminal_name.clone()) {
            return Err(ManifestError::Invalid(format!(
                "terminal {terminal_name:?} is annotated more than once"
            )));
        }
        let binding = validate_annotation(terminal_name, annotation, deprecated)?;
        if !binding_ids.insert(binding.binding_id.clone()) {
            return Err(ManifestError::Invalid(format!(
                "bindingId {:?} is not unique across the manifest",
                binding.binding_id
            )));
        }
        entry_digests.insert(binding.binding_id.clone(), binding.entry_sha256.clone());
        bindings.push(binding);
    }
    bindings.sort_by(|a, b| a.binding_id.cmp(&b.binding_id));

    let unannotated_terminals: Vec<String> = name_counts
        .keys()
        .filter(|name| !annotated_names.contains(*name))
        .cloned()
        .collect();

    Ok(ParsedManifest::Annotated(ManifestAnnotations {
        digests: ManifestDigests {
            manifest_sha256,
            entries: entry_digests,
        },
        bindings,
        unannotated_terminals,
        deprecated_inplace: deprecated,
    }))
}

/// Extract `(display name, annotation)` pairs from the root `throttle` object
/// (§4.1), refusing unknown versions and unknown keys.
fn root_annotation_entries(throttle: &Value) -> Result<Vec<(String, Value)>, ManifestError> {
    let obj = throttle.as_object().ok_or_else(|| {
        ManifestError::Invalid("root throttle value is not an object".to_string())
    })?;
    let version = obj.get("terminalBindingsVersion").ok_or_else(|| {
        ManifestError::Invalid("root throttle object has no terminalBindingsVersion".to_string())
    })?;
    let version = version.as_u64().ok_or_else(|| {
        ManifestError::Invalid("terminalBindingsVersion is not an unsigned integer".to_string())
    })?;
    if version != u64::from(TERMINAL_BINDINGS_VERSION) {
        return Err(ManifestError::UnsupportedVersion(version));
    }
    for key in obj.keys() {
        if key != "terminalBindingsVersion" && key != "terminals" {
            return Err(ManifestError::Invalid(format!(
                "unknown key {key:?} in the root throttle object"
            )));
        }
    }
    let terminals = obj
        .get("terminals")
        .ok_or_else(|| {
            ManifestError::Invalid("root throttle object has no terminals map".to_string())
        })?
        .as_object()
        .ok_or_else(|| ManifestError::Invalid("throttle.terminals is not an object".to_string()))?;
    Ok(terminals
        .iter()
        .map(|(name, annotation)| (name.clone(), annotation.clone()))
        .collect())
}

/// The typed v1 annotation shape. `deny_unknown_fields` keeps the read
/// strict: an unrecognized field refuses rather than silently dropping —
/// among other things this keeps a half-annotated proposal (with a `TODO`
/// marker from the offline annotator) unimportable until a human finishes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawAnnotation {
    binding_id: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    expected_harnesses: Option<Vec<String>>,
    #[serde(default)]
    working_directory: Option<String>,
    tmux: RawTmux,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawTmux {
    socket_name: String,
    session_name: String,
}

/// Validate one annotation object against the §4.2 field rules and digest it.
fn validate_annotation(
    terminal_name: &str,
    annotation: &Value,
    deprecated: bool,
) -> Result<ValidatedBinding, ManifestError> {
    let context =
        |msg: String| ManifestError::Invalid(format!("terminal {terminal_name:?}: {msg}"));
    validate_terminal_name(terminal_name).map_err(context)?;
    let raw: RawAnnotation =
        serde_json::from_value(annotation.clone()).map_err(|e| context(e.to_string()))?;
    validate_binding_id(&raw.binding_id).map_err(context)?;
    let role = raw
        .role
        .as_deref()
        .map(str::parse::<TerminalRole>)
        .transpose()
        .map_err(context)?;
    let mut expected_harnesses = Vec::new();
    if let Some(names) = &raw.expected_harnesses {
        let mut seen = BTreeSet::new();
        for name in names {
            let harness = name
                .parse::<Harness>()
                .map_err(|e| context(format!("expectedHarnesses: {e}")))?;
            if !seen.insert(harness.as_str()) {
                return Err(context(format!("expectedHarnesses repeats {harness}")));
            }
            expected_harnesses.push(harness);
        }
        expected_harnesses.sort_by_key(|h| h.as_str());
    }
    if let Some(dir) = raw.working_directory.as_deref() {
        validate_working_directory(dir).map_err(context)?;
    }
    validate_tmux_name("socketName", &raw.tmux.socket_name).map_err(context)?;
    validate_tmux_name("sessionName", &raw.tmux.session_name).map_err(context)?;
    let entry_sha256 = entry_sha256(annotation)?;
    Ok(ValidatedBinding {
        terminal_name: terminal_name.to_string(),
        binding_id: raw.binding_id,
        role,
        expected_harnesses,
        working_directory: raw.working_directory,
        socket_name: raw.tmux.socket_name,
        session_name: raw.tmux.session_name,
        entry_sha256,
        deprecated,
    })
}

/// SHA-256 of the canonical compact sorted-key JSON of one annotation object.
/// The digest reflects the object exactly as written (an explicit `null` and
/// an absent optional differ), which keeps digest identity a pure function of
/// the manifest bytes rather than of this build's normalization.
fn entry_sha256(annotation: &Value) -> Result<String, ManifestError> {
    let canonical = serde_json::to_string(&canonical_value(annotation))
        .map_err(|e| ManifestError::Invalid(format!("canonicalize annotation: {e}")))?;
    Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
}

/// Recursively rebuild `value` with object keys inserted in sorted order, so
/// compact serialization is canonical regardless of serde_json's map backing.
fn canonical_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::new();
            for (key, val) in pairs {
                out.insert(key.clone(), canonical_value(val));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}

/// True iff `s` is a 64-char lowercase-hex SHA-256.
pub(crate) fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_terminal_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_TERMINAL_NAME || name.chars().any(char::is_control) {
        return Err(format!(
            "terminal display name is empty, over {MAX_TERMINAL_NAME} bytes, \
             or contains control characters"
        ));
    }
    Ok(())
}

fn validate_binding_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > MAX_BINDING_ID
        || !id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(format!(
            "bindingId {id:?} is outside 1-{MAX_BINDING_ID} chars of [a-z0-9._-]"
        ));
    }
    Ok(())
}

fn validate_tmux_name(what: &str, name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > MAX_TMUX_NAME
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "{what} {name:?} is outside 1-{MAX_TMUX_NAME} chars of [A-Za-z0-9._-]"
        ));
    }
    Ok(())
}

/// §4.2 `workingDirectory`: workspace-relative and normalized. `.` names the
/// root itself (the plan's own example); otherwise every `/`-separated
/// segment must be non-empty and neither `.` nor `..`.
fn validate_working_directory(dir: &str) -> Result<(), String> {
    if dir.is_empty() || dir.len() > MAX_WORKING_DIRECTORY || dir.chars().any(char::is_control) {
        return Err(format!(
            "workingDirectory is empty, over {MAX_WORKING_DIRECTORY} bytes, \
             or contains control characters"
        ));
    }
    if dir == "." {
        return Ok(());
    }
    if dir.starts_with('/') {
        return Err(format!("workingDirectory {dir:?} is absolute"));
    }
    for segment in dir.split('/') {
        if segment.is_empty() {
            return Err(format!(
                "workingDirectory {dir:?} is not normalized (empty segment)"
            ));
        }
        if segment == "." {
            return Err(format!(
                "workingDirectory {dir:?} is not normalized ('.' segment)"
            ));
        }
        if segment == ".." {
            return Err(format!(
                "workingDirectory {dir:?} escapes the workspace root"
            ));
        }
    }
    Ok(())
}

/// Strip `//` line and `/* */` block comments outside string literals,
/// replacing them with spaces (newlines preserved) so parse-error positions
/// still land near the original text. Single bounded pass; block comments do
/// not nest, exactly like the extension's tiny-jsonc.
pub fn strip_jsonc_comments(input: &str) -> String {
    #[derive(PartialEq)]
    enum State {
        Code,
        Str,
        StrEscape,
        Line,
        Block,
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut state = State::Code;
    while let Some(c) = chars.next() {
        match state {
            State::Code => match c {
                '"' => {
                    state = State::Str;
                    out.push(c);
                }
                '/' if chars.peek() == Some(&'/') => {
                    chars.next();
                    state = State::Line;
                    out.push_str("  ");
                }
                '/' if chars.peek() == Some(&'*') => {
                    chars.next();
                    state = State::Block;
                    out.push_str("  ");
                }
                _ => out.push(c),
            },
            State::Str => {
                out.push(c);
                match c {
                    '\\' => state = State::StrEscape,
                    '"' => state = State::Code,
                    _ => {}
                }
            }
            State::StrEscape => {
                out.push(c);
                state = State::Str;
            }
            State::Line => {
                if c == '\n' {
                    state = State::Code;
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            State::Block => {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    state = State::Code;
                    out.push_str("  ");
                } else if c == '\n' {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
        }
    }
    out
}

/// Remove trailing commas (a `,` whose next non-whitespace character is `}`
/// or `]`) outside string literals, replacing them with spaces. Run after
/// [`strip_jsonc_comments`] so comments cannot hide a closer.
pub fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
            }
            ',' => {
                let mut j = i + 1;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                    out.push(' ');
                } else {
                    out.push(',');
                }
            }
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn workspace(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "throttle_context_manifest_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(d.join(".vscode")).expect("create workspace");
        // temp_dir may itself sit behind a symlink (macOS); tests always pass
        // the canonical root, matching the import coordinator's contract.
        d.canonicalize().expect("canonicalize workspace")
    }

    fn write_manifest(root: &Path, text: &str) {
        std::fs::write(root.join(MANIFEST_RELPATH), text).expect("write manifest");
    }

    fn read(text: &str) -> Result<ParsedManifest, ManifestError> {
        parse_manifest_bytes(text.as_bytes())
    }

    /// One annotated terminal "Worker 1" with the given entry object.
    fn one_entry_manifest(entry: &str) -> String {
        format!(
            r#"{{"throttle":{{"terminalBindingsVersion":1,"terminals":{{"Worker 1":{entry}}}}},"terminals":[{{"name":"Worker 1","command":"c"}}]}}"#
        )
    }

    const ENTRY_OK: &str =
        r#"{"bindingId":"worker-1","tmux":{"socketName":"seta","sessionName":"w1"}}"#;

    fn assert_refuses(manifest: &str, needle: &str) {
        match read(manifest) {
            Err(ManifestError::Invalid(msg)) => {
                assert!(msg.contains(needle), "message {msg:?} lacks {needle:?}")
            }
            other => panic!("expected Invalid({needle:?}), got {other:?}"),
        }
    }

    // ---- JSONC tolerance -------------------------------------------------

    #[test]
    fn jsonc_strip_preserves_comment_markers_inside_strings() {
        let input = r#"{"a": "not // a comment", "b": "still /* not */ one"} // real"#;
        let stripped = strip_jsonc_comments(input);
        assert!(stripped.contains("not // a comment"));
        assert!(stripped.contains("still /* not */ one"));
        assert!(!stripped.contains("real"));
        let v: Value = serde_json::from_str(&stripped).expect("parses");
        assert_eq!(v["a"], "not // a comment");
    }

    #[test]
    fn jsonc_strip_handles_block_comments_and_escapes() {
        let input = "{\n/* multi\nline * with / stars */\"a\": \"esc\\\"//\\\"aped\",\n\"b\": 1\n}";
        let stripped = strip_jsonc_comments(input);
        let v: Value = serde_json::from_str(&stripped).expect("parses");
        assert_eq!(v["a"], "esc\"//\"aped");
        assert_eq!(v["b"], 1);
        // Newlines inside the block comment survive for error positions.
        assert_eq!(stripped.matches('\n').count(), input.matches('\n').count());
        // Block comments do NOT nest (tiny-jsonc semantics): a nested opener
        // is inert and the comment ends at the FIRST closer.
        let nested = r#"{"a": 1 /* outer /* inner */ }"#;
        let v: Value = serde_json::from_str(&strip_jsonc_comments(nested)).expect("nested parses");
        assert_eq!(v["a"], 1);
        let tail = r#"{"a": /* one */ 1, "b": /* two */ 2}"#;
        let v: Value = serde_json::from_str(&strip_jsonc_comments(tail)).expect("two blocks");
        assert_eq!(v["b"], 2);
    }

    #[test]
    fn trailing_commas_are_tolerated_only_outside_strings() {
        let input = r#"{"a": [1, 2, ], "b": ",}", "c": {"d": 3,},}"#;
        let relaxed = strip_trailing_commas(input);
        let v: Value = serde_json::from_str(&relaxed).expect("parses");
        assert_eq!(v["a"], serde_json::json!([1, 2]));
        assert_eq!(v["b"], ",}");
        assert_eq!(v["c"]["d"], 3);
    }

    #[test]
    fn full_jsonc_manifest_parses_with_comments_and_trailing_commas() {
        let manifest = r#"{
          // root comment
          "autorun": true,
          "throttle": {
            "terminalBindingsVersion": 1,
            "terminals": {
              "Worker 1": {
                "bindingId": "worker-1",
                "role": "agent",
                "expectedHarnesses": ["codex"],
                "workingDirectory": ".",
                "tmux": { "socketName": "seta-workers", "sessionName": "worker-1" },
              },
            },
          },
          "terminals": [
            { "name": "Worker 1", "command": "opaque /* stays opaque */ cmd" },
            { "name": "Shell // plain" }, /* unannotated */
          ],
        }"#;
        let ParsedManifest::Annotated(result) = read(manifest).expect("parse") else {
            panic!("expected annotated");
        };
        assert_eq!(result.bindings.len(), 1);
        let binding = &result.bindings[0];
        assert_eq!(binding.binding_id, "worker-1");
        assert_eq!(binding.terminal_name, "Worker 1");
        assert_eq!(binding.role, Some(TerminalRole::Agent));
        assert_eq!(binding.expected_harnesses, vec![Harness::Codex]);
        assert_eq!(binding.working_directory.as_deref(), Some("."));
        assert_eq!(binding.socket_name, "seta-workers");
        assert_eq!(binding.session_name, "worker-1");
        assert!(!binding.deprecated);
        assert!(is_sha256_hex(&binding.entry_sha256));
        assert!(is_sha256_hex(&result.digests.manifest_sha256));
        assert_eq!(
            result.digests.entries.get("worker-1"),
            Some(&binding.entry_sha256)
        );
        assert_eq!(result.unannotated_terminals, vec!["Shell // plain"]);
        assert!(!result.deprecated_inplace);
        assert_eq!(binding.expected_harnesses_json(), r#"["codex"]"#);
        binding.validate().expect("self-validates");
    }

    #[test]
    fn entry_digest_ignores_whitespace_but_not_field_changes() {
        let compact = read(&one_entry_manifest(ENTRY_OK)).expect("compact");
        let spaced = read(&one_entry_manifest(
            r#"{ "bindingId" : "worker-1" ,
                 "tmux" : { "socketName" : "seta" , "sessionName" : "w1" } }"#,
        ))
        .expect("spaced");
        let changed = read(&one_entry_manifest(
            r#"{"bindingId":"worker-1","tmux":{"socketName":"seta","sessionName":"w2"}}"#,
        ))
        .expect("changed");
        let digest = |p: &ParsedManifest| match p {
            ParsedManifest::Annotated(a) => a.digests.entries["worker-1"].clone(),
            ParsedManifest::Unannotated => panic!("unannotated"),
        };
        assert_eq!(digest(&compact), digest(&spaced));
        assert_ne!(digest(&compact), digest(&changed));
        // The whole-file digest covers raw bytes, so it always differs.
        let file_digest = |p: &ParsedManifest| match p {
            ParsedManifest::Annotated(a) => a.digests.manifest_sha256.clone(),
            ParsedManifest::Unannotated => panic!("unannotated"),
        };
        assert_ne!(file_digest(&compact), file_digest(&spaced));
    }

    // ---- §4.2 field rules, one sabotage per rule -------------------------

    #[test]
    fn refuses_unknown_version() {
        let manifest = one_entry_manifest(ENTRY_OK).replace(
            "\"terminalBindingsVersion\":1",
            "\"terminalBindingsVersion\":2",
        );
        match read(&manifest) {
            Err(ManifestError::UnsupportedVersion(2)) => {}
            other => panic!("expected UnsupportedVersion(2), got {other:?}"),
        }
        let missing = one_entry_manifest(ENTRY_OK).replace("\"terminalBindingsVersion\":1,", "");
        assert_refuses(&missing, "terminalBindingsVersion");
    }

    #[test]
    fn refuses_binding_id_charset_and_length() {
        for bad in ["Worker-1", "wörker", "a b", "", &"x".repeat(65)] {
            let entry = format!(
                r#"{{"bindingId":{},"tmux":{{"socketName":"s","sessionName":"w"}}}}"#,
                serde_json::to_string(bad).expect("encode")
            );
            assert_refuses(&one_entry_manifest(&entry), "bindingId");
        }
    }

    #[test]
    fn refuses_duplicate_binding_id_across_manifest() {
        let manifest = r#"{"throttle":{"terminalBindingsVersion":1,"terminals":{
            "A":{"bindingId":"same","tmux":{"socketName":"s","sessionName":"a"}},
            "B":{"bindingId":"same","tmux":{"socketName":"s","sessionName":"b"}}}},
            "terminals":[{"name":"A"},{"name":"B"}]}"#;
        assert_refuses(manifest, "not unique");
    }

    #[test]
    fn refuses_unknown_role() {
        let entry =
            r#"{"bindingId":"w","role":"daemon","tmux":{"socketName":"s","sessionName":"w"}}"#;
        assert_refuses(&one_entry_manifest(entry), "role");
    }

    #[test]
    fn refuses_unknown_or_repeated_harness() {
        let unknown = r#"{"bindingId":"w","expectedHarnesses":["gemini"],"tmux":{"socketName":"s","sessionName":"w"}}"#;
        assert_refuses(&one_entry_manifest(unknown), "harness");
        let repeated = r#"{"bindingId":"w","expectedHarnesses":["codex","codex"],"tmux":{"socketName":"s","sessionName":"w"}}"#;
        assert_refuses(&one_entry_manifest(repeated), "repeats");
    }

    #[test]
    fn refuses_absolute_escaping_or_unnormalized_working_directory() {
        for (bad, needle) in [
            ("/etc", "absolute"),
            ("../sibling", "escapes"),
            ("a/../b", "escapes"),
            ("a//b", "empty segment"),
            ("a/./b", "'.' segment"),
            ("a/b/", "empty segment"),
        ] {
            let entry = format!(
                r#"{{"bindingId":"w","workingDirectory":"{bad}","tmux":{{"socketName":"s","sessionName":"w"}}}}"#
            );
            assert_refuses(&one_entry_manifest(&entry), needle);
        }
    }

    #[test]
    fn refuses_bad_socket_name() {
        for bad in ["has space", "sla/sh", "", &"x".repeat(65)] {
            let entry = format!(
                r#"{{"bindingId":"w","tmux":{{"socketName":{},"sessionName":"w"}}}}"#,
                serde_json::to_string(bad).expect("encode")
            );
            assert_refuses(&one_entry_manifest(&entry), "socketName");
        }
    }

    #[test]
    fn refuses_bad_session_name() {
        for bad in ["a;b", "$(x)", "", &"x".repeat(65)] {
            let entry = format!(
                r#"{{"bindingId":"w","tmux":{{"socketName":"s","sessionName":{}}}}}"#,
                serde_json::to_string(bad).expect("encode")
            );
            assert_refuses(&one_entry_manifest(&entry), "sessionName");
        }
    }

    #[test]
    fn refuses_unknown_annotation_field() {
        // deny_unknown_fields is what keeps a TODO-marked proposal from the
        // offline annotator unimportable until a human completes it.
        let entry =
            r#"{"bindingId":"w","tmux":{"socketName":"s","sessionName":"w","TODO":"fill in"}}"#;
        assert_refuses(&one_entry_manifest(entry), "TODO");
        let entry = r#"{"bindingId":"w","extra":1,"tmux":{"socketName":"s","sessionName":"w"}}"#;
        assert_refuses(&one_entry_manifest(entry), "extra");
    }

    #[test]
    fn refuses_annotation_without_terminal_and_ambiguous_join() {
        let orphan = r#"{"throttle":{"terminalBindingsVersion":1,"terminals":{
            "Ghost":{"bindingId":"g","tmux":{"socketName":"s","sessionName":"g"}}}},
            "terminals":[{"name":"Other"}]}"#;
        assert_refuses(orphan, "names no terminal");
        let ambiguous = r#"{"throttle":{"terminalBindingsVersion":1,"terminals":{
            "Twin":{"bindingId":"t","tmux":{"socketName":"s","sessionName":"t"}}}},
            "terminals":[{"name":"Twin"},{"name":"Twin"}]}"#;
        assert_refuses(ambiguous, "2 times");
    }

    #[test]
    fn terminal_without_annotation_is_listed_not_refused() {
        let manifest = r#"{"throttle":{"terminalBindingsVersion":1,"terminals":{
            "A":{"bindingId":"a","tmux":{"socketName":"s","sessionName":"a"}}}},
            "terminals":[{"name":"A"},{"name":"B"},{"name":"C"}]}"#;
        let ParsedManifest::Annotated(result) = read(manifest).expect("parse") else {
            panic!("expected annotated");
        };
        assert_eq!(result.unannotated_terminals, vec!["B", "C"]);
    }

    // ---- representation variants ----------------------------------------

    #[test]
    fn absent_throttle_is_unannotated() {
        let manifest = r#"{"autorun": true, "terminals": [{"name": "A", "command": "c"}]}"#;
        assert_eq!(read(manifest).expect("parse"), ParsedManifest::Unannotated);
    }

    #[test]
    fn legacy_per_terminal_annotations_read_as_deprecated() {
        let manifest = r#"{"terminals":[
            {"name":"A","command":"c","throttle":
                {"bindingId":"a","tmux":{"socketName":"s","sessionName":"a"}}},
            {"name":"B"}]}"#;
        let ParsedManifest::Annotated(result) = read(manifest).expect("parse") else {
            panic!("expected annotated");
        };
        assert!(result.deprecated_inplace);
        assert_eq!(result.bindings.len(), 1);
        assert!(result.bindings[0].deprecated);
        assert_eq!(result.bindings[0].binding_id, "a");
        assert_eq!(result.unannotated_terminals, vec!["B"]);
    }

    #[test]
    fn mixed_root_and_per_terminal_annotations_refuse() {
        let manifest = r#"{"throttle":{"terminalBindingsVersion":1,"terminals":{
            "A":{"bindingId":"a","tmux":{"socketName":"s","sessionName":"a"}}}},
            "terminals":[{"name":"A","throttle":
                {"bindingId":"a2","tmux":{"socketName":"s","sessionName":"a"}}}]}"#;
        assert_refuses(manifest, "only");
    }

    // ---- filesystem containment ------------------------------------------

    #[test]
    fn read_manifest_round_trips_from_disk() {
        let root = workspace("disk");
        write_manifest(&root, &one_entry_manifest(ENTRY_OK));
        let ParsedManifest::Annotated(result) = read_manifest(&root).expect("read") else {
            panic!("expected annotated");
        };
        assert_eq!(result.bindings[0].binding_id, "worker-1");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn missing_manifest_and_missing_vscode_report_missing() {
        let root = workspace("missing");
        match read_manifest(&root) {
            Err(ManifestError::Missing(_)) => {}
            other => panic!("expected Missing, got {other:?}"),
        }
        std::fs::remove_dir_all(root.join(".vscode")).expect("drop .vscode");
        match read_manifest(&root) {
            Err(ManifestError::Missing(_)) => {}
            other => panic!("expected Missing, got {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn non_canonical_root_refuses() {
        let root = workspace("canon");
        write_manifest(&root, &one_entry_manifest(ENTRY_OK));
        let dotted = root.join(".").join("..").join(
            root.file_name()
                .map(|n| n.to_os_string())
                .expect("root has a name"),
        );
        match read_manifest(&dotted) {
            Err(ManifestError::NotCanonicalRoot { .. }) => {}
            other => panic!("expected NotCanonicalRoot, got {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_manifest_and_vscode_dir_refuse() {
        let root = workspace("symlink");
        let target = root.join("elsewhere.json");
        std::fs::write(&target, one_entry_manifest(ENTRY_OK)).expect("write target");
        std::os::unix::fs::symlink(&target, root.join(MANIFEST_RELPATH)).expect("link file");
        match read_manifest(&root) {
            Err(ManifestError::Symlink(_)) => {}
            other => panic!("expected Symlink(file), got {other:?}"),
        }

        let root2 = workspace("symdir");
        std::fs::remove_dir_all(root2.join(".vscode")).expect("drop dir");
        let real = root2.join("real-vscode");
        std::fs::create_dir_all(&real).expect("real dir");
        std::fs::write(real.join("terminals.json"), one_entry_manifest(ENTRY_OK))
            .expect("write manifest");
        std::os::unix::fs::symlink(&real, root2.join(".vscode")).expect("link dir");
        match read_manifest(&root2) {
            Err(ManifestError::Symlink(_)) => {}
            other => panic!("expected Symlink(dir), got {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&root2).ok();
    }

    #[test]
    fn oversize_manifest_refuses_before_parse() {
        let root = workspace("oversize");
        let mut big = String::from("{\"terminals\": [], \"pad\": \"");
        big.push_str(&"x".repeat(MAX_MANIFEST_BYTES));
        big.push_str("\"}");
        write_manifest(&root, &big);
        match read_manifest(&root) {
            Err(ManifestError::TooLarge { .. }) => {}
            other => panic!("expected TooLarge, got {other:?}"),
        }
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn unparseable_manifest_refuses() {
        assert!(matches!(read("{ not json"), Err(ManifestError::Parse(_))));
        assert!(matches!(read("[1, 2]"), Err(ManifestError::Parse(_))));
    }
}
