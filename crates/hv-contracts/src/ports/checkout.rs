//! The Checkout port: the node-side checkout owner the document writer saves
//! through (contract section 5.1; Reactor's ruling of 8 November 2026).
//!
//! The writer (`hv-control::workspace::documents`) decides whether a save may
//! happen; the checkout owner (`hv-node-runtime::checkout`, behind its
//! `checkout` feature) does local git only:
//! - it reads the head revision, a file at a revision, and the file list;
//! - it applies one [`Change`]: a compare-and-set on the expected head and on
//!   the file's blob at that head, then a commit, on the target branch or, for
//!   a protected target, on a new branch for review.
//!
//! A push uses git's own remote and credential helper. Opening a pull request
//! is the GitHub connector's action, under its own grant; the checkout owner
//! never holds a forge token.
//!
//! Every apply answers a [`ChangeReceipt`]. A compare-and-set miss is a typed
//! refusal ([`CheckoutError::HeadMoved`], [`CheckoutError::BlobMoved`]) that
//! wrote nothing. An interrupted commit, such as a held index lock or a crash
//! between the write and the commit, is [`CheckoutError::Unknown`], never a
//! success: the caller reconciles by reading again.
//!
//! The port is feature-free and synchronous, like the other ports.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The longest repository-relative path, in bytes.
pub const PATH_MAX_BYTES: usize = 1024;

/// Why a path is not a document path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathError {
    /// The path is empty.
    Empty,
    /// The path is longer than [`PATH_MAX_BYTES`].
    TooLong,
    /// The path starts with `/`.
    Absolute,
    /// The path contains `\`.
    Backslash,
    /// The path contains a control character.
    Control,
    /// The path has an empty segment, such as `a//b` or a trailing `/`.
    EmptySegment,
    /// The path has a `.` or `..` segment.
    DotSegment,
    /// The path is inside `.git/`.
    GitDirectory,
    /// The path names a credential file, which is never a document.
    CredentialFile,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Empty => "the path is empty",
            Self::TooLong => "the path is too long",
            Self::Absolute => "the path is absolute",
            Self::Backslash => "the path contains a backslash",
            Self::Control => "the path contains a control character",
            Self::EmptySegment => "the path has an empty segment",
            Self::DotSegment => "the path has a `.` or `..` segment",
            Self::GitDirectory => "the path is inside `.git/`",
            Self::CredentialFile => "the path names a credential file",
        };
        f.write_str(text)
    }
}

impl std::error::Error for PathError {}

/// A repository-relative document path, `/`-separated. `.git/` and the
/// credential files of contract section 6 (`.env*`, `.npmrc`, `.netrc`,
/// `.codex/config.toml`, `.cursor/mcp.json`, at any depth) are never
/// document paths. The checkout owner's path guard checks its own floor
/// again; this type is the writer's first check.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DocumentPath(String);

impl DocumentPath {
    /// Parse a path, refusing anything that is not a document path.
    pub fn parse(text: &str) -> Result<Self, PathError> {
        if text.is_empty() {
            return Err(PathError::Empty);
        }
        if text.len() > PATH_MAX_BYTES {
            return Err(PathError::TooLong);
        }
        if text.starts_with('/') {
            return Err(PathError::Absolute);
        }
        if text.contains('\\') {
            return Err(PathError::Backslash);
        }
        if text.chars().any(char::is_control) {
            return Err(PathError::Control);
        }
        let segments: Vec<&str> = text.split('/').collect();
        if segments.iter().any(|segment| segment.is_empty()) {
            return Err(PathError::EmptySegment);
        }
        if segments
            .iter()
            .any(|segment| *segment == "." || *segment == "..")
        {
            return Err(PathError::DotSegment);
        }
        if segments.contains(&".git") {
            return Err(PathError::GitDirectory);
        }
        if is_credential_file(text, segments.last().copied().unwrap_or_default()) {
            return Err(PathError::CredentialFile);
        }
        Ok(Self(text.to_owned()))
    }

    /// The path.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The last segment.
    pub fn file_name(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }
}

impl<'de> Deserialize<'de> for DocumentPath {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for DocumentPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_credential_file(path: &str, file_name: &str) -> bool {
    file_name.starts_with(".env")
        || file_name == ".npmrc"
        || file_name == ".netrc"
        || ends_with_segments(path, ".codex/config.toml")
        || ends_with_segments(path, ".cursor/mcp.json")
}

fn ends_with_segments(path: &str, tail: &str) -> bool {
    path == tail || path.ends_with(&format!("/{tail}"))
}

/// A file at one revision, as the checkout owner reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    /// The blob id.
    pub id: String,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// Where a change lands, decided from a registered setting or the forge's
/// branch protection, read at run time; never hard-coded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyPolicy {
    /// The checkout owner asks the forge or the repository whether the
    /// target branch is protected, and commits or proposes accordingly.
    #[default]
    Auto,
    /// Commit on the target branch.
    Commit,
    /// Commit on a new branch for review.
    Propose,
}

/// One change the checkout owner applies.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    /// The repository, as the workspace names it.
    pub repository: &'a str,
    /// The file.
    pub path: &'a DocumentPath,
    /// The head revision the writer checked against. The owner refuses with
    /// [`CheckoutError::HeadMoved`] when the head is no longer this.
    pub expected_head: &'a str,
    /// The file's blob the writer saw at `expected_head`, or `None` when the
    /// file was absent. The owner refuses with [`CheckoutError::BlobMoved`]
    /// when the file is no longer exactly this.
    pub expected_blob: Option<&'a str>,
    /// The new bytes.
    pub bytes: &'a [u8],
    /// The commit message.
    pub message: &'a str,
    /// The operation id, recorded with the commit.
    pub operation_id: &'a str,
    /// Where the change lands.
    pub policy: ApplyPolicy,
}

/// What one apply did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReceipt {
    /// The target branch's head before the change.
    pub head_before: String,
    /// The target branch's head after the change: the new commit when it was
    /// committed there, unchanged when it was proposed.
    pub head_after: String,
    /// The file's blob before, or `None` when the change created it.
    pub blob_before: Option<String>,
    /// The file's blob after.
    pub blob_after: String,
    /// The new commit.
    pub commit: String,
    /// The branch the commit is on.
    pub branch: String,
    /// Whether the commit is on a new branch for review rather than the
    /// target branch.
    pub proposed: bool,
}

/// Why the checkout owner refused, or could not say what happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckoutError {
    /// The head is no longer the expected one; nothing was written.
    HeadMoved,
    /// The file's blob is no longer the expected one; nothing was written.
    BlobMoved,
    /// The checkout has no such repository.
    UnknownRepository,
    /// The repository has no such revision.
    UnknownRevision,
    /// The path guard refused the path.
    Guarded(String),
    /// The checkout owner is unreachable; nothing was written.
    Unavailable(String),
    /// The checkout owner refused the change, for example by policy.
    Refused(String),
    /// The outcome is unknown, for example an interrupted commit. Never a
    /// success: the caller reads again to reconcile.
    Unknown(String),
}

impl fmt::Display for CheckoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeadMoved => f.write_str("the head moved during the save"),
            Self::BlobMoved => f.write_str("the file changed during the save"),
            Self::UnknownRepository => f.write_str("the checkout has no such repository"),
            Self::UnknownRevision => f.write_str("the repository has no such revision"),
            Self::Guarded(detail) => write!(f, "the path guard refused the path: {detail}"),
            Self::Unavailable(detail) => write!(f, "the checkout owner is unavailable: {detail}"),
            Self::Refused(detail) => write!(f, "the checkout owner refused the change: {detail}"),
            Self::Unknown(detail) => write!(f, "the outcome of the change is unknown: {detail}"),
        }
    }
}

impl std::error::Error for CheckoutError {}

/// The checkout owner.
pub trait Checkout {
    /// The repository's current head revision on its target branch.
    fn head(&self, repository: &str) -> Result<String, CheckoutError>;
    /// The file at `revision`, or `None` when it does not exist there.
    fn read(
        &self,
        repository: &str,
        revision: &str,
        path: &DocumentPath,
    ) -> Result<Option<Blob>, CheckoutError>;
    /// Apply one change, comparing and setting the head and the file's blob.
    fn apply(&mut self, change: Change<'_>) -> Result<ChangeReceipt, CheckoutError>;
    /// Every file path at `revision` that is a document path.
    fn list(&self, repository: &str, revision: &str) -> Result<Vec<DocumentPath>, CheckoutError>;
}
