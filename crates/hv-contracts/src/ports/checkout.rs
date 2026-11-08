//! The Checkout port: the node-side checkout owner the document writer saves
//! through (contract section 5.1; Reactor's rulings of 8 November 2026).
//!
//! The writer (`hv-control::workspace::documents`) decides whether a save may
//! happen. The checkout owner (`hv-node-runtime::checkout`, behind its
//! `checkout` feature) does local git only:
//! - it reads the head of the target branch, a file at a revision (bounded),
//!   and a bounded file listing;
//! - it applies one [`Change`] with git plumbing: it writes the blob, builds
//!   a tree from the expected head in a private index, commits with the
//!   expected head as parent, and moves the branch with an old-value check,
//!   which is the atomic compare-and-set on the head. It never takes the
//!   person's index lock, and it commits only the one path, never what the
//!   person has staged.
//!
//! For [`ApplyPolicy::Commit`] on the checked-out branch, the owner syncs the
//! index entry and the working-tree file afterwards, and only when they still
//! held the old blob. Before it writes anything it refuses with
//! [`CheckoutError::WorktreeDirty`] when the working-tree file or its index
//! entry differs from the blob at the head, so a person's unsaved edits are
//! never overwritten. [`ApplyPolicy::Propose`] commits on a review branch
//! derived from the operation id and never touches the working tree.
//!
//! A push uses git's own remote and credential helper. Opening a pull request
//! is the GitHub connector's action, under its own grant; the checkout owner
//! never holds a forge token.
//!
//! Every apply answers a [`ChangeReceipt`]. A compare-and-set miss is a typed
//! refusal ([`CheckoutError::HeadMoved`], [`CheckoutError::BlobMoved`]) that
//! wrote nothing. An interrupted apply is [`CheckoutError::Unknown`], never a
//! success. Apply is idempotent by operation id: the commit carries a
//! `Hyper-Operation: <id>` trailer, and a retry with the same id finds that
//! commit and answers its original receipt, so a retry after an unknown
//! outcome reconciles under both policies.
//!
//! [`DocumentPath`] is structural only. The protected floor (`.hyper`,
//! `$HYPER_HOME/keys`, credential files and the rest) belongs to the
//! registered setting `policy.protected_paths`, which the checkout owner's
//! path guard enforces; a refusal is [`CheckoutError::Guarded`].
//!
//! The port is feature-free and synchronous, like the other ports.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::OperationId;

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
        };
        f.write_str(text)
    }
}

impl std::error::Error for PathError {}

/// A repository-relative path, `/`-separated, checked structurally: not
/// empty, not absolute, no `.` or `..` segment, nothing inside `.git/`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct DocumentPath(String);

impl DocumentPath {
    /// Parse a path, refusing anything that is not structurally a document
    /// path.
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

/// Why a string is not a git object id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectIdError {
    /// Not 40 (SHA-1) or 64 (SHA-256) characters.
    Length,
    /// Not lowercase hexadecimal.
    NotHex,
}

impl fmt::Display for ObjectIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "a git object id has 40 or 64 characters",
            Self::NotHex => "a git object id is lowercase hexadecimal",
        })
    }
}

impl std::error::Error for ObjectIdError {}

/// A git object id: 40 lowercase hex digits in a SHA-1 repository, 64 in a
/// SHA-256 repository. Heads, commits and blobs use it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct GitObjectId(String);

impl GitObjectId {
    /// Parse an object id.
    pub fn parse(text: &str) -> Result<Self, ObjectIdError> {
        if text.len() != 40 && text.len() != 64 {
            return Err(ObjectIdError::Length);
        }
        if !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ObjectIdError::NotHex);
        }
        Ok(Self(text.to_owned()))
    }

    /// The id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for GitObjectId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for GitObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A repository's target branch and the commit it points at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    /// The target branch.
    pub branch: String,
    /// The commit it points at.
    pub commit: GitObjectId,
}

/// A file at one revision, as the checkout owner reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    /// The blob id.
    pub id: GitObjectId,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// One page of a file listing.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Listing {
    /// The paths, in byte order.
    pub paths: Vec<DocumentPath>,
    /// Whether more paths matched than the limit allowed.
    pub truncated: bool,
}

/// Where a change lands, from a registered setting or the forge's branch
/// protection read at run time; never hard-coded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyPolicy {
    /// The checkout owner asks the forge or the repository whether the
    /// target branch is protected, and commits or proposes accordingly.
    #[default]
    Auto,
    /// Commit on the target branch.
    Commit,
    /// Commit on a review branch derived from the operation id.
    Propose,
}

/// One change the checkout owner applies.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    /// The repository, as the workspace names it.
    pub repository: &'a str,
    /// The file.
    pub path: &'a DocumentPath,
    /// The target branch.
    pub branch: &'a str,
    /// The commit the writer checked against. The branch moves only from
    /// this commit; otherwise [`CheckoutError::HeadMoved`].
    pub expected_head: &'a GitObjectId,
    /// The file's blob at `expected_head`, or `None` when the file was
    /// absent; otherwise [`CheckoutError::BlobMoved`].
    pub expected_blob: Option<&'a GitObjectId>,
    /// The new bytes.
    pub bytes: &'a [u8],
    /// The commit message.
    pub message: &'a str,
    /// The operation id, recorded as the commit's `Hyper-Operation` trailer.
    pub operation_id: &'a OperationId,
    /// Where the change lands.
    pub policy: ApplyPolicy,
}

/// What one apply did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeReceipt {
    /// The operation the commit carries.
    pub operation_id: OperationId,
    /// The target branch's head before the change.
    pub head_before: GitObjectId,
    /// The target branch's head after the change: the new commit when it was
    /// committed there, unchanged when it was proposed.
    pub head_after: GitObjectId,
    /// The file's blob before, or `None` when the change created it.
    pub blob_before: Option<GitObjectId>,
    /// The file's blob after.
    pub blob_after: GitObjectId,
    /// The new commit.
    pub commit: GitObjectId,
    /// The branch the commit is on.
    pub branch: String,
    /// Whether the commit is on a review branch rather than the target.
    pub proposed: bool,
}

/// Why the checkout owner refused, or could not say what happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckoutError {
    /// The target branch no longer points at the expected head; nothing was
    /// written.
    HeadMoved,
    /// The file's blob is no longer the expected one; nothing was written.
    BlobMoved,
    /// The working-tree file or its index entry differs from the blob at the
    /// head: the person has unsaved edits. Nothing was written.
    WorktreeDirty,
    /// The file is larger than the read bound.
    TooLarge {
        /// The bound, in bytes.
        max: u64,
        /// The file's length, in bytes.
        len: u64,
    },
    /// The checkout has no such repository.
    UnknownRepository,
    /// The repository has no such revision.
    UnknownRevision,
    /// The path guard refused the path.
    Guarded {
        /// The guard's failure word, such as `protected_path` or
        /// `footprint_escape`.
        code: String,
        /// What it refused.
        detail: String,
    },
    /// The checkout owner is unreachable; nothing was written.
    Unavailable(String),
    /// The checkout owner refused the change, for example by policy.
    Refused(String),
    /// The outcome is unknown, for example an interrupted apply. Never a
    /// success: a retry with the same operation id reconciles.
    Unknown(String),
}

impl fmt::Display for CheckoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeadMoved => f.write_str("the branch moved during the save"),
            Self::BlobMoved => f.write_str("the file changed during the save"),
            Self::WorktreeDirty => f.write_str("the file has unsaved edits in the checkout"),
            Self::TooLarge { max, len } => {
                write!(f, "the file is {len} bytes, over the {max}-byte bound")
            }
            Self::UnknownRepository => f.write_str("the checkout has no such repository"),
            Self::UnknownRevision => f.write_str("the repository has no such revision"),
            Self::Guarded { code, detail } => {
                write!(f, "the path guard refused it ({code}): {detail}")
            }
            Self::Unavailable(detail) => write!(f, "the checkout owner is unavailable: {detail}"),
            Self::Refused(detail) => write!(f, "the checkout owner refused the change: {detail}"),
            Self::Unknown(detail) => write!(f, "the outcome of the change is unknown: {detail}"),
        }
    }
}

impl std::error::Error for CheckoutError {}

/// The checkout owner.
pub trait Checkout {
    /// The repository's target branch and its head commit.
    fn head(&self, repository: &str) -> Result<Head, CheckoutError>;
    /// The file at `revision`, or `None` when it does not exist there. A file
    /// over `max_bytes` is refused with [`CheckoutError::TooLarge`] without
    /// being loaded whole.
    fn read(
        &self,
        repository: &str,
        revision: &GitObjectId,
        path: &DocumentPath,
        max_bytes: u64,
    ) -> Result<Option<Blob>, CheckoutError>;
    /// Apply one change. Idempotent by operation id.
    fn apply(&mut self, change: Change<'_>) -> Result<ChangeReceipt, CheckoutError>;
    /// The document paths at `revision` under `prefix`, at most `limit` of
    /// them.
    fn list(
        &self,
        repository: &str,
        revision: &GitObjectId,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<Listing, CheckoutError>;
}
