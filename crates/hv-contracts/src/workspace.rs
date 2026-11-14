//! The workspace enrollment record, `hypervibe.workspace-enrollment/1`
//! (HV-01, GOAL-05, Gate 01 item 3): what `hyper workspace add [<path>]`
//! observes in a checkout, and what `action.workspace.adopt` answers as its
//! `--json` data.
//!
//! Enrollment reads the checkout and never changes it. The record names:
//! - the checkout's root, its HEAD ([`HeadState`]) and the AGENTS.md at the
//!   root ([`AgentsMd`]), or `null` when there is none;
//! - the dirty inputs as a count and one digest ([`DirtyInputs`]), computed
//!   by [`dirty_inputs`] under the rule below;
//! - the workspace id ([`workspace_id`]), the same for every enrollment of
//!   the same checkout under the same installation, so adding a checkout
//!   again answers the same workspace;
//! - the installation the record belongs to (the graph access domain is
//!   Personal plus that installation, never a session), the operation and
//!   receipt ids of this call, and the resolved workspace recipe, or `null`.
//!
//! A refusal is one of the [`EnrollmentRefusal`] words, and each exits 3 with
//! nothing changed (A32).
//!
//! **The dirty-input rule, `hypervibe.dirty-inputs/1`.** The inputs are the
//! entries of `git status --porcelain=v1 -z --untracked-files=all`, so files
//! that git ignores are not inputs. A rename is two entries: the old path,
//! deleted, and the new path. Each entry is one line,
//! `<path>\t<value>\n`, where `<path>` is the repository-relative path's
//! bytes with `\` written `\\`, a tab written `\t` and a newline written
//! `\n`, and `<value>` is one of:
//! - the lowercase hex SHA-256 of a regular file's working-tree bytes, read
//!   with no filter (no line-ending or clean conversion);
//! - `symlink:` and the lowercase hex SHA-256 of the link's target bytes; the
//!   link is never followed;
//! - `deleted`, when nothing is at the path;
//! - `submodule:` and the commit the submodule's work tree has checked out;
//!   uncommitted edits inside a submodule do not move the digest. A folder
//!   that is not its own repository's root is no submodule: its path reads
//!   `deleted`, and its files are inputs of their own.
//!
//! The lines are sorted by the path's unescaped bytes. The digest is
//! `sha256:` and the lowercase hex SHA-256 of `hypervibe.dirty-inputs/1\n`
//! followed by the lines. A clean checkout has count 0 and the digest of the
//! header alone. The observer enforces two settings, to be registered with
//! the handler: `workspace.enroll.max_dirty_inputs`, the count (proposed
//! default 10000; [`EnrollmentRefusal::TooManyDirtyInputs`]), and
//! `workspace.enroll.max_dirty_input_bytes`, one file's size, which bounds
//! the root's AGENTS.md too (proposed default 67108864, 64 MiB;
//! [`EnrollmentRefusal::DirtyInputTooLarge`]). Their rows join the client
//! settings registry that `hyper` reads,
//! `apps/hv-agent/settings/client.settings.json`; until then no build
//! enforces them.
//!
//! **The workspace id rule, `hypervibe.workspace-id/1`.** `ws-` and the first
//! 32 lowercase hex digits of the SHA-256 of `hypervibe.workspace-id/1\n`,
//! the installation id (empty when there is none), `\n`, and the root's
//! bytes. The installation id is in the preimage, so an enrollment made
//! before `hyper setup` and one made after it name different workspaces:
//! adding the same checkout again answers the same workspace within one
//! installation, or within none.
//!
//! This module defines the document, the two rules and the record port
//! ([`WorkspaceRecords`]). It reads no checkout: the observer is
//! `hv-node-runtime`'s checkout owner, and the record's owner is
//! hv-control's workspace module. Where that owner's store runs, and so
//! which implementation `hyper` holds, is decision D1's to answer; until
//! then no shipped build has one.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

use crate::command::Exit;
use crate::ident::{Digest, Id, Label, Name, OperationId, ShortText};
use crate::model::wire_enum;
use crate::ports::checkout::GitObjectId;

pub mod schema;

/// The document's schema word.
pub const WORKSPACE_ENROLLMENT_SCHEMA: &str = "hypervibe.workspace-enrollment/1";

/// The first line of the dirty-input digest's preimage.
pub const DIRTY_INPUTS_RULE: &str = "hypervibe.dirty-inputs/1";

/// The first line of the workspace id's preimage.
pub const WORKSPACE_ID_RULE: &str = "hypervibe.workspace-id/1";

/// The workspace id's prefix.
pub const WORKSPACE_ID_PREFIX: &str = "ws-";

/// How many hex digits of the hash a workspace id keeps.
pub const WORKSPACE_ID_HEX_DIGITS: usize = 32;

/// The schema word, which encodes as [`WORKSPACE_ENROLLMENT_SCHEMA`] and
/// decodes only from it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnrollmentSchema;

impl Serialize for EnrollmentSchema {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(WORKSPACE_ENROLLMENT_SCHEMA)
    }
}

impl<'de> Deserialize<'de> for EnrollmentSchema {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        if word == WORKSPACE_ENROLLMENT_SCHEMA {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format!(
                "schema `{word}` is not {WORKSPACE_ENROLLMENT_SCHEMA}"
            )))
        }
    }
}

/// The checkout's HEAD.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum HeadState {
    /// HEAD is a branch with at least one commit.
    Branch {
        /// The branch's short name, such as `main`.
        branch: Label,
        /// The commit the branch points at.
        commit: GitObjectId,
    },
    /// HEAD is detached at a commit.
    Detached {
        /// The commit HEAD points at.
        commit: GitObjectId,
    },
    /// HEAD is a branch with no commit yet.
    Unborn {
        /// The branch's short name.
        branch: Label,
    },
}

wire_enum! {
    /// What is at the root's AGENTS.md.
    pub enum AgentsMdKind {
        /// A regular file; the digest is of its working-tree bytes.
        File = "file",
        /// A symbolic link, never followed; the digest is of its target bytes.
        Symlink = "symlink",
    }
}

/// The AGENTS.md at the checkout's root. Anything else at that path (a
/// folder, a socket) reads as no AGENTS.md.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsMd {
    /// A file or a link.
    pub kind: AgentsMdKind,
    /// `sha256:` and the hex SHA-256 of the file's bytes or the link's target.
    pub digest: Digest,
}

/// The dirty inputs: how many, and their digest under
/// `hypervibe.dirty-inputs/1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirtyInputs {
    /// The number of entries.
    pub count: u32,
    /// The digest of the sorted lines.
    pub digest: Digest,
}

/// The resolved workspace recipe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipeRef {
    /// The recipe id.
    pub id: Id,
    /// The resolved version.
    pub version: Name,
    /// The resolved recipe document's digest.
    pub digest: Digest,
}

/// One enrollment of a checkout: the `--json` data of
/// `action.workspace.adopt`. Every member is present; a member that may be
/// empty is `null`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceEnrollment {
    /// [`WORKSPACE_ENROLLMENT_SCHEMA`].
    pub schema: EnrollmentSchema,
    /// The workspace, by [`workspace_id`].
    pub workspace_id: Id,
    /// The installation the record belongs to; `null` when nothing is
    /// installed under this home.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub installation_id: Option<Id>,
    /// This call's operation.
    pub operation_id: OperationId,
    /// This call's receipt.
    pub receipt_id: Id,
    /// The checkout's root: the absolute path of its work tree, with
    /// symbolic links resolved.
    pub root: ShortText,
    /// HEAD.
    pub head: HeadState,
    /// The dirty inputs.
    pub dirty: DirtyInputs,
    /// The root's AGENTS.md, or `null` when there is none.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub agents_md: Option<AgentsMd>,
    /// The resolved workspace recipe, or `null` when none resolved.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub recipe: Option<RecipeRef>,
    /// When the checkout was read, in Unix milliseconds.
    pub observed_unix_ms: u64,
}

wire_enum! {
    /// Why enrollment refused. Every refusal exits 3 and changes nothing.
    pub enum EnrollmentRefusal {
        /// The path is not inside a git work tree (a bare repository and a
        /// `.git` folder are not work trees).
        NotARepository = "not_a_repository",
        /// More dirty inputs than the registered bound.
        TooManyDirtyInputs = "too_many_dirty_inputs",
        /// One dirty file is larger than the registered bound.
        DirtyInputTooLarge = "dirty_input_too_large",
        /// The root or the branch name cannot be carried by the record (not
        /// UTF-8, a control character, or over its bound).
        CheckoutUnrepresentable = "checkout_unrepresentable",
    }
}

impl EnrollmentRefusal {
    /// The exit status: 3, refused with nothing changed (A32).
    pub fn exit(self) -> Exit {
        Exit(3)
    }
}

/// What one dirty input contributes to its line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirtyValue {
    /// A regular file: the SHA-256 of its working-tree bytes.
    File([u8; 32]),
    /// A symbolic link: the SHA-256 of its target bytes.
    Symlink([u8; 32]),
    /// Nothing is at the path.
    Deleted,
    /// A submodule: the commit its work tree has checked out.
    Submodule(GitObjectId),
}

/// One dirty input: its repository-relative path's bytes and its value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirtyInput {
    /// The path, as git reports it under `-z`.
    pub path: Vec<u8>,
    /// What is at the path.
    pub value: DirtyValue,
}

/// Why [`dirty_inputs`] refused its entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirtyInputsError {
    /// A path is empty.
    EmptyPath,
    /// The same path appears twice.
    DuplicatePath(Vec<u8>),
    /// More entries than a `u32` counts.
    TooMany,
}

impl fmt::Display for DirtyInputsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPath => f.write_str("a dirty input has an empty path"),
            Self::DuplicatePath(path) => write!(
                f,
                "the dirty input `{}` appears twice",
                String::from_utf8_lossy(path)
            ),
            Self::TooMany => f.write_str("more dirty inputs than the record counts"),
        }
    }
}

impl std::error::Error for DirtyInputsError {}

fn push_escaped(line: &mut Vec<u8>, path: &[u8]) {
    for &byte in path {
        match byte {
            b'\\' => line.extend_from_slice(b"\\\\"),
            b'\t' => line.extend_from_slice(b"\\t"),
            b'\n' => line.extend_from_slice(b"\\n"),
            other => line.push(other),
        }
    }
}

/// One entry's line under `hypervibe.dirty-inputs/1`, newline included.
pub fn dirty_input_line(input: &DirtyInput) -> Vec<u8> {
    let mut line = Vec::with_capacity(input.path.len() + 80);
    push_escaped(&mut line, &input.path);
    line.push(b'\t');
    match &input.value {
        DirtyValue::File(hash) => line.extend_from_slice(hex::encode(hash).as_bytes()),
        DirtyValue::Symlink(hash) => {
            line.extend_from_slice(b"symlink:");
            line.extend_from_slice(hex::encode(hash).as_bytes());
        }
        DirtyValue::Deleted => line.extend_from_slice(b"deleted"),
        DirtyValue::Submodule(commit) => {
            line.extend_from_slice(b"submodule:");
            line.extend_from_slice(commit.as_str().as_bytes());
        }
    }
    line.push(b'\n');
    line
}

fn digest_of(bytes: &[u8]) -> Digest {
    sha256_digest(Sha256::digest(bytes).into())
}

/// The record's spelling of a SHA-256: `sha256:` and 64 lowercase hex
/// digits. An observer that streams a file through the hash hands over the
/// raw 32 bytes, so the spelling lives here only.
pub fn sha256_digest(hash: [u8; 32]) -> Digest {
    let text = format!("sha256:{}", hex::encode(hash));
    Digest::new(&text).unwrap_or_else(|_| unreachable!("sha256: and 64 hex digits is a digest"))
}

/// The count and digest of `inputs` under `hypervibe.dirty-inputs/1`, in
/// any input order.
pub fn dirty_inputs(inputs: &[DirtyInput]) -> Result<DirtyInputs, DirtyInputsError> {
    let count = u32::try_from(inputs.len()).map_err(|_| DirtyInputsError::TooMany)?;
    let mut sorted: Vec<&DirtyInput> = inputs.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut preimage = Vec::new();
    preimage.extend_from_slice(DIRTY_INPUTS_RULE.as_bytes());
    preimage.push(b'\n');
    for (index, input) in sorted.iter().enumerate() {
        if input.path.is_empty() {
            return Err(DirtyInputsError::EmptyPath);
        }
        if index > 0 && sorted[index - 1].path == input.path {
            return Err(DirtyInputsError::DuplicatePath(input.path.clone()));
        }
        preimage.extend_from_slice(&dirty_input_line(input));
    }
    Ok(DirtyInputs {
        count,
        digest: digest_of(&preimage),
    })
}

/// The workspace id of the checkout at `root` under `installation`, by
/// `hypervibe.workspace-id/1`.
pub fn workspace_id(installation: Option<&Id>, root: &[u8]) -> Id {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(WORKSPACE_ID_RULE.as_bytes());
    preimage.push(b'\n');
    if let Some(installation) = installation {
        preimage.extend_from_slice(installation.as_str().as_bytes());
    }
    preimage.push(b'\n');
    preimage.extend_from_slice(root);
    let hash = hex::encode(Sha256::digest(&preimage));
    let text = format!("{WORKSPACE_ID_PREFIX}{}", &hash[..WORKSPACE_ID_HEX_DIGITS]);
    Id::new(&text).unwrap_or_else(|_| unreachable!("ws- and 32 hex digits is an id"))
}

/// The digest an AGENTS.md file or link target reads as.
pub fn agents_md_digest(bytes: &[u8]) -> Digest {
    digest_of(bytes)
}

/// What [`WorkspaceRecords::record`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recorded {
    /// Whether this enrollment created the workspace's record (`false`: a
    /// record for the same workspace id was there already).
    pub created: bool,
}

/// Why an enrollment was not recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkspaceRecordError {
    /// The record's store could not be reached; nothing was written.
    Unavailable(String),
    /// The operation id was recorded before with another enrollment;
    /// nothing was written.
    OperationConflict,
    /// The write may or may not have happened; a retry with the same
    /// operation id answers which.
    Unknown(String),
}

impl fmt::Display for WorkspaceRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(detail) => {
                write!(f, "the workspace records are unavailable: {detail}")
            }
            Self::OperationConflict => {
                f.write_str("the operation id was used for another enrollment")
            }
            Self::Unknown(detail) => {
                write!(f, "the enrollment may or may not be recorded: {detail}")
            }
        }
    }
}

impl std::error::Error for WorkspaceRecordError {}

/// The workspace records (S14): where an enrollment is kept so that other
/// commands can read it. Idempotent by the enrollment's operation id: the
/// same operation with the same enrollment answers its first outcome again
/// and writes nothing; with another enrollment it is
/// [`WorkspaceRecordError::OperationConflict`]. The record carries the
/// installation identity, never a session (the graph access domain).
pub trait WorkspaceRecords {
    /// Record `enrollment`.
    ///
    /// # Errors
    ///
    /// [`WorkspaceRecordError`].
    fn record(
        &mut self,
        enrollment: &WorkspaceEnrollment,
    ) -> Result<Recorded, WorkspaceRecordError>;
}
