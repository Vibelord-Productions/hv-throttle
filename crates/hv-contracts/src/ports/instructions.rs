//! Instruction documents: reads and a compare-and-set write through the one
//! base-revision-checked writer that hypervibe-service owns (coordinator
//! input, 8 November; hypervibe PR #50, the "Context" row).
//!
//! Rocket! edits `AGENTS.md` and sibling instruction files. In production
//! the save goes through hypervibe-service's writer, which checks the base
//! revision. The engine reads documents as context sources and forwards an
//! editor's save; it never touches the filesystem. A lost compare-and-set is
//! [`InstructionError::RevisionMismatch`]: the editor rebases, it never
//! overwrites.

use serde::{Deserialize, Serialize};

use crate::ident::OperationId;

/// One instruction document, as the writer holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionDocument {
    /// The workspace-relative canonical path: no `..`, no leading `/`.
    pub path: String,
    /// The writer's revision of the document.
    pub revision: u64,
    /// What kind of document it is.
    pub kind: InstructionKind,
    /// Whether it may be saved. A mirrored read-only layer is not (PRD
    /// RKT-CF-1, the workspace mirror).
    pub editable: bool,
    /// The content. A listing may leave it empty; a read fills it. The
    /// caller bounds it before it enters an item.
    pub content: String,
    /// `sha256:` and the hex digest of `content`, from the writer.
    pub digest: String,
}

/// What kind of instruction document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionKind {
    /// Instructions, such as `AGENTS.md`.
    Instructions,
    /// A document the instructions reference.
    Document,
}

/// A save: the new content against the revision the editor started from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionWrite {
    /// The save's operation id. A retry with the same id, path, base revision,
    /// and content answers the first result.
    pub operation_id: OperationId,
    /// The document.
    pub path: String,
    /// The revision the editor read.
    pub base_revision: u64,
    /// The new content.
    pub content: String,
}

/// A committed save.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionWritten {
    /// The document.
    pub path: String,
    /// Its new revision.
    pub revision: u64,
    /// The digest of the saved content.
    pub digest: String,
}

/// Why the writer refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InstructionError {
    /// The base revision is not the current one: the compare-and-set lost.
    #[error("revision mismatch: current {current}")]
    RevisionMismatch {
        /// The current revision.
        current: u64,
        /// The current content's digest.
        current_digest: String,
    },
    /// The document may not be saved.
    #[error("not editable: {path}")]
    NotEditable {
        /// The document.
        path: String,
    },
    /// No such document.
    #[error("not found: {path}")]
    NotFound {
        /// The document.
        path: String,
    },
    /// Refused by policy, by workspace trust (PRD RKT-CF-2) or because the
    /// path leaves the workspace.
    #[error("refused: {reason}")]
    Refused {
        /// Why, for a person.
        reason: String,
    },
    /// The writer cannot be reached now.
    #[error("instruction store unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
}

/// The instruction store port.
pub trait InstructionStorePort {
    /// Every instruction document; their content may be empty here.
    fn list(&self) -> Result<Vec<InstructionDocument>, InstructionError>;

    /// One document, with its content.
    fn read(&self, path: &str) -> Result<InstructionDocument, InstructionError>;

    /// Compare-and-set: succeeds only when `base_revision` is the current
    /// revision. A retried operation id with the same content answers the
    /// first result.
    fn write(&mut self, write: InstructionWrite) -> Result<InstructionWritten, InstructionError>;
}
