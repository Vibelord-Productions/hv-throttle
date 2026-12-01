//! Typed results, artifact references and MCP elicitation values
//! (SPEC-TOOLS sections 4.3, 4.4 and 8.4).
//!
//! An executor or a connector returns them through the Work and capability
//! ports; the engine shapes them for the model (PRD RKT-CE-6) and never
//! decodes them as untyped JSON. The word lists are contract values of the
//! Rocket! settings registry (bw-tools `3f5742997d`): `artifact.state`,
//! `background.owner_state` and `mcp.call_outcome`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::model::wire_enum;

wire_enum! {
    /// Where an artifact's bytes are (contract value `artifact.state`, PRD
    /// RKT-CE-6).
    pub enum ArtifactState {
        /// Bytes and manifest are committed.
        Committed = "committed",
        /// The save failed; exit status and totals are still known.
        Unsaved = "unsaved",
        /// The bytes are gone.
        Missing = "missing",
        /// The bytes no longer match their digest.
        Altered = "altered",
    }
}

wire_enum! {
    /// Where a background owner is (contract value `background.owner_state`,
    /// PRD RKT-RT-14).
    pub enum OwnerState {
        /// It runs.
        Running = "running",
        /// It finished on its own.
        Completed = "completed",
        /// It was stopped.
        Stopped = "stopped",
        /// Its owner went away without stopping it.
        Abandoned = "abandoned",
        /// Process, receipt and output store disagree.
        Unknown = "unknown",
    }
}

wire_enum! {
    /// How an MCP call ended (contract value `mcp.call_outcome`, PRD
    /// RKT-TL-2).
    pub enum McpCallOutcome {
        /// A result.
        Result = "result",
        /// A declared tool error, which is a result for the model.
        ToolError = "tool_error",
        /// The result did not match the tool's schema.
        SchemaFailure = "schema_failure",
        /// The error payload itself did not parse.
        ToolErrorMalformed = "tool_error_malformed",
        /// The connector cannot say.
        Unknown = "unknown",
    }
}

wire_enum! {
    /// Which match rule an edit used (SPEC-TOOLS section 3.2).
    pub enum EditStrategy {
        /// The text matched exactly.
        Exact = "exact",
        /// The text matched with whitespace and line endings normalised.
        Tolerant = "tolerant",
    }
}

wire_enum! {
    /// What a listed path is.
    pub enum EntryKind {
        /// A file.
        File = "file",
        /// A directory.
        Directory = "directory",
        /// A symbolic link.
        Symlink = "symlink",
        /// Anything else.
        Other = "other",
    }
}

/// A durable handle to bytes an executor kept outside the result: a spill,
/// a whole file, a malformed error payload (PRD RKT-CE-6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    /// The artifact.
    pub id: String,
    /// Its size, in bytes.
    pub bytes: u64,
    /// `sha256:<hex>` of its bytes.
    pub digest: String,
    /// Where its bytes are.
    pub state: ArtifactState,
    /// Its media type.
    pub media_type: String,
}

/// The digests of the files one call wrote, before or after it ran.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathDigests {
    /// One entry per file, in the call's order.
    pub files: Vec<FileDigest>,
}

/// One file's digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDigest {
    /// The file, as the call named it.
    pub path: String,
    /// `sha256:<hex>` of its bytes; `None` when the file did not exist.
    pub digest: Option<String>,
}

/// The typed head of one tool result, one variant per tool family,
/// adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum StructuredResult {
    /// A verification execution's typed result. Absence means not run.
    Verification {
        /// The independent verdict, never the executor's own identity.
        verdict: Option<Box<crate::eval::Verdict>>,
    },
    /// A read file.
    Read {
        /// Lines returned.
        lines: u64,
        /// Lines in the file.
        total_lines: u64,
        /// The file's size, in bytes.
        size: u64,
        /// `sha256:<hex>` of the whole file.
        digest: String,
        /// Whether the file is binary; no bytes are returned then.
        binary: bool,
    },
    /// Search matches.
    Grep {
        /// The matches in the typed head: a prefix, in the text's order, of
        /// the matches the text shows.
        /// In an attempt's status it holds at most 64 (the hand-over's list
        /// bound, [`crate::ident::LIST_MAX`]), and fewer when the whole
        /// status would otherwise pass what a store's record or a hand-over
        /// report carries: the executor then drops entries from the end of
        /// this list before it shortens the text. The text is not shortened
        /// by that, `truncated` is not set by it, and `total` still counts
        /// every one. A capability outcome's list is not held to that
        /// bound: it has one entry for each match its text shows.
        matches: Vec<GrepMatch>,
        /// Every match, including those cut.
        total: u64,
        /// The entries the answer left out because they could not be read
        /// (permission refused or an I/O error; nothing under an unreadable
        /// folder is counted) or because their names cannot be shown, each
        /// counted once: ONE count, so a stored answer never passes as
        /// complete. The kinds and the reasons are the outcome's and the
        /// text's, not the wire's. Absent when none (record word 12,
        /// VIBE-4048 and VIBE-4019): a present 0 or null is refused, so a
        /// result with nothing left out keeps its bytes. Apart from `total`
        /// (what was found) and from `truncated` (a limit cut the walk).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        unread: Option<std::num::NonZeroU64>,
    },
    /// Matched paths.
    Glob {
        /// The paths in the typed head: a prefix, in the text's order, of the
        /// paths the text shows.
        /// In an attempt's status it holds at most 64 (the hand-over's list
        /// bound, [`crate::ident::LIST_MAX`]), and fewer when the whole
        /// status would otherwise pass what a store's record or a hand-over
        /// report carries: the executor then drops entries from the end of
        /// this list before it shortens the text. The text is not shortened
        /// by that, `truncated` is not set by it, and `total` still counts
        /// every one. A capability outcome's list is not held to that
        /// bound: it has one entry for each path its text shows.
        paths: Vec<String>,
        /// Every match, including those cut.
        total: u64,
        /// The entries the answer left out because they could not be read
        /// (permission refused or an I/O error; nothing under an unreadable
        /// folder is counted) or because their names cannot be shown, each
        /// counted once: ONE count, so a stored answer never passes as
        /// complete. The kinds and the reasons are the outcome's and the
        /// text's, not the wire's. Absent when none (record word 12,
        /// VIBE-4048 and VIBE-4019): a present 0 or null is refused, so a
        /// result with nothing left out keeps its bytes. Apart from `total`
        /// (what was found) and from `truncated` (a limit cut the walk).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        unread: Option<std::num::NonZeroU64>,
    },
    /// A listing.
    Ls {
        /// The entries in the typed head: a prefix, in the text's order, of
        /// the entries the text shows.
        /// In an attempt's status it holds at most 64 (the hand-over's list
        /// bound, [`crate::ident::LIST_MAX`]), and fewer when the whole
        /// status would otherwise pass what a store's record or a hand-over
        /// report carries: the executor then drops entries from the end of
        /// this list before it shortens the text. The text is not shortened
        /// by that, `truncated` is not set by it, and `total` still counts
        /// every one. A capability outcome's list is not held to that
        /// bound: it has one entry for each entry its text shows.
        entries: Vec<LsEntry>,
        /// Every entry, including those cut.
        total: u64,
        /// The entries the answer left out because they could not be read
        /// (permission refused or an I/O error; nothing under an unreadable
        /// folder is counted) or because their names cannot be shown, each
        /// counted once: ONE count, so a stored answer never passes as
        /// complete. The kinds and the reasons are the outcome's and the
        /// text's, not the wire's. Absent when none (record word 12,
        /// VIBE-4048 and VIBE-4019): a present 0 or null is refused, so a
        /// result with nothing left out keeps its bytes. Apart from `total`
        /// (what was found) and from `truncated` (a limit cut the walk).
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::ident::present"
        )]
        unread: Option<std::num::NonZeroU64>,
    },
    /// A shell command or session.
    Shell {
        /// The background session, when there is one.
        session: Option<String>,
        /// The session owner's state.
        owner_state: Option<OwnerState>,
        /// The exit code, once there is one.
        exit_code: Option<i64>,
    },
    /// An edit.
    Edit {
        /// Which match rule applied.
        strategy: EditStrategy,
        /// How many matches were replaced.
        replacements: u64,
    },
    /// An applied patch.
    Patch {
        /// One entry per file.
        files: Vec<PatchFile>,
    },
    /// A fetched page.
    WebFetch {
        /// The URL after redirects.
        final_url: String,
        /// The HTTP status.
        status: u16,
        /// The body's media type.
        media_type: String,
        /// The body's size, in bytes.
        bytes: u64,
    },
    /// An MCP call.
    Mcp {
        /// How it ended.
        outcome: McpCallOutcome,
    },
}

/// One search match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrepMatch {
    /// The file.
    pub path: String,
    /// The line, counting from 1.
    pub line: u64,
    /// The column, counting from 1.
    pub column: u64,
    /// The matching line.
    pub text: String,
}

/// One listed entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LsEntry {
    /// The path.
    pub path: String,
    /// What it is.
    pub kind: EntryKind,
    /// Its size, for a file.
    pub bytes: Option<u64>,
}

/// One file of an applied patch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchFile {
    /// The file.
    pub path: String,
    /// Lines added.
    pub added: u64,
    /// Lines removed.
    pub removed: u64,
    /// `sha256:<hex>` before; `None` for a new file.
    pub preimage: Option<String>,
    /// `sha256:<hex>` after; `None` for a deleted file.
    pub postimage: Option<String>,
}

/// An MCP server's request for input during a running call (SPEC-TOOLS
/// decision D-T12): a pending state of the call, never an outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpElicitationRequest {
    /// The MCP server.
    pub server: String,
    /// Its message.
    pub message: String,
    /// The form's fields.
    pub fields: Vec<ElicitationField>,
}

impl McpElicitationRequest {
    /// Whether the form asks for a secret: any of its fields is marked
    /// `secret`. The engine never shows such a request to a person; it
    /// answers it with [`ElicitationAnswer::Cancel`] and then stops the
    /// call, because an answer lets the call continue (the one-bus ruling:
    /// leases never reach Rocket!, and no secret crosses it).
    pub fn asks_for_secret(&self) -> bool {
        self.fields.iter().any(|field| field.secret)
    }
}

/// One field of an elicitation form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElicitationField {
    /// The field's key.
    pub name: String,
    /// Its label.
    pub label: String,
    /// Whether an answer must fill it.
    pub required: bool,
    /// Whether its value is a secret no item, record or prompt may hold.
    pub secret: bool,
}

/// What the engine sends back for an elicitation, adjacently tagged (`kind`,
/// `body`). The connector continues the original call; the engine never
/// sends it again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ElicitationAnswer {
    /// A person filled in the form.
    Accept {
        /// One value per answered field.
        values: Vec<ElicitationValue>,
    },
    /// The call is being stopped; the form stays unanswered.
    Cancel,
}

/// One answered field. Its `Debug` form never shows the value, which may be
/// a secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElicitationValue {
    /// The field's key.
    pub name: String,
    /// The value.
    pub value: String,
}

impl fmt::Debug for ElicitationValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ElicitationValue")
            .field("name", &self.name)
            .field("value", &"<withheld>")
            .finish()
    }
}
