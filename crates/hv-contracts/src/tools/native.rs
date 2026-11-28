//! The native tools and their typed arguments (PRD RKT-TL-1; SPEC-TOOLS
//! section 3.1, decision D-T1; cross-check O8).
//!
//! Every argument struct refuses unknown fields. [`ToolArguments::decode`]
//! checks the model's argument text against the tool's schema
//! ([`super::schema::native_schema`]) and only then decodes it into the
//! struct, so the schema the model sees and the decoder share one source.
//! A refusal names the offending member as a JSON pointer. Every bound is a
//! [`NativeBounds`] parameter, never a literal (PRD section 10.1).

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::model::wire_enum;
use crate::tools::footprint::patch_paths;
use crate::tools::schema::native_schema;

wire_enum! {
    /// The native tools, in the fixed order of the engine's pack: the
    /// prefix order the prompt cache depends on (PRD RKT-CE-5). The wire
    /// spellings are the model-facing tool names. The list is the proposed
    /// contract value `tools.native`: SPEC-TOOLS section 3.3's nineteen
    /// names plus `context_edit` and `memory_write` (cross-check O8).
    pub enum NativeTool {
        /// Read a file.
        Read = "read",
        /// List a directory.
        Ls = "ls",
        /// Match paths by a glob pattern.
        Glob = "glob",
        /// Search file contents.
        Grep = "grep",
        /// Replace text in a file.
        Edit = "edit",
        /// Write a whole file.
        Write = "write",
        /// Apply a unified diff.
        ApplyPatch = "apply_patch",
        /// Run a shell command.
        Shell = "shell",
        /// Read new output of a background shell session.
        ShellPoll = "shell_poll",
        /// Send input to a background shell session.
        ShellInput = "shell_input",
        /// Stop a background shell session.
        ShellStop = "shell_stop",
        /// Fetch a web page.
        WebFetch = "web_fetch",
        /// Ask the person a question.
        AskUser = "ask_user",
        /// Replace the thread's todo list.
        Todo = "todo",
        /// Propose an edit of the model context (SPEC-CONTEXT section 3.6).
        ContextEdit = "context_edit",
        /// Propose a memory note (SPEC-CONTEXT section 6.3).
        MemoryWrite = "memory_write",
        /// Start a child agent.
        SpawnAgent = "spawn_agent",
        /// Send a child agent a message.
        SendMessage = "send_message",
        /// Wait for a child agent.
        WaitAgent = "wait_agent",
        /// Interrupt a child agent.
        InterruptAgent = "interrupt_agent",
        /// List this thread's child agents.
        ListAgents = "list_agents",
    }
}

impl NativeTool {
    /// Whether the engine serves the tool itself, with no Work attempt and
    /// no capability invocation (SPEC-TOOLS section 3.3). Its descriptor
    /// names the capability [`super::descriptors::ENGINE_INTERNAL`].
    pub fn is_engine_internal(self) -> bool {
        matches!(
            self,
            NativeTool::AskUser
                | NativeTool::Todo
                | NativeTool::ContextEdit
                | NativeTool::MemoryWrite
                | NativeTool::SpawnAgent
                | NativeTool::SendMessage
                | NativeTool::WaitAgent
                | NativeTool::InterruptAgent
                | NativeTool::ListAgents
        )
    }

    /// Where the tool stands under the no-asking default ([`DefaultAsking`]).
    /// Exhaustive, with no catch-all arm: a new native tool is placed here
    /// before it builds.
    pub const fn default_asking(self) -> DefaultAsking {
        match self {
            NativeTool::Read
            | NativeTool::Ls
            | NativeTool::Glob
            | NativeTool::Grep
            | NativeTool::Edit
            | NativeTool::Write
            | NativeTool::ApplyPatch
            | NativeTool::ListAgents => DefaultAsking::Unasked,
            NativeTool::Shell
            | NativeTool::ShellPoll
            | NativeTool::ShellInput
            | NativeTool::ShellStop
            | NativeTool::WebFetch
            | NativeTool::SpawnAgent
            | NativeTool::SendMessage
            | NativeTool::WaitAgent
            | NativeTool::InterruptAgent => DefaultAsking::Asked,
            NativeTool::AskUser
            | NativeTool::Todo
            | NativeTool::ContextEdit
            | NativeTool::MemoryWrite => DefaultAsking::EngineServed,
        }
    }
}

/// Where a native tool stands under the no-asking default (rocket-review's
/// class C, record c7, and its pre-read of 26 November 2026; the
/// coordinator's notes 5.1 / 8.6 of 24 November). Every native tool has
/// exactly one place, by its own name ([`NativeTool::default_asking`]); a
/// tool that is not native (an MCP or plugin tool, the code-mode host) has
/// none, and is asked.
///
/// This is the list only. Nothing reads it to run a call yet: the rule that
/// does comes with the build that turns the default on, and it decides on
/// the resolved call, the tool on this list and its reach contained (a
/// footprint that names a program starts a process, whatever the tool).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DefaultAsking {
    /// Runs with no question when the person has the default on: reading,
    /// listing and searching files, writing and editing them (a patch may
    /// delete or move files), and listing the thread's own child agents.
    /// Every path a call names stays under the credential floor and the
    /// workspace bound.
    Unasked,
    /// Asked as ever: a tool that starts a process, drives one, reaches the
    /// network, starts a run or acts on another agent, and `wait_agent`,
    /// which is kept asked on the safe side.
    Asked,
    /// Served by the engine itself ([`NativeTool::is_engine_internal`]),
    /// and never put to a question. None of the four is offered to a model
    /// in this build: the session's pack is hv-node-runtime's
    /// `SERVED_TOOLS`. What stands in place of the question, tool by tool:
    /// `ask_user` is itself a question to the person; `todo` replaces the
    /// thread's own list and reaches nothing outside the thread;
    /// `context_edit` is a proposal (SPEC-CONTEXT section 3.6); a
    /// `memory_write` note outlives the session, and who confirms it is not
    /// settled: that is a class of its own before the tool is served.
    EngineServed,
}

/// The bounds the decoder enforces and the schema states. Parameters, never
/// literals: the composition root fills them from the settings it proposes
/// as `tools.args.<field>` (SPEC-TOOLS section 11.1), and the node fills
/// them from the same settings. Lengths are UTF-8 bytes; the schema states
/// the same number as `maxLength`, so the decoder is never looser than the
/// schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeBounds {
    /// The whole argument text.
    pub max_argument_bytes: u64,
    /// A path, a working directory or a URL.
    pub max_path_bytes: u64,
    /// A glob or a search pattern.
    pub max_pattern_bytes: u64,
    /// File content, an edit's old and new text, a patch, a child's task, a
    /// message to a child, a replacement and a memory note.
    pub max_content_bytes: u64,
    /// A shell command or shell input.
    pub max_command_bytes: u64,
    /// Every other string: a question, an option, a todo entry, an
    /// identifier, a description.
    pub max_text_bytes: u64,
    /// The entries of one todo list.
    pub max_todo_items: u32,
    /// The options of one question.
    pub max_options: u32,
    /// Any other list: a memory note's evidence.
    pub max_list_items: u32,
}

/// Why argument text was refused. `field` is the JSON pointer of the
/// offending member (RFC 6901); the empty pointer is the whole text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ArgumentError {
    /// The text is not JSON.
    #[error("the arguments are not JSON")]
    NotJson,
    /// A member the tool does not have.
    #[error("unknown field {field}")]
    UnknownField {
        /// The member.
        field: String,
    },
    /// A member given twice.
    #[error("duplicate field {field}")]
    Duplicate {
        /// The member.
        field: String,
    },
    /// A required member is absent.
    #[error("missing field {field}")]
    Missing {
        /// The member.
        field: String,
    },
    /// A member of the wrong JSON type, or a required member given as null.
    #[error("{} has the wrong type", shown(.field))]
    WrongType {
        /// The member.
        field: String,
    },
    /// A word outside the member's word list.
    #[error("{field} is not one of its words")]
    NotOneOf {
        /// The member.
        field: String,
    },
    /// A number above its maximum, or a list longer than its bound.
    #[error("{field} is over {max}")]
    OutOfRange {
        /// The member.
        field: String,
        /// The bound.
        max: u64,
    },
    /// A member that must not be empty is empty.
    #[error("{field} is empty")]
    Empty {
        /// The member.
        field: String,
    },
    /// A string or the whole text is longer than its bound.
    #[error("{} is longer than {} bytes", shown(.field), .max_bytes)]
    TooLong {
        /// The member.
        field: String,
        /// The bound.
        max_bytes: u64,
    },
    /// A member whose content the tool cannot use: a patch with no file
    /// header.
    #[error("{field} is malformed")]
    Malformed {
        /// The member.
        field: String,
    },
}

/// A pointer for a person: the empty pointer is the whole argument text.
fn shown(field: &str) -> &str {
    if field.is_empty() {
        "the argument text"
    } else {
        field
    }
}

/// `read`: a file, from a line, for a number of lines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    /// The file.
    pub path: String,
    /// The first line to read, counting from 1.
    pub offset: Option<u64>,
    /// How many lines to read.
    pub limit: Option<u64>,
}

/// `ls`: a directory, to a depth.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LsArgs {
    /// The directory.
    pub path: String,
    /// How deep to list.
    pub depth: Option<u32>,
}

/// `glob`: the paths a pattern matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobArgs {
    /// The glob pattern.
    pub pattern: String,
    /// The directory the pattern is relative to; the working directory
    /// when absent.
    pub path: Option<String>,
}

/// `grep`: the lines a pattern matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrepArgs {
    /// The search pattern.
    pub pattern: String,
    /// The file or directory to search; the working directory when absent.
    pub path: Option<String>,
    /// A glob that limits which files are searched.
    pub glob: Option<String>,
    /// Whether case is ignored.
    pub case_insensitive: Option<bool>,
    /// Context lines before and after each match.
    pub context: Option<u32>,
    /// The most matches to return.
    pub max_matches: Option<u32>,
}

/// `edit`: replace `old` with `new` in a file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditArgs {
    /// The file.
    pub path: String,
    /// The text to replace; never empty.
    pub old: String,
    /// The replacement; may be empty.
    pub new: String,
    /// Whether every match is replaced; one match is required otherwise.
    pub replace_all: Option<bool>,
}

/// `write`: a whole file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteArgs {
    /// The file.
    pub path: String,
    /// The file's new content; may be empty.
    pub content: String,
}

/// `apply_patch`: a unified diff.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyPatchArgs {
    /// The diff. Its file headers name the paths it touches.
    pub patch: String,
}

/// `shell`: one command line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellArgs {
    /// The command line: the exact script, UTF-8 text by contract (the
    /// model writes it as a JSON string; `crate::tools::effect` says why a
    /// script that is not UTF-8 never reaches an effect).
    pub command: String,
    /// The working directory; the thread's when absent.
    pub cwd: Option<String>,
    /// How long the command may run, in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Whether the command runs as a background session.
    pub background: Option<bool>,
    /// What the command is for, for a person.
    pub description: Option<String>,
}

/// `shell_poll`: new output of a background session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellPollArgs {
    /// The session.
    pub session: String,
    /// How long to wait for output, in milliseconds.
    pub wait_ms: Option<u64>,
}

/// `shell_input`: input for a background session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellInputArgs {
    /// The session.
    pub session: String,
    /// The input.
    pub input: String,
}

/// `shell_stop`: stop a background session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShellStopArgs {
    /// The session.
    pub session: String,
}

/// `web_fetch`: one URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebFetchArgs {
    /// The URL.
    pub url: String,
    /// The most bytes of the body to return.
    pub max_bytes: Option<u64>,
    /// What to look for in the page.
    pub prompt: Option<String>,
}

/// `ask_user`: one question for the person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskUserArgs {
    /// The question.
    pub question: String,
    /// The offered answers.
    pub options: Option<Vec<String>>,
    /// Whether free text is accepted besides the options.
    pub free_text: Option<bool>,
}

/// `todo`: the thread's whole todo list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TodoArgs {
    /// The entries, in order.
    pub items: Vec<TodoItem>,
}

/// One todo entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TodoItem {
    /// The entry's id.
    pub id: String,
    /// What is to be done.
    pub text: String,
    /// Where it is.
    pub state: TodoState,
}

wire_enum! {
    /// Where a todo entry is.
    pub enum TodoState {
        /// Not started.
        Pending = "pending",
        /// Being worked on.
        InProgress = "in_progress",
        /// Finished.
        Done = "done",
    }
}

/// `context_edit`: an agent's proposed edit of one context item, applied
/// only after a person approves it (SPEC-CONTEXT section 3.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextEditArgs {
    /// The item to edit.
    pub target: String,
    /// The edit.
    pub op: ContextEditOp,
    /// The replacement text, for `replace`.
    pub replacement: Option<String>,
}

wire_enum! {
    /// A context edit (the words of the `context_edit` item's `op` in the
    /// `rocket.app/1` protocol).
    pub enum ContextEditOp {
        /// Leave the item out of model context.
        Omit = "omit",
        /// Put a replacement in its place.
        Replace = "replace",
        /// Keep it in context through compaction.
        Pin = "pin",
        /// Undo an earlier edit.
        Restore = "restore",
    }
}

/// `memory_write`: a proposed memory note, committed only after a person
/// approves it (SPEC-CONTEXT section 6.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryWriteArgs {
    /// The store the note belongs to.
    pub scope: MemoryScope,
    /// What kind of note it is.
    pub kind: MemoryKind,
    /// The note's path under the scope's root.
    pub path: String,
    /// The note.
    pub content: String,
    /// The items the note rests on.
    pub evidence: Vec<String>,
    /// How long the note holds, in the model's words.
    pub validity: Option<String>,
    /// The revision the note replaces; absent creates a new note.
    pub base_revision: Option<u64>,
}

wire_enum! {
    /// Which memory store a note belongs to (SPEC-CONTEXT section 3.4).
    pub enum MemoryScope {
        /// The person's own notes.
        User = "user",
        /// The repository's notes.
        Project = "project",
        /// One lane's notes.
        Lane = "lane",
    }
}

wire_enum! {
    /// What kind of note a memory note is (SPEC-CONTEXT section 3.4).
    pub enum MemoryKind {
        /// About the person.
        User = "user",
        /// A correction or a preference.
        Feedback = "feedback",
        /// About the project.
        Project = "project",
        /// A pointer to a source.
        Reference = "reference",
        /// The store's index.
        Index = "index",
    }
}

/// `spawn_agent`: start a child agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnAgentArgs {
    /// The child's role (contract value `roles`).
    pub role: String,
    /// The child's task.
    pub task: String,
    /// The model asked for.
    pub model: Option<String>,
    /// The engine asked for.
    pub engine: Option<String>,
    /// The effort asked for.
    pub effort: Option<String>,
    /// The child's token budget.
    pub budget_tokens: Option<u64>,
    /// The child's isolation.
    pub isolation: Option<String>,
    /// The consequence class of the child's work.
    pub consequence: Option<String>,
    /// The task family, for worker ratings.
    pub task_class: Option<String>,
}

/// `send_message`: a message to a child agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendMessageArgs {
    /// The child.
    pub agent: String,
    /// The message.
    pub text: String,
}

/// `wait_agent`: wait for a child agent, up to a bound.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaitAgentArgs {
    /// The child.
    pub agent: String,
    /// How long to wait, in milliseconds.
    pub bound_ms: u64,
}

/// `interrupt_agent`: interrupt a child agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterruptAgentArgs {
    /// The child.
    pub agent: String,
}

/// `list_agents`: this thread's child agents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListAgentsArgs {
    /// Whether finished children are listed too.
    pub include_finished: Option<bool>,
}

/// The typed arguments of one native tool call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolArguments {
    /// `read`.
    Read(ReadArgs),
    /// `ls`.
    Ls(LsArgs),
    /// `glob`.
    Glob(GlobArgs),
    /// `grep`.
    Grep(GrepArgs),
    /// `edit`.
    Edit(EditArgs),
    /// `write`.
    Write(WriteArgs),
    /// `apply_patch`.
    ApplyPatch(ApplyPatchArgs),
    /// `shell`.
    Shell(ShellArgs),
    /// `shell_poll`.
    ShellPoll(ShellPollArgs),
    /// `shell_input`.
    ShellInput(ShellInputArgs),
    /// `shell_stop`.
    ShellStop(ShellStopArgs),
    /// `web_fetch`.
    WebFetch(WebFetchArgs),
    /// `ask_user`.
    AskUser(AskUserArgs),
    /// `todo`.
    Todo(TodoArgs),
    /// `context_edit`.
    ContextEdit(ContextEditArgs),
    /// `memory_write`.
    MemoryWrite(MemoryWriteArgs),
    /// `spawn_agent`.
    SpawnAgent(SpawnAgentArgs),
    /// `send_message`.
    SendMessage(SendMessageArgs),
    /// `wait_agent`.
    WaitAgent(WaitAgentArgs),
    /// `interrupt_agent`.
    InterruptAgent(InterruptAgentArgs),
    /// `list_agents`.
    ListAgents(ListAgentsArgs),
}

impl ToolArguments {
    /// Decode the model's argument text for `tool`: the whole text within
    /// its bound, then the tool's schema, then the typed struct. Never
    /// through `serde_json::Value`. A patch must name at least one file in
    /// a header.
    pub fn decode(
        tool: NativeTool,
        arguments: &str,
        bounds: &NativeBounds,
    ) -> Result<ToolArguments, ArgumentError> {
        let length = u64::try_from(arguments.len()).unwrap_or(u64::MAX);
        if length > bounds.max_argument_bytes {
            return Err(ArgumentError::TooLong {
                field: String::new(),
                max_bytes: bounds.max_argument_bytes,
            });
        }
        native_schema(tool, bounds).check(arguments)?;
        let decoded = match tool {
            NativeTool::Read => serde_json::from_str(arguments).map(ToolArguments::Read),
            NativeTool::Ls => serde_json::from_str(arguments).map(ToolArguments::Ls),
            NativeTool::Glob => serde_json::from_str(arguments).map(ToolArguments::Glob),
            NativeTool::Grep => serde_json::from_str(arguments).map(ToolArguments::Grep),
            NativeTool::Edit => serde_json::from_str(arguments).map(ToolArguments::Edit),
            NativeTool::Write => serde_json::from_str(arguments).map(ToolArguments::Write),
            NativeTool::ApplyPatch => {
                serde_json::from_str(arguments).map(ToolArguments::ApplyPatch)
            }
            NativeTool::Shell => serde_json::from_str(arguments).map(ToolArguments::Shell),
            NativeTool::ShellPoll => serde_json::from_str(arguments).map(ToolArguments::ShellPoll),
            NativeTool::ShellInput => {
                serde_json::from_str(arguments).map(ToolArguments::ShellInput)
            }
            NativeTool::ShellStop => serde_json::from_str(arguments).map(ToolArguments::ShellStop),
            NativeTool::WebFetch => serde_json::from_str(arguments).map(ToolArguments::WebFetch),
            NativeTool::AskUser => serde_json::from_str(arguments).map(ToolArguments::AskUser),
            NativeTool::Todo => serde_json::from_str(arguments).map(ToolArguments::Todo),
            NativeTool::ContextEdit => {
                serde_json::from_str(arguments).map(ToolArguments::ContextEdit)
            }
            NativeTool::MemoryWrite => {
                serde_json::from_str(arguments).map(ToolArguments::MemoryWrite)
            }
            NativeTool::SpawnAgent => {
                serde_json::from_str(arguments).map(ToolArguments::SpawnAgent)
            }
            NativeTool::SendMessage => {
                serde_json::from_str(arguments).map(ToolArguments::SendMessage)
            }
            NativeTool::WaitAgent => serde_json::from_str(arguments).map(ToolArguments::WaitAgent),
            NativeTool::InterruptAgent => {
                serde_json::from_str(arguments).map(ToolArguments::InterruptAgent)
            }
            NativeTool::ListAgents => {
                serde_json::from_str(arguments).map(ToolArguments::ListAgents)
            }
        }
        .map_err(|_| ArgumentError::WrongType {
            field: String::new(),
        })?;
        if let ToolArguments::ApplyPatch(args) = &decoded
            && patch_paths(&args.patch).is_empty()
        {
            return Err(ArgumentError::Malformed {
                field: "/patch".to_owned(),
            });
        }
        Ok(decoded)
    }

    /// The tool these arguments are for.
    pub fn tool(&self) -> NativeTool {
        match self {
            ToolArguments::Read(_) => NativeTool::Read,
            ToolArguments::Ls(_) => NativeTool::Ls,
            ToolArguments::Glob(_) => NativeTool::Glob,
            ToolArguments::Grep(_) => NativeTool::Grep,
            ToolArguments::Edit(_) => NativeTool::Edit,
            ToolArguments::Write(_) => NativeTool::Write,
            ToolArguments::ApplyPatch(_) => NativeTool::ApplyPatch,
            ToolArguments::Shell(_) => NativeTool::Shell,
            ToolArguments::ShellPoll(_) => NativeTool::ShellPoll,
            ToolArguments::ShellInput(_) => NativeTool::ShellInput,
            ToolArguments::ShellStop(_) => NativeTool::ShellStop,
            ToolArguments::WebFetch(_) => NativeTool::WebFetch,
            ToolArguments::AskUser(_) => NativeTool::AskUser,
            ToolArguments::Todo(_) => NativeTool::Todo,
            ToolArguments::ContextEdit(_) => NativeTool::ContextEdit,
            ToolArguments::MemoryWrite(_) => NativeTool::MemoryWrite,
            ToolArguments::SpawnAgent(_) => NativeTool::SpawnAgent,
            ToolArguments::SendMessage(_) => NativeTool::SendMessage,
            ToolArguments::WaitAgent(_) => NativeTool::WaitAgent,
            ToolArguments::InterruptAgent(_) => NativeTool::InterruptAgent,
            ToolArguments::ListAgents(_) => NativeTool::ListAgents,
        }
    }

    /// The canonical form the digest covers: the compact JSON of the typed
    /// arguments, members in declaration order, absent options as `null`.
    pub fn canonical_json(&self) -> String {
        let encoded = match self {
            ToolArguments::Read(args) => serde_json::to_string(args),
            ToolArguments::Ls(args) => serde_json::to_string(args),
            ToolArguments::Glob(args) => serde_json::to_string(args),
            ToolArguments::Grep(args) => serde_json::to_string(args),
            ToolArguments::Edit(args) => serde_json::to_string(args),
            ToolArguments::Write(args) => serde_json::to_string(args),
            ToolArguments::ApplyPatch(args) => serde_json::to_string(args),
            ToolArguments::Shell(args) => serde_json::to_string(args),
            ToolArguments::ShellPoll(args) => serde_json::to_string(args),
            ToolArguments::ShellInput(args) => serde_json::to_string(args),
            ToolArguments::ShellStop(args) => serde_json::to_string(args),
            ToolArguments::WebFetch(args) => serde_json::to_string(args),
            ToolArguments::AskUser(args) => serde_json::to_string(args),
            ToolArguments::Todo(args) => serde_json::to_string(args),
            ToolArguments::ContextEdit(args) => serde_json::to_string(args),
            ToolArguments::MemoryWrite(args) => serde_json::to_string(args),
            ToolArguments::SpawnAgent(args) => serde_json::to_string(args),
            ToolArguments::SendMessage(args) => serde_json::to_string(args),
            ToolArguments::WaitAgent(args) => serde_json::to_string(args),
            ToolArguments::InterruptAgent(args) => serde_json::to_string(args),
            ToolArguments::ListAgents(args) => serde_json::to_string(args),
        };
        encoded.expect("typed arguments serialize")
    }

    /// The canonical arguments digest, `sha256:<hex>` over
    /// [`ToolArguments::canonical_json`]: the digest the engine admits and
    /// the executor recomputes (SPEC-TOOLS decision D-T5). It does not
    /// depend on the member order or the spacing of the model's text. Both
    /// sides compute it one way, through
    /// [`crate::ports::work::AttemptPayload::arguments_digest`], which is
    /// this digest for every native payload. The second canonical digest is
    /// [`crate::tools::effect::ResolvedEffect::effect_digest`]: the same
    /// encoding over the payload together with its working directory,
    /// execution context, references and footprint.
    pub fn digest(&self) -> String {
        text_digest(&self.canonical_json())
    }
}

/// `sha256:<hex>` over `text`: the digest of raw argument text (an MCP or an
/// opaque call) and of canonical typed arguments.
pub fn text_digest(text: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(text.as_bytes())))
}
