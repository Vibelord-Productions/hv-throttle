//! Fixture values for the native tool tests (SPEC-TOOLS section 10.2).
//!
//! Every bound and every text here is a fixture, not a default: the
//! composition root reads the real values from the settings SPEC-TOOLS
//! section 11.1 proposes (`tools.args.*`, `tools.output.*`,
//! `tools.native.texts`). The bounds differ from each other, so a member
//! held to the wrong bound is caught. The pack name `core` and the model
//! name `fable` are illustrative fixture values (PRD section 10.1, class 5).
#![allow(dead_code)]

use hv_contracts::model::WireEnum;
use hv_contracts::tools::descriptors::{DescriptorBounds, NativeTexts, ToolText};
use hv_contracts::tools::native::{NativeBounds, NativeTool};

/// The pack the fixture descriptors belong to.
pub const PACK: &str = "core";

/// The decoder's bounds: fixtures for the proposed `tools.args.*` keys.
pub fn bounds() -> NativeBounds {
    NativeBounds {
        max_argument_bytes: 4096,
        max_path_bytes: 64,
        max_pattern_bytes: 48,
        max_content_bytes: 512,
        max_command_bytes: 256,
        max_text_bytes: 80,
        max_todo_items: 3,
        max_options: 4,
        max_list_items: 2,
    }
}

/// The descriptors' output bounds: fixtures for `tools.output.*`.
pub fn output() -> DescriptorBounds {
    DescriptorBounds {
        output_max_bytes: 65_536,
        shell_output_max_bytes: 30_000,
    }
}

/// One text per native tool: fixtures for the proposed record
/// `tools.native.texts`.
pub fn texts() -> NativeTexts {
    NativeTexts {
        tools: NativeTool::ALL
            .iter()
            .map(|tool| ToolText {
                tool: *tool,
                description: format!("Fixture text for {tool}."),
                properties: Vec::new(),
            })
            .collect(),
    }
}

/// One valid argument text per native tool, in pack order.
pub fn examples() -> Vec<(NativeTool, &'static str)> {
    vec![
        (
            NativeTool::Read,
            r#"{"path":"src/main.rs","offset":1,"limit":40}"#,
        ),
        (NativeTool::Ls, r#"{"path":"src","depth":2}"#),
        (
            NativeTool::Glob,
            r#"{"pattern":"src/**/*.rs","path":"crates"}"#,
        ),
        (
            NativeTool::Grep,
            r#"{"pattern":"fn main","path":"src","glob":"*.rs","case_insensitive":false,"context":2,"max_matches":20}"#,
        ),
        (
            NativeTool::Edit,
            r#"{"path":"src/main.rs","old":"println","new":"eprintln","replace_all":false}"#,
        ),
        (
            NativeTool::Write,
            r#"{"path":"notes.txt","content":"hello\n"}"#,
        ),
        (
            NativeTool::ApplyPatch,
            r#"{"patch":"--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1 +1 @@\n-a\n+b\n"}"#,
        ),
        (
            NativeTool::Shell,
            r#"{"command":"cargo test","cwd":"crates/hv-engine","timeout_ms":600000,"background":false,"description":"Run the engine tests"}"#,
        ),
        (NativeTool::ShellPoll, r#"{"session":"sh-1","wait_ms":500}"#),
        (
            NativeTool::ShellInput,
            r#"{"session":"sh-1","input":"y\n"}"#,
        ),
        (NativeTool::ShellStop, r#"{"session":"sh-1"}"#),
        (
            NativeTool::WebFetch,
            r#"{"url":"https://example.com/docs","max_bytes":65536,"prompt":"the install steps"}"#,
        ),
        (
            NativeTool::AskUser,
            r#"{"question":"Which branch?","options":["main","dev"],"free_text":true}"#,
        ),
        (
            NativeTool::Todo,
            r#"{"items":[{"id":"1","text":"Write the tests","state":"in_progress"},{"id":"2","text":"Run the gate","state":"pending"}]}"#,
        ),
        (
            NativeTool::ContextEdit,
            r#"{"target":"i-12","op":"replace","replacement":"the build log, summarised"}"#,
        ),
        (
            NativeTool::MemoryWrite,
            r#"{"scope":"project","kind":"feedback","path":"testing.md","content":"Run tests through buildctl.","evidence":["i-4"],"validity":"until the policy changes","base_revision":3}"#,
        ),
        (
            NativeTool::SpawnAgent,
            r#"{"role":"review","task":"Review the diff","model":"fable","engine":"native","effort":"high","budget_tokens":20000,"isolation":"none","consequence":"low","task_class":"review"}"#,
        ),
        (
            NativeTool::SendMessage,
            r#"{"agent":"agent-1","text":"Also check the docs."}"#,
        ),
        (
            NativeTool::WaitAgent,
            r#"{"agent":"agent-1","bound_ms":30000}"#,
        ),
        (NativeTool::InterruptAgent, r#"{"agent":"agent-1"}"#),
        (NativeTool::ListAgents, r#"{"include_finished":true}"#),
    ]
}

/// The bound a string member is held to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Path,
    Pattern,
    Content,
    Command,
    Text,
}

impl Bound {
    /// The bound's value in `bounds`.
    pub fn of(self, bounds: &NativeBounds) -> u64 {
        match self {
            Bound::Path => bounds.max_path_bytes,
            Bound::Pattern => bounds.max_pattern_bytes,
            Bound::Content => bounds.max_content_bytes,
            Bound::Command => bounds.max_command_bytes,
            Bound::Text => bounds.max_text_bytes,
        }
    }
}

/// Every bounded string member of every native tool, as (tool, JSON
/// pointer, bound): the table SPEC-TOOLS section 3.1 and `NativeBounds`
/// imply, written out independently of the schema builder. An array item is
/// its first element (`/options/0`).
pub fn string_bounds() -> Vec<(NativeTool, &'static str, Bound)> {
    use Bound::{Command, Content, Path, Pattern, Text};
    vec![
        (NativeTool::Read, "/path", Path),
        (NativeTool::Ls, "/path", Path),
        (NativeTool::Glob, "/pattern", Pattern),
        (NativeTool::Glob, "/path", Path),
        (NativeTool::Grep, "/pattern", Pattern),
        (NativeTool::Grep, "/path", Path),
        (NativeTool::Grep, "/glob", Pattern),
        (NativeTool::Edit, "/path", Path),
        (NativeTool::Edit, "/old", Content),
        (NativeTool::Edit, "/new", Content),
        (NativeTool::Write, "/path", Path),
        (NativeTool::Write, "/content", Content),
        (NativeTool::ApplyPatch, "/patch", Content),
        (NativeTool::Shell, "/command", Command),
        (NativeTool::Shell, "/cwd", Path),
        (NativeTool::Shell, "/description", Text),
        (NativeTool::ShellPoll, "/session", Text),
        (NativeTool::ShellInput, "/session", Text),
        (NativeTool::ShellInput, "/input", Command),
        (NativeTool::ShellStop, "/session", Text),
        (NativeTool::WebFetch, "/url", Path),
        (NativeTool::WebFetch, "/prompt", Text),
        (NativeTool::AskUser, "/question", Text),
        (NativeTool::AskUser, "/options/0", Text),
        (NativeTool::Todo, "/items/0/id", Text),
        (NativeTool::Todo, "/items/0/text", Text),
        (NativeTool::ContextEdit, "/target", Text),
        (NativeTool::ContextEdit, "/replacement", Content),
        (NativeTool::MemoryWrite, "/path", Path),
        (NativeTool::MemoryWrite, "/content", Content),
        (NativeTool::MemoryWrite, "/evidence/0", Text),
        (NativeTool::MemoryWrite, "/validity", Text),
        (NativeTool::SpawnAgent, "/role", Text),
        (NativeTool::SpawnAgent, "/task", Content),
        (NativeTool::SpawnAgent, "/model", Text),
        (NativeTool::SpawnAgent, "/engine", Text),
        (NativeTool::SpawnAgent, "/effort", Text),
        (NativeTool::SpawnAgent, "/isolation", Text),
        (NativeTool::SpawnAgent, "/consequence", Text),
        (NativeTool::SpawnAgent, "/task_class", Text),
        (NativeTool::SendMessage, "/agent", Text),
        (NativeTool::SendMessage, "/text", Content),
        (NativeTool::WaitAgent, "/agent", Text),
        (NativeTool::InterruptAgent, "/agent", Text),
    ]
}

/// A string of exactly `len` bytes for the member at `pointer`. A patch
/// keeps a file header so it stays a patch.
pub fn filler(pointer: &str, len: usize) -> String {
    if pointer == "/patch" {
        let header = "--- a/x\n+++ b/x\n";
        format!("{header}{}", "a".repeat(len - header.len()))
    } else {
        "a".repeat(len)
    }
}

/// The example argument text of `tool`.
pub fn example(tool: NativeTool) -> &'static str {
    examples()
        .into_iter()
        .find(|(candidate, _)| *candidate == tool)
        .map(|(_, text)| text)
        .expect("every tool has an example")
}
