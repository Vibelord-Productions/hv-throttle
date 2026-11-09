//! SPEC-TOOLS section 4.1: the request footprint each native call derives
//! from its typed arguments, the file headers of a patch and the host of a
//! URL.

mod native_fixture;

use hv_contracts::tools::footprint::{RequestFootprint, patch_paths, url_host};
use hv_contracts::tools::native::{NativeTool, ToolArguments};
use native_fixture::{bounds, example};

fn footprint(tool: NativeTool, text: &str) -> RequestFootprint {
    RequestFootprint::of(&ToolArguments::decode(tool, text, &bounds()).unwrap())
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn reads_writes_streams_and_hosts_come_from_the_arguments() {
    assert_eq!(
        footprint(NativeTool::Read, example(NativeTool::Read)).reads,
        strings(&["src/main.rs"])
    );
    let edit = footprint(NativeTool::Edit, example(NativeTool::Edit));
    assert_eq!(edit.reads, strings(&["src/main.rs"]));
    assert_eq!(edit.writes, strings(&["src/main.rs"]));
    let write = footprint(NativeTool::Write, example(NativeTool::Write));
    assert!(write.reads.is_empty());
    assert_eq!(write.writes, strings(&["notes.txt"]));
    for tool in [
        NativeTool::ShellPoll,
        NativeTool::ShellInput,
        NativeTool::ShellStop,
    ] {
        let live = footprint(tool, example(tool));
        assert!(live.stream && !live.opaque, "{tool}");
    }
    let fetch = footprint(NativeTool::WebFetch, example(NativeTool::WebFetch));
    assert_eq!(fetch.network, strings(&["example.com"]));
    for tool in [
        NativeTool::AskUser,
        NativeTool::Todo,
        NativeTool::ContextEdit,
        NativeTool::MemoryWrite,
        NativeTool::SpawnAgent,
        NativeTool::ListAgents,
    ] {
        assert_eq!(
            footprint(tool, example(tool)),
            RequestFootprint::default(),
            "{tool}"
        );
    }
}

#[test]
fn a_shell_call_is_opaque_until_the_command_parser_reads_it() {
    let shell = footprint(NativeTool::Shell, example(NativeTool::Shell));
    assert_eq!(shell, RequestFootprint::unknown());
    assert!(shell.opaque);
}

#[test]
fn a_search_without_a_path_reads_the_working_directory() {
    assert_eq!(
        footprint(NativeTool::Grep, r#"{"pattern":"todo"}"#).reads,
        strings(&["."])
    );
    assert_eq!(
        footprint(NativeTool::Glob, r#"{"pattern":"*.rs"}"#).reads,
        strings(&["."])
    );
    assert_eq!(
        footprint(NativeTool::Glob, r#"{"pattern":"../secrets/*.pem"}"#).reads,
        strings(&[".", "../secrets"])
    );
    assert_eq!(
        footprint(NativeTool::Glob, example(NativeTool::Glob)).reads,
        strings(&["crates", "crates/src"])
    );
    assert_eq!(
        footprint(NativeTool::Glob, r#"{"pattern":"/etc/ssh/*","path":"src"}"#).reads,
        strings(&["src", "/etc/ssh"])
    );
}

#[test]
fn a_patch_names_the_paths_of_its_headers() {
    let patch = "diff --git a/src/old.rs b/src/new.rs\n\
                 similarity index 90%\n\
                 rename from src/old.rs\n\
                 rename to src/new.rs\n\
                 --- a/src/old.rs\t2026-11-08 12:00:00\n\
                 +++ b/src/new.rs\n\
                 @@ -1,2 +1,2 @@\n\
                 --- a removed SQL comment\n\
                 -fn old() {}\n\
                 +fn new() {}\n\
                 diff --git a/notes.txt b/notes.txt\n\
                 new file mode 100644\n\
                 --- /dev/null\n\
                 +++ b/notes.txt\n";
    assert_eq!(
        patch_paths(patch),
        strings(&["src/old.rs", "src/new.rs", "notes.txt"])
    );
    // Sabotage leg: a removed line that starts with `--` is not a header,
    // because no `+++` line follows it.
    assert!(
        !patch_paths(patch).iter().any(|path| path.contains("SQL")),
        "a body line read as a path"
    );
    assert!(patch_paths("@@ -1 +1 @@\n-a\n+b\n").is_empty());
}

#[test]
fn a_url_host_is_lowercase_without_user_port_or_brackets() {
    for (url, host) in [
        ("https://Example.COM/a?b#c", Some("example.com")),
        (
            "http://user:secret@internal.host:8443/x",
            Some("internal.host"),
        ),
        ("http://[::1]:8182/", Some("::1")),
        ("http://127.0.0.1", Some("127.0.0.1")),
        ("ftp://files.example.org", Some("files.example.org")),
        ("example.com/path", None),
        ("http:///path", None),
    ] {
        assert_eq!(url_host(url).as_deref(), host, "{url}");
    }
    let unreadable = footprint(NativeTool::WebFetch, r#"{"url":"not a url"}"#);
    assert!(unreadable.opaque);
    assert!(unreadable.network.is_empty());
}
