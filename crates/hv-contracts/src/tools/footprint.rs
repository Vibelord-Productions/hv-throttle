//! What one call touches (SPEC-TOOLS section 4.1): the request footprint
//! policy judges and the executor must stay inside.
//!
//! [`RequestFootprint::of`] derives it from typed native arguments. The
//! shell's footprint is the command parser's (`hv-policy`, with the
//! program lists of the policy snapshot), so here a shell call reads as
//! opaque until the parser replaces it. Paths are kept as given; policy
//! resolves them against the working directory and the workspace root.

use serde::{Deserialize, Serialize};

use crate::tools::native::ToolArguments;

/// The working directory, as a relative path: the base of a listing or a
/// search that names no path.
const CURRENT: &str = ".";
/// The empty side of a diff that creates or deletes a file.
const DEV_NULL: &str = "/dev/null";

/// What one call touches, as the engine derived it from the typed arguments
/// (native) or from a conservative default (unknown and MCP tools).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestFootprint {
    /// Paths read, as given (not canonicalised; policy canonicalises them
    /// against the workspace root).
    pub reads: Vec<String>,
    /// Paths written, created, deleted or renamed.
    pub writes: Vec<String>,
    /// Hosts reached.
    pub network: Vec<String>,
    /// Programs the call runs (shell: every simple command's first word).
    pub programs: Vec<String>,
    /// The call runs with elevated privileges.
    pub sudo: bool,
    /// The call pipes a download into a shell.
    pub pipe_download_to_shell: bool,
    /// The call touches a live stream (a PTY session).
    pub stream: bool,
    /// Part of the input could not be accounted for (a shell construct the
    /// parser does not read, a URL with no host, an unknown tool).
    pub opaque: bool,
}

impl RequestFootprint {
    /// The footprint of a call nothing can be derived for: opaque.
    pub fn unknown() -> RequestFootprint {
        RequestFootprint {
            opaque: true,
            ..RequestFootprint::default()
        }
    }

    /// The footprint of typed native arguments. A shell call is opaque here;
    /// the command parser replaces it.
    pub fn of(arguments: &ToolArguments) -> RequestFootprint {
        match arguments {
            ToolArguments::Read(args) => reading(vec![args.path.clone()]),
            ToolArguments::Ls(args) => reading(vec![args.path.clone()]),
            ToolArguments::Glob(args) => reading(glob_reads(&args.pattern, args.path.as_deref())),
            ToolArguments::Grep(args) => reading(vec![
                args.path.clone().unwrap_or_else(|| CURRENT.to_owned()),
            ]),
            ToolArguments::Edit(args) => RequestFootprint {
                reads: vec![args.path.clone()],
                writes: vec![args.path.clone()],
                ..RequestFootprint::default()
            },
            ToolArguments::Write(args) => RequestFootprint {
                writes: vec![args.path.clone()],
                ..RequestFootprint::default()
            },
            ToolArguments::ApplyPatch(args) => {
                let paths = patch_paths(&args.patch);
                RequestFootprint {
                    reads: paths.clone(),
                    writes: paths,
                    ..RequestFootprint::default()
                }
            }
            ToolArguments::Shell(_) => RequestFootprint::unknown(),
            ToolArguments::ShellPoll(_)
            | ToolArguments::ShellInput(_)
            | ToolArguments::ShellStop(_) => RequestFootprint {
                stream: true,
                ..RequestFootprint::default()
            },
            ToolArguments::WebFetch(args) => match url_host(&args.url) {
                Some(host) => RequestFootprint {
                    network: vec![host],
                    ..RequestFootprint::default()
                },
                None => RequestFootprint::unknown(),
            },
            ToolArguments::AskUser(_)
            | ToolArguments::Todo(_)
            | ToolArguments::ContextEdit(_)
            | ToolArguments::MemoryWrite(_)
            | ToolArguments::SpawnAgent(_)
            | ToolArguments::SendMessage(_)
            | ToolArguments::WaitAgent(_)
            | ToolArguments::InterruptAgent(_)
            | ToolArguments::ListAgents(_) => RequestFootprint::default(),
        }
    }
}

fn reading(reads: Vec<String>) -> RequestFootprint {
    RequestFootprint {
        reads,
        ..RequestFootprint::default()
    }
}

/// The directories a glob reads: its base, and the literal directory the
/// pattern starts with when it names one.
fn glob_reads(pattern: &str, path: Option<&str>) -> Vec<String> {
    let base = path.unwrap_or(CURRENT);
    let mut reads = vec![base.to_owned()];
    let prefix = literal_directory(pattern);
    if !prefix.is_empty() {
        let joined = if prefix.starts_with('/') || base == CURRENT {
            prefix.to_owned()
        } else {
            format!("{base}/{prefix}")
        };
        if joined != base {
            reads.push(joined);
        }
    }
    reads
}

/// The directory part of `pattern` before its first wildcard.
fn literal_directory(pattern: &str) -> &str {
    let wild = pattern.find(['*', '?', '[', '{']).unwrap_or(pattern.len());
    match pattern[..wild].rfind('/') {
        Some(0) => "/",
        Some(slash) => &pattern[..slash],
        None => "",
    }
}

/// The paths a unified diff names in its file headers, in order and once
/// each: the `---` and `+++` pair, `rename from` and `rename to`, and
/// `diff --git`. The side prefix `a/` or `b/` is removed and `/dev/null`
/// is left out. A `---` line counts as a header only when a `+++` line follows
/// it, so a removed line that starts with `--` is not read as a path.
pub fn patch_paths(patch: &str) -> Vec<String> {
    let lines: Vec<&str> = patch.lines().collect();
    let mut paths: Vec<String> = Vec::new();
    let mut add = |path: &str| {
        if !path.is_empty() && path != DEV_NULL && paths.iter().all(|known| known.as_str() != path)
        {
            paths.push(path.to_owned());
        }
    };
    for (index, line) in lines.iter().enumerate() {
        if let Some(old) = line.strip_prefix("--- ")
            && let Some(new) = lines
                .get(index + 1)
                .and_then(|next| next.strip_prefix("+++ "))
        {
            add(header_path(old));
            add(header_path(new));
        } else if let Some(path) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
        {
            add(path.trim_end());
        } else if let Some(sides) = line.strip_prefix("diff --git ") {
            for side in sides.split_whitespace() {
                add(strip_side(side));
            }
        }
    }
    paths
}

/// The path of a `---` or `+++` header: up to a tab (a timestamp follows
/// it), without its side prefix.
fn header_path(rest: &str) -> &str {
    let name = rest.split('\t').next().unwrap_or(rest).trim_end();
    strip_side(name)
}

fn strip_side(path: &str) -> &str {
    path.strip_prefix("a/")
        .or_else(|| path.strip_prefix("b/"))
        .unwrap_or(path)
}

/// The lowercase host of `url`, without user information, port or IPv6
/// brackets; `None` when the URL has no `://` or no host. The scheme is not
/// judged here.
pub fn url_host(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split_once(']')?.0,
        None => host_port.split(':').next().unwrap_or(host_port),
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}
