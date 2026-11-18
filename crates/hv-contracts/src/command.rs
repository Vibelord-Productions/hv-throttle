//! Typed command descriptors (A03). The table is generated from
//! `docs/brand/command-registry.json`; every `hyper` surface reads it.
//!
//! A handler port connects an ActionId to its owner. The `hyper` root parses
//! argv into an [`Invocation`] and dispatches it to the [`Handler`] that serves
//! the ActionId. A command without a registered handler is reported as planned
//! but unavailable in this build; nothing starts a service to find one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Write;

#[rustfmt::skip]
mod catalog;
pub use catalog::{COMMANDS, REGISTRY_VERSION};

pub mod output;
pub use output::{
    CLI_SCHEMA, CLI_VERSION, CliEnvelope, CliError, CliIdentity, CliOutputError, CliWarning,
    ConflictingOutputFlags, OutputMode,
};

/// One registered command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandDescriptor {
    /// Stable ActionId, for example `action.build`.
    pub id: &'static str,
    /// Literal command path after `hyper`, for example `["build", "recipe"]`.
    pub path: &'static [&'static str],
    /// Arguments in pattern order.
    pub args: &'static [Arg],
    /// The registry's usage pattern.
    pub cli: &'static str,
    pub label: &'static str,
    pub summary: &'static str,
    pub family: &'static str,
    /// Presenting product, for example `Rocket!` or `Reactor`.
    pub product: &'static str,
    /// Registry effect class, for example `Inspect` or `Managed execution`.
    pub effect: &'static str,
    /// Owning authority, for example `hv-control.work` or `local-user`.
    pub owner: &'static str,
}

/// One argument of a command pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arg {
    /// `<name>`, `"<name>"` (free text), `[<name>]`.
    Positional {
        name: &'static str,
        required: bool,
        text: bool,
    },
    /// `--flag <name>` or `[--flag <name>]`.
    Option {
        flag: &'static str,
        name: &'static str,
        required: bool,
        text: bool,
    },
    /// `--flag value` or `[--flag value]`: the pattern fixes the value.
    Fixed {
        flag: &'static str,
        value: &'static str,
        required: bool,
    },
    /// `--flag` or `[--flag]`.
    Flag { flag: &'static str, required: bool },
}

impl Arg {
    pub const fn positional(name: &'static str, required: bool, text: bool) -> Self {
        Arg::Positional {
            name,
            required,
            text,
        }
    }
    pub const fn option(
        flag: &'static str,
        name: &'static str,
        required: bool,
        text: bool,
    ) -> Self {
        Arg::Option {
            flag,
            name,
            required,
            text,
        }
    }
    pub const fn fixed(flag: &'static str, value: &'static str) -> Self {
        Arg::Fixed {
            flag,
            value,
            required: true,
        }
    }
    pub const fn optional_fixed(flag: &'static str, value: &'static str) -> Self {
        Arg::Fixed {
            flag,
            value,
            required: false,
        }
    }
    pub const fn flag(flag: &'static str, required: bool) -> Self {
        Arg::Flag { flag, required }
    }
}

impl CommandDescriptor {
    /// The command path as typed, for example `build recipe`.
    pub fn path_text(&self) -> String {
        self.path.join(" ")
    }
}

/// The descriptor with this ActionId.
pub fn by_id(id: &str) -> Option<&'static CommandDescriptor> {
    COMMANDS.iter().find(|c| c.id == id)
}

/// The descriptor whose literal path is exactly `path`.
pub fn by_path(path: &[&str]) -> Option<&'static CommandDescriptor> {
    COMMANDS.iter().find(|c| c.path == path)
}

/// A parsed, syntactically valid command line. Values are as typed; the owner
/// validates their meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub command: &'static CommandDescriptor,
    /// Positional values by name (`recipe`) and option values by flag
    /// (`source` for `--source <revision>`). The generator keeps these keys
    /// unique within a command.
    pub values: BTreeMap<&'static str, String>,
    /// Flags present on the command line, by flag name (`active`).
    pub flags: BTreeSet<&'static str>,
}

impl Invocation {
    pub fn action(&self) -> &'static str {
        self.command.id
    }
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }
    pub fn flag(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }
}

/// Process exit status of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit(pub u8);

impl Exit {
    pub const OK: Exit = Exit(0);
    pub const FAILURE: Exit = Exit(1);
    /// Command-line syntax error.
    pub const USAGE: Exit = Exit(2);
    /// The outcome is not known: the act may have been taken. Look before
    /// doing anything, and do not repeat the act (decision A32's 4).
    pub const OUTCOME_UNKNOWN: Exit = Exit(4);
    /// Accepted and not finished yet: it goes on by itself. Wait or look,
    /// and do not repeat the act (decision A32's 6).
    pub const NOT_READY: Exit = Exit(6);
    /// The command is registered but nothing in this build serves it.
    pub const UNAVAILABLE: Exit = Exit(69);
}

/// The port an owner implements to serve ActionIds through `hyper`.
pub trait Handler {
    /// Whether this handler serves the ActionId.
    fn serves(&self, action: &str) -> bool;
    /// Run the invocation. Output goes to the given streams; the handler
    /// starts only what the command itself requires.
    fn handle(&self, invocation: &Invocation, out: &mut dyn Write, err: &mut dyn Write) -> Exit;
}

impl fmt::Display for CommandDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.cli)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_is_sorted_and_paths_are_unique() {
        for pair in COMMANDS.windows(2) {
            assert!(
                pair[0].path_text() < pair[1].path_text(),
                "{} / {}",
                pair[0].cli,
                pair[1].cli
            );
        }
    }

    #[test]
    fn build_and_job_families_are_present() {
        let build = by_id("action.build").expect("action.build");
        assert_eq!(build.path, &["build", "recipe"]);
        assert_eq!(build.owner, "hv-control.work");
        assert_eq!(build.product, "Reactor");
        assert_eq!(
            build.args,
            &[
                Arg::positional("recipe", true, false),
                Arg::option("source", "revision", true, false)
            ]
        );
        assert_eq!(COMMANDS.iter().filter(|c| c.family == "build").count(), 10);
        assert_eq!(COMMANDS.iter().filter(|c| c.family == "job").count(), 11);
        assert_eq!(
            by_path(&["job", "status"]).map(|c| c.id),
            Some("action.job.status")
        );
    }
}
