//! Model references, engine kinds and other contract enums.
//!
//! Feature-free, so a node or control build can name a request class or a
//! model reference without the `rocket.app/1` body module (spec decision
//! 3.6). Every enum here is a [`WireEnum`]: a unit enum with one frozen wire
//! spelling per variant, taken from the PRD or from a contract value of the
//! Rocket! settings registry (`docs/contracts/rocket/settings-registry.json`
//! at bw-tools `3f5742997d`).

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize};

use crate::ident::Name;

/// A unit enum with an explicit, frozen wire spelling for every variant (the
/// lanes2 `WireEnum`, `lanes-protocol` `schema/mod.rs`). Serde reads and
/// writes exactly [`WireEnum::wire`], from the one table the `wire_enum`
/// macro generates both from.
pub trait WireEnum: Sized + Copy + PartialEq + 'static {
    /// Every variant, in schema order.
    const ALL: &'static [Self];

    /// The variant's wire spelling.
    fn wire(self) -> &'static str;

    /// The variant spelled `text`, if any.
    fn from_wire(text: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|variant| variant.wire() == text)
    }
}

/// The wire spellings of `E`, quoted and comma-separated, for error text.
fn wire_list<E: WireEnum>() -> String {
    E::ALL
        .iter()
        .map(|variant| format!("`{}`", variant.wire()))
        .collect::<Vec<_>>()
        .join(", ")
}

struct WireEnumVisitor<E>(PhantomData<E>);

impl<E: WireEnum> Visitor<'_> for WireEnumVisitor<E> {
    type Value = E;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "one of {}", wire_list::<E>())
    }

    fn visit_str<Er: de::Error>(self, value: &str) -> Result<E, Er> {
        E::from_wire(value).ok_or_else(|| {
            Er::custom(format_args!(
                "unknown variant `{value}`, expected one of {}",
                wire_list::<E>()
            ))
        })
    }
}

/// Deserialize a [`WireEnum`] from its string spelling only. An unknown
/// spelling fails with serde's `unknown variant` text, which the
/// `rocket.app/1` codec reports as `DecodeError::Enum`.
pub(crate) fn deserialize_wire_enum<'de, D, E>(deserializer: D) -> Result<E, D::Error>
where
    D: Deserializer<'de>,
    E: WireEnum,
{
    deserializer.deserialize_str(WireEnumVisitor::<E>(PhantomData))
}

/// Define a [`WireEnum`] with its serde impls and its `Display` (the wire
/// spelling). A `rocket.app/1` enum's exported schema is listed in
/// `rocket_app::schema`; the run receipt's in `run_receipt::schema`.
macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident = $wire:literal,
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $name {
            $(
                $(#[$variant_meta])*
                $variant,
            )+
        }

        impl $crate::model::WireEnum for $name {
            const ALL: &'static [Self] = &[$(Self::$variant,)+];

            fn wire(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str($crate::model::WireEnum::wire(*self))
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str($crate::model::WireEnum::wire(*self))
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                $crate::model::deserialize_wire_enum(deserializer)
            }
        }
    };
}
// The feature-free ports and tools use it too (`ports::inference`,
// `ports::work`, `tools::secret`).
pub(crate) use wire_enum;

wire_enum! {
    /// The scope of a person's standing grant in one session (VIBE-3724;
    /// integration's form, Amendment 3): what the engine's admission writes
    /// when it turns an attended, armed-and-confirmed answer into a grant.
    pub enum GrantScope {
        /// This exact request: the tool and its specifier (`allow_always`, the
        /// shell card's "always").
        Request = "request",
        /// This tool, any arguments (`allow_tool`).
        Tool = "tool",
        /// Every built-in tool whose call is `contained` (`allow_all_tools`):
        /// never a call that starts a process or a run, outlives the session,
        /// or is opaque.
        AllToolsButShell = "all_tools_but_shell",
    }
}

wire_enum! {
    /// What a call can reach beyond the session (VIBE-3724; integration's
    /// form, Amendments 3 and 4). Written ONLY by the engine's admission from
    /// the resolved call, after resolution, never taken from a model's tool
    /// arguments, a client message or a stored request. An absent reach is
    /// opaque, and a standing grant never matches an opaque call.
    pub enum ToolReach {
        /// A built-in call with no process, a known footprint, and an effect
        /// that ends with the session.
        Contained = "contained",
        /// It starts a process or runs code (the shell family).
        StartsProcess = "starts_process",
        /// It starts a run of an agent.
        StartsRun = "starts_run",
        /// Its effect outlives the session (a memory write).
        OutlivesSession = "outlives_session",
        /// It reaches the network: a web fetch, whose address and answer may
        /// carry workspace text to another host (the coordinator's ruling on
        /// rocket-review's finding, 23 Nov 2026). An all-tools grant never
        /// covers it; a tool grant covers its own tool's network calls.
        ReachesNetwork = "reaches_network",
    }
}

/// A [`ToolReach`] read so that a word this build does not know is opaque
/// (`None`), never a refusal: a newer engine's word must not make an older
/// policy reader refuse the request (Reactor's condition, 23 Nov 2026). A
/// present `null` is opaque too.
pub fn reach_or_opaque<'de, D>(deserializer: D) -> Result<Option<ToolReach>, D::Error>
where
    D: Deserializer<'de>,
{
    let word: Option<String> = Option::deserialize(deserializer)?;
    Ok(word.and_then(|w| ToolReach::ALL.iter().copied().find(|r| r.wire() == w)))
}

/// A model reference: a pool, a model and an optional effort (PRD section
/// 5B.19, "(model, service tier, effort)"). It names a pool, never an account
/// or a capacity class (PRD RKT-RT-6, RKT-TH-0): only Throttle selects those.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRef {
    /// The Throttle pool.
    pub pool: Name,
    /// The model within the pool.
    pub model: Name,
    /// The reasoning effort, when the model has one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub effort: Option<Name>,
}

/// Where the effort a model call asks for came from ([`effective_effort`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EffortSource {
    /// The turn's own effort.
    Turn,
    /// The thread's effort, for every turn that names none.
    Thread,
    /// A setting's default: `roles.<role>.effort`, else `inference.effort`.
    Setting,
}

/// The effort a model call asks for, and where it came from (VIBE-3661):
/// the turn's own effort, else the thread's, else the setting's default.
/// `None` when none of the three names one: the call asks for no effort.
///
/// It is the one precedence. The engine calls it before each model call and
/// sends what it answers as the request's `controls.effort`, with the
/// request's model reference naming the same effort or none. A client calls
/// it to show the effort the next turn asks for.
///
/// ```
/// use hv_contracts::ident::Name;
/// use hv_contracts::model::{effective_effort, EffortSource};
///
/// let thread = Name::new("low").expect("a name");
/// let setting = Name::new("high").expect("a name");
/// assert_eq!(
///     effective_effort(None, Some(&thread), Some(&setting)),
///     Some((thread.clone(), EffortSource::Thread))
/// );
/// assert_eq!(effective_effort(None, None, None), None);
/// ```
pub fn effective_effort(
    turn: Option<&Name>,
    thread: Option<&Name>,
    setting: Option<&Name>,
) -> Option<(Name, EffortSource)> {
    let asked = [
        (turn, EffortSource::Turn),
        (thread, EffortSource::Thread),
        (setting, EffortSource::Setting),
    ];
    asked
        .into_iter()
        .find_map(|(effort, source)| effort.map(|effort| (effort.clone(), source)))
}

wire_enum! {
    /// The engine that produced an item (Rocket! plan section 5 "Engines";
    /// PRD section 5B.6: every item records its engine).
    pub enum Engine {
        /// Rocket!'s own agent loop.
        Native = "native",
        /// Claude Code driven as a compatibility child.
        ClaudeCode = "claude-code",
        /// The Codex app-server driven as a compatibility child.
        Codex = "codex",
        /// An ACP agent, live driving only.
        Acp = "acp",
        /// A PTY pass-through, observe-only.
        Pty = "pty",
    }
}

wire_enum! {
    /// Why a model call is made: the contract value `request_class` of the
    /// Rocket! settings registry (PRD RKT-CE-1), spelled exactly as listed.
    pub enum RequestClass {
        /// The main conversation turn.
        Main = "main",
        /// A delegated subagent.
        Subagent = "subagent",
        /// A workflow stage.
        Workflow = "workflow",
        /// A slash command.
        Command = "command",
        /// Context compaction.
        Compaction = "compaction",
        /// A classifier call.
        Classifier = "classifier",
        /// Memory upkeep.
        Memory = "memory",
        /// A thread title.
        Title = "title",
        /// A summary.
        Summary = "summary",
        /// A side question.
        SideQuestion = "side_question",
        /// A suggestion.
        Suggestion = "suggestion",
        /// A recap.
        Recap = "recap",
        /// A web fetch.
        Webfetch = "webfetch",
        /// A capability probe.
        Probe = "probe",
        /// A profile call.
        Profile = "profile",
    }
}

wire_enum! {
    /// How reasoning reaches a client (PRD section 5B.19, RKT-CM-6): readable
    /// text, a provider summary, or an opaque block that never crosses the
    /// wire.
    pub enum ReasoningForm {
        /// Readable reasoning text.
        Readable = "readable",
        /// A provider-written summary.
        Summary = "summary",
        /// An opaque block; only its size crosses the wire.
        Opaque = "opaque",
    }
}

wire_enum! {
    /// A risk an approval shows beside its command (PRD RKT-UX-6).
    pub enum RiskFlag {
        /// Reaches the network.
        Network = "network",
        /// Runs with elevated privileges.
        Sudo = "sudo",
        /// Pipes a download into a shell.
        PipeDownloadToShell = "pipe_download_to_shell",
        /// Writes outside the workspace.
        WritesOutsideWorkspace = "writes_outside_workspace",
        /// Touches a protected path.
        ProtectedPath = "protected_path",
        /// Destroys data.
        Destructive = "destructive",
    }
}

#[cfg(test)]
mod tests {
    //! VIBE-3661: the one precedence of a call's effort.

    use super::*;

    fn name(text: &str) -> Name {
        Name::new(text).expect("a fixture name")
    }

    #[test]
    fn the_turns_effort_comes_before_the_threads_and_the_settings() {
        let (turn, thread, setting) = (name("max"), name("low"), name("high"));
        let observed = effective_effort(Some(&turn), Some(&thread), Some(&setting));
        assert_eq!(
            observed,
            Some((turn, EffortSource::Turn)),
            "OBSERVED {observed:?}; EXPECTED the turn's own effort, from the turn"
        );
    }

    #[test]
    fn the_threads_effort_comes_before_the_settings() {
        let (thread, setting) = (name("low"), name("high"));
        let observed = effective_effort(None, Some(&thread), Some(&setting));
        assert_eq!(
            observed,
            Some((thread, EffortSource::Thread)),
            "OBSERVED {observed:?}; EXPECTED the thread's effort over the setting's default"
        );
    }

    #[test]
    fn the_settings_default_applies_when_the_turn_and_the_thread_name_none() {
        let setting = name("high");
        let observed = effective_effort(None, None, Some(&setting));
        assert_eq!(
            observed,
            Some((setting, EffortSource::Setting)),
            "OBSERVED {observed:?}; EXPECTED the setting's default, from the setting"
        );
    }

    #[test]
    fn a_turn_effort_stands_without_a_thread_or_a_setting() {
        let turn = name("low");
        let observed = effective_effort(Some(&turn), None, None);
        assert_eq!(
            observed,
            Some((turn, EffortSource::Turn)),
            "OBSERVED {observed:?}; EXPECTED the turn's own effort"
        );
    }

    #[test]
    fn nothing_named_asks_for_no_effort() {
        let observed = effective_effort(None, None, None);
        assert_eq!(
            observed, None,
            "OBSERVED {observed:?}; EXPECTED no effort when the turn, the thread and the setting name none"
        );
    }
}
