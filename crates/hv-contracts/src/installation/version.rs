//! The version report every root prints with `version --json`
//! (`hypervibe.version/1`).
//!
//! One shape for every binary, so the ReleaseSet job's probe (J13) and an
//! installed machine's checks read the same document from `hyper`, hv-agent,
//! hv-inferenced and every later root: which binary, which version, which
//! commit it was built from, and which Cargo features it was built with. The
//! features name the build variant, for example `team-server` on the team
//! server's hv-inferenced.
//!
//! `source_revision` is the full commit the build recorded through the
//! [`SOURCE_REVISION_ENV`] build variable, or `null` when the build set none.
//! The release job always sets it, and a release probe refuses `null`.
//! `command_registry` is the command registry version a client and `hyper`
//! must agree on; only `hyper` carries it.
//! `supervisor`, when present, identifies the installation status incarnation
//! read by `hyper` and whether that incarnation still holds its liveness lock.
//! `served_actions`, when present, lists the ActionIds the binary's command
//! socket serves, sorted and each once, never empty (absent is the one
//! spelling of "not said"); only hv-service fills it, and only in a later
//! chain than this member, once every reader carries the field
//! (integration's ruling of 22 November 2026). Today's installed supervisor
//! parses the INCOMING `hyper`'s report at a switch, never hv-service's, so
//! `hyper`'s own report must not carry it while that supervisor is installed
//! (Reactor's read).
//!
//! Pure: the binary fills the report from its own constants, and nothing
//! here reads the environment, a clock or a file.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundError, BoundedVec, LIST_MAX, Name, Text};

/// The schema id every report carries.
pub const VERSION_SCHEMA: &str = "hypervibe.version/1";

/// The build variable through which a build records its commit (A27's
/// `HYPER_*` names). The release job sets it to the full commit it builds.
pub const SOURCE_REVISION_ENV: &str = "HYPER_SOURCE_REVISION";

/// The longest version string, and the longest command registry version.
pub const VERSION_MAX_BYTES: usize = 64;

/// A version string such as `0.1.0` or `0.13.0`.
pub type VersionText = Text<VERSION_MAX_BYTES>;
/// The most ActionIds one report's `served_actions` lists.
pub const MAX_SERVED_ACTIONS: usize = 256;

/// What one binary reports about its own build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionReport {
    /// [`VERSION_SCHEMA`].
    pub schema: String,
    /// The executable's name, such as `hyper` or `hv-inferenced`.
    pub binary: Name,
    /// The package version.
    pub version: VersionText,
    /// The full commit the build recorded: 40 lowercase hex digits, or
    /// `null` when the build set [`SOURCE_REVISION_ENV`] to nothing.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub source_revision: Option<String>,
    /// The Cargo features the binary was built with, sorted and each once.
    pub features: BoundedVec<Name, LIST_MAX>,
    /// The command registry version; only `hyper` carries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_registry: Option<VersionText>,
    /// The supervisor status incarnation read on this machine, when any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor: Option<SupervisorObservation>,
    /// The ActionIds the binary's command socket serves, sorted, each once
    /// and never empty; only hv-service carries it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub served_actions: Option<BoundedVec<crate::registry::ActionId, MAX_SERVED_ACTIONS>>,
}

/// The incarnation read by a version command. A stale observation retains
/// the id it read and sets `current` to false.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorObservation {
    pub incarnation: Name,
    pub current: bool,
}

/// Why a report is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionError {
    /// The schema is not [`VERSION_SCHEMA`].
    Schema,
    /// The source revision is set but is not 40 lowercase hex digits.
    SourceRevision,
    /// The features are not sorted, or one appears twice.
    Features,
    /// The served actions are empty, not sorted, or one appears twice.
    ServedActions,
    /// A field is beyond its bound or holds a refused byte.
    Bound(BoundError),
    /// The text is not a report.
    Decode(String),
}

impl fmt::Display for VersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Schema => write!(f, "the schema is not {VERSION_SCHEMA}"),
            Self::SourceRevision => {
                write!(f, "the source revision is not 40 lowercase hex digits")
            }
            Self::Features => write!(f, "the features are not sorted, each once"),
            Self::ServedActions => write!(
                f,
                "the served actions are not a sorted list, each once and not empty"
            ),
            Self::Bound(error) => write!(f, "{error}"),
            Self::Decode(detail) => write!(f, "not a version report: {detail}"),
        }
    }
}

impl std::error::Error for VersionError {}

impl From<BoundError> for VersionError {
    fn from(error: BoundError) -> Self {
        Self::Bound(error)
    }
}

/// Whether `text` is a full commit id: 40 lowercase hex digits.
pub fn is_full_commit(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl VersionReport {
    /// A report for `binary`. The features are sorted and deduplicated here,
    /// so a binary may pass them in any order. An empty `source_revision`
    /// is `None`.
    pub fn new(
        binary: &str,
        version: &str,
        source_revision: Option<&str>,
        features: &[&str],
        command_registry: Option<&str>,
    ) -> Result<Self, VersionError> {
        let mut names: Vec<&str> = features.to_vec();
        names.sort_unstable();
        names.dedup();
        let features = BoundedVec::new(
            names
                .into_iter()
                .map(Name::new)
                .collect::<Result<Vec<_>, _>>()?,
        )?;
        let report = Self {
            schema: VERSION_SCHEMA.to_owned(),
            binary: Name::new(binary)?,
            version: VersionText::new(version)?,
            source_revision: source_revision
                .filter(|revision| !revision.is_empty())
                .map(str::to_owned),
            features,
            command_registry: command_registry.map(VersionText::new).transpose()?,
            supervisor: None,
            served_actions: None,
        };
        report.check()?;
        Ok(report)
    }

    /// Decode one report and check it.
    pub fn parse(text: &str) -> Result<Self, VersionError> {
        let report: Self =
            serde_json::from_str(text).map_err(|error| VersionError::Decode(error.to_string()))?;
        report.check()?;
        Ok(report)
    }

    /// The rules decoding alone does not enforce.
    pub fn check(&self) -> Result<(), VersionError> {
        if self.schema != VERSION_SCHEMA {
            return Err(VersionError::Schema);
        }
        if self
            .source_revision
            .as_deref()
            .is_some_and(|revision| !is_full_commit(revision))
        {
            return Err(VersionError::SourceRevision);
        }
        let names: Vec<&str> = self.features.as_slice().iter().map(Name::as_str).collect();
        if names.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(VersionError::Features);
        }
        if let Some(served) = &self.served_actions {
            let ids: Vec<&str> = served.as_slice().iter().map(Name::as_str).collect();
            if ids.is_empty() || ids.windows(2).any(|pair| pair[0] >= pair[1]) {
                return Err(VersionError::ServedActions);
            }
        }
        Ok(())
    }

    /// Whether the binary was built with `feature`.
    pub fn has_feature(&self, feature: &str) -> bool {
        self.features
            .as_slice()
            .iter()
            .any(|name| name.as_str() == feature)
    }

    /// The one-line JSON a `version --json` prints.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a version report always serializes")
    }
}
