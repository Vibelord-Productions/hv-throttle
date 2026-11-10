//! Setting values over the descriptor model of decision R10
//! ([`crate::settings`]): one read port and one write port.
//!
//! `hv_contracts::settings` is the one descriptor model and
//! `hv-control::profile` is the only writer (HVT-DUP-02). Both ports reach
//! that writer; neither resolves or stores a value itself.
//!
//! # Reads
//!
//! [`SettingsReadPort`] is the read path: it has no write method by
//! construction, and `tests/ports_settings.rs` fails if one is added. It
//! does not resolve values across scopes itself (the settings module:
//! "Resolving the effective value across scopes is the profile writer's
//! job"); it exposes the writer's resolution.
//!
//! # Writes
//!
//! [`SettingsWritePort`] is the one write port for settings layers (ruling
//! Q6 of the architecture lock). One write sets one or more registered keys
//! in one stored layer, all or nothing, against the layer revision the
//! caller read, under an operation id. It answers the layer's new revision
//! or a typed [`SettingsWriteRefusal`].
//!
//! - **In process, under J11,** the settings writer implements it
//!   (`hv-control::profile::settings`, HVS-FR-12).
//! - **After the cutover** a client of `command.config.set` over
//!   `hv-service.sock` implements it, mapping the action's refusals onto the
//!   same variants. The port's values carry no wire form of their own; the
//!   action's wire is the service interface's.
//!
//! A write names a [`SettingsLayer`]: a stored profile scope and its
//! subject. **Device-local layers are not expressible.** A device layer
//! never leaves the device (`Scope::Device`), and a run-chain layer (run,
//! workflow, child) takes its values from the run request, never from a
//! stored profile layer (A07). [`SettingsLayer::new`] refuses both, so no
//! implementation of this port can be asked to carry one.
//!
//! The expected revision is the layer's, which
//! [`SettingsWritePort::revision`] reads; it is not the read port's chain
//! revision or the store's commit sequence. Every layer revision uses
//! [`Revision`]; `Revision(0)` names a layer never
//! written. A write based on an older revision is rebased only where that
//! layer's merge rule allows it ([`SettingsWritten::rebased`]), and some
//! layers allow none: the profile layers the in-process writer holds rebase
//! field by field under each key's edit merge, while the team layer (S3) is
//! a strict compare-and-set. Anything not rebased is refused
//! [`SettingsWriteRefusal::StaleRevision`]. A retry of the same
//! operation id with the same values answers the first revision
//! ([`SettingsWritten::replayed`]); the same id with other values is
//! [`SettingsWriteRefusal::OperationConflict`].

use std::fmt;

use serde_json::Value;

use crate::ident::{OperationId, Revision};
use crate::settings::{Chain, Registry, Scope, SettingKey, ValueError};

/// The effective value of one key.
#[derive(Clone, Debug, PartialEq)]
pub struct ResolvedValue {
    /// The key.
    pub key: SettingKey,
    /// The value, already checked by the registry at the scope it came from
    /// ([`Registry::check`]).
    pub value: Value,
    /// The scope that set it; `None` when it is the descriptor's default.
    pub scope: Option<Scope>,
    /// The profile revision this resolution was made at.
    pub revision: u64,
}

/// Why a value could not be read.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SettingsReadError {
    /// The registry has no such key.
    #[error("unknown key {0}")]
    UnknownKey(String),
    /// The profile cannot be read now.
    #[error("settings unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
}

/// The settings read port.
pub trait SettingsReadPort {
    /// The registry this reader resolves against: descriptors, not values.
    fn registry(&self) -> &Registry;

    /// The effective value of `key` for the caller's principal and device,
    /// after the fallback order product, organization, account, device.
    fn value(&self, key: &str) -> Result<ResolvedValue, SettingsReadError>;

    /// The current profile revision. A change tells the reader to read again
    /// at the key's reload class.
    fn revision(&self) -> u64;
}

/// One stored settings layer a write may target: a profile scope and the
/// subject it belongs to (`product` for the product layer, otherwise an
/// organization, machine, account, plugin, workspace, repository or lane
/// id).
///
/// A device layer and a run-chain layer are refused at construction: see
/// the module docs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingsLayer {
    scope: Scope,
    subject: String,
}

impl SettingsLayer {
    /// The layer of `scope` for `subject`.
    ///
    /// # Errors
    ///
    /// [`SettingsWriteRefusal::ScopeNotAllowed`], with no key, when
    /// [`SettingsLayer::writable`] refuses `scope`.
    pub fn new(scope: Scope, subject: impl Into<String>) -> Result<Self, SettingsWriteRefusal> {
        if Self::writable(scope) {
            Ok(Self {
                scope,
                subject: subject.into(),
            })
        } else {
            Err(SettingsWriteRefusal::ScopeNotAllowed { scope, key: None })
        }
    }

    /// Whether a layer of `scope` may be written through the port: every
    /// profile scope except the device's. Run, workflow and child belong to
    /// the run chain and are never written.
    pub fn writable(scope: Scope) -> bool {
        scope != Scope::Device && scope.chain() == Chain::Profile
    }

    /// The layer's scope.
    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Whose values the layer holds.
    pub fn subject(&self) -> &str {
        &self.subject
    }
}

/// One value a write sets.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingEntry {
    /// The registered key.
    pub key: SettingKey,
    /// The value. The registry checks it at the layer's scope; `null` is
    /// legal only for a nullable key.
    pub value: Value,
}

/// One write: key and value pairs for one layer, against the revision the
/// caller read, under one operation id.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingsWrite {
    /// The write's operation id. A retry with the same id and values
    /// answers the first revision.
    pub operation_id: OperationId,
    /// The layer written.
    pub layer: SettingsLayer,
    /// The layer revision the caller read: the compare-and-set.
    /// `Revision(0)` names a layer never written.
    pub expected_revision: Revision,
    /// The values to set, each key at most once. All or nothing.
    pub entries: Vec<SettingEntry>,
}

/// A committed write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingsWritten {
    /// The layer's revision after the write.
    pub revision: Revision,
    /// True when this was a retry, answered with its first revision.
    pub replayed: bool,
    /// True when the expected revision was older than the layer's and the
    /// layer's merge rule rebased the write onto it. A strict
    /// compare-and-set layer, such as the team layer, never sets it.
    pub rebased: bool,
}

/// Why a write was refused. Nothing was applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsWriteRefusal {
    /// The layer moved past the expected revision and the write could not
    /// be rebased: the base is older than the writer's history, or a key the
    /// write sets changed since and its edit merge did not resolve it.
    StaleRevision {
        /// The revision the write named.
        expected: Revision,
        /// The layer's revision now.
        current: Revision,
        /// The keys that changed since and could not be merged; empty when
        /// nothing could be rebased at all.
        conflicting: Vec<SettingKey>,
    },
    /// The registry has no such key. An unregistered key is never written.
    UnknownKey(String),
    /// The value is outside its descriptor's domain: the wrong type, outside
    /// its range or bound, or `null` for a key that is not nullable.
    OutOfRange {
        /// The key.
        key: SettingKey,
        /// Which of these, from the registry.
        error: ValueError,
    },
    /// The scope may not be written: for `key`, when the key's descriptor
    /// does not list it; for any key, when `key` is `None` (a device layer
    /// or a run-chain layer).
    ScopeNotAllowed {
        /// The refused scope.
        scope: Scope,
        /// The key, when the refusal is the key's descriptor's.
        key: Option<SettingKey>,
    },
    /// The operation id was already used with other values.
    OperationConflict,
    /// The write is malformed: no entries, too many, one key twice, a
    /// template spelling or a key outside its template's parameter domain.
    InvalidRequest {
        /// Why, for a person.
        reason: String,
    },
    /// The caller may not write this layer, for example a team layer
    /// without the owner or administrator role.
    NotAuthorized {
        /// Why, for a person.
        reason: String,
    },
    /// The writer cannot be reached now.
    Unavailable {
        /// Why, for a person.
        reason: String,
    },
}

impl fmt::Display for SettingsWriteRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleRevision {
                expected, current, ..
            } => write!(
                f,
                "the write expected revision {}, but the layer is at {}; read it again",
                expected.0, current.0
            ),
            Self::UnknownKey(key) => write!(f, "{key} is not a registered setting"),
            Self::OutOfRange { key, error } => write!(f, "{key}: {error}"),
            Self::ScopeNotAllowed {
                scope,
                key: Some(key),
            } => write!(f, "{key} may not be stored at scope {}", scope.as_str()),
            Self::ScopeNotAllowed { scope, key: None } => write!(
                f,
                "a {} layer is not written through the settings write port",
                scope.as_str()
            ),
            Self::OperationConflict => {
                f.write_str("this operation id was already used with other values")
            }
            Self::InvalidRequest { reason } => write!(f, "invalid settings write: {reason}"),
            Self::NotAuthorized { reason } => write!(f, "not authorized: {reason}"),
            Self::Unavailable { reason } => write!(f, "settings unavailable: {reason}"),
        }
    }
}

impl std::error::Error for SettingsWriteRefusal {}

/// The settings write port: the one way to write a stored settings layer.
pub trait SettingsWritePort {
    /// The current revision of `layer`, the expected revision a write
    /// names; `Revision(0)` for a layer never written.
    ///
    /// # Errors
    ///
    /// [`SettingsWriteRefusal::NotAuthorized`] or
    /// [`SettingsWriteRefusal::Unavailable`].
    fn revision(&self, layer: &SettingsLayer) -> Result<Revision, SettingsWriteRefusal>;

    /// Set every entry of `write` in its layer, all or nothing, and answer
    /// the layer's new revision.
    ///
    /// # Rebase
    ///
    /// When `expected_revision` is older than the layer's, the write is
    /// rebased only where that layer's merge rule allows it, and some
    /// layers allow none. A profile layer of the in-process writer rebases
    /// field by field under each key's edit merge; the team layer (S3) is a
    /// strict compare-and-set and refuses any older revision
    /// [`SettingsWriteRefusal::StaleRevision`]. A caller never assumes a
    /// rebase: it reads [`SettingsWritten::rebased`], and on a refusal it
    /// reads the layer again.
    ///
    /// # Errors
    ///
    /// A [`SettingsWriteRefusal`]; nothing was applied.
    fn set(&mut self, write: SettingsWrite) -> Result<SettingsWritten, SettingsWriteRefusal>;
}
