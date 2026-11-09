//! Secret references: how a call names a secret it needs, never the secret
//! itself (the operator's ruling on the secrets model, 8 November; recorded
//! by integration as an A33 amendment).
//!
//! Throttle is the custodian and the broker of every credential. A secret
//! is a typed record, stored permanently with exactly one scope: a
//! workspace, the coordinator only, or the Fleet only. Rocket! and Lanes
//! never hold a secret. A tool call names what it needs as a [`SecretRef`]:
//! the scope, the workspace for a workspace record, and the name of the
//! record, and no member that could carry the value.
//!
//! At dispatch the executor obtains a lease from Throttle for the attempt's
//! process, its purpose and an expiry, and Throttle hands the value out to
//! that one process just in time (an environment entry or a file
//! descriptor). The engine never sees a lease value. Transcripts, journals
//! and receipts record the reference and the lease's id ([`LeaseId`]),
//! never the value. The lease itself, its grant and its delivery are
//! Throttle's and the service's to define; this module names only the
//! reference and the place for the lease's id.
//!
//! A reference names a record, not a revision of its value. Rotation is
//! Throttle's custody: it does not change the reference, so it does not
//! change an effect digest or invalidate an approval. The lease id is the
//! one rotation witness: Throttle's record of the lease names the revision
//! it delivered, and the receipt names the lease.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::ident::{ID_MAX_BYTES, Id, NAME_MAX_BYTES, Token};
use crate::model::wire_enum;

/// The longest secret name, in bytes.
pub const SECRET_NAME_MAX_BYTES: usize = NAME_MAX_BYTES;

/// The longest word of a secret name, in bytes: long enough for a word, too
/// short for a key or a token.
pub const SECRET_WORD_MAX_BYTES: usize = 24;

wire_enum! {
    /// Where a secret record is stored. Every record has exactly one scope
    /// (the operator's secrets ruling).
    pub enum SecretScope {
        /// Stored for a workspace. The reference names the workspace
        /// ([`SecretRef::workspace`]), so it resolves the same way whoever
        /// carries it.
        Workspace = "workspace",
        /// Stored for the coordinator only.
        Coordinator = "coordinator",
        /// Stored for the Fleet only.
        Fleet = "fleet",
    }
}

/// Why a secret name was refused. The refusal never repeats the refused
/// text: a value pasted where a name belongs does not reach a log through
/// its error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretNameError {
    /// The name is empty.
    #[error("a secret name is empty")]
    Empty,
    /// The name is longer than [`SECRET_NAME_MAX_BYTES`].
    #[error("a secret name is longer than {max_bytes} bytes")]
    TooLong {
        /// The bound.
        max_bytes: usize,
    },
    /// The name is not lowercase words of letters and digits joined by
    /// single `.`, `-` or `_`, starting with a letter.
    #[error("a secret name is lowercase words of letters and digits joined by `.`, `-` or `_`")]
    NotAName,
    /// A word of the name is longer than [`SECRET_WORD_MAX_BYTES`].
    #[error("a word of a secret name is longer than {max_bytes} bytes")]
    WordTooLong {
        /// The bound.
        max_bytes: usize,
    },
}

/// The name of a secret record: lowercase ASCII words of letters and
/// digits joined by single `.`, `-` or `_`, starting with a letter, at most
/// [`SECRET_NAME_MAX_BYTES`] bytes with no word longer than
/// [`SECRET_WORD_MAX_BYTES`]. It names a record and cannot hold a value:
/// no uppercase letter, no `=`, `/`, `+` or `:`, and no long unbroken run,
/// so a key, a token or an encoded blob does not fit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretName(String);

impl SecretName {
    /// Check and wrap `name`.
    pub fn new(name: &str) -> Result<SecretName, SecretNameError> {
        check_name(name)?;
        Ok(SecretName(name.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn check_name(name: &str) -> Result<(), SecretNameError> {
    if name.is_empty() {
        return Err(SecretNameError::Empty);
    }
    if name.len() > SECRET_NAME_MAX_BYTES {
        return Err(SecretNameError::TooLong {
            max_bytes: SECRET_NAME_MAX_BYTES,
        });
    }
    let separator = |byte: u8| matches!(byte, b'.' | b'-' | b'_');
    let bytes = name.as_bytes();
    let words = || name.split(['.', '-', '_']);
    if !bytes[0].is_ascii_lowercase()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || separator(*byte))
        || words().any(str::is_empty)
    {
        return Err(SecretNameError::NotAName);
    }
    if words().any(|word| word.len() > SECRET_WORD_MAX_BYTES) {
        return Err(SecretNameError::WordTooLong {
            max_bytes: SECRET_WORD_MAX_BYTES,
        });
    }
    Ok(())
}

impl Serialize for SecretName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Decodes a secret name from a borrowed `&str`, so a refused text is never
/// copied. Every other shape is refused as [`SecretNameError::NotAName`]
/// without its value: serde's own invalid-type error would quote a number
/// or a boolean pasted where a name belongs.
struct SecretNameVisitor;

impl Visitor<'_> for SecretNameVisitor {
    type Value = SecretName;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a secret name")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<SecretName, E> {
        SecretName::new(value).map_err(E::custom)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<SecretName, E> {
        Err(E::custom(SecretNameError::NotAName))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<SecretName, E> {
        Err(E::custom(SecretNameError::NotAName))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<SecretName, E> {
        Err(E::custom(SecretNameError::NotAName))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<SecretName, E> {
        Err(E::custom(SecretNameError::NotAName))
    }
}

impl<'de> Deserialize<'de> for SecretName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<SecretName, D::Error> {
        // Any shape reaches the visitor: `deserialize_str` would let the
        // format refuse a number with an error that quotes it.
        deserializer.deserialize_any(SecretNameVisitor)
    }
}

/// Why a secret reference was refused. Like [`SecretNameError`], a refusal
/// never repeats the refused text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretRefError {
    /// The name was refused.
    #[error(transparent)]
    Name(#[from] SecretNameError),
    /// A workspace record's reference names no workspace.
    #[error("a workspace secret reference names no workspace")]
    WorkspaceMissing,
    /// A coordinator or Fleet record's reference names a workspace.
    #[error("a coordinator or Fleet secret reference names a workspace")]
    WorkspaceNotAllowed,
    /// The workspace is not a bounded id.
    #[error("a secret reference's workspace is not a bounded id")]
    WorkspaceNotAnId,
}

/// A typed reference to one secret record under Throttle's custody: its
/// scope, the workspace a workspace record is stored for, and its name. It
/// is the only way a call, an effect or a receipt names a secret. It has no
/// member for a value, its name grammar refuses a value's shape, and its
/// `Debug` shows the reference only.
///
/// A workspace record's reference names its workspace (the service's
/// workspace id), so it resolves to one record wherever it is carried and
/// a receipt says which workspace's record the lease covered; a
/// coordinator or Fleet record's reference names none, and its wire form
/// has no `workspace` member. The decoder refuses either mismatch. A
/// reference names no revision: rotation leaves it unchanged, and the
/// lease id is the rotation witness (the module documentation).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "SecretRefWire")]
pub struct SecretRef {
    scope: SecretScope,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace: Option<Id>,
    name: SecretName,
}

/// The wire form of a [`SecretRef`], checked into one on decode.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretRefWire {
    scope: SecretScope,
    #[serde(default)]
    workspace: Option<Id>,
    name: SecretName,
}

impl TryFrom<SecretRefWire> for SecretRef {
    type Error = SecretRefError;

    fn try_from(wire: SecretRefWire) -> Result<SecretRef, SecretRefError> {
        SecretRef::checked(wire.scope, wire.workspace, wire.name)
    }
}

impl SecretRef {
    /// The reference to the record `name` in `scope`: for a workspace
    /// record, the record of `workspace`; for a coordinator or Fleet record
    /// `workspace` is `None`.
    pub fn new(
        scope: SecretScope,
        workspace: Option<&str>,
        name: &str,
    ) -> Result<SecretRef, SecretRefError> {
        let workspace = workspace
            .map(|workspace| Id::new(workspace).map_err(|_| SecretRefError::WorkspaceNotAnId))
            .transpose()?;
        SecretRef::checked(scope, workspace, SecretName::new(name)?)
    }

    fn checked(
        scope: SecretScope,
        workspace: Option<Id>,
        name: SecretName,
    ) -> Result<SecretRef, SecretRefError> {
        match (scope, workspace.is_some()) {
            (SecretScope::Workspace, false) => Err(SecretRefError::WorkspaceMissing),
            (SecretScope::Coordinator | SecretScope::Fleet, true) => {
                Err(SecretRefError::WorkspaceNotAllowed)
            }
            _ => Ok(SecretRef {
                scope,
                workspace,
                name,
            }),
        }
    }

    /// Where the record is stored.
    pub fn scope(&self) -> SecretScope {
        self.scope
    }

    /// The workspace a workspace record is stored for; `None` for a
    /// coordinator or Fleet record.
    pub fn workspace(&self) -> Option<&Id> {
        self.workspace.as_ref()
    }

    /// The record's name in that scope.
    pub fn name(&self) -> &SecretName {
        &self.name
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.workspace {
            Some(workspace) => write!(
                f,
                "SecretRef({}:{}/{})",
                self.scope,
                workspace.as_str(),
                self.name.as_str()
            ),
            None => write!(f, "SecretRef({}/{})", self.scope, self.name.as_str()),
        }
    }
}

/// The id Throttle gives a lease: an opaque bounded token that names the
/// lease and never carries the value it delivered. A receipt records it
/// beside the references the lease covered.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseId(pub Token<ID_MAX_BYTES>);
