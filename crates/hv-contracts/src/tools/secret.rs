//! Secret references: how a call names a secret it needs, never the secret
//! itself (the operator's ruling on the secrets model, 8 November; recorded
//! by integration as an A33 amendment).
//!
//! Throttle is the custodian and the broker of every credential. A secret
//! is a typed record, stored permanently with exactly one scope: a
//! workspace, the coordinator only, or the Fleet only. Rocket! and Lanes
//! never hold a secret. A tool call names what it needs as a [`SecretRef`]:
//! the scope and the name of the record, and no member that could carry
//! the value.
//!
//! At dispatch the executor obtains a lease from Throttle for the attempt's
//! process, its purpose and an expiry, and Throttle hands the value out to
//! that one process just in time (an environment entry or a file
//! descriptor). The engine never sees a lease value. Transcripts, journals
//! and receipts record the reference and the lease's id ([`LeaseId`]),
//! never the value. The lease itself, its grant and its delivery are
//! Throttle's and the service's to define; this module names only the
//! reference and the place for the lease's id.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

use crate::ident::{ID_MAX_BYTES, NAME_MAX_BYTES, Token};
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
        /// Stored for a workspace. Throttle resolves the record against the
        /// scope of the attempt that names it.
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
/// copied.
struct SecretNameVisitor;

impl Visitor<'_> for SecretNameVisitor {
    type Value = SecretName;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a secret name")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<SecretName, E> {
        SecretName::new(value).map_err(E::custom)
    }
}

impl<'de> Deserialize<'de> for SecretName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<SecretName, D::Error> {
        deserializer.deserialize_str(SecretNameVisitor)
    }
}

/// A typed reference to one secret record under Throttle's custody: its
/// scope and its name. It is the only way a call, an effect or a receipt
/// names a secret. It has no member for a value, its name grammar refuses
/// a value's shape, and its `Debug` shows the scope and the name only.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    /// Where the record is stored.
    pub scope: SecretScope,
    /// The record's name in that scope.
    pub name: SecretName,
}

impl SecretRef {
    /// The reference to the record `name` in `scope`.
    pub fn new(scope: SecretScope, name: &str) -> Result<SecretRef, SecretNameError> {
        Ok(SecretRef {
            scope,
            name: SecretName::new(name)?,
        })
    }
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretRef({}/{})", self.scope, self.name.as_str())
    }
}

/// The id Throttle gives a lease: an opaque bounded token that names the
/// lease and never carries the value it delivered. A receipt records it
/// beside the references the lease covered.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseId(pub Token<ID_MAX_BYTES>);
