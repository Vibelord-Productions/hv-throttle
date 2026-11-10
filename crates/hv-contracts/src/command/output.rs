//! JSON v1 command output (`hyper.cli`, version 1), adapted from the donor's
//! `src/cli_contract.rs` envelope. The constructors take only an ActionId
//! registered in [`super::COMMANDS`], so an envelope never carries argv,
//! option values or paths. Decoding takes any well-formed ActionId: a newer
//! binary may report a command this build's registry does not have yet, and
//! a new command is an additive change. [`CliEnvelope::is_registered`] says
//! whether this build knows it.
//!
//! Under `--json`, stdout carries exactly one envelope. Progress and notes go
//! to stderr. [`CliEnvelope::write_line`] writes compact JSON and one newline
//! to a supplied writer; it does not select or open a stream.
//!
//! Decoding refuses other schemas, unsupported versions, and inconsistent
//! outcomes. Unknown additional fields are accepted, including in error,
//! warning, and identity objects. Additive changes keep version 1.
//! [`CliEnvelope::from_json`] preserves typed validation errors; serde decoding
//! reports the same validation through the deserializer's error type.
//!
//! When the failure is a refusal, `error.kind` is the [`RefusalCode`] wire
//! spelling ([`CliError::refusal`]), and the typed refusal body may ride in
//! `data`. Other kinds stay free snake_case words until the CLI exit-reason
//! table exists.
//!
//! Metadata uses the shared name, id, text, and list bounds from [`crate::ident`].
//! The caller supplies a bounded contract for `T` and fills the identity.
//! This module reads no build environment and changes no parser or exit status.

use std::borrow::Cow;
use std::io::Write;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::ident::{BoundError, BoundedVec, Id, LIST_MAX, Name, ShortText};
use crate::refusal::RefusalCode;

/// Schema id of the command output envelope.
pub const CLI_SCHEMA: &str = "hyper.cli";
/// Current command output version.
pub const CLI_VERSION: u32 = 1;

/// Invalid command output metadata or JSON.
#[derive(Debug, thiserror::Error)]
pub enum CliOutputError {
    /// The document belongs to another schema.
    #[error("unsupported CLI schema: {0}")]
    UnsupportedSchema(String),
    /// The document needs another version of this contract.
    #[error("unsupported CLI version: {0}")]
    UnsupportedVersion(u32),
    /// The command is not a registered ActionId.
    #[error("unknown command ActionId: {0}")]
    UnknownCommand(String),
    /// A decoded command is not shaped like an ActionId.
    #[error("not an ActionId: {0}")]
    InvalidCommand(String),
    /// Success must have no error; failure must have an error.
    #[error("CLI ok and error fields disagree")]
    InconsistentOutcome,
    /// A kind or code is empty or contains a character outside `[a-z0-9_]`.
    #[error("{0} must be a non-empty lowercase ASCII word with digits or underscores")]
    InvalidWord(&'static str),
    /// Metadata exceeds a shared bound or uses an invalid alphabet.
    #[error(transparent)]
    Bound(#[from] BoundError),
    /// Malformed JSON or an invalid field value.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

fn word(value: &str, field: &'static str) -> Result<(), CliOutputError> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(CliOutputError::InvalidWord(field));
    }
    Name::new(value)?;
    Ok(())
}

/// Whether `value` has the registry's ActionId shape: `action`, `command` or
/// `workflow`, then one or more dot-separated lowercase segments whose words
/// are joined by single hyphens.
fn action_id_shape(value: &str) -> bool {
    let mut segments = value.split('.');
    matches!(segments.next(), Some("action" | "command" | "workflow"))
        && segments.clone().next().is_some()
        && segments.all(|segment| {
            !segment.is_empty()
                && segment.split('-').all(|word| {
                    !word.is_empty()
                        && word
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                })
        })
}

fn decode_kind<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let value = Name::deserialize(decoder)?.into_string();
    word(&value, "kind").map_err(de::Error::custom)?;
    Ok(value)
}

fn decode_code<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    let value = Name::deserialize(decoder)?.into_string();
    word(&value, "code").map_err(de::Error::custom)?;
    Ok(value)
}

fn decode_message<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    ShortText::deserialize(decoder).map(ShortText::into_string)
}

fn decode_name<'de, D: Deserializer<'de>>(decoder: D) -> Result<String, D::Error> {
    Name::deserialize(decoder).map(Name::into_string)
}

fn decode_commit<'de, D: Deserializer<'de>>(decoder: D) -> Result<Option<String>, D::Error> {
    Option::<Id>::deserialize(decoder).map(|value| value.map(Id::into_string))
}

/// Stable failure kind and a person-facing sentence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliError {
    #[serde(deserialize_with = "decode_kind")]
    kind: String,
    #[serde(deserialize_with = "decode_message")]
    message: String,
}

impl CliError {
    /// Validate a stable kind and its message.
    pub fn new(kind: &str, message: &str) -> Result<Self, CliOutputError> {
        word(kind, "kind")?;
        Ok(Self {
            kind: kind.to_owned(),
            message: ShortText::new(message)?.into_string(),
        })
    }

    /// A refusal: `kind` is the code's one wire spelling (AR-3), so a refusal
    /// never gets a second CLI-local word.
    pub fn refusal(code: RefusalCode, message: &str) -> Result<Self, CliOutputError> {
        Self::new(code.as_str(), message)
    }

    /// Stable snake_case failure kind.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Person-facing sentence.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Stable warning code and a person-facing sentence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliWarning {
    #[serde(deserialize_with = "decode_code")]
    code: String,
    #[serde(deserialize_with = "decode_message")]
    message: String,
}

impl CliWarning {
    /// Validate a stable code and its message.
    pub fn new(code: &str, message: &str) -> Result<Self, CliOutputError> {
        word(code, "code")?;
        Ok(Self {
            code: code.to_owned(),
            message: ShortText::new(message)?.into_string(),
        })
    }

    /// Stable snake_case warning code.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// Person-facing sentence.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Build identity supplied by the caller, without environment reads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliIdentity {
    #[serde(deserialize_with = "decode_name")]
    binary_version: String,
    #[serde(default, deserialize_with = "decode_commit")]
    commit: Option<String>,
}

impl CliIdentity {
    /// Validate the binary version and optional source commit.
    pub fn new(binary_version: &str, commit: Option<String>) -> Result<Self, CliOutputError> {
        Ok(Self {
            binary_version: Name::new(binary_version)?.into_string(),
            commit: commit
                .map(|value| Id::try_from(value).map(Id::into_string))
                .transpose()?,
        })
    }

    /// Binary version supplied by the composition root.
    pub fn binary_version(&self) -> &str {
        &self.binary_version
    }

    /// Source commit, when the caller knows it.
    pub fn commit(&self) -> Option<&str> {
        self.commit.as_deref()
    }
}

/// One command outcome. Private fields preserve the constructor invariants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CliEnvelope<T> {
    schema: &'static str,
    version: u32,
    command: Cow<'static, str>,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<CliError>,
    warnings: Vec<CliWarning>,
    identity: CliIdentity,
}

impl<T> CliEnvelope<T> {
    /// Build a successful outcome for a registered ActionId. `None` omits data.
    pub fn ok(
        command: &str,
        data: Option<T>,
        identity: CliIdentity,
    ) -> Result<Self, CliOutputError> {
        let command = super::by_id(command)
            .ok_or_else(|| CliOutputError::UnknownCommand(command.to_owned()))?;
        Ok(Self {
            schema: CLI_SCHEMA,
            version: CLI_VERSION,
            command: Cow::Borrowed(command.id),
            ok: true,
            data,
            error: None,
            warnings: Vec::new(),
            identity,
        })
    }

    /// Build a failed outcome with its required error.
    pub fn error(
        command: &str,
        error: CliError,
        identity: CliIdentity,
    ) -> Result<Self, CliOutputError> {
        let mut envelope = Self::ok(command, None, identity)?;
        envelope.ok = false;
        envelope.error = Some(error);
        Ok(envelope)
    }

    /// Add or replace outcome data, including partial data on failure.
    pub fn with_data(mut self, data: T) -> Self {
        self.data = Some(data);
        self
    }

    /// Add or replace warnings within the shared list bound.
    pub fn with_warnings(mut self, warnings: Vec<CliWarning>) -> Result<Self, CliOutputError> {
        self.warnings = BoundedVec::<_, LIST_MAX>::new(warnings)?.into_inner();
        Ok(self)
    }

    /// Envelope schema id.
    pub fn schema(&self) -> &str {
        self.schema
    }

    /// Envelope version.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The ActionId of the command that ran, never argv or a path.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// Whether this build's registry has the command. A decoded envelope from
    /// a newer binary can name a command this build does not know.
    pub fn is_registered(&self) -> bool {
        super::by_id(&self.command).is_some()
    }

    /// Whether the command succeeded.
    pub fn is_ok(&self) -> bool {
        self.ok
    }

    /// Optional outcome data.
    pub fn data(&self) -> Option<&T> {
        self.data.as_ref()
    }

    /// Failure detail, present exactly when `is_ok()` is false.
    pub fn error_detail(&self) -> Option<&CliError> {
        self.error.as_ref()
    }

    /// Warnings, which always have an array on the wire.
    pub fn warnings(&self) -> &[CliWarning] {
        &self.warnings
    }

    /// Caller-supplied binary identity.
    pub fn identity(&self) -> &CliIdentity {
        &self.identity
    }
}

impl<T: Serialize> CliEnvelope<T> {
    /// Write exactly one compact JSON object and one newline.
    ///
    /// Under `--json`, the caller writes one envelope to stdout and sends
    /// progress and notes to stderr. Serialization completes before writing.
    /// A writer failure can leave partial output and is returned to the caller.
    pub fn write_line(&self, out: &mut impl Write) -> serde_json::Result<()> {
        let mut bytes = serde_json::to_vec(self)?;
        bytes.push(b'\n');
        out.write_all(&bytes).map_err(serde_json::Error::io)
    }
}

#[derive(Deserialize)]
struct WireEnvelope<T> {
    schema: Id,
    version: u32,
    command: Id,
    ok: bool,
    data: Option<T>,
    error: Option<CliError>,
    warnings: BoundedVec<CliWarning, LIST_MAX>,
    identity: CliIdentity,
}

impl<T> TryFrom<WireEnvelope<T>> for CliEnvelope<T> {
    type Error = CliOutputError;

    fn try_from(wire: WireEnvelope<T>) -> Result<Self, Self::Error> {
        if wire.schema.as_str() != CLI_SCHEMA {
            return Err(CliOutputError::UnsupportedSchema(wire.schema.into_string()));
        }
        if wire.version != CLI_VERSION {
            return Err(CliOutputError::UnsupportedVersion(wire.version));
        }
        if wire.ok == wire.error.is_some() {
            return Err(CliOutputError::InconsistentOutcome);
        }
        let command = wire.command.into_string();
        if !action_id_shape(&command) {
            return Err(CliOutputError::InvalidCommand(command));
        }
        Ok(Self {
            schema: CLI_SCHEMA,
            version: CLI_VERSION,
            command: match super::by_id(&command) {
                Some(registered) => Cow::Borrowed(registered.id),
                None => Cow::Owned(command),
            },
            ok: wire.ok,
            data: wire.data,
            error: wire.error,
            warnings: wire.warnings.into_inner(),
            identity: wire.identity,
        })
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for CliEnvelope<T> {
    fn deserialize<D: Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        WireEnvelope::deserialize(decoder)?
            .try_into()
            .map_err(de::Error::custom)
    }
}

impl<T: de::DeserializeOwned> CliEnvelope<T> {
    /// Decode JSON while preserving typed schema, version, and outcome errors.
    pub fn from_json(bytes: &[u8]) -> Result<Self, CliOutputError> {
        serde_json::from_slice::<WireEnvelope<T>>(bytes)?.try_into()
    }
}

/// Shared output selection. Parser declarations remain with integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    /// Default human-readable output.
    Human,
    /// Uncolored text.
    Plain,
    /// Exactly one JSON v1 envelope.
    Json,
}

/// Both output flags were supplied. The caller returns exit 2 before any write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("--json and --plain cannot be used together")]
pub struct ConflictingOutputFlags;

impl OutputMode {
    /// Select an output mode. Reject both flags before the caller makes writes.
    pub fn from_flags(json: bool, plain: bool) -> Result<Self, ConflictingOutputFlags> {
        match (json, plain) {
            (false, false) => Ok(Self::Human),
            (false, true) => Ok(Self::Plain),
            (true, false) => Ok(Self::Json),
            (true, true) => Err(ConflictingOutputFlags),
        }
    }
}
