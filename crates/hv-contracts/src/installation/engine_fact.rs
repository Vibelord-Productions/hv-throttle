//! `rocket.engine-fact/1`: what a serving Rocket! engine states about itself
//! in a small file beside its run record, `run/rocket/<session>.fact`.
//!
//! The engine writes the file whole after its run record is published and
//! removes it with the run record. The installer reads it before an update
//! stages anything. The session's run record is a closed document that an
//! earlier front reads, so these facts stand in a document of their own.
//!
//! # What the document decides, and what it does not
//!
//! * [`EngineFact::rule`] says that the engine holds the update mark only
//!   while it works. A session whose fact carries the word is one that an
//!   update may pass beside while the engine is idle. A session with no
//!   fact, or with a fact without the word, is a session of an earlier
//!   build, and an update beside it is refused.
//! * [`EngineFact::doing`] is a statement used to word a refusal, and for
//!   nothing else. The mark alone decides whether an update runs: a fact
//!   that says `not_working` beside a held mark lets no update through.
//!
//! # Rules the types carry
//!
//! * **Closed.** A member this version does not define is refused, and so is
//!   a word outside its set, a missing member, a member given twice and a
//!   document written as an array.
//! * **Bounded.** The whole document holds at most [`DOCUMENT_MAX_BYTES`]
//!   bytes, checked before anything is parsed; the list of settings layers
//!   holds at most [`SETTINGS_LAYERS_MAX`] entries.
//! * **Absent, never null.** `release`, `rule` and `doing` are absent when
//!   they have no value, and a present `null` is refused.
//! * **A newer version is told apart.** A document of a later version of
//!   this schema is refused with [`EngineFactError::Newer`], and a document
//!   of another schema with [`EngineFactError::OtherSchema`], because the
//!   installer says a different sentence for each.
//!
//! [`read`] is the one reader: from the file's bytes, or their absence, and
//! the session and generation of the run record beside it, to one of three
//! answers ([`EngineFactReading`]). A file that cannot be read can only
//! refuse an update. It never reads as an idle engine.
//!
//! This module holds no path, no clock and no I/O. The engine's lane writes
//! the file and the installer's lane reads its bytes.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ident::{BoundedVec, Digest, Id, NAME_MAX_BYTES, Name, Token};
use crate::model::wire_enum;
use crate::ports::identity::NativeSessionId;

/// The schema id: the `schema` member of every document of this version.
pub const SCHEMA_ID: &str = "rocket.engine-fact/1";

/// The schema's name without its version: what [`decode`] reads to tell a
/// newer version of this schema from another schema.
pub const SCHEMA_FAMILY: &str = "rocket.engine-fact/";

/// The version of this schema that this build reads.
pub const SCHEMA_VERSION: u32 = 1;

/// The most bytes one encoded document holds. The largest legal document is
/// smaller (`tests/engine_fact.rs` builds it).
pub const DOCUMENT_MAX_BYTES: usize = 4096;

/// The most settings layers one document lists.
pub const SETTINGS_LAYERS_MAX: usize = 16;

/// The most bytes of the decoder's own words that an error carries. The
/// decoder can quote a member's name from the document; an error never
/// carries more of a sender's text than this.
pub const DECODE_MESSAGE_MAX_BYTES: usize = 256;

/// The `schema` member: always [`SCHEMA_ID`]. Any other word is refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchemaWord;

impl Serialize for SchemaWord {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(SCHEMA_ID)
    }
}

impl<'de> Deserialize<'de> for SchemaWord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = Token::<NAME_MAX_BYTES>::deserialize(deserializer)?;
        if word.as_str() == SCHEMA_ID {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom(format!(
                "schema `{word}` is not {SCHEMA_ID}"
            )))
        }
    }
}

wire_enum! {
    /// The rule an engine keeps about the update mark.
    pub enum EngineRule {
        /// The engine holds the mark only while it works, refuses a turn
        /// after the release changed, routes no Work to a holder of another
        /// release, and ends by itself when it is left after an update.
        MarkWhileWorking = "mark_while_working",
    }
}

wire_enum! {
    /// What the engine is doing now, as it states it. It words a refusal
    /// and decides nothing.
    pub enum EngineDoing {
        /// Nothing: no turn works and no command is being settled.
        NotWorking = "not_working",
        /// A turn is running.
        Turn = "turn",
        /// A turn waits for a person's answer.
        WaitingForAnswer = "waiting_for_answer",
        /// The engine is settling commands after its start.
        Checking = "checking",
    }
}

/// One settings layer the engine loaded at its start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsLayer {
    /// The layer's name.
    pub name: Name,
    /// The digest of the layer's file as the engine read it.
    pub digest: Digest,
}

/// The document `rocket.engine-fact/1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineFact {
    /// Always [`SCHEMA_ID`].
    pub schema: SchemaWord,
    /// The session the engine serves.
    pub session: NativeSessionId,
    /// The engine generation, as the run record beside this file carries
    /// it: a wire id that is compared for equality and nothing else. A
    /// file whose generation is not the run record's is a dead engine's.
    pub generation: Id,
    /// The release the program runs from. Absent for a program that does
    /// not run from a release folder of this home.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub release: Option<Id>,
    /// The digest of the engine's own program file, taken at its start.
    pub program_digest: Digest,
    /// The settings layers the engine loaded at its start; empty when it
    /// loaded none.
    pub settings_layers: BoundedVec<SettingsLayer, SETTINGS_LAYERS_MAX>,
    /// The rule the engine keeps. Absent in an engine that does not keep
    /// the whole rule.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub rule: Option<EngineRule>,
    /// What the engine is doing now. Absent in an engine that does not
    /// state it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub doing: Option<EngineDoing>,
}

impl EngineFact {
    /// The fact of an engine that serves `session` under `generation` and
    /// whose program file has `program_digest`: no release, no settings
    /// layer, no rule word and no statement of what it does.
    pub fn new(session: NativeSessionId, generation: Id, program_digest: Digest) -> Self {
        Self {
            schema: SchemaWord,
            session,
            generation,
            release: None,
            program_digest,
            settings_layers: BoundedVec::empty(),
            rule: None,
            doing: None,
        }
    }
}

/// Why bytes are not a document of this version, or a document did not
/// encode.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EngineFactError {
    /// Longer than [`DOCUMENT_MAX_BYTES`]; checked before anything else.
    #[error("engine fact: {len} bytes exceed the {max}-byte document bound")]
    TooLarge {
        /// The bound.
        max: usize,
        /// The refused length.
        len: usize,
    },
    /// A document of a later version of this schema.
    #[error(
        "engine fact: the document is version {version} of its schema, and this build reads version {reads}",
        reads = SCHEMA_VERSION
    )]
    Newer {
        /// The version the document names.
        version: u32,
    },
    /// A document that names another schema.
    #[error("engine fact: the document names another schema")]
    OtherSchema,
    /// Not a document of this version: not JSON, a member or a word this
    /// version does not define, a missing member, or a value outside its
    /// bound. The message is the decoder's, cut to
    /// [`DECODE_MESSAGE_MAX_BYTES`].
    #[error("engine fact: {message}")]
    Decode {
        /// The decoder's message.
        message: String,
    },
    /// The document did not encode.
    #[error("engine fact: the document does not encode: {message}")]
    Encode {
        /// The encoder's message.
        message: String,
    },
}

/// `message` cut to [`DECODE_MESSAGE_MAX_BYTES`] at a character boundary.
fn bounded(message: &str) -> String {
    if message.len() <= DECODE_MESSAGE_MAX_BYTES {
        return message.to_owned();
    }
    let mut end = DECODE_MESSAGE_MAX_BYTES;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message[..end].to_owned()
}

/// The `schema` member alone, read before the strict decode so that a newer
/// version and another schema are told apart.
#[derive(Deserialize)]
struct SchemaPeek {
    #[serde(default)]
    schema: Option<String>,
}

/// The version a schema word names when it is a word of this family with a
/// plain decimal version, written without a leading zero; `None` for any
/// other word. A version too large for a `u32` reads as `u32::MAX`: it is
/// still a later version of this schema.
fn family_version(word: &str) -> Option<u32> {
    let digits = word.strip_prefix(SCHEMA_FAMILY)?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    // Only digits are left, so the one way this parse fails is a number
    // that does not fit.
    Some(digits.parse().unwrap_or(u32::MAX))
}

/// Decode one document. More than [`DOCUMENT_MAX_BYTES`] bytes are refused
/// before anything is parsed. Bytes that do not begin a JSON object are
/// refused next, so an array is never read for a schema word. A document
/// that names a later version of this schema is refused as
/// [`EngineFactError::Newer`] and one that names another schema as
/// [`EngineFactError::OtherSchema`]. Then every member, word and bound is
/// checked while decoding.
pub fn decode(bytes: &[u8]) -> Result<EngineFact, EngineFactError> {
    if bytes.len() > DOCUMENT_MAX_BYTES {
        return Err(EngineFactError::TooLarge {
            max: DOCUMENT_MAX_BYTES,
            len: bytes.len(),
        });
    }
    // A struct also decodes from an array of its members in order; the
    // document is an object and nothing else.
    let first = bytes.iter().find(|byte| !byte.is_ascii_whitespace());
    if first != Some(&b'{') {
        return Err(EngineFactError::Decode {
            message: "the document is not a JSON object".to_owned(),
        });
    }
    if let Ok(SchemaPeek { schema: Some(word) }) = serde_json::from_slice::<SchemaPeek>(bytes)
        && word != SCHEMA_ID
    {
        return Err(match family_version(&word) {
            Some(version) if version > SCHEMA_VERSION => EngineFactError::Newer { version },
            _ => EngineFactError::OtherSchema,
        });
    }
    serde_json::from_slice(bytes).map_err(|error| EngineFactError::Decode {
        message: bounded(&error.to_string()),
    })
}

/// Encode the document, compact, with members in declaration order. A
/// document that encodes to more than [`DOCUMENT_MAX_BYTES`] bytes is
/// refused.
pub fn encode(fact: &EngineFact) -> Result<Vec<u8>, EngineFactError> {
    let bytes = serde_json::to_vec(fact).map_err(|error| EngineFactError::Encode {
        message: bounded(&error.to_string()),
    })?;
    if bytes.len() > DOCUMENT_MAX_BYTES {
        return Err(EngineFactError::TooLarge {
            max: DOCUMENT_MAX_BYTES,
            len: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Why no fact could be read as the fact of the engine asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unreadable {
    /// No file stands beside the run record.
    Absent,
    /// The file is longer than a document.
    TooLarge,
    /// The bytes are not a document of this version.
    Malformed,
    /// The document names another schema.
    OtherSchema,
    /// The document is a later version of this schema.
    Newer,
    /// The document names another session than the run record beside it.
    OtherSession,
    /// The document names another generation than the run record beside
    /// it: the file of an engine that has ended.
    OtherGeneration,
}

/// What the installer knows of a serving session from its fact file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineFactReading {
    /// A fact of this engine that carries the rule word.
    KeepsRule {
        /// The fact.
        fact: EngineFact,
    },
    /// A fact of this engine without the rule word: a session of an earlier
    /// build.
    WithoutRule {
        /// The fact.
        fact: EngineFact,
    },
    /// No fact that can be read as this engine's: a session of an earlier
    /// build.
    Unreadable {
        /// Why.
        why: Unreadable,
    },
}

impl EngineFactReading {
    /// Whether the session's engine states that it keeps the rule. It is
    /// true for [`EngineFactReading::KeepsRule`] alone. It does not say
    /// that an update may run: the mark decides that.
    pub fn keeps_rule(&self) -> bool {
        matches!(self, Self::KeepsRule { .. })
    }

    /// What the engine says it is doing now, for the words of a refusal.
    /// `None` when no fact was read or the fact does not say. It decides
    /// nothing.
    pub fn doing(&self) -> Option<EngineDoing> {
        match self {
            Self::KeepsRule { fact } | Self::WithoutRule { fact } => fact.doing,
            Self::Unreadable { .. } => None,
        }
    }
}

/// Read the fact of the engine that serves `session` under `generation`
/// (both from the run record beside the file) from the file's bytes, or
/// from their absence. A file that is absent, over-long, malformed, of
/// another schema, of a newer version, or of another session or generation
/// reads [`EngineFactReading::Unreadable`]; it never reads as an engine
/// that keeps the rule.
pub fn read(bytes: Option<&[u8]>, session: &NativeSessionId, generation: &Id) -> EngineFactReading {
    let Some(bytes) = bytes else {
        return EngineFactReading::Unreadable {
            why: Unreadable::Absent,
        };
    };
    let fact = match decode(bytes) {
        Ok(fact) => fact,
        Err(error) => {
            let why = match error {
                EngineFactError::TooLarge { .. } => Unreadable::TooLarge,
                EngineFactError::Newer { .. } => Unreadable::Newer,
                EngineFactError::OtherSchema => Unreadable::OtherSchema,
                EngineFactError::Decode { .. } | EngineFactError::Encode { .. } => {
                    Unreadable::Malformed
                }
            };
            return EngineFactReading::Unreadable { why };
        }
    };
    if &fact.session != session {
        return EngineFactReading::Unreadable {
            why: Unreadable::OtherSession,
        };
    }
    if &fact.generation != generation {
        return EngineFactReading::Unreadable {
            why: Unreadable::OtherGeneration,
        };
    }
    if fact.rule.is_some() {
        EngineFactReading::KeepsRule { fact }
    } else {
        EngineFactReading::WithoutRule { fact }
    }
}
