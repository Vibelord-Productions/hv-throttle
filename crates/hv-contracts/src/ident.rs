//! Bounded wire values shared by every Hypervibe contract.
//!
//! Every string on a Hypervibe wire is one of a few bounded types with a
//! declared byte bound and an alphabet, and every list has an item bound
//! (PRD section 5B.12: "every envelope string has a declared byte bound";
//! harness model HC-3 item 3: bounded strings, alphabets, no maps). The types
//! here refuse an out-of-bound value when they are built and when they are
//! decoded, so no decoded value can hold more than its bound.
//!
//! The bounds and alphabets are the lanes2 ones (`lanes-protocol` at bw-tools
//! `3f5742997d`, `src/limits.rs` and `src/schema/mod.rs`), reused so that
//! Hypervibe adds no second vocabulary. They are structural limits of the
//! wire, not behaviour settings. The conversation body bound is not here: it
//! is Lanes-owned and always passed in (PRD section 10.1).
//!
//! This module is feature-free: the ports and the `rocket.app/1` body module
//! both use it.
//!
//! It also holds [`SqlIdent`], the one reviewed SQL identifier helper
//! (decision L25.6 (b), BEY-7873): a PostgreSQL role, database, schema or
//! table name that SQL text names, checked against `^[a-z_][a-z0-9_]{0,62}$`
//! and quoted by [`SqlIdent::quoted`]. Values never enter SQL text: they bind
//! as `$n` parameters.

use std::fmt;
use std::marker::PhantomData;
use std::ops::Deref;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};

/// Largest identifier on the wire, in bytes. Source: `lanes-protocol`
/// `limits.rs` `ID_MAX_BYTES` at bw-tools `3f5742997d`.
pub const ID_MAX_BYTES: usize = 128;
/// Largest short name token (kinds, engines, model references, method
/// names), in bytes. Source: `limits.rs` `NAME_MAX_BYTES`.
pub const NAME_MAX_BYTES: usize = 64;
/// Largest display label (titles, paths, command summaries), in bytes.
/// Source: `limits.rs` `LABEL_MAX_BYTES`.
pub const LABEL_MAX_BYTES: usize = 256;
/// Largest short free text (a prompt question, a refusal reason), in bytes.
/// Source: `limits.rs` `TEXT_MAX_BYTES`.
pub const TEXT_MAX_BYTES: usize = 4096;
/// Largest content chunk (a delta, a page, a message text), in bytes. Source:
/// `lanes-protocol` `panels/builds.rs` `LOG_TEXT_MAX_BYTES = 160 * 1024`, the
/// `build_log` page precedent that harness model HC-3 item 4 names for item
/// page reads. Larger content is read in pages.
pub const CONTENT_MAX_BYTES: usize = 163_840;
/// Largest opaque cursor, in bytes. Source: `limits.rs` `OPAQUE_MAX_BYTES`.
pub const OPAQUE_MAX_BYTES: usize = 512;
/// Largest small list (capabilities, risk flags, action ids). Source:
/// `limits.rs` `LIST_MAX`.
pub const LIST_MAX: usize = 64;
/// Largest page of items or replayed events. Source: `limits.rs`
/// `PAGE_MAX_ITEMS`.
pub const PAGE_MAX_ITEMS: usize = 500;
/// Largest option list of one server request. Source: `limits.rs`
/// `PROMPT_OPTIONS_MAX`.
pub const PROMPT_OPTIONS_MAX: usize = 32;
/// Largest number of questions of one prompt (Claude Code's AskUserQuestion
/// asks one to four). Source: `lanes-protocol` `limits.rs`
/// `PROMPT_QUESTIONS_MAX`.
pub const PROMPT_QUESTIONS_MAX: usize = 4;
/// Largest number of columns of an inline table (Rocket! interface spec,
/// part A, A-D5). Derivation: a cell is a label of at most
/// [`LABEL_MAX_BYTES`], and JSON escapes can double it (`"` and `\` encode
/// as two bytes), so the worst inline table is 16 columns times [`LIST_MAX`]
/// rows times 512 bytes, 524,288 bytes plus framing. That stays near half of
/// the 1,032,192-byte conversation body fixture (harness model HC-3 item 4),
/// and `tests/bounds.rs` encodes it. Larger tables page the rest.
pub const TABLE_COLUMNS_MAX: usize = 16;
/// Length of an operation id: the canonical hyphenated form of a UUIDv7
/// (harness model HC-3 item 7: `operation_id` is a UUIDv7).
pub const OPERATION_ID_BYTES: usize = 36;
/// Length of a payload digest: `sha256:` and 64 lowercase hex digits.
pub const DIGEST_BYTES: usize = 71;

/// The `x-lanes-alphabet` of a [`Token`] (lanes2 `schema/mod.rs`).
pub const ALPHABET_TOKEN: &str = "token";
/// The `x-lanes-alphabet` of a [`Text`] (lanes2 `schema/mod.rs`).
pub const ALPHABET_TEXT: &str = "text";
/// The `x-lanes-alphabet` of a [`Digest`] (lanes2 `schema/mod.rs`).
pub const ALPHABET_PAYLOAD_DIGEST: &str = "payload-digest";
/// The lowercase snake_case alphabet of an [`OwnerCode`].
pub const ALPHABET_OWNER_CODE: &str = "owner-code";
/// The alphabet a [`PersonLabel`] refusal names: the text alphabet without
/// the nine direction controls ([`is_direction_control`]). The schema form
/// stays `text` (the wire shape is a plain string either way); the decoder
/// is the stricter judge.
pub const ALPHABET_PERSON_LABEL: &str = "person-label";

const DIGEST_PREFIX: &str = "sha256:";

/// Whether `c` is one of the nine direction controls a [`PersonLabel`]
/// refuses (Lanes W22, MA-0016 section 8.6): U+202A to U+202E (the
/// embeddings, the overrides and their pop) and U+2066 to U+2069 (the
/// isolates and their pop). The three direction marks U+061C, U+200E and
/// U+200F are not among them and pass byte for byte.
pub fn is_direction_control(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether `byte` may appear in a [`Token`]: visible ASCII other than `"`
/// and `\` (lanes2 `limits.rs` `is_token_byte`).
pub fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() && byte != b'"' && byte != b'\\'
}

/// Whether `c` may appear in a [`Text`]: no control character other than
/// newline and tab (lanes2 `limits.rs` `is_text_char`).
pub fn is_text_char(c: char) -> bool {
    !c.is_control() || c == '\n' || c == '\t'
}

/// Whether `c` may stand in one line a host draws as text: no control
/// character and no bidirectional formatting character (rocket-review's C
/// note on the readiness glance, closed at the source), and no line or
/// paragraph separator, which would break a one-line row (integration's
/// addition). The one shared rule for outside text drawn on one line: the
/// readiness document's person name and the model service's configuration
/// refusal reason both read it from here (coordinator's ruling, 23 Nov).
pub fn is_drawable_char(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{061C}' | '\u{2028}' | '\u{2029}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// A path as a sentence shows it (moved from hv-node-runtime's `activation::outcome_text`, integration's form of
/// 27 November 2026: pure, and read by any crate that draws a path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownPath {
    /// The path itself when every character of it can be shown; otherwise
    /// the path written as codes.
    pub text: String,
    /// Whether `text` is written as codes, so that it is not the path on
    /// disk and no command may carry it.
    pub coded: bool,
}

/// `path` for a sentence a terminal draws (rocket-review's form, 25 Nov
/// 2026). A path whose every character the one shared rule draws
/// ([`is_drawable_char`]) is shown unchanged. Any other
/// path is never shown with a character dropped or replaced, which would
/// name another folder: it is written as codes that read back to exactly
/// that path. Each character that cannot be shown is `\u{XXXX}`, each byte
/// that is no text is `\x{XX}`, and a backslash of the path is doubled.
pub fn shown_path(path: &std::path::Path) -> ShownPath {
    shown_bytes(path.as_os_str().as_encoded_bytes(), |_| true)
}

/// The same for a path RECEIVED as text from another program, which may
/// have written a byte that was no text as the replacement mark U+FFFD (the
/// model service's line does). The shared rule draws that mark, so the path
/// would be shown unchanged though it is not the path on disk. Here the mark
/// counts as a character that cannot be shown: it is written as its code,
/// and the path is said to be written as codes (rocket-review's f1).
pub fn shown_received_path(path: &str) -> ShownPath {
    shown_bytes(path.as_bytes(), |c| c != char::REPLACEMENT_CHARACTER)
}

/// `bytes` shown unchanged where every character is drawn by the shared
/// rule and passes `also`; otherwise written as codes.
fn shown_bytes(bytes: &[u8], also: impl Fn(char) -> bool) -> ShownPath {
    let shows = |c: char| is_drawable_char(c) && also(c);
    let coded = bytes
        .utf8_chunks()
        .any(|chunk| !chunk.invalid().is_empty() || chunk.valid().chars().any(|c| !shows(c)));
    if !coded {
        return ShownPath {
            text: String::from_utf8_lossy(bytes).into_owned(),
            coded: false,
        };
    }
    let mut text = String::new();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                text.push_str("\\\\");
            } else if shows(c) {
                text.push(c);
            } else {
                text.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
            }
        }
        for byte in chunk.invalid() {
            text.push_str(&format!("\\x{{{byte:02X}}}"));
        }
    }
    ShownPath { text, coded: true }
}

/// Whether `text` is a payload digest: `sha256:` and exactly 64 lowercase hex
/// digits (the lanes2 `payload-digest` alphabet).
pub fn is_payload_digest(text: &str) -> bool {
    check_digest(text).is_ok()
}

/// Whether `text` is a canonical UUIDv7 in lowercase hyphenated form.
pub fn is_operation_id(text: &str) -> bool {
    check_operation_id(text).is_ok()
}

/// A bound a value refused.
///
/// The `Display` text of every variant starts with `bound:`, and
/// [`BoundError::from_message`] reads that text back. A decoder that only
/// sees the text of a serde error (the `rocket.app/1` codec) recovers the
/// typed error that way.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BoundError {
    /// An empty value where one is required.
    #[error("bound: empty value")]
    Empty,
    /// A string longer than its bound, in bytes.
    #[error("bound: {len} bytes exceed the {max}-byte bound")]
    TooLong {
        /// The bound.
        max: usize,
        /// The refused length.
        len: usize,
    },
    /// A character outside the value's alphabet. `byte_or_char` names the
    /// first offending character as `U+XXXX`, or says that the value ended
    /// early.
    #[error("bound: {alphabet} alphabet refuses {byte_or_char}")]
    Alphabet {
        /// One of [`ALPHABET_TOKEN`], [`ALPHABET_TEXT`],
        /// [`ALPHABET_PAYLOAD_DIGEST`], [`ALPHABET_OWNER_CODE`] or
        /// [`ALPHABET_PERSON_LABEL`].
        alphabet: &'static str,
        /// The offending character, or `a short value`.
        byte_or_char: String,
    },
    /// More list items than the bound. A decoder stops at the first item
    /// beyond the bound, so `len` is then the bound plus one.
    #[error("bound: {len} items exceed the bound of {max}")]
    TooMany {
        /// The bound.
        max: usize,
        /// The refused count.
        len: usize,
    },
    /// Not a canonical UUIDv7 in lowercase hyphenated form.
    #[error("bound: not a canonical UUIDv7 operation id")]
    NotAnOperationId,
    /// An integer outside its declared range (a page or byte limit).
    #[error("bound: {value} is outside {min}..={max}")]
    OutOfRange {
        /// Smallest accepted value.
        min: u64,
        /// Largest accepted value.
        max: u64,
        /// The refused value.
        value: u64,
    },
}

const SHORT_VALUE: &str = "a short value";

impl BoundError {
    /// Read back the `Display` text of a bound error, or `None` when `message`
    /// is not one. This is the exact inverse of `Display`.
    pub fn from_message(message: &str) -> Option<BoundError> {
        let rest = message.strip_prefix("bound: ")?;
        if rest == "empty value" {
            return Some(BoundError::Empty);
        }
        if rest == "not a canonical UUIDv7 operation id" {
            return Some(BoundError::NotAnOperationId);
        }
        if let Some((alphabet, byte_or_char)) = rest.split_once(" alphabet refuses ") {
            let alphabet = [
                ALPHABET_TOKEN,
                ALPHABET_TEXT,
                ALPHABET_PAYLOAD_DIGEST,
                ALPHABET_OWNER_CODE,
                ALPHABET_PERSON_LABEL,
            ]
            .into_iter()
            .find(|known| *known == alphabet)?;
            return Some(BoundError::Alphabet {
                alphabet,
                byte_or_char: byte_or_char.to_owned(),
            });
        }
        if let Some((len, max)) = rest.split_once(" bytes exceed the ") {
            let max = max.strip_suffix("-byte bound")?;
            return Some(BoundError::TooLong {
                max: max.parse().ok()?,
                len: len.parse().ok()?,
            });
        }
        if let Some((len, max)) = rest.split_once(" items exceed the bound of ") {
            return Some(BoundError::TooMany {
                max: max.parse().ok()?,
                len: len.parse().ok()?,
            });
        }
        let (value, range) = rest.split_once(" is outside ")?;
        let (min, max) = range.split_once("..=")?;
        Some(BoundError::OutOfRange {
            min: min.parse().ok()?,
            max: max.parse().ok()?,
            value: value.parse().ok()?,
        })
    }
}

fn describe(c: char) -> String {
    format!("U+{:04X}", u32::from(c))
}

fn check_length(value: &str, max: usize) -> Result<(), BoundError> {
    if value.is_empty() {
        return Err(BoundError::Empty);
    }
    if value.len() > max {
        return Err(BoundError::TooLong {
            max,
            len: value.len(),
        });
    }
    Ok(())
}

fn check_token(value: &str, max: usize) -> Result<(), BoundError> {
    check_length(value, max)?;
    match value
        .chars()
        .find(|c| !u8::try_from(*c).is_ok_and(is_token_byte))
    {
        Some(c) => Err(BoundError::Alphabet {
            alphabet: ALPHABET_TOKEN,
            byte_or_char: describe(c),
        }),
        None => Ok(()),
    }
}

fn check_owner_code(value: &str) -> Result<(), BoundError> {
    check_length(value, NAME_MAX_BYTES)?;
    let bytes = value.as_bytes();
    let valid = bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_');
    if valid {
        Ok(())
    } else {
        let offending = bytes
            .iter()
            .enumerate()
            .find_map(|(index, byte)| {
                let accepted = if index == 0 {
                    byte.is_ascii_lowercase()
                } else {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_'
                };
                (!accepted).then(|| char::from(*byte))
            })
            .unwrap_or('\0');
        Err(BoundError::Alphabet {
            alphabet: ALPHABET_OWNER_CODE,
            byte_or_char: describe(offending),
        })
    }
}

fn check_text(value: &str, max: usize) -> Result<(), BoundError> {
    check_length(value, max)?;
    match value.chars().find(|c| !is_text_char(*c)) {
        Some(c) => Err(BoundError::Alphabet {
            alphabet: ALPHABET_TEXT,
            byte_or_char: describe(c),
        }),
        None => Ok(()),
    }
}

/// The bytes `value` takes inside a JSON string as this crate's encoder
/// (serde_json) writes it, without the two quotes: `"` and `\\` take two
/// bytes, as do newline, tab, carriage return, backspace and form feed;
/// every other control character below U+0020 takes six (`\\u00XX`); every
/// other character takes its UTF-8 bytes. A text's bound by its encoded
/// length (row 4's bounds, integration 29 Nov 2026) is read from here.
pub fn json_encoded_len(value: &str) -> usize {
    value
        .chars()
        .map(|c| match c {
            '"' | '\\' | '\n' | '\t' | '\r' | '\u{8}' | '\u{c}' => 2,
            c if u32::from(c) < 0x20 => 6,
            c => c.len_utf8(),
        })
        .sum()
}

fn check_encoded_text(value: &str, max: usize) -> Result<(), BoundError> {
    check_text(value, max)?;
    let len = json_encoded_len(value);
    if len > max {
        return Err(BoundError::TooLong { max, len });
    }
    Ok(())
}

fn check_person_label(value: &str) -> Result<(), BoundError> {
    check_text(value, LABEL_MAX_BYTES)?;
    match value.chars().find(|c| is_direction_control(*c)) {
        Some(c) => Err(BoundError::Alphabet {
            alphabet: ALPHABET_PERSON_LABEL,
            byte_or_char: describe(c),
        }),
        None => Ok(()),
    }
}

fn check_digest(value: &str) -> Result<(), BoundError> {
    check_length(value, DIGEST_BYTES)?;
    for (index, c) in value.chars().enumerate() {
        let accepted = match DIGEST_PREFIX.as_bytes().get(index) {
            Some(expected) => u32::from(c) == u32::from(*expected),
            None => c.is_ascii_digit() || ('a'..='f').contains(&c),
        };
        if !accepted {
            return Err(BoundError::Alphabet {
                alphabet: ALPHABET_PAYLOAD_DIGEST,
                byte_or_char: describe(c),
            });
        }
    }
    if value.len() < DIGEST_BYTES {
        return Err(BoundError::Alphabet {
            alphabet: ALPHABET_PAYLOAD_DIGEST,
            byte_or_char: SHORT_VALUE.to_owned(),
        });
    }
    Ok(())
}

fn check_operation_id(value: &str) -> Result<(), BoundError> {
    check_length(value, OPERATION_ID_BYTES)?;
    let bytes = value.as_bytes();
    let canonical = bytes.len() == OPERATION_ID_BYTES
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            // RFC 9562: the version nibble of a UUIDv7 is 7, and the variant
            // bits are 10, so the first digit of the fourth group is 8 to b.
            14 => *byte == b'7',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        });
    if canonical {
        Ok(())
    } else {
        Err(BoundError::NotAnOperationId)
    }
}

/// A string type checked by one of the alphabets above.
trait WireStr: Sized {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result;
    fn parse_wire(value: &str) -> Result<Self, BoundError>;
}

/// Decodes a bounded string from a borrowed `&str`, so an over-long value is
/// refused before it is copied.
struct StrVisitor<T>(PhantomData<T>);

impl<T: WireStr> Visitor<'_> for StrVisitor<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        T::expecting(f)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<T, E> {
        T::parse_wire(value).map_err(E::custom)
    }
}

fn deserialize_str<'de, D: Deserializer<'de>, T: WireStr>(deserializer: D) -> Result<T, D::Error> {
    deserializer.deserialize_str(StrVisitor::<T>(PhantomData))
}

macro_rules! string_type {
    ($name:ident $(<const $max:ident: usize>)?, $check:expr) => {
        impl$(<const $max: usize>)? $name$(<$max>)? {
            /// Validate and wrap `value`.
            pub fn new(value: &str) -> Result<Self, BoundError> {
                $check(value)?;
                Ok(Self(value.to_owned()))
            }

            /// The validated text.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The validated text, unwrapped.
            pub fn into_string(self) -> String {
                self.0
            }
        }

        impl$(<const $max: usize>)? TryFrom<String> for $name$(<$max>)? {
            type Error = BoundError;

            fn try_from(value: String) -> Result<Self, BoundError> {
                $check(&value)?;
                Ok(Self(value))
            }
        }

        impl$(<const $max: usize>)? TryFrom<&str> for $name$(<$max>)? {
            type Error = BoundError;

            fn try_from(value: &str) -> Result<Self, BoundError> {
                Self::new(value)
            }
        }

        impl$(<const $max: usize>)? AsRef<str> for $name$(<$max>)? {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl$(<const $max: usize>)? fmt::Display for $name$(<$max>)? {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl$(<const $max: usize>)? Serialize for $name$(<$max>)? {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de $(, const $max: usize)?> Deserialize<'de> for $name$(<$max>)? {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserialize_str(deserializer)
            }
        }
    };
}

impl<const MAX: usize> WireStr for Token<MAX> {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a token of at most {MAX} bytes")
    }

    fn parse_wire(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl WireStr for OwnerCode {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a lowercase snake_case owner code of at most 64 bytes")
    }

    fn parse_wire(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl<const MAX: usize> WireStr for Text<MAX> {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a text of at most {MAX} bytes")
    }

    fn parse_wire(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl<const MAX: usize> WireStr for EncodedText<MAX> {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a text of at most {MAX} bytes once encoded")
    }

    fn parse_wire(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl WireStr for PersonLabel {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "a label of at most {LABEL_MAX_BYTES} bytes with no direction override or isolate"
        )
    }

    fn parse_wire(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl WireStr for Digest {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256: and 64 lowercase hex digits")
    }

    fn parse_wire(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

impl WireStr for OperationId {
    fn expecting(f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a UUIDv7 in lowercase hyphenated form")
    }

    fn parse_wire(value: &str) -> Result<Self, BoundError> {
        Self::new(value)
    }
}

/// A non-empty string of at most `MAX` bytes of visible ASCII other than `"`
/// and `\`: identifiers, names and opaque tokens (`x-lanes-alphabet:
/// token`). A token never needs a JSON escape.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token<const MAX: usize>(String);

string_type!(Token<const MAX: usize>, |value: &str| check_token(value, MAX));

/// A refusing authority's lowercase snake_case word, at most 64 bytes.
///
/// This is separate from [`Token`] because owner words have a narrower
/// alphabet: they start with a lowercase letter and continue with lowercase
/// letters, digits or underscores.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerCode(String);

string_type!(OwnerCode, check_owner_code);

/// A non-empty string of at most `MAX` bytes with no control character other
/// than newline and tab: labels, reasons and content (`x-lanes-alphabet:
/// text`). Empty content is spelled by absence (`null`), never by an empty
/// string.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Text<const MAX: usize>(String);

string_type!(Text<const MAX: usize>, |value: &str| check_text(value, MAX));

#[cfg(feature = "test-support")]
impl<const MAX: usize> Text<MAX> {
    /// Wrap a deliberately malformed text value for an integration-test double.
    ///
    /// Production callers must use [`Text::new`], which enforces the wire bound
    /// and alphabet. Test doubles use this only to inject provider data that the
    /// owner under test must refuse.
    #[doc(hidden)]
    pub fn from_unchecked_for_test(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

/// A [`Text`] bounded by its encoded length: non-empty, no control
/// character other than newline and tab, and at most `MAX` bytes once
/// written inside a JSON string ([`json_encoded_len`]), so a document of
/// such texts keeps its frame bound whatever characters they hold (row 4's
/// bounds, integration 29 Nov 2026). The wire shape is a plain string.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EncodedText<const MAX: usize>(String);

string_type!(EncodedText<const MAX: usize>, |value: &str| check_encoded_text(value, MAX));

impl<const MAX: usize> EncodedText<MAX> {
    /// The bytes this text takes inside a JSON string.
    pub fn encoded_len(&self) -> usize {
        json_encoded_len(&self.0)
    }

    /// `value` as a declared cut: each character outside the text alphabet
    /// becomes U+FFFD, then the text is cut on a character boundary at its
    /// encoded length, never inside a character or an escape. The flag is
    /// true only when nothing was replaced or cut. `None` when nothing is
    /// left to show (an empty value).
    pub fn cut(value: &str) -> Option<(Self, bool)> {
        let mut whole = true;
        let mut kept = String::new();
        let mut used = 0_usize;
        for c in value.chars() {
            let c = if is_text_char(c) {
                c
            } else {
                whole = false;
                char::REPLACEMENT_CHARACTER
            };
            let width = json_encoded_len(c.encode_utf8(&mut [0_u8; 4]));
            if used.saturating_add(width) > MAX {
                whole = false;
                break;
            }
            used += width;
            kept.push(c);
        }
        if kept.is_empty() {
            return None;
        }
        Self::new(&kept).ok().map(|text| (text, whole))
    }
}

impl<const MAX: usize> Text<MAX> {
    /// The bytes this text takes inside a JSON string ([`json_encoded_len`]).
    pub fn encoded_len(&self) -> usize {
        json_encoded_len(&self.0)
    }
}

/// A label a person writes and another person may read: a session's custom
/// name, a conversation's project label, a lane's label, a board title
/// (Lanes W22; MA-0016 section 8.6: integration owns the shared label type,
/// and the service refuses a failing label before storing it).
///
/// It is a [`Label`] (non-empty, at most [`LABEL_MAX_BYTES`], no control
/// character other than newline and tab) that also refuses the nine
/// direction controls ([`is_direction_control`]), so a label cannot reorder
/// the row or the sentence it is drawn in. The three direction marks
/// U+061C, U+200E and U+200F are kept. The wire shape is a plain string, as
/// a [`Label`]'s is; an earlier decoder reads every PersonLabel unchanged.
///
/// [`Label`] itself stays the general bounded text of the protocols (paths,
/// commands, tool summaries, previews), which may carry these characters as
/// content; drawing them safely is each surface's draw (hv-terminal's
/// DisplayText, W22a). Only members a person names take this type.
///
/// A stored value an earlier build wrote may fail the check: read an
/// optional stored member with [`PersonLabel::from_stored`] or
/// [`stored_person_label`], which read it as absent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PersonLabel(String);

string_type!(PersonLabel, check_person_label);

impl PersonLabel {
    /// Read a stored label that an earlier build may have written before
    /// the nine were refused (W22 rule 3, the mixed-version case). A value
    /// that passes is `Some`; a value that is a valid [`Label`] but holds
    /// one of the nine reads as absent (`None`); a value that was never a
    /// valid [`Label`] is still refused, because no build could write it.
    pub fn from_stored(value: &str) -> Result<Option<Self>, BoundError> {
        match Self::new(value) {
            Ok(label) => Ok(Some(label)),
            Err(BoundError::Alphabet {
                alphabet: ALPHABET_PERSON_LABEL,
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl From<PersonLabel> for Label {
    fn from(label: PersonLabel) -> Label {
        Text(label.0)
    }
}

/// A payload digest: `sha256:` and exactly 64 lowercase hex digits
/// (`x-lanes-alphabet: payload-digest`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Digest(String);

string_type!(Digest, check_digest);

/// An operation id: a UUIDv7 in canonical lowercase hyphenated form, 36
/// bytes (harness model HC-3 item 7). It identifies one logical invocation
/// across retries. The lanes2 subset has no `uuid` alphabet yet, so the
/// exported schema calls it a 36-byte token and the decoder checks the form.
///
/// This is the one definition of an operation id (AR-3, BEY-7629). Lanes
/// (`lanes_core::ident`), the classic lane bus (`throttle::lane_bus::lookup`)
/// and the platform lane-message owner
/// (`throttle_platform::repo::lane_messages`) re-export it and keep only
/// their own constructors and typed refusals. Equality, hashing and order
/// are the canonical text's, so ids order by issue time first.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(String);

string_type!(OperationId, check_operation_id);

/// The bits of a UUIDv7 `unix_ts_ms` field: 48.
const OPERATION_MS_MASK: u64 = (1 << 48) - 1;
/// The bits of a UUIDv7 `rand_a` field: 12.
const OPERATION_RAND_A_MASK: u16 = (1 << 12) - 1;
/// The bits of a UUIDv7 `rand_b` field: 62.
const OPERATION_RAND_B_MASK: u64 = (1 << 62) - 1;

impl OperationId {
    /// The UUIDv7 (RFC 9562 section 5.7) whose `unix_ts_ms` is the low 48
    /// bits of `unix_ms`, whose `rand_a` is the low 12 bits of `rand_a` and
    /// whose `rand_b` is the low 62 bits of `rand_b`, in canonical form. The
    /// version and variant bits are set here, so every input is an operation
    /// id. A caller that must refuse an issue time beyond 48 bits checks it
    /// before calling.
    pub fn from_fields(unix_ms: u64, rand_a: u16, rand_b: u64) -> Self {
        let value = (u128::from(unix_ms & OPERATION_MS_MASK) << 80)
            | (0x7_u128 << 76)
            | (u128::from(rand_a & OPERATION_RAND_A_MASK) << 64)
            | (0b10_u128 << 62)
            | u128::from(rand_b & OPERATION_RAND_B_MASK);
        let hex = format!("{value:032x}");
        Self(format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        ))
    }

    /// The 16 bytes of the UUID in network order (RFC 9562 section 4), the
    /// binary form a UUID column stores.
    pub fn to_bytes(&self) -> [u8; 16] {
        self.0
            .bytes()
            .filter(|byte| *byte != b'-')
            .fold(0_u128, |value, byte| {
                (value << 4) | u128::from(operation_hex_digit(byte))
            })
            .to_be_bytes()
    }

    /// The issue time in Unix milliseconds: the first 48 bits.
    pub fn issued_ms(&self) -> u64 {
        let bytes = self.to_bytes();
        u64::from_be_bytes([
            0, 0, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
        ])
    }
}

/// The value of one hex digit of a checked operation id. The check admits
/// only `0-9` and `a-f` there, so the last arm is never taken.
fn operation_hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => 0,
    }
}

/// A list of at most `MAX` items. Decoding refuses the first item beyond the
/// bound instead of collecting the whole array.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedVec<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> BoundedVec<T, MAX> {
    /// Validate and wrap `items`.
    pub fn new(items: Vec<T>) -> Result<Self, BoundError> {
        if items.len() > MAX {
            return Err(BoundError::TooMany {
                max: MAX,
                len: items.len(),
            });
        }
        Ok(Self(items))
    }

    /// An empty list.
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    /// The items.
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    /// The items, unwrapped.
    pub fn into_inner(self) -> Vec<T> {
        self.0
    }
}

impl<T, const MAX: usize> Default for BoundedVec<T, MAX> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<T, const MAX: usize> Deref for BoundedVec<T, MAX> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T, const MAX: usize> TryFrom<Vec<T>> for BoundedVec<T, MAX> {
    type Error = BoundError;

    fn try_from(items: Vec<T>) -> Result<Self, BoundError> {
        Self::new(items)
    }
}

impl<T, const MAX: usize> IntoIterator for BoundedVec<T, MAX> {
    type Item = T;
    type IntoIter = std::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<'a, T, const MAX: usize> IntoIterator for &'a BoundedVec<T, MAX> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<T: Serialize, const MAX: usize> Serialize for BoundedVec<T, MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

struct BoundedVecVisitor<T, const MAX: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for BoundedVecVisitor<T, MAX> {
    type Value = BoundedVec<T, MAX>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an array of at most {MAX} items")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX));
        while let Some(item) = seq.next_element()? {
            if items.len() == MAX {
                return Err(de::Error::custom(BoundError::TooMany {
                    max: MAX,
                    len: MAX + 1,
                }));
            }
            items.push(item);
        }
        Ok(BoundedVec(items))
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for BoundedVec<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX>(PhantomData))
    }
}

/// A count from 1 to `MAX`: the `limit` of a page read. Zero and anything
/// above `MAX` are refused, never clamped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Limit<const MAX: usize>(u32);

impl<const MAX: usize> Limit<MAX> {
    /// Validate and wrap `value`.
    pub fn new(value: u32) -> Result<Self, BoundError> {
        let accepted = usize::try_from(value).is_ok_and(|count| (1..=MAX).contains(&count));
        if accepted {
            Ok(Self(value))
        } else {
            Err(BoundError::OutOfRange {
                min: 1,
                max: u64::try_from(MAX).unwrap_or(u64::MAX),
                value: u64::from(value),
            })
        }
    }

    /// The count.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl<const MAX: usize> Serialize for Limit<MAX> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(self.0)
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for Limit<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u32::deserialize(deserializer)?;
        Self::new(value).map_err(de::Error::custom)
    }
}

/// An engine incarnation. An engine restart is a new generation (PRD
/// section 5B.4), and a request that names an older one is refused.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Generation(pub u64);

impl Generation {
    /// The generation after this one.
    pub fn successor(self) -> Generation {
        Generation(self.0.saturating_add(1))
    }
}

/// The revision of a thread or of a server request. A writer names the
/// revision it expects, and a stale one is refused (PRD section 5B.12).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Revision(pub u64);

impl Revision {
    /// The revision after this one.
    pub fn successor(self) -> Revision {
        Revision(self.0.saturating_add(1))
    }
}

/// An identifier: a token of at most [`ID_MAX_BYTES`].
pub type Id = Token<ID_MAX_BYTES>;
/// A short name: a token of at most [`NAME_MAX_BYTES`].
pub type Name = Token<NAME_MAX_BYTES>;
/// A display label: a text of at most [`LABEL_MAX_BYTES`].
pub type Label = Text<LABEL_MAX_BYTES>;
/// Short free text: a text of at most [`TEXT_MAX_BYTES`].
pub type ShortText = Text<TEXT_MAX_BYTES>;
/// One content chunk: a text of at most [`CONTENT_MAX_BYTES`].
pub type Content = Text<CONTENT_MAX_BYTES>;
/// An opaque token, such as a cursor: a token of at most [`OPAQUE_MAX_BYTES`].
pub type Opaque = Token<OPAQUE_MAX_BYTES>;

/// Largest SQL identifier, in bytes: PostgreSQL's `NAMEDATALEN` (64) minus
/// one. PostgreSQL truncates a longer name silently, so [`SqlIdent`] refuses
/// it instead.
pub const SQL_IDENT_MAX_BYTES: usize = 63;

/// Whether `name` is a SQL identifier that [`SqlIdent::new`] accepts:
/// `^[a-z_][a-z0-9_]{0,62}$`, 1 to [`SQL_IDENT_MAX_BYTES`] bytes. For a
/// caller that only tests a name; a caller that puts the name into SQL text
/// holds a [`SqlIdent`] and writes [`SqlIdent::quoted`].
pub fn is_sql_identifier(name: &str) -> bool {
    check_sql_ident(name).is_ok()
}

/// Why a name is not a [`SqlIdent`]. Each variant has a snake_case word,
/// [`SqlIdentError::code`]: `empty`, `too_long`, `invalid_start` or
/// `invalid_byte`. The messages name the offending byte and its offset,
/// never the refused text.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SqlIdentError {
    /// The name is empty.
    #[error("sql identifier: empty")]
    Empty,
    /// The name is longer than [`SQL_IDENT_MAX_BYTES`].
    #[error("sql identifier: {len} bytes exceed the {max}-byte bound")]
    TooLong {
        /// The bound, [`SQL_IDENT_MAX_BYTES`].
        max: usize,
        /// The refused length, in bytes.
        len: usize,
    },
    /// The first byte is not `a-z` or `_` (an uppercase letter, a digit, a
    /// quote, a space or a non-ASCII byte).
    #[error("sql identifier: byte 0x{byte:02x} cannot start a name (a-z or _)")]
    InvalidStart {
        /// The first byte.
        byte: u8,
    },
    /// A later byte is not `a-z`, `0-9` or `_`.
    #[error("sql identifier: byte 0x{byte:02x} at offset {offset} is outside a-z, 0-9 and _")]
    InvalidByte {
        /// The byte offset of the first offending byte.
        offset: usize,
        /// The offending byte.
        byte: u8,
    },
}

impl SqlIdentError {
    /// The variant's snake_case word: `empty`, `too_long`, `invalid_start`
    /// or `invalid_byte`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::TooLong { .. } => "too_long",
            Self::InvalidStart { .. } => "invalid_start",
            Self::InvalidByte { .. } => "invalid_byte",
        }
    }
}

fn check_sql_ident(name: &str) -> Result<(), SqlIdentError> {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(SqlIdentError::Empty);
    };
    if bytes.len() > SQL_IDENT_MAX_BYTES {
        return Err(SqlIdentError::TooLong {
            max: SQL_IDENT_MAX_BYTES,
            len: bytes.len(),
        });
    }
    if !(first.is_ascii_lowercase() || first == b'_') {
        return Err(SqlIdentError::InvalidStart { byte: first });
    }
    for (offset, &byte) in bytes.iter().enumerate().skip(1) {
        if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_') {
            return Err(SqlIdentError::InvalidByte { offset, byte });
        }
    }
    Ok(())
}

/// A SQL identifier: a PostgreSQL role, database, schema, table or column
/// name that SQL text names, the one reviewed quoting helper of decision
/// L25.6 (b) (BEY-7873).
///
/// The rule is `^[a-z_][a-z0-9_]{0,62}$`: 1 to [`SQL_IDENT_MAX_BYTES`] bytes
/// (PostgreSQL's `NAMEDATALEN` minus one), a lowercase ASCII letter or `_`,
/// then lowercase ASCII letters, digits or `_`. It refuses an empty name, an
/// uppercase letter, a leading digit, a quote, a space and every other byte,
/// so a name never needs an escape and [`SqlIdent::quoted`] only wraps it in
/// `"`. Quoting keeps a name that is also a keyword (`user`) a name.
///
/// Only identifiers enter SQL text, and only through [`SqlIdent::quoted`].
/// Values never enter SQL text: they bind as `$n` parameters.
///
/// ```
/// use hv_contracts::ident::SqlIdent;
///
/// let table = SqlIdent::new("usage_facts")?;
/// let sql = format!("SELECT count(*) FROM {} WHERE id = $1", table.quoted());
/// assert_eq!(sql, "SELECT count(*) FROM \"usage_facts\" WHERE id = $1");
/// # Ok::<(), hv_contracts::ident::SqlIdentError>(())
/// ```
///
/// `SqlIdent` has no `Display`, so the bare name cannot be interpolated by
/// accident; this does not compile:
///
/// ```compile_fail,E0277
/// use hv_contracts::ident::SqlIdent;
///
/// let table = SqlIdent::new("usage_facts")?;
/// let sql = format!("SELECT count(*) FROM {}", table);
/// # Ok::<(), hv_contracts::ident::SqlIdentError>(())
/// ```
///
/// Decoding validates (`#[serde(try_from = "String")]`), so no decoded value
/// breaks the rule.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SqlIdent(String);

impl SqlIdent {
    /// Check `name` against the rule and wrap it.
    pub fn new(name: &str) -> Result<SqlIdent, SqlIdentError> {
        check_sql_ident(name)?;
        Ok(SqlIdent(name.to_owned()))
    }

    /// The name as written, unquoted.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name as a quoted SQL identifier, `"name"`: the only form in which
    /// a name enters SQL text. The rule excludes `"`, so nothing is escaped.
    pub fn quoted(&self) -> String {
        format!("\"{}\"", self.0)
    }
}

impl TryFrom<String> for SqlIdent {
    type Error = SqlIdentError;

    fn try_from(name: String) -> Result<SqlIdent, SqlIdentError> {
        check_sql_ident(&name)?;
        Ok(SqlIdent(name))
    }
}

impl From<SqlIdent> for String {
    fn from(name: SqlIdent) -> String {
        name.0
    }
}

/// Deserialize an `Option` that must be present on the wire, as `null` or a
/// value. Serde's default treats a missing `Option` member as `None`; the
/// lanes2 subset requires every member (FC-T1: a member that may be null is
/// always present), so every optional wire field uses this.
pub(crate) fn nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Deserialize an additive `Option` member whose one spelling of `None` is
/// absence: with `#[serde(default, skip_serializing_if = "Option::is_none")]`
/// a missing member reads `None`, a present member must hold a value, and a
/// present `null` is refused, so the member has exactly one encoding. A
/// document written before the member decodes unchanged and re-encodes byte
/// for byte (the wave-1 contract's additive members on `hv.inference/1`).
/// Public so a crate that carries a contract type as an additive member
/// (hv-control's TaskSpec and its admission plan) decodes it the same way.
pub fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Deserialize an optional STORED [`PersonLabel`] member (W22 rule 3): a
/// missing member or `null` reads `None`, a label that passes reads `Some`,
/// and a label an earlier build wrote with one of the nine direction
/// controls reads `None` (absent), so the record still decodes. A value that
/// was never a valid [`Label`] is refused. Use it on a stored record's
/// reader with `#[serde(default)]`, never on a write road: a write road
/// refuses the label with [`PersonLabel::new`]. A record re-encoded after
/// this read no longer carries the failing label.
pub fn stored_person_label<'de, D>(deserializer: D) -> Result<Option<PersonLabel>, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<Label>::deserialize(deserializer)? {
        None => Ok(None),
        Some(label) => PersonLabel::from_stored(label.as_str()).map_err(de::Error::custom),
    }
}

/// Deserialize an additive flag whose one spelling of `false` is absence:
/// with `#[serde(default, skip_serializing_if = "std::ops::Not::not")]` a
/// missing member reads `false`, a present member must be `true`, and a
/// present `false` or `null` is refused, so the flag has exactly one
/// encoding (record word 4's absent-only rule: a present empty value is
/// refused where empty means none). A document written before the member
/// decodes unchanged and re-encodes byte for byte.
pub fn only_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    if bool::deserialize(deserializer)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(
            "a flag written only when set is never written `false`",
        ))
    }
}

#[cfg(test)]
mod tests {
    /// The shown forms of a path (moved with shown_path from hv-node-runtime, 27 Nov 2026): a drawable path is
    /// unchanged; a character that cannot be shown is its code, a byte that is no text is its code, a backslash
    /// is doubled once coded; a received U+FFFD is coded, while one on disk is drawn.
    #[cfg(unix)]
    #[test]
    fn a_path_is_shown_unchanged_or_as_codes_that_read_back_to_it() {
        use std::os::unix::ffi::OsStrExt;
        let plain = super::shown_path(std::path::Path::new("/h/a b/ö"));
        assert_eq!((plain.text.as_str(), plain.coded), ("/h/a b/ö", false));
        let bidi = super::shown_path(std::path::Path::new("/h/a\u{202E}b"));
        assert_eq!((bidi.text.as_str(), bidi.coded), ("/h/a\\u{202E}b", true));
        let byte = super::shown_path(std::path::Path::new(std::ffi::OsStr::from_bytes(
            b"/h/\xffx\\",
        )));
        assert_eq!((byte.text.as_str(), byte.coded), ("/h/\\x{FF}x\\\\", true));
        let received = super::shown_received_path("/h/a\u{fffd}b");
        assert_eq!(
            (received.text.as_str(), received.coded),
            ("/h/a\\u{FFFD}b", true)
        );
        assert!(!super::shown_path(std::path::Path::new("/h/a\u{fffd}b")).coded);
    }

    use super::{
        ALPHABET_PERSON_LABEL, ALPHABET_TEXT, BoundError, LABEL_MAX_BYTES, Label, PersonLabel,
        SQL_IDENT_MAX_BYTES, SqlIdent, SqlIdentError, is_sql_identifier, stored_person_label,
    };

    /// The nine direction controls W22 refuses, in code point order.
    const NINE: [char; 9] = [
        '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}',
    ];

    /// Lanes W22 rules 1 and 2 (MA-0016 section 8.6): a person label refuses
    /// each of the nine with the person-label alphabet and names the code
    /// point; the three marks pass byte for byte; the code points beside the
    /// nine are kept; C0, DEL and C1 stay refused by the text alphabet.
    #[test]
    fn a_person_label_refuses_the_nine_direction_controls_and_keeps_the_marks() {
        for ch in NINE {
            let label = format!("ab{ch}cd");
            let expected = BoundError::Alphabet {
                alphabet: ALPHABET_PERSON_LABEL,
                byte_or_char: format!("U+{:04X}", u32::from(ch)),
            };
            assert_eq!(
                PersonLabel::new(&label),
                Err(expected.clone()),
                "OBSERVED U+{:04X} accepted in a person label; EXPECTED the person-label refusal",
                u32::from(ch)
            );
            assert_eq!(
                BoundError::from_message(&expected.to_string()),
                Some(expected)
            );
            // The general label keeps it: it is content there, drawn safely.
            assert!(Label::new(&label).is_ok(), "U+{:04X}", u32::from(ch));
        }
        let marks = "a\u{61c}b\u{200e}c\u{200f}d";
        let kept = PersonLabel::new(marks).map(|label| label.into_string());
        assert_eq!(kept.as_deref().map(str::as_bytes), Ok(marks.as_bytes()));
        let beside = "a\u{2029}b\u{202f}c\u{2065}d\u{206a}e\u{2029}";
        assert_eq!(
            PersonLabel::new(beside).map(|label| label.into_string()),
            Ok(beside.to_owned())
        );
        for refused in ["a\u{0}b", "a\u{1b}[31m", "a\u{7f}", "a\u{80}", "a\u{9f}"] {
            assert!(
                matches!(
                    PersonLabel::new(refused),
                    Err(BoundError::Alphabet {
                        alphabet: ALPHABET_TEXT,
                        ..
                    })
                ),
                "{refused:?}"
            );
        }
        let longest = "a".repeat(LABEL_MAX_BYTES);
        assert!(PersonLabel::new(&longest).is_ok());
        assert_eq!(
            PersonLabel::new(&format!("{longest}a")),
            Err(BoundError::TooLong {
                max: LABEL_MAX_BYTES,
                len: LABEL_MAX_BYTES + 1,
            })
        );
        assert_eq!(PersonLabel::new(""), Err(BoundError::Empty));
    }

    /// The decoder is the write side's judge: a document carrying one of the
    /// nine is refused; the encoding is a label's, byte for byte (W22 rule 6:
    /// an earlier decoder meets nothing new).
    #[test]
    fn a_person_label_decodes_strictly_and_encodes_as_a_label() {
        for ch in NINE {
            let document = serde_json::to_string(&format!("x{ch}y")).expect("a string");
            assert!(
                serde_json::from_str::<PersonLabel>(&document).is_err(),
                "OBSERVED U+{:04X} decoded into a person label; EXPECTED a refusal",
                u32::from(ch)
            );
        }
        let label = PersonLabel::new("Q4 board \u{200f}review").expect("a label");
        let encoded = serde_json::to_string(&label).expect("encodes");
        let as_label = serde_json::to_string(&Label::from(label.clone())).expect("encodes");
        assert_eq!(encoded, as_label);
        let earlier: Label = serde_json::from_str(&encoded).expect("an earlier decoder reads it");
        assert_eq!(earlier.as_str(), label.as_str());
        let decoded: PersonLabel = serde_json::from_str(&encoded).expect("decodes");
        assert_eq!(decoded, label);
    }

    /// W22 rules 3 and 6, the mixed-version case: a tightened reader meets a
    /// label an earlier build stored with one of the nine. The optional
    /// member reads as absent and the record still decodes; a value no build
    /// could write is still refused; a passing value is kept.
    #[test]
    fn a_stored_person_label_with_a_direction_control_reads_as_absent() {
        #[derive(serde::Deserialize, Debug)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            id: u32,
            #[serde(default, deserialize_with = "stored_person_label")]
            custom_name: Option<PersonLabel>,
        }
        // The documents are decoded from text, as a store's reader does (no
        // dynamic value in this module: schema_subset's scan).
        let record = |id: u32, name: Option<&str>| match name {
            Some(name) => format!(
                "{{\"id\":{id},\"custom_name\":{}}}",
                serde_json::to_string(name).expect("a JSON string")
            ),
            None => format!("{{\"id\":{id}}}"),
        };
        for ch in NINE {
            let written = format!("pay{ch}lexe.fdp");
            let stored: Stored =
                serde_json::from_str(&record(7, Some(&written))).expect("the record decodes");
            assert_eq!(stored.id, 7);
            assert!(
                stored.custom_name.is_none(),
                "OBSERVED U+{:04X} read from the store as a label; EXPECTED absent",
                u32::from(ch)
            );
            assert_eq!(PersonLabel::from_stored(&written), Ok(None));
        }
        let kept: Stored = serde_json::from_str(&record(1, Some("Inbox"))).expect("decodes");
        assert_eq!(
            kept.custom_name.as_ref().map(PersonLabel::as_str),
            Some("Inbox")
        );
        let missing: Stored = serde_json::from_str(&record(2, None)).expect("absent");
        assert!(missing.custom_name.is_none());
        let null: Stored = serde_json::from_str("{\"id\":3,\"custom_name\":null}").expect("null");
        assert!(null.custom_name.is_none());
        for never in ["", "a\u{1b}b"] {
            assert!(
                serde_json::from_str::<Stored>(&record(4, Some(never))).is_err(),
                "{never:?}"
            );
            assert!(PersonLabel::from_stored(never).is_err(), "{never:?}");
        }
    }

    #[test]
    fn sql_ident_accepts_the_rule() {
        let longest = "a".repeat(SQL_IDENT_MAX_BYTES);
        for name in ["a", "_", "abc_123", longest.as_str()] {
            let ident = SqlIdent::new(name).expect(name);
            assert_eq!(ident.as_str(), name);
            assert!(is_sql_identifier(name), "{name}");
        }
    }

    #[test]
    fn sql_ident_refuses_everything_else() {
        let too_long = "a".repeat(SQL_IDENT_MAX_BYTES + 1);
        let cases = [
            ("", "empty"),
            (too_long.as_str(), "too_long"),
            ("A", "invalid_start"),
            ("1a", "invalid_start"),
            ("a-b", "invalid_byte"),
            ("a\"b", "invalid_byte"),
            ("a b", "invalid_byte"),
            ("\u{e4}", "invalid_start"),
        ];
        for (name, expected) in cases {
            let code = SqlIdent::new(name).err().map(|error| error.code());
            assert_eq!(code, Some(expected), "{name:?}");
            assert!(!is_sql_identifier(name), "{name:?}");
        }
    }

    #[test]
    fn sql_ident_errors_name_the_offending_byte() {
        let too_long = "a".repeat(SQL_IDENT_MAX_BYTES + 1);
        assert_eq!(
            SqlIdent::new(&too_long),
            Err(SqlIdentError::TooLong { max: 63, len: 64 })
        );
        assert_eq!(
            SqlIdent::new("1a"),
            Err(SqlIdentError::InvalidStart { byte: b'1' })
        );
        assert_eq!(
            SqlIdent::new("ab\"c"),
            Err(SqlIdentError::InvalidByte {
                offset: 2,
                byte: b'"',
            })
        );
    }

    #[test]
    fn sql_ident_quotes_with_double_quotes() {
        let quoted = SqlIdent::new("foo").map(|name| name.quoted());
        assert_eq!(quoted.as_deref(), Ok("\"foo\""));
    }

    #[test]
    fn sql_ident_decoding_validates() {
        let decoded: SqlIdent = serde_json::from_str("\"abc_123\"").expect("a valid name");
        assert_eq!(decoded.as_str(), "abc_123");
        let encoded = serde_json::to_string(&decoded).ok();
        assert_eq!(encoded.as_deref(), Some("\"abc_123\""));
        for refused in ["\"\"", "\"A\"", "\"a b\"", "\"a\\\"b\""] {
            let decoded = serde_json::from_str::<SqlIdent>(refused);
            assert!(decoded.is_err(), "{refused}");
        }
    }
}
