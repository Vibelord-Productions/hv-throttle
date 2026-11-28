//! The one line the model service prints when its loader refuses its
//! configuration file, and the code it then exits with (VIBE-3641 follow-on
//! (1); one definition for both ends since VIBE-3798).
//!
//! # Who writes it and who reads it
//!
//! `hv-inferenced` ([`PROGRAM`]) writes the line as the last line of its
//! standard error and exits [`EXIT_CODE`]. The installation's supervisor
//! reads the last line of that role's log when the role exits with that
//! code, and holds the role with the file, the line and the reason until
//! `hyper setup` asks for a start again. Both ends go through
//! [`ConfigRefusal::to_line`] and [`ConfigRefusal::from_line`], so neither
//! holds a spelling of its own.
//!
//! # The bytes
//!
//! [`LINE_PREFIX`], then one JSON object, compact, with the members in the
//! order `line`, `path`, `path_hex`, `reason`. `line` is never left out: it
//! is `null` when the refusal is not about one line. `path_hex` alone is left
//! out when it does not apply, which is for every path that is valid text.
//! So a path that is valid text prints the bytes the builds before this
//! member print. `conformance/installation/config-refusal-line.txt` holds
//! two lines captured from the real program at 222fa2c2a278 (one with a
//! line, one without), and the tests pin them through both functions, both
//! ways.
//!
//! # The path, byte for byte
//!
//! `path` is the file's path as text, as it always was: a byte of the path
//! that is no text stands there as the replacement mark, so the path on disk
//! cannot be read back from it. For exactly such a path the record carries
//! `path_hex` too: the path's bytes, as lower-case hex. One path has one
//! spelling: `path_hex` stands only where the bytes are not valid text, and
//! the reader refuses a record whose `path_hex` decodes to valid text or
//! whose bytes do not read as `path`. A line without `path_hex` is read as
//! before, so a line an older program printed reads as it always did; the
//! mark in such a line is the reader's to show as what it is
//! ([`ConfigRefusal::for_path`], [`ConfigRefusal::path_bytes`]).
//!
//! During an update an older supervisor reads a newer model service's line,
//! and the reverse. So a member added to the record later is a format
//! change, readers first: this reader refuses a record with a member it does
//! not know, and an older supervisor that reads such a line holds nothing:
//! the person meets the row of a role that stopped and was not started
//! again, with no file, line or reason.
//!
//! # What the reader takes
//!
//! Every line a build prints. `path` and `reason` are bounded by bytes only
//! ([`REFUSAL_TEXT_MAX_BYTES`]) and refuse only NUL: a path or a loader's
//! sentence may hold a control character, and what is drawn of it is the
//! reader's own care (`ident::is_drawable_char` at the far end). The reason
//! may be empty. A record without `line` reads as one about no line. Where
//! `path_hex` stands, the bound is on the path's bytes ([`PATH_HEX_MAX_BYTES`]
//! hex digits), and `path`, where each byte that is no text is three bytes
//! of text, may hold up to [`LOSSY_PATH_MAX_BYTES`]. A line longer than
//! [`LINE_MAX_BYTES`] is refused unparsed.
//!
//! It is a log line between two programs of one release set, not a
//! document: it carries no schema id. This module holds no path, no clock
//! and no I/O.

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The program that prints the line: the file name of the model service's
/// role program.
pub const PROGRAM: &str = "hv-inferenced";

/// The code the program exits with after the line (the configuration code
/// of `sysexits.h`), so a reader beside it can tell a refused file from a
/// crash.
pub const EXIT_CODE: u8 = 78;

/// What stands before the record on the line.
pub const LINE_PREFIX: &str = "hv-inferenced configuration refused ";

/// The most bytes `path` or `reason` may hold.
pub const REFUSAL_TEXT_MAX_BYTES: usize = 4096;

/// The most hex digits `path_hex` may hold: a path of
/// [`REFUSAL_TEXT_MAX_BYTES`] bytes, two digits a byte.
pub const PATH_HEX_MAX_BYTES: usize = 2 * REFUSAL_TEXT_MAX_BYTES;

/// The most bytes `path` may hold where `path_hex` stands: a path of
/// [`REFUSAL_TEXT_MAX_BYTES`] bytes none of which is text, each written as
/// the three bytes of the replacement mark.
pub const LOSSY_PATH_MAX_BYTES: usize = 3 * REFUSAL_TEXT_MAX_BYTES;

/// The most bytes a line may hold; a longer one is refused unparsed. `path`
/// and `reason` with every byte of their source written as a six-byte JSON
/// escape, `path_hex` at its bound, the prefix, the largest line number and
/// the record's own marks fit.
pub const LINE_MAX_BYTES: usize = 2 * 6 * REFUSAL_TEXT_MAX_BYTES + PATH_HEX_MAX_BYTES + 256;

/// Why a text is no [`RefusalText`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RefusalTextError {
    /// Longer than [`REFUSAL_TEXT_MAX_BYTES`].
    #[error("refusal text: {len} bytes exceed the {max}-byte bound")]
    TooLong {
        /// The bound.
        max: usize,
        /// The refused length.
        len: usize,
    },
    /// It holds a NUL.
    #[error("refusal text: a NUL at byte {at}")]
    Nul {
        /// The byte offset of the first NUL.
        at: usize,
    },
}

/// The record's `reason`: at most [`REFUSAL_TEXT_MAX_BYTES`] bytes, any
/// character but NUL, possibly empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusalText(String);

fn check_refusal_text(value: &str) -> Result<(), RefusalTextError> {
    if value.len() > REFUSAL_TEXT_MAX_BYTES {
        return Err(RefusalTextError::TooLong {
            max: REFUSAL_TEXT_MAX_BYTES,
            len: value.len(),
        });
    }
    match value.bytes().position(|byte| byte == 0) {
        Some(at) => Err(RefusalTextError::Nul { at }),
        None => Ok(()),
    }
}

impl RefusalText {
    /// Check and wrap `value`.
    pub fn new(value: &str) -> Result<Self, RefusalTextError> {
        check_refusal_text(value)?;
        Ok(Self(value.to_owned()))
    }

    /// The checked text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RefusalText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for RefusalText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RefusalText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Checked;
        impl Visitor<'_> for Checked {
            type Value = RefusalText;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a text of at most {REFUSAL_TEXT_MAX_BYTES} bytes without a NUL"
                )
            }

            // The bound is checked on the borrowed text, before it is owned.
            fn visit_str<E: de::Error>(self, value: &str) -> Result<RefusalText, E> {
                RefusalText::new(value).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Checked)
    }
}

/// The record's `path`: the file's path as text, at most
/// [`LOSSY_PATH_MAX_BYTES`] bytes, any character but NUL. Whether it is
/// within [`REFUSAL_TEXT_MAX_BYTES`] where no `path_hex` stands is the
/// record's check.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PathText(String);

impl Serialize for PathText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PathText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Checked;
        impl Visitor<'_> for Checked {
            type Value = PathText;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "a path of at most {LOSSY_PATH_MAX_BYTES} bytes without a NUL"
                )
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<PathText, E> {
                if value.len() > LOSSY_PATH_MAX_BYTES || value.bytes().any(|byte| byte == 0) {
                    return Err(E::custom("a path over its bound, or with a NUL"));
                }
                Ok(PathText(value.to_owned()))
            }
        }
        deserializer.deserialize_str(Checked)
    }
}

/// The record's `path_hex`: the path's bytes as lower-case hex digits, an
/// even count of them, at least one byte and at most
/// [`PATH_HEX_MAX_BYTES`] digits.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PathHex(String);

impl PathHex {
    fn check(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= PATH_HEX_MAX_BYTES
            && value.len().is_multiple_of(2)
            && value
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
    }

    fn of(bytes: &[u8]) -> Self {
        Self(hex::encode(bytes))
    }

    fn bytes(&self) -> Vec<u8> {
        hex::decode(&self.0).expect("checked hex digits, an even count")
    }
}

impl Serialize for PathHex {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for PathHex {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Checked;
        impl Visitor<'_> for Checked {
            type Value = PathHex;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "an even run of at most {PATH_HEX_MAX_BYTES} lower-case hex digits"
                )
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<PathHex, E> {
                if !PathHex::check(value) {
                    return Err(E::custom(
                        "not an even run of lower-case hex digits within the bound",
                    ));
                }
                Ok(PathHex(value.to_owned()))
            }
        }
        deserializer.deserialize_str(Checked)
    }
}

/// The record on the line. The members are declared in the order the line
/// prints them. `line` is never skipped; `path_hex` alone is skipped, where
/// the path is valid text.
///
/// It is decoded through a private form of the same members, which refuses a
/// member it does not know, and then checked: a record whose `path` and
/// `path_hex` do not agree is refused by the decoder itself, whoever calls
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ConfigRefusalWire")]
pub struct ConfigRefusal {
    /// The file's line the refusal is about; `None` (`null` on the line)
    /// when it is not about one line.
    pub line: Option<u64>,
    /// The refused file as text, as the program names it.
    path: PathText,
    /// The refused file's bytes, where they are not valid text.
    #[serde(skip_serializing_if = "Option::is_none")]
    path_hex: Option<PathHex>,
    /// The loader's own sentence.
    pub reason: RefusalText,
}

/// The record as it stands on the line, before the check between its
/// members. A record without `line` reads as one about no line; one without
/// `path_hex` as a path that is its text.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigRefusalWire {
    line: Option<u64>,
    path: PathText,
    #[serde(default)]
    path_hex: Option<PathHex>,
    reason: RefusalText,
}

/// Why a decoded record is refused: its two members that name the path.
const PATH_MEMBERS_DISAGREE: &str = "refusal record: `path_hex` does not agree with `path`, or a `path` over its bound stands without it";

impl TryFrom<ConfigRefusalWire> for ConfigRefusal {
    type Error = &'static str;

    fn try_from(wire: ConfigRefusalWire) -> Result<Self, Self::Error> {
        let record = Self {
            line: wire.line,
            path: wire.path,
            path_hex: wire.path_hex,
            reason: wire.reason,
        };
        if record.path_agrees() {
            Ok(record)
        } else {
            Err(PATH_MEMBERS_DISAGREE)
        }
    }
}

impl ConfigRefusal {
    /// The record for the refused file whose path is `path`, the bytes the
    /// system names it by. A path that is valid text is written as that
    /// text alone, as every build before this member wrote it. A path with a
    /// byte that is no text is written as its lossy text and, beside it, as
    /// its bytes in hex, so the reader has the path itself.
    ///
    /// The writer never loses its line to a real path: the only errors are a
    /// path over [`REFUSAL_TEXT_MAX_BYTES`] bytes and a path with a NUL,
    /// neither of which a system call can name.
    pub fn for_path(
        path: &[u8],
        line: Option<u64>,
        reason: RefusalText,
    ) -> Result<Self, RefusalTextError> {
        if path.len() > REFUSAL_TEXT_MAX_BYTES {
            return Err(RefusalTextError::TooLong {
                max: REFUSAL_TEXT_MAX_BYTES,
                len: path.len(),
            });
        }
        if let Some(at) = path.iter().position(|byte| *byte == 0) {
            return Err(RefusalTextError::Nul { at });
        }
        let (text, path_hex) = match std::str::from_utf8(path) {
            Ok(text) => (text.to_owned(), None),
            Err(_) => (
                String::from_utf8_lossy(path).into_owned(),
                Some(PathHex::of(path)),
            ),
        };
        Ok(Self {
            line,
            path: PathText(text),
            path_hex,
            reason,
        })
    }

    /// The file's path as text. Where [`Self::exact_path`] is `Some`, this
    /// text is lossy and is not the path.
    pub fn path_text(&self) -> &str {
        &self.path.0
    }

    /// The file's path, byte for byte, where the record carries it apart
    /// from the text: `Some` exactly when the path is not valid text.
    pub fn exact_path(&self) -> Option<Vec<u8>> {
        self.path_hex.as_ref().map(PathHex::bytes)
    }

    /// The file's path as the record gives it: the exact bytes where it
    /// carries them, otherwise the text's own bytes. For a line an older
    /// program printed these are the text's bytes, and a replacement mark
    /// among them stands for a byte that is lost.
    pub fn path_bytes(&self) -> Vec<u8> {
        self.exact_path()
            .unwrap_or_else(|| self.path.0.as_bytes().to_vec())
    }

    /// Whether the two members that name the path agree: no `path_hex` and a
    /// path within its bound, or a `path_hex` whose bytes are not valid text
    /// and read as `path`. The decoder asks it of every record it reads.
    fn path_agrees(&self) -> bool {
        match &self.path_hex {
            None => self.path.0.len() <= REFUSAL_TEXT_MAX_BYTES,
            Some(hex) => {
                let bytes = hex.bytes();
                std::str::from_utf8(&bytes).is_err()
                    && String::from_utf8_lossy(&bytes) == self.path.0
            }
        }
    }

    /// The whole line, without its newline: [`LINE_PREFIX`] and the record.
    pub fn to_line(&self) -> String {
        let record = serde_json::to_string(self).expect("a refusal record always serializes");
        format!("{LINE_PREFIX}{record}")
    }

    /// The record of `line`, read with or without its newline. `None` for
    /// another line, a line over [`LINE_MAX_BYTES`], or a record that does
    /// not read: a member it does not know, a text over its bound, a NUL, a
    /// `path_hex` that is not hex, or one that does not agree with `path`.
    pub fn from_line(line: &str) -> Option<Self> {
        let line = line.trim_end();
        if line.len() > LINE_MAX_BYTES {
            return None;
        }
        serde_json::from_str(line.strip_prefix(LINE_PREFIX)?).ok()
    }
}
