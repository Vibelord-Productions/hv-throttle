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
//! order `line`, `path`, `reason`, none ever left out: `line` is `null` when
//! the refusal is not about one line. These are the bytes the 0.7 builds
//! print. `conformance/installation/config-refusal-line.txt` holds two lines
//! captured from the real program at 222fa2c2a278 (one with a line, one
//! without), and the tests pin them through both functions, both ways.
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
//! may be empty. A line longer than [`LINE_MAX_BYTES`] is refused unparsed.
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

/// The most bytes a line may hold; a longer one is refused unparsed. Both
/// texts at their bound with every byte written as a six-byte JSON escape,
/// the prefix, the largest line number and the record's own marks fit.
pub const LINE_MAX_BYTES: usize = 2 * 6 * REFUSAL_TEXT_MAX_BYTES + 256;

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

/// The record's `path` or `reason`: at most [`REFUSAL_TEXT_MAX_BYTES`]
/// bytes, any character but NUL, possibly empty.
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

/// The record on the line. The members are declared in the order the line
/// prints them, and none is ever skipped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigRefusal {
    /// The file's line the refusal is about; `None` (`null` on the line)
    /// when it is not about one line.
    pub line: Option<u64>,
    /// The refused file, as the program names it.
    pub path: RefusalText,
    /// The loader's own sentence.
    pub reason: RefusalText,
}

impl ConfigRefusal {
    /// The whole line, without its newline: [`LINE_PREFIX`] and the record.
    pub fn to_line(&self) -> String {
        let record = serde_json::to_string(self).expect("a refusal record always serializes");
        format!("{LINE_PREFIX}{record}")
    }

    /// The record of `line`, read with or without its newline. `None` for
    /// another line, a line over [`LINE_MAX_BYTES`], or a record that does
    /// not read (a member it does not know, a text over its bound, a NUL).
    pub fn from_line(line: &str) -> Option<Self> {
        let line = line.trim_end();
        if line.len() > LINE_MAX_BYTES {
            return None;
        }
        serde_json::from_str(line.strip_prefix(LINE_PREFIX)?).ok()
    }
}
