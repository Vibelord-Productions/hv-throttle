//! The one-bus NDJSON codec of A43, sans IO: one compact UTF-8 JSON object
//! per line, followed by exactly one LF, with no length prefix and no outer
//! envelope (`docs/architecture/one-bus.md`, section 1 item 2 and section 2).
//!
//! This is the codec's home in this crate. `lanes-protocol::wire` and
//! `hv-extension-sdk::capability_protocol::codec` hold earlier copies of the
//! same rules; all three are held to the shared vectors in
//! `docs/contracts/wire/a43-vectors.json` (schema `hv.wire.a43-vectors/1`),
//! and the copies move here in their owners' migrations.
//!
//! **Bounds.** A protocol picks its frame bound ([`FrameBound`]): the most
//! bytes a line may hold before its LF, at most the ceiling
//! [`FRAME_MAX_BYTES`] (1 MiB). Objects and arrays nest at most
//! [`NESTING_MAX`] (32) deep; the message object itself is depth 1. Bounds
//! are checked before any parse and before a buffer grows past the bound.
//!
//! **Refusals.** Every refusal is one [`Refusal`], a closed set whose wire
//! words are the vector file's. The line layer ([`check_line`],
//! [`LineDecoder`]) refuses `frame_too_large`, `empty_line`, `invalid_utf8`,
//! `carriage_return` (a CR outside a JSON string), `not_an_object`,
//! `second_value` and `unterminated`; this codec checks nesting in the same
//! pass (`nesting_too_deep`). The frame layer ([`check_frame`], [`decode`])
//! adds `invalid_json` (any other parse failure) and `missing_type` (an
//! object without a string `type` member). A refusal leaves the stream out
//! of sync: the reader answers one `refused` line, in its protocol's
//! vocabulary, and closes.

use std::fmt;
use std::io;

use serde::de::{self, DeserializeOwned, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

/// The ceiling of every frame bound: 1 MiB before the LF.
pub const FRAME_MAX_BYTES: usize = 1024 * 1024;

/// The deepest nesting of objects and arrays a line may hold; the message
/// object itself is depth 1.
pub const NESTING_MAX: usize = 32;

/// The line terminator.
pub const LF: u8 = b'\n';

/// A protocol's frame bound: the most bytes a line may hold before its LF,
/// from 1 to [`FRAME_MAX_BYTES`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FrameBound(usize);

impl FrameBound {
    /// The ceiling, [`FRAME_MAX_BYTES`].
    pub const CEILING: FrameBound = FrameBound(FRAME_MAX_BYTES);

    /// A bound of `bytes`, or `None` when it is zero or above the ceiling.
    pub const fn new(bytes: usize) -> Option<FrameBound> {
        if bytes == 0 || bytes > FRAME_MAX_BYTES {
            None
        } else {
            Some(FrameBound(bytes))
        }
    }

    /// The most bytes before the LF.
    pub const fn bytes(self) -> usize {
        self.0
    }

    /// The longest line, LF included.
    pub const fn line_max(self) -> usize {
        self.0 + 1
    }
}

/// Why a line or a frame was refused: the closed set of the vector file's
/// words ([`Refusal::as_str`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refusal {
    /// More bytes than the frame bound before an LF.
    FrameTooLarge,
    /// Bytes that are not UTF-8.
    InvalidUtf8,
    /// The line does not start with a JSON object.
    NotAnObject,
    /// An LF with nothing before it.
    EmptyLine,
    /// A CR (0x0D) outside a JSON string.
    CarriageReturn,
    /// A second JSON value follows the first on the same line.
    SecondValue,
    /// The line ends before its object closes.
    Unterminated,
    /// Objects and arrays nest deeper than [`NESTING_MAX`].
    NestingTooDeep,
    /// The line is framed but does not parse as JSON.
    InvalidJson,
    /// The object has no string `type` member.
    MissingType,
}

/// Where a refusal is checked: the line decoder, or the frame decode after
/// it. A codec may check both in one call; a split codec asserts each at
/// its own layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Layer {
    /// The line rules.
    Line,
    /// The frame rules after the line rules.
    Frame,
}

impl Refusal {
    /// Every refusal, in the vector file's order.
    pub const ALL: [Refusal; 10] = [
        Refusal::FrameTooLarge,
        Refusal::InvalidUtf8,
        Refusal::NotAnObject,
        Refusal::EmptyLine,
        Refusal::CarriageReturn,
        Refusal::SecondValue,
        Refusal::Unterminated,
        Refusal::NestingTooDeep,
        Refusal::InvalidJson,
        Refusal::MissingType,
    ];

    /// The wire word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Refusal::FrameTooLarge => "frame_too_large",
            Refusal::InvalidUtf8 => "invalid_utf8",
            Refusal::NotAnObject => "not_an_object",
            Refusal::EmptyLine => "empty_line",
            Refusal::CarriageReturn => "carriage_return",
            Refusal::SecondValue => "second_value",
            Refusal::Unterminated => "unterminated",
            Refusal::NestingTooDeep => "nesting_too_deep",
            Refusal::InvalidJson => "invalid_json",
            Refusal::MissingType => "missing_type",
        }
    }

    /// The refusal a wire word names.
    pub fn from_word(word: &str) -> Option<Refusal> {
        Refusal::ALL
            .into_iter()
            .find(|refusal| refusal.as_str() == word)
    }

    /// The layer that checks it.
    pub const fn layer(self) -> Layer {
        match self {
            Refusal::NestingTooDeep | Refusal::InvalidJson | Refusal::MissingType => Layer::Frame,
            _ => Layer::Line,
        }
    }

    /// Whether the line is too large, as opposed to malformed. Protocols
    /// whose `refused` codes are `frame_too_large` and `malformed` map
    /// every other refusal to `malformed`.
    pub const fn is_frame_too_large(self) -> bool {
        matches!(self, Refusal::FrameTooLarge)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Refusal {}

/// Check one line's bytes (without its LF) against the line rules and the
/// nesting bound: not over `bound`, not empty, UTF-8, exactly one JSON
/// object, no CR outside a string, nested at most [`NESTING_MAX`] deep. One
/// pass that allocates nothing; the size is checked before anything else.
pub fn check_line(line: &[u8], bound: FrameBound) -> Result<(), Refusal> {
    if line.len() > bound.bytes() {
        return Err(Refusal::FrameTooLarge);
    }
    if line.is_empty() {
        return Err(Refusal::EmptyLine);
    }
    if std::str::from_utf8(line).is_err() {
        return Err(Refusal::InvalidUtf8);
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut started = false;
    let mut closed = false;
    for &byte in line {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        if byte == b'\r' {
            return Err(Refusal::CarriageReturn);
        }
        if closed {
            if byte == b' ' || byte == b'\t' {
                continue;
            }
            return Err(Refusal::SecondValue);
        }
        if !started {
            match byte {
                b' ' | b'\t' => continue,
                b'{' => {
                    started = true;
                    depth = 1;
                    continue;
                }
                _ => return Err(Refusal::NotAnObject),
            }
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > NESTING_MAX {
                    return Err(Refusal::NestingTooDeep);
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    closed = true;
                }
            }
            _ => {}
        }
    }
    if !started {
        return Err(Refusal::NotAnObject);
    }
    if !closed {
        return Err(Refusal::Unterminated);
    }
    Ok(())
}

/// Check one line against every rule: [`check_line`], then that it parses
/// as JSON and has a string `type` member.
pub fn check_frame(line: &[u8], bound: FrameBound) -> Result<(), Refusal> {
    check_line(line, bound)?;
    probe(line)
}

/// `invalid_json` or `missing_type` for a line that passed [`check_line`].
fn probe(line: &[u8]) -> Result<(), Refusal> {
    match serde_json::from_slice::<Probe>(line) {
        Err(_) => Err(Refusal::InvalidJson),
        Ok(Probe {
            kind: Some(TypeIsText(true)),
        }) => Ok(()),
        Ok(_) => Err(Refusal::MissingType),
    }
}

#[derive(Deserialize)]
struct Probe {
    #[serde(rename = "type", default)]
    kind: Option<TypeIsText>,
}

/// Whether a value is a string, read without keeping it.
struct TypeIsText(bool);

impl<'de> Deserialize<'de> for TypeIsText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(TypeIsTextVisitor)
    }
}

struct TypeIsTextVisitor;

impl<'de> Visitor<'de> for TypeIsTextVisitor {
    type Value = TypeIsText;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any JSON value")
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<TypeIsText, E> {
        Ok(TypeIsText(true))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<TypeIsText, E> {
        Ok(TypeIsText(false))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<TypeIsText, E> {
        Ok(TypeIsText(false))
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<TypeIsText, E> {
        Ok(TypeIsText(false))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<TypeIsText, E> {
        Ok(TypeIsText(false))
    }

    fn visit_unit<E: de::Error>(self) -> Result<TypeIsText, E> {
        Ok(TypeIsText(false))
    }

    fn visit_none<E: de::Error>(self) -> Result<TypeIsText, E> {
        Ok(TypeIsText(false))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TypeIsText, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(TypeIsText(false))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<TypeIsText, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(TypeIsText(false))
    }
}

/// The sans-IO line reader for one direction of a connection.
///
/// [`LineDecoder::push`] takes input up to and including the first LF, or
/// up to the bound's [`FrameBound::line_max`], and says how much it took;
/// the caller keeps the rest and pushes it after the next
/// [`LineDecoder::next_line`]. The buffer never holds more than one line.
/// After a refusal the decoder is spent: every later call repeats it,
/// because the stream is out of sync. A stream that ends while
/// [`LineDecoder::in_line`] holds ended inside a line: its last line has no
/// LF.
#[derive(Debug)]
pub struct LineDecoder {
    bound: FrameBound,
    buf: Vec<u8>,
    failed: Option<Refusal>,
}

impl LineDecoder {
    /// An empty decoder for lines within `bound`.
    pub fn new(bound: FrameBound) -> LineDecoder {
        LineDecoder {
            bound,
            buf: Vec::new(),
            failed: None,
        }
    }

    /// The decoder's frame bound.
    pub fn bound(&self) -> FrameBound {
        self.bound
    }

    /// Whether a line or a refusal waits for [`LineDecoder::next_line`]: no
    /// more input is taken until it is read.
    pub fn is_full(&self) -> bool {
        self.failed.is_some()
            || self.buf.last() == Some(&LF)
            || self.buf.len() >= self.bound.line_max()
    }

    /// Whether part of a line is buffered: a stream that ends now ends
    /// inside a line.
    pub fn in_line(&self) -> bool {
        !self.buf.is_empty()
    }

    /// Take input up to and including the first LF, or up to the bound.
    /// Returns how many bytes of `input` were taken.
    pub fn push(&mut self, input: &[u8]) -> usize {
        if self.is_full() {
            return 0;
        }
        let room = self.bound.line_max() - self.buf.len();
        let window = &input[..input.len().min(room)];
        let take = window
            .iter()
            .position(|&byte| byte == LF)
            .map_or(window.len(), |at| at + 1);
        let needed = self.buf.len() + take;
        if needed > self.buf.capacity() {
            // Grow geometrically, but never past the bound.
            let target = needed
                .max(self.buf.capacity().saturating_mul(2))
                .min(self.bound.line_max());
            self.buf.reserve_exact(target - self.buf.len());
        }
        self.buf.extend_from_slice(&window[..take]);
        take
    }

    /// The next complete line without its LF, checked by [`check_line`];
    /// `None` until one is complete. A refusal is final.
    pub fn next_line(&mut self) -> Option<Result<Vec<u8>, Refusal>> {
        if let Some(refusal) = self.failed {
            return Some(Err(refusal));
        }
        if self.buf.last() == Some(&LF) {
            let mut line = std::mem::take(&mut self.buf);
            line.pop();
            return Some(match check_line(&line, self.bound) {
                Ok(()) => Ok(line),
                Err(refusal) => self.fail(refusal),
            });
        }
        if self.buf.len() >= self.bound.line_max() {
            self.buf = Vec::new();
            return Some(self.fail(Refusal::FrameTooLarge));
        }
        None
    }

    fn fail(&mut self, refusal: Refusal) -> Result<Vec<u8>, Refusal> {
        self.failed = Some(refusal);
        Err(refusal)
    }
}

/// Why a line was not decoded into a message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The codec refused the line.
    #[error("{0}")]
    Refused(Refusal),
    /// The line is a framed JSON object with a `type`, but not a valid
    /// message of the protocol.
    #[error("not a valid message: {0}")]
    Invalid(String),
}

/// Decode one line (without its LF) into `T`: the line rules first, then
/// the parse. A parse failure is classified: `invalid_json`,
/// `missing_type`, or a protocol-level [`DecodeError::Invalid`].
pub fn decode<T: DeserializeOwned>(line: &[u8], bound: FrameBound) -> Result<T, DecodeError> {
    check_line(line, bound).map_err(DecodeError::Refused)?;
    serde_json::from_slice(line).map_err(|error| match probe(line) {
        Err(refusal) => DecodeError::Refused(refusal),
        Ok(()) => DecodeError::Invalid(error.to_string()),
    })
}

/// Why a message was not encoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    /// The encoding would pass the bound; nothing past it was allocated.
    #[error("the message passes the frame bound")]
    FrameTooLarge,
    /// The message has no JSON encoding.
    #[error("the message has no JSON encoding: {0}")]
    Serialize(String),
}

/// Encode `message` as one compact line, LF included, within `bound`.
pub fn encode<T: Serialize>(message: &T, bound: FrameBound) -> Result<Vec<u8>, EncodeError> {
    let mut writer = BoundedWriter {
        bytes: Vec::new(),
        bound,
        over: false,
    };
    if let Err(error) = serde_json::to_writer(&mut writer, message) {
        return Err(if writer.over {
            EncodeError::FrameTooLarge
        } else {
            EncodeError::Serialize(error.to_string())
        });
    }
    let mut line = writer.bytes;
    line.push(LF);
    Ok(line)
}

struct BoundedWriter {
    bytes: Vec<u8>,
    bound: FrameBound,
    over: bool,
}

impl io::Write for BoundedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.bytes.len() + buf.len() > self.bound.bytes() {
            self.over = true;
            return Err(io::Error::other("the frame bound"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
