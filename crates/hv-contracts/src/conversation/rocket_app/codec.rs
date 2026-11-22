//! The registered `rocket.app/1` decoder and encoder (PRD section 5B.12;
//! harness model HC-3 items 3 and 4; O-HC5 option (c)).
//!
//! A body crosses the host as bounded bytes, and only this decoder (or the
//! decoders generated from the exported schemas) reads it. Decoding takes
//! the caller's body bound and returns typed values; it never builds a
//! dynamic JSON value. The bound is a parameter, never a constant here: it
//! is Lanes' `CONVERSATION_BODY_MAX_BYTES`, negotiated per conversation (PRD
//! section 10.1).
//!
//! Decoding runs in a fixed order: the byte bound (one byte over is
//! refused), emptiness, UTF-8, a nesting pre-scan, frame detection by the
//! members present, then a strict typed decode of that frame. Every error is
//! typed, and every error inside a value names the value's JSON pointer.

use serde::Deserialize;
use serde::de::{DeserializeOwned, Deserializer, IgnoredAny};

use super::method::MethodName;
use super::rpc::{ErrorResponse, Message, Notification, Request, Response};
use super::strict::{Chain, Strict, Track};
use crate::ident::BoundError;
use crate::model::WireEnum;

/// Deepest object and array nesting a body may carry. Source: lanes2
/// `limits.rs` `NESTING_MAX`. A structural limit of the wire, checked before
/// any parser runs.
pub const NESTING_MAX: usize = 32;

/// Why a body was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// Longer than the caller's bound; checked before anything else.
    #[error("body of {len} bytes exceeds the {max}-byte bound")]
    BodyTooLarge {
        /// The body's length.
        len: usize,
        /// The bound.
        max: usize,
    },
    /// No bytes.
    #[error("empty body")]
    Empty,
    /// Not UTF-8.
    #[error("body is not UTF-8 after byte {valid_up_to}")]
    NotUtf8 {
        /// Length of the valid prefix.
        valid_up_to: usize,
    },
    /// Not JSON: a syntax error or a truncated document.
    #[error("not JSON at line {line} column {column}: {message}")]
    Json {
        /// Line of the error, from 1.
        line: usize,
        /// Column of the error, in bytes.
        column: usize,
        /// The parser's message.
        message: String,
    },
    /// A member the type does not define.
    #[error("unknown field `{field}` at {pointer:?}")]
    UnknownField {
        /// The object holding the member.
        pointer: String,
        /// The member.
        field: String,
    },
    /// A required member is absent. Every member is required; an empty one
    /// is spelled `null`.
    #[error("missing field `{field}` at {pointer:?}")]
    MissingField {
        /// The object missing the member.
        pointer: String,
        /// The member.
        field: String,
    },
    /// A string, list or integer outside its bound or alphabet.
    #[error("{error} at {pointer:?}")]
    Bound {
        /// The refused value.
        pointer: String,
        /// The bound it broke.
        error: BoundError,
    },
    /// A spelling outside an enum, a tag or the `jsonrpc` constant.
    #[error("unknown variant `{value}` at {pointer:?}")]
    Enum {
        /// The refused value.
        pointer: String,
        /// Its spelling.
        value: String,
    },
    /// A request whose `method` differs from its parameters' method, a
    /// server request whose payload kind differs from its method, or a
    /// notification whose method is not `event`.
    #[error("method `{method}` does not match parameters for `{params}`")]
    MethodMismatch {
        /// The frame's method.
        method: String,
        /// The method the parameters belong to.
        params: String,
    },
    /// Members of two frame kinds at once: `result` and `error`, or `method`
    /// with either.
    #[error("frame mixes request, response and error members")]
    MixedFrame,
    /// None of the four frame shapes.
    #[error("not a JSON-RPC request, response, error or notification")]
    UnknownFrame,
    /// A frame of another kind than the caller asked for.
    #[error("expected a {expected}, found a {found}")]
    WrongKind {
        /// The kind asked for.
        expected: &'static str,
        /// The kind found.
        found: &'static str,
    },
    /// Nested deeper than [`NESTING_MAX`].
    #[error("body nests deeper than {max} levels")]
    NestingTooDeep {
        /// The bound.
        max: usize,
    },
    /// Any other value refusal: a value of the wrong JSON type, an integer
    /// out of its type's range, or a duplicated member.
    #[error("{message} at {pointer:?}")]
    Invalid {
        /// The refused value.
        pointer: String,
        /// The parser's message.
        message: String,
    },
}

/// Why a message could not be encoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EncodeError {
    /// The encoding is longer than the caller's bound.
    #[error("encoding of {len} bytes exceeds the {max}-byte bound")]
    BodyTooLarge {
        /// The encoding's length.
        len: usize,
        /// The bound.
        max: usize,
    },
    /// A bounded value refused. Every wire value is checked when it is
    /// built, so the current types never reach this; it is kept so the
    /// encoder's error set matches the protocol plan.
    #[error("{0}")]
    Bound(BoundError),
    /// The serializer failed. serde_json fails only for a failing
    /// `Serialize` impl or a non-string map key, and no `rocket.app/1` type
    /// has either; the encoder reports it instead of panicking.
    #[error("serializer failed: {message}")]
    Serialize {
        /// The serializer's message.
        message: String,
    },
}

/// The checks every body passes before any parser runs: the byte bound
/// (one byte over is refused), emptiness, UTF-8 and nesting.
fn precheck(bytes: &[u8], max_body_bytes: usize) -> Result<(), DecodeError> {
    if bytes.len() > max_body_bytes {
        return Err(DecodeError::BodyTooLarge {
            len: bytes.len(),
            max: max_body_bytes,
        });
    }
    if bytes.is_empty() {
        return Err(DecodeError::Empty);
    }
    if let Err(error) = std::str::from_utf8(bytes) {
        return Err(DecodeError::NotUtf8 {
            valid_up_to: error.valid_up_to(),
        });
    }
    check_depth(bytes, NESTING_MAX)
}

/// Decode one exported document that is not a JSON-RPC frame, such as a
/// `rocket exec` line ([`super::exec::ExecLine`]) or a conformance
/// expectation ([`super::conformance::Expectation`]), from at most
/// `max_body_bytes` bytes. It runs the same checks, in the same order, and
/// the same strict typed decode as [`decode`].
pub fn decode_document<T: DeserializeOwned>(
    bytes: &[u8],
    max_body_bytes: usize,
) -> Result<T, DecodeError> {
    precheck(bytes, max_body_bytes)?;
    typed(bytes)
}

/// Encode one exported document that is not a JSON-RPC frame, refusing an
/// encoding longer than `max_body_bytes`. The encoding is compact, with
/// members in declaration order.
pub fn encode_document<T: serde::Serialize>(
    document: &T,
    max_body_bytes: usize,
) -> Result<Vec<u8>, EncodeError> {
    let bytes = serde_json::to_vec(document).map_err(|error| EncodeError::Serialize {
        message: error.to_string(),
    })?;
    if bytes.len() > max_body_bytes {
        return Err(EncodeError::BodyTooLarge {
            len: bytes.len(),
            max: max_body_bytes,
        });
    }
    Ok(bytes)
}

/// A frame's kind, read from which of its members are present, before any
/// body is decoded. The checks every decode runs first: the prechecks, a
/// frame that is a JSON object, and no mixed frame.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Request,
    Notification,
    Response,
    Error,
}

fn frame_kind(bytes: &[u8], max_body_bytes: usize) -> Result<FrameKind, DecodeError> {
    precheck(bytes, max_body_bytes)?;
    let shape: Shape = typed(bytes).map_err(|error| match error {
        DecodeError::Invalid { message, .. } if message.starts_with("invalid type") => {
            DecodeError::UnknownFrame
        }
        other => other,
    })?;
    let (method, id, result, error) = (shape.method.0, shape.id.0, shape.result.0, shape.error.0);
    if (method && (result || error)) || (result && error) {
        return Err(DecodeError::MixedFrame);
    }
    if method && id {
        Ok(FrameKind::Request)
    } else if method {
        Ok(FrameKind::Notification)
    } else if result {
        Ok(FrameKind::Response)
    } else if error {
        Ok(FrameKind::Error)
    } else {
        Err(DecodeError::UnknownFrame)
    }
}

/// A notification's body, decoded strictly; its method must be `event`.
fn notification_body(bytes: &[u8]) -> Result<Notification, DecodeError> {
    let notification: Notification = typed(bytes)?;
    if notification.method != MethodName::Event {
        return Err(DecodeError::MethodMismatch {
            method: notification.method.to_string(),
            params: MethodName::Event.to_string(),
        });
    }
    Ok(notification)
}

/// Decode one body of at most `max_body_bytes` bytes.
pub fn decode(bytes: &[u8], max_body_bytes: usize) -> Result<Message, DecodeError> {
    match frame_kind(bytes, max_body_bytes)? {
        FrameKind::Request => {
            let request: Request = typed(bytes)?;
            check_request(&request)?;
            Ok(Message::Request(request))
        }
        FrameKind::Notification => Ok(Message::notification(notification_body(bytes)?)),
        FrameKind::Response => Ok(Message::Response(typed(bytes)?)),
        FrameKind::Error => Ok(Message::Error(typed::<ErrorResponse>(bytes)?)),
    }
}

/// Encode `message`, refusing an encoding longer than `max_body_bytes`.
/// The encoding is compact, with members in declaration order.
pub fn encode(message: &Message, max_body_bytes: usize) -> Result<Vec<u8>, EncodeError> {
    encode_document(message, max_body_bytes)
}

/// Decode a body that must be a request.
pub fn decode_request(bytes: &[u8], max_body_bytes: usize) -> Result<Request, DecodeError> {
    match decode(bytes, max_body_bytes)? {
        Message::Request(request) => Ok(request),
        other => Err(DecodeError::WrongKind {
            expected: "request",
            found: other.kind(),
        }),
    }
}

/// Decode a body that must be a successful response.
pub fn decode_response(bytes: &[u8], max_body_bytes: usize) -> Result<Response, DecodeError> {
    match decode(bytes, max_body_bytes)? {
        Message::Response(response) => Ok(response),
        other => Err(DecodeError::WrongKind {
            expected: "response",
            found: other.kind(),
        }),
    }
}

/// Decode a body that must be a notification. This is the notification-only
/// road: a frame of another kind is refused by its kind from its shape, before
/// its body is read, so a caller that decodes events only (the browser's
/// conversation module) links no request, response or error decoder. A
/// notification gives exactly the value [`decode`] gives.
pub fn decode_notification(
    bytes: &[u8],
    max_body_bytes: usize,
) -> Result<Notification, DecodeError> {
    let found = match frame_kind(bytes, max_body_bytes)? {
        FrameKind::Notification => return notification_body(bytes),
        FrameKind::Request => "request",
        FrameKind::Response => "response",
        FrameKind::Error => "error",
    };
    Err(DecodeError::WrongKind {
        expected: "notification",
        found,
    })
}

/// A request's method must be its parameters' method, and a server request's
/// payload must be of that method's kind.
fn check_request(request: &Request) -> Result<(), DecodeError> {
    let params = request.params.method();
    if params != request.method {
        return Err(DecodeError::MethodMismatch {
            method: request.method.to_string(),
            params: params.to_string(),
        });
    }
    if let Some(server_request) = request.params.server_request() {
        let kind = server_request.payload.kind();
        if kind != request.method.wire() {
            return Err(DecodeError::MethodMismatch {
                method: request.method.to_string(),
                params: kind.to_owned(),
            });
        }
    }
    Ok(())
}

/// Refuse nesting deeper than `max`. One pass over the bytes that tracks
/// string literals and escapes, so a bracket inside a string never counts
/// (lanes2 `limits.rs` `check_depth`).
fn check_depth(bytes: &[u8], max: usize) -> Result<(), DecodeError> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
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
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return Err(DecodeError::NestingTooDeep { max });
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Whether a member is present, whatever its value (`null` included).
#[derive(Default)]
struct Present(bool);

impl<'de> Deserialize<'de> for Present {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(deserializer).map(|_| Present(true))
    }
}

/// The members that tell the four frames apart. Unknown members are
/// ignored here; the typed decode refuses them.
#[derive(Deserialize)]
struct Shape {
    #[serde(default)]
    method: Present,
    #[serde(default)]
    id: Present,
    #[serde(default)]
    result: Present,
    #[serde(default)]
    error: Present,
}

/// Decode `T` strictly from the whole of `bytes`, mapping every serde error
/// to its typed form.
fn typed<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, DecodeError> {
    let track = Track::default();
    let chain = Chain::Root;
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = T::deserialize(Strict::new(&mut deserializer, &chain, &track))
        .map_err(|error| classify(&error, &track))?;
    deserializer
        .end()
        .map_err(|error| classify(&error, &track))?;
    Ok(value)
}

/// The parser's message without serde_json's position suffix.
fn message_of(error: &serde_json::Error) -> String {
    let text = error.to_string();
    if error.line() == 0 {
        return text;
    }
    let suffix = format!(" at line {} column {}", error.line(), error.column());
    text.strip_suffix(&suffix).unwrap_or(&text).to_owned()
}

/// The name serde quotes in backticks after `prefix`. In "unknown field" and
/// "unknown variant" messages the name ends at the first backtick followed by
/// a comma and a space; in "missing field" messages it ends at the final
/// backtick.
fn quoted<'m>(message: &'m str, prefix: &str) -> Option<&'m str> {
    let rest = message.strip_prefix(prefix)?;
    match rest.find("`, ") {
        Some(end) => Some(&rest[..end]),
        None => rest.strip_suffix('`'),
    }
}

/// The key an adjacently tagged object refused: serde reports an unknown key
/// there as `invalid value: string "x", expected "kind" or "body"`.
fn refused_tag_key(message: &str) -> Option<&str> {
    let rest = message.strip_prefix("invalid value: string \"")?;
    let (key, expected) = rest.split_once("\", expected \"")?;
    expected.contains("\" or \"").then_some(key)
}

fn classify(error: &serde_json::Error, track: &Track) -> DecodeError {
    let message = message_of(error);
    if !error.is_data() {
        return DecodeError::Json {
            line: error.line(),
            column: error.column(),
            message,
        };
    }
    let failure = track.take().unwrap_or_default();
    let pointer = failure.pointer;
    if let Some(key) = failure.key {
        return DecodeError::UnknownField {
            pointer,
            field: key,
        };
    }
    if let Some(field) = quoted(&message, "unknown field `").or_else(|| refused_tag_key(&message)) {
        return DecodeError::UnknownField {
            pointer,
            field: field.to_owned(),
        };
    }
    if let Some(field) = quoted(&message, "missing field `") {
        return DecodeError::MissingField {
            pointer,
            field: field.to_owned(),
        };
    }
    if let Some(value) = quoted(&message, "unknown variant `") {
        return DecodeError::Enum {
            pointer,
            value: value.to_owned(),
        };
    }
    match BoundError::from_message(&message) {
        Some(bound) => DecodeError::Bound {
            pointer,
            error: bound,
        },
        None => DecodeError::Invalid { pointer, message },
    }
}
