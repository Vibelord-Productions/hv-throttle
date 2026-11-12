//! The JSON record that a graph node or edge carries: [`GraphPayload`].
//!
//! Integration ruled (Q11; C2, BEY-7715) that `Node.data` and `Edge.data`
//! use a bounded payload newtype, not an untyped JSON value in a public
//! field. The newtype keeps the wire form. It serializes and deserializes
//! exactly as the JSON value that it holds (`#[serde(transparent)]`), so a
//! batch's canonical JSON, its payload digest and the PostgreSQL `jsonb`
//! columns do not change. Two payloads are equal when their JSON values are
//! equal, as before.
//!
//! The bound is the existing batch bound, [`MAX_BATCH_PAYLOAD_BYTES`]. A
//! payload cannot be larger than the batch that carries it.
//!
//! * [`GraphPayload::new`] measures a payload that code builds and refuses it
//!   as [`GraphError::PayloadTooLarge`] above the bound.
//! * Decoding does not measure a payload. [`super::validate_batch`] measures
//!   the whole batch before any write, as it did before C2. So an oversized
//!   publication stays the typed `PayloadTooLarge` refusal and does not
//!   become a decode error.
//!
//! This file is the one file of the store contract that names the JSON value
//! type. The untyped-JSON scan (`tests/no_value_in_production.rs`) exempts it
//! for that reason. A backend converts at its own edge: the PostgreSQL store
//! binds [`GraphPayload::as_json`] to its `jsonb` columns and wraps each value
//! that it reads with [`GraphPayload::new`].

use serde::{Deserialize, Serialize};

use super::{GraphError, MAX_BATCH_PAYLOAD_BYTES, PayloadMeter};

/// The JSON record of one node or edge: occurrence and assessment fields,
/// supporting spans, an interpretation version, a confidence or a review
/// state. Its wire form is the JSON value itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GraphPayload(serde_json::Value);

impl GraphPayload {
    /// The JSON `null` payload.
    #[must_use]
    pub const fn null() -> GraphPayload {
        GraphPayload(serde_json::Value::Null)
    }

    /// A payload built from a JSON value.
    ///
    /// # Errors
    /// [`GraphError::PayloadTooLarge`] when the value's JSON text is longer
    /// than [`MAX_BATCH_PAYLOAD_BYTES`] (the measurement stops at the bound);
    /// [`GraphError::Io`] if serialization fails for another reason.
    pub fn new(value: serde_json::Value) -> Result<GraphPayload, GraphError> {
        let mut meter = PayloadMeter { len: 0 };
        match serde_json::to_writer(&mut meter, &value) {
            Ok(()) => Ok(GraphPayload(value)),
            Err(_) if meter.len > MAX_BATCH_PAYLOAD_BYTES => Err(GraphError::PayloadTooLarge),
            Err(error) => Err(GraphError::Io(error.to_string())),
        }
    }

    /// A payload that is one JSON string.
    ///
    /// # Errors
    /// As [`GraphPayload::new`].
    pub fn string(text: impl Into<String>) -> Result<GraphPayload, GraphError> {
        GraphPayload::new(serde_json::Value::String(text.into()))
    }

    /// The JSON value, for a backend that stores it.
    #[must_use]
    pub fn as_json(&self) -> &serde_json::Value {
        &self.0
    }

    /// The JSON value, by value.
    #[must_use]
    pub fn into_json(self) -> serde_json::Value {
        self.0
    }
}

impl TryFrom<serde_json::Value> for GraphPayload {
    type Error = GraphError;

    fn try_from(value: serde_json::Value) -> Result<GraphPayload, GraphError> {
        GraphPayload::new(value)
    }
}

impl From<GraphPayload> for serde_json::Value {
    fn from(payload: GraphPayload) -> serde_json::Value {
        payload.0
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::GraphPayload;
    use crate::graph::store::{GraphError, MAX_BATCH_PAYLOAD_BYTES};

    /// The payload is its JSON value on the wire, byte for byte, in both
    /// directions, and equality is the value's equality.
    #[test]
    fn the_wire_form_is_the_json_value_itself() {
        for value in [
            json!(null),
            json!("key-1"),
            json!({"scope": "agents/coding", "family": "fam-1", "n": 3, "x": 1.5}),
            json!([1, "two", {"b": true, "a": null}]),
        ] {
            let payload = GraphPayload::new(value.clone()).expect("a small payload");
            let text = serde_json::to_string(&payload).expect("serialize");
            assert_eq!(text, serde_json::to_string(&value).expect("serialize"));
            let back: GraphPayload = serde_json::from_str(&text).expect("deserialize");
            assert_eq!(back, payload);
            assert_eq!(back.as_json(), &value);
            assert_eq!(serde_json::Value::from(back), value);
        }
        assert_eq!(GraphPayload::null().into_json(), json!(null));
        assert_eq!(
            GraphPayload::string("k").expect("a string"),
            GraphPayload::new(json!("k")).expect("a string")
        );
        assert_eq!(
            GraphPayload::new(json!({"a": 1, "b": 2})),
            GraphPayload::new(json!({"b": 2, "a": 1})),
            "object key order does not change a payload"
        );
    }

    /// A payload built in code is bounded at once; one decoded from the wire
    /// is bounded with its batch by `validate_batch`.
    ///
    /// SABOTAGE ARM: drop the measurement in `new` ⇒ the oversized string is
    /// admitted ⇒ red.
    #[test]
    fn a_payload_built_in_code_is_bounded_by_the_batch_bound() {
        let limit = usize::try_from(MAX_BATCH_PAYLOAD_BYTES).expect("bound fits usize");
        // The JSON text of a string is its bytes plus two quotes.
        assert!(GraphPayload::string("x".repeat(limit - 2)).is_ok());
        assert_eq!(
            GraphPayload::string("x".repeat(limit - 1)),
            Err(GraphError::PayloadTooLarge)
        );
        let text = format!("\"{}\"", "x".repeat(limit));
        let decoded: GraphPayload = serde_json::from_str(&text).expect("decoding does not measure");
        assert_eq!(decoded.as_json().as_str().map(str::len), Some(limit));
    }
}
