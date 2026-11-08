//! Bounded syntax/spans, not a JSON value round-trip. Opaque values stay raw.

use std::{collections::HashSet, ops::Range};

use bytes::Bytes;

use super::{ProfileError, MAX_BODY_BYTES, MAX_OUTPUT_BYTES};

const MAX_DEPTH: usize = 128;
const MAX_ITEMS: usize = 100_000;

#[derive(Debug)]
pub(super) struct Node {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) kind: Kind,
}

#[derive(Debug)]
pub(super) enum Kind {
    Object(Vec<(String, Node)>),
    Array(Vec<Node>),
    String,
    Scalar,
}

impl Node {
    /// `parse` refuses any object that repeats a decoded key, so there is exactly
    /// one occurrence to find; first-versus-last can never alias a field.
    pub(super) fn get(&self, key: &str) -> Option<&Node> {
        self.fields()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, n)| n)
    }

    pub(super) fn string(&self, input: &[u8]) -> Result<String, ProfileError> {
        if !matches!(self.kind, Kind::String) {
            return Err(ProfileError::InvalidRequest);
        }
        let raw = input
            .get(self.start..self.end)
            .ok_or(ProfileError::InvalidRequest)?;
        // Unicode surrogate pairing matters only when a string becomes semantic.
        serde_json::from_slice(raw).map_err(|_| ProfileError::InvalidRequest)
    }

    pub(super) fn array(&self) -> Option<&[Node]> {
        match &self.kind {
            Kind::Array(items) => Some(items),
            _ => None,
        }
    }

    pub(super) fn fields(&self) -> Option<&[(String, Node)]> {
        match &self.kind {
            Kind::Object(fields) => Some(fields),
            _ => None,
        }
    }
}

pub(super) fn parse(input: &[u8]) -> Result<Node, ProfileError> {
    if input.len() > MAX_BODY_BYTES {
        return Err(ProfileError::Limit);
    }
    std::str::from_utf8(input).map_err(|_| ProfileError::InvalidRequest)?;
    let mut parser = Parser {
        input,
        pos: 0,
        items: 0,
    };
    let node = parser.value(0)?;
    parser.whitespace();
    if parser.pos != input.len() {
        return Err(ProfileError::InvalidRequest);
    }
    Ok(node)
}

struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    items: usize,
}

impl Parser<'_> {
    fn item(&mut self) -> Result<(), ProfileError> {
        if self.items == MAX_ITEMS {
            return Err(ProfileError::Limit);
        }
        self.items += 1;
        Ok(())
    }

    fn whitespace(&mut self) {
        while matches!(self.input.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn take(&mut self, byte: u8) -> bool {
        if self.input.get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<Node, ProfileError> {
        self.whitespace();
        self.item()?;
        let start = self.pos;
        let kind = match self.input.get(self.pos) {
            Some(b'{' | b'[') if depth == MAX_DEPTH => return Err(ProfileError::Limit),
            Some(b'{') => {
                self.pos += 1;
                self.whitespace();
                let mut fields = Vec::new();
                let mut keys = HashSet::new();
                if !self.take(b'}') {
                    loop {
                        self.whitespace();
                        self.item()?;
                        let key_start = self.pos;
                        self.string()?;
                        let key: String = serde_json::from_slice(&self.input[key_start..self.pos])
                            .map_err(|_| ProfileError::InvalidRequest)?;
                        if !keys.insert(key.clone()) {
                            // Typed, so a request can bypass the profile rather
                            // than refuse a body the native path forwards.
                            return Err(ProfileError::DuplicateKey);
                        }
                        self.whitespace();
                        if !self.take(b':') {
                            return Err(ProfileError::InvalidRequest);
                        }
                        fields.push((key, self.value(depth + 1)?));
                        self.whitespace();
                        if self.take(b'}') {
                            break;
                        }
                        if !self.take(b',') {
                            return Err(ProfileError::InvalidRequest);
                        }
                    }
                }
                Kind::Object(fields)
            }
            Some(b'[') => {
                self.pos += 1;
                self.whitespace();
                let mut items = Vec::new();
                if !self.take(b']') {
                    loop {
                        items.push(self.value(depth + 1)?);
                        self.whitespace();
                        if self.take(b']') {
                            break;
                        }
                        if !self.take(b',') {
                            return Err(ProfileError::InvalidRequest);
                        }
                    }
                }
                Kind::Array(items)
            }
            Some(b'"') => {
                self.string()?;
                Kind::String
            }
            Some(b'-' | b'0'..=b'9') => {
                self.number()?;
                Kind::Scalar
            }
            Some(b't') => self.literal(b"true")?,
            Some(b'f') => self.literal(b"false")?,
            Some(b'n') => self.literal(b"null")?,
            _ => return Err(ProfileError::InvalidRequest),
        };
        Ok(Node {
            start,
            end: self.pos,
            kind,
        })
    }

    fn literal(&mut self, expected: &[u8]) -> Result<Kind, ProfileError> {
        if !self.input[self.pos..].starts_with(expected) {
            return Err(ProfileError::InvalidRequest);
        }
        self.pos += expected.len();
        Ok(Kind::Scalar)
    }

    fn string(&mut self) -> Result<(), ProfileError> {
        if !self.take(b'"') {
            return Err(ProfileError::InvalidRequest);
        }
        while let Some(&byte) = self.input.get(self.pos) {
            self.pos += 1;
            match byte {
                b'"' => return Ok(()),
                b'\\' => {
                    let escape = *self
                        .input
                        .get(self.pos)
                        .ok_or(ProfileError::InvalidRequest)?;
                    self.pos += 1;
                    match escape {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let digits = self
                                .input
                                .get(self.pos..self.pos + 4)
                                .ok_or(ProfileError::InvalidRequest)?;
                            if !digits.iter().all(u8::is_ascii_hexdigit) {
                                return Err(ProfileError::InvalidRequest);
                            }
                            self.pos += 4;
                        }
                        _ => return Err(ProfileError::InvalidRequest),
                    }
                }
                0..=0x1f => return Err(ProfileError::InvalidRequest),
                _ => {}
            }
        }
        Err(ProfileError::InvalidRequest)
    }

    fn digits(&mut self) -> Result<(), ProfileError> {
        let start = self.pos;
        while self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
            self.pos += 1;
        }
        if start == self.pos {
            Err(ProfileError::InvalidRequest)
        } else {
            Ok(())
        }
    }

    fn number(&mut self) -> Result<(), ProfileError> {
        self.take(b'-');
        if !self.take(b'0') {
            match self.input.get(self.pos) {
                Some(b'1'..=b'9') => self.digits()?,
                _ => return Err(ProfileError::InvalidRequest),
            }
        }
        if self.take(b'.') {
            self.digits()?;
        }
        if self.take(b'e') || self.take(b'E') {
            if !self.take(b'+') {
                self.take(b'-');
            }
            self.digits()?;
        }
        Ok(())
    }
}

/// Edits must already be ordered and nonoverlapping; never normalize other bytes.
pub(super) fn splice(
    input: &[u8],
    edits: Vec<(Range<usize>, Vec<u8>)>,
) -> Result<Bytes, ProfileError> {
    let (mut cursor, mut removed, mut added) = (0usize, 0usize, 0usize);
    for (range, replacement) in &edits {
        if range.start < cursor || range.end < range.start || range.end > input.len() {
            return Err(ProfileError::InvalidRequest);
        }
        removed = removed
            .checked_add(range.len())
            .ok_or(ProfileError::Limit)?;
        added = added
            .checked_add(replacement.len())
            .ok_or(ProfileError::Limit)?;
        cursor = range.end;
    }
    let size = input
        .len()
        .checked_sub(removed)
        .and_then(|n| n.checked_add(added))
        .filter(|&n| n <= MAX_OUTPUT_BYTES)
        .ok_or(ProfileError::Limit)?;
    let mut output = Vec::with_capacity(size);
    cursor = 0;
    for (range, replacement) in edits {
        output.extend_from_slice(&input[cursor..range.start]);
        output.extend_from_slice(&replacement);
        cursor = range.end;
    }
    output.extend_from_slice(&input[cursor..]);
    Ok(Bytes::from(output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_preserve_number_lexemes_and_opaque_surrogates() {
        let raw = br#" { "n":[1e+09,3402823669209384634633746074317682114550,-0,1E-999999999],"na\u006de":"ali\u0061s","opaque":"\uD800" } "#;
        let root = parse(raw).unwrap();
        let name = root.get("name").unwrap();
        assert_eq!(name.string(raw).unwrap(), "alias");
        assert!(root.get("opaque").unwrap().string(raw).is_err());
        assert_eq!(splice(raw, vec![(name.start..name.end, br#""original""#.to_vec())]).unwrap(),
            br#" { "n":[1e+09,3402823669209384634633746074317682114550,-0,1E-999999999],"na\u006de":"original","opaque":"\uD800" } "#.as_slice());
        let numbers = root.get("n").unwrap().array().unwrap();
        assert_eq!(&raw[numbers[0].start..numbers[0].end], b"1e+09");
    }

    #[test]
    fn rejects_ambiguous_truncated_and_non_json_grammar() {
        for raw in [
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            b"{",
            b"[0,]",
            b"{\"x\":1,}",
            b"01",
            b"-01",
            b"1.",
            b"1e+",
            b"+1",
            b"NaN",
            b"true false",
            b"\x0b0",
            b"\"\x01\"",
            b"\"\\x00\"",
            b"\"\\u00zz\"",
            b"\"\xff\"",
            br#"{"\uD800":0}"#,
        ] {
            assert!(parse(raw).is_err(), "accepted {raw:?}");
        }
        for raw in [
            b"0".as_slice(),
            b"-0.0e+00",
            b"[true,false,null]",
            br#""\uD800""#,
        ] {
            assert!(parse(raw).is_ok(), "rejected {raw:?}");
        }
    }

    #[test]
    fn duplicate_decoded_keys_are_typed_at_any_depth() {
        for raw in [
            br#"{"a":1,"a":2}"#.as_slice(),
            br#"{"a":1,"\u0061":2}"#,
            br#"{"tools":[{"name":"x","name":"lookup"}]}"#,
            br#"[{"input":{"k":{"z":0,"z":0}}}]"#,
        ] {
            assert!(
                matches!(parse(raw), Err(ProfileError::DuplicateKey)),
                "{raw:?}"
            );
        }
        // Distinct keys in sibling objects are not duplicates.
        assert!(parse(br#"[{"name":"x"},{"name":"x"}]"#).is_ok());
    }

    #[test]
    fn depth_items_and_input_limits_bind() {
        let nested = |depth| format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
        assert!(parse(nested(128).as_bytes()).is_ok());
        assert!(matches!(
            parse(nested(129).as_bytes()),
            Err(ProfileError::Limit)
        ));
        let array = |count: usize| format!("[{}0]", "0,".repeat(count - 1));
        assert!(parse(array(99_999).as_bytes()).is_ok());
        assert!(matches!(
            parse(array(100_000).as_bytes()),
            Err(ProfileError::Limit)
        ));
        assert!(matches!(
            parse(&vec![b' '; MAX_BODY_BYTES + 1]),
            Err(ProfileError::Limit)
        ));
    }

    #[test]
    fn splice_refuses_overlap_order_invalid_ranges_and_amplification() {
        for edits in [
            vec![(1..3, vec![]), (2..4, vec![])],
            vec![(3..4, vec![]), (0..1, vec![])],
            vec![(0..5, vec![])],
        ] {
            assert!(splice(b"null", edits).is_err());
        }
        assert_eq!(
            splice(b"null", vec![(0..4, b"-0".to_vec())]).unwrap(),
            b"-0".as_slice()
        );
        assert!(matches!(
            splice(b"", vec![(0..0, vec![b' '; MAX_OUTPUT_BYTES + 1])]),
            Err(ProfileError::Limit)
        ));
    }
}
