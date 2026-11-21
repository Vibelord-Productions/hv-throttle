//! The graph projector journal's encoding, as a contract every reader shares
//! (VIBE-3623).
//!
//! The journal document (`state/graph/projector/journal.json`,
//! [`super::projector_settings::DEFAULT_JOURNAL_PATH`]) names its format in
//! one top-level member, `encoding`. The projector's writer (hv-capabilities
//! `graph::file_journal`) writes [`JOURNAL_ENCODING`] and reads the
//! encodings in [`JOURNAL_ENCODINGS_READ`]. The supervisor's step before a
//! projector start (hv-node-runtime `supervisor::graph`) reads the same
//! member with [`journal_encoding`], so a build left behind after a newer one
//! wrote the journal holds the role with its reason instead of starting it
//! again without end. Both read the constants here: one source.
//!
//! [`journal_encoding`] is pure and bounded. It reads the given bytes only
//! (the caller reads the file) and parses the document once to find its one
//! top-level member. A member named `encoding` inside a record is never read
//! as the document's own. The supervisor calls it once per prepare step,
//! never per poll.

use crate::ident::Label;

/// The encoding this build writes: `/2` since the seal's time.
pub const JOURNAL_ENCODING: &str = "hv.graph.projector-journal/2";
/// The encoding before the seal's time. A `/1` document is a `/2` document
/// whose seals name no time, so this build reads it whole; its next write is
/// `/2`.
pub const JOURNAL_ENCODING_BEFORE_SEAL_TIME: &str = "hv.graph.projector-journal/1";
/// Every encoding this build reads, current first.
pub const JOURNAL_ENCODINGS_READ: [&str; 2] = [JOURNAL_ENCODING, JOURNAL_ENCODING_BEFORE_SEAL_TIME];

/// What a journal document's `encoding` member says to this build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JournalEncoding {
    /// An encoding this build reads: the matching entry of
    /// [`JOURNAL_ENCODINGS_READ`].
    Readable(&'static str),
    /// An encoding this build does not read, as the document names it: a
    /// newer projector wrote it.
    Unreadable(Label),
    /// The document names no encoding.
    NoEncoding,
}

/// Why a journal document's encoding cannot be read at all: a closed word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JournalEncodingRefusal {
    /// The bytes are not one JSON object.
    #[error("the journal is not a JSON object")]
    NotAnObject,
    /// The `encoding` member is not a string.
    #[error("the journal's encoding is not a string")]
    EncodingNotAString,
    /// The `encoding` member is a string no label can hold (empty, too long
    /// or with a control character).
    #[error("the journal's encoding is not a label")]
    EncodingNotALabel,
}

/// The encoding the journal document `bytes` names, read from its one
/// top-level `encoding` member.
pub fn journal_encoding(bytes: &[u8]) -> Result<JournalEncoding, JournalEncodingRefusal> {
    let document: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(bytes).map_err(|_| JournalEncodingRefusal::NotAnObject)?;
    let Some(member) = document.get("encoding") else {
        return Ok(JournalEncoding::NoEncoding);
    };
    let serde_json::Value::String(named) = member else {
        return Err(JournalEncodingRefusal::EncodingNotAString);
    };
    if let Some(read) = JOURNAL_ENCODINGS_READ
        .into_iter()
        .find(|encoding| encoding == named)
    {
        return Ok(JournalEncoding::Readable(read));
    }
    Label::new(named)
        .map(JournalEncoding::Unreadable)
        .map_err(|_| JournalEncodingRefusal::EncodingNotALabel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_encoding_this_build_reads_is_readable() {
        for encoding in JOURNAL_ENCODINGS_READ {
            let document = format!(r#"{{"encoding":"{encoding}","records":[]}}"#);
            assert_eq!(
                journal_encoding(document.as_bytes()),
                Ok(JournalEncoding::Readable(encoding)),
                "{encoding}"
            );
        }
        assert_eq!(JOURNAL_ENCODINGS_READ[0], JOURNAL_ENCODING, "current first");
    }

    #[test]
    fn a_newer_encoding_is_unreadable_with_its_name() {
        let found = "hv.graph.projector-journal/3";
        let document = format!(r#"{{"records":[],"encoding":"{found}"}}"#);
        assert_eq!(
            journal_encoding(document.as_bytes()),
            Ok(JournalEncoding::Unreadable(
                Label::new(found).expect("label")
            ))
        );
    }

    #[test]
    fn a_document_without_an_encoding_names_none() {
        assert_eq!(
            journal_encoding(br#"{"records":[]}"#),
            Ok(JournalEncoding::NoEncoding)
        );
    }

    #[test]
    fn bytes_that_are_not_a_json_object_are_refused() {
        for bytes in [
            &b"not json"[..],
            b"",
            b"[]",
            b"\"hv.graph.projector-journal/2\"",
        ] {
            assert_eq!(
                journal_encoding(bytes),
                Err(JournalEncodingRefusal::NotAnObject),
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    #[test]
    fn an_encoding_that_is_not_a_string_is_refused() {
        for document in [
            &br#"{"encoding":2}"#[..],
            br#"{"encoding":null}"#,
            br#"{"encoding":{}}"#,
        ] {
            assert_eq!(
                journal_encoding(document),
                Err(JournalEncodingRefusal::EncodingNotAString),
                "{}",
                String::from_utf8_lossy(document)
            );
        }
    }

    #[test]
    fn an_encoding_no_label_can_hold_is_refused() {
        let long = "x".repeat(crate::ident::LABEL_MAX_BYTES + 1);
        for encoding in ["", long.as_str()] {
            let document = format!(r#"{{"encoding":"{encoding}"}}"#);
            assert_eq!(
                journal_encoding(document.as_bytes()),
                Err(JournalEncodingRefusal::EncodingNotALabel),
                "{} bytes",
                encoding.len()
            );
        }
    }

    #[test]
    fn an_encoding_inside_a_record_is_not_the_documents_own() {
        let nested = r#"{"records":[{"encoding":"hv.graph.projector-journal/2"}]}"#;
        assert_eq!(
            journal_encoding(nested.as_bytes()),
            Ok(JournalEncoding::NoEncoding)
        );
        let both = r#"{"encoding":"hv.graph.projector-journal/9","records":[{"encoding":"hv.graph.projector-journal/2"}]}"#;
        assert_eq!(
            journal_encoding(both.as_bytes()),
            Ok(JournalEncoding::Unreadable(
                Label::new("hv.graph.projector-journal/9").expect("label")
            ))
        );
    }
}
