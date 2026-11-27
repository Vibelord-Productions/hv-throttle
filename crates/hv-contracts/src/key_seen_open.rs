//! The mark that the control-store key was seen open to others (Reactor;
//! rocket-review's class A finding on the kept key, 27 November 2026, and the
//! coordinator's decision to re-key the store in place).
//!
//! A key that was readable or replaceable by another user may have been
//! read. Every reader that refuses the key, or its folder, because it is
//! open to others leaves this mark: `hyper setup`, `hyper setup status` and
//! the service's key read at start. The next setup after the person narrows
//! the key then re-keys the store instead of going on with a key someone may
//! hold.
//!
//! The mark is content-free: it names which part was open (the key file or
//! its folder), the permission bits seen, who saw it and when, and nothing of
//! the key or of any path's text. Its place is fixed under the installation
//! root, in the record's own private folder. This module holds the place, the
//! form, the writer of the document and its reader. Writing the file is each
//! reader's own I/O: a new file of mode `0600`, created only where none
//! stands (the first sighting stays), in a folder that reader has already
//! found to be the uid's alone. This crate does no file I/O.

use serde::{Deserialize, Serialize};

/// The mark, relative to the installation root.
pub const KEY_SEEN_OPEN_REL: &str = "state/hypervibe-service/key-seen-open.json";

/// The mark's file name inside the record's folder.
pub const KEY_SEEN_OPEN_FILE: &str = "key-seen-open.json";

/// The mark's schema word.
pub const KEY_SEEN_OPEN_SCHEMA: &str = "hypervibe.key-seen-open/1";

/// The largest mark a reader takes.
pub const MAX_KEY_SEEN_OPEN_BYTES: usize = 1024;

/// Which part of the key's custody was open to others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenPart {
    /// The key file itself.
    KeyFile,
    /// The folder that holds it (`keys/`).
    KeyFolder,
    /// The installation's home, writable by others, so another user could
    /// swap `keys/` (a whole home widened at once).
    Home,
}

/// Which reader saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeenBy {
    /// `hyper setup`, or `hyper update` through the same writer.
    Setup,
    /// `hyper setup status`.
    SetupStatus,
    /// The service's key read at start.
    Service,
}

/// The mark's document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeySeenOpen {
    /// [`KEY_SEEN_OPEN_SCHEMA`].
    pub schema: String,
    /// Which part was open.
    pub part: OpenPart,
    /// Its permission bits as seen (`mode & 0o7777`).
    pub mode: u32,
    /// Who saw it.
    pub seen_by: SeenBy,
    /// When, in milliseconds since the Unix epoch.
    pub seen_at_unix_ms: u64,
}

/// Why a mark's text is not taken as a mark.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeySeenOpenRefusal {
    /// It is larger than [`MAX_KEY_SEEN_OPEN_BYTES`].
    #[error("the mark is larger than {MAX_KEY_SEEN_OPEN_BYTES} bytes")]
    TooLarge,
    /// It is not the mark's form.
    #[error("the mark is not a well-formed mark: {0}")]
    Malformed(String),
    /// Its schema is another one.
    #[error("the mark's schema is not {KEY_SEEN_OPEN_SCHEMA}")]
    OtherSchema,
}

impl KeySeenOpen {
    /// The mark for `part` seen open with `mode` by `seen_by` at
    /// `seen_at_unix_ms`. Only the permission bits of `mode` are kept.
    pub fn new(part: OpenPart, mode: u32, seen_by: SeenBy, seen_at_unix_ms: u64) -> Self {
        Self {
            schema: KEY_SEEN_OPEN_SCHEMA.to_owned(),
            part,
            mode: mode & 0o7777,
            seen_by,
            seen_at_unix_ms,
        }
    }

    /// The mark's document, one line of JSON and a newline.
    pub fn document(&self) -> String {
        let mut text = serde_json::to_string(self).unwrap_or_default();
        text.push('\n');
        text
    }

    /// The mark read from `text`: its size, form and schema are checked. Any
    /// mark that stands at [`KEY_SEEN_OPEN_REL`] says the key was seen open,
    /// whatever its fields; a reader that cannot parse one still treats the
    /// key as seen open.
    pub fn parse(text: &str) -> Result<Self, KeySeenOpenRefusal> {
        if text.len() > MAX_KEY_SEEN_OPEN_BYTES {
            return Err(KeySeenOpenRefusal::TooLarge);
        }
        let mark: Self = serde_json::from_str(text)
            .map_err(|error| KeySeenOpenRefusal::Malformed(error.to_string()))?;
        if mark.schema != KEY_SEEN_OPEN_SCHEMA {
            return Err(KeySeenOpenRefusal::OtherSchema);
        }
        Ok(mark)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_reads_back_as_it_was_written_and_names_nothing_of_the_key() {
        let mark = KeySeenOpen::new(
            OpenPart::KeyFile,
            0o100644,
            SeenBy::Setup,
            1_795_800_000_000,
        );
        assert_eq!(mark.mode, 0o644, "only the permission bits are kept");
        let text = mark.document();
        assert!(text.ends_with('\n') && text.lines().count() == 1, "{text}");
        assert_eq!(KeySeenOpen::parse(&text), Ok(mark));
        for word in ["path", "hex", "control-store.key", "keys/"] {
            assert!(!text.contains(word), "the mark names {word}: {text}");
        }
    }

    #[test]
    fn a_mark_of_another_form_or_size_is_not_taken() {
        let other = KeySeenOpen::new(OpenPart::KeyFolder, 0o755, SeenBy::Service, 1)
            .document()
            .replace(KEY_SEEN_OPEN_SCHEMA, "hypervibe.key-seen-open/2");
        assert_eq!(
            KeySeenOpen::parse(&other),
            Err(KeySeenOpenRefusal::OtherSchema)
        );
        assert!(matches!(
            KeySeenOpen::parse("{\"schema\":\"hypervibe.key-seen-open/1\",\"extra\":1}"),
            Err(KeySeenOpenRefusal::Malformed(_))
        ));
        assert_eq!(
            KeySeenOpen::parse(&" ".repeat(MAX_KEY_SEEN_OPEN_BYTES + 1)),
            Err(KeySeenOpenRefusal::TooLarge)
        );
    }

    #[test]
    fn the_mark_lives_in_the_records_folder() {
        assert_eq!(
            KEY_SEEN_OPEN_REL,
            format!("state/hypervibe-service/{KEY_SEEN_OPEN_FILE}")
        );
    }
}
