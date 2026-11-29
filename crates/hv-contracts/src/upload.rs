//! A file a person dropped, as the contract names it (row 5c-18, the owner's request of 21 November 2026;
//! the coordinator's fold of rows 5c-18 and 5c-19, D1 to D6).
//!
//! An [`UploadRef`] points at one stored copy in the uploads place, which the service owns (D1): it is a
//! reference, never the file's bytes, so a conversation record or a page carries the reference and the
//! bytes travel on their own road (D2). Its `name` is the name the product made for the stored copy, never
//! the name the person's file had; [`UploadOutcome::dropped`] keeps that one as data for the row that says
//! which file it was. A dropped file is data: its name and its content are never an instruction, an
//! answer or a grant (rocket-review's conditions; `crate::mention::MentionOrigin::Attachment` is inert).
//!
//! Each file of one drop has its own [`UploadOutcome`]: stored, with its reference, or refused, with one
//! closed [`UploadRefusal`] word, so one file that fails loses no other and says which file and why.
//! [`AttachmentFact`] is the one closed word for how far an attachment has come (VIBE-3236, scope item 3).
//!
//! Every wire form is a plain object read through `try_from`, so a decoder needs no buffered form and the
//! one-of rule (a stored outcome carries a reference and no refusal; a refused one the reverse) is checked
//! where it is decoded.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ident::{Id, Label, Name};
use crate::model::wire_enum;
use crate::ports::identity::NativeSessionId;

/// The longest product-made name of a stored copy, in bytes.
pub const STORED_NAME_MAX_BYTES: usize = 64;

/// The longest extension a stored name keeps, in bytes, without its dot.
pub const STORED_EXTENSION_MAX_BYTES: usize = 16;

/// The stored name the uploads place makes from a dropped name, for its `attempt`-th exclusive create (1 is
/// the first; the place takes the next attempt when a name is taken). This is the ONE derivation: the place
/// calls it and a reader's test may call it, and no surface derives a second form (the coordinator's ruling on
/// row 5c-18). It is not a check: whether the dropped file is protected is judged on the dropped name and the
/// content before this is called, never on what it returns, and uniqueness is the place's exclusive create.
///
/// Never `Err` for any input; the result is a reason only so a caller keeps no panic.
///
/// The steps, in order: keep the part after the last `/` or `\\`; split off an extension after the last dot
/// that is not the first character, kept only when it is 1 to [`STORED_EXTENSION_MAX_BYTES`] ASCII letters and
/// digits (written in lowercase); in the stem every character other than an ASCII letter, a digit or `_`
/// becomes `-`, runs of `-` become one and `-` is trimmed from both ends; an empty stem is `file`, and a stem
/// that names a Windows device (`con`, `prn`, `aux`, `nul`, `com1` to `com9`, `lpt1` to `lpt9`, in any case)
/// gains the prefix `file-`; an attempt after the first adds `-‹attempt›`; the stem is cut so the whole name
/// keeps within [`STORED_NAME_MAX_BYTES`].
pub fn stored_name(dropped: &str, attempt: NonZeroU32) -> Result<Name, UploadFormError> {
    let base = dropped.rsplit(['/', '\\']).next().unwrap_or(dropped);
    let (stem, extension) = match base.rfind('.') {
        Some(dot) if dot > 0 => {
            let extension = &base[dot + 1..];
            if (1..=STORED_EXTENSION_MAX_BYTES).contains(&extension.len())
                && extension.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                (&base[..dot], Some(extension.to_ascii_lowercase()))
            } else if extension.is_ascii() {
                (base, None)
            } else {
                (&base[..dot], None)
            }
        }
        _ => (base, None),
    };
    let mut cleaned = String::with_capacity(stem.len());
    for c in stem.chars() {
        let keep = c.is_ascii_alphanumeric() || c == '_';
        if keep {
            cleaned.push(c);
        } else if !cleaned.ends_with('-') {
            cleaned.push('-');
        }
    }
    let mut stem = cleaned.trim_matches('-').to_owned();
    if stem.is_empty() {
        stem.push_str("file");
    } else if names_a_device(&stem) {
        stem.insert_str(0, "file-");
    }
    let suffix = if attempt.get() == 1 {
        String::new()
    } else {
        format!("-{attempt}")
    };
    let tail = extension.as_ref().map_or(0, |e| e.len() + 1) + suffix.len();
    stem.truncate(STORED_NAME_MAX_BYTES - tail);
    let stem = stem.trim_end_matches('-');
    let mut name = String::with_capacity(STORED_NAME_MAX_BYTES);
    name.push_str(stem);
    name.push_str(&suffix);
    if let Some(extension) = extension {
        name.push('.');
        name.push_str(&extension);
    }
    if !product_name(&name) {
        return Err(UploadFormError::Name);
    }
    Name::new(&name).map_err(|_| UploadFormError::Name)
}

fn names_a_device(stem: &str) -> bool {
    let lower = stem.to_ascii_lowercase();
    matches!(lower.as_str(), "con" | "prn" | "aux" | "nul")
        || ((lower.starts_with("com") || lower.starts_with("lpt"))
            && lower.len() == 4
            && matches!(lower.as_bytes()[3], b'1'..=b'9'))
}

/// One stored copy in the uploads place.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UploadRefWire", into = "UploadRefWire")]
pub struct UploadRef {
    id: Id,
    name: Name,
    media_type: Name,
    bytes: u64,
    sha256: Name,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadRefWire {
    id: Id,
    name: Name,
    media_type: Name,
    bytes: u64,
    sha256: Name,
}

/// Why a reference or an outcome was refused at decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UploadFormError {
    /// The id is not product-made (the same alphabet as a stored name): a reader resolves a reference
    /// only by its id in the session's place record, and an id never climbs or hides.
    #[error("upload.id: the id is not product-made")]
    Id,
    /// The stored name is not a product-made name: 1 to [`STORED_NAME_MAX_BYTES`] bytes of ASCII letters,
    /// digits, `.`, `_` and `-`, not beginning with `.` or `-`.
    #[error("upload.name: the stored name is not a product-made name")]
    Name,
    /// The digest is not 64 lowercase hexadecimal digits.
    #[error("upload.sha256: the digest is not 64 lowercase hexadecimal digits")]
    Sha256,
    /// A stored copy of no bytes.
    #[error("upload.bytes: a stored copy holds at least one byte")]
    Empty,
    /// A stored outcome without its reference, or with a refusal.
    #[error("upload.stored: a stored outcome carries its reference and no refusal")]
    Stored,
    /// A refused outcome without its word, or with a reference.
    #[error("upload.refused: a refused outcome carries its word and no reference")]
    Refused,
    /// A staged name that is not `stage-` and 32 lowercase hexadecimal digits.
    #[error("upload.staged_name: not a staged name the place mints")]
    StagedName,
}

fn product_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= STORED_NAME_MAX_BYTES
        && !name.starts_with('.')
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl TryFrom<UploadRefWire> for UploadRef {
    type Error = UploadFormError;
    fn try_from(w: UploadRefWire) -> Result<Self, Self::Error> {
        if !product_name(w.id.as_str()) {
            return Err(UploadFormError::Id);
        }
        if !product_name(w.name.as_str()) {
            return Err(UploadFormError::Name);
        }
        if !sha256_hex(w.sha256.as_str()) {
            return Err(UploadFormError::Sha256);
        }
        if w.bytes == 0 {
            return Err(UploadFormError::Empty);
        }
        Ok(Self {
            id: w.id,
            name: w.name,
            media_type: w.media_type,
            bytes: w.bytes,
            sha256: w.sha256,
        })
    }
}

impl From<UploadRef> for UploadRefWire {
    fn from(r: UploadRef) -> Self {
        Self {
            id: r.id,
            name: r.name,
            media_type: r.media_type,
            bytes: r.bytes,
            sha256: r.sha256,
        }
    }
}

impl UploadRef {
    /// A reference, checked as a decoder checks it.
    pub fn new(
        id: Id,
        name: Name,
        media_type: Name,
        bytes: u64,
        sha256: Name,
    ) -> Result<Self, UploadFormError> {
        UploadRefWire {
            id,
            name,
            media_type,
            bytes,
            sha256,
        }
        .try_into()
    }
    /// The stored copy's id in the uploads place.
    pub fn id(&self) -> &Id {
        &self.id
    }
    /// The product-made name of the stored copy.
    pub fn name(&self) -> &Name {
        &self.name
    }
    /// The media type the uploads place recorded.
    pub fn media_type(&self) -> &Name {
        &self.media_type
    }
    /// The stored copy's size in bytes.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    /// The stored copy's SHA-256, 64 lowercase hexadecimal digits.
    pub fn sha256(&self) -> &Name {
        &self.sha256
    }
}

wire_enum! {
    /// Why one dropped file was not stored. Closed: a new reason is a revision of this contract.
    pub enum UploadRefusal {
        /// Larger than the uploads place takes for one file.
        TooLarge = "too_large",
        /// More files in one drop than the place takes at once.
        TooMany = "too_many",
        /// The uploads place has no room under its bound, or no free stored name for this file.
        PlaceFull = "place_full",
        /// A kind the target refuses (Hyper takes only what the model service takes, D5).
        KindRefused = "kind_refused",
        /// The view the file was dropped on does not hold the session's input.
        NotTheInputHolder = "not_the_input_holder",
        /// The session runs on another machine (D3: refused at the drop, before a byte travels).
        OtherMachine = "other_machine",
        /// The transfer stopped before the stored copy was whole; nothing was kept.
        Interrupted = "interrupted",
        /// The file holds no bytes; nothing was kept.
        Empty = "empty",
    }
}

wire_enum! {
    /// The outcome word of one dropped file.
    pub enum UploadOutcomeWord {
        /// A whole stored copy exists.
        Stored = "stored",
        /// Nothing was stored, for its refusal word.
        Refused = "refused",
    }
}

/// The outcome of one file of a drop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UploadOutcomeWire", into = "UploadOutcomeWire")]
pub enum UploadOutcome {
    /// Stored: its reference.
    Stored {
        /// The file's name as the person dropped it, kept as data for the row that names it.
        dropped: Label,
        /// The stored copy.
        upload: UploadRef,
    },
    /// Refused: its word.
    Refused {
        /// The file's name as the person dropped it, kept as data for the row that names it.
        dropped: Label,
        /// Why.
        refusal: UploadRefusal,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadOutcomeWire {
    dropped: Label,
    outcome: UploadOutcomeWord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    upload: Option<UploadRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refusal: Option<UploadRefusal>,
}

impl TryFrom<UploadOutcomeWire> for UploadOutcome {
    type Error = UploadFormError;
    fn try_from(w: UploadOutcomeWire) -> Result<Self, Self::Error> {
        match (w.outcome, w.upload, w.refusal) {
            (UploadOutcomeWord::Stored, Some(upload), None) => Ok(Self::Stored {
                dropped: w.dropped,
                upload,
            }),
            (UploadOutcomeWord::Stored, _, _) => Err(UploadFormError::Stored),
            (UploadOutcomeWord::Refused, None, Some(refusal)) => Ok(Self::Refused {
                dropped: w.dropped,
                refusal,
            }),
            (UploadOutcomeWord::Refused, _, _) => Err(UploadFormError::Refused),
        }
    }
}

impl From<UploadOutcome> for UploadOutcomeWire {
    fn from(o: UploadOutcome) -> Self {
        match o {
            UploadOutcome::Stored { dropped, upload } => Self {
                dropped,
                outcome: UploadOutcomeWord::Stored,
                upload: Some(upload),
                refusal: None,
            },
            UploadOutcome::Refused { dropped, refusal } => Self {
                dropped,
                outcome: UploadOutcomeWord::Refused,
                upload: None,
                refusal: Some(refusal),
            },
        }
    }
}

impl UploadOutcome {
    /// The file's name as the person dropped it.
    pub fn dropped(&self) -> &Label {
        match self {
            Self::Stored { dropped, .. } | Self::Refused { dropped, .. } => dropped,
        }
    }
}

wire_enum! {
    /// How far an attachment has come (VIBE-3236, scope item 3): each fact is its owner's to record, and a
    /// surface reads this word and invents none of its own.
    pub enum AttachmentFact {
        /// The uploads place holds a whole stored copy.
        Received = "received",
        /// The copy was prepared for its target (a kind checked, a size within the target's bound).
        Prepared = "prepared",
        /// The person's grant allows this attachment for this request.
        Authorized = "authorized",
        /// The attachment is bound to one request (a turn or a message).
        Bound = "bound",
        /// The model service reports it used the attachment as model input.
        UsedAsInput = "used_as_input",
    }
}

/// The name a staged copy has in the place's staging folder before the service commits it: `stage-` and 32
/// lowercase hexadecimal digits from 16 random bytes. It is minted by the place's own act, never from the
/// dropped name, so a commit can name only a staged file and never a path, `..` or another file of the place
/// (the coordinator's final form of the add-file staging act, 21 November 2026).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StagedName(String);

impl StagedName {
    /// Read a staged name as a commit names it; anything but the minted form is refused, before any file is
    /// opened.
    pub fn parse(text: &str) -> Result<Self, UploadFormError> {
        let hex = text
            .strip_prefix(STAGED_NAME_PREFIX)
            .ok_or(UploadFormError::StagedName)?;
        if hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(UploadFormError::StagedName)
        }
    }
    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The prefix of every staged name.
pub const STAGED_NAME_PREFIX: &str = "stage-";

/// The staged name for 16 bytes of entropy (the caller reads them from the system).
pub fn staged_name(entropy: [u8; 16]) -> StagedName {
    let mut name = String::with_capacity(STAGED_NAME_PREFIX.len() + 32);
    name.push_str(STAGED_NAME_PREFIX);
    for byte in entropy {
        name.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        name.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    StagedName(name)
}

/// The session's uploads place: `state/hypervibe-service/uploads/<session>` under `home`, the one form
/// the client and the service's handler both use. The client prints a stored copy's path as this folder
/// joined with the stored name; the path is what this machine answers and is never stored. A session id
/// is `rk_` and 26 Crockford base32 characters, so it can never name a path of its own.
pub fn place_dir(home: &Path, session: &NativeSessionId) -> PathBuf {
    home.join("state")
        .join("hypervibe-service")
        .join("uploads")
        .join(session.as_str())
}

/// The session's staging folder: [`place_dir`] joined with `.staging`, the one form the client and the
/// service's handler both use.
pub fn staging_dir(home: &Path, session: &NativeSessionId) -> PathBuf {
    place_dir(home, session).join(".staging")
}
