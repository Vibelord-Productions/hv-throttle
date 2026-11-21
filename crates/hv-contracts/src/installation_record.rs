//! The local profile's installation record, `hypervibe.service-local/1`: its
//! parse, the custody rules of its trusted read, and the one readiness word
//! of "whose a run is" with its sentence (row 5a-16, member 2).
//!
//! `hyper setup` writes `$HYPER_HOME/state/hypervibe-service/local.json`.
//! Three readers judge it by this module, so none words or judges it twice:
//! hv-control's trusted read (the service and the engine, member 1b), and
//! `hyper setup status` (Reactor's row), which may not depend on hv-control.
//!
//! # Pure, with the walk injected
//!
//! This module does no I/O and names no hv-sys type (integration's condition
//! 1, 21 November 2026). The walk over the folders from `/` to the record is
//! a caller's: it reports each [`Step`] it looked at to a judge, and ends in
//! one [`Walked`]. [`judge_step`] is that judge; [`reading_of`] turns the
//! walk's end into a [`Reading`]; [`SubjectReadiness::of`] gives the word and
//! its sentence. hv-control maps its own walk, and later hv-sys's, onto
//! [`Step`] and [`Walked`] one to one.
//!
//! # The rules, unchanged from member 1b
//!
//! - From `/` down to the home, a folder may be root's or the starting uid's;
//!   from the home down, only the starting uid's. No folder may be writable
//!   by group or others, a sticky folder (`/tmp`'s `1777`) included.
//! - The record must be a regular file of the starting uid, with no group or
//!   other bit at all, and readable by its owner.
//! - A link anywhere is not trusted; a name of the wrong kind is not trusted.
//! - Only "no such file or folder", met after every step before it was judged
//!   trusted, is absent. Any other failure to look is not trusted.
//! - A trusted record larger than [`MAX_RECORD_BYTES`], not UTF-8, or that
//!   does not parse, is refused: the one stop, before any write. A trusted
//!   record naming another installing uid is not trusted.
//!
//! The closed [`UntrustedCause`] says which rule refused; the sentence's
//! person phrase is chosen from it (rocket-ux-mockup's record r2,
//! e80167e2ff97def0).

use std::fmt;
use std::path::{Path, PathBuf};

use crate::ident::{Id, Label, OperationId};
use crate::installation::service_bootstrap::is_credential_id;
use crate::model::wire_enum;
use crate::ports::store::StoreId;
use serde::Deserialize;

/// The schema this record carries.
pub const SCHEMA: &str = "hypervibe.service-local/1";

/// The one profile the record names.
pub const LOCAL_PROFILE: &str = "local";

/// The one store kind of the local profile: the embedded SQLite store.
pub const STORE_KIND_SQLITE: &str = "sqlite";

/// The one key source this build reads: the interim bootstrap key facility.
pub const KEY_SOURCE_KEY_FILE: &str = "key-file";

/// Bound on the record. A machine-written record of a few hundred bytes.
pub const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// The record's place under `$HYPER_HOME`: the folders, then the file.
pub const RECORD_FOLDERS: [&str; 2] = ["state", "hypervibe-service"];

/// The record's file name in the last of [`RECORD_FOLDERS`].
pub const RECORD_FILE: &str = "local.json";

/// The prefix of an installation id.
const INSTALLATION_ID_PREFIX: &str = "installation:";

/// A member read only for its text: a string, or anything else (which no
/// rule accepts). Lets the schema and the profile be judged before the strict
/// decode without an untyped value (INT-FR-63).
#[derive(Deserialize)]
#[serde(untagged)]
enum Word {
    Text(String),
    Other(serde::de::IgnoredAny),
}

impl Word {
    fn text(word: Option<Word>) -> Option<String> {
        match word {
            Some(Word::Text(text)) => Some(text),
            Some(Word::Other(_)) | None => None,
        }
    }
}

/// The two discriminating members, read first so a record of another kind,
/// such as the team server's, is named as such rather than reported as an
/// unknown key.
#[derive(Deserialize)]
struct Head {
    #[serde(default)]
    schema: Option<Word>,
    #[serde(default)]
    profile: Option<Word>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(rename = "schema")]
    _schema: serde::de::IgnoredAny,
    #[serde(rename = "profile")]
    _profile: serde::de::IgnoredAny,
    authority_id: String,
    store: StoreBlock,
    key: KeyBlock,
    installation: InstallationBlock,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreBlock {
    kind: String,
    store_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyBlock {
    source: String,
    file: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationBlock {
    id: String,
    operation_id: String,
    owner: OwnerBlock,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerBlock {
    uid: u32,
    login: String,
}

/// The OS user the record names as the installing owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOwner {
    /// The POSIX user id. The owner is matched by this alone.
    pub uid: u32,
    /// The login at installation, for display only; it decides nothing.
    pub login: Label,
}

/// A validated installation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationRecord {
    /// The authority this installation is.
    pub authority_id: Id,
    /// The identity of the control store the record binds.
    pub store_id: StoreId,
    /// The key file's name in `$HYPER_HOME/keys/`.
    pub key_file: String,
    /// The installation's one id: the key of every derived id.
    pub installation_id: Id,
    /// The operation that installed the installation.
    pub install_operation: OperationId,
    /// The OS user that owns the installation.
    pub owner: RecordOwner,
}

/// Why the record did not yield a local profile. Every variant is decided
/// before anything is opened, bound or served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordRefusal {
    /// No record at the path.
    Missing {
        /// Where it was looked for.
        path: PathBuf,
    },
    /// The record could not be read, is not a regular file, or is larger
    /// than [`MAX_RECORD_BYTES`].
    Unreadable {
        /// The record.
        path: PathBuf,
        /// What failed.
        detail: String,
    },
    /// Not a JSON object of this schema's shape (an unknown key included).
    Unparsable {
        /// The parser's account. The record holds names, never secrets.
        detail: String,
    },
    /// Another schema, the team server's `hypervibe.service-bootstrap/1`
    /// among them.
    WrongSchema {
        /// The schema the record names, if any.
        found: Option<String>,
    },
    /// A profile other than [`LOCAL_PROFILE`].
    ProfileNotServed {
        /// The profile the record names, if any.
        profile: Option<String>,
    },
    /// A field outside its rule.
    Invalid {
        /// The field.
        field: &'static str,
        /// The rule it broke.
        detail: String,
    },
}

impl RecordRefusal {
    /// The refusal in plain words for a person: what is wrong with the
    /// record, never the parser's account and never a path (the path goes in
    /// Details). It fills `‹refusal›` in [`SubjectWord::RecordRefused`]'s
    /// sentence.
    pub fn plain(&self) -> String {
        match self {
            Self::Missing { .. } => "it is missing".to_owned(),
            Self::Unreadable { .. } => format!("it is larger than {MAX_RECORD_BYTES} bytes"),
            Self::Unparsable { .. } => "it is not a well-formed installation record".to_owned(),
            Self::WrongSchema { .. } => "it is another kind of record".to_owned(),
            Self::ProfileNotServed { .. } => {
                "it names a profile this version does not serve".to_owned()
            }
            Self::Invalid { field, .. } => format!("its field {field} is not valid"),
        }
    }
}

impl fmt::Display for RecordRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing { path } => write!(
                f,
                "no local record at {}; `hyper setup` writes it for the local profile",
                path.display()
            ),
            Self::Unreadable { path, detail } => {
                write!(f, "local record {} is unreadable: {detail}", path.display())
            }
            Self::Unparsable { detail } => {
                write!(f, "local record does not parse as {SCHEMA}: {detail}")
            }
            Self::WrongSchema { found } => {
                write!(f, "local record names schema {found:?}, not {SCHEMA:?}")
            }
            Self::ProfileNotServed { profile } => write!(
                f,
                "local record names profile {profile:?}; `hv-service serve-local` serves only \
                 {LOCAL_PROFILE:?}"
            ),
            Self::Invalid { field, detail } => write!(f, "local record field {field}: {detail}"),
        }
    }
}

fn invalid(field: &'static str, detail: impl Into<String>) -> RecordRefusal {
    RecordRefusal::Invalid {
        field,
        detail: detail.into(),
    }
}

/// Whether `text` is an installation id in its one form: `installation:`
/// and 16 lowercase hexadecimal digits, as setup mints it.
pub fn is_installation_id(text: &str) -> bool {
    text.strip_prefix(INSTALLATION_ID_PREFIX)
        .is_some_and(|hex| {
            hex.len() == 16 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Validate a record's text. The schema and the profile are checked first,
/// so a record of another kind, such as the team server's, is named as such
/// rather than reported as an unknown key.
pub fn parse(text: &str) -> Result<InstallationRecord, RecordRefusal> {
    let unparsable = |error: serde_json::Error| RecordRefusal::Unparsable {
        detail: error.to_string(),
    };
    if !text.trim_start().starts_with('{') {
        // A JSON document that is not an object (or no JSON at all).
        serde_json::from_str::<serde::de::IgnoredAny>(text).map_err(unparsable)?;
        return Err(RecordRefusal::Unparsable {
            detail: "the record is not a JSON object".to_owned(),
        });
    }
    let head: Head = serde_json::from_str(text).map_err(unparsable)?;
    let schema = Word::text(head.schema);
    if schema.as_deref() != Some(SCHEMA) {
        return Err(RecordRefusal::WrongSchema { found: schema });
    }
    let profile = Word::text(head.profile);
    if profile.as_deref() != Some(LOCAL_PROFILE) {
        return Err(RecordRefusal::ProfileNotServed { profile });
    }
    let document: Document = serde_json::from_str(text).map_err(unparsable)?;
    let authority_id = Id::new(&document.authority_id)
        .map_err(|error| invalid("authority_id", error.to_string()))?;
    if document.store.kind != STORE_KIND_SQLITE {
        return Err(invalid(
            "store.kind",
            format!(
                "{:?}; the local profile's control store is the embedded SQLite store \
                 ({STORE_KIND_SQLITE:?})",
                document.store.kind
            ),
        ));
    }
    let store_id = StoreId::new(&document.store.store_id)
        .map_err(|error| invalid("store.store_id", error.to_string()))?;
    if document.key.source != KEY_SOURCE_KEY_FILE {
        return Err(invalid(
            "key.source",
            format!(
                "{:?}; this build reads the store key only from the interim key file \
                 ({KEY_SOURCE_KEY_FILE:?})",
                document.key.source
            ),
        ));
    }
    if !is_credential_id(&document.key.file) {
        return Err(invalid(
            "key.file",
            "must be a plain file name in $HYPER_HOME/keys/ (1 to 64 letters, digits, '.', '_' \
             or '-', not starting with '.')",
        ));
    }
    if !is_installation_id(&document.installation.id) {
        return Err(invalid(
            "installation.id",
            "must be `installation:` and 16 lowercase hexadecimal digits, as setup mints it",
        ));
    }
    let installation_id = Id::new(&document.installation.id)
        .map_err(|error| invalid("installation.id", error.to_string()))?;
    let install_operation = OperationId::new(&document.installation.operation_id)
        .map_err(|error| invalid("installation.operation_id", error.to_string()))?;
    let login = Label::new(&document.installation.owner.login)
        .map_err(|error| invalid("installation.owner.login", error.to_string()))?;
    Ok(InstallationRecord {
        authority_id,
        store_id,
        key_file: document.key.file,
        installation_id,
        install_operation,
        owner: RecordOwner {
            uid: document.installation.owner.uid,
            login,
        },
    })
}

wire_enum! {
    /// Which rule found a step of the record's way, or the record, not
    /// trusted. Closed: a new cause is a new member with its own ruling
    /// (integration's condition 3).
    pub enum UntrustedCause {
        /// A symbolic link, at any name on the way or at the record.
        Link = "link",
        /// Not the kind expected: a step that is not a folder, or a record
        /// that is not a regular file.
        WrongKind = "wrong_kind",
        /// Owned by a uid the rule does not admit there.
        ForeignOwner = "foreign_owner",
        /// Writable by group or others (a sticky folder included).
        WritableByOthers = "writable_by_others",
        /// The record has a group or other bit and no group or other write
        /// bit (only its owner may read it).
        ReadableByOthers = "readable_by_others",
        /// It could not be looked at, opened or read (any failure other
        /// than "no such file or folder"), or its owner has no read bit.
        Unreadable = "unreadable",
        /// A trusted record that names another installing uid.
        AnotherInstaller = "another_installer",
    }
}

/// A refusal of trust: its cause, and member 1b's own account of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Untrusted {
    /// Which rule refused.
    pub cause: UntrustedCause,
    /// The rule's account, for Details and logs (member 1b's text).
    pub detail: String,
}

impl Untrusted {
    fn new(cause: UntrustedCause, detail: impl Into<String>) -> Untrusted {
        Untrusted {
            cause,
            detail: detail.into(),
        }
    }
}

/// Whether a folder on the record's way may hold it. From the home down it
/// must be the starting uid's; above the home, root's or the starting uid's.
/// No folder may be writable by group or others, a sticky folder included.
pub fn folder_custody(
    starting_uid: u32,
    inside_home: bool,
    folder_uid: u32,
    folder_mode: u32,
) -> Result<(), Untrusted> {
    if inside_home && folder_uid != starting_uid {
        return Err(Untrusted::new(
            UntrustedCause::ForeignOwner,
            format!("the folder belongs to uid {folder_uid}, not the starting uid {starting_uid}"),
        ));
    }
    if !inside_home && folder_uid != starting_uid && folder_uid != 0 {
        return Err(Untrusted::new(
            UntrustedCause::ForeignOwner,
            format!(
                "the folder belongs to uid {folder_uid}, neither root's nor the starting uid \
                 {starting_uid}'s"
            ),
        ));
    }
    if folder_mode & 0o022 != 0 {
        let sticky = if folder_mode & 0o1000 != 0 {
            " (sticky)"
        } else {
            ""
        };
        return Err(Untrusted::new(
            UntrustedCause::WritableByOthers,
            format!(
                "the folder has mode {:o}{sticky}; another user can write it",
                folder_mode & 0o7777
            ),
        ));
    }
    Ok(())
}

/// Whether the record file may be read: the starting uid's, readable by its
/// owner, and with no group or other bit.
pub fn record_custody(starting_uid: u32, file_uid: u32, file_mode: u32) -> Result<(), Untrusted> {
    if file_uid != starting_uid {
        return Err(Untrusted::new(
            UntrustedCause::ForeignOwner,
            format!("the record belongs to uid {file_uid}, not the starting uid {starting_uid}"),
        ));
    }
    if file_mode & 0o077 != 0 {
        let cause = if file_mode & 0o022 != 0 {
            UntrustedCause::WritableByOthers
        } else {
            UntrustedCause::ReadableByOthers
        };
        return Err(Untrusted::new(
            cause,
            format!(
                "the record has mode {:o}; only its owner may read it",
                file_mode & 0o777
            ),
        ));
    }
    if file_mode & 0o400 == 0 {
        return Err(Untrusted::new(
            UntrustedCause::Unreadable,
            format!(
                "the record has mode {:o}; its owner cannot read it",
                file_mode & 0o777
            ),
        ));
    }
    Ok(())
}

/// What a name on the record's way is, as the walk looked at it without
/// following it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// A real folder.
    Folder,
    /// A regular file.
    File,
    /// A symbolic link (never followed).
    Link,
    /// Anything else: a FIFO, a socket, a device.
    Other,
}

/// One name the walk looked at, from `/` down to the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step<'a> {
    /// The name's path.
    pub path: &'a Path,
    /// True from the home itself down; false above it.
    pub inside_home: bool,
    /// True for the record itself; false for a folder on the way.
    pub last: bool,
    /// Its owner.
    pub uid: u32,
    /// Its full mode (`st_mode`), the sticky bit included.
    pub mode: u32,
    /// Its kind.
    pub kind: StepKind,
}

/// The judge every walk calls at each step: the kind first, then the
/// custody rule of a folder or of the record.
pub fn judge_step(starting_uid: u32, step: &Step<'_>) -> Result<(), Untrusted> {
    match (step.kind, step.last) {
        (StepKind::Link, _) => Err(Untrusted::new(UntrustedCause::Link, "is a link")),
        (StepKind::Folder, false) => {
            folder_custody(starting_uid, step.inside_home, step.uid, step.mode)
        }
        (_, false) => Err(Untrusted::new(UntrustedCause::WrongKind, "is not a folder")),
        (StepKind::File, true) => record_custody(starting_uid, step.uid, step.mode),
        (_, true) => Err(Untrusted::new(
            UntrustedCause::WrongKind,
            "is not a regular file",
        )),
    }
}

/// How a walk ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Walked {
    /// The record's bytes, read from the judged handle: at most
    /// [`MAX_RECORD_BYTES`] + 1, so a longer record arrives longer.
    Bytes(Vec<u8>),
    /// "No such file or folder" at a name whose every step before it was
    /// judged trusted.
    Absent,
    /// The judge refused the step at `path`.
    NotTrusted {
        /// The first untrusted step.
        path: PathBuf,
        /// Whether that step is the record itself.
        last: bool,
        /// Why.
        untrusted: Untrusted,
    },
    /// A step could not be looked at, opened or read.
    Unreadable {
        /// The step.
        path: PathBuf,
        /// Whether that step is the record itself.
        last: bool,
        /// What failed, as the walk words it.
        detail: String,
    },
    /// The record, trusted at every step, holds more than
    /// [`MAX_RECORD_BYTES`]: refused, as for [`Walked::Bytes`] past the bound.
    TooLarge,
}

/// What the trusted read of the record found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reading {
    /// No record, and every folder the walk reached is trusted.
    NoInstallation,
    /// Present, or not provably absent, and not trusted.
    NotTrusted {
        /// The first untrusted step.
        path: PathBuf,
        /// Whether that step is the record itself.
        last: bool,
        /// Why.
        untrusted: Untrusted,
    },
    /// Trusted and malformed: the one stop, before any write.
    Refused(RecordRefusal),
    /// Trusted and well formed.
    Trusted(InstallationRecord),
}

impl Reading {
    /// Member 1b's account of an untrusted reading: `‹path›: ‹detail›`.
    pub fn untrusted_account(&self) -> Option<String> {
        match self {
            Self::NotTrusted {
                path, untrusted, ..
            } => Some(format!("{}: {}", path.display(), untrusted.detail)),
            _ => None,
        }
    }
}

/// The reading a walk's end gives: the record's bound, its text and its
/// installing uid are judged here, after the walk trusted every step.
pub fn reading_of(walked: Walked, record_path: &Path, starting_uid: u32) -> Reading {
    match walked {
        Walked::Absent => Reading::NoInstallation,
        Walked::NotTrusted {
            path,
            last,
            untrusted,
        } => Reading::NotTrusted {
            path,
            last,
            untrusted,
        },
        Walked::Unreadable { path, last, detail } => Reading::NotTrusted {
            path,
            last,
            untrusted: Untrusted::new(UntrustedCause::Unreadable, detail),
        },
        Walked::TooLarge => Reading::Refused(too_large(record_path)),
        Walked::Bytes(bytes) => {
            if bytes.len() as u64 > MAX_RECORD_BYTES {
                return Reading::Refused(too_large(record_path));
            }
            let Ok(text) = String::from_utf8(bytes) else {
                return Reading::Refused(RecordRefusal::Unparsable {
                    detail: "the record is not UTF-8".to_owned(),
                });
            };
            match parse(&text) {
                Err(refusal) => Reading::Refused(refusal),
                Ok(record) if record.owner.uid != starting_uid => Reading::NotTrusted {
                    path: record_path.to_path_buf(),
                    last: true,
                    untrusted: Untrusted::new(
                        UntrustedCause::AnotherInstaller,
                        format!(
                            "the record names the installing uid {}, not the starting uid \
                             {starting_uid}",
                            record.owner.uid
                        ),
                    ),
                },
                Ok(record) => Reading::Trusted(record),
            }
        }
    }
}

fn too_large(record_path: &Path) -> RecordRefusal {
    RecordRefusal::Unreadable {
        path: record_path.to_path_buf(),
        detail: format!("larger than {MAX_RECORD_BYTES} bytes"),
    }
}

wire_enum! {
    /// The one readiness word of "whose a run is" (rocket-review's condition
    /// 5). The wire form for `--json` and Details; a person reads the
    /// sentence ([`SubjectReadiness::sentence`]).
    pub enum SubjectWord {
        /// The record is trusted and names the starting uid.
        Subject = "subject",
        /// No record, every folder on the way trusted.
        NoInstallation = "no_installation",
        /// A step or the record is not trusted.
        RecordNotTrusted = "record_not_trusted",
        /// The record is trusted and malformed: runs do not start.
        RecordRefused = "record_refused",
        /// The home lies inside the workspace the run works in (the engine's
        /// word; setup status has no workspace and never answers it).
        HomeInWorkspace = "home_in_workspace",
    }
}

/// The facts one readiness word's sentence is made of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadinessFacts {
    /// [`SubjectWord::Subject`].
    Subject {
        /// The installation's id.
        installation_id: Id,
    },
    /// [`SubjectWord::NoInstallation`].
    NoInstallation {
        /// The home looked in.
        home: PathBuf,
    },
    /// [`SubjectWord::RecordNotTrusted`].
    NotTrusted {
        /// The first untrusted step.
        path: PathBuf,
        /// Whether that step is the record itself.
        last: bool,
        /// Why.
        cause: UntrustedCause,
    },
    /// [`SubjectWord::RecordRefused`].
    Refused {
        /// The record's refusal.
        refusal: RecordRefusal,
    },
    /// [`SubjectWord::HomeInWorkspace`].
    HomeInWorkspace {
        /// The home.
        home: PathBuf,
    },
}

/// The readiness of "whose a run is": the word and the facts of its
/// sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectReadiness {
    /// The facts; the word follows from them.
    pub facts: ReadinessFacts,
}

impl SubjectReadiness {
    /// The readiness a reading gives, for a run started with `home`.
    pub fn of(reading: &Reading, home: &Path) -> SubjectReadiness {
        let facts = match reading {
            Reading::NoInstallation => ReadinessFacts::NoInstallation {
                home: home.to_path_buf(),
            },
            Reading::NotTrusted {
                path,
                last,
                untrusted,
            } => ReadinessFacts::NotTrusted {
                path: path.clone(),
                last: *last,
                cause: untrusted.cause,
            },
            Reading::Refused(refusal) => ReadinessFacts::Refused {
                refusal: refusal.clone(),
            },
            Reading::Trusted(record) => ReadinessFacts::Subject {
                installation_id: record.installation_id.clone(),
            },
        };
        SubjectReadiness { facts }
    }

    /// The engine's fifth word: the home lies inside the run's workspace.
    pub fn home_in_workspace(home: &Path) -> SubjectReadiness {
        SubjectReadiness {
            facts: ReadinessFacts::HomeInWorkspace {
                home: home.to_path_buf(),
            },
        }
    }

    /// The wire word.
    pub fn word(&self) -> SubjectWord {
        match &self.facts {
            ReadinessFacts::Subject { .. } => SubjectWord::Subject,
            ReadinessFacts::NoInstallation { .. } => SubjectWord::NoInstallation,
            ReadinessFacts::NotTrusted { .. } => SubjectWord::RecordNotTrusted,
            ReadinessFacts::Refused { .. } => SubjectWord::RecordRefused,
            ReadinessFacts::HomeInWorkspace { .. } => SubjectWord::HomeInWorkspace,
        }
    }

    /// The refusal's sentence when a conversation's record holds a subject
    /// and this start derives none: [`OWN_RECORD_LEAD`], then this
    /// readiness's own sentence verbatim (rocket-ux-mockup's r6).
    pub fn own_record_sentence(&self) -> String {
        format!("{OWN_RECORD_LEAD} {}", self.sentence())
    }

    /// The person's sentence (rocket-ux-mockup's FINAL record with r2,
    /// e80167e2ff97def0). The human line prints this only.
    pub fn sentence(&self) -> String {
        match &self.facts {
            ReadinessFacts::Subject { installation_id } => {
                format!("Runs here are yours, on installation {installation_id}.")
            }
            ReadinessFacts::NoInstallation { home } => format!(
                "No installation record in {}, so runs use the product's settings only.",
                home.display()
            ),
            ReadinessFacts::NotTrusted { path, last, cause } => format!(
                "The installation record is not trusted, so runs use the product's settings \
                 only: {} {}. {}",
                path.display(),
                rule_phrase(*cause, *last),
                step_sentence(*cause)
            ),
            ReadinessFacts::Refused { refusal } => format!(
                "The installation record cannot be read: {}. Runs do not start until it can be \
                 read; Details names its path.",
                refusal.plain()
            ),
            ReadinessFacts::HomeInWorkspace { home } => format!(
                "{} is inside this workspace, so runs use the product's settings only.",
                home.display()
            ),
        }
    }
}

/// The code word of a session start refused because the session's record
/// names a subject other than the one this start derives (exit 77, Rocket!'s
/// table). The record's refusal at a start opens with
/// [`SubjectWord::RecordRefused`]'s wire word and its sentence.
pub const SUBJECT_MISMATCH: &str = "subject_mismatch";

/// The sentence of that refusal (rocket-ux-mockup's record r3,
/// 9de0efda55e2913d): it names no ids; the start read the record, never the
/// session's turns.
pub const SUBJECT_MISMATCH_SENTENCE: &str = "This conversation belongs to another installation \
     or person, so it does not open here. Its turns were not read, and nothing was changed.";

/// The lead of a start refused because its conversation's record holds a
/// subject while this start derives none: the person's own installation
/// record is missing or untrusted now (rocket-ux-mockup's record r6,
/// bdf60a3314115a89; exit 78, Rocket!'s table). It always comes before the
/// readiness sentence ([`SubjectReadiness::own_record_sentence`]), never
/// alone, and the readiness sentence never comes alone in that refusal.
pub const OWN_RECORD_LEAD: &str = "This conversation was started with a trusted installation \
     record, and none is trusted here now, so it does not open. Its turns were not read, and \
     nothing was changed.";

/// The wire word of a conversation whose record holds `no_subject` from its
/// first start while this start derives a subject: it keeps no subject
/// (option (b), Rocket!'s and rocket-review's yes, 21 Nov 2026).
pub const STARTED_WITHOUT_SUBJECT: &str = "started_without_subject";

/// Its sentence, said once at each start of such a conversation
/// (rocket-ux-mockup's record r4, bd60e9f4540ad8c3).
pub const STARTED_WITHOUT_SUBJECT_SENTENCE: &str = "This conversation began without a trusted \
     installation record, so it still uses the product's settings only.";

/// The closed person phrase of a cause (`‹rule›`). A wrong kind reads by
/// where it is: a step on the way, or the record.
pub fn rule_phrase(cause: UntrustedCause, last: bool) -> &'static str {
    match cause {
        UntrustedCause::Link => "is a link",
        UntrustedCause::WrongKind if last => "is not a file",
        UntrustedCause::WrongKind => "is not a folder",
        UntrustedCause::ForeignOwner => "belongs to another user",
        UntrustedCause::WritableByOthers => "can be written by others",
        UntrustedCause::ReadableByOthers => "can be read by others",
        UntrustedCause::Unreadable => "could not be read",
        UntrustedCause::AnotherInstaller => "was made by another user",
    }
}

/// The one step a person can take, by the kind of cause (`‹step›`).
fn step_sentence(cause: UntrustedCause) -> &'static str {
    match cause {
        UntrustedCause::Link | UntrustedCause::WrongKind => {
            "Put a real folder or file in its place, then run hyper setup status again."
        }
        UntrustedCause::ForeignOwner
        | UntrustedCause::WritableByOthers
        | UntrustedCause::ReadableByOthers
        | UntrustedCause::Unreadable
        | UntrustedCause::AnotherInstaller => {
            "Make the record and each folder on its path yours alone, then run hyper setup \
             status again."
        }
    }
}

#[cfg(test)]
mod tests;
