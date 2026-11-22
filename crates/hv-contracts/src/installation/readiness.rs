//! `hypervibe.installation-readiness/1`: the installation's readiness as the
//! supervisor publishes it, for a reader that is not the installer (the 0.7
//! health glance's one row; the coordinator's ruling of 22 November,
//! integration's contract, operations' reader in the service).
//!
//! # One set of forms for every host
//!
//! [`StatusForm`] is the first line of `hyper setup status`: thirteen forms,
//! each with one wire word ([`StatusForm::word`]). The terminal and every
//! other reader take the forms from here, so they cannot drift.
//!
//! * Nine forms describe the roles, and only the supervisor knows them: it
//!   WRITES them ([`WrittenForm`]).
//! * Four forms describe the supervisor itself, and a supervisor that has
//!   ended cannot write its own end: the READER judges them, and a document
//!   that carries one of their words is refused.
//!
//! # The document
//!
//! The supervisor writes [`INSTALLATION_READINESS_PATH`] under the home by
//! atomic rename: first at every start (form `starting`), before any role,
//! and again at each change of the first line. A held supervisor (an update
//! is being activated) is written as `starting`. It writes `stopped_at` once
//! at a clean stop, and `handing_over_at` once when it yields to a newer
//! supervisor, each as its last write; the two never stand together.
//!
//! # The reader's judgement ([`installation_readiness`])
//!
//! * No document: `supervisor_stopped`. The terminal tells "no document, but
//!   a supervisor runs" apart by the supervisor's instance check, which a
//!   reader must not take; so between a supervisor's start and its first
//!   write, a reader says stopped. That is the one named limit.
//! * A document this version refuses: `supervisor_unreadable`.
//! * `stopped_at` present: `supervisor_stopped`.
//! * `handing_over_at` present: `supervisor_not_reported`, until the newer
//!   supervisor's first write replaces the document, for at most
//!   [`READINESS_HANDOVER_MAX_MS`] at the caller's clock. Past it, the probe
//!   judges as below: a re-exec keeps the pid and its start, so a newer image
//!   that runs reads as the last written form, and one that never came reads
//!   ended.
//! * The caller's probe answers that the recorded supervisor no longer runs:
//!   `supervisor_ended`. A probe that cannot answer is `supervisor_unreadable`
//!   with its reason, never ended and never the written form.
//! * Otherwise, the written form.
//!
//! This module holds no path but the relative one, no clock and no I/O: the
//! caller reads the file (absent is `None`) and passes a probe, on Linux
//! `hv_sys::process_handle::recorded_process_runs`.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The document's schema id.
pub const READINESS_SCHEMA: &str = "hypervibe.installation-readiness/1";
/// The document's path relative to the installation home, beside the
/// supervisor's status document. One writer: the supervisor.
pub const INSTALLATION_READINESS_PATH: &str = "state/reactor/readiness.json";
/// The most bytes a document may hold; a longer one is refused unparsed.
pub const READINESS_MAX_BYTES: usize = 4096;
/// The most bytes the shared person name may hold.
pub const READINESS_NAME_MAX_BYTES: usize = 64;
/// How long a hand-over reads as "a newer one is taking over", in
/// milliseconds from `handing_over_at`. Past it, a newer supervisor that
/// never wrote is judged as if none came (integration's stuck-takeover rule).
pub const READINESS_HANDOVER_MAX_MS: u64 = 60_000;

/// The first line of `hyper setup status`: one form per reading of the
/// installation, with its wire word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusForm {
    Ready,
    WorksStarting,
    WorksRestarting,
    WorksNotRunning,
    WorksPaused,
    Starting,
    Restarting,
    NotRunning,
    Paused,
    SupervisorNotReported,
    SupervisorStopped,
    SupervisorEnded,
    SupervisorUnreadable,
}

impl StatusForm {
    /// Every form, in the order the terminal names them.
    pub const ALL: [StatusForm; 13] = [
        Self::Ready,
        Self::WorksStarting,
        Self::WorksRestarting,
        Self::WorksNotRunning,
        Self::WorksPaused,
        Self::Starting,
        Self::Restarting,
        Self::NotRunning,
        Self::Paused,
        Self::SupervisorNotReported,
        Self::SupervisorStopped,
        Self::SupervisorEnded,
        Self::SupervisorUnreadable,
    ];

    /// The form's wire word, as `supervision.readiness` carries it.
    pub fn word(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::WorksStarting => "works_starting",
            Self::WorksRestarting => "works_restarting",
            Self::WorksNotRunning => "works_not_running",
            Self::WorksPaused => "works_paused",
            Self::Starting => "starting",
            Self::Restarting => "restarting",
            Self::NotRunning => "not_running",
            Self::Paused => "paused",
            Self::SupervisorNotReported => "supervisor_not_reported",
            Self::SupervisorStopped => "supervisor_stopped",
            Self::SupervisorEnded => "supervisor_ended",
            Self::SupervisorUnreadable => "supervisor_unreadable",
        }
    }

    /// The form a supervisor may write for this one, or `None` for the four
    /// a reader judges.
    pub fn written(self) -> Option<WrittenForm> {
        WrittenForm::ALL
            .into_iter()
            .find(|written| StatusForm::from(*written) == self)
    }
}

impl fmt::Display for StatusForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// The nine forms a supervisor writes: the ones that describe the roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrittenForm {
    Ready,
    WorksStarting,
    WorksRestarting,
    WorksNotRunning,
    WorksPaused,
    Starting,
    Restarting,
    NotRunning,
    Paused,
}

impl WrittenForm {
    /// Every written form.
    pub const ALL: [WrittenForm; 9] = [
        Self::Ready,
        Self::WorksStarting,
        Self::WorksRestarting,
        Self::WorksNotRunning,
        Self::WorksPaused,
        Self::Starting,
        Self::Restarting,
        Self::NotRunning,
        Self::Paused,
    ];
}

impl From<WrittenForm> for StatusForm {
    fn from(form: WrittenForm) -> Self {
        match form {
            WrittenForm::Ready => Self::Ready,
            WrittenForm::WorksStarting => Self::WorksStarting,
            WrittenForm::WorksRestarting => Self::WorksRestarting,
            WrittenForm::WorksNotRunning => Self::WorksNotRunning,
            WrittenForm::WorksPaused => Self::WorksPaused,
            WrittenForm::Starting => Self::Starting,
            WrittenForm::Restarting => Self::Restarting,
            WrittenForm::NotRunning => Self::NotRunning,
            WrittenForm::Paused => Self::Paused,
        }
    }
}

/// What the first line names, as the terminal composes it: the person name
/// the roles that are not ready share (lowercase, as `role_person_name`
/// gives it), else how many they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessWhat {
    /// The shared person name, absent when the roles share none (never
    /// `null`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub name: Option<String>,
    /// How many roles the line is about; 0 for `ready`.
    pub roles: u32,
}

impl ReadinessWhat {
    /// The first line's subject, as the terminal composes it: the shared
    /// person name with its first letter raised; else "One background
    /// service" or "‹N› background services". The one source of these words
    /// for every host (operations' ask, 22 November).
    pub fn subject(&self) -> String {
        if let Some(name) = &self.name {
            let mut subject = name.clone();
            if let Some(first) = subject.get_mut(0..1) {
                first.make_ascii_uppercase();
            }
            return subject;
        }
        if self.roles > 1 {
            format!("{} background services", self.roles)
        } else {
            "One background service".to_owned()
        }
    }

    /// Whether the subject is several roles without a shared name, so the
    /// line says "are" and "themselves".
    pub fn several(&self) -> bool {
        self.name.is_none() && self.roles > 1
    }

    /// "is" or "are", for the subject.
    pub fn is_word(&self) -> &'static str {
        if self.several() { "are" } else { "is" }
    }

    /// "itself" or "themselves", for the subject.
    pub fn itself_word(&self) -> &'static str {
        if self.several() {
            "themselves"
        } else {
            "itself"
        }
    }
}

/// Whether `c` may stand in a person name a host draws as text: no control
/// character and no bidirectional formatting character (rocket-review's C
/// note on the glance, closed at the source), and no line or paragraph
/// separator, which would break a one-line row (integration's addition).
fn drawable(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{061C}' | '\u{2028}' | '\u{2029}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// The supervisor that wrote the document: its pid and its process start,
/// in Unix milliseconds, as the kernel reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessSupervisor {
    pub pid: u32,
    pub started_at: u64,
}

/// The published document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessDocument {
    pub schema: String,
    pub form: WrittenForm,
    pub what: ReadinessWhat,
    pub supervisor: ReadinessSupervisor,
    /// When it was written, in Unix milliseconds.
    pub written_at: u64,
    /// Present once the supervisor stopped cleanly, in Unix milliseconds
    /// (absent, never `null`, while it runs).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub stopped_at: Option<u64>,
    /// Present once the supervisor yielded to a newer one, in Unix
    /// milliseconds (absent, never `null`, otherwise).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub handing_over_at: Option<u64>,
}

/// Why a document was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessError {
    /// Longer than [`READINESS_MAX_BYTES`].
    OverBound { len: usize },
    /// Not this closed document: the decoder's reason (an unknown member, a
    /// judged form's word, a missing member).
    Form(String),
    /// Another schema id.
    OtherSchema(String),
    /// The person name is empty, longer than [`READINESS_NAME_MAX_BYTES`],
    /// or holds a control or bidirectional formatting character.
    Name,
    /// The supervisor's pid is 0.
    NoPid,
    /// `stopped_at` and `handing_over_at` stand together.
    BothEndings,
}

impl fmt::Display for ReadinessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverBound { len } => write!(
                f,
                "the readiness document holds {len} bytes, more than {READINESS_MAX_BYTES}"
            ),
            Self::Form(reason) => write!(f, "the readiness document is not in its form: {reason}"),
            Self::OtherSchema(schema) => write!(f, "the readiness document is {schema:?}"),
            Self::Name => f.write_str(
                "the readiness document's name is empty, too long, or not drawable text",
            ),
            Self::NoPid => f.write_str("the readiness document names no supervisor pid"),
            Self::BothEndings => {
                f.write_str("the readiness document says both stopped and handing over")
            }
        }
    }
}

impl std::error::Error for ReadinessError {}

impl ReadinessDocument {
    /// The document as one line of JSON, as the supervisor writes it.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a readiness document serializes")
    }

    /// Decode and check a document's bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, ReadinessError> {
        if bytes.len() > READINESS_MAX_BYTES {
            return Err(ReadinessError::OverBound { len: bytes.len() });
        }
        let document: Self = serde_json::from_slice(bytes)
            .map_err(|error| ReadinessError::Form(error.to_string()))?;
        if document.schema != READINESS_SCHEMA {
            return Err(ReadinessError::OtherSchema(document.schema));
        }
        if document.what.name.as_ref().is_some_and(|name| {
            name.is_empty() || name.len() > READINESS_NAME_MAX_BYTES || !name.chars().all(drawable)
        }) {
            return Err(ReadinessError::Name);
        }
        if document.supervisor.pid == 0 {
            return Err(ReadinessError::NoPid);
        }
        if document.stopped_at.is_some() && document.handing_over_at.is_some() {
            return Err(ReadinessError::BothEndings);
        }
        Ok(document)
    }
}

/// What a reader makes of the published readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReading {
    /// The first line's form.
    pub form: StatusForm,
    /// What the first line names, for the nine written forms.
    pub what: Option<ReadinessWhat>,
    /// Why the document could not be read, for `supervisor_unreadable`.
    pub reason: Option<String>,
}

impl ReadinessReading {
    fn judged(form: StatusForm) -> Self {
        Self {
            form,
            what: None,
            reason: None,
        }
    }
}

/// The installation's readiness from the document's bytes (`None` when no
/// document stands) at `now` (Unix milliseconds, the caller's clock), and
/// `runs`, the caller's probe: whether the process with this pid and start
/// still runs. See the module's rules.
pub fn installation_readiness(
    document: Option<&[u8]>,
    now: u64,
    runs: impl FnOnce(u32, u64) -> Result<bool, String>,
) -> ReadinessReading {
    let Some(bytes) = document else {
        return ReadinessReading::judged(StatusForm::SupervisorStopped);
    };
    let document = match ReadinessDocument::parse(bytes) {
        Ok(document) => document,
        Err(error) => {
            return ReadinessReading {
                form: StatusForm::SupervisorUnreadable,
                what: None,
                reason: Some(error.to_string()),
            };
        }
    };
    if document.stopped_at.is_some() {
        return ReadinessReading::judged(StatusForm::SupervisorStopped);
    }
    if document
        .handing_over_at
        .is_some_and(|at| now < at.saturating_add(READINESS_HANDOVER_MAX_MS))
    {
        return ReadinessReading::judged(StatusForm::SupervisorNotReported);
    }
    match runs(document.supervisor.pid, document.supervisor.started_at) {
        Ok(true) => ReadinessReading {
            form: document.form.into(),
            what: Some(document.what),
            reason: None,
        },
        Ok(false) => ReadinessReading::judged(StatusForm::SupervisorEnded),
        Err(reason) => ReadinessReading {
            form: StatusForm::SupervisorUnreadable,
            what: None,
            reason: Some(reason),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document(form: WrittenForm) -> ReadinessDocument {
        ReadinessDocument {
            schema: READINESS_SCHEMA.to_owned(),
            form,
            what: ReadinessWhat {
                name: Some("the model service".to_owned()),
                roles: 1,
            },
            supervisor: ReadinessSupervisor {
                pid: 4242,
                started_at: 1_795_320_000_000,
            },
            written_at: 1_795_320_001_000,
            stopped_at: None,
            handing_over_at: None,
        }
    }

    const NOW: u64 = 1_795_320_010_000;

    fn read(bytes: &[u8], runs: Result<bool, String>) -> ReadinessReading {
        installation_readiness(Some(bytes), NOW, |pid, started_at| {
            assert_eq!((pid, started_at), (4242, 1_795_320_000_000));
            runs
        })
    }

    /// The thirteen words are the terminal's, each once, and exactly nine
    /// forms are written.
    #[test]
    fn thirteen_forms_with_their_words_and_nine_written() {
        let words: Vec<&str> = StatusForm::ALL.iter().map(|form| form.word()).collect();
        assert_eq!(
            words,
            [
                "ready",
                "works_starting",
                "works_restarting",
                "works_not_running",
                "works_paused",
                "starting",
                "restarting",
                "not_running",
                "paused",
                "supervisor_not_reported",
                "supervisor_stopped",
                "supervisor_ended",
                "supervisor_unreadable",
            ]
        );
        let written: Vec<StatusForm> = StatusForm::ALL
            .into_iter()
            .filter(|form| form.written().is_some())
            .collect();
        assert_eq!(written.len(), 9);
        for form in WrittenForm::ALL {
            let wire = serde_json::to_string(&form).expect("a word");
            assert_eq!(wire, format!("\"{}\"", StatusForm::from(form).word()));
        }
    }

    /// Each written form reads back as itself while its supervisor runs,
    /// with what the line names.
    #[test]
    fn each_written_form_reads_as_itself_while_its_supervisor_runs() {
        for form in WrittenForm::ALL {
            let doc = document(form);
            let reading = read(doc.to_json().as_bytes(), Ok(true));
            assert_eq!(reading.form, StatusForm::from(form), "{form:?}");
            assert_eq!(reading.what, Some(doc.what.clone()));
            assert_eq!(reading.reason, None);
        }
    }

    /// The four judged forms, each by its own road; a probe that cannot
    /// answer is unreadable with its reason, never ended.
    #[test]
    fn the_reader_judges_the_four_supervisor_forms_each_by_its_road() {
        assert_eq!(
            installation_readiness(None, NOW, |_, _| panic!(
                "OBSERVED a probe with no document"
            )),
            ReadinessReading::judged(StatusForm::SupervisorStopped)
        );
        let mut stopped = document(WrittenForm::Ready);
        stopped.stopped_at = Some(1_795_320_002_000);
        assert_eq!(
            installation_readiness(Some(stopped.to_json().as_bytes()), NOW, |_, _| panic!(
                "OBSERVED a probe after a clean stop"
            ))
            .form,
            StatusForm::SupervisorStopped
        );
        let mut handing = document(WrittenForm::Ready);
        let at = NOW - READINESS_HANDOVER_MAX_MS + 1;
        handing.handing_over_at = Some(at);
        for runs in [true, false] {
            assert_eq!(
                installation_readiness(Some(handing.to_json().as_bytes()), NOW, |_, _| Ok(runs))
                    .form,
                StatusForm::SupervisorNotReported,
                "a takeover within its bound reads not reported, never ended (runs={runs})"
            );
        }
        // Past the bound a newer supervisor that never wrote is judged by the
        // probe: gone reads ended; the re-exec's image (same pid and start)
        // reads the last written form.
        let past = at + READINESS_HANDOVER_MAX_MS;
        assert_eq!(
            installation_readiness(Some(handing.to_json().as_bytes()), past, |_, _| Ok(false)).form,
            StatusForm::SupervisorEnded,
            "OBSERVED a stuck takeover read as not reported past its bound"
        );
        assert_eq!(
            installation_readiness(Some(handing.to_json().as_bytes()), past, |_, _| Ok(true)).form,
            StatusForm::Ready
        );
        let ready = document(WrittenForm::Ready).to_json();
        assert_eq!(
            read(ready.as_bytes(), Ok(false)),
            ReadinessReading::judged(StatusForm::SupervisorEnded)
        );
        let unknown = read(ready.as_bytes(), Err("pid 4242 can't be read".to_owned()));
        assert_eq!(unknown.form, StatusForm::SupervisorUnreadable);
        assert_eq!(unknown.reason.as_deref(), Some("pid 4242 can't be read"));
        let refused = installation_readiness(Some(b"not json"), NOW, |_, _| {
            panic!("OBSERVED a probe on a refused document")
        });
        assert_eq!(refused.form, StatusForm::SupervisorUnreadable);
        assert!(refused.reason.is_some());
    }

    /// A document carrying a judged form's word, an unknown member, another
    /// schema, a bad name, no pid, both endings, or more than the bound is
    /// refused by name.
    #[test]
    fn a_document_outside_its_form_is_refused_by_name() {
        let ready = document(WrittenForm::Ready).to_json();
        for judged in [
            "supervisor_not_reported",
            "supervisor_stopped",
            "supervisor_ended",
            "supervisor_unreadable",
        ] {
            let planted = ready.replace("\"form\":\"ready\"", &format!("\"form\":\"{judged}\""));
            assert!(
                matches!(
                    ReadinessDocument::parse(planted.as_bytes()),
                    Err(ReadinessError::Form(_))
                ),
                "OBSERVED a written {judged}"
            );
        }
        for member in ["\"stopped_at\":null", "\"handing_over_at\":null"] {
            let planted = ready.replacen('{', &format!("{{{member},"), 1);
            assert!(
                matches!(
                    ReadinessDocument::parse(planted.as_bytes()),
                    Err(ReadinessError::Form(_))
                ),
                "OBSERVED {member} read as absent"
            );
        }
        let null_name = ready.replace("\"name\":\"the model service\"", "\"name\":null");
        assert!(
            matches!(
                ReadinessDocument::parse(null_name.as_bytes()),
                Err(ReadinessError::Form(_))
            ),
            "OBSERVED a null name read as absent"
        );
        let unknown = ready.replacen('{', "{\"extra\":1,", 1);
        assert!(matches!(
            ReadinessDocument::parse(unknown.as_bytes()),
            Err(ReadinessError::Form(_))
        ));
        let other = ready.replace(READINESS_SCHEMA, "hypervibe.installation-readiness/2");
        assert!(matches!(
            ReadinessDocument::parse(other.as_bytes()),
            Err(ReadinessError::OtherSchema(_))
        ));
        let mut empty_name = document(WrittenForm::Starting);
        empty_name.what.name = Some(String::new());
        assert_eq!(
            ReadinessDocument::parse(empty_name.to_json().as_bytes()),
            Err(ReadinessError::Name)
        );
        let mut long_name = document(WrittenForm::Starting);
        long_name.what.name = Some("n".repeat(READINESS_NAME_MAX_BYTES + 1));
        assert_eq!(
            ReadinessDocument::parse(long_name.to_json().as_bytes()),
            Err(ReadinessError::Name)
        );
        let mut no_pid = document(WrittenForm::Ready);
        no_pid.supervisor.pid = 0;
        assert_eq!(
            ReadinessDocument::parse(no_pid.to_json().as_bytes()),
            Err(ReadinessError::NoPid)
        );
        let mut both = document(WrittenForm::Ready);
        both.stopped_at = Some(1);
        both.handing_over_at = Some(2);
        assert_eq!(
            ReadinessDocument::parse(both.to_json().as_bytes()),
            Err(ReadinessError::BothEndings)
        );
        let long = format!("{}{}", ready, " ".repeat(READINESS_MAX_BYTES));
        assert_eq!(
            ReadinessDocument::parse(long.as_bytes()),
            Err(ReadinessError::OverBound { len: long.len() })
        );
    }

    /// The subject and its words are the terminal's: a shared name raised and
    /// singular, several roles counted and plural, one role "One background
    /// service".
    #[test]
    fn the_subject_is_the_terminals_words() {
        let named = ReadinessWhat {
            name: Some("the model service".to_owned()),
            roles: 2,
        };
        assert_eq!(named.subject(), "The model service");
        assert_eq!((named.is_word(), named.itself_word()), ("is", "itself"));
        let several = ReadinessWhat {
            name: None,
            roles: 3,
        };
        assert_eq!(several.subject(), "3 background services");
        assert_eq!(
            (several.is_word(), several.itself_word()),
            ("are", "themselves")
        );
        let one = ReadinessWhat {
            name: None,
            roles: 1,
        };
        assert_eq!(one.subject(), "One background service");
        assert_eq!((one.is_word(), one.itself_word()), ("is", "itself"));
    }

    /// A name with a control or bidirectional formatting character is refused,
    /// so no host ever draws one.
    #[test]
    fn a_name_that_is_not_drawable_text_is_refused() {
        // Every code point the parse refuses, by name: the bidirectional
        // embeddings and overrides U+202A-U+202E, the isolates U+2066-U+2069,
        // the marks U+061C, U+200E and U+200F, the line and paragraph
        // separators U+2028 and U+2029, and the controls U+0000-U+001F,
        // U+007F and U+0080-U+009F.
        let refused = ('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}')
            .chain(['\u{061C}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}'])
            .chain('\u{0000}'..='\u{001F}')
            .chain(['\u{007F}'])
            .chain('\u{0080}'..='\u{009F}');
        for c in refused {
            let mut doc = document(WrittenForm::Starting);
            doc.what.name = Some(format!("the{c}service"));
            assert_eq!(
                ReadinessDocument::parse(doc.to_json().as_bytes()),
                Err(ReadinessError::Name),
                "OBSERVED U+{:04X} admitted",
                u32::from(c)
            );
        }
        let mut fine = document(WrittenForm::Starting);
        fine.what.name = Some("the graph service".to_owned());
        assert!(ReadinessDocument::parse(fine.to_json().as_bytes()).is_ok());
    }
}
