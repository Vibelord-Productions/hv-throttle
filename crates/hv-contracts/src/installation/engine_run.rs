//! A session engine's run record, read for the engine's life (row 5c-1a).
//!
//! A serving Rocket! engine keeps its run record at
//! `run/rocket/<session>.json` under the installation's home (hv-agent's
//! `RunFile`). This module reads only two of its fields, the pid and the
//! start in Unix milliseconds; every other field is hv-agent's. It is the
//! one form that the installer and the service's session registry share, so
//! hv-service never links the installer to ask whether an engine runs
//! (integration's ruling of 22 November: A33, A34).
//!
//! # What the module decides, and what it does not
//!
//! * [`run_record_file`] is the record's path, and [`session_name`] the
//!   check that a session names one plain file. The path is built only for
//!   a name the check passed.
//! * [`engine_run_record`] reads the two fields from the record's bytes,
//!   within [`RUN_RECORD_MAX_BYTES`], and refuses a longer record, a record
//!   that is not JSON, and one without its pid or start, each by name.
//! * [`engine_life`] answers from the bytes, or their absence, and a probe
//!   that the caller passes in: whether the process that the pid and start
//!   name still runs. A probe that cannot answer is an error, never an
//!   ended engine: the session registry keeps its stored observation when
//!   the answer is not known.
//!
//! The module holds no clock and does no I/O. The caller reads the file
//! (a missing file is `None`) and asks the operating system through the
//! probe; on Linux that probe is `hv_sys::process_handle::recorded_process_runs`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

/// The most bytes a run record may hold. hv-agent's record is a few hundred
/// bytes; a record longer than this is refused before it is parsed.
pub const RUN_RECORD_MAX_BYTES: usize = 8 * 1024;

/// Why a run record, or the name that would locate it, was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineRunError {
    /// The session is not one plain file name (empty, `.`, `..`, or holding
    /// a `/` or a NUL).
    NotASessionName(String),
    /// The record holds more than [`RUN_RECORD_MAX_BYTES`].
    OverBound {
        /// The record's length in bytes.
        len: usize,
    },
    /// The record is not a JSON object: the parser's reason.
    NotJson(String),
    /// The record has no positive pid that fits a `u32`.
    NoPid,
    /// The record has no start (`started_at`, Unix ms).
    NoStart,
}

impl fmt::Display for EngineRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotASessionName(name) => write!(f, "{name:?} is not a session name"),
            Self::OverBound { len } => write!(
                f,
                "the run record holds {len} bytes, more than {RUN_RECORD_MAX_BYTES}"
            ),
            Self::NotJson(reason) => write!(f, "the run record is not JSON: {reason}"),
            Self::NoPid => f.write_str("the run record has no pid"),
            Self::NoStart => f.write_str("the run record has no started_at"),
        }
    }
}

impl std::error::Error for EngineRunError {}

/// `session` when it names one plain file, refused otherwise.
pub fn session_name(session: &str) -> Result<&str, EngineRunError> {
    if session.is_empty()
        || session == "."
        || session == ".."
        || session.contains('/')
        || session.contains('\0')
    {
        return Err(EngineRunError::NotASessionName(session.to_owned()));
    }
    Ok(session)
}

/// The run record of `session` under `home`: `run/rocket/<session>.json`.
/// The caller passes a name that [`session_name`] accepted.
pub fn run_record_file(home: &Path, session: &str) -> PathBuf {
    home.join("run")
        .join("rocket")
        .join(format!("{session}.json"))
}

/// One member of a run record as this module reads it: a number, or
/// anything else, which is skipped unread. The record's other members are
/// hv-agent's, so the record is read as a map of these, never as an untyped
/// JSON value (the crate's no-`Value` rule, D-T1).
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum RecordMember {
    Number(serde_json::Number),
    Other(serde::de::IgnoredAny),
}

/// The pid and start (Unix ms) that a run record's `bytes` hold. Only those
/// two members are read; a record that is not one JSON object is refused.
pub fn engine_run_record(bytes: &[u8]) -> Result<(u32, u64), EngineRunError> {
    if bytes.len() > RUN_RECORD_MAX_BYTES {
        return Err(EngineRunError::OverBound { len: bytes.len() });
    }
    let record: BTreeMap<String, RecordMember> = serde_json::from_slice(bytes)
        .map_err(|error| EngineRunError::NotJson(error.to_string()))?;
    let number = |name: &str| match record.get(name) {
        Some(RecordMember::Number(number)) => number.as_u64(),
        Some(RecordMember::Other(serde::de::IgnoredAny)) | None => None,
    };
    let pid = number("pid")
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 0)
        .ok_or(EngineRunError::NoPid)?;
    let started_at = number("started_at").ok_or(EngineRunError::NoStart)?;
    Ok((pid, started_at))
}

/// What a session engine's run record says of its process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineLife {
    /// The process that the record names runs.
    Running {
        /// Its pid.
        pid: u32,
        /// Its start, from the record, in Unix ms.
        started_at_ms: u64,
    },
    /// The process that the record names has ended.
    Ended,
    /// No run record stands: its engine removed it on a clean stop, or
    /// never wrote one.
    NoRecord,
}

/// The engine's life from its run record's bytes (`None` when no record
/// stands) and `runs`, the caller's probe: whether the process with this
/// pid and start still runs.
///
/// # Errors
///
/// A record that [`engine_run_record`] refuses, or a probe that cannot
/// answer: the answer is not known. It is never [`EngineLife::Ended`].
pub fn engine_life(
    record: Option<&[u8]>,
    runs: impl FnOnce(u32, u64) -> Result<bool, String>,
) -> Result<EngineLife, String> {
    let Some(bytes) = record else {
        return Ok(EngineLife::NoRecord);
    };
    let (pid, started_at_ms) = engine_run_record(bytes).map_err(|error| error.to_string())?;
    if runs(pid, started_at_ms)? {
        Ok(EngineLife::Running { pid, started_at_ms })
    } else {
        Ok(EngineLife::Ended)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &[u8] =
        br#"{"session":"rk_01JX5SMB8WKD4H7PQRT2V3NZ90","generation":"g1","pid":4242,"started_at":1795319000000}"#;

    /// Running, ended and no record are three answers; a probe that cannot
    /// answer is a fourth, an error, and never reads as ended.
    #[test]
    fn running_ended_no_record_and_an_unanswered_probe_are_kept_apart() {
        assert_eq!(
            engine_life(Some(RECORD), |pid, start| {
                assert_eq!((pid, start), (4242, 1_795_319_000_000));
                Ok(true)
            }),
            Ok(EngineLife::Running {
                pid: 4242,
                started_at_ms: 1_795_319_000_000
            })
        );
        assert_eq!(
            engine_life(Some(RECORD), |_, _| Ok(false)),
            Ok(EngineLife::Ended)
        );
        assert_eq!(
            engine_life(None, |_, _| panic!("OBSERVED a probe with no record")),
            Ok(EngineLife::NoRecord)
        );
        let unknown = engine_life(Some(RECORD), |_, _| {
            Err("pid 4242 can't be opened".to_owned())
        });
        assert_eq!(unknown, Err("pid 4242 can't be opened".to_owned()));
        assert_ne!(
            unknown,
            Ok(EngineLife::Ended),
            "OBSERVED an unanswered probe read as ended"
        );
    }

    /// A record over the bound, not JSON, or without its pid or start is
    /// refused by name before any probe, never with a panic.
    #[test]
    fn an_over_bound_or_malformed_record_is_refused_by_name() {
        let long = format!(
            r#"{{"pid":1,"started_at":1,"pad":"{}"}}"#,
            "x".repeat(RUN_RECORD_MAX_BYTES)
        );
        assert_eq!(
            engine_run_record(long.as_bytes()),
            Err(EngineRunError::OverBound { len: long.len() })
        );
        assert!(matches!(
            engine_run_record(b"not json"),
            Err(EngineRunError::NotJson(_))
        ));
        assert!(matches!(
            engine_run_record(b"[1,2]"),
            Err(EngineRunError::NotJson(_))
        ));
        for no_pid in [
            &br#"{"started_at":1}"#[..],
            br#"{"pid":0,"started_at":1}"#,
            br#"{"pid":-3,"started_at":1}"#,
            br#"{"pid":4294967296,"started_at":1}"#,
            br#"{"pid":"12","started_at":1}"#,
        ] {
            assert_eq!(engine_run_record(no_pid), Err(EngineRunError::NoPid));
        }
        assert_eq!(
            engine_run_record(br#"{"pid":7}"#),
            Err(EngineRunError::NoStart)
        );
        assert!(
            engine_life(Some(long.as_bytes()), |_, _| panic!(
                "OBSERVED a probe on a refused record"
            ))
            .is_err()
        );
        let frame = r#"{"pid":9,"started_at":5,"pad":""}"#.len();
        let at_bound = format!(
            r#"{{"pid":9,"started_at":5,"pad":"{}"}}"#,
            "x".repeat(RUN_RECORD_MAX_BYTES - frame)
        );
        assert_eq!(at_bound.len(), RUN_RECORD_MAX_BYTES);
        assert_eq!(engine_run_record(at_bound.as_bytes()), Ok((9, 5)));
    }

    /// The name check refuses everything but one plain name, and the path
    /// is `run/rocket/<session>.json` under the home.
    #[test]
    fn a_session_names_one_plain_file_under_run_rocket() {
        for bad in ["", ".", "..", "a/b", "nul\0x"] {
            assert_eq!(
                session_name(bad),
                Err(EngineRunError::NotASessionName(bad.to_owned()))
            );
        }
        let session = session_name("rk_01JX5SMB8WKD4H7PQRT2V3NZ90").expect("a plain name");
        assert_eq!(
            run_record_file(Path::new("/h"), session),
            Path::new("/h/run/rocket/rk_01JX5SMB8WKD4H7PQRT2V3NZ90.json")
        );
    }
}
