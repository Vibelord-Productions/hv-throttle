//! The pairing fact: whether a personal install holds a live device pairing (LNS-FR-46; the
//! coordinator's condition (6) of 21 November 2026: nothing for a phone on an install with no
//! phone). The ONE rule every wall calls: Reactor's role preparer (the relay role starts only
//! with a live pairing), lanes-host's relay role (at start, at each upgrade and at each
//! heartbeat), and the engine's relay bind. hypervibe-service's writer (service-device) writes
//! the fact with [`PAIRED_PATH`] and [`paired_line`].
//!
//! The fact is one line, `paired <n> <revision>\n`: `n >= 1` live bindings and the binding
//! store's revision, both decimal `u64` with no sign and no leading zero, nothing after the
//! newline. With no live binding the file is absent. It names no device, key or address.
//!
//! This module is pure (integration's ruling): [`liveness`] is handed the reader, so the file is
//! judged on the handle the caller read it through (hv-sys's `read_private` walks
//! [`PAIRED_PATH`] beneath the home with no link followed and judges the folder and the file each
//! on its own held handle), never by a path after the fact. Its answers name a closed word,
//! never a path or a uid.
//!
//! Beside it, the claim-open fact ([`CLAIM_OPEN_PATH`], [`claim_open_line`], [`claim_open`]): one line,
//! `claim-open <expires> <revision>\n`, written by the same service only while a pairing offer waits for a phone,
//! so lanes-host's relay role can serve a FIRST pairing (lanes-relay's R-e, ClaimOnly). It is open only while
//! `now < expires` and `expires - now <= CLAIM_WINDOW_MAX_S`, so a file a crashed writer left, or one stamped too
//! far ahead, never keeps the relay open. It names no code, device, key or address.

use std::fmt;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

/// The fact's path relative to the installation home (`$HYPER_HOME`).
pub const PAIRED_PATH: &str = "state/hypervibe-service/devices/paired";
/// The first word of the fact's line.
pub const PAIRED_WORD: &str = "paired";
/// The longest fact a reader takes: the word, two `u64`s, two spaces and the newline.
pub const PAIRED_MAX_BYTES: usize = PAIRED_WORD.len() + 1 + 20 + 1 + 20 + 1;

/// The fact's path under `home`, for the WRITER. A reader never uses it: [`liveness`] hands
/// its reader the home and [`PAIRED_PATH`] apart, so the reader walks the relative path from
/// the home's handle with no link followed (hv-sys's `read_private_beneath`).
pub fn paired_path(home: &Path) -> PathBuf {
    home.join(PAIRED_PATH)
}

/// The fact's line for `devices` live bindings at `revision`: `paired <n> <revision>\n`. The
/// writer's one spelling; `devices` is never zero (with none, the file is absent).
pub fn paired_line(devices: NonZeroU64, revision: u64) -> String {
    format!("{PAIRED_WORD} {devices} {revision}\n")
}

/// Why a reader could not read the fact on safe handles: the folder (`devices/` or a folder on
/// the way) or the file itself. It carries no path and no uid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingReadFault {
    /// A folder on the way is a link, not a folder, not the person's or open to others.
    Folder,
    /// The fact is a link, not a regular file, not the person's or open to others.
    File,
}

/// Why no live pairing stands: a closed word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotLiveWord {
    /// No fact: no live binding.
    Absent,
    /// A folder on the way to the fact is not safe to read through.
    Folder,
    /// The fact is not a safe file.
    UnsafeFile,
    /// The fact is not exactly one `paired <n> <revision>` line with `n >= 1`.
    Form,
}

impl NotLiveWord {
    /// The word.
    pub fn word(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Folder => "folder",
            Self::UnsafeFile => "unsafe_file",
            Self::Form => "form",
        }
    }
}

impl fmt::Display for NotLiveWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// Whether a live pairing stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    /// A live pairing: the number of live bindings and the store's revision.
    Live {
        /// Live bindings, at least one.
        devices: u64,
        /// The binding store's revision.
        revision: u64,
    },
    /// No live pairing, and why.
    NotLive(NotLiveWord),
}

impl Liveness {
    /// Whether it is [`Liveness::Live`].
    pub fn is_live(self) -> bool {
        matches!(self, Self::Live { .. })
    }
}

/// A decimal `u64` with no sign and no leading zero.
fn decimal(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if canonical { text.parse().ok() } else { None }
}

/// Read the fact's bytes: exactly `paired <n> <revision>\n` with `n >= 1`.
pub fn parse_paired(bytes: &[u8]) -> Liveness {
    let form = Liveness::NotLive(NotLiveWord::Form);
    if bytes.len() > PAIRED_MAX_BYTES {
        return form;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return form;
    };
    let Some(line) = text.strip_suffix('\n') else {
        return form;
    };
    let mut words = line.split(' ');
    let (Some(word), Some(devices), Some(revision), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return form;
    };
    match (word == PAIRED_WORD, decimal(devices), decimal(revision)) {
        (true, Some(devices), Some(revision)) if devices >= 1 => {
            Liveness::Live { devices, revision }
        }
        _ => form,
    }
}

/// Whether `home` holds a live pairing, read by `read(home, PAIRED_PATH)`: the reader is handed
/// the home and the relative path apart, so it walks the path beneath the home's handle with no
/// link followed (hv-sys's `read_private_beneath`), never a joined path whose last component
/// alone is guarded. `Ok(None)` means absent, a fault means the folder or the file was not
/// safe, and the bytes (at most [`PAIRED_MAX_BYTES`] are looked at) are parsed by
/// [`parse_paired`].
pub fn liveness(
    home: &Path,
    read: impl FnOnce(&Path, &Path) -> Result<Option<Vec<u8>>, PairingReadFault>,
) -> Liveness {
    match read(home, Path::new(PAIRED_PATH)) {
        Ok(None) => Liveness::NotLive(NotLiveWord::Absent),
        Ok(Some(bytes)) => parse_paired(&bytes),
        Err(PairingReadFault::Folder) => Liveness::NotLive(NotLiveWord::Folder),
        Err(PairingReadFault::File) => Liveness::NotLive(NotLiveWord::UnsafeFile),
    }
}

/// The claim-open fact's path relative to the installation home: it stands while a pairing offer waits for a phone
/// to claim it and pair (lanes-relay's R-e: the relay role serves a first pairing only while it stands).
pub const CLAIM_OPEN_PATH: &str = "state/hypervibe-service/devices/claim-open";
/// The first word of the claim-open fact's line.
pub const CLAIM_OPEN_WORD: &str = "claim-open";
/// The longest window a claim-open fact may stand, in seconds: the ONE source of a pairing offer's lifetime (the
/// service's offer lifetime reads it).
pub const CLAIM_WINDOW_MAX_S: u64 = 300;
/// The longest claim-open fact a reader takes: the word, two `u64`s, two spaces and the newline.
pub const CLAIM_OPEN_MAX_BYTES: usize = CLAIM_OPEN_WORD.len() + 1 + 20 + 1 + 20 + 1;

/// The claim-open fact's path under `home`, for the WRITER (a reader walks [`CLAIM_OPEN_PATH`] beneath the home).
pub fn claim_open_path(home: &Path) -> PathBuf {
    home.join(CLAIM_OPEN_PATH)
}

/// The claim-open fact's line: `claim-open <expires> <revision>\n`, `expires` in whole Unix seconds. Pure: it
/// formats the bytes; the file write is the service's.
pub fn claim_open_line(expires: u64, revision: u64) -> String {
    format!("{CLAIM_OPEN_WORD} {expires} {revision}\n")
}

/// Why no claim stands open: a closed word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotOpenWord {
    /// No fact: no offer waits.
    Absent,
    /// The fact's end has passed (`now >= expires`).
    Expired,
    /// The fact ends further ahead than [`CLAIM_WINDOW_MAX_S`]: never trusted to keep the relay open.
    TooFar,
    /// A folder on the way to the fact is not safe to read through.
    Folder,
    /// The fact is not a safe file.
    UnsafeFile,
    /// The fact is not exactly one `claim-open <expires> <revision>` line.
    Form,
}

impl NotOpenWord {
    /// The word.
    pub fn word(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Expired => "expired",
            Self::TooFar => "too_far",
            Self::Folder => "folder",
            Self::UnsafeFile => "unsafe_file",
            Self::Form => "form",
        }
    }
}

impl fmt::Display for NotOpenWord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// Whether a claim stands open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimOpen {
    /// An offer waits: its end in whole Unix seconds and the revision it was written at.
    Open {
        /// The offer's end, in whole Unix seconds.
        expires: u64,
        /// The revision the fact was written at.
        revision: u64,
    },
    /// No claim stands open, and why.
    NotOpen(NotOpenWord),
}

/// Read the claim-open fact's bytes at `now` (whole Unix seconds, the caller's clock).
pub fn parse_claim_open(bytes: &[u8], now: u64) -> ClaimOpen {
    let form = ClaimOpen::NotOpen(NotOpenWord::Form);
    if bytes.len() > CLAIM_OPEN_MAX_BYTES {
        return form;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return form;
    };
    let Some(line) = text.strip_suffix('\n') else {
        return form;
    };
    let mut words = line.split(' ');
    let (Some(word), Some(expires), Some(revision), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return form;
    };
    let (true, Some(expires), Some(revision)) =
        (word == CLAIM_OPEN_WORD, decimal(expires), decimal(revision))
    else {
        return form;
    };
    if now >= expires {
        ClaimOpen::NotOpen(NotOpenWord::Expired)
    } else if expires - now > CLAIM_WINDOW_MAX_S {
        ClaimOpen::NotOpen(NotOpenWord::TooFar)
    } else {
        ClaimOpen::Open { expires, revision }
    }
}

/// Whether `home` holds an open claim at `now`, read by `read(home, CLAIM_OPEN_PATH)` beneath the home's handle with
/// no link followed (the same rule as [`liveness`]).
pub fn claim_open(
    home: &Path,
    now: u64,
    read: impl FnOnce(&Path, &Path) -> Result<Option<Vec<u8>>, PairingReadFault>,
) -> ClaimOpen {
    match read(home, Path::new(CLAIM_OPEN_PATH)) {
        Ok(None) => ClaimOpen::NotOpen(NotOpenWord::Absent),
        Ok(Some(bytes)) => parse_claim_open(&bytes, now),
        Err(PairingReadFault::Folder) => ClaimOpen::NotOpen(NotOpenWord::Folder),
        Err(PairingReadFault::File) => ClaimOpen::NotOpen(NotOpenWord::UnsafeFile),
    }
}
