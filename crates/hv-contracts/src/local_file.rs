//! The access recheck of a local-file mention (Wave 5, journey 4 of the VIBE-3720 slotting: "a local-file
//! mention in the terminal composer"; lanes-drop, with Rocket!'s and rocket-update's shape of 23 November
//! 2026, and Rocket!'s ruling of the same day).
//!
//! The engine's look-up of workspace files (rocket-update's) offers a file only when its path passes the
//! read tool's path guard (`hv_node_runtime::tools::guard`: the workspace root, the protected floor with
//! its read-protected entries, every link resolved by hand, regular files only) AND this recheck. The
//! recheck only NARROWS the guard: it never admits a path the guard refuses, so there is one bound, and
//! every file the picker lists can be read. In 0.7 it runs at look-up only (Rocket!'s ruling): the path is
//! inserted as plain text, the read tool keeps the guard's rules unchanged, and no identity is carried
//! from the picker to the read. [`Identity`] is returned so a later read-side member can compare the
//! inserted file with the read one when a typed reference carries it; that member's facts must come from
//! the OPENED file (an fstat of a descriptor opened without following the last link), never from a look
//! taken before the open (rocket-review's pre-read, item 1).
//!
//! What it adds to the guard, in order (the first that holds is the answer):
//! 1. [`LocalFileRefusal::NotFullPath`], [`LocalFileRefusal::TooLong`]: the path is not absolute, or
//!    longer than [`PATH_MAX_BYTES`].
//! 2. [`LocalFileRefusal::Credentials`]: the path is a listed credential file of the person's home, or
//!    lies in a listed credential folder ([`CREDENTIAL_PLACES`], the ONE list), in any of the
//!    home's forms (given and canonical). Names are compared with their case folded as the guard folds
//!    them (VIBE-3467), so `~/.SSH` is `~/.ssh`. This holds even when the workspace IS the home. The facts
//!    carry the guard's physical path, so a link in the workspace is judged on the place it leads to.
//! 3. [`LocalFileRefusal::Link`], [`LocalFileRefusal::Folder`], [`LocalFileRefusal::NotAFile`]: the kind
//!    seen without following the last link; a FIFO, a socket or a device is not a file (a FIFO would
//!    block the read).
//! 4. [`LocalFileRefusal::OtherUser`]: the file is another user's, though this process could read it.
//! 5. [`LocalFileRefusal::OtherNames`]: the file has more than one name. Deliberate: another name of the
//!    same object may sit in a protected place, and the recheck cannot see it. A hard-linked file in the
//!    workspace (a pnpm store's, for example) is therefore never offered by the picker; the model can
//!    still read it by its path through the guard.
//!
//! Not judged here (named limits): a bind mount inside the workspace that shows another tree, and a
//! process running as root (then `OtherUser` refuses every file not owned by root). A refusal is one
//! closed word: it never carries a path or a byte.
//!
//! Pure: no I/O, no clock, plain data in and out, so it builds on every target this crate builds for
//! (integration's condition, 23 November 2026). The caller gathers [`Facts`] (the guard's resolution, then
//! `symlink_metadata` of the physical path) and [`Bounds`] (the home's forms and the process's effective
//! user); gathering is the unix part, and it is the caller's. Every input is bounded: at most
//! [`HOME_FORMS_MAX`] home forms, and every path at most [`PATH_MAX_BYTES`] bytes.
//!
//! The refusal stays in-process: the look-up leaves a refused file out of the picker's list, and no
//! refusal reaches a wire (no rocket.app/1 reply and no drop record carries it). So it is a plain closed
//! enum with no wire words; a word that ever travels is registered with integration first, readers first.

use std::ffi::OsStr;
use std::path::{Component, Path};

/// Whether a credential place is a folder, whose whole tree is protected, or one file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceKind {
    /// A folder: the folder and everything below it.
    Folder,
    /// One file.
    File,
}

/// One well-known credential place under the person's home.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialPlace {
    /// The place, relative to the home.
    pub path: &'static str,
    /// A folder or a file.
    pub kind: PlaceKind,
}

/// The well-known places under the person's home that hold credentials. ONE list, with each place's
/// kind (Rocket!'s shape point, 23 November 2026): the union of the terminal drop's list (rocket-review's
/// D5b, 21 November) and the unattended reads grant's credential folders (row 5b-15), as rocket-review
/// asked. Each road applies it by kind: a path that is a listed file or lies in a listed folder is never
/// offered by a mention nor read by the terminal drop; a run's root that holds a listed place or sits in
/// a listed folder withholds the reads grant.
pub const CREDENTIAL_PLACES: &[CredentialPlace] = &[
    CredentialPlace {
        path: ".ssh",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".gnupg",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".aws",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".azure",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".kube",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".docker",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".config/gcloud",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".config/gh",
        kind: PlaceKind::Folder,
    },
    CredentialPlace {
        path: ".netrc",
        kind: PlaceKind::File,
    },
];

/// The most forms of one home a caller gives (the given form, the canonical one, and room for two more).
pub const HOME_FORMS_MAX: usize = 4;

/// The longest path the recheck reads, in bytes (Linux's PATH_MAX).
pub const PATH_MAX_BYTES: usize = 4096;

/// What a path is, seen without following its last link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A folder.
    Folder,
    /// A symbolic link.
    Link,
    /// Anything else: a FIFO, a socket, a device.
    Other,
}

/// What the caller saw of one path the guard admitted.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    /// The physical path: the guard's resolution, every link followed.
    pub physical: &'a Path,
    /// Its kind, seen without following the last link.
    pub kind: Kind,
    /// Its owner's user id.
    pub uid: u32,
    /// How many names it has.
    pub nlink: u64,
    /// Its device.
    pub dev: u64,
    /// Its inode.
    pub ino: u64,
    /// Its size in bytes.
    pub size: u64,
}

/// The one file a recheck admitted: what a later compare pins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    /// Its device.
    pub dev: u64,
    /// Its inode.
    pub ino: u64,
    /// Its size in bytes when it was seen.
    pub size: u64,
}

/// Why bounds are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundsError {
    /// More than [`HOME_FORMS_MAX`] forms of the home.
    TooManyHomeForms,
    /// A form of the home is not an absolute path.
    HomeNotAbsolute,
    /// A form of the home is longer than [`PATH_MAX_BYTES`].
    HomeTooLong,
}

/// What the recheck holds a path against.
#[derive(Clone, Copy, Debug)]
pub struct Bounds<'a> {
    home_forms: &'a [&'a Path],
    euid: u32,
}

impl<'a> Bounds<'a> {
    /// The forms of the person's home (none when no home is known: then no credential place is known, and
    /// none is guessed) and this process's effective user.
    pub fn new(home_forms: &'a [&'a Path], euid: u32) -> Result<Bounds<'a>, BoundsError> {
        if home_forms.len() > HOME_FORMS_MAX {
            return Err(BoundsError::TooManyHomeForms);
        }
        if home_forms.iter().any(|home| !home.is_absolute()) {
            return Err(BoundsError::HomeNotAbsolute);
        }
        if home_forms
            .iter()
            .any(|home| home.as_os_str().len() > PATH_MAX_BYTES)
        {
            return Err(BoundsError::HomeTooLong);
        }
        Ok(Bounds { home_forms, euid })
    }
}

/// Why a local file is not offered to a mention. Closed, and in-process only (no wire word).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalFileRefusal {
    /// At or below a credential place of the person's home.
    Credentials,
    /// A symbolic link.
    Link,
    /// A folder.
    Folder,
    /// Not a regular file (a FIFO, a socket, a device).
    NotAFile,
    /// Another user's file.
    OtherUser,
    /// A file of more than one name.
    OtherNames,
    /// A path that is not absolute.
    NotFullPath,
    /// A path longer than [`PATH_MAX_BYTES`].
    TooLong,
}

impl LocalFileRefusal {
    /// Every refusal, in the order the recheck tries them (the path's form first).
    pub const ALL: [LocalFileRefusal; 8] = [
        LocalFileRefusal::NotFullPath,
        LocalFileRefusal::TooLong,
        LocalFileRefusal::Credentials,
        LocalFileRefusal::Link,
        LocalFileRefusal::Folder,
        LocalFileRefusal::NotAFile,
        LocalFileRefusal::OtherUser,
        LocalFileRefusal::OtherNames,
    ];
}

/// A name with its case folded as the guard folds it (VIBE-3467): each letter's upper case, then its lower
/// case. A name that is not UTF-8 is compared as it is.
fn folded(name: &OsStr) -> Option<String> {
    name.to_str().map(|text| {
        text.chars()
            .flat_map(char::to_uppercase)
            .flat_map(char::to_lowercase)
            .collect()
    })
}

/// Whether two names are one, their case folded.
fn same_name(a: &OsStr, b: &OsStr) -> bool {
    match (folded(a), folded(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a == b,
    }
}

/// Whether `path` is `place` (a file) or is `place` or lies below it (a folder), compared name by name
/// with case folded.
fn in_place(path: &Path, place: &Path, kind: PlaceKind) -> bool {
    if kind == PlaceKind::File && path.components().count() != place.components().count() {
        return false;
    }
    let mut names = path.components();
    for want in place.components() {
        let Some(have) = names.next() else {
            return false;
        };
        let same = match (want, have) {
            (Component::Normal(want), Component::Normal(have)) => same_name(want, have),
            (want, have) => want == have,
        };
        if !same {
            return false;
        }
    }
    true
}

/// The recheck: the file's [`Identity`] when a mention may offer it, or the first refusal that holds.
pub fn recheck(bounds: &Bounds<'_>, facts: &Facts<'_>) -> Result<Identity, LocalFileRefusal> {
    if !facts.physical.is_absolute() {
        return Err(LocalFileRefusal::NotFullPath);
    }
    if facts.physical.as_os_str().len() > PATH_MAX_BYTES {
        return Err(LocalFileRefusal::TooLong);
    }
    let credentials = bounds.home_forms.iter().any(|home| {
        CREDENTIAL_PLACES
            .iter()
            .any(|place| in_place(facts.physical, &home.join(place.path), place.kind))
    });
    if credentials {
        return Err(LocalFileRefusal::Credentials);
    }
    match facts.kind {
        Kind::File => {}
        Kind::Link => return Err(LocalFileRefusal::Link),
        Kind::Folder => return Err(LocalFileRefusal::Folder),
        Kind::Other => return Err(LocalFileRefusal::NotAFile),
    }
    if facts.uid != bounds.euid {
        return Err(LocalFileRefusal::OtherUser);
    }
    if facts.nlink > 1 {
        return Err(LocalFileRefusal::OtherNames);
    }
    Ok(Identity {
        dev: facts.dev,
        ino: facts.ino,
        size: facts.size,
    })
}
