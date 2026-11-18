//! The machine folder's one location rule (decision A35).
//!
//! Everything Hypervibe keeps on a machine lives under one folder:
//! `$HYPER_HOME` when that variable is set and not empty, else `~/.hyper`.
//! System roles run as the `hyper` user with `HYPER_HOME=/var/lib/hyper`.
//! Each root used to restate the rule, and the copies drifted (one accepted
//! a relative `HYPER_HOME`); [`resolve`] is the rule, and every root calls it.
//!
//! The function is pure: the caller passes the two variables' values, read
//! once with `std::env::var_os`, and nothing here reads the environment or
//! the file system.

use std::ffi::OsStr;
use std::fmt;
use std::path::PathBuf;

/// The variable that names the machine folder.
pub const HYPER_HOME_ENV: &str = "HYPER_HOME";

/// The variable that names the user's home directory.
pub const HOME_ENV: &str = "HOME";

/// The machine folder's name under the user's home directory.
pub const HYPER_HOME_DIR: &str = ".hyper";

/// Why the machine folder could not be located.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HomeError {
    /// Neither `HYPER_HOME` nor `HOME` is set to a non-empty value.
    NoHome,
    /// The named variable is set but is not an absolute path.
    NotAbsolute {
        /// [`HYPER_HOME_ENV`] or [`HOME_ENV`].
        variable: &'static str,
    },
}

impl fmt::Display for HomeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHome => write!(f, "neither {HYPER_HOME_ENV} nor {HOME_ENV} is set"),
            Self::NotAbsolute { variable } => write!(f, "{variable} is not an absolute path"),
        }
    }
}

impl std::error::Error for HomeError {}

/// The sentence a command prints when no installation root resolved (Reactor's
/// ruling, 15 Nov 2026): the resolver's reason, then `so no installation root
/// can be found`, with no full stop; a command that would change the machine
/// adds `. Nothing was changed.`. The caller writes the `hyper: ` prefix, as
/// every site does.
///
/// ```
/// use hv_contracts::installation::home::{no_root_message, HomeError};
///
/// assert_eq!(
///     no_root_message(&HomeError::NoHome, false),
///     "neither HYPER_HOME nor HOME is set, so no installation root can be found"
/// );
/// ```
pub fn no_root_message(reason: &HomeError, mutating: bool) -> String {
    if mutating {
        format!("{reason}, so no installation root can be found. Nothing was changed.")
    } else {
        format!("{reason}, so no installation root can be found")
    }
}

/// The machine folder, from the values of `HYPER_HOME` and `HOME`.
///
/// `HYPER_HOME` wins when it is set and not empty, and must be absolute.
/// Otherwise `HOME` must be set, not empty and absolute, and the folder is
/// `$HOME/.hyper`. A relative value is refused rather than resolved against
/// the working directory, so two processes never disagree about the folder.
///
/// ```
/// use std::ffi::OsStr;
/// use std::path::Path;
/// use hv_contracts::installation::home::{resolve, HomeError};
///
/// let home = Some(OsStr::new("/home/ana"));
/// assert_eq!(resolve(None, home).unwrap(), Path::new("/home/ana/.hyper"));
/// assert_eq!(resolve(Some(OsStr::new("/var/lib/hyper")), home).unwrap(), Path::new("/var/lib/hyper"));
/// assert_eq!(
///     resolve(Some(OsStr::new("hyper")), home),
///     Err(HomeError::NotAbsolute { variable: "HYPER_HOME" })
/// );
/// ```
pub fn resolve(hyper_home: Option<&OsStr>, home: Option<&OsStr>) -> Result<PathBuf, HomeError> {
    if let Some(root) = hyper_home.filter(|value| !value.is_empty()) {
        let root = PathBuf::from(root);
        return if root.is_absolute() {
            Ok(root)
        } else {
            Err(HomeError::NotAbsolute {
                variable: HYPER_HOME_ENV,
            })
        };
    }
    let home = PathBuf::from(
        home.filter(|value| !value.is_empty())
            .ok_or(HomeError::NoHome)?,
    );
    if !home.is_absolute() {
        return Err(HomeError::NotAbsolute { variable: HOME_ENV });
    }
    Ok(home.join(HYPER_HOME_DIR))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn the_no_root_sentence_has_one_spelling_for_reads_and_one_for_changes() {
        assert_eq!(
            no_root_message(&HomeError::NoHome, false),
            "neither HYPER_HOME nor HOME is set, so no installation root can be found"
        );
        assert_eq!(
            no_root_message(
                &HomeError::NotAbsolute {
                    variable: HYPER_HOME_ENV
                },
                true
            ),
            "HYPER_HOME is not an absolute path, so no installation root can be found. Nothing was changed."
        );
    }

    fn os(value: &str) -> Option<&OsStr> {
        Some(OsStr::new(value))
    }

    #[test]
    fn hyper_home_wins_when_set_and_not_empty() {
        assert_eq!(
            resolve(os("/srv/h"), os("/home/ana")).unwrap(),
            Path::new("/srv/h")
        );
        assert_eq!(resolve(os("/srv/h"), None).unwrap(), Path::new("/srv/h"));
    }

    #[test]
    fn an_empty_hyper_home_falls_back_to_home() {
        assert_eq!(
            resolve(os(""), os("/home/ana")).unwrap(),
            Path::new("/home/ana/.hyper")
        );
    }

    #[test]
    fn relative_values_are_refused_never_resolved() {
        assert_eq!(
            resolve(os("rel"), os("/home/ana")),
            Err(HomeError::NotAbsolute {
                variable: "HYPER_HOME"
            })
        );
        assert_eq!(
            resolve(None, os("home/ana")),
            Err(HomeError::NotAbsolute { variable: "HOME" })
        );
    }

    #[test]
    fn neither_set_is_no_home() {
        assert_eq!(resolve(None, None), Err(HomeError::NoHome));
        assert_eq!(resolve(os(""), os("")), Err(HomeError::NoHome));
        assert_eq!(
            HomeError::NoHome.to_string(),
            "neither HYPER_HOME nor HOME is set"
        );
    }
}
