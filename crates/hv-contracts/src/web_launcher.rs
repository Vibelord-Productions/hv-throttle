//! The folders `hyper web open` writes its one-time launcher into, and the
//! one rule that finds the person's download folder (VIBE-3915 G2;
//! rocket-review's G2 and the coordinator's ruling of 28 November 2026).
//!
//! A launcher holds a handoff that redeems at 127.0.0.1 into the person's
//! signed page session for about a minute. Any process of the same user can
//! read it in that minute, and the service cannot tell the browser from such
//! a process. So the folders are named here, once, for both readers of the
//! rule:
//!
//! - `hyper web open`'s writer (apps/hv `web_open`), which writes a launcher
//!   into the machine folder's [`PRIVATE_LAUNCHER_DIR`], or, for a snap
//!   browser, into [`SNAP_LAUNCHER_DIR`] inside the download folder (a snap
//!   browser reads no hidden folder: testing's W6-MC-51);
//! - the shell boundary, which mounts an empty folder over each of
//!   [`launcher_folders`] inside a contained command, so a turn's command
//!   reads no launcher.
//!
//! Nothing here reads a file. Each caller reads [`user_dirs_file`] itself,
//! bounded by [`USER_DIRS_MAX_BYTES`]: a file that does not exist is `None`;
//! one that cannot be read, is over the bound or is not UTF-8 refuses as
//! [`UserDirsForm`].
//!
//! A named limit, agreed with Reactor: a download folder created while a
//! contained command is already running is not hidden from that command.
//! Neither side creates the download folder itself; each creates only
//! [`SNAP_LAUNCHER_DIR`] inside it.

use std::path::{Path, PathBuf};

/// The private launchers' folder under the machine folder (0700).
pub const PRIVATE_LAUNCHER_DIR: &str = "run/web-open";
/// The snap road's private folder inside the download folder (0700).
pub const SNAP_LAUNCHER_DIR: &str = "hypervibe-web-open";
/// The byte bound a reader of `user-dirs.dirs` reads within.
pub const USER_DIRS_MAX_BYTES: u64 = 16 * 1024;

/// `user-dirs.dirs` names the download folder in a form this rule does not
/// read, or the file could not be read within its bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserDirsForm;

/// The `user-dirs.dirs` the rule reads: in `config_home` when it is absolute
/// (the reader's `XDG_CONFIG_HOME`), else `real_home/.config`.
pub fn user_dirs_file(real_home: &Path, config_home: Option<&Path>) -> PathBuf {
    match config_home {
        Some(dir) if dir.is_absolute() => dir.join("user-dirs.dirs"),
        _ => real_home.join(".config").join("user-dirs.dirs"),
    }
}

/// The download folder, by integration's C1, from the text of
/// `user-dirs.dirs` (`None` when the file does not exist): its last
/// `XDG_DOWNLOAD_DIR=` line, in its two forms, `"$HOME/<rel>"` or an
/// absolute path; with no file or no such line, `real_home/Downloads`. Any
/// other form refuses. The environment's `XDG_DOWNLOAD_DIR` is never read.
pub fn download_folder_from(
    real_home: &Path,
    user_dirs: Option<&str>,
) -> Result<PathBuf, UserDirsForm> {
    let Some(text) = user_dirs else {
        return Ok(real_home.join("Downloads"));
    };
    let Some(value) = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("XDG_DOWNLOAD_DIR="))
        .next_back()
    else {
        return Ok(real_home.join("Downloads"));
    };
    let inner = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or(UserDirsForm)?;
    if inner.contains(['"', '\\', '`', '$']) && !inner.starts_with("$HOME/") {
        return Err(UserDirsForm);
    }
    if let Some(rel) = inner.strip_prefix("$HOME/") {
        if rel.is_empty() || rel.contains(['"', '\\', '`', '$']) {
            return Err(UserDirsForm);
        }
        Ok(real_home.join(rel))
    } else if inner.starts_with('/') {
        Ok(PathBuf::from(inner))
    } else {
        Err(UserDirsForm)
    }
}

/// Every folder a launcher can be written into for the machine folder
/// `hyper_home`: its [`PRIVATE_LAUNCHER_DIR`], and, where a download folder
/// was found, [`SNAP_LAUNCHER_DIR`] inside it. The shell boundary hides each.
pub fn launcher_folders(hyper_home: &Path, download: Option<&Path>) -> Vec<PathBuf> {
    let mut folders = vec![hyper_home.join(PRIVATE_LAUNCHER_DIR)];
    if let Some(download) = download {
        folders.push(download.join(SNAP_LAUNCHER_DIR));
    }
    folders
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both roads, and the private one alone where no download folder was
    /// found.
    #[test]
    fn the_launcher_folders_are_the_private_folder_and_the_snap_folder() {
        let home = Path::new("/home/person/.hyper");
        let download = Path::new("/home/person/Downloads");
        let observed = (
            launcher_folders(home, Some(download)),
            launcher_folders(home, None),
        );
        assert_eq!(
            observed,
            (
                vec![
                    PathBuf::from("/home/person/.hyper/run/web-open"),
                    PathBuf::from("/home/person/Downloads/hypervibe-web-open"),
                ],
                vec![PathBuf::from("/home/person/.hyper/run/web-open")],
            ),
            "OBSERVED {observed:?}; EXPECTED the private folder, then the snap folder"
        );
    }

    /// The download rule in each of its forms: no file and no line fall
    /// back to Downloads; `$HOME/<rel>` and an absolute path are read; the
    /// last line counts; any other form refuses.
    #[test]
    fn the_download_folder_is_read_in_its_two_forms_and_refused_in_any_other() {
        let real = Path::new("/home/person");
        let cases: [(&str, Option<&str>, Result<PathBuf, UserDirsForm>); 9] = [
            ("no file", None, Ok(real.join("Downloads"))),
            (
                "no line",
                Some("XDG_MUSIC_DIR=\"$HOME/Music\"\n"),
                Ok(real.join("Downloads")),
            ),
            (
                "home form",
                Some("XDG_DOWNLOAD_DIR=\"$HOME/Dl\"\n"),
                Ok(real.join("Dl")),
            ),
            (
                "absolute",
                Some("XDG_DOWNLOAD_DIR=\"/data/dl\"\n"),
                Ok(PathBuf::from("/data/dl")),
            ),
            (
                "last line",
                Some("XDG_DOWNLOAD_DIR=\"$HOME/A\"\nXDG_DOWNLOAD_DIR=\"$HOME/B\"\n"),
                Ok(real.join("B")),
            ),
            (
                "unquoted",
                Some("XDG_DOWNLOAD_DIR=$HOME/Dl\n"),
                Err(UserDirsForm),
            ),
            (
                "relative",
                Some("XDG_DOWNLOAD_DIR=\"Dl\"\n"),
                Err(UserDirsForm),
            ),
            (
                "bare home",
                Some("XDG_DOWNLOAD_DIR=\"$HOME/\"\n"),
                Err(UserDirsForm),
            ),
            (
                "another variable",
                Some("XDG_DOWNLOAD_DIR=\"$XDG/Dl\"\n"),
                Err(UserDirsForm),
            ),
        ];
        let wrong: Vec<String> = cases
            .iter()
            .filter_map(|(name, text, expected)| {
                let observed = download_folder_from(real, *text);
                (observed != *expected)
                    .then(|| format!("{name}: OBSERVED {observed:?}, EXPECTED {expected:?}"))
            })
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// `XDG_CONFIG_HOME` is taken only when absolute.
    #[test]
    fn the_user_dirs_file_is_in_an_absolute_config_home_or_the_real_homes_config() {
        let real = Path::new("/home/person");
        let observed = [
            user_dirs_file(real, Some(Path::new("/etc/person"))),
            user_dirs_file(real, Some(Path::new("relative"))),
            user_dirs_file(real, None),
        ];
        assert_eq!(
            observed,
            [
                PathBuf::from("/etc/person/user-dirs.dirs"),
                PathBuf::from("/home/person/.config/user-dirs.dirs"),
                PathBuf::from("/home/person/.config/user-dirs.dirs"),
            ]
        );
    }
}
