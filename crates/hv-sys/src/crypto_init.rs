//! First-use controls for the OpenSSL 3 library used by SQLCipher.
//!
//! Call ensure before any other libcrypto use in the process. It applies
//! OPENSSL_INIT_NO_LOAD_CONFIG and points provider lookup at the caller's
//! directory. The ordinary form never creates that directory: an absent path
//! offers no module. When the path exists, this module verifies its facts and
//! refuses symlinks, non-directories, foreign owners, loose permissions, and
//! loose parent permissions. The first successful call is cached; a refusal is
//! not cached, so a later call can retry after the caller repairs the path.
//!
//! ensure_creating is for a composition root's startup path only. It creates
//! missing ancestors with mode 0700 and never changes an existing directory's
//! mode. A bare file name has the working directory as its parent. The caller
//! must invoke either form before any other libcrypto use.
//!
//! This build does not load provider objects. The provider path is still set
//! before the first SQLCipher open, and the no-module witness checks that a
//! planted object is not loaded.

use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

// Keep the openssl-sys link edge live even when a binding is absent from this
// version's generated module. The local provider-path declaration below uses
// the same OpenSSL ABI and is the one missing binding in 0.9.117.
use openssl_sys as _;

const OPENSSL_INIT_NO_LOAD_CONFIG: c_ulong = 0x0000_0080;

unsafe extern "C" {
    /// OpenSSL 3 binding absent from openssl-sys 0.9.117.
    fn OPENSSL_init_crypto(opts: c_ulong, settings: *const c_void) -> c_int;
    /// OpenSSL 3 binding absent from openssl-sys 0.9.117.
    fn OSSL_PROVIDER_set_default_search_path(libctx: *mut c_void, path: *const c_char) -> c_int;
}

static INITIALIZED: OnceLock<()> = OnceLock::new();
static INITIALIZE_LOCK: Mutex<()> = Mutex::new(());

/// A refusal or failure while establishing the process OpenSSL policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoInitRefusal {
    /// The path is a symbolic link.
    Symlink { path: PathBuf },
    /// The path is not a directory.
    NotDirectory { path: PathBuf },
    /// The path is owned by another uid.
    NotOwner { path: PathBuf },
    /// The path grants group or other permissions.
    ModeNotPrivate { path: PathBuf, mode: u32 },
    /// The existing parent grants group or other permissions.
    ParentModeLoose { path: PathBuf, mode: u32 },
    /// The process could not create or inspect the path.
    Io {
        path: PathBuf,
        operation: &'static str,
        detail: String,
    },
    /// The path cannot be passed to OpenSSL as a C string.
    PathContainsNul { path: PathBuf },
    /// OpenSSL rejected the no-config initialization call.
    InitFailed { error: Option<u64> },
    /// OpenSSL rejected the provider search path.
    ProviderSearchPathFailed { path: PathBuf, error: Option<u64> },
}

impl CryptoInitRefusal {
    /// The stable refusal word used by tests and operator diagnostics.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Symlink { .. } => "symlink",
            Self::NotDirectory { .. } => "not_directory",
            Self::NotOwner { .. } => "not_owner",
            Self::ModeNotPrivate { .. } => "mode_not_private",
            Self::ParentModeLoose { .. } => "parent_mode_loose",
            Self::Io { .. } => "io",
            Self::PathContainsNul { .. } => "path_contains_nul",
            Self::InitFailed { .. } => "init_failed",
            Self::ProviderSearchPathFailed { .. } => "provider_search_path_failed",
        }
    }
}

impl fmt::Display for CryptoInitRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Refusals cross store boundaries. Keep the stable word and the path,
        // operation, or detail visible instead of reducing them to one word.
        write!(formatter, "{}: {self:?}", self.word())
    }
}

impl std::error::Error for CryptoInitRefusal {}

/// Verify the provider directory and initialize libcrypto without reading
/// openssl.cnf. This call never creates provider_search_dir.
pub fn ensure(provider_search_dir: &Path) -> Result<(), CryptoInitRefusal> {
    let _guard = INITIALIZE_LOCK
        .lock()
        .expect("crypto init lock is not poisoned");
    if INITIALIZED.get().is_some() {
        return Ok(());
    }
    let result = ensure_inner(provider_search_dir, false);
    if result.is_ok() {
        let _ = INITIALIZED.set(());
    }
    result
}

/// Verify and create a provider directory for a composition root's startup.
/// Missing ancestors receive mode 0700; existing modes remain unchanged.
pub fn ensure_creating(provider_search_dir: &Path) -> Result<(), CryptoInitRefusal> {
    let _guard = INITIALIZE_LOCK
        .lock()
        .expect("crypto init lock is not poisoned");
    if INITIALIZED.get().is_some() {
        return Ok(());
    }
    let result = ensure_inner(provider_search_dir, true);
    if result.is_ok() {
        let _ = INITIALIZED.set(());
    }
    result
}

fn ensure_inner(path: &Path, create: bool) -> Result<(), CryptoInitRefusal> {
    if create {
        create_missing(path)?;
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => verify_directory(path, &metadata, false)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            verify_parent(path)?;
        }
        Err(error) => {
            return Err(CryptoInitRefusal::Io {
                path: path.to_owned(),
                operation: "stat",
                detail: error.to_string(),
            });
        }
    }
    verify_parent(path)?;

    let c_path = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        CryptoInitRefusal::PathContainsNul {
            path: path.to_owned(),
        }
    })?;

    // SAFETY: This is the one process-global initialization call owned by this
    // module. The caller must invoke it before any other libcrypto use.
    let initialized = unsafe { OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, std::ptr::null()) };
    if initialized != 1 {
        let error = unsafe { openssl_sys::ERR_get_error() };
        return Err(CryptoInitRefusal::InitFailed {
            error: (error != 0).then_some(error),
        });
    }

    // SAFETY: OpenSSL's default context accepts a null context. The path
    // remains alive for the complete setter call and contains no NUL byte.
    let set =
        unsafe { OSSL_PROVIDER_set_default_search_path(std::ptr::null_mut(), c_path.as_ptr()) };
    if set != 1 {
        let error = unsafe { openssl_sys::ERR_get_error() };
        return Err(CryptoInitRefusal::ProviderSearchPathFailed {
            path: path.to_owned(),
            error: (error != 0).then_some(error),
        });
    }
    Ok(())
}

fn create_missing(path: &Path) -> Result<(), CryptoInitRefusal> {
    let mut missing = Vec::new();
    let mut cursor = path;
    let mut checking_target = true;
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) => {
                verify_directory(cursor, &metadata, !checking_target)?;
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(cursor.to_owned());
                checking_target = false;
                let Some(parent) = cursor.parent() else {
                    return Err(CryptoInitRefusal::Io {
                        path: path.to_owned(),
                        operation: "parent",
                        detail: "path has no existing ancestor".to_owned(),
                    });
                };
                if parent == cursor {
                    return Err(CryptoInitRefusal::Io {
                        path: path.to_owned(),
                        operation: "parent",
                        detail: "path has no existing ancestor".to_owned(),
                    });
                }
                cursor = parent;
            }
            Err(error) => {
                return Err(CryptoInitRefusal::Io {
                    path: cursor.to_owned(),
                    operation: "stat",
                    detail: error.to_string(),
                });
            }
        }
    }
    for directory in missing.into_iter().rev() {
        match fs::create_dir(&directory) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).map_err(
                        |error| CryptoInitRefusal::Io {
                            path: directory.clone(),
                            operation: "chmod",
                            detail: error.to_string(),
                        },
                    )?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata =
                    fs::symlink_metadata(&directory).map_err(|error| CryptoInitRefusal::Io {
                        path: directory.clone(),
                        operation: "stat",
                        detail: error.to_string(),
                    })?;
                verify_directory(&directory, &metadata, true)?;
            }
            Err(error) => {
                return Err(CryptoInitRefusal::Io {
                    path: directory,
                    operation: "create",
                    detail: error.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn verify_parent(path: &Path) -> Result<(), CryptoInitRefusal> {
    let mut cursor = path.parent().unwrap_or_else(|| Path::new("."));
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) => {
                verify_directory(cursor, &metadata, true)?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(parent) = cursor.parent() else {
                    return Err(CryptoInitRefusal::Io {
                        path: cursor.to_owned(),
                        operation: "stat_parent",
                        detail: "no existing parent".to_owned(),
                    });
                };
                if parent == cursor {
                    return Err(CryptoInitRefusal::Io {
                        path: cursor.to_owned(),
                        operation: "stat_parent",
                        detail: "no existing parent".to_owned(),
                    });
                }
                cursor = parent;
            }
            Err(error) => {
                return Err(CryptoInitRefusal::Io {
                    path: cursor.to_owned(),
                    operation: "stat_parent",
                    detail: error.to_string(),
                });
            }
        }
    }
}

fn verify_directory(
    path: &Path,
    metadata: &fs::Metadata,
    parent: bool,
) -> Result<(), CryptoInitRefusal> {
    if metadata.file_type().is_symlink() {
        return Err(CryptoInitRefusal::Symlink {
            path: path.to_owned(),
        });
    }
    if !metadata.is_dir() {
        return Err(CryptoInitRefusal::NotDirectory {
            path: path.to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and reads the process uid.
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid {
            return Err(CryptoInitRefusal::NotOwner {
                path: path.to_owned(),
            });
        }
        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            return if parent {
                Err(CryptoInitRefusal::ParentModeLoose {
                    path: path.to_owned(),
                    mode,
                })
            } else {
                Err(CryptoInitRefusal::ModeNotPrivate {
                    path: path.to_owned(),
                    mode,
                })
            };
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_path(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "hypervibe-crypto-init-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn ensure_does_not_create_an_absent_directory() {
        let parent = temp_path("absent-parent");
        fs::create_dir(&parent).expect("parent");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("parent mode");
        let path = parent.join("openssl-modules");
        let result = ensure_inner(&path, false);
        assert!(result.is_ok(), "{result:?}");
        assert!(!path.exists());
        let _ = fs::remove_dir_all(parent);
    }

    #[test]
    fn existing_directory_refusals_name_the_fact() {
        let loose = temp_path("loose");
        fs::create_dir(&loose).expect("loose directory");
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).expect("loose mode");
        assert_eq!(
            ensure_inner(&loose, false).unwrap_err().word(),
            "mode_not_private"
        );
        let link = temp_path("link");
        std::os::unix::fs::symlink(&loose, &link).expect("symlink");
        assert_eq!(ensure_inner(&link, false).unwrap_err().word(), "symlink");
        let _ = fs::remove_dir_all(loose);
        let _ = fs::remove_file(link);
    }

    #[test]
    fn creating_form_sets_only_new_directories_to_private_mode() {
        let parent = temp_path("creating");
        fs::create_dir(&parent).expect("parent");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).expect("parent mode");
        let path = parent.join("a").join("b");
        create_missing(&path).expect("create path");
        assert_eq!(
            fs::metadata(&path).expect("path").permissions().mode() & 0o777,
            0o700
        );
        let _ = fs::remove_dir_all(parent);
    }
}
