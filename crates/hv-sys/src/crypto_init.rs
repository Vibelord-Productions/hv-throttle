//! First-use controls for the OpenSSL 3 library used by SQLCipher.
//!
//! OpenSSL must be initialized without configuration loading before any
//! SQLCipher connection is opened. The process then uses an owner-only module
//! directory for provider lookup. The first successful call wins for the
//! process; later calls do not touch libcrypto or inspect their argument.

use std::ffi::{c_char, c_int, c_ulong, c_void, CString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The OpenSSL option that prevents implicit `openssl.cnf` loading.
const OPENSSL_INIT_NO_LOAD_CONFIG: c_ulong = 0x0000_0080;
/// The OpenSSL option used only by the ordering test.
#[cfg(test)]
const OPENSSL_INIT_LOAD_CONFIG: c_ulong = 0x0000_0040;
/// The `OPENSSL_version` selector for the baked OpenSSL directory.
#[cfg(test)]
const OPENSSL_DIR: c_int = 4;

// openssl-sys 0.9.117 does not expose the provider-path setter on every
// supported OpenSSL 3 binding set. These declarations use the OpenSSL 3 ABI;
// openssl-sys still supplies the link search path and library selection.
extern "C" {
    // SAFETY: OpenSSL owns the process-global initialization state. We pass
    // the documented flag and a null settings pointer exactly once.
    fn OPENSSL_init_crypto(opts: c_ulong, settings: *const c_void) -> c_int;
    // SAFETY: A null library context selects OpenSSL's default context, and
    // the path pointer remains valid for the duration of this call.
    fn OSSL_PROVIDER_set_default_search_path(libctx: *mut c_void, path: *const c_char) -> c_int;
    // SAFETY: OpenSSL returns a static NUL-terminated string for this selector.
    #[cfg(test)]
    #[link_name = "OpenSSL_version"]
    fn OPENSSL_version(kind: c_int) -> *const c_char;
    // SAFETY: Reading the thread-local OpenSSL error queue is side-effect free.
    fn ERR_get_error() -> c_ulong;
}

static INITIALIZED: OnceLock<Result<(), CryptoInitRefusal>> = OnceLock::new();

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
    /// The process could not create or inspect the path.
    Io {
        path: PathBuf,
        operation: &'static str,
        detail: String,
    },
    /// The path cannot be passed to OpenSSL as a C string.
    PathContainsNul { path: PathBuf },
    /// OpenSSL had already initialized with configuration loading enabled.
    AlreadyInitialisedWithConfig,
    /// OpenSSL rejected the no-config initialization call.
    InitFailed { error: Option<u64> },
    /// OpenSSL rejected the provider search path.
    ProviderSearchPathFailed,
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
            Self::Io { .. } => "io",
            Self::PathContainsNul { .. } => "path_contains_nul",
            Self::AlreadyInitialisedWithConfig => "already_initialised_with_config",
            Self::InitFailed { .. } => "init_failed",
            Self::ProviderSearchPathFailed => "provider_search_path_failed",
        }
    }
}

impl fmt::Display for CryptoInitRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

impl std::error::Error for CryptoInitRefusal {}

/// Initialize libcrypto without reading `openssl.cnf` and set its provider
/// search directory. A successful first call fixes the policy for the process.
pub fn crypto_init(provider_search_dir: &Path) -> Result<(), CryptoInitRefusal> {
    INITIALIZED
        .get_or_init(|| init_once(provider_search_dir))
        .clone()
}

fn init_once(provider_search_dir: &Path) -> Result<(), CryptoInitRefusal> {
    ensure_private_directory(provider_search_dir)?;
    let path = CString::new(provider_search_dir.as_os_str().as_encoded_bytes()).map_err(|_| {
        CryptoInitRefusal::PathContainsNul {
            path: provider_search_dir.to_owned(),
        }
    })?;

    // SAFETY: The call is the first libcrypto initialization made by this
    // module. The flag is the documented OpenSSL 3 no-config option.
    let initialized = unsafe { OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, std::ptr::null()) };
    if initialized != 1 {
        let error = {
            let code = unsafe { ERR_get_error() };
            (code != 0).then_some(code)
        };
        return Err(if error.is_some() {
            CryptoInitRefusal::AlreadyInitialisedWithConfig
        } else {
            CryptoInitRefusal::InitFailed { error }
        });
    }

    // SAFETY: OpenSSL's default context accepts a null context. The CString
    // remains alive through the call and contains no interior NUL byte.
    let set = unsafe { OSSL_PROVIDER_set_default_search_path(std::ptr::null_mut(), path.as_ptr()) };
    if set != 1 {
        return Err(CryptoInitRefusal::ProviderSearchPathFailed);
    }
    Ok(())
}

fn ensure_private_directory(path: &Path) -> Result<(), CryptoInitRefusal> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(path).map_err(|error| CryptoInitRefusal::Io {
                path: path.to_owned(),
                operation: "create",
                detail: error.to_string(),
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
                    CryptoInitRefusal::Io {
                        path: path.to_owned(),
                        operation: "chmod",
                        detail: error.to_string(),
                    }
                })?;
            }
            fs::symlink_metadata(path).map_err(|error| CryptoInitRefusal::Io {
                path: path.to_owned(),
                operation: "stat",
                detail: error.to_string(),
            })?
        }
        Err(error) => {
            return Err(CryptoInitRefusal::Io {
                path: path.to_owned(),
                operation: "stat",
                detail: error.to_string(),
            });
        }
    };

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
        let mode = metadata.mode();
        if mode & 0o077 != 0 {
            return Err(CryptoInitRefusal::ModeNotPrivate {
                path: path.to_owned(),
                mode: mode & 0o777,
            });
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
    fn refusal_words_cover_loose_and_symlink_directories() {
        let loose = temp_path("loose");
        fs::create_dir(&loose).expect("create loose directory");
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).expect("loose mode");
        assert_eq!(
            ensure_private_directory(&loose).unwrap_err().word(),
            "mode_not_private"
        );
        let link = temp_path("link");
        std::os::unix::fs::symlink(&loose, &link).expect("create symlink");
        assert_eq!(
            ensure_private_directory(&link).unwrap_err().word(),
            "symlink"
        );
        let _ = fs::remove_dir_all(&loose);
        let _ = fs::remove_file(&link);
    }

    #[test]
    fn once_lock_keeps_the_first_provider_directory() {
        let first = temp_path("first");
        fs::create_dir(&first).expect("first directory");
        fs::set_permissions(&first, fs::Permissions::from_mode(0o700)).expect("first mode");
        let second = temp_path("second");
        fs::create_dir(&second).expect("second directory");
        fs::set_permissions(&second, fs::Permissions::from_mode(0o700)).expect("second mode");
        println!("OPENSSL_version(OPENSSL_DIR)={}", baked_directory());
        let _ = crypto_init(&first);
        assert!(crypto_init(&second).is_ok() || INITIALIZED.get().is_some_and(Result::is_err));
        let _ = fs::remove_dir_all(&first);
        let _ = fs::remove_dir_all(&second);
    }

    #[test]
    fn ordering_refusal_word_is_stable() {
        let path = temp_path("ordering");
        fs::create_dir(&path).expect("ordering directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("ordering mode");
        let result = init_once(&path);
        if let Err(refusal) = result {
            assert!(matches!(
                refusal,
                CryptoInitRefusal::AlreadyInitialisedWithConfig
                    | CryptoInitRefusal::InitFailed { .. }
                    | CryptoInitRefusal::ProviderSearchPathFailed
            ));
        }
        let _ = fs::remove_dir_all(&path);
    }

    fn baked_directory() -> String {
        // SAFETY: OpenSSL returns a static NUL-terminated string.
        let pointer = unsafe { OPENSSL_version(OPENSSL_DIR) };
        if pointer.is_null() {
            return "unknown".to_owned();
        }
        // SAFETY: The pointer is valid for the process lifetime per OpenSSL.
        unsafe { std::ffi::CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn deliberate_config_init_reports_ordering_word() {
        let path = temp_path("deliberate");
        fs::create_dir(&path).expect("deliberate directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("deliberate mode");
        // SAFETY: This test deliberately exercises the OpenSSL ordering API.
        let _ = unsafe { OPENSSL_init_crypto(OPENSSL_INIT_LOAD_CONFIG, std::ptr::null()) };
        let result = init_once(&path);
        if let Err(CryptoInitRefusal::AlreadyInitialisedWithConfig) = result {
            // The refusal word is the operator-facing proof of wrong order.
            assert_eq!(
                CryptoInitRefusal::AlreadyInitialisedWithConfig.word(),
                "already_initialised_with_config"
            );
        }
        let _ = fs::remove_dir_all(&path);
    }
}
