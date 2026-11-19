//! First-use controls for the OpenSSL 3 library used by SQLCipher.
//!
//! `ensure` applies the no-config initialization flag and sets one
//! process-global provider search path. The path lies beneath `/dev/null`,
//! which is a device and not a directory on every shipped Unix platform.
//! `/dev/null/hypervibe-openssl-modules` cannot exist: `/dev/null` is a
//! character device, so path resolution beneath it fails with `ENOTDIR` for
//! every user, root included, and neither an environment variable nor a baked
//! OpenSSL module directory can plant a provider below it. `ensure` never
//! creates or verifies filesystem state. The first successful call is cached;
//! refusals are retryable.
//!
//! This build does not load provider objects. The provider path is still set
//! before the first SQLCipher open, and the no-module witness checks that a
//! planted object is not loaded.

use std::ffi::{c_int, c_void, CStr};
use std::fmt;
use std::sync::{Mutex, OnceLock};

const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x0000_0080;

/// The only provider path accepted by this process-global initialization, as
/// the C string OpenSSL receives: one literal, so no runtime conversion can
/// fail and no second copy can drift from what the setter passes.
const PROVIDER_SEARCH_PATH_C: &CStr = c"/dev/null/hypervibe-openssl-modules";
/// The same path for Rust readers, derived from the C literal at compile time.
pub const PROVIDER_SEARCH_PATH: &str = match PROVIDER_SEARCH_PATH_C.to_str() {
    Ok(path) => path,
    Err(_) => panic!("the provider search path is UTF-8"),
};

unsafe extern "C" {
    /// OpenSSL 3 binding absent from openssl-sys 0.9.117.
    fn OPENSSL_init_crypto(opts: u64, settings: *const c_void) -> c_int;
}

static INITIALIZED: OnceLock<()> = OnceLock::new();
static INITIALIZE_LOCK: Mutex<()> = Mutex::new(());

/// A refusal or failure while establishing the process OpenSSL policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoInitRefusal {
    /// OpenSSL rejected the no-config initialization call.
    InitFailed { error: Option<u64> },
    /// OpenSSL rejected the fixed provider search path.
    ProviderSearchPathFailed { error: Option<u64> },
}

impl CryptoInitRefusal {
    /// The stable refusal word used by tests and operator diagnostics.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::InitFailed { .. } => "init_failed",
            Self::ProviderSearchPathFailed { .. } => "provider_search_path_failed",
        }
    }
}

impl fmt::Display for CryptoInitRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {self:?}", self.word())
    }
}

impl std::error::Error for CryptoInitRefusal {}

/// Initialize libcrypto once with the process-global provider search path.
pub fn ensure() -> Result<(), CryptoInitRefusal> {
    let _guard = INITIALIZE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if INITIALIZED.get().is_some() {
        return Ok(());
    }
    let result = ensure_inner();
    if result.is_ok() {
        let _ = INITIALIZED.set(());
    }
    result
}

/// Read the success-only cache without touching libcrypto.
///
/// This is a witness read. Product code must still call [`ensure`] before
/// every opener and must never use this value as a reason to skip that call.
#[must_use]
pub fn initialised() -> bool {
    INITIALIZED.get().is_some()
}

fn ensure_inner() -> Result<(), CryptoInitRefusal> {
    // SAFETY: This is the one process-global initialization call owned by this
    // module. Callers invoke it before any other libcrypto use.
    let initialized = unsafe { OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, std::ptr::null()) };
    if initialized != 1 {
        // SAFETY: OpenSSL's error queue belongs to this thread after the failed call.
        let error = unsafe { openssl_sys::ERR_get_error() };
        return Err(CryptoInitRefusal::InitFailed {
            error: (error != 0).then_some(error),
        });
    }

    // SAFETY: OpenSSL accepts a null context. The path is a static C string
    // literal, so it outlives the call and carries its terminating NUL.
    let set = unsafe {
        openssl_sys::OSSL_PROVIDER_set_default_search_path(
            std::ptr::null_mut(),
            PROVIDER_SEARCH_PATH_C.as_ptr(),
        )
    };
    if set != 1 {
        // SAFETY: OpenSSL's error queue belongs to this thread after the failed call.
        let error = unsafe { openssl_sys::ERR_get_error() };
        return Err(CryptoInitRefusal::ProviderSearchPathFailed {
            error: (error != 0).then_some(error),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const CHILD: &str = "HV_CRYPTO_INIT_STATE_CHILD";

    #[test]
    fn provider_search_path_is_absolute_and_dev_null_is_not_a_directory() {
        assert!(Path::new(PROVIDER_SEARCH_PATH).is_absolute());
        assert_eq!(
            Path::new(PROVIDER_SEARCH_PATH).parent(),
            Some(Path::new("/dev/null")),
            "OBSERVED the provider search path's parent is not /dev/null"
        );
        let metadata = std::fs::metadata("/dev/null").expect("/dev/null");
        assert!(!metadata.is_dir());
    }

    #[test]
    // No supported build here can drive a deterministic libcrypto refusal, so
    // this witness pins false-before and true-after only.
    fn initialised_is_false_before_and_true_after_success() {
        if std::env::var_os(CHILD).is_some() {
            assert!(
                !initialised(),
                "OBSERVED crypto_init state set before the hv-sys opener"
            );
            ensure().expect("crypto initialization");
            assert!(
                initialised(),
                "OBSERVED missing crypto_init state after the hv-sys opener"
            );
            return;
        }
        let mut child =
            crate::command::child_command(std::env::current_exe().expect("test binary"));
        child
            .arg("--exact")
            .arg("crypto_init::tests::initialised_is_false_before_and_true_after_success")
            .arg("--nocapture")
            .env(CHILD, "1");
        let output = child.output().expect("spawn state witness");
        assert!(output.status.success(), "child failed: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("initialised_is_false_before_and_true_after_success ... ok"),
            "child did not run the named witness: {stdout}"
        );
    }
}
