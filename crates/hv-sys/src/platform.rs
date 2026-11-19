//! The C library this process runs on (VIBE-3082 1.4): the glibc version
//! a release's `platform_requirements` names (`glibc>=2.34`), read from the
//! running library itself, never from a file, a command or the environment.
//! The caller compares and decides; this module decides nothing.

/// The running glibc's version (`2.39`), or `None` where the C library is
/// not glibc (musl) or off Linux.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn glibc_version() -> Option<String> {
    // SAFETY: gnu_get_libc_version takes no arguments and returns a pointer
    // to a static, NUL-terminated string the library owns for the life of
    // the process.
    let version = unsafe { libc::gnu_get_libc_version() };
    if version.is_null() {
        return None;
    }
    // SAFETY: non-null, NUL-terminated and static, as above.
    unsafe { std::ffi::CStr::from_ptr(version) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

/// The running glibc's version: `None` here, where the C library is not
/// glibc.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn glibc_version() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    /// A glibc build reads its own library's dotted version.
    #[test]
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn a_glibc_build_reads_a_dotted_version() {
        let version = super::glibc_version().expect("a glibc build runs on glibc");
        assert!(
            version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())),
            "{version}"
        );
        assert!(version.starts_with("2."), "{version}");
    }
}
