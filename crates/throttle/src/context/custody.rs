//! Per-user SQLCipher key custody and storage-substrate refusal for the
//! context store (DM-CONTEXT-INDEX).
//!
//! Key material is the one deliberate exception to the injected-randomness
//! rule: a database key must never be derivable from a deterministic test
//! seed, so generation reads OS randomness directly via `getrandom`. Every
//! other random draw in `src/context` takes an injected `rng` closure.
//!
//! The keyfile contract (plan §5.1, store design §2): `context.key` in the
//! per-user context directory, exactly 64 lowercase hex characters plus one
//! trailing newline, mode `0600`, never a symlink. Loads refuse rather than
//! repair — a loose mode or a symlink means another principal may already
//! hold the key, and silently tightening would hide that exposure.

use std::io::{Read, Write};
use std::path::Path;

use zeroize::{Zeroize, Zeroizing};

use crate::context::store::StoreError;

/// Raw key length in bytes; hex-encodes to 64 characters.
const KEY_LEN: usize = 32;
/// Canonical keyfile length: 64 hex characters plus one `\n`.
const KEYFILE_LEN: usize = KEY_LEN * 2 + 1;

/// Filesystem magics (Linux `statfs.f_type`) that identify network-backed
/// storage where SQLite WAL locking is unreliable (store design §2:
/// WAL-on-NFS refusal). Compared against the low 32 bits because `f_type`'s
/// width and signedness vary by platform and libc.
const NFS_SUPER_MAGIC: u32 = 0x6969;
const SMB_SUPER_MAGIC: u32 = 0x517B;
const SMB2_SUPER_MAGIC: u32 = 0xFE53_4D42;
const CIFS_SUPER_MAGIC: u32 = 0xFF53_4D42;
const FUSE_SUPER_MAGIC: u32 = 0x6573_5546;

/// A resolved 32-byte SQLCipher key. The bytes are zeroized on drop; the
/// only egress is [`KeyCustody::pragma_key_value`], which returns a
/// self-zeroizing string.
pub struct KeyCustody {
    key: [u8; KEY_LEN],
}

/// Key bytes never appear in any Debug output.
impl std::fmt::Debug for KeyCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyCustody(redacted)")
    }
}

impl Drop for KeyCustody {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl KeyCustody {
    /// Load the keyfile from `dir`, creating it with fresh OS randomness if
    /// absent. Creation is `create_new` (exclusive), so a concurrent creator
    /// race resolves by looping back to the load path — both processes end
    /// with the same winning key.
    pub fn load_or_create(dir: &Path) -> Result<Self, StoreError> {
        let path = dir.join("context.key");
        loop {
            match Self::try_load(&path) {
                Ok(Some(custody)) => return Ok(custody),
                Ok(None) => {}
                Err(e) => return Err(e),
            }
            match Self::create(dir, &path) {
                Ok(custody) => return Ok(custody),
                // Lost the creation race: the winner's file is now loadable.
                Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Load an existing keyfile, refusing creation. `Ok(None)` means the
    /// keyfile does not exist.
    pub(crate) fn try_load(path: &Path) -> Result<Option<Self>, StoreError> {
        // A symlinked keyfile is refused outright: following it would read
        // (or on the create path, write) key material at an attacker-chosen
        // location. `symlink_metadata` catches it before open; `O_NOFOLLOW`
        // below closes the check-to-open race.
        match std::fs::symlink_metadata(path) {
            Ok(md) if md.file_type().is_symlink() => {
                return Err(StoreError::Custody(format!(
                    "keyfile {} is a symlink; refusing to follow",
                    path.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::Io(e)),
        }

        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::Io(e)),
        };

        let md = file.metadata().map_err(StoreError::Io)?;
        if !md.is_file() {
            return Err(StoreError::Custody(format!(
                "keyfile {} is not a regular file",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = md.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(StoreError::Custody(format!(
                    "keyfile {} mode {:o} grants group/other access; require 0600",
                    path.display(),
                    mode & 0o777
                )));
            }
        }

        // Bounded read: one byte past the canonical length is enough to
        // prove the file is oversized without ever buffering unbounded data.
        let mut buf = Zeroizing::new([0u8; KEYFILE_LEN + 1]);
        let mut read_total = 0usize;
        loop {
            let n = file.read(&mut buf[read_total..]).map_err(StoreError::Io)?;
            if n == 0 {
                break;
            }
            read_total += n;
            if read_total > KEYFILE_LEN {
                return Err(StoreError::Custody(format!(
                    "keyfile {} is longer than the canonical {KEYFILE_LEN} bytes",
                    path.display()
                )));
            }
        }
        if read_total != KEYFILE_LEN || buf[KEYFILE_LEN - 1] != b'\n' {
            return Err(StoreError::Custody(format!(
                "keyfile {} is not 64 hex characters plus newline",
                path.display()
            )));
        }
        let hex_part = &buf[..KEY_LEN * 2];
        // `hex::decode` accepts uppercase; the canonical format does not.
        if !hex_part
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err(StoreError::Custody(format!(
                "keyfile {} contains non-lowercase-hex characters",
                path.display()
            )));
        }
        let decoded = Zeroizing::new(hex::decode(hex_part).map_err(|e| {
            StoreError::Custody(format!("keyfile {} hex decode: {e}", path.display()))
        })?);
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&decoded);
        Ok(Some(Self { key }))
    }

    fn create(dir: &Path, path: &Path) -> Result<Self, StoreError> {
        let mut key = [0u8; KEY_LEN];
        getrandom::getrandom(&mut key)
            .map_err(|e| StoreError::Custody(format!("OS randomness unavailable: {e}")))?;
        let custody = Self { key };

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // 0600 at creation, before any byte is written, so no window
            // exists where another principal could read the key.
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(path).map_err(StoreError::Io)?;

        let mut contents = Zeroizing::new(hex::encode(custody.key));
        contents.push('\n');
        file.write_all(contents.as_bytes())
            .map_err(StoreError::Io)?;
        // Durability before use: a key that vanishes in a crash strands an
        // already-keyed database forever, so both the file and its directory
        // entry are synced before the key is handed to SQLCipher.
        file.sync_all().map_err(StoreError::Io)?;
        #[cfg(unix)]
        {
            let d = std::fs::File::open(dir).map_err(StoreError::Io)?;
            d.sync_all().map_err(StoreError::Io)?;
        }
        Ok(custody)
    }

    /// The raw-key SQLCipher literal `x'<64 hex>'`. Callers must embed it in
    /// a double-quoted `PRAGMA key = "..."` statement: single quotes would
    /// demote it to a passphrase and derive a different key.
    ///
    /// The hex is written into one buffer of the final size, so no copy of
    /// it is made and left unwiped while the value is built (VIBE-3229).
    pub fn pragma_key_value(&self) -> Zeroizing<String> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut value = Zeroizing::new(String::with_capacity(2 + KEY_LEN * 2 + 1));
        value.push_str("x'");
        for byte in &self.key {
            value.push(char::from(HEX[usize::from(byte >> 4)]));
            value.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        value.push('\'');
        value
    }
}

/// Refuse to place the store on a networked filesystem (store design §2):
/// WAL locking over NFS/SMB/CIFS/FUSE is silently unreliable and can corrupt
/// the database. Unknown magics pass — the list is a denylist of known-bad
/// substrates, not an allowlist.
#[cfg(unix)]
pub fn refuse_networked_fs(dir: &Path) -> Result<(), StoreError> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| StoreError::Custody(format!("path {} contains NUL", dir.display())))?;
    // SAFETY: `statfs` writes into the zeroed out-param on success and is
    // given a valid NUL-terminated path; both live for the whole call.
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stats) };
    if rc != 0 {
        return Err(StoreError::Io(std::io::Error::last_os_error()));
    }
    // `f_type`'s concrete integer type differs per platform/libc; the cast
    // is a no-op on some targets and a widening on others.
    #[allow(clippy::unnecessary_cast)]
    refuse_magic(stats.f_type as i64)
}

#[cfg(not(unix))]
pub fn refuse_networked_fs(_dir: &Path) -> Result<(), StoreError> {
    Ok(())
}

/// The pure denylist decision, split from the `statfs` call so the branch is
/// unit-testable without mounting anything. Compares the low 32 bits: a
/// 32-bit `f_type` sign-extends magics like `0xFE534D42` to negative i64.
fn refuse_magic(f_type: i64) -> Result<(), StoreError> {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let low = f_type as u32;
    match low {
        NFS_SUPER_MAGIC | SMB_SUPER_MAGIC | SMB2_SUPER_MAGIC | CIFS_SUPER_MAGIC
        | FUSE_SUPER_MAGIC => Err(StoreError::NetworkedFilesystem {
            magic: i64::from(low),
        }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "throttle_context_custody_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&d).expect("create test dir");
        d
    }

    #[test]
    fn create_then_load_roundtrip_and_pragma_shape() {
        let dir = test_dir("roundtrip");
        let created = KeyCustody::load_or_create(&dir).expect("create");
        let loaded = KeyCustody::load_or_create(&dir).expect("load");
        assert_eq!(*created.pragma_key_value(), *loaded.pragma_key_value());

        let value = created.pragma_key_value();
        assert!(value.starts_with("x'") && value.ends_with('\''));
        let inner = &value[2..value.len() - 1];
        assert_eq!(inner.len(), 64);
        assert!(inner
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        let raw = std::fs::read(dir.join("context.key")).expect("read keyfile");
        assert_eq!(raw.len(), KEYFILE_LEN);
        assert_eq!(raw[KEYFILE_LEN - 1], b'\n');
        // The value is the keyfile's own hex inside the raw-key literal, and
        // it was built in the one buffer reserved for it.
        assert!(
            value.as_bytes()[2..value.len() - 1] == raw[..KEYFILE_LEN - 1],
            "OBSERVED a key literal whose hex is not the keyfile's; EXPECTED the same digits \
             in the same order"
        );
        assert_eq!(
            value.capacity(),
            value.len(),
            "OBSERVED a key literal built in a buffer of another size; EXPECTED the one \
             buffer reserved for it, never grown"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn created_keyfile_is_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("mode600");
        KeyCustody::load_or_create(&dir).expect("create");
        let mode = std::fs::metadata(dir.join("context.key"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "mode was {:o}", mode & 0o777);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn loose_mode_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("loosemode");
        KeyCustody::load_or_create(&dir).expect("create");
        let path = dir.join("context.key");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod 644");
        match KeyCustody::load_or_create(&dir) {
            Err(StoreError::Custody(msg)) => assert!(msg.contains("group/other"), "{msg}"),
            other => panic!("expected Custody refusal, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_keyfile_is_refused() {
        let dir = test_dir("symlink");
        let real = dir.join("elsewhere.key");
        std::fs::write(&real, format!("{}\n", "ab".repeat(32))).expect("write target");
        std::os::unix::fs::symlink(&real, dir.join("context.key")).expect("symlink");
        match KeyCustody::load_or_create(&dir) {
            Err(StoreError::Custody(msg)) => assert!(msg.contains("symlink"), "{msg}"),
            other => panic!("expected Custody refusal, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn wrong_length_uppercase_and_nonhex_are_refused() {
        for (tag, contents) in [
            ("short", format!("{}\n", "ab".repeat(16))),
            ("nonewline", "ab".repeat(32)),
            ("upper", format!("{}\n", "AB".repeat(32))),
            ("nonhex", format!("{}\n", "zz".repeat(32))),
            ("long", format!("{}extra\n", "ab".repeat(32))),
        ] {
            let dir = test_dir(tag);
            let path = dir.join("context.key");
            std::fs::write(&path, contents).expect("write keyfile");
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
            match KeyCustody::load_or_create(&dir) {
                Err(StoreError::Custody(_)) => {}
                other => panic!("{tag}: expected Custody refusal, got {other:?}"),
            }
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    #[test]
    fn refuse_magic_names_each_networked_magic() {
        for magic in [0x6969i64, 0x517B, 0xFE53_4D42, 0xFF53_4D42, 0x6573_5546] {
            match refuse_magic(magic) {
                Err(StoreError::NetworkedFilesystem { magic: named }) => {
                    assert_eq!(named, magic);
                }
                other => panic!("magic {magic:#x}: expected refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn refuse_magic_normalizes_sign_extended_f_type() {
        // A 32-bit statfs f_type sign-extends 0xFE534D42 into negative i64;
        // the named magic must still be the canonical positive constant.
        let sign_extended = 0xFFFF_FFFF_FE53_4D42u64 as i64;
        match refuse_magic(sign_extended) {
            Err(StoreError::NetworkedFilesystem { magic }) => {
                assert_eq!(magic, 0xFE53_4D42);
            }
            other => panic!("expected refusal, got {other:?}"),
        }
    }

    #[test]
    fn refuse_magic_passes_local_filesystems() {
        // ext4, tmpfs, btrfs, xfs, apfs-ish small index, zero.
        for magic in [0xEF53i64, 0x0102_1994, 0x9123_683E, 0x5846_5342, 0x1A, 0] {
            assert!(refuse_magic(magic).is_ok(), "magic {magic:#x}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn local_temp_dir_passes_networked_fs_refusal() {
        let dir = test_dir("statfs");
        refuse_networked_fs(&dir).expect("local fs passes");
        std::fs::remove_dir_all(&dir).ok();
    }
}
