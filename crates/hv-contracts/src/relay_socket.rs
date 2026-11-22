//! L-19, the relay's lane-derived socket (bridge-relay.md section 1; WP-200 section 1, rule 5;
//! LNS-FR-46): the ONE derivation of the path an engine binds for the `rocket` relay class.
//!
//! ```text
//! LANES_HARNESS_SOCKET = <lane root>/state/h/<h16>.sock
//! h16 = first 16 lowercase hexadecimal digits of SHA-256(lane id UTF-8 bytes)
//! ```
//!
//! Two callers use it and keep no copy (integration's ruling of 21 November 2026):
//! lanes-runtime's `relay_rocket::socket` (the relay reaches the socket) and apps/hv's
//! `helper::agent::spawn_serve_in` (a personal install's session start hands the engine its
//! path, with the lane root `$HYPER_HOME/run/relay` and the native session id as the lane id,
//! the coordinator's decision of 21 November 2026). A pure path rule like
//! `upload::place_dir`: it does no I/O, and it decides nothing about pairing; whether the
//! engine binds the socket is the engine's bind's to decide.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The lane root's state directory.
pub const STATE_DIR: &str = "state";
/// The directory of lane-derived sockets under [`STATE_DIR`].
pub const HARNESS_DIR: &str = "h";
/// The hexadecimal digits of SHA-256 a socket name keeps.
pub const H16_LEN: usize = 16;
/// The socket name's suffix.
pub const SOCKET_SUFFIX: &str = ".sock";
/// The longest path a Linux socket address takes: `sun_path` is 108 bytes with its NUL.
pub const SOCKET_PATH_MAX_BYTES: usize = 107;
/// What the rule adds to the lane root: `/state/h/`, the digits and `.sock`.
pub const SUFFIX_BYTES: usize =
    1 + STATE_DIR.len() + 1 + HARNESS_DIR.len() + 1 + H16_LEN + SOCKET_SUFFIX.len();
/// The longest lane root whose sockets fit a socket address, for every lane id.
pub const LANE_ROOT_MAX_BYTES: usize = SOCKET_PATH_MAX_BYTES - SUFFIX_BYTES;
/// The longest lane id (the lane grammar's bound).
pub const LANE_ID_MAX_BYTES: usize = 128;

/// Why no relay socket path was derived. It names the rule, never the root or the id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelaySocketError {
    /// The lane id is not of the lane grammar: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.
    #[error("relay socket: the lane id is not of the lane grammar")]
    LaneId,
    /// The lane root is not an absolute path free of `.`, `..` and empty segments.
    #[error("relay socket: the lane root is not an absolute canonical path")]
    RootNotCanonical,
    /// The socket path would not fit a socket address: its length in bytes.
    #[error("relay socket: the path is {bytes} bytes, over the socket address bound of 107")]
    PathTooLong {
        /// The path's length.
        bytes: usize,
    },
}

/// Whether `text` is of the lane grammar: `[A-Za-z0-9_]` first, then `[A-Za-z0-9_.-]`, 1 to
/// [`LANE_ID_MAX_BYTES`] bytes (lanes-core's `ident::grammar`, pinned against it in
/// lanes-runtime's tests).
pub fn is_lane_id(text: &str) -> bool {
    let first = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let rest = |byte: u8| first(byte) || byte == b'.' || byte == b'-';
    match text.as_bytes().split_first() {
        Some((&head, tail)) => {
            text.len() <= LANE_ID_MAX_BYTES && first(head) && tail.iter().all(|&byte| rest(byte))
        }
        None => false,
    }
}

/// The first [`H16_LEN`] lowercase hexadecimal digits of SHA-256 over `lane_id`'s UTF-8
/// bytes, with no added newline.
pub fn h16(lane_id: &str) -> String {
    Sha256::digest(lane_id.as_bytes())
        .iter()
        .take(H16_LEN / 2)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The socket's name in [`HARNESS_DIR`]: `<h16>.sock`.
pub fn socket_name(lane_id: &str) -> String {
    format!("{}{SOCKET_SUFFIX}", h16(lane_id))
}

/// Whether `root` is absolute with no `.`, `..` or empty segment (one trailing `/` is
/// allowed). The raw bytes are read: `Path::components` drops a `.` segment and folds `//`.
fn canonical_root(root: &Path) -> bool {
    // `as_encoded_bytes` is the path's bytes on every target (on unix exactly `as_bytes`), so
    // hv-contracts builds for wasm32 too (lanes-web's browser layout links it).
    let raw = root.as_os_str().as_encoded_bytes();
    let inner = raw.strip_suffix(b"/").unwrap_or(raw);
    root.is_absolute()
        && inner
            .split(|byte| *byte == b'/')
            .skip(1)
            .all(|segment| !segment.is_empty() && segment != b"." && segment != b"..")
}

/// The path L-19 names for `lane_id` under `lane_root`: `LANES_HARNESS_SOCKET`.
///
/// # Errors
///
/// [`RelaySocketError::LaneId`] for an id outside the lane grammar,
/// [`RelaySocketError::RootNotCanonical`] for a root that is relative or holds a `.`, `..` or
/// empty segment, [`RelaySocketError::PathTooLong`] for a path over
/// [`SOCKET_PATH_MAX_BYTES`].
pub fn harness_socket_path(lane_root: &Path, lane_id: &str) -> Result<PathBuf, RelaySocketError> {
    if !is_lane_id(lane_id) {
        return Err(RelaySocketError::LaneId);
    }
    if !canonical_root(lane_root) {
        return Err(RelaySocketError::RootNotCanonical);
    }
    let path = lane_root
        .join(STATE_DIR)
        .join(HARNESS_DIR)
        .join(socket_name(lane_id));
    let bytes = path.as_os_str().len();
    if bytes > SOCKET_PATH_MAX_BYTES {
        return Err(RelaySocketError::PathTooLong { bytes });
    }
    Ok(path)
}
