//! Loopback replay server for one daemon-owned Anthropic Messages recording.
//!
//! A recording holds one or more responses, each from a `message_start`
//! event through its `message_stop` event (and a directly following
//! `data: [DONE]` block). Each request to `/v1/messages` receives the next
//! response in file order; after the last one the server answers
//! `recording_exhausted`.
//!
//! The production module only serves a validated recording. The test support
//! mock keeps its scripted failure modes in `tests/support/mock_upstream`.

use std::io::Read as _;
use std::path::Path;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::Response;
use tokio::net::TcpListener;

/// Maximum accepted recording size in bytes (HV-TRR-02 registry row).
pub const MAX_RECORDING_BYTES: usize = 1_048_576;
/// Maximum persisted account-record size in bytes (HV-TRR-02 registry row).
pub const MAX_ACCOUNT_RECORD_BYTES: usize = 4_096;

/// The result of opening and reading one bounded local file.
#[derive(Debug)]
pub enum BoundedReadError {
    /// The opened descriptor does not identify a regular file.
    NotRegular,
    /// The descriptor yielded one byte beyond the allowed bound.
    OverBound { bytes_read: usize },
    /// The file could not be opened, inspected, or read.
    Io(std::io::Error),
}

/// Open `path` once, use that descriptor's metadata to require a regular file,
/// and read at most `maximum_bytes + 1` bytes from that descriptor.
///
/// Nothing looks at the path a second time: no size is taken from the path
/// before the open and the file is not opened again, so a file that grows
/// after the open is refused like one that was too large before it. No more
/// than the bound plus one byte is read or held, whatever the file's size.
/// The open does not wait: a FIFO that has no writer is opened at once and
/// then refused as not regular.
pub fn read_bounded_file(path: &Path, maximum_bytes: usize) -> Result<Vec<u8>, BoundedReadError> {
    let file = open_without_waiting(path).map_err(BoundedReadError::Io)?;
    read_open_bounded_file(file, maximum_bytes)
}

/// The one open of [`read_bounded_file`]. `O_NONBLOCK` makes the open of a
/// FIFO return without a writer, and changes nothing for a regular file;
/// `O_NOCTTY` keeps a terminal named here from becoming this program's
/// controlling terminal.
#[cfg(unix)]
fn open_without_waiting(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
}

#[cfg(not(unix))]
fn open_without_waiting(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

fn read_open_bounded_file(
    file: std::fs::File,
    maximum_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let metadata = file.metadata().map_err(BoundedReadError::Io)?;
    if !metadata.is_file() {
        return Err(BoundedReadError::NotRegular);
    }
    let read_limit = maximum_bytes
        .checked_add(1)
        .and_then(|bytes| u64::try_from(bytes).ok())
        .ok_or_else(|| {
            BoundedReadError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "bounded file read limit overflows",
            ))
        })?;
    let mut bytes = Vec::with_capacity(maximum_bytes.min(16 * 1024));
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::Io)?;
    if bytes.len() > maximum_bytes {
        return Err(BoundedReadError::OverBound {
            bytes_read: bytes.len(),
        });
    }
    Ok(bytes)
}
/// How much of a request's body the replay listener reads before it answers
/// anyway: twice the native route's request bound, which is more than any
/// request this daemon forwards.
const REQUEST_BODY_READ_MAX_BYTES: usize = 2 * crate::native_inference::REQUEST_MAX_BYTES;
/// How long the replay listener reads a request's body before it answers
/// anyway.
const REQUEST_BODY_READ_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);
/// The comment text that marks a line of a recording as the replay
/// listener's own. Any comment line whose text begins with it must be a
/// directive the listener knows, or the recording is invalid: a typing error
/// is never a silent "no directive".
const DIRECTIVE_WORD: &str = "hv-replay";
/// The one directive: hold this response's head for the stated
/// milliseconds. It is a whole line of a response's `message_start` block,
/// `: hv-replay head-delay-ms=<digits>`.
const HEAD_DELAY_DIRECTIVE: &str = ": hv-replay head-delay-ms=";
/// The longest a response's head may be held, in milliseconds.
pub const HEAD_DELAY_MAX_MS: u64 = 60_000;

/// Whether `presented` is the replay key `expected`, compared in constant
/// time: every byte of the expected key is looked at whatever was presented,
/// and the two lengths are folded into the same answer, so the time taken
/// does not tell a caller how much of a guess was right.
fn presents_the_key(presented: Option<&str>, expected: &str) -> bool {
    let Some(presented) = presented else {
        return false;
    };
    let (presented, expected) = (presented.as_bytes(), expected.as_bytes());
    let mut difference = presented.len() ^ expected.len();
    for (index, byte) in expected.iter().enumerate() {
        // Past the end of a shorter presentation the comparison goes on
        // against a zero byte; the lengths already differ.
        let other = presented.get(index).copied().unwrap_or(0);
        difference |= usize::from(other ^ byte);
    }
    difference == 0
}

/// A daemon-owned replay server for one validated Anthropic Messages SSE file.
pub struct RecordedUpstream {
    url: String,
    /// The per-start replay key (VIBE-3092 K10): the listener is a loopback
    /// TCP socket any local process can reach, so a request must carry this
    /// key as `x-api-key` or it is refused 401 and consumes no answer. The
    /// daemon binds the key as the recorded account's credential, so the
    /// forwarder sends it and nothing else does.
    key: String,
    served: Arc<AtomicUsize>,
    responses: usize,
    task: tokio::task::JoinHandle<()>,
    /// Cancelled when the listener stops, so a held head is not waited out.
    stopped: tokio_util::sync::CancellationToken,
}

impl RecordedUpstream {
    /// Bind a loopback listener and serve the supplied recording's responses
    /// once each, in file order. A recording that does not split into
    /// responses is refused as `InvalidData`.
    pub async fn start(bytes: Vec<u8>) -> Result<Self, std::io::Error> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await;
        Self::start_with_listener(bytes, listener).await
    }

    /// Start the replay server so that it keeps its place in the recording
    /// across a restart of the process. The place is the file `place`
    /// beside the recording ([`place_path`]): one line holding the
    /// recording's digest and the count of responses already claimed.
    ///
    /// `fresh` is a new connect of the recording: it starts at nothing
    /// claimed, writes nothing before it serves, and removes a place left at
    /// that path; the first claim writes the place. Otherwise the replay goes
    /// on from the place, so a restarted process answers the next response
    /// in file order. A well formed place written for other bytes reads as
    /// nothing claimed; a place past the recording's end, or one that is not
    /// exactly the writer's form, refuses the start as `InvalidData`
    /// (`recording_place_invalid`).
    pub async fn start_keeping_place(
        bytes: Vec<u8>,
        place: &Path,
        fresh: bool,
    ) -> Result<Self, std::io::Error> {
        let digest = recording_digest(&bytes);
        let place_for_read = place.to_path_buf();
        let digest_for_read = digest.clone();
        // The place is read, or written as nothing claimed, before the
        // listener is bound: a start that cannot keep its place serves
        // nothing.
        let start = tokio::task::spawn_blocking(move || {
            if fresh {
                // A fresh connect writes nothing before it serves: a place
                // left at this path goes, and the first claim writes one.
                match std::fs::remove_file(&place_for_read) {
                    Ok(()) => Ok(0),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
                    Err(error) => Err(error),
                }
            } else {
                read_place(&place_for_read, &digest_for_read)
            }
        })
        .await
        .map_err(std::io::Error::other)??;
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await;
        Self::start_inner(
            bytes,
            listener,
            Some(KeptPlace {
                path: place.to_path_buf(),
                digest,
                lock: tokio::sync::Mutex::new(()),
            }),
            start,
        )
        .await
    }

    /// Start the replay server on a caller-provided listener result. The
    /// split keeps binding as an explicit seam for custody tests without
    /// consuming real ports to inject a provider-unreachable start failure.
    pub async fn start_with_listener(
        bytes: Vec<u8>,
        listener: Result<TcpListener, std::io::Error>,
    ) -> Result<Self, std::io::Error> {
        Self::start_inner(bytes, listener, None, 0).await
    }

    /// The one start: `place` is kept on disk when given, and the replay
    /// begins after `claimed` responses.
    async fn start_inner(
        bytes: Vec<u8>,
        listener: Result<TcpListener, std::io::Error>,
        place: Option<KeptPlace>,
        claimed: usize,
    ) -> Result<Self, std::io::Error> {
        let responses: Vec<Vec<u8>> = split_responses(&bytes)
            .map_err(|reason| std::io::Error::new(std::io::ErrorKind::InvalidData, reason))?
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        let count = responses.len();
        // Each response's head delay, read before anything is bound: a
        // recording with a line the listener does not know starts nothing.
        let delays: Vec<Option<std::time::Duration>> = responses
            .iter()
            .map(|response| head_delay(response))
            .collect::<Result<_, _>>()
            .map_err(|reason| std::io::Error::new(std::io::ErrorKind::InvalidData, reason))?;
        if claimed > count {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "recording_place_invalid",
            ));
        }
        let listener = listener?;
        let addr = listener.local_addr()?;
        let url = format!("http://{addr}");
        let key = format!(
            "{}{}",
            crate::credential::REPLAY_KEY_PREFIX,
            uuid::Uuid::new_v4().simple()
        );
        let key_for_task = key.clone();
        let responses = Arc::new(responses);
        let delays = Arc::new(delays);
        let served = Arc::new(AtomicUsize::new(claimed));
        let served_for_task = Arc::clone(&served);
        let place = Arc::new(place);
        let stopped = tokio_util::sync::CancellationToken::new();
        let stopped_for_task = stopped.clone();
        let task = tokio::spawn(async move {
            let app = axum::Router::new().fallback(move |request: Request| {
                let responses = Arc::clone(&responses);
                let delays = Arc::clone(&delays);
                let served = Arc::clone(&served_for_task);
                let place = Arc::clone(&place);
                let stopped = stopped_for_task.clone();
                let key = key_for_task.clone();
                async move {
                    // The key first: an unkeyed request learns nothing and
                    // consumes nothing (VIBE-3092 K10). The native forwarder
                    // presents an API-key credential as `Authorization:
                    // Bearer`; a plain client may send `x-api-key`.
                    let headers = request.headers();
                    let bearer = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.strip_prefix("Bearer "));
                    let api_key = headers
                        .get("x-api-key")
                        .and_then(|value| value.to_str().ok());
                    // Both carriers are compared whole, and neither
                    // comparison's time says where a wrong key differs.
                    let keyed = presents_the_key(bearer, &key) | presents_the_key(api_key, &key);
                    if !keyed {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .header("content-type", "application/json")
                            .header("x-throttle-refusal", "recorded_key_required")
                            .body(Body::from(
                                br#"{"refusal":"recorded_key_required","detail":"the replay listener answers only the daemon that connected the recording"}"#
                                    .as_slice(),
                            ))
                            .expect("recorded 401");
                    }
                    if request.uri().path() != "/v1/messages" {
                        return Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Body::from(
                                br#"{"error":{"type":"not_found","message":"recorded route missing"}}"#
                                    .as_slice(),
                            ))
                            .expect("recorded 404");
                    }
                    // Read the request's body to its end before answering
                    // (VIBE-3350). A listener that answers with the body
                    // unread closes with a reset, and a reset throws away
                    // the part of a long answer that is not yet sent. A
                    // request whose body breaks off consumes no response.
                    if !request_body_read(request.into_body()).await {
                        return Response::builder()
                            .status(StatusCode::BAD_REQUEST)
                            .body(Body::from(
                                br#"{"error":{"type":"invalid_request_error","message":"recorded request incomplete"}}"#
                                    .as_slice(),
                            ))
                            .expect("recorded 400");
                    }
                    // Claim the next response; a claim past the end stays
                    // past the end, so exhaustion is permanent. A kept place
                    // is written, under one lock so its count only grows,
                    // before the response is sent: a restart never serves a
                    // claimed response again. A place that cannot be
                    // written answers 503, and its response stays claimed.
                    let place_lock = match (*place).as_ref() {
                        Some(kept) => Some(kept.lock.lock().await),
                        None => None,
                    };
                    let claimed = served
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |next| {
                            (next < responses.len()).then_some(next + 1)
                        })
                        .ok();
                    if let (Some(index), Some(kept)) = (claimed, (*place).as_ref()) {
                        let path = kept.path.clone();
                        let digest = kept.digest.clone();
                        let written = tokio::task::spawn_blocking(move || {
                            write_place(&path, &digest, index + 1)
                        })
                        .await;
                        if !matches!(written, Ok(Ok(()))) {
                            return Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .header("content-type", "application/json")
                                .header("x-throttle-refusal", "recorded_place_unwritten")
                                .body(Body::from(
                                    br#"{"refusal":"recorded_place_unwritten","detail":"the replay could not keep its place in the recording"}"#
                                        .as_slice(),
                                ))
                                .expect("recorded place response");
                        }
                    }
                    drop(place_lock);
                    let Some(index) = claimed else {
                        return Response::builder()
                            .status(StatusCode::CONFLICT)
                            .header("content-type", "application/json")
                            .header("x-throttle-refusal", "recording_exhausted")
                            .body(Body::from(
                                br#"{"refusal":"recording_exhausted","detail":"the recording has no response left"}"#
                                    .as_slice(),
                            ))
                            .expect("recorded exhausted response");
                    };
                    // The response is claimed; its head may be held on
                    // request. The wait is this request's alone (the claim
                    // above is one atomic step and nothing is held across
                    // the wait), and it ends at once when the listener
                    // stops: the response stays consumed and is not sent.
                    if let Some(delay) = delays[index] {
                        tokio::select! {
                            () = tokio::time::sleep(delay) => {}
                            () = stopped.cancelled() => {
                                return Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .header("content-type", "application/json")
                                    .header("x-throttle-refusal", "recorded_listener_stopped")
                                    .body(Body::from(
                                        br#"{"refusal":"recorded_listener_stopped","detail":"the replay listener stopped while this response was held"}"#
                                            .as_slice(),
                                    ))
                                    .expect("recorded stopped response");
                            }
                        }
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(responses[index].clone()))
                        .expect("recorded response")
                }
            });
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            url,
            key,
            served,
            responses: count,
            task,
            stopped,
        })
    }

    /// The per-start replay key a request must present as `x-api-key`.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The loopback URL to use as an account's `upstream_url`.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// Whether every recorded response has already been served.
    pub fn consumed(&self) -> bool {
        self.served.load(Ordering::Acquire) >= self.responses
    }

    /// How many responses the recording holds.
    pub fn responses(&self) -> usize {
        self.responses
    }
}

impl Drop for RecordedUpstream {
    fn drop(&mut self) {
        // The held heads first: their requests run on tasks of the server's
        // own, which the abort of the accepting task does not reach.
        self.stopped.cancel();
        self.task.abort();
    }
}

/// The head delay one response asks for.
///
/// A response's first block is its `message_start` block, with any comment
/// lines that stand before `event: message_start` without a blank line (a
/// recording's own head comments, for the first response). A line of that
/// block that is exactly `: hv-replay head-delay-ms=<digits>`, with a value
/// from 1 to [`HEAD_DELAY_MAX_MS`], is the directive; a response carries at
/// most one. Any other comment line whose text begins `hv-replay`, in any
/// block, and a directive outside the first block, make the recording
/// invalid.
fn head_delay(response: &[u8]) -> Result<Option<std::time::Duration>, &'static str> {
    let text = std::str::from_utf8(response).map_err(|_| "recording_invalid")?;
    let first_block_end = sse_blocks(text).first().map_or(0, |(_, end, _)| *end);
    let mut delay = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset += line.len();
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        let Some(comment) = line.strip_prefix(':') else {
            continue;
        };
        if !comment.trim_start().starts_with(DIRECTIVE_WORD) {
            continue;
        }
        // The line is the listener's: it is the one known form, once, in
        // the first block, or the recording is invalid.
        let value = line
            .strip_prefix(HEAD_DELAY_DIRECTIVE)
            .ok_or("recording_invalid")?;
        if start >= first_block_end || delay.is_some() {
            return Err("recording_invalid");
        }
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("recording_invalid");
        }
        let millis = value
            .parse::<u64>()
            .ok()
            .filter(|millis| (1..=HEAD_DELAY_MAX_MS).contains(millis))
            .ok_or("recording_invalid")?;
        delay = Some(std::time::Duration::from_millis(millis));
    }
    Ok(delay)
}

/// Read a request's body to its end and keep none of it. `true` when the
/// body ended, or when the bound or the time ran out (the listener then
/// answers as it did before); `false` when the body broke off.
async fn request_body_read(body: Body) -> bool {
    use futures_util::StreamExt as _;
    let mut chunks = body.into_data_stream();
    let read = async {
        let mut total = 0_usize;
        while let Some(chunk) = chunks.next().await {
            let Ok(chunk) = chunk else {
                return false;
            };
            total = total.saturating_add(chunk.len());
            if total > REQUEST_BODY_READ_MAX_BYTES {
                break;
            }
        }
        true
    };
    tokio::time::timeout(REQUEST_BODY_READ_WITHIN, read)
        .await
        .unwrap_or(true)
}

/// The folder of replay places, beside the recordings folder: a place is
/// never a file among the recordings, which their readers list.
pub const PLACES_FOLDER: &str = "recording-places";

/// The place a recording's replay keeps across a restart:
/// `<recordings folder>/../recording-places/<recording file>.served`.
pub fn place_path(recording: &Path) -> std::path::PathBuf {
    let folder = recording.parent().unwrap_or_else(|| Path::new("."));
    let root = folder.parent().unwrap_or(folder);
    let mut name = recording
        .file_name()
        .map(std::ffi::OsStr::to_owned)
        .unwrap_or_default();
    name.push(".served");
    root.join(PLACES_FOLDER).join(name)
}

/// A place kept on disk, with the lock its writes take.
struct KeptPlace {
    path: std::path::PathBuf,
    digest: String,
    lock: tokio::sync::Mutex<()>,
}

/// The largest place file read: a digest, a space, a count and a newline.
const MAX_PLACE_BYTES: usize = 128;

/// The recording's digest, which names the bytes a place belongs to.
fn recording_digest(bytes: &[u8]) -> String {
    hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes))
}

/// The count a place holds for these bytes: none for an absent place or a
/// well formed place kept for other bytes; `InvalidData` for a place that is
/// not exactly the writer's form, "<sha256 as 64 lowercase hex> <count in
/// decimal, no sign, no leading zero>\n". The form is checked before the
/// digests are compared (VIBE-3866): a damaged digest never reads as other
/// bytes, which would start the replay at nothing claimed and answer a
/// response already served again.
fn read_place(path: &Path, digest: &str) -> std::io::Result<usize> {
    let invalid =
        || std::io::Error::new(std::io::ErrorKind::InvalidData, "recording_place_invalid");
    let text = match read_bounded_file(path, MAX_PLACE_BYTES) {
        Ok(bytes) => String::from_utf8(bytes).map_err(|_| invalid())?,
        Err(BoundedReadError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(0)
        }
        Err(BoundedReadError::Io(error)) => return Err(error),
        Err(BoundedReadError::NotRegular | BoundedReadError::OverBound { .. }) => {
            return Err(invalid())
        }
    };
    let line = text.strip_suffix('\n').ok_or_else(invalid)?;
    let (kept_digest, kept_count) = line.split_once(' ').ok_or_else(invalid)?;
    let digest_holds = kept_digest.len() == 64
        && kept_digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    let count = kept_count
        .parse::<usize>()
        .ok()
        .filter(|parsed| parsed.to_string() == kept_count)
        .ok_or_else(invalid)?;
    if !digest_holds {
        return Err(invalid());
    }
    if kept_digest != digest {
        return Ok(0);
    }
    Ok(count)
}

/// Write a place durably: a temporary file beside it, synced, then renamed
/// over it. The place is the daemon's own: its folder is made 0700 and the
/// file 0600 (a leftover temporary is removed first, so the mode is the
/// one this open creates).
fn write_place(path: &Path, digest: &str, count: usize) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = std::path::PathBuf::from(temporary);
    if let Some(folder) = path.parent() {
        private_folder(folder)?;
    }
    match std::fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = private_file(&temporary)?;
    file.write_all(format!("{digest} {count}\n").as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, path)
}

/// Make `folder` and any missing parent, each created 0700.
#[cfg(unix)]
fn private_folder(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
}

#[cfg(not(unix))]
fn private_folder(folder: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(folder)
}

/// Create `path` new for writing, 0600.
#[cfg(unix)]
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Extract the model named by the first Anthropic `message_start` event.
pub fn recording_model(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    for block in text.split("\n\n") {
        for line in block.lines() {
            let Some(data) = line.strip_prefix("data: ").map(str::trim) else {
                continue;
            };
            let value: serde_json::Value = serde_json::from_str(data).ok()?;
            if value.get("type").and_then(serde_json::Value::as_str) == Some("message_start") {
                return value
                    .get("message")
                    .and_then(|message| message.get("model"))
                    .and_then(serde_json::Value::as_str)
                    .filter(|model| !model.is_empty())
                    .map(str::to_owned);
            }
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Start,
    Stop,
    Done,
    Other,
}

/// The non-empty SSE blocks of `text` as `(start, end, kind)`, where `end`
/// includes the blank-line separator that follows the block.
fn sse_blocks(text: &str) -> Vec<(usize, usize, BlockKind)> {
    let mut blocks = Vec::new();
    let mut pos = 0;
    while pos < text.len() {
        let end = text[pos..]
            .find("\n\n")
            .map_or(text.len(), |offset| pos + offset + 2);
        let body = text[pos..end].trim();
        if !body.is_empty() {
            let mut event = None;
            let mut data = None;
            for line in body.lines() {
                if let Some(value) = line.strip_prefix("event: ") {
                    event = Some(value.trim());
                } else if let Some(value) = line.strip_prefix("data: ") {
                    data = Some(value.trim());
                }
            }
            let kind = match (event, data) {
                (_, Some("[DONE]")) => BlockKind::Done,
                (Some("message_start"), _) => BlockKind::Start,
                (Some("message_stop"), _) => BlockKind::Stop,
                _ => BlockKind::Other,
            };
            blocks.push((pos, end, kind));
        }
        pos = end;
    }
    blocks
}

/// Split a recording into the responses the replay server serves in order.
///
/// Each response runs from a `message_start` block through its
/// `message_stop` block, plus any `data: [DONE]` blocks directly after it.
/// The returned slices are contiguous ranges of `bytes` that cover it from
/// the first byte to the last, so a one-response recording is served byte
/// for byte. A recording with no response, a response without its
/// `message_stop`, or a `message_start` inside an open response is refused.
pub fn split_responses(bytes: &[u8]) -> Result<Vec<&[u8]>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "recording_invalid")?;
    let blocks = sse_blocks(text);
    let mut responses = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < blocks.len() {
        if blocks[index].2 != BlockKind::Start {
            return Err("recording_invalid");
        }
        let mut stop = index + 1;
        while stop < blocks.len() && blocks[stop].2 != BlockKind::Stop {
            if blocks[stop].2 == BlockKind::Start {
                return Err("recording_invalid");
            }
            stop += 1;
        }
        if stop == blocks.len() {
            return Err("recording_invalid");
        }
        let mut next = stop + 1;
        while next < blocks.len() && blocks[next].2 == BlockKind::Done {
            next += 1;
        }
        let end = if next == blocks.len() {
            bytes.len()
        } else {
            blocks[next].0
        };
        responses.push(&bytes[start..end]);
        start = end;
        index = next;
    }
    if responses.is_empty() {
        return Err("recording_invalid");
    }
    Ok(responses)
}

/// Validate the canonical Anthropic Messages SSE golden shape: one or more
/// responses (see [`split_responses`]), a `data: [DONE]` block, and the
/// recorded model on the first `message_start`.
pub fn validate_anthropic_sse(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_RECORDING_BYTES {
        return Err("recording_invalid");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "recording_invalid")?;
    let mut events = Vec::new();
    let mut saw_done = false;
    for block in text.split("\n\n") {
        let block = block.trim();
        if block.is_empty() {
            continue;
        }
        let mut event = None;
        let mut data = None;
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("event: ") {
                event = Some(value.trim());
            } else if let Some(value) = line.strip_prefix("data: ") {
                data = Some(value.trim());
            }
        }
        let Some(data) = data else {
            return Err("recording_invalid");
        };
        if data == "[DONE]" {
            saw_done = true;
            continue;
        }
        let Some(event) = event else {
            return Err("recording_invalid");
        };
        let value: serde_json::Value =
            serde_json::from_str(data).map_err(|_| "recording_invalid")?;
        if value.get("type").and_then(serde_json::Value::as_str) != Some(event) {
            return Err("recording_invalid");
        }
        events.push(event);
    }
    if saw_done
        && events.first() == Some(&"message_start")
        && events.last() == Some(&"message_stop")
        && recording_model(bytes).is_some()
        && split_responses(bytes).is_ok_and(|responses| {
            responses
                .iter()
                .all(|response| head_delay(response).is_ok())
        })
    {
        Ok(())
    } else {
        Err("recording_invalid")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn bounded_file_reader_accepts_exact_limit_and_old_small_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recording.sse");
        let exact = vec![b'x'; MAX_RECORDING_BYTES];
        std::fs::write(&path, &exact).unwrap();
        assert_eq!(
            read_bounded_file(&path, MAX_RECORDING_BYTES).unwrap(),
            exact,
            "OBSERVED a changed exact-bound read; EXPECTED all bytes up to the bound"
        );

        let old = b"old valid recording".to_vec();
        std::fs::write(&path, &old).unwrap();
        assert_eq!(
            read_bounded_file(&path, MAX_RECORDING_BYTES).unwrap(),
            old,
            "OBSERVED an old small file was not read; EXPECTED its bytes"
        );
    }

    #[test]
    fn bounded_file_reader_consumes_only_bound_plus_one_for_an_over_bound_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recording.sse");
        // Far over the bound: a reader that takes the whole file reports more
        // than the bound plus one, and only a bounded one reports exactly that.
        std::fs::write(&path, vec![b'x'; MAX_RECORDING_BYTES + 65_536]).unwrap();
        let error = read_bounded_file(&path, MAX_RECORDING_BYTES).unwrap_err();
        assert!(
            matches!(
                error,
                BoundedReadError::OverBound { bytes_read }
                    if bytes_read == MAX_RECORDING_BYTES + 1
            ),
            "OBSERVED {error:?}; EXPECTED over-bound after consuming exactly bound plus one bytes"
        );
    }

    #[test]
    fn bounded_file_reader_refuses_growth_after_open() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recording.sse");
        std::fs::write(&path, vec![b'x'; MAX_RECORDING_BYTES]).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&[b'x'; 65_536])
            .unwrap();
        let error = read_open_bounded_file(file, MAX_RECORDING_BYTES).unwrap_err();
        assert!(
            matches!(
                error,
                BoundedReadError::OverBound { bytes_read }
                    if bytes_read == MAX_RECORDING_BYTES + 1
            ),
            "OBSERVED {error:?}; EXPECTED growth after open to refuse at bound plus one"
        );
    }

    #[cfg(unix)]
    #[test]
    #[allow(unsafe_code)]
    fn bounded_file_reader_refuses_a_fifo_without_waiting_for_a_writer() {
        use std::os::unix::ffi::OsStrExt as _;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recording.sse");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0, "mkfifo");

        let (answered, answer) = std::sync::mpsc::channel();
        let read_path = path.clone();
        let reader = std::thread::spawn(move || {
            let _ = answered.send(read_bounded_file(&read_path, MAX_RECORDING_BYTES));
        });
        let outcome = answer.recv_timeout(std::time::Duration::from_secs(10));
        if outcome.is_err() {
            // The reader waits in its open for a writer. Give it one, so that
            // its thread ends and this test fails by its own message.
            let _ = std::fs::OpenOptions::new().write(true).open(&path);
        }
        reader.join().unwrap();
        let outcome = outcome.expect(
            "OBSERVED no answer within 10 s for a FIFO that has no writer; EXPECTED a refusal at once",
        );
        assert!(
            matches!(outcome, Err(BoundedReadError::NotRegular)),
            "OBSERVED {:?}; EXPECTED not-regular, read from the open descriptor",
            outcome.as_ref().map(Vec::len)
        );
    }

    #[tokio::test]
    async fn replay_consumes_one_response_and_marks_exhaustion() {
        let bytes = include_bytes!("../tests/golden/in_anthropic_stream.sse").to_vec();
        let server = RecordedUpstream::start(bytes.clone()).await.unwrap();
        let client = reqwest::Client::new();
        let first = client
            .post(format!("{}/v1/messages", server.url()))
            .header("x-api-key", server.key())
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), reqwest::StatusCode::OK);
        assert_eq!(first.bytes().await.unwrap().as_ref(), bytes.as_slice());
        let second = client
            .post(format!("{}/v1/messages", server.url()))
            .header("x-api-key", server.key())
            .send()
            .await
            .unwrap();
        assert_eq!(second.status(), reqwest::StatusCode::CONFLICT);
        assert_eq!(
            second.headers().get("x-throttle-refusal").unwrap(),
            "recording_exhausted"
        );
        assert!(server.consumed());
    }

    /// A recording with one long response: the golden's first text delta
    /// repeated until the recording has at least `bytes` bytes.
    fn long_recording(bytes: usize) -> Vec<u8> {
        let golden =
            std::str::from_utf8(include_bytes!("../tests/golden/in_anthropic_stream.sse")).unwrap();
        let delta = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello\"}}\n\n";
        let after = golden.find(delta).expect("the golden's first text delta") + delta.len();
        let mut text = String::with_capacity(bytes + golden.len() + delta.len());
        text.push_str(&golden[..after]);
        while text.len() + golden.len() - after < bytes {
            text.push_str(delta);
        }
        text.push_str(&golden[after..]);
        text.into_bytes()
    }

    /// One keyed request over a plain connection: the request body is sent
    /// while nothing of the answer is read yet, and the answer is read only
    /// after `read_after`. Returns the answer's body bytes and how the read
    /// ended.
    async fn slow_reader_request(
        server: &RecordedUpstream,
        request_body: usize,
        read_after: std::time::Duration,
    ) -> (Vec<u8>, String) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let address = server.url().trim_start_matches("http://").to_owned();
        let stream = tokio::net::TcpStream::connect(&address).await.unwrap();
        let (mut read_half, mut write_half) = stream.into_split();
        let head = format!(
            "POST /v1/messages HTTP/1.1\r\nhost: {address}\r\nx-api-key: {}\r\ncontent-type: application/json\r\ncontent-length: {request_body}\r\nconnection: close\r\n\r\n",
            server.key()
        );
        let writer = tokio::spawn(async move {
            // A listener that closes early ends this write with an error;
            // the test reads the answer either way.
            let _ = write_half.write_all(head.as_bytes()).await;
            let _ = write_half.write_all(&vec![b'x'; request_body]).await;
            let _ = write_half.flush().await;
            write_half
        });
        tokio::time::sleep(read_after).await;
        let mut answer = Vec::new();
        let mut buffer = vec![0_u8; 64 * 1024];
        let ended = loop {
            match read_half.read(&mut buffer).await {
                Ok(0) => break "end of stream".to_owned(),
                Ok(read) => answer.extend_from_slice(&buffer[..read]),
                Err(error) => break format!("{:?}", error.kind()),
            }
        };
        let _ = writer.await;
        let body_at = answer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map_or(answer.len(), |at| at + 4);
        (answer[body_at..].to_vec(), ended)
    }

    // VIBE-3350 (perf-lab, 16 November): a recorded response of 218 KB was
    // cut at 96 KiB in two of three deliveries, while smaller ones arrived.
    // The listener answered as soon as it had the request's head. With the
    // request's body still unread in its socket, its close became a reset,
    // and a reset throws away the part of the answer not yet sent.
    #[tokio::test]
    async fn a_long_response_arrives_whole_when_the_request_carries_a_large_body() {
        let recording = long_recording(256 * 1024);
        for round in 0..3 {
            let server = RecordedUpstream::start(recording.clone()).await.unwrap();
            let (body, ended) = tokio::time::timeout(
                std::time::Duration::from_secs(60),
                slow_reader_request(&server, 512 * 1024, std::time::Duration::from_millis(300)),
            )
            .await
            .expect("the request ends within 60 seconds");
            assert!(
                body == recording,
                "OBSERVED {} of {} bytes of the recorded response in round {round} (the read ended with {ended}); EXPECTED the whole response",
                body.len(),
                recording.len()
            );
        }
    }

    // The control beside it: the same long response with a request body of
    // two bytes arrives whole, so the response's size alone cuts nothing.
    #[tokio::test]
    async fn a_long_response_arrives_whole_for_a_small_request() {
        let recording = long_recording(256 * 1024);
        let server = RecordedUpstream::start(recording.clone()).await.unwrap();
        let (body, ended) = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            slow_reader_request(&server, 2, std::time::Duration::from_millis(300)),
        )
        .await
        .expect("the request ends within 60 seconds");
        assert!(
            body == recording,
            "OBSERVED {} of {} bytes of the recorded response (the read ended with {ended}); EXPECTED the whole response",
            body.len(),
            recording.len()
        );
    }

    /// The daemon's own forwarder presents the credential as a bearer token
    /// (prepare_native strips `x-api-key`): the bearer form is the key.
    #[tokio::test]
    async fn the_bearer_form_of_the_replay_key_is_accepted() {
        let bytes = include_bytes!("../tests/golden/in_anthropic_stream.sse").to_vec();
        let server = RecordedUpstream::start(bytes.clone()).await.unwrap();
        let client = reqwest::Client::new();
        let served = client
            .post(format!("{}/v1/messages", server.url()))
            .bearer_auth(server.key())
            .send()
            .await
            .unwrap();
        assert_eq!(
            served.status(),
            reqwest::StatusCode::OK,
            "OBSERVED {} for the bearer form of the replay key; EXPECTED the recorded answer (the forwarder's form)",
            served.status()
        );
        assert_eq!(served.bytes().await.unwrap().as_ref(), bytes.as_slice());
    }

    /// VIBE-3092 K10: the replay listener is a loopback TCP socket any local
    /// process can reach; a request that does not carry the daemon's replay
    /// key must be refused and must consume no recorded answer.
    /// The replay key is compared without an early exit, on both carriers a
    /// request may present it on. A comparison's timing cannot be seen by a
    /// behaviour test, so this one reads the listener's own source: the check
    /// calls the one helper for the bearer and for `x-api-key`, and no plain
    /// comparison of the key stands in the production code.
    #[test]
    fn the_key_check_compares_in_constant_time_on_both_carriers() {
        let source = include_str!("recorded_upstream.rs");
        let production = source
            .split("\nmod tests {")
            .next()
            .expect("the production part");
        let plain = ["Some(key.as_str())", "== key", "!= key"]
            .into_iter()
            .filter(|shape| production.contains(shape))
            .collect::<Vec<_>>();
        assert!(
            production.contains("presents_the_key(bearer,")
                && production.contains("presents_the_key(api_key,")
                && plain.is_empty(),
            "OBSERVED the helper called for the bearer: {}, for x-api-key: {}, plain \
             comparisons of the key in the production code: {plain:?}; EXPECTED both carriers \
             through the helper and no plain comparison",
            production.contains("presents_the_key(bearer,"),
            production.contains("presents_the_key(api_key,")
        );
    }

    /// The helper's answers: the key itself and nothing else. A longer and a
    /// shorter presentation, one that differs in one byte, the empty string
    /// and no header at all are each refused.
    #[test]
    fn only_the_whole_replay_key_presents_the_key() {
        let expected = "replay-0123456789abcdef";
        assert!(presents_the_key(Some(expected), expected), "the key itself");
        for (what, presented) in [
            ("one byte off at the end", Some("replay-0123456789abcdee")),
            ("one byte off at the start", Some("Replay-0123456789abcdef")),
            ("a prefix of the key", Some("replay-0123456789abcde")),
            (
                "the key and one more byte",
                Some("replay-0123456789abcdef0"),
            ),
            ("the empty string", Some("")),
            ("no header", None),
        ] {
            assert!(
                !presents_the_key(presented, expected),
                "OBSERVED the key accepted for {what}; EXPECTED a refusal"
            );
        }
        // An empty expected key is never made; it is matched by the empty
        // presentation alone.
        assert!(presents_the_key(Some(""), ""));
        assert!(!presents_the_key(Some("x"), ""));
    }

    #[tokio::test]
    async fn a_request_without_the_replay_key_is_refused_and_consumes_nothing() {
        let bytes = include_bytes!("../tests/golden/in_anthropic_stream.sse").to_vec();
        let server = RecordedUpstream::start(bytes).await.unwrap();
        let client = reqwest::Client::new();
        let unkeyed = client
            .post(format!("{}/v1/messages", server.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(
            unkeyed.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "OBSERVED status {} for a request without the replay key; EXPECTED 401, the recording is the daemon's",
            unkeyed.status()
        );
        assert!(
            !server.consumed() && server.responses() > 0,
            "OBSERVED the unkeyed request consumed a recorded answer; EXPECTED none consumed"
        );
    }

    // req: THR-FR-137 (S6: a two-turn recording replays one turn per request)
    #[tokio::test]
    async fn replay_serves_each_recorded_response_in_order_then_exhausts() {
        let golden = include_bytes!("../tests/golden/in_anthropic_stream.sse");
        // The golden ends its last block with one newline; SSE separates
        // blocks with a blank line, so the first copy carries the separator.
        let first: Vec<u8> = if golden.ends_with(b"\n\n") {
            golden.to_vec()
        } else if golden.ends_with(b"\n") {
            [golden.as_slice(), b"\n"].concat()
        } else {
            [golden.as_slice(), b"\n\n"].concat()
        };
        let two = [first.as_slice(), golden.as_slice()].concat();
        let expected = [first.as_slice(), golden.as_slice()];
        let server = RecordedUpstream::start(two).await.unwrap();
        assert_eq!(
            server.responses(),
            2,
            "OBSERVED {} responses; EXPECTED the two recorded turns",
            server.responses()
        );
        let client = reqwest::Client::new();
        for turn in 1..=2 {
            let response = client
                .post(format!("{}/v1/messages", server.url()))
                .header("x-api-key", server.key())
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                reqwest::StatusCode::OK,
                "OBSERVED status for turn {turn}; EXPECTED 200"
            );
            assert_eq!(
                response.bytes().await.unwrap().as_ref(),
                expected[turn - 1],
                "OBSERVED turn {turn} bytes; EXPECTED exactly one recorded response"
            );
            assert_eq!(
                server.consumed(),
                turn == 2,
                "OBSERVED consumed after turn {turn}; EXPECTED true only after the last"
            );
        }
        let third = client
            .post(format!("{}/v1/messages", server.url()))
            .header("x-api-key", server.key())
            .send()
            .await
            .unwrap();
        assert_eq!(third.status(), reqwest::StatusCode::CONFLICT);
        assert_eq!(
            third.headers().get("x-throttle-refusal").unwrap(),
            "recording_exhausted"
        );
    }

    #[test]
    fn split_keeps_one_response_byte_for_byte_and_refuses_broken_shapes() {
        let golden = include_bytes!("../tests/golden/in_anthropic_stream.sse");
        assert_eq!(split_responses(golden), Ok(vec![golden.as_slice()]));
        let text = std::str::from_utf8(golden).unwrap();
        let open = text.replace(
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            "",
        );
        assert_ne!(open, text, "the plant removes the message_stop block");
        assert_eq!(split_responses(open.as_bytes()), Err("recording_invalid"));
        let nested = text.replacen(
            "event: ping\ndata: {\"type\":\"ping\"}",
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}",
            1,
        );
        assert_ne!(
            nested, text,
            "the plant opens a second message inside the first"
        );
        assert_eq!(split_responses(nested.as_bytes()), Err("recording_invalid"));
        assert_eq!(
            split_responses(b"data: [DONE]\n\n"),
            Err("recording_invalid")
        );
        assert_eq!(split_responses(b""), Err("recording_invalid"));
    }

    #[test]
    fn validation_requires_the_recorded_model() {
        // The imported golden is model-less (it stays byte-equal to its
        // source); the with-model form adds the model to its message_start,
        // as apps/hv-inferenced/tests/fixtures/recorded/with_model.sse does.
        let golden =
            std::str::from_utf8(include_bytes!("../tests/golden/in_anthropic_stream.sse")).unwrap();
        let with_model = golden.replacen(
            "\"role\":\"assistant\"}",
            "\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\"}",
            1,
        );
        assert_ne!(with_model, golden, "the plant names the model");
        assert_eq!(validate_anthropic_sse(with_model.as_bytes()), Ok(()));
        assert_eq!(
            recording_model(with_model.as_bytes()).as_deref(),
            Some("claude-sonnet-4-6")
        );
        let without_model = with_model.replacen(",\"model\":\"claude-sonnet-4-6\"", "", 1);
        assert_eq!(
            without_model, golden,
            "removing the model restores the golden"
        );
        assert_eq!(
            validate_anthropic_sse(without_model.as_bytes()),
            Err("recording_invalid")
        );
    }

    /// The golden with a model on its `message_start`, as one response that
    /// ends in a block separator: what the validator accepts.
    fn with_model() -> String {
        let golden =
            std::str::from_utf8(include_bytes!("../tests/golden/in_anthropic_stream.sse")).unwrap();
        let mut text = golden.replacen(
            "\"role\":\"assistant\"}",
            "\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\"}",
            1,
        );
        assert!(
            text.starts_with("event: message_start\n"),
            "the golden opens with its message_start block"
        );
        while !text.ends_with("\n\n") {
            text.push('\n');
        }
        text
    }

    /// [`with_model`] with `lines` put before its first line, in the same
    /// block as `event: message_start`: where a recording's own head comments
    /// stand in the tree's fixtures.
    fn headed(lines: &str) -> String {
        format!("{lines}\n{}", with_model())
    }

    /// Wait until the listener has claimed `count` responses.
    async fn claimed(server: &RecordedUpstream, count: usize) {
        for _ in 0..1000 {
            if server.served.load(Ordering::Acquire) >= count {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!(
            "OBSERVED {} claimed responses after five seconds; EXPECTED {count}",
            server.served.load(Ordering::Acquire)
        );
    }

    /// One keyed request on a task of its own; the task ends with the
    /// answer's status, or with nothing when the connection failed.
    fn request(server: &RecordedUpstream) -> tokio::task::JoinHandle<Option<u16>> {
        let (url, key) = (
            format!("{}/v1/messages", server.url()),
            server.key().to_owned(),
        );
        tokio::spawn(async move {
            reqwest::Client::new()
                .post(url)
                .header("x-api-key", key)
                .send()
                .await
                .ok()
                .map(|response| response.status().as_u16())
        })
    }

    /// How long a held head is held in these tests: far longer than a loaded
    /// machine stalls a task, and never waited out by a passing test.
    const HELD_MS: u64 = 20_000;

    // VIBE-3350, the head-delay line. A response whose `message_start` block
    // carries `: hv-replay head-delay-ms=<n>` has its head held for n
    // milliseconds; the hold is that request's alone.
    #[tokio::test]
    async fn a_response_with_a_head_delay_is_held_while_a_later_one_is_answered() {
        // The line stands among the file's own head comments, as it would in
        // a stored fixture: same block as `event: message_start`.
        let first = headed(&format!(
            ": written for a test\n: hv-replay head-delay-ms={HELD_MS}"
        ));
        let second = with_model();
        let recording = [first.as_bytes(), second.as_bytes()].concat();
        assert_eq!(validate_anthropic_sse(&recording), Ok(()));
        let server = RecordedUpstream::start(recording).await.unwrap();
        let held = request(&server);
        claimed(&server, 1).await;
        let plain = reqwest::Client::new()
            .post(format!("{}/v1/messages", server.url()))
            .header("x-api-key", server.key())
            .send()
            .await
            .unwrap();
        assert_eq!(plain.status(), reqwest::StatusCode::OK);
        assert_eq!(
            plain.bytes().await.unwrap().as_ref(),
            second.as_bytes(),
            "the request that arrives second takes the second response"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !held.is_finished(),
            "OBSERVED the first response answered although its head is held for {HELD_MS} ms \
             and a later response has been answered whole; EXPECTED it still held: the delay \
             holds its own request and no other"
        );
    }

    #[tokio::test]
    async fn a_stopped_listener_ends_a_held_response_at_once() {
        let recording = headed(&format!(": hv-replay head-delay-ms={HELD_MS}"));
        let server = RecordedUpstream::start(recording.into_bytes())
            .await
            .unwrap();
        let held = request(&server);
        claimed(&server, 1).await;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !held.is_finished(),
            "OBSERVED the response answered at once; EXPECTED its head held for {HELD_MS} ms, \
             or this test says nothing about a stop"
        );
        drop(server);
        // Far under the hold: a wait that outlived the listener would run on
        // for the rest of the twenty seconds.
        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), held).await;
        let status = ended
            .expect(
                "OBSERVED a held response still waiting five seconds after its listener \
                 stopped; EXPECTED the stop to end the wait",
            )
            .expect("the request's task");
        assert_ne!(
            status,
            Some(200),
            "OBSERVED the recorded response served after the listener stopped; EXPECTED the \
             held request ended without it"
        );
    }

    #[tokio::test]
    async fn a_head_delay_line_travels_with_the_response_and_changes_no_byte() {
        let recording = headed(": hv-replay head-delay-ms=1");
        let server = RecordedUpstream::start(recording.clone().into_bytes())
            .await
            .unwrap();
        let response = reqwest::Client::new()
            .post(format!("{}/v1/messages", server.url()))
            .header("x-api-key", server.key())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            recording.as_bytes(),
            "OBSERVED other bytes; EXPECTED the response byte for byte, its comment line included"
        );
    }

    #[test]
    fn a_head_delay_is_one_to_sixty_thousand_milliseconds() {
        for accepted in ["1", "60000"] {
            let recording = headed(&format!(": hv-replay head-delay-ms={accepted}"));
            assert_eq!(
                validate_anthropic_sse(recording.as_bytes()),
                Ok(()),
                "OBSERVED a head delay of {accepted} ms refused; EXPECTED it accepted"
            );
        }
        for refused in ["0", "60001", "999999999999999999999"] {
            let recording = headed(&format!(": hv-replay head-delay-ms={refused}"));
            assert_eq!(
                validate_anthropic_sse(recording.as_bytes()),
                Err("recording_invalid"),
                "OBSERVED a head delay of {refused} ms accepted; EXPECTED the recording refused"
            );
        }
    }

    // A typing error must be as loud in the key as in the number: every
    // comment line that begins `: hv-replay` is the listener's, and one that
    // is not the known form makes the recording invalid.
    #[tokio::test]
    async fn a_reserved_comment_line_that_is_not_the_known_form_makes_the_recording_invalid() {
        for line in [
            ": hv-replay head-delay=3000",
            ": hv-replay head-delays-ms=3000",
            ": hv-replay head-delay-ms=",
            ": hv-replay head-delay-ms=12ab",
            ": hv-replay head-delay-ms=+5",
            ": hv-replay head-delay-ms=5 ",
            ": hv-replay head-delay-ms= 5",
            ": hv-replay",
            ":hv-replay head-delay-ms=5",
            ": hv-replay  head-delay-ms=5",
        ] {
            let recording = headed(line);
            assert_eq!(
                validate_anthropic_sse(recording.as_bytes()),
                Err("recording_invalid"),
                "OBSERVED the line {line:?} accepted by the validator; EXPECTED the recording refused"
            );
            assert!(
                RecordedUpstream::start(recording.into_bytes())
                    .await
                    .is_err(),
                "OBSERVED a listener started on a recording with the line {line:?}; EXPECTED none"
            );
        }
        // An ordinary comment is not the listener's and changes nothing.
        let plain = headed(": a note about this recording");
        assert_eq!(validate_anthropic_sse(plain.as_bytes()), Ok(()));
    }

    #[test]
    fn a_head_delay_line_stands_once_and_only_in_a_message_start_block() {
        let twice = headed(": hv-replay head-delay-ms=5\n: hv-replay head-delay-ms=6");
        assert_eq!(
            validate_anthropic_sse(twice.as_bytes()),
            Err("recording_invalid"),
            "OBSERVED two head-delay lines in one response accepted; EXPECTED the recording refused"
        );
        let later = with_model().replacen(
            "event: message_stop\n",
            ": hv-replay head-delay-ms=5\nevent: message_stop\n",
            1,
        );
        assert_ne!(
            later,
            with_model(),
            "the plant puts the line in a later block"
        );
        assert_eq!(
            validate_anthropic_sse(later.as_bytes()),
            Err("recording_invalid"),
            "OBSERVED a head-delay line outside the message_start block accepted; EXPECTED the \
             recording refused"
        );
        // Each response carries its own line or none.
        let both = [
            headed(": hv-replay head-delay-ms=5"),
            headed(": hv-replay head-delay-ms=7"),
        ]
        .concat();
        assert_eq!(validate_anthropic_sse(both.as_bytes()), Ok(()));
    }

    /// Two recorded responses (the golden turn twice, the first with its
    /// block separator), each as the listener serves it.
    fn two_turns() -> (Vec<u8>, [Vec<u8>; 2]) {
        let golden = include_bytes!("../tests/golden/in_anthropic_stream.sse");
        let first: Vec<u8> = if golden.ends_with(b"\n\n") {
            golden.to_vec()
        } else if golden.ends_with(b"\n") {
            [golden.as_slice(), b"\n"].concat()
        } else {
            [golden.as_slice(), b"\n\n"].concat()
        };
        let two = [first.as_slice(), golden.as_slice()].concat();
        (two, [first, golden.to_vec()])
    }

    /// One keyed request to the listener: its status and its body.
    async fn one_turn(server: &RecordedUpstream) -> (u16, Vec<u8>) {
        let response = reqwest::Client::new()
            .post(format!("{}/v1/messages", server.url()))
            .header("x-api-key", server.key())
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    #[tokio::test]
    async fn a_restarted_replay_that_keeps_its_place_answers_the_next_response_in_file_order() {
        let (two, expected) = two_turns();
        let folder = tempfile::tempdir().unwrap();
        let place = place_path(&folder.path().join("recordings").join("recording.sse"));
        let server = RecordedUpstream::start_keeping_place(two.clone(), &place, true)
            .await
            .unwrap();
        let (status, body) = one_turn(&server).await;
        assert_eq!((status, body.as_slice()), (200, expected[0].as_slice()));
        drop(server);
        // The process starts again: the replay goes on from its place.
        let server = RecordedUpstream::start_keeping_place(two.clone(), &place, false)
            .await
            .unwrap();
        let (status, body) = one_turn(&server).await;
        assert_eq!(
            status, 200,
            "OBSERVED status {status} after the restart; EXPECTED the second response"
        );
        assert!(
            body == expected[1],
            "OBSERVED the {} response after the restart; EXPECTED the second, the next in file order",
            if body == expected[0] { "first" } else { "unknown" }
        );
        drop(server);
        // Once every response is claimed, a third start answers none.
        let server = RecordedUpstream::start_keeping_place(two, &place, false)
            .await
            .unwrap();
        assert!(
            server.consumed(),
            "OBSERVED a replay with responses left; EXPECTED none"
        );
        let (status, _) = one_turn(&server).await;
        assert_eq!(
            status, 409,
            "OBSERVED status {status}; EXPECTED recording_exhausted"
        );
    }

    /// The place is the daemon's own: after a claim its file is 0600 and
    /// its folder 0700, whatever the process's umask lets through.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_kept_place_is_private_to_the_daemon() {
        use std::os::unix::fs::PermissionsExt as _;
        let (two, expected) = two_turns();
        let folder = tempfile::tempdir().unwrap();
        let place = place_path(&folder.path().join("recordings").join("recording.sse"));
        let server = RecordedUpstream::start_keeping_place(two, &place, true)
            .await
            .unwrap();
        let (status, body) = one_turn(&server).await;
        assert_eq!((status, body.as_slice()), (200, expected[0].as_slice()));
        let file_mode = std::fs::metadata(&place).unwrap().permissions().mode() & 0o777;
        let folder_mode = std::fs::metadata(place.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            (file_mode, folder_mode),
            (0o600, 0o700),
            "OBSERVED place {file_mode:o} and folder {folder_mode:o}; EXPECTED 600 and 700"
        );
    }

    #[tokio::test]
    async fn a_fresh_connect_starts_its_replay_at_the_first_response() {
        let (two, expected) = two_turns();
        let folder = tempfile::tempdir().unwrap();
        let place = place_path(&folder.path().join("recordings").join("recording.sse"));
        let server = RecordedUpstream::start_keeping_place(two.clone(), &place, true)
            .await
            .unwrap();
        let _ = one_turn(&server).await;
        drop(server);
        let server = RecordedUpstream::start_keeping_place(two, &place, true)
            .await
            .unwrap();
        let (status, body) = one_turn(&server).await;
        assert_eq!((status, body.as_slice()), (200, expected[0].as_slice()));
    }

    #[tokio::test]
    async fn a_place_kept_for_other_bytes_reads_as_nothing_claimed() {
        let (two, expected) = two_turns();
        let folder = tempfile::tempdir().unwrap();
        let place = place_path(&folder.path().join("recordings").join("recording.sse"));
        let server = RecordedUpstream::start_keeping_place(expected[0].clone(), &place, true)
            .await
            .unwrap();
        let _ = one_turn(&server).await;
        drop(server);
        // Another recording under the same name: its replay starts at its first response.
        let server = RecordedUpstream::start_keeping_place(two, &place, false)
            .await
            .unwrap();
        let (status, body) = one_turn(&server).await;
        assert_eq!((status, body.as_slice()), (200, expected[0].as_slice()));
    }

    #[tokio::test]
    async fn a_place_past_the_recordings_end_refuses_the_start() {
        let (two, _) = two_turns();
        let folder = tempfile::tempdir().unwrap();
        let place = place_path(&folder.path().join("recordings").join("recording.sse"));
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&two));
        std::fs::create_dir_all(place.parent().unwrap()).unwrap();
        std::fs::write(&place, format!("{digest} 3\n")).unwrap();
        let started = RecordedUpstream::start_keeping_place(two, &place, false).await;
        assert_eq!(
            started.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::InvalidData),
            "OBSERVED a start; EXPECTED a place of 3 for 2 responses refused"
        );
    }

    /// VIBE-3866: a place that is not exactly "<sha256 hex> <count>\n"
    /// refuses the start as `recording_place_invalid`. It never reads as a
    /// place kept for other bytes, which would start at nothing claimed and
    /// answer a response already served again.
    #[tokio::test]
    async fn a_damaged_place_refuses_the_start_and_never_starts_at_nothing_claimed() {
        let (two, expected) = two_turns();
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&two));
        let other = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"other bytes"));
        let damaged = [
            (
                "a digest with one letter that is not hex",
                format!("g{} 1\n", &digest[1..]),
            ),
            ("a digest one letter short", format!("{} 1\n", &digest[1..])),
            ("a digest one letter long", format!("{digest}0 1\n")),
            (
                "a digest in capitals",
                format!("{} 1\n", digest.to_uppercase()),
            ),
            (
                "another digest with a count that is not a number",
                format!("{other} one\n"),
            ),
            (
                "another digest with a signed count",
                format!("{other} +1\n"),
            ),
            ("a count with a leading zero", format!("{digest} 01\n")),
            ("two spaces", format!("{digest}  1\n")),
            ("no closing newline", format!("{digest} 1")),
            ("a third field", format!("{digest} 1 2\n")),
            ("no count", format!("{digest}\n")),
            ("nothing", String::new()),
        ];
        for (what, text) in damaged {
            let folder = tempfile::tempdir().unwrap();
            let place = place_path(&folder.path().join("recordings").join("recording.sse"));
            let server = RecordedUpstream::start_keeping_place(two.clone(), &place, true)
                .await
                .unwrap();
            let (status, body) = one_turn(&server).await;
            assert_eq!((status, body.as_slice()), (200, expected[0].as_slice()));
            drop(server);
            std::fs::write(&place, &text).unwrap();
            let started = RecordedUpstream::start_keeping_place(two.clone(), &place, false).await;
            let answer = match started {
                Ok(server) => {
                    let (status, body) = one_turn(&server).await;
                    let which = if body == expected[0] {
                        "the first response again"
                    } else if body == expected[1] {
                        "the second response"
                    } else {
                        "an unknown response"
                    };
                    format!("a start that answered {status} with {which}")
                }
                Err(error) => format!("{:?} {error}", error.kind()),
            };
            assert_eq!(
                answer,
                "InvalidData recording_place_invalid",
                "OBSERVED {answer} for {what} ({text:?}); EXPECTED the start refused as recording_place_invalid"
            );
        }
    }

    /// The other side of VIBE-3866: with no place at all a restart starts at
    /// the first response (a well formed place kept for other bytes still
    /// reads as nothing claimed: a_place_kept_for_other_bytes_reads_as_nothing_claimed).
    #[tokio::test]
    async fn an_absent_place_starts_at_the_first_response() {
        let (two, expected) = two_turns();
        let folder = tempfile::tempdir().unwrap();
        let place = place_path(&folder.path().join("recordings").join("recording.sse"));
        let server = RecordedUpstream::start_keeping_place(two, &place, false)
            .await
            .unwrap();
        let (status, body) = one_turn(&server).await;
        assert_eq!((status, body.as_slice()), (200, expected[0].as_slice()));
    }
}
