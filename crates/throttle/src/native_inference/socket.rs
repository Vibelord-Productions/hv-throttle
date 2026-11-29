//! The native route's local socket (BEY-7522 wave 1 PR 3; operator ruling of
//! 8 November 20:20 UTC, "all credentials and inference is handled by
//! throttle, never rocket or lanes"; one-bus design, section 2).
//!
//! The composition root binds the socket through the OS-primitive leaf (the
//! `0700` directory and the `0600` socket) and decides who it admits
//! ([`NativeAdmission`], from the connection's peer credentials). [`serve`]
//! asks that decision for every accepted connection **before reading any
//! byte of it**: a refused peer gets one typed `403 native_peer_not_admitted`
//! response and the connection closes. The account route has a second,
//! stricter decision ([`NativeAdmission::account_connect`]); it is asked
//! when a connection first asks for that route, never at accept. An
//! admitted connection is served as
//! HTTP with a [`NativeConnection`] extension on every request, through a
//! gate that passes only `POST` [`NATIVE_ROUTE_PATH`](super::NATIVE_ROUTE_PATH)
//! and `GET` [`CATALOG_PATH`](super::CATALOG_PATH) under the
//! `hv.inference/1` media type (`404 native_route_unknown_path` for any other
//! path) and refuses any credential header (`400 local_socket_credential_presented`).
//! The other routes of the listener's app never answer on the socket.

use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::Router;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

/// The token that stops [`serve`], re-exported so a composition root names it
/// without its own edge to the crate that defines it.
pub use tokio_util::sync::CancellationToken as ShutdownToken;

use super::{
    accepts_v1, capacity_response, presents_credential, refusal_body, refusal_response,
    CredentialRouteRefusal, NativeConnection, NativePrincipal, NativeRefusal, NativeServices,
    UsageReadFailure, CATALOG_PATH, CREDENTIAL_LEASE_PATH as PARENT_CREDENTIAL_LEASE_PATH,
    MEDIA_TYPE, NATIVE_ROUTE_PATH,
};

/// The bounded owner-socket usage read and its journal sibling.
pub const USAGE_PATH: &str = "/hv.inference/1/usage";
pub const USAGE_JOURNAL_PATH: &str = "/hv.inference/1/usage/journal";

/// The GraphLake lease route on the owner socket.
pub const CREDENTIAL_LEASE_PATH: &str = PARENT_CREDENTIAL_LEASE_PATH;

/// Maximum native connections that may wait for their first request head.
/// Thirty-two matches the engine's bounded local fan-out while keeping a
/// stalled peer from consuming unbounded task and parser state.
pub const N_WAITING: usize = 32;
/// Maximum time a native peer has to send one complete request head.
/// Ten seconds gives local clients time to write a head without retaining a
/// stalled connection indefinitely.
pub const HEAD_WITHIN: Duration = Duration::from_secs(10);
/// Maximum refused-peer tasks kept apart from admitted peers.
/// Eight bounds refusal drains without letting a refused flood starve work.
pub const N_REFUSED: usize = 8;
/// Maximum blocking usage reads in flight.
/// Four keeps store reads small enough to leave model-call workers responsive.
pub const N_READS: usize = 4;

#[derive(Clone, Copy)]
struct ServeLimits {
    waiting: usize,
    head_within: Duration,
    refused: usize,
    reads: usize,
}

struct HeadSignal {
    seen: std::sync::atomic::AtomicBool,
    notify: Notify,
}

impl HeadSignal {
    fn mark(&self) {
        if !self.seen.swap(true, Ordering::SeqCst) {
            self.notify.notify_one();
        }
    }
}

struct TrackedPermit {
    permit: Option<OwnedSemaphorePermit>,
    counter: Arc<AtomicUsize>,
}

impl TrackedPermit {
    fn new(permit: OwnedSemaphorePermit, counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self {
            permit: Some(permit),
            counter,
        }
    }

    fn release(mut self) {
        if self.permit.take().is_some() {
            self.counter.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl Drop for TrackedPermit {
    fn drop(&mut self) {
        if self.permit.take().is_some() {
            self.counter.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[derive(Clone)]
struct ReadCapacity(Arc<Semaphore>);

/// Counters used by bounded-socket tests and operational diagnostics.
#[derive(Debug, Default)]
pub struct NativeServeCounters {
    waiting: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
}

impl NativeServeCounters {
    /// Number of admitted connections that have not delivered a request head.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Number of refused-peer drain tasks in flight.
    pub fn refused(&self) -> usize {
        self.refused.load(Ordering::SeqCst)
    }
}

/// Who the socket admits. The composition root implements it from the
/// connection's peer credentials; it decides before any byte is read.
pub trait NativeAdmission: Send + Sync + 'static {
    /// Optional account authority for the connection of `peer`: asked once,
    /// when the connection first asks for the account route, on a blocking
    /// thread. It may read the peer's whole executable, so [`serve`] never
    /// calls it on the accept loop, where it would hold every other
    /// connection (VIBE-3227).
    fn account_connect(&self, _peer: OwnedFd) -> Option<Arc<dyn AccountConnectSession>> {
        None
    }

    /// The principal of the connected socket `peer` (a borrowed descriptor),
    /// or why it is refused.
    fn admit(&self, peer: RawFd) -> Result<NativePrincipal, String>;
}

/// The account path is served only on the native local socket.
pub const ACCOUNT_CONNECT_PATH: &str = "/hv.inference/1/account/connect";

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialLeaseRequest {
    schema: String,
    credential: String,
    holder: String,
    #[serde(default)]
    renew: Option<String>,
}

fn credential_refusal(refusal: CredentialRouteRefusal) -> Response {
    let detail = refusal.word();
    let body = serde_json::to_vec(
        &hv_contracts::ports::inference::InferenceError::NotAdmitted {
            reason: detail.to_owned(),
        },
    )
    .unwrap_or_default();
    let mut response = Response::new(axum::body::Body::from(body));
    *response.status_mut() = axum::http::StatusCode::from_u16(refusal.status())
        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    if matches!(refusal, CredentialRouteRefusal::LeaseUnavailable) {
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
        response.headers_mut().insert(
            "retry-after-ms",
            axum::http::HeaderValue::from_static("1000"),
        );
    }
    response
}

async fn credential_lease(request: Request) -> Response {
    let Some(connection) = request.extensions().get::<NativeConnection>().cloned() else {
        return credential_refusal(CredentialRouteRefusal::NativePeerNotAdmitted);
    };
    if !accepts_v1(request.headers()) {
        return refusal_response(
            NativeRefusal::MediaTypeRequired,
            None,
            None,
            "credential lease requires hv.inference/1",
        );
    }
    let bytes = match axum::body::to_bytes(request.into_body(), 32 * 1024).await {
        Ok(bytes) => bytes,
        Err(_) => return credential_refusal(CredentialRouteRefusal::LeaseUnavailable),
    };
    let body: CredentialLeaseRequest = match serde_json::from_slice(&bytes) {
        Ok(body) => body,
        Err(_) => {
            return refusal_response(
                NativeRefusal::RequestInvalid,
                None,
                None,
                "invalid credential lease request",
            )
        }
    };
    if body.schema != "hv.inference.credential.lease/1"
        || body.credential != "graphlake.service_token"
    {
        return refusal_response(
            NativeRefusal::RequestInvalid,
            None,
            None,
            "credential lease schema or name is invalid",
        );
    }
    let Some(route) = connection.services.credentials.clone() else {
        return credential_refusal(CredentialRouteRefusal::CredentialAbsent);
    };
    match route.lease_credential(&connection.principal, &body.holder, body.renew.as_deref()) {
        Ok(lease) => {
            let body = serde_json::to_vec(&lease).unwrap_or_default();
            let mut response = Response::new(axum::body::Body::from(body));
            response.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static(MEDIA_TYPE),
            );
            response
        }
        Err(refusal) => credential_refusal(refusal),
    }
}

/// Connection-local authority supplied by hv-inferenced, never by HTTP fields.
pub trait AccountConnectSession: Send + Sync + 'static {
    /// Handle one bounded typed message without retaining its secret in logs.
    fn handle(
        &self,
        message: hv_contracts::ports::inference::AccountConnectMessage,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = hv_contracts::ports::inference::AccountConnectResponse>
                + Send
                + '_,
        >,
    >;
}

/// A connection's account authority, decided when the connection first
/// asks for the account route and kept for the connection's life.
#[derive(Clone)]
struct AccountDoor {
    admission: Arc<dyn NativeAdmission>,
    /// The connection's own socket, until the decision takes it.
    peer: Arc<std::sync::Mutex<Option<OwnedFd>>>,
    session: Arc<tokio::sync::OnceCell<Option<Arc<dyn AccountConnectSession>>>>,
}

impl AccountDoor {
    fn new(admission: Arc<dyn NativeAdmission>, peer: Option<OwnedFd>) -> Self {
        Self {
            admission,
            peer: Arc::new(std::sync::Mutex::new(peer)),
            session: Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    /// The connection's session, decided on the first call; `None` when the
    /// peer is not admitted to the account route. The decision runs on a
    /// blocking thread: it may read a whole executable.
    async fn session(&self) -> Option<Arc<dyn AccountConnectSession>> {
        self.session
            .get_or_init(|| async {
                let peer = self
                    .peer
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()?;
                let admission = self.admission.clone();
                tokio::task::spawn_blocking(move || admission.account_connect(peer))
                    .await
                    .ok()
                    .flatten()
            })
            .await
            .clone()
    }
}

async fn account_connect(request: Request) -> Response {
    let session = match request.extensions().get::<AccountDoor>().cloned() {
        Some(door) => door.session().await,
        None => None,
    };
    let Some(session) = session else {
        return refusal_response(
            NativeRefusal::PeerNotAdmitted,
            None,
            None,
            "account connect requires the daemon owner's installed hyper",
        );
    };
    if !super::accepts_v1(request.headers()) {
        return refusal_response(
            NativeRefusal::MediaTypeRequired,
            None,
            None,
            "account connect requires hv.inference/1",
        );
    }
    // Bound the transport before decoding. Decoded paste buffers erase on drop.
    let bytes = match axum::body::to_bytes(request.into_body(), 32768).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return refusal_response(
                NativeRefusal::RequestTooLarge,
                None,
                None,
                "account message exceeds its bound",
            )
        }
    };
    let body = zeroize::Zeroizing::new(bytes.to_vec());
    let message: hv_contracts::ports::inference::AccountConnectMessage =
        match serde_json::from_slice(&body) {
            Ok(message) => message,
            Err(_) => {
                return refusal_response(
                    NativeRefusal::RequestInvalid,
                    None,
                    None,
                    "invalid account message",
                )
            }
        };
    let response = session.handle(message).await;
    let status = match &response {
        hv_contracts::ports::inference::AccountConnectResponse::Refused(row) => {
            NativeRefusal::Inference(row.code).status()
        }
        _ => axum::http::StatusCode::OK,
    };
    axum::response::IntoResponse::into_response((status, axum::Json(response)))
}

fn usage_operations(
    request: &Request,
) -> Result<Vec<hv_contracts::ident::OperationId>, NativeRefusal> {
    let query = request.uri().query().unwrap_or_default();
    let raw = query
        .split('&')
        .find_map(|part| part.strip_prefix("operations="))
        .unwrap_or_default();
    let values = if raw.is_empty() {
        Vec::new()
    } else {
        raw.split(',').collect::<Vec<_>>()
    };
    if values.len() > hv_contracts::run_receipt::RUN_RECEIPT_LINES_MAX {
        return Err(NativeRefusal::UsageOperationsTooMany);
    }
    values
        .into_iter()
        .map(|value| {
            hv_contracts::ident::OperationId::new(value).map_err(|_| NativeRefusal::RequestInvalid)
        })
        .collect()
}

/// A count as a person reads it, with a comma between each three digits.
fn with_thousands(count: usize) -> String {
    // Decimal digits are ASCII, so every group of three bytes is text.
    let digits = count.to_string();
    let groups: Vec<&str> = digits
        .as_bytes()
        .rchunks(3)
        .rev()
        .map(|group| std::str::from_utf8(group).unwrap_or_default())
        .collect();
    groups.join(",")
}

/// The one operation a usage read names, when it names one: a read that
/// names the same operation more than once still names one operation.
fn the_one_operation_named(
    operations: &[hv_contracts::ident::OperationId],
) -> Option<hv_contracts::ident::OperationId> {
    let (first, rest) = operations.split_first()?;
    rest.iter()
        .all(|other| other == first)
        .then(|| first.clone())
}

/// The sentence a person reads when a usage read is over the fact bound. The
/// machine word `usage_facts_too_many` is put in front of it by the refusal.
///
/// The words are the design board's FINAL (words file
/// `vibe3886-usage-facts-too-many-words-20261129.md`, sha256
/// `5cf819a6e97f6c3c36ef8907489f7b997e35ee99a1f866dd13de0998e15b56ec`, the
/// table of its FINAL section of 04:00Z). There are two forms. A read that
/// names several operations can be made smaller, so its last sentence says
/// how. A read that names one operation cannot, so its last sentence says that
/// this version can't read it; it names the operation as the person named it.
fn usage_facts_too_many_detail(
    bound: usize,
    one_operation: Option<&hv_contracts::ident::OperationId>,
) -> String {
    let bound = with_thousands(bound);
    match one_operation {
        Some(operation) => format!(
            "operation {operation} holds more than {bound} usage records, and one read returns at most {bound}, so none were returned. This version can't read that operation's usage."
        ),
        None => format!(
            "more than {bound} usage records match the operations you named, and one read returns at most {bound}, so none were returned. Name fewer operations and read again."
        ),
    }
}

async fn usage_read(request: Request) -> Response {
    let Some(connection) = request.extensions().get::<NativeConnection>().cloned() else {
        return refusal_response(
            NativeRefusal::PeerNotAdmitted,
            None,
            None,
            "usage read requires the daemon owner",
        );
    };
    let operations = match usage_operations(&request) {
        Ok(operations) => operations,
        Err(refusal) => {
            return refusal_response(
                refusal,
                None,
                None,
                "usage read operation ids are invalid or exceed the run receipt bound",
            )
        }
    };
    let Some(sink) = connection.services.usage.clone() else {
        return refusal_response(
            NativeRefusal::CatalogUnavailable,
            None,
            None,
            "the usage reader is not mounted",
        );
    };
    let scope = connection
        .principal
        .organization
        .as_deref()
        .unwrap_or("local")
        .to_owned();
    let Some(read_capacity) = request.extensions().get::<ReadCapacity>().cloned() else {
        return capacity_response(
            &axum::http::HeaderMap::new(),
            "usage reader capacity is unavailable",
        );
    };
    let Ok(permit) = read_capacity.0.clone().try_acquire_owned() else {
        return capacity_response(
            &axum::http::HeaderMap::new(),
            "usage reader capacity is full",
        );
    };
    let one_operation = the_one_operation_named(&operations);
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        sink.read(&scope, &operations)
    })
    .await;
    match result {
        Ok(Ok(document)) => {
            let body = serde_json::to_vec(&document).unwrap_or_default();
            let mut response = Response::new(axum::body::Body::from(body));
            response.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static(MEDIA_TYPE),
            );
            response
        }
        Ok(Err(UsageReadFailure::FactsOverBound { bound })) => {
            let detail = usage_facts_too_many_detail(bound, one_operation.as_ref());
            refusal_response(NativeRefusal::UsageFactsTooMany, None, None, &detail)
        }
        _ => refusal_response(
            NativeRefusal::CatalogUnavailable,
            None,
            None,
            "the usage reader could not answer",
        ),
    }
}

async fn usage_journal(request: Request) -> Response {
    let Some(connection) = request.extensions().get::<NativeConnection>().cloned() else {
        return refusal_response(
            NativeRefusal::PeerNotAdmitted,
            None,
            None,
            "usage journal read requires the daemon owner",
        );
    };
    let operations = match usage_operations(&request) {
        Ok(operations) => operations,
        Err(refusal) => {
            return refusal_response(
                refusal,
                None,
                None,
                "usage journal operation ids are invalid or exceed the run receipt bound",
            )
        }
    };
    let Some(sink) = connection.services.usage.clone() else {
        return refusal_response(
            NativeRefusal::CatalogUnavailable,
            None,
            None,
            "the usage journal reader is not mounted",
        );
    };
    let Some(read_capacity) = request.extensions().get::<ReadCapacity>().cloned() else {
        return capacity_response(
            &axum::http::HeaderMap::new(),
            "usage reader capacity is unavailable",
        );
    };
    let Ok(permit) = read_capacity.0.clone().try_acquire_owned() else {
        return capacity_response(
            &axum::http::HeaderMap::new(),
            "usage reader capacity is full",
        );
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        sink.journal(&operations)
    })
    .await;
    match result {
        Ok(Ok(document)) => {
            let body = serde_json::to_vec(&document).unwrap_or_default();
            let mut response = Response::new(axum::body::Body::from(body));
            response.headers_mut().insert(
                axum::http::header::CONTENT_TYPE,
                axum::http::HeaderValue::from_static(MEDIA_TYPE),
            );
            response
        }
        _ => refusal_response(
            NativeRefusal::CatalogUnavailable,
            None,
            None,
            "the usage journal reader could not answer",
        ),
    }
}

/// The gate every request of an admitted connection passes.
async fn gate(request: Request, next: Next) -> Response {
    // The connection's layer stores the signal behind its `Arc`; the lookup
    // names that same type, or the head is never seen.
    if let Some(signal) = request.extensions().get::<Arc<HeadSignal>>() {
        signal.mark();
    }
    let path = request.uri().path();
    if path != NATIVE_ROUTE_PATH
        && path != CATALOG_PATH
        && path != ACCOUNT_CONNECT_PATH
        && path != USAGE_PATH
        && path != USAGE_JOURNAL_PATH
        && path != CREDENTIAL_LEASE_PATH
    {
        return refusal_response(
            NativeRefusal::UnknownPath,
            None,
            None,
            "this socket serves POST /hv.inference/1/infer and GET /hv.inference/1/catalog only",
        );
    }
    if presents_credential(request.headers()) {
        return refusal_response(
            NativeRefusal::CredentialPresented,
            None,
            None,
            "no credential is read on this socket; the peer is authenticated by its credentials",
        );
    }
    if path == CATALOG_PATH || path == USAGE_PATH || path == USAGE_JOURNAL_PATH {
        if request.method() != axum::http::Method::GET {
            return refusal_response(
                NativeRefusal::UnknownPath,
                None,
                None,
                "the owner document is read with GET",
            );
        }
        if !accepts_v1(request.headers()) {
            return refusal_response(
                NativeRefusal::MediaTypeRequired,
                None,
                None,
                "accept application/vnd.hypervibe.inference.v1+json",
            );
        }
    }
    if path == CREDENTIAL_LEASE_PATH && request.method() != axum::http::Method::POST {
        return refusal_response(
            NativeRefusal::UnknownPath,
            None,
            None,
            "the credential lease route is written with POST",
        );
    }
    next.run(request).await
}

/// Bytes a refused peer may have sent that are read and discarded before its
/// stream closes. A Unix stream closed with unread bytes answers the peer's
/// next read with ECONNRESET, which loses the refusal; the drain is bounded
/// in bytes and time so a flooding peer cannot hold the task.
const REFUSED_PEER_DRAIN_BYTES: usize = 64 * 1024;
const REFUSED_PEER_DRAIN_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Read and discard what `stream`'s peer sends until EOF, `bound` bytes or
/// `within` elapses, whichever comes first.
async fn drain_peer(
    stream: &mut tokio::net::UnixStream,
    bound: usize,
    within: std::time::Duration,
) {
    use tokio::io::AsyncReadExt as _;
    let mut buffer = [0u8; 4096];
    let mut total = 0usize;
    let _ = tokio::time::timeout(within, async {
        while total < bound {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
}

/// Answer a refused peer once, without acting on anything it sent, then
/// drain what it sent (bounded) so the close never resets its read.
async fn refuse_peer(mut stream: tokio::net::UnixStream, detail: String, _permit: TrackedPermit) {
    let refusal = NativeRefusal::PeerNotAdmitted;
    let body = refusal_body(refusal, None, None, &detail);
    let status = refusal.status();
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Forbidden"),
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.shutdown().await;
    drain_peer(
        &mut stream,
        REFUSED_PEER_DRAIN_BYTES,
        REFUSED_PEER_DRAIN_WITHIN,
    )
    .await;
}

/// Serve `app`'s native route on `listener` until `shutdown`.
pub async fn serve(
    listener: tokio::net::UnixListener,
    app: Router,
    admission: Arc<dyn NativeAdmission>,
    services: Arc<NativeServices>,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    serve_with_limits(
        listener,
        app,
        admission,
        services,
        shutdown,
        ServeLimits {
            waiting: N_WAITING,
            head_within: HEAD_WITHIN,
            refused: N_REFUSED,
            reads: N_READS,
        },
        Arc::new(NativeServeCounters::default()),
    )
    .await
}

async fn serve_with_limits(
    listener: tokio::net::UnixListener,
    app: Router,
    admission: Arc<dyn NativeAdmission>,
    services: Arc<NativeServices>,
    shutdown: CancellationToken,
    limits: ServeLimits,
    counters: Arc<NativeServeCounters>,
) -> std::io::Result<()> {
    let waiting = Arc::new(Semaphore::new(limits.waiting));
    let refused = Arc::new(Semaphore::new(limits.refused));
    let reads = Arc::new(Semaphore::new(limits.reads));
    let gated = app
        .route(ACCOUNT_CONNECT_PATH, axum::routing::post(account_connect))
        .route(CREDENTIAL_LEASE_PATH, axum::routing::post(credential_lease))
        .route(USAGE_PATH, axum::routing::get(usage_read))
        .route(USAGE_JOURNAL_PATH, axum::routing::get(usage_journal))
        .layer(axum::Extension(ReadCapacity(reads)))
        .layer(axum::middleware::from_fn(gate));
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            Some(joined) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = joined {
                    tracing::warn!(%error, "native socket connection task failed");
                }
            }
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        tracing::warn!(%error, "native socket accept failed");
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                        }
                        continue;
                    }
                };
                let principal = match admission.admit(stream.as_raw_fd()) {
                    Ok(principal) => principal,
                    Err(detail) => {
                        let Ok(permit) = refused.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        // One line a refused peer that is answered, as before
                        // this bound; a peer closed for the bound writes none.
                        tracing::warn!(%detail, "native socket peer refused before any byte was read");
                        let permit = TrackedPermit::new(permit, counters.refused.clone());
                        connections.spawn(refuse_peer(stream, detail, permit));
                        continue;
                    }
                };
                let Ok(permit) = waiting.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let permit = TrackedPermit::new(permit, counters.waiting.clone());
                let head = Arc::new(HeadSignal {
                    seen: std::sync::atomic::AtomicBool::new(false),
                    notify: Notify::new(),
                });
                // The account decision waits for the connection's first
                // account request: nothing on this loop reads a peer's file.
                let door = AccountDoor::new(
                    admission.clone(),
                    stream.as_fd().try_clone_to_owned().ok(),
                );
                let app = gated
                    .clone()
                    .layer(axum::Extension(head.clone()))
                    .layer(axum::Extension(NativeConnection {
                        principal,
                        services: services.clone(),
                    }))
                    .layer(axum::Extension(door));
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let builder =
                        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                    let connection = builder.serve_connection(io, service);
                    tokio::pin!(connection);
                    let head_wait = tokio::time::sleep(limits.head_within);
                    tokio::pin!(head_wait);
                    // Until the first request head: the connection ends, the
                    // head arrives and the waiting place is given back, or
                    // the head's time is over and the connection is closed.
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => return,
                        result = connection.as_mut() => {
                            if let Err(error) = result {
                                tracing::debug!(%error, "native socket connection closed");
                            }
                            return;
                        }
                        _ = head.notify.notified() => {
                            permit.release();
                        }
                        _ = &mut head_wait => return,
                    }
                    tokio::select! {
                        result = connection.as_mut() => {
                            if let Err(error) = result {
                                tracing::debug!(%error, "native socket connection closed");
                            }
                        }
                        _ = shutdown.cancelled() => {
                            connection.as_mut().graceful_shutdown();
                            if let Err(error) = connection.await {
                                tracing::debug!(%error, "native socket connection drain closed");
                            }
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    connections.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_inference::{NativeIdentity, PersonalUsageSink, UsageReadFailure};
    use hv_contracts::ports::inference::CapacityClass;
    use std::sync::Condvar;
    use tokio::io::AsyncReadExt as _;

    struct Fixed(Result<NativePrincipal, String>);

    impl NativeAdmission for Fixed {
        fn admit(&self, _peer: RawFd) -> Result<NativePrincipal, String> {
            self.0.clone()
        }
    }

    async fn echo_principal(request: Request) -> String {
        request
            .extensions()
            .get::<NativeConnection>()
            .map(|connection| connection.principal.principal.clone())
            .unwrap_or_default()
    }

    async fn exchange(path: &std::path::Path, request: &str) -> String {
        let mut stream = tokio::net::UnixStream::connect(path).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn start(
        admission: impl NativeAdmission,
    ) -> (tempfile::TempDir, std::path::PathBuf, CancellationToken) {
        start_with(Arc::new(admission)).await
    }

    async fn start_with(
        admission: Arc<dyn NativeAdmission>,
    ) -> (tempfile::TempDir, std::path::PathBuf, CancellationToken) {
        start_with_config(
            admission,
            Arc::new(NativeServices::default()),
            ServeLimits {
                waiting: N_WAITING,
                head_within: HEAD_WITHIN,
                refused: N_REFUSED,
                reads: N_READS,
            },
            Arc::new(NativeServeCounters::default()),
        )
        .await
    }

    async fn start_with_config(
        admission: Arc<dyn NativeAdmission>,
        services: Arc<NativeServices>,
        limits: ServeLimits,
        counters: Arc<NativeServeCounters>,
    ) -> (tempfile::TempDir, std::path::PathBuf, CancellationToken) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let app = Router::new()
            .route(NATIVE_ROUTE_PATH, axum::routing::post(echo_principal))
            .route(CATALOG_PATH, axum::routing::get(|| async { "catalogue" }))
            .route(
                "/v1/messages",
                axum::routing::post(|| async { "data plane" }),
            );
        let shutdown = CancellationToken::new();
        tokio::spawn(serve_with_limits(
            listener,
            app,
            admission,
            services,
            shutdown.clone(),
            limits,
            counters,
        ));
        (dir, path, shutdown)
    }

    struct BlockingUsage {
        active: Arc<AtomicUsize>,
        maximum: Arc<AtomicUsize>,
        released: Arc<(std::sync::Mutex<bool>, Condvar)>,
    }

    struct ReleaseOnDrop(Arc<(std::sync::Mutex<bool>, Condvar)>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            let (released, changed) = &*self.0;
            *released.lock().unwrap() = true;
            changed.notify_all();
        }
    }

    impl std::fmt::Debug for BlockingUsage {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("BlockingUsage")
        }
    }

    impl PersonalUsageSink for BlockingUsage {
        fn record(
            &self,
            _identity: &NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> crate::native_inference::UsageFact {
            // This sink writes nothing: it is here for its blocking read.
            crate::native_inference::UsageFact::NotWritten
        }

        fn record_interrupted(
            &self,
            _identity: &NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<CapacityClass>,
        ) -> crate::native_inference::UsageFact {
            crate::native_inference::UsageFact::NotWritten
        }

        fn read(
            &self,
            _scope: &str,
            _operations: &[hv_contracts::ident::OperationId],
        ) -> Result<hv_contracts::run_receipt::UsageReadDocument, UsageReadFailure> {
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.maximum.fetch_max(active, Ordering::SeqCst);
            let (released, changed) = &*self.released;
            let mut released = released.lock().unwrap();
            while !*released {
                released = changed.wait(released).unwrap();
            }
            self.active.fetch_sub(1, Ordering::SeqCst);
            Err(UsageReadFailure::Unavailable(
                "test read released".to_owned(),
            ))
        }
    }

    #[derive(Debug)]
    struct FailureUsage {
        failure: UsageReadFailure,
    }

    impl PersonalUsageSink for FailureUsage {
        fn record(
            &self,
            _identity: &NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _outcome: &hv_contracts::ports::inference::InferenceOutcome,
        ) -> crate::native_inference::UsageFact {
            crate::native_inference::UsageFact::NotWritten
        }

        fn record_interrupted(
            &self,
            _identity: &NativeIdentity,
            _request: &hv_contracts::ports::inference::InferenceRequest,
            _served_model: Option<&str>,
            _usage: &hv_contracts::ports::inference::Usage,
            _capacity: Option<CapacityClass>,
        ) -> crate::native_inference::UsageFact {
            crate::native_inference::UsageFact::NotWritten
        }

        fn read(
            &self,
            _scope: &str,
            _operations: &[hv_contracts::ident::OperationId],
        ) -> Result<hv_contracts::run_receipt::UsageReadDocument, UsageReadFailure> {
            Err(self.failure.clone())
        }
    }

    const USAGE_REQUEST: &str = "GET /hv.inference/1/usage HTTP/1.1\r\nhost: hv\r\naccept: application/vnd.hypervibe.inference.v1+json\r\nconnection: close\r\n\r\n";

    fn test_limits() -> ServeLimits {
        ServeLimits {
            waiting: 2,
            head_within: Duration::from_millis(40),
            refused: 2,
            reads: 2,
        }
    }

    async fn wait_until<F>(mut check: F)
    where
        F: FnMut() -> bool,
    {
        tokio::time::timeout(Duration::from_millis(250), async {
            while !check() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("OBSERVED condition did not become true within 250 ms; EXPECTED bounded progress");
    }

    /// An admitted peer whose account session must never see a message: the
    /// transport bound refuses before any message is decoded.
    struct AdmittedWithAccount;

    impl NativeAdmission for AdmittedWithAccount {
        fn admit(&self, _peer: RawFd) -> Result<NativePrincipal, String> {
            Ok(NativePrincipal::local_person(1000))
        }

        fn account_connect(&self, _peer: OwnedFd) -> Option<Arc<dyn AccountConnectSession>> {
            Some(Arc::new(NoMessage))
        }
    }

    struct NoMessage;

    impl AccountConnectSession for NoMessage {
        fn handle(
            &self,
            _message: hv_contracts::ports::inference::AccountConnectMessage,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = hv_contracts::ports::inference::AccountConnectResponse,
                    > + Send,
            >,
        > {
            Box::pin(async {
                unreachable!("the transport bound refuses before any message is decoded")
            })
        }
    }

    #[tokio::test]
    async fn a_refused_peer_that_already_sent_its_request_reads_the_whole_refusal() {
        let (_dir, path, shutdown) = start(Fixed(Err("uid 4242 is not admitted".to_owned()))).await;
        // The peer sends a complete request before it reads. A Unix stream
        // closed with unread bytes answers the peer's next read with
        // ECONNRESET, so the refusal must be drained-for, not just written.
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let sent = stream
            .write_all(b"POST /hv.inference/1/infer HTTP/1.1\r\nhost: localhost\r\ncontent-length: 5\r\n\r\nhello")
            .await;
        assert!(
            sent.is_ok(),
            "OBSERVED {sent:?}; EXPECTED the request accepted"
        );
        let mut out = Vec::new();
        let read = stream.read_to_end(&mut out).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(
            read.is_ok(),
            "OBSERVED {read:?} after {} bytes; EXPECTED the refusal then EOF, never a reset",
            out.len()
        );
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text}");
        assert!(text.contains("native_peer_not_admitted"), "{text}");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn an_account_message_over_its_bound_is_refused_and_the_peer_reads_it_to_the_end() {
        let (_dir, path, shutdown) = start(AdmittedWithAccount).await;
        // Twice the 32 KiB transport bound, declared and sent whole: the
        // refusal names the bound and the peer reads it to EOF.
        let body = vec![b'x'; 65_536];
        let head = format!(
            "POST {ACCOUNT_CONNECT_PATH} HTTP/1.1\r\nhost: localhost\r\naccept: {media}\r\ncontent-type: {media}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len(),
            media = MEDIA_TYPE,
        );
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let sent = async {
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&body).await
        }
        .await;
        assert!(
            sent.is_ok(),
            "OBSERVED {sent:?}; EXPECTED the whole message accepted"
        );
        let mut out = Vec::new();
        let read = stream.read_to_end(&mut out).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(
            read.is_ok(),
            "OBSERVED {read:?} after {} bytes; EXPECTED the refusal then EOF, never a reset",
            out.len()
        );
        assert!(text.contains("native_request_too_large"), "{text}");
        shutdown.cancel();
    }

    const CATALOG_REQUEST: &str = "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: hv\r\naccept: application/vnd.hypervibe.inference.v1+json\r\nconnection: close\r\n\r\n";
    const INFER_REQUEST: &str = "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    const NOT_INSTALLED_HYPER: &str = "account connect requires the daemon owner's installed hyper";

    /// One account message; the last one on a connection closes it.
    fn account_request(last: bool) -> String {
        let body = r#"{"start_recording":{"recording":"/recordings/first_run.sse"}}"#;
        let close = if last { "connection: close\r\n" } else { "" };
        format!(
            "POST /hv.inference/1/account/connect HTTP/1.1\r\nhost: hv\r\naccept: application/vnd.hypervibe.inference.v1+json\r\ncontent-type: application/vnd.hypervibe.inference.v1+json\r\ncontent-length: {}\r\n{close}\r\n{body}",
            body.len()
        )
    }

    type Hold = Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

    /// An admission that admits every peer to the socket. Its account
    /// decision is counted, waits while `hold` is set (the stand-in for
    /// reading a peer's whole executable), and then answers `session`.
    struct Watched {
        asked: Arc<std::sync::atomic::AtomicUsize>,
        hold: Hold,
        session: Option<Arc<dyn AccountConnectSession>>,
    }

    impl NativeAdmission for Watched {
        fn account_connect(&self, _peer: OwnedFd) -> Option<Arc<dyn AccountConnectSession>> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (held, changed) = &*self.hold;
            let mut held = held.lock().unwrap();
            while *held {
                held = changed.wait(held).unwrap();
            }
            self.session.clone()
        }

        fn admit(&self, _peer: RawFd) -> Result<NativePrincipal, String> {
            Ok(NativePrincipal::local_person(1000))
        }
    }

    /// Lets a held account decision go when dropped, so a failing test
    /// leaves no thread waiting.
    struct LetGo(Hold);

    impl Drop for LetGo {
        fn drop(&mut self) {
            *self.0 .0.lock().unwrap() = false;
            self.0 .1.notify_all();
        }
    }

    /// A session that counts the messages it handles.
    struct Counting(Arc<std::sync::atomic::AtomicUsize>);

    impl AccountConnectSession for Counting {
        fn handle(
            &self,
            _message: hv_contracts::ports::inference::AccountConnectMessage,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = hv_contracts::ports::inference::AccountConnectResponse,
                    > + Send
                    + '_,
            >,
        > {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                hv_contracts::ports::inference::AccountConnectResponse::Confirmed(
                    hv_contracts::ident::OperationId::from_fields(1_800_000_000_000, 7, 11),
                )
            })
        }
    }

    fn assert_not_the_installed_hyper(answered: &str) {
        assert!(
            answered.starts_with("HTTP/1.1 403")
                && answered.contains("native_peer_not_admitted")
                && answered.contains(NOT_INSTALLED_HYPER),
            "OBSERVED {answered:?}; EXPECTED the account route refused as before: 403, \
             native_peer_not_admitted, the installed-hyper sentence"
        );
    }

    /// One request on a new connection, made from outside the server's
    /// runtime: a blocking socket with its own wall-clock bound, so an answer
    /// or its absence is seen whatever the server's threads are doing.
    /// `None` when no whole answer arrived within `bound`.
    fn exchange_outside(
        path: &std::path::Path,
        request: &str,
        bound: std::time::Duration,
    ) -> Option<String> {
        use std::io::{Read as _, Write as _};
        let mut stream = std::os::unix::net::UnixStream::connect(path).ok()?;
        stream.set_read_timeout(Some(bound)).ok()?;
        stream.set_write_timeout(Some(bound)).ok()?;
        stream.write_all(request.as_bytes()).ok()?;
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).ok()?;
        Some(String::from_utf8_lossy(&answer).into_owned())
    }

    /// VIBE-3227. Identifying a peer reads its whole executable the first
    /// time the file is seen. While one peer is being identified, another
    /// connection is accepted and served: the identification never runs on
    /// the accept loop, nor on a thread that serves requests.
    ///
    /// The server's runtime has one worker, so a decision made on either
    /// would hold the second connection. The test's own waits are wall-clock
    /// waits on this thread and on a plain thread, outside that runtime: a
    /// decision that blocks the one worker also stops the runtime's timers,
    /// and a test that waited on them would never end instead of failing.
    #[test]
    fn a_connection_is_served_while_another_peers_identity_is_being_read() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hold: Hold = Arc::new((std::sync::Mutex::new(true), std::sync::Condvar::new()));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        // Declared after the runtime, so it is dropped before it: a failing
        // assertion lets the held decision go, and the runtime can stop.
        let let_go = LetGo(hold.clone());
        let (_dir, path, shutdown) = runtime.block_on(start_with(Arc::new(Watched {
            asked: asked.clone(),
            hold,
            session: None,
        })));
        let bound = std::time::Duration::from_secs(10);
        let first = std::thread::spawn({
            let path = path.clone();
            move || exchange_outside(&path, &account_request(true), bound * 3)
        });
        let began = std::time::Instant::now();
        while asked.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(
                began.elapsed() < bound,
                "OBSERVED no account decision within 10 s of an account request; EXPECTED the \
                 first peer's identification to begin"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let Some(second) = exchange_outside(&path, CATALOG_REQUEST, bound) else {
            panic!(
                "OBSERVED no answer within 10 s to a second connection's catalogue read while a \
                 first peer's identification was held open; EXPECTED it served: identifying one \
                 peer holds no other connection"
            );
        };
        assert!(
            second.starts_with("HTTP/1.1 200") && second.ends_with("catalogue"),
            "{second}"
        );
        assert!(
            !first.is_finished(),
            "OBSERVED the first peer answered while its identification was held open; EXPECTED \
             it still waiting"
        );
        drop(let_go);
        let first = first
            .join()
            .unwrap()
            .expect("the first peer is answered once its identification ends");
        assert_not_the_installed_hyper(&first);
        shutdown.cancel();
    }

    /// VIBE-3227. Only the account route identifies its peer: a connection
    /// that reads the catalogue or sends an inference call is never
    /// identified, and one that asks for the account route is identified
    /// once and refused as before when it is not the installed hyper.
    #[tokio::test]
    async fn a_peer_that_never_asks_for_the_account_route_is_never_identified() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_dir, path, shutdown) = start_with(Arc::new(Watched {
            asked: asked.clone(),
            hold: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
            session: None,
        }))
        .await;
        let catalog = exchange(&path, CATALOG_REQUEST).await;
        assert!(catalog.starts_with("HTTP/1.1 200"), "{catalog}");
        let inferred = exchange(&path, INFER_REQUEST).await;
        assert!(inferred.starts_with("HTTP/1.1 200"), "{inferred}");
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "OBSERVED account decisions after a catalogue read and an inference call on two \
             connections; EXPECTED none: only the account route identifies its peer"
        );
        assert_not_the_installed_hyper(&exchange(&path, &account_request(true)).await);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "OBSERVED account decisions after one account request; EXPECTED exactly one"
        );
        shutdown.cancel();
    }

    /// The account authority is made once for a connection: two messages on
    /// one connection reach the same session, after one identification.
    #[tokio::test]
    async fn the_account_session_is_made_once_for_a_connection() {
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let handled = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_dir, path, shutdown) = start_with(Arc::new(Watched {
            asked: asked.clone(),
            hold: Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new())),
            session: Some(Arc::new(Counting(handled.clone()))),
        }))
        .await;
        let both = format!("{}{}", account_request(false), account_request(true));
        let answered = exchange(&path, &both).await;
        assert_eq!(
            answered.matches("HTTP/1.1 200").count(),
            2,
            "OBSERVED {answered:?}; EXPECTED both account messages answered"
        );
        assert_eq!(
            (
                asked.load(std::sync::atomic::Ordering::SeqCst),
                handled.load(std::sync::atomic::Ordering::SeqCst)
            ),
            (1, 2),
            "OBSERVED (account decisions, messages handled) for two messages on one \
             connection; EXPECTED one decision and both messages at the same session"
        );
        shutdown.cancel();
    }

    #[tokio::test]
    async fn native_socket_refuses_a_peer_before_reading_and_closes() {
        let (_dir, path, shutdown) = start(Fixed(Err("uid 4242 is not admitted".to_owned()))).await;
        // The client sends nothing: the refusal arrives without a request.
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{text}");
        let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
        let error: hv_contracts::ports::inference::InferenceError =
            serde_json::from_str(body).unwrap();
        assert_eq!(
            error,
            hv_contracts::ports::inference::InferenceError::NotAdmitted {
                reason: "native_peer_not_admitted: uid 4242 is not admitted".to_owned(),
            }
        );
        assert!(text.contains("uid 4242 is not admitted"), "{text}");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn native_socket_serves_only_its_path_and_carries_the_principal() {
        let (_dir, path, shutdown) = start(Fixed(Ok(NativePrincipal::local_person(1000)))).await;
        let answered = exchange(
            &path,
            "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .await;
        assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
        assert!(answered.ends_with("local:1000"), "{answered}");
        // Another route of the same app never answers on the socket.
        let other = exchange(
            &path,
            "POST /v1/messages HTTP/1.1\r\nhost: hv\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .await;
        assert!(other.starts_with("HTTP/1.1 404"), "{other}");
        assert!(other.ends_with("\"unreachable\""), "{other}");
        assert!(!other.contains("data plane"), "{other}");
        // The catalogue document, under the media type only.
        let catalog = exchange(
            &path,
            "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: hv\r\naccept: application/vnd.hypervibe.inference.v1+json\r\nconnection: close\r\n\r\n",
        )
        .await;
        assert!(catalog.starts_with("HTTP/1.1 200"), "{catalog}");
        assert!(catalog.ends_with("catalogue"), "{catalog}");
        let plain = exchange(
            &path,
            "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: hv\r\naccept: application/json\r\nconnection: close\r\n\r\n",
        )
        .await;
        assert!(plain.starts_with("HTTP/1.1 415"), "{plain}");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn native_socket_refuses_a_bearer_header() {
        let (_dir, path, shutdown) = start(Fixed(Ok(NativePrincipal::local_person(1000)))).await;
        for header in [
            "authorization: Bearer x",
            "x-api-key: x",
            "proxy-authorization: Basic x",
        ] {
            let refused = exchange(
                &path,
                &format!(
                    "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv\r\n{header}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                ),
            )
            .await;
            assert!(refused.starts_with("HTTP/1.1 400"), "{header}: {refused}");
            assert!(
                refused.contains("local_socket_credential_presented"),
                "{refused}"
            );
            assert!(!refused.contains("local:1000"), "{refused}");
        }
        shutdown.cancel();
    }

    #[tokio::test]
    async fn aggregate_waiting_connections_are_closed_before_a_task_is_started() {
        let admitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct Counted(Arc<std::sync::atomic::AtomicUsize>);
        impl NativeAdmission for Counted {
            fn admit(&self, _peer: RawFd) -> Result<NativePrincipal, String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(NativePrincipal::local_person(1000))
            }
        }
        let counters = Arc::new(NativeServeCounters::default());
        let (_dir, path, shutdown) = start_with_config(
            Arc::new(Counted(admitted.clone())),
            Arc::new(NativeServices::default()),
            test_limits(),
            counters.clone(),
        )
        .await;
        let mut silent = Vec::new();
        for _ in 0..8 {
            silent.push(tokio::net::UnixStream::connect(&path).await.unwrap());
        }
        wait_until(|| admitted.load(Ordering::SeqCst) >= 8).await;
        assert_eq!(
            counters.waiting(),
            2,
            "OBSERVED {} waiting connections; EXPECTED 2",
            counters.waiting()
        );
        let mut refused = 0;
        for stream in silent.iter_mut().skip(2) {
            let mut byte = [0; 1];
            if matches!(
                tokio::time::timeout(Duration::from_millis(100), stream.read_exact(&mut byte))
                    .await,
                Ok(Err(_))
            ) {
                refused += 1;
            }
        }
        assert_eq!(
            refused, 6,
            "OBSERVED {refused} silent peers closed immediately; EXPECTED 6"
        );
        drop(silent.remove(0));
        let answered = exchange(&path, CATALOG_REQUEST).await;
        assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
        shutdown.cancel();
    }

    /// VIBE-3664: the owner's liveness look connects to this socket, sends
    /// nothing and closes at once. Such a peer holds a waiting place only
    /// until its close: here the head's time is a minute, so nothing expires,
    /// and after each of sixteen such peers no place is taken. The next
    /// request is served.
    #[tokio::test]
    async fn a_connection_closed_with_no_byte_gives_its_waiting_place_back() {
        let counters = Arc::new(NativeServeCounters::default());
        let (_dir, path, shutdown) = start_with_config(
            Arc::new(Fixed(Ok(NativePrincipal::local_person(1000)))),
            Arc::new(NativeServices::default()),
            ServeLimits {
                head_within: Duration::from_secs(60),
                ..test_limits()
            },
            counters.clone(),
        )
        .await;
        for _ in 0..16 {
            drop(tokio::net::UnixStream::connect(&path).await.unwrap());
            wait_until(|| counters.waiting() == 0).await;
        }
        let answered = exchange(&path, CATALOG_REQUEST).await;
        assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn a_silent_connection_expires_and_releases_its_waiting_place() {
        let counters = Arc::new(NativeServeCounters::default());
        let (_dir, path, shutdown) = start_with_config(
            Arc::new(Fixed(Ok(NativePrincipal::local_person(1000)))),
            Arc::new(NativeServices::default()),
            test_limits(),
            counters.clone(),
        )
        .await;
        let mut silent = Vec::new();
        for _ in 0..2 {
            silent.push(tokio::net::UnixStream::connect(&path).await.unwrap());
        }
        wait_until(|| counters.waiting() == 2).await;
        let expired = tokio::time::timeout(Duration::from_millis(250), async {
            while counters.waiting() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok();
        assert_eq!(
            counters.waiting(),
            0,
            "OBSERVED {} waiting connections after HEAD_WITHIN (expired={expired}); EXPECTED 0",
            counters.waiting(),
        );
        let answered = exchange(&path, CATALOG_REQUEST).await;
        assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn a_connection_with_a_request_head_does_not_hold_a_waiting_place() {
        let counters = Arc::new(NativeServeCounters::default());
        let (_dir, path, shutdown) = start_with_config(
            Arc::new(Fixed(Ok(NativePrincipal::local_person(1000)))),
            Arc::new(NativeServices::default()),
            test_limits(),
            counters.clone(),
        )
        .await;
        let mut calls = Vec::new();
        for _ in 0..2 {
            let stream = tokio::net::UnixStream::connect(&path).await.unwrap();
            calls.push(stream);
        }
        wait_until(|| counters.waiting() == 2).await;
        for stream in &mut calls {
            stream.write_all(INFER_REQUEST.as_bytes()).await.unwrap();
        }
        wait_until(|| counters.waiting() == 0).await;
        let mut silent = tokio::net::UnixStream::connect(&path).await.unwrap();
        let answered = exchange(&path, CATALOG_REQUEST).await;
        assert!(answered.starts_with("HTTP/1.1 200"), "{answered}");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), silent.write_all(b""))
                .await
                .is_ok(),
            "OBSERVED a new silent connection could not be accepted; EXPECTED waiting capacity after request heads"
        );
        drop(calls);
        drop(silent);
        shutdown.cancel();
    }

    /// NEW PROOF (bug hunt 17, the lane's read of the change): a connection
    /// that has sent one complete request head is no longer bound by the
    /// head's time. It answers a second request sent after three such times.
    #[tokio::test]
    async fn a_connection_that_sent_its_head_is_served_past_the_head_bound() {
        const KEPT_OPEN: &str =
            "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv\r\ncontent-length: 0\r\n\r\n";
        let counters = Arc::new(NativeServeCounters::default());
        let limits = test_limits();
        let (_dir, path, shutdown) = start_with_config(
            Arc::new(Fixed(Ok(NativePrincipal::local_person(1000)))),
            Arc::new(NativeServices::default()),
            limits,
            counters.clone(),
        )
        .await;
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        stream.write_all(KEPT_OPEN.as_bytes()).await.unwrap();
        // One whole answer: its head, then as many body bytes as the head states.
        let mut first = Vec::new();
        let mut byte = [0_u8; 1];
        let mut body_left: Option<usize> = None;
        while body_left != Some(0) {
            let read = tokio::time::timeout(Duration::from_millis(250), stream.read(&mut byte))
                .await
                .expect("OBSERVED no first answer within 250 ms; EXPECTED the route's answer")
                .unwrap();
            assert_ne!(
                read, 0,
                "OBSERVED the connection closed inside its first answer; EXPECTED the whole answer"
            );
            first.push(byte[0]);
            match body_left {
                Some(left) => body_left = Some(left - 1),
                None if first.ends_with(b"\r\n\r\n") => {
                    let head = String::from_utf8_lossy(&first).to_ascii_lowercase();
                    let length = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .expect(
                            "OBSERVED an answer head with no content-length; EXPECTED a counted body",
                        );
                    body_left = Some(length);
                }
                None => {}
            }
        }
        assert!(
            first.starts_with(b"HTTP/1.1 200"),
            "OBSERVED {:?} for the first request; EXPECTED 200",
            String::from_utf8_lossy(&first)
        );
        wait_until(|| counters.waiting() == 0).await;
        tokio::time::sleep(limits.head_within * 3).await;
        let second = match stream.write_all(INFER_REQUEST.as_bytes()).await {
            Ok(()) => {
                let mut out = Vec::new();
                let _ =
                    tokio::time::timeout(Duration::from_millis(250), stream.read_to_end(&mut out))
                        .await;
                String::from_utf8_lossy(&out).into_owned()
            }
            Err(error) => format!("the write failed: {error}"),
        };
        assert!(
            second.starts_with("HTTP/1.1 200"),
            "OBSERVED {second:?} for a second request sent three head bounds after the first; \
             EXPECTED 200: a connection that sent its head is not closed by the head's bound"
        );
        shutdown.cancel();
    }

    #[tokio::test]
    async fn usage_reads_hold_capacity_until_blocking_store_work_ends() {
        let active = Arc::new(AtomicUsize::new(0));
        let maximum = Arc::new(AtomicUsize::new(0));
        let released = Arc::new((std::sync::Mutex::new(false), Condvar::new()));
        let release_on_failure = ReleaseOnDrop(released.clone());
        let usage = Arc::new(BlockingUsage {
            active: active.clone(),
            maximum: maximum.clone(),
            released: released.clone(),
        });
        let services = Arc::new(NativeServices {
            usage: Some(usage),
            ..NativeServices::default()
        });
        let counters = Arc::new(NativeServeCounters::default());
        let (_dir, path, shutdown) = start_with_config(
            Arc::new(Fixed(Ok(NativePrincipal::local_person(1000)))),
            services,
            test_limits(),
            counters.clone(),
        )
        .await;
        // One caller at a time: the waiting bound here is two, so each caller
        // connects after the one before it has sent its head and left its
        // waiting place. The reads, not the waiting places, are what is counted.
        let mut callers = Vec::new();
        for _ in 0..4 {
            let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
            stream.write_all(USAGE_REQUEST.as_bytes()).await.unwrap();
            wait_until(|| counters.waiting() == 0).await;
            callers.push(stream);
        }
        wait_until(|| active.load(Ordering::SeqCst) >= 2).await;
        tokio::task::yield_now().await;
        assert_eq!(
            maximum.load(Ordering::SeqCst),
            2,
            "OBSERVED {} blocking reads at once; EXPECTED 2",
            maximum.load(Ordering::SeqCst)
        );
        drop(callers);
        let refused =
            tokio::time::timeout(Duration::from_millis(150), exchange(&path, USAGE_REQUEST))
                .await
                .expect("OBSERVED usage capacity request hung; EXPECTED a refusal");
        assert!(refused.contains("capacity"), "{refused}");
        let model = tokio::time::timeout(Duration::from_millis(250), exchange(&path, INFER_REQUEST))
            .await
            .expect("OBSERVED model-call route hung while usage reads were held; EXPECTED another route to progress");
        assert!(model.starts_with("HTTP/1.1 200"), "{model}");
        {
            let (released, changed) = &*released;
            *released.lock().unwrap() = true;
            changed.notify_all();
        }
        wait_until(|| active.load(Ordering::SeqCst) == 0).await;
        drop(release_on_failure);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn a_usage_reader_failure_other_than_the_fact_bound_stays_unavailable() {
        async fn response_for(failure: UsageReadFailure) -> String {
            let services = Arc::new(NativeServices {
                usage: Some(Arc::new(FailureUsage { failure })),
                ..NativeServices::default()
            });
            let counters = Arc::new(NativeServeCounters::default());
            let (_dir, path, shutdown) = start_with_config(
                Arc::new(Fixed(Ok(NativePrincipal::local_person(1000)))),
                services,
                test_limits(),
                counters,
            )
            .await;
            let response = exchange(&path, USAGE_REQUEST).await;
            shutdown.cancel();
            response
        }

        let unavailable = response_for(UsageReadFailure::Unavailable(
            "the store could not answer".to_owned(),
        ))
        .await;
        assert!(
            unavailable.starts_with("HTTP/1.1 503"),
            "OBSERVED {unavailable:?}; EXPECTED 503 native_catalog_unavailable"
        );
        assert!(
            unavailable.ends_with("\"unreachable\""),
            "OBSERVED {unavailable:?}; EXPECTED the existing unreachable body"
        );

        let over_bound = response_for(UsageReadFailure::FactsOverBound { bound: 4096 }).await;
        assert!(
            over_bound.starts_with("HTTP/1.1 400"),
            "OBSERVED {over_bound:?}; EXPECTED 400 usage_facts_too_many"
        );
        let body = over_bound.split("\r\n\r\n").nth(1).unwrap_or_default();
        let error: hv_contracts::ports::inference::InferenceError =
            serde_json::from_str(body).unwrap();
        assert!(
            matches!(&error, hv_contracts::ports::inference::InferenceError::NotAdmitted { reason } if reason.starts_with("usage_facts_too_many:") && reason.contains("4,096")),
            "OBSERVED {error:?}; EXPECTED usage_facts_too_many with the bound written 4,096"
        );
        println!("a_usage_reader_failure_other_than_the_fact_bound_stays_unavailable_cases=2");
    }

    // The sentence a person reads is the design board's FINAL (words file
    // vibe3886-usage-facts-too-many-words-20261129.md, sha256
    // 5cf819a6e97f6c3c36ef8907489f7b997e35ee99a1f866dd13de0998e15b56ec, the
    // table of its FINAL section). Both forms are held letter for letter.
    #[tokio::test]
    async fn a_usage_read_over_the_fact_bound_says_the_final_words_in_both_forms() {
        const FIRST: &str = "0192a4c2-7d3e-7a10-8b2c-000000000001";
        const SECOND: &str = "0192a4c2-7d3e-7a10-8b2c-000000000002";
        async fn reason_for(operations: &str) -> String {
            let services = Arc::new(NativeServices {
                usage: Some(Arc::new(FailureUsage {
                    failure: UsageReadFailure::FactsOverBound { bound: 4096 },
                })),
                ..NativeServices::default()
            });
            let (_dir, path, shutdown) = start_with_config(
                Arc::new(Fixed(Ok(NativePrincipal::local_person(1000)))),
                services,
                test_limits(),
                Arc::new(NativeServeCounters::default()),
            )
            .await;
            let response = exchange(
                &path,
                &format!(
                    "GET /hv.inference/1/usage?operations={operations} HTTP/1.1\r\nhost: hv\r\naccept: application/vnd.hypervibe.inference.v1+json\r\nconnection: close\r\n\r\n"
                ),
            )
            .await;
            shutdown.cancel();
            assert!(
                response.starts_with("HTTP/1.1 400"),
                "OBSERVED {response:?}; EXPECTED 400 usage_facts_too_many"
            );
            let body = response.split("\r\n\r\n").nth(1).unwrap_or_default();
            match serde_json::from_str(body).unwrap() {
                hv_contracts::ports::inference::InferenceError::NotAdmitted { reason } => reason,
                other => panic!("OBSERVED {other:?}; EXPECTED not admitted"),
            }
        }

        let several = "usage_facts_too_many: more than 4,096 usage records match the operations you named, and one read returns at most 4,096, so none were returned. Name fewer operations and read again.";
        let one = format!(
            "usage_facts_too_many: operation {FIRST} holds more than 4,096 usage records, and one read returns at most 4,096, so none were returned. This version can't read that operation's usage."
        );
        let cases = [
            (
                format!("{FIRST},{SECOND}"),
                several.to_owned(),
                "two operations named",
            ),
            (FIRST.to_owned(), one.clone(), "one operation named"),
            (
                format!("{FIRST},{FIRST}"),
                one,
                "one operation named twice is one operation",
            ),
        ];
        for (operations, expected, case) in &cases {
            let observed = reason_for(operations).await;
            assert_eq!(
                &observed, expected,
                "OBSERVED {observed:?} for {case}; EXPECTED the FINAL words"
            );
        }
        println!(
            "a_usage_read_over_the_fact_bound_says_the_final_words_in_both_forms_cases={}",
            cases.len()
        );
    }
}

#[cfg(test)]
mod no_account_client_test {
    use super::*;
    use hv_contracts::ports::inference::{InferenceError, InferenceRefusal, InferenceRequest};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // This test measures the validator and wire response. Root tests exercise
    // kernel peer admission; the imported crate receives that decision as a port.
    struct AdmittedFixture;
    impl NativeAdmission for AdmittedFixture {
        fn admit(&self, _peer: RawFd) -> Result<NativePrincipal, String> {
            Ok(NativePrincipal::local_person(7))
        }
    }
    async fn no_account(axum::Json(request): axum::Json<InferenceRequest>) -> Response {
        let refused = super::super::validate::plan(
            &request,
            &super::super::validate::Env {
                revision: Ok(()),
                native_account: false,
                principal: "local:test",
            },
            None,
            &mut |_, _| Ok(None),
        )
        .unwrap_err();
        refusal_response(
            NativeRefusal::Inference(refused.refusal),
            refused.control,
            refused.part_index,
            &refused.detail,
        )
    }
    #[tokio::test]
    async fn no_account_connected_is_served_to_a_native_socket_client_as_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("native.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let stop = ShutdownToken::new();
        let server = tokio::spawn(serve(
            listener,
            Router::new().route(NATIVE_ROUTE_PATH, axum::routing::post(no_account)),
            Arc::new(AdmittedFixture),
            Arc::new(NativeServices::default()),
            stop.clone(),
        ));
        let body = include_str!(
            "../../../hv-contracts/tests/fixtures/ports/inference/request.unset_controls.json"
        );
        let mut client = tokio::net::UnixStream::connect(&path).await.unwrap();
        client.write_all(format!("POST {NATIVE_ROUTE_PATH} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", super::super::MEDIA_TYPE, body.len()).as_bytes()).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 409"));
        let error: InferenceError =
            serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert!(matches!(
            error,
            InferenceError::Refused {
                refusal: InferenceRefusal::NoAccountConnected,
                control: None,
                part_index: None
            }
        ));
        stop.cancel();
        server.await.unwrap().unwrap();
    }
}
