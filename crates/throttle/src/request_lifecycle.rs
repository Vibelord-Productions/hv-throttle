//! Shared graceful drain with an active cancellation boundary. Accepted I/O,
//! handlers and bodies share a deadline; outer server tasks are always joined.
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
static CANCELLATION_WAITERS: AtomicUsize = AtomicUsize::new(0);

#[derive(Clone)]
pub struct RequestLifecycle {
    stop: CancellationToken,
    force: CancellationToken,
    active: Arc<AtomicUsize>,
    changed: Arc<Notify>,
    grace: Duration,
    /// Lanes 2.0 INT-09 accepted-connection bound for one listener
    /// (`[server.ingress].max_connections`, raised to the pool's own
    /// admission bound). `None` = unbounded (the control plane and the
    /// Shannon gateway keep their own admission).
    connection_bound: Option<ConnectionBound>,
}

/// How long a bounded listener lets a connection sit without a complete
/// request head: before its first byte (version detection has no timer of
/// its own), while its headers arrive, and idle between keep-alive requests.
/// A silent or idle socket therefore returns its slot within this time.
pub const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Sockets a bounded listener may be answering with
/// `ingress_connections_saturated` at once; past it, further sockets wait in
/// the kernel backlog until a slot or a refusal frees.
const BOUND_REFUSALS_IN_FLIGHT: usize = 64;
/// One at-bound refusal (write, half-close, bounded drain) never outlives
/// this.
const BOUND_REFUSAL_DEADLINE: Duration = Duration::from_secs(2);
/// Request bytes an at-bound refusal reads and discards after half-closing,
/// so closing the socket does not reset the connection under the response.
const BOUND_REFUSAL_DRAIN_BYTES: usize = 64 * 1024;

/// One bounded listener's accepted-connection policy (INT-09).
#[derive(Clone)]
struct ConnectionBound {
    slots: Arc<tokio::sync::Semaphore>,
    refusals: Arc<tokio::sync::Semaphore>,
    idle_timeout: Duration,
    retry_after_secs: u64,
}
struct RequestLease(RequestLifecycle);
impl Drop for RequestLease {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}
#[derive(Clone)]
pub(crate) struct ForcedCancellation(pub CancellationToken);

/// Leave cleanup headroom inside the supervisor's hard kill horizon.
pub fn active_drain_grace(configured: Duration, supervisor: Duration) -> Duration {
    configured.min(supervisor.saturating_sub(Duration::from_secs(5).min(supervisor / 3)))
}
impl RequestLifecycle {
    pub fn new(stop: CancellationToken, configured: Duration, supervisor: Duration) -> Self {
        Self {
            stop,
            force: CancellationToken::new(),
            active: Arc::new(AtomicUsize::new(0)),
            changed: Arc::new(Notify::new()),
            grace: active_drain_grace(configured, supervisor),
            connection_bound: None,
        }
    }
    /// Bound the connections ONE listener holds open (INT-09). A slot is
    /// held for a connection's life, and a connection that sends no complete
    /// request head within [`CONNECTION_IDLE_TIMEOUT`] (silent, slow headers,
    /// idle keep-alive) is closed, so idle sockets cannot pin the bound. At
    /// the bound a new socket is answered with a typed
    /// `503 ingress_connections_saturated` (`Retry-After`) and closed, never
    /// left hanging; only past [`BOUND_REFUSALS_IN_FLIGHT`] concurrent
    /// refusals do further sockets wait in the kernel backlog. Each listener
    /// clone gets its own slots.
    pub fn with_connection_limit(mut self, max_connections: usize, retry_after_secs: u64) -> Self {
        self.connection_bound = Some(ConnectionBound {
            slots: Arc::new(tokio::sync::Semaphore::new(max_connections.max(1))),
            refusals: Arc::new(tokio::sync::Semaphore::new(BOUND_REFUSALS_IN_FLIGHT)),
            idle_timeout: CONNECTION_IDLE_TIMEOUT,
            retry_after_secs,
        });
        self
    }
    /// Override the bounded listener's idle timeout (tests).
    pub fn with_connection_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        if let Some(bound) = self.connection_bound.as_mut() {
            bound.idle_timeout = idle_timeout;
        }
        self
    }
    /// Free accepted-connection slots, when bounded (tests, diagnostics).
    pub fn available_connection_slots(&self) -> Option<usize> {
        self.connection_bound
            .as_ref()
            .map(|bound| bound.slots.available_permits())
    }
    pub fn force_token(&self) -> CancellationToken {
        self.force.clone()
    }
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
    pub async fn drive_deadline(&self) {
        self.stop.cancelled().await;
        tokio::time::sleep(self.grace).await;
        tracing::info!(
            active_requests = self.active(),
            "shutdown drain deadline: cancelling accepted I/O, handlers and bodies"
        );
        self.force.cancel();
    }
    pub async fn drain_requests(&self) {
        loop {
            let wake = self.changed.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            if self.active() == 0 {
                return;
            }
            wake.await;
        }
    }
    fn lease(&self) -> RequestLease {
        self.active.fetch_add(1, Ordering::AcqRel);
        RequestLease(self.clone())
    }
}

async fn request_owner(
    State(lifecycle): State<RequestLifecycle>,
    mut req: Request,
    next: Next,
) -> Response {
    let lease = lifecycle.lease();
    req.extensions_mut()
        .insert(ForcedCancellation(lifecycle.force_token()));
    req.extensions_mut()
        .insert(crate::request_timing::RequestTiming::with_cancellation(
            Some(lifecycle.force_token()),
        ));
    let response = tokio::select! {
        biased;
        _ = lifecycle.force.cancelled() => {
            tracing::info!(cancellation_origin = "shutdown", "accepted request cancelled during shutdown");
            return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
        },
        response = next.run(req) => response,
    };
    let (parts, body) = response.into_parts();
    // Drop the inner body at cancellation, even when it isn't being polled by
    // a stalled socket consumer. CancellableIo wakes the connection in that case.
    Response::from_parts(parts, response_body(body, lifecycle, lease))
}

fn response_body(body: Body, lifecycle: RequestLifecycle, lease: RequestLease) -> Body {
    let stream = async_stream::stream! {
        use futures_util::StreamExt;
        let _lease = lease;
        let mut body = body.into_data_stream();
        let cancellation = cancellation_future(&lifecycle.force);
        tokio::pin!(cancellation);
        loop {
            let frame = tokio::select! {
                biased;
                _ = &mut cancellation => Some(Err(axum::Error::new(io::Error::new(io::ErrorKind::Interrupted, "shutdown cancellation")))),
                frame = body.next() => frame,
            };
            match frame {
                Some(frame) => {
                    let failed = frame.is_err();
                    yield frame;
                    if failed { break; }
                },
                None => break,
            }
        }
    };
    Body::from_stream(stream)
}

/// Axum 0.7 accepts a concrete TcpListener. Use the same Hyper connection
/// builder explicitly so cancellation also owns accepted sockets and HTTP/2
/// stream tasks; never abort an outer Axum driver and detach its connections.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    lifecycle: RequestLifecycle,
) -> io::Result<()> {
    let mut lifecycle = lifecycle;
    lifecycle.stop = lifecycle.stop.child_token();
    lifecycle.force = lifecycle.force.child_token();
    let local_deadline = tokio::spawn({
        let lifecycle = lifecycle.clone();
        async move { lifecycle.drive_deadline().await }
    });
    let app = app.layer(axum::middleware::from_fn_with_state(
        lifecycle.clone(),
        request_owner,
    ));
    let mut connections = tokio::task::JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = lifecycle.stop.cancelled() => break Ok(()),
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result { tracing::warn!(%error, "accepted connection task failed"); }
            },
            accepted = accept_within_limit(&listener, lifecycle.connection_bound.as_ref()) => {
                let (socket, connection_slot) = match accepted {
                    Ok(Accepted::Served(socket, slot)) => (socket, slot),
                    Ok(Accepted::Refused(socket, refusal)) => {
                        let retry_after = lifecycle
                            .connection_bound
                            .as_ref()
                            .map_or(1, |bound| bound.retry_after_secs);
                        connections.spawn(async move {
                            let _refusal = refusal;
                            refuse_at_bound(socket, retry_after).await;
                        });
                        continue;
                    }
                    Err(error) => {
                        // Preserve Axum's accept policy: peer connection errors
                        // are transient, and resource errors retry after one
                        // second. The stop token still interrupts that wait.
                        if !matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset) {
                            tracing::error!(%error, "accept error");
                            tokio::select! {
                                biased;
                                _ = lifecycle.stop.cancelled() => break Ok(()),
                                _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                            }
                        }
                        continue;
                    }
                };
                let app = app.clone();
                let lifecycle = lifecycle.clone();
                connections.spawn(async move {
                    // INT-09: the slot is held for the connection's whole life.
                    let _connection_slot = connection_slot;
                    let idle_timeout = lifecycle
                        .connection_bound
                        .as_ref()
                        .map(|bound| bound.idle_timeout);
                    if let Some(idle_timeout) = idle_timeout {
                        // Version detection reads the first bytes with no
                        // timer: a socket that never speaks is closed here,
                        // returning its slot.
                        if !first_byte_within(&socket, idle_timeout).await {
                            return;
                        }
                    }
                    let io = hyper_util::rt::TokioIo::new(CancellableIo::new(socket, lifecycle.force_token()));
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let mut builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                    if let Some(idle_timeout) = idle_timeout {
                        // HTTP/1 header-read deadline (needs a timer): covers
                        // slow headers AND the idle wait for the next request
                        // on a keep-alive connection.
                        builder
                            .http1()
                            .timer(hyper_util::rt::TokioTimer::new())
                            .header_read_timeout(idle_timeout);
                    }
                    let connection = builder.serve_connection_with_upgrades(io, service);
                    tokio::pin!(connection);
                    tokio::select! {
                        result = connection.as_mut() => { if let Err(error) = result { tracing::debug!(%error, "accepted connection closed"); } },
                        _ = lifecycle.stop.cancelled() => {
                            connection.as_mut().graceful_shutdown();
                            if let Err(error) = connection.await { tracing::debug!(%error, "accepted connection drain closed"); }
                        }
                    }
                });
            }
        }
    };
    drop(listener);
    // An accept error closes this listener; the composition root decides
    // whether it stops siblings (the optional gateway has an isolated owner).
    lifecycle.stop.cancel();
    while connections.join_next().await.is_some() {}
    lifecycle.force.cancel(); // close any HTTP/2 descendants after their socket is gone
    local_deadline.abort();
    let _ = local_deadline.await;
    result
}

/// One accepted socket: served under its slot, or refused at the bound.
enum Accepted {
    Served(TcpStream, Option<tokio::sync::OwnedSemaphorePermit>),
    Refused(TcpStream, tokio::sync::OwnedSemaphorePermit),
}

/// Accept one connection (INT-09). Below the bound it takes a slot and is
/// served; at the bound it is accepted only to be refused explicitly
/// (holding a refusal permit). The listener accepts only while a slot or a
/// refusal permit is free — with both exhausted, sockets queue in the kernel
/// backlog — and holds neither while it waits, so the free-slot count is
/// exactly the bound minus the open connections.
async fn accept_within_limit(
    listener: &TcpListener,
    bound: Option<&ConnectionBound>,
) -> io::Result<Accepted> {
    let Some(bound) = bound else {
        let (socket, _) = listener.accept().await?;
        configure_accepted_socket(&socket)?;
        return Ok(Accepted::Served(socket, None));
    };
    let closed = || io::Error::other("connection slots closed");
    if bound.slots.available_permits() == 0 && bound.refusals.available_permits() == 0 {
        tokio::select! {
            slot = bound.slots.acquire() => drop(slot.map_err(|_| closed())?),
            refusal = bound.refusals.acquire() => drop(refusal.map_err(|_| closed())?),
        }
    }
    let (socket, _) = listener.accept().await?;
    configure_accepted_socket(&socket)?;
    if let Ok(slot) = Arc::clone(&bound.slots).try_acquire_owned() {
        return Ok(Accepted::Served(socket, Some(slot)));
    }
    if let Ok(refusal) = Arc::clone(&bound.refusals).try_acquire_owned() {
        return Ok(Accepted::Refused(socket, refusal));
    }
    // Both budgets were taken between the wait and the accept: hold this one
    // socket until either frees.
    tokio::select! {
        slot = Arc::clone(&bound.slots).acquire_owned() => {
            Ok(Accepted::Served(socket, Some(slot.map_err(|_| closed())?)))
        }
        refusal = Arc::clone(&bound.refusals).acquire_owned() => {
            Ok(Accepted::Refused(socket, refusal.map_err(|_| closed())?))
        }
    }
}

trait AcceptedSocket {
    fn set_nodelay_if_supported(&self) -> io::Result<()>;
}

impl AcceptedSocket for TcpStream {
    fn set_nodelay_if_supported(&self) -> io::Result<()> {
        self.set_nodelay(true)
    }
}

#[cfg(unix)]
impl AcceptedSocket for tokio::net::UnixStream {
    fn set_nodelay_if_supported(&self) -> io::Result<()> {
        Ok(())
    }
}

fn configure_accepted_socket<S: AcceptedSocket>(socket: &S) -> io::Result<()> {
    socket.set_nodelay_if_supported()
}

fn cancellation_future(token: &CancellationToken) -> impl Future<Output = ()> + Send + 'static {
    #[cfg(test)]
    CANCELLATION_WAITERS.fetch_add(1, Ordering::Relaxed);
    token.clone().cancelled_owned()
}

/// Whether the client sent at least one byte (or closed) within `timeout`.
async fn first_byte_within(socket: &TcpStream, timeout: Duration) -> bool {
    let mut probe = [0u8; 1];
    matches!(
        tokio::time::timeout(timeout, socket.peek(&mut probe)).await,
        Ok(Ok(read)) if read > 0
    )
}

/// Answer a socket accepted past the bound with the typed
/// `ingress_connections_saturated` refusal, half-close, and drain a bounded
/// amount of the client's request so closing does not reset the connection
/// under the response. The whole exchange is bounded by
/// [`BOUND_REFUSAL_DEADLINE`].
async fn refuse_at_bound(socket: TcpStream, retry_after_secs: u64) {
    let response =
        crate::ingress_manifest::IngressRefusal::ConnectionsSaturated.raw_http1(retry_after_secs);
    tracing::warn!(
        code = "ingress_connections_saturated",
        "provider listener at its accepted-connection bound: refusing a new connection"
    );
    let exchange = async move {
        let mut socket = socket;
        socket.write_all(&response).await?;
        socket.shutdown().await?;
        let mut sink = [0u8; 4096];
        let mut drained = 0usize;
        while drained < BOUND_REFUSAL_DRAIN_BYTES {
            match socket.read(&mut sink).await? {
                0 => break,
                read => drained += read,
            }
        }
        io::Result::Ok(())
    };
    let _ = tokio::time::timeout(BOUND_REFUSAL_DEADLINE, exchange).await;
}

struct CancellableIo {
    socket: TcpStream,
    cancelled: Pin<Box<dyn Future<Output = ()> + Send>>,
}
impl CancellableIo {
    fn new(socket: TcpStream, force: CancellationToken) -> Self {
        Self {
            socket,
            cancelled: Box::pin(force.cancelled_owned()),
        }
    }
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "shutdown cancellation",
            ))
        } else {
            Ok(())
        }
    }
}
impl AsyncRead for CancellableIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(error) = self.check(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}
impl AsyncWrite for CancellableIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(error) = self.check(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(error) = self.check(cx) {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    /// Read from `socket` until `done` holds for the bytes so far, EOF, or
    /// `wait` passes; returns the bytes and whether EOF was seen.
    async fn read_until(
        socket: &mut TcpStream,
        wait: Duration,
        done: impl Fn(&[u8]) -> bool,
    ) -> (Vec<u8>, bool) {
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + wait;
        let mut chunk = [0u8; 1024];
        loop {
            if done(&seen) {
                return (seen, false);
            }
            match tokio::time::timeout_at(deadline, socket.read(&mut chunk)).await {
                Ok(Ok(0)) => return (seen, true),
                Ok(Ok(read)) => seen.extend_from_slice(&chunk[..read]),
                Ok(Err(_)) => return (seen, true),
                Err(_) => return (seen, false),
            }
        }
    }

    /// A complete response: the chunked "served" body's last chunk, or the
    /// refusal's JSON body (content-length framed).
    fn response_complete(bytes: &[u8]) -> bool {
        let text = String::from_utf8_lossy(bytes);
        text.contains("\r\n\r\n") && (text.ends_with("\r\n0\r\n\r\n") || text.ends_with('}'))
    }

    const GET: &[u8] = b"GET / HTTP/1.1\r\nhost: bound\r\n\r\n";

    #[tokio::test]
    async fn accepted_loopback_tcp_streams_enable_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let accepted = accept_within_limit(&listener, None).await.unwrap();
        let Accepted::Served(socket, None) = accepted else {
            panic!("unbounded accept must serve the socket");
        };
        assert!(socket.nodelay().unwrap());
        drop(client);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn accepted_unix_streams_use_the_same_socket_setup_without_error() {
        let path = std::env::temp_dir().join(format!(
            "throttle-request-lifecycle-{}.sock",
            uuid::Uuid::new_v4()
        ));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let client_path = path.clone();
        let client =
            tokio::spawn(async move { tokio::net::UnixStream::connect(client_path).await });
        let (socket, _) = listener.accept().await.unwrap();
        configure_accepted_socket(&socket).unwrap();
        client.await.unwrap().unwrap();
        drop(listener);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn request_response_uses_one_cancellation_waiter_for_many_frames() {
        CANCELLATION_WAITERS.store(0, Ordering::Relaxed);
        let lifecycle = RequestLifecycle::new(
            CancellationToken::new(),
            Duration::from_secs(5),
            Duration::from_secs(30),
        );
        let frames = futures_util::stream::iter(
            (0..32).map(|_| Ok::<_, axum::Error>(bytes::Bytes::from_static(b"frame"))),
        );
        let body = Body::from_stream(frames);
        let stream = response_body(body, lifecycle.clone(), lifecycle.lease());
        let mut stream = stream.into_data_stream();
        let mut count = 0;
        while stream.next().await.is_some() {
            count += 1;
        }
        let waiters = CANCELLATION_WAITERS.load(Ordering::Relaxed);
        println!("cancellation waiters: {waiters}");
        assert_eq!(count, 32);
        assert_eq!(waiters, 1);
    }

    /// INT-09: idle sockets cannot pin a bounded listener. At the bound a new
    /// client gets a typed, explicit 503 at once (never a silent backlog);
    /// silent sockets and an idle keep-alive connection are closed within
    /// the idle timeout, their slots return, and a new request is served.
    #[tokio::test]
    async fn a_bounded_listener_refuses_explicitly_and_reclaims_idle_sockets() {
        let idle = Duration::from_millis(400);
        let lifecycle = RequestLifecycle::new(
            CancellationToken::new(),
            Duration::from_secs(5),
            Duration::from_secs(30),
        )
        .with_connection_limit(2, 7)
        .with_connection_idle_timeout(idle);
        let probe = lifecycle.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/", axum::routing::get(|| async { "served" }));
        let server = tokio::spawn(serve(listener, app, lifecycle));

        // One keep-alive connection serves a request, then sits idle; one
        // socket never speaks. Both hold slots.
        let mut keep_alive = TcpStream::connect(addr).await.unwrap();
        keep_alive.write_all(GET).await.unwrap();
        let (first, _) =
            read_until(&mut keep_alive, Duration::from_secs(2), response_complete).await;
        assert!(
            String::from_utf8_lossy(&first).starts_with("HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&first)
        );
        let mut silent = TcpStream::connect(addr).await.unwrap();
        let held = tokio::time::Instant::now();
        while probe.available_connection_slots() != Some(0) {
            assert!(held.elapsed() < Duration::from_secs(2), "both slots held");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // At the bound: an explicit, typed refusal, well inside the idle
        // timeout — not a hang in the kernel backlog.
        let started = tokio::time::Instant::now();
        let mut refused = TcpStream::connect(addr).await.unwrap();
        refused.write_all(GET).await.unwrap();
        let (bytes, _) = read_until(&mut refused, Duration::from_secs(2), response_complete).await;
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 503"), "{text}");
        assert!(
            text.contains("x-throttle-refusal: ingress_connections_saturated"),
            "{text}"
        );
        assert!(text.contains("retry-after: 7"), "{text}");
        assert!(
            started.elapsed() < idle,
            "refused at once, not after a slot freed"
        );

        // The silent socket and the idle keep-alive connection are closed by
        // the server within the idle timeout, returning their slots.
        let (_, silent_closed) = read_until(&mut silent, idle * 4, |_| false).await;
        assert!(silent_closed, "a socket that never speaks is closed");
        let (_, idle_closed) = read_until(&mut keep_alive, idle * 4, |_| false).await;
        assert!(idle_closed, "an idle keep-alive connection is closed");
        let reclaimed = tokio::time::Instant::now();
        while probe.available_connection_slots() != Some(2) {
            assert!(
                reclaimed.elapsed() < Duration::from_secs(2),
                "slots returned"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // A new client is served again.
        let mut fresh = TcpStream::connect(addr).await.unwrap();
        fresh.write_all(GET).await.unwrap();
        let (bytes, _) = read_until(&mut fresh, Duration::from_secs(2), response_complete).await;
        assert!(String::from_utf8_lossy(&bytes).starts_with("HTTP/1.1 200"));
        server.abort();
    }

    /// The raw at-bound refusal carries exactly the typed refusal's code,
    /// status and body.
    #[test]
    fn the_raw_refusal_matches_the_typed_ingress_refusal() {
        let raw = crate::ingress_manifest::IngressRefusal::ConnectionsSaturated.raw_http1(3);
        let text = String::from_utf8(raw).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(head.contains(&format!("content-length: {}", body.len())));
        assert!(head.contains("connection: close"));
        let value: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(value["error"]["code"], "ingress_connections_saturated");
    }

    #[test]
    fn drain_leaves_cleanup_headroom() {
        assert_eq!(
            active_drain_grace(Duration::from_secs(45), Duration::from_secs(30)),
            Duration::from_secs(25)
        );
        assert_eq!(
            active_drain_grace(Duration::from_secs(2), Duration::from_secs(30)),
            Duration::from_secs(2)
        );
        assert_eq!(
            active_drain_grace(Duration::from_secs(45), Duration::from_secs(3)),
            Duration::from_secs(2)
        );
    }
}
