//! The native route's local socket (BEY-7522 wave 1 PR 3; operator ruling of
//! 8 November 20:20 UTC, "all credentials and inference is handled by
//! throttle, never rocket or lanes"; one-bus design, section 2).
//!
//! The composition root binds the socket through the OS-primitive leaf (the
//! `0700` directory and the `0600` socket) and decides who it admits
//! ([`NativeAdmission`], from the connection's peer credentials). [`serve`]
//! asks that decision for every accepted connection **before reading any
//! byte of it**: a refused peer gets one typed `403 native_peer_not_admitted`
//! response and the connection closes. An admitted connection is served as
//! HTTP with a [`NativeConnection`] extension on every request, through a
//! gate that passes only `POST` [`NATIVE_ROUTE_PATH`](super::NATIVE_ROUTE_PATH)
//! and `GET` [`CATALOG_PATH`](super::CATALOG_PATH) under the
//! `hv.inference/1` media type (`404 native_route_unknown_path` for any other
//! path) and refuses any credential header (`400 local_socket_credential_presented`).
//! The other routes of the listener's app never answer on the socket.

use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::Router;
use tokio::io::AsyncWriteExt as _;
use tokio_util::sync::CancellationToken;

/// The token that stops [`serve`], re-exported so a composition root names it
/// without its own edge to the crate that defines it.
pub use tokio_util::sync::CancellationToken as ShutdownToken;

use super::{
    accepts_v1, presents_credential, refusal_body, refusal_response, CredentialRouteRefusal,
    NativeConnection, NativePrincipal, NativeRefusal, NativeServices, CATALOG_PATH,
    CREDENTIAL_LEASE_PATH as PARENT_CREDENTIAL_LEASE_PATH, MEDIA_TYPE, NATIVE_ROUTE_PATH,
};

/// The bounded owner-socket usage read and its journal sibling.
pub const USAGE_PATH: &str = "/hv.inference/1/usage";
pub const USAGE_JOURNAL_PATH: &str = "/hv.inference/1/usage/journal";

/// The GraphLake lease route on the owner socket.
pub const CREDENTIAL_LEASE_PATH: &str = PARENT_CREDENTIAL_LEASE_PATH;

/// Who the socket admits. The composition root implements it from the
/// connection's peer credentials; it decides before any byte is read.
pub trait NativeAdmission: Send + Sync + 'static {
    /// Optional account authority, created once per admitted connection.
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

#[derive(Clone)]
struct AccountSession(Arc<dyn AccountConnectSession>);

async fn account_connect(request: Request) -> Response {
    let Some(session) = request.extensions().get::<AccountSession>().cloned() else {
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
    let response = session.0.handle(message).await;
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
    let result = tokio::task::spawn_blocking(move || sink.read(&scope, &operations)).await;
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
    let result = tokio::task::spawn_blocking(move || sink.journal(&operations)).await;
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
async fn refuse_peer(mut stream: tokio::net::UnixStream, detail: String) {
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
    let gated = app
        .route(ACCOUNT_CONNECT_PATH, axum::routing::post(account_connect))
        .route(CREDENTIAL_LEASE_PATH, axum::routing::post(credential_lease))
        .route(USAGE_PATH, axum::routing::get(usage_read))
        .route(USAGE_JOURNAL_PATH, axum::routing::get(usage_journal))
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
                        tracing::warn!(%detail, "native socket peer refused before any byte was read");
                        connections.spawn(refuse_peer(stream, detail));
                        continue;
                    }
                };
                let account = stream.as_fd().try_clone_to_owned().ok()
                    .and_then(|peer| admission.account_connect(peer));
                let app = gated.clone().layer(axum::Extension(NativeConnection {
                    principal,
                    services: services.clone(),
                }));
                let app = match account {
                    Some(account) => app.layer(axum::Extension(AccountSession(account))),
                    None => app,
                };
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let builder =
                        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                    let connection = builder.serve_connection(io, service);
                    tokio::pin!(connection);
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
        tokio::spawn(serve(
            listener,
            app,
            Arc::new(admission),
            Arc::new(NativeServices::default()),
            shutdown.clone(),
        ));
        (dir, path, shutdown)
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
