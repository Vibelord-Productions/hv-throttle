//! Lane-bus HTTP surfaces.
//!
//! Control-listener routes, ALWAYS behind [`lane_bus_auth_middleware`] in BOTH
//! router shapes (split control listener and combined single-port app) — no
//! loopback exemption — except the runtime challenge, which takes no
//! credential by design (a client proves which runtime answers BEFORE it
//! sends one):
//!
//! ```text
//! POST /v1/lanes/runtime/challenge {product,schema_epoch,credential,nonce}   (NO auth layer)
//!                                                   -> identity::challenge_handler   200 | 400 | 409 | 503
//! GET  /v1/lanes/runtime                            -> identity::runtime_handler     200 | 503 lane_runtime_unbound
//! POST /v1/lanes/runtime/handshake {product,schema_epoch,expected_install?,expected_boot_id?,operations?}
//!                                                   -> identity::handshake_handler   200 | 400 | 409 | 503
//! GET  /v1/lanes/addresses                          -> registry::addresses_handler   200 | 304 | 400 lane_query_invalid
//! GET  /v1/lanes/messages?to=&include_text=&limit=  -> inbox::get_messages_handler
//! POST /v1/lanes/messages  {to,from,text,ttl_s?}    -> inbox::post_message_handler
//! POST /v1/lanes/messages/:id/ack {to}              -> inbox::ack_handler
//! PUT  /v1/lanes/message-operations/:operation_id   -> lookup::create_handler    (lanes2 D2)
//!      {to,from,text,ttl_s?,payload_digest}            idempotent create
//! GET  /v1/lanes/message-operations/:operation_id   -> lookup::operation_handler (lanes2 D2)
//! GET  /v1/lanes/roles                              -> roles::status_handler     (lanes2 D3)
//! PUT  /v1/lanes/roles  <signed projection token>   -> roles::apply_handler      (lanes2 D3)
//! 401 lane_auth_required from the middleware (x-api-key first, then Bearer;
//!     accepts ANY managed pool token via ManagedLocalClientTokens::pool_for;
//!     server.remote_key only on GET /v1/lanes/addresses and the two
//!     authenticated runtime routes) — except 409 lane_runtime_product_mismatch
//!     for a request it cannot authenticate that declares ANOTHER product
//!     (identity::foreign_product_refusal: the x-throttle-runtime-product
//!     header, or the handshake body's product).
//! 400/409/503 lane_runtime_* from identity::bound_route_middleware on the
//!     addresses, message, message-operation and roles routes, INSIDE the
//!     auth layer, when the request declares any runtime binding header
//!     (x-throttle-runtime-product|install|schema|boot): all four or none,
//!     one to three is 400.
//! ```
//!
//! Runtime identity (Lanes 2.0 D1, INT-01): the binding reaches these routes
//! as a request extension the composition threads in. [`routes`] adds none:
//! `edge_runtime::serve` (classic and RC alike) wraps the control app it
//! builds with `identity::bind_control_app`, and an app no boot composed is
//! unbound (`503 lane_runtime_unbound`). [`routes_bound`] binds the lane-bus
//! routes to an explicit slot (embedding and tests). A port is a discovery
//! hint, never identity.
//!
//! `server.remote_key` is a read-only registry credential, never a lane
//! identity (plan condition 2: the sender is the install-derived local client
//! token of the requesting harness). It reads `GET /v1/lanes/addresses` and
//! the two authenticated runtime routes — the same operator secret already
//! reads the rest of the control plane — and every message route answers it
//! `401 lane_auth_required` with [`REMOTE_KEY_READ_ONLY`].
//!
//! [`data_plane_refusals`] is merged into every provider (data-plane) router
//! before its fallback: every method on `/v1/lanes` and `/v1/lanes/*rest`
//! answers 404 `lane_bus_control_only`. Routes alone cannot cover every
//! spelling (`/*rest` matches neither `/v1/lanes/` nor a doubled-slash or
//! percent-encoded path, and the combined single-port app keeps only the
//! eight control routes), so the shared provider fallback
//! (`proxy::proxy_handler`, both router shapes) refuses any path that
//! names `/v1/lanes` or below with the same [`CONTROL_ONLY`] site — checked
//! on the percent-decoded path with `\` read as `/`, repeated slashes
//! collapsed and `.`/`..` segments resolved (RFC 3986 remove_dot_segments),
//! AND on the WHATWG-resolved path the forwarder's own URL parser would send
//! (`/v1/./lanes/…`, `/v1/%2e/lanes/…`, `/v1/x/../lanes/…`). Message text can
//! never reach a provider through a data plane.
//!
//! `routes` is generic over the router state (its handlers read only request
//! extensions and process globals), so the private `proxy::AppState` never
//! has to leave `proxy.rs`. The `server.remote_key` comparison is constant
//! time (`throttle_base::constant_time_token_eq`), `proxy_handler` carries the
//! fallback guard above (percent-decoded, `\` as `/`, repeated slashes
//! collapsed AND dot segments resolved, plus the WHATWG-resolved spelling the
//! forwarder's own URL parser would send, any adjacent `v1`/`lanes` segment
//! pair matched ASCII case-insensitively), and the remote key is admitted on
//! the addresses route and the two authenticated runtime routes (four route
//! groups — the unauthenticated challenge, then runtime, addresses and
//! messages with one auth layer each; eight control routes in ten `.route(`
//! registrations with the two data-plane refusals). The message routes carry
//! the inbox's `DefaultBodyLimit` (`inbox::LANE_BUS_MAX_BODY_BYTES`), the
//! runtime routes the handshake's (`identity::HANDSHAKE_MAX_BODY_BYTES`) and
//! the challenge its own (`identity::CHALLENGE_MAX_BODY_BYTES`).

use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::Router;

use super::{refuse, LaneBusCaller, RefusalSite};

pub const AUTH_REQUIRED: RefusalSite = RefusalSite {
    status: 401,
    code: "lane_auth_required",
    file: "src/lane_bus/http.rs",
};

pub const CONTROL_ONLY: RefusalSite = RefusalSite {
    status: 404,
    code: "lane_bus_control_only",
    file: "src/lane_bus/http.rs",
};

pub const REFUSALS: &[RefusalSite] = &[AUTH_REQUIRED, CONTROL_ONLY];

/// The `401` a `server.remote_key` caller gets on a message route: the remote
/// key is read-only, and this names every route it does read.
pub const REMOTE_KEY_READ_ONLY: &str = "server.remote_key is a read-only credential: it reads \
     GET /v1/lanes/runtime, POST /v1/lanes/runtime/handshake and GET /v1/lanes/addresses only; \
     the message routes require this install's managed client token of the lane's harness";

/// The captured control-listener authority for the lane bus: the startup
/// managed-token snapshot plus the operator's optional `server.remote_key`.
#[derive(Clone)]
struct LaneBusAuth {
    tokens: throttle_base::ManagedLocalClientTokens,
    remote_key: Option<String>,
    install_authority: String,
    /// Whether this route group admits `server.remote_key` (the read-only
    /// addresses route only).
    admits_remote_key: bool,
}

impl LaneBusAuth {
    fn caller_for(&self, token: &str) -> Option<LaneBusCaller> {
        if token.is_empty() {
            return None;
        }
        // Constant time like every pool comparison in `pool_for`: the
        // remote-key arm leaks no prefix timing either.
        if self.remote_key.as_deref().is_some_and(|expected| {
            !expected.is_empty()
                && throttle_base::constant_time_token_eq(expected.as_bytes(), token.as_bytes())
        }) {
            return Some(LaneBusCaller {
                pool: None,
                install_authority: self.install_authority.clone(),
                via_remote_key: true,
            });
        }
        let pool = self.tokens.pool_for(token)?;
        Some(LaneBusCaller {
            pool: Some(pool.to_owned()),
            install_authority: self.install_authority.clone(),
            via_remote_key: false,
        })
    }
}

/// Control-listener lane-bus routes behind the lane-bus auth layer. They
/// carry no runtime binding of their own: the composition threads one in
/// (`identity::bind_control_app`), and without it they are unbound.
pub fn routes<S: Clone + Send + Sync + 'static>(
    tokens: throttle_base::ManagedLocalClientTokens,
    remote_key: Option<String>,
) -> Router<S> {
    lane_bus_routes(tokens, remote_key)
}

/// [`routes`] bound to an explicit runtime binding slot (`unbound` for an
/// app no boot composed).
pub fn routes_bound<S: Clone + Send + Sync + 'static>(
    tokens: throttle_base::ManagedLocalClientTokens,
    remote_key: Option<String>,
    binding: super::identity::RuntimeBindingSlot,
) -> Router<S> {
    lane_bus_routes(tokens, remote_key).layer(axum::Extension(binding))
}

fn lane_bus_routes<S: Clone + Send + Sync + 'static>(
    tokens: throttle_base::ManagedLocalClientTokens,
    remote_key: Option<String>,
) -> Router<S> {
    let install_authority = tokens
        .reserved_capacity_install_authority()
        .local_authority_id()
        .to_owned();
    let reader = LaneBusAuth {
        tokens,
        remote_key,
        install_authority,
        admits_remote_key: true,
    };
    let sender = LaneBusAuth {
        admits_remote_key: false,
        ..reader.clone()
    };
    // The challenge is the ONE lane-bus route outside the auth layer: a
    // client learns which product answers and checks the edge's keyed proof
    // BEFORE it sends any credential (TI §4). It answers the product, the
    // schema epochs and two HMACs under the credential the client NAMES,
    // never an install, a boot or credential bytes; constant work on a body
    // bounded at `CHALLENGE_MAX_BODY_BYTES`.
    let challenge_keys =
        super::identity::ChallengeKeys::new(reader.tokens.clone(), reader.remote_key.clone());
    let challenge = Router::new()
        .route(
            "/v1/lanes/runtime/challenge",
            post(super::identity::challenge_handler).with_state(challenge_keys),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            super::identity::CHALLENGE_MAX_BODY_BYTES,
        ));
    // The runtime routes publish and negotiate the binding; read-only, so
    // the reader credential set (the remote key negotiates no message
    // operation).
    let runtime = Router::new()
        .route("/v1/lanes/runtime", get(super::identity::runtime_handler))
        .route(
            "/v1/lanes/runtime/handshake",
            post(super::identity::handshake_handler),
        )
        .layer(axum::extract::DefaultBodyLimit::max(
            super::identity::HANDSHAKE_MAX_BODY_BYTES,
        ))
        .route_layer(middleware::from_fn_with_state(
            reader.clone(),
            lane_bus_auth_middleware,
        ));
    // Dependent routes: a declared binding must match this boot, checked
    // INSIDE the auth layer (route layers run outermost-last-added).
    let addresses = Router::new()
        .route(
            "/v1/lanes/addresses",
            get(super::registry::addresses_handler),
        )
        .route_layer(middleware::from_fn(super::identity::bound_route_middleware))
        .route_layer(middleware::from_fn_with_state(
            reader,
            lane_bus_auth_middleware,
        ));
    let messages = Router::new()
        .route(
            "/v1/lanes/messages",
            get(super::inbox::get_messages_handler).post(super::inbox::post_message_handler),
        )
        .route(
            "/v1/lanes/messages/:id/ack",
            post(super::inbox::ack_handler),
        )
        // lanes2 D2 (INT-07): the idempotent create (`PUT`, a route the
        // published W15 daemons do not serve, so a rolled-back daemon answers
        // 404/405 instead of minting) and the authenticated outcome lookup
        // (`GET`), as strict as the create itself.
        .route(
            "/v1/lanes/message-operations/:operation_id",
            get(super::lookup::operation_handler).put(super::lookup::create_handler),
        )
        // lanes2 D3 (INT-03): the revisioned role projection — read its
        // state, or deliver a signed projection (authenticity is the
        // projection's own Ed25519 signature against the configured anchor).
        .route(
            "/v1/lanes/roles",
            get(super::roles::status_handler).put(super::roles::apply_handler),
        )
        // A lane-bus body is at most a JSON-escaped 4 KiB text plus its
        // traces; axum's default would buffer 2 MiB before the handler runs.
        // A larger body stops buffering at the bound, and the inbox handlers
        // take the extractor's `Result` and answer the typed, counted
        // `413 lane_message_too_large`.
        .layer(axum::extract::DefaultBodyLimit::max(
            super::inbox::LANE_BUS_MAX_BODY_BYTES,
        ))
        .route_layer(middleware::from_fn(super::identity::bound_route_middleware))
        .route_layer(middleware::from_fn_with_state(
            sender,
            lane_bus_auth_middleware,
        ));
    challenge.merge(runtime).merge(addresses).merge(messages)
}

/// Reads `x-api-key` first; only when it is absent, a `Bearer` authorization
/// header. A present-but-wrong `x-api-key` is never rescued by a correct
/// Bearer (the same precedence the model-catalog control route pins).
async fn lane_bus_auth_middleware(
    State(auth): State<LaneBusAuth>,
    mut req: Request,
    next: Next,
) -> Response {
    let provided = match req.headers().get("x-api-key") {
        Some(value) => value.to_str().ok().map(str::to_owned),
        None => req
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::to_owned),
    };
    match provided.as_deref().and_then(|token| auth.caller_for(token)) {
        Some(caller) if caller.via_remote_key && !auth.admits_remote_key => {
            refuse(AUTH_REQUIRED, REMOTE_KEY_READ_ONLY)
        }
        Some(caller) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        None => {
            // INT-01: a client misconnected to the OTHER product holds only
            // that product's token, which never authenticates here; when it
            // declares that product it gets the explicit wrong-product
            // refusal (naming only this listener's product), not a 401 that
            // reads like a stale token.
            if let Some(wrong_product) = super::identity::foreign_product_refusal(req).await {
                return wrong_product;
            }
            if auth.admits_remote_key {
                refuse(
                    AUTH_REQUIRED,
                    "the lane registry requires this install's managed client token or \
                     server.remote_key (x-api-key, else Authorization: Bearer)",
                )
            } else {
                refuse(
                    AUTH_REQUIRED,
                    "the lane message routes require this install's managed client token \
                     (x-api-key, else Authorization: Bearer)",
                )
            }
        }
    }
}

/// Data-plane refusal routes: merged into every provider router BEFORE its
/// fallback so no `/v1/lanes*` request is ever forwarded upstream.
pub fn data_plane_refusals<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/v1/lanes", any(control_only_handler))
        .route("/v1/lanes/*rest", any(control_only_handler))
}

async fn control_only_handler() -> Response {
    refuse(
        CONTROL_ONLY,
        "the lane bus is served only on the control listener; a provider listener never \
         forwards /v1/lanes",
    )
}
