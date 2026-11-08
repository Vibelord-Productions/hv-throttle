//! QI-08 — ingress pressure (Lanes 2.0 TI §7 INT-09, §11; plan lane D4,
//! BEY-6988).
//!
//! Large declared-length and chunked bodies arriving at once plateau within
//! the `[server.ingress]` manifest BEFORE provider admission: a declared
//! length is reserved before a byte is read, chunked frames are charged as
//! they arrive, the in-flight body count and the byte budget refuse before a
//! limit is crossed (the body is never completed), the essential reserve
//! still admits a body-less read, a parse that misses its deadline is
//! refused and releases its reservation only when the parse really ends, and
//! a disconnect mid-body releases everything. The recording upstream counts
//! zero hits for every refused or stalled body; each arm ends with a positive
//! control that dispatches through the same app.
//!
//! The parsed tree is reserved at its STRUCTURAL bound, so a small body whose
//! `Value` tree would dwarf the budget is refused 413 before parsing; a
//! timed-out parse keeps the body bytes it still reads and its tree
//! reservation charged until it really ends; and `/v1/chat/completions`
//! parses through the same governor on one stream.
//!
//! Sabotage legs (run in the managed job, each must turn this file red):
//! * charge bytes after parse — the body is buffered uncharged and only
//!   charged once it is complete, so a stalled upload holds memory the ledger
//!   never sees;
//! * factor-only reservation — the tree reservation ignores the structural
//!   bound (`body.len() * parse_expansion_factor` only);
//! * drop the reservation on timeout — a timed-out parse releases its body
//!   and tree charge while the worker still runs;
//! * ungoverned compatibility parse — `/v1/chat/completions` parses the
//!   OpenAI body inline, outside the governor;
//! * no pool registration — the stream bounds stay at the configured share,
//!   so one credential filling its pool is refused 503 instead of parking.

mod lanes2_d4_support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Duration;

use lanes2_d4_support::*;
use throttle::ingress_manifest::IngressManifest;

const WAIT: Duration = Duration::from_secs(10);

/// 3 bodies in flight, 1 MiB of bytes (64 KiB of it reserved for essential
/// requests), 400 KiB per body, a 1x parse reservation.
fn qi08_manifest() -> IngressManifest {
    IngressManifest {
        profile: "qi08".to_owned(),
        max_request_streams: 16,
        max_streams_per_principal: 16,
        max_inflight_bodies: 3,
        max_body_bytes: 400 * KIB,
        max_retained_bytes: 1024 * KIB,
        max_retained_bytes_per_principal: 1024 * KIB,
        parse_expansion_factor: 1,
        inline_parse_max_bytes: 16 * KIB,
        parse_workers: 1,
        parse_queue: 4,
        body_read_timeout_ms: 30_000,
        parse_timeout_ms: 30_000,
        essential_reserve_streams: 2,
        essential_reserve_bytes: 64 * KIB,
        retry_after_secs: 1,
        ..IngressManifest::dev_profile()
    }
}

async fn app_with(recorder: &Recorder, manifest: IngressManifest) -> App {
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    // The pool's own outstanding bound (in flight + queue) is 2, so the
    // manifest's stream bounds below are not raised above what they say.
    config.pools.codex.traffic_control.max_in_flight = 1;
    config.pools.codex.traffic_control.queue_capacity = 1;
    with_ingress(&mut config, manifest);
    App::serve(config, None).await
}

/// A JSON body of about `len` bytes whose `input` string is all escapes:
/// slow to parse, but its tree is only about twice the body.
fn escaped_body(len: usize) -> String {
    let mut body = String::from("{\"model\":\"gpt-6-astra\",\"stream\":true,\"input\":\"");
    while body.len() + 2 < len {
        body.push_str("\\n");
    }
    body.push_str("\"}");
    body
}

/// Send 64 KiB chunks one at a time (at most `chunks`), returning the
/// response as soon as one arrives, so no more unread data piles up behind a
/// refusal than one chunk.
async fn send_until_refused(upload: &mut RawUpload, chunks: usize) -> RawResponse {
    for _ in 0..chunks {
        upload.send_chunk(&[b' '; 64 * KIB]).await;
        if let Some(response) = upload.response_within(Duration::from_millis(300)).await {
            return response;
        }
    }
    upload
        .response_within(WAIT)
        .await
        .expect("a mid-body refusal")
}

async fn positive_control(app: &App, recorder: &Recorder) {
    let before = recorder.hits();
    let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), None).await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), before + 1, "{:?}", recorder.seen());
    let settled = app
        .ingress_until(WAIT, |s| s.streams == 0 && s.retained_bytes == 0)
        .await;
    assert_eq!(
        (settled.streams, settled.bodies, settled.retained_bytes),
        (0, 0, 0),
        "a completed response releases its charge: {settled:?}"
    );
}

#[tokio::test]
async fn a_rejected_header_cannot_split_the_authenticated_ingress_share() {
    use tokio::io::AsyncWriteExt;

    let recorder = Recorder::bind(always_ok()).await;
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    config.server.remote_key = Some(CLIENT_TOKEN.to_owned());
    // The ingress governor raises its stream bounds to the served pool's
    // outstanding bound. Keep this fixture's effective per-principal share
    // small and explicit so the identity assertion remains deterministic.
    config.pools.codex.traffic_control.max_in_flight = 1;
    config.pools.codex.traffic_control.queue_capacity = 1;
    let mut manifest = qi08_manifest();
    manifest.max_streams_per_principal = 2;
    // The pool-derived principal floor includes the essential reserve.
    // This identity detector needs exactly the two ordinary pool streams;
    // the independent pressure test below exercises the essential reserve.
    manifest.essential_reserve_streams = 0;
    with_ingress(&mut config, manifest);
    let app = App::serve(config, None).await;

    // Hold the authenticated principal's two streams with incomplete bodies.
    // The secondary headers did not authenticate either request.
    let mut held_a = tokio::net::TcpStream::connect(app.addr).await.unwrap();
    held_a.write_all(format!(
        "POST {CODEX_PATH} HTTP/1.1\r\nhost: {}\r\nauthorization: Bearer {CLIENT_TOKEN}\r\nx-api-key: rejected-one\r\ncontent-length: 1024\r\n\r\n ",
        app.addr
    ).as_bytes()).await.unwrap();
    let mut held_b = tokio::net::TcpStream::connect(app.addr).await.unwrap();
    held_b.write_all(format!(
        "POST {CODEX_PATH} HTTP/1.1\r\nhost: {}\r\nauthorization: Bearer {CLIENT_TOKEN}\r\nx-api-key: rejected-two\r\ncontent-length: 1024\r\n\r\n ",
        app.addr
    ).as_bytes()).await.unwrap();
    let snapshot = app.ingress_until(WAIT, |s| s.bodies == 2).await;
    assert_eq!((snapshot.streams, snapshot.bodies), (2, 2), "{snapshot:?}");

    let request = || {
        reqwest::Client::new()
            .post(format!("{}{CODEX_PATH}", app.url))
            .bearer_auth(CLIENT_TOKEN)
            .header("x-api-key", "rejected-three")
            .json(&serde_json::json!({"model": SUB_MODEL, "stream": true, "input": "hi"}))
    };
    let (status, code, doc) = refusal(request().send().await.unwrap()).await;
    assert_eq!(
        (status, code.as_deref()),
        (503, Some("ingress_principal_share")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0);

    drop(held_a);
    drop(held_b);
    let settled = app.ingress_until(WAIT, |s| s.streams == 0).await;
    assert_eq!(
        (settled.streams, settled.retained_bytes),
        (0, 0),
        "{settled:?}"
    );
    let response = request().send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await.unwrap();
    assert_eq!(
        recorder.hits(),
        1,
        "the same request dispatches after release"
    );
}

#[tokio::test]
async fn simultaneous_declared_and_chunked_bodies_plateau_within_the_manifest_before_provider_admission(
) {
    let recorder = Recorder::bind(always_ok()).await;
    let manifest = qi08_manifest();
    let general_bytes = manifest.max_retained_bytes - manifest.essential_reserve_bytes;
    let app = app_with(&recorder, manifest.clone()).await;

    // Two large declared-length uploads that stall after 1 KiB: each length
    // is reserved in full before any byte is read.
    let mut large_a = RawUpload::start(app.addr, CODEX_PATH, CLIENT_TOKEN, Some(400 * KIB)).await;
    large_a.send(&[b' '; KIB]).await;
    let mut large_b = RawUpload::start(app.addr, CODEX_PATH, other_token(), Some(400 * KIB)).await;
    large_b.send(&[b' '; KIB]).await;
    let snapshot = app
        .ingress_until(WAIT, |s| s.bodies == 2 && s.retained_bytes == 800 * KIB)
        .await;
    assert_eq!(
        (snapshot.bodies, snapshot.retained_bytes),
        (2, 800 * KIB),
        "declared lengths are reserved before reading: {snapshot:?}"
    );

    // A chunked upload is charged frame by frame as it arrives.
    let mut chunked = RawUpload::start(app.addr, CODEX_PATH, CLIENT_TOKEN, None).await;
    chunked.send_chunk(&[b' '; 64 * KIB]).await;
    chunked.send_chunk(&[b' '; 64 * KIB]).await;
    let snapshot = app
        .ingress_until(WAIT, |s| s.bodies == 3 && s.retained_bytes == 928 * KIB)
        .await;
    assert_eq!(
        (snapshot.bodies, snapshot.retained_bytes),
        (3, 928 * KIB),
        "chunked bytes are charged as received: {snapshot:?}"
    );

    // A fourth body while three are in flight: refused at once, unread.
    let mut fourth = RawUpload::start(app.addr, CODEX_PATH, other_token(), Some(KIB)).await;
    fourth.send(&json_body_of_len(SUB_MODEL, KIB)).await;
    let refused = fourth
        .response_within(WAIT)
        .await
        .expect("an immediate refusal");
    assert_eq!(refused.status, 503, "{refused:?}");
    assert_eq!(
        refused.refusal().as_deref(),
        Some("ingress_bodies_saturated")
    );
    assert_eq!(refused.header("retry-after").as_deref(), Some("1"));

    // The chunked upload keeps sending: it is refused BEFORE the general
    // byte budget is crossed, while its body is still incomplete. Stop
    // sending as soon as the refusal arrives.
    let refused = send_until_refused(&mut chunked, 4).await;
    assert_eq!(refused.status, 503, "{refused:?}");
    assert_eq!(
        refused.refusal().as_deref(),
        Some("ingress_bytes_saturated")
    );

    let snapshot = app.ingress();
    assert!(
        snapshot.peak_retained_bytes <= general_bytes,
        "retained bytes plateaued within the manifest: {snapshot:?}"
    );
    assert!(snapshot.peak_bodies <= 3, "{snapshot:?}");
    assert_eq!(
        recorder.hits(),
        0,
        "nothing reached provider admission: {:?}",
        recorder.seen()
    );

    // Disconnects release every reservation the stalled uploads held.
    drop(large_a);
    drop(large_b);
    drop(chunked);
    let settled = app
        .ingress_until(WAIT, |s| {
            s.streams == 0 && s.bodies == 0 && s.retained_bytes == 0
        })
        .await;
    assert_eq!(
        (settled.streams, settled.bodies, settled.retained_bytes),
        (0, 0, 0),
        "{settled:?}"
    );
    positive_control(&app, &recorder).await;
}

#[tokio::test]
async fn a_declared_body_over_the_cap_is_413_before_a_byte_is_read() {
    let recorder = Recorder::bind(always_ok()).await;
    let app = app_with(&recorder, qi08_manifest()).await;
    let mut upload =
        RawUpload::start(app.addr, CODEX_PATH, CLIENT_TOKEN, Some(400 * KIB + 1)).await;
    let refused = upload
        .response_within(WAIT)
        .await
        .expect("refused without the body");
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.refusal().as_deref(), Some("ingress_body_too_large"));
    assert_eq!(
        refused.header("retry-after"),
        None,
        "a 413 is not retryable"
    );
    assert_eq!(app.ingress().peak_retained_bytes, 0);
    assert_eq!(recorder.hits(), 0);
    positive_control(&app, &recorder).await;
}

#[tokio::test]
async fn a_chunked_body_past_the_cap_is_refused_mid_body() {
    let recorder = Recorder::bind(always_ok()).await;
    let app = app_with(&recorder, qi08_manifest()).await;
    let mut upload = RawUpload::start(app.addr, CODEX_PATH, CLIENT_TOKEN, None).await;
    let refused = send_until_refused(&mut upload, 7).await;
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.refusal().as_deref(), Some("ingress_body_too_large"));
    assert!(app.ingress().peak_retained_bytes <= 400 * KIB);
    assert_eq!(recorder.hits(), 0);
    drop(upload);
    positive_control(&app, &recorder).await;
}

#[tokio::test]
async fn the_essential_reserve_admits_a_bodyless_read_while_general_streams_are_full() {
    let recorder = Recorder::bind(always_ok()).await;
    let manifest = IngressManifest {
        max_request_streams: 4,
        max_streams_per_principal: 4,
        essential_reserve_streams: 2,
        ..qi08_manifest()
    };
    let app = app_with(&recorder, manifest).await;

    // Two stalled uploads hold the two general streams.
    let mut first = RawUpload::start(app.addr, CODEX_PATH, CLIENT_TOKEN, Some(KIB)).await;
    first.send(b" ").await;
    let mut second = RawUpload::start(app.addr, CODEX_PATH, other_token(), Some(KIB)).await;
    second.send(b" ").await;
    let snapshot = app.ingress_until(WAIT, |s| s.streams == 2).await;
    assert_eq!(snapshot.streams, 2, "{snapshot:?}");

    let (status, code, body) = refusal(app.codex(SUB_MODEL, Some(CLIENT_TOKEN), None).await).await;
    assert_eq!(
        (status, code.as_deref()),
        (503, Some("ingress_streams_saturated")),
        "{body}"
    );
    assert_eq!(recorder.hits(), 0);

    // A body-less model read uses the essential reserve.
    let response = reqwest::Client::new()
        .get(format!("{}{MODELS_PATH}", app.url))
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
        .send()
        .await
        .expect("models");
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1, "{:?}", recorder.seen());

    drop(first);
    drop(second);
    let settled = app
        .ingress_until(WAIT, |s| s.streams == 0 && s.retained_bytes == 0)
        .await;
    assert_eq!(
        (settled.streams, settled.retained_bytes),
        (0, 0),
        "{settled:?}"
    );
    positive_control(&app, &recorder).await;
}

#[tokio::test]
async fn a_parse_past_its_deadline_is_refused_and_releases_its_reservation_when_it_ends() {
    let recorder = Recorder::bind(always_ok()).await;
    let manifest = IngressManifest {
        max_body_bytes: 16 * 1024 * KIB,
        max_retained_bytes: 128 * 1024 * KIB,
        max_retained_bytes_per_principal: 128 * 1024 * KIB,
        parse_expansion_factor: 2,
        inline_parse_max_bytes: KIB,
        parse_workers: 1,
        parse_queue: 1,
        parse_timeout_ms: 1,
        essential_reserve_bytes: 1024 * KIB,
        ..qi08_manifest()
    };
    let app = app_with(&recorder, manifest).await;

    // ~16 MiB of escapes in one string: far slower to parse than 1 ms, with
    // a tree bound of about twice the body.
    let body = escaped_body(16 * 1024 * KIB - 64);
    let body_len = body.len();
    let response = reqwest::Client::new()
        .post(format!("{}{CODEX_PATH}", app.url))
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("answers");
    let (status, code, doc) = refusal(response).await;
    assert_eq!(
        (status, code.as_deref()),
        (503, Some("ingress_parse_timeout")),
        "{doc}"
    );
    // The request is gone, but its worker still reads the body: the body's
    // bytes stay charged at once, and the worker reserves its tree (about
    // twice the body) BEFORE parsing, while it still runs.
    let held = app.ingress();
    assert_eq!(held.parse_executing, 1, "the parse still runs: {held:?}");
    assert!(
        held.retained_bytes >= body_len,
        "the body ({body_len}) the worker reads stays charged: {held:?}"
    );
    let reserved = app
        .ingress_until(WAIT, |s| {
            s.retained_bytes >= body_len * 3 || s.parse_executing == 0
        })
        .await;
    assert_eq!(reserved.parse_executing, 1, "{reserved:?}");
    assert!(
        reserved.retained_bytes >= body_len * 3,
        "body ({body_len}) plus a 2x tree stay charged while the worker runs: {reserved:?}"
    );
    assert_eq!(recorder.hits(), 0);

    // The blocking parse finishes on its own; only then are its worker
    // permit, the body's charge and the tree reservation returned.
    let settled = app
        .ingress_until(Duration::from_secs(60), |s| {
            s.parse_executing == 0 && s.retained_bytes == 0 && s.streams == 0
        })
        .await;
    assert_eq!(
        (
            settled.parse_executing,
            settled.retained_bytes,
            settled.streams
        ),
        (0, 0, 0),
        "{settled:?}"
    );
    assert!(settled.peak_retained_bytes > 0);
    positive_control(&app, &recorder).await;
}

/// TI §7 / INT-09: ingress is a separate admission layer that never
/// refuses what the provider pool would park. One client credential sends
/// the pool's full outstanding bound (`max_in_flight + queue_capacity`) at
/// once against a manifest whose configured stream share is ONE: every
/// request is admitted by ingress, parks in the pool and is served — no
/// `ingress_principal_share`/`ingress_streams_saturated` 503.
#[tokio::test]
async fn one_credential_filling_its_pool_parks_in_the_pool_never_an_ingress_503() {
    let slow: Script = std::sync::Arc::new(|seen: &Seen| {
        let model = seen.model.clone().unwrap_or_else(|| SUB_MODEL.to_owned());
        let delayed = futures_util::stream::once(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            Ok::<_, std::convert::Infallible>(axum::body::Bytes::from(codex_sse(&model)))
        });
        axum::response::Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(axum::body::Body::from_stream(delayed))
            .expect("delayed sse")
    });
    let recorder = Recorder::bind(slow).await;
    let mut config = codex_config(
        vec![subscription("codex/one", SUB_ONE, &recorder.url())],
        None,
    );
    config.pools.codex.traffic_control.max_in_flight = 1;
    config.pools.codex.traffic_control.queue_capacity = 3;
    config.pools.codex.traffic_control.queue_wait_ms = 5_000;
    // No RPM pacing in the way: the pool's only constraint is its slot.
    config.pools.codex.traffic_control.initial_rpm_per_account = 120;
    config.pools.codex.traffic_control.max_rpm_per_account = 120;
    with_ingress(
        &mut config,
        IngressManifest {
            profile: "one-share".to_owned(),
            max_request_streams: 3,
            max_streams_per_principal: 1,
            essential_reserve_streams: 1,
            ..qi08_manifest()
        },
    );
    let app = App::serve(config, None).await;
    let outstanding = 4;
    let requests = (0..outstanding).map(|_| async {
        let response = app.codex(SUB_MODEL, Some(CLIENT_TOKEN), None).await;
        let status = response.status().as_u16();
        let code = response
            .headers()
            .get("x-throttle-refusal")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let _ = response.bytes().await;
        (status, code)
    });
    let answers = futures_util::future::join_all(requests).await;
    assert!(
        answers
            .iter()
            .all(|(status, code)| *status == 200 && code.is_none()),
        "every request of the pool's outstanding bound is served: {answers:?}"
    );
    assert_eq!(recorder.hits(), outstanding);
    let snapshot = app.ingress();
    assert_eq!(
        snapshot.peak_streams, outstanding,
        "all {outstanding} were inside ingress at once (parked in the pool): {snapshot:?}"
    );
    assert_eq!(snapshot.refusals, 0, "{snapshot:?}");
}

#[tokio::test]
async fn a_disconnect_mid_chunked_body_releases_every_reservation() {
    let recorder = Recorder::bind(always_ok()).await;
    let app = app_with(&recorder, qi08_manifest()).await;
    let mut upload = RawUpload::start(app.addr, CODEX_PATH, CLIENT_TOKEN, None).await;
    upload.send_chunk(&[b' '; 100 * KIB]).await;
    let held = app
        .ingress_until(WAIT, |s| s.retained_bytes == 100 * KIB)
        .await;
    assert_eq!(
        (held.streams, held.bodies, held.retained_bytes),
        (1, 1, 100 * KIB),
        "{held:?}"
    );
    drop(upload);
    let settled = app
        .ingress_until(WAIT, |s| {
            s.streams == 0 && s.bodies == 0 && s.retained_bytes == 0
        })
        .await;
    assert_eq!(
        (settled.streams, settled.bodies, settled.retained_bytes),
        (0, 0, 0),
        "{settled:?}"
    );
    assert_eq!(recorder.hits(), 0);
    positive_control(&app, &recorder).await;
}

/// A body far below `max_body_bytes` whose `Value` tree would dwarf the byte
/// budget (one-entry objects: ~8 input bytes, ~1.3 KiB of tree each) is
/// refused 413 before the parser runs and before provider admission.
#[tokio::test]
async fn a_body_whose_parse_tree_can_never_fit_is_refused_before_parsing() {
    let recorder = Recorder::bind(always_ok()).await;
    let app = app_with(&recorder, qi08_manifest()).await;
    let mut body = String::from("{\"model\":\"gpt-6-astra\",\"stream\":true,\"input\":[");
    for index in 0..4_000 {
        if index > 0 {
            body.push(',');
        }
        body.push_str("{\"a\":0}");
    }
    body.push_str("]}");
    assert!(body.len() < 40 * KIB, "a small body: {}", body.len());
    let response = reqwest::Client::new()
        .post(format!("{}{CODEX_PATH}", app.url))
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("answers");
    let (status, code, doc) = refusal(response).await;
    assert_eq!(
        (status, code.as_deref()),
        (413, Some("ingress_parse_too_large")),
        "{doc}"
    );
    let snapshot = app.ingress();
    // The body and the contiguous copy that joins its frames (reserved
    // before allocation), and no parse tree.
    assert!(
        snapshot.peak_retained_bytes <= 2 * body.len(),
        "nothing beyond the body and its join overlap was ever reserved: {snapshot:?}"
    );
    assert_eq!(recorder.hits(), 0);
    positive_control(&app, &recorder).await;
}

/// `/v1/chat/completions` reserves the OpenAI body's parse tree BEFORE
/// parsing and translating it: a small body whose tree can never fit is
/// refused 413 while nothing beyond the raw body was ever charged (no
/// translation, no translated copy, no second stream).
#[tokio::test]
async fn the_compat_route_refuses_a_parse_that_can_never_fit_before_translating() {
    let recorder = Recorder::bind(always_ok()).await;
    let mut config = claude_config(
        &recorder.url(),
        vec![claude_subscription(
            "claude/one",
            CLAUDE_SUB_ONE,
            &recorder.url(),
        )],
        None,
    );
    config.pools.claude.traffic_control.max_in_flight = 1;
    config.pools.claude.traffic_control.queue_capacity = 1;
    with_ingress(&mut config, qi08_manifest());
    let app = App::serve_with(
        config,
        None,
        ServeOptions {
            self_loopback: true,
            ..ServeOptions::default()
        },
    )
    .await;
    let parts = vec![r#"{"type":"text","text":"a"}"#; 4_000].join(",");
    let body = format!(
        r#"{{"model":"claude-sonnet-4-6","messages":[{{"role":"user","content":[{parts}]}}]}}"#
    );
    assert!(body.len() < 200 * KIB, "a small body: {}", body.len());
    let response = reqwest::Client::new()
        .post(format!("{}{COMPAT_PATH}", app.url))
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await
        .expect("answers");
    let (status, code, doc) = refusal(response).await;
    assert_eq!(
        (status, code.as_deref()),
        (413, Some("ingress_parse_too_large")),
        "{doc}"
    );
    let snapshot = app.ingress();
    // The raw body and its join overlap only: no parse tree, no translated
    // copy, no second read.
    assert!(
        snapshot.peak_retained_bytes <= 2 * body.len(),
        "nothing beyond the raw body and its join overlap was charged (no ungoverned parse, translation or second read): {snapshot:?}"
    );
    assert_eq!(snapshot.peak_streams, 1, "{snapshot:?}");
    assert_eq!(recorder.hits(), 0);
}

/// `/v1/chat/completions` parses through the governor (worker pool,
/// deadline, tree reservation) on one ingress stream: a slow parse is
/// refused before anything is translated or dispatched.
#[tokio::test]
async fn the_compat_route_parses_through_the_governor_on_one_stream() {
    let recorder = Recorder::bind(always_ok()).await;
    let mut config = claude_config(
        &recorder.url(),
        vec![claude_subscription(
            "claude/one",
            CLAUDE_SUB_ONE,
            &recorder.url(),
        )],
        None,
    );
    config.pools.claude.traffic_control.max_in_flight = 1;
    config.pools.claude.traffic_control.queue_capacity = 1;
    with_ingress(
        &mut config,
        IngressManifest {
            max_body_bytes: 16 * 1024 * KIB,
            max_retained_bytes: 128 * 1024 * KIB,
            max_retained_bytes_per_principal: 128 * 1024 * KIB,
            inline_parse_max_bytes: KIB,
            parse_timeout_ms: 1,
            essential_reserve_bytes: 1024 * KIB,
            ..qi08_manifest()
        },
    );
    let app = App::serve_with(
        config,
        None,
        ServeOptions {
            self_loopback: true,
            ..ServeOptions::default()
        },
    )
    .await;
    let mut body = String::from(
        "{\"model\":\"claude-sonnet-4-6\",\"messages\":[{\"role\":\"user\",\"content\":\"",
    );
    while body.len() < 16 * 1024 * KIB - 64 {
        body.push_str("\\n");
    }
    body.push_str("\"}]}");
    let response = reqwest::Client::new()
        .post(format!("{}{COMPAT_PATH}", app.url))
        .header("authorization", format!("Bearer {CLIENT_TOKEN}"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .expect("answers");
    let (status, code, doc) = refusal(response).await;
    assert_eq!(
        (status, code.as_deref()),
        (503, Some("ingress_parse_timeout")),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());
    let settled = app
        .ingress_until(Duration::from_secs(60), |s| {
            s.parse_executing == 0 && s.retained_bytes == 0 && s.streams == 0
        })
        .await;
    assert_eq!(
        (
            settled.parse_executing,
            settled.retained_bytes,
            settled.streams
        ),
        (0, 0, 0),
        "{settled:?}"
    );
    assert_eq!(settled.peak_streams, 1, "{settled:?}");

    // Positive control: a small compat request is translated and served on
    // one stream.
    let response = app
        .post_headers(
            COMPAT_PATH,
            chat_body(CLAUDE_MODEL),
            &[("authorization", &format!("Bearer {CLIENT_TOKEN}"))],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.hits(), 1);
    let settled = app
        .ingress_until(WAIT, |s| s.streams == 0 && s.retained_bytes == 0)
        .await;
    assert_eq!(
        (settled.streams, settled.retained_bytes),
        (0, 0),
        "{settled:?}"
    );
    assert_eq!(settled.peak_streams, 1, "{settled:?}");
}

// ---------------------------------------------------------------------------
// The structural parse bound, MEASURED: a counting allocator tracks the bytes
// the parsing thread holds while `serde_json` builds the tree, and the peak
// must stay within `parse_tree_bound` for shapes that expand far beyond their
// input. Only the measuring thread is counted (a thread-local switch), so the
// async tests sharing this binary never pollute the measurement.
// ---------------------------------------------------------------------------

struct CountingAllocator;

thread_local! {
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static CURRENT: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn note_allocation(delta: isize) {
    let _ = TRACKING.try_with(|tracking| {
        if tracking.get() {
            let _ = CURRENT.try_with(|current| {
                let now = current.get() + delta;
                current.set(now);
                let _ = PEAK.try_with(|peak| peak.set(peak.get().max(now)));
            });
        }
    });
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = System.alloc(layout);
        if !pointer.is_null() {
            note_allocation(layout.size() as isize);
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = System.alloc_zeroed(layout);
        if !pointer.is_null() {
            note_allocation(layout.size() as isize);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        System.dealloc(pointer, layout);
        note_allocation(-(layout.size() as isize));
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = System.realloc(pointer, layout, new_size);
        if !moved.is_null() {
            // A moving reallocation holds both buffers while it copies.
            note_allocation(new_size as isize);
            note_allocation(-(layout.size() as isize));
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Peak bytes the current thread holds above its starting point while
/// parsing `body` into a `Value` and dropping it.
fn measured_parse_peak(body: &[u8]) -> isize {
    CURRENT.with(|current| current.set(0));
    PEAK.with(|peak| peak.set(0));
    TRACKING.with(|tracking| tracking.set(true));
    let parsed = serde_json::from_slice::<serde_json::Value>(body);
    drop(parsed);
    TRACKING.with(|tracking| tracking.set(false));
    PEAK.with(Cell::get)
}

#[test]
fn the_structural_parse_bound_covers_measured_allocations() {
    let repeat = |unit: &str, count: usize| vec![unit; count].join(",");
    let mut keys = String::from("{");
    for index in 0..20_000 {
        if index > 0 {
            keys.push(',');
        }
        keys.push_str(&format!("\"k{index}\":{index}"));
    }
    keys.push('}');
    let realistic = serde_json::json!({
        "model": "claude-sonnet-4-6",
        "max_tokens": 8,
        "tools": (0..200).map(|index| serde_json::json!({
            "name": format!("tool_{index}"),
            "description": "x".repeat(200),
            "input_schema": {"type": "object", "properties": {
                "path": {"type": "string"}, "limit": {"type": "integer"}
            }, "required": ["path"]}
        })).collect::<Vec<_>>(),
        "messages": [{"role": "user", "content": "y\n".repeat(50_000)}]
    })
    .to_string();
    let shapes: Vec<(&str, String)> = vec![
        ("empty objects", format!("[{}]", repeat("{}", 100_000))),
        (
            "one-entry objects",
            format!("[{}]", repeat(r#"{"a":0}"#, 50_000)),
        ),
        ("one-element arrays", format!("[{}]", repeat("[0]", 50_000))),
        ("tiny strings", format!("[{}]", repeat(r#""a""#, 100_000))),
        ("wide object", keys),
        ("escaped string", format!("\"{}\"", "\\n".repeat(500_000))),
        ("plain string", format!("\"{}\"", "x".repeat(1_000_000))),
        ("long number", format!("[1.{}]", "1".repeat(100_000))),
        (
            "deep arrays",
            format!("{}0{}", "[".repeat(120), "]".repeat(120)),
        ),
        (
            "deep objects",
            format!("{}0{}", r#"{"a":"#.repeat(120), "}".repeat(120)),
        ),
        ("realistic request", realistic),
    ];
    for (label, body) in shapes {
        let bound = throttle::ingress_manifest::parse_tree_bound(body.as_bytes());
        let peak = measured_parse_peak(body.as_bytes());
        assert!(peak > 0, "{label}: the allocator saw the parse");
        assert!(
            peak <= bound as isize,
            "{label}: measured {peak} bytes above the structural bound {bound} (input {})",
            body.len()
        );
    }
}
