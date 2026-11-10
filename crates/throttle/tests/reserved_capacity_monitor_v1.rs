//! Reserved-capacity monitor composition proof.
//!
//! It drives the production reserved service and reconciler-free control
//! router over TCP, then feeds both shipped monitor endpoints into the shipped
//! model. Fleet and Reserved must remain independently authoritative.
//! The monitor UI module owns the independent pixel/label detector; this test
//! owns the production fetch/decode/model boundary and concrete booking/burn
//! values that synthetic `Fetched` fixtures cannot prove.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use throttle::config::{
    Config, PoolsConfig, ReservedCapacityConfig, ReservedCapacityPoolConfig, ServerConfig,
};
use throttle::monitor::client::{spawn_poller, Fetched};
use throttle::monitor::model::{App, ConnState};
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state_and_reserved_capacity;
use throttle::reserved_capacity::{
    unix_ms_to_rfc3339, AcquireDispatch, CreateBooking, CreateBookingRequest, DefinitiveSettlement,
    DispatchAcquireOutcome, MarkSubmittingOutcome, ProjectionLimits, ProvisionalReason,
    ReleaseBooking, RequestDigest, ReservedCapacityPolicy, ReservedCapacityService,
    ReservedCredentials, ReservedPoolPolicy, ReservedProvider, BOOKING_SCHEMA_V1,
    RESERVED_ANTHROPIC_POOL_ID,
};
use throttle::state::{now_ms_pub, StateStore};
use tokio::net::TcpListener;

const CONTROL_KEY: &str = "reserved-monitor-control-fixture";
const MODEL: &str = "claude-sonnet-5";
const EPOCH_SECS: u64 = 3_600;

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "throttle-reserved-monitor-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create reserved monitor scratch directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pool_policy() -> ReservedPoolPolicy {
    ReservedPoolPolicy {
        provider: ReservedProvider::Anthropic,
        enabled: true,
        generation: 7,
        daily_authorized_micros: 10_000_000,
        concurrency_slots: 4,
        starts_per_epoch: 8,
        max_output_tokens: 64,
        allowed_models: BTreeSet::from([MODEL.to_owned()]),
    }
}

fn disabled_openai_policy() -> ReservedPoolPolicy {
    ReservedPoolPolicy {
        provider: ReservedProvider::OpenAi,
        enabled: false,
        // Disabled pools retain a complete generation-shaped row; SQLite's
        // authority schema does not admit zero-valued placeholder metadata.
        generation: 1,
        daily_authorized_micros: 1,
        concurrency_slots: 1,
        starts_per_epoch: 1,
        max_output_tokens: 1,
        allowed_models: BTreeSet::from(["gpt-5.4".to_owned()]),
    }
}

fn policy() -> ReservedCapacityPolicy {
    ReservedCapacityPolicy {
        enabled: true,
        booking_epoch_secs: EPOCH_SECS,
        max_future_epochs: 24,
        projection: ProjectionLimits {
            booking_table_limit: 8,
            event_limit: 16,
            burn_bucket_secs: 300,
            burn_bucket_limit: 8,
        },
        anthropic: pool_policy(),
        openai: disabled_openai_policy(),
    }
}

fn credentials() -> ReservedCredentials {
    ReservedCredentials::from_lookup(b"reserved-monitor-fingerprint-key", |name| match name {
        "ANTHROPIC_API_KEY2" => Some(OsString::from("reserved-monitor-anthropic-fixture")),
        _ => None,
    })
    .expect("construct reserved monitor credentials")
}

fn create_booking_command(
    idempotency_key: &str,
    epoch_start: &str,
    hold_micros: u64,
    concurrency_slots: u64,
    starts: u64,
) -> CreateBooking {
    let request = CreateBookingRequest {
        schema: BOOKING_SCHEMA_V1.to_owned(),
        provider: ReservedProvider::Anthropic,
        model: MODEL.to_owned(),
        epoch_start: epoch_start.to_owned(),
        hold_micros,
        concurrency_slots,
        starts,
    };
    let body = serde_json::to_vec(&request).expect("serialize monitor booking command");
    let digest = RequestDigest::from_exact_body(&body).canonical_header();
    CreateBooking::from_exact_body(idempotency_key, &digest, &body)
        .expect("verify monitor booking command")
}

fn dispatch_command(booking_id: &str, idempotency_key: &str, hold_micros: u64) -> AcquireDispatch {
    let body = br#"{"model":"claude-sonnet-5","max_tokens":64}"#;
    let digest = RequestDigest::from_exact_body(body).canonical_header();
    AcquireDispatch::verify(
        booking_id,
        idempotency_key,
        &digest,
        body,
        ReservedProvider::Anthropic,
        MODEL,
        hold_micros,
        "reserved-monitor-pricing-v1",
    )
    .expect("verify monitor dispatch command")
}

fn acquired(outcome: DispatchAcquireOutcome) -> throttle::reserved_capacity::DispatchResource {
    match outcome {
        DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
        DispatchAcquireOutcome::Replay(dispatch) => {
            panic!("first monitor dispatch unexpectedly replayed: {dispatch:?}")
        }
    }
}

fn release_command(booking_id: &str) -> ReleaseBooking {
    let body = b"{}";
    let digest = RequestDigest::from_exact_body(body).canonical_header();
    ReleaseBooking::verify(booking_id, "reserved-monitor-release-0001", &digest, body)
        .expect("verify monitor release command")
}

fn resolved_config(policy: &ReservedCapacityPolicy) -> ReservedCapacityConfig {
    let anthropic = &policy.anthropic;
    let openai = &policy.openai;
    ReservedCapacityConfig {
        enabled: true,
        booking_epoch_secs: policy.booking_epoch_secs,
        max_future_epochs: policy.max_future_epochs,
        booking_table_limit: policy.projection.booking_table_limit as u64,
        event_limit: policy.projection.event_limit as u64,
        burn_bucket_secs: policy.projection.burn_bucket_secs,
        burn_bucket_limit: policy.projection.burn_bucket_limit as u64,
        anthropic: ReservedCapacityPoolConfig {
            enabled: anthropic.enabled,
            generation: anthropic.generation,
            daily_authorized_micros: anthropic.daily_authorized_micros,
            concurrency_slots: anthropic.concurrency_slots,
            starts_per_epoch: anthropic.starts_per_epoch,
            max_output_tokens: anthropic.max_output_tokens,
            allowed_models: anthropic.allowed_models.clone(),
        },
        openai: ReservedCapacityPoolConfig {
            enabled: openai.enabled,
            generation: openai.generation,
            daily_authorized_micros: openai.daily_authorized_micros,
            concurrency_slots: openai.concurrency_slots,
            starts_per_epoch: openai.starts_per_epoch,
            max_output_tokens: openai.max_output_tokens,
            allowed_models: openai.allowed_models.clone(),
        },
    }
}

fn daemon_config(policy: &ReservedCapacityPolicy) -> Config {
    Config {
        schema_version: 5,
        server: ServerConfig {
            host: "127.0.0.1".to_owned(),
            port: 0,
            log_level: "error".to_owned(),
            upstream_url: "http://127.0.0.1:9".to_owned(),
            remote_key: Some(CONTROL_KEY.to_owned()),
            health_check_enabled: false,
            telemetry: false,
            ..ServerConfig::default()
        },
        accounts: Vec::new(),
        config_file: PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        pools: PoolsConfig {
            reserved_capacity: resolved_config(policy),
            ..PoolsConfig::default()
        },
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_fleet_and_reserved_snapshots_reach_monitor_model_independently() {
    let scratch = ScratchDir::new();
    let now = now_ms_pub();
    let epoch_ms = EPOCH_SECS * 1_000;
    let epoch_start = unix_ms_to_rfc3339(now / epoch_ms * epoch_ms);
    let policy = policy();
    let service = Arc::new(
        ReservedCapacityService::open_with_credentials(
            scratch.path(),
            policy.clone(),
            credentials(),
            "local-install:reserved-monitor-fixture".to_owned(),
            now,
        )
        .expect("open reserved monitor authority"),
    );

    // Released booking: retain independent definitive, provisional, and
    // released-history values in the durable snapshot.
    let mixed = service
        .create_booking(
            create_booking_command(
                "reserved-monitor-mixed-booking-0001",
                &epoch_start,
                5_000_000,
                2,
                4,
            ),
            now,
        )
        .expect("create mixed-accounting booking");
    let final_dispatch = acquired(
        service
            .claim_dispatch(
                dispatch_command(
                    &mixed.booking_id,
                    "reserved-monitor-final-dispatch-0001",
                    300_000,
                ),
                now,
            )
            .expect("claim definitive monitor dispatch"),
    );
    assert!(matches!(
        service
            .mark_submitting(&final_dispatch.dispatch_id, now)
            .expect("mark definitive monitor dispatch submitting"),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    service
        .complete_definitive(
            DefinitiveSettlement {
                dispatch_id: final_dispatch.dispatch_id,
                actual_micros: 100_000,
                token_spend_json: Some(serde_json::json!({"source":"monitor-final"}).to_string()),
            },
            now,
        )
        .expect("settle definitive monitor dispatch");
    let provisional_dispatch = acquired(
        service
            .claim_dispatch(
                dispatch_command(
                    &mixed.booking_id,
                    "reserved-monitor-provisional-dispatch-0002",
                    400_000,
                ),
                now,
            )
            .expect("claim provisional monitor dispatch"),
    );
    assert!(matches!(
        service
            .mark_submitting(&provisional_dispatch.dispatch_id, now)
            .expect("mark provisional monitor dispatch submitting"),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    service
        .complete_provisional(
            &provisional_dispatch.dispatch_id,
            ProvisionalReason::Absent,
            "provider_usage_absent",
            now,
        )
        .expect("settle provisional monitor dispatch");
    service
        .release_booking(release_command(&mixed.booking_id), now)
        .expect("release mixed-accounting booking");

    // Active booking: keep both remaining authority and one dispatch hold in
    // the same latest burn bucket as the historical accounting above.
    let active = service
        .create_booking(
            create_booking_command(
                "reserved-monitor-active-booking-0002",
                &epoch_start,
                2_000_000,
                1,
                2,
            ),
            now,
        )
        .expect("create active monitor booking");
    let active_dispatch = acquired(
        service
            .claim_dispatch(
                dispatch_command(
                    &active.booking_id,
                    "reserved-monitor-active-dispatch-0003",
                    200_000,
                ),
                now,
            )
            .expect("claim active monitor dispatch"),
    );

    // Concrete service-side values make the transport/model comparison
    // non-vacuous: every displayed burn category is independently non-zero.
    let authority_snapshot = service
        .snapshot(now, 0, Some(usize::MAX))
        .expect("read authority snapshot before HTTP transport");
    let authority_burn = authority_snapshot
        .burn
        .iter()
        .filter(|bucket| bucket.pool_id == RESERVED_ANTHROPIC_POOL_ID)
        .max_by_key(|bucket| bucket.bucket_start_ms)
        .expect("latest authority burn bucket");
    assert_eq!(
        (
            authority_burn.unbooked_available_micros,
            authority_burn.booking_remaining_micros,
            authority_burn.active_holds_micros,
            authority_burn.committed_final_micros,
            authority_burn.provisional_micros,
            authority_burn.released_history_micros,
        ),
        (7_500_000, 1_800_000, 200_000, 100_000, 400_000, 4_500_000)
    );

    let config = daemon_config(&policy);
    let (router, _, _) = create_app_with_state_and_reserved_capacity(
        config,
        StateStore::new_empty(),
        None,
        Some(service.clone()),
    )
    .expect("construct production reserved monitor router");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind reserved monitor router");
    let address = listener.local_addr().expect("read monitor router address");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .expect("serve production reserved monitor router");
    });
    let base = format!("http://{address}");

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let poller = spawn_poller(base.clone(), Some(CONTROL_KEY.to_owned()), tx);
    let mut app = App::new(&base);
    let mut saw_fleet = false;
    let mut saw_reserved = false;
    tokio::time::timeout(Duration::from_secs(6), async {
        while !(saw_fleet && saw_reserved) {
            let fetched = rx
                .recv()
                .await
                .expect("monitor poller stopped before both endpoint results");
            saw_fleet |= matches!(
                &fetched,
                Fetched::FleetSnapshot(snapshot)
                    if snapshot.schema == "throttle.fleet.v1"
                        && snapshot.version == 1
                        && snapshot.pools.contains_key("claude")
                        && snapshot.pools.contains_key("codex")
            );
            saw_reserved |= matches!(&fetched, Fetched::ReservedSnapshot(_));
            app.apply(fetched, now_ms_pub());
        }
    })
    .await
    .expect("monitor did not independently fetch Fleet and Reserved");
    poller.abort();

    assert!(app.incompatible_daemon().is_none());
    let fleet = app.fleet_snapshot().expect("Fleet v1 snapshot applied");
    assert_eq!(fleet.schema, "throttle.fleet.v1");
    assert!(fleet.pools.contains_key("claude") && fleet.pools.contains_key("codex"));
    assert_eq!(app.reserved_capacity_conn(), ConnState::Live);
    assert!(app.reserved_capacity_error().is_none());
    let decoded = app
        .reserved_capacity_snapshot()
        .expect("production Reserved snapshot reached monitor model");
    assert_eq!(decoded.schema, "throttle.reserved-capacity.v1");
    assert!(decoded
        .bookings
        .iter()
        .any(|booking| booking.booking_id == mixed.booking_id));
    assert!(decoded
        .bookings
        .iter()
        .any(|booking| booking.booking_id == active.booking_id));
    let decoded_burn = decoded
        .burn
        .iter()
        .filter(|bucket| bucket.pool_id == RESERVED_ANTHROPIC_POOL_ID)
        .max_by_key(|bucket| bucket.bucket_start_ms)
        .expect("decoded monitor burn bucket");
    assert_eq!(
        (
            decoded_burn.unbooked_available_micros,
            decoded_burn.booking_remaining_micros,
            decoded_burn.active_holds_micros,
            decoded_burn.committed_final_micros,
            decoded_burn.provisional_micros,
            decoded_burn.released_history_micros,
        ),
        (
            authority_burn.unbooked_available_micros,
            authority_burn.booking_remaining_micros,
            authority_burn.active_holds_micros,
            authority_burn.committed_final_micros,
            authority_burn.provisional_micros,
            authority_burn.released_history_micros,
        ),
        "HTTP decode/model ingestion changed a reserved burn category"
    );
    assert!(service.conservation_audit().expect("audit authority").ok);

    drop(active_dispatch);
    let _ = shutdown_tx.send(());
    server.await.expect("join reserved monitor router");
}
