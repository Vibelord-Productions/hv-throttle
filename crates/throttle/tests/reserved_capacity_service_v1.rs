//! Reserved-capacity v1 authority tests through the public service facade.
//!
//! Every state transition is one the daemon composition root or proxy can
//! perform. Explicit SQL below is limited to independent projection oracles and
//! deliberate corruption sabotage; it never calls the private projection code.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};
use throttle::reserved_capacity::{
    AcquireDispatch, BookingState, CorrectProvisional, CreateBooking, CreateBookingRequest,
    DefinitiveSettlement, DispatchAcquireOutcome, DispatchState, ErrorCode, MarkSubmittingOutcome,
    ProjectionLimits, ProvisionalReason, ReleaseBooking, RequestDigest, ReservedCapacityPolicy,
    ReservedCapacityService, ReservedCredentials, ReservedPoolPolicy, ReservedProvider,
    BOOKING_SCHEMA_V1, RESERVED_ANTHROPIC_POOL_ID,
};

const NOW_MS: u64 = 1_754_827_500_000; // 2025-08-10T12:05:00Z
const EPOCH_START: &str = "2025-08-10T12:00:00.000Z";
const AUTHORITY: &str = "local-install:reserved-service-fixture";

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "throttle-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create reserved-capacity scratch directory");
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

fn pool_policy(provider: ReservedProvider) -> ReservedPoolPolicy {
    ReservedPoolPolicy {
        provider,
        enabled: true,
        generation: 7,
        daily_authorized_micros: 10_000,
        concurrency_slots: 4,
        starts_per_epoch: 8,
        max_output_tokens: 64,
        allowed_models: BTreeSet::from([match provider {
            ReservedProvider::Anthropic => "claude-sonnet-5".to_owned(),
            ReservedProvider::OpenAi => "gpt-5.4".to_owned(),
        }]),
    }
}

fn policy() -> ReservedCapacityPolicy {
    ReservedCapacityPolicy {
        enabled: true,
        booking_epoch_secs: 3_600,
        max_future_epochs: 24,
        projection: ProjectionLimits {
            booking_table_limit: 2,
            event_limit: 4,
            burn_bucket_secs: 300,
            burn_bucket_limit: 2,
        },
        anthropic: pool_policy(ReservedProvider::Anthropic),
        openai: pool_policy(ReservedProvider::OpenAi),
    }
}

fn credentials() -> ReservedCredentials {
    ReservedCredentials::from_lookup(b"reserved-service-fingerprint-key", |name| match name {
        "ANTHROPIC_API_KEY2" => Some(OsString::from("anthropic-reserved-fixture-value")),
        "OPENAI_API_KEY" => Some(OsString::from("openai-reserved-fixture-value")),
        _ => None,
    })
    .expect("construct fixed reserved credentials")
}

fn credentials_without_anthropic() -> ReservedCredentials {
    ReservedCredentials::from_lookup(b"reserved-service-fingerprint-key", |name| match name {
        "OPENAI_API_KEY" => Some(OsString::from("openai-reserved-fixture-value")),
        _ => None,
    })
    .expect("construct degraded fixed reserved credentials")
}

fn booking_command(
    idempotency_key: &str,
    hold_micros: u64,
    concurrency_slots: u64,
    starts: u64,
) -> CreateBooking {
    booking_command_for_provider(
        ReservedProvider::Anthropic,
        idempotency_key,
        hold_micros,
        concurrency_slots,
        starts,
    )
}

fn booking_command_for_provider(
    provider: ReservedProvider,
    idempotency_key: &str,
    hold_micros: u64,
    concurrency_slots: u64,
    starts: u64,
) -> CreateBooking {
    booking_command_for_epoch(
        provider,
        idempotency_key,
        EPOCH_START,
        hold_micros,
        concurrency_slots,
        starts,
    )
}

fn booking_command_for_epoch(
    provider: ReservedProvider,
    idempotency_key: &str,
    epoch_start: &str,
    hold_micros: u64,
    concurrency_slots: u64,
    starts: u64,
) -> CreateBooking {
    let request = CreateBookingRequest {
        schema: BOOKING_SCHEMA_V1.to_owned(),
        provider,
        model: match provider {
            ReservedProvider::Anthropic => "claude-sonnet-5".to_owned(),
            ReservedProvider::OpenAi => "gpt-5.4".to_owned(),
        },
        epoch_start: epoch_start.to_owned(),
        hold_micros,
        concurrency_slots,
        starts,
    };
    let exact_body = serde_json::to_vec(&request).expect("serialize booking command");
    let digest = RequestDigest::from_exact_body(&exact_body).canonical_header();
    CreateBooking::from_exact_body(idempotency_key, &digest, &exact_body)
        .expect("verify booking command")
}

fn release_command(booking_id: &str, idempotency_key: &str) -> ReleaseBooking {
    let exact_body = b"{}";
    let digest = RequestDigest::from_exact_body(exact_body).canonical_header();
    ReleaseBooking::verify(booking_id, idempotency_key, &digest, exact_body)
        .expect("verify release command")
}

fn open_authority_database(service: &ReservedCapacityService) -> Connection {
    Connection::open(
        service
            .database_path()
            .expect("enabled service exposes its dedicated database path"),
    )
    .expect("open independent reserved-capacity SQL oracle")
}

fn sql_u64(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value = row.get::<_, i64>(column)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Integer,
            Box::new(error),
        )
    })
}

fn sql_i64(value: u64) -> i64 {
    i64::try_from(value).expect("reserved-capacity fixture values fit SQLite INTEGER")
}

fn dispatch_command(booking_id: &str, idempotency_key: &str, hold_micros: u64) -> AcquireDispatch {
    let exact_body = br#"{"model":"claude-sonnet-5","max_tokens":64}"#;
    let digest = RequestDigest::from_exact_body(exact_body).canonical_header();
    AcquireDispatch::verify(
        booking_id,
        idempotency_key,
        &digest,
        exact_body,
        ReservedProvider::Anthropic,
        "claude-sonnet-5",
        hold_micros,
        "reserved-service-pricing-v1",
    )
    .expect("verify dispatch command")
}

fn acquired(outcome: DispatchAcquireOutcome) -> throttle::reserved_capacity::DispatchResource {
    match outcome {
        DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
        DispatchAcquireOutcome::Replay(dispatch) => {
            panic!("first dispatch acquire replayed: {dispatch:?}")
        }
    }
}

#[test]
fn credentials_consult_only_fixed_sources_and_redact_debug_output() {
    let mut queried = Vec::new();
    let credentials = ReservedCredentials::from_lookup(b"reserved-credential-test-key", |name| {
        queried.push(name.to_owned());
        match name {
            "ANTHROPIC_API_KEY2" => Some(OsString::from("anthropic-debug-redaction-value")),
            "OPENAI_API_KEY" => Some(OsString::from("openai-debug-redaction-value")),
            // This poison value makes the fixed-source assertion go red if the
            // implementation ever consults the Claude client-attachment key.
            "ANTHROPIC_API_KEY" => Some(OsString::from("forbidden-client-attachment-value")),
            _ => None,
        }
    })
    .expect("load fixed credential sources");

    assert_eq!(
        queried,
        ["ANTHROPIC_API_KEY2".to_owned(), "OPENAI_API_KEY".to_owned()],
        "adding a configurable or client-attachment credential lookup must fail this detector"
    );
    assert_eq!(
        ReservedProvider::Anthropic.credential_env(),
        "ANTHROPIC_API_KEY2"
    );
    assert_eq!(ReservedProvider::OpenAi.credential_env(), "OPENAI_API_KEY");

    // The integration boundary intentionally cannot recover an individual
    // credential or raw bearer. It can only supply the opaque, redacted set to
    // the service; provider-header borrowing remains crate-private.
    let debug = format!("{credentials:?}");
    for secret in [
        "anthropic-debug-redaction-value",
        "openai-debug-redaction-value",
        "forbidden-client-attachment-value",
    ] {
        assert!(
            !debug.contains(secret),
            "reserved credential Debug leaked raw secret material"
        );
    }
}

#[test]
fn concurrent_last_unit_money_slot_and_start_races_do_not_overcommit() {
    const CONTENDERS: usize = 8;

    struct RaceCase {
        label: &'static str,
        authorized_micros: u64,
        concurrency_ceiling: u64,
        starts_ceiling: u64,
        expected_refusal: ErrorCode,
    }

    let cases = [
        RaceCase {
            label: "money",
            authorized_micros: 2,
            concurrency_ceiling: 16,
            starts_ceiling: 16,
            expected_refusal: ErrorCode::MoneyUnavailable,
        },
        RaceCase {
            label: "slots",
            authorized_micros: 100,
            concurrency_ceiling: 2,
            starts_ceiling: 16,
            expected_refusal: ErrorCode::SlotsUnavailable,
        },
        RaceCase {
            label: "starts",
            authorized_micros: 100,
            concurrency_ceiling: 16,
            starts_ceiling: 2,
            expected_refusal: ErrorCode::StartsUnavailable,
        },
    ];

    for case in cases {
        let scratch = ScratchDir::new(&format!("reserved-public-last-unit-{}", case.label));
        let mut race_policy = policy();
        race_policy.anthropic.daily_authorized_micros = case.authorized_micros;
        race_policy.anthropic.concurrency_slots = case.concurrency_ceiling;
        race_policy.anthropic.starts_per_epoch = case.starts_ceiling;
        let service = ReservedCapacityService::open_with_credentials(
            scratch.path(),
            race_policy,
            credentials(),
            AUTHORITY.to_owned(),
            NOW_MS,
        )
        .expect("open reserved-capacity race authority");

        service
            .create_booking(
                booking_command(&format!("booking-{}-seed", case.label), 1, 1, 1),
                NOW_MS,
            )
            .expect("seed all but the independently constrained final unit");

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(CONTENDERS));
        let handles = (0..CONTENDERS)
            .map(|index| {
                let contender = service.clone();
                let barrier = barrier.clone();
                let label = case.label;
                std::thread::spawn(move || {
                    let command =
                        booking_command(&format!("booking-{label}-racer-{index:02}"), 1, 1, 1);
                    barrier.wait();
                    contender.create_booking(command, NOW_MS + 1 + index as u64)
                })
            })
            .collect::<Vec<_>>();
        let outcomes = handles
            .into_iter()
            .map(|handle| handle.join().expect("last-unit contender panicked"))
            .collect::<Vec<_>>();
        let winners = outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().ok())
            .collect::<Vec<_>>();
        let refusals = outcomes
            .iter()
            .filter_map(|outcome| outcome.as_ref().err())
            .collect::<Vec<_>>();

        assert_eq!(
            winners.len(),
            1,
            "{}: exactly one caller may claim the independently constrained final unit: {outcomes:?}",
            case.label
        );
        assert_eq!(refusals.len(), CONTENDERS - 1, "{}", case.label);
        assert!(
            refusals
                .iter()
                .all(|error| { error.code.as_str() == case.expected_refusal.as_str() }),
            "{}: every loser must receive {} rather than a masked capacity refusal: {refusals:?}",
            case.label,
            case.expected_refusal.as_str()
        );

        // Positive control: exhaustion is scoped to one provider pool. A
        // blanket failure/fail-latch implementation cannot satisfy the case.
        service
            .create_booking(
                booking_command_for_provider(
                    ReservedProvider::OpenAi,
                    &format!("booking-{}-openai-control", case.label),
                    1,
                    1,
                    1,
                ),
                NOW_MS + CONTENDERS as u64 + 2,
            )
            .expect("the independent OpenAI pool must remain usable");

        let snapshot = service
            .snapshot(NOW_MS + CONTENDERS as u64 + 3, 0, None)
            .expect("snapshot the post-race authority");
        let anthropic = snapshot
            .pools
            .iter()
            .find(|pool| pool.provider == ReservedProvider::Anthropic)
            .expect("Anthropic pool projection");
        assert_eq!(anthropic.authorized_micros, case.authorized_micros);
        assert_eq!(
            anthropic.unbooked_available_micros,
            case.authorized_micros - 2
        );
        assert_eq!(anthropic.booking_remaining_micros, 2);
        assert_eq!(anthropic.concurrency_ceiling, case.concurrency_ceiling);
        assert_eq!(anthropic.booked_slots, 2);
        assert_eq!(anthropic.starts_ceiling, case.starts_ceiling);
        assert_eq!(anthropic.booked_starts, 2);
        assert!(anthropic.booked_slots <= anthropic.concurrency_ceiling);
        assert!(anthropic.booked_starts <= anthropic.starts_ceiling);

        let openai = snapshot
            .pools
            .iter()
            .find(|pool| pool.provider == ReservedProvider::OpenAi)
            .expect("OpenAI positive-control projection");
        assert_eq!(openai.unbooked_available_micros, 9_999);
        assert_eq!(openai.booking_remaining_micros, 1);
        assert_eq!(openai.booked_slots, 1);
        assert_eq!(openai.booked_starts, 1);

        let audit = service
            .conservation_audit()
            .expect("audit the post-race authority");
        assert!(
            audit.ok,
            "{} post-race conservation failed: {audit:?}",
            case.label
        );
        assert_eq!(audit.checked_bookings, 3, "{}", case.label);
        assert_eq!(audit.checked_pool_days, 2, "{}", case.label);
        assert_eq!(audit.checked_pool_epochs, 2, "{}", case.label);
    }
}

#[test]
fn exact_digest_idempotency_and_restart_never_refill_the_pool_day() {
    let scratch = ScratchDir::new("reserved-idempotency-no-refill");
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS,
    )
    .expect("open reserved-capacity service");

    let valid_body = serde_json::to_vec(&CreateBookingRequest {
        schema: BOOKING_SCHEMA_V1.to_owned(),
        provider: ReservedProvider::Anthropic,
        model: "claude-sonnet-5".to_owned(),
        epoch_start: EPOCH_START.to_owned(),
        hold_micros: 6_000,
        concurrency_slots: 1,
        starts: 2,
    })
    .unwrap();
    let valid_digest = RequestDigest::from_exact_body(&valid_body).canonical_header();
    let bad_digest = RequestDigest::from_exact_body(b"different exact bytes").canonical_header();
    assert_eq!(
        CreateBooking::from_exact_body("booking-digest-key-0001", &bad_digest, &valid_body)
            .unwrap_err()
            .code,
        ErrorCode::InvalidDigest,
        "accepting a digest for different bytes must make this detector fail"
    );

    let authority = open_authority_database(&service);
    let authority_counts = || {
        [
            "capacity_bookings",
            "reserved_pool_days",
            "reserved_pool_epochs",
            "capacity_events",
        ]
        .map(|table| {
            let query = format!("SELECT COUNT(*) FROM {table}");
            authority
                .query_row(&query, [], |row| sql_u64(row, 0))
                .unwrap_or_else(|error| panic!("count {table} rows: {error}"))
        })
    };
    let before_unaligned = authority_counts();
    let unaligned = service
        .create_booking(
            booking_command_for_epoch(
                ReservedProvider::Anthropic,
                "booking-unaligned-key-0001",
                "2025-08-10T12:00:00.001Z",
                6_000,
                1,
                2,
            ),
            NOW_MS,
        )
        .unwrap_err();
    assert_eq!(unaligned.code, ErrorCode::WindowUnaligned);
    assert_eq!(
        authority_counts(),
        before_unaligned,
        "an unaligned booking refusal mutated durable authority"
    );
    assert!(
        service.conservation_audit().unwrap().ok,
        "an unaligned booking refusal broke authority conservation"
    );

    let first = service
        .create_booking(
            CreateBooking::from_exact_body("booking-digest-key-0001", &valid_digest, &valid_body)
                .unwrap(),
            NOW_MS,
        )
        .expect("create first booking");
    let replay = service
        .create_booking(
            CreateBooking::from_exact_body("booking-digest-key-0001", &valid_digest, &valid_body)
                .unwrap(),
            NOW_MS + 1,
        )
        .expect("replay booking create");
    assert_eq!(replay, first, "idempotent replay must return the receipt");

    let conflicting_body = serde_json::to_vec(&CreateBookingRequest {
        hold_micros: 5_999,
        ..serde_json::from_slice(&valid_body).unwrap()
    })
    .unwrap();
    let conflicting_digest = RequestDigest::from_exact_body(&conflicting_body).canonical_header();
    let conflict = service
        .create_booking(
            CreateBooking::from_exact_body(
                "booking-digest-key-0001",
                &conflicting_digest,
                &conflicting_body,
            )
            .unwrap(),
            NOW_MS + 2,
        )
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::IdempotencyConflict);

    let before_restart = service
        .snapshot(NOW_MS + 3, 0, None)
        .expect("snapshot before restart");
    let past_source = service
        .snapshot(NOW_MS + 2_000, u64::MAX, None)
        .expect("snapshot beyond source cursor");
    assert!(past_source.events.is_empty());
    assert_eq!(
        past_source.event_cursor, before_restart.event_cursor,
        "an empty filtered response must not fabricate the caller's future cursor"
    );
    let anthropic_before = before_restart
        .pools
        .iter()
        .find(|pool| pool.provider == ReservedProvider::Anthropic)
        .expect("anthropic pool projection");
    assert_eq!(anthropic_before.unbooked_available_micros, 4_000);
    drop(service);

    let reopened = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS + 4,
    )
    .expect("reopen reserved-capacity service");
    let after_restart = reopened
        .snapshot(NOW_MS + 4, 0, None)
        .expect("snapshot after restart");
    let anthropic_after = after_restart
        .pools
        .iter()
        .find(|pool| pool.provider == ReservedProvider::Anthropic)
        .expect("anthropic pool projection after restart");
    assert_eq!(
        anthropic_after.unbooked_available_micros, 4_000,
        "re-adopting a pool must not refill its same-day monetary authority"
    );

    let no_refill = reopened
        .create_booking(
            booking_command("booking-after-restart-0002", 6_000, 1, 1),
            NOW_MS + 5,
        )
        .unwrap_err();
    assert_eq!(
        no_refill.code,
        ErrorCode::MoneyUnavailable,
        "a restart refill would incorrectly make this second booking succeed"
    );
    assert!(reopened.conservation_audit().unwrap().ok);
}

#[test]
fn durable_replays_precede_expiry_and_credential_readiness() {
    let scratch = ScratchDir::new("reserved-replay-before-readiness");
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS,
    )
    .expect("open ready reserved-capacity service");
    let booking_key = "booking-durable-replay-0001";
    let first_booking = service
        .create_booking(booking_command(booking_key, 5_000, 1, 2), NOW_MS)
        .expect("create booking before degradation");
    let dispatch_key = "dispatch-durable-replay-0001";
    let dispatch_command = dispatch_command(&first_booking.booking_id, dispatch_key, 500);
    let first_dispatch = acquired(
        service
            .claim_dispatch(dispatch_command.clone(), NOW_MS + 1)
            .expect("acquire dispatch before degradation"),
    );
    drop(service);

    // The accepted epoch ends 3,300 seconds after NOW_MS. Reopen after that
    // boundary without the Anthropic credential: both mutable checks would
    // reject a new operation, but neither may revoke a durable idempotency
    // receipt or obscure a conflicting reuse of its key.
    let after_epoch_ms = NOW_MS + 3_300_001;
    let degraded = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials_without_anthropic(),
        AUTHORITY.to_owned(),
        after_epoch_ms,
    )
    .expect("reopen authority with the reserved Anthropic credential absent");
    assert_eq!(
        degraded.capability_status(ReservedProvider::Anthropic),
        throttle::reserved_capacity::CapabilityStatus::CredentialMissing
    );

    let booking_replay = degraded
        .create_booking(booking_command(booking_key, 5_000, 1, 2), after_epoch_ms)
        .expect("expired booking create must replay before current readiness");
    assert_eq!(booking_replay, first_booking);

    let booking_conflict = degraded
        .create_booking(booking_command(booking_key, 4_999, 1, 2), after_epoch_ms)
        .expect_err("same booking key with different bytes must still conflict");
    assert_eq!(booking_conflict.code, ErrorCode::IdempotencyConflict);

    match degraded
        .claim_dispatch(dispatch_command, after_epoch_ms)
        .expect("dispatch must replay before current readiness")
    {
        DispatchAcquireOutcome::Replay(dispatch) => assert_eq!(dispatch, first_dispatch),
        DispatchAcquireOutcome::Acquired(dispatch) => {
            panic!("durable dispatch replay acquired a second handoff: {dispatch:?}")
        }
    }

    let conflicting_body = br#"{"model":"claude-sonnet-5","max_tokens":63}"#;
    let conflicting_digest = RequestDigest::from_exact_body(conflicting_body).canonical_header();
    let dispatch_conflict = degraded
        .claim_dispatch(
            AcquireDispatch::verify(
                &first_booking.booking_id,
                dispatch_key,
                &conflicting_digest,
                conflicting_body,
                ReservedProvider::Anthropic,
                "claude-sonnet-5",
                500,
                "reserved-service-pricing-v1",
            )
            .expect("verify conflicting dispatch command"),
            after_epoch_ms,
        )
        .expect_err("same dispatch key with different bytes must still conflict");
    assert_eq!(dispatch_conflict.code, ErrorCode::IdempotencyConflict);
    assert!(degraded.conservation_audit().unwrap().ok);
}

#[test]
fn restart_and_terminal_usage_preserve_acquired_vs_submitting_semantics() {
    let scratch = ScratchDir::new("reserved-recovery-accounting");
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS,
    )
    .expect("open reserved-capacity service");
    let booking = service
        .create_booking(
            booking_command("booking-recovery-key-0001", 5_000, 4, 8),
            NOW_MS,
        )
        .expect("create recovery booking");

    let acquired_command = dispatch_command(&booking.booking_id, "dispatch-acquired-0001", 700);
    let acquired_dispatch = acquired(
        service
            .claim_dispatch(acquired_command.clone(), NOW_MS + 1)
            .unwrap(),
    );
    let submitting_command = dispatch_command(&booking.booking_id, "dispatch-submitting-0002", 900);
    let submitting_dispatch = acquired(
        service
            .claim_dispatch(submitting_command.clone(), NOW_MS + 2)
            .unwrap(),
    );
    assert!(matches!(
        service
            .mark_submitting(&submitting_dispatch.dispatch_id, NOW_MS + 3)
            .unwrap(),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    drop(service);

    let reopened = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS + 4,
    )
    .expect("reopen service for recovery");
    let recovery = reopened.recover_restart(NOW_MS + 5, 32).unwrap();
    assert_eq!(recovery.recovered_acquired, 1);
    assert_eq!(recovery.recovered_submitting, 1);

    let acquired_terminal = match reopened
        .mark_submitting(&acquired_dispatch.dispatch_id, NOW_MS + 6)
        .unwrap()
    {
        MarkSubmittingOutcome::DoNotSend(dispatch) => dispatch,
        MarkSubmittingOutcome::SendOnce(_) => {
            panic!("recovered ACQUIRED dispatch crossed provider handoff")
        }
    };
    assert_eq!(acquired_terminal.state, DispatchState::RecoveredAcquired);
    assert_eq!(acquired_terminal.provisional_micros, 0);

    let submitting_terminal = match reopened
        .mark_submitting(&submitting_dispatch.dispatch_id, NOW_MS + 7)
        .unwrap()
    {
        MarkSubmittingOutcome::DoNotSend(dispatch) => dispatch,
        MarkSubmittingOutcome::SendOnce(_) => {
            panic!("recovered SUBMITTING dispatch was allowed to send twice")
        }
    };
    assert_eq!(submitting_terminal.state, DispatchState::Provisional);
    assert_eq!(submitting_terminal.provisional_micros, 900);
    assert_eq!(
        submitting_terminal.usage_completeness.as_deref(),
        Some("absent")
    );

    assert!(matches!(
        reopened
            .claim_dispatch(acquired_command, NOW_MS + 8)
            .unwrap(),
        DispatchAcquireOutcome::Replay(ref dispatch)
            if dispatch.state == DispatchState::RecoveredAcquired
    ));
    assert!(matches!(
        reopened
            .claim_dispatch(submitting_command, NOW_MS + 9)
            .unwrap(),
        DispatchAcquireOutcome::Replay(ref dispatch)
            if dispatch.state == DispatchState::Provisional
    ));

    let after_recovery = reopened
        .get_booking(&booking.booking_id, NOW_MS + 10)
        .unwrap();
    assert_eq!(after_recovery.state, BookingState::Active);
    assert_eq!(after_recovery.remaining_micros, 4_100);
    assert_eq!(after_recovery.active_dispatch_holds_micros, 0);
    assert_eq!(after_recovery.provisional_consumed_micros, 900);
    assert_eq!(after_recovery.starts_held, 0);
    assert_eq!(after_recovery.starts_consumed, 1);
    assert_eq!(after_recovery.active_dispatches, 0);

    let definitive = acquired(
        reopened
            .claim_dispatch(
                dispatch_command(&booking.booking_id, "dispatch-definitive-0003", 500),
                NOW_MS + 11,
            )
            .unwrap(),
    );
    assert!(matches!(
        reopened
            .mark_submitting(&definitive.dispatch_id, NOW_MS + 12)
            .unwrap(),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    let final_outcome = reopened
        .complete_definitive(
            DefinitiveSettlement {
                dispatch_id: definitive.dispatch_id,
                actual_micros: 125,
                token_spend_json: Some(
                    serde_json::json!({
                        "input": 1,
                        "cache_read": 2,
                        "cache_creation": 3,
                        "output": 4
                    })
                    .to_string(),
                ),
            },
            NOW_MS + 13,
        )
        .unwrap();
    assert_eq!(final_outcome.dispatch.state, DispatchState::Final);
    assert_eq!(final_outcome.dispatch.final_micros, 125);
    assert_eq!(final_outcome.dispatch.provisional_micros, 0);

    let provisional = acquired(
        reopened
            .claim_dispatch(
                dispatch_command(&booking.booking_id, "dispatch-provisional-0004", 600),
                NOW_MS + 14,
            )
            .unwrap(),
    );
    assert!(matches!(
        reopened
            .mark_submitting(&provisional.dispatch_id, NOW_MS + 15)
            .unwrap(),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    let provisional_outcome = reopened
        .complete_provisional(
            &provisional.dispatch_id,
            ProvisionalReason::Absent,
            "provider_usage_absent",
            NOW_MS + 16,
        )
        .unwrap();
    assert_eq!(
        provisional_outcome.dispatch.state,
        DispatchState::Provisional
    );
    assert_eq!(provisional_outcome.dispatch.final_micros, 0);
    assert_eq!(provisional_outcome.dispatch.provisional_micros, 600);

    let corrected = reopened
        .correct_provisional(
            CorrectProvisional {
                dispatch_id: provisional.dispatch_id,
                actual_micros: 200,
                token_spend_json: Some(serde_json::json!({"source": "late_usage"}).to_string()),
            },
            NOW_MS + 17,
        )
        .unwrap();
    assert_eq!(corrected.dispatch.state, DispatchState::Corrected);
    assert_eq!(corrected.dispatch.final_micros, 200);
    assert_eq!(corrected.dispatch.provisional_micros, 0);

    let final_booking = reopened
        .get_booking(&booking.booking_id, NOW_MS + 18)
        .unwrap();
    assert_eq!(final_booking.remaining_micros, 3_775);
    assert_eq!(final_booking.committed_final_micros, 325);
    assert_eq!(final_booking.provisional_consumed_micros, 900);
    assert_eq!(final_booking.starts_consumed, 3);
    assert_eq!(final_booking.active_dispatches, 0);

    let snapshot = reopened.snapshot(NOW_MS + 19, 0, Some(usize::MAX)).unwrap();
    assert!(snapshot.events.len() <= 4);
    assert!(snapshot.bookings.len() <= 2);
    assert!(snapshot.burn.len() <= 4);
    assert!(
        snapshot.events_truncated,
        "more than four planted authority events must prove truncation rather than pass by absence"
    );
    assert!(snapshot
        .alerts
        .iter()
        .any(|alert| alert.code == "accounting_provisional"));
    assert!(reopened.conservation_audit().unwrap().ok);
}

#[test]
fn provisional_alert_survives_utc_rollover_and_clears_only_after_correction() {
    let scratch = ScratchDir::new("reserved-provisional-rollover-alert");
    let open_ms =
        throttle::reserved_capacity::parse_rfc3339_utc_ms("2025-08-10T22:55:00.000Z").unwrap();
    let before_midnight_ms =
        throttle::reserved_capacity::parse_rfc3339_utc_ms("2025-08-10T23:59:30.000Z").unwrap();
    let after_midnight_ms =
        throttle::reserved_capacity::parse_rfc3339_utc_ms("2025-08-11T00:00:10.000Z").unwrap();
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        open_ms,
    )
    .expect("open rollover authority");
    let booking = service
        .create_booking(
            booking_command_for_epoch(
                ReservedProvider::Anthropic,
                "booking-rollover-alert-0001",
                "2025-08-10T23:00:00.000Z",
                2_000,
                1,
                1,
            ),
            open_ms + 1,
        )
        .expect("create before-midnight booking");
    let dispatch = acquired(
        service
            .claim_dispatch(
                dispatch_command(&booking.booking_id, "dispatch-rollover-alert-0001", 700),
                before_midnight_ms - 2,
            )
            .expect("acquire before-midnight dispatch"),
    );
    assert!(matches!(
        service
            .mark_submitting(&dispatch.dispatch_id, before_midnight_ms - 1)
            .unwrap(),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    service
        .complete_provisional(
            &dispatch.dispatch_id,
            ProvisionalReason::Absent,
            "provider_usage_absent",
            before_midnight_ms,
        )
        .expect("record before-midnight provisional outcome");

    let before_rollover = service
        .snapshot(before_midnight_ms + 1, 0, None)
        .expect("snapshot provisional state before midnight");
    assert!(before_rollover.alerts.iter().any(|alert| {
        alert.code == "accounting_provisional"
            && alert.booking_id.as_deref() == Some(booking.booking_id.as_str())
    }));

    service
        .close_expired_bookings(after_midnight_ms, 32)
        .expect("close the old-day booking after its epoch");
    let after_rollover = service
        .snapshot(after_midnight_ms + 1_001, 0, None)
        .expect("snapshot unresolved provisional state after midnight");
    let current_day_pool = after_rollover
        .pools
        .iter()
        .find(|pool| pool.provider == ReservedProvider::Anthropic)
        .expect("current-day Anthropic pool card");
    assert_eq!(current_day_pool.day_key, "2025-08-11");
    assert_eq!(
        current_day_pool.provisional_micros, 0,
        "the current UTC day must not inherit old-day provisional money"
    );
    assert!(
        after_rollover.alerts.iter().any(|alert| {
            alert.code == "accounting_provisional"
                && alert.booking_id.as_deref() == Some(booking.booking_id.as_str())
        }),
        "an unresolved dispatch must remain visible independently of the current pool day"
    );

    service
        .correct_provisional(
            CorrectProvisional {
                dispatch_id: dispatch.dispatch_id,
                actual_micros: 200,
                token_spend_json: Some(serde_json::json!({"source": "late_usage"}).to_string()),
            },
            after_midnight_ms + 1_002,
        )
        .expect("correct old-day provisional accounting");
    let corrected = service
        .snapshot(after_midnight_ms + 2_003, 0, None)
        .expect("snapshot after correction");
    assert!(
        corrected
            .alerts
            .iter()
            .all(|alert| alert.code != "accounting_provisional"),
        "CORRECTED is the self-clearing edge for the persistent alert"
    );
    assert!(service.conservation_audit().unwrap().ok);
}

#[test]
fn snapshot_matches_independent_sql_oracle_for_mixed_accounting_and_cursor() {
    let scratch = ScratchDir::new("reserved-snapshot-sql-oracle");
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS,
    )
    .expect("open snapshot-oracle authority");
    let booking = service
        .create_booking(
            booking_command("booking-snapshot-oracle-0001", 5_000, 2, 4),
            NOW_MS + 1,
        )
        .expect("create snapshot-oracle booking");

    let final_dispatch = acquired(
        service
            .claim_dispatch(
                dispatch_command(&booking.booking_id, "dispatch-oracle-final-0001", 300),
                NOW_MS + 300_010,
            )
            .unwrap(),
    );
    assert!(matches!(
        service
            .mark_submitting(&final_dispatch.dispatch_id, NOW_MS + 300_011)
            .unwrap(),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    service
        .complete_definitive(
            DefinitiveSettlement {
                dispatch_id: final_dispatch.dispatch_id,
                actual_micros: 100,
                token_spend_json: Some(serde_json::json!({"source": "final"}).to_string()),
            },
            NOW_MS + 300_012,
        )
        .expect("settle exact final use");

    let provisional_dispatch = acquired(
        service
            .claim_dispatch(
                dispatch_command(&booking.booking_id, "dispatch-oracle-provisional-0002", 400),
                NOW_MS + 600_010,
            )
            .unwrap(),
    );
    assert!(matches!(
        service
            .mark_submitting(&provisional_dispatch.dispatch_id, NOW_MS + 600_011)
            .unwrap(),
        MarkSubmittingOutcome::SendOnce(_)
    ));
    service
        .complete_provisional(
            &provisional_dispatch.dispatch_id,
            ProvisionalReason::Partial,
            "partial_terminal_usage",
            NOW_MS + 600_012,
        )
        .expect("settle provisional use");
    let released = service
        .release_booking(
            release_command(&booking.booking_id, "release-snapshot-oracle-0001"),
            NOW_MS + 900_010,
        )
        .expect("release remaining booking authority");
    assert_eq!(released.state, BookingState::Released);

    let snapshot = service
        .snapshot(NOW_MS + 902_000, 0, Some(usize::MAX))
        .expect("build bounded snapshot");
    let conn = open_authority_database(&service);
    let sql_pool = conn
        .query_row(
            "WITH booking_totals AS (
                SELECT pool_id,day_key,
                       COALESCE(SUM(remaining_micros),0) AS remaining_micros,
                       COALESCE(SUM(active_dispatch_holds_micros),0)
                           AS active_dispatch_holds_micros,
                       COALESCE(SUM(committed_final_micros),0)
                           AS committed_final_micros,
                       COALESCE(SUM(provisional_consumed_micros),0)
                           AS provisional_consumed_micros,
                       COALESCE(SUM(released_micros),0) AS released_micros
                FROM capacity_bookings
                WHERE pool_id=?1 AND day_key=?2
                GROUP BY pool_id,day_key
             )
             SELECT p.generation,d.authorized_micros,d.unbooked_available_micros,
                    COALESCE(totals.remaining_micros,0),
                    COALESCE(totals.active_dispatch_holds_micros,0),
                    COALESCE(totals.committed_final_micros,0),
                    COALESCE(totals.provisional_consumed_micros,0),
                    COALESCE(totals.released_micros,0),
                    epoch.slot_ceiling,epoch.booked_slots,
                    epoch.start_ceiling,epoch.booked_starts
             FROM reserved_pools p
             JOIN reserved_pool_days d ON d.pool_id=p.pool_id
             LEFT JOIN booking_totals totals
               ON totals.pool_id=d.pool_id AND totals.day_key=d.day_key
             JOIN reserved_pool_epochs epoch ON epoch.pool_id=p.pool_id
             WHERE p.pool_id=?1 AND d.day_key=?2
               AND epoch.epoch_start_ms=(
                   SELECT epoch_start_ms FROM capacity_bookings WHERE booking_id=?3
               )",
            params![
                RESERVED_ANTHROPIC_POOL_ID,
                booking.day_key,
                booking.booking_id
            ],
            |row| {
                Ok((
                    sql_u64(row, 0)?,
                    sql_u64(row, 1)?,
                    sql_u64(row, 2)?,
                    sql_u64(row, 3)?,
                    sql_u64(row, 4)?,
                    sql_u64(row, 5)?,
                    sql_u64(row, 6)?,
                    sql_u64(row, 7)?,
                    sql_u64(row, 8)?,
                    sql_u64(row, 9)?,
                    sql_u64(row, 10)?,
                    sql_u64(row, 11)?,
                ))
            },
        )
        .expect("read independent pool oracle");
    let projected_pool = snapshot
        .pools
        .iter()
        .find(|pool| pool.pool_id == RESERVED_ANTHROPIC_POOL_ID)
        .expect("projected Anthropic pool");
    assert_eq!(
        (
            projected_pool.generation,
            projected_pool.authorized_micros,
            projected_pool.unbooked_available_micros,
            projected_pool.booking_remaining_micros,
            projected_pool.active_holds_micros,
            projected_pool.committed_final_micros,
            projected_pool.provisional_micros,
            projected_pool.released_history_micros,
            projected_pool.concurrency_ceiling,
            projected_pool.booked_slots,
            projected_pool.starts_ceiling,
            projected_pool.booked_starts,
        ),
        sql_pool,
        "pool-card values must equal current SQL authority, not a service-side recomputation"
    );

    let sql_booking = conn
        .query_row(
            "SELECT original_hold_micros,remaining_micros,
                    active_dispatch_holds_micros,committed_final_micros,
                    provisional_consumed_micros,released_micros,concurrency_slots,
                    starts_reserved,starts_held,starts_consumed,active_dispatches,
                    state,resource_version,epoch_closed
             FROM capacity_bookings WHERE booking_id=?1",
            params![booking.booking_id],
            |row| {
                Ok((
                    sql_u64(row, 0)?,
                    sql_u64(row, 1)?,
                    sql_u64(row, 2)?,
                    sql_u64(row, 3)?,
                    sql_u64(row, 4)?,
                    sql_u64(row, 5)?,
                    sql_u64(row, 6)?,
                    sql_u64(row, 7)?,
                    sql_u64(row, 8)?,
                    sql_u64(row, 9)?,
                    sql_u64(row, 10)?,
                    row.get::<_, String>(11)?,
                    sql_u64(row, 12)?,
                    row.get::<_, bool>(13)?,
                ))
            },
        )
        .expect("read independent booking oracle");
    let projected_booking = snapshot
        .bookings
        .iter()
        .find(|candidate| candidate.booking_id == booking.booking_id)
        .expect("projected mixed-accounting booking");
    let (
        sql_original,
        sql_remaining,
        sql_active_holds,
        sql_final,
        sql_provisional,
        sql_released,
        sql_slots,
        sql_starts_reserved,
        sql_starts_held,
        sql_starts_consumed,
        sql_active_dispatches,
        sql_state,
        sql_resource_version,
        sql_epoch_closed,
    ) = sql_booking;
    assert_eq!(
        (
            projected_booking.original_hold_micros,
            projected_booking.remaining_micros,
            projected_booking.active_dispatch_holds_micros,
            projected_booking.committed_final_micros,
            projected_booking.provisional_consumed_micros,
            projected_booking.released_micros,
        ),
        (
            sql_original,
            sql_remaining,
            sql_active_holds,
            sql_final,
            sql_provisional,
            sql_released,
        ),
        "booking money projection must equal its durable row"
    );
    assert_eq!(
        (
            projected_booking.concurrency_slots,
            projected_booking.starts_reserved,
            projected_booking.starts_held,
            projected_booking.starts_consumed,
            projected_booking.active_dispatches,
            projected_booking.state.as_db().to_owned(),
            projected_booking.resource_version,
            projected_booking.epoch_closed,
        ),
        (
            sql_slots,
            sql_starts_reserved,
            sql_starts_held,
            sql_starts_consumed,
            sql_active_dispatches,
            sql_state,
            sql_resource_version,
            sql_epoch_closed,
        ),
        "booking lifecycle projection must equal its durable row"
    );
    assert_eq!(
        (
            projected_booking.committed_final_micros,
            projected_booking.provisional_consumed_micros,
            projected_booking.released_micros,
        ),
        (100, 400, 4_500),
        "the equality oracle must exercise final, provisional, and released categories"
    );

    let mut statement = conn
        .prepare(
            "SELECT day_key,bucket_start_ms,unbooked_available_micros,
                    booking_remaining_micros,active_holds_micros,
                    committed_final_micros,provisional_micros,
                    released_history_micros
             FROM capacity_burn_buckets WHERE pool_id=?1
             ORDER BY bucket_start_ms",
        )
        .unwrap();
    let sql_burn = statement
        .query_map(params![RESERVED_ANTHROPIC_POOL_ID], |row| {
            Ok((
                row.get::<_, String>(0)?,
                sql_u64(row, 1)?,
                sql_u64(row, 2)?,
                sql_u64(row, 3)?,
                sql_u64(row, 4)?,
                sql_u64(row, 5)?,
                sql_u64(row, 6)?,
                sql_u64(row, 7)?,
            ))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let projected_burn = snapshot
        .burn
        .iter()
        .filter(|bucket| bucket.pool_id == RESERVED_ANTHROPIC_POOL_ID)
        .map(|bucket| {
            (
                bucket.day_key.clone(),
                bucket.bucket_start_ms,
                bucket.unbooked_available_micros,
                bucket.booking_remaining_micros,
                bucket.active_holds_micros,
                bucket.committed_final_micros,
                bucket.provisional_micros,
                bucket.released_history_micros,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(projected_burn, sql_burn);
    assert_eq!(
        sql_burn.len(),
        2,
        "burn retention must enforce its at-rest bound"
    );
    let latest_sql_burn = &sql_burn[1];
    assert_eq!(
        (
            latest_sql_burn.2,
            latest_sql_burn.3,
            latest_sql_burn.4,
            latest_sql_burn.5,
            latest_sql_burn.6,
            latest_sql_burn.7,
        ),
        (sql_pool.2, sql_pool.3, sql_pool.4, sql_pool.5, sql_pool.6, sql_pool.7,),
        "the newest retained burn observation must equal current authoritative totals"
    );
    assert_ne!(
        (sql_burn[0].2, sql_burn[0].3, sql_burn[0].7),
        (sql_burn[1].2, sql_burn[1].3, sql_burn[1].7),
        "an older retained observation must differ from current state so the audit cannot treat it as current"
    );

    let (authoritative_cursor, event_count) = conn
        .query_row(
            "SELECT COALESCE(MAX(seq),0),COUNT(*) FROM capacity_events",
            [],
            |row| Ok((sql_u64(row, 0)?, sql_u64(row, 1)?)),
        )
        .unwrap();
    assert_eq!(snapshot.event_cursor, authoritative_cursor);
    assert!(event_count > snapshot.events.len() as u64);
    assert_eq!(snapshot.events.len(), policy().projection.event_limit);
    assert!(
        snapshot.events_truncated,
        "bounded event-tail truncation is expected projection metadata, not an integrity defect"
    );
    assert!(
        service.conservation_audit().unwrap().ok,
        "retained historical burn observations and a truncated response tail are valid at rest"
    );
}

#[test]
fn conservation_audit_detects_projection_cursor_and_latest_burn_corruption() {
    let cursor_scratch = ScratchDir::new("reserved-audit-cursor-sabotage");
    let cursor_service = ReservedCapacityService::open_with_credentials(
        cursor_scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS,
    )
    .expect("open cursor-sabotage authority");
    cursor_service
        .create_booking(
            booking_command("booking-cursor-sabotage-0001", 1_000, 1, 1),
            NOW_MS + 1,
        )
        .unwrap();
    assert!(cursor_service.conservation_audit().unwrap().ok);
    let cursor_conn = open_authority_database(&cursor_service);
    let max_event_seq = cursor_conn
        .query_row("SELECT MAX(seq) FROM capacity_events", [], |row| {
            sql_u64(row, 0)
        })
        .unwrap();
    assert!(
        max_event_seq > 0,
        "cursor sabotage requires a planted event"
    );
    cursor_conn
        .execute(
            "UPDATE capacity_projection_meta SET latest_event_seq=?1 WHERE slot=0",
            params![sql_i64(max_event_seq - 1)],
        )
        .unwrap();
    drop(cursor_conn);
    let cursor_report = cursor_service.conservation_audit().unwrap();
    assert!(!cursor_report.ok);
    assert!(cursor_report
        .violations
        .iter()
        .any(|violation| violation.scope == "projection_meta"));

    let burn_scratch = ScratchDir::new("reserved-audit-burn-sabotage");
    let burn_service = ReservedCapacityService::open_with_credentials(
        burn_scratch.path(),
        policy(),
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS,
    )
    .expect("open burn-sabotage authority");
    burn_service
        .create_booking(
            booking_command("booking-burn-sabotage-0001", 1_000, 1, 1),
            NOW_MS + 1,
        )
        .unwrap();
    assert!(burn_service.conservation_audit().unwrap().ok);
    let burn_conn = open_authority_database(&burn_service);
    let changed = burn_conn
        .execute(
            "UPDATE capacity_burn_buckets
             SET booking_remaining_micros=booking_remaining_micros+1
             WHERE rowid=(
                 SELECT rowid FROM capacity_burn_buckets
                 WHERE pool_id=?1 ORDER BY bucket_start_ms DESC LIMIT 1
             )",
            params![RESERVED_ANTHROPIC_POOL_ID],
        )
        .unwrap();
    assert_eq!(
        changed, 1,
        "burn sabotage must mutate one planted latest bucket"
    );
    drop(burn_conn);
    let burn_report = burn_service.conservation_audit().unwrap();
    assert!(!burn_report.ok);
    assert!(burn_report
        .violations
        .iter()
        .any(|violation| violation.scope == "burn_bucket_projection"));
}

#[test]
fn conservation_audit_detects_deleted_newest_pool_day_burn_projection() {
    let scratch = ScratchDir::new("reserved-audit-burn-deletion-sabotage");
    let mut bounded_policy = policy();
    bounded_policy.projection.burn_bucket_limit = 1;
    let service = ReservedCapacityService::open_with_credentials(
        scratch.path(),
        bounded_policy,
        credentials(),
        AUTHORITY.to_owned(),
        NOW_MS,
    )
    .expect("open burn-deletion-sabotage authority");
    let older_day = service
        .create_booking(
            booking_command("booking-burn-deletion-old-0001", 1_000, 1, 1),
            NOW_MS + 1,
        )
        .expect("create older pool-day mutation");
    let newest_day = service
        .create_booking(
            booking_command_for_epoch(
                ReservedProvider::Anthropic,
                "booking-burn-deletion-new-0001",
                "2025-08-11T00:00:00.000Z",
                1_000,
                1,
                1,
            ),
            NOW_MS + 2,
        )
        .expect("create newest pool-day mutation in the same burn bucket");
    assert_ne!(older_day.day_key, newest_day.day_key);
    assert!(service.conservation_audit().unwrap().ok);

    let burn_conn = open_authority_database(&service);
    let retained_days = {
        let mut statement = burn_conn
            .prepare(
                "SELECT day_key FROM capacity_burn_buckets
                 WHERE pool_id=?1 ORDER BY bucket_start_ms",
            )
            .unwrap();
        statement
            .query_map(params![RESERVED_ANTHROPIC_POOL_ID], |row| {
                row.get::<_, String>(0)
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    assert_eq!(
        retained_days,
        vec![newest_day.day_key.clone()],
        "bounded retention may remove every bucket for an older pool day but must retain the just-materialized day on a bucket tie"
    );
    let deleted = burn_conn
        .execute(
            "DELETE FROM capacity_burn_buckets WHERE pool_id=?1 AND day_key=?2",
            params![RESERVED_ANTHROPIC_POOL_ID, newest_day.day_key],
        )
        .unwrap();
    assert_eq!(
        deleted, 1,
        "deletion sabotage must remove the planted newest materialization"
    );
    drop(burn_conn);

    let report = service.conservation_audit().unwrap();
    assert!(!report.ok);
    assert!(report.violations.iter().any(|violation| {
        violation.scope == "burn_bucket_projection"
            && violation.resource_id
                == format!(
                    "{}:{}:missing",
                    RESERVED_ANTHROPIC_POOL_ID, newest_day.day_key
                )
    }));
}
