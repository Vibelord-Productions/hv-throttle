use rusqlite::{params, Connection, OptionalExtension, Transaction};

use super::*;

// Transaction failpoints are compiled only into the library unit-test build.
// One declaration generates the enum, the complete iteration set, the source
// token used by the site-bijection detector, and exhaustive scenario routing.
// Adding a point therefore cannot silently omit it from `ALL` or fall through
// to a wildcard fixture. The production binary contains neither the switch nor
// a runtime branch.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransactionScenario {
    Create,
    MaterializeRetention,
    Release,
    Claim,
    Handoff,
    Definitive,
    Overhold,
    Provisional,
    Correction,
    RecoverAcquired,
    RecoverBatchMaintenance,
    ExpiryMaintenance,
    ExpiryActiveMaintenance,
    AdoptNew,
    AdoptDegrade,
    AdoptCredentialRepair,
    AdoptGenerationUpgrade,
}

#[cfg(test)]
macro_rules! declare_transaction_failpoints {
    ($($point:ident => $scenario:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub(super) enum TransactionFailpoint {
            $($point),+
        }

        impl TransactionFailpoint {
            const ALL: &'static [Self] = &[$(Self::$point),+];

            const fn name(self) -> &'static str {
                match self {
                    $(Self::$point => stringify!($point)),+
                }
            }

            const fn scenario(self) -> TransactionScenario {
                match self {
                    $(Self::$point => TransactionScenario::$scenario),+
                }
            }
        }
    };
}

#[cfg(test)]
declare_transaction_failpoints! {
    CreateAfterPoolDaySeed => Create,
    CreateAfterEpochSeed => Create,
    CreateAfterPoolDayDebit => Create,
    CreateAfterEpochDebit => Create,
    CreateAfterBookingInsert => Create,
    CreateAfterEvent => Create,
    CreateAfterProjection => Create,
    CreateAfterIdempotencyReceipt => Create,
    ReleaseAfterFinalize => Release,
    ReleaseAfterEvent => Release,
    ReleaseAfterProjection => Release,
    ReleaseAfterIdempotencyReceipt => Release,
    ClaimAfterBookingDebit => Claim,
    ClaimAfterDispatchInsert => Claim,
    ClaimAfterEvent => Claim,
    ClaimAfterProjection => Claim,
    HandoffAfterDispatchState => Handoff,
    HandoffAfterBookingStart => Handoff,
    HandoffAfterEvent => Handoff,
    DefinitiveAfterBookingCounters => Definitive,
    DefinitiveAfterPoolDayCounters => Definitive,
    DefinitiveAfterDispatchState => Definitive,
    DefinitiveAfterUsage => Definitive,
    DefinitiveAfterBookingFinish => Definitive,
    DefinitiveAfterEvent => Definitive,
    DefinitiveAfterProjection => Definitive,
    OverholdAfterProvisionalCounters => Overhold,
    OverholdAfterDispatchState => Overhold,
    OverholdAfterPoolDegraded => Overhold,
    OverholdAfterUsage => Overhold,
    OverholdAfterBookingFinish => Overhold,
    OverholdAfterEvent => Overhold,
    OverholdAfterProjection => Overhold,
    ProvisionalAfterCounters => Provisional,
    ProvisionalAfterDispatchState => Provisional,
    ProvisionalAfterUsage => Provisional,
    ProvisionalAfterBookingFinish => Provisional,
    ProvisionalAfterEvent => Provisional,
    ProvisionalAfterProjection => Provisional,
    CorrectionAfterBookingCounters => Correction,
    CorrectionAfterPoolDayCounters => Correction,
    CorrectionAfterDispatchState => Correction,
    CorrectionAfterUsage => Correction,
    CorrectionAfterBookingFinish => Correction,
    CorrectionAfterEvent => Correction,
    CorrectionAfterProjection => Correction,
    RecoverAcquiredAfterBookingCounters => RecoverAcquired,
    RecoverAcquiredAfterDispatchState => RecoverAcquired,
    RecoverAcquiredAfterUsage => RecoverAcquired,
    RecoverAcquiredAfterBookingFinish => RecoverAcquired,
    RecoverAcquiredAfterEvent => RecoverAcquired,
    RecoverAcquiredAfterProjection => RecoverAcquired,
    RecoverBatchAfterDispatches => RecoverBatchMaintenance,
    RecoverBatchAfterExpiry => RecoverBatchMaintenance,
    ExpiryAfterFinalize => ExpiryMaintenance,
    ExpiryAfterEpochClosed => ExpiryActiveMaintenance,
    ExpiryAfterEvent => ExpiryMaintenance,
    ExpiryAfterProjection => ExpiryMaintenance,
    AppendEventAfterInsert => Create,
    AppendEventAfterProjectionMeta => Create,
    MaterializeAfterBucketUpsert => MaterializeRetention,
    MaterializeAfterRetentionDelete => MaterializeRetention,
    ProvisionalCountersAfterBooking => Provisional,
    ProvisionalCountersAfterPoolDay => Provisional,
    FinalizeAfterPoolDayReturn => Release,
    FinalizeAfterEpochReturn => Release,
    FinalizeAfterBookingTerminal => Release,
    FinishAfterStateUpdate => Provisional,
    InsertUsageAfterInsert => Provisional,
    AdoptAfterPoolInsert => AdoptNew,
    PoolDegradedAfterUpdate => AdoptDegrade,
    AdoptAfterCredentialFingerprint => AdoptCredentialRepair,
    AdoptAfterTransientDegradeClear => AdoptCredentialRepair,
    AdoptAfterPoolDayResize => AdoptGenerationUpgrade,
    AdoptAfterEpochResize => AdoptGenerationUpgrade,
    AdoptAfterPoolPolicyUpdate => AdoptGenerationUpgrade,
    AdoptAfterEvent => AdoptGenerationUpgrade,
}

#[cfg(test)]
mod transaction_failpoints {
    use std::cell::Cell;

    use super::TransactionFailpoint;
    use crate::reserved_capacity::wire::{ErrorCode, ReservedError};

    thread_local! {
        static NEXT: Cell<Option<TransactionFailpoint>> = const { Cell::new(None) };
    }

    pub(super) fn arm(point: TransactionFailpoint) {
        NEXT.with(|next| {
            assert!(
                next.get().is_none(),
                "a prior transaction failpoint remained armed"
            );
            next.set(Some(point));
        });
    }

    pub(super) fn hit(point: TransactionFailpoint) -> Result<(), ReservedError> {
        NEXT.with(|next| {
            if next.get() == Some(point) {
                next.set(None);
                Err(ReservedError::new(
                    ErrorCode::InvalidRequest,
                    "injected transaction-prefix failure",
                ))
            } else {
                Ok(())
            }
        })
    }

    pub(super) fn assert_consumed(point: TransactionFailpoint) {
        NEXT.with(|next| {
            assert_eq!(
                next.get(),
                None,
                "transaction did not reach armed failpoint {point:?}"
            );
        });
    }
}

#[cfg(test)]
pub(super) fn hit_transaction_failpoint(point: TransactionFailpoint) -> Result<(), ReservedError> {
    transaction_failpoints::hit(point)
}

#[cfg(test)]
macro_rules! transaction_failpoint {
    ($point:ident) => {
        transaction_failpoints::hit(TransactionFailpoint::$point)?
    };
}

#[cfg(not(test))]
macro_rules! transaction_failpoint {
    ($point:ident) => {};
}

impl Store {
    /// Probe the durable create-operation receipt before evaluating mutable
    /// pool readiness or epoch time.  `create_booking` repeats this exact
    /// check inside its write transaction, so a `None` result grants no race
    /// authority to create.
    pub(in crate::reserved_capacity) fn probe_create_booking_replay(
        &self,
        authority_id: &str,
        idempotency_key: &str,
        digest: &RequestDigest,
    ) -> Result<Option<BookingResource>, ReservedError> {
        if !self.ready() {
            return Err(store_unavailable());
        }
        let conn = self.writer.conn.lock();
        if !self.ready() {
            return Err(store_unavailable());
        }
        let result = read_idempotent_booking(
            &conn,
            authority_id,
            "create_booking",
            idempotency_key,
            digest,
        );
        if let Err(error) = &result {
            self.latch_authority_error(error);
        }
        result
    }

    /// Probe an existing dispatch receipt before mutable provider readiness.
    /// Replays still prove the immutable authority/route/model/digest binding;
    /// they merely skip checks whose later failure cannot undo an already
    /// committed at-most-once dispatch. `claim_dispatch` performs the same
    /// probe again under `BEGIN IMMEDIATE` before any new acquisition.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::reserved_capacity) fn probe_dispatch_replay(
        &self,
        authority_id: &str,
        booking_id: &str,
        idempotency_key: &str,
        digest: &RequestDigest,
        provider: ReservedProvider,
        model: &str,
    ) -> Result<Option<DispatchResource>, ReservedError> {
        if !self.ready() {
            return Err(store_unavailable());
        }
        let conn = self.writer.conn.lock();
        if !self.ready() {
            return Err(store_unavailable());
        }
        let result = read_idempotent_dispatch(
            &conn,
            authority_id,
            booking_id,
            idempotency_key,
            digest,
            provider,
            model,
        );
        if let Err(error) = &result {
            self.latch_authority_error(error);
        }
        result
    }

    pub(in crate::reserved_capacity) fn create_booking(
        &self,
        input: CreateInput,
    ) -> Result<BookingResource, ReservedError> {
        self.with_write_tx(|tx| {
            if let Some(replay) = read_idempotent_booking(
                tx,
                &input.authority_id,
                "create_booking",
                &input.idempotency_key,
                &input.digest,
            )? {
                return Ok(replay);
            }

            let pool_id = input.provider.pool_id();
            let pool = read_pool_policy(tx, pool_id)?.ok_or_else(|| {
                ReservedError::new(
                    ErrorCode::CredentialDegraded,
                    "reserved-capacity pool is not ready",
                )
            })?;
            if !pool.enabled || pool.degraded_reason.is_some() {
                return Err(ReservedError::new(
                    ErrorCode::CredentialDegraded,
                    "reserved-capacity pool is degraded",
                ));
            }
            if pool.credential_fingerprint.is_none() {
                return Err(ReservedError::new(
                    ErrorCode::CredentialDegraded,
                    "reserved-capacity provider credential is missing",
                ));
            }
            if !pool.allowed_models.contains(&input.model) {
                return Err(ReservedError::new(
                    ErrorCode::UnsupportedModel,
                    "model is not allowed by the reserved-capacity pool",
                ));
            }

            tx.execute(
                "INSERT OR IGNORE INTO reserved_pool_days(
                    pool_id,day_key,authorized_micros,unbooked_available_micros,
                    committed_final_micros,provisional_consumed_micros,updated_ms
                 ) VALUES (?1,?2,?3,?3,0,0,?4)",
                params![
                    pool_id,
                    input.day_key,
                    to_i64(pool.daily_authorized_micros)?,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(CreateAfterPoolDaySeed);
            tx.execute(
                "INSERT OR IGNORE INTO reserved_pool_epochs(
                    pool_id,epoch_start_ms,slot_ceiling,start_ceiling,
                    booked_slots,booked_starts,updated_ms
                 ) VALUES (?1,?2,?3,?4,0,0,?5)",
                params![
                    pool_id,
                    to_i64(input.epoch_start_ms)?,
                    to_i64(pool.concurrency_ceiling)?,
                    to_i64(pool.starts_per_epoch)?,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(CreateAfterEpochSeed);

            let available = tx
                .query_row(
                    "SELECT unbooked_available_micros FROM reserved_pool_days
                     WHERE pool_id=?1 AND day_key=?2",
                    params![pool_id, input.day_key],
                    |row| row.get::<_, i64>(0),
                )
                .map_err(|_| store_unavailable())?;
            if from_i64(available)? < input.hold_micros {
                return Err(ReservedError::new(
                    ErrorCode::MoneyUnavailable,
                    "reserved-capacity pool-day money is unavailable",
                ));
            }
            let (slot_ceiling, start_ceiling, booked_slots, booked_starts) = tx
                .query_row(
                    "SELECT slot_ceiling,start_ceiling,booked_slots,booked_starts
                     FROM reserved_pool_epochs WHERE pool_id=?1 AND epoch_start_ms=?2",
                    params![pool_id, to_i64(input.epoch_start_ms)?],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .map_err(|_| store_unavailable())?;
            let new_slots = checked_add(from_i64(booked_slots)?, input.concurrency_slots)?;
            if new_slots > from_i64(slot_ceiling)? {
                return Err(ReservedError::new(
                    ErrorCode::SlotsUnavailable,
                    "reserved-capacity pool-epoch slots are unavailable",
                ));
            }
            let new_starts = checked_add(from_i64(booked_starts)?, input.starts)?;
            if new_starts > from_i64(start_ceiling)? {
                return Err(ReservedError::new(
                    ErrorCode::StartsUnavailable,
                    "reserved-capacity pool-epoch starts are unavailable",
                ));
            }

            let booking_id = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "UPDATE reserved_pool_days
                 SET unbooked_available_micros=unbooked_available_micros-?3,
                     updated_ms=?4
                 WHERE pool_id=?1 AND day_key=?2",
                params![
                    pool_id,
                    input.day_key,
                    to_i64(input.hold_micros)?,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(CreateAfterPoolDayDebit);
            tx.execute(
                "UPDATE reserved_pool_epochs
                 SET booked_slots=?3, booked_starts=?4, updated_ms=?5
                 WHERE pool_id=?1 AND epoch_start_ms=?2",
                params![
                    pool_id,
                    to_i64(input.epoch_start_ms)?,
                    to_i64(new_slots)?,
                    to_i64(new_starts)?,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(CreateAfterEpochDebit);
            tx.execute(
                "INSERT INTO capacity_bookings(
                    booking_id,authority_id,pool_id,pool_generation,provider,model,
                    day_key,epoch_start_ms,end_ms,original_hold_micros,remaining_micros,
                    active_dispatch_holds_micros,committed_final_micros,
                    provisional_consumed_micros,released_micros,concurrency_slots,
                    starts_reserved,starts_held,starts_consumed,active_dispatches,
                    state,resource_version,epoch_closed,created_ms,updated_ms,terminal_ms
                 ) VALUES (
                    ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10,
                    0,0,0,0,?11,?12,0,0,0,'RESERVED',1,0,?13,?13,NULL
                 )",
                params![
                    booking_id,
                    input.authority_id,
                    pool_id,
                    to_i64(pool.generation)?,
                    input.provider.as_str(),
                    input.model,
                    input.day_key,
                    to_i64(input.epoch_start_ms)?,
                    to_i64(input.end_ms)?,
                    to_i64(input.hold_micros)?,
                    to_i64(input.concurrency_slots)?,
                    to_i64(input.starts)?,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(CreateAfterBookingInsert);
            append_event(
                tx,
                Some(&booking_id),
                Some(pool_id),
                "booking_reserved",
                Some(1),
                serde_json::json!({
                    "hold_micros": input.hold_micros,
                    "concurrency_slots": input.concurrency_slots,
                    "starts": input.starts
                }),
                input.now_ms,
            )?;
            transaction_failpoint!(CreateAfterEvent);
            materialize_pool(tx, pool_id, &input.day_key, input.now_ms, &self.limits)?;
            transaction_failpoint!(CreateAfterProjection);
            let resource =
                read_booking(tx, &booking_id)?.to_resource(input.now_ms, input.request_id.clone());
            let response_json =
                serde_json::to_string(&resource).map_err(|_| store_unavailable())?;
            tx.execute(
                "INSERT INTO capacity_idempotency(
                    authority_id,operation,idempotency_key,request_digest,
                    resource_id,response_status,response_json,created_ms
                 ) VALUES (?1,'create_booking',?2,?3,?4,201,?5,?6)",
                params![
                    input.authority_id,
                    input.idempotency_key,
                    input.digest.as_bytes().as_slice(),
                    booking_id,
                    response_json,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(CreateAfterIdempotencyReceipt);
            Ok(resource)
        })
    }

    pub(in crate::reserved_capacity) fn get_booking(
        &self,
        authority_id: &str,
        booking_id: &str,
        now_ms: u64,
        request_id: String,
    ) -> Result<BookingResource, ReservedError> {
        if !self.ready() {
            return Err(store_unavailable());
        }
        let conn = self.writer.conn.lock();
        if !self.ready() {
            return Err(store_unavailable());
        }
        let result = (|| {
            let booking = read_booking(&conn, booking_id)?;
            ensure_authority(&booking, authority_id)?;
            Ok(booking.to_resource(now_ms, request_id))
        })();
        if let Err(error) = &result {
            self.latch_authority_error(error);
        }
        result
    }

    pub(in crate::reserved_capacity) fn release_booking(
        &self,
        input: ReleaseInput,
    ) -> Result<BookingResource, ReservedError> {
        self.with_write_tx(|tx| {
            let operation = format!("release_booking:{}", input.booking_id);
            if let Some(replay) = read_idempotent_booking(
                tx,
                &input.authority_id,
                &operation,
                &input.idempotency_key,
                &input.digest,
            )? {
                return Ok(replay);
            }
            let booking = read_booking(tx, &input.booking_id)?;
            ensure_authority(&booking, &input.authority_id)?;
            if booking.active_dispatches != 0 {
                return Err(ReservedError::new(
                    ErrorCode::BookingActive,
                    "an active dispatch prevents booking release",
                )
                .for_resource(&input.booking_id));
            }
            if !booking.state.is_terminal() {
                finalize_booking(tx, &booking, BookingState::Released, input.now_ms, true)?;
                transaction_failpoint!(ReleaseAfterFinalize);
                append_event(
                    tx,
                    Some(&booking.booking_id),
                    Some(&booking.pool_id),
                    "booking_released",
                    Some(checked_add(booking.resource_version, 1)?),
                    serde_json::json!({"released_micros": booking.remaining_micros}),
                    input.now_ms,
                )?;
                transaction_failpoint!(ReleaseAfterEvent);
                materialize_pool(
                    tx,
                    &booking.pool_id,
                    &booking.day_key,
                    input.now_ms,
                    &self.limits,
                )?;
                transaction_failpoint!(ReleaseAfterProjection);
            }
            let resource = read_booking(tx, &input.booking_id)?
                .to_resource(input.now_ms, input.request_id.clone());
            let response_json =
                serde_json::to_string(&resource).map_err(|_| store_unavailable())?;
            tx.execute(
                "INSERT INTO capacity_idempotency(
                    authority_id,operation,idempotency_key,request_digest,
                    resource_id,response_status,response_json,created_ms
                 ) VALUES (?1,?2,?3,?4,?5,200,?6,?7)",
                params![
                    input.authority_id,
                    operation,
                    input.idempotency_key,
                    input.digest.as_bytes().as_slice(),
                    input.booking_id,
                    response_json,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(ReleaseAfterIdempotencyReceipt);
            Ok(resource)
        })
    }

    pub(in crate::reserved_capacity) fn claim_dispatch(
        &self,
        input: AcquireInput,
    ) -> Result<DispatchAcquireResult, ReservedError> {
        self.with_write_tx(|tx| {
            if let Some(dispatch) = read_idempotent_dispatch(
                tx,
                &input.authority_id,
                &input.booking_id,
                &input.idempotency_key,
                &input.digest,
                input.provider,
                &input.model,
            )? {
                return Ok(DispatchAcquireResult {
                    dispatch,
                    replay: true,
                });
            }
            let booking = read_booking(tx, &input.booking_id)?;
            ensure_authority(&booking, &input.authority_id)?;
            if booking.provider != input.provider || booking.pool_id != input.provider.pool_id() {
                return Err(ReservedError::new(
                    ErrorCode::UnsupportedRoute,
                    "provider route does not match the capacity booking",
                ));
            }
            if booking.model != input.model {
                return Err(ReservedError::new(
                    ErrorCode::UnsupportedModel,
                    "provider request model does not match the capacity booking",
                ));
            }
            ensure_booking_authority_rows(tx, &booking)?;
            let pool = read_pool_policy(tx, &booking.pool_id)?.ok_or_else(|| {
                ReservedError::new(
                    ErrorCode::CredentialDegraded,
                    "reserved-capacity pool is unavailable",
                )
            })?;
            if pool.generation != booking.pool_generation {
                return Err(ReservedError::new(
                    ErrorCode::BookingGenerationStale,
                    "capacity booking credential generation is stale",
                ));
            }
            if !pool.enabled || pool.degraded_reason.is_some() {
                return Err(ReservedError::new(
                    ErrorCode::CredentialDegraded,
                    "reserved-capacity pool is degraded",
                ));
            }
            match booking.state {
                BookingState::Released | BookingState::Expired => {
                    return Err(ReservedError::new(
                        ErrorCode::BookingExpired,
                        "capacity booking is terminal",
                    ))
                }
                BookingState::Exhausted => {
                    return Err(ReservedError::new(
                        ErrorCode::BookingExhausted,
                        "capacity booking is exhausted",
                    ))
                }
                BookingState::Reserved | BookingState::Active => {}
            }
            if input.now_ms < booking.epoch_start_ms {
                return Err(ReservedError::new(
                    ErrorCode::WindowUnaligned,
                    "capacity booking epoch has not started",
                ));
            }
            if booking.epoch_closed || input.now_ms >= booking.end_ms {
                return Err(ReservedError::new(
                    ErrorCode::BookingExpired,
                    "capacity booking epoch has closed",
                ));
            }
            if input.held_micros == 0 || input.held_micros > booking.remaining_micros {
                return Err(ReservedError::new(
                    ErrorCode::MoneyUnavailable,
                    "request hold does not fit the capacity booking",
                ));
            }
            if booking.active_dispatches >= booking.concurrency_slots {
                return Err(ReservedError::new(
                    ErrorCode::SlotsUnavailable,
                    "capacity booking has no free dispatch slot",
                ));
            }
            if checked_add(booking.starts_held, booking.starts_consumed)? >= booking.starts_reserved
            {
                return Err(ReservedError::new(
                    ErrorCode::StartsUnavailable,
                    "capacity booking has no remaining dispatch start",
                ));
            }
            if input.pricing_version.is_empty() || input.pricing_version.len() > 128 {
                return Err(ReservedError::new(
                    ErrorCode::InvalidRequest,
                    "reserved-capacity pricing version is invalid",
                ));
            }

            let dispatch_id = uuid::Uuid::new_v4().to_string();
            let new_version = checked_add(booking.resource_version, 1)?;
            tx.execute(
                "UPDATE capacity_bookings SET
                    remaining_micros=remaining_micros-?2,
                    active_dispatch_holds_micros=active_dispatch_holds_micros+?2,
                    starts_held=starts_held+1,
                    active_dispatches=active_dispatches+1,
                    state='ACTIVE', resource_version=?3, updated_ms=?4
                 WHERE booking_id=?1",
                params![
                    booking.booking_id,
                    to_i64(input.held_micros)?,
                    to_i64(new_version)?,
                    to_i64(input.now_ms)?,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(ClaimAfterBookingDebit);
            tx.execute(
                "INSERT INTO capacity_dispatches(
                    dispatch_id,booking_id,idempotency_key,request_digest,state,
                    held_micros,final_micros,provisional_micros,start_held,
                    start_consumed,acquired_ms,transport_handoff_ms,terminal_ms,
                    terminal_kind,usage_completeness,pricing_version
                 ) VALUES (?1,?2,?3,?4,'ACQUIRED',?5,0,0,1,0,?6,NULL,NULL,NULL,NULL,?7)",
                params![
                    dispatch_id,
                    booking.booking_id,
                    input.idempotency_key,
                    input.digest.as_bytes().as_slice(),
                    to_i64(input.held_micros)?,
                    to_i64(input.now_ms)?,
                    input.pricing_version,
                ],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(ClaimAfterDispatchInsert);
            append_event(
                tx,
                Some(&booking.booking_id),
                Some(&booking.pool_id),
                "dispatch_acquired",
                Some(new_version),
                serde_json::json!({
                    "dispatch_id": dispatch_id,
                    "held_micros": input.held_micros
                }),
                input.now_ms,
            )?;
            transaction_failpoint!(ClaimAfterEvent);
            materialize_pool(
                tx,
                &booking.pool_id,
                &booking.day_key,
                input.now_ms,
                &self.limits,
            )?;
            transaction_failpoint!(ClaimAfterProjection);
            Ok(DispatchAcquireResult {
                dispatch: read_dispatch(tx, &dispatch_id)?.to_resource(),
                replay: false,
            })
        })
    }

    pub(in crate::reserved_capacity) fn mark_submitting(
        &self,
        dispatch_id: &str,
        now_ms: u64,
    ) -> Result<MarkSubmittingResult, ReservedError> {
        self.with_write_tx(|tx| {
            let dispatch = read_dispatch(tx, dispatch_id)?;
            if dispatch.state != DispatchState::Acquired {
                return Ok(MarkSubmittingResult {
                    dispatch: dispatch.to_resource(),
                    send_once: false,
                });
            }
            ensure_acquired_pre_handoff(&dispatch)?;
            let booking = read_booking(tx, &dispatch.booking_id)?;
            ensure_booking_authority_rows(tx, &booking)?;
            if booking.epoch_closed || now_ms < booking.epoch_start_ms || now_ms >= booking.end_ms {
                recover_acquired(tx, &dispatch, &booking, now_ms, &self.limits)?;
                return Ok(MarkSubmittingResult {
                    dispatch: read_dispatch(tx, dispatch_id)?.to_resource(),
                    send_once: false,
                });
            }
            let new_version = checked_add(booking.resource_version, 1)?;
            tx.execute(
                "UPDATE capacity_dispatches SET
                    state='SUBMITTING',start_held=0,start_consumed=1,
                    transport_handoff_ms=?2
                 WHERE dispatch_id=?1 AND state='ACQUIRED'",
                params![dispatch_id, to_i64(now_ms)?],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(HandoffAfterDispatchState);
            tx.execute(
                "UPDATE capacity_bookings SET
                    starts_held=starts_held-1, starts_consumed=starts_consumed+1,
                    resource_version=?2,updated_ms=?3
                 WHERE booking_id=?1",
                params![booking.booking_id, to_i64(new_version)?, to_i64(now_ms)?],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(HandoffAfterBookingStart);
            append_event(
                tx,
                Some(&booking.booking_id),
                Some(&booking.pool_id),
                "transport_handoff",
                Some(new_version),
                serde_json::json!({"dispatch_id": dispatch_id}),
                now_ms,
            )?;
            transaction_failpoint!(HandoffAfterEvent);
            // Handoff changes dispatch state and start counters only. Neither
            // value exists in `capacity_burn_buckets`, so materializing here
            // rewrote a byte-identical bucket and the old post-projection
            // failpoint claimed a mutation prefix that did not exist. The
            // event above is the durable handoff projection: it advances the
            // projection generation and carries the dispatch identity.
            Ok(MarkSubmittingResult {
                dispatch: read_dispatch(tx, dispatch_id)?.to_resource(),
                send_once: true,
            })
        })
    }

    pub(in crate::reserved_capacity) fn complete_definitive(
        &self,
        input: DefinitiveInput,
    ) -> Result<TerminalResult, ReservedError> {
        self.with_write_tx(|tx| complete_definitive(tx, input, &self.limits))
    }

    pub(in crate::reserved_capacity) fn complete_provisional(
        &self,
        input: ProvisionalInput,
    ) -> Result<TerminalResult, ReservedError> {
        self.with_write_tx(|tx| complete_provisional(tx, input, &self.limits))
    }

    pub(in crate::reserved_capacity) fn correct_provisional(
        &self,
        input: CorrectionInput,
    ) -> Result<TerminalResult, ReservedError> {
        self.with_write_tx(|tx| correct_provisional(tx, input, &self.limits))
    }

    /// Return exactly one claim that provably never crossed transport handoff.
    ///
    /// This is deliberately state-fenced: only `ACQUIRED` may return its held
    /// money, start, and concurrency. `SUBMITTING` and every terminal state are
    /// idempotent no-ops because they may already have had a provider effect.
    pub(in crate::reserved_capacity) fn recover_acquired_dispatch(
        &self,
        dispatch_id: &str,
        now_ms: u64,
    ) -> Result<DispatchResource, ReservedError> {
        self.with_write_tx(|tx| {
            let dispatch = read_dispatch(tx, dispatch_id)?;
            if dispatch.state == DispatchState::Acquired {
                let booking = read_booking(tx, &dispatch.booking_id)?;
                recover_acquired(tx, &dispatch, &booking, now_ms, &self.limits)?;
            }
            Ok(read_dispatch(tx, dispatch_id)?.to_resource())
        })
    }

    pub(in crate::reserved_capacity) fn recover_incomplete(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<RecoveryReport, ReservedError> {
        let limit = limit.clamp(1, 10_000);
        self.with_write_tx(|tx| recover_incomplete_tx(tx, now_ms, limit, &self.limits))
    }

    pub(in crate::reserved_capacity) fn recover_incomplete_maintenance(
        &self,
        now_ms: u64,
        limit: usize,
        cancellation: &MaintenanceCancellation,
    ) -> Result<RecoveryReport, ReservedError> {
        let limit = limit.clamp(1, 10_000);
        self.with_maintenance_write_tx(cancellation, |tx| {
            recover_incomplete_tx(tx, now_ms, limit, &self.limits)
        })
    }

    pub(in crate::reserved_capacity) fn close_expired_bookings(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<(u64, u64), ReservedError> {
        self.with_write_tx(|tx| {
            close_expired_candidates(tx, now_ms, limit.clamp(1, 10_000), &self.limits)
        })
    }

    pub(in crate::reserved_capacity) fn close_expired_bookings_maintenance(
        &self,
        now_ms: u64,
        limit: usize,
        cancellation: &MaintenanceCancellation,
    ) -> Result<(u64, u64), ReservedError> {
        self.with_maintenance_write_tx(cancellation, |tx| {
            close_expired_candidates(tx, now_ms, limit.clamp(1, 10_000), &self.limits)
        })
    }
}

fn recover_incomplete_tx(
    tx: &Transaction<'_>,
    now_ms: u64,
    limit: usize,
    limits: &ProjectionLimits,
) -> Result<RecoveryReport, ReservedError> {
    let candidates = {
        let mut statement = tx
            .prepare(
                "SELECT dispatch_id FROM capacity_dispatches
                 WHERE state IN ('ACQUIRED','SUBMITTING')
                 ORDER BY acquired_ms,dispatch_id LIMIT ?1",
            )
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map(params![to_i64(limit as u64)?], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|_| store_unavailable())?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row.map_err(|_| store_unavailable())?);
        }
        values
    };
    let mut report = RecoveryReport {
        recovered_acquired: 0,
        recovered_submitting: 0,
        expired: 0,
        epoch_closed: 0,
    };
    for dispatch_id in candidates {
        let dispatch = read_dispatch(tx, &dispatch_id)?;
        let booking = read_booking(tx, &dispatch.booking_id)?;
        match dispatch.state {
            DispatchState::Acquired => {
                recover_acquired(tx, &dispatch, &booking, now_ms, limits)?;
                report.recovered_acquired += 1;
            }
            DispatchState::Submitting => {
                complete_provisional(
                    tx,
                    ProvisionalInput {
                        dispatch_id,
                        terminal_kind: "restart_recovered_submitting".to_owned(),
                        usage_completeness: "absent".to_owned(),
                        now_ms,
                    },
                    limits,
                )?;
                report.recovered_submitting += 1;
            }
            _ => {}
        }
    }
    transaction_failpoint!(RecoverBatchAfterDispatches);
    let (expired, epoch_closed) = close_expired_candidates(tx, now_ms, limit, limits)?;
    transaction_failpoint!(RecoverBatchAfterExpiry);
    report.expired = expired;
    report.epoch_closed = epoch_closed;
    Ok(report)
}

fn complete_definitive(
    tx: &Transaction<'_>,
    input: DefinitiveInput,
    limits: &ProjectionLimits,
) -> Result<TerminalResult, ReservedError> {
    let dispatch = read_dispatch(tx, &input.dispatch_id)?;
    if dispatch.state.is_terminal() {
        return Ok(TerminalResult {
            dispatch: dispatch.to_resource(),
            integrity_error: if dispatch.terminal_kind.as_deref() == Some("actual_exceeded_hold") {
                Some(ErrorCode::ActualExceededHold)
            } else {
                None
            },
        });
    }
    if dispatch.state != DispatchState::Submitting {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            "definitive usage cannot settle before transport handoff",
        ));
    }
    let booking = read_booking(tx, &dispatch.booking_id)?;
    let new_version = checked_add(booking.resource_version, 1)?;
    if input.actual_micros > dispatch.held_micros {
        apply_provisional_counters(tx, &dispatch, &booking, input.now_ms, new_version)?;
        transaction_failpoint!(OverholdAfterProvisionalCounters);
        tx.execute(
            "UPDATE capacity_dispatches SET
                state='PROVISIONAL',provisional_micros=held_micros,
                terminal_ms=?2,terminal_kind='actual_exceeded_hold',
                usage_completeness='definitive'
             WHERE dispatch_id=?1",
            params![dispatch.dispatch_id, to_i64(input.now_ms)?],
        )
        .map_err(|_| store_unavailable())?;
        transaction_failpoint!(OverholdAfterDispatchState);
        set_pool_degraded(tx, &booking.pool_id, "actual_exceeded_hold", input.now_ms)?;
        transaction_failpoint!(OverholdAfterPoolDegraded);
        insert_usage(
            tx,
            &booking,
            &dispatch,
            "actual_exceeded_hold",
            0,
            dispatch.held_micros,
            0,
            input.token_spend_json.as_deref(),
            None,
            input.now_ms,
        )?;
        transaction_failpoint!(OverholdAfterUsage);
        finish_after_dispatch(tx, &booking.booking_id, input.now_ms, false)?;
        transaction_failpoint!(OverholdAfterBookingFinish);
        append_event(
            tx,
            Some(&booking.booking_id),
            Some(&booking.pool_id),
            "actual_exceeded_hold",
            Some(new_version),
            serde_json::json!({
                "dispatch_id": dispatch.dispatch_id,
                "held_micros": dispatch.held_micros,
                "reported_actual_micros": input.actual_micros
            }),
            input.now_ms,
        )?;
        transaction_failpoint!(OverholdAfterEvent);
        materialize_pool(tx, &booking.pool_id, &booking.day_key, input.now_ms, limits)?;
        transaction_failpoint!(OverholdAfterProjection);
        return Ok(TerminalResult {
            dispatch: read_dispatch(tx, &input.dispatch_id)?.to_resource(),
            integrity_error: Some(ErrorCode::ActualExceededHold),
        });
    }

    let released = checked_sub(dispatch.held_micros, input.actual_micros)?;
    let active_holds = checked_sub(booking.active_dispatch_holds_micros, dispatch.held_micros)?;
    let remaining = checked_add(booking.remaining_micros, released)?;
    let final_total = checked_add(booking.committed_final_micros, input.actual_micros)?;
    let active = checked_sub(booking.active_dispatches, 1)?;
    tx.execute(
        "UPDATE capacity_bookings SET
            remaining_micros=?2,active_dispatch_holds_micros=?3,
            committed_final_micros=?4,active_dispatches=?5,
            resource_version=?6,updated_ms=?7
         WHERE booking_id=?1",
        params![
            booking.booking_id,
            to_i64(remaining)?,
            to_i64(active_holds)?,
            to_i64(final_total)?,
            to_i64(active)?,
            to_i64(new_version)?,
            to_i64(input.now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(DefinitiveAfterBookingCounters);
    tx.execute(
        "UPDATE reserved_pool_days SET
            committed_final_micros=committed_final_micros+?3,updated_ms=?4
         WHERE pool_id=?1 AND day_key=?2",
        params![
            booking.pool_id,
            booking.day_key,
            to_i64(input.actual_micros)?,
            to_i64(input.now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(DefinitiveAfterPoolDayCounters);
    tx.execute(
        "UPDATE capacity_dispatches SET
            state='FINAL',final_micros=?2,provisional_micros=0,
            terminal_ms=?3,terminal_kind='definitive_usage',
            usage_completeness='definitive'
         WHERE dispatch_id=?1",
        params![
            dispatch.dispatch_id,
            to_i64(input.actual_micros)?,
            to_i64(input.now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(DefinitiveAfterDispatchState);
    insert_usage(
        tx,
        &booking,
        &dispatch,
        "final",
        input.actual_micros,
        0,
        released,
        input.token_spend_json.as_deref(),
        None,
        input.now_ms,
    )?;
    transaction_failpoint!(DefinitiveAfterUsage);
    finish_after_dispatch(tx, &booking.booking_id, input.now_ms, false)?;
    transaction_failpoint!(DefinitiveAfterBookingFinish);
    append_event(
        tx,
        Some(&booking.booking_id),
        Some(&booking.pool_id),
        "dispatch_final",
        Some(new_version),
        serde_json::json!({
            "dispatch_id": dispatch.dispatch_id,
            "final_micros": input.actual_micros,
            "returned_to_booking_micros": released
        }),
        input.now_ms,
    )?;
    transaction_failpoint!(DefinitiveAfterEvent);
    materialize_pool(tx, &booking.pool_id, &booking.day_key, input.now_ms, limits)?;
    transaction_failpoint!(DefinitiveAfterProjection);
    Ok(TerminalResult {
        dispatch: read_dispatch(tx, &input.dispatch_id)?.to_resource(),
        integrity_error: None,
    })
}

fn complete_provisional(
    tx: &Transaction<'_>,
    input: ProvisionalInput,
    limits: &ProjectionLimits,
) -> Result<TerminalResult, ReservedError> {
    let dispatch = read_dispatch(tx, &input.dispatch_id)?;
    if dispatch.state.is_terminal() {
        return Ok(TerminalResult {
            dispatch: dispatch.to_resource(),
            integrity_error: None,
        });
    }
    if dispatch.state != DispatchState::Submitting {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            "provisional accounting cannot begin before transport handoff",
        ));
    }
    if input.terminal_kind.is_empty()
        || input.terminal_kind.len() > 128
        || input.usage_completeness.is_empty()
        || input.usage_completeness.len() > 64
    {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            "provisional terminal classification is invalid",
        ));
    }
    let booking = read_booking(tx, &dispatch.booking_id)?;
    let new_version = checked_add(booking.resource_version, 1)?;
    apply_provisional_counters(tx, &dispatch, &booking, input.now_ms, new_version)?;
    transaction_failpoint!(ProvisionalAfterCounters);
    tx.execute(
        "UPDATE capacity_dispatches SET
            state='PROVISIONAL',provisional_micros=held_micros,
            terminal_ms=?2,terminal_kind=?3,usage_completeness=?4
         WHERE dispatch_id=?1",
        params![
            dispatch.dispatch_id,
            to_i64(input.now_ms)?,
            input.terminal_kind,
            input.usage_completeness,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(ProvisionalAfterDispatchState);
    insert_usage(
        tx,
        &booking,
        &dispatch,
        "provisional",
        0,
        dispatch.held_micros,
        0,
        None,
        None,
        input.now_ms,
    )?;
    transaction_failpoint!(ProvisionalAfterUsage);
    finish_after_dispatch(tx, &booking.booking_id, input.now_ms, false)?;
    transaction_failpoint!(ProvisionalAfterBookingFinish);
    append_event(
        tx,
        Some(&booking.booking_id),
        Some(&booking.pool_id),
        "dispatch_provisional",
        Some(new_version),
        serde_json::json!({
            "dispatch_id": dispatch.dispatch_id,
            "provisional_micros": dispatch.held_micros,
            "usage_completeness": input.usage_completeness
        }),
        input.now_ms,
    )?;
    transaction_failpoint!(ProvisionalAfterEvent);
    materialize_pool(tx, &booking.pool_id, &booking.day_key, input.now_ms, limits)?;
    transaction_failpoint!(ProvisionalAfterProjection);
    Ok(TerminalResult {
        dispatch: read_dispatch(tx, &input.dispatch_id)?.to_resource(),
        integrity_error: None,
    })
}

fn correct_provisional(
    tx: &Transaction<'_>,
    input: CorrectionInput,
    limits: &ProjectionLimits,
) -> Result<TerminalResult, ReservedError> {
    let dispatch = read_dispatch(tx, &input.dispatch_id)?;
    if dispatch.state == DispatchState::Corrected || dispatch.state == DispatchState::Final {
        return Ok(TerminalResult {
            dispatch: dispatch.to_resource(),
            integrity_error: None,
        });
    }
    if dispatch.state != DispatchState::Provisional {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            "only provisional accounting can be corrected",
        ));
    }
    if input.actual_micros > dispatch.provisional_micros {
        return Err(ReservedError::new(
            ErrorCode::ActualExceededHold,
            "usage correction exceeds the original hard hold",
        ));
    }
    let booking = read_booking(tx, &dispatch.booking_id)?;
    let released = checked_sub(dispatch.provisional_micros, input.actual_micros)?;
    let provisional = checked_sub(
        booking.provisional_consumed_micros,
        dispatch.provisional_micros,
    )?;
    let final_total = checked_add(booking.committed_final_micros, input.actual_micros)?;
    let new_version = checked_add(booking.resource_version, 1)?;
    let terminal = booking.state.is_terminal();
    let (remaining, released_total) = if terminal {
        (
            booking.remaining_micros,
            checked_add(booking.released_micros, released)?,
        )
    } else {
        (
            checked_add(booking.remaining_micros, released)?,
            booking.released_micros,
        )
    };
    tx.execute(
        "UPDATE capacity_bookings SET
            remaining_micros=?2,committed_final_micros=?3,
            provisional_consumed_micros=?4,released_micros=?5,
            resource_version=?6,updated_ms=?7
         WHERE booking_id=?1",
        params![
            booking.booking_id,
            to_i64(remaining)?,
            to_i64(final_total)?,
            to_i64(provisional)?,
            to_i64(released_total)?,
            to_i64(new_version)?,
            to_i64(input.now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(CorrectionAfterBookingCounters);
    tx.execute(
        "UPDATE reserved_pool_days SET
            provisional_consumed_micros=provisional_consumed_micros-?3,
            committed_final_micros=committed_final_micros+?4,
            unbooked_available_micros=unbooked_available_micros+?5,
            updated_ms=?6
         WHERE pool_id=?1 AND day_key=?2",
        params![
            booking.pool_id,
            booking.day_key,
            to_i64(dispatch.provisional_micros)?,
            to_i64(input.actual_micros)?,
            to_i64(if terminal { released } else { 0 })?,
            to_i64(input.now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(CorrectionAfterPoolDayCounters);
    tx.execute(
        "UPDATE capacity_dispatches SET
            state='CORRECTED',final_micros=?2,provisional_micros=0,
            terminal_ms=?3,terminal_kind='usage_correction',
            usage_completeness='definitive'
         WHERE dispatch_id=?1",
        params![
            dispatch.dispatch_id,
            to_i64(input.actual_micros)?,
            to_i64(input.now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(CorrectionAfterDispatchState);
    let superseded = tx
        .query_row(
            "SELECT entry_id FROM capacity_usage_entries
             WHERE dispatch_id=?1 AND provisional_micros>0
             ORDER BY created_ms DESC LIMIT 1",
            params![dispatch.dispatch_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|_| store_unavailable())?
        .ok_or_else(|| integrity("provisional correction has no superseded usage entry"))?;
    insert_usage(
        tx,
        &booking,
        &dispatch,
        "correction",
        input.actual_micros,
        0,
        released,
        input.token_spend_json.as_deref(),
        Some(&superseded),
        input.now_ms,
    )?;
    transaction_failpoint!(CorrectionAfterUsage);
    if !terminal {
        finish_after_dispatch(tx, &booking.booking_id, input.now_ms, false)?;
    }
    transaction_failpoint!(CorrectionAfterBookingFinish);
    append_event(
        tx,
        Some(&booking.booking_id),
        Some(&booking.pool_id),
        "usage_corrected",
        Some(new_version),
        serde_json::json!({
            "dispatch_id": dispatch.dispatch_id,
            "final_micros": input.actual_micros,
            "released_micros": released,
            "credited_to_original_day": true
        }),
        input.now_ms,
    )?;
    transaction_failpoint!(CorrectionAfterEvent);
    materialize_pool(tx, &booking.pool_id, &booking.day_key, input.now_ms, limits)?;
    transaction_failpoint!(CorrectionAfterProjection);
    Ok(TerminalResult {
        dispatch: read_dispatch(tx, &input.dispatch_id)?.to_resource(),
        integrity_error: None,
    })
}

fn apply_provisional_counters(
    tx: &Transaction<'_>,
    dispatch: &DispatchRow,
    booking: &BookingRow,
    now_ms: u64,
    new_version: u64,
) -> Result<(), ReservedError> {
    let active_holds = checked_sub(booking.active_dispatch_holds_micros, dispatch.held_micros)?;
    let provisional = checked_add(booking.provisional_consumed_micros, dispatch.held_micros)?;
    let active = checked_sub(booking.active_dispatches, 1)?;
    tx.execute(
        "UPDATE capacity_bookings SET
            active_dispatch_holds_micros=?2,provisional_consumed_micros=?3,
            active_dispatches=?4,resource_version=?5,updated_ms=?6
         WHERE booking_id=?1",
        params![
            booking.booking_id,
            to_i64(active_holds)?,
            to_i64(provisional)?,
            to_i64(active)?,
            to_i64(new_version)?,
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(ProvisionalCountersAfterBooking);
    tx.execute(
        "UPDATE reserved_pool_days SET
            provisional_consumed_micros=provisional_consumed_micros+?3,
            updated_ms=?4 WHERE pool_id=?1 AND day_key=?2",
        params![
            booking.pool_id,
            booking.day_key,
            to_i64(dispatch.held_micros)?,
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(ProvisionalCountersAfterPoolDay);
    Ok(())
}

fn recover_acquired(
    tx: &Transaction<'_>,
    dispatch: &DispatchRow,
    booking: &BookingRow,
    now_ms: u64,
    limits: &ProjectionLimits,
) -> Result<(), ReservedError> {
    if dispatch.state != DispatchState::Acquired {
        return Ok(());
    }
    ensure_acquired_pre_handoff(dispatch)?;
    let new_version = checked_add(booking.resource_version, 1)?;
    tx.execute(
        "UPDATE capacity_bookings SET
            remaining_micros=remaining_micros+?2,
            active_dispatch_holds_micros=active_dispatch_holds_micros-?2,
            starts_held=starts_held-1,active_dispatches=active_dispatches-1,
            resource_version=?3,updated_ms=?4
         WHERE booking_id=?1",
        params![
            booking.booking_id,
            to_i64(dispatch.held_micros)?,
            to_i64(new_version)?,
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(RecoverAcquiredAfterBookingCounters);
    tx.execute(
        "UPDATE capacity_dispatches SET
            state='RECOVERED_ACQUIRED',start_held=0,terminal_ms=?2,
            terminal_kind='restart_recovered_acquired',usage_completeness='absent'
         WHERE dispatch_id=?1",
        params![dispatch.dispatch_id, to_i64(now_ms)?],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(RecoverAcquiredAfterDispatchState);
    insert_usage(
        tx,
        booking,
        dispatch,
        "recovered_acquired",
        0,
        0,
        dispatch.held_micros,
        None,
        None,
        now_ms,
    )?;
    transaction_failpoint!(RecoverAcquiredAfterUsage);
    finish_after_dispatch(tx, &booking.booking_id, now_ms, false)?;
    transaction_failpoint!(RecoverAcquiredAfterBookingFinish);
    append_event(
        tx,
        Some(&booking.booking_id),
        Some(&booking.pool_id),
        "dispatch_recovered_acquired",
        Some(new_version),
        serde_json::json!({
            "dispatch_id": dispatch.dispatch_id,
            "returned_to_booking_micros": dispatch.held_micros
        }),
        now_ms,
    )?;
    transaction_failpoint!(RecoverAcquiredAfterEvent);
    materialize_pool(tx, &booking.pool_id, &booking.day_key, now_ms, limits)?;
    transaction_failpoint!(RecoverAcquiredAfterProjection);
    Ok(())
}

fn finish_after_dispatch(
    tx: &Transaction<'_>,
    booking_id: &str,
    now_ms: u64,
    increment_version: bool,
) -> Result<(), ReservedError> {
    let booking = read_booking(tx, booking_id)?;
    if booking.active_dispatches != 0 || booking.state.is_terminal() {
        return Ok(());
    }
    if booking.epoch_closed || now_ms >= booking.end_ms {
        finalize_booking(
            tx,
            &booking,
            BookingState::Expired,
            now_ms,
            increment_version,
        )?;
    } else {
        let state = if booking.remaining_micros == 0
            || booking.starts_consumed >= booking.starts_reserved
        {
            BookingState::Exhausted
        } else {
            BookingState::Active
        };
        tx.execute(
            "UPDATE capacity_bookings SET state=?2,updated_ms=?3 WHERE booking_id=?1",
            params![booking_id, state.as_db(), to_i64(now_ms)?],
        )
        .map_err(|_| store_unavailable())?;
        transaction_failpoint!(FinishAfterStateUpdate);
    }
    Ok(())
}

fn finalize_booking(
    tx: &Transaction<'_>,
    booking: &BookingRow,
    terminal_state: BookingState,
    now_ms: u64,
    increment_version: bool,
) -> Result<(), ReservedError> {
    if booking.active_dispatches != 0 {
        return Err(ReservedError::new(
            ErrorCode::BookingActive,
            "active dispatch prevents terminal booking transition",
        ));
    }
    if !matches!(
        terminal_state,
        BookingState::Released | BookingState::Expired
    ) {
        return Err(integrity("invalid terminal booking state"));
    }
    let unused_starts = checked_sub(booking.starts_reserved, booking.starts_consumed)?;
    let new_released = checked_add(booking.released_micros, booking.remaining_micros)?;
    let new_version = if increment_version {
        checked_add(booking.resource_version, 1)?
    } else {
        booking.resource_version
    };
    let (authorized, available) = tx
        .query_row(
            "SELECT authorized_micros,unbooked_available_micros
             FROM reserved_pool_days WHERE pool_id=?1 AND day_key=?2",
            params![booking.pool_id, booking.day_key],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .map_err(|_| store_unavailable())?;
    let returned_available = checked_add(from_i64(available)?, booking.remaining_micros)?;
    if returned_available > from_i64(authorized)? {
        return Err(integrity("booking release would over-credit its pool day"));
    }
    let (booked_slots, booked_starts) = tx
        .query_row(
            "SELECT booked_slots,booked_starts FROM reserved_pool_epochs
             WHERE pool_id=?1 AND epoch_start_ms=?2",
            params![booking.pool_id, to_i64(booking.epoch_start_ms)?],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .map_err(|_| store_unavailable())?;
    let slots_after = checked_sub(from_i64(booked_slots)?, booking.concurrency_slots)?;
    let starts_after = checked_sub(from_i64(booked_starts)?, unused_starts)?;
    tx.execute(
        "UPDATE reserved_pool_days SET
            unbooked_available_micros=?3,updated_ms=?4
         WHERE pool_id=?1 AND day_key=?2",
        params![
            booking.pool_id,
            booking.day_key,
            to_i64(returned_available)?,
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(FinalizeAfterPoolDayReturn);
    tx.execute(
        "UPDATE reserved_pool_epochs SET
            booked_slots=?3,booked_starts=?4,updated_ms=?5
         WHERE pool_id=?1 AND epoch_start_ms=?2",
        params![
            booking.pool_id,
            to_i64(booking.epoch_start_ms)?,
            to_i64(slots_after)?,
            to_i64(starts_after)?,
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(FinalizeAfterEpochReturn);
    tx.execute(
        "UPDATE capacity_bookings SET
            remaining_micros=0,released_micros=?2,state=?3,
            resource_version=?4,epoch_closed=?5,updated_ms=?6,terminal_ms=?6
         WHERE booking_id=?1",
        params![
            booking.booking_id,
            to_i64(new_released)?,
            terminal_state.as_db(),
            to_i64(new_version)?,
            i64::from(terminal_state == BookingState::Expired || booking.epoch_closed),
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(FinalizeAfterBookingTerminal);
    Ok(())
}

fn close_expired_candidates(
    tx: &Transaction<'_>,
    now_ms: u64,
    limit: usize,
    limits: &ProjectionLimits,
) -> Result<(u64, u64), ReservedError> {
    let candidates = {
        let mut statement = tx
            .prepare(
                "SELECT booking_id FROM capacity_bookings
                 WHERE state NOT IN ('RELEASED','EXPIRED') AND end_ms<=?1
                   AND NOT (epoch_closed=1 AND active_dispatches>0)
                 ORDER BY end_ms,booking_id LIMIT ?2",
            )
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map(params![to_i64(now_ms)?, to_i64(limit as u64)?], |row| {
                row.get::<_, String>(0)
            })
            .map_err(|_| store_unavailable())?;
        let mut values = Vec::new();
        for row in rows {
            values.push(row.map_err(|_| store_unavailable())?);
        }
        values
    };
    let mut expired = 0u64;
    let mut closed = 0u64;
    for booking_id in candidates {
        let booking = read_booking(tx, &booking_id)?;
        if booking.active_dispatches == 0 {
            finalize_booking(tx, &booking, BookingState::Expired, now_ms, true)?;
            transaction_failpoint!(ExpiryAfterFinalize);
            append_event(
                tx,
                Some(&booking.booking_id),
                Some(&booking.pool_id),
                "booking_expired",
                Some(checked_add(booking.resource_version, 1)?),
                serde_json::json!({"released_micros": booking.remaining_micros}),
                now_ms,
            )?;
            expired += 1;
        } else if !booking.epoch_closed {
            let new_version = checked_add(booking.resource_version, 1)?;
            tx.execute(
                "UPDATE capacity_bookings SET
                    epoch_closed=1,resource_version=?2,updated_ms=?3
                 WHERE booking_id=?1",
                params![booking.booking_id, to_i64(new_version)?, to_i64(now_ms)?],
            )
            .map_err(|_| store_unavailable())?;
            transaction_failpoint!(ExpiryAfterEpochClosed);
            append_event(
                tx,
                Some(&booking.booking_id),
                Some(&booking.pool_id),
                "booking_epoch_closed",
                Some(new_version),
                serde_json::json!({"active_dispatches": booking.active_dispatches}),
                now_ms,
            )?;
            closed += 1;
        }
        transaction_failpoint!(ExpiryAfterEvent);
        materialize_pool(tx, &booking.pool_id, &booking.day_key, now_ms, limits)?;
        transaction_failpoint!(ExpiryAfterProjection);
    }
    Ok((expired, closed))
}

#[allow(clippy::too_many_arguments)]
fn insert_usage(
    tx: &Transaction<'_>,
    booking: &BookingRow,
    dispatch: &DispatchRow,
    kind: &str,
    final_micros: u64,
    provisional_micros: u64,
    released_micros: u64,
    token_spend_json: Option<&str>,
    supersedes_entry_id: Option<&str>,
    now_ms: u64,
) -> Result<(), ReservedError> {
    if token_spend_json.is_some_and(|value| value.len() > 16 * 1024) {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            "token-spend evidence exceeded its storage bound",
        ));
    }
    tx.execute(
        "INSERT INTO capacity_usage_entries(
            entry_id,booking_id,dispatch_id,kind,held_micros,final_micros,
            provisional_micros,released_micros,token_spend_json,
            supersedes_entry_id,created_ms
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            uuid::Uuid::new_v4().to_string(),
            booking.booking_id,
            dispatch.dispatch_id,
            kind,
            to_i64(dispatch.held_micros)?,
            to_i64(final_micros)?,
            to_i64(provisional_micros)?,
            to_i64(released_micros)?,
            token_spend_json,
            supersedes_entry_id,
            to_i64(now_ms)?,
        ],
    )
    .map_err(|_| store_unavailable())?;
    transaction_failpoint!(InsertUsageAfterInsert);
    Ok(())
}

fn read_idempotent_booking(
    conn: &Connection,
    authority_id: &str,
    operation: &str,
    idempotency_key: &str,
    digest: &RequestDigest,
) -> Result<Option<BookingResource>, ReservedError> {
    let row = conn
        .query_row(
            "SELECT request_digest,response_json FROM capacity_idempotency
             WHERE authority_id=?1 AND operation=?2 AND idempotency_key=?3",
            params![authority_id, operation, idempotency_key],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|_| store_unavailable())?;
    let Some((existing_digest, response_json)) = row else {
        return Ok(None);
    };
    if existing_digest.as_slice() != digest.as_bytes() {
        return Err(ReservedError::new(
            ErrorCode::IdempotencyConflict,
            "idempotency key was used with a different body digest",
        ));
    }
    serde_json::from_str(&response_json)
        .map(Some)
        .map_err(|_| integrity("stored idempotency response is malformed"))
}

#[allow(clippy::too_many_arguments)]
fn read_idempotent_dispatch(
    conn: &Connection,
    authority_id: &str,
    booking_id: &str,
    idempotency_key: &str,
    digest: &RequestDigest,
    provider: ReservedProvider,
    model: &str,
) -> Result<Option<DispatchResource>, ReservedError> {
    let row = conn
        .query_row(
            "SELECT dispatch_id,request_digest FROM capacity_dispatches
             WHERE booking_id=?1 AND idempotency_key=?2",
            params![booking_id, idempotency_key],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()
        .map_err(|_| store_unavailable())?;
    let Some((dispatch_id, existing_digest)) = row else {
        return Ok(None);
    };
    if existing_digest.as_slice() != digest.as_bytes() {
        return Err(ReservedError::new(
            ErrorCode::IdempotencyConflict,
            "dispatch idempotency key was used with a different body digest",
        ));
    }
    let booking = read_booking(conn, booking_id)?;
    ensure_authority(&booking, authority_id)?;
    if booking.provider != provider || booking.pool_id != provider.pool_id() {
        return Err(ReservedError::new(
            ErrorCode::UnsupportedRoute,
            "provider route does not match the capacity booking",
        ));
    }
    if booking.model != model {
        return Err(ReservedError::new(
            ErrorCode::UnsupportedModel,
            "provider request model does not match the capacity booking",
        ));
    }
    Ok(Some(read_dispatch(conn, &dispatch_id)?.to_resource()))
}

/// A booking is spend authority only while both durable parent allocations
/// still exist.  The pool-day relationship is normally protected indirectly
/// by the materialized aggregate's foreign key, while the epoch relationship
/// is audited explicitly.  Recheck both at each pre-provider boundary so a
/// damaged/restored database cannot keep dispatching in the interval before
/// the next full-history maintenance audit.
fn ensure_booking_authority_rows(
    conn: &Connection,
    booking: &BookingRow,
) -> Result<(), ReservedError> {
    let authority_rows = conn
        .query_row(
            "SELECT
                EXISTS(SELECT 1 FROM reserved_pool_days
                       WHERE pool_id=?1 AND day_key=?2),
                EXISTS(SELECT 1 FROM reserved_pool_epochs
                       WHERE pool_id=?1 AND epoch_start_ms=?3)",
            params![
                booking.pool_id,
                booking.day_key,
                to_i64(booking.epoch_start_ms)?
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .map_err(|_| store_unavailable())?;
    if authority_rows == (1, 1) {
        Ok(())
    } else {
        Err(integrity(
            "capacity booking lost its durable day or epoch authority",
        ))
    }
}

/// Recovery may refund only the exact state shape that proves transport was
/// still impossible.  Checking the enum alone is insufficient authority: a
/// contradictory durable handoff marker must fail closed rather than turn a
/// possibly submitted request back into reusable money and starts.
fn ensure_acquired_pre_handoff(dispatch: &DispatchRow) -> Result<(), ReservedError> {
    if dispatch.state == DispatchState::Acquired
        && dispatch.transport_handoff_ms.is_none()
        && dispatch.terminal_ms.is_none()
        && dispatch.terminal_kind.is_none()
        && dispatch.usage_completeness.is_none()
        && dispatch.start_held
        && !dispatch.start_consumed
        && dispatch.final_micros == 0
        && dispatch.provisional_micros == 0
    {
        Ok(())
    } else {
        Err(integrity(
            "ACQUIRED dispatch carries contradictory transport or accounting evidence",
        ))
    }
}

fn ensure_authority(booking: &BookingRow, authority_id: &str) -> Result<(), ReservedError> {
    if booking.authority_id == authority_id {
        Ok(())
    } else {
        Err(ReservedError::new(
            ErrorCode::Forbidden,
            "capacity booking belongs to a different local authority",
        ))
    }
}

#[cfg(test)]
mod rollback_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use rusqlite::{params, types::ValueRef};

    use super::*;

    const AUTHORITY_ID: &str = "local-install:transaction-prefix-test";
    const MODEL: &str = "claude-sonnet-5";
    const DAY_KEY: &str = "1970-01-01";

    fn limits() -> ProjectionLimits {
        ProjectionLimits {
            booking_table_limit: 20,
            event_limit: 20,
            burn_bucket_secs: 300,
            burn_bucket_limit: 20,
        }
    }

    fn policy() -> ReservedPoolPolicy {
        ReservedPoolPolicy {
            provider: ReservedProvider::Anthropic,
            enabled: true,
            generation: 1,
            daily_authorized_micros: 1_000_000,
            concurrency_slots: 16,
            starts_per_epoch: 64,
            max_output_tokens: 4_096,
            allowed_models: BTreeSet::from([MODEL.to_owned()]),
        }
    }

    fn setup_unadopted_store(label: &str) -> (PathBuf, Store) {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-prefix-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        let store = Store::open(&directory, limits(), 0).unwrap();
        (directory, store)
    }

    fn setup_store(label: &str) -> (PathBuf, Store) {
        let (directory, store) = setup_unadopted_store(label);
        assert_eq!(
            store
                .adopt_pool(&policy(), 3_600, Some("fixture-fingerprint"), 0)
                .unwrap(),
            CapabilityStatus::Ready
        );
        (directory, store)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct StoredPolicyEvidence {
        generation: i64,
        credential_fingerprint: Option<String>,
        degraded_reason: Option<String>,
        daily_authorized_micros: i64,
        concurrency_ceiling: i64,
        starts_per_epoch: i64,
    }

    fn stored_policy_evidence(store: &Store) -> StoredPolicyEvidence {
        let conn = store.writer.conn.lock();
        conn.query_row(
            "SELECT generation,credential_fingerprint,degraded_reason,
                    daily_authorized_micros,concurrency_ceiling,starts_per_epoch
             FROM reserved_pools WHERE pool_id=?1",
            params![ReservedProvider::Anthropic.pool_id()],
            |row| {
                Ok(StoredPolicyEvidence {
                    generation: row.get(0)?,
                    credential_fingerprint: row.get(1)?,
                    degraded_reason: row.get(2)?,
                    daily_authorized_micros: row.get(3)?,
                    concurrency_ceiling: row.get(4)?,
                    starts_per_epoch: row.get(5)?,
                })
            },
        )
        .unwrap()
    }

    fn upgraded_authority_evidence(store: &Store) -> (i64, i64, i64, i64) {
        let conn = store.writer.conn.lock();
        let (authorized, available) = conn
            .query_row(
                "SELECT authorized_micros,unbooked_available_micros
                 FROM reserved_pool_days WHERE pool_id=?1 AND day_key=?2",
                params![ReservedProvider::Anthropic.pool_id(), DAY_KEY],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        let (slots, starts) = conn
            .query_row(
                "SELECT slot_ceiling,start_ceiling FROM reserved_pool_epochs
                 WHERE pool_id=?1 AND epoch_start_ms=0",
                params![ReservedProvider::Anthropic.pool_id()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        (authorized, available, slots, starts)
    }

    fn create_input(key: &str, end_ms: u64) -> CreateInput {
        CreateInput {
            authority_id: AUTHORITY_ID.to_owned(),
            idempotency_key: key.to_owned(),
            digest: RequestDigest::from_exact_body(key.as_bytes()),
            provider: ReservedProvider::Anthropic,
            model: MODEL.to_owned(),
            epoch_start_ms: 0,
            end_ms,
            day_key: DAY_KEY.to_owned(),
            hold_micros: 1_000,
            concurrency_slots: 1,
            starts: 4,
            now_ms: 0,
            request_id: format!("request-{key}"),
        }
    }

    fn create_booking(store: &Store, key: &str, end_ms: u64) -> BookingResource {
        store.create_booking(create_input(key, end_ms)).unwrap()
    }

    fn create_booking_with(
        store: &Store,
        key: &str,
        end_ms: u64,
        hold_micros: u64,
        starts: u64,
        now_ms: u64,
    ) -> BookingResource {
        let mut input = create_input(key, end_ms);
        input.hold_micros = hold_micros;
        input.starts = starts;
        input.now_ms = now_ms;
        store.create_booking(input).unwrap()
    }

    fn booking_state(store: &Store, booking_id: &str, now_ms: u64) -> BookingState {
        store
            .get_booking(
                AUTHORITY_ID,
                booking_id,
                now_ms,
                "transaction-prefix-state".to_owned(),
            )
            .unwrap()
            .state
    }

    fn release_input(booking_id: &str, key: &str, now_ms: u64) -> ReleaseInput {
        ReleaseInput {
            authority_id: AUTHORITY_ID.to_owned(),
            booking_id: booking_id.to_owned(),
            idempotency_key: key.to_owned(),
            digest: RequestDigest::from_exact_body(key.as_bytes()),
            now_ms,
            request_id: format!("request-{key}"),
        }
    }

    fn acquire_input(booking_id: &str, key: &str, now_ms: u64) -> AcquireInput {
        AcquireInput {
            authority_id: AUTHORITY_ID.to_owned(),
            booking_id: booking_id.to_owned(),
            idempotency_key: key.to_owned(),
            digest: RequestDigest::from_exact_body(key.as_bytes()),
            provider: ReservedProvider::Anthropic,
            model: MODEL.to_owned(),
            held_micros: 100,
            pricing_version: "pricing-v1".to_owned(),
            now_ms,
        }
    }

    fn acquire_dispatch(store: &Store, booking_id: &str, key: &str) -> DispatchResource {
        store
            .claim_dispatch(acquire_input(booking_id, key, 1))
            .unwrap()
            .dispatch
    }

    fn submitting_dispatch(store: &Store, booking_id: &str, key: &str) -> DispatchResource {
        let dispatch = acquire_dispatch(store, booking_id, key);
        let handoff = store.mark_submitting(&dispatch.dispatch_id, 2).unwrap();
        assert!(handoff.send_once);
        handoff.dispatch
    }

    fn burn_bucket_starts(store: &Store) -> Vec<u64> {
        let conn = store.writer.conn.lock();
        let mut statement = conn
            .prepare(
                "SELECT bucket_start_ms FROM capacity_burn_buckets
                 WHERE pool_id=?1 ORDER BY bucket_start_ms",
            )
            .unwrap();
        statement
            .query_map(params![ReservedProvider::Anthropic.pool_id()], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
            .map(|row| from_i64(row.unwrap()).unwrap())
            .collect()
    }

    fn fill_burn_retention_window(store: &Store) -> (u64, u64) {
        let bucket_ms = checked_mul(limits().burn_bucket_secs, 1_000).unwrap();
        for index in 0..limits().burn_bucket_limit {
            let now_ms = checked_mul(index as u64 + 1, bucket_ms).unwrap();
            let booking_key = format!("retention-fixture-booking-{index:02}");
            let booking = create_booking_with(store, &booking_key, 100_000_000, 100, 1, now_ms);
            let release_key = format!("retention-fixture-release-{index:02}");
            store
                .release_booking(release_input(&booking.booking_id, &release_key, now_ms))
                .unwrap();
        }
        let starts = burn_bucket_starts(store);
        assert_eq!(starts.len(), limits().burn_bucket_limit);
        let oldest = *starts.first().expect("retention fixture has an oldest row");
        let target = checked_mul(limits().burn_bucket_limit as u64 + 1, bucket_ms).unwrap();
        assert!(!starts.contains(&target));
        (oldest, target)
    }

    /// Serialize every application table plus SQLite's durable AUTOINCREMENT
    /// allocator without using any production projection or conservation
    /// formula. Other `sqlite_%` tables are engine-derived indexes/statistics,
    /// not independent commit state. Row order is normalized so a rollback
    /// comparison has independent provenance.
    fn authority_rows(store: &Store) -> Vec<String> {
        let conn = store.writer.conn.lock();
        let tables = {
            let mut statement = conn
                .prepare(
                    "SELECT name FROM sqlite_schema
                     WHERE type='table'
                       AND (name NOT LIKE 'sqlite_%' OR name='sqlite_sequence')
                     ORDER BY name",
                )
                .unwrap();
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let mut result = Vec::new();
        for table in tables {
            let escaped = table.replace('"', "\"\"");
            let mut statement = conn
                .prepare(&format!("SELECT * FROM \"{escaped}\""))
                .unwrap();
            let columns = statement.column_count();
            let mut rows = statement.query([]).unwrap();
            let mut normalized = Vec::new();
            while let Some(row) = rows.next().unwrap() {
                let mut values = Vec::with_capacity(columns);
                for column in 0..columns {
                    let encoded = match row.get_ref(column).unwrap() {
                        ValueRef::Null => "n".to_owned(),
                        ValueRef::Integer(value) => format!("i{value}"),
                        ValueRef::Real(value) => format!("r{:016x}", value.to_bits()),
                        ValueRef::Text(value) => format!("t{}", hex::encode(value)),
                        ValueRef::Blob(value) => format!("b{}", hex::encode(value)),
                    };
                    values.push(encoded);
                }
                normalized.push(values.join("\u{1f}"));
            }
            normalized.sort();
            result.push(format!("{table}\u{1e}{}", normalized.join("\u{1d}")));
        }
        result
    }

    fn validate_failpoint_site_bijection(sources: &[&str]) -> Result<(), String> {
        let marker = concat!("transaction_", "failpoint!(");
        let mut observed = BTreeMap::<String, usize>::new();
        for source in sources {
            let mut remaining = *source;
            while let Some(offset) = remaining.find(marker) {
                remaining = &remaining[offset + marker.len()..];
                let Some(end) = remaining.find(')') else {
                    break;
                };
                let candidate = remaining[..end].trim();
                // Ignore macro metavariables and prose. A real site is one
                // Rust enum-style identifier; an undeclared identifier still
                // enters `unexpected` and would also fail compilation.
                if candidate
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_uppercase)
                    && candidate
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    *observed.entry(candidate.to_owned()).or_default() += 1;
                }
                remaining = &remaining[end + 1..];
            }
        }

        let expected = TransactionFailpoint::ALL
            .iter()
            .map(|point| point.name().to_owned())
            .collect::<BTreeSet<_>>();
        let missing = expected
            .iter()
            .filter(|name| !observed.contains_key(*name))
            .cloned()
            .collect::<Vec<_>>();
        let non_unique = observed
            .iter()
            .filter(|(name, count)| expected.contains(*name) && **count != 1)
            .map(|(name, count)| (name.clone(), *count))
            .collect::<BTreeMap<_, _>>();
        let unexpected = observed
            .iter()
            .filter(|(name, _)| !expected.contains(*name))
            .map(|(name, count)| (name.clone(), *count))
            .collect::<BTreeMap<_, _>>();
        if missing.is_empty() && non_unique.is_empty() && unexpected.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "missing={missing:?}; non_unique={non_unique:?}; unexpected={unexpected:?}"
            ))
        }
    }

    fn direct_dml_regions<'a>(
        transaction_source: &'a str,
        store_source: &'a str,
    ) -> [(&'static str, &'a str); 3] {
        let transaction_runtime = transaction_source
            .split("#[cfg(test)]\nmod rollback_tests")
            .next()
            .expect("transaction source has a runtime region");
        let adoption_start = store_source
            .find("pub(super) fn adopt_pool")
            .expect("store source has pool adoption");
        let adoption_end = store_source[adoption_start..]
            .find("pub(super) fn pool_status")
            .map(|offset| adoption_start + offset)
            .expect("store source bounds pool adoption");
        let helper_start = store_source
            .find("fn set_pool_degraded")
            .expect("store source has transaction helpers");
        let helper_end = store_source[helper_start..]
            .find("fn read_booking")
            .map(|offset| helper_start + offset)
            .expect("store source bounds transaction helpers");
        [
            ("transactions", transaction_runtime),
            ("adopt_pool", &store_source[adoption_start..adoption_end]),
            ("store_helpers", &store_source[helper_start..helper_end]),
        ]
    }

    /// Every direct authority DML statement must be followed by a checkpoint
    /// before another direct DML statement appears. Helper calls may add extra
    /// semantic checkpoints, but cannot disguise two SQL mutations behind one
    /// later point. This makes moving a point before its write, or inserting a
    /// new unchecked write, mechanically red.
    fn validate_direct_dml_checkpoint_adjacency(regions: &[(&str, &str)]) -> Result<(), String> {
        let dml_markers = ["tx.execute(", "tx.execute_batch("];
        let checkpoint = concat!("transaction_", "failpoint!(");
        let mut uncovered = Vec::new();
        for (label, source) in regions {
            let mut cursor = 0usize;
            let next_dml = |start: usize| {
                dml_markers
                    .iter()
                    .filter_map(|marker| source[start..].find(marker).map(|offset| start + offset))
                    .min()
            };
            while let Some(statement) = next_dml(cursor) {
                let after_statement = statement + 1;
                let next_statement = next_dml(after_statement);
                let next_checkpoint = source[after_statement..]
                    .find(checkpoint)
                    .map(|next| after_statement + next);
                let covered = match next_checkpoint {
                    Some(point) => match next_statement {
                        Some(next) => point < next,
                        None => true,
                    },
                    None => false,
                };
                if !covered {
                    let line = source[..statement]
                        .bytes()
                        .filter(|byte| *byte == b'\n')
                        .count()
                        + 1;
                    uncovered.push(format!("{label}:{line}"));
                }
                cursor = after_statement;
            }
        }
        if uncovered.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "direct DML without an adjacent checkpoint: {uncovered:?}"
            ))
        }
    }

    #[test]
    fn failpoint_sites_are_bijective_and_the_detector_rejects_isolated_sabotage() {
        let transaction_source = include_str!("transactions.rs");
        let store_source = include_str!("mod.rs");
        validate_failpoint_site_bijection(&[transaction_source, store_source])
            .expect("every declared failpoint must have exactly one compiled source site");
        validate_direct_dml_checkpoint_adjacency(&direct_dml_regions(
            transaction_source,
            store_source,
        ))
        .expect("every direct authority DML statement must have its own following checkpoint");

        let point = TransactionFailpoint::CreateAfterPoolDaySeed;
        let invocation = format!(
            "{}!({})",
            concat!("transaction_", "failpoint"),
            point.name()
        );
        assert_eq!(transaction_source.matches(&invocation).count(), 1);

        let duplicated =
            transaction_source.replacen(&invocation, &format!("{invocation}\n{invocation}"), 1);
        let duplicate_error =
            validate_failpoint_site_bijection(&[&duplicated, store_source]).unwrap_err();
        assert!(duplicate_error.contains("non_unique"));
        assert!(duplicate_error.contains(point.name()));

        let removed = transaction_source.replacen(&invocation, "", 1);
        let missing_error =
            validate_failpoint_site_bijection(&[&removed, store_source]).unwrap_err();
        assert!(missing_error.contains("missing"));
        assert!(missing_error.contains(point.name()));

        let undeclared = format!(
            "{transaction_source}\n{}!({})",
            concat!("transaction_", "failpoint"),
            "UndeclaredSabotage"
        );
        let unexpected_error =
            validate_failpoint_site_bijection(&[&undeclared, store_source]).unwrap_err();
        assert!(unexpected_error.contains("unexpected"));
        assert!(unexpected_error.contains("UndeclaredSabotage"));

        let unchecked_dml = transaction_source.replacen(
            &invocation,
            &format!("tx.execute(\"unchecked sabotage\", []);\n{invocation}"),
            1,
        );
        let unchecked_error = validate_direct_dml_checkpoint_adjacency(&direct_dml_regions(
            &unchecked_dml,
            store_source,
        ))
        .unwrap_err();
        assert!(unchecked_error.contains("direct DML"));

        let create_anchor = concat!(
            "tx.execute(\n",
            "                \"INSERT OR IGNORE INTO reserved_pool_days("
        );
        assert_eq!(transaction_source.matches(create_anchor).count(), 1);
        let without_site = transaction_source.replacen(&invocation, "", 1);
        let moved_before_dml =
            without_site.replacen(create_anchor, &format!("{invocation}\n{create_anchor}"), 1);
        validate_failpoint_site_bijection(&[&moved_before_dml, store_source])
            .expect("the moved-site sabotage preserves the name bijection");
        let moved_error = validate_direct_dml_checkpoint_adjacency(&direct_dml_regions(
            &moved_before_dml,
            store_source,
        ))
        .unwrap_err();
        assert!(moved_error.contains("direct DML"));
    }

    fn exercise_prefix(
        point: TransactionFailpoint,
        directory: PathBuf,
        store: Store,
        operation: impl Fn(&Store) -> Result<(), ReservedError>,
    ) {
        let before = authority_rows(&store);
        transaction_failpoints::arm(point);
        let error = operation(&store).expect_err("armed prefix unexpectedly committed");
        assert_eq!(error.code, ErrorCode::InvalidRequest, "failpoint {point:?}");
        transaction_failpoints::assert_consumed(point);
        assert!(
            store.ready(),
            "test-only failpoint latched the store closed"
        );
        assert_eq!(
            authority_rows(&store),
            before,
            "transaction prefix {point:?} remained visible before reopen"
        );

        drop(store);
        let reopened = Store::open(&directory, limits(), 10).unwrap();
        assert_eq!(
            authority_rows(&reopened),
            before,
            "transaction prefix {point:?} survived reopen"
        );
        let report = reopened.audit().unwrap();
        assert!(
            report.ok,
            "transaction prefix {point:?} broke conservation after reopen: {report:?}"
        );

        operation(&reopened).unwrap_or_else(|error| {
            panic!("positive control for {point:?} did not commit: {error}")
        });
        let committed = authority_rows(&reopened);
        assert_ne!(
            committed, before,
            "positive control for {point:?} made no durable change"
        );
        let report = reopened.audit().unwrap();
        assert!(
            report.ok,
            "positive control for {point:?} broke conservation: {report:?}"
        );

        drop(reopened);
        let persisted = Store::open(&directory, limits(), 11).unwrap();
        assert_eq!(
            authority_rows(&persisted),
            committed,
            "positive control for {point:?} did not survive reopen"
        );
        assert!(persisted.audit().unwrap().ok);
        drop(persisted);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn maintenance_cancellation_after_dml_rolls_back_before_commit() {
        let (directory, store) = setup_store("maintenance-cancel-after-dml");
        let before = authority_rows(&store);
        let cancellation = MaintenanceCancellation::default();
        let error = store
            .with_maintenance_write_tx(&cancellation, |tx| {
                assert_eq!(
                    tx.execute(
                        "UPDATE reserved_pools SET updated_ms=updated_ms+1 WHERE pool_id=?1",
                        params![ReservedProvider::Anthropic.pool_id()],
                    )
                    .map_err(|_| store_unavailable())?,
                    1,
                );
                cancellation.cancel();
                Ok(())
            })
            .expect_err("a cancelled maintenance transaction committed");
        assert_eq!(error.code, ErrorCode::StoreUnavailable);
        assert!(
            !store.ready(),
            "maintenance cancellation must fail admission closed"
        );
        assert_eq!(authority_rows(&store), before);

        drop(store);
        let reopened = Store::open(&directory, limits(), 10).unwrap();
        assert_eq!(authority_rows(&reopened), before);
        assert!(reopened.audit().unwrap().ok);

        let active = MaintenanceCancellation::default();
        reopened
            .with_maintenance_write_tx(&active, |tx| {
                assert_eq!(
                    tx.execute(
                        "UPDATE reserved_pools SET updated_ms=updated_ms+1 WHERE pool_id=?1",
                        params![ReservedProvider::Anthropic.pool_id()],
                    )
                    .map_err(|_| store_unavailable())?,
                    1,
                );
                Ok(())
            })
            .unwrap();
        let committed = authority_rows(&reopened);
        assert_ne!(
            committed, before,
            "the uncancelled positive control was inert"
        );
        drop(reopened);

        let persisted = Store::open(&directory, limits(), 11).unwrap();
        assert_eq!(authority_rows(&persisted), committed);
        assert!(persisted.audit().unwrap().ok);
        drop(persisted);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn every_transaction_prefix_rolls_back_after_reopen_and_positive_controls_commit() {
        for &point in TransactionFailpoint::ALL {
            match point.scenario() {
                TransactionScenario::Create => {
                    let (directory, store) = setup_store("create");
                    let input = create_input("create-prefix-booking", 3_600_000);
                    exercise_prefix(point, directory, store, move |store| {
                        store.create_booking(input.clone()).map(|_| ())
                    });
                }
                TransactionScenario::MaterializeRetention => {
                    let (directory, store) = setup_store("materialize-retention");
                    let (oldest_bucket, target_bucket) = fill_burn_retention_window(&store);
                    let mut input = create_input("materialize-retention-target", 100_000_000);
                    input.now_ms = target_bucket;
                    exercise_prefix(point, directory, store, move |store| {
                        store.create_booking(input.clone())?;
                        let starts = burn_bucket_starts(store);
                        assert_eq!(starts.len(), limits().burn_bucket_limit);
                        assert!(starts.contains(&target_bucket));
                        assert!(!starts.contains(&oldest_bucket));
                        Ok(())
                    });
                }

                TransactionScenario::Release => {
                    let (directory, store) = setup_store("release");
                    let booking = create_booking(&store, "release-prefix-booking", 3_600_000);
                    let booking_id = booking.booking_id.clone();
                    let input = release_input(&booking_id, "release-prefix-receipt", 3);
                    exercise_prefix(point, directory, store, move |store| {
                        let resource = store.release_booking(input.clone())?;
                        assert_eq!(resource.state, BookingState::Released);
                        assert_eq!(booking_state(store, &booking_id, 3), BookingState::Released);
                        Ok(())
                    });
                }

                TransactionScenario::Claim => {
                    let (directory, store) = setup_store("claim");
                    let booking = create_booking(&store, "claim-prefix-booking", 3_600_000);
                    let input = acquire_input(&booking.booking_id, "claim-prefix-dispatch", 1);
                    exercise_prefix(point, directory, store, move |store| {
                        store.claim_dispatch(input.clone()).map(|_| ())
                    });
                }

                TransactionScenario::Handoff => {
                    let (directory, store) = setup_store("handoff");
                    let booking = create_booking(&store, "handoff-prefix-booking", 3_600_000);
                    let dispatch =
                        acquire_dispatch(&store, &booking.booking_id, "handoff-prefix-claim");
                    let dispatch_id = dispatch.dispatch_id;
                    exercise_prefix(point, directory, store, move |store| {
                        store.mark_submitting(&dispatch_id, 2).map(|result| {
                            assert!(
                                result.send_once,
                                "positive handoff did not authorize one send"
                            )
                        })
                    });
                }

                TransactionScenario::Definitive => {
                    let (directory, store) = setup_store("definitive");
                    let booking = create_booking_with(
                        &store,
                        "definitive-prefix-booking",
                        3_600_000,
                        100,
                        1,
                        0,
                    );
                    let booking_id = booking.booking_id.clone();
                    let dispatch =
                        submitting_dispatch(&store, &booking_id, "definitive-prefix-claim");
                    let input = DefinitiveInput {
                        dispatch_id: dispatch.dispatch_id,
                        actual_micros: 60,
                        token_spend_json: Some("{\"fixture\":true}".to_owned()),
                        now_ms: 3,
                    };
                    exercise_prefix(point, directory, store, move |store| {
                        let result = store.complete_definitive(input.clone())?;
                        assert_eq!(result.integrity_error, None);
                        assert_eq!(result.dispatch.state, DispatchState::Final);
                        assert_eq!(
                            booking_state(store, &booking_id, 3),
                            BookingState::Exhausted
                        );
                        Ok(())
                    });
                }

                TransactionScenario::Overhold => {
                    let (directory, store) = setup_store("overhold");
                    let booking = create_booking_with(
                        &store,
                        "overhold-prefix-booking",
                        3_600_000,
                        100,
                        1,
                        0,
                    );
                    let booking_id = booking.booking_id.clone();
                    let dispatch =
                        submitting_dispatch(&store, &booking_id, "overhold-prefix-claim");
                    let input = DefinitiveInput {
                        dispatch_id: dispatch.dispatch_id,
                        actual_micros: 101,
                        token_spend_json: Some("{\"fixture\":true}".to_owned()),
                        now_ms: 3,
                    };
                    exercise_prefix(point, directory, store, move |store| {
                        let result = store.complete_definitive(input.clone())?;
                        assert_eq!(result.integrity_error, Some(ErrorCode::ActualExceededHold));
                        assert_eq!(result.dispatch.state, DispatchState::Provisional);
                        assert_eq!(
                            booking_state(store, &booking_id, 3),
                            BookingState::Exhausted
                        );
                        Ok(())
                    });
                }

                TransactionScenario::Provisional => {
                    let (directory, store) = setup_store("provisional");
                    let booking = create_booking_with(
                        &store,
                        "provisional-prefix-booking",
                        3_600_000,
                        100,
                        1,
                        0,
                    );
                    let booking_id = booking.booking_id.clone();
                    let dispatch =
                        submitting_dispatch(&store, &booking_id, "provisional-prefix-claim");
                    let input = ProvisionalInput {
                        dispatch_id: dispatch.dispatch_id,
                        terminal_kind: "fixture_transport_error".to_owned(),
                        usage_completeness: "absent".to_owned(),
                        now_ms: 3,
                    };
                    exercise_prefix(point, directory, store, move |store| {
                        let result = store.complete_provisional(input.clone())?;
                        assert_eq!(result.dispatch.state, DispatchState::Provisional);
                        assert_eq!(
                            booking_state(store, &booking_id, 3),
                            BookingState::Exhausted
                        );
                        Ok(())
                    });
                }

                TransactionScenario::Correction => {
                    let (directory, store) = setup_store("correction");
                    let booking = create_booking_with(
                        &store,
                        "correction-prefix-booking",
                        3_600_000,
                        100,
                        2,
                        0,
                    );
                    let booking_id = booking.booking_id.clone();
                    let dispatch =
                        submitting_dispatch(&store, &booking_id, "correction-prefix-claim");
                    store
                        .complete_provisional(ProvisionalInput {
                            dispatch_id: dispatch.dispatch_id.clone(),
                            terminal_kind: "fixture_transport_error".to_owned(),
                            usage_completeness: "absent".to_owned(),
                            now_ms: 3,
                        })
                        .unwrap();
                    assert_eq!(
                        booking_state(&store, &booking_id, 3),
                        BookingState::Exhausted
                    );
                    let input = CorrectionInput {
                        dispatch_id: dispatch.dispatch_id,
                        actual_micros: 60,
                        token_spend_json: Some("{\"fixture\":true}".to_owned()),
                        now_ms: 4,
                    };
                    exercise_prefix(point, directory, store, move |store| {
                        let result = store.correct_provisional(input.clone())?;
                        assert_eq!(result.dispatch.state, DispatchState::Corrected);
                        assert_eq!(booking_state(store, &booking_id, 4), BookingState::Active);
                        Ok(())
                    });
                }

                TransactionScenario::RecoverAcquired => {
                    let (directory, store) = setup_store("recover-acquired");
                    let booking =
                        create_booking_with(&store, "recover-prefix-booking", 3, 100, 1, 0);
                    let booking_id = booking.booking_id.clone();
                    let dispatch = acquire_dispatch(&store, &booking_id, "recover-prefix-claim");
                    assert_eq!(booking_state(&store, &booking_id, 1), BookingState::Active);
                    let dispatch_id = dispatch.dispatch_id;
                    exercise_prefix(point, directory, store, move |store| {
                        let dispatch = store.recover_acquired_dispatch(&dispatch_id, 3)?;
                        assert_eq!(dispatch.state, DispatchState::RecoveredAcquired);
                        assert_eq!(booking_state(store, &booking_id, 3), BookingState::Expired);
                        Ok(())
                    });
                }

                TransactionScenario::RecoverBatchMaintenance => {
                    let (directory, store) = setup_store("recover-batch-maintenance");
                    let acquired_booking =
                        create_booking(&store, "recover-batch-acquired-booking", 1_000);
                    acquire_dispatch(
                        &store,
                        &acquired_booking.booking_id,
                        "recover-batch-acquired-claim",
                    );
                    let submitting_booking =
                        create_booking(&store, "recover-batch-submitting-booking", 1_000);
                    submitting_dispatch(
                        &store,
                        &submitting_booking.booking_id,
                        "recover-batch-submitting-claim",
                    );
                    create_booking(&store, "recover-batch-expired-booking", 5);
                    let cancellation = MaintenanceCancellation::default();
                    exercise_prefix(point, directory, store, move |store| {
                        store
                            .recover_incomplete_maintenance(10, 100, &cancellation)
                            .map(|report| {
                                assert_eq!(report.recovered_acquired, 1);
                                assert_eq!(report.recovered_submitting, 1);
                                assert_eq!(report.expired, 1);
                            })
                    });
                }

                TransactionScenario::ExpiryMaintenance => {
                    let (directory, store) = setup_store("expiry-maintenance");
                    create_booking(&store, "expiry-prefix-booking", 5);
                    let cancellation = MaintenanceCancellation::default();
                    exercise_prefix(point, directory, store, move |store| {
                        store
                            .close_expired_bookings_maintenance(5, 100, &cancellation)
                            .map(|(expired, closed)| {
                                assert_eq!((expired, closed), (1, 0));
                            })
                    });
                }
                TransactionScenario::ExpiryActiveMaintenance => {
                    let (directory, store) = setup_store("expiry-active-maintenance");
                    let booking = create_booking(&store, "expiry-active-booking", 5);
                    let booking_id = booking.booking_id.clone();
                    acquire_dispatch(&store, &booking_id, "expiry-active-claim");
                    let cancellation = MaintenanceCancellation::default();
                    exercise_prefix(point, directory, store, move |store| {
                        let (expired, closed) =
                            store.close_expired_bookings_maintenance(5, 100, &cancellation)?;
                        assert_eq!((expired, closed), (0, 1));
                        let booking = store.get_booking(
                            AUTHORITY_ID,
                            &booking_id,
                            5,
                            "expiry-active-state".to_owned(),
                        )?;
                        assert!(booking.epoch_closed);
                        assert_eq!(booking.active_dispatches, 1);
                        Ok(())
                    });
                }
                TransactionScenario::AdoptNew => {
                    let (directory, store) = setup_unadopted_store("adopt-new");
                    let policy = policy();
                    exercise_prefix(point, directory, store, move |store| {
                        let status =
                            store.adopt_pool(&policy, 3_600, Some("fixture-fingerprint"), 1)?;
                        assert_eq!(status, CapabilityStatus::Ready);
                        assert_eq!(
                            stored_policy_evidence(store),
                            StoredPolicyEvidence {
                                generation: 1,
                                credential_fingerprint: Some("fixture-fingerprint".to_owned()),
                                degraded_reason: None,
                                daily_authorized_micros: 1_000_000,
                                concurrency_ceiling: 16,
                                starts_per_epoch: 64,
                            }
                        );
                        Ok(())
                    });
                }
                TransactionScenario::AdoptDegrade => {
                    let (directory, store) = setup_store("adopt-degrade");
                    let mut stale = policy();
                    stale.generation = 0;
                    exercise_prefix(point, directory, store, move |store| {
                        let status =
                            store.adopt_pool(&stale, 3_600, Some("fixture-fingerprint"), 2)?;
                        assert_eq!(status, CapabilityStatus::CredentialGenerationMismatch);
                        let evidence = stored_policy_evidence(store);
                        assert_eq!(
                            evidence.degraded_reason.as_deref(),
                            Some("credential_generation_mismatch")
                        );
                        Ok(())
                    });
                }
                TransactionScenario::AdoptCredentialRepair => {
                    let (directory, store) = setup_unadopted_store("adopt-credential-repair");
                    let policy = policy();
                    assert_eq!(
                        store.adopt_pool(&policy, 3_600, None, 0).unwrap(),
                        CapabilityStatus::CredentialMissing
                    );
                    let mut mismatch = policy.clone();
                    mismatch.max_output_tokens += 1;
                    assert_eq!(
                        store.adopt_pool(&mismatch, 3_600, None, 1).unwrap(),
                        CapabilityStatus::PolicyMismatch
                    );
                    let before = stored_policy_evidence(&store);
                    assert_eq!(before.credential_fingerprint, None);
                    assert_eq!(before.degraded_reason.as_deref(), Some("policy_mismatch"));
                    exercise_prefix(point, directory, store, move |store| {
                        let status =
                            store.adopt_pool(&policy, 3_600, Some("fixture-fingerprint"), 2)?;
                        assert_eq!(status, CapabilityStatus::Ready);
                        let evidence = stored_policy_evidence(store);
                        assert_eq!(
                            evidence.credential_fingerprint.as_deref(),
                            Some("fixture-fingerprint")
                        );
                        assert_eq!(evidence.degraded_reason, None);
                        Ok(())
                    });
                }
                TransactionScenario::AdoptGenerationUpgrade => {
                    let (directory, store) = setup_store("adopt-generation-upgrade");
                    create_booking(&store, "adopt-upgrade-booking", 3_600_000);
                    let mut upgraded = policy();
                    upgraded.generation = 2;
                    upgraded.daily_authorized_micros = 900_000;
                    upgraded.concurrency_slots = 8;
                    upgraded.starts_per_epoch = 32;
                    exercise_prefix(point, directory, store, move |store| {
                        let status =
                            store.adopt_pool(&upgraded, 3_600, Some("fixture-fingerprint"), 10)?;
                        assert_eq!(status, CapabilityStatus::Ready);
                        assert_eq!(
                            stored_policy_evidence(store),
                            StoredPolicyEvidence {
                                generation: 2,
                                credential_fingerprint: Some("fixture-fingerprint".to_owned()),
                                degraded_reason: None,
                                daily_authorized_micros: 900_000,
                                concurrency_ceiling: 8,
                                starts_per_epoch: 32,
                            }
                        );
                        assert_eq!(
                            upgraded_authority_evidence(store),
                            (900_000, 899_000, 8, 32)
                        );
                        Ok(())
                    });
                }
            }
        }
    }
}
