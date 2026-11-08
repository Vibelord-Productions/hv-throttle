//! Dedicated lifecycle worker for full reserved-capacity maintenance.
//!
//! The conservation audit is intentionally O(authority history). It must not
//! run on Tokio's shared blocking pool, whose critical co-tenants include DNS.
//! One named OS thread owns a bounded command queue and performs startup/final
//! recovery, periodic expiry, the exact full audit, and checkpointing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::oneshot;

use super::{
    ErrorCode, MaintenanceCancellation, RecoverySummary, ReservedCapacityService, ReservedError,
};

const WORKER_NAME: &str = "reserved-capacity-maintenance";
const COMMAND_CAPACITY: usize = 1;
const MAINTENANCE_BATCH: usize = 256;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const WORKER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);
const SHUTDOWN_POLL: Duration = Duration::from_millis(1);

type WorkResult = Result<RecoverySummary, ReservedError>;

enum Command {
    Maintain {
        now_ms: u64,
        audit_due: bool,
        cancellation: MaintenanceCancellation,
        reply: oneshot::Sender<WorkResult>,
    },
    RecoverAuditCheckpoint {
        now_ms: u64,
        cancellation: MaintenanceCancellation,
        reply: oneshot::Sender<WorkResult>,
    },
    #[cfg(all(test, feature = "sqlite"))]
    ThreadName {
        reply: oneshot::Sender<Option<String>>,
    },
    #[cfg(all(test, feature = "sqlite"))]
    InterruptibleSql {
        cancellation: MaintenanceCancellation,
        started: oneshot::Sender<()>,
        interrupted: Arc<AtomicBool>,
        reply: oneshot::Sender<WorkResult>,
    },
    #[cfg(all(test, feature = "sqlite"))]
    UninterruptibleWriter {
        started: std::sync::mpsc::SyncSender<()>,
    },
    Stop,
}

struct WorkerControl {
    service: ReservedCapacityService,
    stopping: AtomicBool,
    active: Mutex<Option<MaintenanceCancellation>>,
}

impl WorkerControl {
    fn activate(self: &Arc<Self>, cancellation: MaintenanceCancellation) -> ActiveCommandGuard {
        {
            let mut active = self.active.lock();
            debug_assert!(active.is_none(), "maintenance commands are sequential");
            *active = Some(cancellation.clone());
        }
        if self.stopping.load(Ordering::Acquire) || cancellation.is_cancelled() {
            cancellation.cancel();
            self.service.fail_closed();
            self.service.interrupt_maintenance();
        }
        ActiveCommandGuard {
            control: self.clone(),
            cancellation,
        }
    }

    fn cancel_command(&self, cancellation: &MaintenanceCancellation, fail_closed: bool) {
        cancellation.cancel();
        if fail_closed {
            self.service.fail_closed();
        }
        let is_active = self
            .active
            .lock()
            .as_ref()
            .is_some_and(|active| active.same_command(cancellation));
        if is_active {
            self.service.interrupt_maintenance();
        }
    }

    fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
        let active = self.active.lock().clone();
        if let Some(active) = active {
            active.cancel();
            self.service.fail_closed();
            self.service.interrupt_maintenance();
        }
    }
}

struct ActiveCommandGuard {
    control: Arc<WorkerControl>,
    cancellation: MaintenanceCancellation,
}

impl Drop for ActiveCommandGuard {
    fn drop(&mut self) {
        let mut active = self.control.active.lock();
        if active
            .as_ref()
            .is_some_and(|value| value.same_command(&self.cancellation))
        {
            *active = None;
        }
    }
}

struct RequestCancellationGuard {
    control: Arc<WorkerControl>,
    cancellation: MaintenanceCancellation,
    armed: bool,
}

impl RequestCancellationGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }

    fn fail_closed(&mut self) {
        self.control.cancel_command(&self.cancellation, true);
        self.armed = false;
    }
}

impl Drop for RequestCancellationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.control.cancel_command(&self.cancellation, false);
        }
    }
}

#[derive(Clone)]
pub(crate) struct ReservedCapacityMaintenanceClient {
    tx: SyncSender<Command>,
    control: Arc<WorkerControl>,
    command_timeout: Duration,
}

pub(crate) struct ReservedCapacityMaintenanceWorker {
    client: Option<ReservedCapacityMaintenanceClient>,
    control: Arc<WorkerControl>,
    thread: Option<std::thread::JoinHandle<()>>,
    shutdown_timeout: Duration,
}

impl ReservedCapacityMaintenanceWorker {
    pub(crate) fn start(service: ReservedCapacityService) -> Result<Self, ReservedError> {
        Self::start_with_timeouts(service, COMMAND_TIMEOUT, WORKER_SHUTDOWN_TIMEOUT)
    }

    fn start_with_timeouts(
        service: ReservedCapacityService,
        command_timeout: Duration,
        shutdown_timeout: Duration,
    ) -> Result<Self, ReservedError> {
        let (tx, rx) = sync_channel(COMMAND_CAPACITY);
        let control = Arc::new(WorkerControl {
            service: service.clone(),
            stopping: AtomicBool::new(false),
            active: Mutex::new(None),
        });
        let worker_service = service.clone();
        let worker_control = control.clone();
        let thread = std::thread::Builder::new()
            .name(WORKER_NAME.to_owned())
            .spawn(move || {
                while let Ok(command) = rx.recv() {
                    match command {
                        Command::Maintain {
                            now_ms,
                            audit_due,
                            cancellation,
                            reply,
                        } => {
                            let _active = worker_control.activate(cancellation.clone());
                            let result =
                                maintenance_pass(&worker_service, now_ms, audit_due, &cancellation);
                            let _ = reply.send(result);
                        }
                        Command::RecoverAuditCheckpoint {
                            now_ms,
                            cancellation,
                            reply,
                        } => {
                            let _active = worker_control.activate(cancellation.clone());
                            let result =
                                recover_audit_checkpoint(&worker_service, now_ms, &cancellation);
                            let _ = reply.send(result);
                        }
                        #[cfg(all(test, feature = "sqlite"))]
                        Command::ThreadName { reply } => {
                            let _ = reply.send(std::thread::current().name().map(str::to_owned));
                        }
                        #[cfg(all(test, feature = "sqlite"))]
                        Command::InterruptibleSql {
                            cancellation,
                            started,
                            interrupted,
                            reply,
                        } => {
                            let _active = worker_control.activate(cancellation.clone());
                            let result = worker_service.interruptible_maintenance_probe(
                                &cancellation,
                                started,
                                &interrupted,
                            );
                            let _ = reply.send(result.map(|()| RecoverySummary::default()));
                        }
                        #[cfg(all(test, feature = "sqlite"))]
                        Command::UninterruptibleWriter { started } => {
                            worker_service.uninterruptible_maintenance_writer_probe(started);
                        }
                        Command::Stop => break,
                    }
                }
            })
            .map_err(|_| {
                service.fail_closed();
                worker_unavailable()
            })?;
        Ok(Self {
            client: Some(ReservedCapacityMaintenanceClient {
                tx,
                control: control.clone(),
                command_timeout,
            }),
            control,
            thread: Some(thread),
            shutdown_timeout,
        })
    }

    pub(crate) fn client(&self) -> ReservedCapacityMaintenanceClient {
        self.client
            .as_ref()
            .expect("reserved-capacity maintenance client is live")
            .clone()
    }

    pub(crate) async fn shutdown(mut self) -> Result<(), ReservedError> {
        let client = self.client.as_ref().expect("maintenance client is live");
        let client = client.clone();
        self.control.begin_stop();
        let deadline = tokio::time::Instant::now() + self.shutdown_timeout;
        let mut command = Command::Stop;
        loop {
            match client.tx.try_send(command) {
                Ok(()) => break,
                Err(TrySendError::Full(returned)) => {
                    command = returned;
                    if tokio::time::Instant::now() >= deadline {
                        fatal_shutdown_deadline(&self.control);
                    }
                    tokio::task::yield_now().await;
                }
                Err(TrySendError::Disconnected(_)) => break,
            }
        }
        self.client.take();
        drop(client);
        let thread = self
            .thread
            .as_ref()
            .expect("reserved-capacity maintenance thread is live");
        while !thread.is_finished() {
            if tokio::time::Instant::now() >= deadline {
                fatal_shutdown_deadline(&self.control);
            }
            tokio::time::sleep(SHUTDOWN_POLL).await;
        }
        let joined = self
            .thread
            .take()
            .expect("maintenance thread is live")
            .join();
        if joined.is_err() {
            self.control.service.fail_closed();
            return Err(worker_unavailable());
        }
        Ok(())
    }
}

impl Drop for ReservedCapacityMaintenanceWorker {
    fn drop(&mut self) {
        let Some(thread) = self.thread.as_ref() else {
            return;
        };
        self.control.begin_stop();
        let deadline = std::time::Instant::now() + self.shutdown_timeout;
        if let Some(client) = self.client.take() {
            let mut command = Command::Stop;
            loop {
                match client.tx.try_send(command) {
                    Ok(()) | Err(TrySendError::Disconnected(_)) => break,
                    Err(TrySendError::Full(returned)) => {
                        command = returned;
                        if std::time::Instant::now() >= deadline {
                            fatal_shutdown_deadline(&self.control);
                        }
                        std::thread::sleep(SHUTDOWN_POLL);
                    }
                }
            }
        }
        while !thread.is_finished() {
            if std::time::Instant::now() >= deadline {
                fatal_shutdown_deadline(&self.control);
            }
            std::thread::sleep(SHUTDOWN_POLL);
        }
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                self.control.service.fail_closed();
            }
        }
    }
}

impl ReservedCapacityMaintenanceClient {
    pub(crate) async fn run_maintenance(&self, now_ms: u64, audit_due: bool) -> WorkResult {
        let (reply, result) = oneshot::channel();
        let cancellation = MaintenanceCancellation::default();
        self.enqueue(Command::Maintain {
            now_ms,
            audit_due,
            cancellation: cancellation.clone(),
            reply,
        })?;
        self.receive(cancellation, result).await
    }

    pub(crate) async fn recover_audit_checkpoint(&self, now_ms: u64) -> WorkResult {
        let (reply, result) = oneshot::channel();
        let cancellation = MaintenanceCancellation::default();
        self.enqueue(Command::RecoverAuditCheckpoint {
            now_ms,
            cancellation: cancellation.clone(),
            reply,
        })?;
        self.receive(cancellation, result).await
    }

    fn enqueue(&self, command: Command) -> Result<(), ReservedError> {
        self.tx.try_send(command).map_err(|_| {
            self.control.service.fail_closed();
            worker_unavailable()
        })
    }

    async fn receive(
        &self,
        cancellation: MaintenanceCancellation,
        result: oneshot::Receiver<WorkResult>,
    ) -> WorkResult {
        let mut guard = RequestCancellationGuard {
            control: self.control.clone(),
            cancellation,
            armed: true,
        };
        match tokio::time::timeout(self.command_timeout, result).await {
            Ok(Ok(result)) => {
                guard.disarm();
                if result.is_err() {
                    self.control.service.fail_closed();
                }
                result
            }
            Ok(Err(_)) => {
                guard.fail_closed();
                Err(worker_unavailable())
            }
            Err(_) => {
                guard.fail_closed();
                Err(worker_deadline_exceeded())
            }
        }
    }
}

fn fatal_shutdown_deadline(control: &WorkerControl) -> ! {
    // A native thread cannot be killed safely. Continuing would detach the
    // only maintenance owner and allow SQLite writes after the composition
    // root declared shutdown complete, so the process itself is the final
    // fail-closed boundary.
    control.service.fail_closed();
    eprintln!("reserved-capacity maintenance exceeded its shutdown deadline; aborting");
    std::process::abort();
}

fn maintenance_pass(
    service: &ReservedCapacityService,
    now_ms: u64,
    audit_due: bool,
    cancellation: &MaintenanceCancellation,
) -> WorkResult {
    ensure_running(cancellation)?;
    let report =
        service.close_expired_bookings_maintenance(now_ms, MAINTENANCE_BATCH, cancellation)?;
    if audit_due {
        audit_and_checkpoint(service, cancellation)?;
    }
    Ok(report)
}

fn recover_audit_checkpoint(
    service: &ReservedCapacityService,
    now_ms: u64,
    cancellation: &MaintenanceCancellation,
) -> WorkResult {
    let report = recover_all(service, now_ms, cancellation)?;
    audit_and_checkpoint(service, cancellation)?;
    Ok(report)
}

fn recover_all(
    service: &ReservedCapacityService,
    now_ms: u64,
    cancellation: &MaintenanceCancellation,
) -> WorkResult {
    let mut total = RecoverySummary::default();
    loop {
        ensure_running(cancellation)?;
        let report =
            service.recover_restart_maintenance(now_ms, MAINTENANCE_BATCH, cancellation)?;
        let changed = report
            .recovered_acquired
            .checked_add(report.recovered_submitting)
            .and_then(|value| value.checked_add(report.expired))
            .and_then(|value| value.checked_add(report.epoch_closed))
            .ok_or_else(recovery_count_overflow)?;
        total.recovered_acquired = total
            .recovered_acquired
            .checked_add(report.recovered_acquired)
            .ok_or_else(recovery_count_overflow)?;
        total.recovered_submitting = total
            .recovered_submitting
            .checked_add(report.recovered_submitting)
            .ok_or_else(recovery_count_overflow)?;
        total.expired = total
            .expired
            .checked_add(report.expired)
            .ok_or_else(recovery_count_overflow)?;
        total.epoch_closed = total
            .epoch_closed
            .checked_add(report.epoch_closed)
            .ok_or_else(recovery_count_overflow)?;
        if changed == 0 {
            return Ok(total);
        }
    }
}

fn audit_and_checkpoint(
    service: &ReservedCapacityService,
    cancellation: &MaintenanceCancellation,
) -> Result<(), ReservedError> {
    ensure_running(cancellation)?;
    let audit = service.conservation_audit_maintenance(cancellation)?;
    if !audit.ok {
        return Err(ReservedError::new(
            ErrorCode::IntegrityViolation,
            "reserved-capacity conservation audit failed",
        ));
    }
    ensure_running(cancellation)?;
    service.checkpoint_maintenance(cancellation)
}

fn ensure_running(cancellation: &MaintenanceCancellation) -> Result<(), ReservedError> {
    if cancellation.is_cancelled() {
        Err(worker_unavailable())
    } else {
        Ok(())
    }
}

fn recovery_count_overflow() -> ReservedError {
    ReservedError::new(
        ErrorCode::IntegrityViolation,
        "reserved-capacity recovery count overflowed",
    )
}

fn worker_unavailable() -> ReservedError {
    ReservedError::new(
        ErrorCode::StoreUnavailable,
        "reserved-capacity maintenance worker is unavailable",
    )
}

fn worker_deadline_exceeded() -> ReservedError {
    ReservedError::new(
        ErrorCode::StoreUnavailable,
        "reserved-capacity maintenance command exceeded its deadline",
    )
}

#[cfg(all(test, feature = "sqlite"))]
impl ReservedCapacityMaintenanceClient {
    async fn thread_name(&self) -> Result<Option<String>, ReservedError> {
        let (reply, result) = oneshot::channel();
        self.enqueue(Command::ThreadName { reply })?;
        tokio::time::timeout(self.command_timeout, result)
            .await
            .map_err(|_| worker_deadline_exceeded())?
            .map_err(|_| worker_unavailable())
    }

    async fn interruptible_sql(
        &self,
        started: oneshot::Sender<()>,
        interrupted: Arc<AtomicBool>,
    ) -> WorkResult {
        let (reply, result) = oneshot::channel();
        let cancellation = MaintenanceCancellation::default();
        self.enqueue(Command::InterruptibleSql {
            cancellation: cancellation.clone(),
            started,
            interrupted,
            reply,
        })?;
        self.receive(cancellation, result).await
    }

    fn start_uninterruptible_writer(
        &self,
        started: std::sync::mpsc::SyncSender<()>,
    ) -> Result<(), ReservedError> {
        self.enqueue(Command::UninterruptibleWriter { started })
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::OsString;

    use super::*;
    use crate::reserved_capacity::{
        ProjectionLimits, ReservedCapacityPolicy, ReservedCredentials, ReservedPoolPolicy,
        ReservedProvider,
    };

    fn policy() -> ReservedCapacityPolicy {
        let pool = |provider| ReservedPoolPolicy {
            provider,
            enabled: true,
            generation: 1,
            daily_authorized_micros: 10_000,
            concurrency_slots: 2,
            starts_per_epoch: 4,
            max_output_tokens: 1_024,
            allowed_models: BTreeSet::from([match provider {
                ReservedProvider::Anthropic => "claude-sonnet-5".to_owned(),
                ReservedProvider::OpenAi => "gpt-5.4".to_owned(),
            }]),
        };
        ReservedCapacityPolicy {
            enabled: true,
            booking_epoch_secs: 3_600,
            max_future_epochs: 24,
            projection: ProjectionLimits {
                booking_table_limit: 20,
                event_limit: 20,
                burn_bucket_secs: 300,
                burn_bucket_limit: 20,
            },
            anthropic: pool(ReservedProvider::Anthropic),
            openai: pool(ReservedProvider::OpenAi),
        }
    }

    fn credentials() -> ReservedCredentials {
        ReservedCredentials::from_lookup(b"lifecycle-test-key", |name| match name {
            "ANTHROPIC_API_KEY2" => Some(OsString::from("anthropic-lifecycle-secret")),
            "OPENAI_API_KEY" => Some(OsString::from("openai-lifecycle-secret")),
            _ => None,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn full_audit_runs_on_the_named_dedicated_worker_and_can_fail_closed() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-lifecycle-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            policy(),
            credentials(),
            "local-install:lifecycle-test".to_owned(),
            1_786_363_140_000,
        )
        .unwrap();
        let db_path = service.database_path().unwrap();
        let worker = ReservedCapacityMaintenanceWorker::start(service.clone()).unwrap();
        let client = worker.client();
        assert_eq!(
            client.thread_name().await.unwrap().as_deref(),
            Some(WORKER_NAME)
        );

        let sabotage = rusqlite::Connection::open(db_path).unwrap();
        assert!(sabotage.is_autocommit());
        sabotage.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        sabotage
            .execute(
                "INSERT INTO reserved_pool_days(
                    pool_id,day_key,authorized_micros,unbooked_available_micros,
                    committed_final_micros,provisional_consumed_micros,updated_ms
                 ) VALUES ('missing-parent','2026-08-10',1,1,0,0,0)",
                [],
            )
            .unwrap();
        assert!(
            sabotage.is_autocommit(),
            "foreign-key sabotage must not leave an open transaction"
        );
        sabotage.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        let foreign_keys: i64 = sabotage
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1, "foreign-key enforcement must be restored");
        let error = client
            .run_maintenance(1_786_363_141_000, true)
            .await
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IntegrityViolation);
        assert_eq!(
            service.capability_status(ReservedProvider::Anthropic),
            super::super::wire::CapabilityStatus::StoreUnavailable
        );

        drop((sabotage, client));
        worker.shutdown().await.unwrap();
        drop(service);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn shutdown_interrupts_active_sql_and_joins_the_only_writer_owner() {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-lifecycle-interrupt-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            policy(),
            credentials(),
            "local-install:lifecycle-interrupt".to_owned(),
            1_786_363_140_000,
        )
        .unwrap();
        let worker = ReservedCapacityMaintenanceWorker::start(service.clone()).unwrap();
        let client = worker.client();
        let (started_tx, started_rx) = oneshot::channel();
        let interrupted = Arc::new(AtomicBool::new(false));
        let request_interrupted = interrupted.clone();
        let request = tokio::spawn(async move {
            client
                .interruptible_sql(started_tx, request_interrupted)
                .await
        });
        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("recursive SQLite statement did not start")
            .expect("recursive SQLite statement dropped its start signal");

        worker.shutdown().await.unwrap();
        let result = request.await.unwrap();
        assert_eq!(result.unwrap_err().code, ErrorCode::StoreUnavailable);
        assert!(
            interrupted.load(Ordering::Acquire),
            "the recursive query must observe SQLITE_INTERRUPT; merely dropping its reply is not proof"
        );
        assert_eq!(
            service.capability_status(ReservedProvider::Anthropic),
            super::super::wire::CapabilityStatus::StoreUnavailable,
            "interrupting active authority maintenance must fail admission closed"
        );

        // A second writer can take an immediate transaction only after the
        // worker's connection and mutex owner are both gone. Removing either
        // the interrupt or bounded join makes this detector abort/red.
        let conn = rusqlite::Connection::open(service.database_path().unwrap()).unwrap();
        conn.busy_timeout(Duration::ZERO).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").unwrap();
        drop((conn, service));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn shutdown_deadline_aborts_instead_of_detaching_writer() {
        const CHILD_MARKER: &str = "THROTTLE_RESERVED_DEADLINE_CHILD";
        const CHILD_DIRECTORY: &str = "THROTTLE_RESERVED_DEADLINE_DIR";
        if std::env::var_os(CHILD_MARKER).is_some() {
            let directory = std::path::PathBuf::from(
                std::env::var_os(CHILD_DIRECTORY).expect("child directory is required"),
            );
            std::fs::create_dir_all(&directory).unwrap();
            let service = ReservedCapacityService::open_with_credentials(
                &directory,
                policy(),
                credentials(),
                "local-install:lifecycle-deadline".to_owned(),
                1_786_363_140_000,
            )
            .unwrap();
            let worker = ReservedCapacityMaintenanceWorker::start_with_timeouts(
                service,
                Duration::from_secs(60),
                Duration::from_millis(75),
            )
            .unwrap();
            let (started_tx, started_rx) = std::sync::mpsc::sync_channel(0);
            worker
                .client()
                .start_uninterruptible_writer(started_tx)
                .unwrap();
            started_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("writer-owning sabotage did not start");
            let _ = worker.shutdown().await;
            // Reaching this edge means shutdown detached or outlived its
            // deadline. Exit success so the parent detector necessarily fails.
            std::process::exit(0);
        }

        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-lifecycle-deadline-{}",
            uuid::Uuid::new_v4()
        ));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("shutdown_deadline_aborts_instead_of_detaching_writer")
            .arg("--nocapture")
            .arg("--test-threads=1")
            .env(CHILD_MARKER, "1")
            .env(CHILD_DIRECTORY, &directory)
            .status()
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert!(
                status.signal().is_some(),
                "deadline child must die by process abort, not return or panic: {status:?}"
            );
        }
        #[cfg(not(unix))]
        assert!(!status.success(), "deadline child unexpectedly returned");
        if directory.exists() {
            std::fs::remove_dir_all(directory).unwrap();
        }
    }
}
