//! The native route's operation index (L24 A02, DUR-14, DR-20; owner
//! @hypervibe.throttle-runtime).
//!
//! One `operation_id` under one principal is one operation, and one
//! operation is dispatched to a provider at most once while its original may
//! still run or its effect is unknown. The index holds, per operation, the
//! immutable payload digest of the request that claimed it, the serve loop's
//! request id of that request, and its state:
//!
//! - **in flight**: handed to the serve loop and not yet ended. An identical
//!   repeat is refused `operation_in_custody` naming the running original; it
//!   is never attached, because the route keeps no content to re-serve a
//!   second view from (the engine's journal holds content, DUR-14), and
//!   attaching would need a model call.
//! - **settled**: the stream ended (`Completed`, `Failed` or `Interrupted`).
//!   The index holds the stream's metadata lines (`ServedModel`, every
//!   `Attempt`, the terminal) and an identical repeat is answered with them,
//!   after one `Redelivered` marker naming the original and the new
//!   delivery's request ids: zero upstream calls and no content lines.
//! - **released**: the serve loop answered without a stream (a capacity
//!   refusal or a non-2xx status before any body), so no provider generated
//!   anything. An identical repeat is dispatched again; that is not a silent
//!   resubmit, because the original is over and its outcome is known.
//! - **unknown**: the caller hung up, before or after the head, or the
//!   stream was dropped: the provider may have started. An identical repeat
//!   is refused `operation_in_custody`; a replacement is a new operation
//!   with causal linkage, the engine's to send.
//!
//! A live claim refuses every repeat as `operation_in_custody`, regardless
//! of digest. After a known terminal outcome, a different digest is refused
//! `operation_conflict`. A request refused before dispatch never claims its operation, so
//! the engine's re-render after a stale-revision refusal is not a conflict.
//!
//! The process-local mutex is a fast path only. The partial unique indexes
//! in migration 0011 are the custody authority across processes. Every read
//! checks durable live custody before using cached metadata. Eviction does
//! not delete durable evidence. A dropped stream keeps its effect unknown.
//!
//! one claim per `request_id` (the primary key); `operation_id` legitimately
//! repeats across retried requests of the same operation (AR-3 and the request
//! journal key `(operation_id, started_at)`), but at most one request per
//! operation is live at a time; a new request under an operation whose prior
//! request is terminal is accepted when its `payload_digest` equals the prior
//! one (a retry) and refused `operation_conflict` (409, Final) when the digest
//! differs; a new request while a prior one is live is refused
//! `operation_in_custody` by the index, regardless of digest.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use parking_lot::Mutex;

/// The default of the registered `inference.operations.settled_max`
/// descriptor. The index is built from the resolved setting, not this value.
pub const SETTLED_MAX: usize = 4096;

/// One operation: the principal it is scoped to and its `operation_id`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperationKey {
    /// The admitted organization; NULL is the Just me scope.
    pub organization: Option<String>,
    /// The admitted connection's principal (`local:<uid>`, or the remote
    /// listener's `<kind>:<id>@<org>`).
    pub principal: String,
    /// The request's `operation_id`.
    pub operation_id: String,
}

/// What the durable request record holds for an operation the index no
/// longer holds: the newest dispatched row's request id and payload digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableMatch {
    /// The serve loop's request id on that row.
    pub request_id: String,
    /// Its payload digest.
    pub payload_digest: String,
}

/// Why an operation in custody is not dispatched again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Custody {
    /// The original is in flight.
    Running,
    /// The original ended with its effect unknown (a hang-up, a dropped
    /// stream).
    EffectUnknown,
    /// Only the durable request record holds the original; its outcome is
    /// not re-servable from there.
    RecordOnly,
}

impl Custody {
    /// The detail a refusal carries.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Running => "is still running",
            Self::EffectUnknown => "ended with its effect unknown",
            Self::RecordOnly => {
                "is on the durable request record, whose outcome is not re-servable"
            }
        }
    }
}

/// The route's answer to a repeat of an operation it already holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The database unique index refused a concurrent live claim.
    DurableInCustody,
    /// A terminal request in the database has another payload digest.
    DurableConflict,
    /// The request authority could not confirm a read or commit.
    RecordUnavailable,
    /// Same operation, another payload digest: refused `operation_conflict`.
    Conflict {
        /// The original's request id.
        request_id: String,
    },
    /// An identical repeat whose original is in custody: refused
    /// `operation_in_custody`, no second dispatch.
    InCustody {
        /// The original's request id.
        request_id: String,
        /// Why.
        custody: Custody,
    },
    /// An identical repeat of a settled original: its recorded metadata
    /// lines, re-served.
    Reconcile {
        /// The original's request id.
        request_id: String,
        /// The original stream's `ServedModel`, `Attempt` and terminal
        /// lines, in order.
        lines: Arc<Vec<u8>>,
    },
}

#[derive(Clone, Debug)]
enum State {
    InFlight,
    Released,
    Settled(Arc<Vec<u8>>),
    Unknown,
}

#[derive(Clone, Debug)]
struct Entry {
    payload_digest: String,
    request_id: String,
    state: State,
    generation: u64,
}

#[derive(Debug, Default)]
struct Index {
    entries: HashMap<OperationKey, Entry>,
    /// Resolved entries in resolution order, by generation (a re-claimed
    /// entry's older generation is skipped).
    resolved: VecDeque<(OperationKey, u64)>,
    next_generation: u64,
}

/// The index. One per daemon, shared by the local socket and the remote
/// listener ([`super::NativeServices`]).
#[derive(Debug)]
pub struct NativeOperations {
    index: Mutex<Index>,
    settled_max: usize,
}

impl Default for NativeOperations {
    fn default() -> Self {
        Self::new(crate::config::InferenceOperationsConfig::default().settled_max)
    }
}

fn decide(
    entry: Option<&Entry>,
    payload_digest: &str,
    durable: impl FnOnce() -> Result<Option<DurableMatch>, String>,
) -> Option<Decision> {
    match durable() {
        Err(_) => return Some(Decision::RecordUnavailable),
        Ok(Some(found)) => {
            return Some(Decision::InCustody {
                request_id: found.request_id,
                custody: match entry.map(|entry| &entry.state) {
                    Some(State::InFlight) => Custody::Running,
                    Some(State::Unknown) => Custody::EffectUnknown,
                    _ => Custody::RecordOnly,
                },
            })
        }
        Ok(None) => {}
    }
    match entry {
        Some(entry) if matches!(entry.state, State::InFlight | State::Unknown) => {
            Some(Decision::InCustody {
                request_id: entry.request_id.clone(),
                custody: if matches!(entry.state, State::InFlight) {
                    Custody::Running
                } else {
                    Custody::EffectUnknown
                },
            })
        }
        Some(entry) if entry.payload_digest != payload_digest => Some(Decision::Conflict {
            request_id: entry.request_id.clone(),
        }),
        Some(entry) => match &entry.state {
            State::InFlight => Some(Decision::InCustody {
                request_id: entry.request_id.clone(),
                custody: Custody::Running,
            }),
            State::Unknown => Some(Decision::InCustody {
                request_id: entry.request_id.clone(),
                custody: Custody::EffectUnknown,
            }),
            State::Settled(lines) => Some(Decision::Reconcile {
                request_id: entry.request_id.clone(),
                lines: lines.clone(),
            }),
            State::Released => None,
        },
        None => None,
    }
}

impl NativeOperations {
    /// An index that keeps at most `settled_max` resolved operations in
    /// memory.
    pub fn new(settled_max: usize) -> Self {
        Self {
            index: Mutex::new(Index::default()),
            settled_max,
        }
    }

    /// The answer to a request of `key` with `payload_digest`, without
    /// claiming: `None` when it may be dispatched. `durable` checks live
    /// database custody before any cached metadata answer.
    pub fn peek(
        &self,
        key: &OperationKey,
        payload_digest: &str,
        durable: impl FnOnce() -> Result<Option<DurableMatch>, String>,
    ) -> Option<Decision> {
        let index = self.index.lock();
        decide(index.entries.get(key), payload_digest, durable)
    }

    /// Claim `key` for the request `request_id` with `payload_digest`, in
    /// one step with the decision: the claim when it may be dispatched, else
    /// the answer. Two identical requests racing get one claim.
    pub fn claim(
        self: &Arc<Self>,
        key: OperationKey,
        payload_digest: &str,
        request_id: &str,
        durable: impl FnOnce() -> Result<Option<DurableMatch>, String>,
    ) -> Result<OperationClaim, Decision> {
        let mut index = self.index.lock();
        if let Some(decision) = decide(index.entries.get(&key), payload_digest, durable) {
            return Err(decision);
        }
        let generation = index.next_generation;
        index.next_generation = generation.wrapping_add(1);
        index.entries.insert(
            key.clone(),
            Entry {
                payload_digest: payload_digest.to_owned(),
                request_id: request_id.to_owned(),
                state: State::InFlight,
                generation,
            },
        );
        Ok(OperationClaim {
            operations: self.clone(),
            key,
            generation,
            resolved: false,
            durable_record: None,
            #[cfg(feature = "test-support")]
            deferred_commit: None,
        })
    }

    /// How many operations are in flight.
    pub fn in_flight(&self) -> usize {
        self.index
            .lock()
            .entries
            .values()
            .filter(|entry| matches!(entry.state, State::InFlight))
            .count()
    }

    fn resolve(&self, key: &OperationKey, generation: u64, state: State) {
        let mut index = self.index.lock();
        let Some(entry) = index.entries.get_mut(key) else {
            return;
        };
        if entry.generation != generation || !matches!(entry.state, State::InFlight) {
            return;
        }
        entry.state = state;
        index.resolved.push_back((key.clone(), generation));
        while index.resolved.len() > self.settled_max {
            let Some((old, old_generation)) = index.resolved.pop_front() else {
                break;
            };
            let evict = index.entries.get(&old).is_some_and(|entry| {
                entry.generation == old_generation && !matches!(entry.state, State::InFlight)
            });
            if evict {
                index.entries.remove(&old);
            }
        }
    }
}

/// The claim one dispatched request holds on its operation. It must end in
/// [`Self::settle`] or [`Self::release`]; dropped otherwise (the caller hung
/// up, the stream was dropped), the operation's effect is unknown.
#[must_use = "a dropped claim marks its operation's effect unknown"]
#[derive(Debug)]
pub struct OperationClaim {
    operations: Arc<NativeOperations>,
    key: OperationKey,
    generation: u64,
    resolved: bool,
    durable_record: Option<DurableClaim>,
    #[cfg(feature = "test-support")]
    deferred_commit: Option<DeferredClaimCommit>,
}

struct DurableClaim {
    state: crate::state::StateStore,
    request_id: String,
}

impl std::fmt::Debug for DurableClaim {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DurableClaim")
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

// The sabotage arm carries the same write as production, but performs it
// after the serve loop returns. This type is absent from release features.
#[cfg(feature = "test-support")]
struct DeferredClaimCommit {
    state: crate::state::StateStore,
    row: hv_inference::store::request::RequestRow,
    display: crate::state::RequestLog,
}

#[cfg(feature = "test-support")]
impl std::fmt::Debug for DeferredClaimCommit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeferredClaimCommit")
            .finish_non_exhaustive()
    }
}

impl OperationClaim {
    /// Remove a provisional memory claim after the database refused its INSERT.
    /// No durable claim exists for this generation, so it has no effect to retain.
    pub(super) fn reject(mut self) {
        let mut index = self.operations.index.lock();
        if index
            .entries
            .get(&self.key)
            .is_some_and(|entry| entry.generation == self.generation)
        {
            index.entries.remove(&self.key);
        }
        self.resolved = true;
    }

    pub(super) fn with_durable_record(
        mut self,
        state: crate::state::StateStore,
        request_id: String,
    ) -> Self {
        self.durable_record = Some(DurableClaim { state, request_id });
        self
    }

    fn finish_record(&self) -> bool {
        match &self.durable_record {
            Some(record) => record
                .state
                .finish_native_record(&record.request_id)
                .is_ok(),
            None => true,
        }
    }

    #[cfg(feature = "test-support")]
    pub(super) fn defer_commit(
        mut self,
        state: crate::state::StateStore,
        row: hv_inference::store::request::RequestRow,
        display: crate::state::RequestLog,
    ) -> Self {
        self.deferred_commit = Some(DeferredClaimCommit {
            state,
            row,
            display,
        });
        self
    }

    #[cfg(feature = "test-support")]
    fn commit_after_dispatch(&mut self) {
        if let Some(commit) = self.deferred_commit.take() {
            commit
                .state
                .commit_native_record(&commit.row, commit.display)
                .expect("sabotage must perform the deferred commit");
        }
    }

    /// The stream ended: `lines` are its `ServedModel`, `Attempt` and
    /// terminal lines, which an identical repeat is answered with.
    pub fn settle(mut self, lines: Vec<u8>) {
        #[cfg(feature = "test-support")]
        self.commit_after_dispatch();
        if !self.finish_record() {
            // A failed terminal write retains unknown custody in both stores.
            return;
        }
        self.resolved = true;
        self.operations
            .resolve(&self.key, self.generation, State::Settled(Arc::new(lines)));
    }

    /// Project the handler refusal before releasing the acknowledged claim.
    pub fn release_refused(self, status: axum::http::StatusCode) {
        let projection_failed = status == axum::http::StatusCode::TOO_MANY_REQUESTS
            && self.durable_record.as_ref().is_some_and(|record| {
                record
                    .state
                    .update_native_request_projection(
                        self.key.organization.as_deref(),
                        &record.request_id,
                    )
                    .is_err()
            });
        if projection_failed {
            return;
        }
        self.release();
    }

    /// The serve loop answered without a stream (a capacity refusal, a
    /// non-2xx status): nothing was generated, and an identical repeat may
    /// be dispatched again.
    pub fn release(mut self) {
        #[cfg(feature = "test-support")]
        self.commit_after_dispatch();
        if !self.finish_record() {
            // A failed terminal write retains unknown custody in both stores.
            return;
        }
        self.resolved = true;
        self.operations
            .resolve(&self.key, self.generation, State::Released);
    }
}

impl Drop for OperationClaim {
    fn drop(&mut self) {
        if !self.resolved {
            self.operations
                .resolve(&self.key, self.generation, State::Unknown);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(operation: &str) -> OperationKey {
        OperationKey {
            organization: None,
            principal: "local:1000".to_owned(),
            operation_id: operation.to_owned(),
        }
    }

    fn none() -> Result<Option<DurableMatch>, String> {
        Ok(None)
    }

    #[test]
    fn settled_max_is_read_from_its_registered_key() {
        let scratch = tempfile::tempdir().unwrap();
        let path = scratch.path().join("config.toml");
        let base = "schema_version = 4\n[pools.claude]\nport = 8082\n\
                    [[pools.claude.accounts]]\nname = \"main\"\nprovider = \"anthropic\"\n\
                    credential_source = \"throttle_store\"\ncredential_id = \"main\"\n";
        for max in [256, 65_536] {
            let text = format!("{base}[inference.operations]\nsettled_max = {max}\n");
            let config = crate::config::load_config_text(&path, &text).unwrap();
            let services = super::super::NativeServices::new(config.inference(), None);
            assert_eq!(services.operations.settled_max, max);
            // At the lower bound, eviction proves the constructed index
            // consumes the value rather than retaining the default 4096.
            if max == 256 {
                for ordinal in 0..max {
                    services
                        .operations
                        .claim(key(&format!("op-{ordinal}")), "a", "req", none)
                        .unwrap()
                        .release();
                }
                assert!(services.operations.peek(&key("op-0"), "b", none).is_some());
                services
                    .operations
                    .claim(key("over"), "a", "req", none)
                    .unwrap()
                    .release();
                assert_eq!(services.operations.peek(&key("op-0"), "b", none), None);
            }
        }
        for bad in ["255", "65537", "-1", "1.5", "\"4096\""] {
            let text = format!("{base}[inference.operations]\nsettled_max = {bad}\n");
            assert!(
                crate::config::load_config_text(&path, &text).is_err(),
                "{bad}"
            );
        }
        let text = format!("{base}[inference.operations]\nsetteld_max = 512\n");
        assert!(crate::config::load_config_text(&path, &text).is_err());
    }

    #[test]
    fn native_inference_operations_one_claim_per_operation_and_digest_bound() {
        let operations = Arc::new(NativeOperations::default());
        let claim = operations
            .claim(key("op-1"), "sha256:a", "req-1", none)
            .unwrap();
        assert_eq!(operations.in_flight(), 1);
        // An identical repeat while in flight: in custody, no second claim.
        assert_eq!(
            operations
                .claim(key("op-1"), "sha256:a", "req-2", none)
                .unwrap_err(),
            Decision::InCustody {
                request_id: "req-1".to_owned(),
                custody: Custody::Running,
            }
        );
        // Another digest while live: custody still wins (round 4 ruling).
        assert_eq!(
            operations.peek(&key("op-1"), "sha256:b", none),
            Some(Decision::InCustody {
                request_id: "req-1".to_owned(),
                custody: Custody::Running,
            })
        );
        // Another principal's same operation id is another operation.
        let other = OperationKey {
            organization: None,
            principal: "local:1001".to_owned(),
            operation_id: "op-1".to_owned(),
        };
        assert_eq!(operations.peek(&other, "sha256:b", none), None);
        claim.settle(b"lines\n".to_vec());
        assert_eq!(operations.in_flight(), 0);
        match operations.peek(&key("op-1"), "sha256:a", none) {
            Some(Decision::Reconcile { request_id, lines }) => {
                assert_eq!(request_id, "req-1");
                assert_eq!(lines.as_slice(), b"lines\n");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn native_inference_operations_release_redispatches_and_drop_is_unknown() {
        let operations = Arc::new(NativeOperations::default());
        operations
            .claim(key("op-1"), "sha256:a", "req-1", none)
            .unwrap()
            .release();
        // Released: identical may dispatch again; another digest conflicts.
        assert_eq!(operations.peek(&key("op-1"), "sha256:a", none), None);
        assert!(matches!(
            operations.peek(&key("op-1"), "sha256:b", none),
            Some(Decision::Conflict { .. })
        ));
        let again = operations
            .claim(key("op-1"), "sha256:a", "req-2", none)
            .unwrap();
        drop(again);
        assert_eq!(
            operations.peek(&key("op-1"), "sha256:a", none),
            Some(Decision::InCustody {
                request_id: "req-2".to_owned(),
                custody: Custody::EffectUnknown,
            })
        );
    }

    #[test]
    fn native_inference_operations_eviction_falls_back_to_the_durable_record() {
        let operations = Arc::new(NativeOperations::new(0));
        let held = operations
            .claim(key("op-held"), "sha256:h", "req-h", none)
            .unwrap();
        operations
            .claim(key("op-1"), "sha256:a", "req-1", none)
            .unwrap()
            .settle(Vec::new());
        // Resolved and over the bound: gone from memory; in flight: kept.
        assert_eq!(operations.peek(&key("op-1"), "sha256:a", none), None);
        assert!(operations.peek(&key("op-held"), "sha256:h", none).is_some());
        let record = || {
            Ok(Some(DurableMatch {
                request_id: "req-1".to_owned(),
                payload_digest: "sha256:a".to_owned(),
            }))
        };
        assert_eq!(
            operations.peek(&key("op-1"), "sha256:a", record),
            Some(Decision::InCustody {
                request_id: "req-1".to_owned(),
                custody: Custody::RecordOnly,
            })
        );
        assert_eq!(
            operations.peek(&key("op-1"), "sha256:b", record),
            Some(Decision::InCustody {
                request_id: "req-1".to_owned(),
                custody: Custody::RecordOnly,
            })
        );
        drop(held);
    }
}
