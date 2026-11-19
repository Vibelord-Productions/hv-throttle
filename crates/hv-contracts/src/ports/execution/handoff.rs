//! Bounded documents for the managed executor's claim and report loop.
//!
//! Work stays the only dispatch owner. A claim delivers Work's durable intent;
//! it grants no new authority. The node verifies the complete [`AttemptSpec`]
//! and records its fence before reporting Taken or starting an effect.
//! Reports retry with identical content. Effects never re-run to repair a lost
//! acknowledgement. Reconciliation reads the same executor ledger.
//!
//! The fence is `(owner_epoch, executor_id, dispatch_generation)`. A returning
//! node cannot advance work after the owner epoch or dispatch generation moves.
//! The server checks the authoritative fence before comparing report sequences.
//! A different executor never adopts an old ledger's work. Sequence exhaustion
//! requires reconciliation; sequences and fence counters must never wrap.
//!
//! The claim route answers with [`ClaimResponse`] on success or [`ClaimRefusal`]
//! on refusal. The transport carries one or the other; this contract defines no
//! HTTP status mapping. The binding of a WorkerHost to its executor ledger is
//! fixed at enrollment and recorded by the server at redemption, with one
//! executor ledger per WorkerHost. The node never chooses that binding.
//! A request naming another executor is refused with `foreign_executor`.
//! The node's first `owner_epoch` comes from the enrollment redemption result;
//! the C4 enrollment contract carries it beside the WorkerHost id. Afterwards,
//! a `stale_fence` refusal supplies the current one.
//!
//! These documents define no transport or new protocol. Transport and
//! authentication belong to a later stream. The local hop retains the existing
//! service interface. Neither an executor id nor a principal reference grants
//! admission. Credential values belong to Throttle; these documents carry only
//! existing references. The inherited elicitation field `secret` is boolean
//! classification metadata, never a value. It is the only field-name exception.
//! Producers must keep credential values out of commands, output, and answers.
//!
//! Legacy strings and lists inside specs, controls, and statuses receive the
//! bounds below on both encoding and decoding. The payload budget counts compact
//! JSON bytes, including escaped strings, with no intermediate untyped tree.
//! Claim items share one aggregate budget. Transports must also bound raw bodies,
//! including whitespace, before decoding. Existing narrower type bounds apply.
//! Payload field names use Name, with its 64-byte bound.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::ExecutorId;
use crate::ident::{BoundError, BoundedVec, Generation, Limit, Opaque};
use crate::model::wire_enum;
use crate::ports::store::OwnerEpoch;
use crate::ports::work::{AttemptControl, AttemptId, AttemptSpec, AttemptStatus};
use crate::tools::effect::IsolationMechanism;

/// At most eight dispatch or control items per response, keeping claims small.
pub const CLAIM_ITEMS_MAX: usize = 8;
/// Maximum long-poll wait in milliseconds. Zero requests an immediate answer.
pub const WAIT_MAX_MS: u32 = 30_000;
/// Maximum compact JSON bytes for all claim items or one report observation.
pub const PAYLOAD_MAX_BYTES: usize = 256 * 1024;
/// Maximum UTF-8 bytes in each legacy payload string, including empty output.
pub const STRING_MAX_BYTES: usize = crate::ident::CONTENT_MAX_BYTES;
/// Maximum items in each legacy payload list, including footprints and references.
pub const LIST_MAX: usize = crate::ident::LIST_MAX;
/// Maximum fields in a payload object. Typed decoders still refuse unknown fields.
pub const OBJECT_FIELDS_MAX: usize = 64;
/// Maximum nested payload depth. The root has depth zero.
pub const PAYLOAD_DEPTH_MAX: usize = 32;

/// A bounded wait that never forces the server to retain an unbounded poll.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct ClaimWait(u32);

impl ClaimWait {
    /// Validate a wait in milliseconds, including zero for immediate polling.
    pub fn new(milliseconds: u32) -> Result<Self, BoundError> {
        if milliseconds > WAIT_MAX_MS {
            return Err(BoundError::OutOfRange {
                min: 0,
                max: u64::from(WAIT_MAX_MS),
                value: u64::from(milliseconds),
            });
        }
        Ok(Self(milliseconds))
    }

    /// The requested wait in milliseconds.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl<'de> Deserialize<'de> for ClaimWait {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(u32::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// The server-issued fence for one dispatch to one executor ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionFence {
    /// The existing Work store owner epoch.
    pub owner_epoch: OwnerEpoch,
    /// The ledger that alone may receive this attempt again. The binding of a
    /// WorkerHost to this ledger is fixed at enrollment, recorded by the server
    /// at redemption, and never chosen by the node; another executor is refused
    /// with `foreign_executor`.
    pub executor_id: ExecutorId,
    /// Work's monotonic dispatch generation, separate from the engine generation.
    pub dispatch_generation: Generation,
}

/// A node requests a bounded batch under its current server-issued owner epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    /// The authenticated node's bound executor ledger. The WorkerHost binding
    /// is fixed at enrollment and recorded by the server at redemption; the
    /// node never chooses it, and another executor is refused `foreign_executor`.
    pub executor_id: ExecutorId,
    /// The current owner fence, issued by the server, never chosen by the node.
    pub owner_epoch: OwnerEpoch,
    /// The previous cursor; absence starts reconciliation. Explicit null refuses.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub cursor: Option<Opaque>,
    /// Maximum dispatches requested. Control items also share the response cap.
    pub max_attempts: Limit<CLAIM_ITEMS_MAX>,
    /// Maximum time the server may wait before answering.
    pub wait_ms: ClaimWait,
}

/// A claim batch. Empty items are a successful idle poll.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimResponse {
    /// Dispatch, control, and reconciliation share one byte and item budget.
    #[serde(with = "bounded")]
    pub items: BoundedVec<ClaimItem, CLAIM_ITEMS_MAX>,
    /// The server's bounded continuation cursor. It carries no credential.
    pub next_cursor: Opaque,
}

/// One durable instruction from Work. Controls act only on held attempts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum ClaimItem {
    /// Deliver the complete spec, including its canonical operation identity.
    /// A `Dispatch` is delivered again, for the same executor and dispatch
    /// generation under the current owner epoch, until its custody or its
    /// refusal is reported, or until a person cancels the attempt.
    ///
    /// One case delivers it after custody. A verification attempt whose
    /// `Taken` Work has recorded, whose status is not settled and for which
    /// no cancel is asked, is delivered once more in a pass that a claim
    /// without a cursor opens, so that a later start of its executor can
    /// finish it. Work does this a bounded number of times for one attempt.
    /// The item is the same attempt, fence and spec (the fence under the
    /// current owner epoch), and the executor answers as for any repeated
    /// `Dispatch` of an attempt its ledger holds.
    ///
    /// One case stops the delivery before custody. A verification attempt
    /// whose executor answers `NotHeld` to its `Dispatch` has declined it:
    /// Work does not deliver it again by itself, and delivers the same
    /// `Dispatch` again only when the attempt is offered to that executor
    /// again. Every other attempt answered `NotHeld` before custody keeps
    /// being delivered.
    ///
    /// A cancelled `Dispatch` is not delivered again; Work asks for it with
    /// `Reconcile`. A `Taken` for it is still accepted, and the cancel then
    /// follows as a `Control`. `NotHeld` for it is final: the ledger holds no
    /// record of it.
    Dispatch {
        /// Work's attempt identity, bounded as an Id on this boundary.
        #[serde(with = "attempt_id")]
        attempt_id: AttemptId,
        /// Persist this fence before Taken. Refuse a foreign executor id.
        fence: ExecutionFence,
        /// The complete contract. `spec.operation_id` is the operation identity;
        /// no second operation field can disagree with it.
        #[serde(with = "bounded")]
        spec: AttemptSpec,
    },
    /// Deliver an existing cancel or elicitation answer to a held attempt.
    Control {
        /// The held attempt.
        #[serde(with = "attempt_id")]
        attempt_id: AttemptId,
        /// The dispatch fence, which must still match the ledger.
        fence: ExecutionFence,
        /// The existing control vocabulary, including Cancel.
        #[serde(with = "bounded")]
        control: AttemptControl,
    },
    /// Ask the ledger for Status or NotHeld, without repeating an effect.
    /// A ledger that holds the attempt and has no acknowledged `Taken` answers
    /// with `Taken` first, from its own record. A status is never the first
    /// report of a held attempt, and `NotHeld` is never the answer for one.
    /// Work sends a `Reconcile` for an attempt whose `Taken` it has recorded,
    /// and for one whose `Dispatch` it delivered and a person then cancelled.
    /// A verification attempt of the first kind may also get its `Dispatch`
    /// once more in the same pass (see `Dispatch`); every `Reconcile` item of
    /// the pass still comes first.
    /// Any other attempt handed over and not taken gets its `Dispatch` again,
    /// for the same executor and dispatch generation, under the current owner
    /// epoch.
    /// While a reconcile pass is open, Work places every `Reconcile` item
    /// before any other item and returns no response without one until none
    /// is owed; the first response without a `Reconcile` item ends the pass.
    Reconcile {
        /// The attempt to reconcile.
        #[serde(with = "attempt_id")]
        attempt_id: AttemptId,
        /// The fence Work expects the ledger to hold.
        fence: ExecutionFence,
    },
}

/// A sequenced observation for one attempt.
///
/// The sequence increases per attempt and never resets on reconnect. For the
/// same admitted fence, identical `(attempt_id, seq)` content is idempotent.
/// Different content at the same sequence is a typed sequence conflict.
/// A lower sequence is stale and cannot replace the highest accepted report.
/// The server checks the authoritative fence first, even for duplicates.
/// Reports retry unchanged until acknowledged; they never trigger an effect.
/// A report whose fence names an older owner epoch is retried until a
/// reconcile pass under the current epoch has ended without a `Reconcile` for
/// its attempt. The node then drops the pending report. Its ledger keeps the
/// record, and a later `Reconcile` or a repeated `Dispatch` is answered from
/// it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// The attempt whose ledger produced the observation.
    #[serde(with = "attempt_id")]
    pub attempt_id: AttemptId,
    /// The exact fence durably recorded before Taken. In a refusal, the fence
    /// of the delivered item.
    pub fence: ExecutionFence,
    /// A monotonic sequence in 0..=u64::MAX. No arithmetic wraps this value.
    pub seq: u64,
    /// The existing execution facts, encoded without reducing the status.
    #[serde(with = "bounded")]
    pub observation: ReportObservation,
}

/// Wire observations corresponding to Taken, Observation, and control results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum ReportObservation {
    /// The node durably recorded the attempt before running anything.
    Taken {
        /// The isolation actually provided, using the existing vocabulary.
        isolation: IsolationMechanism,
    },
    /// The ledger holds this attempt with the existing status vocabulary.
    /// One exception: a `Failed` status sent as the attempt's first report, in
    /// place of `Taken`, is the executor's refusal of the hand-over. Nothing
    /// ran and the ledger holds no record. A node that recorded the attempt
    /// reports `Taken` first and reports nothing later until `Taken` is
    /// acknowledged, so the receiver reads a `Failed` with no accepted `Taken`
    /// as this refusal. Unlike `NotHeld`, it settles the attempt. A repeated
    /// delivery of the same item repeats the same report.
    /// A first `Failed` report with the code `attempt_conflict` is a different
    /// refusal: the executor's ledger already holds this attempt id with
    /// another spec. The delivered spec did not run here, and the ledger keeps
    /// its record of the other. It settles the attempt, like the refusal
    /// above.
    Status {
        /// Unsettled work after restart reports Unknown, never a guessed result.
        #[serde(with = "bounded")]
        status: AttemptStatus,
    },
    /// The ledger has no record. This is never a completion or permission to run.
    NotHeld {},
    /// The control result does not prove that the effect stopped.
    ControlResult {
        /// A closed result corresponding to success or an ExecutionError.
        result: ControlResult,
    },
}

wire_enum! {
    /// The result of delivering an existing AttemptControl.
    pub enum ControlResult {
        /// The executor accepted the control. Observe status to prove stopping.
        Accepted = "accepted",
        /// The executor refused the control.
        Refused = "refused",
        /// The executor could not be reached.
        Unavailable = "unavailable",
    }
}

wire_enum! {
    /// Stable claim refusal codes returned before a claim batch is delivered.
    pub enum ClaimRefusalCode {
        /// The request's owner epoch or dispatch generation is no longer current,
        /// for example after a takeover.
        StaleFence = "stale_fence",
        /// The request names an executor other than the one bound to its
        /// authenticated WorkerHost.
        ForeignExecutor = "foreign_executor",
    }
}

/// A refusal from the claim route. A `stale_fence` refusal includes the current
/// owner epoch. The node re-syncs to that epoch, reconciles with an absent-cursor
/// claim, and continues; it never re-runs an effect. A `foreign_executor`
/// refusal never includes `current_owner_epoch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ClaimRefusalWire")]
pub struct ClaimRefusal {
    /// The closed reason for refusing this claim.
    pub code: ClaimRefusalCode,
    /// The current epoch supplied for a stale fence, and absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_owner_epoch: Option<OwnerEpoch>,
}

impl ClaimRefusal {
    /// Construct a claim refusal with the code-specific epoch rule applied.
    pub fn new(
        code: ClaimRefusalCode,
        current_owner_epoch: Option<OwnerEpoch>,
    ) -> Result<Self, ClaimRefusalError> {
        let refusal = Self {
            code,
            current_owner_epoch,
        };
        refusal.check()?;
        Ok(refusal)
    }

    /// Check the code-specific current epoch rule.
    pub fn check(&self) -> Result<(), ClaimRefusalError> {
        match (self.code, self.current_owner_epoch) {
            (ClaimRefusalCode::StaleFence, None) => {
                Err(ClaimRefusalError::StaleFenceNeedsCurrentOwnerEpoch)
            }
            (ClaimRefusalCode::ForeignExecutor, Some(_)) => {
                Err(ClaimRefusalError::ForeignExecutorForbidsCurrentOwnerEpoch)
            }
            _ => Ok(()),
        }
    }
}

/// Invalid combinations of a claim refusal code and current owner epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ClaimRefusalError {
    /// A stale fence must tell the node which epoch is current.
    #[error("stale_fence refusal requires current_owner_epoch")]
    StaleFenceNeedsCurrentOwnerEpoch,
    /// A foreign executor refusal cannot disclose an epoch.
    #[error("foreign_executor refusal forbids current_owner_epoch")]
    ForeignExecutorForbidsCurrentOwnerEpoch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRefusalWire {
    code: ClaimRefusalCode,
    #[serde(default, deserialize_with = "crate::ident::present")]
    current_owner_epoch: Option<OwnerEpoch>,
}

impl TryFrom<ClaimRefusalWire> for ClaimRefusal {
    type Error = ClaimRefusalError;

    fn try_from(wire: ClaimRefusalWire) -> Result<Self, Self::Error> {
        Self::new(wire.code, wire.current_owner_epoch)
    }
}

wire_enum! {
    /// Stable report refusal codes. A stale sequence receives the highest ack.
    pub enum ReportRefusal {
        /// The owner epoch, executor ledger, or dispatch generation differs.
        StaleFence = "stale_fence",
        /// Work has no dispatch for this attempt and bound executor.
        UnknownAttempt = "unknown_attempt",
        /// The same sequence already has different content.
        SequenceConflict = "sequence_conflict",
    }
}

/// The highest accepted sequence for this attempt under the echoed fence.
///
/// A stale sequence receives the current highest sequence without changing it.
/// A refusal never accepts the incoming report. If Work has no accepted report
/// under this fence, `highest_seq` is absent, not zero. Null is refused.
///
/// An acknowledgement without a refusal accepts the report it answers only
/// when `highest_seq` equals that report's sequence. A node sends an attempt's
/// reports in order, each after the one before is acknowledged, so a higher
/// `highest_seq` names reports its record never assigned: the node numbers its
/// pending reports above it and sends them again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReportAck {
    /// The attempt acknowledged or refused.
    #[serde(with = "attempt_id")]
    pub attempt_id: AttemptId,
    /// The incoming fence. A refused stale fence cannot acknowledge a new fence.
    pub fence: ExecutionFence,
    /// The highest accepted sequence under this exact fence, when one exists.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub highest_seq: Option<u64>,
    /// Absent on success, including a duplicate or stale sequence acknowledgement.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub refusal: Option<ReportRefusal>,
}

// Keep optional wire spelling strict while requiring a sequence on success.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportAckWire {
    #[serde(with = "attempt_id")]
    attempt_id: AttemptId,
    fence: ExecutionFence,
    #[serde(default, deserialize_with = "crate::ident::present")]
    highest_seq: Option<u64>,
    #[serde(default, deserialize_with = "crate::ident::present")]
    refusal: Option<ReportRefusal>,
}

impl<'de> Deserialize<'de> for ReportAck {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = ReportAckWire::deserialize(deserializer)?;
        if wire.highest_seq.is_none() && wire.refusal.is_none() {
            return Err(serde::de::Error::custom(
                "a successful report acknowledgement requires highest_seq",
            ));
        }
        Ok(Self {
            attempt_id: wire.attempt_id,
            fence: wire.fence,
            highest_seq: wire.highest_seq,
            refusal: wire.refusal,
        })
    }
}

/// The last accepted report. Persistence belongs to Work, not this pure module.
pub type ReportRecord = Report;

/// A pure comparison result. Only Advance may replace the stored report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportClass {
    /// No previous report, or a strictly higher sequence under the same fence.
    Advance,
    /// Identical content at the highest accepted sequence.
    Duplicate,
    /// A lower sequence. Return the current acknowledgement without changing it.
    Stale,
    /// A typed refusal, with no change to the stored report.
    Refused(ReportRefusal),
}

/// Classify an incoming report against the last accepted report.
///
/// The caller must first authenticate the executor and check Work's current
/// dispatch fence, including when `last` is None. This comparison cannot detect
/// a takeover without that authoritative record. Updates require one transaction.
/// For older sequences, Stale wins even if old content differs; only the highest
/// report is retained here. Equal sequences compare the whole report.
pub fn classify(last: Option<&ReportRecord>, incoming: &Report) -> ReportClass {
    let Some(last) = last else {
        return ReportClass::Advance;
    };
    if last.attempt_id != incoming.attempt_id {
        return ReportClass::Refused(ReportRefusal::UnknownAttempt);
    }
    if last.fence != incoming.fence {
        return ReportClass::Refused(ReportRefusal::StaleFence);
    }
    match incoming.seq.cmp(&last.seq) {
        std::cmp::Ordering::Greater => ReportClass::Advance,
        std::cmp::Ordering::Less => ReportClass::Stale,
        std::cmp::Ordering::Equal if incoming == last => ReportClass::Duplicate,
        std::cmp::Ordering::Equal => ReportClass::Refused(ReportRefusal::SequenceConflict),
    }
}

// Preserve the shared AttemptId type while bounding its legacy String here.
mod attempt_id {
    use super::*;
    use crate::ident::Id;

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<AttemptId, D::Error> {
        Id::deserialize(deserializer).map(|id| AttemptId(id.into_string()))
    }

    pub fn serialize<S: Serializer>(id: &AttemptId, serializer: S) -> Result<S::Ok, S::Error> {
        Id::new(&id.0)
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

// Capture bounded JSON bytes directly while visiting the input. Then decode the
// original type, so its closed vocabulary and unknown-field checks still apply.
// This is an in-memory codec; it performs no filesystem or network IO.
mod bounded {
    use std::fmt;
    use std::io::Write;

    use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};

    use super::*;
    use crate::ident::Name;

    #[derive(Default)]
    struct Buffer(Vec<u8>);

    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > PAYLOAD_MAX_BYTES.saturating_sub(self.0.len()) {
                return Err(std::io::Error::other("handoff payload exceeds byte bound"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buffer {
        fn put<E: de::Error>(&mut self, bytes: &[u8]) -> Result<(), E> {
            self.write_all(bytes).map_err(E::custom)
        }

        fn scalar<E: de::Error, T: Serialize>(&mut self, value: &T) -> Result<(), E> {
            serde_json::to_writer(self, value).map_err(E::custom)
        }
    }

    struct Capture<'a> {
        buffer: &'a mut Buffer,
        depth: usize,
    }

    impl<'de> DeserializeSeed<'de> for Capture<'_> {
        type Value = ();

        fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
            if self.depth > PAYLOAD_DEPTH_MAX {
                return Err(de::Error::custom("handoff payload exceeds depth bound"));
            }
            deserializer.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Capture<'_> {
        type Value = ();

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a bounded execution payload")
        }

        fn visit_bool<E: de::Error>(self, value: bool) -> Result<(), E> {
            self.buffer.scalar(&value)
        }
        fn visit_i64<E: de::Error>(self, value: i64) -> Result<(), E> {
            self.buffer.scalar(&value)
        }
        fn visit_u64<E: de::Error>(self, value: u64) -> Result<(), E> {
            self.buffer.scalar(&value)
        }
        fn visit_f64<E: de::Error>(self, value: f64) -> Result<(), E> {
            self.buffer.scalar(&value)
        }
        fn visit_unit<E: de::Error>(self) -> Result<(), E> {
            self.buffer.put(b"null")
        }
        fn visit_none<E: de::Error>(self) -> Result<(), E> {
            self.buffer.put(b"null")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<(), E> {
            if value.len() > STRING_MAX_BYTES {
                return Err(E::custom("handoff string exceeds byte bound"));
            }
            self.buffer.scalar(&value)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            self.buffer.put(b"[")?;
            let mut count = 0;
            loop {
                // Reserve the comma only when a real item follows it.
                let before = self.buffer.0.len();
                if count > 0 {
                    self.buffer.put(b",")?;
                }
                if seq
                    .next_element_seed(Capture {
                        buffer: self.buffer,
                        depth: self.depth + 1,
                    })?
                    .is_none()
                {
                    self.buffer.0.truncate(before);
                    break;
                }
                count += 1;
                if count > LIST_MAX {
                    return Err(de::Error::custom("handoff list exceeds item bound"));
                }
            }
            self.buffer.put(b"]")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            self.buffer.put(b"{")?;
            let mut names = Vec::new();
            while let Some(name) = map.next_key::<Name>()? {
                if names.len() == OBJECT_FIELDS_MAX {
                    return Err(de::Error::custom("handoff object exceeds field bound"));
                }
                if names.contains(&name) {
                    return Err(de::Error::custom("duplicate handoff field"));
                }
                if !names.is_empty() {
                    self.buffer.put(b",")?;
                }
                self.buffer.scalar(&name)?;
                self.buffer.put(b":")?;
                names.push(name);
                map.next_value_seed(Capture {
                    buffer: self.buffer,
                    depth: self.depth + 1,
                })?;
            }
            self.buffer.put(b"}")
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>, T: DeserializeOwned>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        let mut buffer = Buffer::default();
        Capture {
            buffer: &mut buffer,
            depth: 0,
        }
        .deserialize(deserializer)?;
        serde_json::from_slice(&buffer.0).map_err(de::Error::custom)
    }

    pub fn serialize<S: Serializer, T: Serialize>(
        value: &T,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut encoded = Buffer::default();
        serde_json::to_writer(&mut encoded, value).map_err(serde::ser::Error::custom)?;
        let mut checked = Buffer::default();
        Capture {
            buffer: &mut checked,
            depth: 0,
        }
        .deserialize(&mut serde_json::Deserializer::from_slice(&encoded.0))
        .map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}
