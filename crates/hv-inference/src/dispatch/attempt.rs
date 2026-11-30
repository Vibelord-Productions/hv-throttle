//! The pure attempt machine for one upstream dispatch.
//!
//! The driver owns I/O, leases, clocks, and money. This module only turns an
//! observed [`AttemptEvent`] into actions. INV-07 forbids replay and rotation
//! after [`AttemptState::Committed`]. INV-02 keeps [`UsageFacts::Unknown`]
//! unknown in the one [`AttemptAction::Settle`] emitted for each terminal path.
//! L27 groups money transitions in the driver; this machine emits no money
//! effect and never emits two settlements.

use crate::admission::owner::core::{Lease, LeaseOutcome, Refusal, RefusalReason, Tick};

use super::tap::{StreamFacts, TerminalEvent, UsageFacts};
use super::wire::{RequestRepair, ResponseFacts, Verdict};

/// Attempt phases; commitment permits only settlement, and Done accepts no events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptState {
    /// Admission granted a complete lease.
    Admitted,
    /// The driver is sending the upstream request.
    Sending,
    /// The driver awaits upstream headers before content commitment.
    AwaitingHeaders,
    /// Content crossed the replay boundary.
    Committed,
    /// Exactly one settlement was emitted.
    Done,
}

impl AttemptState {
    /// Every attempt phase, in declaration order.
    pub const ALL: [Self; 5] = [
        Self::Admitted,
        Self::Sending,
        Self::AwaitingHeaders,
        Self::Committed,
        Self::Done,
    ];
}

/// Observed attempt events only; none carries request, response, or credential bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum AttemptEvent {
    /// Admission supplied the lease for this attempt.
    LeaseGranted(Lease),
    /// The send failed before any upstream request bytes were sent.
    SendFailedBeforeBytes,
    /// The request was sent and now awaits response headers.
    RequestSent,
    /// Sanitized headers and the wire adapter's classification.
    Headers {
        /// Status and retry-delay facts only.
        response: ResponseFacts,
        /// The closed upstream classification.
        verdict: Verdict,
    },
    /// A transport failure, with unknown outcome until settlement resolves it.
    TransportError,
    /// The original request deadline elapsed.
    Deadline,
    /// The client disconnected or cancelled.
    ClientGone,
    /// The stream ended with observed usage and terminal facts.
    StreamEnd(StreamFacts),
    /// The upstream failed after commitment; only settlement remains legal.
    UpstreamError(StreamFacts),
}

/// The event variants used by the total state/event transition table.
///
/// Payloads are deliberately omitted. The driver still supplies the complete
/// payload through [`AttemptEvent`], while tests can enumerate every pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptEventKind {
    /// [`AttemptEvent::LeaseGranted`].
    LeaseGranted,
    /// [`AttemptEvent::SendFailedBeforeBytes`].
    SendFailedBeforeBytes,
    /// [`AttemptEvent::RequestSent`].
    RequestSent,
    /// [`AttemptEvent::Headers`].
    Headers,
    /// [`AttemptEvent::TransportError`].
    TransportError,
    /// [`AttemptEvent::Deadline`].
    Deadline,
    /// [`AttemptEvent::ClientGone`].
    ClientGone,
    /// [`AttemptEvent::StreamEnd`].
    StreamEnd,
    /// [`AttemptEvent::UpstreamError`].
    UpstreamError,
}

impl AttemptEventKind {
    /// Every event variant, in declaration order.
    pub const ALL: [Self; 9] = [
        Self::LeaseGranted,
        Self::SendFailedBeforeBytes,
        Self::RequestSent,
        Self::Headers,
        Self::TransportError,
        Self::Deadline,
        Self::ClientGone,
        Self::StreamEnd,
        Self::UpstreamError,
    ];
}

impl AttemptEvent {
    /// Return the payload-free event kind for table inspection.
    pub fn kind(&self) -> AttemptEventKind {
        match self {
            Self::LeaseGranted(_) => AttemptEventKind::LeaseGranted,
            Self::SendFailedBeforeBytes => AttemptEventKind::SendFailedBeforeBytes,
            Self::RequestSent => AttemptEventKind::RequestSent,
            Self::Headers { .. } => AttemptEventKind::Headers,
            Self::TransportError => AttemptEventKind::TransportError,
            Self::Deadline => AttemptEventKind::Deadline,
            Self::ClientGone => AttemptEventKind::ClientGone,
            Self::StreamEnd(_) => AttemptEventKind::StreamEnd,
            Self::UpstreamError(_) => AttemptEventKind::UpstreamError,
        }
    }
}

/// Driver instructions; replay and rotation require pre-commit budget, never a second dispatch in audit mode.
#[derive(Debug, PartialEq, Eq)]
pub enum AttemptAction {
    /// Send with this capacity lease after the separate money authority permits it.
    Send(Lease),
    /// Release the current lease and acquire again with its account excluded.
    Rotate(LeaseOutcome),
    /// Retry before content commitment, consuming the shared attempt budget.
    Replay,
    /// Apply a registered request repair and send again on the same lease.
    Repair(RequestRepair),
    /// Wait until the caller-supplied monotonic time.
    Backoff(Tick),
    /// Cross the irreversible content boundary; only Settle can follow.
    Commit,
    /// Report a typed local refusal, never a synthetic success.
    Refuse(Refusal),
    /// Emit exactly once per terminal path; unknown usage retains reserved liability.
    Settle(StreamFacts),
}

/// Why a state/event pair cannot be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptError {
    /// The event does not belong to the current state.
    UnexpectedEvent {
        /// State that rejected the event.
        state: AttemptState,
        /// Event kind that was rejected.
        event: AttemptEventKind,
    },
    /// The configured budget must allow at least one upstream attempt.
    InvalidAttemptBudget,
    /// A lease was required for a release action but no active lease exists.
    MissingLease,
    /// The driver tried to grant a lease after the shared budget was consumed.
    AttemptBudgetExhausted,
}

/// The result class for one state/event pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransitionKind {
    Lease,
    SendFailure,
    RequestSent,
    Headers,
    TransportError,
    Deadline,
    ClientGone,
    StreamEnd,
    UpstreamError,
    Invalid,
}

/// Return the total state/event table. Every pair has an explicit arm.
fn transition_kind(state: AttemptState, event: AttemptEventKind) -> TransitionKind {
    match state {
        AttemptState::Admitted => match event {
            AttemptEventKind::LeaseGranted => TransitionKind::Lease,
            AttemptEventKind::SendFailedBeforeBytes => TransitionKind::Invalid,
            AttemptEventKind::RequestSent => TransitionKind::Invalid,
            AttemptEventKind::Headers => TransitionKind::Invalid,
            AttemptEventKind::TransportError => TransitionKind::Invalid,
            AttemptEventKind::Deadline => TransitionKind::Invalid,
            AttemptEventKind::ClientGone => TransitionKind::Invalid,
            AttemptEventKind::StreamEnd => TransitionKind::Invalid,
            AttemptEventKind::UpstreamError => TransitionKind::Invalid,
        },
        AttemptState::Sending => match event {
            AttemptEventKind::LeaseGranted => TransitionKind::Invalid,
            AttemptEventKind::SendFailedBeforeBytes => TransitionKind::SendFailure,
            AttemptEventKind::RequestSent => TransitionKind::RequestSent,
            AttemptEventKind::Headers => TransitionKind::Invalid,
            AttemptEventKind::TransportError => TransitionKind::Invalid,
            AttemptEventKind::Deadline => TransitionKind::Deadline,
            AttemptEventKind::ClientGone => TransitionKind::ClientGone,
            AttemptEventKind::StreamEnd => TransitionKind::Invalid,
            AttemptEventKind::UpstreamError => TransitionKind::Invalid,
        },
        AttemptState::AwaitingHeaders => match event {
            AttemptEventKind::LeaseGranted => TransitionKind::Invalid,
            AttemptEventKind::SendFailedBeforeBytes => TransitionKind::Invalid,
            AttemptEventKind::RequestSent => TransitionKind::Invalid,
            AttemptEventKind::Headers => TransitionKind::Headers,
            AttemptEventKind::TransportError => TransitionKind::TransportError,
            AttemptEventKind::Deadline => TransitionKind::Deadline,
            AttemptEventKind::ClientGone => TransitionKind::ClientGone,
            AttemptEventKind::StreamEnd => TransitionKind::Invalid,
            AttemptEventKind::UpstreamError => TransitionKind::Invalid,
        },
        AttemptState::Committed => match event {
            AttemptEventKind::LeaseGranted => TransitionKind::Invalid,
            AttemptEventKind::SendFailedBeforeBytes => TransitionKind::Invalid,
            AttemptEventKind::RequestSent => TransitionKind::Invalid,
            AttemptEventKind::Headers => TransitionKind::Invalid,
            AttemptEventKind::TransportError => TransitionKind::Invalid,
            AttemptEventKind::Deadline => TransitionKind::Invalid,
            AttemptEventKind::ClientGone => TransitionKind::ClientGone,
            AttemptEventKind::StreamEnd => TransitionKind::StreamEnd,
            AttemptEventKind::UpstreamError => TransitionKind::UpstreamError,
        },
        AttemptState::Done => match event {
            AttemptEventKind::LeaseGranted => TransitionKind::Invalid,
            AttemptEventKind::SendFailedBeforeBytes => TransitionKind::Invalid,
            AttemptEventKind::RequestSent => TransitionKind::Invalid,
            AttemptEventKind::Headers => TransitionKind::Invalid,
            AttemptEventKind::TransportError => TransitionKind::Invalid,
            AttemptEventKind::Deadline => TransitionKind::Invalid,
            AttemptEventKind::ClientGone => TransitionKind::Invalid,
            AttemptEventKind::StreamEnd => TransitionKind::Invalid,
            AttemptEventKind::UpstreamError => TransitionKind::Invalid,
        },
    }
}

/// One attempt decision machine. It stores no I/O handle and reads no clock.
#[derive(Debug)]
pub struct AttemptMachine {
    state: AttemptState,
    max_upstream_attempts: u32,
    upstream_attempts: u32,
    active_lease: bool,
    long_context_repaired: bool,
    fast_mode_repaired: bool,
}

impl AttemptMachine {
    /// Create an admitted machine with the shared upstream attempt budget.
    pub fn new(max_upstream_attempts: u32) -> Result<Self, AttemptError> {
        if max_upstream_attempts == 0 {
            return Err(AttemptError::InvalidAttemptBudget);
        }
        Ok(Self {
            state: AttemptState::Admitted,
            max_upstream_attempts,
            upstream_attempts: 0,
            active_lease: false,
            long_context_repaired: false,
            fast_mode_repaired: false,
        })
    }

    /// Return the current phase.
    pub fn state(&self) -> AttemptState {
        self.state
    }

    /// Return the number of upstream sends already authorized.
    pub fn upstream_attempts(&self) -> u32 {
        self.upstream_attempts
    }

    /// Return the configured shared budget.
    pub fn max_upstream_attempts(&self) -> u32 {
        self.max_upstream_attempts
    }

    /// Apply one observed event and return driver actions.
    pub fn step(&mut self, event: AttemptEvent) -> Result<Vec<AttemptAction>, AttemptError> {
        let kind = event.kind();
        if transition_kind(self.state, kind) == TransitionKind::Invalid {
            return Err(AttemptError::UnexpectedEvent {
                state: self.state,
                event: kind,
            });
        }

        match self.state {
            AttemptState::Admitted => match event {
                AttemptEvent::LeaseGranted(lease) => {
                    if self.upstream_attempts >= self.max_upstream_attempts {
                        return Err(AttemptError::AttemptBudgetExhausted);
                    }
                    self.upstream_attempts += 1;
                    self.active_lease = true;
                    self.state = AttemptState::Sending;
                    Ok(vec![AttemptAction::Send(lease)])
                }
                _ => Err(AttemptError::UnexpectedEvent {
                    state: AttemptState::Admitted,
                    event: kind,
                }),
            },
            AttemptState::Sending => match event {
                AttemptEvent::SendFailedBeforeBytes => self.retry_or_settle(),
                AttemptEvent::RequestSent => {
                    self.state = AttemptState::AwaitingHeaders;
                    Ok(Vec::new())
                }
                AttemptEvent::Deadline => self.refuse_and_settle(RefusalReason::Deadline),
                AttemptEvent::ClientGone => self.refuse_and_settle(RefusalReason::Cancelled),
                _ => Err(AttemptError::UnexpectedEvent {
                    state: AttemptState::Sending,
                    event: kind,
                }),
            },
            AttemptState::AwaitingHeaders => match event {
                AttemptEvent::Headers { verdict, .. } => self.headers(verdict),
                AttemptEvent::TransportError => self.retry_or_settle(),
                AttemptEvent::Deadline => self.refuse_and_settle(RefusalReason::Deadline),
                AttemptEvent::ClientGone => self.refuse_and_settle(RefusalReason::Cancelled),
                _ => Err(AttemptError::UnexpectedEvent {
                    state: AttemptState::AwaitingHeaders,
                    event: kind,
                }),
            },
            AttemptState::Committed => match event {
                AttemptEvent::ClientGone => {
                    self.settle(unknown_facts(true, TerminalEvent::ClientGone))
                }
                AttemptEvent::StreamEnd(facts) | AttemptEvent::UpstreamError(facts) => {
                    self.settle(facts)
                }
                _ => Err(AttemptError::UnexpectedEvent {
                    state: AttemptState::Committed,
                    event: kind,
                }),
            },
            AttemptState::Done => Err(AttemptError::UnexpectedEvent {
                state: AttemptState::Done,
                event: kind,
            }),
        }
    }

    fn headers(&mut self, verdict: Verdict) -> Result<Vec<AttemptAction>, AttemptError> {
        match verdict {
            Verdict::Accepted => {
                self.state = AttemptState::Committed;
                Ok(vec![AttemptAction::Commit])
            }
            Verdict::RateLimited
            | Verdict::Overloaded
            | Verdict::AuthenticationRejected
            | Verdict::ModelUnavailable
            | Verdict::BalanceExhausted => self.rotate_or_settle(),
            // The driver owns the replay-safe and no-unheld-spend conditions
            // for this rotation (HV-TRR-45). The machine lacks those facts, so
            // this arm does not mean an unconditional rotation.
            Verdict::RetryableFailure => self.rotate_or_settle(),
            Verdict::RequestRejected | Verdict::TerminalFailure => {
                self.settle(unknown_facts(false, TerminalEvent::UpstreamError))
            }
            Verdict::LongContextRejected => {
                if !self.long_context_repaired
                    && self.upstream_attempts < self.max_upstream_attempts
                {
                    self.long_context_repaired = true;
                    self.upstream_attempts += 1;
                    self.state = AttemptState::Sending;
                    Ok(vec![AttemptAction::Repair(RequestRepair::LongContext)])
                } else {
                    self.settle(unknown_facts(false, TerminalEvent::UpstreamError))
                }
            }
            Verdict::SpeedRejected => {
                if !self.fast_mode_repaired && self.upstream_attempts < self.max_upstream_attempts {
                    self.fast_mode_repaired = true;
                    self.upstream_attempts += 1;
                    self.state = AttemptState::Sending;
                    Ok(vec![AttemptAction::Repair(RequestRepair::FastMode)])
                } else {
                    self.settle(unknown_facts(false, TerminalEvent::UpstreamError))
                }
            }
        }
    }

    fn retry_or_settle(&mut self) -> Result<Vec<AttemptAction>, AttemptError> {
        if self.upstream_attempts < self.max_upstream_attempts {
            self.upstream_attempts += 1;
            self.state = AttemptState::Sending;
            Ok(vec![AttemptAction::Replay])
        } else {
            self.settle(unknown_facts(false, TerminalEvent::UnexpectedEnd))
        }
    }

    fn rotate_or_settle(&mut self) -> Result<Vec<AttemptAction>, AttemptError> {
        if !self.active_lease {
            return Err(AttemptError::MissingLease);
        }
        if self.upstream_attempts < self.max_upstream_attempts {
            self.active_lease = false;
            self.state = AttemptState::Admitted;
            Ok(vec![AttemptAction::Rotate(LeaseOutcome::Failed)])
        } else {
            self.settle(unknown_facts(false, TerminalEvent::UpstreamError))
        }
    }

    fn refuse_and_settle(
        &mut self,
        reason: RefusalReason,
    ) -> Result<Vec<AttemptAction>, AttemptError> {
        let terminal = match &reason {
            RefusalReason::Deadline => TerminalEvent::Deadline,
            RefusalReason::Cancelled => TerminalEvent::ClientGone,
            RefusalReason::Capacity { .. } | RefusalReason::NoEligibleAccount => {
                TerminalEvent::UnexpectedEnd
            }
        };
        let refusal = Refusal {
            reason,
            waits: Default::default(),
        };
        self.active_lease = false;
        self.state = AttemptState::Done;
        Ok(vec![
            AttemptAction::Refuse(refusal),
            AttemptAction::Settle(unknown_facts(false, terminal)),
        ])
    }

    fn settle(&mut self, facts: StreamFacts) -> Result<Vec<AttemptAction>, AttemptError> {
        self.active_lease = false;
        self.state = AttemptState::Done;
        Ok(vec![AttemptAction::Settle(facts)])
    }
}

fn unknown_facts(committed: bool, terminal: TerminalEvent) -> StreamFacts {
    // No provider line reached the scanner: no first or end marker, no cache
    // class, and zero marked or parsed lines (HV-TRR-51's zero state), so the
    // struct's own default fills those fields.
    StreamFacts {
        forwarded_bytes: 0,
        committed,
        usage: UsageFacts::Unknown,
        terminal: Some(terminal),
        ..StreamFacts::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::owner::core::{LeaseId, ModelFamily};
    use crate::admission::trace::WaitTrace;
    use crate::dispatch::wire::RequestRepair;
    use hv_contracts::account_identity::AccountRef;
    use hv_contracts::ident::Name;

    fn lease(id: u64) -> Lease {
        Lease {
            id: LeaseId(id),
            account: AccountRef::new("account").unwrap(),
            family: ModelFamily(Name::new("model").unwrap()),
            paid: false,
            waits: WaitTrace::default(),
        }
    }

    fn stream(usage: UsageFacts, terminal: TerminalEvent) -> StreamFacts {
        StreamFacts {
            forwarded_bytes: 3,
            committed: true,
            usage,
            terminal: Some(terminal),
            ..StreamFacts::default()
        }
    }

    fn headers(verdict: Verdict) -> AttemptEvent {
        AttemptEvent::Headers {
            response: ResponseFacts {
                status: 200,
                retry_after_ms: None,
            },
            verdict,
        }
    }

    fn sending_machine(max_upstream_attempts: u32) -> AttemptMachine {
        let mut machine = AttemptMachine::new(max_upstream_attempts).unwrap();
        machine.step(AttemptEvent::LeaseGranted(lease(1))).unwrap();
        machine.step(AttemptEvent::RequestSent).unwrap();
        machine
    }

    #[test]
    fn a_long_context_rejection_under_budget_repairs_once_and_sends_again() {
        let mut machine = sending_machine(2);
        let actions = machine.step(headers(Verdict::LongContextRejected)).unwrap();
        assert_eq!(
            actions,
            vec![AttemptAction::Repair(RequestRepair::LongContext)]
        );
        assert_eq!(machine.state(), AttemptState::Sending);
        assert_eq!(machine.upstream_attempts(), 2);
    }

    #[test]
    fn a_second_long_context_rejection_settles() {
        let mut machine = sending_machine(3);
        assert_eq!(
            machine.step(headers(Verdict::LongContextRejected)).unwrap(),
            vec![AttemptAction::Repair(RequestRepair::LongContext)]
        );
        machine.step(AttemptEvent::RequestSent).unwrap();
        let actions = machine.step(headers(Verdict::LongContextRejected)).unwrap();
        assert_eq!(
            actions,
            vec![AttemptAction::Settle(unknown_facts(
                false,
                TerminalEvent::UpstreamError,
            ))]
        );
        assert_eq!(machine.state(), AttemptState::Done);
        assert_eq!(machine.upstream_attempts(), 2);
    }

    #[test]
    fn a_speed_rejection_under_budget_repairs_once_and_sends_again() {
        let mut machine = sending_machine(2);
        let actions = machine.step(headers(Verdict::SpeedRejected)).unwrap();
        assert_eq!(
            actions,
            vec![AttemptAction::Repair(RequestRepair::FastMode)]
        );
        assert_eq!(machine.state(), AttemptState::Sending);
        assert_eq!(machine.upstream_attempts(), 2);
    }

    #[test]
    fn a_second_speed_rejection_settles() {
        let mut machine = sending_machine(3);
        assert_eq!(
            machine.step(headers(Verdict::SpeedRejected)).unwrap(),
            vec![AttemptAction::Repair(RequestRepair::FastMode)]
        );
        machine.step(AttemptEvent::RequestSent).unwrap();
        let actions = machine.step(headers(Verdict::SpeedRejected)).unwrap();
        assert_eq!(
            actions,
            vec![AttemptAction::Settle(unknown_facts(
                false,
                TerminalEvent::UpstreamError,
            ))]
        );
        assert_eq!(machine.state(), AttemptState::Done);
        assert_eq!(machine.upstream_attempts(), 2);
    }

    #[test]
    fn one_of_each_kind_in_one_request_gives_two_repairs() {
        let mut machine = sending_machine(3);
        assert_eq!(
            machine.step(headers(Verdict::LongContextRejected)).unwrap(),
            vec![AttemptAction::Repair(RequestRepair::LongContext)]
        );
        machine.step(AttemptEvent::RequestSent).unwrap();
        assert_eq!(
            machine.step(headers(Verdict::SpeedRejected)).unwrap(),
            vec![AttemptAction::Repair(RequestRepair::FastMode)]
        );
        assert_eq!(machine.upstream_attempts(), 3);
    }

    #[test]
    fn a_repair_at_the_attempt_budget_settles() {
        let mut machine = sending_machine(2);
        assert_eq!(
            machine.step(headers(Verdict::LongContextRejected)).unwrap(),
            vec![AttemptAction::Repair(RequestRepair::LongContext)]
        );
        machine.step(AttemptEvent::RequestSent).unwrap();
        assert_eq!(
            machine.step(headers(Verdict::SpeedRejected)).unwrap(),
            vec![AttemptAction::Settle(unknown_facts(
                false,
                TerminalEvent::UpstreamError,
            ))]
        );
        assert_eq!(machine.state(), AttemptState::Done);
    }

    #[test]
    fn state_event_table_is_total() {
        let mut pairs = 0;
        for state in AttemptState::ALL {
            for event in AttemptEventKind::ALL {
                let _ = transition_kind(state, event);
                pairs += 1;
            }
        }
        assert_eq!(pairs, 45);
        println!("observed total state/event pairs: {pairs}");
    }

    #[test]
    fn headers_verdicts_follow_the_legacy_loops() {
        const VERDICTS: [Verdict; 11] = [
            // Legacy arm proxy.rs:15995 and proxy.rs:13420.
            Verdict::Accepted,
            // Legacy arm proxy.rs:16352-16490 and proxy.rs:13229-13387.
            Verdict::RateLimited,
            // Legacy arm proxy.rs:16492-16503 and proxy.rs:13105 (529).
            Verdict::Overloaded,
            // Legacy arm proxy.rs:16505-16739, 16742-16778, proxy.rs:13105-13228, 13548-13568.
            Verdict::AuthenticationRejected,
            // Legacy arm quota.rs:275-300 and proxy.rs:13465-13590.
            Verdict::ModelUnavailable,
            // Legacy arm proxy.rs:16779, 16955 and proxy.rs:13576-13594.
            Verdict::RequestRejected,
            Verdict::LongContextRejected,
            Verdict::SpeedRejected,
            // Legacy arm proxy.rs:16352-16490 and quota.rs:275-300.
            Verdict::BalanceExhausted,
            // Legacy arm proxy.rs:16903 and proxy.rs:13105-13387.
            Verdict::RetryableFailure,
            // Legacy arm proxy.rs:16955 and proxy.rs:13596.
            Verdict::TerminalFailure,
        ];
        assert_eq!(VERDICTS.len(), 11);

        for verdict in VERDICTS {
            let expected = match verdict {
                Verdict::Accepted => AttemptAction::Commit,
                Verdict::RateLimited
                | Verdict::Overloaded
                | Verdict::AuthenticationRejected
                | Verdict::ModelUnavailable
                | Verdict::BalanceExhausted
                | Verdict::RetryableFailure => AttemptAction::Rotate(LeaseOutcome::Failed),
                Verdict::RequestRejected | Verdict::TerminalFailure => {
                    AttemptAction::Settle(unknown_facts(false, TerminalEvent::UpstreamError))
                }
                Verdict::LongContextRejected => AttemptAction::Repair(RequestRepair::LongContext),
                Verdict::SpeedRejected => AttemptAction::Repair(RequestRepair::FastMode),
            };
            let mut machine = AttemptMachine::new(2).unwrap();
            machine.step(AttemptEvent::LeaseGranted(lease(1))).unwrap();
            machine.step(AttemptEvent::RequestSent).unwrap();
            assert_eq!(machine.step(headers(verdict)).unwrap(), vec![expected]);
        }

        for verdict in VERDICTS {
            if verdict == Verdict::Accepted {
                continue;
            }
            let mut machine = AttemptMachine::new(1).unwrap();
            machine.step(AttemptEvent::LeaseGranted(lease(1))).unwrap();
            machine.step(AttemptEvent::RequestSent).unwrap();
            assert_eq!(
                machine.step(headers(verdict)).unwrap(),
                vec![AttemptAction::Settle(unknown_facts(
                    false,
                    TerminalEvent::UpstreamError,
                ))]
            );
        }
    }

    #[test]
    fn property_random_events_never_retry_after_commit() {
        let mut checked = 0;
        // Steps taken from `Committed`: the property is vacuous unless the walk
        // reaches the committed state and keeps stepping, so count them.
        let mut committed_checked = 0;
        for seed in 0..256_u64 {
            let mut machine = AttemptMachine::new(4).unwrap();
            let _ = machine.step(AttemptEvent::LeaseGranted(lease(seed)));
            let mut state = seed;
            for _ in 0..32 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                // High bits: the low bits of an LCG cycle with period 8, which
                // would make every seed walk the same event sequence.
                let event = match (state >> 33) % 9 {
                    0 => AttemptEvent::SendFailedBeforeBytes,
                    1 => AttemptEvent::RequestSent,
                    2 => headers(Verdict::Accepted),
                    3 => headers(Verdict::RetryableFailure),
                    4 => AttemptEvent::TransportError,
                    5 => AttemptEvent::Deadline,
                    6 => AttemptEvent::ClientGone,
                    7 => AttemptEvent::StreamEnd(stream(
                        UsageFacts::Unknown,
                        TerminalEvent::Complete,
                    )),
                    _ => AttemptEvent::LeaseGranted(lease(seed)),
                };
                let was_committed = machine.state() == AttemptState::Committed;
                if let Ok(actions) = machine.step(event) {
                    if was_committed {
                        committed_checked += 1;
                        assert!(
                            actions.iter().all(|action| {
                                !matches!(action, AttemptAction::Replay | AttemptAction::Rotate(_))
                            }),
                            "INV-07: a committed attempt must never replay or rotate: {actions:?}"
                        );
                    }
                }
                checked += 1;
                if machine.state() == AttemptState::Done {
                    break;
                }
            }
        }
        assert!(checked > 0);
        assert!(
            committed_checked > 0,
            "the random walk must step from Committed at least once"
        );
        println!("committed_checked: {committed_checked}");
        println!("observed random event steps: {checked}, from Committed: {committed_checked}");
    }

    #[test]
    fn committed_client_gone_settles_once_without_replay() {
        let mut machine = AttemptMachine::new(4).unwrap();
        machine.step(AttemptEvent::LeaseGranted(lease(1))).unwrap();
        machine.step(AttemptEvent::RequestSent).unwrap();
        machine.step(headers(Verdict::Accepted)).unwrap();
        assert_eq!(machine.state(), AttemptState::Committed);
        let actions = machine.step(AttemptEvent::ClientGone).unwrap();
        assert!(
            actions
                .iter()
                .all(|action| !matches!(action, AttemptAction::Replay | AttemptAction::Rotate(_))),
            "INV-07: a committed attempt must never replay or rotate on ClientGone: {actions:?}"
        );
        assert_eq!(
            actions
                .iter()
                .filter(|action| matches!(action, AttemptAction::Settle(_)))
                .count(),
            1
        );
        assert_eq!(machine.state(), AttemptState::Done);
    }

    #[test]
    fn budget_limits_attempts_and_settles_once() {
        let mut machine = AttemptMachine::new(2).unwrap();
        assert!(matches!(
            machine.step(AttemptEvent::LeaseGranted(lease(1))).unwrap()[0],
            AttemptAction::Send(_)
        ));
        assert_eq!(
            machine.step(AttemptEvent::SendFailedBeforeBytes).unwrap(),
            vec![AttemptAction::Replay]
        );
        assert_eq!(machine.upstream_attempts(), 2);
        // A transport error is observed after the replayed request was sent:
        // `Sending` admits only the before-bytes failure, `AwaitingHeaders`
        // admits the transport error (INV-07 keeps the two apart).
        machine.step(AttemptEvent::RequestSent).unwrap();
        assert_eq!(machine.state(), AttemptState::AwaitingHeaders);
        let actions = machine.step(AttemptEvent::TransportError).unwrap();
        assert_eq!(
            actions
                .iter()
                .filter(|action| matches!(action, AttemptAction::Settle(_)))
                .count(),
            1
        );
        assert!(machine.upstream_attempts() <= machine.max_upstream_attempts());
        println!(
            "observed attempt budget: {}/{}",
            machine.upstream_attempts(),
            machine.max_upstream_attempts()
        );
    }

    #[test]
    fn unknown_usage_remains_unknown_in_settlement() {
        let mut machine = AttemptMachine::new(1).unwrap();
        let _ = machine.step(AttemptEvent::LeaseGranted(lease(1))).unwrap();
        let _ = machine.step(AttemptEvent::RequestSent).unwrap();
        let _ = machine.step(headers(Verdict::Accepted)).unwrap();
        let actions = machine
            .step(AttemptEvent::StreamEnd(stream(
                UsageFacts::Unknown,
                TerminalEvent::Complete,
            )))
            .unwrap();
        let settlement = actions
            .iter()
            .find_map(|action| match action {
                AttemptAction::Settle(facts) => Some(facts),
                _ => None,
            })
            .unwrap();
        assert_eq!(settlement.usage, UsageFacts::Unknown);
        println!("observed settlement usage: unknown");
    }
}
