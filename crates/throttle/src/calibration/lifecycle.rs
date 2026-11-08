//! PRD §7 experiment lifecycle:
//! `draft → validated → scheduled → draining → running → settling →
//! complete`, with `inconclusive`, `aborted` and `failed` as the terminal
//! alternatives.
//!
//! [`transition`] is a pure table: a repeated event on the state it already
//! produced is `Ok(same)` (idempotent), a terminal state never moves, and
//! everything else not in the table is [`TransitionRefused`].
//! [`Experiment::apply`] appends every accepted application — repeats
//! included — to an audit trail stamped with the plan digest and segment.
//! A restart never resumes under the old isolation assumptions:
//! [`Experiment::resume_after_restart`] yields a NEW segment id and puts the
//! experiment back in `draft`, so it must be revalidated.

use super::admission::AttemptId;

/// One lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum State {
    /// Authored, not yet validated.
    Draft,
    /// `ExperimentPlan::validate` accepted the pinned plan.
    Validated,
    /// Admitted to run; waiting for its slot.
    Scheduled,
    /// Draining existing controlled requests and recording a baseline.
    Draining,
    /// Dispatching bounded probe requests.
    Running,
    /// No new dispatch; waiting for qualified settlement of the in-flight
    /// attempt.
    Settling,
    /// Terminal: the precision target was reached.
    Complete,
    /// Terminal: stopped with evidence that cannot qualify a bound.
    Inconclusive,
    /// Terminal: stopped on cancellation, fencing, contamination, a regime
    /// change or a refused substitution.
    Aborted,
    /// Terminal: an internal failure.
    Failed,
}

impl State {
    /// Every state, in PRD §7 order.
    pub const ALL: [Self; 10] = [
        Self::Draft,
        Self::Validated,
        Self::Scheduled,
        Self::Draining,
        Self::Running,
        Self::Settling,
        Self::Complete,
        Self::Inconclusive,
        Self::Aborted,
        Self::Failed,
    ];

    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Validated => "validated",
            Self::Scheduled => "scheduled",
            Self::Draining => "draining",
            Self::Running => "running",
            Self::Settling => "settling",
            Self::Complete => "complete",
            Self::Inconclusive => "inconclusive",
            Self::Aborted => "aborted",
            Self::Failed => "failed",
        }
    }

    /// Whether the state is terminal (never moves again).
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Complete | Self::Inconclusive | Self::Aborted | Self::Failed
        )
    }
}

/// One lifecycle event. Each event produces exactly one target state
/// ([`Event::target`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    /// The plan validated.
    Validate,
    /// The experiment was scheduled.
    Schedule,
    /// Draining began.
    BeginDrain,
    /// Draining finished and the baseline is recorded.
    Drained,
    /// Dispatch stopped; settlement of the in-flight attempt is awaited.
    BeginSettle,
    /// Settled with the precision target reached.
    Conclude,
    /// Settled without a qualified bound.
    Inconclude,
    /// Aborted.
    Abort,
    /// Failed.
    Fail,
}

impl Event {
    /// Every event.
    pub const ALL: [Self; 9] = [
        Self::Validate,
        Self::Schedule,
        Self::BeginDrain,
        Self::Drained,
        Self::BeginSettle,
        Self::Conclude,
        Self::Inconclude,
        Self::Abort,
        Self::Fail,
    ];

    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Validate => "validate",
            Self::Schedule => "schedule",
            Self::BeginDrain => "begin_drain",
            Self::Drained => "drained",
            Self::BeginSettle => "begin_settle",
            Self::Conclude => "conclude",
            Self::Inconclude => "inconclude",
            Self::Abort => "abort",
            Self::Fail => "fail",
        }
    }

    /// The one state this event produces.
    pub fn target(self) -> State {
        match self {
            Self::Validate => State::Validated,
            Self::Schedule => State::Scheduled,
            Self::BeginDrain => State::Draining,
            Self::Drained => State::Running,
            Self::BeginSettle => State::Settling,
            Self::Conclude => State::Complete,
            Self::Inconclude => State::Inconclusive,
            Self::Abort => State::Aborted,
            Self::Fail => State::Failed,
        }
    }
}

/// A refused lifecycle move, or a reused attempt id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransitionRefused {
    /// The event does not apply to the experiment's state.
    Experiment {
        /// The state the event was applied to.
        from: State,
        /// The refused event.
        event: Event,
    },
    /// An attempt id was presented a second time. Attempt ids are
    /// single-use, so a harness retry is structurally impossible: a further
    /// attempt needs a fresh explicit admission (PRD §7).
    AttemptReused {
        /// The reused id.
        attempt: AttemptId,
    },
}

/// The lifecycle table. A repeated event on the state it already produced
/// is `Ok(same)`; a terminal state never moves; anything else outside the
/// table is refused.
pub fn transition(from: State, event: Event) -> Result<State, TransitionRefused> {
    let target = event.target();
    if from == target {
        return Ok(from);
    }
    if from.is_terminal() {
        return Err(TransitionRefused::Experiment { from, event });
    }
    let allowed = match event {
        Event::Validate => from == State::Draft,
        Event::Schedule => from == State::Validated,
        Event::BeginDrain => from == State::Scheduled,
        Event::Drained => from == State::Draining,
        Event::BeginSettle => from == State::Running,
        Event::Conclude | Event::Inconclude => from == State::Settling,
        // Any non-terminal state may abort or fail.
        Event::Abort | Event::Fail => true,
    };
    if allowed {
        Ok(target)
    } else {
        Err(TransitionRefused::Experiment { from, event })
    }
}

/// A segment ordinal within one experiment. A restart or a regime change
/// never reuses one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SegmentId(pub u32);

/// One audited lifecycle application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionRecord {
    /// The state before.
    pub from: State,
    /// The event.
    pub event: Event,
    /// The state after.
    pub to: State,
    /// Whether this was an idempotent repeat (`from == to`).
    pub repeat: bool,
    /// The plan digest the experiment ran under.
    pub plan_digest: String,
    /// The segment the transition belongs to.
    pub segment: SegmentId,
    /// When (epoch milliseconds, caller-supplied).
    pub at_ms: i64,
}

/// A restart's result: the new segment the experiment must revalidate
/// under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Restarted {
    /// The abandoned segment.
    pub previous: SegmentId,
    /// The new segment; the experiment is back in `draft`.
    pub segment: SegmentId,
}

/// One experiment's lifecycle with its audit trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Experiment {
    state: State,
    plan_digest: String,
    segment: SegmentId,
    audit: Vec<TransitionRecord>,
}

impl Experiment {
    /// A new experiment in `draft` on segment 1.
    pub fn new(plan_digest: impl Into<String>) -> Self {
        Self {
            state: State::Draft,
            plan_digest: plan_digest.into(),
            segment: SegmentId(1),
            audit: Vec::new(),
        }
    }

    /// The current state.
    pub fn state(&self) -> State {
        self.state
    }

    /// The current segment.
    pub fn segment(&self) -> SegmentId {
        self.segment
    }

    /// The plan digest.
    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    /// The audit trail, oldest first.
    pub fn audit(&self) -> &[TransitionRecord] {
        &self.audit
    }

    /// Apply one event; every accepted application (repeats included) is
    /// audited.
    pub fn apply(&mut self, event: Event, at_ms: i64) -> Result<State, TransitionRefused> {
        let from = self.state;
        let to = transition(from, event)?;
        self.audit.push(TransitionRecord {
            from,
            event,
            to,
            repeat: from == to,
            plan_digest: self.plan_digest.clone(),
            segment: self.segment,
            at_ms,
        });
        self.state = to;
        Ok(to)
    }

    /// A process restart. The old isolation assumptions (drained baseline,
    /// writer generation, in-flight accounting) are void: the experiment
    /// gets a NEW segment and returns to `draft`, so it must be revalidated
    /// before anything dispatches. A terminal experiment never moves.
    pub fn resume_after_restart(&mut self, at_ms: i64) -> Result<Restarted, TransitionRefused> {
        if self.state.is_terminal() {
            return Err(TransitionRefused::Experiment {
                from: self.state,
                event: Event::Validate,
            });
        }
        let previous = self.segment;
        let segment = SegmentId(previous.0.saturating_add(1));
        self.segment = segment;
        self.audit.push(TransitionRecord {
            from: self.state,
            event: Event::Validate,
            to: State::Draft,
            repeat: false,
            plan_digest: self.plan_digest.clone(),
            segment,
            at_ms,
        });
        self.state = State::Draft;
        Ok(Restarted { previous, segment })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected PRD §7 table, written independently of `transition`:
    /// `Some(target)` where the move is allowed.
    fn expected(from: State, event: Event) -> Option<State> {
        use Event as E;
        use State as S;
        let target = event.target();
        if from == target {
            return Some(from);
        }
        match (from, event) {
            (S::Complete | S::Inconclusive | S::Aborted | S::Failed, _) => None,
            (S::Draft, E::Validate)
            | (S::Validated, E::Schedule)
            | (S::Scheduled, E::BeginDrain)
            | (S::Draining, E::Drained)
            | (S::Running, E::BeginSettle)
            | (S::Settling, E::Conclude)
            | (S::Settling, E::Inconclude) => Some(target),
            (_, E::Abort | E::Fail) => Some(target),
            _ => None,
        }
    }

    /// Exhaustive 10 × 9 table against PRD §7.
    ///
    /// SABOTAGE ARM: let `aborted → running` (allow `Event::Drained` from a
    /// terminal state) — the table and the terminal assertions red.
    #[test]
    fn every_transition_is_idempotent_terminal_states_never_move_and_restart_requires_revalidation()
    {
        let mut allowed = 0;
        for from in State::ALL {
            for event in Event::ALL {
                let got = transition(from, event).ok();
                assert_eq!(
                    got,
                    expected(from, event),
                    "{} --{}-->",
                    from.as_str(),
                    event.as_str()
                );
                if got.is_some() {
                    allowed += 1;
                }
                // Idempotence: applying the event to the state it produced
                // is Ok(same).
                if let Some(to) = got {
                    assert_eq!(transition(to, event), Ok(to));
                }
                // Terminal states never move.
                if from.is_terminal() {
                    assert!(got.is_none() || got == Some(from));
                }
            }
        }
        // 7 forward moves + 6 non-terminal states × {abort, fail} + 9
        // idempotent self-loops (every target, `validated`..`failed`).
        assert_eq!(allowed, 7 + 6 * 2 + 9);
        assert_eq!(
            transition(State::Aborted, Event::Drained),
            Err(TransitionRefused::Experiment {
                from: State::Aborted,
                event: Event::Drained
            })
        );

        // The happy path, audited with the digest, repeats included.
        let mut experiment = Experiment::new("digest-a");
        for (at, event) in [
            Event::Validate,
            Event::Validate,
            Event::Schedule,
            Event::BeginDrain,
            Event::Drained,
            Event::BeginSettle,
            Event::Conclude,
        ]
        .into_iter()
        .enumerate()
        {
            experiment.apply(event, at as i64).expect("allowed");
        }
        assert_eq!(experiment.state(), State::Complete);
        assert_eq!(experiment.audit().len(), 7);
        assert!(experiment.audit()[1].repeat);
        assert!(experiment
            .audit()
            .iter()
            .all(|record| record.plan_digest == "digest-a" && record.segment == SegmentId(1)));
        assert!(experiment.apply(Event::Abort, 9).is_err());
        assert!(experiment.resume_after_restart(10).is_err());

        // Restart mid-run: new segment, back to draft, revalidation needed.
        let mut running = Experiment::new("digest-b");
        for event in [
            Event::Validate,
            Event::Schedule,
            Event::BeginDrain,
            Event::Drained,
        ] {
            running.apply(event, 0).expect("allowed");
        }
        let restarted = running.resume_after_restart(5).expect("non-terminal");
        assert_eq!(restarted.previous, SegmentId(1));
        assert_eq!(restarted.segment, SegmentId(2));
        assert_eq!(running.state(), State::Draft);
        assert!(
            running.apply(Event::Drained, 6).is_err(),
            "no resume under the old isolation assumptions"
        );
        assert!(running.apply(Event::Schedule, 6).is_err());
        assert_eq!(running.apply(Event::Validate, 7), Ok(State::Validated));
        assert_eq!(
            running.audit().last().map(|r| r.segment),
            Some(SegmentId(2))
        );
    }
}
