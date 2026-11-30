#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "HV-TRR-73 connects the driver; until then only its tests call it"
    )
)]

//! The I/O shell for one [`hv_inference::dispatch::attempt::AttemptMachine`].

use std::future::Future;
use std::pin::Pin;

use hv_contracts::ident::Name;
use hv_inference::admission::owner::core::{AccountRef, Lease, LeaseOutcome, Refusal, Tick};
use hv_inference::dispatch::attempt::{AttemptAction, AttemptError, AttemptEvent, AttemptMachine};
use hv_inference::dispatch::tap::{StreamFacts, TerminalEvent, UsageFacts};
use hv_inference::dispatch::wire::{
    RequestRepair, ResponseFacts, Verdict, WireAdapter, WireEdit, WireError,
};
use hv_inference::http::facts::RequestFacts;

/// A port's answer. It is `Send`, so the future of one driver run can be
/// awaited by a handler or a task on the multi-thread runtime.
type PortFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The request facts the driver may use while it runs the machine.
#[derive(Clone, Copy, Debug)]
struct AttemptRequest<'a> {
    /// Parsed, content-free request facts.
    facts: &'a RequestFacts,
    /// Original request bytes retained by the caller's I/O shell.
    body: &'a [u8],
    /// The money and replay class supplied by the request context.
    class: ProviderClass,
    /// Whether an uncertain upstream result can be replayed safely.
    replay_safe: bool,
    /// Whether the request asked the provider to execute a tool.
    provider_executed_tool: bool,
    /// Maximum number of retryable rotations for this request.
    max_replays: u32,
    /// Remaining dispatch budget for this request.
    request_budget: u32,
    /// Statuses of an answer before content for which the provider bills
    /// nothing. The binding supplies them; the driver holds no status of its
    /// own. A paid hold whose attempt is answered with one of them, with a
    /// verdict other than accepted, settles at a known zero. With an empty
    /// list every such hold stays at its reserved amount, which books more
    /// than the provider bills: the safe direction, and a known difference
    /// between bindings. Only statuses 500 to 599 may be named: the zero is
    /// for a provider that refused to serve, and a request naming any other
    /// status is refused before anything is acquired.
    known_zero_statuses: &'a [u16],
    /// Whether the request advertises the registered long-context beta.
    advertises_long_context_beta: bool,
    /// Whether the dispatch carries the registered fast-mode control.
    fast_mode: bool,
    /// Model name supplied by the binding after removing its long-context suffix.
    model_without_long_context_suffix: &'a Name,
    /// Whether the report keeps every stream frame. A binding whose upstream
    /// port relays each frame to the client as it arrives says `false`: the
    /// driver still scans every frame for the stream facts and then drops it,
    /// so a long answer is never held in memory twice. A caller that reads the
    /// frames from the report (a buffered answer, a comparison in a test) says
    /// `true`.
    retain_frames: bool,
}

/// The request-scoped class used by the 5xx rotation gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProviderClass {
    /// A subscription-backed account may be redispatched.
    Subscription,
    /// The overflow account may be redispatched.
    Overflow,
    /// A local account may be redispatched.
    Local,
    /// A metered account cannot be redispatched after an uncertain result.
    Metered,
}

impl ProviderClass {
    fn may_redispatch(self) -> bool {
        matches!(self, Self::Subscription | Self::Overflow | Self::Local)
    }
}

/// A lease and its independent release right.
struct LeaseGrant {
    lease: Lease,
    guard: LeaseGuard,
}

/// A lease release callback that runs once at the terminal boundary or on drop.
struct LeaseGuard {
    release: Option<Box<dyn FnOnce(LeaseOutcome) + Send>>,
}

impl LeaseGuard {
    fn new<F>(release: F) -> Self
    where
        F: FnOnce(LeaseOutcome) + Send + 'static,
    {
        Self {
            release: Some(Box::new(release)),
        }
    }

    fn terminal(&mut self, outcome: LeaseOutcome) {
        if let Some(release) = self.release.take() {
            release(outcome);
        }
    }
}

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.terminal(LeaseOutcome::Cancelled);
    }
}

/// The site that settled one durable hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettlementSite {
    /// The driver supplied definitive or unknown stream facts.
    Explicit,
    /// The driver future dropped while the hold was live.
    GuardDrop,
}

/// Whether a hold settled at its reserved amount or at observed usage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SettlementAmount {
    /// The attempt had no definitive end, so the reservation remains debited.
    Reserved,
    /// A definitive end with known usage, or a refusal before content that
    /// bills nothing: the authority prices the attempt from the facts.
    Exact,
}

/// One settlement callback record passed to the money authority.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SettlementRecord {
    /// The unique hold invocation that produced this record.
    hold_id: usize,
    facts: StreamFacts,
    site: SettlementSite,
    amount: SettlementAmount,
    reserved: u64,
}

/// A durable hard-cap hold. Its acknowledgement exists before the guard is returned.
struct HoldGuard {
    hold_id: usize,
    reserved: u64,
    settle: Option<Box<dyn FnOnce(SettlementRecord) + Send>>,
}

impl HoldGuard {
    fn new<F>(hold_id: usize, reserved: u64, settle: F) -> Self
    where
        F: FnOnce(SettlementRecord) + Send + 'static,
    {
        Self {
            hold_id,
            reserved,
            settle: Some(Box::new(settle)),
        }
    }

    /// Settle with the facts of a finished attempt. Only a definitive end is
    /// priced: known usage on a complete terminal. Every other end books the
    /// reserved amount; usage scanned before a cut is a lower bound, so it
    /// stays in the record's facts as an observation and is never the price.
    fn settle(mut self, facts: StreamFacts) {
        let definitive = matches!(facts.usage, UsageFacts::Known { .. })
            && facts.terminal == Some(TerminalEvent::Complete);
        let amount = if definitive {
            SettlementAmount::Exact
        } else {
            SettlementAmount::Reserved
        };
        self.finish(facts, SettlementSite::Explicit, amount);
    }

    /// Settle an attempt the provider refused before content and bills
    /// nothing for: its price is known, and it is zero.
    fn settle_known_zero(mut self) {
        self.finish(
            known_zero_facts(),
            SettlementSite::Explicit,
            SettlementAmount::Exact,
        );
    }

    fn finish(&mut self, facts: StreamFacts, site: SettlementSite, amount: SettlementAmount) {
        if let Some(settle) = self.settle.take() {
            settle(SettlementRecord {
                hold_id: self.hold_id,
                facts,
                site,
                amount,
                reserved: self.reserved,
            });
        }
    }
}

impl Drop for HoldGuard {
    fn drop(&mut self) {
        self.finish(
            unknown_facts(false, TerminalEvent::UnexpectedEnd),
            SettlementSite::GuardDrop,
            SettlementAmount::Reserved,
        );
    }
}

/// A typed refusal from the money authority before a durable hold exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MoneyRefusal {
    /// The domain's hard cap has no room for this hold.
    Ceiling,
    /// The domain's request budget is spent.
    Budget,
    /// The authority could not acknowledge the hold.
    Unavailable,
}

/// A send failure classified before the driver chooses a machine event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpstreamFailure {
    /// No upstream request bytes left the process.
    BeforeBytes,
    /// The client cancelled while the send was pending.
    ClientGone,
    /// The request deadline elapsed while the send was pending.
    Deadline,
    /// The request bytes left the process, but response headers never arrived.
    TransportError,
    /// The outcome cannot be established at the send boundary.
    Unknown,
}

/// A response envelope returned before the stream frames.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UpstreamReply {
    /// Sanitized response status and retry facts.
    response: ResponseFacts,
    /// The bounded body bytes available to the wire classifier.
    body: Vec<u8>,
}

/// One observation from the upstream stream.
#[derive(Clone, Debug, PartialEq, Eq)]
enum UpstreamEvent {
    /// A complete frame that the driver forwards unchanged.
    Frame(Vec<u8>),
    /// The upstream stream ended without another frame.
    End,
    /// The transport failed after headers.
    TransportError,
    /// The client went away while the stream was active.
    ClientGone,
    /// The request deadline elapsed while the stream was active.
    Deadline,
}

/// The lease owner port. It supplies an independent guard for each grant.
trait LeasePort {
    fn acquire<'a>(
        &'a mut self,
        excluding: &'a [AccountRef],
    ) -> PortFuture<'a, Result<LeaseGrant, Refusal>>;
}

/// The money authority port. A successful future returns only after hold acknowledgement.
trait MoneyPort {
    fn hold<'a>(
        &'a mut self,
        lease: &'a Lease,
        facts: &'a RequestFacts,
    ) -> PortFuture<'a, Result<HoldGuard, MoneyRefusal>>;
}

/// The upstream forwarder port. It exposes the response body and then frames.
trait UpstreamPort {
    fn send<'a>(
        &'a mut self,
        lease: &'a Lease,
        bytes: &'a [u8],
        repairs: &'a [RequestRepair],
    ) -> PortFuture<'a, Result<UpstreamReply, UpstreamFailure>>;

    /// The next event of the committed answer. A port that relays the answer
    /// to a client has handed a frame to the client before it returns that
    /// frame here, and it answers [`UpstreamEvent::ClientGone`] or
    /// [`UpstreamFailure::ClientGone`] once the client is gone, instead of
    /// reading on. The driver scans each returned frame; whether it also keeps
    /// the frame is the request's `retain_frames`.
    fn next<'a>(&'a mut self) -> PortFuture<'a, Result<UpstreamEvent, UpstreamFailure>>;
}

/// The injected monotonic timer used by a [`Backoff`](AttemptAction::Backoff) action.
trait TimerPort {
    fn wait<'a>(&'a mut self, until: Tick) -> PortFuture<'a, ()>;
}

/// Errors at the driver boundary carry no request or credential content.
#[derive(Clone, Debug, PartialEq, Eq)]
enum DriverError {
    /// The machine rejected an observed event.
    Attempt(AttemptError),
    /// Admission refused before a lease existed.
    Admission(Refusal),
    /// The money authority refused a hold.
    Money(MoneyRefusal),
    /// The upstream failed before a terminal machine event was available.
    Upstream(UpstreamFailure),
    /// The wire adapter could not render, classify, or scan.
    Wire(WireError),
    /// An action list had no effect and no terminal settlement.
    InvalidAction,
    /// The request had no dispatch budget.
    EmptyBudget,
    /// A machine send action had no matching lease guard.
    MissingLease,
    /// The request named a known-zero status outside the server range.
    KnownZeroStatusOutsideServerRange(u16),
}

/// The completed facts and bytes produced by one driver run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DriverReport {
    /// Sanitized response status and retry facts.
    response: Option<ResponseFacts>,
    /// The bounded response body bytes handed to the caller.
    body: Vec<u8>,
    /// The stream frames in arrival order, when the request asked the driver
    /// to retain them; empty otherwise.
    frames: Vec<Vec<u8>>,
    facts: StreamFacts,
    refusal: Option<Refusal>,
    terminal_settlements: usize,
}

/// The lease and release guard that stay live across one dispatch.
struct ActiveLease {
    lease: Lease,
    guard: LeaseGuard,
}

/// Mutable shell state for one machine invocation.
struct AttemptDriver<'a, L, M, U, T, W> {
    machine: AttemptMachine,
    request: AttemptRequest<'a>,
    lease_port: &'a mut L,
    money_port: &'a mut M,
    upstream_port: &'a mut U,
    timer_port: &'a mut T,
    wire: &'a W,
    active: Option<ActiveLease>,
    pending_guard: Option<LeaseGuard>,
    hold: Option<HoldGuard>,
    response: Option<ResponseFacts>,
    body: Vec<u8>,
    frames: Vec<Vec<u8>>,
    facts: StreamFacts,
    refusal: Option<Refusal>,
    dispatches: u32,
    replays: u32,
    terminal_settlements: usize,
    used_accounts: Vec<AccountRef>,
    /// The last send failed after its bytes left the process: whether the
    /// provider acted on the request is unknown.
    uncertain_send: bool,
    request_body: Vec<u8>,
    current_facts: Option<RequestFacts>,
    repairs: Vec<RequestRepair>,
}

/// Run one attempt machine through its three effect ports.
async fn run_attempt<'a, L, M, U, T, W>(
    machine: AttemptMachine,
    request: AttemptRequest<'a>,
    lease_port: &'a mut L,
    money_port: &'a mut M,
    upstream_port: &'a mut U,
    timer_port: &'a mut T,
    wire: &'a W,
) -> Result<DriverReport, DriverError>
where
    L: LeasePort,
    M: MoneyPort,
    U: UpstreamPort,
    T: TimerPort,
    W: WireAdapter,
{
    let request_body = request.body.to_vec();
    AttemptDriver {
        machine,
        request,
        lease_port,
        money_port,
        upstream_port,
        timer_port,
        wire,
        active: None,
        pending_guard: None,
        hold: None,
        response: None,
        body: Vec::new(),
        frames: Vec::new(),
        facts: StreamFacts::default(),
        refusal: None,
        dispatches: 0,
        replays: 0,
        terminal_settlements: 0,
        used_accounts: Vec::new(),
        uncertain_send: false,
        request_body,
        current_facts: None,
        repairs: Vec::new(),
    }
    .run()
    .await
}

impl<'a, L, M, U, T, W> AttemptDriver<'a, L, M, U, T, W>
where
    L: LeasePort,
    M: MoneyPort,
    U: UpstreamPort,
    T: TimerPort,
    W: WireAdapter,
{
    async fn run(mut self) -> Result<DriverReport, DriverError> {
        if let Some(status) = self
            .request
            .known_zero_statuses
            .iter()
            .copied()
            .find(|status| !(500..=599).contains(status))
        {
            return Err(DriverError::KnownZeroStatusOutsideServerRange(status));
        }
        if self.request.request_budget == 0 {
            return Err(DriverError::EmptyBudget);
        }
        let grant = self
            .lease_port
            .acquire(&[])
            .await
            .map_err(DriverError::Admission)?;
        self.used_accounts.push(grant.lease.account.clone());
        self.pending_guard = Some(grant.guard);
        let actions = self
            .machine
            .step(AttemptEvent::LeaseGranted(grant.lease))
            .map_err(DriverError::Attempt)?;
        self.process(actions).await
    }

    async fn process(
        &mut self,
        mut actions: Vec<AttemptAction>,
    ) -> Result<DriverReport, DriverError> {
        loop {
            let mut next = None;
            for action in actions {
                match action {
                    AttemptAction::Send(lease) => {
                        self.install_lease(lease)?;
                        next = Some(self.dispatch().await?);
                        break;
                    }
                    AttemptAction::Replay => {
                        // After a send whose bytes left the process the
                        // provider may have acted. Such a request is sent
                        // again only through the gate; otherwise the fault is
                        // returned with its effect unknown, the hold stays at
                        // its reserved amount and nothing is sent twice.
                        let uncertain = std::mem::take(&mut self.uncertain_send);
                        if uncertain && !self.redispatch_after_an_uncertain_result_allowed() {
                            self.release_after_error(LeaseOutcome::Unknown);
                            return Err(DriverError::Upstream(UpstreamFailure::TransportError));
                        }
                        self.replays = self.replays.saturating_add(1);
                        self.settle_for_redispatch();
                        if self.dispatches >= self.request.request_budget {
                            return self.finish(unknown_facts(false, TerminalEvent::UnexpectedEnd));
                        }
                        next = Some(self.dispatch().await?);
                        break;
                    }
                    AttemptAction::Repair(repair) => {
                        self.settle_for_redispatch();
                        if let Err(error) = self.apply_repair(repair) {
                            // The provider answered and the request was not
                            // sent again: the hold is settled at reserved
                            // above, and the lease's outcome is unknown, as
                            // after a render error.
                            self.release_after_error(LeaseOutcome::Unknown);
                            return Err(error);
                        }
                        next = Some(self.dispatch().await?);
                        break;
                    }
                    AttemptAction::Rotate(outcome) => {
                        if self.dispatches >= self.request.request_budget {
                            self.settle_for_redispatch();
                            self.release_active(outcome);
                            return self.finish(unknown_facts(false, TerminalEvent::UnexpectedEnd));
                        }
                        next = Some(self.rotate(outcome).await?);
                        break;
                    }
                    AttemptAction::Backoff(until) => {
                        self.timer_port.wait(until).await;
                    }
                    AttemptAction::Commit => {
                        next = Some(self.stream().await?);
                        break;
                    }
                    AttemptAction::Refuse(refusal) => {
                        self.refusal = Some(refusal);
                    }
                    AttemptAction::Settle(facts) => {
                        self.terminal_settlements += 1;
                        return self.finish(facts);
                    }
                }
            }
            if let Some(next_actions) = next {
                actions = next_actions;
                continue;
            }
            return Err(DriverError::InvalidAction);
        }
    }

    fn install_lease(&mut self, lease: Lease) -> Result<(), DriverError> {
        let guard = self.pending_guard.take().ok_or(DriverError::MissingLease)?;
        if self.active.is_some() {
            return Err(DriverError::MissingLease);
        }
        self.active = Some(ActiveLease { lease, guard });
        Ok(())
    }

    async fn dispatch(&mut self) -> Result<Vec<AttemptAction>, DriverError> {
        if self.active.is_none() {
            return Err(DriverError::MissingLease);
        }
        if self.dispatches >= self.request.request_budget {
            return Err(DriverError::EmptyBudget);
        }
        self.dispatches += 1;

        let paid = self
            .active
            .as_ref()
            .map(|active| active.lease.paid)
            .ok_or(DriverError::MissingLease)?;
        if paid {
            // Only the lease is borrowed across the await. A borrow of the
            // active lease with its release guard would make the run's future
            // unable to cross threads: the guard's callback is not shareable.
            let lease = &self.active.as_ref().ok_or(DriverError::MissingLease)?.lease;
            let facts = self.current_facts.as_ref().unwrap_or(self.request.facts);
            let hold = self.money_port.hold(lease, facts).await;
            match hold {
                Ok(hold) => self.hold = Some(hold),
                Err(refusal) => {
                    self.release_after_error(LeaseOutcome::Cancelled);
                    return Err(DriverError::Money(refusal));
                }
            }
        }

        let mut rendered = Vec::new();
        let facts = self.current_facts.as_ref().unwrap_or(self.request.facts);
        if let Err(error) = self.wire.render(facts, &self.request_body, &mut rendered) {
            self.release_after_error(LeaseOutcome::Unknown);
            return Err(DriverError::Wire(error));
        }

        let lease = &self.active.as_ref().ok_or(DriverError::MissingLease)?.lease;
        let reply = match self
            .upstream_port
            .send(lease, &rendered, &self.repairs)
            .await
        {
            Ok(reply) => reply,
            Err(UpstreamFailure::BeforeBytes) => {
                return self
                    .machine
                    .step(AttemptEvent::SendFailedBeforeBytes)
                    .map_err(DriverError::Attempt);
            }
            Err(UpstreamFailure::ClientGone) => {
                return self
                    .machine
                    .step(AttemptEvent::ClientGone)
                    .map_err(DriverError::Attempt);
            }
            Err(UpstreamFailure::Deadline) => {
                return self
                    .machine
                    .step(AttemptEvent::Deadline)
                    .map_err(DriverError::Attempt);
            }
            Err(UpstreamFailure::TransportError) => {
                return self.transport_error_before_headers();
            }
            Err(error) => {
                self.release_after_error(LeaseOutcome::Unknown);
                return Err(DriverError::Upstream(error));
            }
        };

        if let Err(error) = self.machine.step(AttemptEvent::RequestSent) {
            self.release_after_error(LeaseOutcome::Unknown);
            return Err(DriverError::Attempt(error));
        }
        self.response = Some(reply.response);
        self.body = reply.body.clone();
        let mut verdict = match self.wire.classify(&reply.response, &reply.body) {
            Ok(verdict) => verdict,
            Err(error) => {
                self.release_after_error(LeaseOutcome::Unknown);
                return Err(DriverError::Wire(error));
            }
        };
        if matches!(
            verdict,
            Verdict::LongContextRejected | Verdict::SpeedRejected
        ) && !self.repair_allowed(verdict)
        {
            verdict = Verdict::RequestRejected;
        }
        if verdict == Verdict::RetryableFailure {
            if self.retryable_rotation_allowed(reply.response) {
                self.replays = self.replays.saturating_add(1);
            } else {
                verdict = Verdict::TerminalFailure;
            }
        }
        // This answer arrived before any content. When the request names its
        // status as one the provider bills nothing for, the price of this
        // attempt is known and it is zero, whether the request now rotates or
        // returns the answer.
        if verdict != Verdict::Accepted
            && self
                .request
                .known_zero_statuses
                .contains(&reply.response.status)
        {
            self.settle_known_zero_before_content();
        }
        self.machine
            .step(AttemptEvent::Headers {
                response: reply.response,
                verdict,
            })
            .map_err(DriverError::Attempt)
    }

    fn repair_allowed(&self, verdict: Verdict) -> bool {
        if self.dispatches >= self.request.request_budget {
            return false;
        }
        match verdict {
            Verdict::LongContextRejected => self.request.advertises_long_context_beta,
            Verdict::SpeedRejected => self.request.fast_mode,
            _ => true,
        }
    }

    fn apply_repair(&mut self, repair: RequestRepair) -> Result<(), DriverError> {
        let facts =
            RequestFacts::from_body(&self.request_body, self.request.facts.classifier.class)
                .map_err(|_| DriverError::Wire(WireError::InvalidRequest))?;
        let edit = match repair {
            RequestRepair::LongContext => {
                WireEdit::Model(self.request.model_without_long_context_suffix.clone())
            }
            RequestRepair::FastMode => WireEdit::RemoveSpeed,
        };
        let mut edited = Vec::new();
        self.wire
            .edit(
                &facts,
                &self.request_body,
                std::slice::from_ref(&edit),
                &mut edited,
            )
            .map_err(DriverError::Wire)?;
        let edited_facts = RequestFacts::from_body(&edited, self.request.facts.classifier.class)
            .map_err(|_| DriverError::Wire(WireError::InvalidRequest))?;
        self.request_body = edited;
        self.current_facts = Some(edited_facts);
        self.repairs.push(repair);
        Ok(())
    }

    /// Whether the driver may itself send this request again after an attempt
    /// whose effect is unknown: a server error before content, or a transport
    /// error after the request bytes left.
    fn redispatch_after_an_uncertain_result_allowed(&self) -> bool {
        self.request.replay_safe
            && !self.request.provider_executed_tool
            && self.request.class.may_redispatch()
            && self.replays < self.request.max_replays
            && self.dispatches < self.request.request_budget
    }

    fn retryable_rotation_allowed(&self, response: ResponseFacts) -> bool {
        (500..=599).contains(&response.status)
            && self.redispatch_after_an_uncertain_result_allowed()
    }

    async fn rotate(&mut self, outcome: LeaseOutcome) -> Result<Vec<AttemptAction>, DriverError> {
        self.settle_for_redispatch();
        let active = self.active.take().ok_or(DriverError::MissingLease)?;
        let ActiveLease {
            lease: _old_lease,
            mut guard,
        } = active;
        let excluded = self.used_accounts.clone();
        guard.terminal(outcome);

        let grant = self
            .lease_port
            .acquire(&excluded)
            .await
            .map_err(DriverError::Admission)?;
        self.used_accounts.push(grant.lease.account.clone());
        self.pending_guard = Some(grant.guard);
        self.machine
            .step(AttemptEvent::LeaseGranted(grant.lease))
            .map_err(DriverError::Attempt)
    }

    async fn stream(&mut self) -> Result<Vec<AttemptAction>, DriverError> {
        loop {
            let event = match self.upstream_port.next().await {
                Ok(event) => event,
                Err(UpstreamFailure::TransportError | UpstreamFailure::Unknown) => {
                    self.facts.terminal = Some(TerminalEvent::UpstreamError);
                    return self
                        .machine
                        .step(AttemptEvent::UpstreamError(self.facts.clone()))
                        .map_err(DriverError::Attempt);
                }
                Err(UpstreamFailure::ClientGone) => {
                    return self
                        .machine
                        .step(AttemptEvent::ClientGone)
                        .map_err(DriverError::Attempt);
                }
                Err(UpstreamFailure::Deadline) => {
                    self.facts.terminal = Some(TerminalEvent::UpstreamError);
                    return self
                        .machine
                        .step(AttemptEvent::UpstreamError(self.facts.clone()))
                        .map_err(DriverError::Attempt);
                }
                Err(error) => return Err(DriverError::Upstream(error)),
            };
            match event {
                UpstreamEvent::Frame(frame) => {
                    if let Err(error) = self.wire.scan(&frame, &mut self.facts) {
                        self.release_after_error(LeaseOutcome::Unknown);
                        return Err(DriverError::Wire(error));
                    }
                    if self.request.retain_frames {
                        self.frames.push(frame);
                    }
                }
                UpstreamEvent::End => {
                    if self.facts.terminal.is_none() {
                        self.facts.terminal = Some(TerminalEvent::StreamEnd);
                    }
                    return self
                        .machine
                        .step(AttemptEvent::StreamEnd(self.facts.clone()))
                        .map_err(DriverError::Attempt);
                }
                UpstreamEvent::TransportError => {
                    self.facts.terminal = Some(TerminalEvent::UpstreamError);
                    return self
                        .machine
                        .step(AttemptEvent::UpstreamError(self.facts.clone()))
                        .map_err(DriverError::Attempt);
                }
                UpstreamEvent::ClientGone => {
                    return self
                        .machine
                        .step(AttemptEvent::ClientGone)
                        .map_err(DriverError::Attempt);
                }
                UpstreamEvent::Deadline => {
                    self.facts.terminal = Some(TerminalEvent::UpstreamError);
                    return self
                        .machine
                        .step(AttemptEvent::UpstreamError(self.facts.clone()))
                        .map_err(DriverError::Attempt);
                }
            }
        }
    }

    fn transport_error_before_headers(&mut self) -> Result<Vec<AttemptAction>, DriverError> {
        self.uncertain_send = true;
        self.machine
            .step(AttemptEvent::RequestSent)
            .map_err(DriverError::Attempt)?;
        self.machine
            .step(AttemptEvent::TransportError)
            .map_err(DriverError::Attempt)
    }

    /// Settle the live hold of an attempt that was answered before content
    /// with a status the provider bills nothing for. Later settlement calls
    /// find no hold, so the hold still has exactly one settlement, and the
    /// next dispatch takes a new hold.
    fn settle_known_zero_before_content(&mut self) {
        if let Some(hold) = self.hold.take() {
            hold.settle_known_zero();
        }
    }

    fn settle_for_redispatch(&mut self) {
        if let Some(hold) = self.hold.take() {
            hold.settle(unknown_facts(false, TerminalEvent::UnexpectedEnd));
        }
    }

    fn release_after_error(&mut self, outcome: LeaseOutcome) {
        if let Some(hold) = self.hold.take() {
            hold.settle(unknown_facts(false, TerminalEvent::UnexpectedEnd));
        }
        self.release_active(outcome);
    }

    fn release_active(&mut self, outcome: LeaseOutcome) {
        if let Some(mut active) = self.active.take() {
            active.guard.terminal(outcome);
        }
    }

    fn finish(&mut self, facts: StreamFacts) -> Result<DriverReport, DriverError> {
        self.facts = facts.clone();
        if let Some(hold) = self.hold.take() {
            hold.settle(facts.clone());
        }
        if let Some(mut active) = self.active.take() {
            active.guard.terminal(lease_outcome(&facts));
        }
        self.pending_guard.take();
        Ok(DriverReport {
            response: self.response,
            body: std::mem::take(&mut self.body),
            frames: std::mem::take(&mut self.frames),
            facts,
            refusal: self.refusal.take(),
            terminal_settlements: self.terminal_settlements,
        })
    }
}

fn lease_outcome(facts: &StreamFacts) -> LeaseOutcome {
    match facts.terminal {
        Some(TerminalEvent::Complete) => LeaseOutcome::Success,
        Some(TerminalEvent::ClientGone | TerminalEvent::Deadline) => LeaseOutcome::Cancelled,
        Some(
            TerminalEvent::StreamEnd
            | TerminalEvent::UpstreamError
            | TerminalEvent::UnexpectedEnd
            | TerminalEvent::BodyLimit,
        )
        | None => LeaseOutcome::Unknown,
    }
}

/// The facts of an attempt the provider refused before content and bills
/// nothing for: usage is known, and every count is zero.
fn known_zero_facts() -> StreamFacts {
    StreamFacts {
        committed: false,
        usage: UsageFacts::Known {
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: Some(0),
            cache_creation_tokens: Some(0),
        },
        terminal: Some(TerminalEvent::UpstreamError),
        ..StreamFacts::default()
    }
}

fn unknown_facts(committed: bool, terminal: TerminalEvent) -> StreamFacts {
    StreamFacts {
        committed,
        usage: UsageFacts::Unknown,
        terminal: Some(terminal),
        ..StreamFacts::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    use hv_contracts::ident::Name;
    use hv_contracts::model::RequestClass;
    use hv_inference::admission::owner::core::{LeaseId, ModelFamily};
    use hv_inference::admission::trace::WaitTrace;
    use hv_inference::dispatch::tap::StreamMarker;

    type ObservedRequestFacts = (String, Option<String>);

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct LeaseRecord {
        acquisitions: usize,
        releases: Vec<LeaseOutcome>,
        exclusions: Vec<Vec<AccountRef>>,
    }

    #[derive(Clone)]
    struct LeaseDouble {
        record: Arc<Mutex<LeaseRecord>>,
        grants: Arc<Mutex<VecDeque<bool>>>,
        next_id: Arc<Mutex<u64>>,
        paid: bool,
    }

    impl LeaseDouble {
        fn new(paid: bool, grants: impl IntoIterator<Item = bool>) -> Self {
            Self {
                record: Arc::new(Mutex::new(LeaseRecord {
                    acquisitions: 0,
                    releases: Vec::new(),
                    exclusions: Vec::new(),
                })),
                grants: Arc::new(Mutex::new(grants.into_iter().collect())),
                next_id: Arc::new(Mutex::new(1)),
                paid,
            }
        }
    }

    impl LeasePort for LeaseDouble {
        fn acquire<'a>(
            &'a mut self,
            excluding: &'a [AccountRef],
        ) -> PortFuture<'a, Result<LeaseGrant, Refusal>> {
            let record = Arc::clone(&self.record);
            let grants = Arc::clone(&self.grants);
            let next_id = Arc::clone(&self.next_id);
            let paid = self.paid;
            record
                .lock()
                .expect("lease record lock")
                .exclusions
                .push(excluding.to_vec());
            let pending = grants
                .lock()
                .expect("grants lock")
                .pop_front()
                .unwrap_or(true);
            Box::pin(async move {
                YieldOnce::new(()).await;
                if !pending {
                    return Err(Refusal {
                        reason:
                            hv_inference::admission::owner::core::RefusalReason::NoEligibleAccount,
                        waits: WaitTrace::default(),
                    });
                }
                let mut id = next_id.lock().expect("id lock");
                let lease_id = *id;
                *id += 1;
                record.lock().expect("lease record lock").acquisitions += 1;
                let release_record = Arc::clone(&record);
                let guard = LeaseGuard::new(move |outcome| {
                    release_record
                        .lock()
                        .expect("lease record lock")
                        .releases
                        .push(outcome);
                });
                Ok(LeaseGrant {
                    lease: Lease {
                        id: LeaseId(lease_id),
                        account: AccountRef::new(&format!("acct-{lease_id}")).expect("account"),
                        family: ModelFamily(Name::new("model").expect("family")),
                        paid,
                        waits: WaitTrace::default(),
                    },
                    guard,
                })
            })
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct MoneyRecord {
        hold_calls: usize,
        acknowledgements: usize,
        refusals: usize,
        acknowledged_ids: Vec<usize>,
        settlements: Vec<SettlementRecord>,
    }

    #[derive(Clone)]
    struct MoneyDouble {
        record: Arc<Mutex<MoneyRecord>>,
        observed_facts: Arc<Mutex<Vec<ObservedRequestFacts>>>,
        refuse: bool,
        refuse_on_call: Option<usize>,
        reserved: u64,
        order: Arc<Mutex<Vec<&'static str>>>,
    }

    impl MoneyDouble {
        fn new(reserved: u64) -> Self {
            Self {
                record: Arc::new(Mutex::new(MoneyRecord {
                    hold_calls: 0,
                    acknowledgements: 0,
                    refusals: 0,
                    acknowledged_ids: Vec::new(),
                    settlements: Vec::new(),
                })),
                observed_facts: Arc::new(Mutex::new(Vec::new())),
                refuse: false,
                refuse_on_call: None,
                reserved,
                order: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn with_order(reserved: u64, order: Arc<Mutex<Vec<&'static str>>>) -> Self {
            let mut money = Self::new(reserved);
            money.order = order;
            money
        }

        fn observed_facts(&self) -> Vec<ObservedRequestFacts> {
            self.observed_facts
                .lock()
                .expect("observed money facts lock")
                .clone()
        }
    }

    impl MoneyPort for MoneyDouble {
        fn hold<'a>(
            &'a mut self,
            _lease: &'a Lease,
            facts: &'a RequestFacts,
        ) -> PortFuture<'a, Result<HoldGuard, MoneyRefusal>> {
            self.observed_facts
                .lock()
                .expect("observed money facts lock")
                .push((
                    facts.model.as_str().to_owned(),
                    facts.speed.as_ref().map(|speed| speed.as_str().to_owned()),
                ));
            let record = Arc::clone(&self.record);
            let reserved = self.reserved;
            let call_index = {
                let mut record = record.lock().expect("money record lock");
                record.hold_calls += 1;
                record.hold_calls
            };
            let refuse = self.refuse || self.refuse_on_call == Some(call_index);
            let order = Arc::clone(&self.order);
            Box::pin(async move {
                YieldOnce::new(()).await;
                if refuse {
                    record.lock().expect("money record lock").refusals += 1;
                    return Err(MoneyRefusal::Ceiling);
                }
                {
                    let mut record = record.lock().expect("money record lock");
                    record.acknowledgements += 1;
                    record.acknowledged_ids.push(call_index);
                }
                order.lock().expect("order lock").push("hold-acked");
                let settlement_record = Arc::clone(&record);
                let settlement_order = Arc::clone(&order);
                Ok(HoldGuard::new(call_index, reserved, move |settlement| {
                    settlement_order.lock().expect("order lock").push("settle");
                    settlement_record
                        .lock()
                        .expect("money record lock")
                        .settlements
                        .push(settlement);
                }))
            })
        }
    }

    #[derive(Clone)]
    struct UpstreamDouble {
        sends: Arc<Mutex<usize>>,
        sent_bytes: Arc<Mutex<Vec<Vec<u8>>>>,
        sent_repairs: Arc<Mutex<Vec<Vec<RequestRepair>>>>,
        completed_sends: Arc<Mutex<usize>>,
        cancelled_sends: Arc<Mutex<usize>>,
        next_calls: Arc<Mutex<usize>>,
        script: Arc<Mutex<VecDeque<Result<UpstreamReply, UpstreamFailure>>>>,
        frames: Arc<Mutex<VecDeque<Result<UpstreamEvent, UpstreamFailure>>>>,
        order: Arc<Mutex<Vec<&'static str>>>,
    }

    impl UpstreamDouble {
        fn new(
            script: impl IntoIterator<Item = Result<UpstreamReply, UpstreamFailure>>,
            frames: impl IntoIterator<Item = Result<UpstreamEvent, UpstreamFailure>>,
        ) -> Self {
            Self {
                sends: Arc::new(Mutex::new(0)),
                sent_bytes: Arc::new(Mutex::new(Vec::new())),
                sent_repairs: Arc::new(Mutex::new(Vec::new())),
                completed_sends: Arc::new(Mutex::new(0)),
                cancelled_sends: Arc::new(Mutex::new(0)),
                next_calls: Arc::new(Mutex::new(0)),
                script: Arc::new(Mutex::new(script.into_iter().collect())),
                frames: Arc::new(Mutex::new(frames.into_iter().collect())),
                order: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn with_order(
            script: impl IntoIterator<Item = Result<UpstreamReply, UpstreamFailure>>,
            frames: impl IntoIterator<Item = Result<UpstreamEvent, UpstreamFailure>>,
            order: Arc<Mutex<Vec<&'static str>>>,
        ) -> Self {
            let mut upstream = Self::new(script, frames);
            upstream.order = order;
            upstream
        }

        fn remaining_sends(&self) -> usize {
            self.script.lock().expect("script lock").len()
        }

        fn next_call_count(&self) -> usize {
            *self.next_calls.lock().expect("next call count lock")
        }

        fn sent_bytes(&self) -> Vec<Vec<u8>> {
            self.sent_bytes.lock().expect("sent bytes lock").clone()
        }

        fn sent_repairs(&self) -> Vec<Vec<RequestRepair>> {
            self.sent_repairs.lock().expect("sent repairs lock").clone()
        }
    }

    impl UpstreamPort for UpstreamDouble {
        fn send<'a>(
            &'a mut self,
            _lease: &'a Lease,
            bytes: &'a [u8],
            repairs: &'a [RequestRepair],
        ) -> PortFuture<'a, Result<UpstreamReply, UpstreamFailure>> {
            *self.sends.lock().expect("send count lock") += 1;
            self.sent_bytes
                .lock()
                .expect("sent bytes lock")
                .push(bytes.to_vec());
            self.sent_repairs
                .lock()
                .expect("sent repairs lock")
                .push(repairs.to_vec());
            let completed = Arc::clone(&self.completed_sends);
            let cancelled = Arc::clone(&self.cancelled_sends);
            let script = Arc::clone(&self.script);
            let order = Arc::clone(&self.order);
            Box::pin(async move {
                let mut lifecycle = SendLifecycle {
                    completed,
                    cancelled,
                    done: false,
                };
                YieldOnce::new(()).await;
                order.lock().expect("order lock").push("send");
                lifecycle.complete();
                script
                    .lock()
                    .expect("script lock")
                    .pop_front()
                    .unwrap_or(Err(UpstreamFailure::Unknown))
            })
        }

        fn next<'a>(&'a mut self) -> PortFuture<'a, Result<UpstreamEvent, UpstreamFailure>> {
            *self.next_calls.lock().expect("next call count lock") += 1;
            let frames = Arc::clone(&self.frames);
            Box::pin(async move {
                YieldOnce::new(()).await;
                frames
                    .lock()
                    .expect("frame lock")
                    .pop_front()
                    .unwrap_or(Ok(UpstreamEvent::End))
            })
        }
    }

    struct SendLifecycle {
        completed: Arc<Mutex<usize>>,
        cancelled: Arc<Mutex<usize>>,
        done: bool,
    }

    impl SendLifecycle {
        fn complete(&mut self) {
            *self.completed.lock().expect("completed count lock") += 1;
            self.done = true;
        }
    }

    impl Drop for SendLifecycle {
        fn drop(&mut self) {
            if !self.done {
                *self.cancelled.lock().expect("cancelled count lock") += 1;
            }
        }
    }

    #[derive(Default)]
    struct TimerDouble;

    impl TimerPort for TimerDouble {
        fn wait<'a>(&'a mut self, _until: Tick) -> PortFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    #[derive(Clone)]
    struct WireDouble {
        verdicts: Arc<Mutex<VecDeque<Verdict>>>,
        classified_bodies: Arc<Mutex<Vec<Vec<u8>>>>,
        edited_bodies: Arc<Mutex<Vec<Vec<u8>>>>,
        rendered_facts: Arc<Mutex<Vec<ObservedRequestFacts>>>,
        scanned_frames: Arc<Mutex<Vec<Vec<u8>>>>,
        asked_edits: Arc<Mutex<Vec<Vec<WireEdit>>>>,
        fixed_edit_body: Option<Vec<u8>>,
        failing_edit: bool,
    }

    impl WireDouble {
        fn new(verdicts: impl IntoIterator<Item = Verdict>) -> Self {
            Self {
                verdicts: Arc::new(Mutex::new(verdicts.into_iter().collect())),
                classified_bodies: Arc::new(Mutex::new(Vec::new())),
                edited_bodies: Arc::new(Mutex::new(Vec::new())),
                rendered_facts: Arc::new(Mutex::new(Vec::new())),
                scanned_frames: Arc::new(Mutex::new(Vec::new())),
                asked_edits: Arc::new(Mutex::new(Vec::new())),
                fixed_edit_body: None,
                failing_edit: false,
            }
        }

        fn with_fixed_edit_body(
            verdicts: impl IntoIterator<Item = Verdict>,
            fixed_edit_body: &[u8],
        ) -> Self {
            let mut wire = Self::new(verdicts);
            wire.fixed_edit_body = Some(fixed_edit_body.to_vec());
            wire
        }

        /// A double whose `edit` refuses every edit.
        fn with_failing_edit(verdicts: impl IntoIterator<Item = Verdict>) -> Self {
            let mut wire = Self::new(verdicts);
            wire.failing_edit = true;
            wire
        }

        fn classified_bodies(&self) -> Vec<Vec<u8>> {
            self.classified_bodies
                .lock()
                .expect("classified bodies lock")
                .clone()
        }

        fn edited_bodies(&self) -> Vec<Vec<u8>> {
            self.edited_bodies
                .lock()
                .expect("edited bodies lock")
                .clone()
        }

        fn rendered_facts(&self) -> Vec<ObservedRequestFacts> {
            self.rendered_facts
                .lock()
                .expect("rendered facts lock")
                .clone()
        }

        fn scanned_frames(&self) -> Vec<Vec<u8>> {
            self.scanned_frames
                .lock()
                .expect("scanned frames lock")
                .clone()
        }

        /// The edits of each `edit` call, in the order the driver asked.
        fn asked_edits(&self) -> Vec<Vec<WireEdit>> {
            self.asked_edits.lock().expect("asked edits lock").clone()
        }
    }

    impl WireAdapter for WireDouble {
        fn render(
            &self,
            facts: &RequestFacts,
            body: &[u8],
            output: &mut Vec<u8>,
        ) -> Result<(), WireError> {
            self.rendered_facts
                .lock()
                .expect("rendered facts lock")
                .push((
                    facts.model.as_str().to_owned(),
                    facts.speed.as_ref().map(|speed| speed.as_str().to_owned()),
                ));
            output.extend_from_slice(body);
            Ok(())
        }

        fn classify(&self, _response: &ResponseFacts, body: &[u8]) -> Result<Verdict, WireError> {
            self.classified_bodies
                .lock()
                .expect("classified bodies lock")
                .push(body.to_vec());
            if body == b"balance marker" {
                return Ok(Verdict::BalanceExhausted);
            }
            self.verdicts
                .lock()
                .expect("verdict lock")
                .pop_front()
                .ok_or(WireError::InvalidResponse)
        }

        fn scan(&self, frame: &[u8], facts: &mut StreamFacts) -> Result<(), WireError> {
            self.scanned_frames
                .lock()
                .expect("scanned frames lock")
                .push(frame.to_vec());
            facts.first_event = Some(StreamMarker::MessageStart);
            facts.end_event = Some(StreamMarker::MessageStop);
            facts.terminal = Some(TerminalEvent::Complete);
            facts.committed = true;
            if frame == b"known" {
                facts.usage = UsageFacts::Known {
                    input_tokens: 3,
                    output_tokens: 2,
                    cache_read_tokens: None,
                    cache_creation_tokens: None,
                };
            }
            Ok(())
        }

        fn edit(
            &self,
            _facts: &RequestFacts,
            body: &[u8],
            edits: &[WireEdit],
            output: &mut Vec<u8>,
        ) -> Result<(), WireError> {
            self.asked_edits
                .lock()
                .expect("asked edits lock")
                .push(edits.to_vec());
            output.clear();
            if self.failing_edit {
                return Err(WireError::InvalidRequest);
            }
            if let Some(fixed_edit_body) = &self.fixed_edit_body {
                output.extend_from_slice(fixed_edit_body);
                self.edited_bodies
                    .lock()
                    .expect("edited bodies lock")
                    .push(output.clone());
                return Ok(());
            }
            output.extend_from_slice(body);
            for edit in edits {
                output.extend_from_slice(match edit {
                    WireEdit::Model(_) => b"|model".as_slice(),
                    WireEdit::RemoveSpeed => b"|speed".as_slice(),
                    WireEdit::MaxTokens(_) => b"|max-tokens".as_slice(),
                    WireEdit::MaxOutputTokens(_) => b"|max-output".as_slice(),
                });
            }
            self.edited_bodies
                .lock()
                .expect("edited bodies lock")
                .push(output.clone());
            Ok(())
        }
    }

    struct YieldOnce<T> {
        value: Option<T>,
        yielded: bool,
    }

    impl<T> YieldOnce<T> {
        fn new(value: T) -> Self {
            Self {
                value: Some(value),
                yielded: false,
            }
        }
    }

    impl<T: Unpin> Future for YieldOnce<T> {
        type Output = T;

        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            if !self.yielded {
                self.yielded = true;
                Poll::Pending
            } else {
                Poll::Ready(self.value.take().expect("yield-once value"))
            }
        }
    }

    fn noop_waker() -> Waker {
        futures_util::task::noop_waker()
    }

    fn facts() -> RequestFacts {
        RequestFacts::from_body(br#"{"model":"model","stream":true}"#, RequestClass::Main)
            .expect("facts")
    }

    fn request<'a>(facts: &'a RequestFacts, class: ProviderClass) -> AttemptRequest<'a> {
        AttemptRequest {
            facts,
            body: br#"{"model":"model","stream":true}"#,
            class,
            replay_safe: true,
            provider_executed_tool: false,
            max_replays: 2,
            request_budget: 4,
            known_zero_statuses: &[],
            advertises_long_context_beta: false,
            fast_mode: false,
            model_without_long_context_suffix: &facts.model,
            retain_frames: true,
        }
    }

    fn machine() -> AttemptMachine {
        AttemptMachine::new(4).expect("attempt budget")
    }

    fn reply(status: u16) -> Result<UpstreamReply, UpstreamFailure> {
        Ok(UpstreamReply {
            response: ResponseFacts {
                status,
                retry_after_ms: None,
            },
            body: Vec::new(),
        })
    }

    #[test]
    fn the_wire_adapter_classifies_the_reply_body_the_port_hands_over() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(false, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new(
            [Ok(UpstreamReply {
                response: ResponseFacts {
                    status: 403,
                    retry_after_ms: None,
                },
                body: b"balance marker".to_vec(),
            })],
            [],
        );
        let mut timer = TimerDouble;
        let wire = WireDouble::new([]);
        let report = poll_to_ready(run_attempt(
            AttemptMachine::new(1).expect("attempt budget"),
            request(&request_facts, ProviderClass::Metered),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("body classification");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::UpstreamError));
        assert_eq!(wire.classified_bodies(), vec![b"balance marker".to_vec()]);
    }

    fn full_driver<'a>(
        facts: &'a RequestFacts,
        lease: &'a mut LeaseDouble,
        money: &'a mut MoneyDouble,
        upstream: &'a mut UpstreamDouble,
        timer: &'a mut TimerDouble,
        wire: &'a WireDouble,
    ) -> impl Future<Output = Result<DriverReport, DriverError>> + 'a {
        run_attempt(
            machine(),
            request(facts, ProviderClass::Subscription),
            lease,
            money,
            upstream,
            timer,
            wire,
        )
    }

    fn drop_script() -> (LeaseDouble, MoneyDouble, UpstreamDouble, TimerDouble) {
        let order = Arc::new(Mutex::new(Vec::new()));
        (
            LeaseDouble::new(true, [true, true]),
            MoneyDouble::with_order(100, Arc::clone(&order)),
            UpstreamDouble::with_order(
                [reply(429), Err(UpstreamFailure::BeforeBytes), reply(200)],
                [Ok(UpstreamEvent::End)],
                order,
            ),
            TimerDouble,
        )
    }

    #[derive(Clone, Copy)]
    enum SettlementScenario {
        Rotate,
        Replay,
        RetryableDenied,
        KnownEnd,
        UnknownEnd,
        KnownUpstreamError,
        KnownThenDeadline,
        ClientGone,
        PostCommitDeadline,
        DeadlineBeforeBytes,
        RefuseBeforeHold,
        Unpaid,
        Drop,
    }

    fn run_settlement_scenario(
        scenario: SettlementScenario,
        request_facts: &RequestFacts,
    ) -> (
        Option<Result<DriverReport, DriverError>>,
        MoneyRecord,
        LeaseRecord,
    ) {
        let paid = !matches!(scenario, SettlementScenario::Unpaid);
        let admitted = !matches!(scenario, SettlementScenario::RefuseBeforeHold);
        let grants = if admitted {
            vec![true, true]
        } else {
            vec![false]
        };
        let mut lease = LeaseDouble::new(paid, grants);
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut money = MoneyDouble::with_order(100, Arc::clone(&order));
        let (script, frames, verdicts) = match scenario {
            SettlementScenario::Rotate => (
                vec![reply(429), reply(200)],
                vec![Ok(UpstreamEvent::End)],
                vec![Verdict::RateLimited, Verdict::Accepted],
            ),
            SettlementScenario::Replay => (
                vec![Err(UpstreamFailure::BeforeBytes), reply(200)],
                vec![Ok(UpstreamEvent::End)],
                vec![Verdict::Accepted],
            ),
            SettlementScenario::RetryableDenied => (
                vec![reply(500)],
                Vec::new(),
                vec![Verdict::RetryableFailure],
            ),
            SettlementScenario::KnownEnd => (
                vec![reply(200)],
                vec![
                    Ok(UpstreamEvent::Frame(b"known".to_vec())),
                    Ok(UpstreamEvent::End),
                ],
                vec![Verdict::Accepted],
            ),
            SettlementScenario::UnknownEnd
            | SettlementScenario::PostCommitDeadline
            | SettlementScenario::Unpaid => (
                vec![reply(200)],
                if matches!(scenario, SettlementScenario::PostCommitDeadline) {
                    vec![Ok(UpstreamEvent::Deadline), Ok(UpstreamEvent::End)]
                } else {
                    vec![Ok(UpstreamEvent::End)]
                },
                vec![Verdict::Accepted],
            ),
            SettlementScenario::KnownThenDeadline => (
                vec![reply(200)],
                vec![
                    Ok(UpstreamEvent::Frame(b"known".to_vec())),
                    Ok(UpstreamEvent::Deadline),
                ],
                vec![Verdict::Accepted],
            ),
            SettlementScenario::KnownUpstreamError => (
                vec![reply(200)],
                vec![
                    Ok(UpstreamEvent::Frame(b"known".to_vec())),
                    Ok(UpstreamEvent::TransportError),
                ],
                vec![Verdict::Accepted],
            ),
            SettlementScenario::ClientGone => (
                vec![reply(200)],
                vec![
                    Ok(UpstreamEvent::Frame(b"known".to_vec())),
                    Ok(UpstreamEvent::ClientGone),
                ],
                vec![Verdict::Accepted],
            ),
            SettlementScenario::DeadlineBeforeBytes => {
                (vec![Err(UpstreamFailure::Deadline)], Vec::new(), Vec::new())
            }
            SettlementScenario::RefuseBeforeHold => (Vec::new(), Vec::new(), Vec::new()),
            SettlementScenario::Drop => (
                vec![reply(200)],
                vec![Ok(UpstreamEvent::End)],
                vec![Verdict::Accepted],
            ),
        };
        let mut upstream = UpstreamDouble::with_order(script, frames, Arc::clone(&order));
        let mut timer = TimerDouble;
        let mut attempt_request = request(
            request_facts,
            if matches!(scenario, SettlementScenario::RetryableDenied) {
                ProviderClass::Metered
            } else {
                ProviderClass::Subscription
            },
        );
        if matches!(scenario, SettlementScenario::RetryableDenied) {
            attempt_request.max_replays = 0;
        }
        let wire = WireDouble::new(verdicts);
        let result = if matches!(scenario, SettlementScenario::Drop) {
            let mut future = Box::pin(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ));
            let waker = noop_waker();
            let mut cx = Context::from_waker(&waker);
            loop {
                match future.as_mut().poll(&mut cx) {
                    Poll::Pending => {
                        if order.lock().expect("order lock").contains(&"hold-acked") {
                            break;
                        }
                    }
                    Poll::Ready(result) => panic!("drop scenario completed: {result:?}"),
                }
            }
            drop(future);
            None
        } else {
            Some(poll_to_ready(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            )))
        };
        let money_record = money.record.lock().expect("money record").clone();
        let lease_record = lease.record.lock().expect("lease record").clone();
        (result, money_record, lease_record)
    }

    #[test]
    fn drop_at_each_await_releases_lease_and_settles_holds() {
        let request_facts = facts();
        let (mut lease, mut money, mut upstream, mut timer) = drop_script();
        let wire = WireDouble::new([Verdict::RateLimited, Verdict::Accepted]);
        let mut future = Box::pin(full_driver(
            &request_facts,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut pending_points = 0_usize;
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Pending => pending_points += 1,
                Poll::Ready(result) => {
                    result.expect("full driver");
                    break;
                }
            }
        }
        assert!(pending_points > 0, "driver must expose await drop points");
        println!("drop points: {pending_points}");
        drop(future);

        let mut hold_drop_points = 0_usize;
        for drop_after in 0..=pending_points {
            let (mut lease, mut money, mut upstream, mut timer) = drop_script();
            let wire = WireDouble::new([Verdict::RateLimited, Verdict::Accepted]);
            let sends_counter = Arc::clone(&upstream.sends);
            let mut future = Box::pin(full_driver(
                &request_facts,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ));
            let mut polls = 0;
            while polls < drop_after {
                assert!(matches!(future.as_mut().poll(&mut cx), Poll::Pending));
                polls += 1;
            }
            let sends_before_drop = *sends_counter.lock().expect("send count");
            drop(future);
            let lease_record = lease.record.lock().expect("lease record").clone();
            let money_record = money.record.lock().expect("money record").clone();
            assert_eq!(
                lease_record.acquisitions,
                lease_record.releases.len(),
                "drop point {drop_after} releases each acquired lease"
            );
            let in_flight_holds = money_record
                .hold_calls
                .saturating_sub(money_record.acknowledgements + money_record.refusals);
            assert!(
                in_flight_holds <= 1,
                "drop point {drop_after} leaves at most one hold acknowledgement pending"
            );
            if in_flight_holds == 1 {
                hold_drop_points += 1;
            }
            assert_eq!(
                money_record.acknowledged_ids.len(),
                money_record.settlements.len(),
                "drop point {drop_after} settles each acknowledged hold exactly once"
            );
            let mut acknowledged_ids = money_record.acknowledged_ids.clone();
            acknowledged_ids.sort_unstable();
            let mut settled_ids = money_record
                .settlements
                .iter()
                .map(|record| record.hold_id)
                .collect::<Vec<_>>();
            settled_ids.sort_unstable();
            assert_eq!(
                acknowledged_ids, settled_ids,
                "drop point {drop_after} names every settled hold exactly once"
            );
            assert!(
                money_record
                    .settlements
                    .iter()
                    .filter(|record| record.site == SettlementSite::GuardDrop)
                    .count()
                    <= 1,
                "drop point {drop_after} emits one guard-drop record for the live hold"
            );
            assert!(
                money_record.settlements.iter().all(|record| {
                    record.amount == SettlementAmount::Reserved && record.reserved == 100
                }),
                "drop point {drop_after} retains unknown liability"
            );
            let sends = *upstream.sends.lock().expect("send count");
            let completed_sends = *upstream.completed_sends.lock().expect("send count");
            let cancelled_sends = *upstream.cancelled_sends.lock().expect("send count");
            assert_eq!(
                sends,
                completed_sends + cancelled_sends,
                "drop point {drop_after} has no send future left after the drop"
            );
            assert_eq!(
                sends, sends_before_drop,
                "drop point {drop_after} sends nothing after the future is dropped"
            );
        }
        println!("drop points inside hold acknowledgement: {hold_drop_points}");
        assert!(
            hold_drop_points > 0,
            "the cancellation harness must drop inside hold() before acknowledgement"
        );
    }

    #[test]
    fn paid_hold_ack_precedes_each_dispatch() {
        let request_facts = facts();
        let (mut lease, mut money, mut upstream, mut timer) = drop_script();
        let wire = WireDouble::new([Verdict::RateLimited, Verdict::Accepted]);
        let report = poll_to_ready(full_driver(
            &request_facts,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ));
        let report = report.expect("full driver");
        assert_eq!(report.response.map(|response| response.status), Some(200));
        assert!(report.body.is_empty());
        assert!(report.frames.is_empty());
        assert_eq!(report.facts.terminal, Some(TerminalEvent::StreamEnd));
        let money_record = money.record.lock().expect("money record").clone();
        assert_eq!(money_record.hold_calls, 3);
        assert_eq!(money_record.acknowledgements, 3);
        assert_eq!(money_record.acknowledged_ids, vec![1, 2, 3]);
        assert_eq!(
            money_record
                .settlements
                .iter()
                .map(|record| record.hold_id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(
            *upstream.completed_sends.lock().expect("send count"),
            3,
            "one dispatch for the initial attempt, replay, and rotation"
        );
        assert_eq!(
            *money.order.lock().expect("order lock"),
            vec![
                "hold-acked",
                "send",
                "settle",
                "hold-acked",
                "send",
                "settle",
                "hold-acked",
                "send",
                "settle",
            ]
        );
        let order = money.order.lock().expect("order lock").clone();
        for window in order.windows(2) {
            if window[0] == "settle" {
                assert_eq!(window[1], "hold-acked");
            }
        }
    }

    #[test]
    fn unpaid_lease_takes_no_hold() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(false, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new([reply(200)], [Ok(UpstreamEvent::End)]);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Metered),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("unpaid driver");
        assert_eq!(money.record.lock().expect("money record").hold_calls, 0);
        assert_eq!(*upstream.sends.lock().expect("send count"), 1);
    }

    #[test]
    fn refused_admission_sends_nothing_and_takes_no_hold() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [false]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new([], []);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([]);
        let error = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect_err("admission refusal must be returned");
        assert!(matches!(error, DriverError::Admission(Refusal { .. })));
        assert_eq!(money.record.lock().expect("money record").hold_calls, 0);
        assert_eq!(*upstream.sends.lock().expect("send count"), 0);
        let record = lease.record.lock().expect("lease record");
        assert_eq!(record.acquisitions, 0);
        assert!(record.releases.is_empty());
    }

    #[test]
    fn a_third_acquisition_excludes_both_accounts_already_used() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true, true, true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new(
            [reply(429), reply(429), reply(200)],
            [Ok(UpstreamEvent::End)],
        );
        let mut timer = TimerDouble;
        let wire = WireDouble::new([
            Verdict::RateLimited,
            Verdict::RateLimited,
            Verdict::Accepted,
        ]);
        poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("full driver");
        let record = lease.record.lock().expect("lease record").clone();
        assert_eq!(record.exclusions.len(), 3);
        assert!(record.exclusions[0].is_empty());
        assert_eq!(
            record.exclusions[1],
            vec![AccountRef::new("acct-1").expect("account")]
        );
        assert_eq!(
            record.exclusions[2],
            vec![
                AccountRef::new("acct-1").expect("account"),
                AccountRef::new("acct-2").expect("account"),
            ]
        );
    }

    #[test]
    fn refused_hold_sends_nothing_and_releases_the_lease() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        money.refuse = true;
        let mut upstream = UpstreamDouble::new([], []);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([]);
        let error = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect_err("hold refusal must be returned");
        assert_eq!(error, DriverError::Money(MoneyRefusal::Ceiling));
        assert_eq!(*upstream.sends.lock().expect("send count"), 0);
        let record = lease.record.lock().expect("lease record");
        assert_eq!(record.acquisitions, 1);
        assert_eq!(record.releases.len(), 1);
        assert_eq!(record.releases, vec![LeaseOutcome::Cancelled]);
    }

    #[test]
    fn refused_rotation_hold_keeps_the_previous_settlement() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true, true]);
        let mut money = MoneyDouble::new(100);
        money.refuse_on_call = Some(2);
        let mut upstream = UpstreamDouble::new([reply(429)], []);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::RateLimited]);
        let error = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect_err("the second hold refusal must reach the caller");
        assert_eq!(error, DriverError::Money(MoneyRefusal::Ceiling));
        let money_record = money.record.lock().expect("money record").clone();
        assert_eq!(money_record.hold_calls, 2);
        assert_eq!(money_record.acknowledgements, 1);
        assert_eq!(money_record.refusals, 1);
        assert_eq!(money_record.settlements.len(), 1);
        assert_eq!(money_record.settlements[0].site, SettlementSite::Explicit);
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 1);
        let lease_record = lease.record.lock().expect("lease record");
        assert_eq!(lease_record.acquisitions, 2);
        assert_eq!(lease_record.releases.len(), 2);
        assert_eq!(
            lease_record.releases,
            vec![LeaseOutcome::Failed, LeaseOutcome::Cancelled]
        );
    }

    #[test]
    fn send_deadline_settles_the_hold_and_returns_a_refusal() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new([Err(UpstreamFailure::Deadline)], []);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("deadline refusal");
        assert!(matches!(
            report.refusal.map(|refusal| refusal.reason),
            Some(hv_inference::admission::owner::core::RefusalReason::Deadline)
        ));
        assert_eq!(
            money.record.lock().expect("money record").settlements.len(),
            1
        );
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 1);
    }

    #[test]
    fn committed_transport_error_settles_scanned_facts() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new(
            [reply(200)],
            [
                Ok(UpstreamEvent::Frame(b"frame".to_vec())),
                Ok(UpstreamEvent::TransportError),
            ],
        );
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("transport settlement");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::UpstreamError));
        assert_eq!(report.frames, vec![b"frame".to_vec()]);
        assert_eq!(
            money.record.lock().expect("money record").settlements.len(),
            1
        );
        assert_eq!(
            money.record.lock().expect("money record").settlements[0].amount,
            SettlementAmount::Reserved
        );
    }

    #[test]
    fn committed_upstream_error_keeps_the_reserved_hold_and_reports_the_scanned_usage() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new(
            [reply(200)],
            [
                Ok(UpstreamEvent::Frame(b"known".to_vec())),
                Ok(UpstreamEvent::TransportError),
            ],
        );
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("known usage upstream error");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::UpstreamError));
        assert!(matches!(report.facts.usage, UsageFacts::Known { .. }));
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 1);
        // The money owner's ruling: a stream cut after commitment is not a
        // definitive end. The usage scanned so far is a lower bound; it stays
        // in the report and is never the price.
        assert_eq!(
            settlements[0].amount,
            SettlementAmount::Reserved,
            "OBSERVED {:?}; EXPECTED the reserved amount for a cut stream",
            settlements[0]
        );
        assert_eq!(settlements[0].site, SettlementSite::Explicit);
    }

    #[test]
    fn committed_stream_end_settles_known_usage_exactly() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new(
            [reply(200)],
            [
                Ok(UpstreamEvent::Frame(b"known".to_vec())),
                Ok(UpstreamEvent::End),
            ],
        );
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("known usage settlement");
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 1);
        assert_eq!(settlements[0].amount, SettlementAmount::Exact);
        assert_eq!(settlements[0].site, SettlementSite::Explicit);
        assert!(matches!(
            settlements[0].facts.usage,
            UsageFacts::Known {
                input_tokens: 3,
                output_tokens: 2,
                ..
            }
        ));
    }

    #[test]
    fn committed_client_gone_settles_at_reserved_even_with_scanned_usage() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new(
            [reply(200)],
            [
                Ok(UpstreamEvent::Frame(b"known".to_vec())),
                Ok(UpstreamEvent::ClientGone),
            ],
        );
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("client cancellation settlement");
        assert_eq!(report.refusal, None);
        assert_eq!(report.facts.usage, UsageFacts::Unknown);
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 1);
        assert_eq!(settlements[0].amount, SettlementAmount::Reserved);
        assert_eq!(settlements[0].site, SettlementSite::Explicit);
        assert_eq!(
            settlements[0].facts.terminal,
            Some(TerminalEvent::ClientGone)
        );
        assert_eq!(*upstream.sends.lock().expect("send count"), 1);
    }

    #[test]
    fn frames_not_retained_leave_the_report_empty_and_every_frame_is_still_scanned() {
        let sent = [b"first".to_vec(), b"known".to_vec(), b"last".to_vec()];
        for (retain_frames, kept) in [(false, Vec::new()), (true, sent.to_vec())] {
            let request_facts = facts();
            let mut lease = LeaseDouble::new(true, [true]);
            let mut money = MoneyDouble::new(100);
            let mut upstream = UpstreamDouble::new(
                [reply(200)],
                [
                    Ok(UpstreamEvent::Frame(sent[0].clone())),
                    Ok(UpstreamEvent::Frame(sent[1].clone())),
                    Ok(UpstreamEvent::Frame(sent[2].clone())),
                    Ok(UpstreamEvent::End),
                ],
            );
            let mut timer = TimerDouble;
            let wire = WireDouble::new([Verdict::Accepted]);
            let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
            attempt_request.retain_frames = retain_frames;
            let report = poll_to_ready(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ))
            .expect("streamed answer");
            assert_eq!(report.frames, kept, "retain_frames = {retain_frames}");
            assert_eq!(
                wire.scanned_frames(),
                sent.to_vec(),
                "retain_frames = {retain_frames}"
            );
            let known = UsageFacts::Known {
                input_tokens: 3,
                output_tokens: 2,
                cache_read_tokens: None,
                cache_creation_tokens: None,
            };
            assert_eq!(report.facts.usage, known, "retain_frames = {retain_frames}");
            let settlements = money
                .record
                .lock()
                .expect("money record")
                .settlements
                .clone();
            assert_eq!(settlements.len(), 1, "retain_frames = {retain_frames}");
            assert_eq!(
                settlements[0].facts.usage, known,
                "retain_frames = {retain_frames}"
            );
        }
    }

    #[test]
    fn a_deadline_from_the_port_after_commitment_ends_as_an_upstream_error() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream =
            UpstreamDouble::new([reply(200)], [Ok(UpstreamEvent::Frame(b"known".to_vec()))]);
        upstream
            .frames
            .lock()
            .expect("frame lock")
            .push_back(Err(UpstreamFailure::Deadline));
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("post-commit deadline becomes an upstream error");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::UpstreamError));
        assert!(matches!(report.facts.usage, UsageFacts::Known { .. }));
        assert_eq!(report.refusal, None);
        assert_eq!(report.terminal_settlements, 1);
        assert_eq!(upstream.next_call_count(), 2);
        let money_record = money.record.lock().expect("money record").clone();
        assert_eq!(
            money_record.settlements.len(),
            1,
            "OBSERVED {:?}; EXPECTED one settlement for the one hold",
            money_record.settlements
        );
        assert_eq!(
            money_record.settlements[0].amount,
            SettlementAmount::Reserved,
            "OBSERVED {:?}; EXPECTED the reserved amount: usage scanned before a deadline is a lower bound",
            money_record.settlements[0]
        );
        assert_eq!(money_record.settlements[0].site, SettlementSite::Explicit);

        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let upstream = UpstreamDouble::new([reply(200)], [Ok(UpstreamEvent::Deadline)]);
        let mut upstream = upstream;
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("post-commit deadline event becomes an upstream error");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::UpstreamError));
        assert_eq!(report.facts.usage, UsageFacts::Unknown);
        assert_eq!(report.refusal, None);
        assert_eq!(report.terminal_settlements, 1);
        assert_eq!(upstream.next_call_count(), 1);
        let money_record = money.record.lock().expect("money record").clone();
        assert_eq!(
            money_record.settlements.len(),
            1,
            "OBSERVED {:?}; EXPECTED one settlement for the one hold",
            money_record.settlements
        );
        assert_eq!(
            money_record.settlements[0].amount,
            SettlementAmount::Reserved,
            "OBSERVED {:?}; EXPECTED the reserved amount when nothing was scanned",
            money_record.settlements[0]
        );
        assert_eq!(money_record.settlements[0].site, SettlementSite::Explicit);
    }

    #[test]
    fn a_rotation_without_budget_still_releases_the_lease_with_the_machines_outcome() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new([reply(429)], []);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::RateLimited]);
        let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
        attempt_request.request_budget = 1;
        poll_to_ready(run_attempt(
            AttemptMachine::new(4).expect("attempt budget"),
            attempt_request,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("rotation without request budget");
        let lease_record = lease.record.lock().expect("lease record");
        assert_eq!(lease_record.releases, vec![LeaseOutcome::Failed]);
    }

    #[test]
    fn transport_error_before_headers_replays_with_the_same_lease_and_new_hold() {
        let request_facts = facts();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::with_order(100, Arc::clone(&order));
        let mut upstream = UpstreamDouble::with_order(
            [Err(UpstreamFailure::TransportError), reply(200)],
            [Ok(UpstreamEvent::End)],
            order,
        );
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::Accepted]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("transport error replay");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::StreamEnd));
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 2);
        let lease_record = lease.record.lock().expect("lease record");
        assert_eq!(lease_record.acquisitions, 1);
        assert_eq!(lease_record.releases.len(), 1);
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 2);
        assert_eq!(settlements[0].hold_id, 1);
        assert_eq!(settlements[1].hold_id, 2);
        assert!(settlements
            .iter()
            .all(|record| record.amount == SettlementAmount::Reserved));
    }

    #[test]
    fn a_repair_sends_again_on_the_same_lease_with_the_adapters_edit() {
        let request_facts = facts();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::with_order(100, Arc::clone(&order));
        let mut upstream =
            UpstreamDouble::with_order([reply(400), reply(200)], [Ok(UpstreamEvent::End)], order);
        let mut timer = TimerDouble;
        let wire = WireDouble::with_fixed_edit_body(
            [Verdict::LongContextRejected, Verdict::Accepted],
            br#"{"model":"edited-model","stream":true}"#,
        );
        let model_without_suffix = Name::new("model-without-suffix").expect("model");
        let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
        attempt_request.advertises_long_context_beta = true;
        attempt_request.model_without_long_context_suffix = &model_without_suffix;
        let report = poll_to_ready(run_attempt(
            machine(),
            attempt_request,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("long-context repair driver");
        assert_eq!(report.response.map(|response| response.status), Some(200));
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 2);
        assert_eq!(lease.record.lock().expect("lease record").acquisitions, 1);
        assert_eq!(
            upstream.sent_repairs(),
            vec![vec![], vec![RequestRepair::LongContext]]
        );
        assert_eq!(
            wire.asked_edits(),
            vec![vec![WireEdit::Model(model_without_suffix.clone())]],
            "the long-context repair asks for the request's model without its suffix"
        );
        let sent = upstream.sent_bytes();
        let edited = wire.edited_bodies();
        assert_eq!(edited.len(), 1);
        assert_eq!(sent[1], edited[0]);
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 2);
        assert_eq!(settlements[0].site, SettlementSite::Explicit);
        assert_eq!(settlements[0].amount, SettlementAmount::Reserved);
        assert_eq!(
            *money.order.lock().expect("order lock"),
            vec![
                "hold-acked",
                "send",
                "settle",
                "hold-acked",
                "send",
                "settle"
            ]
        );
    }

    #[test]
    fn a_fast_mode_repair_sends_again_on_the_same_lease_with_remove_speed() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new([reply(400), reply(200)], [Ok(UpstreamEvent::End)]);
        let mut timer = TimerDouble;
        let wire = WireDouble::with_fixed_edit_body(
            [Verdict::SpeedRejected, Verdict::Accepted],
            br#"{"model":"edited-model","stream":true}"#,
        );
        let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
        attempt_request.fast_mode = true;
        let report = poll_to_ready(run_attempt(
            machine(),
            attempt_request,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("fast-mode repair driver");
        assert_eq!(report.response.map(|response| response.status), Some(200));
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 2);
        assert_eq!(lease.record.lock().expect("lease record").acquisitions, 1);
        assert_eq!(
            upstream.sent_repairs(),
            vec![vec![], vec![RequestRepair::FastMode]]
        );
        assert_eq!(
            wire.asked_edits(),
            vec![vec![WireEdit::RemoveSpeed]],
            "the fast-mode repair asks for the speed member to be removed"
        );
        let sent = upstream.sent_bytes();
        let edited = wire.edited_bodies();
        assert_eq!(edited.len(), 1);
        assert_eq!(sent[1], edited[0]);
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 2);
        assert_eq!(settlements[0].site, SettlementSite::Explicit);
        assert_eq!(settlements[0].amount, SettlementAmount::Reserved);
    }

    #[test]
    fn after_a_repair_the_hold_and_the_render_get_the_facts_of_the_edited_body() {
        let fast_body = br#"{"model":"fast-model","stream":true,"speed":"fast"}"#;
        let fast_facts =
            RequestFacts::from_body(fast_body, RequestClass::Main).expect("fast facts");
        let mut fast_lease = LeaseDouble::new(true, [true]);
        let mut fast_money = MoneyDouble::new(100);
        let mut fast_upstream =
            UpstreamDouble::new([reply(400), reply(200)], [Ok(UpstreamEvent::End)]);
        let mut fast_timer = TimerDouble;
        let fast_wire = WireDouble::with_fixed_edit_body(
            [Verdict::SpeedRejected, Verdict::Accepted],
            br#"{"model":"edited-fast-model","stream":true}"#,
        );
        let mut fast_request = request(&fast_facts, ProviderClass::Subscription);
        fast_request.body = fast_body;
        fast_request.fast_mode = true;
        let report = poll_to_ready(run_attempt(
            machine(),
            fast_request,
            &mut fast_lease,
            &mut fast_money,
            &mut fast_upstream,
            &mut fast_timer,
            &fast_wire,
        ))
        .expect("fast-mode repair facts");
        assert_eq!(report.response.map(|response| response.status), Some(200));
        let expected_fast_facts = vec![
            ("fast-model".to_owned(), Some("fast".to_owned())),
            ("edited-fast-model".to_owned(), None),
        ];
        assert_eq!(fast_money.observed_facts(), expected_fast_facts);
        assert_eq!(fast_wire.rendered_facts(), expected_fast_facts);

        let long_body = br#"{"model":"long-model-1m","stream":true}"#;
        let long_facts =
            RequestFacts::from_body(long_body, RequestClass::Main).expect("long facts");
        let long_model_without_suffix = Name::new("long-model").expect("long model");
        let mut long_lease = LeaseDouble::new(true, [true]);
        let mut long_money = MoneyDouble::new(100);
        let mut long_upstream =
            UpstreamDouble::new([reply(400), reply(200)], [Ok(UpstreamEvent::End)]);
        let mut long_timer = TimerDouble;
        let long_wire = WireDouble::with_fixed_edit_body(
            [Verdict::LongContextRejected, Verdict::Accepted],
            br#"{"model":"long-model","stream":true}"#,
        );
        let mut long_request = request(&long_facts, ProviderClass::Subscription);
        long_request.body = long_body;
        long_request.advertises_long_context_beta = true;
        long_request.model_without_long_context_suffix = &long_model_without_suffix;
        let report = poll_to_ready(run_attempt(
            machine(),
            long_request,
            &mut long_lease,
            &mut long_money,
            &mut long_upstream,
            &mut long_timer,
            &long_wire,
        ))
        .expect("long-context repair facts");
        assert_eq!(report.response.map(|response| response.status), Some(200));
        let expected_long_facts = vec![
            ("long-model-1m".to_owned(), None),
            ("long-model".to_owned(), None),
        ];
        assert_eq!(long_money.observed_facts(), expected_long_facts);
        assert_eq!(long_wire.rendered_facts(), expected_long_facts);
    }

    #[test]
    fn a_request_that_cannot_take_the_repair_ends_request_rejected_with_one_send() {
        let rows = [
            (Verdict::LongContextRejected, false, false),
            (Verdict::SpeedRejected, false, false),
        ];
        for (verdict, advertises_long_context_beta, fast_mode) in rows {
            let request_facts = facts();
            let mut lease = LeaseDouble::new(true, [true]);
            let mut money = MoneyDouble::new(100);
            let mut upstream = UpstreamDouble::new([reply(400)], []);
            let mut timer = TimerDouble;
            let wire = WireDouble::new([verdict]);
            let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
            attempt_request.advertises_long_context_beta = advertises_long_context_beta;
            attempt_request.fast_mode = fast_mode;
            let report = poll_to_ready(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ))
            .expect("request rejection report");
            assert_eq!(report.response.map(|response| response.status), Some(400));
            assert_eq!(*upstream.completed_sends.lock().expect("send count"), 1);
            assert_eq!(
                money.record.lock().expect("money record").settlements.len(),
                1
            );
        }
    }

    #[test]
    fn a_failed_repair_releases_the_lease_unknown_and_the_first_hold_stays_reserved() {
        // The provider answered the first send, so the lease is not cancelled:
        // its outcome is unknown, as after a render error. Two ways a repair
        // fails: the adapter refuses the edit, and the adapter's edited body
        // does not parse (the plain double appends a marker to the body).
        for (case, wire) in [
            (
                "the adapter refuses the edit",
                WireDouble::with_failing_edit([Verdict::SpeedRejected]),
            ),
            (
                "the edited body does not parse",
                WireDouble::new([Verdict::SpeedRejected]),
            ),
        ] {
            let request_facts = facts();
            let mut lease = LeaseDouble::new(true, [true]);
            let mut money = MoneyDouble::new(100);
            let mut upstream = UpstreamDouble::new([reply(400)], []);
            let mut timer = TimerDouble;
            let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
            attempt_request.fast_mode = true;
            let result = poll_to_ready(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ));
            assert_eq!(
                result,
                Err(DriverError::Wire(WireError::InvalidRequest)),
                "{case}"
            );
            assert_eq!(
                lease.record.lock().expect("lease record").releases,
                vec![LeaseOutcome::Unknown],
                "{case}"
            );
            let settlements = money
                .record
                .lock()
                .expect("money record")
                .settlements
                .clone();
            assert_eq!(settlements.len(), 1, "{case}");
            assert_eq!(settlements[0].site, SettlementSite::Explicit, "{case}");
            assert_eq!(settlements[0].amount, SettlementAmount::Reserved, "{case}");
            assert_eq!(
                *upstream.completed_sends.lock().expect("send count"),
                1,
                "{case}"
            );
        }
    }

    #[test]
    fn a_repair_counts_against_the_request_budget() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream = UpstreamDouble::new([reply(400)], []);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::LongContextRejected]);
        let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
        attempt_request.advertises_long_context_beta = true;
        attempt_request.request_budget = 1;
        let report = poll_to_ready(run_attempt(
            machine(),
            attempt_request,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("request budget report");
        assert_eq!(report.response.map(|response| response.status), Some(400));
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 1);
        assert!(wire.edited_bodies().is_empty());
        assert_eq!(
            money.record.lock().expect("money record").settlements.len(),
            1
        );
    }

    #[test]
    fn attempt_budget_stops_further_rotations() {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true, true, true, true]);
        let mut money = MoneyDouble::new(100);
        let mut upstream =
            UpstreamDouble::new([reply(429), reply(429), reply(429), reply(429)], []);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::RateLimited, Verdict::RateLimited]);
        let report = poll_to_ready(run_attempt(
            AttemptMachine::new(2).expect("attempt budget"),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("bounded rotation");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::UpstreamError));
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 2);
        assert_eq!(money.record.lock().expect("money record").hold_calls, 2);
        assert_eq!(report.terminal_settlements, 1);
        assert_eq!(upstream.remaining_sends(), 2);
    }

    #[test]
    fn known_usage_settles_at_exact_amount() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let callback_records = Arc::clone(&records);
        let hold = HoldGuard::new(1, 100, move |record| {
            callback_records.lock().expect("records lock").push(record);
        });
        hold.settle(StreamFacts {
            usage: UsageFacts::Known {
                input_tokens: 3,
                output_tokens: 2,
                cache_read_tokens: None,
                cache_creation_tokens: None,
            },
            terminal: Some(TerminalEvent::Complete),
            ..StreamFacts::default()
        });
        let records = records.lock().expect("records lock");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].hold_id, 1);
        assert_eq!(records[0].amount, SettlementAmount::Exact);
        assert_eq!(records[0].site, SettlementSite::Explicit);
    }

    // The rotation gate is the driver's own decision. These three closings
    // are not rows of the table below: a request that is not replay safe, a
    // spent request budget, and a retryable verdict on a status outside the
    // server range.
    #[test]
    fn the_retryable_failure_gate_also_closes_for_an_unsafe_replay_a_spent_budget_and_another_status(
    ) {
        let rows: [(&str, bool, u32, u16); 3] = [
            ("the request is not replay safe", false, 4, 500),
            ("the request budget is spent", true, 1, 500),
            ("the status is outside the server range", true, 4, 408),
        ];
        for (name, replay_safe, budget, status) in rows {
            let request_facts = facts();
            let mut lease = LeaseDouble::new(true, [true, true]);
            let mut money = MoneyDouble::new(100);
            let mut upstream =
                UpstreamDouble::new([reply(status), reply(200)], [Ok(UpstreamEvent::End)]);
            let mut timer = TimerDouble;
            let wire = WireDouble::new([Verdict::RetryableFailure, Verdict::Accepted]);
            let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
            attempt_request.replay_safe = replay_safe;
            attempt_request.request_budget = budget;
            let report = poll_to_ready(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ))
            .expect("the gated answer is returned");
            assert_eq!(
                report.response.map(|response| response.status),
                Some(status),
                "OBSERVED {:?} when {name}; EXPECTED the first answer returned",
                report.response
            );
            let sends = *upstream.completed_sends.lock().expect("send count");
            assert_eq!(
                sends, 1,
                "OBSERVED {sends} sends when {name}; EXPECTED no second dispatch"
            );
            let lease_record = lease.record.lock().expect("lease record").clone();
            assert_eq!(
                lease_record.acquisitions, 1,
                "OBSERVED {lease_record:?} when {name}; EXPECTED no second account"
            );
            let settlements = money
                .record
                .lock()
                .expect("money record")
                .settlements
                .clone();
            assert_eq!(
                settlements.len(),
                1,
                "OBSERVED {settlements:?} when {name}; EXPECTED one settlement"
            );
            assert_eq!(settlements[0].amount, SettlementAmount::Reserved, "{name}");
        }
        println!(
            "the_retryable_failure_gate_also_closes_for_an_unsafe_replay_a_spent_budget_and_another_status_cases={}",
            rows.len()
        );
    }

    #[test]
    fn retryable_failure_gate_requires_replay_safe_provider_and_budget() {
        for (name, class, replay_safe, provider_executed_tool, max_replays, budget) in [
            (
                "provider-executed tool",
                ProviderClass::Subscription,
                true,
                true,
                2,
                2,
            ),
            (
                "pay-per-token provider class",
                ProviderClass::Metered,
                true,
                false,
                2,
                2,
            ),
            (
                "replay budget reached",
                ProviderClass::Subscription,
                true,
                false,
                0,
                2,
            ),
        ] {
            let request_facts = facts();
            let mut lease = LeaseDouble::new(true, [true]);
            let mut money = MoneyDouble::new(100);
            let mut upstream = UpstreamDouble::new([reply(500)], []);
            let mut timer = TimerDouble;
            let wire = WireDouble::new([Verdict::RetryableFailure]);
            let mut request = request(&request_facts, class);
            request.replay_safe = replay_safe;
            request.provider_executed_tool = provider_executed_tool;
            request.max_replays = max_replays;
            request.request_budget = budget;
            let report = poll_to_ready(run_attempt(
                machine(),
                request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ))
            .expect("gated failure settles");
            assert_eq!(report.refusal, None, "{name} returns the upstream response");
            assert_eq!(
                *upstream.completed_sends.lock().expect("send count"),
                1,
                "{name} does not dispatch a second attempt"
            );
            let settlements = money
                .record
                .lock()
                .expect("money record")
                .settlements
                .clone();
            assert_eq!(settlements.len(), 1, "{name} settles once");
            assert_eq!(settlements[0].amount, SettlementAmount::Reserved, "{name}");
        }

        let request_facts = facts();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut lease = LeaseDouble::new(true, [true, true]);
        let mut money = MoneyDouble::with_order(100, Arc::clone(&order));
        let mut upstream =
            UpstreamDouble::with_order([reply(500), reply(200)], [Ok(UpstreamEvent::End)], order);
        let mut timer = TimerDouble;
        let wire = WireDouble::new([Verdict::RetryableFailure, Verdict::Accepted]);
        let report = poll_to_ready(run_attempt(
            machine(),
            request(&request_facts, ProviderClass::Subscription),
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("replay-safe subscription rotates on a retryable failure");
        assert_eq!(report.facts.terminal, Some(TerminalEvent::StreamEnd));
        assert_eq!(*upstream.completed_sends.lock().expect("send count"), 2);
        let money_record = money.record.lock().expect("money record").clone();
        assert_eq!(money_record.hold_calls, 2);
        assert_eq!(money_record.settlements.len(), 2);
        assert!(money_record
            .settlements
            .iter()
            .all(|record| record.amount == SettlementAmount::Reserved));
        assert_eq!(
            *money.order.lock().expect("order lock"),
            vec![
                "hold-acked",
                "send",
                "settle",
                "hold-acked",
                "send",
                "settle"
            ]
        );
    }

    #[test]
    fn settlement_table_covers_every_money_row_and_verdict() {
        let request_facts = facts();
        let rows = [
            (
                "Headers -> Rotate",
                SettlementScenario::Rotate,
                2,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "Replay after send failure",
                SettlementScenario::Replay,
                2,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "RetryableFailure gate refusal",
                SettlementScenario::RetryableDenied,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "Commit -> StreamEnd known",
                SettlementScenario::KnownEnd,
                1,
                Some(SettlementAmount::Exact),
                Some(SettlementSite::Explicit),
            ),
            (
                "StreamEnd unknown",
                SettlementScenario::UnknownEnd,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "UpstreamError known",
                SettlementScenario::KnownUpstreamError,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "ClientGone after Commit",
                SettlementScenario::ClientGone,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "time after Commit",
                SettlementScenario::PostCommitDeadline,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "time after Commit, usage scanned before it",
                SettlementScenario::KnownThenDeadline,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "Refuse before hold",
                SettlementScenario::RefuseBeforeHold,
                0,
                None,
                None,
            ),
            (
                "Refuse after hold before bytes",
                SettlementScenario::DeadlineBeforeBytes,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::Explicit),
            ),
            (
                "Drop at await",
                SettlementScenario::Drop,
                1,
                Some(SettlementAmount::Reserved),
                Some(SettlementSite::GuardDrop),
            ),
            ("unpaid lease", SettlementScenario::Unpaid, 0, None, None),
        ];
        for (name, scenario, expected_count, expected_amount, expected_site) in rows {
            let (result, money_record, lease_record) =
                run_settlement_scenario(scenario, &request_facts);
            if let Some(result) = result {
                if matches!(scenario, SettlementScenario::RefuseBeforeHold) {
                    assert!(matches!(
                        result,
                        Err(DriverError::Admission(Refusal { .. }))
                    ));
                } else if matches!(scenario, SettlementScenario::DeadlineBeforeBytes) {
                    let report = result.expect("deadline refusal");
                    assert!(matches!(
                        report.refusal.map(|refusal| refusal.reason),
                        Some(hv_inference::admission::owner::core::RefusalReason::Deadline)
                    ));
                } else {
                    result.expect(name);
                }
            }
            assert_eq!(
                money_record.settlements.len(),
                expected_count,
                "{name} settlement count"
            );
            assert_eq!(
                money_record.acknowledged_ids.len(),
                expected_count,
                "{name} acknowledged hold count"
            );
            for settlement in &money_record.settlements {
                assert_eq!(settlement.reserved, 100, "{name} reserved amount");
                assert_eq!(settlement.amount, expected_amount.expect(name), "{name}");
                assert_eq!(settlement.site, expected_site.expect(name), "{name}");
            }
            assert_eq!(
                money_record
                    .settlements
                    .iter()
                    .map(|record| record.hold_id)
                    .collect::<Vec<_>>(),
                money_record.acknowledged_ids,
                "{name} records one settlement for every hold"
            );
            assert_eq!(
                lease_record.acquisitions,
                lease_record.releases.len(),
                "{name} releases each lease"
            );
        }

        let verdicts = [
            Verdict::Accepted,
            Verdict::RateLimited,
            Verdict::Overloaded,
            Verdict::AuthenticationRejected,
            Verdict::ModelUnavailable,
            Verdict::RequestRejected,
            Verdict::LongContextRejected,
            Verdict::SpeedRejected,
            Verdict::BalanceExhausted,
            Verdict::RetryableFailure,
            Verdict::TerminalFailure,
        ];
        for verdict in verdicts {
            let expected_key = match verdict {
                Verdict::Accepted => "accepted",
                Verdict::RateLimited => "rate_limited",
                Verdict::Overloaded => "overloaded",
                Verdict::AuthenticationRejected => "authentication_rejected",
                Verdict::ModelUnavailable => "model_unavailable",
                Verdict::RequestRejected => "request_rejected",
                Verdict::LongContextRejected => "long_context_rejected",
                Verdict::SpeedRejected => "speed_rejected",
                Verdict::BalanceExhausted => "balance_exhausted",
                Verdict::RetryableFailure => "retryable_failure",
                Verdict::TerminalFailure => "terminal_failure",
            };
            let wire = WireDouble::new([verdict]);
            let observed = wire
                .classify(
                    &ResponseFacts {
                        status: 599,
                        retry_after_ms: None,
                    },
                    &[],
                )
                .expect("scripted verdict");
            assert_eq!(observed, verdict);
            assert_eq!(observed.key(), expected_key);
        }
    }

    #[test]
    fn source_scan_rejects_pool_and_store_names() {
        let source = include_str!("attempt_driver.rs");
        let source = source
            .split_once("#[cfg(test)]")
            .map_or(source, |(production, _)| production);
        println!("scanned {} production bytes", source.len());
        for name in [
            "claude",
            "codex",
            "kimi",
            "deepseek",
            "zai",
            "muse",
            "fable",
            "anthropic",
            "openai",
            "StateStore",
            "rusqlite",
            "sqlx",
            "Connection",
            "persist",
            "reserve_budget",
            "complete_budget_reservation",
        ] {
            assert!(
                !source
                    .to_ascii_lowercase()
                    .contains(&name.to_ascii_lowercase()),
                "production source contains forbidden name {name}"
            );
        }
    }

    #[test]
    fn source_scan_enforces_driver_hygiene() {
        let source = include_str!("attempt_driver.rs");
        let production = source
            .split_once("#[cfg(test)]")
            .map_or(source, |(head, _)| head);
        let lower = production.to_ascii_lowercase();
        for forbidden in [
            "unsafe",
            "command::new",
            "std::process",
            "#[allow",
            "#![allow",
        ] {
            assert!(
                !lower.contains(forbidden),
                "production source contains forbidden hygiene marker {forbidden}"
            );
        }
        let has_log_sink = ["tracing::", "log::", "error!", "warn!", "info!", "debug!"]
            .iter()
            .any(|sink| lower.contains(sink));
        let has_secret_name = [
            "credential",
            "secret",
            "token",
            "api_key",
            "password",
            "authorization",
        ]
        .iter()
        .any(|name| lower.contains(name));
        let formats_text = lower.contains("format!") || lower.contains("format (");
        assert!(
            !(has_log_sink && has_secret_name && formats_text),
            "production source must not format a credential-looking value into a log or error"
        );
        println!(
            "scanned hygiene markers in {} production bytes, with missing_docs not enabled",
            production.len()
        );
    }

    #[test]
    fn scan_rejects_complete_budget_reservation() {
        let source = include_str!("attempt_driver.rs");
        let production = source
            .split_once("#[cfg(test)]")
            .map_or(source, |(head, _)| head);
        assert!(!production.contains("complete_budget_reservation"));
    }

    #[test]
    fn rotate_and_replay_settle_each_previous_hold_at_reserved() {
        let request_facts = facts();
        let (mut lease, mut money, mut upstream, mut timer) = drop_script();
        let wire = WireDouble::new([Verdict::RateLimited, Verdict::Accepted]);
        let report = poll_to_ready(full_driver(
            &request_facts,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("rotation and replay driver");
        assert_eq!(report.terminal_settlements, 1);
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 3);
        assert_eq!(
            settlements
                .iter()
                .map(|record| record.hold_id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(settlements.iter().all(|record| {
            record.amount == SettlementAmount::Reserved && record.site == SettlementSite::Explicit
        }));
    }

    #[test]
    fn port_error_vocabulary_is_closed() {
        let provider_classes = [
            ProviderClass::Subscription,
            ProviderClass::Overflow,
            ProviderClass::Local,
            ProviderClass::Metered,
        ];
        let money_refusals = [
            MoneyRefusal::Ceiling,
            MoneyRefusal::Budget,
            MoneyRefusal::Unavailable,
        ];
        let upstream_failures = [
            UpstreamFailure::BeforeBytes,
            UpstreamFailure::ClientGone,
            UpstreamFailure::Deadline,
            UpstreamFailure::TransportError,
            UpstreamFailure::Unknown,
        ];
        let upstream_events = [
            UpstreamEvent::Frame(Vec::new()),
            UpstreamEvent::End,
            UpstreamEvent::TransportError,
            UpstreamEvent::ClientGone,
            UpstreamEvent::Deadline,
        ];
        assert_eq!(provider_classes.len(), 4);
        assert_eq!(money_refusals.len(), 3);
        assert_eq!(upstream_failures.len(), 5);
        assert_eq!(upstream_events.len(), 5);
    }

    #[test]
    fn rotation_settlement_keeps_reserved_amount() {
        let request_facts = facts();
        let (mut lease, mut money, mut upstream, mut timer) = drop_script();
        let wire = WireDouble::new([Verdict::RateLimited, Verdict::Accepted]);
        poll_to_ready(full_driver(
            &request_facts,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("full driver");
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        assert_eq!(settlements.len(), 3);
        assert!(settlements.iter().all(|record| {
            record.facts.usage == UsageFacts::Unknown && record.amount == SettlementAmount::Reserved
        }));
    }

    /// The statuses a binding names when its provider bills nothing for an
    /// answer before content (amendment 2 of the plan): the four server
    /// errors and the overload status of the legacy loop that settles them at
    /// a known zero.
    const KNOWN_ZERO: [u16; 5] = [500, 502, 503, 504, 529];

    fn zero_usage() -> UsageFacts {
        UsageFacts::Known {
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: Some(0),
            cache_creation_tokens: Some(0),
        }
    }

    /// One paid request whose first answer has `status` and `verdict`. With
    /// `rotation_open` a second account answers 200 and ends; without it the
    /// request may not be dispatched again and the answer is returned.
    fn settlements_for_a_first_answer(
        status: u16,
        verdict: Verdict,
        known_zero_statuses: &[u16],
        rotation_open: bool,
    ) -> (Vec<SettlementRecord>, usize) {
        let request_facts = facts();
        let mut lease = LeaseDouble::new(true, [true, true]);
        let mut money = MoneyDouble::new(100);
        let (script, verdicts) = if rotation_open {
            (
                vec![reply(status), reply(200)],
                vec![verdict, Verdict::Accepted],
            )
        } else {
            (vec![reply(status)], vec![verdict])
        };
        let mut upstream = UpstreamDouble::new(script, [Ok(UpstreamEvent::End)]);
        let mut timer = TimerDouble;
        let wire = WireDouble::new(verdicts);
        let mut attempt_request = request(
            &request_facts,
            if rotation_open {
                ProviderClass::Subscription
            } else {
                ProviderClass::Metered
            },
        );
        attempt_request.known_zero_statuses = known_zero_statuses;
        if !rotation_open {
            attempt_request.max_replays = 0;
        }
        poll_to_ready(run_attempt(
            machine(),
            attempt_request,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        ))
        .expect("the driver returns a report");
        let settlements = money
            .record
            .lock()
            .expect("money record")
            .settlements
            .clone();
        let sends = *upstream.completed_sends.lock().expect("send count");
        (settlements, sends)
    }

    #[test]
    fn a_paid_answer_before_content_settles_at_a_known_zero_for_the_statuses_the_request_names() {
        let mut cases = 0;
        for (status, verdict) in [
            (529, Verdict::Overloaded),
            (500, Verdict::RetryableFailure),
            (502, Verdict::RetryableFailure),
            (503, Verdict::RetryableFailure),
            (504, Verdict::RetryableFailure),
        ] {
            let (settlements, sends) =
                settlements_for_a_first_answer(status, verdict, &KNOWN_ZERO, true);
            assert_eq!(
                sends, 2,
                "OBSERVED {sends} sends after a {status}; EXPECTED a rotation and a second send"
            );
            assert_eq!(
                settlements.len(),
                2,
                "OBSERVED {settlements:?} after a {status}; EXPECTED one settlement for each of the two holds"
            );
            assert_eq!(
                settlements[0].amount,
                SettlementAmount::Exact,
                "OBSERVED {:?} for a paid {status} before content; EXPECTED a known zero",
                settlements[0]
            );
            assert_eq!(
                settlements[0].facts.usage,
                zero_usage(),
                "OBSERVED {:?} for a paid {status} before content; EXPECTED zero usage",
                settlements[0]
            );
            assert_eq!(settlements[0].site, SettlementSite::Explicit);
            assert!(
                !settlements[0].facts.committed,
                "OBSERVED a committed zero for {status}; EXPECTED the zero only before content"
            );
            assert_eq!(
                settlements[1].amount,
                SettlementAmount::Reserved,
                "OBSERVED {:?}; EXPECTED the second hold settled as its own stream says",
                settlements[1]
            );
            cases += 1;
        }

        // The answer is returned, not rotated: the zero does not depend on a
        // second dispatch.
        let (settlements, sends) =
            settlements_for_a_first_answer(503, Verdict::RetryableFailure, &KNOWN_ZERO, false);
        assert_eq!(
            sends, 1,
            "OBSERVED {sends} sends; EXPECTED the answer returned"
        );
        assert_eq!(
            settlements.len(),
            1,
            "OBSERVED {settlements:?}; EXPECTED one settlement for the one hold"
        );
        assert_eq!(
            settlements[0].amount,
            SettlementAmount::Exact,
            "OBSERVED {:?} for a returned paid 503 before content; EXPECTED a known zero",
            settlements[0]
        );
        assert_eq!(settlements[0].facts.usage, zero_usage());
        cases += 1;
        println!(
            "a_paid_answer_before_content_settles_at_a_known_zero_for_the_statuses_the_request_names_cases={cases}"
        );
    }

    #[test]
    fn every_other_answer_before_content_keeps_its_reserved_hold() {
        let none: [u16; 0] = [];
        let rows: [(u16, Verdict, &[u16], bool, &str); 6] = [
            (
                501,
                Verdict::RetryableFailure,
                &KNOWN_ZERO,
                true,
                "a server status outside the named list",
            ),
            (
                505,
                Verdict::RetryableFailure,
                &KNOWN_ZERO,
                true,
                "a server status outside the named list",
            ),
            (
                429,
                Verdict::RateLimited,
                &KNOWN_ZERO,
                true,
                "a rate limit answer",
            ),
            (
                503,
                Verdict::RetryableFailure,
                &none,
                true,
                "a binding that names no status",
            ),
            (
                529,
                Verdict::Overloaded,
                &none,
                true,
                "a binding that names no status",
            ),
            (
                503,
                Verdict::RetryableFailure,
                &none,
                false,
                "a binding that names no status, answer returned",
            ),
        ];
        for (status, verdict, known_zero_statuses, rotation_open, case) in rows {
            let (settlements, _sends) =
                settlements_for_a_first_answer(status, verdict, known_zero_statuses, rotation_open);
            assert_eq!(
                settlements[0].amount,
                SettlementAmount::Reserved,
                "OBSERVED {:?} for {status} ({case}); EXPECTED the reserved amount",
                settlements[0]
            );
            assert_eq!(
                settlements[0].facts.usage,
                UsageFacts::Unknown,
                "OBSERVED {:?} for {status} ({case}); EXPECTED unknown usage",
                settlements[0]
            );
        }
        println!(
            "every_other_answer_before_content_keeps_its_reserved_hold_cases={}",
            rows.len()
        );
    }

    // A missing bound here is a compile refusal, not a failed assertion: the
    // handler that will await the driver runs on the multi-thread runtime.
    #[test]
    fn the_future_of_a_driver_run_can_cross_threads() {
        fn assert_send<T: Send>(_: &T) {}
        let request_facts = facts();
        let (mut lease, mut money, mut upstream, mut timer) = drop_script();
        let wire = WireDouble::new([Verdict::Accepted]);
        let future = full_driver(
            &request_facts,
            &mut lease,
            &mut money,
            &mut upstream,
            &mut timer,
            &wire,
        );
        assert_send(&future);
    }

    // rocket-review's F1: a transport error after the request bytes left is
    // an uncertain result. The legacy loop sends such a request again only
    // under the same gate as a server error before content; every other
    // request is answered with the transport fault and is never sent twice.
    #[test]
    fn a_transport_error_after_the_request_left_is_sent_again_only_through_the_redispatch_gate() {
        let rows: [(&str, ProviderClass, bool, bool, u32); 4] = [
            ("a metered request", ProviderClass::Metered, true, false, 2),
            (
                "a request that is not replay safe",
                ProviderClass::Subscription,
                false,
                false,
                2,
            ),
            (
                "a request with a provider-executed tool",
                ProviderClass::Subscription,
                true,
                true,
                2,
            ),
            (
                "a request whose replays are spent",
                ProviderClass::Subscription,
                true,
                false,
                0,
            ),
        ];
        for (name, class, replay_safe, provider_executed_tool, max_replays) in rows {
            let request_facts = facts();
            let mut lease = LeaseDouble::new(true, [true, true]);
            let mut money = MoneyDouble::new(100);
            let mut upstream = UpstreamDouble::new(
                [Err(UpstreamFailure::TransportError), reply(200)],
                [Ok(UpstreamEvent::End)],
            );
            let mut timer = TimerDouble;
            let wire = WireDouble::new([Verdict::Accepted]);
            let mut attempt_request = request(&request_facts, class);
            attempt_request.replay_safe = replay_safe;
            attempt_request.provider_executed_tool = provider_executed_tool;
            attempt_request.max_replays = max_replays;
            let result = poll_to_ready(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ));
            assert_eq!(
                result,
                Err(DriverError::Upstream(UpstreamFailure::TransportError)),
                "OBSERVED {result:?} for {name}; EXPECTED the transport fault returned, its effect unknown"
            );
            let sends = *upstream.sends.lock().expect("send count");
            assert_eq!(
                sends, 1,
                "OBSERVED {sends} sends for {name}; EXPECTED the request never sent twice"
            );
            let money_record = money.record.lock().expect("money record").clone();
            assert_eq!(
                money_record.hold_calls, 1,
                "OBSERVED {money_record:?} for {name}; EXPECTED one hold"
            );
            assert_eq!(
                money_record.settlements.len(),
                1,
                "OBSERVED {money_record:?} for {name}; EXPECTED one settlement"
            );
            assert_eq!(
                money_record.settlements[0].amount,
                SettlementAmount::Reserved,
                "OBSERVED {:?} for {name}; EXPECTED the reserved amount for an unknown effect",
                money_record.settlements[0]
            );
            assert_eq!(money_record.settlements[0].site, SettlementSite::Explicit);
            let lease_record = lease.record.lock().expect("lease record").clone();
            assert_eq!(
                lease_record.acquisitions, 1,
                "OBSERVED {lease_record:?} for {name}; EXPECTED one account"
            );
            assert_eq!(
                lease_record.releases,
                vec![LeaseOutcome::Unknown],
                "OBSERVED {lease_record:?} for {name}; EXPECTED the lease released once, outcome unknown"
            );
        }
        println!(
            "a_transport_error_after_the_request_left_is_sent_again_only_through_the_redispatch_gate_cases={}",
            rows.len()
        );
    }

    // The contract form of the list (the path owner's condition): the zero is
    // for a provider that refused to serve, so a request that names a status
    // outside the server range is refused before anything is acquired or sent.
    #[test]
    fn a_request_naming_a_known_zero_status_outside_the_server_range_is_refused_at_the_start() {
        let rows: [(&[u16], u16); 3] = [(&[503, 429], 429), (&[400], 400), (&[500, 600], 600)];
        for (listed, refused) in rows {
            let request_facts = facts();
            let mut lease = LeaseDouble::new(true, [true]);
            let mut money = MoneyDouble::new(100);
            let mut upstream = UpstreamDouble::new([reply(200)], [Ok(UpstreamEvent::End)]);
            let mut timer = TimerDouble;
            let wire = WireDouble::new([Verdict::Accepted]);
            let mut attempt_request = request(&request_facts, ProviderClass::Subscription);
            attempt_request.known_zero_statuses = listed;
            let result = poll_to_ready(run_attempt(
                machine(),
                attempt_request,
                &mut lease,
                &mut money,
                &mut upstream,
                &mut timer,
                &wire,
            ));
            assert_eq!(
                result,
                Err(DriverError::KnownZeroStatusOutsideServerRange(refused)),
                "OBSERVED {result:?} for the list {listed:?}; EXPECTED the request refused for {refused}"
            );
            assert_eq!(*upstream.sends.lock().expect("send count"), 0);
            assert_eq!(money.record.lock().expect("money record").hold_calls, 0);
            assert_eq!(lease.record.lock().expect("lease record").acquisitions, 0);
        }
        // Every status of the range may be named, the overload status too.
        let (settlements, _sends) =
            settlements_for_a_first_answer(529, Verdict::Overloaded, &[500, 529, 599], true);
        assert_eq!(settlements[0].amount, SettlementAmount::Exact);
        println!(
            "a_request_naming_a_known_zero_status_outside_the_server_range_is_refused_at_the_start_cases={}",
            rows.len() + 1
        );
    }

    fn poll_to_ready<F: Future>(future: F) -> F::Output {
        let mut future = Box::pin(future);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(value) => return value,
                Poll::Pending => {}
            }
        }
    }
}
