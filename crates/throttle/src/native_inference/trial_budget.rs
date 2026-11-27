//! The spend bounds of a benchmark campaign's trial session (VIBE-3730,
//! member (b)).
//!
//! A campaign trial session (the session method `campaign_trial`) carries a
//! grant: one model and a spend ceiling for one execution. The remote
//! admission hands the route that grant as a [`TrialTicket`]; this gate
//! decides, before any upstream byte, whether the call may be dispatched:
//!
//! 1. the request names the grant's model and no run budget of its own;
//! 2. no subscription account can serve it: a campaign's machine never
//!    spends a person's subscription allowance, so its call is served by a
//!    priced, metered account or not at all;
//! 3. the call has a price: its worst case (the route's reservation, taken
//!    on the rendered body) is above zero;
//! 4. the worst case fits what is left of the trial's ceiling;
//! 5. the worst case fits what is left of the campaign's cumulative cap,
//!    which never resets and is this team server's own setting. No cap set
//!    refuses every trial call.
//!
//! The sums are read from the usage facts of the team's store, where a
//! trial's facts carry the ticket's key as their `commission_id`
//! (server-assigned; the request's own commission claim is not written for a
//! trial). The gate adds its open reservations, kept in memory by key, and
//! the worst cases of the calls of the campaign's other trials that a stop
//! cut (VIBE-3831: a claim row with no outcome, no fact and no reservation
//! here, counted at the worst case its admission recorded). A
//! reservation is held until the team budget has settled the call and
//! written its fact. A call that was admitted and never settled (the daemon
//! stopped in between) refuses the trial's next call until an operator act:
//! nothing is refunded silently. Such a call is a claim row of this daemon
//! under the trial's key with no outcome ([`ClaimRows`], the rows the run
//! budget reads, VIBE-3660a), no fact, and no open reservation here. The
//! route writes a call's claim row after the gate holds its reservation and
//! the reservation is kept by request id, so a call in flight is never taken
//! for a cut one.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::Response;

use hv_contracts::ident::ShortText;
use hv_contracts::model::ModelRef;
use hv_contracts::ports::inference::{
    Attribution, CapacityCause, CapacityScope, InferenceError, InferenceRequest,
};
use hv_contracts::ports::work::CommissionId;
use hv_inference::team_budget::{Basis, Cost};

use super::remote::TrialTicket;
use super::run_budget::ClaimRows;
use super::{NativeAttempt, NativeRefusal};
use crate::provider::Provider;

/// The prefix of every trial ledger key. It is reserved: no request may
/// name a commission that begins with it.
pub const KEY_PREFIX: &str = "ct/";

/// The refusal words, each the code of a `not_admitted` reason or the first
/// word of a capacity refusal's detail.
pub const GATE_UNMOUNTED: &str = "trial_gate_unmounted";
/// A trial request that carries a run budget of its own.
pub const RUN_BUDGET: &str = "trial_run_budget";
/// A request for another model than the grant's.
pub const MODEL: &str = "trial_model";
/// A subscription account could serve the call.
pub const SUBSCRIPTION_ROUTE: &str = "trial_subscription_route";
/// The call has no price: its worst case is zero.
pub const UNPRICED: &str = "trial_unpriced";
/// The team server has no campaign limit set.
pub const CAP_UNSET: &str = "campaign_cap_unset";
/// The sums could not be read.
pub const UNREAD: &str = "trial_ledger_unread";
/// What the caller is told when the sums could not be read, before its
/// request id. The store's own text is never part of it.
pub const UNREAD_SENTENCE: &str = "the trial's ledger could not be read";
/// An admitted call of the trial was never settled.
pub const CALL_UNSETTLED: &str = "trial_call_unsettled";
/// The trial's ceiling would be exceeded.
pub const CEILING: &str = "trial_ceiling";
/// The campaign's cumulative cap would be exceeded.
pub const CAP: &str = "campaign_cap";
/// A call of the campaign that a stop cut has no recorded worst case, so
/// the campaign's sum is not known (VIBE-3831).
pub const COST_UNKNOWN: &str = "campaign_cost_unknown";
/// What a trial of that campaign is told (the design board's letters,
/// CAD-3784 line 2; a test holds this text against the ticket's copy).
pub const COST_UNKNOWN_SENTENCE: &str = "an admitted call of this campaign was never settled and has no recorded hold; the team server's operator states an amount for it with `hv-inferenced trial settle` before the campaign's trials call again";
/// The end of the trial ceiling's detail, after its sum and its bound.
const CEILING_TAIL: &str = "micro-dollars are settled or held";
/// The end of the campaign cap's detail, after its sum and its bound
/// (CAD-3784 line 1): the cap's sum also counts the worst cases of calls
/// that a stop cut, which are neither settled nor held.
pub const CAP_TAIL: &str =
    "micro-dollars are settled, held, or counted for admitted calls that were never settled";
/// The log message beside a cap refusal whose sum holds cut calls of other
/// trials (CAD-3784 line 10). The trial keys are fields of that line.
pub const CAP_WITH_CUT_CALLS_LOG: &str = "a campaign's cap is reached and admitted calls that were never settled are part of its sum; the call is refused";
/// The log message beside a refusal for a cut call with no recorded worst
/// case (CAD-3784 line 11).
pub const COST_UNKNOWN_LOG: &str = "an admitted call of a campaign has no recorded hold, so the campaign's sum is not known; the call is refused";
/// The most cut calls of one campaign the gate counts. More refuses the
/// call as unread: a sum over a part of them would be too low.
pub const CUT_CALLS_MAX: u32 = 1_000;

/// The durable sums the gate reads, in micro-dollars: settled cost and
/// estimated cost of written facts, with no day bound.
pub trait TrialLedger: Send + Sync + 'static {
    /// The sum of the facts of one trial: the facts whose `commission_id`
    /// is `key`, in `organization`'s scope.
    fn trial_spent(&self, organization: &str, key: &str) -> Result<u64, String>;

    /// The sum of the facts of every trial of one campaign: the facts whose
    /// `commission_id` begins with `prefix`, in `organization`'s scope.
    fn campaign_spent(&self, organization: &str, prefix: CampaignPrefix<'_>)
        -> Result<u64, String>;

    /// Which of `request_ids` have a usage fact under `key`, in
    /// `organization`'s scope: those calls are settled.
    fn with_fact(
        &self,
        organization: &str,
        key: &str,
        request_ids: &[String],
    ) -> Result<Vec<String>, String>;

    /// The worst case the team budget recorded when it admitted the call
    /// `request_id`, in `organization`'s scope; `None` when no admission
    /// row holds one (VIBE-3831). It is what a call a stop cut counts for.
    fn reserved(&self, organization: &str, request_id: &str) -> Result<Option<u64>, String>;
}

/// The open reservations: ledger key, then request id, micro-dollars.
#[derive(Default)]
struct Calls {
    open: HashMap<String, HashMap<String, u64>>,
}

impl Calls {
    fn holds(&self, key: &str, request_id: &str) -> bool {
        self.open
            .get(key)
            .is_some_and(|calls| calls.contains_key(request_id))
    }

    /// The open reservations of the keys `of` selects, summed.
    fn open_sum(&self, of: impl Fn(&str) -> bool) -> u64 {
        self.open
            .iter()
            .filter(|(key, _)| of(key))
            .flat_map(|(_, calls)| calls.values())
            .fold(0, |sum, held| sum.saturating_add(*held))
    }
}

/// What a composition hands the daemon to build the gate from: the ledger
/// over its store and its cap. The daemon adds its own claim rows.
#[derive(Clone)]
pub struct TrialBudgetParts {
    /// The durable sums.
    pub ledger: Arc<dyn TrialLedger>,
    /// The campaign's cumulative cap, micro-dollars; `None` refuses every
    /// trial call.
    pub cap_micros: Option<u64>,
}

/// The gate: the ledger, the campaign cap and the open reservations.
pub struct TrialBudgetGate {
    ledger: Arc<dyn TrialLedger>,
    /// This daemon's claim rows: the calls it dispatched whose end it never
    /// recorded.
    claims: Arc<dyn ClaimRows>,
    /// The campaign's cumulative cap, micro-dollars: this team server's
    /// setting. `None` or zero refuses every trial call.
    cap_micros: Option<u64>,
    /// The calls in flight.
    calls: Mutex<Calls>,
    /// Test support: called with a trial's key and a call's request id each
    /// time a reservation is given back, after the calls lock is dropped.
    #[cfg(feature = "test-support")]
    release_seam: Mutex<Option<ReleaseSeam>>,
}

/// Test support: what [`TrialBudgetGate::on_release`] installs.
#[cfg(feature = "test-support")]
pub type ReleaseSeam = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// The gate as the route's services hold it.
#[derive(Clone)]
pub struct TrialBudgetMount(pub Arc<TrialBudgetGate>);

impl std::fmt::Debug for TrialBudgetMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrialBudgetMount")
            .field("cap_micros", &self.0.cap_micros)
            .finish_non_exhaustive()
    }
}

/// What the route knows of one trial call when it asks the gate.
#[derive(Clone, Copy, Debug)]
pub struct TrialCall<'a> {
    /// The team of the admitted principal.
    pub organization: Option<&'a str>,
    /// The model the request names.
    pub model: &'a ModelRef,
    /// Whether the request carries a run budget of its own.
    pub has_run_budget: bool,
    /// Whether an account that is not billed per call could serve it.
    pub subscription_can_serve: bool,
    /// The call's worst case, micro-dollars; zero when it has no price.
    pub reserve_micros: u64,
    /// The call's request id: its claim row's, and its fact's.
    pub request_id: &'a str,
}

/// An admitted trial call's reservation. Dropping it gives the reservation
/// back; the route keeps it until the call's fact is written.
pub struct TrialHold {
    gate: Arc<TrialBudgetGate>,
    organization: String,
    key: String,
    request_id: String,
    reserve_micros: u64,
}

impl TrialHold {
    /// The reserved worst case: what the team hold reserves for this call,
    /// so an unknown final cost burns exactly this amount.
    pub fn reserve_micros(&self) -> u64 {
        self.reserve_micros
    }

    /// What the team hold reserves for the route's call: a trial's worst
    /// case, and `team`, the team path's own estimate, for a call that is
    /// no trial's.
    pub fn reserve_or(hold: Option<&Self>, team: u64) -> u64 {
        hold.map_or(team, Self::reserve_micros)
    }

    /// The ledger key the call's fact is written under.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The call's settlement has run: give the reservation back, unless a
    /// fact was owed (`fact_expected`: the call was dispatched, or cost
    /// anything) and the store holds none of the call's request id under the
    /// trial's key. A settlement the store refused wrote nothing; giving the
    /// reservation back then would count the call as zero. It is kept
    /// instead, for as long as this daemon runs, so the trial's ceiling and
    /// the campaign's cap keep counting the call's worst case.
    pub fn settled(self, fact_expected: bool) {
        if !fact_expected {
            return;
        }
        let written = self.gate.ledger.with_fact(
            &self.organization,
            &self.key,
            std::slice::from_ref(&self.request_id),
        );
        if matches!(&written, Ok(ids) if ids.contains(&self.request_id)) {
            return;
        }
        tracing::error!(
            key = %self.key,
            request_id = %self.request_id,
            reserve_micros = self.reserve_micros,
            read = ?written.as_ref().map(Vec::len),
            "a campaign trial's call was settled and the store holds no fact of it; its \
             reservation is kept and counts against the trial and the campaign until this \
             daemon stops"
        );
        std::mem::forget(self);
    }
}

impl Drop for TrialHold {
    fn drop(&mut self) {
        {
            let mut calls = self.gate.calls();
            if let Some(open) = calls.open.get_mut(&self.key) {
                if let Some(held) = open.get_mut(&self.request_id) {
                    *held = held.saturating_sub(self.reserve_micros);
                    if *held == 0 {
                        open.remove(&self.request_id);
                    }
                }
                if open.is_empty() {
                    calls.open.remove(&self.key);
                }
            }
        }
        #[cfg(feature = "test-support")]
        {
            let seam = self
                .gate
                .release_seam
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(seam) = seam {
                seam(&self.key, &self.request_id);
            }
        }
    }
}

impl TrialBudgetGate {
    /// A gate over `ledger` and this daemon's `claims`, with the campaign
    /// cap `cap_micros`.
    pub fn new(
        ledger: Arc<dyn TrialLedger>,
        claims: Arc<dyn ClaimRows>,
        cap_micros: Option<u64>,
    ) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            claims,
            cap_micros,
            calls: Mutex::new(Calls::default()),
            #[cfg(feature = "test-support")]
            release_seam: Mutex::new(None),
        })
    }

    /// Test support: call `seam` with the trial's key and the call's request
    /// id each time a reservation of this gate is given back, after the
    /// gate's calls lock is dropped, so the seam may ask the gate again.
    #[cfg(feature = "test-support")]
    pub fn on_release(&self, seam: ReleaseSeam) {
        *self
            .release_seam
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(seam);
    }

    fn calls(&self) -> MutexGuard<'_, Calls> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many calls of `key` a stop cut: claim rows with no outcome that
    /// have no fact and no open reservation here. A call that settled
    /// between the reads and the look has its fact by a second read, so only
    /// a call still without one there counts.
    fn cut_calls(&self, organization: &str, key: &str) -> Result<usize, String> {
        let unknown = || -> Result<Vec<String>, String> {
            let ids = self.claims.unsettled_served(organization, key)?;
            if ids.is_empty() {
                return Ok(ids);
            }
            let with_fact = self.ledger.with_fact(organization, key, &ids)?;
            let calls = self.calls();
            Ok(ids
                .into_iter()
                .filter(|id| !with_fact.contains(id) && !calls.holds(key, id))
                .collect())
        };
        let first = unknown()?;
        if first.is_empty() {
            return Ok(0);
        }
        let second = unknown()?;
        Ok(second.iter().filter(|id| first.contains(*id)).count())
    }

    /// The calls of OTHER trials of the campaign `prefix` that a stop cut
    /// (VIBE-3831): claim rows under the prefix with no outcome, no fact,
    /// and no reservation in this process, each with the worst case its
    /// admission recorded. `calls` is the lock of the open reservations,
    /// held by the caller: a claim row is written only after its call's
    /// reservation is held, and a settlement writes its fact, and the call's
    /// claim is closed, before it gives the reservation back under that lock
    /// (VIBE-3831, the reader's P1: the road that answers without a stream
    /// keeps the reservation until the claim is closed). A call cut short
    /// gives its reservation back with its claim still open, and it is then
    /// read here at its hold, or at its fact where one was written. So under
    /// that lock one read tells a cut call from one in flight or settled,
    /// and no call is ever counted nowhere. The trial `own` is left out: its
    /// own cut call has already refused it.
    ///
    /// More than [`CUT_CALLS_MAX`] rows is an error, never a sum over a
    /// part of them; so is any read that fails.
    fn cut_calls_of_campaign(
        &self,
        organization: &str,
        prefix: CampaignPrefix<'_>,
        own: &str,
        calls: &Calls,
    ) -> Result<Vec<CutCall>, String> {
        let rows =
            self.claims
                .unsettled_served_under(organization, prefix.as_str(), CUT_CALLS_MAX + 1)?;
        if rows.len() > CUT_CALLS_MAX as usize {
            return Err(format!("campaign_cut_calls_over_{CUT_CALLS_MAX}"));
        }
        let mut by_key: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (key, request_id) in rows {
            if key != own && !calls.holds(&key, &request_id) {
                by_key.entry(key).or_default().push(request_id);
            }
        }
        let mut cut = Vec::new();
        for (key, ids) in by_key {
            let with_fact = self.ledger.with_fact(organization, &key, &ids)?;
            for request_id in ids.into_iter().filter(|id| !with_fact.contains(id)) {
                let reserved_micros = self
                    .ledger
                    .reserved(organization, &request_id)?
                    .filter(|micros| *micros > 0);
                cut.push(CutCall {
                    key: key.clone(),
                    request_id,
                    reserved_micros,
                });
            }
        }
        Ok(cut)
    }
}

/// One call of a campaign that a stop cut: a claim row with no outcome, no
/// fact, and no reservation in this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutCall {
    /// The ledger key of the trial that holds it. It goes to the operator's
    /// log and never into an answer.
    pub key: String,
    /// The call's request id.
    pub request_id: String,
    /// The worst case recorded at its admission; `None` when none is.
    pub reserved_micros: Option<u64>,
}

/// The campaign part of a trial's ledger key with its closing slash: what
/// every trial of one campaign shares, and the prefix the campaign's sum is
/// read over.
///
/// It is built in ONE place, [`CampaignPrefix::of`], from a whole ledger key
/// (`ct/<32 hex digits>/<32 hex digits>`), and it always ends in the slash.
/// The store's prefix read does not ask for the slash, and a prefix without
/// it would also sum a campaign whose id merely begins the same way; no such
/// prefix can be built, and the ledger takes this type, never a string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignPrefix<'a>(&'a str);

impl<'a> CampaignPrefix<'a> {
    /// The prefix of the campaign whose trial `key` names; `None` for
    /// anything that is not a whole trial key.
    pub fn of(key: &'a str) -> Option<Self> {
        let (campaign, trial) = key.strip_prefix(KEY_PREFIX)?.split_once('/')?;
        let hashed = |part: &str| {
            part.len() == 32
                && part
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        };
        (hashed(campaign) && hashed(trial))
            .then(|| Self(&key[..KEY_PREFIX.len() + campaign.len() + 1]))
    }

    /// The prefix: `ct/<32 hex digits>/`.
    pub fn as_str(&self) -> &'a str {
        self.0
    }
}

/// Whether a request's own commission claim uses the reserved prefix.
pub fn claims_reserved_prefix(commission: Option<&str>) -> bool {
    commission.is_some_and(|commission| commission.starts_with(KEY_PREFIX))
}

/// Decide one trial call. `Ok` is the reservation to keep until the call's
/// fact is written; `Err` is the refusal to answer, with nothing dispatched
/// and nothing written.
pub fn admit(
    gate: Option<&TrialBudgetMount>,
    ticket: &TrialTicket,
    call: TrialCall<'_>,
) -> Result<TrialHold, InferenceError> {
    let (Some(TrialBudgetMount(gate)), Some(organization)) = (gate, call.organization) else {
        return Err(not_admitted(
            GATE_UNMOUNTED,
            "this service does not serve campaign trials",
        ));
    };
    if call.has_run_budget {
        return Err(not_admitted(
            RUN_BUDGET,
            "a campaign trial's call carries no commission budget of its own",
        ));
    }
    // The grant names one model, whole: pool, model and effort. An effort
    // the grant did not name is another model here; the worst case is taken
    // on the rendered body in any case.
    if call.model != &ticket.model {
        return Err(not_admitted(MODEL, "the trial's grant names another model"));
    }
    if call.subscription_can_serve {
        return Err(not_admitted(
            SUBSCRIPTION_ROUTE,
            "a campaign trial is served by a metered account only, and a subscription account \
             could serve this call",
        ));
    }
    if call.reserve_micros == 0 {
        return Err(not_admitted(
            UNPRICED,
            "the call has no price, so no hold can be placed for it",
        ));
    }
    let Some(cap_micros) = gate.cap_micros.filter(|cap| *cap > 0) else {
        return Err(not_admitted(
            CAP_UNSET,
            "this team server has no campaign limit set (inference.remote.campaign_cap_micro_usd)",
        ));
    };
    let Some(prefix) = CampaignPrefix::of(&ticket.key) else {
        return Err(not_admitted(
            UNREAD,
            "the trial's ledger key has no campaign part",
        ));
    };
    // A store's own error text is the operator's to read, never the
    // caller's: it can name the server's files. The caller is told one
    // sentence with its request id, and the text goes to this service's log
    // beside that id.
    let unread = |why: String| {
        tracing::error!(
            request_id = call.request_id,
            organization,
            error = %why,
            "a campaign trial's ledger could not be read; the call is refused"
        );
        not_admitted(
            UNREAD,
            &format!("{UNREAD_SENTENCE} (request {})", call.request_id),
        )
    };
    if gate.cut_calls(organization, &ticket.key).map_err(unread)? > 0 {
        return Err(not_admitted(
            CALL_UNSETTLED,
            "an admitted call of this trial was never settled; an operator settles it with \
             `hv-inferenced trial settle` before the trial calls again",
        ));
    }
    // The durable sums are read UNDER the lock of the open reservations,
    // and this call's own reservation joins them under the same hold of it.
    // A settlement writes its fact first and gives its reservation back
    // under this lock, so while the sums are read no reservation can go: a
    // call that settles meanwhile is counted in its fact or in its
    // reservation, for an instant in both, never in neither.
    let mut calls = gate.calls();
    let trial_spent = gate
        .ledger
        .trial_spent(organization, &ticket.key)
        .map_err(unread)?;
    let campaign_spent = gate
        .ledger
        .campaign_spent(organization, prefix)
        .map_err(unread)?;
    let trial_sum = trial_spent.saturating_add(calls.open_sum(|key| key == ticket.key));
    if trial_sum.saturating_add(call.reserve_micros) > ticket.ceiling_micros {
        return Err(spent(
            CEILING,
            CapacityScope::Person,
            trial_sum,
            ticket.ceiling_micros,
        ));
    }
    // VIBE-3831: the calls of other trials of the campaign that a stop cut
    // count at the worst case their admission recorded. One with none
    // recorded cannot be counted, and the cap is never computed as if it
    // had cost nothing: the campaign's calls are refused until the operator
    // states an amount for it. The trial keys stand in the log only.
    let cut = gate
        .cut_calls_of_campaign(organization, prefix, &ticket.key, &calls)
        .map_err(unread)?;
    let unknown: Vec<&CutCall> = cut
        .iter()
        .filter(|cut_call| cut_call.reserved_micros.is_none())
        .collect();
    if !unknown.is_empty() {
        tracing::error!(
            request_id = call.request_id,
            organization,
            cut_calls = ?unknown,
            "{}",
            COST_UNKNOWN_LOG
        );
        return Err(not_admitted(COST_UNKNOWN, COST_UNKNOWN_SENTENCE));
    }
    let cut_sum = cut
        .iter()
        .filter_map(|cut_call| cut_call.reserved_micros)
        .fold(0_u64, u64::saturating_add);
    let campaign_sum = campaign_spent
        .saturating_add(calls.open_sum(|key| key.starts_with(prefix.as_str())))
        .saturating_add(cut_sum);
    if campaign_sum.saturating_add(call.reserve_micros) > cap_micros {
        if cut_sum > 0 {
            tracing::warn!(
                request_id = call.request_id,
                organization,
                campaign_sum_micros = campaign_sum,
                cap_micros,
                cut_calls = ?cut,
                "{}",
                CAP_WITH_CUT_CALLS_LOG
            );
        }
        return Err(spent(CAP, CapacityScope::Team, campaign_sum, cap_micros));
    }
    let held = calls
        .open
        .entry(ticket.key.clone())
        .or_default()
        .entry(call.request_id.to_owned())
        .or_default();
    *held = held.saturating_add(call.reserve_micros);
    drop(calls);
    Ok(TrialHold {
        gate: gate.clone(),
        organization: organization.to_owned(),
        key: ticket.key.clone(),
        request_id: call.request_id.to_owned(),
        reserve_micros: call.reserve_micros,
    })
}

/// What the route answers a call that is not a trial's and names a
/// commission with the reserved prefix.
pub const RESERVED_DETAIL: &str =
    "a commission that begins with ct/ is a campaign trial's ledger key; a request cannot name one";

/// Whether an account that is not billed per call could serve a native call
/// under `config`: an account that serves the native route and is not an
/// Anthropic API account. Neither its pool nor its availability is asked: a
/// trial is refused while any such account is configured, so the serve loop
/// can never choose one for it.
pub fn subscription_can_serve(config: &crate::config::Config) -> bool {
    config.accounts.iter().any(|account| {
        account.provider != Provider::AnthropicApi
            && super::account_serves_native_route(
                &account.provider,
                account.credential.is_some(),
                account.broker_lease.is_some(),
            )
    })
}

/// Settle the request's commission claim before anything reads it: the
/// refusal of a call that is not a trial's and claims a commission with the
/// reserved prefix (without it another principal of the team could write
/// facts under a campaign's key and move its cap); for a trial, its ledger
/// key in place of whatever the body claimed, so every row and fact of the
/// call carries the server's key. `None` lets the call go on.
pub fn claim(ticket: Option<&TrialTicket>, request: &mut InferenceRequest) -> Option<Response> {
    let claimed = request
        .attribution
        .commission
        .as_ref()
        .map(CommissionId::as_str);
    if ticket.is_none() && claims_reserved_prefix(claimed) {
        return Some(super::refusal_response(
            NativeRefusal::RequestInvalid,
            None,
            None,
            RESERVED_DETAIL,
        ));
    }
    stamp_claim(
        &mut request.attribution,
        ticket.map(|ticket| ticket.key.as_str()),
    );
    None
}

/// What a request record keeps of the request's commission claim: a trial's
/// ledger key in place of whatever its body claimed, and nothing for another
/// call's claim of the reserved prefix (the route refuses that call, and its
/// record never names a trial).
pub fn stamp_claim(attribution: &mut Attribution, ticket_key: Option<&str>) {
    let reserved =
        claims_reserved_prefix(attribution.commission.as_ref().map(CommissionId::as_str));
    match ticket_key {
        Some(key) => attribution.commission = CommissionId::new(key).ok(),
        None if reserved => attribution.commission = None,
        None => {}
    }
}

/// The route's hold on a call's campaign trial grant (VIBE-3730): the ticket
/// the remote admission put in the request's extensions, or none for a call
/// that is no trial's. The handler takes it once, before it reads the body,
/// and asks it twice; the rules are [`claim`] and [`admit_call`].
pub struct Trial(Option<TrialTicket>);

impl Trial {
    /// The grant of `request`, as the remote admission read it.
    pub fn of<B>(request: &axum::http::Request<B>) -> Self {
        Self(request.extensions().get::<TrialTicket>().cloned())
    }

    /// [`claim`] with this call's grant.
    pub fn claim(&self, request: &mut InferenceRequest) -> Option<Response> {
        claim(self.0.as_ref(), request)
    }

    /// [`admit_call`] with this call's grant, on the gate `connection`
    /// mounts, for the team its principal speaks for and under the call's
    /// request id.
    pub fn admit(
        &self,
        connection: &super::NativeConnection,
        config: &crate::config::Config,
        request: &InferenceRequest,
        identity: &super::NativeIdentity,
        reserve_micros: impl FnOnce() -> u64,
    ) -> Result<Option<TrialHold>, Box<Response>> {
        admit_call(
            connection.services.trial_budget.as_ref(),
            self.0.as_ref(),
            config,
            request,
            connection.principal.organization.as_deref(),
            &identity.request_id,
            reserve_micros,
        )
    }
}

/// Decide the route's call: `Ok(None)` for a call that is no trial's,
/// `Ok(Some)` with the reservation for an admitted trial call, `Err` with
/// the refusal to answer. `reserve_micros` is asked only for a trial: the
/// call's worst case on its rendered body.
pub fn admit_call(
    gate: Option<&TrialBudgetMount>,
    ticket: Option<&TrialTicket>,
    config: &crate::config::Config,
    request: &InferenceRequest,
    organization: Option<&str>,
    request_id: &str,
    reserve_micros: impl FnOnce() -> u64,
) -> Result<Option<TrialHold>, Box<Response>> {
    let Some(ticket) = ticket else {
        return Ok(None);
    };
    let call = TrialCall {
        organization,
        model: &request.model,
        has_run_budget: request.run_budget.is_some(),
        subscription_can_serve: subscription_can_serve(config),
        reserve_micros: reserve_micros(),
        request_id,
    };
    admit(gate, ticket, call)
        .map(Some)
        .map_err(|error| Box::new(refusal_response(&error)))
}

/// What a trial's call cost, from the team path's reading `base` and the
/// attempts the serve loop recorded.
///
/// The team path prices the paid lane only. An attempt an API key served
/// outside that lane is billed by the provider, and here it is counted at
/// its METERED cost: the list price of the token counts the provider
/// reported for it ([`metered_micros`]). That amount is added to what the
/// paid lane settled.
///
/// The cost is unknown, and an unknown cost burns the reservation, the
/// call's worst case, whenever the metered amount cannot be stated without
/// the risk of counting less than the provider bills: the team path's own
/// reading is unknown; an attempt was sent and never answered, or replaced
/// before content; or a served attempt outside the paid lane has no whole
/// usage, no price, or an amount of zero.
pub fn cost(base: Cost, attempts: &[NativeAttempt]) -> Cost {
    let Cost::Known { micros, .. } = base else {
        return Cost::Unknown;
    };
    if super::run_budget::sent_and_unanswered(attempts) {
        return Cost::Unknown;
    }
    let mut metered = 0_u64;
    let mut counted = false;
    for attempt in attempts
        .iter()
        .filter(|attempt| !attempt.paid && attempt.serves())
    {
        let Some(micros) = metered_micros(attempt) else {
            return Cost::Unknown;
        };
        metered = metered.saturating_add(micros);
        counted = true;
    }
    if !counted {
        return base;
    }
    Cost::Known {
        micros: micros.saturating_add(metered),
        // The team budget's micros are valued at list price.
        basis: Some(Basis::OverflowListPrice),
    }
}

/// The list price of the usage the provider reported for one served
/// attempt, in micro-dollars, or `None` where no amount can be stated that
/// is certain not to be under the provider's bill:
///
/// - the counts are not whole (no provider terminal with explicit counts);
/// - the attempt's own model has no price row (a fast call is priced at the
///   model's fast rate; a model with no fast rate is priced at its base
///   rate, as the pricing rows rule it);
/// - it wrote to the prompt cache and the row has no one-hour price: the
///   serve loop's row states one cache-write figure with no lifetime, so it
///   is priced at the one-hour class, the dearer one;
/// - the amount is zero or does not fit.
pub fn metered_micros(attempt: &NativeAttempt) -> Option<u64> {
    let usage = attempt.usage.filter(|usage| usage.whole)?;
    let spend = hv_contracts::money::TokenSpend {
        input: usage.input,
        cache_read: usage.cache_read,
        cache_creation: 0,
        cache_creation_1h: usage.cache_creation,
        output: usage.output,
    };
    crate::pricing::strict_api_cost_micros_at(&attempt.model, usage.fast, spend)
        .ok()
        .flatten()
        .map(|micros| micros.0)
        .filter(|micros| *micros > 0)
}

/// A trial refusal as a response: 503 with the capacity document for a
/// spent ceiling or cap, 403 with the `not_admitted` document otherwise.
pub fn refusal_response(error: &InferenceError) -> Response {
    let body = serde_json::to_vec(error).unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = match error {
        InferenceError::Capacity { .. } => super::CAPACITY_STATUS,
        _ => StatusCode::FORBIDDEN,
    };
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}

fn not_admitted(code: &str, words: &str) -> InferenceError {
    InferenceError::NotAdmitted {
        reason: format!("{code}: {words}"),
    }
}

fn spent(code: &str, scope: CapacityScope, sum_micros: u64, bound_micros: u64) -> InferenceError {
    // The cap's sum also counts calls that a stop cut; a ceiling's never
    // does (the trial's own cut call refuses it before its sums are read).
    let tail = if code == CAP { CAP_TAIL } else { CEILING_TAIL };
    let detail = format!("{code}: {sum_micros} of {bound_micros} {tail}");
    InferenceError::Capacity {
        cause: CapacityCause::Budget,
        scope,
        retry_after_ms: None,
        detail: ShortText::new(&detail)
            .unwrap_or_else(|_| ShortText::new(code).expect("a static word")),
        run_budget: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ident::Name;

    const ORG: &str = "55555555-5555-4555-8555-555555555555";
    const KEY: &str = "ct/0123456789abcdef0123456789abcdef/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SIBLING: &str = "ct/0123456789abcdef0123456789abcdef/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    /// The request id of the calls [`call`] builds.
    const REQUEST: &str = "0b9d1c2e-5a6f-4c3d-9e8f-001122334455";
    /// The request id of an earlier call of the trial.
    const EARLIER: &str = "0b9d1c2e-5a6f-4c3d-9e8f-00112233aaaa";
    /// The request id of a sibling trial's call.
    const SIBLING_REQUEST: &str = "0b9d1c2e-5a6f-4c3d-9e8f-00112233bbbb";
    /// A trial of another campaign.
    const OTHER_CAMPAIGN: &str =
        "ct/fedcba9876543210fedcba9876543210/cccccccccccccccccccccccccccccccc";

    /// A ledger with fixed sums by key; the campaign's sum is the sum of
    /// the keys under the prefix.
    #[derive(Default)]
    struct Ledger {
        spent: Mutex<HashMap<String, u64>>,
        /// The ids with a fact, by key.
        with_fact: Mutex<HashMap<String, Vec<String>>>,
        /// How often the facts were asked for.
        fact_reads: Mutex<u64>,
        /// The ids that have their fact from the second read on.
        settles_after_first_read: Mutex<Vec<String>>,
        /// The worst case the team budget recorded at a call's admission,
        /// by request id: what the operator's settle writes as the fact
        /// of a call a stop cut.
        reserved: Mutex<HashMap<String, u64>>,
        /// Run once, inside the next read of a trial's sum, after the sum
        /// was taken: what happens elsewhere while a call is being decided.
        during_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        unreadable: bool,
        /// The store's own text when the trial's sum cannot be read.
        trial_fails: Option<&'static str>,
        /// The same for the campaign's sum.
        campaign_fails: Option<&'static str>,
    }

    impl Ledger {
        fn with(spent: &[(&str, u64)]) -> Arc<Self> {
            Arc::new(Self {
                spent: Mutex::new(
                    spent
                        .iter()
                        .map(|(key, micros)| ((*key).to_owned(), *micros))
                        .collect(),
                ),
                ..Self::default()
            })
        }
    }

    impl TrialLedger for Ledger {
        fn trial_spent(&self, _organization: &str, key: &str) -> Result<u64, String> {
            if self.unreadable {
                return Err("the store is closed".to_owned());
            }
            if let Some(text) = self.trial_fails {
                return Err(text.to_owned());
            }
            let sum = self.spent.lock().unwrap().get(key).copied().unwrap_or(0);
            let during = self.during_read.lock().unwrap().take();
            if let Some(during) = during {
                during();
            }
            Ok(sum)
        }

        fn campaign_spent(
            &self,
            _organization: &str,
            prefix: CampaignPrefix<'_>,
        ) -> Result<u64, String> {
            if self.unreadable {
                return Err("the store is closed".to_owned());
            }
            if let Some(text) = self.campaign_fails {
                return Err(text.to_owned());
            }
            Ok(self
                .spent
                .lock()
                .unwrap()
                .iter()
                .filter(|(key, _)| key.starts_with(prefix.as_str()))
                .map(|(_, micros)| *micros)
                .sum())
        }

        fn with_fact(
            &self,
            _organization: &str,
            key: &str,
            request_ids: &[String],
        ) -> Result<Vec<String>, String> {
            let mut reads = self.fact_reads.lock().unwrap();
            *reads += 1;
            let late = self.settles_after_first_read.lock().unwrap();
            let with_fact = self.with_fact.lock().unwrap();
            let settled = with_fact.get(key);
            Ok(request_ids
                .iter()
                .filter(|id| {
                    settled.is_some_and(|ids| ids.contains(*id))
                        || (*reads >= 2 && late.contains(*id))
                })
                .cloned()
                .collect())
        }

        fn reserved(&self, _organization: &str, request_id: &str) -> Result<Option<u64>, String> {
            if self.unreadable {
                return Err("the store is closed".to_owned());
            }
            Ok(self.reserved.lock().unwrap().get(request_id).copied())
        }
    }

    fn model(pool: &str, model: &str) -> ModelRef {
        ModelRef {
            pool: Name::new(pool).unwrap(),
            model: Name::new(model).unwrap(),
            effort: None,
        }
    }

    fn ticket(key: &str, ceiling_micros: u64) -> TrialTicket {
        TrialTicket {
            key: key.to_owned(),
            model: model("lab", "pilot"),
            ceiling_micros,
        }
    }

    fn call(model: &ModelRef, reserve_micros: u64) -> TrialCall<'_> {
        TrialCall {
            organization: Some(ORG),
            model,
            has_run_budget: false,
            subscription_can_serve: false,
            reserve_micros,
            request_id: REQUEST,
        }
    }

    /// This daemon's claim rows with no outcome, by key; with a text, the
    /// rows cannot be read and the text is the store's own.
    #[derive(Debug, Default)]
    struct Claims(Mutex<HashMap<String, Vec<String>>>, Option<&'static str>);

    impl Claims {
        fn of(key: &str, request_ids: &[&str]) -> Arc<Self> {
            let claims = Self::default();
            claims.0.lock().unwrap().insert(
                key.to_owned(),
                request_ids.iter().map(|id| (*id).to_owned()).collect(),
            );
            Arc::new(claims)
        }
    }

    impl ClaimRows for Claims {
        fn unsettled_served(
            &self,
            scope: &str,
            commission_id: &str,
        ) -> Result<Vec<String>, String> {
            assert_eq!(scope, ORG);
            if let Some(text) = self.1 {
                return Err(text.to_owned());
            }
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(commission_id)
                .cloned()
                .unwrap_or_default())
        }

        fn unsettled_served_under(
            &self,
            scope: &str,
            commission_prefix: &str,
            limit: u32,
        ) -> Result<Vec<(String, String)>, String> {
            assert_eq!(scope, ORG);
            if let Some(text) = self.1 {
                return Err(text.to_owned());
            }
            let mut rows: Vec<(String, String)> = self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|(key, _)| key.starts_with(commission_prefix))
                .flat_map(|(key, ids)| ids.iter().map(move |id| (key.clone(), id.clone())))
                .collect();
            rows.sort();
            rows.truncate(limit as usize);
            Ok(rows)
        }
    }

    /// A writer the test reads: what a scoped log subscriber writes.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn mount(ledger: Arc<Ledger>, cap_micros: Option<u64>) -> TrialBudgetMount {
        mount_with(ledger, Arc::new(Claims::default()), cap_micros)
    }

    fn mount_with(
        ledger: Arc<Ledger>,
        claims: Arc<Claims>,
        cap_micros: Option<u64>,
    ) -> TrialBudgetMount {
        TrialBudgetMount(TrialBudgetGate::new(ledger, claims, cap_micros))
    }

    /// The code of a `not_admitted` refusal, or the first word of a
    /// capacity refusal's detail with its scope.
    fn word(refused: Result<TrialHold, InferenceError>) -> String {
        match refused {
            Ok(_) => "admitted".to_owned(),
            Err(InferenceError::NotAdmitted { reason }) => {
                reason.split(':').next().unwrap_or_default().to_owned()
            }
            Err(InferenceError::Capacity {
                cause: CapacityCause::Budget,
                scope,
                detail,
                ..
            }) => format!(
                "{}/{scope:?}",
                detail.as_str().split(':').next().unwrap_or_default()
            ),
            Err(other) => format!("{other:?}"),
        }
    }

    #[test]
    fn a_call_within_the_ceiling_and_the_cap_is_admitted_and_holds_its_reserve() {
        let gate = mount(Ledger::with(&[(KEY, 1_000)]), Some(10_000));
        let pilot = model("lab", "pilot");
        let hold = admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 4_000))
            .expect("1000 spent and 4000 reserved fit a ceiling of 5000");
        assert_eq!(hold.reserve_micros(), 4_000);
        assert_eq!(hold.key(), KEY);
        // The open reservation counts: one more micro-dollar does not fit.
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1))),
            "trial_ceiling/Person",
            "OBSERVED a second call admitted beside an open reservation that fills the ceiling"
        );
        drop(hold);
        admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1))
            .expect("the reservation given back makes room again");
    }

    #[test]
    fn another_model_than_the_grants_is_refused_before_any_reservation() {
        let gate = mount(Ledger::with(&[]), Some(10_000));
        for other in [model("lab", "other"), model("main", "pilot")] {
            assert_eq!(
                word(admit(Some(&gate), &ticket(KEY, 5_000), call(&other, 1))),
                MODEL,
                "{other:?}"
            );
        }
        assert!(
            gate.0.calls().open.is_empty(),
            "a refused call holds nothing"
        );
    }

    #[test]
    fn an_effort_the_grant_did_not_name_is_refused() {
        let gate = mount(Ledger::with(&[]), Some(10_000));
        let mut effortful = model("lab", "pilot");
        effortful.effort = Some(Name::new("max").unwrap());
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), call(&effortful, 1))),
            MODEL
        );
    }

    #[test]
    fn a_call_a_subscription_account_could_serve_is_refused_by_name() {
        let gate = mount(Ledger::with(&[]), Some(10_000));
        let pilot = model("lab", "pilot");
        let mut on_subscription = call(&pilot, 1);
        on_subscription.subscription_can_serve = true;
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), on_subscription)),
            SUBSCRIPTION_ROUTE
        );
        assert!(
            gate.0.calls().open.is_empty(),
            "a refused call holds nothing"
        );
    }

    #[test]
    fn a_call_with_no_price_is_refused() {
        let gate = mount(Ledger::with(&[]), Some(10_000));
        let pilot = model("lab", "pilot");
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 0))),
            UNPRICED
        );
    }

    #[test]
    fn a_trial_request_with_a_run_budget_of_its_own_is_refused() {
        let gate = mount(Ledger::with(&[]), Some(10_000));
        let pilot = model("lab", "pilot");
        let mut budgeted = call(&pilot, 1);
        budgeted.has_run_budget = true;
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), budgeted)),
            RUN_BUDGET
        );
    }

    #[test]
    fn no_campaign_cap_set_refuses_every_trial_call() {
        let pilot = model("lab", "pilot");
        for cap in [None, Some(0)] {
            let gate = mount(Ledger::with(&[]), cap);
            assert_eq!(
                word(admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1))),
                CAP_UNSET,
                "{cap:?}"
            );
        }
    }

    #[test]
    fn the_campaign_cap_sums_every_trial_of_the_campaign_and_their_open_reservations() {
        let gate = mount(
            Ledger::with(&[(KEY, 3_000), (SIBLING, 4_000)]),
            Some(10_000),
        );
        let pilot = model("lab", "pilot");
        // 7000 spent by two trials; this trial's own ceiling has room for
        // 5000 more, the campaign for 3000.
        assert_eq!(
            word(admit(
                Some(&gate),
                &ticket(KEY, 50_000),
                call(&pilot, 3_001)
            )),
            "campaign_cap/Team"
        );
        let hold = admit(Some(&gate), &ticket(KEY, 50_000), call(&pilot, 2_000))
            .expect("9000 of 10000 fits");
        // The sibling trial sees the first trial's open reservation.
        assert_eq!(
            word(admit(
                Some(&gate),
                &ticket(SIBLING, 50_000),
                call(&pilot, 1_001)
            )),
            "campaign_cap/Team",
            "OBSERVED a sibling trial admitted past the cap beside an open reservation"
        );
        drop(hold);
    }

    #[test]
    fn a_refusal_for_money_says_the_sum_so_far_and_the_bound() {
        let gate = mount(Ledger::with(&[(KEY, 4_500)]), Some(10_000));
        let pilot = model("lab", "pilot");
        let refused = admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 600));
        let Err(InferenceError::Capacity { detail, .. }) = refused else {
            panic!("OBSERVED no capacity refusal; EXPECTED the trial's ceiling");
        };
        assert_eq!(
            detail.as_str(),
            "trial_ceiling: 4500 of 5000 micro-dollars are settled or held"
        );
    }

    #[test]
    fn an_admitted_call_that_was_never_settled_refuses_the_trials_next_call() {
        // A claim row of the trial with no outcome, no fact and no
        // reservation here: a call a stop cut.
        // Its admission recorded a worst case of 1 (VIBE-3831: a sibling's
        // sum counts it; with none recorded the sibling would be refused).
        let cut = Ledger::with(&[]);
        cut.reserved.lock().unwrap().insert(EARLIER.to_owned(), 1);
        let gate = mount_with(cut, Claims::of(KEY, &[EARLIER]), Some(10_000));
        let pilot = model("lab", "pilot");
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1))),
            CALL_UNSETTLED
        );
        admit(Some(&gate), &ticket(SIBLING, 5_000), call(&pilot, 1))
            .expect("another trial of the campaign is not held by it");
        // With its fact, the same row is a settled call.
        let settled = Ledger::with(&[(KEY, 7)]);
        settled
            .with_fact
            .lock()
            .unwrap()
            .insert(KEY.to_owned(), vec![EARLIER.to_owned()]);
        let gate = mount_with(settled, Claims::of(KEY, &[EARLIER]), Some(10_000));
        admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1))
            .expect("a claim row whose call has its fact is settled");
    }

    /// What a sibling trial's call for `micros` is answered: `admitted`, or
    /// the refusal's word with, for a money refusal, the sum it names.
    fn sibling_asks(gate: &TrialBudgetMount, pilot: &ModelRef, micros: u64) -> String {
        let mut asked = call(pilot, micros);
        asked.request_id = SIBLING_REQUEST;
        match admit(Some(gate), &ticket(SIBLING, 1_000), asked) {
            Err(InferenceError::Capacity {
                cause: CapacityCause::Budget,
                scope,
                detail,
                ..
            }) => {
                let mut parts = detail.as_str().split(':');
                let code = parts.next().unwrap_or_default();
                let sum = parts
                    .next()
                    .unwrap_or_default()
                    .split_whitespace()
                    .next()
                    .unwrap_or_default();
                format!("{code}/{scope:?} at {sum}")
            }
            other => word(other),
        }
    }

    /// VIBE-3831. A trial's call is admitted and the daemon stops before the
    /// call is settled: its claim row has no outcome, no fact is written,
    /// and its worst case stands on its admission row. The gate of the next
    /// start holds no reservation for it. A sibling trial of the same
    /// campaign must still meet that call in the campaign's sum: under a cap
    /// of 100 beside a cut call of 80, the sibling is admitted for 20 and
    /// refused for 21. The cut trial itself stays refused until the operator
    /// settles it, another campaign is not touched, and once the operator
    /// has written the call's fact the sum is 80, never 160.
    #[test]
    fn after_a_restart_a_sibling_trial_still_meets_a_cut_calls_worst_case_in_the_campaigns_cap() {
        let ledger = Ledger::with(&[]);
        let claims = Arc::new(Claims::default());
        let pilot = model("lab", "pilot");

        // Before the stop: the call is admitted, the team budget records its
        // worst case, and the route writes its claim row.
        let before = mount_with(ledger.clone(), claims.clone(), Some(100));
        let held = admit(Some(&before), &ticket(KEY, 1_000), call(&pilot, 80))
            .expect("80 fits a cap of 100");
        ledger
            .reserved
            .lock()
            .unwrap()
            .insert(REQUEST.to_owned(), 80);
        claims
            .0
            .lock()
            .unwrap()
            .insert(KEY.to_owned(), vec![REQUEST.to_owned()]);
        // The stop: nothing settles the call, and its reservation goes with
        // the process.
        std::mem::forget(held);
        drop(before);
        assert_eq!(
            ledger.reserved.lock().unwrap().get(REQUEST),
            Some(&80),
            "the fixture holds the cut call's recorded worst case"
        );

        // The next start: a gate built anew over the same stores.
        let gate = mount_with(ledger.clone(), claims.clone(), Some(100));
        assert_eq!(
            sibling_asks(&gate, &pilot, 21),
            "campaign_cap/Team at 80",
            "OBSERVED the answer to a sibling trial's call for 21 after a restart, beside a call \
             of 80 that the stop cut, under a campaign cap of 100; EXPECTED the campaign's cap \
             with the cut call's 80 in its sum"
        );
        assert_eq!(
            sibling_asks(&gate, &pilot, 20),
            "admitted",
            "80 and 20 are the cap exactly"
        );
        // The cut trial itself waits for the operator.
        let mut again = call(&pilot, 1);
        again.request_id = EARLIER;
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 1_000), again)),
            CALL_UNSETTLED
        );
        // Another campaign's sum is its own.
        admit(
            Some(&gate),
            &ticket(OTHER_CAMPAIGN, 1_000),
            call(&pilot, 100),
        )
        .expect("a cut call of one campaign takes nothing from another's cap");

        // The operator settles the cut call: its fact is written at its
        // recorded worst case. It is then counted once, in its fact.
        ledger.spent.lock().unwrap().insert(KEY.to_owned(), 80);
        ledger
            .with_fact
            .lock()
            .unwrap()
            .insert(KEY.to_owned(), vec![REQUEST.to_owned()]);
        assert_eq!(
            sibling_asks(&gate, &pilot, 21),
            "campaign_cap/Team at 80",
            "OBSERVED the campaign's sum after the cut call was settled at 80; EXPECTED 80: the \
             call is counted in its fact and no longer as a cut call"
        );
        assert_eq!(sibling_asks(&gate, &pilot, 20), "admitted");
    }

    /// VIBE-3831, the coordinator's choice of 27 November 2026: a cut sibling
    /// call whose admission recorded no worst case cannot be counted, so the
    /// campaign's calls are refused; the cap is never computed as if that
    /// call had cost nothing. Which words the refusal carries is settled by
    /// the design ticket; this test holds only that the call is not
    /// admitted.
    #[test]
    fn a_cut_sibling_call_with_no_recorded_worst_case_is_never_counted_as_nothing() {
        let ledger = Ledger::with(&[]);
        let gate = mount_with(ledger.clone(), Claims::of(KEY, &[EARLIER]), Some(100));
        let pilot = model("lab", "pilot");
        assert!(
            ledger.reserved.lock().unwrap().is_empty(),
            "the fixture records no worst case for the cut call"
        );
        assert_ne!(
            sibling_asks(&gate, &pilot, 1),
            "admitted",
            "OBSERVED a sibling trial's call beside a cut call of its campaign that has no \
             recorded worst case; EXPECTED a refusal"
        );
    }

    /// The ticket's own copy of the ruled sentences (CAD-3784, FINAL), as a
    /// fixture with each line's bytes. The gate's constants are these lines,
    /// byte for byte; nothing here states a sentence of its own.
    fn ruled_line(number: u64) -> String {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/words/cad-3784-campaign-cap-gate.json"
        ))
        .expect("the fixture is JSON");
        assert_eq!(fixture["ticket"], "CAD-3784");
        assert_eq!(
            fixture["comment_id"],
            "2785a28a-e77c-4620-8f21-4be92415d990"
        );
        let entry = fixture["lines"]
            .as_array()
            .expect("the lines")
            .iter()
            .find(|entry| entry["line"] == number)
            .unwrap_or_else(|| panic!("line {number} is in the fixture"));
        let text = entry["text"].as_str().expect("a line's text");
        assert_eq!(
            Some(text.len() as u64),
            entry["bytes"].as_u64(),
            "line {number} has the bytes the fixture records"
        );
        assert!(
            !text.contains('\u{2019}') && !text.contains('\u{2018}'),
            "every apostrophe of line {number} is the plain one"
        );
        text.to_owned()
    }

    #[test]
    fn the_campaign_caps_sentences_are_the_ruled_letters_byte_for_byte() {
        // Line 1: the cap's detail, with its two values in place.
        let InferenceError::Capacity { detail, .. } = spent(CAP, CapacityScope::Team, 80, 100)
        else {
            panic!("the cap's refusal is a capacity refusal");
        };
        assert_eq!(
            detail.as_str(),
            ruled_line(1)
                .replace("\u{2039}sum\u{203a}", "80")
                .replace("\u{2039}bound\u{203a}", "100")
        );
        // Line 2: the refusal for a cut call with no recorded worst case, in
        // the frame of the trial's own unsettled call.
        let InferenceError::NotAdmitted { reason } =
            not_admitted(COST_UNKNOWN, COST_UNKNOWN_SENTENCE)
        else {
            panic!("the refusal is a not-admitted refusal");
        };
        assert_eq!(reason, format!("campaign_cost_unknown: {}", ruled_line(2)));
        // Lines 10 and 11: the two log messages.
        assert_eq!(CAP_WITH_CUT_CALLS_LOG, ruled_line(10));
        assert_eq!(COST_UNKNOWN_LOG, ruled_line(11));
        // The trial ceiling keeps its own tail: its sum never holds a cut call.
        let InferenceError::Capacity { detail, .. } =
            spent(CEILING, CapacityScope::Person, 80, 100)
        else {
            panic!("the ceiling's refusal is a capacity refusal");
        };
        assert_eq!(
            detail.as_str(),
            "trial_ceiling: 80 of 100 micro-dollars are settled or held"
        );
    }

    /// What the log holds of one refused call of a sibling trial: the refusal
    /// and the lines a subscriber at `level` captured.
    fn sibling_refused_with_log(
        ledger: Arc<Ledger>,
        claims: Arc<Claims>,
        cap: u64,
        micros: u64,
        level: tracing::Level,
    ) -> (String, String) {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(level)
            .with_writer(move || writer.clone())
            .finish();
        let guard = tracing::subscriber::set_default(subscriber);
        let gate = mount_with(ledger, claims, Some(cap));
        let pilot = model("lab", "pilot");
        let mut asked = call(&pilot, micros);
        asked.request_id = SIBLING_REQUEST;
        let refused = admit(Some(&gate), &ticket(SIBLING, 1_000), asked);
        drop(guard);
        let reason = match refused {
            Ok(_) => "admitted".to_owned(),
            Err(InferenceError::NotAdmitted { reason }) => reason,
            Err(InferenceError::Capacity { detail, .. }) => detail.as_str().to_owned(),
            Err(other) => format!("{other:?}"),
        };
        let log = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
        (reason, log)
    }

    /// The refusal for a cut sibling call with no recorded worst case is the
    /// ruled sentence under its own code word, and it names no trial; the
    /// operator's log has the message with the trial key and the request id
    /// of the call that holds the campaign.
    #[test]
    fn a_cut_call_with_no_recorded_worst_case_refuses_by_its_own_word_and_the_key_is_in_the_log_only(
    ) {
        let (reason, log) = sibling_refused_with_log(
            Ledger::with(&[]),
            Claims::of(KEY, &[EARLIER]),
            100,
            1,
            tracing::Level::ERROR,
        );
        assert_eq!(reason, format!("{COST_UNKNOWN}: {COST_UNKNOWN_SENTENCE}"));
        assert!(
            !reason.contains(KEY) && !reason.contains(EARLIER),
            "OBSERVED the answer {reason:?}; EXPECTED no trial key and no request id of the \
             other trial in it"
        );
        let line = log.lines().find(|line| line.contains(COST_UNKNOWN_LOG));
        assert!(
            line.is_some_and(|line| {
                line.contains(KEY) && line.contains(EARLIER) && line.contains(SIBLING_REQUEST)
            }),
            "OBSERVED the log {log:?}; EXPECTED one line with the message, the trial key and \
             request id of the cut call, and the refused call's request id"
        );
    }

    /// A cap refusal whose sum holds a cut call of another trial writes the
    /// operator's line with that trial's key, its call and its worst case; a
    /// cap refusal with no cut call in its sum writes none.
    #[test]
    fn a_cap_refusal_with_a_cut_call_in_its_sum_names_the_cut_call_in_the_log_only() {
        let ledger = Ledger::with(&[]);
        ledger
            .reserved
            .lock()
            .unwrap()
            .insert(EARLIER.to_owned(), 80);
        let (reason, log) = sibling_refused_with_log(
            ledger,
            Claims::of(KEY, &[EARLIER]),
            100,
            21,
            tracing::Level::WARN,
        );
        assert_eq!(reason, format!("campaign_cap: 80 of 100 {CAP_TAIL}"));
        assert!(
            !reason.contains(KEY) && !reason.contains(EARLIER),
            "{reason:?}"
        );
        let line = log
            .lines()
            .find(|line| line.contains(CAP_WITH_CUT_CALLS_LOG));
        assert!(
            line.is_some_and(|line| {
                line.contains(KEY) && line.contains(EARLIER) && line.contains("80")
            }),
            "OBSERVED the log {log:?}; EXPECTED one line with the message and the cut call"
        );
        // The control: the cap reached by facts alone logs nothing.
        let (reason, log) = sibling_refused_with_log(
            Ledger::with(&[(KEY, 80)]),
            Arc::new(Claims::default()),
            100,
            21,
            tracing::Level::WARN,
        );
        assert_eq!(reason, format!("campaign_cap: 80 of 100 {CAP_TAIL}"));
        assert!(
            !log.contains(CAP_WITH_CUT_CALLS_LOG),
            "OBSERVED the log {log:?} for a cap reached by facts alone; EXPECTED no such line"
        );
    }

    /// More cut calls than the gate's bound, and a claim store that cannot
    /// answer the prefix read, each refuse the call as unread: a sum over a
    /// part of the cut calls is never taken, and neither is none.
    #[test]
    fn more_cut_calls_than_the_bound_and_an_unreadable_prefix_read_refuse_as_unread() {
        let ledger = Ledger::with(&[]);
        let claims = Arc::new(Claims::default());
        {
            let mut reserved = ledger.reserved.lock().unwrap();
            let mut rows = claims.0.lock().unwrap();
            let ids: Vec<String> = (0..=CUT_CALLS_MAX)
                .map(|n| format!("0b9d1c2e-5a6f-4c3d-9e8f-{n:012x}"))
                .collect();
            for id in &ids {
                reserved.insert(id.clone(), 1);
            }
            rows.insert(KEY.to_owned(), ids);
        }
        let pilot = model("lab", "pilot");
        let gate = mount_with(ledger, claims, Some(u64::MAX));
        assert_eq!(
            sibling_asks(&gate, &pilot, 1),
            UNREAD,
            "OBSERVED the answer beside one cut call more than the bound; EXPECTED the unread \
             refusal"
        );
        let unreadable = mount_with(
            Ledger::with(&[]),
            Arc::new(Claims(Mutex::default(), Some("the claim store is closed"))),
            Some(100),
        );
        assert_eq!(sibling_asks(&unreadable, &pilot, 1), UNREAD);
    }

    #[test]
    fn a_call_in_flight_in_this_daemon_is_not_a_cut_call() {
        let claims = Arc::new(Claims::default());
        let gate = mount_with(Ledger::with(&[]), claims.clone(), Some(10_000));
        let pilot = model("lab", "pilot");
        let held =
            admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1)).expect("the first call");
        // The route writes the call's claim row once the gate holds its
        // reservation: no outcome yet, no fact yet.
        claims
            .0
            .lock()
            .unwrap()
            .insert(KEY.to_owned(), vec![REQUEST.to_owned()]);
        let mut next = call(&pilot, 1);
        next.request_id = EARLIER;
        let second = admit(Some(&gate), &ticket(KEY, 5_000), next)
            .expect("a call in flight is not a cut call");
        // Its reservation gone with no fact written, it is one.
        drop(held);
        drop(second);
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), next)),
            CALL_UNSETTLED
        );
    }

    #[test]
    fn a_call_that_settles_while_another_is_decided_is_counted_at_least_once() {
        let ledger = Ledger::with(&[]);
        let gate = mount(ledger.clone(), Some(100_000));
        let pilot = model("lab", "pilot");
        // The trial's first call is open: 4000 of its ceiling of 5000.
        let mut first = call(&pilot, 4_000);
        first.request_id = EARLIER;
        let open = admit(Some(&gate), &ticket(KEY, 5_000), first).expect("the first call");
        // While the second call's sums are read, the first call settles on
        // another thread, as a settlement does: its fact is written, then
        // its reservation is given back. The read's own answer is the sum
        // from before that fact.
        let (handle_out, handle_in) = std::sync::mpsc::channel();
        let writer = ledger.clone();
        *ledger.during_read.lock().unwrap() = Some(Box::new(move || {
            let (done, settled) = std::sync::mpsc::channel();
            let settlement = std::thread::spawn(move || {
                writer.spent.lock().unwrap().insert(KEY.to_owned(), 4_000);
                drop(open);
                let _ = done.send(());
            });
            // The settlement ends at once, or waits for the decision under
            // way; either way the decision goes on after this.
            let _ = settled.recv_timeout(std::time::Duration::from_millis(300));
            let _ = handle_out.send(settlement);
        }));
        let second = word(admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 2_000)));
        handle_in
            .recv()
            .expect("the settlement ran")
            .join()
            .expect("the settlement ended");
        assert_eq!(
            second, "trial_ceiling/Person",
            "OBSERVED the second call decided as {second}; EXPECTED the ceiling's refusal: the \
             first call counts in its fact or in its reservation, never in neither"
        );
        // With the first call settled, its fact alone counts.
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 2_000))),
            "trial_ceiling/Person"
        );
        admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1_000))
            .expect("1000 beside the settled 4000 fits the ceiling of 5000");
    }

    #[test]
    fn a_settlement_that_wrote_no_fact_keeps_the_reservation() {
        let ledger = Ledger::with(&[]);
        let gate = mount(ledger.clone(), Some(10_000));
        let pilot = model("lab", "pilot");
        let full = |gate: &TrialBudgetMount| {
            word(admit(Some(gate), &ticket(KEY, 5_000), call(&pilot, 2_000)))
        };
        // A fact was owed and the store holds none: the reservation stays,
        // and the next call still meets it.
        admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 4_000))
            .expect("the first call")
            .settled(true);
        assert_eq!(
            full(&gate),
            "trial_ceiling/Person",
            "OBSERVED the reservation given back after a settlement that wrote no fact"
        );
        // The fact is there: the reservation goes back (the ledger's sum now
        // carries the call).
        let gate = mount(ledger.clone(), Some(10_000));
        ledger
            .with_fact
            .lock()
            .unwrap()
            .insert(KEY.to_owned(), vec![REQUEST.to_owned()]);
        admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 4_000))
            .expect("the first call")
            .settled(true);
        assert_eq!(full(&gate), "admitted");
        // No fact was owed (the call was never dispatched and cost nothing).
        let gate = mount(Ledger::with(&[]), Some(10_000));
        admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 4_000))
            .expect("the first call")
            .settled(false);
        assert_eq!(full(&gate), "admitted");
    }

    #[test]
    fn a_call_that_settles_while_the_gate_reads_is_not_a_cut_call() {
        // The first reads list the call with no fact; its fact is written
        // and its reservation given back before the gate looks; the second
        // read finds the fact.
        let ledger = Ledger::with(&[]);
        ledger
            .settles_after_first_read
            .lock()
            .unwrap()
            .push(EARLIER.to_owned());
        let gate = mount_with(ledger.clone(), Claims::of(KEY, &[EARLIER]), Some(10_000));
        let pilot = model("lab", "pilot");
        admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1))
            .expect("a call with its fact by the second read is settled");
        assert_eq!(*ledger.fact_reads.lock().unwrap(), 2);
    }

    /// A store's own error text is the operator's to read, never the
    /// caller's: the refused call's body is one fixed sentence with the
    /// call's request id, and the store's text is in this service's log
    /// beside that id. Asked of each of the three reads a refusal can come
    /// from, with a marked text that looks like what a store prints.
    #[tokio::test]
    async fn a_ledger_that_cannot_be_read_refuses_by_one_sentence_and_logs_the_stores_text() {
        const MARK: &str = "MARKED-STORE-TEXT unable to open database file: /srv/team/state.sqlite";
        let pilot = model("lab", "pilot");
        let cases: [(&str, Arc<Ledger>, Arc<Claims>); 3] = [
            (
                "the claim rows",
                Arc::new(Ledger::default()),
                Arc::new(Claims(Mutex::default(), Some(MARK))),
            ),
            (
                "the trial's sum",
                Arc::new(Ledger {
                    trial_fails: Some(MARK),
                    ..Ledger::default()
                }),
                Arc::new(Claims::default()),
            ),
            (
                "the campaign's sum",
                Arc::new(Ledger {
                    campaign_fails: Some(MARK),
                    ..Ledger::default()
                }),
                Arc::new(Claims::default()),
            ),
        ];
        for (what, ledger, claims) in cases {
            let captured = Captured::default();
            let writer = captured.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_max_level(tracing::Level::ERROR)
                .with_writer(move || writer.clone())
                .finish();
            let guard = tracing::subscriber::set_default(subscriber);
            let gate = mount_with(ledger, claims, Some(10_000));
            let refused = admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1));
            drop(guard);
            let error = match refused {
                Err(error) => error,
                Ok(_) => panic!("a call was admitted while {what} could not be read"),
            };
            let body = axum::body::to_bytes(refusal_response(&error).into_body(), usize::MAX)
                .await
                .expect("the refusal's body");
            let body = String::from_utf8_lossy(&body).into_owned();
            let sentence = format!(
                "trial_ledger_unread: the trial's ledger could not be read (request {REQUEST})"
            );
            assert!(
                body.contains(&sentence) && !body.contains("MARKED-STORE-TEXT"),
                "OBSERVED the refused call's body {body} when {what} could not be read; \
                 EXPECTED the sentence {sentence:?} and nothing of the store's own text"
            );
            let log = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
            let line = log.lines().find(|line| line.contains(MARK));
            assert!(
                line.is_some_and(|line| line.contains(REQUEST)),
                "OBSERVED the log {log:?} when {what} could not be read; EXPECTED one line with \
                 the store's text and the request id {REQUEST}"
            );
        }
    }

    #[test]
    fn sums_that_cannot_be_read_refuse_and_no_gate_refuses() {
        let pilot = model("lab", "pilot");
        let unreadable = Arc::new(Ledger {
            unreadable: true,
            ..Ledger::default()
        });
        let gate = mount(unreadable, Some(10_000));
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), call(&pilot, 1))),
            UNREAD
        );
        assert_eq!(
            word(admit(None, &ticket(KEY, 5_000), call(&pilot, 1))),
            GATE_UNMOUNTED
        );
        let mut teamless = call(&pilot, 1);
        teamless.organization = None;
        assert_eq!(
            word(admit(Some(&gate), &ticket(KEY, 5_000), teamless)),
            GATE_UNMOUNTED
        );
    }

    /// The sentences a refused trial reads, as the design board ruled them
    /// (24 November 2026): each whole, behind its code word. A sentence
    /// outside this table is a change of words and wants a ruling. The
    /// cap's was ruled again on 27 November 2026 (CAD-3784, line 1) and is
    /// read from the ticket's fixture.
    #[test]
    fn each_refusal_reads_as_its_ruled_sentence() {
        let pilot = model("lab", "pilot");
        let reason = |refused: Result<TrialHold, InferenceError>| match refused {
            Err(InferenceError::NotAdmitted { reason }) => reason,
            Err(InferenceError::Capacity { detail, .. }) => detail.as_str().to_owned(),
            other => panic!("{:?}", other.map(|_| "admitted")),
        };
        let gate = || mount(Ledger::with(&[(KEY, 4_500)]), Some(10_000));
        assert_eq!(
            reason(admit(None, &ticket(KEY, 5_000), call(&pilot, 1))),
            "trial_gate_unmounted: this service does not serve campaign trials"
        );
        let mut budgeted = call(&pilot, 1);
        budgeted.has_run_budget = true;
        assert_eq!(
            reason(admit(Some(&gate()), &ticket(KEY, 5_000), budgeted)),
            "trial_run_budget: a campaign trial's call carries no commission budget of its own"
        );
        assert_eq!(
            reason(admit(Some(&gate()), &ticket(KEY, 5_000), call(&pilot, 0))),
            "trial_unpriced: the call has no price, so no hold can be placed for it"
        );
        assert_eq!(
            reason(admit(
                Some(&mount(Ledger::with(&[]), None)),
                &ticket(KEY, 5_000),
                call(&pilot, 1)
            )),
            "campaign_cap_unset: this team server has no campaign limit set \
             (inference.remote.campaign_cap_micro_usd)"
        );
        assert_eq!(
            reason(admit(Some(&gate()), &ticket(KEY, 5_000), call(&pilot, 501))),
            "trial_ceiling: 4500 of 5000 micro-dollars are settled or held"
        );
        assert_eq!(
            reason(admit(
                Some(&mount(Ledger::with(&[(SIBLING, 9_900)]), Some(10_000))),
                &ticket(KEY, 5_000),
                call(&pilot, 101)
            )),
            ruled_line(1)
                .replace("\u{2039}sum\u{203a}", "9900")
                .replace("\u{2039}bound\u{203a}", "10000")
        );
    }

    #[test]
    fn the_key_prefix_is_reserved_and_names_its_campaign() {
        let built = |key: &'static str| CampaignPrefix::of(key).map(|prefix| prefix.as_str());
        assert_eq!(built(KEY), Some("ct/0123456789abcdef0123456789abcdef/"));
        assert_eq!(built(SIBLING), built(KEY), "one campaign, one prefix");
        // Only a whole trial key builds a prefix, and the prefix always ends
        // in its slash: none can be built that a longer campaign id extends.
        for not_a_key in [
            "ct/0123456789abcdef0123456789abcdef",
            "ct/0123456789abcdef0123456789abcdef/",
            "ct/0123456789abcdef0123456789abcdef/short",
            "ct/0123456789abcdef0123456789abcde/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ct/0123456789abcdef0123456789abcdef0/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ct/0123456789ABCDEF0123456789ABCDEF/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ct/0123456789abcdef0123456789abcdef/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/x",
            "ct/short",
            "commission-7",
            "",
        ] {
            assert_eq!(built(not_a_key), None, "{not_a_key:?}");
        }
        assert!(built(KEY).is_some_and(|prefix| prefix.ends_with('/')));
        assert!(claims_reserved_prefix(Some("ct/anything")));
        assert!(!claims_reserved_prefix(Some("commission-7")));
        assert!(!claims_reserved_prefix(None));
    }

    #[test]
    fn a_record_keeps_a_trials_key_and_never_another_calls_claim_of_the_prefix() {
        let claiming = |commission: &str| Attribution {
            commission: Some(CommissionId::new(commission).unwrap()),
            ..Attribution::default()
        };
        let kept = |attribution: &Attribution| {
            attribution
                .commission
                .as_ref()
                .map(|id| id.as_str().to_owned())
        };
        // A trial: the server's key, whatever the body claimed.
        let mut trial = claiming("commission-7");
        stamp_claim(&mut trial, Some(KEY));
        assert_eq!(kept(&trial).as_deref(), Some(KEY));
        let mut silent = Attribution::default();
        stamp_claim(&mut silent, Some(KEY));
        assert_eq!(kept(&silent).as_deref(), Some(KEY));
        // Another call: its own claim, unless it claims the reserved prefix.
        let mut person = claiming("commission-7");
        stamp_claim(&mut person, None);
        assert_eq!(kept(&person).as_deref(), Some("commission-7"));
        let mut forged = claiming(SIBLING);
        stamp_claim(&mut forged, None);
        assert_eq!(kept(&forged), None);
    }

    /// The usage the mock exchange states: 12 input and 7 output tokens,
    /// whole.
    fn whole_usage() -> super::super::AttemptUsage {
        super::super::AttemptUsage {
            input: 12,
            output: 7,
            cache_read: 0,
            cache_creation: 0,
            fast: false,
            whole: true,
        }
    }

    /// An attempt on a priced model: on the paid lane, or on an API key
    /// outside it, with the mock exchange's whole usage.
    fn attempt(paid: bool, status: u16) -> NativeAttempt {
        NativeAttempt {
            request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned(),
            operation_id: "018f6b1e-7c3a-7d4e-9f00-0123456789ab".to_owned(),
            upstream_attempt: 1,
            account: "metered".to_owned(),
            paid,
            api_key: !paid,
            model: "claude-sonnet-4-6".to_owned(),
            status,
            duration_ms: 40,
            recorded_ms: 1_000,
            settlement: crate::inference_outcome::SettlementStatus::Included,
            settled_micros: None,
            before: (None, None),
            after: (None, None),
            parked: false,
            header_stage: None,
            usage: Some(whole_usage()),
        }
    }

    /// The list price of `usage` on `model`, as the pricing rows state it.
    fn list_price(model: &str, fast: bool, spend: hv_contracts::money::TokenSpend) -> Option<u64> {
        crate::pricing::strict_api_cost_micros_at(model, fast, spend)
            .expect("no overflow")
            .map(|micros| micros.0)
    }

    const NOTHING: Cost = Cost::Known {
        micros: 0,
        basis: None,
    };

    fn metered(micros: u64) -> Cost {
        Cost::Known {
            micros,
            basis: Some(hv_inference::team_budget::Basis::OverflowListPrice),
        }
    }

    #[test]
    fn a_trial_call_an_api_key_served_costs_the_list_price_of_its_whole_usage() {
        let spend = hv_contracts::money::TokenSpend {
            input: 12,
            output: 7,
            ..Default::default()
        };
        let price = list_price("claude-sonnet-4-6", false, spend).expect("a priced model");
        assert!(price > 0, "the mock exchange's usage has a price");
        // The team path reads the call as a known zero; a trial's ledger
        // counts it at the list price of what the provider reported.
        assert_eq!(cost(NOTHING, &[attempt(false, 200)]), metered(price));
        // A paid attempt that did not serve and settled an amount is added.
        let priced = metered(420);
        assert_eq!(
            cost(priced, &[attempt(true, 529), attempt(false, 200)]),
            metered(420 + price)
        );
        // The paid lane priced the serving attempt: its price stands.
        assert_eq!(cost(priced, &[attempt(true, 200)]), priced);
        // A provider that answered with a status generated nothing.
        assert_eq!(cost(NOTHING, &[attempt(false, 529)]), NOTHING);
        assert_eq!(cost(NOTHING, &[]), NOTHING);
    }

    #[test]
    fn a_trial_call_whose_metered_cost_cannot_be_stated_costs_the_unknown() {
        // Each of these burns the reservation, the call's worst case.
        let mut partial = attempt(false, 200);
        partial.usage = Some(super::super::AttemptUsage {
            whole: false,
            ..whole_usage()
        });
        assert_eq!(cost(NOTHING, &[partial]), Cost::Unknown, "usage not whole");
        let mut silent = attempt(false, 200);
        silent.usage = None;
        assert_eq!(cost(NOTHING, &[silent]), Cost::Unknown, "no usage");
        let mut unlisted = attempt(false, 200);
        unlisted.model = "a-model-with-no-price-row".to_owned();
        assert_eq!(cost(NOTHING, &[unlisted]), Cost::Unknown, "no price row");
        let mut empty = attempt(false, 200);
        empty.usage = Some(super::super::AttemptUsage {
            input: 0,
            output: 0,
            ..whole_usage()
        });
        assert_eq!(cost(NOTHING, &[empty]), Cost::Unknown, "an amount of zero");
        // Sent, and no head came back: it may be billed.
        let mut unanswered = attempt(false, 0);
        unanswered.header_stage = Some("timeout".to_owned());
        unanswered.usage = None;
        assert_eq!(cost(NOTHING, &[unanswered]), Cost::Unknown);
        // Replaced before any content reached the route, beside a served one.
        let mut parked = attempt(false, 200);
        parked.parked = true;
        assert_eq!(cost(NOTHING, &[parked, attempt(false, 200)]), Cost::Unknown);
        // The team path's unknown stays unknown.
        assert_eq!(cost(Cost::Unknown, &[attempt(false, 200)]), Cost::Unknown);
        assert_eq!(cost(Cost::Unknown, &[]), Cost::Unknown);
    }

    #[test]
    fn a_trial_calls_metered_cost_is_never_under_the_cache_write_and_speed_classes() {
        // The row states one cache-write figure with no lifetime: it is
        // priced at the one-hour class, the dearer one, or not at all.
        let mut cached = attempt(false, 200);
        cached.usage = Some(super::super::AttemptUsage {
            cache_read: 400,
            cache_creation: 1_000,
            ..whole_usage()
        });
        let one_hour = hv_contracts::money::TokenSpend {
            input: 12,
            output: 7,
            cache_read: 400,
            cache_creation: 0,
            cache_creation_1h: 1_000,
        };
        let five_minute = hv_contracts::money::TokenSpend {
            cache_creation: 1_000,
            cache_creation_1h: 0,
            ..one_hour
        };
        let expected = list_price("claude-sonnet-4-6", false, one_hour);
        assert_eq!(
            cost(NOTHING, &[cached]),
            expected.map_or(Cost::Unknown, metered),
            "OBSERVED the cost of a call with a cache write; EXPECTED the one-hour class's price, \
             or the unknown where the row has none"
        );
        if let (Some(dear), Some(cheap)) = (
            expected,
            list_price("claude-sonnet-4-6", false, five_minute),
        ) {
            assert!(dear >= cheap, "the one-hour class is never the cheaper one");
        }
        // A call dispatched at the fast speed is priced at the fast rate, on
        // a model whose row has one: the fast rate is above the base rate,
        // so a call priced at the base rate would count under the bill.
        let spend = hv_contracts::money::TokenSpend {
            input: 12,
            output: 7,
            ..Default::default()
        };
        let fast_usage = super::super::AttemptUsage {
            fast: true,
            ..whole_usage()
        };
        let mut fast = attempt(false, 200);
        fast.model = "claude-opus-5-5".to_owned();
        fast.usage = Some(fast_usage);
        let at_fast = list_price("claude-opus-5-5", true, spend).expect("a fast rate");
        let at_base = list_price("claude-opus-5-5", false, spend).expect("a base rate");
        assert!(
            at_fast > at_base,
            "OBSERVED the fast price {at_fast} and the base price {at_base} of one usage; \
             EXPECTED the fast rate above the base rate, or this test tells nothing"
        );
        assert_eq!(
            cost(NOTHING, &[fast]),
            metered(at_fast),
            "OBSERVED the cost of a fast call on a model with a fast rate; EXPECTED the fast \
             rate's price"
        );
        // A model whose row has no fast rate is priced at its base rate, as
        // the pricing rows rule it (the proxy strips the speed from such a
        // call before it is sent).
        let mut plain = attempt(false, 200);
        plain.usage = Some(fast_usage);
        assert_eq!(
            cost(NOTHING, &[plain]),
            list_price("claude-sonnet-4-6", false, spend).map_or(Cost::Unknown, metered)
        );
    }
}
