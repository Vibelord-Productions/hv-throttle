//! Person-capacity rows and the shared admission-row authority.
//!
//! The authority is deliberately pure. The caller supplies a principal, the
//! resolved team answer, and any retry hint. It performs no I/O, waits, or
//! time reads. The existing production gates remain outside this seam until
//! the owner adapter activates it.

use std::collections::BTreeMap;

use hv_contracts::ident::{Id, ShortText};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::ports::inference::{CapacityCause, CapacityScope, InferenceError};

use super::team::{TeamBudgetAnswer, TeamRow};

/// The registered owner key for the new admission implementation.
pub const OWNER_KEY: &str = "owner";
/// The rollback key that keeps the existing admission implementation active.
pub const LEGACY_KEY: &str = "legacy";
/// The default per-person concurrency ceiling from the team settings contract.
pub const DEFAULT_PERSON_CAP: u32 = 2;
/// The inclusive range accepted for a per-person concurrency ceiling.
pub const PERSON_CAP_RANGE: std::ops::RangeInclusive<u32> = 1..=16;

/// A typed refusal emitted by the owner rows.
///
/// The enum intentionally has one capacity shape. The cause and scope remain
/// closed contract values, while the detail and retry hint carry authority
/// evidence without retaining credentials, prompts, or response bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A capacity rule refused the request before any lease was created.
    Capacity {
        /// The limiting rule.
        cause: CapacityCause,
        /// The authority whose limit refused the request.
        scope: CapacityScope,
        /// A caller-supplied retry hint, when the authority knows one.
        retry_after_ms: Option<u64>,
        /// A bounded explanation of the refusal.
        detail: String,
    },
}

impl Refusal {
    /// Creates a capacity refusal with a bounded detail string.
    pub fn capacity(
        cause: CapacityCause,
        scope: CapacityScope,
        retry_after_ms: Option<u64>,
        detail: impl Into<String>,
    ) -> Self {
        Self::Capacity {
            cause,
            scope,
            retry_after_ms,
            detail: detail.into(),
        }
    }

    /// Returns the closed cause carried by this refusal.
    pub fn cause(&self) -> CapacityCause {
        match self {
            Self::Capacity { cause, .. } => *cause,
        }
    }

    /// Returns the authority scope carried by this refusal.
    pub fn scope(&self) -> CapacityScope {
        match self {
            Self::Capacity { scope, .. } => *scope,
        }
    }

    /// Returns the optional caller-provided retry hint.
    pub fn retry_after_ms(&self) -> Option<u64> {
        match self {
            Self::Capacity { retry_after_ms, .. } => *retry_after_ms,
        }
    }

    /// Returns the bounded detail without exposing any request content.
    pub fn detail(&self) -> &str {
        match self {
            Self::Capacity { detail, .. } => detail,
        }
    }

    /// Converts the owner refusal to the inference wire error.
    pub fn error(&self) -> InferenceError {
        InferenceError::Capacity {
            cause: self.cause(),
            scope: self.scope(),
            retry_after_ms: self.retry_after_ms(),
            detail: ShortText::new(self.detail()).unwrap_or_else(|_| {
                ShortText::new("admission capacity refused").expect("static detail")
            }),
        }
    }
}

/// The identity key for a person row.
pub type PersonKey = PrincipalRef;

/// One person's shared concurrency row across every pool owner.
///
/// `in_flight` never exceeds `cap`. The row stores only bounded identity and
/// counters; it does not store a credential, prompt, response body, or clock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonRow {
    /// The person identity whose requests share this row.
    pub person: PersonKey,
    /// The currently applied ceiling, always in [`PERSON_CAP_RANGE`].
    pub cap: u32,
    /// Requests currently reserved against the shared ceiling.
    pub in_flight: u32,
    /// The external settings revision that supplied `cap`.
    pub revision: u64,
}

impl PersonRow {
    /// Creates a row with the default cap and no in-flight requests.
    pub fn new(person: PersonKey) -> Self {
        Self {
            person,
            cap: DEFAULT_PERSON_CAP,
            in_flight: 0,
            revision: 0,
        }
    }

    /// Creates a row with an externally resolved cap and revision.
    ///
    /// Values outside the registered range are rejected so a bad settings
    /// answer cannot admit past the person ceiling.
    pub fn with_cap(person: PersonKey, cap: u32, revision: u64) -> Option<Self> {
        PERSON_CAP_RANGE.contains(&cap).then_some(Self {
            person,
            cap,
            in_flight: 0,
            revision,
        })
    }

    /// Returns whether one more request fits under this row's ceiling.
    pub fn admits(&self) -> bool {
        self.in_flight < self.cap
    }

    /// Reserves one person slot, or returns the owner's concurrency refusal.
    pub fn reserve(&mut self, retry_after_ms: Option<u64>) -> Result<(), Refusal> {
        if !self.admits() {
            return Err(Refusal::capacity(
                CapacityCause::Concurrency,
                CapacityScope::Person,
                retry_after_ms,
                "person concurrency cap reached",
            ));
        }
        self.in_flight += 1;
        Ok(())
    }

    /// Releases one person slot and reports whether a slot was released.
    pub fn release(&mut self) -> bool {
        if self.in_flight == 0 {
            return false;
        }
        self.in_flight -= 1;
        true
    }

    /// Applies a refreshed cap without reducing already granted reservations.
    ///
    /// A lower cap can therefore leave the row temporarily over capacity. New
    /// reservations refuse until releases bring `in_flight` back under `cap`.
    pub fn refresh_cap(&mut self, cap: u32, revision: u64) -> bool {
        if !PERSON_CAP_RANGE.contains(&cap) || revision < self.revision {
            return false;
        }
        self.cap = cap;
        self.revision = revision;
        true
    }
}

/// Shared person and team rows used by every pool owner.
///
/// A single instance must be shared across pools. Its epoch increases on every
/// row refresh or reservation change, allowing an adapter to reevaluate parked
/// waiters without polling or a clock.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdmissionRows {
    people: BTreeMap<PersonKey, PersonRow>,
    teams: BTreeMap<Id, TeamRow>,
    epoch: u64,
}

impl AdmissionRows {
    /// Creates an empty shared authority.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the monotonic change epoch for parked-waiter reevaluation.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns person keys in sorted order for deterministic tests and traces.
    pub fn person_keys(&self) -> Vec<PersonKey> {
        self.people.keys().cloned().collect()
    }

    /// Returns team keys in sorted order for deterministic tests and traces.
    pub fn team_keys(&self) -> Vec<Id> {
        self.teams.keys().cloned().collect()
    }

    /// Installs or replaces one person row and advances the reevaluation epoch.
    pub fn install_person(&mut self, row: PersonRow) {
        self.people.insert(row.person.clone(), row);
        self.bump_epoch();
    }

    /// Installs or replaces one team row and advances the reevaluation epoch.
    pub fn install_team(&mut self, row: TeamRow) {
        self.teams.insert(row.organization.clone(), row);
        self.bump_epoch();
    }

    /// Returns a person's row.
    pub fn person(&self, person: &PersonKey) -> Option<&PersonRow> {
        self.people.get(person)
    }

    /// Returns a team's row.
    pub fn team(&self, organization: &Id) -> Option<&TeamRow> {
        self.teams.get(organization)
    }

    /// Reserves one shared person slot.
    pub fn reserve_person(
        &mut self,
        person: &PersonKey,
        retry_after_ms: Option<u64>,
    ) -> Result<(), Refusal> {
        let row = self.people.get_mut(person).ok_or_else(|| {
            Refusal::capacity(
                CapacityCause::Pool,
                CapacityScope::Person,
                None,
                "person row unavailable",
            )
        })?;
        row.reserve(retry_after_ms)?;
        self.bump_epoch();
        Ok(())
    }

    /// Releases one shared person slot and advances the reevaluation epoch.
    pub fn release_person(&mut self, person: &PersonKey) -> bool {
        let released = self
            .people
            .get_mut(person)
            .is_some_and(PersonRow::release);
        if released {
            self.bump_epoch();
        }
        released
    }

    /// Refreshes one person's cap and advances the epoch when the revision wins.
    pub fn refresh_person_cap(
        &mut self,
        person: &PersonKey,
        cap: u32,
        revision: u64,
    ) -> bool {
        let changed = self
            .people
            .get_mut(person)
            .is_some_and(|row| row.refresh_cap(cap, revision));
        if changed {
            self.bump_epoch();
        }
        changed
    }

    /// Applies a team budget answer and advances the epoch.
    pub fn refresh_team_budget(
        &mut self,
        organization: &Id,
        answer: TeamBudgetAnswer,
    ) -> bool {
        let Some(row) = self.teams.get_mut(organization) else {
            return false;
        };
        let changed = row.refresh(answer);
        if changed {
            self.bump_epoch();
        }
        changed
    }

    /// Checks the current team answer without authorizing or debiting money.
    pub fn check_team(&self, organization: &Id) -> Result<(), Refusal> {
        self.teams
            .get(organization)
            .ok_or_else(|| {
                Refusal::capacity(
                    CapacityCause::Pool,
                    CapacityScope::Team,
                    None,
                    "team budget row unavailable",
                )
            })?
            .check()
    }

    fn bump_epoch(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
    }
}

/// Validates that a person key names a person principal.
pub fn is_person_key(person: &PersonKey) -> bool {
    person.kind == PrincipalKind::Person
}

#[cfg(test)]
mod tests {
    use super::*;

    fn person(id: &str) -> PersonKey {
        PrincipalRef::new(PrincipalKind::Person, id, "org").expect("bounded identity")
    }

    fn team(id: &str) -> Id {
        Id::new(id).expect("bounded identity")
    }

    #[test]
    fn person_refusal_is_concurrency_and_person_capacity() {
        let mut row = PersonRow::with_cap(person("alice"), 1, 4).expect("valid cap");
        row.reserve(None).expect("first request fits");
        let refusal = row.reserve(Some(25)).expect_err("second request is capped");
        assert_eq!(
            (refusal.cause(), refusal.scope(), refusal.retry_after_ms()),
            (CapacityCause::Concurrency, CapacityScope::Person, Some(25))
        );
        assert!(matches!(refusal.error(), InferenceError::Capacity { .. }));
    }

    #[test]
    fn shared_rows_keep_sorted_keys_and_reevaluate_after_refresh() {
        let mut rows = AdmissionRows::new();
        rows.install_person(PersonRow::new(person("zeta")));
        rows.install_person(PersonRow::new(person("alpha")));
        rows.install_team(TeamRow::new(team("team"), TeamBudgetAnswer::allowed(1)));
        assert_eq!(
            rows.person_keys()
                .into_iter()
                .map(|key| key.id.to_string())
                .collect::<Vec<_>>(),
            vec!["alpha", "zeta"]
        );
        let before = rows.epoch();
        assert!(rows.refresh_person_cap(&person("alpha"), 3, 2));
        assert!(rows.epoch() > before);
        assert!(rows.check_team(&team("team")).is_ok());
    }

    #[test]
    fn a_capped_person_does_not_block_another_person() {
        let mut rows = AdmissionRows::new();
        rows.install_person(PersonRow::with_cap(person("alice"), 1, 1).expect("valid cap"));
        rows.install_person(PersonRow::with_cap(person("bob"), 1, 1).expect("valid cap"));
        rows.reserve_person(&person("alice"), None)
            .expect("alice first request fits");
        assert!(rows.reserve_person(&person("alice"), None).is_err());
        rows.reserve_person(&person("bob"), None)
            .expect("bob is unrelated");
    }
}
