//! Team-budget rows for the shared admission owner.
//!
//! A team row stores the latest answer from the authoritative budget service.
//! It never performs a money hold, settlement, store write, or clock read. The
//! money authority remains responsible for atomic authorization; this seam only
//! exposes the answer to pure owner eligibility.

use hv_contracts::ident::Id;
use hv_contracts::ports::inference::{CapacityCause, CapacityScope};

use super::person::Refusal;

/// An externally supplied team-budget answer.
///
/// `Allowed` carries only the settings revision. `Refused` carries the typed
/// budget refusal and its optional boundary hint. `Unavailable` fails closed as
/// a team pool refusal, so the owner never treats missing authority as zero
/// cost or as permission to dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TeamBudgetAnswer {
    /// The external authority allows a request at this settings revision.
    Allowed {
        /// The applied settings revision.
        revision: u64,
    },
    /// The external authority refused the request because the budget is spent.
    Refused {
        /// The applied settings revision, when known.
        revision: Option<u64>,
        /// A retry hint only when the next boundary is known to cover the call.
        retry_after_ms: Option<u64>,
        /// A bounded authority detail.
        detail: String,
    },
    /// The budget authority could not answer, so admission fails closed.
    Unavailable {
        /// The last applied revision, when one exists.
        revision: Option<u64>,
        /// A bounded authority detail.
        detail: String,
    },
}

impl TeamBudgetAnswer {
    /// Creates an allowed answer at `revision`.
    pub fn allowed(revision: u64) -> Self {
        Self::Allowed { revision }
    }

    /// Creates a spent-budget refusal.
    pub fn refused(revision: Option<u64>, retry_after_ms: Option<u64>, detail: impl Into<String>) -> Self {
        Self::Refused {
            revision,
            retry_after_ms,
            detail: detail.into(),
        }
    }

    /// Creates a fail-closed unavailable answer.
    pub fn unavailable(revision: Option<u64>, detail: impl Into<String>) -> Self {
        Self::Unavailable {
            revision,
            detail: detail.into(),
        }
    }

    /// Returns the settings revision carried by the answer, if present.
    pub fn revision(&self) -> Option<u64> {
        match self {
            Self::Allowed { revision } => Some(*revision),
            Self::Refused { revision, .. } | Self::Unavailable { revision, .. } => *revision,
        }
    }

    /// Evaluates the answer as an owner refusal or an eligible result.
    pub fn check(&self) -> Result<(), Refusal> {
        match self {
            Self::Allowed { .. } => Ok(()),
            Self::Refused {
                retry_after_ms,
                detail,
                ..
            } => Err(Refusal::capacity(
                CapacityCause::Budget,
                CapacityScope::Team,
                *retry_after_ms,
                detail.clone(),
            )),
            Self::Unavailable { detail, .. } => Err(Refusal::capacity(
                CapacityCause::Pool,
                CapacityScope::Team,
                None,
                detail.clone(),
            )),
        }
    }
}

/// One organization's shared team-budget row across every pool owner.
///
/// The row stores the latest immutable answer and a revision. It does not
/// reserve money: the caller must still use the atomic team-budget authority
/// before dispatching a paid request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TeamRow {
    /// The organization whose budget applies.
    pub organization: Id,
    /// The latest external answer.
    pub answer: TeamBudgetAnswer,
}

impl TeamRow {
    /// Creates a team row from an external answer.
    pub fn new(organization: Id, answer: TeamBudgetAnswer) -> Self {
        Self {
            organization,
            answer,
        }
    }

    /// Returns the current settings revision, when the authority supplied one.
    pub fn revision(&self) -> Option<u64> {
        self.answer.revision()
    }

    /// Evaluates the current answer without performing a money transition.
    pub fn check(&self) -> Result<(), Refusal> {
        self.answer.check()
    }

    /// Replaces the answer only when its revision is not older than the current one.
    pub fn refresh(&mut self, answer: TeamBudgetAnswer) -> bool {
        let current = self.revision();
        let incoming = answer.revision();
        if let (Some(current), Some(incoming)) = (current, incoming) {
            if incoming < current {
                return false;
            }
        }
        if self.answer == answer {
            return false;
        }
        self.answer = answer;
        true
    }
}

/// Whether a row's refusal is the team budget refusal required by the wire contract.
pub fn is_team_budget_refusal(refusal: &Refusal) -> bool {
    refusal.cause() == CapacityCause::Budget && refusal.scope() == CapacityScope::Team
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::owner::person::{AdmissionRows, PersonRow, PersonKey};
    use hv_contracts::identity::{PrincipalKind, PrincipalRef};

    fn org(value: &str) -> Id {
        Id::new(value).expect("bounded identity")
    }

    fn person(value: &str) -> PersonKey {
        PrincipalRef::new(PrincipalKind::Person, value, "team").expect("bounded identity")
    }

    #[test]
    fn spent_budget_maps_to_team_budget_capacity() {
        let refusal = TeamBudgetAnswer::refused(Some(7), Some(100), "daily budget reached")
            .check()
            .expect_err("spent budget refuses");
        assert_eq!(refusal.cause(), CapacityCause::Budget);
        assert_eq!(refusal.scope(), CapacityScope::Team);
        assert_eq!(refusal.retry_after_ms(), Some(100));
        assert!(is_team_budget_refusal(&refusal));
    }

    #[test]
    fn a_refresh_changes_the_epoch_for_parked_waiters() {
        let organization = org("org");
        let mut rows = AdmissionRows::new();
        rows.install_team(TeamRow::new(
            organization.clone(),
            TeamBudgetAnswer::refused(Some(1), None, "spent"),
        ));
        let before = rows.epoch();
        assert!(rows.refresh_team_budget(
            &organization,
            TeamBudgetAnswer::allowed(2)
        ));
        assert!(rows.epoch() > before);
        assert!(rows.check_team(&organization).is_ok());
    }

    #[test]
    fn team_budget_refusal_does_not_block_an_unrelated_person_row() {
        let organization = org("org");
        let mut rows = AdmissionRows::new();
        rows.install_team(TeamRow::new(
            organization,
            TeamBudgetAnswer::refused(Some(1), None, "spent"),
        ));
        rows.install_person(PersonRow::new(person("alice")));
        assert!(rows.check_team(&org("org")).is_err());
        rows.reserve_person(&person("alice"), None)
            .expect("person capacity remains independently eligible");
    }
}
