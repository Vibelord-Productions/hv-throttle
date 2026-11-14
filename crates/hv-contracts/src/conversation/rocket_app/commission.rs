//! The commission card: the `/hypercode` draft and what commissions it (S15,
//! HV-02; J13 provisional row r7, 14 November 2026).
//!
//! `/hypercode <goal>` composes a draft: the objective, the source (the
//! workspace's base commit), the recipe the verifier runs, the budget, the
//! deadline and the receiver. The draft is the server request
//! `work/commission` (a [`CommissionTerms`], decision kind `commission`),
//! and its item form is a `commission` item whose body, [`CommissionCard`],
//! carries the same terms with the card's [`CommissionState`]. The answer
//! ([`CommissionAnswer`]) commits the draft, which seals it in Work as one
//! commission (the same TaskSpec mapping `hyper run code --commission`
//! seals), or revises it, which drafts a new card from the same terms. A
//! commissioned card is immutable: a commit on it is refused
//! `commission_sealed`, and a revision is a new commission with a new id;
//! the old card stays as it was, marked superseded by the new one.
//!
//! The terms mirror the registry's commission document (`objective`,
//! `recipe {profile, argv, pin}`, `deadline {minutes}`, `deadline_at_unix_ms`) plus
//! `source {repository, base, dirty}` from the workspace. The budget and the
//! receiver are sealed at commit and never cross this protocol:
//! `rocket.app/1` carries no economics word and no principal outside the
//! Result card (the boundary gates), so the engine seals the installation's
//! budget default and the person who drafted the card, and Lanes shows both
//! beside the card from its own sources (the coordinator's route (a) on
//! EXP-FR-40, 14 November 2026). The card's seven facts before Enter are
//! then: the objective; the source as `‹repository› @ ‹base›` with S14's
//! `clean`/`dirty`/`workspace not checked` word from `dirty`; the recipe
//! ending in its pin; the budget, receiver and verifier Lanes composes; and
//! the deadline, whose instant `deadline_at_unix_ms` is fixed at commit (the
//! draft carries `null`).

use serde::{Deserialize, Serialize};

use super::ids::RequestId;
use super::request::{DecisionOption, OptionRole};
use crate::ident::{BoundedVec, Generation, LIST_MAX, Name, OperationId, Revision, ShortText};
use crate::model::{WireEnum, wire_enum};
use crate::ports::checkout::GitObjectId;
use crate::ports::work::{CommissionDeadline, CommissionId, RecipePin};
use crate::workspace::DirtyInputs;

/// Where the commissioned work starts: an optional repository name, the
/// base commit the workspace was at when the draft was composed, and S14's
/// dirty-inputs observation of that workspace (EXP-FR-40: the card reads
/// `clean` for a count of zero, `dirty` otherwise, and `workspace not
/// checked` when the observation is `null`; never a bare base).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionSource {
    /// The repository, when the workspace names one; `null` otherwise.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub repository: Option<Name>,
    /// The workspace HEAD at draft time; `null` outside a git checkout.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub base: Option<GitObjectId>,
    /// The workspace's dirty inputs at draft time, S14's own record
    /// (`hypervibe.workspace-enrollment/1` `dirty`); `null` when the
    /// workspace was not checked.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub dirty: Option<DirtyInputs>,
}

/// The check the verifier runs: the registry's `recipe {profile, argv}`,
/// pinned by the digest of those two and the settings revision they were
/// read at (EXP-FR-40: the card ends the recipe with its pin, never
/// unpinned).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionRecipe {
    /// The verification profile, a name token.
    pub profile: Name,
    /// The command, one argument per element, non-empty.
    pub argv: BoundedVec<ShortText, LIST_MAX>,
    /// The pin: [`RecipePin::of`] the profile and argv.
    pub pin: RecipePin,
}

impl CommissionRecipe {
    /// The recipe `profile` + `argv`, pinned at `settings_revision` (`None`
    /// for a recipe that did not come from settings).
    pub fn pinned(
        profile: Name,
        argv: BoundedVec<ShortText, LIST_MAX>,
        settings_revision: Option<u64>,
    ) -> CommissionRecipe {
        let pin = RecipePin::of(&profile, argv.as_slice(), settings_revision);
        CommissionRecipe { profile, argv, pin }
    }
}

/// The terms a commission pins (HV-02): what `/hypercode` drafts and what
/// `work/commission` asks the person to commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionTerms {
    /// What the task must achieve; the draft's goal.
    pub objective: ShortText,
    /// Where it starts.
    pub source: CommissionSource,
    /// The check that verifies it.
    pub recipe: CommissionRecipe,
    /// The deadline, positive minutes.
    pub deadline: CommissionDeadline,
    /// The deadline's instant, Unix milliseconds, fixed at commit (the
    /// commit time plus the minutes): `null` on a draft, present on the
    /// commissioned card (EXP-FR-40: `‹Day DD Mon HH:MM UTC› · in ‹age›`).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub deadline_at_unix_ms: Option<u64>,
}

/// What the card is: a draft, commissioned under its id, or superseded by a
/// revision's new commission. Adjacently tagged (`kind`, `body`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CommissionState {
    /// Composed, nothing runs until it is committed (`{"kind":"draft","body":{}}`).
    Draft {},
    /// Sealed in Work under `commission`.
    Commissioned { commission: CommissionId },
    /// Was commissioned, then revised: `by` is the new commission.
    Superseded {
        commission: CommissionId,
        by: CommissionId,
    },
}

/// The item form of the commission request: the same terms, with the
/// request's identity and the card's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionCard {
    /// The request the card opened.
    pub request: RequestId,
    /// The request's operation.
    pub operation_id: OperationId,
    /// The request's revision.
    pub revision: Revision,
    /// The engine generation the request was opened at.
    pub generation: Generation,
    /// The terms. Boxed: the card is larger than the other item bodies.
    pub commission: Box<CommissionTerms>,
    /// Draft, commissioned or superseded.
    pub state: CommissionState,
}

wire_enum! {
    /// The options of a commission card, the [`super::result::ResultDecision`]
    /// pattern: each wire spelling is the option's id. Cancel (Esc) is a
    /// local dismiss that leaves the draft open, never an option.
    pub enum CommissionDecision {
        /// Commission it: seal the terms in Work.
        Commit = "commit",
        /// Revise it as a new draft.
        Revise = "revise",
    }
}

impl CommissionDecision {
    /// The option's role: `commit` approves, `revise` is neutral (it
    /// drafts, it refuses nothing).
    pub fn role(self) -> Option<OptionRole> {
        match self {
            CommissionDecision::Commit => Some(OptionRole::Approve),
            CommissionDecision::Revise => None,
        }
    }

    /// The option id, the wire spelling.
    pub fn option_id(self) -> Name {
        super::request::option_id(self.wire())
    }

    /// The card's options, in order.
    pub fn options() -> Vec<DecisionOption> {
        CommissionDecision::ALL
            .iter()
            .map(|decision| DecisionOption {
                id: decision.option_id(),
                role: decision.role(),
            })
            .collect()
    }
}

/// The answer to a commission card, adjacently tagged (`kind`, `body`):
/// commit, or revise. Both carry nothing: the terms are the card's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "body",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum CommissionAnswer {
    /// Seal the draft in Work.
    Commit {},
    /// Draft a new card from these terms.
    Revise {},
}

impl CommissionAnswer {
    /// The decision the answer makes.
    pub fn decision(&self) -> CommissionDecision {
        match self {
            CommissionAnswer::Commit {} => CommissionDecision::Commit,
            CommissionAnswer::Revise {} => CommissionDecision::Revise,
        }
    }
}
