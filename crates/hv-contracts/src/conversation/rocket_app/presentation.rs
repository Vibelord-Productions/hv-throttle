//! The presentation declaration (PRD section 5B.22 rule 2).
//!
//! Every item kind declares its compact one-line form, its expandable body
//! kinds, the statuses it can take, whether it carries risk flags, the
//! action ids it offers and the content `item/page` can read from it.
//! Clients render natively from this declaration, so every renderer agrees
//! on meaning while each stays native in look. It is data: [`presentation`]
//! is the one source, and the schema export writes it as
//! `presentation.json` beside its schema, so the drift test and the export
//! digest cover it.
//!
//! A kind's statuses are those this protocol version lets it take: every
//! status an engine writes for the kind is among them (an engine may write
//! fewer), and a client renders every declared status (integration's rulings
//! of 29 November 2026).

use serde::{Deserialize, Serialize};

use super::item::{
    ACTION_AGENT_INTERRUPT, ACTION_AGENT_OPEN, ACTION_AGENT_SEND, ACTION_AGENT_WAIT,
    ACTION_APPROVAL_ANSWER, ACTION_ARTIFACT_OPEN, ACTION_CONTEXT_OMIT, ACTION_CONTEXT_PIN,
    ACTION_CONTEXT_REPLACE, ACTION_CONTEXT_RESTORE, ACTION_ITEM_COPY, ACTION_ITEM_EDIT,
    ACTION_ITEM_EXPAND, ACTION_ITEM_FORK_HERE, ACTION_ITEM_LABEL, ACTION_ITEM_RESTORE,
    ACTION_PLAN_DISMISS, ACTION_PLAN_EDIT, ACTION_PLAN_RUN, ACTION_PLAN_SAVE,
    ACTION_PTY_BACKGROUND, ACTION_PTY_DETACH, ACTION_PTY_FOCUS, ACTION_PTY_OPEN_TILE,
    ACTION_PTY_REATTACH, ACTION_REASONING_EXPAND, ACTION_WORKFLOW_CANCEL, ACTION_WORKFLOW_RESUME,
    ACTION_WORKFLOW_SAVE, ActionId, BodyKind, ItemKind, ItemStatus, PagePart,
};
use super::{PROTOCOL_ID, PROTOCOL_VERSION};
use crate::ident::{BoundedVec, LIST_MAX, Name};
use crate::model::WireEnum;

/// What one item kind declares (PRD section 5B.22 rule 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindDeclaration {
    /// The kind.
    pub kind: ItemKind,
    /// The id of the compact one-line form a renderer implements, such as
    /// `tool.summary_exit_duration`.
    pub compact: Name,
    /// The expandable body kinds its body can carry.
    pub body_kinds: BoundedVec<BodyKind, LIST_MAX>,
    /// The statuses it can take, each shown as a glyph and a word.
    pub statuses: BoundedVec<ItemStatus, LIST_MAX>,
    /// Whether its body can carry risk flags.
    pub risk_flags: bool,
    /// The action ids a client may offer for it.
    pub actions: BoundedVec<ActionId, LIST_MAX>,
    /// The content `item/page` can read from it; empty when it has none, and
    /// a page read of it is then refused `item_not_pageable`.
    pub pageable: BoundedVec<PagePart, LIST_MAX>,
}

/// The presentation declaration of `rocket.app/1`: one declaration per item
/// kind, in [`ItemKind`] order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presentation {
    /// The protocol: `rocket.app`.
    pub protocol: Name,
    /// Its major version.
    pub version: u32,
    /// One declaration per item kind.
    pub kinds: BoundedVec<KindDeclaration, LIST_MAX>,
}

impl Presentation {
    /// The declaration of `kind`.
    pub fn declaration(&self, kind: ItemKind) -> Option<&KindDeclaration> {
        self.kinds
            .iter()
            .find(|declaration| declaration.kind == kind)
    }
}

/// The presentation declaration: the one source of every kind's
/// declaration.
pub fn presentation() -> Presentation {
    let kinds: Vec<KindDeclaration> = ItemKind::ALL.iter().map(|kind| declare(*kind)).collect();
    Presentation {
        protocol: name(PROTOCOL_ID),
        version: PROTOCOL_VERSION,
        kinds: bounded(&kinds),
    }
}

/// The four context edits of PRD RKT-CM-10, offered by every kind whose
/// content sits in model context and can be edited there.
const CONTEXT_EDITS: [&str; 4] = [
    ACTION_CONTEXT_OMIT,
    ACTION_CONTEXT_REPLACE,
    ACTION_CONTEXT_PIN,
    ACTION_CONTEXT_RESTORE,
];

/// One kind's declaration before it is bounded.
struct Declared {
    compact: &'static str,
    body_kinds: &'static [BodyKind],
    statuses: &'static [ItemStatus],
    risk_flags: bool,
    actions: Vec<&'static str>,
    pageable: &'static [PagePart],
}

/// `item.expand`, `item.copy`, then `extra`, then the four context edits.
fn in_context(extra: &[&'static str]) -> Vec<&'static str> {
    let mut actions = vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY];
    actions.extend_from_slice(extra);
    actions.extend_from_slice(&CONTEXT_EDITS);
    actions
}

fn declared(kind: ItemKind) -> Declared {
    use BodyKind as B;
    use ItemStatus as S;
    use PagePart as P;
    match kind {
        // PRD RKT-CM-11: any past message can be edited, restored to,
        // forked from and labelled.
        ItemKind::Message => Declared {
            compact: "message.role_first_line",
            body_kinds: &[B::Markdown],
            statuses: &[
                S::Pending,
                S::Running,
                S::Completed,
                S::Failed,
                S::Interrupted,
                S::Cancelled,
                S::Substituted,
            ],
            risk_flags: false,
            actions: in_context(&[
                ACTION_ITEM_EDIT,
                ACTION_ITEM_RESTORE,
                ACTION_ITEM_FORK_HERE,
                ACTION_ITEM_LABEL,
            ]),
            pageable: &[P::Content],
        },
        // PRD section 5B.19 and RKT-CM-6: a digest that expands to the full
        // text; opaque reasoning never expands.
        ItemKind::Reasoning => Declared {
            compact: "reasoning.form_digest",
            body_kinds: &[B::ReasoningDigest, B::Markdown],
            // Failed: a stream that fails while reasoning streams ends the
            // open reasoning item failed (the engine's close_open).
            statuses: &[
                S::Pending,
                S::Running,
                S::Completed,
                S::Failed,
                S::Interrupted,
                S::Cancelled,
            ],
            risk_flags: false,
            actions: vec![
                ACTION_ITEM_EXPAND,
                ACTION_ITEM_COPY,
                ACTION_REASONING_EXPAND,
                ACTION_ITEM_LABEL,
            ],
            pageable: &[P::Content],
        },
        // PRD RKT-CE-6: output by reference, an exact structured table and a
        // durable artifact handle.
        ItemKind::Tool => Declared {
            compact: "tool.summary_exit_duration",
            body_kinds: &[B::AnsiRef, B::Table, B::Markdown],
            statuses: &[
                S::Pending,
                S::Running,
                S::Completed,
                S::Failed,
                S::Interrupted,
                S::Cancelled,
                S::Refused,
                S::Denied,
                S::AwaitingApproval,
            ],
            risk_flags: false,
            actions: in_context(&[ACTION_ITEM_LABEL, ACTION_ARTIFACT_OPEN]),
            pageable: &[P::Content, P::Structured],
        },
        // PRD RKT-UX-1: the path with lines added and removed; the exact
        // diff by reference.
        ItemKind::FileChange => Declared {
            compact: "file_change.path_added_removed",
            body_kinds: &[B::DiffRef],
            statuses: &[
                S::Pending,
                S::Running,
                S::Completed,
                S::Failed,
                S::Interrupted,
                S::Cancelled,
                S::Refused,
                S::Denied,
                S::AwaitingApproval,
            ],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY, ACTION_ITEM_LABEL],
            pageable: &[P::Content],
        },
        // PRD RKT-UX-6: an approval shows its risks as words.
        ItemKind::Approval => Declared {
            compact: "approval.summary_decision",
            body_kinds: &[B::ApprovalPrompt],
            statuses: &[
                S::AwaitingApproval,
                S::AwaitingInput,
                S::Completed,
                S::Refused,
                S::Denied,
                S::Interrupted,
                S::Cancelled,
            ],
            risk_flags: true,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY, ACTION_APPROVAL_ANSWER],
            pageable: &[],
        },
        ItemKind::Error => Declared {
            compact: "error.message_code",
            body_kinds: &[],
            // An effect's settled outcome writes its error item Completed,
            // Cancelled or Refused (the engine's effect_settled).
            statuses: &[S::Completed, S::Failed, S::Cancelled, S::Refused],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY],
            pageable: &[],
        },
        // PRD RKT-TL-6 and section 5B.22 rule 9: an inline block on the
        // thread's persistent shell, its bytes by reference.
        ItemKind::PtyBlock => Declared {
            compact: "pty_block.command_exit_duration",
            body_kinds: &[B::AnsiRef],
            statuses: &[
                S::Pending,
                S::Running,
                S::Completed,
                S::Failed,
                S::Interrupted,
                S::Cancelled,
            ],
            risk_flags: false,
            actions: vec![
                ACTION_ITEM_EXPAND,
                ACTION_ITEM_COPY,
                ACTION_PTY_FOCUS,
                ACTION_PTY_DETACH,
                ACTION_PTY_BACKGROUND,
                ACTION_PTY_REATTACH,
                ACTION_PTY_OPEN_TILE,
                ACTION_ITEM_LABEL,
            ],
            pageable: &[P::Ansi],
        },
        // PRD RKT-RT-14: the status follows the owner state.
        ItemKind::Agent => Declared {
            compact: "agent.role_owner_state",
            body_kinds: &[B::AgentCard],
            statuses: &[S::Running, S::Completed, S::Failed],
            risk_flags: false,
            actions: vec![
                ACTION_ITEM_EXPAND,
                ACTION_AGENT_OPEN,
                ACTION_AGENT_SEND,
                ACTION_AGENT_WAIT,
                ACTION_AGENT_INTERRUPT,
                ACTION_ITEM_LABEL,
            ],
            pageable: &[],
        },
        // The status follows the stage state, which Work owns (decision
        // A21).
        ItemKind::WorkflowStage => Declared {
            compact: "workflow_stage.name_state",
            body_kinds: &[B::WorkflowStage, B::ReasoningDigest],
            statuses: &[
                S::Pending,
                S::Running,
                S::Completed,
                S::Failed,
                S::Interrupted,
                S::Cancelled,
                S::AwaitingApproval,
            ],
            risk_flags: false,
            actions: vec![
                ACTION_ITEM_EXPAND,
                ACTION_AGENT_OPEN,
                ACTION_WORKFLOW_RESUME,
                ACTION_WORKFLOW_CANCEL,
                ACTION_WORKFLOW_SAVE,
            ],
            pageable: &[],
        },
        // The plan card's Enter, `e`, `s` and Esc (Rocket! plan, "Present").
        ItemKind::Plan => Declared {
            compact: "plan.goal_stages",
            body_kinds: &[B::PlanCard],
            statuses: &[S::AwaitingInput, S::Completed, S::Interrupted, S::Cancelled],
            risk_flags: false,
            actions: vec![
                ACTION_ITEM_EXPAND,
                ACTION_PLAN_RUN,
                ACTION_PLAN_EDIT,
                ACTION_PLAN_SAVE,
                ACTION_PLAN_DISMISS,
            ],
            pageable: &[],
        },
        // PRD RKT-RT-7 and section 5B.6: a rewind point.
        ItemKind::Checkpoint => Declared {
            compact: "checkpoint.reason_head",
            body_kinds: &[],
            statuses: &[S::Completed],
            risk_flags: false,
            actions: vec![
                ACTION_ITEM_RESTORE,
                ACTION_ITEM_FORK_HERE,
                ACTION_ITEM_LABEL,
            ],
            pageable: &[],
        },
        // PRD RKT-CM-3: the summary streams, and the span stays in history.
        ItemKind::Compaction => Declared {
            compact: "compaction.span_tokens",
            body_kinds: &[B::Markdown],
            statuses: &[S::Running, S::Completed, S::Failed],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY, ACTION_ITEM_LABEL],
            pageable: &[P::Summary],
        },
        // PRD RKT-CM-10: an appended edit; the original item stays.
        ItemKind::ContextEdit => Declared {
            compact: "context_edit.op_target",
            body_kinds: &[B::Markdown],
            statuses: &[S::Completed],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_CONTEXT_RESTORE],
            pageable: &[P::Replacement],
        },
        // PRD RKT-CM-11: a label bookmarks an item.
        ItemKind::Label => Declared {
            compact: "label.text",
            body_kinds: &[],
            statuses: &[S::Completed],
            risk_flags: false,
            actions: vec![ACTION_ITEM_COPY],
            pageable: &[],
        },
        // PRD RKT-CM-11: the summary of a branch that was left, with its
        // files.
        ItemKind::BranchSummary => Declared {
            compact: "branch_summary.files",
            body_kinds: &[B::Markdown],
            statuses: &[S::Completed],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY],
            pageable: &[P::Summary],
        },
        // PRD section 5B.19 and RKT-CM-6: opaque reasoning left out, and why.
        ItemKind::Omission => Declared {
            compact: "omission.reason_count",
            body_kinds: &[],
            // An omission starts Running in its durable item_started and
            // completes at once; recovery's sweep closes one still open at a
            // crash Interrupted.
            statuses: &[S::Running, S::Completed, S::Interrupted],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND],
            pageable: &[],
        },
        // PRD RKT-CE-6: a durable handle; `failed` unless committed.
        ItemKind::Artifact => Declared {
            compact: "artifact.path_state",
            body_kinds: &[B::Markdown, B::AnsiRef, B::Table],
            statuses: &[S::Completed, S::Failed],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY, ACTION_ARTIFACT_OPEN],
            pageable: &[P::Content],
        },
        // J8 (agreed with Lanes on 8 November): the Result card of a Work
        // result, answered accept or reject; its diff is read in pages.
        ItemKind::Result => Declared {
            compact: "result.verdict_candidate",
            body_kinds: &[B::ApprovalPrompt, B::DiffRef],
            statuses: &[
                S::AwaitingApproval,
                S::Completed,
                S::Refused,
                S::Denied,
                S::Interrupted,
                S::Cancelled,
            ],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY, ACTION_APPROVAL_ANSWER],
            pageable: &[P::Content],
        },
        // S15: the commission card, the /hypercode draft answered commit or
        // revise; its terms are shown whole, nothing is paged.
        ItemKind::Commission => Declared {
            compact: "commission.objective_state",
            body_kinds: &[B::ApprovalPrompt],
            statuses: &[
                S::AwaitingApproval,
                S::Completed,
                S::Refused,
                S::Denied,
                S::Interrupted,
                S::Cancelled,
            ],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY, ACTION_APPROVAL_ANSWER],
            pageable: &[],
        },
        // VIBE-3726 A5: the inline explainer, a completed item with its title
        // as its compact line; a page draws its markup in a sandboxed frame,
        // every other view its text fallback. It answers nothing and pages
        // nothing.
        ItemKind::Explainer => Declared {
            compact: "explainer.title",
            body_kinds: &[B::Markdown],
            statuses: &[S::Completed],
            risk_flags: false,
            actions: vec![ACTION_ITEM_EXPAND, ACTION_ITEM_COPY],
            pageable: &[],
        },
    }
}

fn declare(kind: ItemKind) -> KindDeclaration {
    let declared = declared(kind);
    let actions: Vec<ActionId> = declared.actions.into_iter().map(name).collect();
    KindDeclaration {
        kind,
        compact: name(declared.compact),
        body_kinds: bounded(declared.body_kinds),
        statuses: bounded(declared.statuses),
        risk_flags: declared.risk_flags,
        actions: bounded(&actions),
        pageable: bounded(declared.pageable),
    }
}

fn name(text: &str) -> Name {
    match Name::new(text) {
        Ok(name) => name,
        Err(error) => unreachable!("{text:?} is a valid name: {error}"),
    }
}

fn bounded<T: Clone>(items: &[T]) -> BoundedVec<T, LIST_MAX> {
    match BoundedVec::new(items.to_vec()) {
        Ok(list) => list,
        Err(error) => unreachable!("a declaration list fits {LIST_MAX} items: {error}"),
    }
}
