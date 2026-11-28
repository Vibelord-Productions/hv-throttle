//! The Lanes envelope's new decision members (LNS-FR-15, LNS-FR-18,
//! LNS-FR-58; one bus sections 2, 3 and 6; owner-decisions plan G1 and G8).
//!
//! `lanes-protocol::envelope` is frozen once pull request 149 merges
//! (LNS-FR-58): no field is added to it. New envelope and decision-item
//! members grow here, in `hv-contracts::conversation`, as pure types with
//! serde, a JSON Schema export ([`super::schema`]) and fixtures.
//!
//! # The routing block
//!
//! [`Routing`] says who a decision item is for and what happens while it
//! waits: the one audience field ([`Routing::audience`], XC-23: the
//! templates plan's audience folds into it, and there is no second audience
//! member anywhere), the deadline, the escalation path, the fallback, the
//! authority that decides an answer, the link a surface jumps to and the
//! optional Linear mirror. `escalation_cap_s` is a routing-block member
//! filled by the host from policy (XC-23 decision, ruling 25), not a
//! host-only value.
//!
//! An escalation step's `after_s` counts from the revision that opened the
//! current wait: the item's open for the first step, the revision that
//! applied the previous step for each later one (the service's
//! decisions-index contract, section 6.1, where only a re-audience takes a
//! new revision of an open item). Step `i` therefore applies the sum of the
//! delays through `i` seconds after the open, and `escalation_cap_s` bounds
//! that sum.
//!
//! The rules ([`Routing::validate`]): no step applies past the cap; a
//! producer's escalation path is a prefix-shortening of the policy path, so a
//! producer may drop trailing steps or shorten a step's delay, never add a
//! step, change a step's audience, lengthen a delay or raise the cap; a
//! fallback is `keep_waiting` (the default) or one of the options the prompt
//! offers, and never `allow_always`; an `authority: host` item names the host
//! that validates it; a role audience is `fleet` or `coordinator:<board>`
//! (the address provider's role ids), and a subject audience is a person, a
//! team or a workspace (a device, a machine or a lane agent is never an
//! audience); a route link is an absolute path. Serde, the schema export and the
//! generated decoders carry the shape only; these rules are refused by
//! [`Routing::validate`] with a named [`RoutingInvalid`] code, so the three
//! agree on what decodes.
//!
//! # The carrier (coordinator ruling)
//!
//! The routing block travels as a sibling document, [`RoutedPrompt`]
//! (`lanes.routing/1`), keyed by the prompt's id and revision, and never as
//! a field of the frozen `lanes-protocol::envelope::PromptView`. An item with
//! no sibling is today's lane-local item. The decisions index row
//! ([`super::index::IndexRow`]) embeds the routing block that applies to its
//! (key, revision). After the witness the envelope moves into
//! `hv-contracts::conversation` and the sibling folds in.
//!
//! # Re-audience
//!
//! [`InboxReassign`] is the payload of the re-audience command (LNS-FR-18,
//! G8): it names the item, the revision the caller saw and the new audience.
//! The host authority answers it with one receipt and opens the item again at
//! the next revision with `routing.audience` moved; earlier audiences keep
//! read access and lose the answer. Integration registers the command as
//! `command.inbox.reassign` in registry 0.13 (`hyper inbox reassign <item>
//! --to <audience> [--reason "<reason>"]`, family inbox, effect Control,
//! owner Lanes, the same authority as `command.inbox.answer`); this module
//! holds the payload type and nothing of the registry.
//!
//! The types are pure: no clock read, no I/O and no lookup.

use std::num::{NonZeroU32, NonZeroU64};

use serde::{Deserialize, Serialize};

use crate::ident::{
    BoundError, BoundedVec, Id, LABEL_MAX_BYTES, Label, NAME_MAX_BYTES, Name, Token,
};
use crate::identity::{GrantSubject, SubjectKind};

/// The sibling document's schema id.
pub const ROUTING_SCHEMA: &str = "lanes.routing/1";

/// The most escalation steps a routing block carries (owner-decisions plan
/// G1: a bounded path of four).
pub const ESCALATION_STEPS_MAX: usize = 4;

/// The permission option that is never a fallback (LNS-FR-09: allow always
/// is never a single key and never the fallback).
pub const ALLOW_ALWAYS: &str = "allow_always";

/// The standing permission options, none of which is ever a fallback:
/// `allow_always` and VIBE-3724's `allow_tool` and `allow_all_tools`.
pub const STANDING_OPTIONS: [&str; 3] = [ALLOW_ALWAYS, "allow_tool", "allow_all_tools"];

/// The fleet administrator's role audience (address provider D3).
pub const FLEET_ROLE: &str = "fleet";

/// The prefix of a board coordinator's role audience,
/// `coordinator:<board>` (address provider D3).
pub const COORDINATOR_ROLE_PREFIX: &str = "coordinator:";

/// A web route a surface opens: a token of at most
/// [`LABEL_MAX_BYTES`] bytes, an absolute path by rule.
pub type Route = Token<LABEL_MAX_BYTES>;

/// A lane's stable identity: the authority namespace plus the
/// authority/workspace/lane composite. Never a display name, address text,
/// port or native session id.
///
/// This is the single home of the lane identity (coordinator ruling Q1;
/// AR-3: one definition per identity type, in `hv-contracts`). Its wire
/// bytes are `lanes-protocol::contracts::LaneIdentity`'s, member for member,
/// in the same order and bound for bound (`authority` a name of at most 64
/// bytes, the two ids tokens of at most 128 bytes), and
/// `tests/conversation_decision.rs` pins that against lanes-protocol's
/// source. lanes-protocol re-exporting this type, through an imported-crate
/// edge, is a follow-up after this contract lands.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaneIdentity {
    /// The authority namespace that minted the lane id.
    pub authority: Name,
    /// The workspace the id is local to.
    pub workspace_id: Id,
    /// The lane id.
    pub lane_id: Id,
}

impl LaneIdentity {
    /// An identity from its parts, refusing an out-of-bound part.
    pub fn new(authority: &str, workspace_id: &str, lane_id: &str) -> Result<Self, BoundError> {
        Ok(Self {
            authority: Name::new(authority)?,
            workspace_id: Id::new(workspace_id)?,
            lane_id: Id::new(lane_id)?,
        })
    }
}

/// Who a decision item is for: a grant subject (a principal, a team or a
/// workspace, which the service expands at check time) or a role audience
/// that the Lanes address provider resolves at delivery. The wire form is
/// `{"subject": {"kind", "id", "org"}}` or `{"role": "<role id>"}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    /// A principal, a team or a workspace.
    Subject(GrantSubject),
    /// A role: `fleet` or `coordinator:<board>`.
    Role(Id),
}

impl Audience {
    /// A role audience, refusing an out-of-bound id (the role grammar is a
    /// rule: [`Audience::check`]).
    pub fn role(role: &str) -> Result<Self, BoundError> {
        Ok(Self::Role(Id::new(role)?))
    }

    /// Refuse a role audience outside the role grammar
    /// ([`is_role_address`]) and a subject that is never an audience: a
    /// device, a machine or a lane agent (decisions-index contract section
    /// 2.6). A person, a team and a workspace pass; whether the index offers
    /// one yet is the index's answer, not a shape rule.
    pub fn check(&self) -> Result<(), RoutingInvalid> {
        match self {
            Self::Role(role) if !is_role_address(role.as_str()) => {
                Err(RoutingInvalid::RoleAddressMalformed {
                    role: role.as_str().to_owned(),
                })
            }
            Self::Subject(subject)
                if matches!(
                    subject.kind,
                    SubjectKind::Device | SubjectKind::Machine | SubjectKind::LaneAgent
                ) =>
            {
                Err(RoutingInvalid::AudienceKindRefused {
                    kind: subject.kind.as_str(),
                })
            }
            _ => Ok(()),
        }
    }
}

/// Whether `text` is a role audience: `fleet`, or `coordinator:` and a board
/// name of at most [`NAME_MAX_BYTES`] bytes that starts with a lowercase
/// ASCII letter or digit and holds only those, `-`, `_` and `.`.
pub fn is_role_address(text: &str) -> bool {
    text == FLEET_ROLE
        || text
            .strip_prefix(COORDINATOR_ROLE_PREFIX)
            .is_some_and(is_board_name)
}

fn is_board_name(board: &str) -> bool {
    !board.is_empty()
        && board.len() <= NAME_MAX_BYTES
        && board.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || (index > 0 && matches!(byte, b'-' | b'_' | b'.'))
        })
}

/// One escalation step: after `after_s` more seconds without an answer, the
/// item moves to `audience`. The delay counts from the revision that opened
/// the current wait (the open, or the revision that applied the previous
/// step), so the step applies the sum of the delays through it seconds after
/// the open.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationStep {
    /// The audience the item moves to.
    pub audience: Audience,
    /// Seconds after the revision that opened the current wait, at least
    /// one.
    pub after_s: NonZeroU32,
}

/// What the host does when the deadline passes unanswered. The wire form is
/// `"keep_waiting"` or `{"option": "<option id>"}`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fallback {
    /// Nothing is applied; the item keeps waiting (the default).
    #[default]
    KeepWaiting,
    /// The host applies this option, which the prompt must offer.
    Option(Id),
}

/// Who decides an answer: the engine of one session (`rocket.app/1`'s
/// compare-and-set), the Lanes host of one machine, or the service. The wire
/// form is `{"engine": "<session>"}`, `{"host": "<host>"}` or `"service"`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authority {
    /// The engine of this native session.
    Engine(Id),
    /// The Lanes host with this id.
    Host(Id),
    /// The service.
    Service,
}

/// A lane on a host, the target of a lane link.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaneLink {
    /// The lane.
    pub lane: LaneIdentity,
    /// The host that holds it.
    pub host: Id,
}

/// Where a surface's Jump goes: a lane on a host, or a route of the web
/// surface (`/w/<workspace>/<lane>`). The wire form is `{"lane": {...}}` or
/// `{"route": "<path>"}`. Navigation only: a link never answers.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    /// A lane on a host.
    Lane(LaneLink),
    /// An absolute route path.
    Route(Route),
}

/// The Linear issue the service mirrors the item to (the mirror and its
/// policy are the service's; Lanes only carries the reference).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinearRef {
    /// The issue identifier, for example `BEY-7598`.
    pub issue: Name,
}

/// The routing block of one decision item (module documentation).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routing {
    /// The one audience field (XC-23).
    pub audience: Audience,
    /// When the item stops waiting, in Unix milliseconds; `null` waits
    /// without a deadline.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub deadline_unix_ms: Option<NonZeroU64>,
    /// The escalation path, at most [`ESCALATION_STEPS_MAX`] steps; empty
    /// escalates nowhere.
    pub escalation: BoundedVec<EscalationStep, ESCALATION_STEPS_MAX>,
    /// The latest a step may fire, in seconds after the open: filled by the
    /// host from policy ([`Routing::admit`]); `null` until it is.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub escalation_cap_s: Option<NonZeroU32>,
    /// What happens at the deadline.
    pub fallback: Fallback,
    /// Who decides an answer.
    pub authority: Authority,
    /// Where Jump goes.
    pub link: Link,
    /// The Linear mirror, when the service keeps one.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub mirror: Option<LinearRef>,
}

/// The escalation policy a producer's path is checked against: the service's
/// default path for the item's audience and the cap, both settings the
/// service owns. Built only through [`EscalationPolicy::new`], so a policy is
/// always a valid path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationPolicy {
    path: Vec<EscalationStep>,
    cap_s: NonZeroU32,
}

impl EscalationPolicy {
    /// The policy of `path` under `cap_s`, refusing a path that is longer
    /// than [`ESCALATION_STEPS_MAX`], names a malformed role or an audience
    /// kind that is never an audience, or applies a step past the cap.
    pub fn new(path: Vec<EscalationStep>, cap_s: NonZeroU32) -> Result<Self, RoutingInvalid> {
        if path.len() > ESCALATION_STEPS_MAX {
            return Err(RoutingInvalid::EscalationLengthened {
                why: format!(
                    "the policy path has {} steps, more than {ESCALATION_STEPS_MAX}",
                    path.len()
                ),
            });
        }
        check_path(&path)?;
        check_cap(&path, cap_s)?;
        Ok(Self { path, cap_s })
    }

    /// The policy path.
    pub fn path(&self) -> &[EscalationStep] {
        &self.path
    }

    /// The cap, in seconds after the open.
    pub fn cap_s(&self) -> NonZeroU32 {
        self.cap_s
    }
}

/// What [`Routing::validate`] checks a routing block against.
#[derive(Clone, Copy, Debug)]
pub struct RoutingContext<'a> {
    /// The option ids the prompt offers.
    pub options: &'a [&'a str],
    /// The escalation policy.
    pub policy: &'a EscalationPolicy,
    /// The validating host's id; `None` when the validator is not a host.
    pub this_host: Option<&'a str>,
}

/// A routing rule a block breaks. [`RoutingInvalid::code`] is the wire word
/// a refusal names and the refused fixture's file name carries.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RoutingInvalid {
    /// A role audience is neither `fleet` nor `coordinator:<board>`.
    #[error("role audience {role} is neither fleet nor coordinator:<board>")]
    RoleAddressMalformed {
        /// The role as written.
        role: String,
    },
    /// A subject audience of a kind that is never an audience.
    #[error("a {kind} is never an audience")]
    AudienceKindRefused {
        /// The subject's kind.
        kind: &'static str,
    },
    /// An escalation step applies past the cap.
    #[error("escalation step {index} applies {at_s} s after the open, past the cap of {cap_s} s")]
    AfterPastCap {
        /// The step's index.
        index: usize,
        /// When it applies, in seconds after the open.
        at_s: u64,
        /// The cap.
        cap_s: u32,
    },
    /// The producer's path is not a prefix-shortening of the policy path.
    #[error("the escalation lengthens the policy path: {why}")]
    EscalationLengthened {
        /// How it lengthens.
        why: String,
    },
    /// The fallback option is not one the prompt offers.
    #[error("fallback option {option} is not one of the prompt's options")]
    FallbackNotOffered {
        /// The option.
        option: String,
    },
    /// The fallback is `allow_always`.
    #[error("allow_always is never a fallback")]
    FallbackAllowAlways,
    /// An `authority: host` item names another host.
    #[error("authority host {host} is not this host {this_host}")]
    AuthorityNotThisHost {
        /// The host the item names.
        host: String,
        /// The validating host.
        this_host: String,
    },
    /// A route link is not an absolute path.
    #[error("route {route} is not an absolute path")]
    RouteNotAbsolute {
        /// The route as written.
        route: String,
    },
}

impl RoutingInvalid {
    /// Every code, in rule order.
    pub const CODES: [&'static str; 8] = [
        "role_address_malformed",
        "audience_kind_refused",
        "route_not_absolute",
        "after_past_cap",
        "escalation_lengthened",
        "fallback_allow_always",
        "fallback_not_offered",
        "authority_not_this_host",
    ];

    /// The refusal's wire word.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RoleAddressMalformed { .. } => "role_address_malformed",
            Self::AudienceKindRefused { .. } => "audience_kind_refused",
            Self::RouteNotAbsolute { .. } => "route_not_absolute",
            Self::AfterPastCap { .. } => "after_past_cap",
            Self::EscalationLengthened { .. } => "escalation_lengthened",
            Self::FallbackAllowAlways => "fallback_allow_always",
            Self::FallbackNotOffered { .. } => "fallback_not_offered",
            Self::AuthorityNotThisHost { .. } => "authority_not_this_host",
        }
    }
}

/// Every step's audience ([`Audience::check`]).
fn check_path(path: &[EscalationStep]) -> Result<(), RoutingInvalid> {
    for step in path {
        step.audience.check()?;
    }
    Ok(())
}

/// No step applies past `cap_s` seconds after the open: step `i` applies at
/// the sum of the delays through `i`.
fn check_cap(path: &[EscalationStep], cap_s: NonZeroU32) -> Result<(), RoutingInvalid> {
    let mut at_s = 0_u64;
    for (index, step) in path.iter().enumerate() {
        at_s += u64::from(step.after_s.get());
        if at_s > u64::from(cap_s.get()) {
            return Err(RoutingInvalid::AfterPastCap {
                index,
                at_s,
                cap_s: cap_s.get(),
            });
        }
    }
    Ok(())
}

/// `path` is a prefix-shortening of `policy`: no more steps, the same
/// audience at each position, and no delay longer than the policy's.
fn check_shortens(
    path: &[EscalationStep],
    policy: &[EscalationStep],
) -> Result<(), RoutingInvalid> {
    if path.len() > policy.len() {
        return Err(RoutingInvalid::EscalationLengthened {
            why: format!("{} steps where the policy has {}", path.len(), policy.len()),
        });
    }
    for (index, (step, allowed)) in path.iter().zip(policy).enumerate() {
        if step.audience != allowed.audience {
            return Err(RoutingInvalid::EscalationLengthened {
                why: format!("step {index} names another audience than the policy's"),
            });
        }
        if step.after_s > allowed.after_s {
            return Err(RoutingInvalid::EscalationLengthened {
                why: format!(
                    "step {index} waits {} s, longer than the policy's {} s",
                    step.after_s, allowed.after_s
                ),
            });
        }
    }
    Ok(())
}

impl Routing {
    /// The rules that need no context: every audience (role grammar and
    /// audience kinds), an absolute route and, when the block carries a
    /// cap, no step applied past it. The index checks rows with these
    /// ([`super::index::IndexRow::check`]).
    pub fn check_shape(&self) -> Result<(), RoutingInvalid> {
        self.audience.check()?;
        check_path(&self.escalation)?;
        if let Link::Route(route) = &self.link
            && !route.as_str().starts_with('/')
        {
            return Err(RoutingInvalid::RouteNotAbsolute {
                route: route.as_str().to_owned(),
            });
        }
        if let Some(cap_s) = self.escalation_cap_s {
            check_cap(&self.escalation, cap_s)?;
        }
        Ok(())
    }

    /// Every rule, in [`RoutingInvalid::CODES`] order: the shape, no step
    /// past the block's cap or else the policy's, a prefix-shortening of the
    /// policy path with a cap no higher than the policy's, a fallback that is
    /// `keep_waiting` or an offered option other than `allow_always`, and an
    /// `authority: host` that names this host when a host validates.
    pub fn validate(&self, context: &RoutingContext<'_>) -> Result<(), RoutingInvalid> {
        self.check_shape()?;
        let cap_s = self.escalation_cap_s.unwrap_or(context.policy.cap_s);
        check_cap(&self.escalation, cap_s)?;
        if cap_s > context.policy.cap_s {
            return Err(RoutingInvalid::EscalationLengthened {
                why: format!(
                    "the cap of {cap_s} s is above the policy's {} s",
                    context.policy.cap_s
                ),
            });
        }
        check_shortens(&self.escalation, &context.policy.path)?;
        if let Fallback::Option(option) = &self.fallback {
            if STANDING_OPTIONS.contains(&option.as_str()) {
                return Err(RoutingInvalid::FallbackAllowAlways);
            }
            if !context.options.contains(&option.as_str()) {
                return Err(RoutingInvalid::FallbackNotOffered {
                    option: option.as_str().to_owned(),
                });
            }
        }
        if let (Authority::Host(host), Some(this_host)) = (&self.authority, context.this_host)
            && host.as_str() != this_host
        {
            return Err(RoutingInvalid::AuthorityNotThisHost {
                host: host.as_str().to_owned(),
                this_host: this_host.to_owned(),
            });
        }
        Ok(())
    }

    /// The block a host admits: [`Routing::validate`], then the cap filled
    /// from policy when the producer left it `null` (XC-23: the host fills
    /// `escalation_cap_s`).
    pub fn admit(mut self, context: &RoutingContext<'_>) -> Result<Routing, RoutingInvalid> {
        self.validate(context)?;
        if self.escalation_cap_s.is_none() {
            self.escalation_cap_s = Some(context.policy.cap_s);
        }
        Ok(self)
    }
}

/// The sibling document `lanes.routing/1`: the routing block of one prompt
/// at one revision, carried beside the frozen `PromptView` and keyed by the
/// prompt's id and revision (module documentation).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutedPrompt {
    /// Always [`ROUTING_SCHEMA`].
    pub schema: RoutingSchema,
    /// The prompt's id (for an engine item, the request id that seeds it).
    pub prompt_id: Id,
    /// The revision the block was written for, at least one.
    pub revision: NonZeroU64,
    /// The routing block.
    pub routing: Routing,
}

/// The one schema id a [`RoutedPrompt`] carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RoutingSchema {
    /// `lanes.routing/1`.
    #[default]
    #[serde(rename = "lanes.routing/1")]
    V1,
}

impl RoutedPrompt {
    /// The sibling of `routing` for `prompt_id` at `revision`.
    pub fn new(prompt_id: Id, revision: NonZeroU64, routing: Routing) -> Self {
        Self {
            schema: RoutingSchema::V1,
            prompt_id,
            revision,
            routing,
        }
    }

    /// The sibling that applies to `prompt_id` at `revision` among
    /// `siblings`: the one of that prompt with the highest revision not above
    /// `revision` (a revision the host moves keeps its routing until a newer
    /// sibling is written). `None` is a lane-local item.
    pub fn select<'a>(
        siblings: &'a [RoutedPrompt],
        prompt_id: &str,
        revision: NonZeroU64,
    ) -> Option<&'a RoutedPrompt> {
        siblings
            .iter()
            .filter(|sibling| {
                sibling.prompt_id.as_str() == prompt_id && sibling.revision <= revision
            })
            .max_by_key(|sibling| sibling.revision)
    }
}

/// The payload of the re-audience command (module documentation; LNS-FR-18,
/// G8), registered by integration as `command.inbox.reassign`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxReassign {
    /// The item: the prompt's id.
    pub item: Id,
    /// The revision the caller saw; the host refuses a moved one. Required:
    /// a re-audience without a revision is refused on decode.
    pub revision: NonZeroU64,
    /// The new audience.
    pub to: Audience,
    /// Why, when the caller says.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub reason: Option<Label>,
}

impl InboxReassign {
    /// Refuse a role audience outside the role grammar.
    pub fn check(&self) -> Result<(), RoutingInvalid> {
        self.to.check()
    }

    /// The revision the item opens at when the host applies the command.
    pub fn next_revision(&self) -> Option<NonZeroU64> {
        self.revision.checked_add(1)
    }
}
