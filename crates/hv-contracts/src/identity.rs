//! Principal references (hypervibe-service; coordinator, 8 November 2026).
//!
//! A [`PrincipalRef`] names one principal as the service's `identity` module
//! records it, acting inside one organization. Mentions, grants, the provider
//! directory and every contract that says "on behalf of whom" carry it, so
//! Rocket!, Lanes, Reactor and the service share one spelling.
//!
//! There are four kinds:
//! - [`PrincipalKind::Person`]: a human account, a row of the service's
//!   users. The "Just me" owner is one, created at installation.
//! - [`PrincipalKind::Device`]: a paired device connection, for example the
//!   phone companion. It acts with its own grants, never as its owner.
//! - [`PrincipalKind::Machine`]: a machine principal, such as an enrolled
//!   worker (A34: worker tokens stay in `identity` as machine principals,
//!   issued through Fleet's enrolment action).
//! - [`PrincipalKind::LaneAgent`]: an agent running in a lane, named by its
//!   agent address.
//!
//! **A reference is not a credential.** Building one proves nothing. A
//! receiver takes a principal only from its authenticated transport or from
//! the host that asserted it (Lanes' `AuthenticatedPrincipal`, the service's
//! session checks), never from a field the caller chose. An agent's authority
//! comes from its grants; this type carries no delegation chain.
//!
//! The organization is the scope the principal acts in, so one person in two
//! organizations has two references. A personal installation has one
//! personal organization, created with its owner.
//!
//! A [`GrantSubject`] says who a grant is for: one principal, or a team or a
//! workspace (coordinator, 8 November 2026, for sharing a Lanes page or an
//! artifact). A team or a workspace is an audience, not a principal: it never
//! acts, so it is not a [`PrincipalKind`]. The service expands a group subject
//! at check time, every time: a team to its current members, and a workspace
//! to the principals it currently admits. A membership change therefore
//! applies at the next check, and nothing snapshots a member list into a
//! grant.
//!
//! A [`TeamRef`] is a grant subject that names a team and nothing else: the
//! one team reference a record carries for its team scope (AR-3). Its wire
//! form is the subject's.
//!
//! A [`MembershipRole`] is the role in an organization's membership, as the
//! S2 introspection answer reports it: `member`, `admin` or `owner`, the
//! platform's closed set, ordered `member < admin < owner`. It is the one
//! organization role (AR-3): a crate that cannot depend on the platform
//! names this type instead of copying the order. A spelling outside the set
//! is refused with [`UnknownRole`].
//!
//! [`introspection`] holds the documents of the session-introspection socket
//! (`hypervibe.session-introspection/1`): who a team-server session is, as
//! the service answers the inference daemon on the same server.
//!
//! The types are pure: no clock reads, no I/O and no lookup.

pub mod device_grant;
pub mod introspection;
pub mod run_subject;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundError, Id};
use crate::model::wire_enum;
use crate::ports::messaging::LaneAddress;

/// What kind of principal a [`PrincipalRef`] names. The wire spelling is
/// snake case: `person`, `device`, `machine`, `lane_agent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// A human account.
    Person,
    /// A paired device connection.
    Device,
    /// A machine principal, such as an enrolled worker.
    Machine,
    /// An agent running in a lane.
    LaneAgent,
}

impl PrincipalKind {
    /// Every kind, in wire order.
    pub const ALL: [PrincipalKind; 4] = [
        PrincipalKind::Person,
        PrincipalKind::Device,
        PrincipalKind::Machine,
        PrincipalKind::LaneAgent,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalKind::Person => "person",
            PrincipalKind::Device => "device",
            PrincipalKind::Machine => "machine",
            PrincipalKind::LaneAgent => "lane_agent",
        }
    }
}

impl fmt::Display for PrincipalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One principal, acting inside one organization.
///
/// The wire form is `{"kind": …, "id": …, "org": …}`. Unknown members are
/// refused, and `id` and `org` are bounded [`Id`] tokens: non-empty visible
/// ASCII of at most [`crate::ident::ID_MAX_BYTES`] bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalRef {
    /// What kind of principal this is.
    pub kind: PrincipalKind,
    /// The principal's id in `identity`: a person, device connection or
    /// machine id, or a lane agent's address.
    pub id: Id,
    /// The organization the principal acts in.
    pub org: Id,
}

impl PrincipalRef {
    /// A reference from its parts, refusing an out-of-bound `id` or `org`.
    pub fn new(kind: PrincipalKind, id: &str, org: &str) -> Result<Self, BoundError> {
        Ok(Self {
            kind,
            id: Id::new(id)?,
            org: Id::new(org)?,
        })
    }

    /// A lane agent named by its lane address (BW8825-Q1): the id is `@`
    /// and the W15 address, the one form [`is_lane_agent_id`] admits. A
    /// grant or policy that compares lane agent ids builds them here, never
    /// with [`PrincipalRef::new`], which does not check the form yet.
    pub fn lane_agent(address: &LaneAddress, org: &str) -> Result<Self, BoundError> {
        Self::new(PrincipalKind::LaneAgent, &lane_agent_id(address), org)
    }

    /// Whether this reference names a human account.
    pub fn is_person(&self) -> bool {
        self.kind == PrincipalKind::Person
    }
}

impl fmt::Display for PrincipalRef {
    /// `<kind>:<id>@<org>`, for logs and refusal details. It is not a wire
    /// spelling and nothing parses it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}@{}",
            self.kind,
            self.id.as_str(),
            self.org.as_str()
        )
    }
}

/// What kind of subject a [`GrantSubject`] names: one of the four principal
/// kinds, or a group the service expands at check time. The wire spelling is
/// snake case and extends [`PrincipalKind`]'s: `person`, `device`, `machine`,
/// `lane_agent`, `team`, `workspace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// A human account.
    Person,
    /// A paired device connection.
    Device,
    /// A machine principal.
    Machine,
    /// An agent running in a lane.
    LaneAgent,
    /// A team of one organization, expanded to its current members.
    Team,
    /// A workspace, expanded to the principals it currently admits.
    Workspace,
}

impl SubjectKind {
    /// Every kind, in wire order.
    pub const ALL: [SubjectKind; 6] = [
        SubjectKind::Person,
        SubjectKind::Device,
        SubjectKind::Machine,
        SubjectKind::LaneAgent,
        SubjectKind::Team,
        SubjectKind::Workspace,
    ];

    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            SubjectKind::Person => "person",
            SubjectKind::Device => "device",
            SubjectKind::Machine => "machine",
            SubjectKind::LaneAgent => "lane_agent",
            SubjectKind::Team => "team",
            SubjectKind::Workspace => "workspace",
        }
    }

    /// Whether the service expands this kind at check time.
    pub fn is_group(self) -> bool {
        matches!(self, SubjectKind::Team | SubjectKind::Workspace)
    }

    /// The principal kind this subject kind is, or `None` for a group.
    pub fn principal(self) -> Option<PrincipalKind> {
        match self {
            SubjectKind::Person => Some(PrincipalKind::Person),
            SubjectKind::Device => Some(PrincipalKind::Device),
            SubjectKind::Machine => Some(PrincipalKind::Machine),
            SubjectKind::LaneAgent => Some(PrincipalKind::LaneAgent),
            SubjectKind::Team | SubjectKind::Workspace => None,
        }
    }
}

impl From<PrincipalKind> for SubjectKind {
    fn from(kind: PrincipalKind) -> Self {
        match kind {
            PrincipalKind::Person => SubjectKind::Person,
            PrincipalKind::Device => SubjectKind::Device,
            PrincipalKind::Machine => SubjectKind::Machine,
            PrincipalKind::LaneAgent => SubjectKind::LaneAgent,
        }
    }
}

impl fmt::Display for SubjectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Who a grant is for, inside one organization.
///
/// The wire form is `{"kind": …, "id": …, "org": …}`, the same shape as a
/// [`PrincipalRef`], so every principal reference is also a valid subject.
/// Unknown members are refused, and `id` and `org` are bounded [`Id`]
/// tokens. A subject is not a credential either: naming a team in a grant
/// grants each member only what the grant says, checked at use.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSubject {
    /// What kind of subject this is.
    pub kind: SubjectKind,
    /// The principal's id, or the team's or workspace's id.
    pub id: Id,
    /// The organization the subject belongs to.
    pub org: Id,
}

impl GrantSubject {
    /// A subject from its parts, refusing an out-of-bound `id` or `org`.
    pub fn new(kind: SubjectKind, id: &str, org: &str) -> Result<Self, BoundError> {
        Ok(Self {
            kind,
            id: Id::new(id)?,
            org: Id::new(org)?,
        })
    }

    /// A lane agent subject named by its lane address, in the id form of
    /// [`PrincipalRef::lane_agent`].
    pub fn lane_agent(address: &LaneAddress, org: &str) -> Result<Self, BoundError> {
        Self::new(SubjectKind::LaneAgent, &lane_agent_id(address), org)
    }

    /// The principal this subject names, or `None` for a team or a
    /// workspace.
    pub fn principal(&self) -> Option<PrincipalRef> {
        self.kind.principal().map(|kind| PrincipalRef {
            kind,
            id: self.id.clone(),
            org: self.org.clone(),
        })
    }

    /// Whether the service expands this subject at check time.
    pub fn is_group(&self) -> bool {
        self.kind.is_group()
    }
}

impl From<PrincipalRef> for GrantSubject {
    fn from(principal: PrincipalRef) -> Self {
        Self {
            kind: principal.kind.into(),
            id: principal.id,
            org: principal.org,
        }
    }
}

impl fmt::Display for GrantSubject {
    /// `<kind>:<id>@<org>`, for logs and refusal details. It is not a wire
    /// spelling and nothing parses it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}@{}",
            self.kind,
            self.id.as_str(),
            self.org.as_str()
        )
    }
}

/// One human team of one organization, as a record names it: a
/// [`GrantSubject`] whose kind is [`SubjectKind::Team`]. Its wire form is
/// the subject's, `{"kind": "team", "id": …, "org": …}`; a subject of any
/// other kind is refused.
///
/// A reference is not a credential and grants nothing: a holder uses it to
/// decide who may see a record and to attribute the record, never as an
/// authority of its own. Team membership lives in the service's tenancy and
/// is asked at check time; nothing here holds a member list.
///
/// This is the one team reference (AR-3). Work's team scope (S4,
/// HVS-FR-64) defined it first in `hv-control::work`; it moved here
/// unchanged, with its validation and wire form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "GrantSubject", into = "GrantSubject")]
pub struct TeamRef(GrantSubject);

impl TeamRef {
    /// The team `id` of organization `org`, refusing an out-of-bound `id` or
    /// `org`.
    ///
    /// # Errors
    ///
    /// A [`BoundError`].
    pub fn new(id: &str, org: &str) -> Result<Self, BoundError> {
        GrantSubject::new(SubjectKind::Team, id, org).map(Self)
    }

    /// The team as a grant subject.
    pub fn subject(&self) -> &GrantSubject {
        &self.0
    }

    /// The team's id.
    pub fn id(&self) -> &Id {
        &self.0.id
    }

    /// The organization the team belongs to.
    pub fn org(&self) -> &Id {
        &self.0.org
    }
}

impl TryFrom<GrantSubject> for TeamRef {
    type Error = NotATeam;

    fn try_from(subject: GrantSubject) -> Result<Self, NotATeam> {
        if subject.kind == SubjectKind::Team {
            Ok(Self(subject))
        } else {
            Err(NotATeam(subject.kind))
        }
    }
}

impl From<TeamRef> for GrantSubject {
    fn from(team: TeamRef) -> Self {
        team.0
    }
}

impl fmt::Display for TeamRef {
    /// The subject's display, `team:<id>@<org>`. Not a wire spelling.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// A [`GrantSubject`] that names no team, refused as a [`TeamRef`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotATeam(pub SubjectKind);

impl fmt::Display for NotATeam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a team reference names kind team, not {}", self.0)
    }
}

impl std::error::Error for NotATeam {}

wire_enum! {
    /// The role in an organization's membership, as the S2 introspection
    /// answer reports it. It is the one organization role (AR-3).
    ///
    /// A person's role in the organization a session acts in: the platform's
    /// closed set of membership roles (`authz.rs` `Role` and
    /// `ROLE_PERMISSIONS`, bw-tools `41f65476ab`), lowest authority first.
    /// The order is the platform's strict-subset chain (member before admin
    /// before owner); it grants nothing by itself. The set is closed: a role
    /// key outside it is refused on decode, so an unknown key admits nothing,
    /// the platform's own fail-closed rule.
    pub enum MembershipRole {
        /// A member: no administrative permission.
        Member = "member",
        /// An administrator of the organization.
        Admin = "admin",
        /// An owner of the organization. Bootstrap-only on the platform.
        Owner = "owner",
    }
}

wire_enum! {
    /// What a caller asks Throttle's local signer for (decision A48): the
    /// purposes of the `session` and `sign` operations on hv-inferenced's
    /// remote-client socket. The set is closed; an unknown purpose is refused.
    ///
    /// The six purposes are those of Throttle's team specification,
    /// revision 7. The signer admits a purpose only for an executable the installed
    /// ReleaseSet names for it ([`crate::installation::Artifact::signer_purposes`]),
    /// identified by its digest, and only for the route prefixes its route
    /// table gives that purpose. Peer uid alone admits nothing: every process
    /// of one user shares it.
    pub enum SigningPurpose {
        /// Model calls to the team server's inference route.
        Inference = "inference",
        /// Attaching to a session on another machine through the Lanes
        /// relay (`hyper session attach --remote`).
        AttachRemote = "attach-remote",
        /// Reading the team's usage from the team server's usage routes.
        Usage = "usage",
        /// Team administration on the team server through the
        /// `throttle-rc` helper: teams, organizations, devices, worker
        /// tokens, and `config set` and `config show`.
        PlatformAdmin = "platform-admin",
        /// The session's own routes: read, renew and delete the current
        /// session, the user, and its authorization and permissions. Only
        /// Throttle's own processes declare it.
        Session = "session",
        /// Worker node calls admitted by the node signer.
        Worker = "worker",
    }
}

impl MembershipRole {
    /// The role spelled `text`, exactly: `member`, `admin` or `owner`.
    ///
    /// # Errors
    ///
    /// [`UnknownRole`] for any other spelling, which admits nothing.
    pub fn parse(text: &str) -> Result<Self, UnknownRole> {
        <Self as crate::model::WireEnum>::from_wire(text)
            .ok_or_else(|| UnknownRole(text.to_owned()))
    }
}

impl std::str::FromStr for MembershipRole {
    type Err = UnknownRole;

    fn from_str(text: &str) -> Result<Self, UnknownRole> {
        Self::parse(text)
    }
}

/// A role spelling outside [`MembershipRole`]'s closed set. It admits
/// nothing: a caller that meets one refuses, never falls back to a role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownRole(pub String);

impl fmt::Display for UnknownRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} is not an organization role: member, admin or owner",
            self.0
        )
    }
}

impl std::error::Error for UnknownRole {}

/// A lane agent's id in its one form: `@` and the W15 lane address.
fn lane_agent_id(address: &LaneAddress) -> String {
    format!("@{}", address.as_str())
}

/// Whether `id` is a lane agent's id in its one form (BW8825-Q1): `@` and a
/// W15 lane address, `<board>.<slug>`, each segment a lowercase letter or
/// digit followed by at most 63 lowercase letters, digits or `-`
/// ([`LaneAddress`]), the whole at most [`crate::ident::ID_MAX_BYTES`]
/// bytes, the bound of every [`Id`]: two segments at W15's longest do not
/// fit with the `@`. The shared cases are
/// `conformance/lane-agent-id/cases.json`.
///
/// The form names a lane while it is registered. A lane's id and address
/// are reused when a lane of the same name is registered again, so neither
/// is a stable identity on its own; a grant binds to more than the id.
/// [`PrincipalRef::new`] does not check this form: Work's producer of a run
/// is a session id under the same kind until its record changes.
pub fn is_lane_agent_id(id: &str) -> bool {
    id.len() <= crate::ident::ID_MAX_BYTES
        && id
            .strip_prefix('@')
            .is_some_and(|bare| !bare.starts_with('@') && LaneAddress::parse(bare).is_ok())
}
