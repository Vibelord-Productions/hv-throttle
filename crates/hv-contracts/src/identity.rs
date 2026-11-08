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
//! The type is pure: no clock reads, no I/O and no lookup.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundError, Id};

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
