//! Who may read which rows (team wave spec section 4, "Who may read what").
//!
//! The reader is the introspected session, never a body or query member: a
//! session of the team's organization reads every member row when its role is
//! `owner` or `admin`, and its own row when it is `member`; both read the
//! team's totals, quota movement and budget. A MACHINE principal's member
//! session (a benchmark campaign's trial, VIBE-3730) reads its own row
//! alone: its totals are its own sums, and it reads no quota movement and
//! no budget of the team. Anyone else, a member of another
//! organization included, is refused with one body whether or not the team
//! exists (T7: no existence oracle). The `team` query member only names the
//! organization asked for; it selects nothing the session does not hold.

use hv_contracts::identity::introspection::LiveSession;
use hv_contracts::identity::{MembershipRole, PrincipalKind, PrincipalRef};

/// What a reader sees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReaderScope {
    /// Every member row: an owner or an admin.
    AllMembers,
    /// Only this principal's row: a member.
    Own(PrincipalRef),
    /// Only this principal's row, and no figure of the team: its totals are
    /// its own sums, and it reads no quota movement and no budget. A machine
    /// principal's session (a benchmark campaign's trial, VIBE-3730).
    Alone(PrincipalRef),
}

impl ReaderScope {
    /// Whether the reader sees `principal`'s row.
    pub fn sees(&self, principal: &PrincipalRef) -> bool {
        match self {
            ReaderScope::AllMembers => true,
            ReaderScope::Own(own) | ReaderScope::Alone(own) => own == principal,
        }
    }
}

/// The reader's scope for `team`, or `None`: not a session of that
/// organization. The caller answers `None` with the one not-admitted body.
pub fn reader_scope(session: &LiveSession, team: &str) -> Option<ReaderScope> {
    scope_for(session.principal(), session.role(), team)
}

/// The scope of `principal` acting with `role` for `team`: what the remote
/// admission stamped from the live answer.
pub fn scope_for(
    principal: &PrincipalRef,
    role: MembershipRole,
    team: &str,
) -> Option<ReaderScope> {
    if principal.org.as_str() != team {
        return None;
    }
    Some(match role {
        MembershipRole::Owner | MembershipRole::Admin => ReaderScope::AllMembers,
        // A machine's session is no person of the team: it reads nothing
        // the team's people spent.
        MembershipRole::Member if principal.kind == PrincipalKind::Machine => {
            ReaderScope::Alone(principal.clone())
        }
        MembershipRole::Member => ReaderScope::Own(principal.clone()),
    })
}

/// The reason text of the one not-admitted body: the same for an unknown
/// team, another organization's team and a session that is not a member, so
/// the answer says nothing about whether the team exists.
pub const NOT_A_MEMBER_DETAIL: &str = "this session does not read that team's usage";

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ident::Id;
    use hv_contracts::identity::introspection::SessionMethod;
    use hv_contracts::identity::{GrantSubject, PrincipalKind};

    const ORG: &str = "00000000-0000-4000-8000-0000000000a1";
    const OTHER: &str = "00000000-0000-4000-8000-0000000000b2";

    fn session(org: &str, id: &str, role: MembershipRole) -> LiveSession {
        let principal = PrincipalRef {
            kind: PrincipalKind::Person,
            id: Id::new(id).unwrap(),
            org: Id::new(org).unwrap(),
        };
        let machine = PrincipalRef {
            kind: PrincipalKind::Machine,
            id: Id::new("machine-1").unwrap(),
            org: Id::new(org).unwrap(),
        };
        let teams: Vec<GrantSubject> = Vec::new();
        LiveSession::new(
            principal,
            machine,
            teams,
            "2030-01-01T00:00:00Z",
            role,
            SessionMethod::BrowserPkce,
        )
        .unwrap()
    }

    #[test]
    fn owners_and_admins_read_every_row_members_their_own_others_nothing() {
        let owner = session(ORG, "oidc-ana", MembershipRole::Owner);
        let admin = session(ORG, "oidc-ana", MembershipRole::Admin);
        let member = session(ORG, "oidc-ben", MembershipRole::Member);
        assert_eq!(reader_scope(&owner, ORG), Some(ReaderScope::AllMembers));
        assert_eq!(reader_scope(&admin, ORG), Some(ReaderScope::AllMembers));
        let own = reader_scope(&member, ORG).unwrap();
        assert!(own.sees(member.principal()));
        assert!(!own.sees(owner.principal()));
        // Another organization's owner reads nothing of this team, the same
        // answer as a team that does not exist.
        let foreign = session(OTHER, "oidc-gamma", MembershipRole::Owner);
        assert_eq!(reader_scope(&foreign, ORG), None);
        assert_eq!(
            reader_scope(&owner, "00000000-0000-4000-8000-00000000dead"),
            None
        );
    }
}
