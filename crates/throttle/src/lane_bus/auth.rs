//! Lane-bus scoped command boundary (lanes2 Round 1 D3; Lanes–Throttle
//! integration INT-03, TI §4; Linear BEY-6988).
//!
//! The bus separates three bindings that the classic W15 bus folded into one
//! token check:
//!
//! * **Principal.** The authenticated caller of a control-listener request:
//!   the managed client token that matched (`<pool>@<install authority>`,
//!   [`Principal::of`]). `server.remote_key` is a read-only registry
//!   credential and never a principal: it cannot own an operation, so
//!   [`Principal::of`] answers `None` for it. Operation ids
//!   (`super::lookup`) are scoped to the principal plus the operation kind,
//!   so one principal can neither replay nor look up another's operation.
//! * **Acting lane.** The lane trace a request acts as (`from` of a create,
//!   `to` of a read or an ack, the stored `from` of an outcome lookup).
//!   [`act_as`] is the per-lane authority: the principal must be in the
//!   trace's serving set (`LaneRegistry::serves`, the W15 sender rule), and a
//!   ROLE trace (the fleet admin, a coordinator) additionally needs its
//!   PRIMARY client (`inbox::role_primary`). Both are O(1) resident registry
//!   reads; neither touches SQLite.
//! * **Roles.** Which traces hold a role comes from ONE authority at a time:
//!   the revisioned, origin-verified role projection (`super::roles`) once a
//!   verified projection is present, the operator's `[server]
//!   lane_fleet_admin` / `[server.lane_coordinators]` keys only before that.
//!   Nothing a request carries — a header, a body field, a trace that merely
//!   looks like a coordinator's — ever grants a role.
//!
//! Per-lane tokens do not isolate processes of the same unrestricted OS user
//! (TI §4, INT-03): a principal is a managed client token, and every lane of
//! one harness on one install presents the same one (BEY-6852).

use super::registry::LaneRegistry;
use super::{LaneBusCaller, LaneTrace};

/// The authenticated principal of a lane-bus request: the managed client
/// token's client id (`<pool>@<install authority>`). Never the remote key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Principal(String);

impl Principal {
    /// The principal of `caller`, or `None` for a `server.remote_key` caller
    /// (a read-only registry credential that owns no operation).
    pub fn of(caller: &LaneBusCaller) -> Option<Self> {
        if caller.via_remote_key || caller.pool.is_none() {
            return None;
        }
        Some(Self(caller.client_id()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether a principal may act as one lane trace, and if not, why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneAuthority {
    /// The principal serves the trace (and is its primary client when the
    /// trace holds a role).
    Granted,
    /// The principal is not in the trace's serving set within the registry
    /// TTL.
    NotServed,
    /// The trace holds a role and the principal is not its primary client.
    NotRolePrimary,
}

impl LaneAuthority {
    pub fn granted(self) -> bool {
        matches!(self, LaneAuthority::Granted)
    }
}

/// The per-lane authority: the W15 sender rule plus, for a role trace, the
/// primary-client rule, over an explicit registry (the process-wide one in
/// production). Two O(1) resident reads; no SQLite, no clock.
pub fn act_as(
    registry: &LaneRegistry,
    caller: &LaneBusCaller,
    lane: &LaneTrace,
    now_ms: u64,
) -> LaneAuthority {
    if !super::inbox::caller_serves_in(registry, caller, lane, now_ms) {
        return LaneAuthority::NotServed;
    }
    if !super::inbox::role_primary(registry, caller, lane) {
        return LaneAuthority::NotRolePrimary;
    }
    LaneAuthority::Granted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lane_bus::{Harness, RegistryObservation};

    const AUTHORITY: &str = "local-install:00112233445566778899aabbccddeeff";

    fn caller(pool: &str) -> LaneBusCaller {
        LaneBusCaller {
            pool: Some(pool.to_owned()),
            install_authority: AUTHORITY.to_owned(),
            via_remote_key: false,
        }
    }

    fn observe(registry: &LaneRegistry, raw: &str, pool: &str, now_ms: u64) {
        registry.observe(RegistryObservation {
            trace: &LaneTrace::parse(raw).unwrap(),
            pool,
            install_authority: AUTHORITY,
            harness: Harness::Claude,
            model: "claude-test",
            address: None,
            host: None,
            now_ms,
        });
    }

    #[test]
    fn the_remote_key_is_never_a_principal() {
        let remote = LaneBusCaller {
            pool: None,
            install_authority: AUTHORITY.to_owned(),
            via_remote_key: true,
        };
        assert_eq!(Principal::of(&remote), None);
        let principal = Principal::of(&caller("claude")).unwrap();
        assert_eq!(principal.as_str(), format!("claude@{AUTHORITY}"));
        assert_ne!(Principal::of(&caller("codex")), Some(principal));
    }

    #[test]
    fn act_as_needs_the_serving_set_and_for_a_role_the_primary_client() {
        let now = 1_800_000_000_000;
        let registry = LaneRegistry::new();
        let lane = LaneTrace::parse("lanes/t-auth/t-auth--lane").unwrap();
        let admin = LaneTrace::parse("lanes/t-auth/t-auth--admin").unwrap();
        observe(&registry, lane.as_str(), "claude", now);
        observe(&registry, admin.as_str(), "claude", now);
        // codex joins the admin trace's serving set later, never its primary.
        observe(&registry, admin.as_str(), "codex", now + 1);
        registry.set_roles(
            crate::lane_bus::registry::LaneRoles::parse(
                Some(admin.as_str()),
                &std::collections::BTreeMap::new(),
            )
            .unwrap(),
        );
        assert_eq!(
            act_as(&registry, &caller("claude"), &lane, now),
            LaneAuthority::Granted
        );
        assert_eq!(
            act_as(&registry, &caller("kimi"), &lane, now),
            LaneAuthority::NotServed
        );
        assert_eq!(
            act_as(&registry, &caller("claude"), &admin, now),
            LaneAuthority::Granted
        );
        assert_eq!(
            act_as(&registry, &caller("codex"), &admin, now + 1),
            LaneAuthority::NotRolePrimary
        );
        assert!(!LaneAuthority::NotRolePrimary.granted());
    }
}
