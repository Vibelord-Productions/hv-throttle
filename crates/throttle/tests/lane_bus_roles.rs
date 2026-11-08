//! Lane-bus role projection (lanes2 Round 1 D3; Lanes–Throttle integration
//! INT-03, TI §4; QI-13; Linear BEY-6864 / BEY-6988).
//!
//! The bus consumes coordinator and fleet-admin assignments from a
//! revisioned, Ed25519-signed projection whose origin and revision it
//! verifies, instead of only the hand-maintained `[server]` keys.
//!
//! 1. With a trust anchor the `[server]` roles are gone at once (fail-closed
//!    until a projection loads); a verified projection becomes the roles; a
//!    spoofed one — signed by another key, or by the right key for another
//!    origin, or another kind — is refused and changes nothing.
//! 2. The revision is verified: an older revision, or the same revision with
//!    a different payload, is stale; the identical re-delivery is idempotent.
//! 3. A projection outage keeps the last valid policy within its horizon;
//!    after it the policy is retained (never replaced by the `[server]`
//!    keys) and a message to its fleet admin is refused fail-closed.
//! 4. Boot reads the projection file: an expired authentic file is the last
//!    valid policy; an absent, forged or empty file, or no path, leaves NO
//!    role (never the keys) and the role-dependent routes fail closed; an
//!    applied projection is persisted so a restart resumes from it.
//! 5. Persistence is durable and first: after a restart from the file an
//!    older authentic revision is stale; a persist that fails answers 503
//!    and changes neither the roles nor the status.
//! 6. Without a trust anchor no projection is accepted.
//! 7. The file is the high-water mark even when the boot cannot install it:
//!    an authentic file refused as issued in the future (a daemon clock
//!    behind) is a revision FLOOR — an older authentic projection is stale
//!    and the file is unchanged — and a file that exists but cannot be read
//!    is never overwritten (503).
//!
//! SABOTAGE ARMS (run in the managed job, recorded in the receipt): make
//! `roles::verify` accept any signature (a synthesised role from an
//! unverified document) and arms 1 and 4 go red; install before persisting
//! in `RoleAuthority::apply` and arm 5 goes red; keep `RevisionFloor::Absent`
//! at boot (no floor) and arm 7 goes red.

use std::collections::BTreeMap;

use std::path::{Path, PathBuf};

use axum::response::Response;
use throttle::lane_bus::registry::{LaneRegistry, LaneRoles};
use throttle::lane_bus::roles::{
    sign_projection, verify, ProjectionRefusal, RoleAuthority, RolesProjectionPayload, RolesTrust,
    PROJECTION_KIND, PROJECTION_VERSION,
};
use throttle::lane_bus::LaneTrace;

const NOW: u64 = 1_800_000_000_000;
const HOUR: u64 = 3_600_000;
const ORIGIN: &str = "platform:org-lanes";
const LEGACY_ADMIN: &str = "lanes/legacy/legacy--admin";
const ADMIN: &str = "lanes/fleet/fleet--admin";
const COORDINATOR: &str = "lanes/granite/granite--coordinator";

fn key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

fn trust() -> RolesTrust {
    RolesTrust::new(ORIGIN, &hex::encode(key(7).verifying_key().to_bytes())).unwrap()
}

fn trace(raw: &str) -> LaneTrace {
    LaneTrace::parse(raw).unwrap()
}

fn payload(revision: u64, fleet_admin: &str) -> RolesProjectionPayload {
    let mut coordinators = BTreeMap::new();
    coordinators.insert("granite".to_owned(), COORDINATOR.to_owned());
    RolesProjectionPayload {
        kind: PROJECTION_KIND.into(),
        v: PROJECTION_VERSION,
        origin: ORIGIN.into(),
        revision,
        issued_at_ms: NOW,
        valid_until_ms: NOW + HOUR,
        fleet_admin: Some(fleet_admin.into()),
        coordinators,
    }
}

fn token(payload: &RolesProjectionPayload) -> String {
    sign_projection(payload, &key(7))
}

/// A registry whose roles come from the `[server]` keys (the legacy
/// authority before any projection).
fn legacy_registry() -> LaneRegistry {
    let registry = LaneRegistry::new();
    registry.set_roles(LaneRoles::parse(Some(LEGACY_ADMIN), &BTreeMap::new()).unwrap());
    registry
}

fn fleet_admin(registry: &LaneRegistry) -> Option<String> {
    registry
        .roles()
        .fleet_admin()
        .map(|trace| trace.as_str().to_owned())
}

fn code(response: Response) -> (u16, Option<String>) {
    let status = response.status().as_u16();
    let body =
        futures_util::FutureExt::now_or_never(axum::body::to_bytes(response.into_body(), 1 << 20))
            .expect("an in-memory body is ready")
            .expect("body reads");
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    (status, json["error"]["code"].as_str().map(str::to_owned))
}

fn unverified(result: Result<impl std::fmt::Debug, ProjectionRefusal>) -> String {
    match result {
        Err(ProjectionRefusal::Unverified(message)) => message,
        other => panic!("expected an unverified refusal, got {other:?}"),
    }
}

/// An anchored authority over `registry` whose projection file lives in
/// `dir` (the required `projection_path`).
fn anchored(registry: &LaneRegistry, dir: &Path) -> (RoleAuthority, PathBuf) {
    let path = dir.join("lane-roles.projection");
    let authority = RoleAuthority::new();
    let _ = authority.configure(registry, Some(trust()), Some(path.clone()), NOW);
    (authority, path)
}

fn availability(authority: &RoleAuthority) -> Option<(u16, Option<String>)> {
    authority.availability_refusal().map(code)
}

#[test]
fn a_verified_projection_replaces_the_config_roles_and_a_spoofed_one_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let registry = legacy_registry();
    assert_eq!(fleet_admin(&registry).as_deref(), Some(LEGACY_ADMIN));
    let (authority, _) = anchored(&registry, dir.path());
    // The anchor alone removes the [server] roles: no role until a verified
    // projection, and the role-dependent routes fail closed meanwhile.
    assert_eq!(fleet_admin(&registry), None);
    assert_eq!(registry.roles(), LaneRoles::default());
    assert_eq!(authority.status(NOW).projection, "absent");
    assert_eq!(authority.status(NOW).source, "none");
    assert_eq!(
        availability(&authority),
        Some((503, Some("lane_roles_unavailable".into())))
    );

    // Spoofed: a lane signs its own projection naming itself fleet admin.
    let forged = sign_projection(&payload(9, COORDINATOR), &key(8));
    let message = unverified(authority.apply(&registry, &forged, NOW));
    assert!(message.contains("signature"), "{message}");
    // Spoofed: the right key, but a projection for another origin.
    let mut elsewhere = payload(9, COORDINATOR);
    elsewhere.origin = "platform:other-org".into();
    let message = unverified(authority.apply(&registry, &token(&elsewhere), NOW));
    assert!(message.contains("origin"), "{message}");
    // Spoofed: the right key and origin, another document kind.
    let mut kind = payload(9, COORDINATOR);
    kind.kind = "throttle.something-else".into();
    unverified(authority.apply(&registry, &token(&kind), NOW));
    // A token cut from a valid one with a different payload segment.
    let valid = token(&payload(9, ADMIN));
    let other = token(&payload(9, COORDINATOR));
    let spliced = format!(
        "{}.{}",
        other.split('.').next().unwrap(),
        valid.split('.').nth(1).unwrap()
    );
    unverified(authority.apply(&registry, &spliced, NOW));
    assert_eq!(
        registry.roles(),
        LaneRoles::default(),
        "no refused projection installed a role"
    );
    assert_eq!(authority.counts(), (0, 4));
    assert!(availability(&authority).is_some());

    // The verified projection becomes the roles.
    let status = authority.apply(&registry, &valid, NOW).unwrap();
    assert_eq!(status.source, "projection");
    assert_eq!(status.projection, "valid");
    assert_eq!(status.origin.as_deref(), Some(ORIGIN));
    assert_eq!(status.revision, Some(9));
    assert_eq!(fleet_admin(&registry).as_deref(), Some(ADMIN));
    assert!(registry.roles().is_role(&trace(COORDINATOR)));
    assert!(!registry.roles().is_role(&trace(LEGACY_ADMIN)));
    assert_eq!(availability(&authority), None);
    // The pure verifier agrees.
    assert_eq!(verify(&trust(), &valid).unwrap().revision, 9);
}

#[test]
fn the_projection_revision_is_verified_monotone() {
    let dir = tempfile::tempdir().unwrap();
    let registry = legacy_registry();
    let (authority, _) = anchored(&registry, dir.path());
    let second = token(&payload(2, ADMIN));
    authority.apply(&registry, &second, NOW).unwrap();
    // Idempotent re-delivery of the identical revision.
    assert_eq!(
        authority
            .apply(&registry, &second, NOW + 1)
            .unwrap()
            .revision,
        Some(2)
    );
    // An older revision (a replayed authentic document) is stale.
    match authority.apply(&registry, &token(&payload(1, COORDINATOR)), NOW + 2) {
        Err(ProjectionRefusal::Stale(_)) => {}
        other => panic!("expected stale, got {other:?}"),
    }
    // The same revision with a different payload is stale too.
    match authority.apply(&registry, &token(&payload(2, COORDINATOR)), NOW + 3) {
        Err(ProjectionRefusal::Stale(_)) => {}
        other => panic!("expected stale, got {other:?}"),
    }
    assert_eq!(fleet_admin(&registry).as_deref(), Some(ADMIN));
    // A newer revision applies.
    authority
        .apply(&registry, &token(&payload(3, COORDINATOR)), NOW + 4)
        .unwrap();
    assert_eq!(fleet_admin(&registry).as_deref(), Some(COORDINATOR));
    assert_eq!(authority.status(NOW + 4).revision, Some(3));
}

#[test]
fn an_outage_keeps_the_last_valid_policy_within_its_horizon_and_fails_closed_after() {
    let dir = tempfile::tempdir().unwrap();
    let registry = legacy_registry();
    let (authority, _) = anchored(&registry, dir.path());
    authority
        .apply(&registry, &token(&payload(5, ADMIN)), NOW)
        .unwrap();
    let admin = trace(ADMIN);
    // Inside the horizon (no newer projection arrives: an outage) the
    // policy holds and nothing is refused by the projection rule.
    assert!(authority.route_refusal(&admin, NOW + HOUR - 1).is_none());
    assert_eq!(authority.status(NOW + HOUR - 1).projection, "valid");
    // After the horizon the policy is retained, never replaced by the
    // [server] keys, and a message to its fleet admin fails closed.
    let refusal = authority
        .route_refusal(&admin, NOW + HOUR)
        .expect("an expired policy refuses its fleet admin route");
    assert_eq!(code(refusal), (503, Some("lane_roles_unavailable".into())));
    assert!(authority
        .route_refusal(&trace(COORDINATOR), NOW + HOUR)
        .is_none());
    assert_eq!(authority.status(NOW + HOUR).projection, "expired");
    assert_eq!(fleet_admin(&registry).as_deref(), Some(ADMIN));
    assert!(registry.roles().is_role(&trace(COORDINATOR)));
    assert!(!registry.roles().is_role(&trace(LEGACY_ADMIN)));
    // An expired document is never (re)installed by delivery.
    let mut stale = payload(6, COORDINATOR);
    stale.valid_until_ms = NOW + HOUR;
    unverified(authority.apply(&registry, &token(&stale), NOW + HOUR));
    // A newer valid projection ends the outage.
    let mut fresh = payload(7, ADMIN);
    fresh.issued_at_ms = NOW + HOUR;
    fresh.valid_until_ms = NOW + 2 * HOUR;
    authority
        .apply(&registry, &token(&fresh), NOW + HOUR + 1)
        .unwrap();
    assert!(authority.route_refusal(&admin, NOW + HOUR + 1).is_none());
}

#[test]
fn boot_reads_the_projection_file_and_never_falls_back_to_the_config_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lane-roles.projection");
    let boot = |registry: &LaneRegistry, path: Option<PathBuf>, now_ms: u64| {
        let authority = RoleAuthority::new();
        let notes = authority.configure(registry, Some(trust()), path, now_ms);
        (authority, notes)
    };
    let fail_closed = |registry: &LaneRegistry, authority: &RoleAuthority, notes: &[String]| {
        assert_eq!(registry.roles(), LaneRoles::default(), "{notes:?}");
        assert_eq!(authority.status(NOW).source, "none");
        assert_eq!(
            availability(authority),
            Some((503, Some("lane_roles_unavailable".into())))
        );
        assert!(
            notes.iter().any(|note| note.contains("ignored")),
            "{notes:?}"
        );
    };

    // An absent file: no role, fail-closed (never the [server] keys).
    let registry = legacy_registry();
    let (authority, notes) = boot(&registry, Some(path.clone()), NOW);
    assert!(
        notes.iter().any(|note| note.contains("absent")),
        "{notes:?}"
    );
    fail_closed(&registry, &authority, &notes);

    // No projection path at all (the config refuses it; the authority
    // fails closed even so).
    let registry = legacy_registry();
    let (authority, notes) = boot(&registry, None, NOW);
    fail_closed(&registry, &authority, &notes);
    match authority.apply(&registry, &token(&payload(1, ADMIN)), NOW) {
        Err(ProjectionRefusal::Unavailable(_)) => {}
        other => panic!("an unpersistable projection was applied: {other:?}"),
    }
    assert_eq!(registry.roles(), LaneRoles::default());

    // A forged file is refused: no role.
    std::fs::write(&path, sign_projection(&payload(4, COORDINATOR), &key(8))).unwrap();
    let registry = legacy_registry();
    let (authority, notes) = boot(&registry, Some(path.clone()), NOW);
    assert!(
        notes.iter().any(|note| note.contains("refused")),
        "{notes:?}"
    );
    fail_closed(&registry, &authority, &notes);
    assert_eq!(authority.status(NOW).projection, "absent");

    // An empty file (a torn write) is refused: no role.
    std::fs::write(&path, "").unwrap();
    let registry = legacy_registry();
    let (authority, notes) = boot(&registry, Some(path.clone()), NOW);
    fail_closed(&registry, &authority, &notes);

    // An EXPIRED authentic file is the last valid policy: installed, and the
    // [server] keys are not consulted.
    std::fs::write(&path, token(&payload(4, ADMIN))).unwrap();
    let registry = legacy_registry();
    let (authority, _) = boot(&registry, Some(path.clone()), NOW + 2 * HOUR);
    assert_eq!(fleet_admin(&registry).as_deref(), Some(ADMIN));
    assert_eq!(authority.status(NOW + 2 * HOUR).projection, "expired");
    assert!(authority
        .route_refusal(&trace(ADMIN), NOW + 2 * HOUR)
        .is_some());
    assert_eq!(availability(&authority), None);

    // An applied delivery is persisted, so a restart resumes from it.
    let registry = legacy_registry();
    let (authority, _) = boot(&registry, Some(path.clone()), NOW);
    authority
        .apply(&registry, &token(&payload(8, COORDINATOR)), NOW)
        .unwrap();
    let restarted = legacy_registry();
    let (after, _) = boot(&restarted, Some(path.clone()), NOW + 1);
    assert_eq!(after.status(NOW + 1).revision, Some(8));
    assert_eq!(fleet_admin(&restarted).as_deref(), Some(COORDINATOR));
}

/// The revision check survives a restart: the file holds the newest applied
/// revision, so an older authentic re-delivery after the restart is stale.
#[test]
fn after_a_restart_an_older_authentic_revision_is_stale() {
    let dir = tempfile::tempdir().unwrap();
    let registry = legacy_registry();
    let (authority, path) = anchored(&registry, dir.path());
    authority
        .apply(&registry, &token(&payload(1, COORDINATOR)), NOW)
        .unwrap();
    authority
        .apply(&registry, &token(&payload(2, ADMIN)), NOW + 1)
        .unwrap();
    // Restart: a new process reads the file.
    let restarted = legacy_registry();
    let after = RoleAuthority::new();
    let _ = after.configure(&restarted, Some(trust()), Some(path), NOW + 2);
    assert_eq!(after.status(NOW + 2).revision, Some(2));
    // A cached re-delivery of revision 1 (or a replay) cannot roll back.
    match after.apply(&restarted, &token(&payload(1, COORDINATOR)), NOW + 3) {
        Err(refusal @ ProjectionRefusal::Stale(_)) => {
            assert_eq!(
                code(refusal.respond()),
                (409, Some("lane_roles_stale".into()))
            );
        }
        other => panic!("an older revision applied after a restart: {other:?}"),
    }
    assert_eq!(fleet_admin(&restarted).as_deref(), Some(ADMIN));
}

/// Persist first: a projection that cannot be persisted is refused 503 and
/// changes neither the installed roles nor the status, so a restart can
/// never resume from an older revision than the one serving.
#[test]
fn a_projection_that_cannot_be_persisted_is_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let registry = legacy_registry();
    let authority = RoleAuthority::new();
    // The file's directory does not exist: every persist fails.
    let path = dir.path().join("missing-dir").join("lane-roles.projection");
    let _ = authority.configure(&registry, Some(trust()), Some(path.clone()), NOW);
    match authority.apply(&registry, &token(&payload(1, ADMIN)), NOW) {
        Err(refusal @ ProjectionRefusal::Unavailable(_)) => {
            assert_eq!(
                code(refusal.respond()),
                (503, Some("lane_roles_unavailable".into()))
            );
        }
        other => panic!("an unpersisted projection was applied: {other:?}"),
    }
    assert_eq!(registry.roles(), LaneRoles::default());
    assert_eq!(authority.status(NOW).revision, None);
    assert!(!path.exists());

    // With a projection installed, a failed persist of a newer one leaves
    // the installed revision serving.
    std::fs::create_dir(dir.path().join("missing-dir")).unwrap();
    authority
        .apply(&registry, &token(&payload(1, ADMIN)), NOW)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_dir(dir.path().join("missing-dir")).unwrap();
    match authority.apply(&registry, &token(&payload(2, COORDINATOR)), NOW + 1) {
        Err(ProjectionRefusal::Unavailable(message)) => {
            assert!(message.contains("nothing changed"), "{message}")
        }
        other => panic!("an unpersisted projection was applied: {other:?}"),
    }
    assert_eq!(fleet_admin(&registry).as_deref(), Some(ADMIN));
    assert_eq!(authority.status(NOW + 1).revision, Some(1));
}

#[test]
fn without_a_trust_anchor_no_projection_is_accepted() {
    let registry = legacy_registry();
    let authority = RoleAuthority::new();
    let _ = authority.configure(&registry, None, None, NOW);
    assert_eq!(authority.status(NOW).projection, "unconfigured");
    assert_eq!(authority.status(NOW).source, "config");
    assert_eq!(availability(&authority), None, "the [server] keys serve");
    match authority.apply(&registry, &token(&payload(1, ADMIN)), NOW) {
        Err(refusal @ ProjectionRefusal::Unavailable(_)) => {
            assert_eq!(code(refusal.respond()).0, 503);
        }
        other => panic!("expected unavailable, got {other:?}"),
    }
    assert_eq!(fleet_admin(&registry).as_deref(), Some(LEGACY_ADMIN));
}

/// lanes2 E2 conformance (INT-03, BEY-6864): the platform's signer
/// (`throttle_platform::roles`) and this daemon's verifier share ONE wire
/// format. The golden token in
/// `docs/contracts/lanes2/fixtures/lane-roles.v1.golden.json` is the one the
/// platform crate re-derives byte for byte
/// (`roles::tests::the_golden_token_is_stable`); here the daemon's OWN
/// conformance constructor re-signs the fixture payload and must yield the
/// same bytes, its OWN `verify` must admit the token for the origin the
/// platform composes, and its OWN authority must apply it — and the daemon's
/// bounds must equal the ones the platform enforces at publish. An encoder
/// drift on either side (seconds instead of milliseconds, another origin
/// form, another field order, a looser bound) reds this or the platform's
/// half.
///
/// SABOTAGE ARM (run in the managed job): tamper one character of the
/// fixture token, or change its origin form, and this goes red.
#[test]
fn a_platform_signed_golden_token_applies_through_the_daemon() {
    use throttle::lane_bus::roles as daemon;
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "fixtures/donor/docs/contracts/lanes2/fixtures/lane-roles.v1.golden.json"
    ))
    .expect("the golden fixture parses");
    let text = |key: &str| {
        fixture[key]
            .as_str()
            .unwrap_or_else(|| panic!("fixture {key}"))
            .to_owned()
    };

    // The bounds the platform enforces are the daemon's.
    let bounds = &fixture["bounds"];
    assert_eq!(
        bounds["max_boards"].as_u64(),
        Some(daemon::PROJECTION_MAX_COORDINATORS as u64)
    );
    assert_eq!(
        bounds["max_token_bytes"].as_u64(),
        Some(daemon::PROJECTION_MAX_BYTES as u64)
    );
    assert_eq!(
        bounds["max_horizon_ms"].as_u64(),
        Some(daemon::PROJECTION_MAX_HORIZON_MS)
    );
    assert_eq!(
        bounds["max_future_skew_ms"].as_u64(),
        Some(daemon::PROJECTION_MAX_FUTURE_SKEW_MS)
    );
    assert_eq!(
        bounds["max_origin_bytes"].as_u64(),
        Some(daemon::ORIGIN_MAX_BYTES as u64)
    );

    // The origin form the platform composes for a deployment, organization
    // and site.
    let origin = format!(
        "organization-owner/{}/{}/{}",
        text("deployment_id"),
        text("organization_id"),
        text("site")
    );
    assert_eq!(text("origin"), origin);

    // The daemon's own constructor yields the platform's exact bytes.
    let payload: RolesProjectionPayload =
        serde_json::from_value(fixture["payload"].clone()).expect("a daemon payload");
    assert_eq!(payload.kind, PROJECTION_KIND);
    assert_eq!(payload.v, PROJECTION_VERSION);
    assert_eq!(payload.origin, origin);
    let seed: [u8; 32] = hex::decode(text("test_seed_hex"))
        .expect("hex seed")
        .try_into()
        .expect("32 bytes");
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    assert_eq!(
        hex::encode(signing.verifying_key().to_bytes()),
        text("public_key")
    );
    assert_eq!(sign_projection(&payload, &signing), text("token"));

    // The daemon's own verifier admits it, in milliseconds.
    let trust = RolesTrust::new(&origin, &text("public_key")).expect("trust anchor");
    let verified = verify(&trust, &text("token")).expect("the platform's token verifies");
    assert_eq!(verified.revision, 1);
    assert_eq!(verified.issued_at_ms, 1_800_000_000_000);
    assert_eq!(verified.valid_until_ms - verified.issued_at_ms, 86_400_000);
    assert_eq!(
        verified.digest,
        format!("sha256:{}", text("payload_digest"))
    );
    let mut coordinators = BTreeMap::new();
    coordinators.insert(
        "sakio".to_owned(),
        "lanes/sakio/sakio--coordinator".to_owned(),
    );
    assert_eq!(
        verified.roles,
        LaneRoles::parse(
            Some("lanes/fleet-management/fleet-management--fleet-management"),
            &coordinators
        )
        .expect("roles")
    );

    // A trust anchor for another site of the same organization refuses it.
    let elsewhere = RolesTrust::new(
        &format!(
            "organization-owner/{}/{}/rd-control",
            text("deployment_id"),
            text("organization_id")
        ),
        &text("public_key"),
    )
    .expect("trust anchor");
    assert!(matches!(
        verify(&elsewhere, &text("token")),
        Err(ProjectionRefusal::Unverified(_))
    ));

    // And the daemon's authority applies it inside its horizon.
    let dir = tempfile::tempdir().unwrap();
    let registry = legacy_registry();
    let authority = RoleAuthority::new();
    let at = verified.issued_at_ms + 60_000;
    let _ = authority.configure(
        &registry,
        Some(trust),
        Some(dir.path().join("lane-roles.projection")),
        at,
    );
    authority
        .apply(&registry, &text("token"), at)
        .expect("the platform's token applies");
    assert_eq!(
        fleet_admin(&registry).as_deref(),
        Some("lanes/fleet-management/fleet-management--fleet-management")
    );
    assert_eq!(authority.status(at).revision, Some(1));
}

/// A boot that cannot install the persisted file must not let an older
/// authentic projection roll it back. A daemon whose clock is 10 min behind
/// refuses the persisted revision 9 as issued in the future; revision 9 is
/// then the FLOOR: an authentic, unexpired revision 3 is `409
/// lane_roles_stale` and the file keeps revision 9; the identical revision 9
/// installs once its issue time is reached, and revision 10 applies. A file
/// that exists but cannot be read (here: larger than the token bound) has
/// an unknown revision and is never overwritten: every apply is `503`.
#[test]
fn a_refused_or_unreadable_persisted_projection_is_a_floor_never_rolled_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lane-roles.projection");
    let ahead = 10 * 60_000;
    let newest = RolesProjectionPayload {
        issued_at_ms: NOW + ahead,
        valid_until_ms: NOW + ahead + HOUR,
        ..payload(9, ADMIN)
    };
    let persisted = token(&newest);
    std::fs::write(&path, &persisted).unwrap();
    let registry = legacy_registry();
    let authority = RoleAuthority::new();
    let notes = authority.configure(&registry, Some(trust()), Some(path.clone()), NOW);
    assert!(
        notes
            .iter()
            .any(|note| note.contains("issued in the future")),
        "{notes:?}"
    );
    assert_eq!(authority.status(NOW).revision, None, "refused at boot");
    assert_eq!(registry.roles(), LaneRoles::default());

    match authority.apply(&registry, &token(&payload(3, COORDINATOR)), NOW + 1) {
        Err(refusal @ ProjectionRefusal::Stale(_)) => {
            assert_eq!(
                code(refusal.respond()),
                (409, Some("lane_roles_stale".into()))
            );
        }
        other => panic!("an older revision rolled back the persisted floor: {other:?}"),
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        persisted,
        "the persisted revision 9 is never overwritten by revision 3"
    );
    assert_eq!(registry.roles(), LaneRoles::default());
    // The same revision with another payload is stale too.
    let forked = RolesProjectionPayload {
        issued_at_ms: NOW + ahead,
        valid_until_ms: NOW + ahead + HOUR,
        ..payload(9, COORDINATOR)
    };
    assert!(matches!(
        authority.apply(&registry, &token(&forked), NOW + ahead),
        Err(ProjectionRefusal::Stale(_))
    ));
    // The identical revision 9 installs once its issue time is reached.
    authority.apply(&registry, &persisted, NOW + ahead).unwrap();
    assert_eq!(authority.status(NOW + ahead).revision, Some(9));
    assert_eq!(fleet_admin(&registry).as_deref(), Some(ADMIN));
    let next = RolesProjectionPayload {
        issued_at_ms: NOW + ahead,
        valid_until_ms: NOW + ahead + HOUR,
        ..payload(10, COORDINATOR)
    };
    authority
        .apply(&registry, &token(&next), NOW + ahead + 1)
        .unwrap();
    assert_eq!(authority.status(NOW + ahead + 1).revision, Some(10));

    // An unreadable file: its revision is unknown, so it is never replaced.
    let other = tempfile::tempdir().unwrap();
    let unreadable = other.path().join("lane-roles.projection");
    let junk = "x".repeat(throttle::lane_bus::roles::PROJECTION_MAX_BYTES + 1);
    std::fs::write(&unreadable, &junk).unwrap();
    let registry = legacy_registry();
    let authority = RoleAuthority::new();
    let notes = authority.configure(&registry, Some(trust()), Some(unreadable.clone()), NOW);
    assert!(
        notes.iter().any(|note| note.contains("unreadable")),
        "{notes:?}"
    );
    match authority.apply(&registry, &token(&payload(3, COORDINATOR)), NOW + 1) {
        Err(refusal @ ProjectionRefusal::Unavailable(_)) => {
            assert_eq!(
                code(refusal.respond()),
                (503, Some("lane_roles_unavailable".into()))
            );
        }
        other => panic!("an unreadable persisted projection was overwritten: {other:?}"),
    }
    assert_eq!(std::fs::read_to_string(&unreadable).unwrap(), junk);
    assert_eq!(registry.roles(), LaneRoles::default());
}
