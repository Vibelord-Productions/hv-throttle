//! Lane-bus role projection (lanes2 Round 1 D3; Lanes–Throttle integration
//! INT-03, TI §4; QI-13; Linear BEY-6864 / BEY-6988).
//!
//! Board coordinator and fleet-admin assignments flow to Throttle through a
//! validated, REVISIONED projection from their designated authority (the
//! platform's projection, lane E2), not through hand-maintained duplicate
//! `[server] lane_fleet_admin` / `[server.lane_coordinators]` keys.
//!
//! **Document.** A compact signed token `<payload>.<signature>`, both
//! unpadded base64url; the signature is Ed25519 over the ASCII bytes of the
//! payload segment (the `tool_gateway::team` grant shape). The payload is
//! JSON ([`RolesProjectionPayload`], unknown fields refused):
//!
//! ```text
//! {"kind":"throttle.lane-roles","v":1,"origin":"<authority id>",
//!  "revision":<u64>,"issued_at_ms":<u64>,"valid_until_ms":<u64>,
//!  "fleet_admin":"lanes/<ws>/<id>"|null,
//!  "coordinators":{"<board>":"lanes/<ws>/<id>",...}}
//! ```
//!
//! **Verification.** The operator configures the trust anchor
//! (`[server.lane_roles]`: `origin`, `public_key` and the REQUIRED
//! `projection_path`). A projection is applied only when its signature
//! verifies against that key (`verify_strict`), its `origin` equals the
//! configured origin, its horizon is positive and at most
//! [`PROJECTION_MAX_HORIZON_MS`], it was not issued more than
//! [`PROJECTION_MAX_FUTURE_SKEW_MS`] in the future, it has not expired, its
//! traces parse ([`LaneRoles::parse`]) and its revision is newer than the
//! applied one (an equal revision is accepted only with an identical payload,
//! as an idempotent re-delivery). Anything else is refused and changes
//! nothing.
//!
//! **Delivery.** At boot from `projection_path`; at runtime through
//! `PUT /v1/lanes/roles` (lane-bus auth; the body is the token). An apply is
//! PERSISTED FIRST — temp file, fsync, rename, directory fsync — and
//! installed only after the persist succeeded; a failed persist answers `503
//! lane_roles_unavailable` and changes nothing, so the file always holds the
//! newest applied revision and a restart can never resume from an older one
//! (the revision check then refuses any older authentic re-delivery `409
//! lane_roles_stale`). The file stays the high-water mark even when the boot
//! cannot install it: an authentic file a time or shape check refused (a
//! daemon clock behind its issue time) keeps its revision and digest as a
//! FLOOR that every apply is compared against, and a file that exists but
//! cannot be read is never overwritten (every apply `503
//! lane_roles_unavailable`), so no older authentic projection can roll it
//! back. The path must be absolute (config load refuses a relative or `~`
//! one). `GET /v1/lanes/roles` reports the authority's state;
//! the `lanes_roles_projection_*` gauges export it for `throttle doctor`.
//! Neither reaches SQLite.
//!
//! **Authority and outage.** Without a trust anchor the `[server]` keys are
//! the role authority (compatibility). WITH one, the `[server]` keys are
//! never consulted — not at boot, not after a restart: the roles come from a
//! verified projection only. Until one is loaded (no file yet, or a refused,
//! empty or unreadable one) the bus holds NO role and every role-dependent
//! route (create, list, ack, outcome lookup) answers the transient `503
//! lane_roles_unavailable` ([`RoleAuthority::availability_refusal`]),
//! fail-closed. During a projection outage the last valid policy is kept
//! within its horizon; after `valid_until_ms` it is RETAINED but no longer
//! trusted to admit: its role traces keep their primary-client restriction
//! (a restriction only narrows), and a message to its fleet admin, whose
//! coordinator route can no longer be verified, is refused `503
//! lane_roles_unavailable` until a newer projection arrives. No role is ever
//! synthesised — not from the `[server]` keys once an anchor is configured,
//! not from a request header or body field, not from an unverified document.
//!
//! Clock rule (A11): only the HTTP handlers and the boot sample the clock.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use axum::response::{IntoResponse as _, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use parking_lot::Mutex as ParkingMutex;
use sha2::{Digest as _, Sha256};

use super::registry::{LaneRegistry, LaneRoles};
use super::{refuse, LaneTrace, RefusalSite};

pub const ROLES_INVALID: RefusalSite = RefusalSite {
    status: 400,
    code: "lane_roles_invalid",
    file: "src/lane_bus/roles.rs",
};
pub const ROLES_UNVERIFIED: RefusalSite = RefusalSite {
    status: 403,
    code: "lane_roles_unverified",
    file: "src/lane_bus/roles.rs",
};
pub const ROLES_STALE: RefusalSite = RefusalSite {
    status: 409,
    code: "lane_roles_stale",
    file: "src/lane_bus/roles.rs",
};
pub const ROLES_UNAVAILABLE: RefusalSite = RefusalSite {
    status: 503,
    code: "lane_roles_unavailable",
    file: "src/lane_bus/roles.rs",
};

/// Every (status, code) the role projection answers, registered with the
/// lane-bus refusal gate AND the root refusal registry.
pub const REFUSALS: &[RefusalSite] = &[
    ROLES_INVALID,
    ROLES_UNVERIFIED,
    ROLES_STALE,
    ROLES_UNAVAILABLE,
];

pub const PROJECTION_KIND: &str = "throttle.lane-roles";
pub const PROJECTION_VERSION: u32 = 1;
/// Largest token accepted (file or body); below the routes' body limit.
pub const PROJECTION_MAX_BYTES: usize = 24 * 1024;
/// Boards one projection may name.
pub const PROJECTION_MAX_COORDINATORS: usize = 128;
/// Longest `valid_until_ms - issued_at_ms`.
pub const PROJECTION_MAX_HORIZON_MS: u64 = 7 * 86_400_000;
/// How far in the future `issued_at_ms` may be.
pub const PROJECTION_MAX_FUTURE_SKEW_MS: u64 = 300_000;
/// Longest configured origin.
pub const ORIGIN_MAX_BYTES: usize = 256;

const _: () = assert!(PROJECTION_MAX_BYTES < super::inbox::LANE_BUS_MAX_BODY_BYTES);

/// The signed payload of a role projection, version 1.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolesProjectionPayload {
    pub kind: String,
    pub v: u32,
    pub origin: String,
    pub revision: u64,
    pub issued_at_ms: u64,
    pub valid_until_ms: u64,
    #[serde(default)]
    pub fleet_admin: Option<String>,
    #[serde(default)]
    pub coordinators: BTreeMap<String, String>,
}

/// Sign `payload` into the compact token form. Throttle never signs a
/// projection; this is the conformance constructor the platform's signer and
/// the tests share.
pub fn sign_projection(
    payload: &RolesProjectionPayload,
    key: &ed25519_dalek::SigningKey,
) -> String {
    use ed25519_dalek::Signer as _;
    let json = serde_json::to_vec(payload).unwrap_or_default();
    let body = URL_SAFE_NO_PAD.encode(json);
    let signature = key.sign(body.as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{body}.{signature}")
}

/// The operator's trust anchor for role projections (`[server.lane_roles]`).
#[derive(Clone, Debug)]
pub struct RolesTrust {
    origin: String,
    key: VerifyingKey,
}

impl RolesTrust {
    /// `origin`: 1..=256 printable ASCII bytes, no space. `public_key`: the
    /// 32-byte Ed25519 public key as 64 hex characters or unpadded base64url.
    pub fn new(origin: &str, public_key: &str) -> Result<Self, String> {
        if origin.is_empty()
            || origin.len() > ORIGIN_MAX_BYTES
            || !origin.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(format!(
                "lane_roles.origin must be 1..={ORIGIN_MAX_BYTES} printable ASCII bytes without \
                 spaces"
            ));
        }
        let raw = public_key.trim();
        let bytes = if raw.len() == 64 && raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            hex::decode(raw).map_err(|_| "lane_roles.public_key is not hex".to_owned())?
        } else {
            URL_SAFE_NO_PAD.decode(raw).map_err(|_| {
                "lane_roles.public_key must be 64 hex characters or unpadded base64url".to_owned()
            })?
        };
        let bytes: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| "lane_roles.public_key must decode to 32 bytes".to_owned())?;
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| "lane_roles.public_key is not a valid Ed25519 public key".to_owned())?;
        Ok(Self {
            origin: origin.to_owned(),
            key,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// A projection whose signature, origin, shape and traces verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRoles {
    pub origin: String,
    pub revision: u64,
    pub issued_at_ms: u64,
    pub valid_until_ms: u64,
    /// `sha256:<hex>` of the payload bytes: equal revisions must match it.
    pub digest: String,
    pub roles: LaneRoles,
}

/// Why a projection was not applied. Each maps to one registered refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectionRefusal {
    /// Malformed: not a token, not a v1 payload, an invalid trace, too large.
    Invalid(String),
    /// Signature, origin, kind, horizon or expiry did not verify.
    Unverified(String),
    /// Not newer than the applied revision.
    Stale(String),
    /// No trust anchor is configured.
    Unavailable(String),
}

impl ProjectionRefusal {
    pub fn message(&self) -> &str {
        match self {
            ProjectionRefusal::Invalid(message)
            | ProjectionRefusal::Unverified(message)
            | ProjectionRefusal::Stale(message)
            | ProjectionRefusal::Unavailable(message) => message,
        }
    }

    /// The registered refusal response.
    pub fn respond(self) -> Response {
        match self {
            ProjectionRefusal::Invalid(message) => refuse(ROLES_INVALID, message),
            ProjectionRefusal::Unverified(message) => refuse(ROLES_UNVERIFIED, message),
            ProjectionRefusal::Stale(message) => refuse(ROLES_STALE, message),
            ProjectionRefusal::Unavailable(message) => refuse(ROLES_UNAVAILABLE, message),
        }
    }
}

/// Verify a projection token against `trust`: size, shape, the Ed25519
/// signature, then the payload's kind, version, origin, horizon and traces.
/// Time-relative checks (future issue, expiry) belong to the caller, which
/// owns the clock sample.
pub fn verify(trust: &RolesTrust, token: &str) -> Result<VerifiedRoles, ProjectionRefusal> {
    let token = token.trim();
    if token.is_empty() || token.len() > PROJECTION_MAX_BYTES {
        return Err(ProjectionRefusal::Invalid(format!(
            "a role projection is 1..={PROJECTION_MAX_BYTES} bytes"
        )));
    }
    let mut parts = token.split('.');
    let (Some(body), Some(signature), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(ProjectionRefusal::Invalid(
            "a role projection is <base64url payload>.<base64url signature>".into(),
        ));
    };
    let Some(signature) = URL_SAFE_NO_PAD
        .decode(signature)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
    else {
        return Err(ProjectionRefusal::Invalid(
            "the projection signature is not a base64url Ed25519 signature".into(),
        ));
    };
    let signature_check = trust.key.verify_strict(body.as_bytes(), &signature);
    if signature_check.is_err() {
        return Err(ProjectionRefusal::Unverified(
            "the projection signature does not verify against [server.lane_roles] public_key"
                .into(),
        ));
    }
    let Ok(payload) = URL_SAFE_NO_PAD.decode(body) else {
        return Err(ProjectionRefusal::Invalid(
            "the projection payload is not base64url".into(),
        ));
    };
    let parsed: RolesProjectionPayload = serde_json::from_slice(&payload).map_err(|error| {
        ProjectionRefusal::Invalid(format!(
            "the projection payload is not a v1 role projection: {error}"
        ))
    })?;
    if parsed.kind != PROJECTION_KIND || parsed.v != PROJECTION_VERSION {
        return Err(ProjectionRefusal::Unverified(format!(
            "the projection is {:?} v{}, not {PROJECTION_KIND:?} v{PROJECTION_VERSION}",
            parsed.kind, parsed.v
        )));
    }
    if parsed.origin != trust.origin {
        return Err(ProjectionRefusal::Unverified(format!(
            "the projection origin {:?} is not the configured [server.lane_roles] origin",
            parsed.origin
        )));
    }
    if parsed.valid_until_ms <= parsed.issued_at_ms
        || parsed.valid_until_ms - parsed.issued_at_ms > PROJECTION_MAX_HORIZON_MS
    {
        return Err(ProjectionRefusal::Unverified(format!(
            "the projection horizon must be positive and at most {} h",
            PROJECTION_MAX_HORIZON_MS / 3_600_000
        )));
    }
    if parsed.coordinators.len() > PROJECTION_MAX_COORDINATORS {
        return Err(ProjectionRefusal::Invalid(format!(
            "a projection names at most {PROJECTION_MAX_COORDINATORS} board coordinators"
        )));
    }
    let roles = LaneRoles::parse(parsed.fleet_admin.as_deref(), &parsed.coordinators)
        .map_err(ProjectionRefusal::Invalid)?;
    let digest = hex::encode(Sha256::digest(payload.as_slice()));
    Ok(VerifiedRoles {
        origin: parsed.origin,
        revision: parsed.revision,
        issued_at_ms: parsed.issued_at_ms,
        valid_until_ms: parsed.valid_until_ms,
        digest: format!("sha256:{digest}"),
        roles,
    })
}

/// `GET /v1/lanes/roles` (and every successful apply): which authority the
/// bus's roles come from, and the applied projection's identity.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PolicyStatus {
    pub v: u8,
    /// `config` (the `[server]` keys: no trust anchor), `none` (anchored, no
    /// verified projection: the role-dependent routes answer 503) or
    /// `projection`.
    pub source: &'static str,
    /// `unconfigured` (no trust anchor), `absent` (anchor, no verified
    /// projection yet), `valid` or `expired`.
    pub projection: &'static str,
    pub origin: Option<String>,
    pub revision: Option<u64>,
    pub issued_at: Option<u64>,
    pub valid_until: Option<u64>,
    pub digest: Option<String>,
}

#[derive(Default)]
struct AuthorityState {
    trust: Option<RolesTrust>,
    path: Option<PathBuf>,
    current: Option<VerifiedRoles>,
    /// The revision high-water mark of a persisted file the boot read did
    /// NOT install (see [`RevisionFloor`]); `Absent` once a projection is
    /// installed (`current` is then the floor).
    floor: RevisionFloor,
}

/// What a persisted projection file the boot read refused still proves
/// about the newest applied revision. Applies compare against it exactly as
/// against an installed projection, so a boot that could not install the
/// file never lets an older authentic projection roll it back.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum RevisionFloor {
    /// No floor beyond `current`: no file, or a file not signed for this
    /// trust anchor and origin (it carries no revision of this authority —
    /// e.g. after an anchor key rotation — and may be replaced).
    #[default]
    Absent,
    /// An authentic file (signature and origin verify, payload parses) that
    /// a time or shape check refused: its revision and payload digest.
    Known { revision: u64, digest: String },
    /// A file that exists but could not be read (an I/O error, too large):
    /// its revision is unknown, so no apply may overwrite it — every apply
    /// answers `503 lane_roles_unavailable` until the file is readable and
    /// the daemon restarts.
    Unknown(String),
}

/// The revision and payload digest of an AUTHENTIC token — its signature
/// verifies against `trust` and its payload parses with `trust`'s origin —
/// whatever its time, horizon or trace checks say. `None` for a token this
/// anchor did not sign for this origin.
fn authentic_revision(trust: &RolesTrust, token: &str) -> Option<(u64, String)> {
    let (body, signature) = token.trim().split_once('.')?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())?;
    trust.key.verify_strict(body.as_bytes(), &signature).ok()?;
    let payload = URL_SAFE_NO_PAD.decode(body).ok()?;
    let parsed: RolesProjectionPayload = serde_json::from_slice(&payload).ok()?;
    (parsed.origin == trust.origin).then(|| {
        (
            parsed.revision,
            format!("sha256:{}", hex::encode(Sha256::digest(payload.as_slice()))),
        )
    })
}

fn status_of(state: &AuthorityState, now_ms: u64) -> PolicyStatus {
    let current = state.current.as_ref();
    let projection = match (&state.trust, current) {
        (None, _) => "unconfigured",
        (Some(_), None) => "absent",
        (Some(_), Some(current)) if now_ms < current.valid_until_ms => "valid",
        (Some(_), Some(_)) => "expired",
    };
    PolicyStatus {
        v: 1,
        source: match (&state.trust, current) {
            (None, _) => "config",
            (Some(_), None) => "none",
            (Some(_), Some(_)) => "projection",
        },
        projection,
        origin: state.trust.as_ref().map(|trust| trust.origin.clone()),
        revision: current.map(|current| current.revision),
        issued_at: current.map(|current| current.issued_at_ms),
        valid_until: current.map(|current| current.valid_until_ms),
        digest: current.map(|current| current.digest.clone()),
    }
}

/// The bus's role authority: the trust anchor, the projection file and the
/// applied projection. One per process in production ([`authority`]);
/// tests build their own.
#[derive(Default)]
pub struct RoleAuthority {
    state: ParkingMutex<AuthorityState>,
    /// Serialises applies (verify, revision check, install, file rewrite) so
    /// the file always ends at the newest applied revision. Readers never
    /// take it.
    apply_lock: ParkingMutex<()>,
    applied: AtomicU64,
    refused: AtomicU64,
}

static AUTHORITY: OnceLock<RoleAuthority> = OnceLock::new();

/// The process-wide role authority (unconfigured until boot configures it).
pub fn authority() -> &'static RoleAuthority {
    AUTHORITY.get_or_init(RoleAuthority::default)
}

fn read_projection_file(path: &Path) -> std::io::Result<Option<String>> {
    match std::fs::metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
        Ok(meta) if meta.len() > PROJECTION_MAX_BYTES as u64 => {
            return Err(std::io::Error::other(format!(
                "larger than {PROJECTION_MAX_BYTES} bytes"
            )))
        }
        Ok(_) => {}
    }
    std::fs::read_to_string(path).map(Some)
}

/// Durable atomic replace: write a sibling temp file and fsync it, rename it
/// over the target, then fsync the directory, so a crash leaves either the
/// old file or the new one — never an empty or torn one — and a successful
/// return means the new revision survives power loss.
fn write_projection_file(path: &Path, token: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    {
        let mut file = std::fs::File::create(&temp)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
    }
    std::fs::rename(&temp, path)?;
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

impl RoleAuthority {
    pub fn new() -> Self {
        Self::default()
    }

    fn refused(&self, refusal: ProjectionRefusal) -> ProjectionRefusal {
        self.refused.fetch_add(1, Ordering::Relaxed);
        refusal
    }

    /// Projections applied (boot read included) and refused since start.
    pub fn counts(&self) -> (u64, u64) {
        (
            self.applied.load(Ordering::Relaxed),
            self.refused.load(Ordering::Relaxed),
        )
    }

    /// Boot: install the trust anchor and read `path`. Without a trust
    /// anchor nothing changes (the `[server]` keys stay the role authority).
    /// With one, the registry's roles are REPLACED: by a verified projection
    /// (even an expired one: it is the last valid policy), or — no path, an
    /// absent, unreadable, empty or refused file — by NO role at all, and
    /// the role-dependent routes answer `503 lane_roles_unavailable` until a
    /// verified projection is delivered. The `[server]` keys are never the
    /// fallback. The returned notes are for the boot log.
    pub fn configure(
        &self,
        registry: &LaneRegistry,
        trust: Option<RolesTrust>,
        path: Option<PathBuf>,
        now_ms: u64,
    ) -> Vec<String> {
        let mut notes = Vec::new();
        let fail_closed =
            "the [server] lane role keys are ignored; the lane message routes answer \
                           503 lane_roles_unavailable until a verified projection is delivered \
                           (PUT /v1/lanes/roles)";
        let mut floor = RevisionFloor::Absent;
        let verified = match (trust.as_ref(), path.as_ref()) {
            (None, _) => None,
            (Some(_), None) => {
                notes.push(format!(
                    "[server.lane_roles] has no projection_path: no projection can be \
                     persisted; {fail_closed}"
                ));
                None
            }
            (Some(trust), Some(path)) => match read_projection_file(path) {
                Ok(None) => {
                    notes.push(format!(
                        "lane role projection {} is absent; {fail_closed}",
                        path.display()
                    ));
                    None
                }
                Ok(Some(token)) => match verify(trust, &token) {
                    Ok(verified)
                        if verified.issued_at_ms
                            > now_ms.saturating_add(PROJECTION_MAX_FUTURE_SKEW_MS) =>
                    {
                        self.refused.fetch_add(1, Ordering::Relaxed);
                        notes.push(format!(
                            "lane role projection {} refused: issued in the future (revision {} \
                             kept as the floor: no older revision applies); {fail_closed}",
                            path.display(),
                            verified.revision
                        ));
                        floor = RevisionFloor::Known {
                            revision: verified.revision,
                            digest: verified.digest.clone(),
                        };
                        None
                    }
                    Ok(verified) => {
                        if now_ms >= verified.valid_until_ms {
                            notes.push(format!(
                                "lane role projection {} (revision {}) expired at {}: it is \
                                 retained, and messages to its fleet admin are refused until a \
                                 newer projection arrives",
                                path.display(),
                                verified.revision,
                                verified.valid_until_ms
                            ));
                        }
                        Some(verified)
                    }
                    Err(refusal) => {
                        self.refused.fetch_add(1, Ordering::Relaxed);
                        if let Some((revision, digest)) = authentic_revision(trust, &token) {
                            floor = RevisionFloor::Known { revision, digest };
                        }
                        notes.push(format!(
                            "lane role projection {} refused: {}; {fail_closed}",
                            path.display(),
                            refusal.message()
                        ));
                        None
                    }
                },
                Err(error) => {
                    notes.push(format!(
                        "lane role projection {} unreadable: {error}; it is never overwritten \
                         (its revision is unknown), so PUT /v1/lanes/roles answers 503 until it \
                         is readable and the daemon restarts; {fail_closed}",
                        path.display()
                    ));
                    floor = RevisionFloor::Unknown(error.to_string());
                    None
                }
            },
        };
        let mut state = self.state.lock();
        let anchored = trust.is_some();
        state.trust = trust;
        state.path = path;
        state.current = None;
        state.floor = floor;
        if let Some(verified) = verified {
            registry.set_roles(verified.roles.clone());
            state.current = Some(verified);
            self.applied.fetch_add(1, Ordering::Relaxed);
        } else if anchored {
            registry.set_roles(LaneRoles::default());
        }
        notes
    }

    /// The fail-closed rule of an anchored authority with no verified
    /// projection: every role-dependent lane-bus route (create, list, ack,
    /// outcome lookup) answers `503 lane_roles_unavailable` — retryable,
    /// never a final answer — because neither the coordinator route nor a
    /// role trace's primary-client rule can be evaluated. `None` without a
    /// trust anchor (the `[server]` keys) or with a projection loaded. One
    /// O(1) read.
    pub fn availability_refusal(&self) -> Option<Response> {
        {
            let state = self.state.lock();
            if state.trust.is_none() || state.current.is_some() {
                return None;
            }
        }
        Some(refuse(
            ROLES_UNAVAILABLE,
            "a [server.lane_roles] trust anchor is configured and no verified role projection \
             is loaded: lane roles cannot be checked until one is delivered (PUT \
             /v1/lanes/roles); retry later",
        ))
    }

    /// Apply one delivered projection (`PUT /v1/lanes/roles`): verify it,
    /// refuse a future-issued, expired or not-newer one, persist it durably
    /// to the configured file, and only then install its roles into
    /// `registry`. A failed persist is `503 lane_roles_unavailable` and
    /// changes nothing.
    pub fn apply(
        &self,
        registry: &LaneRegistry,
        token: &str,
        now_ms: u64,
    ) -> Result<PolicyStatus, ProjectionRefusal> {
        let _serial = self.apply_lock.lock();
        let (trust, path) = {
            let state = self.state.lock();
            (state.trust.clone(), state.path.clone())
        };
        let Some(trust) = trust else {
            return Err(self.refused(ProjectionRefusal::Unavailable(
                "no [server.lane_roles] trust anchor is configured; this Throttle takes its lane \
                 roles from the [server] keys only"
                    .into(),
            )));
        };
        let verified = verify(&trust, token).map_err(|refusal| self.refused(refusal))?;
        if verified.issued_at_ms > now_ms.saturating_add(PROJECTION_MAX_FUTURE_SKEW_MS) {
            return Err(self.refused(ProjectionRefusal::Unverified(
                "the projection was issued in the future".into(),
            )));
        }
        if now_ms >= verified.valid_until_ms {
            return Err(self.refused(ProjectionRefusal::Unverified(format!(
                "the projection expired at {}",
                verified.valid_until_ms
            ))));
        }
        // The high-water mark: the installed projection, else the floor a
        // refused persisted file left (an unreadable one blocks every apply:
        // its revision is unknown and it is never overwritten).
        let (high_water, installed) = {
            let state = self.state.lock();
            match (state.current.as_ref(), &state.floor) {
                (Some(current), _) => (Some((current.revision, current.digest.clone())), true),
                (None, RevisionFloor::Known { revision, digest }) => {
                    (Some((*revision, digest.clone())), false)
                }
                (None, RevisionFloor::Unknown(error)) => {
                    // `refused` touches only a counter, never `state`.
                    return Err(self.refused(ProjectionRefusal::Unavailable(format!(
                        "the persisted role projection could not be read at boot ({error}); its \
                         revision is unknown, so no projection may replace it until it is \
                         readable and the daemon restarts"
                    ))));
                }
                (None, RevisionFloor::Absent) => (None, false),
            }
        };
        if let Some((applied_revision, applied_digest)) = high_water {
            if verified.revision < applied_revision
                || (verified.revision == applied_revision && verified.digest != applied_digest)
            {
                return Err(self.refused(ProjectionRefusal::Stale(format!(
                    "revision {} is not newer than the {} revision {applied_revision} \
                     (an equal revision must carry the identical payload)",
                    verified.revision,
                    if installed { "applied" } else { "persisted" }
                ))));
            }
            if verified.revision == applied_revision && installed {
                return Ok(self.status(now_ms));
            }
        }
        // Persist FIRST, install only after the persist succeeded: a restart
        // can never resume from an older revision than the one installed.
        let Some(path) = path else {
            return Err(self.refused(ProjectionRefusal::Unavailable(
                "[server.lane_roles] has no projection_path: a projection is installed only \
                 once persisted"
                    .into(),
            )));
        };
        if let Err(error) = write_projection_file(&path, token.trim()) {
            return Err(self.refused(ProjectionRefusal::Unavailable(format!(
                "the projection could not be persisted to {} ({error}); nothing changed",
                path.display()
            ))));
        }
        {
            // `apply_lock` serialises every apply, so the revision checked
            // above is still the installed one.
            let mut state = self.state.lock();
            registry.set_roles(verified.roles.clone());
            state.current = Some(verified);
            state.floor = RevisionFloor::Absent;
        }
        self.applied.fetch_add(1, Ordering::Relaxed);
        Ok(self.status(now_ms))
    }

    pub fn status(&self, now_ms: u64) -> PolicyStatus {
        status_of(&self.state.lock(), now_ms)
    }

    /// The projection's fail-closed routing rule for `POST
    /// /v1/lanes/messages`, applied before the registry's coordinator rule:
    /// once the applied projection has expired, a message to ITS fleet admin
    /// is refused `503 lane_roles_unavailable` (the coordinator route can no
    /// longer be verified), never admitted through a synthesised or stale
    /// role. `None` in every other case. One O(1) read.
    pub fn route_refusal(&self, to: &LaneTrace, now_ms: u64) -> Option<Response> {
        let (revision, until) = {
            let state = self.state.lock();
            let current = state.current.as_ref()?;
            if now_ms < current.valid_until_ms || current.roles.fleet_admin() != Some(to) {
                return None;
            }
            (current.revision, current.valid_until_ms)
        };
        Some(refuse(
            ROLES_UNAVAILABLE,
            format!(
                "the lane role projection (revision {revision}) expired at {until}; a message \
                 to its fleet admin cannot be checked against the coordinator route until a \
                 newer verified projection arrives"
            ),
        ))
    }
}

/// Boot wiring from the validated config: install the trust anchor of
/// `[server.lane_roles]` (if any) into the process-wide authority and read
/// its projection file into the process-wide registry. Returns boot notes.
pub fn configure_from_server(server: &crate::config::ServerConfig, now_ms: u64) -> Vec<String> {
    let Some(config) = server.lane_roles.as_ref() else {
        return authority().configure(LaneRegistry::global(), None, None, now_ms);
    };
    match RolesTrust::new(&config.origin, &config.public_key) {
        Ok(trust) => authority().configure(
            LaneRegistry::global(),
            Some(trust),
            Some(PathBuf::from(&config.projection_path)),
            now_ms,
        ),
        Err(error) => vec![format!("[server.lane_roles] {error}")],
    }
}

/// The role authority's gauges (process-wide, no labels; appended by
/// `lane_bus::render_metrics`). Clock-free: `throttle doctor` compares
/// `lanes_roles_projection_valid_until_ms` with its own clock.
///
/// * `lanes_roles_projection_state` — 0 no trust anchor (the `[server]`
///   keys), 1 anchored and no verified projection (fail-closed), 2 a
///   verified projection is the role authority.
/// * `lanes_roles_projection_revision`, `lanes_roles_projection_valid_until_ms`
///   — the applied projection's (0 without one).
pub fn render(include_help: bool) -> String {
    use std::fmt::Write as _;
    let (state, revision, valid_until) = {
        let state = authority().state.lock();
        let current = state.current.as_ref();
        (
            match (&state.trust, current) {
                (None, _) => 0u64,
                (Some(_), None) => 1,
                (Some(_), Some(_)) => 2,
            },
            current.map_or(0, |current| current.revision),
            current.map_or(0, |current| current.valid_until_ms),
        )
    };
    let mut body = String::new();
    for (name, help, value) in [
        (
            "lanes_roles_projection_state",
            "Lane role authority: 0 [server] keys (no trust anchor), 1 anchored without a verified projection (fail-closed), 2 verified projection.",
            state,
        ),
        (
            "lanes_roles_projection_revision",
            "Revision of the applied lane role projection (0 without one).",
            revision,
        ),
        (
            "lanes_roles_projection_valid_until_ms",
            "valid_until_ms of the applied lane role projection (0 without one).",
            valid_until,
        ),
    ] {
        if include_help {
            let _ = writeln!(body, "# HELP {name} {help}");
            let _ = writeln!(body, "# TYPE {name} gauge");
        }
        let _ = writeln!(body, "{name} {value}");
    }
    body
}

/// `GET /v1/lanes/roles` -> `200 PolicyStatus`. Resident read, no SQLite.
pub async fn status_handler() -> Response {
    let now_ms = crate::state::now_ms_pub();
    axum::Json(authority().status(now_ms)).into_response()
}

/// `PUT /v1/lanes/roles` (body: the projection token) -> `200 PolicyStatus`
/// or a registered refusal. The verify and the file rewrite run on the
/// blocking pool under the lane-bus store gate (2 permits, 2 s wait).
pub async fn apply_handler(
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let now_ms = crate::state::now_ms_pub();
    let body = match super::inbox::buffered_body(body) {
        Ok(body) => body,
        Err(refusal) => return refusal,
    };
    let Ok(token) = String::from_utf8(body.to_vec()) else {
        return refuse(ROLES_INVALID, "a role projection is UTF-8 text");
    };
    super::inbox::gated(
        super::inbox::store_gate(),
        std::time::Duration::from_millis(super::inbox::LANE_BUS_STORE_WAIT_MS),
        move || match authority().apply(LaneRegistry::global(), &token, now_ms) {
            Ok(status) => axum::Json(status).into_response(),
            Err(refusal) => refusal.respond(),
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lane_bus::{Harness, LaneBusCaller, RegistryObservation};

    const NOW: u64 = 1_800_000_000_000;
    const AUTHORITY_ID: &str = "local-install:00112233445566778899aabbccddeeff";

    fn key(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn trust() -> RolesTrust {
        RolesTrust::new(
            "platform:test",
            &hex::encode(key(7).verifying_key().to_bytes()),
        )
        .unwrap()
    }

    fn payload(revision: u64, fleet_admin: &str) -> RolesProjectionPayload {
        RolesProjectionPayload {
            kind: PROJECTION_KIND.into(),
            v: PROJECTION_VERSION,
            origin: "platform:test".into(),
            revision,
            issued_at_ms: NOW,
            valid_until_ms: NOW + 3_600_000,
            fleet_admin: Some(fleet_admin.into()),
            coordinators: BTreeMap::new(),
        }
    }

    fn code(response: Response) -> (u16, Option<String>) {
        let status = response.status().as_u16();
        let body = futures_util::FutureExt::now_or_never(axum::body::to_bytes(
            response.into_body(),
            1 << 20,
        ))
        .unwrap()
        .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        (status, json["error"]["code"].as_str().map(str::to_owned))
    }

    fn observe(registry: &LaneRegistry, raw: &str, pool: &str) {
        registry.observe(RegistryObservation {
            trace: &LaneTrace::parse(raw).unwrap(),
            pool,
            install_authority: AUTHORITY_ID,
            harness: Harness::Claude,
            model: "claude-test",
            address: None,
            host: None,
            now_ms: NOW,
        });
    }

    #[test]
    fn each_refusal_kind_maps_to_its_registered_code() {
        for (refusal, expected) in [
            (ProjectionRefusal::Invalid("x".into()), ROLES_INVALID),
            (ProjectionRefusal::Unverified("x".into()), ROLES_UNVERIFIED),
            (ProjectionRefusal::Stale("x".into()), ROLES_STALE),
            (
                ProjectionRefusal::Unavailable("x".into()),
                ROLES_UNAVAILABLE,
            ),
        ] {
            assert_eq!(
                code(refusal.respond()),
                (expected.status, Some(expected.code.to_owned()))
            );
        }
        assert!(RolesTrust::new("has space", &"0".repeat(64)).is_err());
        assert!(RolesTrust::new("platform:test", "short").is_err());
    }

    /// A spoofed role never routes: a projection signed by ANOTHER key that
    /// names the sender its board's coordinator is refused and changes
    /// nothing (roles, revision), so the coordinator rule still refuses the
    /// sender's message to the fleet admin; once the verified projection
    /// expires, that message fails closed. SABOTAGE (recorded in the
    /// receipt): `verify` accepting any signature installs the forged
    /// coordinator and the 403 arm goes red.
    #[test]
    fn a_forged_coordinator_projection_never_admits_and_an_expired_one_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let registry = LaneRegistry::new();
        let authority = RoleAuthority::new();
        let admin = "lanes/t-rolesx/t-rolesx--admin";
        let lane = "lanes/t-rolesy/t-rolesy--lane";
        observe(&registry, admin, "claude");
        observe(&registry, lane, "claude");
        authority.configure(
            &registry,
            Some(trust()),
            Some(dir.path().join("lane-roles.projection")),
            NOW,
        );
        let token = sign_projection(&payload(1, admin), &key(7));
        let status = authority.apply(&registry, &token, NOW).unwrap();
        assert_eq!(status.projection, "valid");
        assert_eq!(status.source, "projection");
        let before = registry.roles();

        // The forged projection: a newer revision, the right origin, the
        // sender named coordinator of its board, signed by another key.
        let mut spoof = payload(2, admin);
        spoof.coordinators.insert("t-rolesy".into(), lane.into());
        let forged = sign_projection(&spoof, &key(8));
        match authority.apply(&registry, &forged, NOW) {
            Err(ProjectionRefusal::Unverified(message)) => {
                assert!(message.contains("signature"), "{message}")
            }
            other => panic!("a forged projection was not refused: {other:?}"),
        }
        assert_eq!(registry.roles(), before, "the forged roles were installed");
        assert_eq!(authority.status(NOW).revision, Some(1));

        let sender = LaneBusCaller {
            pool: Some("claude".into()),
            install_authority: AUTHORITY_ID.into(),
            via_remote_key: false,
        };
        let body =
            serde_json::json!({ "from": lane, "to": admin, "text": "let me in" }).to_string();
        let refused = |now_ms: u64| match crate::lane_bus::inbox::admit_post_with(
            &registry,
            &authority,
            &sender,
            body.as_bytes(),
            now_ms,
        ) {
            Err(response) => code(response),
            Ok(_) => panic!("a spoofed coordinator was admitted"),
        };
        assert_eq!(refused(NOW + 1), (403, Some("lane_use_coordinator".into())));
        assert_eq!(
            refused(NOW + 3_600_000),
            (503, Some("lane_roles_unavailable".into()))
        );
        assert_eq!(authority.status(NOW + 3_600_000).projection, "expired");
    }

    /// The gauges `throttle doctor` reads: a fresh authority is state 0.
    #[test]
    fn the_role_gauges_render_once_each_without_labels() {
        let body = render(true);
        for name in [
            "lanes_roles_projection_state",
            "lanes_roles_projection_revision",
            "lanes_roles_projection_valid_until_ms",
        ] {
            assert_eq!(body.matches(&format!("# TYPE {name} gauge")).count(), 1);
        }
        assert!(!body.contains('{'));
    }
}
