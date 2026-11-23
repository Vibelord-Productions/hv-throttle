//! The session-introspection documents (`hypervibe.session-introspection/1`;
//! S2, Linear BEY-7637).
//!
//! On a team server the inference daemon asks the service one question
//! about a session a client presented: who is it. The service answers over
//! a Unix socket that only its own uid may use
//! (`$HYPER_HOME/run/hypervibe-service/session.sock`, `apps/hv-service`).
//! This module holds the two documents that cross it and nothing else: no
//! socket, no clock and no lookup. The caller asks through
//! [`crate::ports::identity::SessionIntrospectionPort`].
//!
//! # The request
//!
//! One JSON object on one line, at most [`MAX_REQUEST_BYTES`] with its
//! newline:
//!
//! ```json
//! {"schema":"hypervibe.session-introspection/1","session":"0b2f6c1e-5a4d-4e3b-9c2a-1f0e9d8c7b6a","key_thumbprint":"8LkhF6ePNHnMHuRKjtKQsFPExhlNN6x49l7Rie4DcXY"}
//! ```
//!
//! `session` is the bearer the client presented: the platform's session id,
//! a canonical hyphenated UUID ([`SessionToken`]). `key_thumbprint` is the
//! RFC 7638 SHA-256 thumbprint of the key that signed the client's DPoP
//! proof, base64url without padding, 43 characters ([`KeyThumbprint`]). The
//! CALLER verifies that proof against its own request (signature,
//! `htm`/`htu`, freshness, replay) before it asks, and the service answers
//! live only for a session bound to that key. A bearer alone is inert here,
//! as it is on the platform's own routes.
//!
//! # The answer
//!
//! One JSON object on one line, at most [`MAX_ANSWER_BYTES`] with its
//! newline. A live answer:
//!
//! ```json
//! {"schema":"hypervibe.session-introspection/1","outcome":"live","principal":{"kind":"person","id":"oidc-1041941f4c11979bb8ad1ec55b855b58176a66831d2ec76d09f08f30601237e8","org":"6f1c1a4e-2b1d-4c7a-9a5e-0d5b3f1e2a10"},"machine":{"kind":"machine","id":"0b6a4e0c-8d4f-8a1b-9c2d-3e4f5a6b7c8d","org":"6f1c1a4e-2b1d-4c7a-9a5e-0d5b3f1e2a10"},"grant_subject":{"kind":"person","id":"oidc-1041941f4c11979bb8ad1ec55b855b58176a66831d2ec76d09f08f30601237e8","org":"6f1c1a4e-2b1d-4c7a-9a5e-0d5b3f1e2a10"},"teams":[{"kind":"team","id":"a3d2c1b0-9e8f-4a7b-8c6d-5e4f3a2b1c0d","org":"6f1c1a4e-2b1d-4c7a-9a5e-0d5b3f1e2a10"}],"expires_at":"2026-11-09T12:00:00Z","role":"member","session_method":"browser_pkce"}
//! ```
//!
//! A refusal:
//!
//! ```json
//! {"schema":"hypervibe.session-introspection/1","outcome":"refused","reason":"not_live"}
//! ```
//!
//! These two examples and the request above are golden documents:
//! `tests/fixtures/identity/introspection/` holds them, every refusal and
//! the documents a decoder must refuse, and `tests/identity_introspection.rs`
//! round-trips them byte for byte.
//!
//! A live answer is all or nothing: it carries `principal` (the person),
//! `machine` (the machine the session is bound to), `grant_subject` (the
//! person as a grant subject), `teams` (the person's active teams, at most
//! [`LIST_MAX`]), `expires_at` (the session's RFC 3339 UTC expiry), `role`
//! (the person's [`MembershipRole`] in the organization) and
//! `session_method` (how the session was made, [`SessionMethod`]), and no
//! `reason`. A refusal carries exactly its `reason`. A member that does not
//! apply is absent, never `null`, the spelling the socket used from its
//! first release (hypervibe #226); `role` and `session_method` follow the
//! members that release defined, so those keep their bytes.
//!
//! # Person sessions only, in v1
//!
//! v1 answers person sessions only. A session a machine acts in (a machine
//! standing or a device token, [`SessionMethod::actor_kind`]) is refused
//! `scoped_session` and never answered live. The documents enforce it too:
//! [`LiveSession::new`] and the decoder refuse a live answer whose method is
//! a machine actor's or whose principal is not a person, so even a server
//! that answered one would be refused by its caller.
//!
//! One machine session is answered live, the campaign trial's (VIBE-3730;
//! the coordinator's ruling and rocket-review's K2, K3 and K7 of 23 November
//! 2026): a `campaign_trial` session of a DEDICATED campaign principal, a
//! machine principal and never a person, minted for one trial. Its live
//! answer carries one more member, `trial` ([`TrialGrant`]): the trial's
//! execution id, the one model row it may call and its ceiling in
//! micro-dollars. Its role is `member`, and it carries at most one team, the
//! campaign's own. Its `expires_at` is the trial's
//! expiry, its deadline plus a margin; the grant has no second expiry. Only
//! a `campaign_trial` answer carries `trial`, and it always does. What the
//! session may reach (inference calls and a read of its own usage) and the
//! ceiling, held as the worst case before any upstream byte, are the team
//! gate's to enforce; this document only carries them.
//!
//! A `device_code` session is a person's, the approver's, and its role is
//! exactly `member` in v1 (platform lane and coordinator rulings, 9 November
//! 2026; `docs/implementation/inference/team-prs-5-8.md`, section 1 step 3).
//! A live answer for one with any other role is refused.
//!
//! # No credential
//!
//! No answer carries a credential or a session id: the bearer is an input
//! only, and [`SessionToken`]'s `Debug` never prints it.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, LIST_MAX, Name};
use crate::identity::{GrantSubject, MembershipRole, PrincipalKind, PrincipalRef, SubjectKind};
use crate::model::{ModelRef, wire_enum};
use crate::money::MicroDollars;

/// The schema of every request and answer.
pub const SCHEMA: &str = "hypervibe.session-introspection/1";

/// The largest request, its newline included.
pub const MAX_REQUEST_BYTES: usize = 4096;

/// The largest answer, its newline included. The largest legal answer is
/// under half of it (`tests/identity_introspection.rs` encodes it).
pub const MAX_ANSWER_BYTES: usize = 65_536;

/// The length of a session id: a canonical hyphenated UUID.
pub const SESSION_TOKEN_BYTES: usize = 36;

/// The length of a key thumbprint: 32 bytes as unpadded base64url.
pub const KEY_THUMBPRINT_CHARS: usize = 43;

/// The longest expiry: `YYYY-MM-DDTHH:MM:SS`, a fraction of at most nine
/// digits and `Z`.
pub const EXPIRY_MAX_BYTES: usize = 30;

/// The largest campaign-trial ceiling: every durable money column is a
/// signed 64-bit integer ([`crate::money::usd_to_micros`]).
pub const TRIAL_CEILING_MAX_MICROS: u64 = i64::MAX as u64;

/// A document that breaks a rule of this schema. Its `Display` text names the
/// rule, never a value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IntrospectionInvariant {
    /// The `schema` member is not [`SCHEMA`].
    #[error("the schema is not {SCHEMA}")]
    Schema,
    /// The session is not a canonical hyphenated UUID.
    #[error("the session is not a canonical session id")]
    SessionToken,
    /// The thumbprint is not 43 unpadded base64url characters of 32 bytes.
    #[error("the key thumbprint is not an unpadded base64url SHA-256 digest")]
    KeyThumbprint,
    /// A refusal without its reason, or with an identity member.
    #[error("a refused answer carries its reason and no identity member")]
    RefusedShape,
    /// A live answer with a reason, or without one of its members.
    #[error("a live answer carries every identity member and no reason")]
    LiveShape,
    /// A live answer for a session a machine acts in. v1 answers person
    /// sessions only.
    #[error("the session method {0} is a machine actor's: v1 answers person sessions only")]
    MachineSession(SessionMethod),
    /// A live answer whose principal is not a person.
    #[error("the principal is not a person: v1 answers person sessions only")]
    PrincipalNotPerson,
    /// The machine reference is not of kind `machine`.
    #[error("the machine reference is not a machine")]
    MachineKind,
    /// A team that is not a `team` subject.
    #[error("a team is not a team subject")]
    TeamKind,
    /// More than [`LIST_MAX`] teams.
    #[error("more than {LIST_MAX} teams")]
    TooManyTeams,
    /// The grant subject is not the principal.
    #[error("the grant subject is not the principal")]
    GrantSubject,
    /// A reference that acts in another organization than the principal.
    #[error("a reference names another organization than the principal's")]
    Organization,
    /// A `device_code` session with a role other than `member`.
    #[error("a device_code session carries the role member, not {0}")]
    DeviceCodeRole(MembershipRole),
    /// The expiry is not an RFC 3339 UTC timestamp.
    #[error("the expiry is not an RFC 3339 UTC timestamp")]
    Expiry,
    /// A `campaign_trial` answer without its `trial`, or a `trial` on any
    /// other session.
    #[error("only a campaign_trial session carries a trial grant, and it always does")]
    TrialShape,
    /// A campaign trial whose principal is not a machine principal.
    #[error("a campaign trial's principal is a dedicated machine principal, never a person")]
    TrialPrincipal,
    /// A campaign trial with a role other than `member`.
    #[error("a campaign_trial session carries the role member, not {0}")]
    TrialRole(MembershipRole),
    /// A campaign trial with more than one team: it carries at most the campaign's own.
    #[error("a campaign trial carries at most one team, the campaign's own")]
    TrialTeams,
    /// A campaign trial's ceiling of zero, or past a signed 64-bit column.
    #[error(
        "a campaign trial's ceiling is at least one micro-dollar and fits a signed 64-bit column"
    )]
    TrialCeiling,
}

wire_enum! {
    /// How a session was made: the platform's session methods, the closed set
    /// its session rows record (`identity.login_sessions.method`, migration
    /// 0050 at bw-tools `e39a0c18`; DM-HVI-REQUEST's `session_method`).
    pub enum SessionMethod {
        /// A person's browser sign-in with PKCE.
        BrowserPkce = "browser_pkce",
        /// A person's device-code sign-in: the approver, role `member` in v1.
        DeviceCode = "device_code",
        /// A person's web sign-in handoff with PKCE.
        WebPkce = "web_pkce",
        /// A machine acting under a standing a person granted.
        MachineStanding = "machine_standing",
        /// A machine acting with a device token: a worker or host bootstrap
        /// identity with no person claim.
        DeviceToken = "device_token",
        /// A dedicated campaign principal's session, minted for one trial of
        /// the benchmark campaign (VIBE-3730): never a person's. Answered
        /// live only with its [`TrialGrant`].
        CampaignTrial = "campaign_trial",
    }
}

impl SessionMethod {
    /// Who acts in a session of this method: a person for `browser_pkce`,
    /// `device_code` and `web_pkce`, a machine for `machine_standing` and
    /// `device_token` (platform lane ruling, 9 November 2026), and a
    /// machine for `campaign_trial`. v1 answers the first, and
    /// `campaign_trial` only with its [`TrialGrant`].
    pub fn actor_kind(self) -> PrincipalKind {
        match self {
            SessionMethod::BrowserPkce | SessionMethod::DeviceCode | SessionMethod::WebPkce => {
                PrincipalKind::Person
            }
            SessionMethod::MachineStanding
            | SessionMethod::DeviceToken
            | SessionMethod::CampaignTrial => PrincipalKind::Machine,
        }
    }
}

wire_enum! {
    /// Whether an answer is live.
    pub enum IntrospectionOutcome {
        /// A live person session: the identity members are present.
        Live = "live",
        /// Refused: `reason` is present.
        Refused = "refused",
    }
}

wire_enum! {
    /// Why a request was not answered live: the closed set of refusals.
    pub enum IntrospectionRefusal {
        /// The peer is not the service's own uid; its request was not read.
        PeerRefused = "peer_refused",
        /// The service is answering as many connections as it serves at once.
        Busy = "busy",
        /// The request exceeded [`MAX_REQUEST_BYTES`].
        TooLarge = "too_large",
        /// Not one well-formed request of this schema in time.
        Malformed = "malformed",
        /// No live session is bound to that bearer under that key: unknown,
        /// expired, revoked and bound to another key are one answer, so the
        /// socket is no existence oracle.
        NotLive = "not_live",
        /// A session a machine acts in (a machine standing or a device
        /// token): v1 answers person sessions only.
        ScopedSession = "scoped_session",
        /// The platform could not answer. Says nothing about the bearer.
        Unavailable = "unavailable",
    }
}

/// The bearer a client presented: the platform's session id, a canonical
/// hyphenated UUID of [`SESSION_TOKEN_BYTES`] (hex digits of either case, as
/// the socket accepted from its first release). It is inert without its key,
/// but it stays out of logs: `Debug` never prints it and there is no
/// `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionToken(String);

impl SessionToken {
    /// A session id, refusing any other spelling.
    pub fn parse(text: &str) -> Result<Self, IntrospectionInvariant> {
        let canonical = text.len() == SESSION_TOKEN_BYTES
            && text.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            });
        if canonical {
            Ok(Self(text.to_owned()))
        } else {
            Err(IntrospectionInvariant::SessionToken)
        }
    }

    /// The bearer. Present it to the session store only; never log it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

impl Serialize for SessionToken {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SessionToken {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The base64url alphabet (RFC 4648 section 5).
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The RFC 7638 SHA-256 thumbprint of the key that signed the client's DPoP
/// proof: 32 bytes, unpadded base64url on the wire ([`KEY_THUMBPRINT_CHARS`]
/// characters, the two spare bits zero). A thumbprint is not a secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyThumbprint([u8; 32]);

impl KeyThumbprint {
    /// A thumbprint from its 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Decode the wire spelling, refusing any other length, a character
    /// outside the alphabet and non-zero spare bits, so each thumbprint has
    /// exactly one spelling.
    pub fn parse(text: &str) -> Result<Self, IntrospectionInvariant> {
        let refused = IntrospectionInvariant::KeyThumbprint;
        if text.len() != KEY_THUMBPRINT_CHARS {
            return Err(refused);
        }
        let mut out = [0u8; 32];
        let (mut acc, mut bits, mut n) = (0u32, 0u32, 0usize);
        for byte in text.bytes() {
            let value = match byte {
                b'A'..=b'Z' => byte - b'A',
                b'a'..=b'z' => byte - b'a' + 26,
                b'0'..=b'9' => byte - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                _ => return Err(refused),
            };
            acc = (acc << 6) | u32::from(value);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                *out.get_mut(n)
                    .ok_or(IntrospectionInvariant::KeyThumbprint)? = (acc >> bits) as u8;
                n += 1;
                acc &= (1 << bits) - 1;
            }
        }
        // 43 characters carry 258 bits: 32 bytes and two bits that must be zero.
        if n == 32 && acc == 0 {
            Ok(Self(out))
        } else {
            Err(refused)
        }
    }

    /// The 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The wire spelling: unpadded base64url.
    pub fn to_base64url(&self) -> String {
        let mut out = String::with_capacity(KEY_THUMBPRINT_CHARS);
        let (mut acc, mut bits) = (0u32, 0u32);
        for byte in self.0 {
            acc = (acc << 8) | u32::from(byte);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                out.push(char::from(BASE64URL[((acc >> bits) & 0x3f) as usize]));
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(char::from(BASE64URL[((acc << (6 - bits)) & 0x3f) as usize]));
        }
        out
    }
}

impl fmt::Debug for KeyThumbprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyThumbprint({})", self.to_base64url())
    }
}

impl Serialize for KeyThumbprint {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_base64url())
    }
}

impl<'de> Deserialize<'de> for KeyThumbprint {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// Whether `text` is an RFC 3339 UTC timestamp: `YYYY-MM-DDTHH:MM:SS`, an
/// optional fraction of one to nine digits, and `Z`. Pure: it reads no
/// clock and says nothing about whether the time has passed.
pub fn is_utc_timestamp(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes.len() > EXPIRY_MAX_BYTES {
        return false;
    }
    let number = |from: usize, to: usize| -> Option<u32> {
        let mut value = 0u32;
        for &b in bytes.get(from..to)? {
            if !b.is_ascii_digit() {
                return None;
            }
            value = value * 10 + u32::from(b - b'0');
        }
        Some(value)
    };
    let separators = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if separators
        .iter()
        .any(|&(at, expected)| bytes.get(at) != Some(&expected))
    {
        return false;
    }
    let fields = (
        number(0, 4),
        number(5, 7),
        number(8, 10),
        number(11, 13),
        number(14, 16),
        number(17, 19),
    );
    let (Some(_), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = fields else {
        return false;
    };
    if !((1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60)
    {
        return false;
    }
    match bytes.get(19..) {
        Some([b'Z']) => true,
        Some([b'.', fraction @ .., b'Z']) => {
            (1..=9).contains(&fraction.len()) && fraction.iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

/// One request: a bearer and the key that proved it.
///
/// The wire form is `{"schema", "session", "key_thumbprint"}`, in that
/// order; unknown members are refused.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RequestWire")]
pub struct IntrospectionRequest {
    /// The session id the client presented.
    pub session: SessionToken,
    /// The thumbprint of the key that signed the client's proof, which the
    /// caller has verified.
    pub key_thumbprint: KeyThumbprint,
}

impl IntrospectionRequest {
    /// The request as one line, newline included.
    pub fn to_line(&self) -> Vec<u8> {
        // An empty line is refused `malformed`, never mistaken for a request.
        line(self, "")
    }
}

impl Serialize for IntrospectionRequest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RequestOut {
            schema: SCHEMA,
            session: &self.session,
            key_thumbprint: &self.key_thumbprint,
        }
        .serialize(serializer)
    }
}

/// The decoded wire form of an [`IntrospectionRequest`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestWire {
    schema: Name,
    session: SessionToken,
    key_thumbprint: KeyThumbprint,
}

/// The encoded wire form of an [`IntrospectionRequest`].
#[derive(Serialize)]
struct RequestOut<'a> {
    schema: &'static str,
    session: &'a SessionToken,
    key_thumbprint: &'a KeyThumbprint,
}

impl TryFrom<RequestWire> for IntrospectionRequest {
    type Error = IntrospectionInvariant;

    fn try_from(wire: RequestWire) -> Result<Self, IntrospectionInvariant> {
        if wire.schema.as_str() != SCHEMA {
            return Err(IntrospectionInvariant::Schema);
        }
        Ok(Self {
            session: wire.session,
            key_thumbprint: wire.key_thumbprint,
        })
    }
}

/// What a campaign trial's session may spend and call: the trial's
/// execution, the one model row and the ceiling (rocket-review's K2 and K3,
/// 23 November 2026). The team gate enforces it; the container that holds
/// the session is assumed hostile, so nothing here is advice to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrialGrant {
    /// The trial's execution: one physical run, as the evidence envelope
    /// names it ([`crate::eval`]).
    pub execution: Id,
    /// The one model row the session may call.
    pub model: ModelRef,
    /// The most the session may spend, in micro-dollars: at least one, at
    /// most [`TRIAL_CEILING_MAX_MICROS`].
    pub ceiling_micros: MicroDollars,
}

/// A live person session, consistent by construction: [`LiveSession::new`]
/// and the decoder refuse a machine actor's session, a principal that is not
/// a person, a machine reference that is not a machine, a team that is not
/// a team, a reference in another organization, more than [`LIST_MAX`]
/// teams, a `device_code` session with a role other than `member`, and an
/// expiry that is not an RFC 3339 UTC timestamp. The grant subject is the
/// principal's, so it is derived rather than held. The one machine session
/// it holds is a campaign trial's, built by [`LiveSession::campaign_trial`]
/// alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveSession {
    principal: PrincipalRef,
    machine: PrincipalRef,
    teams: BoundedVec<GrantSubject, LIST_MAX>,
    expires_at: String,
    role: MembershipRole,
    session_method: SessionMethod,
    // Boxed: a person's session, the common answer, stays as small as it was
    // (clippy's large_enum_variant on IntrospectionAnswer).
    trial: Option<Box<TrialGrant>>,
}

impl LiveSession {
    /// A live session, if it keeps every rule above.
    pub fn new(
        principal: PrincipalRef,
        machine: PrincipalRef,
        teams: Vec<GrantSubject>,
        expires_at: &str,
        role: MembershipRole,
        session_method: SessionMethod,
    ) -> Result<Self, IntrospectionInvariant> {
        // Person-only first: a machine actor's session is refused whatever
        // else it carries.
        if session_method.actor_kind() != PrincipalKind::Person {
            return Err(IntrospectionInvariant::MachineSession(session_method));
        }
        if principal.kind != PrincipalKind::Person {
            return Err(IntrospectionInvariant::PrincipalNotPerson);
        }
        if machine.kind != PrincipalKind::Machine {
            return Err(IntrospectionInvariant::MachineKind);
        }
        if machine.org != principal.org {
            return Err(IntrospectionInvariant::Organization);
        }
        for team in &teams {
            if team.kind != SubjectKind::Team {
                return Err(IntrospectionInvariant::TeamKind);
            }
            if team.org != principal.org {
                return Err(IntrospectionInvariant::Organization);
            }
        }
        let teams = BoundedVec::new(teams).map_err(|_| IntrospectionInvariant::TooManyTeams)?;
        if session_method == SessionMethod::DeviceCode && role != MembershipRole::Member {
            return Err(IntrospectionInvariant::DeviceCodeRole(role));
        }
        if !is_utc_timestamp(expires_at) {
            return Err(IntrospectionInvariant::Expiry);
        }
        Ok(Self {
            principal,
            machine,
            teams,
            expires_at: expires_at.to_owned(),
            role,
            session_method,
            trial: None,
        })
    }

    /// A campaign trial's live session, if it keeps the rules of
    /// [`LiveSession::new`] that do not concern a person and these: the
    /// principal is a machine principal (the dedicated campaign principal,
    /// never a person), the role is `member`, the method is
    /// `campaign_trial`, the ceiling is at least one micro-dollar and at
    /// most [`TRIAL_CEILING_MAX_MICROS`], and it carries at most one team, the
    /// campaign's own (team routes and team budgets read a session's teams).
    pub fn campaign_trial(
        principal: PrincipalRef,
        machine: PrincipalRef,
        teams: Vec<GrantSubject>,
        expires_at: &str,
        trial: TrialGrant,
    ) -> Result<Self, IntrospectionInvariant> {
        trial_rules(&principal, &trial)?;
        // At most the campaign's own team: team routes and team budgets read a session's teams (rocket-review a1).
        if teams.len() > 1 {
            return Err(IntrospectionInvariant::TrialTeams);
        }
        if machine.kind != PrincipalKind::Machine {
            return Err(IntrospectionInvariant::MachineKind);
        }
        if machine.org != principal.org {
            return Err(IntrospectionInvariant::Organization);
        }
        for team in &teams {
            if team.kind != SubjectKind::Team {
                return Err(IntrospectionInvariant::TeamKind);
            }
            if team.org != principal.org {
                return Err(IntrospectionInvariant::Organization);
            }
        }
        let teams = BoundedVec::new(teams).map_err(|_| IntrospectionInvariant::TooManyTeams)?;
        if !is_utc_timestamp(expires_at) {
            return Err(IntrospectionInvariant::Expiry);
        }
        Ok(Self {
            principal,
            machine,
            teams,
            expires_at: expires_at.to_owned(),
            role: MembershipRole::Member,
            session_method: SessionMethod::CampaignTrial,
            trial: Some(Box::new(trial)),
        })
    }

    /// The campaign trial's grant: present exactly on a `campaign_trial`
    /// session.
    pub fn trial(&self) -> Option<&TrialGrant> {
        self.trial.as_deref()
    }

    /// The person acting, or a campaign trial's machine principal.
    pub fn principal(&self) -> &PrincipalRef {
        &self.principal
    }

    /// The machine the session is bound to.
    pub fn machine(&self) -> &PrincipalRef {
        &self.machine
    }

    /// The person as a grant subject.
    pub fn grant_subject(&self) -> GrantSubject {
        GrantSubject::from(self.principal.clone())
    }

    /// The person's active teams in the organization.
    pub fn teams(&self) -> &[GrantSubject] {
        &self.teams
    }

    /// The session's RFC 3339 UTC expiry.
    pub fn expires_at(&self) -> &str {
        &self.expires_at
    }

    /// The session's effective role in the organization.
    ///
    /// For a `browser_pkce` or `web_pkce` session this is the person's
    /// membership role. A `device_code` session carries exactly `member`:
    /// the platform admits only a member as a device-code approver
    /// (`DEVICE_CODE_APPROVER_ROLE`, P7, hypervibe #238), so no wider
    /// device-code session exists in v1. The
    /// [`IntrospectionInvariant::DeviceCodeRole`] check pins that rule; lift
    /// it if device-code approval is ever widened.
    pub fn role(&self) -> MembershipRole {
        self.role
    }

    /// How the session was made: a person's method, or `campaign_trial`.
    pub fn session_method(&self) -> SessionMethod {
        self.session_method
    }
}

/// One answer: a live person session, or a refusal with its reason.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "AnswerWire")]
pub enum IntrospectionAnswer {
    /// A live person session.
    Live(LiveSession),
    /// Refused, with the reason.
    Refused(IntrospectionRefusal),
}

impl IntrospectionAnswer {
    /// Whether the answer is live.
    pub fn outcome(&self) -> IntrospectionOutcome {
        match self {
            IntrospectionAnswer::Live(_) => IntrospectionOutcome::Live,
            IntrospectionAnswer::Refused(_) => IntrospectionOutcome::Refused,
        }
    }

    /// The live session, if live.
    pub fn live(&self) -> Option<&LiveSession> {
        match self {
            IntrospectionAnswer::Live(session) => Some(session),
            IntrospectionAnswer::Refused(_) => None,
        }
    }

    /// The reason, if refused.
    pub fn refusal(&self) -> Option<IntrospectionRefusal> {
        match self {
            IntrospectionAnswer::Live(_) => None,
            IntrospectionAnswer::Refused(reason) => Some(*reason),
        }
    }

    /// The answer as one line, newline included.
    pub fn to_line(&self) -> Vec<u8> {
        line(self, UNAVAILABLE_LINE)
    }
}

impl Serialize for IntrospectionAnswer {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let out = match self {
            IntrospectionAnswer::Refused(reason) => AnswerOut {
                schema: SCHEMA,
                outcome: IntrospectionOutcome::Refused,
                reason: Some(*reason),
                principal: None,
                machine: None,
                grant_subject: None,
                teams: None,
                expires_at: None,
                role: None,
                session_method: None,
                trial: None,
            },
            IntrospectionAnswer::Live(session) => AnswerOut {
                schema: SCHEMA,
                outcome: IntrospectionOutcome::Live,
                reason: None,
                principal: Some(&session.principal),
                machine: Some(&session.machine),
                grant_subject: Some(session.grant_subject()),
                teams: Some(&session.teams),
                expires_at: Some(session.expires_at.as_str()),
                role: Some(session.role),
                session_method: Some(session.session_method),
                trial: session.trial.as_deref(),
            },
        };
        out.serialize(serializer)
    }
}

/// The decoded wire form of an [`IntrospectionAnswer`]. Every member but
/// `schema` and `outcome` may be absent; the conversion checks which.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerWire {
    schema: Name,
    outcome: IntrospectionOutcome,
    #[serde(default)]
    reason: Option<IntrospectionRefusal>,
    #[serde(default)]
    principal: Option<PrincipalRef>,
    #[serde(default)]
    machine: Option<PrincipalRef>,
    #[serde(default)]
    grant_subject: Option<GrantSubject>,
    #[serde(default)]
    teams: Option<BoundedVec<GrantSubject, LIST_MAX>>,
    #[serde(default)]
    expires_at: Option<Name>,
    #[serde(default)]
    role: Option<MembershipRole>,
    #[serde(default)]
    session_method: Option<SessionMethod>,
    #[serde(default)]
    trial: Option<TrialGrant>,
}

/// The encoded wire form of an [`IntrospectionAnswer`]: the members in the
/// order the socket's first release wrote them, `role` and
/// `session_method` after, and an absent member left out.
#[derive(Serialize)]
struct AnswerOut<'a> {
    schema: &'static str,
    outcome: IntrospectionOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<IntrospectionRefusal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<&'a PrincipalRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine: Option<&'a PrincipalRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_subject: Option<GrantSubject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    teams: Option<&'a BoundedVec<GrantSubject, LIST_MAX>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<MembershipRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_method: Option<SessionMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trial: Option<&'a TrialGrant>,
}

impl TryFrom<AnswerWire> for IntrospectionAnswer {
    type Error = IntrospectionInvariant;

    fn try_from(wire: AnswerWire) -> Result<Self, IntrospectionInvariant> {
        if wire.schema.as_str() != SCHEMA {
            return Err(IntrospectionInvariant::Schema);
        }
        match wire.outcome {
            IntrospectionOutcome::Refused => {
                let identity_member = wire.principal.is_some()
                    || wire.machine.is_some()
                    || wire.grant_subject.is_some()
                    || wire.teams.is_some()
                    || wire.expires_at.is_some()
                    || wire.role.is_some()
                    || wire.session_method.is_some()
                    || wire.trial.is_some();
                match wire.reason {
                    Some(reason) if !identity_member => Ok(IntrospectionAnswer::Refused(reason)),
                    _ => Err(IntrospectionInvariant::RefusedShape),
                }
            }
            IntrospectionOutcome::Live => {
                let (
                    None,
                    Some(principal),
                    Some(machine),
                    Some(grant_subject),
                    Some(teams),
                    Some(expires_at),
                    Some(role),
                    Some(session_method),
                ) = (
                    wire.reason,
                    wire.principal,
                    wire.machine,
                    wire.grant_subject,
                    wire.teams,
                    wire.expires_at,
                    wire.role,
                    wire.session_method,
                )
                else {
                    return Err(IntrospectionInvariant::LiveShape);
                };
                let session = match (session_method, wire.trial) {
                    (SessionMethod::CampaignTrial, Some(trial)) => {
                        if role != MembershipRole::Member {
                            return Err(IntrospectionInvariant::TrialRole(role));
                        }
                        LiveSession::campaign_trial(
                            principal,
                            machine,
                            teams.into_inner(),
                            expires_at.as_str(),
                            trial,
                        )?
                    }
                    (SessionMethod::CampaignTrial, None) | (_, Some(_)) => {
                        return Err(IntrospectionInvariant::TrialShape);
                    }
                    (_, None) => LiveSession::new(
                        principal,
                        machine,
                        teams.into_inner(),
                        expires_at.as_str(),
                        role,
                        session_method,
                    )?,
                };
                if grant_subject != session.grant_subject() {
                    return Err(IntrospectionInvariant::GrantSubject);
                }
                Ok(IntrospectionAnswer::Live(session))
            }
        }
    }
}

/// A campaign trial's own rules: a machine principal, never a person, and a
/// ceiling of at least one micro-dollar that fits a signed 64-bit column.
fn trial_rules(principal: &PrincipalRef, trial: &TrialGrant) -> Result<(), IntrospectionInvariant> {
    if principal.kind != PrincipalKind::Machine {
        return Err(IntrospectionInvariant::TrialPrincipal);
    }
    if trial.ceiling_micros.0 == 0 || trial.ceiling_micros.0 > TRIAL_CEILING_MAX_MICROS {
        return Err(IntrospectionInvariant::TrialCeiling);
    }
    Ok(())
}

/// `value` as one JSON line, newline included. Encoding these types cannot
/// fail; if it ever did, `fallback` keeps the line whole.
fn line<T: Serialize>(value: &T, fallback: &str) -> Vec<u8> {
    let mut line = serde_json::to_vec(value).unwrap_or_else(|_| fallback.as_bytes().to_vec());
    line.push(b'\n');
    line
}

/// The answer written when an answer could not be encoded.
const UNAVAILABLE_LINE: &str =
    r#"{"schema":"hypervibe.session-introspection/1","outcome":"refused","reason":"unavailable"}"#;
