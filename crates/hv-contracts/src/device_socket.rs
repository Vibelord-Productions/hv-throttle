//! The device road on `hv-device.sock` (HVS-FR-06 pairing, HVS-FR-07 the relay-only socket; the coordinator's
//! device-socket member of 21 November 2026, with hypervibe-service's shapes).
//!
//! * The OFFER ([`PairingOffer`]) is asked on the command socket by the person's own uid (`hyper device pair`):
//!   that uid is the person, and nothing else may ask. It carries a one-time [`PairingCode`], its QR payload and
//!   an expiry. One offer stands per person; a new one replaces the old.
//! * The CLAIM ([`PairingClaim`]) arrives only on `hv-device.sock` through the relay: the code and the
//!   [`DpopThumbprint`] of the key it binds, with a [`DpopProof`] made with that same key in the request's
//!   `DPoP` header, so the claim proves the key it binds.
//! * The claim is answered PENDING ([`PairingClaimed`]): the person confirms on this computer that both
//!   screens show the same [`PairingCheck`] ([`ConfirmPairing`], command socket only), and only then does the
//!   [`DeviceBinding`] stand: the device, the person it acts for, the key it is bound to, the
//!   [`RelayAuthority`] the phone pinned and the binding's revision. The phone learns the outcome by
//!   [`ClaimStatusRequest`]. A paired phone acts with its person's rights (HVS-FR-06 revision 30): there is no
//!   rights list and no scope member, and the device grant is retired from use.
//! * An OPEN of a connection, relay-only, is answered with a [`ConnectionOpened`]: a single-use
//!   [`OneTimeReference`] bound to the device and its key, with a short expiry the service's handler sets.
//! * Every refusal is one closed [`DeviceSocketRefusal`] word with its HTTP status. `not_from_relay` is decided
//!   by the socket's peer admission, never by a header. The command `hyper device pair` exits 1 on a refusal.
//!
//! A code, a reference and a proof are secrets: their `Debug` prints their length only, and no error text
//! carries them.
//!
//! The device road issues no bearer. Every claim, claim_status and open request is authenticated by a DPoP
//! proof of the claimed or bound key alone, verified (algorithm on the list, `htm`, `htu` = the pinned
//! authority's route, the `iat` window, `jti` once) BEFORE any lookup of a code, device or reference. The only
//! bearer is the opened connection's one-time reference, presented once at the hello, bound by the proof's
//! `ath`, and then spent (rocket-review's read of 21 November 2026). The team server's device-pairing exchange
//! is another road and does not reach this contract.
//!
//! DS-1 amend 3 (22 November 2026, row sd-self-revoke-route): a paired phone ends its OWN pairing,
//! `POST` [`UNPAIR_PATH`] with an empty [`UnpairRequest`], answered [`UnpairAnswer`]; the closed refusal list
//! gains `store_unavailable` (503, nothing claimed removed). The device road's names (the four route paths, the
//! body bound and the socket's place) are read from this module by the service and the relay alike.

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::ident::{Id, Label};
use crate::identity::PrincipalRef;
use crate::model::wire_enum;
use crate::ports::identity::NativeSessionId;

/// Whether `text` is `min..=max` bytes, each `ok`.
fn form(text: &str, min: usize, max: usize, ok: impl Fn(u8) -> bool) -> bool {
    (min..=max).contains(&text.len()) && text.bytes().all(ok)
}

fn base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Why a form was refused at decode. It names the form, never the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeviceSocketFormError {
    /// Not 8 to 32 bytes of upper-case letters, digits and `-`.
    #[error("device.code: not a pairing code")]
    Code,
    /// Not 43 base64url characters (a JWK SHA-256 thumbprint, RFC 7638).
    #[error("device.thumbprint: not a JWK SHA-256 thumbprint")]
    Thumbprint,
    /// Not 16 to 128 base64url characters.
    #[error("device.reference: not a one-time connection reference")]
    Reference,
    /// Not three non-empty base64url segments joined by `.`, at most 8192 bytes.
    #[error("device.proof: not a compact DPoP proof")]
    Proof,
    /// Not the offer's own authority, `/pair#` and the offer's own code.
    #[error("device.qr: not the offer's own authority, /pair# and its own pairing code")]
    Qr,
    /// Not an https origin in its one canonical form.
    #[error("device.authority: not a canonical https origin")]
    Authority,
    /// Not three groups of four base64url characters joined by a space.
    #[error("device.check: not a pairing check value")]
    Check,
    /// An unpair's answer says its stream runs past [`UNPAIR_CLOSES_WITHIN_MAX_MS`].
    #[error("device.unpair: closes_within_ms past its bound")]
    ClosesWithin,
}

macro_rules! secret_text {
    ($(#[$meta:meta])* $name:ident, $error:ident, $check:expr) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Read the form; anything else is refused.
            pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
                if $check(text) {
                    Ok(Self(text.to_owned()))
                } else {
                    Err(DeviceSocketFormError::$error)
                }
            }
            /// The value, for the one place that must send or compare it; never log it.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = DeviceSocketFormError;
            fn try_from(text: String) -> Result<Self, Self::Error> {
                Self::new(&text)
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> String {
                value.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(<{} bytes>)"), self.0.len())
            }
        }
    };
}

secret_text!(
    /// A one-time pairing code: 8 to 32 bytes of upper-case letters, digits and `-`, read by a person.
    PairingCode,
    Code,
    is_code
);

/// The pairing code's form: 8 to 32 bytes of upper-case letters, digits and `-`.
fn is_code(text: &str) -> bool {
    form(text, 8, 32, |b| {
        b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-'
    })
}

/// What joins an offer's authority and its code in the QR payload: the path the phone scans to and the
/// fragment that holds the code (the phone reads the origin and the fragment; hyper-swift, 21 Nov 2026).
pub const PAIRING_QR_PATH: &str = "/pair#";

/// The device road's socket, relative to `$HYPER_HOME` (as `REACTOR_FACTS_SOCKET` is): the service binds it and
/// the relay connects to it (LNS-FR-46 member R-e; integration's ruling of 22 November 2026: the names both sides
/// read live here once).
pub const DEVICE_SOCKET_PATH: &str = "run/hypervibe-service/hv-device.sock";
/// The claim route on [`DEVICE_SOCKET_PATH`]: `POST`, a [`PairingClaim`] body and the phone's `DPoP` proof.
pub const CLAIM_PATH: &str = "/api/device/v1/claim";
/// The claim-status route: `POST`, a [`ClaimStatusRequest`] body and the phone's `DPoP` proof.
pub const CLAIM_STATUS_PATH: &str = "/api/device/v1/claim-status";
/// The open route: `POST`, an [`OpenConnection`] body and the bound key's `DPoP` proof.
pub const OPEN_PATH: &str = "/api/device/v1/open";
/// The largest body a device route reads, and the largest the relay forwards.
pub const DEVICE_BODY_MAX_BYTES: usize = 64 * 1024;

secret_text!(
    /// The QR payload of an offer: the URL the phone scans, `<authority>/pair#<code>`. It carries the code,
    /// so it is a secret like the code (rocket-review's F1 on DS-1): its `Debug` prints only its length.
    PairingQr,
    Qr,
    |t: &str| t
        .split_once(PAIRING_QR_PATH)
        .is_some_and(|(authority, code)| is_authority(authority) && is_code(code))
);

impl PairingQr {
    /// The payload of an offer of `code` at `authority`.
    pub fn for_offer(authority: &RelayAuthority, code: &PairingCode) -> Self {
        Self(format!(
            "{}{PAIRING_QR_PATH}{}",
            authority.as_str(),
            code.as_str()
        ))
    }
}

/// The address the phone reaches this computer at, named by the person at pairing (the coordinator's
/// decision of 21 November 2026; rocket-review's F2, F3, F5): an https origin in ONE canonical form,
/// `https://<host>[:<port>]`. The host is ASCII only (an internationalized name in its punycode form):
/// lower-case letters, digits, `.` and `-`, or a bracketed IPv6 literal; the port is written only when it is
/// not 443; no user information, path, query or fragment; at most 255 bytes. The phone pins it and compares
/// it byte for byte; it is recorded with the binding, and a new address needs a new pairing. Not a secret.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RelayAuthority(String);

impl RelayAuthority {
    /// Read the canonical form; anything else is refused.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        if is_authority(text) {
            Ok(Self(text.to_owned()))
        } else {
            Err(DeviceSocketFormError::Authority)
        }
    }
    /// The origin.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RelayAuthority {
    type Error = DeviceSocketFormError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<RelayAuthority> for String {
    fn from(value: RelayAuthority) -> String {
        value.0
    }
}

/// Whether `text` is an https origin in its canonical form ([`RelayAuthority`]).
fn is_authority(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("https://") else {
        return false;
    };
    if text.len() > 255 {
        return false;
    }
    let (host_ok, port) = match rest.strip_prefix('[') {
        // A bracketed IPv6 literal: lower-case hex digits, `:` and `.`.
        Some(inner) => match inner.split_once(']') {
            Some((literal, after)) => {
                let literal_ok = !literal.is_empty()
                    && literal.bytes().all(|b| {
                        b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':' || b == b'.'
                    });
                match after {
                    "" => (literal_ok, None),
                    _ => match after.strip_prefix(':') {
                        Some(port) => (literal_ok, Some(port)),
                        None => (false, None),
                    },
                }
            }
            None => (false, None),
        },
        // A DNS name in lower-case ASCII (punycode for an internationalized name).
        None => {
            let (host, port) = match rest.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (rest, None),
            };
            let host_ok = !host.is_empty()
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                });
            (host_ok, port)
        }
    };
    let port_ok = match port {
        None => true,
        Some(port) => {
            !port.is_empty()
                && !port.starts_with('0')
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|n| n != 443)
        }
    };
    host_ok && port_ok
}

/// The value both screens show so the person can confirm a pairing on this computer (rocket-review's
/// F7): the first 12 characters of a key's JWK SHA-256 thumbprint, in three groups of four joined by a
/// space ("NzbL sXh8 uDCc"). Each side computes it from the key it holds or was given (this computer
/// from the CLAIMED key, the phone from its own), never from a value the other side sent. Not a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PairingCheck(String);

impl PairingCheck {
    /// The check value of `thumbprint`.
    pub fn of(thumbprint: &DpopThumbprint) -> Self {
        let head = &thumbprint.as_str()[..12];
        Self(format!("{} {} {}", &head[..4], &head[4..8], &head[8..12]))
    }
    /// Read the form; anything else is refused.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        let groups: Vec<&str> = text.split(' ').collect();
        if groups.len() == 3
            && groups
                .iter()
                .all(|g| g.len() == 4 && g.bytes().all(base64url))
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(DeviceSocketFormError::Check)
        }
    }
    /// The value as shown.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PairingCheck {
    type Error = DeviceSocketFormError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<PairingCheck> for String {
    fn from(value: PairingCheck) -> String {
        value.0
    }
}

secret_text!(
    /// A connection's one-time reference: 16 to 128 base64url characters, single use, bound to one device
    /// and its key.
    OneTimeReference,
    Reference,
    |t: &str| form(t, 16, 128, base64url)
);

/// A DPoP proof (RFC 9449): a compact JWS, three non-empty base64url segments joined by `.`, at most 8192
/// bytes. On the device socket it is read from the `DPoP` header; the one document member that carries it
/// is the device admission's `proof`, which the engine passes on from the hello unread.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DpopProof(String);

impl TryFrom<String> for DpopProof {
    type Error = DeviceSocketFormError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<DpopProof> for String {
    fn from(value: DpopProof) -> String {
        value.0
    }
}

impl DpopProof {
    /// Read the form; anything else is refused.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        let segments: Vec<&str> = text.split('.').collect();
        if text.len() <= 8192
            && segments.len() == 3
            && segments
                .iter()
                .all(|s| !s.is_empty() && s.bytes().all(base64url))
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(DeviceSocketFormError::Proof)
        }
    }
    /// The proof, for the one place that verifies it; never log it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DpopProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DpopProof(<{} bytes>)", self.0.len())
    }
}

/// A DPoP key's JWK SHA-256 thumbprint (RFC 7638): 43 base64url characters. Not a secret.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct DpopThumbprint(String);

impl DpopThumbprint {
    /// Read the form; anything else is refused.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        if form(text, 43, 43, base64url) {
            Ok(Self(text.to_owned()))
        } else {
            Err(DeviceSocketFormError::Thumbprint)
        }
    }
    /// The thumbprint.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for DpopThumbprint {
    type Error = DeviceSocketFormError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)
    }
}

impl From<DpopThumbprint> for String {
    fn from(value: DpopThumbprint) -> String {
        value.0
    }
}

/// The offer the service mints for the person who asked (`hyper device pair`), at the address the person
/// named. Its QR payload is its own authority and its own code and nothing else: an offer whose `qr` names
/// another authority or another code is refused. Without an address the service mints no offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PairingOfferWire")]
pub struct PairingOffer {
    /// The one-time code.
    pub code: PairingCode,
    /// The address the phone pins (F2).
    pub authority: RelayAuthority,
    /// The QR payload, [`PairingQr::for_offer`] of [`Self::authority`] and [`Self::code`].
    pub qr: PairingQr,
    /// When the offer dies, in Unix milliseconds.
    pub expires_at_ms: u64,
}

impl PairingOffer {
    /// The offer of `code` at `authority`, with its QR payload made from them.
    pub fn new(code: PairingCode, authority: RelayAuthority, expires_at_ms: u64) -> Self {
        let qr = PairingQr::for_offer(&authority, &code);
        Self {
            code,
            authority,
            qr,
            expires_at_ms,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingOfferWire {
    code: PairingCode,
    authority: RelayAuthority,
    qr: PairingQr,
    expires_at_ms: u64,
}

impl TryFrom<PairingOfferWire> for PairingOffer {
    type Error = DeviceSocketFormError;
    fn try_from(wire: PairingOfferWire) -> Result<Self, Self::Error> {
        if wire.qr != PairingQr::for_offer(&wire.authority, &wire.code) {
            return Err(DeviceSocketFormError::Qr);
        }
        Ok(Self {
            code: wire.code,
            authority: wire.authority,
            qr: wire.qr,
            expires_at_ms: wire.expires_at_ms,
        })
    }
}

/// The phone's claim of an offer, on `hv-device.sock` through the relay; its `DPoP` header proves the key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingClaim {
    /// The code the person read or scanned.
    pub code: PairingCode,
    /// The thumbprint of the key the claim binds.
    pub thumbprint: DpopThumbprint,
    /// The phone's own short name, as data; drawn as text, never read as an instruction.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub name: Option<Label>,
}

/// The answer to a claim: a PENDING pairing, not a binding (rocket-review's F7). No reference can be
/// minted for the device until the person confirms on this computer that both screens show the same
/// [`PairingCheck`]; a mismatch, or no answer by `confirm_by_ms`, discards it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairingClaimed {
    /// The device the claim would pair.
    pub device: Id,
    /// The check value of the CLAIMED key, which this computer shows.
    pub check: PairingCheck,
    /// The address recorded for the pairing; the phone compares it with the one it pinned.
    pub authority: RelayAuthority,
    /// When the pending pairing is discarded unconfirmed: the offer's own expiry.
    pub confirm_by_ms: u64,
}

/// The phone's question, with the claimed key's proof: what became of my claim?
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimStatusRequest {
    /// The device the claim named.
    pub device: Id,
}

/// What became of a claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClaimStatus {
    /// Not confirmed yet; ask again.
    Pending {
        /// When it is discarded unconfirmed.
        confirm_by_ms: u64,
    },
    /// Confirmed: the binding stands.
    Active {
        /// The binding.
        binding: DeviceBinding,
    },
    /// Refused: [`DeviceSocketRefusal::PairingRejected`], [`DeviceSocketRefusal::PairingUnconfirmed`], or a
    /// word of the socket's admission.
    Refused {
        /// Why.
        reason: DeviceSocketRefusal,
    },
}

/// The person's answer on THIS computer, over the service's command socket from the person's own uid,
/// never over the device socket: do both screens show the same value?
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmPairing {
    /// The pending device.
    pub device: Id,
    /// Whether the person says the values match.
    pub matches: bool,
}

/// What a paired phone acts by: no rights list and no scope (it acts with its person's rights).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceBinding {
    /// The paired device.
    pub device: Id,
    /// The person it acts for.
    pub acts_for: PrincipalRef,
    /// The key it is bound to.
    pub thumbprint: DpopThumbprint,
    /// The address recorded with it (F5); each proof's `htu` names it (F3), and a new address needs a new
    /// pairing.
    pub authority: RelayAuthority,
    /// The binding's revision, from 1.
    pub revision: NonZeroU64,
}

/// A paired device's request to open a connection to ONE session (the
/// coordinator's amendment of 21 November 2026). Its `DPoP` header proves the
/// device's key; the session is the only thing the reference will open.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenConnection {
    /// The one session the connection opens.
    pub session: NativeSessionId,
}

/// An opened connection's single-use reference, bound to the device, its key
/// and the ONE session it opens. A reference presented for any other session
/// is refused ([`DeviceSocketRefusal::ReferenceOtherSession`]); used once, it
/// is spent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionOpened {
    /// The one-time reference.
    pub reference: OneTimeReference,
    /// The device it is bound to.
    pub device: Id,
    /// The one session it opens, as the open request named it.
    pub session: NativeSessionId,
    /// When the reference dies, in Unix milliseconds (the handler's setting, not a contract constant).
    pub expires_at_ms: u64,
}

/// The device admission's schema word, `hypervibe.device-admission/1`, on every admission document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionSchema {
    /// Revision 1.
    #[serde(rename = "hypervibe.device-admission/1")]
    V1,
}

/// What the engine asks the service over `session.sock`, from its own uid only (service-device's shape,
/// the coordinator's placement): admit a hello's reference, or readmit a live stream by its admission.
/// The session is the one the engine serves, never one the phone names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdmissionRequest {
    /// Admit a hello: the reference, the session the engine serves, and the phone's proof carried in the
    /// hello (its `ath` binds the reference).
    Admit {
        /// The schema word.
        schema: AdmissionSchema,
        /// The one-time reference.
        reference: OneTimeReference,
        /// The session the engine serves.
        session: NativeSessionId,
        /// The phone's proof, passed on unread.
        proof: DpopProof,
    },
    /// Readmit a live stream: is its pairing still standing?
    Readmit {
        /// The schema word.
        schema: AdmissionSchema,
        /// The admission the stream was given.
        admission: Id,
    },
}

/// The service's answer to an admission request. `unavailable` is NOT a refusal word: the service could
/// not decide, and the engine refuses the hello or closes the stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdmissionAnswer {
    /// Admitted: no grants member; a paired phone acts with its person's rights (HVS-FR-06).
    Admitted {
        /// The schema word.
        schema: AdmissionSchema,
        /// The admission id; not a credential (only the socket's uid can present it).
        admission: Id,
        /// The device.
        device: Id,
        /// The person it acts for.
        acts_for: PrincipalRef,
        /// When the admission must be renewed by a readmit, in Unix milliseconds.
        expires_at_ms: u64,
        /// The link's level when it is more than read_only (the coordinator's converse ruling of 21 November
        /// 2026; integration's spelling). ABSENT-ONLY: present only as `converse`, absent meaning read_only, so an
        /// older engine that refuses unknown members keeps reading a read_only answer's bytes; a present
        /// `read_only`, `null` or another word is refused. Read it with [`AdmissionAnswer::link_level`]. Nothing of
        /// it is stored on the binding (MA-0013 §8.6): it travels in the answer only.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "converse_only"
        )]
        level: Option<DeviceLinkLevel>,
    },
    /// Refused by a closed word of the device road.
    Refused {
        /// The schema word.
        schema: AdmissionSchema,
        /// Why.
        reason: DeviceSocketRefusal,
    },
    /// The service could not decide.
    Unavailable {
        /// The schema word.
        schema: AdmissionSchema,
    },
}

wire_enum! {
    /// The level a paired device's relay link is admitted at, spelled as the bridge grant's values. It travels in
    /// the device admission's answer only ([`AdmissionAnswer::Admitted`]'s `level`).
    pub enum DeviceLinkLevel {
        /// Read requests and session output only.
        ReadOnly = "read_only",
        /// read_only's reads, and turn/start, turn/queue, turn/steer and input/request (the engine's gate).
        Converse = "converse",
    }
}

impl AdmissionAnswer {
    /// The level an admitted answer grants the link: `converse` when the answer says so, read_only when it is
    /// absent; `None` for a refusal or an unavailable answer.
    pub fn link_level(&self) -> Option<DeviceLinkLevel> {
        match self {
            Self::Admitted { level, .. } => Some(level.unwrap_or(DeviceLinkLevel::ReadOnly)),
            Self::Refused { .. } | Self::Unavailable { .. } => None,
        }
    }
}

/// The admitted answer's `level`: present only as `converse` (absent-only).
fn converse_only<'de, D>(deserializer: D) -> Result<Option<DeviceLinkLevel>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    match DeviceLinkLevel::deserialize(deserializer)? {
        DeviceLinkLevel::ReadOnly => Err(serde::de::Error::custom(
            "device.admission: read_only is spelled by absence",
        )),
        level => Ok(Some(level)),
    }
}

wire_enum! {
    /// Why the device road refused. Closed: a new word is a revision of this contract.
    pub enum DeviceSocketRefusal {
        /// No offer stands with this code.
        CodeUnknown = "code_unknown",
        /// The offer died.
        CodeExpired = "code_expired",
        /// The offer was already claimed.
        CodeUsed = "code_used",
        /// Too many wrong codes against one offer: the offer died.
        CodeAttemptsExhausted = "code_attempts_exhausted",
        /// The request carries no DPoP proof.
        DpopMissing = "dpop_missing",
        /// The proof does not verify, or is not of the bound key.
        DpopInvalid = "dpop_invalid",
        /// The proof was seen before.
        DpopReplayed = "dpop_replayed",
        /// The bearer token does not verify.
        TokenInvalid = "token_invalid",
        /// The bearer token's time is over.
        TokenExpired = "token_expired",
        /// No binding stands for this device.
        DeviceUnknown = "device_unknown",
        /// The device is paused.
        DevicePaused = "device_paused",
        /// The device is revoked.
        DeviceRevoked = "device_revoked",
        /// The peer is not the relay (the socket's peer admission).
        NotFromRelay = "not_from_relay",
        /// Too many requests: try later.
        RateLimited = "rate_limited",
        /// The reference was minted for another session than the one it is
        /// presented for. Nothing is opened, and the reference is not spent.
        ReferenceOtherSession = "reference_other_session",
        /// The person said the two screens do not show the same value: the pending pairing is discarded.
        PairingRejected = "pairing_rejected",
        /// Nobody confirmed the pending pairing in time: it is discarded.
        PairingUnconfirmed = "pairing_unconfirmed",
        /// No session of the binding's person by that id: one word for a session that does not exist and
        /// one whose person is not the binding's `acts_for`, so the answer never tells which (rocket-review's
        /// D1). The open handler answers it, and so does the engine at the hello.
        SessionUnknown = "session_unknown",
        /// The store refused, so nothing was recorded (DS-1 amend 3: an unpair that could not be recorded claims
        /// nothing removed). The board's existing word for it (hv-service's refusal.rs).
        StoreUnavailable = "store_unavailable",
        /// The complete paired-read answer exceeds the relay document byte limit.
        AnswerTooLarge = "answer_too_large",
    }
}

impl DeviceSocketRefusal {
    /// The HTTP status the socket answers it with.
    pub fn http_status(self) -> u16 {
        match self {
            Self::CodeAttemptsExhausted | Self::PairingUnconfirmed => 410,
            Self::DevicePaused
            | Self::DeviceRevoked
            | Self::NotFromRelay
            | Self::ReferenceOtherSession
            | Self::PairingRejected => 403,
            Self::RateLimited => 429,
            Self::SessionUnknown => 404,
            Self::StoreUnavailable => 503,
            Self::AnswerTooLarge => 500,
            Self::CodeUnknown
            | Self::CodeExpired
            | Self::CodeUsed
            | Self::DpopMissing
            | Self::DpopInvalid
            | Self::DpopReplayed
            | Self::TokenInvalid
            | Self::TokenExpired
            | Self::DeviceUnknown => 401,
        }
    }
}

/// DS-1 amend 3 (22 November 2026, row sd-self-revoke-route): a paired phone ends its OWN pairing. `POST` this path
/// on `hv-device.sock`, through the relay, with an EMPTY [`UnpairRequest`] and a DPoP proof by the phone's bound key
/// (verified before any lookup, as for open): the key alone finds the binding, so no request names a device. The
/// answer is [`UnpairAnswer`]; a second unpair, or a retry after a lost answer, reads `device_unknown`, which the
/// phone draws as already removed. An older service answers `route_unknown`.
pub const UNPAIR_PATH: &str = "/api/device/v1/unpair";

/// AV-G9 (hypervibe-service's handler half; the coordinator's ruling of 22 November 2026, the route shape taken
/// on 23 November 2026): the paired phone's sessions read, `command.session.history` in its relay form. `POST`
/// this path on `hv-device.sock`, through the relay, with a DPoP proof by the phone's bound key; the relay forwards
/// it only while a pairing is live. The answer is [`SESSIONS_RELAY_MEDIA_TYPE`] or a refusal.
pub const SESSIONS_PATH: &str = "/api/device/v1/sessions";

/// AV-G9: the paired phone's settings read, `command.config.show` in its relay form (no argument; the paired
/// person's profile chain). As [`SESSIONS_PATH`]; the answer is [`SETTINGS_RELAY_MEDIA_TYPE`] or a refusal.
pub const SETTINGS_PATH: &str = "/api/device/v1/settings";

/// The sessions read's answer on a road that leaves this computer: `hypervibe.sessions-relay/1`, the sessions page
/// without `workspace_root` (registry 0.17.16, `command.session.history`'s row). Spelled as the registry row does.
pub use crate::relay_documents::SESSIONS_RELAY_MEDIA_TYPE;

/// The settings read's answer on a road that leaves this computer: `hypervibe.settings-relay/1`, which never carries
/// a setting whose guard is credential or account (registry 0.17.20, `command.config.show`'s row).
pub use crate::relay_documents::SETTINGS_RELAY_MEDIA_TYPE;

/// The service's refusal document on `hv-device.sock`, the one other answer the relay carries on a read route
/// (with a 4xx or 5xx status), so the phone says the service's reason.
pub const DEVICE_REFUSAL_MEDIA_TYPE: &str = "application/vnd.throttle.refusal.v1+json";

/// The most an unpair's answer says the phone's live stream may run on, in milliseconds.
pub const UNPAIR_CLOSES_WITHIN_MAX_MS: u32 = 60_000;

/// An unpair's request: an empty JSON object, no member at all, so no device can be named. Only an object is read:
/// `[]` and `null` are refused too (integration's nit).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UnpairRequest {}

impl<'de> Deserialize<'de> for UnpairRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Empty;
        impl<'de> serde::de::Visitor<'de> for Empty {
            type Value = UnpairRequest;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an empty object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<UnpairRequest, A::Error> {
                match map.next_key::<String>()? {
                    Some(member) => Err(serde::de::Error::unknown_field(&member, &[])),
                    None => Ok(UnpairRequest {}),
                }
            }
        }
        deserializer.deserialize_map(Empty)
    }
}

wire_enum! {
    /// What an unpair did.
    pub enum UnpairOutcome {
        /// The binding of the proof's key is removed.
        Removed = "removed",
    }
}

/// An unpair's answer: removed, and within how long the phone's live stream closes. Read through its wire form, so a
/// `closes_within_ms` past [`UNPAIR_CLOSES_WITHIN_MAX_MS`] is refused at decode; the service never writes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "UnpairAnswerWire", into = "UnpairAnswerWire")]
pub struct UnpairAnswer {
    outcome: UnpairOutcome,
    closes_within_ms: u32,
}

impl UnpairAnswer {
    /// The answer of a removal whose live stream closes within `closes_within_ms`: the only road to a value, so
    /// no answer past [`UNPAIR_CLOSES_WITHIN_MAX_MS`] can be written (integration's point).
    pub fn removed(closes_within_ms: u32) -> Result<Self, DeviceSocketFormError> {
        UnpairAnswerWire {
            outcome: UnpairOutcome::Removed,
            closes_within_ms,
        }
        .try_into()
    }

    /// What the unpair did: always `removed`.
    pub fn outcome(&self) -> UnpairOutcome {
        self.outcome
    }

    /// Within how long the phone's live stream closes, in milliseconds.
    pub fn closes_within_ms(&self) -> u32 {
        self.closes_within_ms
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnpairAnswerWire {
    outcome: UnpairOutcome,
    closes_within_ms: u32,
}

impl TryFrom<UnpairAnswerWire> for UnpairAnswer {
    type Error = DeviceSocketFormError;
    fn try_from(wire: UnpairAnswerWire) -> Result<Self, Self::Error> {
        if wire.closes_within_ms > UNPAIR_CLOSES_WITHIN_MAX_MS {
            return Err(DeviceSocketFormError::ClosesWithin);
        }
        Ok(Self {
            outcome: wire.outcome,
            closes_within_ms: wire.closes_within_ms,
        })
    }
}

impl From<UnpairAnswer> for UnpairAnswerWire {
    fn from(answer: UnpairAnswer) -> Self {
        Self {
            outcome: answer.outcome,
            closes_within_ms: answer.closes_within_ms,
        }
    }
}
