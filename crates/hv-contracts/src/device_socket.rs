//! The device road on `hv-device.sock` (HVS-FR-06 pairing, HVS-FR-07 the relay-only socket; the coordinator's
//! device-socket member of 21 November 2026, with hypervibe-service's shapes).
//!
//! * The OFFER ([`PairingOffer`]) is asked on the command socket by the person's own uid (`hyper device pair`):
//!   that uid is the person, and nothing else may ask. It carries a one-time [`PairingCode`], its QR payload and
//!   an expiry. One offer stands per person; a new one replaces the old.
//! * The CLAIM ([`PairingClaim`]) arrives only on `hv-device.sock` through the relay: the code and the
//!   [`DpopThumbprint`] of the key it binds, with a [`DpopProof`] made with that same key in the request's
//!   `DPoP` header, so the claim proves the key it binds.
//! * The answer is the [`DeviceBinding`]: the device, the person it acts for, the key it is bound to and the
//!   binding's revision. A paired phone acts with its person's rights (HVS-FR-06 revision 30): there is no
//!   rights list and no scope member, and the device grant is retired from use.
//! * An OPEN of a connection, relay-only, is answered with a [`ConnectionOpened`]: a single-use
//!   [`OneTimeReference`] bound to the device and its key, with a short expiry the service's handler sets.
//! * Every refusal is one closed [`DeviceSocketRefusal`] word with its HTTP status. `not_from_relay` is decided
//!   by the socket's peer admission, never by a header. The command `hyper device pair` exits 1 on a refusal.
//!
//! A code, a reference and a proof are secrets: their `Debug` prints their length only, and no error text
//! carries them.

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::ident::Id;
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
    /// Not `hypervibe-pair:` and a pairing code, or not the offer's own code.
    #[error("device.qr: not `hypervibe-pair:` and the offer's own pairing code")]
    Qr,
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

/// The scheme a pairing QR payload starts with; the rest is the offer's code.
pub const PAIRING_QR_PREFIX: &str = "hypervibe-pair:";

secret_text!(
    /// The QR payload of an offer: [`PAIRING_QR_PREFIX`] and the offer's pairing code. It carries the code,
    /// so it is a secret like the code (rocket-review's F1 on DS-1): its `Debug` prints only its length.
    PairingQr,
    Qr,
    |t: &str| t.strip_prefix(PAIRING_QR_PREFIX).is_some_and(is_code)
);

impl PairingQr {
    /// The payload for `code`.
    pub fn for_code(code: &PairingCode) -> Self {
        Self(format!("{PAIRING_QR_PREFIX}{}", code.as_str()))
    }
}

secret_text!(
    /// A connection's one-time reference: 16 to 128 base64url characters, single use, bound to one device
    /// and its key.
    OneTimeReference,
    Reference,
    |t: &str| form(t, 16, 128, base64url)
);

/// A DPoP proof (RFC 9449) as the `DPoP` header carries it: a compact JWS, three non-empty base64url segments
/// joined by `.`, at most 8192 bytes. Read from a header, never from a document member.
#[derive(Clone, PartialEq, Eq)]
pub struct DpopProof(String);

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

/// The offer the service mints for the person who asked (`hyper device pair`). Its QR payload is its own
/// code and nothing else: an offer whose `qr` names another code is refused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PairingOfferWire")]
pub struct PairingOffer {
    /// The one-time code.
    pub code: PairingCode,
    /// The QR payload that carries the code for a camera, [`PairingQr::for_code`] of [`Self::code`].
    pub qr: PairingQr,
    /// When the offer dies, in Unix milliseconds.
    pub expires_at_ms: u64,
}

impl PairingOffer {
    /// The offer of `code`, with its QR payload made from it.
    pub fn new(code: PairingCode, expires_at_ms: u64) -> Self {
        let qr = PairingQr::for_code(&code);
        Self {
            code,
            qr,
            expires_at_ms,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingOfferWire {
    code: PairingCode,
    qr: PairingQr,
    expires_at_ms: u64,
}

impl TryFrom<PairingOfferWire> for PairingOffer {
    type Error = DeviceSocketFormError;
    fn try_from(wire: PairingOfferWire) -> Result<Self, Self::Error> {
        if wire.qr != PairingQr::for_code(&wire.code) {
            return Err(DeviceSocketFormError::Qr);
        }
        Ok(Self {
            code: wire.code,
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

// Cases commit (DS-1 amend 2 and device admission): uninhabited stubs, so the
// cases compile and every new document is refused; the next commit gives
// their forms.
/// Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PairingClaimed {}
/// Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimStatus {}
/// Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimStatusRequest {}
/// Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfirmPairing {}
/// Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionRequest {}
/// Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmissionAnswer {}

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
    }
}

impl DeviceSocketRefusal {
    /// The HTTP status the socket answers it with.
    pub fn http_status(self) -> u16 {
        match self {
            Self::CodeAttemptsExhausted => 410,
            Self::DevicePaused
            | Self::DeviceRevoked
            | Self::NotFromRelay
            | Self::ReferenceOtherSession => 403,
            Self::RateLimited => 429,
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
