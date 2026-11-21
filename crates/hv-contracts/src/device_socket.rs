//! The device road on `hv-device.sock` (HVS-FR-06 pairing, HVS-FR-07 the relay-only socket): the documents
//! a phone and the service exchange to pair once and to open a connection, and the closed words they refuse
//! with. Stub: the forms are cut in the next commit.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::ident::{Id, ShortText};
use crate::identity::PrincipalRef;
use crate::model::wire_enum;

/// A one-time pairing code. Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingCode(String);

impl PairingCode {
    /// Read a code. Stub: refuses every code.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        let _ = text;
        Err(DeviceSocketFormError::Code)
    }
}

/// A DPoP key's JWK SHA-256 thumbprint. Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopThumbprint(String);

impl DpopThumbprint {
    /// Read a thumbprint. Stub: refuses every thumbprint.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        let _ = text;
        Err(DeviceSocketFormError::Thumbprint)
    }
}

/// A connection's one-time reference. Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeReference(String);

impl OneTimeReference {
    /// Read a reference. Stub: refuses every reference.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        let _ = text;
        Err(DeviceSocketFormError::Reference)
    }
}

/// A DPoP proof. Stub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpopProof(String);

impl DpopProof {
    /// Read a proof. Stub: refuses every proof.
    pub fn new(text: &str) -> Result<Self, DeviceSocketFormError> {
        let _ = text;
        Err(DeviceSocketFormError::Proof)
    }
}

/// Why a form was refused at decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeviceSocketFormError {
    /// Not a pairing code.
    #[error("device.code: not a pairing code")]
    Code,
    /// Not a thumbprint.
    #[error("device.thumbprint: not a JWK SHA-256 thumbprint")]
    Thumbprint,
    /// Not a one-time reference.
    #[error("device.reference: not a one-time connection reference")]
    Reference,
    /// Not a DPoP proof.
    #[error("device.proof: not a compact DPoP proof")]
    Proof,
}

/// The offer. Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingOffer {
    /// The code.
    pub code: PairingCode,
    /// The QR payload.
    pub qr: ShortText,
    /// When the offer dies, in Unix milliseconds.
    pub expires_at_ms: u64,
}

/// The claim. Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingClaim {
    /// The code.
    pub code: PairingCode,
    /// The key it binds.
    pub thumbprint: DpopThumbprint,
}

/// The binding. Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBinding {
    /// The paired device.
    pub device: Id,
    /// The person it acts for.
    pub acts_for: PrincipalRef,
    /// The key it is bound to.
    pub thumbprint: DpopThumbprint,
    /// The binding's revision.
    pub revision: NonZeroU64,
}

/// The opened connection. Stub.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionOpened {
    /// The one-time reference.
    pub reference: OneTimeReference,
    /// The device.
    pub device: Id,
    /// When the reference dies, in Unix milliseconds.
    pub expires_at_ms: u64,
}

wire_enum! {
    /// Why the device road refused. Stub: three words missing.
    pub enum DeviceSocketRefusal {
        /// Stub.
        CodeUnknown = "code_unknown",
        /// Stub.
        CodeExpired = "code_expired",
        /// Stub.
        CodeUsed = "code_used",
        /// Stub.
        DpopMissing = "dpop_missing",
        /// Stub.
        DpopInvalid = "dpop_invalid",
        /// Stub.
        DpopReplayed = "dpop_replayed",
        /// Stub.
        TokenInvalid = "token_invalid",
        /// Stub.
        TokenExpired = "token_expired",
        /// Stub.
        DevicePaused = "device_paused",
        /// Stub.
        DeviceRevoked = "device_revoked",
        /// Stub.
        NotFromRelay = "not_from_relay",
    }
}

impl DeviceSocketRefusal {
    /// The HTTP status the socket answers it with. Stub.
    pub fn http_status(self) -> u16 {
        500
    }
}
