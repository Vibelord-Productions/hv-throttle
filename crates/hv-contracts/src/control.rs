//! Feature-free control command wire types, shared by service and host.
//!
//! These describe the local configuration reader and operation inspection.
//! The operation inspection handler is not implemented here.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ident::{self, BoundedVec, Id, Name, OperationId};
use crate::model::wire_enum;
use crate::relay_documents::Applies;
use crate::settings::{Scope, SettingKey};

pub mod schema;

/// Maximum settings in one configuration answer.
pub const CONFIG_SHOW_SETTINGS_MAX: usize = 4096;

/// Maximum layers one setting names as not used: one per scope.
pub const NOT_USED_MAX: usize = Scope::ALL.len();

/// Arguments accepted by the local `command.config.show` handler.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigShowArguments {
    /// Workspace whose profile chain is resolved. The existing handler accepts
    /// both absence and null; preserve that compatibility exception.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<Id>,
}

/// One resolved setting in a configuration answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigShowSetting {
    /// Registered key.
    pub key: SettingKey,
    /// Value validated by the setting descriptor; null is a possible value.
    #[serde(deserialize_with = "Value::deserialize")]
    pub value: Value,
    /// Layer that supplied the value, or null for the descriptor default.
    #[serde(deserialize_with = "ident::nullable")]
    pub scope: Option<Scope>,
    /// Revision reported by the settings reader.
    pub revision: u64,
    /// To what and when the setting applies (S3a; the same type as the
    /// relay document's, so the two answers cannot drift). Absent in an
    /// answer from a service before S3a; a present `null` is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub applies: Option<Applies>,
    /// The caller's layers whose value of this key was not taken (the
    /// settings guard, C2), widest first. Absent when there is none; a
    /// present `null` is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "ident::present"
    )]
    pub not_used: Option<BoundedVec<NotUsedLayer, NOT_USED_MAX>>,
}

wire_enum! {
    /// Why a layer's value of a guarded key was not taken (the settings
    /// guard, C2). The words a person reads come from the copy gate's table.
    pub enum NotUsedReason {
        /// A stored layer's list of credential names lets through a name
        /// the layers above it did not.
        CredentialBeyondInherited = "credential_beyond_inherited",
        /// A guarded key is never taken from a file a repository, plugin or
        /// lane carries.
        GuardedKeyFromFile = "guarded_key_from_file",
        /// The value would widen what the layers above it decided.
        WidensInheritedBound = "widens_inherited_bound",
        /// An allow rule is never taken from a file-carried layer.
        AllowRuleFromFile = "allow_rule_from_file",
        /// The layer's rules leave out a deny or ask the layers above it
        /// set; those are kept.
        DropsInheritedRule = "drops_inherited_rule",
    }
}

/// One layer whose value of a setting was not taken, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotUsedLayer {
    /// The layer's scope (never its subject).
    pub scope: Scope,
    /// Why it was not taken.
    pub reason: NotUsedReason,
}

wire_enum! {
    /// Whether the stored settings layers were read for a configuration
    /// answer.
    pub enum StoredLayers {
        /// No stored layer was looked at: every value is its registered
        /// default.
        NotRead = "not_read",
        /// The stored layers of the profile chain were read.
        Read = "read",
    }
}

/// The local `command.config.show` result, without the dispatch envelope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigShowAnswer {
    /// Revision of the resolved profile chain.
    pub revision: u64,
    /// Requested workspace, always present and null when none was requested.
    #[serde(deserialize_with = "ident::nullable")]
    pub workspace: Option<Id>,
    /// Whether the stored settings layers were read for this answer. Under
    /// `not_read` a setting's `scope: null` says that the registered default
    /// is answered and no stored layer was looked at; under `read` it says
    /// that no layer sets the value.
    pub stored_layers: StoredLayers,
    /// Every registered setting, in key order.
    pub settings: BoundedVec<ConfigShowSetting, CONFIG_SHOW_SETTINGS_MAX>,
}

/// Arguments for `command.operation.show`; no handler is added here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationShowArguments {
    /// Logical operation identity, preserved across retries.
    pub operation_id: OperationId,
}

wire_enum! {
    /// What the responsible authority knows about the operation.
    pub enum OperationOutcome {
        /// The operation was applied.
        Applied = "applied",
        /// The operation was refused with a code.
        Refused = "refused",
        /// The operation was not applied.
        NotApplied = "not_applied",
        /// The authority cannot determine the outcome.
        Unknown = "unknown",
    }
}

wire_enum! {
    /// Authority responsible for the operation record.
    pub enum OperationAuthority {
        /// The service holds the record.
        Service = "service",
        /// The host holds the record.
        Host = "host",
    }
}

/// Operation inspection result. Decoding checks outcome-dependent fields.
///
/// Refusal codes belong to the action's authority, so `code` is a bounded
/// name rather than the inference worker's separate refusal taxonomy.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct OperationStatus {
    /// Operation being inspected.
    pub operation_id: OperationId,
    /// Known outcome.
    pub outcome: OperationOutcome,
    /// Refusal code, present exactly when the outcome is refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<Name>,
    /// Authority responsible for this record.
    pub authority: OperationAuthority,
    /// Retained answer, present only for an applied operation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replayed_answer: Option<Value>,
    /// End of the receipt window. Absence means retained until released.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_window_ends_unix_ms: Option<u64>,
}

impl<'de> Deserialize<'de> for OperationStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            operation_id: OperationId,
            outcome: OperationOutcome,
            #[serde(default, deserialize_with = "ident::present")]
            code: Option<Name>,
            authority: OperationAuthority,
            #[serde(default, deserialize_with = "ident::present")]
            replayed_answer: Option<Value>,
            #[serde(default, deserialize_with = "ident::present")]
            receipt_window_ends_unix_ms: Option<u64>,
        }
        let wire = Wire::deserialize(deserializer)?;
        if (wire.outcome == OperationOutcome::Refused) != wire.code.is_some() {
            return Err(serde::de::Error::custom(
                "code is present exactly when outcome is refused",
            ));
        }
        if let Some(answer) = &wire.replayed_answer
            && (wire.outcome != OperationOutcome::Applied || answer.is_null())
        {
            return Err(serde::de::Error::custom(
                "replayed_answer requires applied and a non-null value",
            ));
        }
        Ok(Self {
            operation_id: wire.operation_id,
            outcome: wire.outcome,
            code: wire.code,
            authority: wire.authority,
            replayed_answer: wire.replayed_answer,
            receipt_window_ends_unix_ms: wire.receipt_window_ends_unix_ms,
        })
    }
}
