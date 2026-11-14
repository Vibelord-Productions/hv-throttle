//! `hv.session/1`: hv-agent's own reads on the session socket.
//!
//! A serving session's socket carries Lanes' bridge envelope with
//! `rocket.app/1` bodies for the engine. This family is the engine host's
//! own namespace on the same socket, NOT a `rocket.app/1` method: the
//! product boundary of `rocket.app/1` keeps every economics word off that
//! protocol (`crates/hv-contracts/tests/boundary.rs`), and a budget figure
//! is one. The coordinator's ruling of 14 November 2026 (the SettingsBook
//! DAG point, D1 = option B): every other command reaches the serving
//! session through its socket, and the card has to show the figure that is
//! actually sealed, so hv-agent resolves the chain once and serves the
//! answer; a second resolver inside `hyper` could drift from the sealed
//! value. The documents here are what the attach (hv-client) decodes for
//! the commission card's budget, receiver and verifier rows.
//!
//! One method, [`SessionReadMethod::CommissionDefaults`]
//! (`session/commission_defaults`): no parameters, and the answer is
//! [`CommissionDefaultsView`], exactly the members
//! `hv_engine::commission::task_spec` and `sealed_terms` seal for the
//! caller at that instant. The principal is the connection's peer
//! credential (`local:<uid>`, as the bridge seals it), never a member of
//! the request. `Grant::ReadOnly` suffices. A request is refused whole, as
//! a `rocket.app/1` error response, with reason `commission_terms_missing`
//! when the installation composes no commission defaults (`commission.recipe`
//! or `commission.deadline.minutes` unset), the same word `/hypercode`
//! prints; the budget alone may be absent (`null`): the card then reads
//! `not set`, and the seal seals that same absence. No figure ever comes
//! from code.
//!
//! Framing: the same JSON-RPC line shape as a `rocket.app/1` body, so the
//! bridge's body bound applies unchanged; the method word is the
//! discriminator the host routes on before any `rocket.app/1` decode.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::rocket_app::commission::CommissionRecipe;
use super::rocket_app::rpc::JsonRpcTag;
use crate::identity::PrincipalRef;
use crate::model::wire_enum;
use crate::ports::work::{CommissionBudget, CommissionDeadline};
use crate::schema::{
    WireSchema, enum_schema, object, required, required_nullable, required_schema,
};

/// The protocol id of this family.
pub const PROTOCOL_ID: &str = "hv.session/1";

/// The one read's method word.
pub const METHOD_COMMISSION_DEFAULTS: &str = "session/commission_defaults";

wire_enum! {
    /// The methods of `hv.session/1`.
    pub enum SessionReadMethod {
        /// The commission defaults the engine would seal for the caller.
        CommissionDefaults = "session/commission_defaults",
    }
}

/// The parameters of a read: none. An unknown member is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadParams {}

/// A read request: one JSON line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadRequest {
    /// Always `2.0`.
    pub jsonrpc: JsonRpcTag,
    /// The request id; its response carries the same id.
    pub id: u64,
    /// The method.
    pub method: SessionReadMethod,
    /// The parameters.
    pub params: SessionReadParams,
}

impl SessionReadRequest {
    /// The commission-defaults read with request id `id`.
    pub fn commission_defaults(id: u64) -> Self {
        Self {
            jsonrpc: JsonRpcTag,
            id,
            method: SessionReadMethod::CommissionDefaults,
            params: SessionReadParams {},
        }
    }

    /// Decode one line as a read request. A `rocket.app/1` body is not one
    /// (its method is not in [`SessionReadMethod`]), so a host asks this
    /// first and falls through to the engine otherwise.
    pub fn decode(line: &[u8], max_bytes: usize) -> Option<Self> {
        if line.len() > max_bytes {
            return None;
        }
        serde_json::from_slice(line).ok()
    }
}

/// What the engine would seal for the caller at this instant
/// (`hv_engine::commission::task_spec` and `sealed_terms`): one resolver,
/// the composed defaults from the settings chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommissionDefaultsView {
    /// The inference budget the seal records; `null` when no settings layer
    /// sets `commission.budget.inference_micro_usd` (the card reads `not
    /// set`, never a figure from code).
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub budget: Option<CommissionBudget>,
    /// The deadline, minutes; its instant is fixed at commit.
    pub deadline: CommissionDeadline,
    /// The recipe with its pin (digest and settings revision), as the card
    /// carries it.
    pub recipe: CommissionRecipe,
    /// The settings profile revision the defaults were read at; `null` when
    /// the recipe did not come from settings.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub settings_revision: Option<u64>,
    /// The receiver the seal records: the caller's principal (painted `you`
    /// when it matches the attach's own).
    pub receiver: PrincipalRef,
    /// The principal sealed as verifier until D4; never painted (the card's
    /// verifier row is the verification route the recipe's profile names).
    pub verifier_principal: PrincipalRef,
}

/// The result of a read, adjacently tagged by its method.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "body", deny_unknown_fields)]
pub enum SessionReadResult {
    /// [`SessionReadMethod::CommissionDefaults`].
    #[serde(rename = "session/commission_defaults")]
    CommissionDefaults(CommissionDefaultsView),
}

/// A read's response: one JSON line carrying the request's id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadResponse {
    /// Always `2.0`.
    pub jsonrpc: JsonRpcTag,
    /// The request's id.
    pub id: u64,
    /// The result.
    pub result: SessionReadResult,
}

impl SessionReadResponse {
    /// The response to request `id` with `result`.
    pub fn new(id: u64, result: SessionReadResult) -> Self {
        Self {
            jsonrpc: JsonRpcTag,
            id,
            result,
        }
    }
}

impl WireSchema for CommissionBudget {
    fn schema() -> Value {
        object(vec![required_schema(
            "inference_micro_usd",
            serde_json::json!({ "type": "integer", "minimum": 1 }),
        )])
    }
}

impl WireSchema for SessionReadMethod {
    fn schema() -> Value {
        enum_schema::<SessionReadMethod>()
    }
}

impl WireSchema for CommissionDefaultsView {
    fn schema() -> Value {
        object(vec![
            required_nullable::<CommissionBudget>("budget"),
            required::<CommissionDeadline>("deadline"),
            required::<CommissionRecipe>("recipe"),
            required_nullable::<u64>("settings_revision"),
            required::<PrincipalRef>("receiver"),
            required::<PrincipalRef>("verifier_principal"),
        ])
    }
}

impl WireSchema for SessionReadParams {
    fn schema() -> Value {
        object(Vec::new())
    }
}

impl WireSchema for SessionReadRequest {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required::<u64>("id"),
            required::<SessionReadMethod>("method"),
            required::<SessionReadParams>("params"),
        ])
    }
}

/// The schema of [`SessionReadResult`]: one alternative per method.
pub fn result_schema() -> Value {
    serde_json::json!({
        "oneOf": [object(vec![
            required_schema(
                "method",
                serde_json::json!({ "type": "string", "enum": [METHOD_COMMISSION_DEFAULTS] }),
            ),
            required::<CommissionDefaultsView>("body"),
        ])]
    })
}

impl WireSchema for SessionReadResponse {
    fn schema() -> Value {
        object(vec![
            required::<JsonRpcTag>("jsonrpc"),
            required::<u64>("id"),
            required_schema("result", result_schema()),
        ])
    }
}

/// The documents of `hv.session/1`, by name, for a gate that walks them.
/// They are deliberately NOT in `rocket_app::schema::documents()`: the
/// view names a budget, and the `rocket.app/1` boundary refuses that word.
pub fn documents() -> Vec<(String, Value)> {
    vec![
        (
            "session_read_request".to_owned(),
            SessionReadRequest::schema(),
        ),
        (
            "session_read_response".to_owned(),
            SessionReadResponse::schema(),
        ),
        (
            "commission_defaults_view".to_owned(),
            CommissionDefaultsView::schema(),
        ),
    ]
}
