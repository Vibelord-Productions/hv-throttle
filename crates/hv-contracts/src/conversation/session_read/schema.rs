//! The `hv.session/1` schema export: JSON Schema for the read documents, kept
//! OUT of `rocket_app::schema::documents()` on purpose (the view names a
//! budget, a word the `rocket.app/1` boundary refuses; the boundary test
//! walks these to show its detector would catch them).

use serde_json::Value;

use super::{
    CommissionDefaultsView, METHOD_COMMISSION_DEFAULTS, SessionReadMethod, SessionReadParams,
    SessionReadRequest, SessionReadResponse,
};
use crate::conversation::rocket_app::commission::CommissionRecipe;
use crate::conversation::rocket_app::rpc::JsonRpcTag;
use crate::identity::PrincipalRef;
use crate::ports::work::{CommissionBudget, CommissionDeadline};
use crate::schema::{
    WireSchema, enum_schema, object, required, required_nullable, required_schema,
};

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
