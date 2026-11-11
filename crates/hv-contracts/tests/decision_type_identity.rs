//! AR-3: the engine request and the feature-free index share decision types.
#![cfg(feature = "conv-rocket-app")]

use std::any::TypeId;

use hv_contracts::conversation::{index, rocket_app::request};

#[test]
fn decision_kind_has_one_type_identity() {
    assert_eq!(
        TypeId::of::<request::DecisionKind>(),
        TypeId::of::<index::DecisionKind>(),
        "AR-3: DecisionKind must have one definition"
    );
}

#[test]
fn option_role_has_one_type_identity() {
    assert_eq!(
        TypeId::of::<request::OptionRole>(),
        TypeId::of::<index::OptionRole>(),
        "AR-3: OptionRole must have one definition"
    );
}
