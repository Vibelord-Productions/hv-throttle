//! The presentation declaration (PRD section 5B.22 rule 2; Rocket!
//! interface spec, part A, section 1.12): one declaration per item kind,
//! every action id from the one list, and every fixture item inside its
//! kind's declaration.
#![cfg(feature = "conv-rocket-app")]

mod common;

use std::collections::BTreeSet;

use hv_contracts::conversation::rocket_app::*;

#[test]
fn the_declaration_round_trips() {
    let declaration = presentation();
    let json = serde_json::to_string(&declaration).expect("encode");
    let back: Presentation = serde_json::from_str(&json).expect("decode");
    assert_eq!(back, declaration);
    assert_eq!(declaration.protocol.as_str(), PROTOCOL_ID);
    assert_eq!(declaration.version, PROTOCOL_VERSION);
}

#[test]
fn every_kind_has_exactly_one_declaration_in_kind_order() {
    let declaration = presentation();
    let kinds: Vec<ItemKind> = declaration.kinds.iter().map(|kind| kind.kind).collect();
    assert_eq!(kinds, ItemKind::ALL.to_vec());
    assert_eq!(kinds.len(), 20);
    for kind in ItemKind::ALL {
        let found = declaration
            .kinds
            .iter()
            .filter(|declared| declared.kind == *kind)
            .count();
        assert_eq!(found, 1, "{kind}");
        assert!(declaration.declaration(*kind).is_some(), "{kind}");
    }
    let compacts: BTreeSet<&str> = declaration
        .kinds
        .iter()
        .map(|declared| declared.compact.as_str())
        .collect();
    assert_eq!(compacts.len(), 20, "every compact form id is distinct");
    for declared in &declaration.kinds {
        let prefix = format!("{}.", declared.kind.wire());
        assert!(
            declared.compact.as_str().starts_with(&prefix),
            "{} does not start with {prefix}",
            declared.compact
        );
        assert!(!declared.statuses.is_empty(), "{}", declared.kind);
        assert!(!declared.actions.is_empty(), "{}", declared.kind);
    }
}

#[test]
fn action_ids_are_one_sorted_list_of_names() {
    assert_eq!(ACTION_IDS.len(), 29);
    for action in ACTION_IDS {
        assert!(Name::new(action).is_ok(), "{action}");
    }
    assert!(
        ACTION_IDS.windows(2).all(|pair| pair[0] < pair[1]),
        "ACTION_IDS is not sorted and unique"
    );
}

#[test]
fn every_declared_action_is_a_known_action_id() {
    let mut used = BTreeSet::new();
    for declared in &presentation().kinds {
        for action in &declared.actions {
            assert!(
                ACTION_IDS.contains(&action.as_str()),
                "{}: {action} is not in ACTION_IDS",
                declared.kind
            );
            used.insert(action.as_str().to_owned());
        }
        let distinct: BTreeSet<&str> = declared.actions.iter().map(|a| a.as_str()).collect();
        assert_eq!(distinct.len(), declared.actions.len(), "{}", declared.kind);
    }
    // Every action id is offered by some kind, so none is dead.
    let all: BTreeSet<String> = ACTION_IDS.iter().map(|a| (*a).to_owned()).collect();
    let unused: Vec<&String> = all.difference(&used).collect();
    assert!(unused.is_empty(), "no kind offers {unused:?}");
}

#[test]
fn only_an_approval_carries_risk_flags() {
    for declared in &presentation().kinds {
        assert_eq!(
            declared.risk_flags,
            declared.kind == ItemKind::Approval,
            "{}",
            declared.kind
        );
    }
}

/// The content references an item's body holds, as their page parts.
fn page_parts(body: &ItemBody) -> Vec<PagePart> {
    let refs: Vec<&ContentRef> = match body {
        ItemBody::Tool(tool) => tool
            .structured
            .as_ref()
            .and_then(|table| table.rest.as_ref())
            .into_iter()
            .collect(),
        ItemBody::PtyBlock(block) => block.ansi.iter().collect(),
        ItemBody::Compaction(compaction) => vec![&compaction.summary],
        ItemBody::ContextEdit(edit) => edit.replacement.iter().collect(),
        ItemBody::BranchSummary(summary) => vec![&summary.summary],
        ItemBody::Artifact(artifact) => artifact.content.iter().collect(),
        ItemBody::Result(card) => card.result.diff.iter().collect(),
        _ => Vec::new(),
    };
    refs.into_iter().map(|content| content.part).collect()
}

#[test]
fn every_fixture_item_stays_inside_its_kind_declaration() {
    let declaration = presentation();
    let mut checked = 0;
    for item in common::items_every_kind() {
        let kind = item.body.kind();
        let declared = declaration.declaration(kind).expect("declared");
        assert!(
            declared.statuses.contains(&item.status),
            "{}: status {} is not declared for {kind}",
            item.id,
            item.status
        );
        for action in &item.actions {
            assert!(
                declared.actions.contains(action),
                "{}: action {action} is not declared for {kind}",
                item.id
            );
        }
        for part in page_parts(&item.body) {
            assert!(
                declared.pageable.contains(&part),
                "{}: page part {part} is not declared for {kind}",
                item.id
            );
        }
        checked += 1;
    }
    assert_eq!(checked, 28);
}

#[test]
fn the_exported_value_is_the_declaration() {
    let values = schema::values();
    let (name, value) = values.first().expect("one value");
    assert_eq!(name, "presentation.json");
    let back: Presentation = serde_json::from_value(value.clone()).expect("decode the value");
    assert_eq!(back, presentation());
}

/// The statuses an engine already writes to session journals are declared for their kind (integration's ruling of
/// 29 November 2026, on Rocket!'s trace at 335e20d9ee78): reasoning ended Failed by a failed stream, an error item's
/// settled outcome Refused, Completed or Cancelled, and an omission started Running, or closed Interrupted by
/// recovery's sweep when a crash fell between its start and its end. A reader renders every journalled
/// record, so the declaration holds them.
#[test]
fn the_statuses_an_engine_journals_are_declared() {
    let declaration = presentation();
    for (kind, statuses) in [
        (ItemKind::Reasoning, vec![ItemStatus::Failed]),
        (
            ItemKind::Error,
            vec![
                ItemStatus::Refused,
                ItemStatus::Completed,
                ItemStatus::Cancelled,
            ],
        ),
        (
            ItemKind::Omission,
            vec![ItemStatus::Running, ItemStatus::Interrupted],
        ),
    ] {
        let declared = declaration.declaration(kind).expect("declared");
        for status in statuses {
            assert!(
                declared.statuses.contains(&status),
                "OBSERVED {kind} declares {:?}; EXPECTED it to declare {status}, which an engine journals",
                declared.statuses
            );
        }
    }
}
