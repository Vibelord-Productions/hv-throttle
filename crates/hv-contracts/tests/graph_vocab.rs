//! The closed GraphLake vocabulary (`hv-contracts::graph::vocab`, L23,
//! HV-47): every fact kind has exactly one complete row in `FACT_KINDS`,
//! every spelling is closed and lower-case dotted, unknown kinds are
//! refused, and every edge rule's endpoints are valid node kinds.

mod graph_fixtures;

use std::collections::BTreeSet;

use graph_fixtures::family_of;
use hv_contracts::graph::spelling::is_canonical_spelling;
use hv_contracts::graph::vocab::*;
use hv_contracts::model::WireEnum;

fn wires<E: WireEnum>() -> Vec<&'static str> {
    E::ALL.iter().map(|variant| variant.wire()).collect()
}

fn assert_unique<E: WireEnum>(what: &str) {
    let all = wires::<E>();
    let unique: BTreeSet<_> = all.iter().collect();
    assert_eq!(unique.len(), all.len(), "{what} spellings are unique");
}

/// The EdgeKind wire form captured from the commit before the train carrying
/// #829. Keep this list independent from the current enum declaration.
const PRIOR_EDGE_WIRE_FORM: &[&str] = &[
    "commissioned_by",
    "commissioned_as",
    "revises",
    "attempts",
    "part_of",
    "invokes",
    "executed_by",
    "made_call",
    "produced_by",
    "verifies",
    "decides",
    "decided_by",
    "disposition_for",
    "granted_by",
    "granted_to",
    "member",
    "of_team",
    "owned_by",
    "bound_to",
    "revoked_by",
    "for_operation",
    "attributed_to",
    "called_in",
    "charged_to",
    "attempt_of",
    "usage_of",
    "observed_on",
    "reserves_for",
    "in_session",
    "referenced_in",
    "reasoning_from",
    "sealed_in",
    "injects",
    "injected_into",
    "governed_by",
    "reported_for",
    "raised_by",
    "in_workspace",
    "hosted_by",
    "runs_session",
    "runs_job",
    "admitted_for",
    "ran_on",
    "built_by",
    "evaluates",
    "ran_as",
    "from_run",
    "realized_on",
    "seals",
    "runs_rebuild",
    "maintenance_as",
    "hold_for_request",
    "hold_for_attempt",
];

#[test]
fn edge_wire_shape_keeps_the_prior_form_from_before_829() {
    // Additive, not equal (integration's AR-3 review of #1050): later
    // revisions may add edge kinds (#1040 adds 11 under J13 graph-fact
    // revision 1), but every prior word must keep its exact spelling. A
    // dropped or respelled prior word is missing here, and that fails.
    let observed = wires::<EdgeKind>();
    let missing: Vec<&str> = PRIOR_EDGE_WIRE_FORM
        .iter()
        .copied()
        .filter(|word| !observed.contains(word))
        .collect();
    let added: Vec<&str> = observed
        .iter()
        .copied()
        .filter(|word| !PRIOR_EDGE_WIRE_FORM.contains(word))
        .collect();
    println!(
        "graph vocabulary edge wire shape: prior={} observed={} missing={missing:?} added={added:?}",
        PRIOR_EDGE_WIRE_FORM.len(),
        observed.len()
    );
    assert!(
        !PRIOR_EDGE_WIRE_FORM.is_empty(),
        "the prior form lists the edge words to keep"
    );
    assert!(
        missing.is_empty(),
        "every prior edge word keeps its exact spelling; missing or respelled: {missing:?}"
    );
}

#[test]
fn the_table_lists_every_kind_once_in_enum_order() {
    assert_eq!(FACT_KINDS.len(), FactKind::ALL.len());
    for (index, kind) in FactKind::ALL.iter().copied().enumerate() {
        assert_eq!(FACT_KINDS[index].kind, kind, "row {index} is {kind}");
        assert_eq!(kind.row().kind, kind);
    }
}

#[test]
fn every_spelling_is_closed_and_lower_case() {
    assert_unique::<FactKind>("fact kind");
    assert_unique::<RecordFamily>("record family");
    assert_unique::<NodeKind>("node kind");
    assert_unique::<EdgeKind>("edge kind");
    assert_unique::<RequiredId>("required id");
    assert_unique::<PayloadShape>("payload shape");
    let segment =
        |text: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    for kind in FactKind::ALL.iter().copied() {
        let wire = kind.wire();
        let segments: Vec<&str> = wire.split('.').collect();
        assert!(
            (2..=3).contains(&segments.len()) && segments.iter().copied().all(segment),
            "{wire} is <domain>.<record>.<transition> in lower case"
        );
        assert_eq!(FactKind::parse(wire), Ok(kind));
        let json = serde_json::to_string(&kind).expect("serialize");
        assert_eq!(json, format!("\"{wire}\""));
        assert_eq!(
            serde_json::from_str::<FactKind>(&json).expect("decode"),
            kind
        );
    }
    for family in RecordFamily::ALL.iter().copied() {
        assert!(family.wire().split('.').all(segment), "{family}");
    }
}

#[test]
fn unknown_kinds_are_refused() {
    for text in [
        "work.commission.created",
        "Work.Commission.Admitted",
        "work.commission",
        "work.commission.admitted ",
        "",
        "graph.anything",
        "rocket.context.snapshot_sealed",
    ] {
        assert_eq!(
            FactKind::parse(text),
            Err(VocabError::UnknownKind(text.to_owned())),
            "{text:?}"
        );
        let json = serde_json::to_string(text).expect("serialize");
        assert!(serde_json::from_str::<FactKind>(&json).is_err(), "{text:?}");
    }
    // The extension hook: a namespaced kind is refused until a namespace is
    // registered.
    assert_eq!(
        FactKind::parse("x.acme.widget.built"),
        Err(VocabError::ExtensionNotRegistered(
            "x.acme.widget.built".to_owned()
        ))
    );
    assert!(serde_json::from_str::<FactKind>("\"x.acme.widget.built\"").is_err());
    assert_eq!(EXTENSION_PREFIX, "x.");
    assert!(
        FactKind::ALL
            .iter()
            .all(|kind| !kind.wire().starts_with(EXTENSION_PREFIX))
    );
}

#[test]
fn every_row_is_complete() {
    for row in FACT_KINDS {
        let kind = row.kind;
        assert_eq!(row.node, row.family.node(), "{kind}: node is the family's");
        assert_eq!(row.authority(), row.family.authority(), "{kind}");
        let authority = match row.owner {
            OwnerLane::Service | OwnerLane::ThrottlePlatform => Authority::Service,
            OwnerLane::ThrottleRuntime => Authority::Throttle,
            OwnerLane::Rocket => Authority::Rocket,
            OwnerLane::Reactor => Authority::Reactor,
            OwnerLane::Lanes => Authority::Lanes,
            OwnerLane::GraphLake => Authority::Graph,
            OwnerLane::Ctx => Authority::Service,
        };
        let required: BTreeSet<_> = row.required.iter().collect();
        assert_eq!(required.len(), row.required.len(), "{kind}: no repeats");
        if row.family == RecordFamily::FeedGap {
            // The feed contract's gap: the GraphLake lane owns the kind, any
            // store but the projector's journal emits it, and it is coverage
            // only.
            assert_eq!(kind, FactKind::FeedGapRecorded);
            assert_eq!(row.owner, OwnerLane::GraphLake);
            assert_eq!(row.authority(), None, "{kind}: the emitting store's");
            for authority in Authority::ALL.iter().copied() {
                assert_eq!(
                    row.family.admits(authority),
                    authority != Authority::Graph,
                    "{kind} under {authority}"
                );
            }
            assert_eq!(row.node, None, "{kind}: coverage only");
            assert!(row.edges.is_empty(), "{kind}: coverage only");
            assert!(row.required.is_empty(), "{kind}");
            continue;
        }
        assert_eq!(
            row.authority(),
            Some(authority),
            "{kind}: the owner's store"
        );
        assert!(row.family.admits(authority), "{kind}");
        if row.node.is_none() {
            assert!(!row.edges.is_empty(), "{kind}: a relationship has edges");
            assert!(
                row.edges.iter().all(|rule| rule.from != Endpoint::Subject),
                "{kind}: a relationship record is no node"
            );
        }
        if row.effect == FactEffect::Retire {
            assert_eq!(
                row.sequence,
                SequenceRule::Revision,
                "{kind}: only a revisioned record retires"
            );
        }
    }
}

#[test]
fn every_edge_rule_has_valid_endpoints() {
    for row in FACT_KINDS {
        let kind = row.kind;
        for rule in row.edges {
            let (from, to) = rule.edge.endpoints();
            match rule.from {
                Endpoint::Subject => assert_eq!(row.node, Some(from), "{kind} {}", rule.edge),
                Endpoint::Id(id) => {
                    assert_eq!(id.node(), Some(from), "{kind} {}", rule.edge);
                    if rule.required {
                        assert!(row.required.contains(&id), "{kind}: {id} is required");
                    }
                }
                Endpoint::Ref => panic!("{kind} {}: only a target comes from a ref", rule.edge),
            }
            match rule.to {
                Endpoint::Subject => panic!("{kind} {}: the subject is a source", rule.edge),
                Endpoint::Id(id) => {
                    assert_eq!(id.node(), Some(to), "{kind} {}", rule.edge);
                    if rule.required {
                        assert!(row.required.contains(&id), "{kind}: {id} is required");
                    }
                }
                Endpoint::Ref => {
                    // A ref's target family must exist for the edge's target.
                    assert_eq!(family_of(to).node(), Some(to));
                }
            }
        }
        let edges: BTreeSet<_> = row.edges.iter().map(|rule| rule.edge).collect();
        assert_eq!(edges.len(), row.edges.len(), "{kind}: one rule per edge");
    }
}

#[test]
fn every_required_id_has_a_canonical_spelling() {
    let examples = [
        (
            RequiredId::OperationId,
            "01890a5d-ac96-774b-bcce-b302099a8057",
        ),
        (RequiredId::RunAttempt, "ra-0001#1"),
        (RequiredId::Attempt, "attempt-1"),
        (RequiredId::Principal, "person:u-1@org-1"),
        (RequiredId::Session, "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA"),
        (RequiredId::Commission, "commission-1"),
        (RequiredId::Turn, "turn-1"),
        (
            RequiredId::ContextSnapshot,
            "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        ),
        (RequiredId::Profile, "profile-1"),
        (RequiredId::Lane, "lane-1"),
        (RequiredId::Workspace, "workspace-1"),
        (RequiredId::Host, "host-1"),
        (RequiredId::Executor, "executor-1"),
        (RequiredId::Request, "request-1"),
        (RequiredId::Job, "job-0001"),
        (RequiredId::PlatformSession, "platform-session-1"),
        (RequiredId::ContextItemRevision, "ctxi:item-1@3"),
        (RequiredId::ContextSpan, "ctxs:item-1@3#byte:0-4"),
        (RequiredId::ContextView, "ctxv:view-1"),
        (RequiredId::RecallReceipt, "ctxr:receipt-1"),
        (RequiredId::AccessScope, "ctxa:scope-class-1"),
    ];
    let mut observed = 0;
    for (id, spelling) in examples {
        assert!(is_canonical_spelling(id, spelling), "{id}: {spelling}");
        observed += 1;
    }
    println!("required id spellings observed={observed}");
    assert_eq!(observed, RequiredId::ALL.len() - 1);
}

#[test]
fn every_ctx_fact_requires_the_access_scope_class() {
    let mut observed = 0;
    for row in FACT_KINDS
        .iter()
        .filter(|row| row.kind.wire().starts_with("ctx."))
    {
        assert!(
            row.required.contains(&RequiredId::AccessScope),
            "{}",
            row.kind
        );
        observed += 1;
    }
    println!("ctx access-scope rows observed={observed}");
    assert_eq!(observed, 5);
}

#[test]
fn every_node_edge_shape_and_home_is_used() {
    let nodes: BTreeSet<_> = RecordFamily::ALL
        .iter()
        .filter_map(|family| family.node())
        .collect();
    for node in NodeKind::ALL {
        assert!(nodes.contains(node), "node {node} has a family");
    }
    let edges: BTreeSet<_> = FACT_KINDS
        .iter()
        .flat_map(|row| row.edges.iter().map(|rule| rule.edge))
        .collect();
    for edge in EdgeKind::ALL {
        if *edge != EdgeKind::UsesSnapshot {
            assert!(edges.contains(edge), "edge {edge} is in a row");
        }
    }
    let shapes: BTreeSet<_> = FACT_KINDS.iter().map(|row| row.payload).collect();
    for shape in PayloadShape::ALL {
        assert!(shapes.contains(shape), "payload {shape} is in a row");
    }
    let typed: Vec<_> = RequiredId::ALL
        .iter()
        .copied()
        .filter(|id| !id.is_pending_home())
        .collect();
    assert_eq!(
        typed,
        [
            RequiredId::OperationId,
            RequiredId::RunAttempt,
            RequiredId::Attempt,
            RequiredId::Principal,
            RequiredId::Session,
            RequiredId::CatalogRevision,
            RequiredId::Turn,
            RequiredId::Job,
        ]
    );
    for id in RequiredId::ALL {
        if !matches!(*id, RequiredId::CatalogRevision | RequiredId::AccessScope) {
            assert!(id.node().is_some(), "{id} names a node");
        }
    }
}

#[test]
fn proposed_names_are_reactor_and_throttle_platform_ones() {
    for row in FACT_KINDS {
        let proposed = row.owner == OwnerLane::Reactor
            || row.owner == OwnerLane::Ctx
            || row.class == FactClass::ProjectionMaintenance
            || (row.owner == OwnerLane::ThrottlePlatform
                && row.kind != FactKind::MembershipRemoved);
        let expected = if proposed {
            KindStatus::Proposed
        } else {
            KindStatus::Agreed
        };
        assert_eq!(row.status, expected, "{}", row.kind);
    }
}

#[test]
fn each_owner_has_its_agreed_kinds() {
    let of = |owner: OwnerLane| -> Vec<&'static str> {
        FACT_KINDS
            .iter()
            .filter(|row| row.owner == owner)
            .map(|row| row.kind.wire())
            .collect()
    };
    assert_eq!(
        of(OwnerLane::Service),
        [
            "work.commission.admitted",
            "work.commission.revised",
            "work.run_attempt.started",
            "work.run_attempt.ended",
            "work.attempt.submitted",
            "work.attempt.taken",
            "work.attempt.settled",
            "work.inference.recorded",
            "work.job.admitted",
            "work.candidate.proposed",
            "work.verdict.recorded",
            "work.disposition.recorded",
            "principal.created",
            "principal.updated",
            "grant.issued",
            "grant.revoked",
            "membership.added",
            "work.graph_maintenance.admitted",
            "work.graph_maintenance.ended",
        ]
    );
    assert_eq!(
        of(OwnerLane::GraphLake),
        [
            "graph.projection.published",
            "graph.seal.recorded",
            "graph.rebuild.started",
            "graph.rebuild.completed",
            "feed.gap.recorded",
        ]
    );
    assert_eq!(
        of(OwnerLane::ThrottlePlatform),
        [
            "membership.removed",
            "device.connection.opened",
            "device.connection.closed",
            "device.session_binding.bound",
            "device.session_binding.unbound",
            "invitation.revoked",
        ]
    );
    assert_eq!(
        of(OwnerLane::ThrottleRuntime),
        [
            "inference.call.recorded",
            "inference.attempt.recorded",
            "inference.usage.recorded",
            "inference.cache.recorded",
            "inference.request.refused",
            "money.hold.placed",
            "money.hold.settled",
            "money.hold.released",
        ]
    );
    assert_eq!(
        of(OwnerLane::Rocket),
        [
            "rocket.turn.opened",
            "rocket.turn.closed",
            "rocket.reasoning.referenced",
            "rocket.context.injected",
            "rocket.profile.selected",
            "rocket.replay.reported",
        ]
    );
    assert_eq!(
        of(OwnerLane::Ctx),
        [
            "ctx.item.retained",
            "ctx.span.recorded",
            "ctx.snapshot.sealed",
            "ctx.view.compiled",
            "ctx.recall.answered",
        ]
    );
    assert_eq!(
        of(OwnerLane::Lanes).len(),
        14,
        "attention plus six lifecycles"
    );
    for record in [
        "attention",
        "workspace",
        "lane",
        "lane_in_workspace",
        "lane_hosted_by",
        "lane_runs_session",
        "lane_job",
    ] {
        for transition in ["opened", "closed"] {
            let wire = format!("lanes.{record}.{transition}");
            assert!(FactKind::parse(&wire).is_ok(), "{wire}");
        }
    }
    assert_eq!(
        of(OwnerLane::Reactor),
        [
            "build.job.admitted",
            "build.job.ended",
            "build.artifact.produced",
            "eval.run.recorded",
            "eval.verdict.recorded",
            "resource.generation.observed",
        ]
    );
    // Throttle has no pending kind: pending is read from the cost basis.
    assert!(
        FactKind::ALL
            .iter()
            .all(|kind| !kind.wire().contains("pending"))
    );
}

#[test]
fn every_kind_has_a_class_and_maintenance_never_triggers() {
    assert_eq!(
        FactClass::ALL
            .iter()
            .map(|class| class.wire())
            .collect::<Vec<_>>(),
        ["domain", "projection_maintenance"]
    );
    let maintenance: Vec<&str> = FACT_KINDS
        .iter()
        .filter(|row| row.class == FactClass::ProjectionMaintenance)
        .map(|row| row.kind.wire())
        .collect();
    assert_eq!(
        maintenance,
        [
            "graph.projection.published",
            "graph.seal.recorded",
            "graph.rebuild.started",
            "graph.rebuild.completed",
            "work.graph_maintenance.admitted",
            "work.graph_maintenance.ended",
        ]
    );
    for kind in FactKind::ALL.iter().copied() {
        assert_eq!(kind.class(), kind.row().class, "{kind}");
        assert_eq!(
            triggers_projection(kind),
            kind.class() == FactClass::Domain,
            "{kind}"
        );
        if kind.class() == FactClass::ProjectionMaintenance {
            assert!(!triggers_projection(kind), "{kind} never triggers");
        }
    }
    // Everything a projection or maintenance run emits is maintenance, so
    // the trigger chain is finite. The feed gap is the GraphLake lane's kind
    // but an owner store's fact, never the projector's: `feed.gap` does not
    // admit the projector's journal.
    assert!(!RecordFamily::FeedGap.admits(Authority::Graph));
    for row in FACT_KINDS {
        let emitted_by_maintenance = (row.owner == OwnerLane::GraphLake
            && row.family != RecordFamily::FeedGap)
            || row.family == RecordFamily::WorkGraphMaintenance
            || row.authority() == Some(Authority::Graph);
        if emitted_by_maintenance {
            assert_eq!(row.class, FactClass::ProjectionMaintenance, "{}", row.kind);
            assert!(!triggers_projection(row.kind), "{}", row.kind);
        }
    }
    // Ordinary evaluation evidence stays domain evidence, even though an
    // evaluation also runs as Work. A feed gap is domain evidence too: it
    // changes coverage, so it triggers a publication.
    for kind in [
        FactKind::FeedGapRecorded,
        FactKind::EvalRunRecorded,
        FactKind::EvalVerdictRecorded,
        FactKind::WorkVerdictRecorded,
        FactKind::WorkDispositionRecorded,
        FactKind::BuildJobEnded,
        FactKind::WorkJobAdmitted,
    ] {
        assert_eq!(kind.class(), FactClass::Domain, "{kind}");
        assert!(triggers_projection(kind), "{kind}");
    }
}

/// `src/graph/<file>`'s module docs, one line, whitespace collapsed.
fn module_docs(file: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/graph")
        .join(file);
    let text = std::fs::read_to_string(path).expect("the module source");
    let docs: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("//!"))
        .collect();
    docs.join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn the_trigger_rule_docs_follow_the_service_ruling() {
    let docs = module_docs("vocab.rs");
    for rule in [
        "A projection run never commissions Work.",
        "A rebuild or a backfill is commissioned only by a person or by a Work schedule (a standing commission, A56).",
        "A gap backfill is a schedule, or one idempotent request per gap id.",
        "`purpose: graph_maintenance`",
        "Work emits `work.graph_maintenance.admitted` and `.ended` in place of `work.commission.*`.",
        "jobs and model calls) stay [`FactClass::Domain`].",
    ] {
        assert!(docs.contains(rule), "vocab.rs docs lack: {rule}");
    }
    assert!(
        !docs.contains("the Work that schedules graph maintenance"),
        "a projection does not produce graph-maintenance Work"
    );
    // The subtree of a graph-maintenance commission stays domain evidence.
    for kind in [
        FactKind::WorkRunAttemptStarted,
        FactKind::WorkAttemptSubmitted,
        FactKind::WorkJobAdmitted,
        FactKind::WorkInferenceRecorded,
    ] {
        assert_eq!(kind.class(), FactClass::Domain, "{kind}");
    }
}

#[test]
fn throttle_coverage_is_not_claimed_and_its_cursor_is_a_commit_order() {
    let feed = module_docs("feed.rs");
    for rule in [
        "a producer's cursor must be a total order per store",
        "hv-inference's per-organization `fact_seq` therefore is not its cursor; it will use its commit order (`ingest_xid8`).",
        "hv-inference has no outbox and no incarnation, so nothing here claims Throttle coverage until it has both.",
    ] {
        assert!(feed.contains(rule), "feed.rs docs lack: {rule}");
    }
    // A refusal needs its request; its operation is optional.
    let row = FactKind::InferenceRequestRefused.row();
    assert_eq!(row.required, [RequiredId::Request]);
    assert_eq!(row.class, FactClass::Domain);
    assert!(
        row.edges
            .iter()
            .all(|rule| rule.edge != EdgeKind::ForOperation || !rule.required)
    );
    // Classic Throttle exports can omit the operation, but keep the request.
    for kind in [
        FactKind::InferenceCallRecorded,
        FactKind::InferenceAttemptRecorded,
        FactKind::InferenceUsageRecorded,
    ] {
        assert_eq!(kind.row().required, [RequiredId::Request], "{kind}");
    }
    assert!(
        FactKind::InferenceCallRecorded
            .row()
            .edges
            .iter()
            .any(|rule| { rule.edge == EdgeKind::ForOperation && !rule.required })
    );
    // A hold's only required identity is itself.
    for kind in [
        FactKind::MoneyHoldPlaced,
        FactKind::MoneyHoldSettled,
        FactKind::MoneyHoldReleased,
    ] {
        assert!(kind.row().required.is_empty(), "{kind}");
        assert!(kind.row().edges.iter().all(|rule| !rule.required), "{kind}");
    }
}

#[test]
fn one_admission_edge_serves_work_and_reactor() {
    assert!(
        EdgeKind::from_wire("admitted").is_none(),
        "no second admission edge"
    );
    assert_eq!(
        EdgeKind::AdmittedFor.endpoints(),
        (NodeKind::Job, NodeKind::RunAttempt)
    );
    let work = FactKind::WorkJobAdmitted.row();
    assert_eq!(
        work.edges,
        [EdgeRule {
            edge: EdgeKind::AdmittedFor,
            from: Endpoint::Id(RequiredId::Job),
            to: Endpoint::Id(RequiredId::RunAttempt),
            required: true,
        }]
    );
    for kind in [FactKind::BuildJobAdmitted, FactKind::BuildJobEnded] {
        assert!(
            kind.row()
                .edges
                .iter()
                .any(|rule| rule.edge == EdgeKind::AdmittedFor
                    && rule.from == Endpoint::Subject
                    && rule.to == Endpoint::Id(RequiredId::RunAttempt)),
            "{kind}"
        );
    }
    // Every admission is the one edge kind.
    let admissions: Vec<FactKind> = FACT_KINDS
        .iter()
        .filter(|row| {
            row.edges
                .iter()
                .any(|rule| rule.edge == EdgeKind::AdmittedFor)
        })
        .map(|row| row.kind)
        .collect();
    assert_eq!(
        admissions,
        [
            FactKind::WorkJobAdmitted,
            FactKind::BuildJobAdmitted,
            FactKind::BuildJobEnded
        ]
    );
}

#[test]
fn the_turn_is_typed_and_no_longer_a_pending_home() {
    assert!(!RequiredId::Turn.is_pending_home());
    assert!(!RequiredId::Session.is_pending_home());
    assert_eq!(RequiredId::Turn.node(), Some(NodeKind::Turn));
}

#[test]
fn each_family_is_keyed_by_at_most_one_identity() {
    // `keyed_by` is the inverse of `RequiredId::family`: no two identities
    // name one family, so a subject has one spelling to meet.
    for id in RequiredId::ALL.iter().copied() {
        match id.family() {
            Some(family) => assert_eq!(family.keyed_by(), Some(id), "{id}"),
            None => assert!(matches!(
                id,
                RequiredId::CatalogRevision | RequiredId::AccessScope
            )),
        }
    }
    let keyed: Vec<_> = RecordFamily::ALL
        .iter()
        .copied()
        .filter(|family| family.keyed_by().is_some())
        .collect();
    assert_eq!(keyed.len(), RequiredId::ALL.len() - 2);
    for row in FACT_KINDS {
        assert_eq!(row.subject_key(), row.family.keyed_by(), "{}", row.kind);
    }
    assert_eq!(
        FactKind::PrincipalCreated.row().subject_key(),
        Some(RequiredId::Principal)
    );
    assert_eq!(
        FactKind::InferenceRequestRefused.row().subject_key(),
        Some(RequiredId::Request)
    );
    assert_eq!(FactKind::GrantIssued.row().subject_key(), None);
}

#[test]
fn the_feed_gap_kind_is_agreed_coverage_only_domain_evidence() {
    let kind = FactKind::parse("feed.gap.recorded").expect("the feed gap kind");
    assert_eq!(kind, FactKind::FeedGapRecorded);
    let row = kind.row();
    assert_eq!(row.owner, OwnerLane::GraphLake);
    assert_eq!(row.family, RecordFamily::FeedGap);
    assert_eq!(RecordFamily::FeedGap.wire(), "feed.gap");
    assert_eq!(row.sequence, SequenceRule::Occurrence);
    assert_eq!(row.effect, FactEffect::Assert);
    assert_eq!(row.payload, PayloadShape::FeedGap);
    assert_eq!(PayloadShape::FeedGap.wire(), "feed_gap");
    assert_eq!(row.status, KindStatus::Agreed);
    assert_eq!(row.class, FactClass::Domain);
    assert!(triggers_projection(kind));
    assert_eq!(row.node, None);
    assert!(row.edges.is_empty());
    assert!(row.required.is_empty());
    assert_eq!(row.subject_key(), None);
    // The one family with no authority of its own.
    let unscoped: Vec<RecordFamily> = RecordFamily::ALL
        .iter()
        .copied()
        .filter(|family| family.authority().is_none())
        .collect();
    assert_eq!(unscoped, [RecordFamily::FeedGap]);
}
