//! The owner migration contract (`hypervibe.migration/1`, installer gate 3):
//! strict decoding with sabotage cases per op and per document, the plan's
//! shape rules, the exit taxonomy, the backup and readiness rules, and the
//! worst-case encoded size of every document against its bound.

use hv_contracts::ident::{
    BoundedVec, Digest, Id, LABEL_MAX_BYTES, LIST_MAX, Label, NAME_MAX_BYTES, Name,
    OPAQUE_MAX_BYTES, Opaque, OperationId, PROMPT_OPTIONS_MAX, ShortText, TEXT_MAX_BYTES, Text,
    Token,
};
use hv_contracts::installation::migration::*;
use hv_contracts::installation::{
    Change, ChangeKind, ContractError, DoctorRow, DoctorState, Document, SetupOutcome, SetupResult,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const OP: &str = "018f6b1e-7c3a-7d4e-9f00-0123456789ab";
const OTHER_OP: &str = "018f6b1e-7c3a-7d4e-9f00-0123456789ac";
const STORE: &str = "control-sqlite";
const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn op_id() -> OperationId {
    OperationId::new(OP).expect("operation id")
}

fn id(text: &str) -> Id {
    Id::new(text).expect("id")
}

fn short(text: &str) -> ShortText {
    ShortText::new(text).expect("short text")
}

fn store() -> Id {
    id(STORE)
}

fn invalid<T: std::fmt::Debug>(result: Result<T, ContractError>) -> String {
    match result {
        Err(ContractError::Invalid { detail, .. }) => detail,
        other => panic!("expected an invalid document, got {other:?}"),
    }
}

fn round_trip<T: Serialize + DeserializeOwned>(value: &T) -> Value {
    let json = serde_json::to_value(value).expect("serialize");
    let _: T = serde_json::from_value(json.clone()).expect("round trip");
    json
}

// ------------------------------------------------------------------ builders

fn step(to_schema: u64, kind: StepKind) -> MigrationStep {
    MigrationStep {
        step_id: step_id(&store(), to_schema).expect("step id"),
        from_schema: to_schema - 1,
        to_schema,
        kind,
        reversible: kind != StepKind::Stamp,
        irreversible_boundary: false,
        backup_required: false,
        bound: StepBound {
            seconds: Some(5),
            bytes: None,
            files: None,
        },
        before_switch: false,
        serving: Serving::MustStop,
    }
}

/// A plan over `steps`, with its digest computed.
fn plan(from_schema: u64, to_schema: u64, steps: Vec<MigrationStep>) -> MigrationPlan {
    let mut plan = MigrationPlan {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: store(),
        from_schema,
        to_schema,
        steps: BoundedVec::new(steps).expect("steps"),
        preconditions: BoundedVec::new(vec![Precondition {
            id: id("free-disk"),
            holds: true,
            evidence: short("free 12 GiB, need 2 GiB"),
        }])
        .expect("preconditions"),
        plan_digest: Digest::new(DIGEST).expect("digest"),
    };
    plan.plan_digest = plan.path_digest();
    plan
}

/// 4 -> 5 expand, 5 -> 6 contract at the boundary, 6 -> 7 data.
fn three_step_plan() -> MigrationPlan {
    let mut contract = step(6, StepKind::Contract);
    contract.irreversible_boundary = true;
    contract.backup_required = true;
    contract.reversible = false;
    let mut data = step(7, StepKind::Data);
    data.backup_required = true;
    plan(4, 7, vec![step(5, StepKind::Expand), contract, data])
}

/// `plan` with `edit` applied and its digest recomputed, so each rule is
/// tested on its own.
fn edited(edit: impl FnOnce(&mut MigrationPlan)) -> MigrationPlan {
    let mut plan = three_step_plan();
    edit(&mut plan);
    plan.plan_digest = plan.path_digest();
    plan
}

fn steps_mut(plan: &mut MigrationPlan) -> Vec<MigrationStep> {
    plan.steps.as_slice().to_vec()
}

fn set_steps(plan: &mut MigrationPlan, steps: Vec<MigrationStep>) {
    plan.steps = BoundedVec::new(steps).expect("steps");
}

fn restore_check(ok: bool, schema: u64) -> RestoreCheck {
    RestoreCheck {
        ok,
        observed_writer_schema: schema,
        invariants: BoundedVec::new(vec![Invariant {
            id: id("settled_micros_conserved"),
            holds: true,
            observed: Some(Label::new("1200000").expect("label")),
            expected: Some(Label::new("1200000").expect("label")),
        }])
        .expect("invariants"),
        evidence: short("tables 9, rows 412"),
    }
}

fn backup(plan: &MigrationPlan) -> BackupEvidence {
    BackupEvidence {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: store(),
        plan_digest: plan.plan_digest.clone(),
        reference: Opaque::new(&format!("backup:{STORE}/{OP}")).expect("reference"),
        method: BackupMethod::SqliteBackupApi {},
        digest: Some(Digest::new(DIGEST).expect("digest")),
        bytes: Some(4096),
        restore_check: restore_check(true, 5),
        excluded: BoundedVec::new(vec![id("scrollback")]).expect("excluded"),
    }
}

fn step_result(step: &str, outcome: StepOutcome) -> StepResult {
    StepResult {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: store(),
        store_identity: None,
        step_id: id(step),
        outcome,
    }
}

fn decision(options: usize) -> DecisionNeeded {
    DecisionNeeded {
        question: short("Keep the rows the new release cannot migrate?"),
        options: BoundedVec::new(
            (0..options)
                .map(|n| DecisionOption {
                    id: id(&format!("option-{n}")),
                    label: Label::new(&format!("Option {n}")).expect("label"),
                    consequence: short("what happens"),
                })
                .collect(),
        )
        .expect("options"),
    }
}

fn compat(writer_schema: Option<u64>, readability: Option<Readability>) -> CompatAnswer {
    CompatAnswer {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: store(),
        contract_version: MIGRATION_CONTRACT_VERSION,
        contract_ok: true,
        writer_schema,
        readability,
    }
}

fn refused(op: OpKind) -> MigrationRefused {
    MigrationRefused {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: store(),
        op,
        reason: RefusalReason::StoreUnreadable,
        detail: short("key unavailable"),
    }
}

fn status() -> StoreStatus {
    StoreStatus {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: store(),
        writer_schema: Some(5),
        owner_epoch: None,
        content_digest: None,
        last_step: Some(step_result(
            "control-sqlite@5",
            StepOutcome::Applied { writer_schema: 5 },
        )),
        pending: BoundedVec::new(vec![id("control-sqlite@6")]).expect("pending"),
        restore_check: Some(restore_check(true, 5)),
    }
}

fn probe_row(
    name: &str,
    state: DoctorState,
    required: bool,
    compositions: Vec<Composition>,
) -> ProbeRow {
    ProbeRow {
        id: id(name),
        section: Name::new("control").expect("name"),
        state,
        desired: None,
        installed: None,
        observed: Some(Label::new("answers on its socket").expect("label")),
        usable: None,
        evidence: BoundedVec::new(vec![Opaque::new("evidence:probe/1").expect("opaque")])
            .expect("evidence"),
        required_for_readiness: required,
        compositions: BoundedVec::new(compositions).expect("compositions"),
    }
}

fn probe(rows: Vec<ProbeRow>) -> ProbeReport {
    ProbeReport {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: Some(store()),
        rows: BoundedVec::new(rows).expect("rows"),
    }
}

fn request(op: Value) -> Value {
    json!({"schema": MIGRATION_SCHEMA, "operation_id": OP, "store": STORE, "op": op})
}

fn decode(value: &Value) -> Result<MigrationRequest, ContractError> {
    decode_request(&serde_json::to_vec(value).expect("encode"))
}

// ------------------------------------------------------------------ version

#[test]
fn the_schema_and_the_contract_version_come_from_one_source() {
    assert_eq!(
        MIGRATION_SCHEMA,
        format!("hypervibe.migration/{MIGRATION_CONTRACT_VERSION}")
    );
    assert_eq!(
        schema_version(MIGRATION_SCHEMA),
        Some(MIGRATION_CONTRACT_VERSION)
    );
    assert_eq!(schema_version("hypervibe.migration/12"), Some(12));
    for bad in [
        "hypervibe.migration/",
        "hypervibe.migration/01",
        "hypervibe.migration/1a",
        "hypervibe.migration/-1",
        "hypervibe.release-set/1",
    ] {
        assert_eq!(schema_version(bad), None, "{bad}");
    }
}

// ------------------------------------------------------------------ strict decoding

/// Every op: a valid example and its required fields.
fn op_cases() -> Vec<(Value, &'static [&'static str])> {
    vec![
        (
            json!({"kind": "compat", "contract_version": 1, "reader_range": {"min": 3, "max": 5, "tolerates_expand_ahead": false}}),
            &["contract_version"],
        ),
        (json!({"kind": "plan", "to_schema": 7}), &["to_schema"]),
        (
            json!({"kind": "backup", "plan_digest": DIGEST}),
            &["plan_digest"],
        ),
        (
            json!({"kind": "restore", "plan_digest": DIGEST, "backup": "backup:control-sqlite/x"}),
            &["plan_digest", "backup"],
        ),
        (
            json!({"kind": "apply", "plan_digest": DIGEST, "step_id": "control-sqlite@5",
                   "answer": {"option_id": "option-1"}}),
            &["plan_digest", "step_id"],
        ),
        (
            json!({"kind": "status", "store_copy": "backup:control-sqlite/x"}),
            &[],
        ),
        (json!({"kind": "probe"}), &[]),
        (json!({"kind": "cutover"}), &[]),
    ]
}

#[test]
fn every_op_refuses_an_unknown_field_an_unknown_kind_and_a_missing_field() {
    for (op, required) in op_cases() {
        let kind = op["kind"].as_str().expect("kind").to_owned();
        let decoded = decode(&request(op.clone())).unwrap_or_else(|e| panic!("{kind}: {e}"));
        assert_eq!(
            serde_json::to_value(&decoded.op).expect("encode"),
            op,
            "{kind} round-trips"
        );

        let mut extra = op.clone();
        extra["unexpected"] = json!(1);
        assert!(decode(&request(extra)).is_err(), "{kind}: an unknown field");

        let mut renamed = op.clone();
        renamed["kind"] = json!(format!("{kind}-2"));
        assert!(
            decode(&request(renamed)).is_err(),
            "{kind}: an unknown kind"
        );

        for field in required {
            let mut missing = op.clone();
            missing.as_object_mut().expect("object").remove(*field);
            assert!(
                decode(&request(missing)).is_err(),
                "{kind}: missing {field}"
            );
        }
    }
    let mut extra = request(json!({"kind": "probe"}));
    extra["unexpected"] = json!(true);
    assert!(decode(&extra).is_err(), "an unknown request field");
    let mut no_kind = request(json!({"to_schema": 7}));
    no_kind["op"].as_object_mut().expect("op").remove("kind");
    assert!(decode(&no_kind).is_err(), "an op without its kind");
}

#[test]
fn request_fields_are_bounded_and_typed() {
    let mut bad_op = request(json!({"kind": "probe"}));
    bad_op["operation_id"] = json!("update:r2:1");
    assert!(decode(&bad_op).is_err(), "an operation id is a UUIDv7");
    let mut bad_digest = request(json!({"kind": "backup", "plan_digest": "sha256:abc"}));
    assert!(
        decode(&bad_digest).is_err(),
        "a digest is sha256 and 64 hex digits"
    );
    bad_digest["op"]["plan_digest"] = json!(DIGEST);
    decode(&bad_digest).expect("a well-formed digest");
    let mut long_store = request(json!({"kind": "probe"}));
    long_store["store"] = json!("s".repeat(129));
    assert!(
        decode(&long_store).is_err(),
        "a store id is at most 128 bytes"
    );
    let empty_range = request(json!({"kind": "compat", "contract_version": 1,
                                     "reader_range": {"min": 6, "max": 5, "tolerates_expand_ahead": true}}));
    assert!(invalid(decode(&empty_range)).contains("empty"));
}

#[test]
fn a_reader_states_its_expand_ahead_tolerance() {
    let strict = ReaderRange {
        min: 1,
        max: 3,
        tolerates_expand_ahead: false,
    };
    let tolerant = ReaderRange {
        tolerates_expand_ahead: true,
        ..strict
    };
    assert!(strict.admits(3, true));
    assert!(
        !strict.admits(4, true),
        "a strict reader refuses any store ahead"
    );
    assert!(
        tolerant.admits(4, true),
        "expand steps only above its range"
    );
    assert!(
        !tolerant.admits(4, false),
        "a contract or boundary step above it"
    );
    assert!(!tolerant.admits(0, true), "below its range");
    let without = request(json!({"kind": "compat", "contract_version": 1,
                                 "reader_range": {"min": 1, "max": 3}}));
    assert!(
        decode(&without).is_err(),
        "every reader states its tolerance"
    );
}

#[test]
fn compat_reads_any_version_and_every_other_op_only_its_own() {
    let mut future = request(json!({"kind": "compat", "contract_version": 7}));
    future["schema"] = json!("hypervibe.migration/7");
    decode(&future).expect("compat decodes any hypervibe.migration/<n>");
    let mut plan_future = request(json!({"kind": "plan", "to_schema": 7}));
    plan_future["schema"] = json!("hypervibe.migration/7");
    assert!(matches!(
        decode(&plan_future),
        Err(ContractError::Schema { .. })
    ));
    let mut foreign = request(json!({"kind": "compat", "contract_version": 1}));
    foreign["schema"] = json!("hypervibe.release-set/1");
    assert!(matches!(
        decode(&foreign),
        Err(ContractError::Schema { .. })
    ));

    let mut answer = compat(Some(5), None);
    answer.schema = "hypervibe.migration/7".to_owned();
    answer.contract_version = 7;
    answer.contract_ok = false;
    answer
        .check()
        .expect("an owner answers compat with its own version");
    assert_eq!(answer.exit_code(), SetupOutcome::EXIT_REFUSED_UNCHANGED);
    let mut plan = three_step_plan();
    plan.schema = "hypervibe.migration/7".to_owned();
    assert!(matches!(plan.check(), Err(ContractError::Schema { .. })));
}

/// The JSON of every result document, valid.
fn result_documents() -> Vec<(&'static str, Value)> {
    let plan = three_step_plan();
    vec![
        (
            "compat",
            round_trip(&compat(Some(5), Some(Readability::Readable {}))),
        ),
        ("plan", round_trip(&plan)),
        ("backup", round_trip(&backup(&plan))),
        (
            "step",
            round_trip(&step_result(
                "control-sqlite@5",
                StepOutcome::NeedsDecision {
                    decision: decision(2),
                },
            )),
        ),
        ("refused", round_trip(&refused(OpKind::Plan))),
        ("status", round_trip(&status())),
        (
            "probe",
            round_trip(&probe(vec![probe_row(
                "control.socket",
                DoctorState::Ok,
                true,
                vec![Composition::IntegratedLocal],
            )])),
        ),
    ]
}

fn decodes(kind: &str, value: &Value) -> bool {
    let bytes = serde_json::to_vec(value).expect("encode");
    match kind {
        "compat" => decode_result::<CompatAnswer>(&bytes).is_ok(),
        "plan" => decode_result::<MigrationPlan>(&bytes).is_ok(),
        "backup" => decode_result::<BackupEvidence>(&bytes).is_ok(),
        "step" => decode_result::<StepResult>(&bytes).is_ok(),
        "refused" => decode_result::<MigrationRefused>(&bytes).is_ok(),
        "status" => decode_result::<StoreStatus>(&bytes).is_ok(),
        "probe" => decode_result::<ProbeReport>(&bytes).is_ok(),
        other => panic!("{other}"),
    }
}

#[test]
fn step_store_identity_round_trips_as_null_or_an_object_and_requires_the_member() {
    use hv_contracts::ports::store::{StoreCreation, StoreId};

    let mut result = step_result(
        "control-postgres@89",
        StepOutcome::Applied { writer_schema: 89 },
    );
    result.store = id("control-postgres");
    let null = round_trip(&result);
    assert!(null.as_object().unwrap().contains_key("store_identity"));
    assert_eq!(null["store_identity"], Value::Null);
    assert!(decodes("step", &null));
    let mut missing = null;
    missing.as_object_mut().unwrap().remove("store_identity");
    assert!(!decodes("step", &missing), "FC-T1 requires the member");

    result.store_identity = Some(StoreIdentityResult {
        store_id: StoreId::new("configured-team-instance").unwrap(),
        creation: StoreCreation::new("0123456789abcdef0123456789abcdef").unwrap(),
        created: true,
    });
    for created in [true, false] {
        result.store_identity.as_mut().unwrap().created = created;
        let document = round_trip(&result);
        assert_eq!(
            document["store_identity"],
            json!({
                "store_id": "configured-team-instance",
                "creation": "0123456789abcdef0123456789abcdef",
                "created": created
            })
        );
        let decoded: StepResult = decode_result(&serde_json::to_vec(&document).unwrap()).unwrap();
        assert_eq!(decoded, result);
        for member in ["store_id", "creation", "created"] {
            let mut missing = document.clone();
            missing["store_identity"]
                .as_object_mut()
                .unwrap()
                .remove(member);
            assert!(!decodes("step", &missing), "identity requires {member}");
        }
        let mut extra = document.clone();
        extra["store_identity"]["unexpected"] = json!(true);
        assert!(!decodes("step", &extra));
        for creation in ["", "0123456789abcdef", "0123456789ABCDEF0123456789ABCDEF"] {
            let mut invalid = document.clone();
            invalid["store_identity"]["creation"] = json!(creation);
            assert!(!decodes("step", &invalid));
        }
        for store in [
            String::new(),
            "s".repeat(hv_contracts::ident::ID_MAX_BYTES + 1),
        ] {
            let mut invalid = document.clone();
            invalid["store_identity"]["store_id"] = json!(store);
            assert!(!decodes("step", &invalid));
        }
    }
    result.outcome = StepOutcome::AlreadyApplied { writer_schema: 89 };
    result
        .check()
        .expect("an already-applied step at head can report identity");
    result.outcome = StepOutcome::Refused {
        reason: RefusalReason::PreconditionFailed,
        detail: short("another store already exists in this database"),
    };
    assert!(result.check().is_err(), "a refusal reports no identity");
}

#[test]
fn every_result_document_refuses_an_unknown_field_and_a_wrong_schema() {
    for (kind, document) in result_documents() {
        assert!(decodes(kind, &document), "{kind} decodes and checks");
        let mut extra = document.clone();
        extra["unexpected"] = json!(1);
        assert!(!decodes(kind, &extra), "{kind}: an unknown field");
        let mut wrong = document.clone();
        wrong["schema"] = json!("hypervibe.doctor/1");
        assert!(!decodes(kind, &wrong), "{kind}: a wrong schema");
    }
}

/// A nested variant: what it is, a valid example, and whether a value parses.
type VariantCase = (&'static str, Value, fn(Value) -> bool);

#[test]
fn nested_variants_refuse_unknown_fields_and_kinds() {
    let cases: Vec<VariantCase> = vec![
        (
            "step outcome",
            json!({"kind": "applied", "writer_schema": 5}),
            |v| serde_json::from_value::<StepOutcome>(v).is_ok(),
        ),
        ("readability", json!({"kind": "readable"}), |v| {
            serde_json::from_value::<Readability>(v).is_ok()
        }),
        (
            "backup method",
            json!({"kind": "file-copy-after-truncate", "wal_pages": 0}),
            |v| serde_json::from_value::<BackupMethod>(v).is_ok(),
        ),
        ("backup method", json!({"kind": "provider-snapshot"}), |v| {
            serde_json::from_value::<BackupMethod>(v).is_ok()
        }),
    ];
    for (what, value, parses) in cases {
        assert!(parses(value.clone()), "{what}: {value}");
        let mut extra = value.clone();
        extra["unexpected"] = json!(1);
        assert!(!parses(extra), "{what}: an unknown field");
        let mut renamed = value.clone();
        renamed["kind"] = json!("renamed");
        assert!(!parses(renamed), "{what}: an unknown kind");
    }
}

#[test]
fn every_plain_enum_refuses_an_unknown_spelling() {
    assert_eq!(Composition::ALL.len(), COMPOSITION_COUNT);
    let mut spellings: Vec<String> = Composition::ALL
        .iter()
        .map(|c| {
            let json = round_trip(c);
            json.as_str().expect("a string").to_owned()
        })
        .collect();
    spellings.sort();
    spellings.dedup();
    assert_eq!(
        spellings.len(),
        COMPOSITION_COUNT,
        "every composition is distinct"
    );
    assert!(spellings.contains(&"team-server".to_owned()));
    assert!(spellings.contains(&"hosted-server".to_owned()));
    assert!(serde_json::from_value::<Composition>(json!("all")).is_err());
    assert!(serde_json::from_value::<Composition>(json!("integrated_local")).is_err());
    assert!(serde_json::from_value::<RefusalReason>(json!("store-in-use")).is_err());
    assert_eq!(
        serde_json::from_value::<RefusalReason>(json!("open-writer")).expect("reason"),
        RefusalReason::OpenWriter
    );
    assert!(serde_json::from_value::<StepKind>(json!("squash")).is_err());
    assert!(serde_json::from_value::<Serving>(json!("stopped")).is_err());
    assert!(serde_json::from_value::<MigrationResultKind>(json!("UNRESOLVED")).is_err());
    assert_eq!(
        serde_json::from_value::<MigrationResultKind>(json!("none")).expect("kind"),
        MigrationResultKind::NoMigration
    );
}

// ------------------------------------------------------------------ plans

#[test]
fn a_plan_is_contiguous_named_and_digested() {
    three_step_plan().check().expect("the three-step plan");
    plan(0, 1, vec![step(1, StepKind::Expand)])
        .check()
        .expect("creating an absent store is a reversible expand from 0");
    plan(5, 5, Vec::new())
        .check()
        .expect("an up-to-date store plans no step");
    plan_without_boundary()
        .check()
        .expect("a store with no boundary");

    assert!(invalid(plan(5, 4, Vec::new()).check()).contains("forward"));
    assert!(invalid(plan(4, 5, Vec::new()).check()).contains("exactly when"));
    let gap = edited(|p| {
        let mut steps = steps_mut(p);
        steps[1].from_schema = 4;
        set_steps(p, steps);
    });
    assert!(invalid(gap.check()).contains("forward"));
    let short_end = edited(|p| p.to_schema = 8);
    assert!(invalid(short_end.check()).contains("end at 7"));
    let renamed = edited(|p| {
        let mut steps = steps_mut(p);
        steps[0].step_id = id("pg-0005");
        set_steps(p, steps);
    });
    assert!(invalid(renamed.check()).contains("control-sqlite@5"));
    let mut tampered = three_step_plan();
    tampered.plan_digest = Digest::new(DIGEST).expect("digest");
    assert!(invalid(tampered.check()).contains("digests to"));
    let mut reworded = three_step_plan();
    reworded.preconditions = BoundedVec::new(vec![Precondition {
        id: id("free-disk"),
        holds: true,
        evidence: short("free 11 GiB, need 2 GiB"),
    }])
    .expect("preconditions");
    assert_eq!(
        reworded.path_digest(),
        three_step_plan().plan_digest,
        "re-planning the same path keeps its digest"
    );
    let twice = edited(|p| {
        let mut steps = steps_mut(p);
        steps.push(steps[0].clone());
        set_steps(p, steps);
    });
    assert!(twice.check().is_err());
}

#[test]
fn the_boundary_rules_hold() {
    let two = edited(|p| {
        let mut steps = steps_mut(p);
        steps[2].irreversible_boundary = true;
        set_steps(p, steps);
    });
    assert!(invalid(two.check()).contains("at most one"));
    let unbacked = edited(|p| {
        let mut steps = steps_mut(p);
        steps[2].backup_required = false;
        set_steps(p, steps);
    });
    assert!(invalid(unbacked.check()).contains("needs a backup"));
    let early_contract = edited(|p| {
        let mut steps = steps_mut(p);
        steps[0].kind = StepKind::Contract;
        set_steps(p, steps);
    });
    assert!(invalid(early_contract.check()).contains("before the boundary"));
    let early_stamp = edited(|p| {
        let mut steps = steps_mut(p);
        steps[0].kind = StepKind::Stamp;
        steps[0].reversible = false;
        set_steps(p, steps);
    });
    assert!(invalid(early_stamp.check()).contains("before the boundary"));
    let reversible_stamp = edited(|p| {
        let mut steps = steps_mut(p);
        steps[1].kind = StepKind::Stamp;
        steps[1].reversible = true;
        set_steps(p, steps);
    });
    assert!(invalid(reversible_stamp.check()).contains("never reversible"));
    let stamp_boundary = edited(|p| {
        let mut steps = steps_mut(p);
        steps[1].kind = StepKind::Stamp;
        set_steps(p, steps);
    });
    stamp_boundary.check().expect("a stamp may be the boundary");
    let expand_boundary = edited(|p| {
        let mut steps = steps_mut(p);
        steps[1].kind = StepKind::Expand;
        steps[1].reversible = true;
        set_steps(p, steps);
    });
    expand_boundary
        .check()
        .expect("an expand older readers refuse may be the boundary");
    let lossy_early = edited(|p| {
        let mut steps = steps_mut(p);
        steps[0].kind = StepKind::Data;
        steps[0].reversible = false;
        set_steps(p, steps);
    });
    assert!(invalid(lossy_early.check()).contains("non-reversible"));
    let backed_early = edited(|p| {
        let mut steps = steps_mut(p);
        steps[0].kind = StepKind::Data;
        steps[0].reversible = false;
        steps[0].backup_required = true;
        set_steps(p, steps);
    });
    backed_early
        .check()
        .expect("a non-reversible data step before the boundary needs only a backup");
}

#[test]
fn before_switch_steps_run_without_a_gap() {
    let plan = three_step_plan();
    assert_eq!(plan.boundary(), Some(1));
    assert_eq!(
        plan.pre_switch_steps(),
        1,
        "only the step before the boundary"
    );
    let held = edited(|p| {
        let mut steps = steps_mut(p);
        steps[1].before_switch = true;
        steps[2].before_switch = true;
        set_steps(p, steps);
    });
    held.check().expect("every step before the switch");
    assert_eq!(held.pre_switch_steps(), 3);
    let gap = edited(|p| {
        let mut steps = steps_mut(p);
        steps[2].before_switch = true;
        set_steps(p, steps);
    });
    assert!(invalid(gap.check()).contains("after the switch"));
    let no_boundary = plan_without_boundary();
    assert_eq!(
        no_boundary.pre_switch_steps(),
        2,
        "no boundary: all before the switch"
    );
}

fn plan_without_boundary() -> MigrationPlan {
    plan(
        4,
        6,
        vec![step(5, StepKind::Expand), step(6, StepKind::Expand)],
    )
}

// ------------------------------------------------------------------ results

#[test]
fn a_step_result_names_its_target() {
    let plan = three_step_plan();
    step_result(
        "control-sqlite@5",
        StepOutcome::Applied { writer_schema: 5 },
    )
    .check_against(&plan)
    .expect("applied at the target");
    assert!(
        invalid(
            step_result(
                "control-sqlite@5",
                StepOutcome::Applied { writer_schema: 7 }
            )
            .check_against(&plan)
        )
        .contains("targets 5")
    );
    step_result(
        "control-sqlite@5",
        StepOutcome::AlreadyApplied { writer_schema: 7 },
    )
    .check_against(&plan)
    .expect("already applied past the target");
    assert!(
        invalid(
            step_result(
                "control-sqlite@6",
                StepOutcome::AlreadyApplied { writer_schema: 5 }
            )
            .check_against(&plan)
        )
        .contains("below")
    );
    assert!(
        invalid(
            step_result(
                "control-sqlite@9",
                StepOutcome::Applied { writer_schema: 9 }
            )
            .check_against(&plan)
        )
        .contains("not in the plan")
    );
}

#[test]
fn a_cutover_result_names_the_stores_cutover_step_and_never_needs_a_decision() {
    // B3 (Reactor, 15 Nov 2026): `MigrationOp::Cutover {}` moves the local
    // control store under its new owner. It answers a StepResult at
    // `<store>@cutover`, built like restore's: exit 0 applied or already
    // applied, 3 refused, 4 unknown, and never needs-decision.
    let cutover = decode(&request(json!({"kind": "cutover"}))).expect("a cutover request");
    assert_eq!(cutover.op.kind(), OpKind::Cutover);
    assert_eq!(round_trip(&OpKind::Cutover), json!("cutover"));
    assert_eq!(
        cutover_step_id(&store())
            .expect("a bounded step id")
            .as_str(),
        "control-sqlite@cutover"
    );

    let applied = step_result(
        "control-sqlite@cutover",
        StepOutcome::Applied { writer_schema: 5 },
    );
    applied.check_cutover(&cutover).expect("an applied cutover");
    assert_eq!(applied.exit_code(), SetupOutcome::EXIT_READY);
    for (outcome, exit) in [
        (
            StepOutcome::AlreadyApplied { writer_schema: 5 },
            SetupOutcome::EXIT_READY,
        ),
        (
            StepOutcome::Refused {
                reason: RefusalReason::OpenWriter,
                detail: short("store_in_use: a session holds the writer lock"),
            },
            SetupOutcome::EXIT_REFUSED_UNCHANGED,
        ),
        (
            StepOutcome::Unknown {
                detail: short("cutover outcome unknown"),
            },
            SetupOutcome::EXIT_UNKNOWN,
        ),
    ] {
        let answer = step_result("control-sqlite@cutover", outcome);
        answer.check_cutover(&cutover).expect("a cutover answer");
        assert_eq!(answer.exit_code(), exit);
    }

    let needs = step_result(
        "control-sqlite@cutover",
        StepOutcome::NeedsDecision {
            decision: decision(2),
        },
    );
    assert!(
        needs.check_cutover(&cutover).is_err(),
        "never needs-decision"
    );
    let wrong_step = step_result("control-sqlite@5", applied.outcome.clone());
    assert!(
        wrong_step.check_cutover(&cutover).is_err(),
        "the cutover step id"
    );
    let restore_step = step_result("control-sqlite@restore", applied.outcome.clone());
    assert!(
        restore_step.check_cutover(&cutover).is_err(),
        "not restore's step"
    );
    let mut other_operation = applied.clone();
    other_operation.operation_id = OperationId::new(OTHER_OP).expect("operation id");
    assert!(other_operation.check_cutover(&cutover).is_err());
    let mut other_store = applied.clone();
    other_store.store = id("other-store");
    assert!(other_store.check_cutover(&cutover).is_err());
    let probe = decode(&request(json!({"kind": "probe"}))).expect("a probe request");
    assert!(
        applied.check_cutover(&probe).is_err(),
        "it answers a cutover request only"
    );
    // A cutover refusal is the StepResult's refused outcome, never a bare
    // MigrationRefused (integration's custody read, 15 Nov 2026).
    assert!(invalid(refused(OpKind::Cutover).check()).contains("own document"));
}

#[test]
fn a_restore_result_matches_its_backup_and_rejects_each_mismatch() {
    let plan = three_step_plan();
    let backup = backup(&plan);
    let applied = step_result(
        "control-sqlite@restore",
        StepOutcome::Applied { writer_schema: 5 },
    );
    applied
        .check_restore(&backup)
        .expect("an applied restore at the observed schema");
    assert!(
        step_result(
            "control-sqlite@restore",
            StepOutcome::Refused {
                reason: RefusalReason::OwnerError,
                detail: short("restore refused"),
            }
        )
        .check_restore(&backup)
        .is_ok()
    );
    assert!(
        step_result(
            "control-sqlite@restore",
            StepOutcome::Unknown {
                detail: short("restore outcome unknown"),
            }
        )
        .check_restore(&backup)
        .is_ok()
    );

    let mut other_operation = applied.clone();
    other_operation.operation_id = OperationId::new(OTHER_OP).expect("operation id");
    assert!(other_operation.check_restore(&backup).is_err());
    let mut other_store = applied.clone();
    other_store.store = id("other-store");
    assert!(other_store.check_restore(&backup).is_err());
    let wrong_step = step_result("control-sqlite@5", applied.outcome.clone());
    assert!(wrong_step.check_restore(&backup).is_err());
    let applied_mismatch = step_result(
        "control-sqlite@restore",
        StepOutcome::Applied { writer_schema: 4 },
    );
    assert!(applied_mismatch.check_restore(&backup).is_err());
    let already_mismatch = step_result(
        "control-sqlite@restore",
        StepOutcome::AlreadyApplied { writer_schema: 4 },
    );
    assert!(already_mismatch.check_restore(&backup).is_err());
    let needs_decision = step_result(
        "control-sqlite@restore",
        StepOutcome::NeedsDecision {
            decision: decision(2),
        },
    );
    assert!(needs_decision.check_restore(&backup).is_err());
}

/// A38 keeps the migration exits at A32's 0, 2, 3, 4 and 5: a step is atomic,
/// so an owner never answers "refused after a change" (7) or "accepted and
/// still finishing" (6). Those belong to the setup operation around the
/// steps: the activation owner maps a refusal that follows a change it
/// recorded (an earlier step applied) to 7.
#[test]
fn migration_exits_stay_within_a38_and_compose_into_a32() {
    let outcomes = [
        StepOutcome::Applied { writer_schema: 5 },
        StepOutcome::AlreadyApplied { writer_schema: 5 },
        StepOutcome::Refused {
            reason: RefusalReason::PreconditionFailed,
            detail: short("schema 4 expected"),
        },
        StepOutcome::Unknown {
            detail: short("connection lost after commit"),
        },
        StepOutcome::NeedsDecision {
            decision: decision(2),
        },
    ];
    for outcome in outcomes {
        let code = step_result("control-sqlite@5", outcome.clone()).exit_code();
        assert!(
            [0, 3, 4, 5].contains(&code),
            "{outcome:?} exits {code}, outside A38"
        );
        assert_ne!(code, SetupOutcome::EXIT_NOT_READY);
        assert_ne!(code, SetupOutcome::EXIT_REFUSED_CHANGED);
    }
    for owner_exit in [6, 7] {
        for document in [Some(0), Some(3), Some(4), Some(5)] {
            assert_eq!(
                reconcile_exit(owner_exit, document),
                SetupOutcome::EXIT_UNKNOWN,
                "an owner exiting {owner_exit} breaks the contract"
            );
        }
    }
    let after_an_applied_step = SetupOutcome {
        result: SetupResult::Refused,
        operation_id: OP.into(),
        changes: vec![Change {
            kind: ChangeKind::MigrationApplied,
            target: "control-sqlite@4".into(),
        }],
    };
    assert_eq!(
        after_an_applied_step.exit_code(),
        SetupOutcome::EXIT_REFUSED_CHANGED
    );
}

// req: THR-FR-128
#[test]
fn the_exit_code_comes_from_the_document() {
    let plan = three_step_plan();
    let outcomes = [
        (
            StepOutcome::Applied { writer_schema: 5 },
            0,
            MigrationResultKind::Applied,
        ),
        (
            StepOutcome::AlreadyApplied { writer_schema: 5 },
            0,
            MigrationResultKind::AlreadyApplied,
        ),
        (
            StepOutcome::Refused {
                reason: RefusalReason::OpenWriter,
                detail: short("engine pid 41 holds the journal"),
            },
            3,
            MigrationResultKind::Refused,
        ),
        (
            StepOutcome::Unknown {
                detail: short("connection lost after commit"),
            },
            4,
            MigrationResultKind::Unknown,
        ),
        (
            StepOutcome::NeedsDecision {
                decision: decision(2),
            },
            5,
            MigrationResultKind::NeedsDecision,
        ),
    ];
    for (outcome, exit, kind) in outcomes {
        assert_eq!(outcome.result_kind(), kind);
        let result = step_result("control-sqlite@5", outcome);
        result.check().expect("step result");
        assert_eq!(result.exit_code(), exit, "{kind:?}");
    }
    assert_eq!(plan.exit_code(), 0);
    assert_eq!(backup(&plan).exit_code(), 0);
    assert_eq!(status().exit_code(), 0);
    assert_eq!(probe(Vec::new()).exit_code(), 0);
    assert_eq!(refused(OpKind::Backup).exit_code(), 3);
    assert_eq!(compat(Some(5), None).exit_code(), 0);

    assert_eq!(reconcile_exit(5, Some(5)), 5);
    assert_eq!(reconcile_exit(0, Some(0)), 0);
    assert_eq!(
        reconcile_exit(2, None),
        2,
        "a usage exit carries no document"
    );
    assert_eq!(
        reconcile_exit(0, Some(5)),
        4,
        "a disagreeing exit is unknown"
    );
    assert_eq!(
        reconcile_exit(2, Some(3)),
        4,
        "stdout on a usage exit is unknown"
    );
    assert_eq!(
        reconcile_exit(0, None),
        4,
        "no document on success is unknown"
    );
    assert_eq!(reconcile_exit(137, None), 4, "a killed owner is unknown");
}

#[test]
fn a_decision_offers_real_choices() {
    let one = step_result(
        "control-sqlite@5",
        StepOutcome::NeedsDecision {
            decision: decision(1),
        },
    );
    assert!(invalid(one.check()).contains("at least two"));
    let mut twice = decision(2);
    let mut options = twice.options.as_slice().to_vec();
    options[1].id = options[0].id.clone();
    twice.options = BoundedVec::new(options).expect("options");
    let twice = step_result(
        "control-sqlite@5",
        StepOutcome::NeedsDecision { decision: twice },
    );
    assert!(invalid(twice.check()).contains("twice"));
    let answer = decode(&request(json!({
        "kind": "apply", "plan_digest": DIGEST, "step_id": "control-sqlite@5",
        "answer": {"option_id": "option-1"}
    })))
    .expect("the answer is an apply under the same step");
    assert!(matches!(
        answer.op,
        MigrationOp::Apply {
            answer: Some(DecisionAnswer { .. }),
            ..
        }
    ));
}

#[test]
fn a_result_answers_its_own_request() {
    let plan_request = decode(&request(json!({"kind": "plan", "to_schema": 7}))).expect("request");
    three_step_plan()
        .answers(&plan_request)
        .expect("a plan answers plan");
    let backup_request =
        decode(&request(json!({"kind": "backup", "plan_digest": DIGEST}))).expect("request");
    assert!(three_step_plan().answers(&backup_request).is_err());
    let mut other = three_step_plan();
    other.operation_id = OperationId::new(OTHER_OP).expect("operation id");
    assert!(invalid(other.answers(&plan_request)).contains("operation"));

    let apply = decode(&request(json!({
        "kind": "apply", "plan_digest": DIGEST, "step_id": "control-sqlite@5"
    })))
    .expect("request");
    step_result(
        "control-sqlite@5",
        StepOutcome::Applied { writer_schema: 5 },
    )
    .answers(&apply)
    .expect("the requested step");
    assert!(
        invalid(
            step_result(
                "control-sqlite@6",
                StepOutcome::Applied { writer_schema: 6 }
            )
            .answers(&apply)
        )
        .contains("control-sqlite@6")
    );

    refused(OpKind::Plan)
        .answers(&plan_request)
        .expect("a refusal answers its op");
    assert!(refused(OpKind::Backup).answers(&plan_request).is_err());
    assert!(invalid(refused(OpKind::Apply).check()).contains("own document"));
    assert!(invalid(refused(OpKind::Compat).check()).contains("own document"));
}

// ------------------------------------------------------------------ compat

#[test]
fn an_unreadable_schema_is_never_green_or_rollback_eligible() {
    let readable = compat(Some(5), Some(Readability::Readable {}));
    readable.check().expect("readable");
    assert!(readable.rollback_eligible());

    let locked = compat(
        None,
        Some(Readability::Unknown {
            detail: short("keychain locked"),
        }),
    );
    locked
        .check()
        .expect("an unreadable schema answers unknown");
    assert!(!locked.rollback_eligible());
    assert!(invalid(compat(None, Some(Readability::Readable {})).check()).contains("unknown"));

    let lossy = compat(
        Some(34),
        Some(Readability::ReadableWithLoss {
            lost: BoundedVec::new(vec![id("typed-receipts")]).expect("lost"),
        }),
    );
    lossy.check().expect("readable with loss");
    assert!(!lossy.rollback_eligible(), "loss is never eligible");
    let vague = compat(
        Some(34),
        Some(Readability::ReadableWithLoss {
            lost: BoundedVec::empty(),
        }),
    );
    assert!(invalid(vague.check()).contains("names what is lost"));
    assert!(
        !compat(Some(5), Some(Readability::Unreadable { writer_schema: 5 })).rollback_eligible()
    );
    assert!(
        !compat(Some(5), None).rollback_eligible(),
        "an unasked question is no answer"
    );
    let mut mismatch = readable;
    mismatch.contract_ok = false;
    assert!(!mismatch.rollback_eligible());
}

// ------------------------------------------------------------------ backups

#[test]
fn a_backup_is_consistent_checked_and_bound_to_its_plan() {
    let plan = three_step_plan();
    let evidence = backup(&plan);
    evidence.check().expect("backup evidence");
    evidence
        .covers(&plan)
        .expect("the restored copy is at schema 5");

    let mut failed = backup(&plan);
    failed.restore_check.ok = false;
    assert!(invalid(failed.check()).contains("backup-unverified"));
    let mut lying = backup(&plan);
    let mut invariants = lying.restore_check.invariants.as_slice().to_vec();
    invariants[0].holds = false;
    lying.restore_check.invariants = BoundedVec::new(invariants).expect("invariants");
    assert!(invalid(lying.check()).contains("settled_micros_conserved"));
    let mut undigested = backup(&plan);
    undigested.digest = None;
    assert!(invalid(undigested.check()).contains("provider snapshot"));
    let mut snapshot = backup(&plan);
    snapshot.method = BackupMethod::ProviderSnapshot {};
    snapshot.digest = None;
    snapshot.bytes = None;
    snapshot
        .check()
        .expect("a provider snapshot reports no digest or size");
    let mut torn = backup(&plan);
    torn.method = BackupMethod::FileCopyAfterTruncate { wal_pages: 3 };
    assert!(invalid(torn.check()).contains("WAL"));
    torn.method = BackupMethod::FileCopyAfterTruncate { wal_pages: 0 };
    torn.check().expect("a truncated WAL");
    let mut repeated = backup(&plan);
    repeated.excluded = BoundedVec::new(vec![id("scrollback"), id("scrollback")]).expect("ids");
    assert!(invalid(repeated.check()).contains("twice"));

    let mut stale = backup(&plan);
    stale.restore_check.observed_writer_schema = 4;
    assert!(invalid(stale.covers(&plan)).contains("starts at 5"));
    let mut elsewhere = backup(&plan);
    elsewhere.plan_digest = Digest::new(DIGEST).expect("digest");
    assert!(invalid(elsewhere.covers(&plan)).contains("another"));

    let mut copy = status();
    copy.restore_check = Some(failed.restore_check.clone());
    copy.check()
        .expect("status reports a failed restore check truthfully");
    let mut contradicting = status();
    contradicting.restore_check = Some(lying.restore_check.clone());
    assert!(contradicting.check().is_err());
}

#[test]
fn status_belongs_to_its_operation() {
    status().check().expect("status");
    let mut foreign = status();
    if let Some(last) = &mut foreign.last_step {
        last.operation_id = OperationId::new(OTHER_OP).expect("operation id");
    }
    assert!(invalid(foreign.check()).contains("another operation"));
    let mut locked = status();
    locked.writer_schema = None;
    locked.check().expect("a store whose schema cannot be read");
}

#[test]
fn content_digest_is_optional_but_present_values_are_checked() {
    let absent = status();
    let encoded = round_trip(&absent);
    assert!(encoded.get("content_digest").is_none());
    assert_eq!(absent.content_digest, None);

    let mut measured = status();
    measured.content_digest = Some(Digest::new(DIGEST).expect("digest"));
    let encoded = round_trip(&measured);
    assert_eq!(encoded["content_digest"], json!(DIGEST));
    let decoded: StoreStatus = serde_json::from_value(encoded).expect("content digest");
    assert_eq!(decoded.content_digest, measured.content_digest);

    let mut null = round_trip(&status());
    null["content_digest"] = Value::Null;
    assert!(decode_result::<StoreStatus>(&serde_json::to_vec(&null).expect("encode")).is_err());
}

#[test]
fn a_never_held_epoch_is_zero_and_distinct_from_an_absent_one() {
    use hv_contracts::ports::store::OwnerEpoch;
    assert_eq!(OwnerEpoch::NEVER_HELD, OwnerEpoch(0));
    assert!(OwnerEpoch::NEVER_HELD < OwnerEpoch::FIRST);

    let mut never_held = status();
    never_held.owner_epoch = Some(OwnerEpoch::NEVER_HELD);
    let encoded = round_trip(&never_held);
    assert_eq!(encoded["owner_epoch"], json!(0));
    let decoded: StoreStatus = serde_json::from_value(encoded).expect("never-held epoch");
    assert_eq!(decoded.owner_epoch, Some(OwnerEpoch::NEVER_HELD));

    let mut absent = status();
    absent.owner_epoch = None;
    let encoded = round_trip(&absent);
    assert!(encoded.get("owner_epoch").is_none());
}

// ------------------------------------------------------------------ probes

#[test]
fn readiness_counts_required_rows_for_the_composition() {
    let report = probe(vec![
        probe_row("control.socket", DoctorState::Ok, true, Vec::new()),
        probe_row(
            "control.postgres",
            DoctorState::Unknown,
            true,
            vec![Composition::TeamServer, Composition::HostedServer],
        ),
        probe_row("engine.socket", DoctorState::Blocked, false, Vec::new()),
    ]);
    report.check().expect("probe report");
    assert!(report.not_ready(Composition::IntegratedLocal).is_empty());
    assert_eq!(
        report.not_ready(Composition::TeamServer),
        vec![&id("control.postgres")],
        "unknown is never green"
    );
    let repeated = probe(vec![probe_row(
        "control.socket",
        DoctorState::Ok,
        true,
        vec![Composition::TeamServer, Composition::TeamServer],
    )]);
    assert!(invalid(repeated.check()).contains("twice"));
    let doubled = probe(vec![
        probe_row("control.socket", DoctorState::Ok, true, Vec::new()),
        probe_row("control.socket", DoctorState::Ok, true, Vec::new()),
    ]);
    assert!(invalid(doubled.check()).contains("twice"));

    let row: DoctorRow = probe_row("control.socket", DoctorState::Ok, true, Vec::new()).into();
    assert_eq!(row.id, "control.socket");
    assert_eq!(row.section, "control");
    assert_eq!(row.observed.as_deref(), Some("answers on its socket"));
    assert_eq!(row.evidence, vec!["evidence:probe/1".to_owned()]);
    assert!(row.next.is_none());
}

// ------------------------------------------------------------------ bounds

fn token<const N: usize>(n: usize) -> Token<N> {
    let prefix = n.to_string();
    Token::new(&(prefix.clone() + &"t".repeat(N - prefix.len()))).expect("token")
}

/// The worst case for JSON: every byte doubles when escaped.
fn text<const N: usize>() -> Text<N> {
    Text::new(&"\"".repeat(N)).expect("text")
}

fn full<T, const N: usize>(make: impl Fn(usize) -> T) -> BoundedVec<T, N> {
    BoundedVec::new((0..N).map(make).collect()).expect("full list")
}

fn full_restore_check() -> RestoreCheck {
    RestoreCheck {
        ok: true,
        observed_writer_schema: u64::MAX,
        invariants: full(|n| Invariant {
            id: token(n),
            holds: true,
            observed: Some(text::<LABEL_MAX_BYTES>()),
            expected: Some(text::<LABEL_MAX_BYTES>()),
        }),
        evidence: text::<TEXT_MAX_BYTES>(),
    }
}

fn full_decision() -> DecisionNeeded {
    DecisionNeeded {
        question: text::<TEXT_MAX_BYTES>(),
        options: full::<_, PROMPT_OPTIONS_MAX>(|n| DecisionOption {
            id: token(n),
            label: text::<LABEL_MAX_BYTES>(),
            consequence: text::<TEXT_MAX_BYTES>(),
        }),
    }
}

fn size<T: Serialize>(document: &T) -> usize {
    serde_json::to_vec(document).expect("encode").len()
}

#[test]
fn every_document_fits_its_bound_at_its_worst() {
    // A store id short enough that `<store>@<n>` stays an id.
    let store: Id = Id::new(&"s".repeat(124)).expect("store");
    let steps: Vec<MigrationStep> = (1..=LIST_MAX as u64)
        .map(|to| MigrationStep {
            step_id: step_id(&store, to).expect("step id"),
            from_schema: to - 1,
            to_schema: to,
            kind: StepKind::Data,
            reversible: false,
            irreversible_boundary: to == 1,
            backup_required: true,
            bound: StepBound {
                seconds: Some(u64::MAX),
                bytes: Some(u64::MAX),
                files: Some(u64::MAX),
            },
            before_switch: true,
            serving: Serving::MustStop,
        })
        .collect();
    let mut plan = MigrationPlan {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: store.clone(),
        from_schema: 0,
        to_schema: LIST_MAX as u64,
        steps: BoundedVec::new(steps).expect("steps"),
        preconditions: full(|n| Precondition {
            id: token(n),
            holds: false,
            evidence: text::<TEXT_MAX_BYTES>(),
        }),
        plan_digest: Digest::new(DIGEST).expect("digest"),
    };
    plan.plan_digest = plan.path_digest();
    plan.check().expect("the full plan is valid");

    let long_id = token::<{ hv_contracts::ident::ID_MAX_BYTES }>(0);
    let full_step = StepResult {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: long_id.clone(),
        store_identity: None,
        step_id: long_id.clone(),
        outcome: StepOutcome::NeedsDecision {
            decision: full_decision(),
        },
    };
    let status = StoreStatus {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: long_id.clone(),
        writer_schema: Some(u64::MAX),
        owner_epoch: Some(hv_contracts::ports::store::OwnerEpoch(u64::MAX)),
        content_digest: Some(Digest::new(DIGEST).expect("digest")),
        last_step: Some(full_step.clone()),
        pending: full(token),
        restore_check: Some(full_restore_check()),
    };
    let backup = BackupEvidence {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: long_id.clone(),
        plan_digest: Digest::new(DIGEST).expect("digest"),
        reference: token::<OPAQUE_MAX_BYTES>(0),
        method: BackupMethod::FileCopyAfterTruncate { wal_pages: 0 },
        digest: Some(Digest::new(DIGEST).expect("digest")),
        bytes: Some(u64::MAX),
        restore_check: full_restore_check(),
        excluded: full(token),
    };
    let probe = ProbeReport {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: Some(long_id.clone()),
        rows: full(|n| ProbeRow {
            id: token(n),
            section: token::<NAME_MAX_BYTES>(0),
            state: DoctorState::Degraded,
            desired: Some(text::<LABEL_MAX_BYTES>()),
            installed: Some(text::<LABEL_MAX_BYTES>()),
            observed: Some(text::<LABEL_MAX_BYTES>()),
            usable: Some(text::<LABEL_MAX_BYTES>()),
            evidence: full(token::<OPAQUE_MAX_BYTES>),
            required_for_readiness: true,
            compositions: BoundedVec::new(Composition::ALL.to_vec()).expect("all"),
        }),
    };
    let compat = CompatAnswer {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: long_id.clone(),
        contract_version: u32::MAX,
        contract_ok: true,
        writer_schema: Some(u64::MAX),
        readability: Some(Readability::ReadableWithLoss { lost: full(token) }),
    };
    let refusal = MigrationRefused {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: long_id.clone(),
        op: OpKind::Backup,
        reason: RefusalReason::PreconditionFailed,
        detail: text::<TEXT_MAX_BYTES>(),
    };
    let full_identity = StepResult {
        outcome: StepOutcome::Applied {
            writer_schema: u64::MAX,
        },
        store_identity: Some(StoreIdentityResult {
            store_id: hv_contracts::ports::store::StoreId::new(long_id.as_str()).unwrap(),
            creation: hv_contracts::ports::store::StoreCreation::new(&"f".repeat(32)).unwrap(),
            created: false,
        }),
        ..full_step.clone()
    };
    for (name, bytes, valid) in [
        (
            "step with identity",
            size(&full_identity),
            full_identity.check().is_ok(),
        ),
        ("plan", size(&plan), plan.check().is_ok()),
        ("status", size(&status), status.check().is_ok()),
        ("step", size(&full_step), full_step.check().is_ok()),
        ("backup", size(&backup), backup.check().is_ok()),
        ("probe", size(&probe), probe.check().is_ok()),
        ("compat", size(&compat), compat.check().is_ok()),
        ("refusal", size(&refusal), refusal.check().is_ok()),
    ] {
        eprintln!("worst-case {name}: {bytes} bytes");
        assert!(valid, "the worst-case {name} is a valid document");
        assert!(
            bytes <= MIGRATION_RESULT_MAX_BYTES,
            "{name}: {bytes} bytes exceeds {MIGRATION_RESULT_MAX_BYTES}"
        );
    }

    let apply = MigrationRequest {
        schema: MIGRATION_SCHEMA.to_owned(),
        operation_id: op_id(),
        store: long_id.clone(),
        op: MigrationOp::Apply {
            plan_digest: Digest::new(DIGEST).expect("digest"),
            step_id: long_id.clone(),
            answer: Some(DecisionAnswer {
                option_id: long_id.clone(),
            }),
        },
    };
    let status_request = MigrationRequest {
        op: MigrationOp::Status {
            store_copy: Some(token::<OPAQUE_MAX_BYTES>(0)),
        },
        ..apply.clone()
    };
    let restore_request = MigrationRequest {
        op: MigrationOp::Restore {
            plan_digest: Digest::new(DIGEST).expect("digest"),
            backup: token::<OPAQUE_MAX_BYTES>(0),
        },
        ..apply.clone()
    };
    for (name, request) in [
        ("apply", &apply),
        ("status", &status_request),
        ("restore", &restore_request),
    ] {
        let bytes = size(request);
        eprintln!("worst-case {name} request: {bytes} bytes");
        assert!(
            bytes <= MIGRATION_REQUEST_MAX_BYTES,
            "{name} request: {bytes} bytes"
        );
    }
}

#[test]
fn oversized_input_is_refused_before_parsing() {
    let mut padded = serde_json::to_vec(&request(json!({"kind": "probe"}))).expect("encode");
    decode_request(&padded).expect("a small request");
    padded.resize(MIGRATION_REQUEST_MAX_BYTES + 1, b' ');
    assert!(invalid(decode_request(&padded)).contains("at most"));
    let mut big = serde_json::to_vec(&three_step_plan()).expect("encode");
    big.resize(MIGRATION_RESULT_MAX_BYTES + 1, b' ');
    assert!(invalid(decode_result::<MigrationPlan>(&big)).contains("at most"));
    let too_many = json!({
        "schema": MIGRATION_SCHEMA, "operation_id": OP, "store": STORE,
        "writer_schema": 5, "last_step": null, "restore_check": null,
        "pending": (0..=LIST_MAX).map(|n| format!("p{n}")).collect::<Vec<_>>(),
    });
    assert!(
        decode_result::<StoreStatus>(&serde_json::to_vec(&too_many).expect("encode")).is_err(),
        "a list past its bound is refused while decoding"
    );
}

/// A migration file's digest is the SHA-256 of its text with every `\r\n`
/// read as `\n`, bare lowercase hex: a CRLF checkout digests as an LF one, a
/// lone `\r` is text, and the empty file is the empty string's SHA-256.
#[test]
fn a_migration_digest_reads_crlf_as_lf_in_bare_lowercase_hex() {
    let lf = "CREATE TABLE a (id bigint);\nCREATE TABLE b (id bigint);\n";
    let crlf = lf.replace('\n', "\r\n");
    assert_eq!(migration_sha256(crlf.as_str()), migration_sha256(lf));
    assert_eq!(migration_sha256(crlf.as_bytes()), migration_sha256(lf));
    assert_eq!(
        migration_sha256(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // The plain SHA-256 of the text the helper must hash.
    let plain = |text: &str| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(text.as_bytes()));
    for (text, read_as) in [
        ("a\r\nb", "a\nb"),
        ("a\rb\r\n", "a\rb\n"),
        ("\r\r\n", "\r\n"),
        ("\r\n\r\n", "\n\n"),
        ("a\r", "a\r"),
        ("\n\r", "\n\r"),
    ] {
        assert_eq!(migration_sha256(text), plain(read_as), "{text:?}");
        assert_eq!(
            migration_sha256(text),
            plain(text.replace("\r\n", "\n").as_str()),
            "{text:?}: str::replace's normalisation"
        );
    }
    assert_ne!(migration_sha256("a\rb"), migration_sha256("a\nb"));
    let digest = migration_sha256(lf);
    assert_eq!(digest.len(), 64);
    assert!(
        digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
}

/// The probe's refusal (A5-1; integration's ruling of 19 November 2026):
/// its word's spelling, and each reader answers only its own word.
#[test]
fn a_cutover_refusal_by_the_probe_is_read_by_its_opening_word() {
    assert_eq!(
        CUTOVER_PEER_ADMISSION_UNAVAILABLE,
        "peer_admission_unavailable"
    );
    for (detail, probe, ambiguous) in [
        (
            "peer_admission_unavailable: this host's kernel names no peer program",
            true,
            false,
        ),
        ("peer_admission_unavailable:", true, false),
        (
            "ambiguous_store: source and target have different heads",
            false,
            true,
        ),
        ("peer_admission_unavailable", false, false),
        ("x peer_admission_unavailable: y", false, false),
        ("peer_admission_unavailables: y", false, false),
        ("", false, false),
    ] {
        assert_eq!(
            cutover_refusal_is_peer_admission_unavailable(detail),
            probe,
            "the probe's reader of {detail:?}"
        );
        assert_eq!(
            cutover_refusal_is_ambiguous_store(detail),
            ambiguous,
            "the ambiguous store's reader of {detail:?}"
        );
    }
}

#[test]
fn a_cutover_refusal_past_the_fence_is_read_by_its_opening_word() {
    assert_eq!(CUTOVER_AMBIGUOUS_STORE, "ambiguous_store");
    for (detail, expected) in [
        (
            "ambiguous_store: source and target have different heads",
            true,
        ),
        ("ambiguous_store:", true),
        ("target_exists: the destination store already exists", false),
        ("the store is an ambiguous_store: decide", false),
        ("x ambiguous_store: decide", false),
        ("ambiguous_stores: decide", false),
        ("ambiguous_store", false),
        ("", false),
    ] {
        assert_eq!(
            cutover_refusal_is_ambiguous_store(detail),
            expected,
            "OBSERVED another reading of {detail:?}; EXPECTED {expected}"
        );
    }
}

/// Row 5a-17 C2 (rocket-review's final word): ONE rule names an owner's backup
/// copy, called by the owner that writes it and by the activation that checks
/// it. Its form is fixed, and nothing in it can leave the backup folder.
#[test]
fn an_owners_backup_copy_has_one_form_and_never_leaves_its_folder() {
    let home = std::path::Path::new("/h");
    let op = OperationId::new("01927d1e-6f6a-7b3c-8d4e-5f6a7b8c9d0e").expect("an operation id");
    let store = Id::new("inference-sqlite").expect("a store");
    assert_eq!(
        owner_backup_copy(home, "throttle", &op, &store),
        Ok(std::path::PathBuf::from(
            "/h/state/throttle/backup/01927d1e-6f6a-7b3c-8d4e-5f6a7b8c9d0e/inference-sqlite.sqlite"
        ))
    );
    for bad in [
        "",
        "..",
        "a/b",
        "a\u{1}b",
        "Throttle",
        "a.b",
        &"a".repeat(65),
    ] {
        assert_eq!(
            owner_backup_copy(home, bad, &op, &store),
            Err(BackupPathError::StateDir),
            "state dir {bad:?}"
        );
    }
    for bad in ["..", "a/b", "a.b", "store.sqlite", "UPPER", &"s".repeat(65)] {
        let store = Id::new(bad).expect("an id the token alphabet takes");
        assert_eq!(
            owner_backup_copy(home, "throttle", &op, &store),
            Err(BackupPathError::Store),
            "store {bad:?}"
        );
    }
}

/// VIBE-4031, option (b): an owner's backup is ONE plaintext file at
/// [`owner_backup_copy`], and one byte rule judges it, for the owner that
/// writes it and the activation that proves it. The fixtures are one WAL
/// store with a write left in its WAL, copied four ways by a managed job
/// (integration-335e20d9ee78-b4031cap): a raw copy of the main file misses
/// that write and is refused by its journal-mode bytes; VACUUM INTO stands
/// alone and passes. A copy taken after a TRUNCATE checkpoint, or by the
/// online backup API, keeps the WAL bytes of the store it came from, so its
/// owner sets the copy's journal mode to DELETE before it digests it.
#[test]
fn an_owners_backup_copy_is_one_file_that_stands_alone() {
    let raw = include_bytes!("fixtures/backup/raw-wal-copy.sqlite");
    let vacuumed = include_bytes!("fixtures/backup/vacuum-into.sqlite");
    assert_eq!(
        sqlite_copy_form(raw),
        Err(CopyFormRefusal::JournalMode),
        "OBSERVED a raw copy of a WAL store judged as a copy; EXPECTED it refused by its journal-mode bytes"
    );
    for (name, copy) in [
        (
            "truncate-copy",
            &include_bytes!("fixtures/backup/truncate-copy.sqlite")[..],
        ),
        (
            "backup-api",
            &include_bytes!("fixtures/backup/backup-api.sqlite")[..],
        ),
    ] {
        assert_eq!(
            sqlite_copy_form(copy),
            Err(CopyFormRefusal::JournalMode),
            "{name}"
        );
    }
    assert_eq!(
        sqlite_copy_form(vacuumed),
        Ok(SqliteCopy {
            page_size: 512,
            pages: 6
        })
    );

    let edited = |at: usize, with: &[u8]| {
        let mut copy = vacuumed.to_vec();
        copy[at..at + with.len()].copy_from_slice(with);
        copy
    };
    assert_eq!(
        sqlite_copy_form(&vacuumed[..99]),
        Err(CopyFormRefusal::NotSqlite)
    );
    assert_eq!(
        sqlite_copy_form(&edited(0, b"SQLite format 4")),
        Err(CopyFormRefusal::NotSqlite)
    );
    for size in [0_u16, 256, 1000, 513] {
        assert_eq!(
            sqlite_copy_form(&edited(16, &size.to_be_bytes())),
            Err(CopyFormRefusal::PageSize),
            "page size {size}"
        );
    }
    assert_eq!(
        sqlite_copy_form(&edited(18, &[2, 1])),
        Err(CopyFormRefusal::JournalMode)
    );
    assert_eq!(
        sqlite_copy_form(&edited(18, &[1, 2])),
        Err(CopyFormRefusal::JournalMode)
    );
    assert_eq!(
        sqlite_copy_form(&vacuumed[..vacuumed.len() - 1]),
        Err(CopyFormRefusal::Length)
    );
    let mut longer = vacuumed.to_vec();
    longer.extend_from_slice(&[0; 512]);
    assert_eq!(sqlite_copy_form(&longer), Err(CopyFormRefusal::Length));
    assert_eq!(
        sqlite_copy_form(&edited(92, &99_u32.to_be_bytes())),
        Err(CopyFormRefusal::PageCountStale)
    );
    // A page size of 1 in the header is 65536.
    let mut big = vec![0_u8; 65536];
    big[..100].copy_from_slice(&vacuumed[..100]);
    big[16..18].copy_from_slice(&1_u16.to_be_bytes());
    big[28..32].copy_from_slice(&1_u32.to_be_bytes());
    assert_eq!(
        sqlite_copy_form(&big),
        Ok(SqliteCopy {
            page_size: 65536,
            pages: 1
        })
    );
}
