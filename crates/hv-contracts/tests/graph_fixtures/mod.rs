//! Fixtures for the `hv-contracts::graph` tests: one valid fact per kind,
//! a store, a seal and the bounded values they use.
//!
//! The ids, names and digests are illustrative fixture values, not defaults
//! of anything.
#![allow(dead_code)]

use hv_contracts::build::job::JobId;
use hv_contracts::eval::{DispositionWord, Outcome, RejectCategory};
use hv_contracts::graph::fact::*;
use hv_contracts::graph::seal::{
    Completeness, ContentVersion, EngineDeployment, ProjectionSeal, ProviderVersion, ReadToken,
    Watermark,
};
use hv_contracts::graph::spelling::is_canonical_spelling;
use hv_contracts::graph::vocab::*;
use hv_contracts::ident::{
    BoundedVec, Digest, Generation, Id, Name, Opaque, OperationId, Revision, ShortText,
};
use hv_contracts::identity::{
    GrantSubject, MembershipRole, PrincipalKind, PrincipalRef, SubjectKind,
};
use hv_contracts::model::WireEnum;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::checkout::GitObjectId;
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::inference::{
    AttemptCostBasis, CatalogRevision, CostBasisKind, ReplayDispositionWord, Usage,
};
use hv_contracts::ports::store::{
    Generation as StoreGeneration, OutboxCursor, OutboxFact, OwnerEpoch,
    Revision as CommitRevision, StoreId, StoreIdentity,
};
use hv_contracts::ports::work::{AttemptId, RunAttemptId};
use hv_contracts::run_receipt::{AttemptState, JobPurpose, JobState, LineCost, UnknownReason};

/// A fixed source time: 8 November 2026, 14:01 UTC.
pub const T0: u64 = 1_762_610_460_000;
/// A UUIDv7 operation id.
pub const OPERATION: &str = "01890a5d-ac96-774b-bcce-b302099a8057";
/// A Rocket! native session id.
pub const SESSION: &str = "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA";

pub fn id(text: &str) -> Id {
    Id::new(text).expect("fixture id")
}

pub fn name(text: &str) -> Name {
    Name::new(text).expect("fixture name")
}

pub fn cursor(text: &str) -> OutboxCursor {
    OutboxCursor::new(text).expect("fixture cursor")
}

/// A git object id of 40 copies of `c`.
pub fn git(c: char) -> GitObjectId {
    GitObjectId::parse(&c.to_string().repeat(40)).expect("fixture object id")
}

/// A payload digest of 64 copies of `c`.
pub fn digest(c: char) -> Digest {
    Digest::new(&format!("sha256:{}", c.to_string().repeat(64))).expect("fixture digest")
}

pub fn store() -> StoreIdentity {
    StoreIdentity {
        creation: hv_contracts::ports::store::StoreCreation::new(
            "0123456789abcdef0123456789abcdef",
        )
        .unwrap(),
        store_id: StoreId::new("hv-control-1").expect("fixture store id"),
        incarnation: StoreGeneration(1),
        owner_epoch: OwnerEpoch(1),
    }
}

/// `fact` as an outbox fact at `at`: its id, the cursor, a commit and its
/// canonical body.
pub fn outbox(fact: &GraphFact, at: &str) -> OutboxFact {
    OutboxFact {
        fact_id: fact.fact_id.clone(),
        cursor: cursor(at),
        commit: CommitRevision(9),
        body: encode(fact).expect("a fixture fact encodes"),
    }
}

/// The authority of the sample feed gap's emitting store: Reactor, the
/// first exporter.
pub const GAP_AUTHORITY: Authority = Authority::Reactor;

/// The sample feed gap: Reactor's build receipts 100 to 180 were pruned
/// before export, losing jobs and artifacts.
pub fn feed_gap() -> FeedGapPayload {
    FeedGapPayload {
        source: ShortText::new("build_receipts").expect("fixture source"),
        from: Some(Opaque::new("receipt:100").expect("fixture position")),
        to: Some(Opaque::new("receipt:180").expect("fixture position")),
        reason: FeedGapReason::SourcePruned,
        families: BoundedVec::new(vec![RecordFamily::BuildJob, RecordFamily::BuildArtifact])
            .expect("fixture families"),
    }
}

pub fn principal() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::Person, "u-1", "org-1").expect("fixture principal")
}

/// Every identity present: every typed field and every pending home.
pub fn all_ids() -> FactIds {
    let pending = RequiredId::ALL
        .iter()
        .copied()
        .filter(|home| home.is_pending_home())
        .map(|home| PendingId {
            home,
            id: pending_id(home),
        })
        .collect();
    FactIds {
        operation_id: Some(OperationId::new(OPERATION).expect("fixture operation id")),
        run_attempt: Some(RunAttemptId::parse("ra-0001#1").expect("fixture run attempt")),
        attempt: Some(AttemptId("at-0001".to_owned())),
        principal: Some(principal()),
        session: Some(NativeSessionId::parse(SESSION).expect("fixture session")),
        turn: Some(id("turn-1")),
        catalog_revision: Some(CatalogRevision(7)),
        job: Some(JobId::new("job-0001").expect("fixture job id")),
        pending: BoundedVec::new(pending).expect("fixture pending ids"),
    }
}

fn pending_id(home: RequiredId) -> Id {
    match home {
        RequiredId::ContextSnapshot => {
            id("sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
        }
        RequiredId::ContextItemRevision => id("ctxi:item-1@3"),
        RequiredId::ContextSpan => id("ctxs:item-1@3#byte:0-4"),
        RequiredId::ContextView => id("ctxv:view-1"),
        RequiredId::RecallReceipt => id("ctxr:receipt-1"),
        RequiredId::AccessScope => id("ctxa:scope-class-1"),
        _ => id(&format!("{home}-1")),
    }
}

/// Remove `missing` from `ids`.
pub fn without(mut ids: FactIds, missing: RequiredId) -> FactIds {
    match missing {
        RequiredId::OperationId => ids.operation_id = None,
        RequiredId::RunAttempt => ids.run_attempt = None,
        RequiredId::Attempt => ids.attempt = None,
        RequiredId::Principal => ids.principal = None,
        RequiredId::Session => ids.session = None,
        RequiredId::Turn => ids.turn = None,
        RequiredId::CatalogRevision => ids.catalog_revision = None,
        RequiredId::Job => ids.job = None,
        home => {
            let kept = ids
                .pending
                .iter()
                .filter(|pending| pending.home != home)
                .cloned()
                .collect();
            ids.pending = BoundedVec::new(kept).expect("fewer pending ids");
        }
    }
    ids
}

/// The first family whose node is `node`.
pub fn family_of(node: NodeKind) -> RecordFamily {
    RecordFamily::ALL
        .iter()
        .copied()
        .find(|family| family.node() == Some(node))
        .unwrap_or_else(|| panic!("no family has node {node}"))
}

/// A sample payload of `shape`.
pub fn payload(shape: PayloadShape) -> FactPayload {
    match shape {
        PayloadShape::None => FactPayload::None {},
        PayloadShape::Commission => FactPayload::Commission(CommissionPayload {
            task: Some(id("task-1")),
            spec_digest: Some(digest('a')),
            base: Some(git('b')),
        }),
        PayloadShape::RunAttempt => FactPayload::RunAttempt(RunAttemptPayload {
            number: 1,
            state: AttemptState::Running,
        }),
        PayloadShape::WorkAttempt => FactPayload::WorkAttempt(WorkAttemptPayload {
            state: AttemptState::Completed,
            tool: Some(name("read")),
            arguments_digest: Some(digest('c')),
        }),
        PayloadShape::WorkJob => FactPayload::WorkJob(WorkJobPayload {
            purpose: JobPurpose::Build,
        }),
        PayloadShape::Candidate => FactPayload::Candidate(CandidatePayload {
            candidate: git('d'),
            base: Some(git('b')),
        }),
        PayloadShape::Verdict => FactPayload::Verdict(VerdictPayload {
            case: id("case-1"),
            outcome: Outcome::Pass,
            candidate: git('d'),
            base: git('b'),
        }),
        PayloadShape::Disposition => FactPayload::Disposition(DispositionPayload {
            decision: DispositionWord::Rejected,
            candidate: git('d'),
            category: Some(RejectCategory::NeedsRevision),
        }),
        PayloadShape::Grant => FactPayload::Grant(GrantPayload {
            subject: GrantSubject::new(SubjectKind::Team, "team-1", "org-1")
                .expect("fixture subject"),
            scope: name("read"),
            expires_at_unix_ms: None,
        }),
        PayloadShape::Membership => FactPayload::Membership(MembershipPayload {
            role: Some(MembershipRole::Member),
        }),
        PayloadShape::InferenceCall => FactPayload::InferenceCall(InferenceCallPayload {
            model: Some(name("fable")),
            request_class: None,
            route: Some(name("direct")),
        }),
        PayloadShape::InferenceAttempt => FactPayload::InferenceAttempt(InferenceAttemptPayload {
            provider: Some(name("anthropic")),
            cost: LineCost::Unknown {
                reason: UnknownReason::PendingSettlement,
            },
            capacity: AttemptCostBasis {
                basis: CostBasisKind::Paid,
                allocated_fee: None,
                quota_movement: Default::default(),
            },
        }),
        PayloadShape::InferenceUsage => FactPayload::InferenceUsage(InferenceUsagePayload {
            tokens: Usage {
                input_tokens: Some(10),
                output_tokens: Some(5),
                ..Usage::default()
            },
            cost: LineCost::Settled {
                micros: MicroDollars(1_200),
            },
            tariff_revision: Some(name("tariff-2026-11")),
        }),
        PayloadShape::InferenceCache => FactPayload::InferenceCache(InferenceCachePayload {
            outcome: CacheOutcome::Hit,
            read_tokens: Some(8),
            write: BoundedVec::new(vec![
                CacheWrite {
                    lifetime_s: 300,
                    tokens: 12,
                },
                CacheWrite {
                    lifetime_s: 3_600,
                    tokens: 4,
                },
            ])
            .expect("fixture cache writes"),
        }),
        PayloadShape::RequestRefused => FactPayload::RequestRefused(RequestRefusedPayload {
            stage: RequestRefusalStage::Admission,
            reason: name("pool_refused"),
        }),
        PayloadShape::MoneyHold => FactPayload::MoneyHold(MoneyHoldPayload {
            held: MicroDollars(5_000),
            settlement: None,
            release: None,
        }),
        PayloadShape::Reasoning => FactPayload::Reasoning(ReasoningPayload {
            disposition: ReplayDispositionWord::Sent,
            served_model: Some(name("fable")),
        }),
        PayloadShape::ContextSnapshot => FactPayload::ContextSnapshot(ContextSnapshotPayload {
            owner_watermarks: BoundedVec::new(vec![ContextWatermark {
                owner: name("owner-1"),
                cursor: id("cursor-1"),
            }])
            .expect("fixture watermarks"),
            completeness: ContextSnapshotCompleteness::Complete,
            retention_hold_references: BoundedVec::new(vec![id("hold-1")]).expect("fixture holds"),
            snapshot_digest: digest('e'),
        }),
        PayloadShape::ContextItemRevision => {
            FactPayload::ContextItemRevision(ContextItemRevisionPayload {
                kind: ContextItemKind::Document,
                source_owner: name("owner-1"),
                source_record: Some(id("record-1")),
                source_revision: Some(Revision(3)),
                content_digest: digest('a'),
                trust_class: ContextTrustClass::Observed,
                observed_at_unix_ms: T0,
                valid_at_unix_ms: Some(T0),
                retention_class: ContextRetentionClass::Standard,
                coverage: ContextCoverage::Complete,
                recipe: Some(name("recipe-1")),
                recipe_revision: Some(Revision(1)),
                transformation_model_revision: Some(name("model-1")),
                omissions: BoundedVec::new(vec![id("omission-1")]).expect("fixture omissions"),
            })
        }
        PayloadShape::ContextSpan => FactPayload::ContextSpan(ContextSpanPayload {
            range_kind: ContextRangeKind::Byte,
            start: 0,
            end: 4,
            span_digest: digest('b'),
        }),
        PayloadShape::ContextView => FactPayload::ContextView(ContextViewPayload {
            principal: principal(),
            role: ContextViewRole::Agent,
            purpose: ContextViewPurpose::Task,
            budget_setting_id: id("budget-1"),
            recipe_revision: Revision(1),
            refresh_predecessor: None,
        }),
        PayloadShape::RecallReceipt => FactPayload::RecallReceipt(RecallReceiptPayload {
            scope_reference: id("scope-1"),
            source_cut: id("source-cut-1"),
            index_cut: id("index-cut-1"),
            ranking_revision: Revision(1),
            unavailable_categories: BoundedVec::new(vec![ContextUnavailableCategory::Missing])
                .expect("fixture unavailable categories"),
            truncation: false,
        }),
        PayloadShape::ContextInjection => FactPayload::ContextInjection(ContextInjectionPayload {
            manifest: digest('e'),
            tokens: Some(900),
        }),
        PayloadShape::ProfileSelection => FactPayload::ProfileSelection(ProfileSelectionPayload {
            profile_revision: Some(Revision(2)),
        }),
        PayloadShape::ReplayReport => FactPayload::ReplayReport(ReplayReportPayload {
            carried: 2,
            lowered: 1,
        }),
        PayloadShape::Attention => FactPayload::Attention(AttentionPayload {
            reason: name("needs_input"),
        }),
        PayloadShape::BuildJob => FactPayload::BuildJob(BuildJobPayload {
            purpose: Some(JobPurpose::Verification),
            state: JobState::Passed,
            exit_code: Some(0),
            source_revision: Some(git('d')),
        }),
        PayloadShape::Artifact => FactPayload::Artifact(ArtifactPayload {
            digest: digest('f'),
            bytes: 1_024,
        }),
        PayloadShape::EvalRun => FactPayload::EvalRun(EvalRunPayload {
            case: id("case-1"),
            candidate: git('d'),
            base: git('b'),
        }),
        PayloadShape::Publication => FactPayload::Publication(PublicationPayload {
            provider: id("svc-work"),
            partition: id("shard-00"),
            batch: digest('7'),
            facts: 12,
        }),
        PayloadShape::SealRecord => FactPayload::SealRecord(SealRecordPayload {
            seal: digest('8'),
            domain: domain(),
            sources: 2,
        }),
        PayloadShape::Rebuild => FactPayload::Rebuild(RebuildPayload {
            cause: RebuildCause::ResyncRequired,
        }),
        PayloadShape::MaintenanceJob => FactPayload::MaintenanceJob(MaintenanceJobPayload {
            purpose: MaintenancePurpose::Rebuild,
        }),
        PayloadShape::FeedGap => FactPayload::FeedGap(feed_gap()),
        PayloadShape::ResourceGeneration => {
            FactPayload::ResourceGeneration(ResourceGenerationPayload {
                observed: Generation(4),
                desired: Some(Generation(5)),
            })
        }
    }
}

/// The sample subject id of a fact of `kind`: store-prefixed for a money
/// hold, `<request>/a<ordinal>` for a delivery attempt, the [`feed_gap_id`]
/// of [`feed_gap`] for a feed gap, the canonical spelling of [`all_ids`]'
/// identity for a family keyed by one, `subj-0001` otherwise.
pub fn subject_id(kind: FactKind) -> String {
    match kind {
        FactKind::FeedGapRecorded => feed_gap().subject(GAP_AUTHORITY).id.as_str().to_owned(),
        FactKind::MoneyHoldPlaced | FactKind::MoneyHoldSettled | FactKind::MoneyHoldReleased => {
            "reservation:subj-0001".to_owned()
        }
        FactKind::InferenceAttemptRecorded => inference_attempt_id("request-1", 7),
        _ => kind
            .row()
            .subject_key()
            .map_or_else(|| "subj-0001".to_owned(), spelled),
    }
}

/// The canonical spelling of [`all_ids`]' identity `key`.
pub fn spelled(key: RequiredId) -> String {
    all_ids()
        .canonical_subject(key)
        .expect("all_ids carries every keying identity")
        .expect("a fixture spelling fits an id")
        .as_str()
        .to_owned()
}

/// The sample id of a ref target of `family`: `target-0001` when that is a
/// canonical spelling of the family's identity, the spelling of
/// [`all_ids`]' identity otherwise.
pub fn target_id(family: RecordFamily) -> String {
    match family.keyed_by() {
        Some(key) if !is_canonical_spelling(key, "target-0001") => spelled(key),
        _ => "target-0001".to_owned(),
    }
}

/// The sample payload of `kind`: its shape's sample, with a money hold's
/// settlement or release for its transition.
pub fn payload_for(kind: FactKind) -> FactPayload {
    let mut payload = payload(kind.row().payload);
    if let FactPayload::MoneyHold(hold) = &mut payload {
        match kind {
            FactKind::MoneyHoldSettled => {
                hold.settlement = Some(HoldSettlement {
                    settled: LineCost::Settled {
                        micros: MicroDollars(4_200),
                    },
                    finality: Finality::Provisional,
                    tariff_revision: Some(name("tariff-2026-11")),
                });
            }
            FactKind::MoneyHoldReleased => hold.release = Some(ReleaseReason::Swept),
            _ => {}
        }
    }
    payload
}

/// The sample sequence of `rule`.
pub fn sequence(rule: SequenceRule) -> Sequence {
    match rule {
        SequenceRule::Revision => Sequence::Revision(Revision(3)),
        SequenceRule::Occurrence => Sequence::Occurrence(7),
    }
}

/// A valid fact of `kind`: its row's family, sequence and payload, one ref
/// per ref edge, every identity, and its own `fact_id`. A feed gap is
/// [`feed_gap`] under [`GAP_AUTHORITY`], at occurrence 1.
pub fn fact(kind: FactKind) -> GraphFact {
    let row = kind.row();
    let (subject, sequence) = match kind {
        FactKind::FeedGapRecorded => (feed_gap().subject(GAP_AUTHORITY), Sequence::Occurrence(1)),
        _ => (
            Subject::new(row.family, &subject_id(kind)).expect("fixture subject"),
            sequence(row.sequence),
        ),
    };
    let refs = row
        .edges
        .iter()
        .filter(|rule| rule.to == Endpoint::Ref)
        .map(|rule| {
            let family = family_of(rule.edge.endpoints().1);
            FactRef {
                edge: rule.edge,
                target: Subject::new(family, &target_id(family)).expect("fixture target"),
            }
        })
        .collect();
    GraphFact {
        vocab: GRAPH_VOCAB_REVISION,
        kind,
        fact_id: fact_id(kind, &subject, sequence),
        subject,
        sequence,
        refs: BoundedVec::new(refs).expect("fixture refs"),
        ids: all_ids(),
        source_at_unix_ms: T0,
        domain: domain(),
        payload: payload_for(kind),
    }
}

/// `fact` with its `fact_id` recomputed after an identity change.
pub fn rekeyed(mut fact: GraphFact) -> GraphFact {
    fact.fact_id = fact.expected_fact_id();
    fact
}

/// The fixture's access domain: one Just me installation.
pub fn domain() -> AccessDomain {
    AccessDomain {
        scope: DomainScope::Personal,
        id: id("install-1"),
    }
}

pub fn read_token() -> ReadToken {
    ReadToken::new("glt1.0000000000000001").expect("fixture read token")
}

pub fn deployment() -> EngineDeployment {
    EngineDeployment {
        service_id: id("hv-install-1"),
        engine_digest: digest('9'),
    }
}

/// A sealed projection over two sources: one tail read, one snapshot.
pub fn seal() -> ProjectionSeal {
    let mut seal = ProjectionSeal {
        domain: domain(),
        watermarks: BoundedVec::new(vec![
            Watermark {
                authority: Authority::Service,
                store: Some(store()),
                cursor: Some(cursor("000042")),
                completeness: Completeness::TailThrough,
                lost_families: BoundedVec::empty(),
            },
            Watermark {
                authority: Authority::Throttle,
                // No Throttle coverage is claimed: hv-inference has no
                // outbox and no incarnation yet, so the source has never
                // been read and names no store.
                store: None,
                cursor: None,
                completeness: Completeness::NotStarted,
                lost_families: BoundedVec::empty(),
            },
            Watermark {
                authority: Authority::Reactor,
                store: Some(StoreIdentity {
                    creation: hv_contracts::ports::store::StoreCreation::new(
                        "0123456789abcdef0123456789abcdef",
                    )
                    .unwrap(),
                    store_id: StoreId::new("reactor-jobs-1").expect("fixture store id"),
                    incarnation: StoreGeneration(1),
                    owner_epoch: OwnerEpoch(3),
                }),
                cursor: Some(cursor("reactor-seq:77")),
                completeness: Completeness::SnapshotComplete,
                lost_families: BoundedVec::empty(),
            },
        ])
        .expect("fixture watermarks"),
        content_versions: BoundedVec::new(vec![ContentVersion {
            provider: id("svc-work"),
            partition: id("shard-00"),
            version: ProviderVersion::new("v-17").expect("fixture version"),
        }])
        .expect("fixture versions"),
        projector_revision: name("projector-1"),
        schema_revision: GRAPH_VOCAB_REVISION,
        deployment: deployment(),
        read_token: read_token(),
        purge_generation: Generation(0),
        authorization_revision: Revision(5),
        // A seal written before the seal's time existed: no age.
        sealed_at_unix_ms: None,
        digest: digest('0'),
    };
    seal.digest = seal.compute_digest();
    seal
}
