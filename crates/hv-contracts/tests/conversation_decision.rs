//! The Lanes-owned decision documents of `hv_contracts::conversation`: the
//! routing block and its `lanes.routing/1` sibling, the
//! `command.inbox.reassign` payload, the lane identity's single home and the
//! decisions-index row (LNS-FR-15, LNS-FR-16, LNS-FR-18; owner-decisions
//! plan G1, G3 and G8; the service's decisions-index contract).
//!
//! - The accepted fixtures under `tests/fixtures/decision/accepted/` are
//!   exactly what the builders below render (`HV_CONFORMANCE_BLESS=1`
//!   rewrites them; `HV_CONFORMANCE_OUT=<dir>` copies them to
//!   `<dir>/decision-accepted/`), each decodes to its builder's value,
//!   re-encodes to its own bytes and validates against the export.
//! - The refused fixtures under `tests/fixtures/decision/refused/` are hand
//!   written, and each is refused for exactly the reason [`REFUSED`] names:
//!   a routing rule, a row rule, a decode refusal or a revision conflict. A
//!   decode refusal is refused by the export too; a rule refusal has a
//!   valid shape.
//! - The export under `schema/conversation/decision/` is exactly what
//!   `decision_schema::documents` renders (`HV_SCHEMA_BLESS=1` rewrites it;
//!   `HV_SCHEMA_OUT=<dir>` copies it to `<dir>/conversation-decision/`) and
//!   stays inside the lanes2 subset.
//! - The publish id is pinned: its input bytes and its digest are literals
//!   computed outside this crate.
//!
//! The routing fixtures are judged in one context: the prompt offers
//! `allow_once`, `allow_always` and `deny`; the policy path is
//! `coordinator:hypervibe` after 600 s, then `fleet` 1200 s later, under a
//! 3600 s cap; the validating host is `host-a`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use hv_contracts::conversation::envelope::{
    ALLOW_ALWAYS, Audience, Authority, ESCALATION_STEPS_MAX, EscalationPolicy, EscalationStep,
    Fallback, InboxReassign, LaneIdentity, LaneLink, LinearRef, Link, ROUTING_SCHEMA, RoutedPrompt,
    Routing, RoutingContext, RoutingInvalid, is_role_address,
};
use hv_contracts::conversation::index::{
    self, AnsweredVia, CloseCause, DecisionKind, INDEX_NOTE_MAX_BYTES,
    INDEX_OPTION_LABEL_MAX_BYTES, INDEX_ROW_INVALID, INDEX_ROW_MAX_BYTES, INDEX_ROW_TOO_LARGE,
    INDEX_TITLE_MAX_BYTES, INDEX_UNAVAILABLE, IndexKey, IndexOption, IndexRow, IndexRowError,
    IndexRowInvalid, Note, OptionLabel, OptionRole, Phase, Publisher, REVISION_CONFLICT, Republish,
    Title, clip, judge_republish,
};
use hv_contracts::conversation::schema as decision_schema;
use hv_contracts::ident::{
    BoundedVec, Id, Label, Limit, Name, PROMPT_OPTIONS_MAX, PROMPT_QUESTIONS_MAX, Text,
    is_token_byte,
};
use hv_contracts::identity::{GrantSubject, SubjectKind};
use hv_contracts::model::WireEnum;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

// ------------------------------------------------------------ the values

/// When the fixture rows were observed: 9 November 2026, 14:53:20 UTC.
const OBSERVED_UNIX_MS: u64 = 1_762_700_000_000;
/// When the fixture items first opened, and when their revision was made.
const OPENED_UNIX_MS: u64 = 1_762_699_000_000;
const REVISION_UNIX_MS: u64 = 1_762_699_500_000;
/// The routed fixture's deadline.
const DEADLINE_UNIX_MS: u64 = 1_762_703_600_000;
/// The options the fixture prompts offer.
const OPTIONS: [&str; 3] = ["allow_once", ALLOW_ALWAYS, "deny"];
/// The validating host.
const THIS_HOST: &str = "host-a";

fn id(text: &str) -> Id {
    Id::new(text).expect("fixture id")
}

fn name(text: &str) -> Name {
    Name::new(text).expect("fixture name")
}

fn seconds(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).expect("fixture seconds")
}

fn positive(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).expect("fixture value")
}

fn lane() -> LaneIdentity {
    LaneIdentity::new("lanes", "hypervibe", "rocket").expect("fixture lane")
}

fn role(text: &str) -> Audience {
    Audience::role(text).expect("fixture role")
}

fn subject(kind: SubjectKind, id: &str) -> Audience {
    Audience::Subject(GrantSubject::new(kind, id, "acme").expect("fixture subject"))
}

fn step(audience: &str, after_s: u32) -> EscalationStep {
    EscalationStep {
        audience: role(audience),
        after_s: seconds(after_s),
    }
}

fn steps(list: Vec<EscalationStep>) -> BoundedVec<EscalationStep, ESCALATION_STEPS_MAX> {
    BoundedVec::new(list).expect("fixture path")
}

fn policy() -> EscalationPolicy {
    EscalationPolicy::new(
        vec![step("coordinator:hypervibe", 600), step("fleet", 1200)],
        seconds(3600),
    )
    .expect("the fixture policy")
}

fn context(policy: &EscalationPolicy) -> RoutingContext<'_> {
    RoutingContext {
        options: &OPTIONS,
        policy,
        this_host: Some(THIS_HOST),
    }
}

/// A host item routed to a team, escalating along the whole policy path.
fn routed() -> Routing {
    Routing {
        audience: subject(SubjectKind::Team, "core"),
        deadline_unix_ms: Some(positive(DEADLINE_UNIX_MS)),
        escalation: steps(vec![
            step("coordinator:hypervibe", 600),
            step("fleet", 1200),
        ]),
        escalation_cap_s: Some(seconds(3600)),
        fallback: Fallback::Option(id("deny")),
        authority: Authority::Host(id(THIS_HOST)),
        link: Link::Lane(LaneLink {
            lane: lane(),
            host: id(THIS_HOST),
        }),
        mirror: Some(LinearRef {
            issue: name("BEY-7598"),
        }),
    }
}

/// An engine item for one person that keeps waiting and never escalates.
fn keep_waiting() -> Routing {
    Routing {
        audience: subject(SubjectKind::Person, "christian"),
        deadline_unix_ms: None,
        escalation: BoundedVec::empty(),
        escalation_cap_s: None,
        fallback: Fallback::KeepWaiting,
        authority: Authority::Engine(id("sess-01")),
        link: Link::Route("/w/hypervibe/rocket".try_into().expect("route")),
        mirror: None,
    }
}

/// A service item for a coordinator that escalates sooner than policy.
fn service() -> Routing {
    Routing {
        audience: role("coordinator:hypervibe"),
        deadline_unix_ms: Some(positive(DEADLINE_UNIX_MS)),
        escalation: steps(vec![step("coordinator:hypervibe", 300)]),
        escalation_cap_s: None,
        fallback: Fallback::KeepWaiting,
        authority: Authority::Service,
        link: Link::Route("/w/hypervibe".try_into().expect("route")),
        mirror: None,
    }
}

fn title(value: &str) -> Title {
    Title::new(value).expect("fixture title")
}

fn note(value: &str) -> Note {
    Note::new(value).expect("fixture note")
}

fn option(option_id: &str, label: &str, role: Option<OptionRole>) -> IndexOption {
    IndexOption {
        option_id: id(option_id),
        label: Some(OptionLabel::new(label).expect("fixture label")),
        role,
    }
}

/// An engine row's option: no label (5c-1b).
fn bare_option(option_id: &str, role: Option<OptionRole>) -> IndexOption {
    IndexOption {
        option_id: id(option_id),
        label: None,
        role,
    }
}

fn options(list: Vec<IndexOption>) -> BoundedVec<IndexOption, PROMPT_OPTIONS_MAX> {
    BoundedVec::new(list).expect("fixture options")
}

fn questions(count: u32) -> Limit<PROMPT_QUESTIONS_MAX> {
    Limit::new(count).expect("fixture question count")
}

fn phase_of(close: Option<CloseCause>) -> Phase {
    if close.is_some() {
        Phase::Closed
    } else {
        Phase::Open
    }
}

fn host_key() -> IndexKey {
    IndexKey::Host {
        lane: lane(),
        prompt: id("p-0001"),
    }
}

/// A full host row: a permission routed to a team, open or closed.
fn host_row(close: Option<CloseCause>, observed_at_unix_ms: u64) -> IndexRow {
    IndexRow {
        key: host_key(),
        revision: positive(3),
        lane: None,
        lane_label: Some(Label::new("rocket").expect("label")),
        host_id: Some(id(THIS_HOST)),
        kind: DecisionKind::Permission,
        title: Some(title("Run the migration against main?")),
        question_count: questions(1),
        options: options(vec![
            option("allow_once", "Allow once", Some(OptionRole::Approve)),
            option(ALLOW_ALWAYS, "Allow always", Some(OptionRole::Approve)),
            option("deny", "Deny", Some(OptionRole::Reject)),
        ]),
        recommended: Some(id("allow_once")),
        blocks: Some(note("The deploy of 4f2a91c waits on the answer.")),
        undoable: Some(false),
        effect: Some(note("If you approve: main moves to 4f2a91c")),
        expires_at_unix_ms: Some(positive(DEADLINE_UNIX_MS)),
        routing: Some(routed()),
        phase: phase_of(close),
        close_cause: close,
        answered_via: None,
        option_id: None,
        superseded_by: None,
        opened_at_unix_ms: OPENED_UNIX_MS,
        revision_at_unix_ms: REVISION_UNIX_MS,
        observed_at_unix_ms,
    }
}

/// The same host item answered at the desk, at the revision it was open at.
fn answered_row() -> IndexRow {
    IndexRow {
        answered_via: Some(AnsweredVia::Desk),
        option_id: Some(id("allow_once")),
        ..host_row(Some(CloseCause::Answered), OBSERVED_UNIX_MS + 42_000)
    }
}

/// A host item with no routing block: lane-local.
fn lane_local() -> IndexRow {
    IndexRow {
        key: IndexKey::Host {
            lane: lane(),
            prompt: id("p-0003"),
        },
        revision: positive(1),
        kind: DecisionKind::Question,
        title: Some(title("Which branch should the fix land on?")),
        options: options(vec![
            option("tools-e2e", "tools-e2e", None),
            option("main", "main", None),
        ]),
        recommended: None,
        blocks: None,
        undoable: None,
        effect: None,
        expires_at_unix_ms: None,
        routing: None,
        ..host_row(None, OBSERVED_UNIX_MS)
    }
}

/// A host item that asks for free input: no options, answered in the lane.
fn input_row() -> IndexRow {
    IndexRow {
        key: IndexKey::Host {
            lane: lane(),
            prompt: id("p-0004"),
        },
        kind: DecisionKind::Input,
        title: Some(title("Describe the failing test.")),
        options: BoundedVec::empty(),
        ..lane_local()
    }
}

/// A full engine row: a Work result of an engine Lanes launched. It carries
/// no request text (5c-1b): no title, no option label, no `blocks` and no
/// `effect`.
fn engine_launched() -> IndexRow {
    IndexRow {
        key: IndexKey::Engine {
            session: id("sess-01"),
            request: id("req-7"),
        },
        revision: positive(1),
        lane: Some(lane()),
        lane_label: Some(Label::new("rocket").expect("label")),
        host_id: Some(id(THIS_HOST)),
        kind: DecisionKind::Result,
        title: None,
        question_count: questions(1),
        options: options(vec![
            bare_option("accept", Some(OptionRole::Approve)),
            bare_option("reject", Some(OptionRole::Reject)),
        ]),
        recommended: None,
        blocks: None,
        undoable: Some(true),
        effect: None,
        expires_at_unix_ms: None,
        routing: Some(keep_waiting()),
        phase: Phase::Open,
        close_cause: None,
        answered_via: None,
        option_id: None,
        superseded_by: None,
        opened_at_unix_ms: OPENED_UNIX_MS,
        revision_at_unix_ms: OPENED_UNIX_MS,
        observed_at_unix_ms: OBSERVED_UNIX_MS,
    }
}

/// A standalone engine's question (Just me): no lane, no routing, expired,
/// and no request text (5c-1b).
fn engine_standalone() -> IndexRow {
    IndexRow {
        key: IndexKey::Engine {
            session: id("sess-02"),
            request: id("req-9"),
        },
        revision: positive(2),
        lane: None,
        lane_label: None,
        host_id: None,
        kind: DecisionKind::Question,
        title: None,
        question_count: questions(2),
        options: options(vec![
            bare_option("postgres", None),
            bare_option("sqlite", None),
        ]),
        recommended: Some(id("postgres")),
        blocks: None,
        undoable: None,
        effect: None,
        expires_at_unix_ms: Some(positive(DEADLINE_UNIX_MS)),
        routing: None,
        phase: Phase::Closed,
        close_cause: Some(CloseCause::Expired),
        answered_via: None,
        option_id: None,
        superseded_by: None,
        opened_at_unix_ms: OPENED_UNIX_MS,
        revision_at_unix_ms: REVISION_UNIX_MS,
        observed_at_unix_ms: OBSERVED_UNIX_MS,
    }
}

/// A service item carried by a coordinator lane, withdrawn (`cancelled`).
fn service_row() -> IndexRow {
    IndexRow {
        key: IndexKey::Service {
            module: name("work"),
            item: id("w-17"),
        },
        lane: Some(lane()),
        title: Some(title("Close the stale Work item w-17?")),
        options: options(vec![
            option("close", "Close it", Some(OptionRole::Approve)),
            option("keep", "Keep it", Some(OptionRole::Reject)),
        ]),
        recommended: None,
        undoable: Some(true),
        routing: Some(service()),
        close_cause: Some(CloseCause::Cancelled),
        ..engine_standalone()
    }
}

fn reassign() -> InboxReassign {
    InboxReassign {
        item: id("p-0001"),
        revision: positive(3),
        to: role("fleet"),
        reason: Some(Label::new("no answer from the coordinator").expect("reason")),
    }
}

// ------------------------------------------------------------ the fixtures

/// One accepted fixture: its document kind and its value.
#[derive(Clone, Debug, PartialEq)]
enum Golden {
    Routed(Box<RoutedPrompt>),
    Reassign(InboxReassign),
    Row(Box<IndexRow>),
}

impl Golden {
    fn text(&self) -> String {
        let mut text = match self {
            Golden::Routed(value) => serde_json::to_string_pretty(value),
            Golden::Reassign(value) => serde_json::to_string_pretty(value),
            Golden::Row(value) => serde_json::to_string_pretty(value),
        }
        .expect("serialize");
        text.push('\n');
        text
    }

    fn schema(&self) -> Value {
        match self {
            Golden::Routed(_) => decision_schema::routing_document(),
            Golden::Reassign(_) => decision_schema::inbox_reassign_document(),
            Golden::Row(_) => decision_schema::index_row_document(),
        }
    }

    /// Decode `bytes` as this fixture's document kind.
    fn decode(&self, bytes: &[u8]) -> Golden {
        match self {
            Golden::Routed(_) => {
                Golden::Routed(Box::new(serde_json::from_slice(bytes).expect("routing")))
            }
            Golden::Reassign(_) => {
                Golden::Reassign(serde_json::from_slice(bytes).expect("reassign"))
            }
            Golden::Row(_) => Golden::Row(Box::new(index::decode(bytes).expect("row"))),
        }
    }
}

/// The accepted fixtures, by file name: three siblings, the payload, and a
/// full host row (open and answered), a lane-local row, an input row, a
/// full engine row, a standalone engine row and a service row.
fn goldens() -> BTreeMap<&'static str, Golden> {
    BTreeMap::from([
        (
            "routing-routed.json",
            Golden::Routed(Box::new(RoutedPrompt::new(
                id("p-0001"),
                positive(3),
                routed(),
            ))),
        ),
        (
            "routing-keep-waiting.json",
            Golden::Routed(Box::new(RoutedPrompt::new(
                id("req-7"),
                positive(1),
                keep_waiting(),
            ))),
        ),
        (
            "routing-service.json",
            Golden::Routed(Box::new(RoutedPrompt::new(
                id("p-0002"),
                positive(1),
                service(),
            ))),
        ),
        ("inbox-reassign.json", Golden::Reassign(reassign())),
        (
            "index-row-host-open.json",
            Golden::Row(Box::new(host_row(None, OBSERVED_UNIX_MS))),
        ),
        (
            "index-row-host-answered.json",
            Golden::Row(Box::new(answered_row())),
        ),
        (
            "index-row-lane-local.json",
            Golden::Row(Box::new(lane_local())),
        ),
        (
            "index-row-host-input.json",
            Golden::Row(Box::new(input_row())),
        ),
        (
            "index-row-engine-launched.json",
            Golden::Row(Box::new(engine_launched())),
        ),
        (
            "index-row-engine-standalone.json",
            Golden::Row(Box::new(engine_standalone())),
        ),
        (
            "index-row-service.json",
            Golden::Row(Box::new(service_row())),
        ),
    ])
}

fn fixture_dir(which: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("decision")
        .join(which)
}

fn schema_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join("conversation")
        .join("decision")
}

fn write_all(dir: &Path, files: &BTreeMap<String, String>) {
    fs::create_dir_all(dir).expect("create the directory");
    for (name, text) in files {
        fs::write(dir.join(name), text).expect("write a file");
    }
}

/// Bless when asked, copy out when asked, then compare `dir` with `files`.
fn compare(
    dir: &Path,
    files: &BTreeMap<String, String>,
    bless: &str,
    out: &str,
    subdir: &str,
) -> Vec<String> {
    let before: BTreeMap<_, _> = files
        .keys()
        .map(|name| (name.clone(), fs::read_to_string(dir.join(name)).ok()))
        .collect();
    let differed = files
        .iter()
        .any(|(name, text)| before.get(name).and_then(Option::as_deref) != Some(text));
    let mode = if std::env::var_os(bless).is_some() {
        "bless"
    } else {
        "check"
    };
    eprintln!("conversation decision export: mode={mode} differed={differed}");
    if std::env::var_os(bless).is_some() {
        if dir.exists() {
            for entry in fs::read_dir(dir).expect("read the directory") {
                let path = entry.expect("entry").path();
                let stale = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| !files.contains_key(name));
                if stale {
                    fs::remove_file(&path).expect("remove a stale file");
                }
            }
        }
        write_all(dir, files);
    }
    if let Some(out) = std::env::var_os(out) {
        write_all(&Path::new(&out).join(subdir), files);
    }
    let mut problems = Vec::new();
    for (name, text) in files {
        match fs::read_to_string(dir.join(name)) {
            Ok(found) if found == *text => {}
            Ok(_) => problems.push(format!("{name}: differs from its builder")),
            Err(_) => problems.push(format!("{name}: missing")),
        }
    }
    let names = fs::read_dir(dir).map(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>()
    });
    for name in names.unwrap_or_default() {
        if !files.contains_key(&name) {
            problems.push(format!("{name}: stale extra file"));
        }
    }
    problems
}

#[test]
fn checked_in_export_matches_the_generated_schema() {
    let files: BTreeMap<String, String> = decision_schema::documents()
        .into_iter()
        .map(|(file, document)| (file.to_owned(), decision_schema::render(&document)))
        .collect();
    let problems = compare(
        &schema_dir(),
        &files,
        "HV_SCHEMA_BLESS",
        "HV_SCHEMA_OUT",
        "conversation-decision",
    );
    assert!(
        problems.is_empty(),
        "decision schema drift (bless with HV_SCHEMA_BLESS=1):\n{}",
        problems.join("\n")
    );
}

#[test]
fn accepted_fixtures_match_their_builders() {
    let files: BTreeMap<String, String> = goldens()
        .into_iter()
        .map(|(file, golden)| (file.to_owned(), golden.text()))
        .collect();
    let problems = compare(
        &fixture_dir("accepted"),
        &files,
        "HV_CONFORMANCE_BLESS",
        "HV_CONFORMANCE_OUT",
        "decision-accepted",
    );
    assert!(
        problems.is_empty(),
        "decision fixture drift (bless with HV_CONFORMANCE_BLESS=1):\n{}",
        problems.join("\n")
    );
}

/// Byte stability: every checked-in accepted fixture decodes to its
/// builder's value, re-encodes to its own bytes and validates against the
/// export, every row passes its rules and fits the row bound, and every
/// routing block in it passes every rule in the fixture context.
#[test]
fn accepted_fixtures_decode_re_encode_and_validate() {
    let policy = policy();
    for (file, golden) in goldens() {
        let found = fs::read_to_string(fixture_dir("accepted").join(file))
            .unwrap_or_else(|error| panic!("{file}: expected golden is missing: {error}"));
        let decoded = golden.decode(found.as_bytes());
        assert_eq!(decoded, golden, "{file}");
        assert_eq!(decoded.text(), found, "{file}: re-encodes to its own bytes");
        let value: Value = serde_json::from_str(&found).expect("JSON");
        let mut errors = Vec::new();
        validate(&golden.schema(), &value, file, &mut errors);
        assert!(errors.is_empty(), "{file}:\n{}", errors.join("\n"));
        let routing = match &golden {
            Golden::Routed(sibling) => Some(&sibling.routing),
            Golden::Row(row) => {
                let bytes = index::encode(row).expect("a fixture row encodes");
                assert!(bytes.len() <= INDEX_ROW_MAX_BYTES, "{file}");
                row.routing.as_ref()
            }
            Golden::Reassign(payload) => {
                assert_eq!(payload.check(), Ok(()), "{file}");
                None
            }
        };
        if let Some(routing) = routing {
            assert_eq!(routing.validate(&context(&policy)), Ok(()), "{file}");
        }
    }
}

/// What a refused fixture is refused for.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// A rule with this code; a row rule is refused `index_row_invalid`.
    Rule(&'static str),
    /// A decode refusal whose message holds `text`; for a row, the index
    /// answers `refusal`.
    Decode {
        text: &'static str,
        refusal: Option<&'static str>,
    },
    /// A valid row whose publish id an accepted fixture holds with other
    /// content: refused `revision_conflict`.
    Conflict(&'static str),
}

/// Every refused fixture and its one reason.
const REFUSED: [(&str, Expect); 25] = [
    (
        "routing-escalation-lengthened.json",
        Expect::Rule("escalation_lengthened"),
    ),
    (
        "routing-fallback-not-offered.json",
        Expect::Rule("fallback_not_offered"),
    ),
    (
        "routing-after-past-cap.json",
        Expect::Rule("after_past_cap"),
    ),
    (
        "routing-fallback-allow-always.json",
        Expect::Rule("fallback_allow_always"),
    ),
    (
        "routing-authority-not-this-host.json",
        Expect::Rule("authority_not_this_host"),
    ),
    (
        "routing-role-address-malformed.json",
        Expect::Rule("role_address_malformed"),
    ),
    (
        "routing-audience-kind-refused.json",
        Expect::Rule("audience_kind_refused"),
    ),
    (
        "routing-route-not-absolute.json",
        Expect::Rule("route_not_absolute"),
    ),
    (
        "inbox-reassign-no-revision.json",
        Expect::Decode {
            text: "missing field `revision`",
            refusal: None,
        },
    ),
    (
        "index-row-neither-key-form.json",
        Expect::Decode {
            text: "unknown variant `lane`",
            refusal: Some(INDEX_ROW_INVALID),
        },
    ),
    (
        "index-row-routing-null.json",
        Expect::Decode {
            text: "invalid type: null",
            refusal: Some(INDEX_ROW_INVALID),
        },
    ),
    (
        "index-row-title-over-bound.json",
        Expect::Decode {
            text: "1025 bytes exceed the 1024-byte bound",
            refusal: Some(INDEX_ROW_TOO_LARGE),
        },
    ),
    (
        "index-row-option-label-over-bound.json",
        Expect::Decode {
            text: "65 bytes exceed the 64-byte bound",
            refusal: Some(INDEX_ROW_TOO_LARGE),
        },
    ),
    (
        "index-row-options-over-bound.json",
        Expect::Decode {
            text: "33 items exceed the bound of 32",
            refusal: Some(INDEX_ROW_TOO_LARGE),
        },
    ),
    (
        "index-row-question-count-over-bound.json",
        Expect::Decode {
            text: "5 is outside 1..=4",
            refusal: Some(INDEX_ROW_INVALID),
        },
    ),
    (
        "index-row-lane-outside-key.json",
        Expect::Rule("lane_outside_key"),
    ),
    (
        "index-row-authority-disagrees.json",
        Expect::Rule("authority_disagrees"),
    ),
    (
        "index-row-host-names-service-authority.json",
        Expect::Rule("authority_disagrees"),
    ),
    (
        "index-row-closed-member-without-its-cause.json",
        Expect::Rule("closed_member_without_its_cause"),
    ),
    (
        "index-row-close-cause-mismatch.json",
        Expect::Rule("close_cause_mismatch"),
    ),
    (
        "index-row-host-gone.json",
        Expect::Rule("host_gone_not_published"),
    ),
    (
        "index-row-revision-conflict.json",
        Expect::Conflict("index-row-host-open.json"),
    ),
    (
        "index-row-engine-carries-title.json",
        Expect::Rule("engine_row_carries_text"),
    ),
    (
        "index-row-engine-carries-option-label.json",
        Expect::Rule("engine_row_carries_text"),
    ),
    (
        "index-row-host-title-missing.json",
        Expect::Rule("text_missing"),
    ),
];

/// How one refused fixture was refused.
#[derive(Debug)]
enum Found {
    /// Accepted.
    Accepted,
    /// A rule: its code, and for a row the index's refusal.
    Rule(&'static str, Option<&'static str>),
    /// A decode refusal: the message, and for a row the index's refusal.
    Decode(String, Option<&'static str>),
}

fn refusal(file: &str, bytes: &[u8]) -> Found {
    let policy = policy();
    if file.starts_with("routing-") {
        let sibling: RoutedPrompt = match serde_json::from_slice(bytes) {
            Ok(sibling) => sibling,
            Err(error) => return Found::Decode(error.to_string(), None),
        };
        return match sibling.routing.validate(&context(&policy)) {
            Ok(()) => Found::Accepted,
            Err(invalid) => Found::Rule(invalid.code(), None),
        };
    }
    if file.starts_with("inbox-reassign-") {
        let payload: InboxReassign = match serde_json::from_slice(bytes) {
            Ok(payload) => payload,
            Err(error) => return Found::Decode(error.to_string(), None),
        };
        return match payload.check() {
            Ok(()) => Found::Accepted,
            Err(invalid) => Found::Rule(invalid.code(), None),
        };
    }
    match index::decode(bytes) {
        Ok(_) => Found::Accepted,
        Err(IndexRowError::Invalid(invalid)) => {
            let refusal = IndexRowError::Invalid(invalid.clone()).refusal();
            Found::Rule(invalid.code(), Some(refusal))
        }
        Err(other) => Found::Decode(other.to_string(), Some(other.refusal())),
    }
}

fn schema_of(file: &str) -> Value {
    if file.starts_with("routing-") {
        decision_schema::routing_document()
    } else if file.starts_with("inbox-reassign-") {
        decision_schema::inbox_reassign_document()
    } else {
        decision_schema::index_row_document()
    }
}

/// Each refused fixture is refused for exactly its named reason: a rule
/// refusal has a valid shape (the export accepts it, so the rule is the
/// type's) and a row rule is answered `index_row_invalid`. A decode refusal
/// is refused by the export too and answered `index_row_too_large` or
/// `index_row_invalid`. A conflict is a valid row that an accepted fixture's
/// publish id holds with other content. The table and the directory list
/// the same files.
#[test]
fn each_refused_fixture_is_refused_for_its_named_reason() {
    let listed: BTreeSet<&str> = REFUSED.iter().map(|(file, _)| *file).collect();
    let on_disk: BTreeSet<String> = fs::read_dir(fixture_dir("refused"))
        .expect("the refused fixtures")
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    let on_disk: BTreeSet<&str> = on_disk.iter().map(String::as_str).collect();
    assert_eq!(listed, on_disk, "the table lists every refused fixture");
    let accepted = goldens();
    for (file, expect) in REFUSED {
        let bytes = fs::read(fixture_dir("refused").join(file)).expect("fixture");
        let value: Value = serde_json::from_slice(&bytes).expect("JSON");
        let valid_shape = valid(&schema_of(file), &value);
        match (expect, refusal(file, &bytes)) {
            (Expect::Rule(code), Found::Rule(found, row_refusal)) => {
                assert_eq!(found, code, "{file}");
                assert!(valid_shape, "{file}: a rule refusal keeps a valid shape");
                if file.starts_with("index-row-") {
                    assert_eq!(row_refusal, Some(INDEX_ROW_INVALID), "{file}");
                }
            }
            (Expect::Decode { text, refusal }, Found::Decode(message, row_refusal)) => {
                assert!(message.contains(text), "{file}: {message}");
                assert_eq!(row_refusal, refusal, "{file}");
                assert!(!valid_shape, "{file}: the export accepts a decode refusal");
            }
            (Expect::Conflict(with), Found::Accepted) => {
                assert!(valid_shape, "{file}");
                let incoming = index::decode(&bytes).expect("a valid row");
                let Some(Golden::Row(stored)) = accepted.get(with) else {
                    panic!("{with} is an accepted row");
                };
                assert_eq!(
                    judge_republish(stored, &incoming),
                    Republish::Conflict,
                    "{file} against {with}: answered {REVISION_CONFLICT}"
                );
            }
            (expect, found) => panic!("{file}: expected {expect:?}, found {found:?}"),
        }
    }
    // The fixtures the owner-decisions plan G1 and the service's settlement
    // name are among them.
    for named in [
        "routing-escalation-lengthened.json",
        "routing-fallback-not-offered.json",
        "index-row-neither-key-form.json",
        "index-row-routing-null.json",
        "index-row-title-over-bound.json",
        "index-row-options-over-bound.json",
        "index-row-host-names-service-authority.json",
        "index-row-revision-conflict.json",
    ] {
        assert!(listed.contains(named), "{named}");
    }
}

// ------------------------------------------------------------ the rules

/// G1 `routed_item_round_trips`: the sibling round-trips, keeps its schema
/// id, and the routing block the index row embeds is the sibling's.
#[test]
fn routed_item_round_trips() {
    let sibling = RoutedPrompt::new(id("p-0001"), positive(3), routed());
    let text = serde_json::to_string(&sibling).expect("serialize");
    assert!(
        text.contains(&format!("\"schema\":\"{ROUTING_SCHEMA}\"")),
        "{text}"
    );
    let back: RoutedPrompt = serde_json::from_str(&text).expect("decode");
    assert_eq!(back, sibling);
    let row = host_row(None, OBSERVED_UNIX_MS);
    assert_eq!(row.routing.as_ref(), Some(&back.routing));
    let wrong_schema = text.replace(ROUTING_SCHEMA, "lanes.routing/2");
    assert!(serde_json::from_str::<RoutedPrompt>(&wrong_schema).is_err());
}

fn with_path(path: Vec<EscalationStep>) -> Routing {
    Routing {
        escalation: steps(path),
        ..routed()
    }
}

/// G1 `escalation_only_shortens`: a prefix of the policy path, or a step
/// with a shorter delay, is accepted; an extra step, another audience, a
/// longer delay or a higher cap lengthens it.
#[test]
fn escalation_only_shortens() {
    let policy = policy();
    let context = context(&policy);
    for shorter in [
        vec![],
        vec![step("coordinator:hypervibe", 600)],
        vec![step("coordinator:hypervibe", 60)],
        vec![step("coordinator:hypervibe", 600), step("fleet", 900)],
    ] {
        assert_eq!(
            with_path(shorter.clone()).validate(&context),
            Ok(()),
            "{shorter:?}"
        );
    }
    for longer in [
        vec![
            step("coordinator:hypervibe", 600),
            step("fleet", 1200),
            step("coordinator:ops", 60),
        ],
        vec![step("fleet", 600)],
        vec![step("coordinator:hypervibe", 601)],
        vec![step("coordinator:hypervibe", 600), step("fleet", 1201)],
    ] {
        let found = with_path(longer.clone()).validate(&context);
        assert!(
            matches!(found, Err(RoutingInvalid::EscalationLengthened { .. })),
            "{longer:?}: {found:?}"
        );
    }
    let raised = Routing {
        escalation_cap_s: Some(seconds(3601)),
        ..routed()
    };
    assert_eq!(
        raised.validate(&context).map_err(|invalid| invalid.code()),
        Err("escalation_lengthened")
    );
}

/// The decisions-index contract section 6.1: a delay counts from the
/// revision that opened the current wait, so step `i` applies the sum of
/// the delays through `i` after the open, and the cap bounds that sum.
/// Delays need not rise.
#[test]
fn the_cap_bounds_the_sum_of_the_delays() {
    let policy = EscalationPolicy::new(
        vec![step("coordinator:hypervibe", 1200), step("fleet", 600)],
        seconds(1800),
    )
    .expect("a falling delay is a valid path");
    assert_eq!(policy.cap_s(), seconds(1800));
    assert_eq!(
        EscalationPolicy::new(
            vec![step("coordinator:hypervibe", 1200), step("fleet", 601)],
            seconds(1800),
        ),
        Err(RoutingInvalid::AfterPastCap {
            index: 1,
            at_s: 1801,
            cap_s: 1800
        })
    );
    let own_cap = Routing {
        escalation_cap_s: Some(seconds(1799)),
        ..with_path(vec![
            step("coordinator:hypervibe", 600),
            step("fleet", 1200),
        ])
    };
    assert_eq!(
        own_cap.check_shape().map_err(|invalid| invalid.code()),
        Err("after_past_cap")
    );
    let fourth = Routing {
        escalation_cap_s: Some(seconds(u32::MAX)),
        ..with_path(vec![
            step("fleet", u32::MAX),
            step("fleet", u32::MAX),
            step("fleet", 1),
        ])
    };
    assert_eq!(
        fourth.check_shape(),
        Err(RoutingInvalid::AfterPastCap {
            index: 1,
            at_s: 2 * u64::from(u32::MAX),
            cap_s: u32::MAX
        }),
        "the sum never overflows"
    );
    let unfilled = Routing {
        escalation_cap_s: None,
        ..with_path(vec![
            step("coordinator:hypervibe", 600),
            step("fleet", 1200),
        ])
    };
    assert_eq!(unfilled.check_shape(), Ok(()), "no cap yet: no cap rule");
    let past_policy = Routing {
        escalation_cap_s: None,
        ..with_path(vec![
            step("coordinator:hypervibe", 600),
            step("fleet", 1200),
        ])
    };
    let tight = EscalationPolicy::new(
        vec![step("coordinator:hypervibe", 600), step("fleet", 1200)],
        seconds(1800),
    )
    .expect("policy");
    let tighter = EscalationPolicy::new(vec![step("coordinator:hypervibe", 600)], seconds(1000))
        .expect("policy");
    assert_eq!(past_policy.validate(&context(&tight)), Ok(()));
    assert_eq!(
        past_policy
            .validate(&context(&tighter))
            .map_err(|invalid| invalid.code()),
        Err("after_past_cap"),
        "without its own cap a block is held to the policy's"
    );
}

/// G1 `fallback_is_offered_or_keep_waiting`.
#[test]
fn fallback_is_offered_or_keep_waiting() {
    let policy = policy();
    let context = context(&policy);
    let with = |fallback: Fallback| Routing {
        fallback,
        ..routed()
    };
    assert_eq!(with(Fallback::KeepWaiting).validate(&context), Ok(()));
    assert_eq!(Fallback::default(), Fallback::KeepWaiting);
    for offered in ["allow_once", "deny"] {
        assert_eq!(
            with(Fallback::Option(id(offered))).validate(&context),
            Ok(())
        );
    }
    assert_eq!(
        with(Fallback::Option(id("approve_all"))).validate(&context),
        Err(RoutingInvalid::FallbackNotOffered {
            option: "approve_all".to_owned()
        })
    );
    assert_eq!(
        with(Fallback::Option(id(ALLOW_ALWAYS))).validate(&context),
        Err(RoutingInvalid::FallbackAllowAlways),
        "allow_always is never a fallback, even when offered"
    );
    let keep: Value = serde_json::to_value(Fallback::KeepWaiting).expect("value");
    assert_eq!(keep, json!("keep_waiting"));
    let option: Value = serde_json::to_value(Fallback::Option(id("deny"))).expect("value");
    assert_eq!(option, json!({"option": "deny"}));
}

/// G1 `absent_routing_is_a_local_item`: with no sibling for the prompt at
/// or below its revision, the item is lane-local; its row omits `routing`,
/// and a row that spells it `null` is refused `index_row_invalid`. A sibling
/// applies from its revision until a newer one.
#[test]
fn absent_routing_is_a_local_item() {
    let siblings = vec![
        RoutedPrompt::new(id("p-0001"), positive(3), routed()),
        RoutedPrompt::new(id("p-0001"), positive(5), service()),
        RoutedPrompt::new(id("p-0002"), positive(1), keep_waiting()),
    ];
    assert_eq!(RoutedPrompt::select(&[], "p-0001", positive(3)), None);
    assert_eq!(RoutedPrompt::select(&siblings, "p-0009", positive(3)), None);
    assert_eq!(RoutedPrompt::select(&siblings, "p-0001", positive(2)), None);
    let at = |revision| {
        RoutedPrompt::select(&siblings, "p-0001", positive(revision)).map(|s| s.revision.get())
    };
    assert_eq!(at(3), Some(3));
    assert_eq!(at(4), Some(3));
    assert_eq!(at(5), Some(5));
    assert_eq!(at(9), Some(5));
    let local = lane_local();
    assert_eq!(local.check(), Ok(()));
    let text = String::from_utf8(index::encode(&local).expect("encode")).expect("utf-8");
    assert!(!text.contains("routing"), "omitted, never null: {text}");
    assert_eq!(index::decode(text.as_bytes()).expect("decode"), local);
    let null = text.replacen('{', "{\"routing\":null,", 1);
    let refused = index::decode(null.as_bytes()).expect_err("null routing");
    assert_eq!(refused.refusal(), INDEX_ROW_INVALID, "{refused}");
}

/// XC-23 / ruling 25: the host fills `escalation_cap_s` from policy when
/// the producer leaves it null, and keeps a producer cap within it.
#[test]
fn the_host_fills_the_cap_from_policy() {
    let policy = policy();
    let context = context(&policy);
    let unfilled = Routing {
        escalation_cap_s: None,
        ..routed()
    };
    let admitted = unfilled.admit(&context).expect("admitted");
    assert_eq!(admitted.escalation_cap_s, Some(seconds(3600)));
    let own = Routing {
        escalation_cap_s: Some(seconds(2000)),
        ..routed()
    };
    assert_eq!(
        own.admit(&context).expect("admitted").escalation_cap_s,
        Some(seconds(2000))
    );
    let refused = Routing {
        fallback: Fallback::Option(id(ALLOW_ALWAYS)),
        ..routed()
    };
    assert!(refused.admit(&context).is_err());
}

/// An `authority: host` item names the validating host; another validator
/// (no host) does not judge it, and an engine or service item is never a
/// host's to refuse.
#[test]
fn a_host_item_names_this_host() {
    let policy = policy();
    let elsewhere = RoutingContext {
        this_host: Some("host-b"),
        ..context(&policy)
    };
    assert_eq!(
        routed()
            .validate(&elsewhere)
            .map_err(|invalid| invalid.code()),
        Err("authority_not_this_host")
    );
    let no_host = RoutingContext {
        this_host: None,
        ..context(&policy)
    };
    assert_eq!(routed().validate(&no_host), Ok(()));
    assert_eq!(keep_waiting().validate(&elsewhere), Ok(()));
    assert_eq!(service().validate(&elsewhere), Ok(()));
}

/// A role audience is `fleet` or a board's coordinator; a subject audience
/// is a person, a team or a workspace, never a device, a machine or a lane
/// agent (decisions-index contract section 2.6).
#[test]
fn audiences_are_roles_people_teams_or_workspaces() {
    for good in [
        "fleet",
        "coordinator:hypervibe",
        "coordinator:bw-tools",
        "coordinator:a.b_c",
    ] {
        assert!(is_role_address(good), "{good}");
        assert_eq!(role(good).check(), Ok(()), "{good}");
    }
    for bad in [
        "owners",
        "coordinator:",
        "coordinator:Hypervibe",
        "coordinator:-x",
        "fleet:admin",
        "person:christian",
    ] {
        assert!(!is_role_address(bad), "{bad}");
        assert_eq!(
            role(bad).check().map_err(|invalid| invalid.code()),
            Err("role_address_malformed"),
            "{bad}"
        );
    }
    assert!(!is_role_address(&format!("coordinator:{}", "b".repeat(65))));
    for kind in [
        SubjectKind::Person,
        SubjectKind::Team,
        SubjectKind::Workspace,
    ] {
        assert_eq!(subject(kind, "x").check(), Ok(()), "{kind}");
    }
    for kind in [
        SubjectKind::Device,
        SubjectKind::Machine,
        SubjectKind::LaneAgent,
    ] {
        assert_eq!(
            subject(kind, "x").check(),
            Err(RoutingInvalid::AudienceKindRefused {
                kind: kind.as_str()
            }),
            "{kind}"
        );
    }
}

#[test]
fn a_policy_is_a_valid_path() {
    assert!(EscalationPolicy::new(vec![], seconds(1)).is_ok());
    assert_eq!(
        EscalationPolicy::new(vec![step("owners", 600)], seconds(3600))
            .map_err(|invalid| invalid.code()),
        Err("role_address_malformed")
    );
    assert_eq!(
        EscalationPolicy::new(vec![step("fleet", 600)], seconds(300))
            .map_err(|invalid| invalid.code()),
        Err("after_past_cap")
    );
    let five = (1..=5).map(|n| step("fleet", n * 60)).collect();
    assert!(EscalationPolicy::new(five, seconds(3600)).is_err());
    let more: Vec<Value> = (1..=5)
        .map(|n| json!({"audience": {"role": "fleet"}, "after_s": n * 60}))
        .collect();
    let mut value = serde_json::to_value(routed()).expect("value");
    value["escalation"] = Value::Array(more);
    assert!(
        serde_json::from_value::<Routing>(value).is_err(),
        "a fifth step is refused on decode"
    );
}

/// LNS-FR-18 / G8: the re-audience payload round-trips, names the revision
/// the item opens at next, and refuses a malformed audience.
#[test]
fn reassign_round_trips_and_moves_the_revision() {
    let payload = reassign();
    let text = serde_json::to_string(&payload).expect("serialize");
    let back: InboxReassign = serde_json::from_str(&text).expect("decode");
    assert_eq!(back, payload);
    assert_eq!(payload.check(), Ok(()));
    assert_eq!(payload.next_revision(), Some(positive(4)));
    let no_reason = InboxReassign {
        reason: None,
        ..reassign()
    };
    assert!(
        serde_json::to_string(&no_reason)
            .expect("serialize")
            .contains("\"reason\":null")
    );
    let malformed = InboxReassign {
        to: role("admins"),
        ..reassign()
    };
    assert_eq!(
        malformed.check().map_err(|invalid| invalid.code()),
        Err("role_address_malformed")
    );
    let machine = InboxReassign {
        to: subject(SubjectKind::Machine, "worker-1"),
        ..reassign()
    };
    assert_eq!(
        machine.check().map_err(|invalid| invalid.code()),
        Err("audience_kind_refused")
    );
    let zero = text.replace("\"revision\":3", "\"revision\":0");
    assert!(serde_json::from_str::<InboxReassign>(&zero).is_err());
}

// ------------------------------------------------------------ the row

/// The publisher contract's rule 3, pinned: the publish id's input bytes
/// and digest are literals computed outside this crate (`printf '%s' |
/// sha256sum`). The open row and the close row of one revision have
/// different ids; a repeat of either, at any observation time, has the same
/// id.
#[test]
fn open_and_close_rows_of_one_revision_have_different_publish_ids() {
    let open = host_row(None, OBSERVED_UNIX_MS);
    let answered = answered_row();
    assert_eq!(
        String::from_utf8(open.publish_id_input()).expect("utf-8"),
        r#"{"key":{"kind":"host","lane":{"authority":"lanes","workspace_id":"hypervibe","lane_id":"rocket"},"prompt":"p-0001"},"revision":3,"phase":"open"}"#
    );
    assert_eq!(
        open.publish_id().as_str(),
        "sha256:6f5371edf7d555a59ac80294c2cbb9c306b39877083484a6fc1d2e7fbf4a28dd"
    );
    assert_eq!(
        answered.publish_id().as_str(),
        "sha256:2c0f839bee52f739bf509ea6f79116cb15b0b636325d83a2166d9bacd838cf19"
    );
    assert_eq!(
        engine_launched().publish_id().as_str(),
        "sha256:82c4625c85c6eef12b9e93c948b5f17dfcc03a763da103415c6eb75809bb3f7c"
    );
    assert_ne!(open.publish_id(), answered.publish_id());
    let repeat = host_row(None, OBSERVED_UNIX_MS + 7);
    assert_eq!(
        repeat.publish_id(),
        open.publish_id(),
        "a repeated open row"
    );
    let again = IndexRow {
        routing: None,
        ..host_row(Some(CloseCause::Answered), OBSERVED_UNIX_MS + 99)
    };
    assert_eq!(
        again.publish_id(),
        answered.publish_id(),
        "a repeated close row"
    );
    // Every close cause is one phase: a close is one row per revision.
    for cause in CloseCause::ALL.iter().copied() {
        assert_eq!(
            host_row(Some(cause), OBSERVED_UNIX_MS).publish_id(),
            answered.publish_id(),
            "{}",
            cause.wire()
        );
    }
    let next = IndexRow {
        revision: positive(4),
        ..open.clone()
    };
    assert_ne!(next.publish_id(), open.publish_id());
}

/// The index keeps the greatest `(revision, phase)` per key: a close
/// supersedes its open, a reopen at the next revision supersedes both,
/// nothing supersedes a row of another key.
#[test]
fn a_row_supersedes_by_revision_then_phase() {
    let open = host_row(None, OBSERVED_UNIX_MS);
    let answered = answered_row();
    let reopened = IndexRow {
        revision: positive(4),
        ..open.clone()
    };
    assert!(answered.supersedes(&open));
    assert!(!open.supersedes(&answered));
    assert!(!open.supersedes(&open), "a repeat replaces nothing");
    assert!(reopened.supersedes(&answered));
    assert!(!engine_launched().supersedes(&open));
}

/// Contract rule 3: the same publish id with the same content (only
/// `observed_at_unix_ms` may differ) is a replay; with other content, a
/// `revision_conflict`; another id is not a republish.
#[test]
fn a_republish_of_one_id_is_a_replay_or_a_revision_conflict() {
    let stored = host_row(None, OBSERVED_UNIX_MS);
    let later = host_row(None, OBSERVED_UNIX_MS + 5_000);
    assert_eq!(judge_republish(&stored, &later), Republish::Replay);
    let other = IndexRow {
        title: Some(title("Run the migration against main now?")),
        ..stored.clone()
    };
    assert_eq!(judge_republish(&stored, &other), Republish::Conflict);
    assert_eq!(
        judge_republish(&stored, &answered_row()),
        Republish::Distinct
    );
    assert_eq!(REVISION_CONFLICT, "revision_conflict");
}

/// Contract rule 6 and the key forms: each key form has one publisher (the
/// service writes its own rows), the row's lane is the key's for a host
/// row and the member otherwise, and each key spells as the contract says.
#[test]
fn each_key_form_has_one_publisher() {
    assert_eq!(host_key().publisher(), Publisher::Host);
    assert_eq!(engine_launched().key.publisher(), Publisher::Engine);
    assert_eq!(service_row().key.publisher(), Publisher::Service);
    let open = host_row(None, OBSERVED_UNIX_MS);
    assert_eq!(open.lane(), Some(&lane()));
    assert_eq!(engine_launched().lane(), Some(&lane()));
    assert_eq!(engine_standalone().lane(), None);
    assert_eq!(service_row().lane(), Some(&lane()));
    let spelled = |key: IndexKey| serde_json::to_value(key).expect("value");
    assert_eq!(
        spelled(engine_launched().key),
        json!({"kind": "engine", "session": "sess-01", "request": "req-7"})
    );
    assert_eq!(
        spelled(host_key()),
        json!({
            "kind": "host",
            "lane": {"authority": "lanes", "workspace_id": "hypervibe", "lane_id": "rocket"},
            "prompt": "p-0001"
        })
    );
    assert_eq!(
        spelled(service_row().key),
        json!({"kind": "service", "module": "work", "item": "w-17"})
    );
    assert_eq!(INDEX_UNAVAILABLE, "index_unavailable");
}

/// `value` without request text: its title, every option label, `blocks`
/// and `effect` written `null`.
fn without_text(mut value: Value) -> Value {
    for member in ["title", "blocks", "effect"] {
        value[member] = Value::Null;
    }
    if let Some(options) = value["options"].as_array_mut() {
        for option in options {
            option["label"] = Value::Null;
        }
    }
    value
}

/// What the row decoder answers for `value`: accepted, or the rule's code
/// and sentence, or (for a decode refusal) the index's refusal and serde's
/// message.
fn judged(value: &Value) -> Result<(), (String, String)> {
    let bytes = serde_json::to_vec(value).expect("bytes");
    match index::decode(&bytes) {
        Ok(_) => Ok(()),
        Err(IndexRowError::Invalid(invalid)) => {
            Err((invalid.code().to_owned(), invalid.to_string()))
        }
        Err(other) => Err((
            format!("a decode refusal answered {}", other.refusal()),
            other.to_string(),
        )),
    }
}

/// The coordinator's 5c-1b ruling (23 November 2026): an engine row of the
/// decisions index carries no request text. What a request says stays in
/// the engine's own record, and a person reads it by opening the
/// conversation. Its title, every option label, `blocks` and `effect` are
/// written `null`: such a row decodes, passes its rules, re-encodes with the
/// same members and fits the export, and both engine builders write it so.
/// A host row and a service row keep their text.
#[test]
fn an_engine_row_carries_no_text() {
    let schema = decision_schema::index_row_document();
    for (case, row) in [
        ("a launched engine", engine_launched()),
        ("a standalone engine", engine_standalone()),
    ] {
        let built = serde_json::to_value(&row).expect("value");
        let bare = without_text(built.clone());
        assert_eq!(
            judged(&bare),
            Ok(()),
            "{case}: an engine row without request text is accepted"
        );
        let decoded = index::decode(&serde_json::to_vec(&bare).expect("bytes"))
            .map(|row| serde_json::to_value(row).expect("value"));
        assert_eq!(
            decoded.as_ref().ok(),
            Some(&bare),
            "{case}: re-encodes with every text member written null"
        );
        assert!(
            valid(&schema, &bare),
            "{case}: the export accepts an engine row without text"
        );
        assert_eq!(
            built, bare,
            "{case}: the builder writes no request text on an engine row"
        );
    }
    for (case, row) in [
        ("a host row", host_row(None, OBSERVED_UNIX_MS)),
        ("an answered host row", answered_row()),
        ("a lane-local host row", lane_local()),
        ("an input row", input_row()),
        ("a service row", service_row()),
    ] {
        let value = serde_json::to_value(&row).expect("value");
        assert!(value["title"].is_string(), "{case}: keeps its title");
        for option in value["options"].as_array().expect("options") {
            assert!(option["label"].is_string(), "{case}: keeps its labels");
        }
        assert_eq!(judged(&value), Ok(()), "{case}");
    }
}

/// The two rules of the 5c-1b ruling: an engine row with any request text
/// (a title, an option label, `blocks` or `effect`) is refused
/// `engine_row_carries_text`, naming the first such member; a host or
/// service row whose title or an option label is `null` is refused
/// `text_missing`. Both are rules, so the refused row keeps a valid shape
/// and the index answers `index_row_invalid`.
#[test]
fn text_on_an_engine_row_or_missing_on_a_host_row_is_refused() {
    let schema = decision_schema::index_row_document();
    let launched = without_text(serde_json::to_value(engine_launched()).expect("value"));
    let standalone = without_text(serde_json::to_value(engine_standalone()).expect("value"));
    let host = serde_json::to_value(host_row(None, OBSERVED_UNIX_MS)).expect("value");
    let service = serde_json::to_value(service_row()).expect("value");
    let input = serde_json::to_value(input_row()).expect("value");
    type Case = (
        &'static str,
        Value,
        fn(&mut Value),
        &'static str,
        &'static str,
    );
    let cases: [Case; 10] = [
        (
            "a title on an engine row",
            launched.clone(),
            |v| v["title"] = json!("Accept the Work result for the migration fix?"),
            "engine_row_carries_text",
            "title",
        ),
        (
            "an option label on an engine row",
            launched.clone(),
            |v| v["options"][1]["label"] = json!("Reject"),
            "engine_row_carries_text",
            "label",
        ),
        (
            "blocks on an engine row",
            launched.clone(),
            |v| v["blocks"] = json!("The candidate waits for acceptance."),
            "engine_row_carries_text",
            "blocks",
        ),
        (
            "effect on an engine row",
            launched.clone(),
            |v| v["effect"] = json!("Accepting records the disposition on the Work item."),
            "engine_row_carries_text",
            "effect",
        ),
        (
            "an option label on a standalone engine's row",
            standalone,
            |v| v["options"][0]["label"] = json!("PostgreSQL"),
            "engine_row_carries_text",
            "label",
        ),
        (
            "a null title on a host row",
            host.clone(),
            |v| v["title"] = Value::Null,
            "text_missing",
            "title",
        ),
        (
            "a null option label on a host row",
            host,
            |v| v["options"][2]["label"] = Value::Null,
            "text_missing",
            "label",
        ),
        (
            "a null title on an input row",
            input,
            |v| v["title"] = Value::Null,
            "text_missing",
            "title",
        ),
        (
            "a null title on a service row",
            service.clone(),
            |v| v["title"] = Value::Null,
            "text_missing",
            "title",
        ),
        (
            "a null option label on a service row",
            service,
            |v| v["options"][0]["label"] = Value::Null,
            "text_missing",
            "label",
        ),
    ];
    for (case, base, plant, code, member) in cases {
        let mut value = base;
        plant(&mut value);
        match judged(&value) {
            Err((found, sentence)) => {
                assert_eq!(found, code, "{case}: {sentence}");
                assert!(
                    sentence.contains(member),
                    "{case}: the sentence names {member}: {sentence}"
                );
            }
            Ok(()) => panic!("{case}: accepted; expected {code}"),
        }
        assert!(
            valid(&schema, &value),
            "{case}: a rule refusal keeps a valid shape"
        );
    }
    // The first offending member is the one named: the title before the
    // labels, the labels before `blocks`, `blocks` before `effect`.
    let mut several = launched;
    several["effect"] = json!("Accepting records the disposition on the Work item.");
    several["title"] = json!("Accept the Work result for the migration fix?");
    let named = judged(&several);
    assert_eq!(
        named.as_ref().map_err(|(code, _)| code.as_str()),
        Err("engine_row_carries_text"),
        "{named:?}"
    );
    if let Err((_, sentence)) = &named {
        assert!(
            sentence.contains("title") && !sentence.contains("effect"),
            "the first offending member is named: {sentence}"
        );
    }
}

/// A faulty row, by case: the edit of a valid row and the rule word its
/// detector must report.
type PlantedRow = (&'static str, fn() -> IndexRow, &'static str);

/// Prove every row detector: each planted fault is refused by exactly the
/// rule that names it, answered `index_row_invalid`, and every valid fixture row
/// passes.
#[test]
fn every_row_detector_bites_on_its_planted_fault() {
    for row in [
        host_row(None, OBSERVED_UNIX_MS),
        answered_row(),
        lane_local(),
        input_row(),
        engine_launched(),
        engine_standalone(),
        service_row(),
        IndexRow {
            superseded_by: Some(id("p-0002")),
            ..host_row(Some(CloseCause::Superseded), OBSERVED_UNIX_MS)
        },
    ] {
        assert_eq!(row.check(), Ok(()), "{:?}", row.key);
    }
    let planted: [PlantedRow; 20] = [
        (
            "a host row with a lane member",
            || IndexRow {
                lane: Some(lane()),
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "lane_outside_key",
        ),
        (
            "a host row without its host",
            || IndexRow {
                host_id: None,
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "host_id_missing",
        ),
        (
            "an engine row with a lane and no host",
            || IndexRow {
                host_id: None,
                ..engine_launched()
            },
            "host_id_missing",
        ),
        (
            "a result on a host row",
            || IndexRow {
                kind: DecisionKind::Result,
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "result_outside_engine",
        ),
        (
            "a title on an engine row",
            || IndexRow {
                title: Some(title("Accept the Work result for the migration fix?")),
                ..engine_launched()
            },
            "engine_row_carries_text",
        ),
        (
            "option labels on an engine row",
            || IndexRow {
                options: options(vec![
                    option("accept", "Accept", Some(OptionRole::Approve)),
                    option("reject", "Reject", Some(OptionRole::Reject)),
                ]),
                ..engine_launched()
            },
            "engine_row_carries_text",
        ),
        (
            "effect on a standalone engine's row",
            || IndexRow {
                effect: Some(note("Accepting records the disposition on the Work item.")),
                ..engine_standalone()
            },
            "engine_row_carries_text",
        ),
        (
            "a host row without its title",
            || IndexRow {
                title: None,
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "text_missing",
        ),
        (
            "a service row with an unlabelled option",
            || IndexRow {
                options: options(vec![
                    option("close", "Close it", Some(OptionRole::Approve)),
                    bare_option("keep", Some(OptionRole::Reject)),
                ]),
                ..service_row()
            },
            "text_missing",
        ),
        (
            "a question without options",
            || IndexRow {
                options: BoundedVec::empty(),
                recommended: None,
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "options_empty",
        ),
        (
            "a recommendation nobody offers",
            || IndexRow {
                recommended: Some(id("approve_all")),
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "recommended_not_offered",
        ),
        (
            "a closed row without its cause",
            || IndexRow {
                phase: Phase::Closed,
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "close_cause_mismatch",
        ),
        (
            "an open row with a cause",
            || IndexRow {
                phase: Phase::Open,
                ..answered_row()
            },
            "close_cause_mismatch",
        ),
        (
            "a published host_gone",
            || host_row(Some(CloseCause::HostGone), OBSERVED_UNIX_MS),
            "host_gone_not_published",
        ),
        (
            "answered_via on an open row",
            || IndexRow {
                answered_via: Some(AnsweredVia::Phone),
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "closed_member_without_its_cause",
        ),
        (
            "option_id on an expired row",
            || IndexRow {
                option_id: Some(id("deny")),
                ..host_row(Some(CloseCause::Expired), OBSERVED_UNIX_MS)
            },
            "closed_member_without_its_cause",
        ),
        (
            "an engine authority on a host row",
            || IndexRow {
                routing: Some(keep_waiting()),
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "authority_disagrees",
        ),
        (
            "the service authority on a host row",
            || IndexRow {
                routing: Some(service()),
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "authority_disagrees",
        ),
        (
            "another session's engine",
            || IndexRow {
                routing: Some(Routing {
                    authority: Authority::Engine(id("sess-99")),
                    ..keep_waiting()
                }),
                ..engine_launched()
            },
            "authority_disagrees",
        ),
        (
            "a routing block of the wrong shape",
            || IndexRow {
                routing: Some(Routing {
                    link: Link::Route("w/x".try_into().expect("route")),
                    ..routed()
                }),
                ..host_row(None, OBSERVED_UNIX_MS)
            },
            "route_not_absolute",
        ),
    ];
    for (case, plant, code) in planted {
        let row = plant();
        let refused: IndexRowInvalid = row.check().expect_err(case);
        assert_eq!(refused.code(), code, "{case}");
        assert_eq!(
            IndexRowError::Invalid(refused).refusal(),
            INDEX_ROW_INVALID,
            "{case}"
        );
        assert!(
            index::encode(&row).is_err(),
            "{case}: encode checks the rules"
        );
    }
    for disagreeing in [
        IndexRow {
            host_id: Some(id("host-b")),
            ..host_row(None, OBSERVED_UNIX_MS)
        },
        IndexRow {
            routing: Some(routed()),
            ..service_row()
        },
        IndexRow {
            routing: Some(service()),
            ..engine_launched()
        },
    ] {
        assert_eq!(
            disagreeing.check().map_err(|invalid| invalid.code()),
            Err("authority_disagrees")
        );
    }
}

/// The row's bounds: the title, each option label, `blocks` and `effect`
/// have their registered limits inside the row bound, the options and the
/// question count keep pull request 149's limits, and each over-bound value
/// is refused on decode, answered `index_row_too_large` for a length or a count.
#[test]
fn the_row_keeps_its_limits() {
    assert_eq!(INDEX_ROW_TOO_LARGE, "index_row_too_large");
    assert_eq!(INDEX_ROW_INVALID, "index_row_invalid");
    assert_eq!(INDEX_ROW_MAX_BYTES, 16 * 1024);
    assert_eq!(
        (
            INDEX_TITLE_MAX_BYTES,
            INDEX_OPTION_LABEL_MAX_BYTES,
            INDEX_NOTE_MAX_BYTES
        ),
        (1024, 64, 1024)
    );
    let base = serde_json::to_value(lane_local()).expect("value");
    let decode = |value: &Value| index::decode(&serde_json::to_vec(value).expect("bytes"));
    for (member, limit) in [
        ("title", INDEX_TITLE_MAX_BYTES),
        ("blocks", INDEX_NOTE_MAX_BYTES),
        ("effect", INDEX_NOTE_MAX_BYTES),
    ] {
        let mut value = base.clone();
        value[member] = json!("t".repeat(limit));
        assert!(decode(&value).is_ok(), "{member} at its limit");
        value[member] = json!("t".repeat(limit + 1));
        let refused = decode(&value).expect_err(member);
        assert_eq!(
            refused.refusal(),
            INDEX_ROW_TOO_LARGE,
            "{member}: {refused}"
        );
    }
    let mut value = base.clone();
    value["options"][0]["label"] = json!("l".repeat(INDEX_OPTION_LABEL_MAX_BYTES));
    assert!(decode(&value).is_ok());
    value["options"][0]["label"] = json!("l".repeat(INDEX_OPTION_LABEL_MAX_BYTES + 1));
    assert_eq!(
        decode(&value).expect_err("label").refusal(),
        INDEX_ROW_TOO_LARGE
    );
    let mut value = base.clone();
    let option = json!({"option_id": "o", "label": "O", "role": null});
    value["options"] = Value::Array(vec![option.clone(); PROMPT_OPTIONS_MAX]);
    assert!(decode(&value).is_ok());
    value["options"] = Value::Array(vec![option; PROMPT_OPTIONS_MAX + 1]);
    assert_eq!(
        decode(&value).expect_err("options").refusal(),
        INDEX_ROW_TOO_LARGE
    );
    let mut value = base;
    for (count, accepted) in [(0, false), (1, true), (4, true), (5, false)] {
        value["question_count"] = json!(count);
        match decode(&value) {
            Ok(_) => assert!(accepted, "question_count {count}"),
            Err(refused) => {
                assert!(!accepted, "question_count {count}");
                assert_eq!(
                    refused.refusal(),
                    INDEX_ROW_INVALID,
                    "question_count {count}"
                );
            }
        }
    }
    assert_eq!(PROMPT_QUESTIONS_MAX, 4);
}

/// A row with every member at its limit and no character JSON escapes fits
/// the row bound; the same row with texts JSON must escape does not, and is
/// refused `index_row_too_large` naming the bound by both the encoder and the
/// decoder.
#[test]
fn a_full_row_fits_the_row_bound_and_a_larger_one_is_too_large() {
    let worst = worst_row('t');
    let bytes = index::encode(&worst).expect("the full row fits");
    assert!(
        bytes.len() <= INDEX_ROW_MAX_BYTES,
        "{} bytes over the bound",
        bytes.len()
    );
    let escaped = worst_row('"');
    let refused = index::encode(&escaped).expect_err("escaped texts grow past the bound");
    assert_eq!(refused.refusal(), INDEX_ROW_TOO_LARGE);
    assert!(
        refused
            .to_string()
            .contains(&INDEX_ROW_MAX_BYTES.to_string()),
        "the detail names the bound: {refused}"
    );
    let raw = serde_json::to_vec(&escaped).expect("bytes");
    assert!(raw.len() > INDEX_ROW_MAX_BYTES);
    assert!(matches!(
        index::decode(&raw),
        Err(IndexRowError::TooLarge {
            max: INDEX_ROW_MAX_BYTES,
            ..
        })
    ));
}

/// Every member at its limit: a service key and a lane (an engine row is
/// longer by its key but carries no request text, 5c-1b, so the longest row
/// is a service row with every text), the longest kind, cause and channel
/// words, 32 options and a routing block of four steps; the texts made of
/// `fill`.
fn worst_row(fill: char) -> IndexRow {
    let token = |c: char, n: usize| c.to_string().repeat(n);
    let text = |n: usize| fill.to_string().repeat(n);
    let wide_lane =
        LaneIdentity::new(&token('a', 64), &token('w', 128), &token('l', 128)).expect("lane");
    let wide = || {
        Audience::Subject(
            GrantSubject::new(SubjectKind::Workspace, &token('i', 128), &token('g', 128))
                .expect("subject"),
        )
    };
    let routing = Routing {
        audience: wide(),
        deadline_unix_ms: Some(positive(u64::MAX)),
        escalation: steps(
            (0..ESCALATION_STEPS_MAX)
                .map(|_| EscalationStep {
                    audience: wide(),
                    after_s: seconds(u32::MAX / 4),
                })
                .collect(),
        ),
        escalation_cap_s: Some(seconds(u32::MAX)),
        fallback: Fallback::Option(id(&token('o', 128))),
        authority: Authority::Service,
        link: Link::Lane(LaneLink {
            lane: wide_lane.clone(),
            host: id(&token('h', 128)),
        }),
        mirror: Some(LinearRef {
            issue: name(&token('m', 64)),
        }),
    };
    IndexRow {
        key: IndexKey::Service {
            module: name(&token('m', 64)),
            item: id(&token('r', 128)),
        },
        revision: positive(u64::MAX),
        lane: Some(wide_lane),
        lane_label: Some(Label::new(&text(256)).expect("label")),
        host_id: Some(id(&token('h', 128))),
        kind: DecisionKind::Permission,
        title: Some(Title::new(&text(INDEX_TITLE_MAX_BYTES)).expect("title")),
        question_count: questions(4),
        options: options(
            (0..PROMPT_OPTIONS_MAX)
                .map(|_| IndexOption {
                    option_id: id(&token('o', 128)),
                    label: Some(
                        OptionLabel::new(&text(INDEX_OPTION_LABEL_MAX_BYTES)).expect("label"),
                    ),
                    role: Some(OptionRole::Approve),
                })
                .collect(),
        ),
        recommended: Some(id(&token('o', 128))),
        blocks: Some(Note::new(&text(INDEX_NOTE_MAX_BYTES)).expect("blocks")),
        undoable: Some(false),
        effect: Some(Note::new(&text(INDEX_NOTE_MAX_BYTES)).expect("effect")),
        expires_at_unix_ms: Some(positive(u64::MAX)),
        routing: Some(routing),
        phase: Phase::Closed,
        close_cause: Some(CloseCause::Answered),
        answered_via: Some(AnsweredVia::Conversation),
        option_id: Some(id(&token('o', 128))),
        superseded_by: None,
        opened_at_unix_ms: u64::MAX,
        revision_at_unix_ms: u64::MAX,
        observed_at_unix_ms: u64::MAX,
    }
}

/// Both publishers shorten a source text with `clip`: unchanged when it
/// fits, else cut at a character boundary and ended with an ellipsis,
/// within the limit.
#[test]
fn clip_shortens_at_a_character_boundary() {
    let fits: Text<8> = clip("abcdefgh").expect("fits");
    assert_eq!(fits.as_str(), "abcdefgh");
    let cut: Text<8> = clip("abcdefghij").expect("cut");
    assert_eq!(cut.as_str(), "abcde\u{2026}");
    let wide: Text<8> = clip("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}").expect("cut");
    assert_eq!(wide.as_str(), "\u{e9}\u{e9}\u{2026}");
    assert!(wide.as_str().len() <= 8);
    assert!(clip::<8>("").is_err());
    let title: Title = clip(&"q".repeat(5000)).expect("a long question");
    assert_eq!(title.as_str().len(), INDEX_TITLE_MAX_BYTES);
}

/// The single home of the lane identity (coordinator ruling Q1): its wire
/// bytes are lanes-protocol's encoding, member for member. The members and
/// their order are read from lanes-protocol's source, so a change there
/// fails here before the two encodings drift apart; a planted reorder and a
/// planted extra member prove the reader.
#[test]
fn the_lane_identity_encodes_as_lanes_protocol_s() {
    assert_eq!(
        serde_json::to_string(&lane()).expect("encode"),
        r#"{"authority":"lanes","workspace_id":"hypervibe","lane_id":"rocket"}"#
    );
    let source = include_str!("../../lanes-protocol/src/contracts/mod.rs");
    assert_eq!(
        struct_members(source, "LaneIdentity"),
        Some(vec!["authority", "workspace_id", "lane_id"]),
        "lanes-protocol's LaneIdentity members, in encoding order"
    );
    assert!(
        source.contains("#[serde(deny_unknown_fields)]\npub struct LaneIdentity {"),
        "lanes-protocol's LaneIdentity refuses unknown members, as this one does"
    );
    let back: LaneIdentity = serde_json::from_str(
        r#"{"authority":"lanes","workspace_id":"hypervibe","lane_id":"rocket"}"#,
    )
    .expect("decode");
    assert_eq!(back, lane());
    assert!(
        serde_json::from_str::<LaneIdentity>(
            r#"{"authority":"lanes","workspace_id":"w","lane_id":"l","alias":"x"}"#
        )
        .is_err()
    );
    let reordered = "pub struct LaneIdentity {\n    pub lane_id: WireId,\n    pub authority: Name,\n    pub workspace_id: WireId,\n}";
    assert_eq!(
        struct_members(reordered, "LaneIdentity"),
        Some(vec!["lane_id", "authority", "workspace_id"])
    );
    let widened = "pub struct LaneIdentity {\n    /// x\n    pub authority: Name,\n    pub workspace_id: WireId,\n    pub lane_id: WireId,\n    pub alias: Name,\n}";
    assert_ne!(
        struct_members(widened, "LaneIdentity"),
        Some(vec!["authority", "workspace_id", "lane_id"])
    );
}

/// The `pub` member names of `pub struct <name> { ... }` in `source`, in
/// order.
fn struct_members<'a>(source: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let start = source.find(&format!("pub struct {name} {{"))?;
    let body = &source[start..];
    let end = body.find("\n}")?;
    Some(
        body[..end]
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pub "))
            .filter_map(|rest| rest.split_once(':').map(|(member, _)| member.trim()))
            .collect(),
    )
}

// ------------------------------------------------------------ sabotage legs

/// A planted fault in the accepted routed block, by case: the edit and the
/// code its detector must report.
type Planted = (&'static str, fn(&mut Routing), &'static str);

/// Prove the routing detectors: each fault planted into the accepted block
/// is refused by exactly the rule that names it, and the unplanted block
/// passes. A detector that never fires would leave its case accepted.
#[test]
fn every_routing_detector_bites_on_its_planted_fault() {
    let policy = policy();
    let context = context(&policy);
    assert_eq!(routed().validate(&context), Ok(()), "the baseline passes");
    let planted: [Planted; 8] = [
        (
            "a malformed role",
            |r| r.audience = role("owners"),
            "role_address_malformed",
        ),
        (
            "a device as the audience",
            |r| r.audience = subject(SubjectKind::Device, "phone-1"),
            "audience_kind_refused",
        ),
        (
            "a relative route",
            |r| r.link = Link::Route("w/x".try_into().expect("route")),
            "route_not_absolute",
        ),
        (
            "a step applied past its own cap",
            |r| r.escalation_cap_s = Some(seconds(1000)),
            "after_past_cap",
        ),
        (
            "an extra step",
            |r| {
                r.escalation = steps(vec![
                    step("coordinator:hypervibe", 600),
                    step("fleet", 1200),
                    step("fleet", 100),
                ]);
            },
            "escalation_lengthened",
        ),
        (
            "allow_always as the fallback",
            |r| r.fallback = Fallback::Option(id(ALLOW_ALWAYS)),
            "fallback_allow_always",
        ),
        (
            "an option the prompt does not offer",
            |r| r.fallback = Fallback::Option(id("approve_all")),
            "fallback_not_offered",
        ),
        (
            "another host's item",
            |r| r.authority = Authority::Host(id("host-b")),
            "authority_not_this_host",
        ),
    ];
    let mut seen = BTreeSet::new();
    for (case, plant, code) in planted {
        let mut sabotaged = routed();
        plant(&mut sabotaged);
        assert_eq!(
            sabotaged
                .validate(&context)
                .map_err(|invalid| invalid.code()),
            Err(code),
            "{case}"
        );
        seen.insert(code);
    }
    let every: BTreeSet<&str> = RoutingInvalid::CODES.into_iter().collect();
    assert_eq!(seen, every, "every routing rule has a planted fault");
}

/// Prove the byte-stability detector: a fixture whose bytes differ from its
/// builder's is reported, an extra file is reported, and a changed key or
/// revision moves the pinned publish id.
#[test]
fn the_stability_detectors_bite_on_planted_drift() {
    let dir = std::env::temp_dir().join(format!("hv-decision-drift-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let golden = Golden::Row(Box::new(host_row(None, OBSERVED_UNIX_MS)));
    let files = BTreeMap::from([("row.json".to_owned(), golden.text())]);
    write_all(&dir, &files);
    assert!(compare(&dir, &files, "HV_NO_SUCH_BLESS", "HV_NO_SUCH_OUT", "x").is_empty());
    let drifted = golden.text().replace("\"revision\": 3", "\"revision\": 4");
    fs::write(dir.join("row.json"), drifted).expect("plant");
    let problems = compare(&dir, &files, "HV_NO_SUCH_BLESS", "HV_NO_SUCH_OUT", "x");
    assert_eq!(problems, ["row.json: differs from its builder"]);
    fs::write(dir.join("extra.json"), "{}").expect("plant");
    let problems = compare(&dir, &files, "HV_NO_SUCH_BLESS", "HV_NO_SUCH_OUT", "x");
    assert!(
        problems.iter().any(|p| p.contains("stale extra file")),
        "{problems:?}"
    );
    let _ = fs::remove_dir_all(&dir);
    let moved = IndexRow {
        key: IndexKey::Host {
            lane: lane(),
            prompt: id("p-0002"),
        },
        ..host_row(None, OBSERVED_UNIX_MS)
    };
    assert_ne!(
        moved.publish_id(),
        host_row(None, OBSERVED_UNIX_MS).publish_id()
    );
}

// ------------------------------------------------------------ the subset

/// The keywords of the lanes2 subset.
const ALLOWED: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "enum",
    "const",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "maxItems",
    "items",
    "oneOf",
    "x-lanes-max-bytes",
    "x-lanes-alphabet",
];

/// Every subset rule `schema` breaks, with its path. `optional` names the
/// members of the top-level object that may be omitted.
fn subset_violations(schema: &Value, path: &str, optional: &[&str], out: &mut Vec<String>) {
    let Some(map) = schema.as_object() else {
        out.push(format!("{path}: schema is not an object"));
        return;
    };
    for key in map.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            out.push(format!("{path}: keyword {key} outside the subset"));
        }
    }
    match map.get("type").and_then(Value::as_str) {
        Some("object") => {
            if map.get("additionalProperties") != Some(&Value::Bool(false)) {
                out.push(format!(
                    "{path}: object without additionalProperties: false"
                ));
            }
            let required: BTreeSet<&str> = map
                .get("required")
                .and_then(Value::as_array)
                .map(|names| names.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for (name, sub) in map
                .get("properties")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
            {
                if !required.contains(name.as_str()) && !optional.contains(&name.as_str()) {
                    out.push(format!("{path}: member {name} is not required"));
                }
                subset_violations(sub, &format!("{path}/{name}"), &[], out);
            }
        }
        Some("string") if !map.contains_key("enum") && !map.contains_key("const") => {
            if !map.contains_key("x-lanes-alphabet") {
                out.push(format!("{path}: string without an alphabet"));
            }
            if !map.contains_key("maxLength") || !map.contains_key("x-lanes-max-bytes") {
                out.push(format!("{path}: string without a byte bound"));
            }
        }
        Some("array") => {
            if !map.contains_key("maxItems") {
                out.push(format!("{path}: array without maxItems"));
            }
            if let Some(items) = map.get("items") {
                subset_violations(items, &format!("{path}/items"), &[], out);
            }
        }
        _ => {}
    }
    for (index, option) in map
        .get("oneOf")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        subset_violations(option, &format!("{path}/oneOf/{index}"), &[], out);
    }
}

/// The export stays inside the lanes2 subset; the one member a document may
/// omit is the row's `routing`, which the export does not require and never
/// allows as `null`.
#[test]
fn the_export_stays_inside_the_subset() {
    for (file, document) in decision_schema::documents() {
        assert_eq!(document["$schema"], decision_schema::DIALECT, "{file}");
        assert_eq!(document["$id"], file, "{file}");
        let optional: &[&str] = if file == decision_schema::INDEX_ROW_FILE {
            &decision_schema::OPTIONAL_MEMBERS
        } else {
            &[]
        };
        let mut problems = Vec::new();
        subset_violations(&document, file, optional, &mut problems);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
    let row = decision_schema::index_row_document();
    let required = row["required"].as_array().expect("required");
    assert!(!required.contains(&json!("routing")));
    assert!(required.contains(&json!("phase")) && required.contains(&json!("close_cause")));
    assert!(!valid(&row["properties"]["routing"], &Value::Null));
    let planted = json!({
        "type": "object",
        "properties": { "loose": { "type": "string" } },
        "required": []
    });
    let mut caught = Vec::new();
    subset_violations(&planted, "", &[], &mut caught);
    for expected in [
        "object without additionalProperties",
        "member loose is not required",
        "string without an alphabet",
    ] {
        assert!(
            caught.iter().any(|problem| problem.contains(expected)),
            "the subset check misses {expected}: {caught:?}"
        );
    }
}

/// The validator refuses what the decoder refuses, edit by edit, on an
/// accepted row's value.
#[test]
fn the_validator_refuses_what_the_decoder_refuses() {
    type Edit = (&'static str, fn(&mut Value));
    let edits: [Edit; 9] = [
        ("an unknown routing member", |v| {
            v["routing"]["audience_hint"] = json!("x");
        }),
        ("a missing nullable member", |v| {
            v["routing"]
                .as_object_mut()
                .expect("object")
                .remove("mirror");
        }),
        ("a zero step", |v| {
            v["routing"]["escalation"][0]["after_s"] = json!(0);
        }),
        ("a fallback word outside the set", |v| {
            v["routing"]["fallback"] = json!("apply_default");
        }),
        ("an audience of two forms", |v| {
            v["routing"]["audience"]["role"] = json!("fleet");
        }),
        ("an unknown key form", |v| {
            v["key"]["kind"] = json!("lane");
        }),
        ("the retired state member", |v| {
            v["state"] = json!("open");
        }),
        ("a phase outside the set", |v| {
            v["phase"] = json!("withdrawn")
        }),
        ("a null routing", |v| v["routing"] = Value::Null),
    ];
    let row_schema = decision_schema::index_row_document();
    let base = serde_json::to_value(host_row(None, OBSERVED_UNIX_MS)).expect("value");
    assert!(valid(&row_schema, &base), "the baseline validates");
    let mut local = serde_json::to_value(lane_local()).expect("value");
    assert!(valid(&row_schema, &local), "an omitted routing validates");
    local["routing"] = Value::Null;
    assert!(!valid(&row_schema, &local));
    for (case, edit) in edits {
        let mut value = base.clone();
        edit(&mut value);
        assert!(!valid(&row_schema, &value), "the schema accepts {case}");
        assert!(
            serde_json::from_value::<IndexRow>(value).is_err(),
            "the decoder accepts {case}"
        );
    }
    assert_round_trip_shape(&reassign(), &decision_schema::inbox_reassign_document());
    assert_round_trip_shape(
        &RoutedPrompt::new(id("p-0001"), positive(3), routed()),
        &decision_schema::routing_document(),
    );
}

fn assert_round_trip_shape<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(
    value: &T,
    schema: &Value,
) {
    let encoded = serde_json::to_value(value).expect("value");
    assert!(valid(schema, &encoded));
    let back: T = serde_json::from_value(encoded).expect("decode");
    assert_eq!(&back, value);
}

// ------------------------------------------------------------ the validator

/// Validate `instance` against `schema` over the subset's keywords.
fn validate(schema: &Value, instance: &Value, path: &str, errors: &mut Vec<String>) {
    if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
        let matching = options
            .iter()
            .filter(|option| valid(option, instance))
            .count();
        if matching != 1 {
            errors.push(format!("{path}: {matching} oneOf alternatives match"));
        }
        return;
    }
    if let Some(constant) = schema.get("const")
        && instance != constant
    {
        errors.push(format!("{path}: {instance} is not {constant}"));
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array)
        && !values.contains(instance)
    {
        errors.push(format!("{path}: {instance} is not in the enum"));
    }
    let integer = |key: &str| schema.get(key).and_then(as_integer);
    match schema.get("type").and_then(Value::as_str) {
        Some("object") => {
            let Some(map) = instance.as_object() else {
                errors.push(format!("{path}: not an object"));
                return;
            };
            let properties = schema.get("properties").and_then(Value::as_object);
            for name in schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !map.contains_key(name) {
                    errors.push(format!("{path}: missing member {name}"));
                }
            }
            for (name, value) in map {
                match properties.and_then(|p| p.get(name)) {
                    Some(sub) => validate(sub, value, &format!("{path}/{name}"), errors),
                    None => errors.push(format!("{path}: unknown member {name}")),
                }
            }
        }
        Some("string") => {
            let Some(text) = instance.as_str() else {
                errors.push(format!("{path}: not a string"));
                return;
            };
            let len = i128::try_from(text.len()).unwrap_or(i128::MAX);
            if integer("minLength").is_some_and(|min| len < min)
                || integer("maxLength").is_some_and(|max| len > max)
            {
                errors.push(format!("{path}: length {len} out of bounds"));
            }
            if schema.get("x-lanes-alphabet") == Some(&json!("token"))
                && !text.bytes().all(is_token_byte)
            {
                errors.push(format!("{path}: not a token"));
            }
        }
        Some("integer") => {
            let Some(value) = as_integer(instance) else {
                errors.push(format!("{path}: not an integer"));
                return;
            };
            if integer("minimum").is_some_and(|min| value < min)
                || integer("maximum").is_some_and(|max| value > max)
            {
                errors.push(format!("{path}: {value} out of range"));
            }
        }
        Some("boolean") if !instance.is_boolean() => {
            errors.push(format!("{path}: not a boolean"));
        }
        Some("null") if !instance.is_null() => errors.push(format!("{path}: not null")),
        Some("array") => {
            let Some(items) = instance.as_array() else {
                errors.push(format!("{path}: not an array"));
                return;
            };
            if integer("maxItems").is_some_and(|max| i128::try_from(items.len()).unwrap_or(0) > max)
            {
                errors.push(format!("{path}: too many items"));
            }
            if let Some(item) = schema.get("items") {
                for (index, value) in items.iter().enumerate() {
                    validate(item, value, &format!("{path}/{index}"), errors);
                }
            }
        }
        _ => {}
    }
}

fn valid(schema: &Value, instance: &Value) -> bool {
    let mut errors = Vec::new();
    validate(schema, instance, "", &mut errors);
    errors.is_empty()
}

fn as_integer(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}
