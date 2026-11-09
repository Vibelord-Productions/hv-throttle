//! The Lanes-owned decision documents of `hv_contracts::conversation`: the
//! routing block and its `lanes.routing/1` sibling, the
//! `command.inbox.reassign` payload and the decisions-index row
//! (LNS-FR-15, LNS-FR-16, LNS-FR-18; owner-decisions plan G1, G3 and G8).
//!
//! - The accepted fixtures under `tests/fixtures/decision/accepted/` are
//!   exactly what the builders below render (`HV_CONFORMANCE_BLESS=1`
//!   rewrites them; `HV_CONFORMANCE_OUT=<dir>` copies them to
//!   `<dir>/decision-accepted/`), each decodes to its builder's value,
//!   re-encodes to its own bytes and validates against the export.
//! - The refused fixtures under `tests/fixtures/decision/refused/` are hand
//!   written, and each is refused for exactly the reason [`REFUSED`] names:
//!   a routing rule, a row rule or a decode refusal. A decode refusal is
//!   refused by the export too; a rule refusal has a valid shape.
//! - The export under `schema/conversation/decision/` is exactly what
//!   `decision_schema::documents` renders (`HV_SCHEMA_BLESS=1` rewrites it;
//!   `HV_SCHEMA_OUT=<dir>` copies it to `<dir>/conversation-decision/`) and
//!   stays inside the lanes2 subset.
//! - The publish id is pinned: its input bytes and its digest are literals
//!   computed outside this crate.
//!
//! The routing fixtures are judged in one context: the prompt offers
//! `allow_once`, `allow_always` and `deny`; the policy path is
//! `coordinator:hypervibe` at 600 s then `fleet` at 1800 s under a 3600 s
//! cap; the validating host is `host-a`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use hv_contracts::conversation::decision_schema;
use hv_contracts::conversation::envelope::{
    ALLOW_ALWAYS, Audience, Authority, ESCALATION_STEPS_MAX, EscalationPolicy, EscalationStep,
    Fallback, InboxReassign, LaneIdentity, LaneLink, LinearRef, Link, ROUTING_SCHEMA, RoutedPrompt,
    Routing, RoutingContext, RoutingInvalid, is_role_address,
};
use hv_contracts::conversation::index::{
    self, DecisionKind, INDEX_UNAVAILABLE, IndexKey, IndexRow, IndexRowError, IndexRowInvalid,
    IndexState, Phase, Publisher,
};
use hv_contracts::ident::{BoundedVec, Id, Label, Name, is_token_byte};
use hv_contracts::identity::{GrantSubject, SubjectKind};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

// ------------------------------------------------------------ the values

/// When the fixture rows were observed: 9 November 2026, 14:53:20 UTC.
const OBSERVED_UNIX_MS: u64 = 1_762_700_000_000;
/// The routed fixture's deadline, an hour later.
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
        vec![step("coordinator:hypervibe", 600), step("fleet", 1800)],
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
        audience: Audience::Subject(
            GrantSubject::new(SubjectKind::Team, "core", "acme").expect("team"),
        ),
        deadline_unix_ms: Some(positive(DEADLINE_UNIX_MS)),
        escalation: steps(vec![
            step("coordinator:hypervibe", 600),
            step("fleet", 1800),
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
        audience: Audience::Subject(
            GrantSubject::new(SubjectKind::Person, "christian", "acme").expect("person"),
        ),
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

fn host_key() -> IndexKey {
    IndexKey::Host {
        lane: lane(),
        prompt: id("p-0001"),
    }
}

fn host_row(state: IndexState, observed_at_unix_ms: u64) -> IndexRow {
    IndexRow {
        key: host_key(),
        revision: positive(3),
        lane: None,
        kind: DecisionKind::Permission,
        state,
        observed_at_unix_ms,
        routing: Some(routed()),
    }
}

fn engine_launched() -> IndexRow {
    IndexRow {
        key: IndexKey::Engine {
            session: id("sess-01"),
            request: id("req-7"),
        },
        revision: positive(1),
        lane: Some(lane()),
        kind: DecisionKind::Result,
        state: IndexState::Open,
        observed_at_unix_ms: OBSERVED_UNIX_MS,
        routing: Some(keep_waiting()),
    }
}

fn engine_standalone() -> IndexRow {
    IndexRow {
        key: IndexKey::Engine {
            session: id("sess-02"),
            request: id("req-9"),
        },
        revision: positive(2),
        lane: None,
        kind: DecisionKind::Question,
        state: IndexState::Expired,
        observed_at_unix_ms: OBSERVED_UNIX_MS,
        routing: None,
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
    Routed(RoutedPrompt),
    Reassign(InboxReassign),
    Row(IndexRow),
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
            Golden::Routed(_) => Golden::Routed(serde_json::from_slice(bytes).expect("routing")),
            Golden::Reassign(_) => {
                Golden::Reassign(serde_json::from_slice(bytes).expect("reassign"))
            }
            Golden::Row(_) => Golden::Row(index::decode(bytes).expect("row")),
        }
    }
}

/// The accepted fixtures, by file name.
fn goldens() -> BTreeMap<&'static str, Golden> {
    BTreeMap::from([
        (
            "routing-routed.json",
            Golden::Routed(RoutedPrompt::new(id("p-0001"), positive(3), routed())),
        ),
        (
            "routing-keep-waiting.json",
            Golden::Routed(RoutedPrompt::new(id("req-7"), positive(1), keep_waiting())),
        ),
        (
            "routing-service.json",
            Golden::Routed(RoutedPrompt::new(id("p-0002"), positive(1), service())),
        ),
        ("inbox-reassign.json", Golden::Reassign(reassign())),
        (
            "index-row-host-open.json",
            Golden::Row(host_row(IndexState::Open, OBSERVED_UNIX_MS)),
        ),
        (
            "index-row-host-answered.json",
            Golden::Row(host_row(IndexState::Answered, OBSERVED_UNIX_MS + 42_000)),
        ),
        (
            "index-row-engine-launched.json",
            Golden::Row(engine_launched()),
        ),
        (
            "index-row-engine-standalone.json",
            Golden::Row(engine_standalone()),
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
/// export, and every routing block in it passes every rule in the fixture
/// context.
#[test]
fn accepted_fixtures_decode_re_encode_and_validate() {
    let policy = policy();
    for (file, golden) in goldens() {
        let Ok(found) = fs::read_to_string(fixture_dir("accepted").join(file)) else {
            continue; // accepted_fixtures_match_their_builders reports it
        };
        let decoded = golden.decode(found.as_bytes());
        assert_eq!(decoded, golden, "{file}");
        assert_eq!(decoded.text(), found, "{file}: re-encodes to its own bytes");
        let value: Value = serde_json::from_str(&found).expect("JSON");
        let mut errors = Vec::new();
        validate(&golden.schema(), &value, file, &mut errors);
        assert!(errors.is_empty(), "{file}:\n{}", errors.join("\n"));
        let routing = match &golden {
            Golden::Routed(sibling) => Some(&sibling.routing),
            Golden::Row(row) => row.routing.as_ref(),
            Golden::Reassign(_) => None,
        };
        if let Some(routing) = routing {
            assert_eq!(routing.validate(&context(&policy)), Ok(()), "{file}");
        }
    }
}

/// What a refused fixture is refused for.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// A rule with this code.
    Rule(&'static str),
    /// A decode refusal whose message holds this text.
    Decode(&'static str),
}

/// Every refused fixture and its one reason.
const REFUSED: [(&str, Expect); 12] = [
    (
        "routing-escalation-lengthened.json",
        Expect::Rule("escalation_lengthened"),
    ),
    (
        "routing-fallback-not-offered.json",
        Expect::Rule("fallback_not_offered"),
    ),
    (
        "routing-after-not-rising.json",
        Expect::Rule("after_not_rising"),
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
        "routing-route-not-absolute.json",
        Expect::Rule("route_not_absolute"),
    ),
    (
        "inbox-reassign-no-revision.json",
        Expect::Decode("missing field `revision`"),
    ),
    (
        "index-row-neither-key-form.json",
        Expect::Decode("unknown variant `service`"),
    ),
    (
        "index-row-lane-outside-key.json",
        Expect::Rule("lane_outside_key"),
    ),
    (
        "index-row-authority-disagrees.json",
        Expect::Rule("authority_disagrees"),
    ),
];

/// The refusal of one refused fixture: `Ok(code)` for a rule, `Err(message)`
/// for a decode refusal, `None` if it was accepted.
fn refusal(file: &str, bytes: &[u8]) -> Option<Result<&'static str, String>> {
    let policy = policy();
    if file.starts_with("routing-") {
        let sibling: RoutedPrompt = match serde_json::from_slice(bytes) {
            Ok(sibling) => sibling,
            Err(error) => return Some(Err(error.to_string())),
        };
        return sibling
            .routing
            .validate(&context(&policy))
            .err()
            .map(|invalid| Ok(invalid.code()));
    }
    if file.starts_with("inbox-reassign-") {
        let payload: InboxReassign = match serde_json::from_slice(bytes) {
            Ok(payload) => payload,
            Err(error) => return Some(Err(error.to_string())),
        };
        return payload.check().err().map(|invalid| Ok(invalid.code()));
    }
    match index::decode(bytes) {
        Ok(_) => None,
        Err(IndexRowError::Invalid(invalid)) => Some(Ok(invalid.code())),
        Err(other) => Some(Err(other.to_string())),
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
/// type's), and a decode refusal is refused by the export too. The table
/// and the directory list the same files.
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
    for (file, expect) in REFUSED {
        let bytes = fs::read(fixture_dir("refused").join(file)).expect("fixture");
        let value: Value = serde_json::from_slice(&bytes).expect("JSON");
        let valid_shape = valid(&schema_of(file), &value);
        match (expect, refusal(file, &bytes)) {
            (Expect::Rule(code), Some(Ok(found))) => {
                assert_eq!(found, code, "{file}");
                assert!(valid_shape, "{file}: a rule refusal keeps a valid shape");
            }
            (Expect::Decode(text), Some(Err(message))) => {
                assert!(message.contains(text), "{file}: {message}");
                assert!(!valid_shape, "{file}: the export accepts a decode refusal");
            }
            (expect, found) => panic!("{file}: expected {expect:?}, found {found:?}"),
        }
    }
    // The fixtures named by the owner-decisions plan G1 are among them.
    for named in [
        "routing-escalation-lengthened.json",
        "routing-fallback-not-offered.json",
        "routing-after-not-rising.json",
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
    let row = host_row(IndexState::Open, OBSERVED_UNIX_MS);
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
/// that fires sooner, is accepted; an extra step, another audience, a later
/// step or a higher cap lengthens it.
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
    let lengthened = [
        vec![
            step("coordinator:hypervibe", 600),
            step("fleet", 1800),
            step("coordinator:ops", 2400),
        ],
        vec![step("fleet", 600)],
        vec![step("coordinator:hypervibe", 601)],
        vec![step("coordinator:hypervibe", 600), step("fleet", 1801)],
    ];
    for longer in lengthened {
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
    let past_policy_cap = with_path(vec![
        step("coordinator:hypervibe", 600),
        step("fleet", 3601),
    ]);
    let no_cap = Routing {
        escalation_cap_s: None,
        ..past_policy_cap
    };
    assert_eq!(
        no_cap.validate(&context).map_err(|invalid| invalid.code()),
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
/// or below its revision, the item is lane-local and its row carries
/// `routing: null`; a sibling applies from its revision until a newer one.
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
    let local = IndexRow {
        routing: None,
        ..host_row(IndexState::Open, OBSERVED_UNIX_MS)
    };
    assert_eq!(local.check(), Ok(()));
    let text = serde_json::to_string(&local).expect("serialize");
    assert!(text.contains("\"routing\":null"), "{text}");
    let missing = text.replace(",\"routing\":null", "");
    assert!(
        serde_json::from_str::<IndexRow>(&missing).is_err(),
        "a lane-local row spells routing as null, never by absence"
    );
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

#[test]
fn role_audiences_are_fleet_or_a_board_coordinator() {
    for good in [
        "fleet",
        "coordinator:hypervibe",
        "coordinator:bw-tools",
        "coordinator:a.b_c",
    ] {
        assert!(is_role_address(good), "{good}");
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
    let long = format!("coordinator:{}", "b".repeat(65));
    assert!(!is_role_address(&long));
}

#[test]
fn a_policy_is_a_valid_path() {
    assert!(EscalationPolicy::new(vec![], seconds(1)).is_ok());
    assert_eq!(
        EscalationPolicy::new(vec![step("fleet", 600), step("fleet", 600)], seconds(3600))
            .map_err(|invalid| invalid.code()),
        Err("after_not_rising")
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
/// the item opens at next, and refuses a malformed role.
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
    let open = host_row(IndexState::Open, OBSERVED_UNIX_MS);
    let answered = host_row(IndexState::Answered, OBSERVED_UNIX_MS + 42_000);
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
    let repeat = host_row(IndexState::Open, OBSERVED_UNIX_MS + 7);
    assert_eq!(
        repeat.publish_id(),
        open.publish_id(),
        "a repeated open row"
    );
    let again = IndexRow {
        routing: None,
        ..host_row(IndexState::Answered, OBSERVED_UNIX_MS + 99)
    };
    assert_eq!(
        again.publish_id(),
        answered.publish_id(),
        "a repeated close row"
    );
    // Every closing state is one phase: a close is one row per revision.
    for state in [
        IndexState::Answered,
        IndexState::Withdrawn,
        IndexState::Expired,
        IndexState::Superseded,
    ] {
        assert_eq!(state.phase(), Phase::Closed);
        assert_eq!(
            host_row(state, OBSERVED_UNIX_MS).publish_id(),
            answered.publish_id()
        );
    }
    let next = IndexRow {
        revision: positive(4),
        ..open.clone()
    };
    assert_ne!(next.publish_id(), open.publish_id());
}

/// The index keeps the greatest `(revision, phase)` per key: a close
/// supersedes its open, a later revision supersedes both, nothing
/// supersedes a row of another key.
#[test]
fn a_row_supersedes_by_revision_then_phase() {
    let open = host_row(IndexState::Open, OBSERVED_UNIX_MS);
    let answered = host_row(IndexState::Answered, OBSERVED_UNIX_MS);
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

/// Contract rule 6: each key form has one publisher, and the row's lane is
/// the key's for a host row and the member for an engine row.
#[test]
fn each_key_form_has_one_publisher() {
    assert_eq!(host_key().publisher(), Publisher::Host);
    assert_eq!(engine_launched().key.publisher(), Publisher::Engine);
    let open = host_row(IndexState::Open, OBSERVED_UNIX_MS);
    assert_eq!(open.lane(), Some(&lane()));
    assert_eq!(engine_launched().lane(), Some(&lane()));
    assert_eq!(engine_standalone().lane(), None);
    let engine_key: Value = serde_json::to_value(engine_launched().key).expect("value");
    assert_eq!(
        engine_key,
        json!({"kind": "engine", "session": "sess-01", "request": "req-7"})
    );
    let host: Value = serde_json::to_value(host_key()).expect("value");
    assert_eq!(
        host,
        json!({
            "kind": "host",
            "lane": {"authority": "lanes", "workspace_id": "hypervibe", "lane_id": "rocket"},
            "prompt": "p-0001"
        })
    );
    assert_eq!(INDEX_UNAVAILABLE, "index_unavailable");
}

/// The row rules: a host row's lane is null; the routing authority agrees
/// with the key (an engine row's is its own session's engine; a host row's
/// never an engine); an embedded block keeps the context-free routing rules.
#[test]
fn the_row_rules_hold_the_key_and_the_authority_together() {
    let open = host_row(IndexState::Open, OBSERVED_UNIX_MS);
    assert_eq!(open.check(), Ok(()));
    let twice = IndexRow {
        lane: Some(lane()),
        ..open.clone()
    };
    assert_eq!(twice.check(), Err(IndexRowInvalid::LaneOutsideKey));
    let service_host = IndexRow {
        routing: Some(service()),
        ..open.clone()
    };
    assert_eq!(service_host.check(), Ok(()), "a host carries service items");
    let engine_on_host = IndexRow {
        routing: Some(keep_waiting()),
        ..open.clone()
    };
    assert_eq!(
        engine_on_host.check().map_err(|invalid| invalid.code()),
        Err("authority_disagrees")
    );
    let other_session = IndexRow {
        routing: Some(Routing {
            authority: Authority::Engine(id("sess-99")),
            ..keep_waiting()
        }),
        ..engine_launched()
    };
    assert_eq!(
        other_session.check().map_err(|invalid| invalid.code()),
        Err("authority_disagrees")
    );
    let host_on_engine = IndexRow {
        routing: Some(routed()),
        ..engine_launched()
    };
    assert!(host_on_engine.check().is_err());
    let unshaped = IndexRow {
        routing: Some(with_path(vec![step("fleet", 900), step("fleet", 900)])),
        ..open.clone()
    };
    assert_eq!(
        unshaped.check().map_err(|invalid| invalid.code()),
        Err("after_not_rising")
    );
    assert!(
        index::encode(&twice).is_err(),
        "encode checks the rules too"
    );
    let bytes = index::encode(&open).expect("encode");
    assert_eq!(index::decode(&bytes).expect("decode"), open);
    let oversized = vec![b' '; index::INDEX_ROW_MAX_BYTES + 1];
    assert!(matches!(
        index::decode(&oversized),
        Err(IndexRowError::TooLarge { .. })
    ));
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
            "a step that does not rise",
            |r| r.escalation = steps(vec![step("coordinator:hypervibe", 600), step("fleet", 600)]),
            "after_not_rising",
        ),
        (
            "a relative route",
            |r| r.link = Link::Route("w/x".try_into().expect("route")),
            "route_not_absolute",
        ),
        (
            "a step past its own cap",
            |r| r.escalation_cap_s = Some(seconds(1000)),
            "after_past_cap",
        ),
        (
            "an extra step",
            |r| {
                r.escalation = steps(vec![
                    step("coordinator:hypervibe", 600),
                    step("fleet", 1800),
                    step("fleet", 1900),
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
/// builder's (a reordered member, a changed value) is reported, and a
/// changed key or revision moves the pinned publish id.
#[test]
fn the_stability_detectors_bite_on_planted_drift() {
    let dir = std::env::temp_dir().join(format!("hv-decision-drift-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let golden = Golden::Row(host_row(IndexState::Open, OBSERVED_UNIX_MS));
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
        ..host_row(IndexState::Open, OBSERVED_UNIX_MS)
    };
    assert_ne!(
        moved.publish_id(),
        host_row(IndexState::Open, OBSERVED_UNIX_MS).publish_id()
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

/// Every subset rule `schema` breaks, with its path.
fn subset_violations(schema: &Value, path: &str, out: &mut Vec<String>) {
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
                if !required.contains(name.as_str()) {
                    out.push(format!("{path}: member {name} is not required"));
                }
                subset_violations(sub, &format!("{path}/{name}"), out);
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
                subset_violations(items, &format!("{path}/items"), out);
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
        subset_violations(option, &format!("{path}/oneOf/{index}"), out);
    }
}

#[test]
fn the_export_stays_inside_the_subset() {
    for (file, document) in decision_schema::documents() {
        assert_eq!(document["$schema"], decision_schema::DIALECT, "{file}");
        assert_eq!(document["$id"], file, "{file}");
        let mut problems = Vec::new();
        subset_violations(&document, file, &mut problems);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
    let planted = json!({
        "type": "object",
        "properties": { "loose": { "type": "string" } },
        "required": []
    });
    let mut caught = Vec::new();
    subset_violations(&planted, "", &mut caught);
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

/// The validator refuses what the decoder refuses, edit by edit, on the
/// accepted fixtures' values.
#[test]
fn the_validator_refuses_what_the_decoder_refuses() {
    type Edit = (&'static str, fn(&mut Value));
    let edits: [Edit; 7] = [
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
            v["routing"]["escalation"][0]["after_s"] = json!(0)
        }),
        ("a fallback word outside the set", |v| {
            v["routing"]["fallback"] = json!("apply_default");
        }),
        ("an audience of two forms", |v| {
            v["routing"]["audience"]["role"] = json!("fleet");
        }),
        ("an unknown key form", |v| {
            v["key"]["kind"] = json!("service");
        }),
        ("a state outside the set", |v| v["state"] = json!("closed")),
    ];
    let row_schema = decision_schema::index_row_document();
    let base = serde_json::to_value(host_row(IndexState::Open, OBSERVED_UNIX_MS)).expect("value");
    assert!(valid(&row_schema, &base), "the baseline validates");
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
