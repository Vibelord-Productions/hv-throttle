//! `hv.session-list/1` (Rocket!'s form of 19 November 2026, draft 2): the
//! recorded answers round-trip byte for byte, every closed word and every
//! bound refuses one step outside it, the rules that span members refuse by
//! name, and the export under `schema/session-list/` is what the types
//! render.
//!
//! The fixtures under `tests/fixtures/session_list/` were written by hand
//! from the form. No code of this crate produced them.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::conversation::index::DecisionKind;
use hv_contracts::conversation::session_list::{
    Attention, CURSOR_MAX_BYTES, CUSTOM_NAME_MAX_BYTES, DOCUMENT_MAX_BYTES, DeniedReason,
    LIMIT_DEFAULT, Live, OpenTurnState, REVISION_MAX_BYTES, ROLE_MAX_BYTES, ROWS_MAX, ReadableRow,
    RowsView, SCHEMA_ID, SESSION_ID_BYTES, SUBJECT_MAX_BYTES, SessionCounts, SessionGroup,
    SessionListAnswer, SessionListDenied, SessionListDocument, SessionListError, SessionListPage,
    SessionListRequest, SessionListRow, SessionListRule, THREAD_ID_MAX_BYTES,
    TITLE_CONTAINS_MAX_BYTES, TITLE_MAX_BYTES, TURN_ID_MAX_BYTES, TurnEnd, UnreadableReason,
    WORKSPACE_ROOT_MAX_BYTES, schema,
};
use hv_contracts::ident::{BoundError, BoundedVec, ID_MAX_BYTES};
use hv_contracts::model::WireEnum;
use hv_contracts::schema::{DIALECT, render};
use serde::Serialize;
use serde_json::{Value, json};

/// The recorded answers: four pages, `unchanged` and `denied`.
const ANSWERS: [&str; 6] = [
    "page_full.json",
    "page_empty_home.json",
    "page_unreadable_row.json",
    "page_per_session_other_thread.json",
    "unchanged.json",
    "denied.json",
];

/// The recorded requests.
const REQUESTS: [&str; 2] = ["request_default.json", "request_full.json"];

fn fixture_text(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/session_list")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&fixture_text(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

fn document(name: &str) -> SessionListDocument {
    SessionListDocument::decode(fixture_text(name).as_bytes())
        .unwrap_or_else(|error| panic!("{name}: {error}"))
}

fn page_of(name: &str) -> SessionListPage {
    match document(name).answer {
        SessionListAnswer::Page(page) => page,
        other => panic!("{name}: expected a page, found {other:?}"),
    }
}

fn readable(row: &SessionListRow) -> &ReadableRow {
    match row {
        SessionListRow::Yes(row) => row,
        SessionListRow::No(row) => panic!("expected a readable row, found {row:?}"),
    }
}

fn decode(value: &Value) -> Result<SessionListDocument, SessionListError> {
    SessionListDocument::decode(value.to_string().as_bytes())
}

fn request(value: &Value) -> Result<SessionListRequest, serde_json::Error> {
    serde_json::from_str(&value.to_string())
}

/// The decoder's message for a document that is refused while it decodes.
fn refusal(value: &Value) -> String {
    match decode(value) {
        Err(SessionListError::Decode { message, .. }) => message,
        other => panic!("expected a decode refusal, found {other:?}"),
    }
}

/// The rule a document breaks, with the member and the row it names.
fn rule_of(value: &Value) -> (SessionListRule, &'static str, Option<usize>) {
    match decode(value) {
        Err(SessionListError::Rule { member, row, rule }) => (rule, member, row),
        other => panic!("expected a rule refusal, found {other:?}"),
    }
}

fn pretty<T: Serialize>(value: &T) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("encodes");
    text.push('\n');
    text
}

/// The member at `pointer`, to change in place.
fn at<'a>(value: &'a mut Value, pointer: &str) -> &'a mut Value {
    value
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("no member at {pointer}"))
}

/// `value` with the member at `pointer` set to `member`.
fn with(mut value: Value, pointer: &str, member: Value) -> Value {
    *at(&mut value, pointer) = member;
    value
}

/// `value` without the member `name` of the object at `pointer`.
fn without(mut value: Value, pointer: &str, name: &str) -> Value {
    let removed = at(&mut value, pointer)
        .as_object_mut()
        .and_then(|members| members.remove(name));
    assert!(removed.is_some(), "no member {name} at {pointer}");
    value
}

/// `value` with the new member `name` in the object at `pointer`.
fn adding(mut value: Value, pointer: &str, name: &str, member: Value) -> Value {
    at(&mut value, pointer)[name] = member;
    value
}

fn words<E: WireEnum>() -> Vec<&'static str> {
    E::ALL.iter().map(|word| word.wire()).collect()
}

/// The `n`th session id of a made page: `rk_` and 26 digits.
fn session_id(n: usize) -> String {
    format!("rk_{n:026}")
}

/// A page of `count` rows, each a copy of the recorded ended row under a
/// session id of its own, with counts that cover them.
fn page_of_rows(count: usize) -> Value {
    let mut value = fixture("page_full.json");
    let row = at(&mut value, "/answer/body/rows/3").clone();
    let rows: Vec<Value> = (0..count)
        .map(|n| with(row.clone(), "/session", json!(session_id(n))))
        .collect();
    *at(&mut value, "/answer/body/rows") = Value::Array(rows);
    *at(&mut value, "/answer/body/counts") =
        json!({ "needs_you": 0, "working": 0, "ended": count, "total": count });
    value
}

#[test]
fn every_recorded_answer_round_trips_byte_for_byte() {
    for name in ANSWERS {
        let text = fixture_text(name);
        let decoded = document(name);
        assert_eq!(
            pretty(&decoded),
            text,
            "{name}: decoding then encoding gives the recorded bytes"
        );
        let compact = decoded
            .encode()
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(SessionListDocument::decode(&compact), Ok(decoded), "{name}");
    }
}

#[test]
fn every_recorded_request_round_trips_byte_for_byte_and_takes_its_defaults() {
    for name in REQUESTS {
        let text = fixture_text(name);
        let decoded: SessionListRequest =
            serde_json::from_str(&text).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(pretty(&decoded), text, "{name}");
    }
    let empty = request(&fixture("request_default.json")).expect("the empty request");
    assert_eq!(empty, SessionListRequest::default());
    assert_eq!(empty.view(), RowsView::Conversation);
    assert_eq!(empty.group(), SessionGroup::All);
    assert_eq!((empty.limit(), LIMIT_DEFAULT), (50, 50));
    assert!(!empty.include_archived());
    let full = request(&fixture("request_full.json")).expect("the full request");
    assert_eq!(full.view(), RowsView::Session);
    assert_eq!(full.group(), SessionGroup::NeedsYou);
    assert_eq!(full.limit(), 100);
    assert!(full.include_archived());
    assert_eq!(full.role.as_ref().map(|role| role.as_str()), Some("hyper"));
    assert_eq!(
        full.title_contains.as_ref().map(|text| text.as_str()),
        Some("journal")
    );
    assert!(full.after.is_some() && full.if_revision.is_some());
}

#[test]
fn the_full_page_states_what_the_form_lists() {
    let page = page_of("page_full.json");
    assert!(page.complete && page.unread.is_none());
    let counts = SessionCounts {
        needs_you: 2,
        working: 3,
        ended: 6,
        total: 12,
    };
    assert_eq!(page.counts, counts, "the counts are over the home");
    assert_eq!(page.rows.len(), 6, "the rows are one page of it");
    assert!(page.next.is_some(), "more pages follow");

    let waiting = readable(&page.rows[0]);
    assert_eq!(waiting.live, Live::Yes);
    assert_eq!(
        waiting.turn.as_ref().map(|turn| turn.state),
        Some(OpenTurnState::AwaitingApproval)
    );
    assert_eq!(
        waiting.last_turn.map(|turn| turn.end),
        Some(TurnEnd::Completed)
    );
    match &waiting.attention {
        Attention::Open {
            kind,
            count,
            subject,
            ..
        } => {
            assert_eq!((*kind, *count), (DecisionKind::Permission, 2));
            assert_eq!(
                subject.as_ref().map(|line| line.as_str()),
                Some("Run cargo test in crates/hv-engine?")
            );
        }
        Attention::None {} => panic!("the first row waits on an approval"),
    }
    // Two threads of one session are two rows of a per-conversation page.
    let sibling = readable(&page.rows[1]);
    assert_eq!(sibling.session, waiting.session);
    assert_ne!(sibling.thread, waiting.thread);
    assert!(sibling.other_threads.is_none());
    // An engine stopped while a turn was open: the turn is open, no engine runs.
    let stopped = readable(&page.rows[2]);
    assert_eq!(stopped.live, Live::No);
    assert_eq!(
        stopped.turn.as_ref().map(|turn| turn.state),
        Some(OpenTurnState::Running)
    );
    assert!(stopped.role.is_none(), "a plain session has no role word");
    // A session with no thread yet is one row with `thread: null`.
    let fresh = readable(&page.rows[4]);
    assert!(fresh.thread.is_none() && fresh.title.is_none() && fresh.turn.is_none());
    assert_eq!(fresh.attention, Attention::None {});
    assert_eq!(fresh.live, Live::Unknown);
    assert!(readable(&page.rows[5]).archived_at_unix_ms.is_some());
}

#[test]
fn a_per_session_row_carries_the_strongest_attention_of_another_thread() {
    let page = page_of("page_per_session_other_thread.json");
    for row in &page.rows {
        assert!(readable(row).other_threads.is_some());
    }
    let row = readable(&page.rows[0]);
    // The thread shown only runs: nothing in it waits for the person.
    assert_eq!(
        row.turn.as_ref().map(|turn| turn.state),
        Some(OpenTurnState::Running)
    );
    // The approval waits in the session's other thread, and the row says so.
    assert!(matches!(
        row.attention,
        Attention::Open {
            kind: DecisionKind::Permission,
            count: 1,
            ..
        }
    ));
    assert_eq!(row.other_threads, Some(1));
    assert_eq!(page.counts.needs_you, 1);
    // The per-conversation page shows the same request on the other thread.
    let full = page_of("page_full.json");
    let other = readable(&full.rows[0]);
    assert_eq!(other.session, row.session);
    assert_ne!(other.thread, row.thread);
    assert_eq!(
        other.turn.as_ref().map(|turn| turn.state),
        Some(OpenTurnState::AwaitingApproval)
    );
}

#[test]
fn a_row_that_cannot_be_read_is_still_listed_and_the_page_is_not_complete() {
    let page = page_of("page_unreadable_row.json");
    assert!(!page.complete);
    assert_eq!(page.unread, Some(3));
    let reasons: Vec<UnreadableReason> = page
        .rows
        .iter()
        .filter_map(|row| match row {
            SessionListRow::No(row) => Some(row.reason),
            SessionListRow::Yes(_) => None,
        })
        .collect();
    assert_eq!(
        reasons,
        [
            UnreadableReason::ChangedWhileRead,
            UnreadableReason::Damaged,
            UnreadableReason::NeedsMigration,
        ]
    );
    assert_eq!(reasons.len(), UnreadableReason::ALL.len());
    for row in &page.rows {
        assert_eq!(row.session().as_str().len(), SESSION_ID_BYTES);
    }
}

#[test]
fn unchanged_and_denied_are_answers_of_their_own_with_no_rows() {
    assert!(matches!(
        document("unchanged.json").answer,
        SessionListAnswer::Unchanged(_)
    ));
    let denied = SessionListDenied {
        reason: DeniedReason::JournalFolderUnreadable,
    };
    assert_eq!(
        document("denied.json").answer,
        SessionListAnswer::Denied(denied)
    );
    for name in ["unchanged.json", "denied.json"] {
        for member in ["rows", "counts", "complete", "next"] {
            let value = adding(fixture(name), "/answer/body", member, json!([]));
            assert!(
                refusal(&value).contains("unknown field"),
                "{name} with {member}"
            );
        }
    }
    // An empty home is a page with no rows, never `denied`.
    let empty = page_of("page_empty_home.json");
    assert!(empty.rows.is_empty() && empty.complete && empty.next.is_none());
    assert_eq!(empty.counts, SessionCounts::default());
}

#[test]
fn every_closed_set_holds_the_words_of_the_form() {
    assert_eq!(SCHEMA_ID, "hv.session-list/1");
    assert_eq!(words::<RowsView>(), ["conversation", "session"]);
    assert_eq!(
        words::<SessionGroup>(),
        ["needs_you", "working", "ended", "all"]
    );
    assert_eq!(words::<Live>(), ["yes", "no", "unknown"]);
    assert_eq!(
        words::<OpenTurnState>(),
        [
            "running",
            "steering",
            "awaiting_approval",
            "awaiting_input",
            "paused"
        ]
    );
    assert_eq!(
        words::<TurnEnd>(),
        ["completed", "failed", "cancelled", "interrupted"]
    );
    assert_eq!(
        words::<UnreadableReason>(),
        ["needs_migration", "damaged", "changed_while_read"]
    );
    assert_eq!(
        words::<DeniedReason>(),
        ["not_home_owner", "journal_folder_unreadable"]
    );
    let mut kinds = words::<DecisionKind>();
    kinds.sort_unstable();
    assert_eq!(
        kinds,
        ["commission", "input", "permission", "question", "result"]
    );
}

/// The open-turn words are the engine's turn states that do not end a turn,
/// and the end words are the engine's execution axis.
#[cfg(feature = "conv-rocket-app")]
#[test]
fn the_turn_words_are_the_engines_own() {
    use hv_contracts::conversation::rocket_app::outcome::Execution;
    use hv_contracts::conversation::rocket_app::thread::TurnState;
    let open: Vec<&str> = words::<TurnState>()
        .into_iter()
        .filter(|word| !["completed", "interrupted", "failed", "cancelled"].contains(word))
        .collect();
    assert_eq!(words::<OpenTurnState>(), open);
    assert_eq!(words::<TurnEnd>(), words::<Execution>());
}

#[test]
fn an_unknown_member_is_refused_wherever_it_stands() {
    let recorded = fixture("refused/unknown_member.json");
    assert!(refusal(&recorded).contains("unknown field `pinned`"));
    let full = fixture("page_full.json");
    for pointer in [
        "",
        "/answer",
        "/answer/body",
        "/answer/body/counts",
        "/answer/body/rows/0",
        "/answer/body/rows/0/turn",
        "/answer/body/rows/0/last_turn",
        "/answer/body/rows/0/attention",
        "/answer/body/rows/1/attention",
    ] {
        let value = adding(full.clone(), pointer, "sidecar", json!(true));
        let message = refusal(&value);
        assert!(message.contains("sidecar"), "{pointer:?}: {message}");
    }
    let unreadable = fixture("page_unreadable_row.json");
    let value = adding(unreadable, "/answer/body/rows/0", "title", json!("x"));
    assert!(refusal(&value).contains("unknown field `title`"));
    let recorded = fixture("refused/request_unknown_member.json");
    assert!(request(&recorded).is_err());
    let value = adding(fixture("request_full.json"), "", "pinned", json!(true));
    assert!(request(&value).is_err());
}

#[test]
fn an_unknown_word_is_refused_in_every_closed_set() {
    let recorded = fixture("refused/unknown_enum_word.json");
    assert!(refusal(&recorded).contains("unknown variant `maybe`"));
    let cases = [
        ("page_full.json", "/answer/kind", "listing"),
        ("page_full.json", "/answer/body/rows/0/readable", "maybe"),
        ("page_full.json", "/answer/body/rows/0/live", "maybe"),
        (
            "page_full.json",
            "/answer/body/rows/0/turn/state",
            "completed",
        ),
        (
            "page_full.json",
            "/answer/body/rows/0/last_turn/end",
            "running",
        ),
        (
            "page_full.json",
            "/answer/body/rows/0/attention/state",
            "waiting",
        ),
        (
            "page_full.json",
            "/answer/body/rows/0/attention/kind",
            "approval",
        ),
        (
            "page_unreadable_row.json",
            "/answer/body/rows/0/reason",
            "locked",
        ),
        ("denied.json", "/answer/body/reason", "forbidden"),
    ];
    for (name, pointer, word) in cases {
        let value = with(fixture(name), pointer, json!(word));
        let message = refusal(&value);
        assert!(
            message.contains(&format!("unknown variant `{word}`")),
            "{pointer}: {message}"
        );
    }
    // The schema word is one word: a later version is another family.
    let value = with(
        fixture("denied.json"),
        "/schema",
        json!("hv.session-list/2"),
    );
    assert!(refusal(&value).contains("is not hv.session-list/1"));
    for (member, word) in [("rows", "thread"), ("group", "archived")] {
        let value = with(
            fixture("request_full.json"),
            &format!("/{member}"),
            json!(word),
        );
        assert!(request(&value).is_err(), "{member}: {word}");
    }
}

#[test]
fn every_string_takes_its_bound_and_refuses_one_byte_over() {
    let recorded = fixture("refused/over_long_string.json");
    let over = BoundError::TooLong {
        max: TITLE_MAX_BYTES,
        len: TITLE_MAX_BYTES + 1,
    };
    assert!(refusal(&recorded).contains(&over.to_string()));

    let row = "/answer/body/rows/0";
    let cases = [
        (format!("{row}/thread"), THREAD_ID_MAX_BYTES, 128),
        (format!("{row}/title"), TITLE_MAX_BYTES, 256),
        (format!("{row}/name"), CUSTOM_NAME_MAX_BYTES, 256),
        (format!("{row}/turn/id"), TURN_ID_MAX_BYTES, 128),
        (format!("{row}/attention/subject"), SUBJECT_MAX_BYTES, 256),
        (format!("{row}/role"), ROLE_MAX_BYTES, 64),
        (format!("{row}/commission"), ID_MAX_BYTES, 128),
        (
            format!("{row}/workspace_root"),
            WORKSPACE_ROOT_MAX_BYTES,
            4096,
        ),
        ("/answer/body/revision".to_owned(), REVISION_MAX_BYTES, 128),
        ("/answer/body/next".to_owned(), CURSOR_MAX_BYTES, 512),
    ];
    for (pointer, bound, documented) in cases {
        assert_eq!(bound, documented, "{pointer}");
        let full = fixture("page_full.json");
        let at_bound = with(full.clone(), &pointer, json!("a".repeat(bound)));
        assert!(decode(&at_bound).is_ok(), "{pointer} at {bound} bytes");
        let over = with(full, &pointer, json!("a".repeat(bound + 1)));
        let expected = BoundError::TooLong {
            max: bound,
            len: bound + 1,
        };
        let message = refusal(&over);
        assert!(
            message.contains(&expected.to_string()),
            "{pointer}: {message}"
        );
    }
    // A session id is exactly its grammar: one character more is refused.
    assert_eq!(SESSION_ID_BYTES, 29);
    let longer = format!("{}0", session_id(1));
    let value = with(
        fixture("page_full.json"),
        "/answer/body/rows/0/session",
        json!(longer),
    );
    assert!(refusal(&value).contains("native session id"));
    // An empty string is refused: an empty member is absent or null.
    let value = with(
        fixture("page_full.json"),
        "/answer/body/rows/0/title",
        json!(""),
    );
    assert!(refusal(&value).contains(&BoundError::Empty.to_string()));

    let request_cases = [
        ("/role", ROLE_MAX_BYTES),
        ("/after", CURSOR_MAX_BYTES),
        ("/title_contains", TITLE_CONTAINS_MAX_BYTES),
        ("/if_revision", REVISION_MAX_BYTES),
    ];
    for (pointer, bound) in request_cases {
        let full = fixture("request_full.json");
        let at_bound = with(full.clone(), pointer, json!("a".repeat(bound)));
        assert!(request(&at_bound).is_ok(), "{pointer} at {bound} bytes");
        let over = with(full, pointer, json!("a".repeat(bound + 1)));
        assert!(request(&over).is_err(), "{pointer} over {bound} bytes");
    }
}

#[test]
fn a_page_takes_the_page_bound_of_rows_and_refuses_one_more() {
    assert_eq!(ROWS_MAX, 500);
    let page = decode(&page_of_rows(ROWS_MAX)).expect("a page of exactly the bound");
    match page.answer {
        SessionListAnswer::Page(page) => assert_eq!(page.rows.len(), ROWS_MAX),
        other => panic!("expected a page, found {other:?}"),
    }
    let over = BoundError::TooMany {
        max: ROWS_MAX,
        len: ROWS_MAX + 1,
    };
    let message = refusal(&page_of_rows(ROWS_MAX + 1));
    assert!(message.contains(&over.to_string()), "{message}");
    let rows: Vec<u8> = vec![0; ROWS_MAX + 1];
    assert_eq!(BoundedVec::<u8, ROWS_MAX>::new(rows), Err(over));
}

#[test]
fn a_request_limit_is_one_to_the_page_bound_and_never_clamped() {
    assert!(request(&fixture("refused/request_limit_zero.json")).is_err());
    for (limit, accepted) in [(1, true), (500, true), (501, false), (0, false)] {
        let value = with(fixture("request_full.json"), "/limit", json!(limit));
        assert_eq!(request(&value).is_ok(), accepted, "limit {limit}");
    }
    let value = with(fixture("request_full.json"), "/limit", json!(-1));
    assert!(request(&value).is_err());
}

#[test]
fn an_optional_member_is_absent_never_null_and_a_nullable_one_is_never_absent() {
    let recorded = fixture("refused/null_optional_member.json");
    assert!(decode(&recorded).is_err());
    let full = fixture("page_full.json");
    let row = "/answer/body/rows/0";
    for (pointer, member) in [
        ("/answer/body", "next"),
        (row, "title"),
        (row, "name"),
        (row, "commission"),
        (row, "workspace_root"),
        ("/answer/body/rows/0/attention", "subject"),
    ] {
        let absent = without(full.clone(), pointer, member);
        assert!(decode(&absent).is_ok(), "{pointer} without {member}");
        let null = with(full.clone(), &format!("{pointer}/{member}"), Value::Null);
        assert!(decode(&null).is_err(), "{pointer} with {member}: null");
    }
    for member in ["unread", "other_threads"] {
        let pointer = if member == "unread" {
            "/answer/body"
        } else {
            row
        };
        let null = adding(full.clone(), pointer, member, Value::Null);
        assert!(decode(&null).is_err(), "{member}: null");
    }
    for member in ["thread", "archived_at_unix_ms", "turn", "last_turn", "role"] {
        let absent = without(full.clone(), "/answer/body/rows/2", member);
        assert!(
            refusal(&absent).contains(&format!("missing field `{member}`")),
            "{member} absent"
        );
    }
    // The stopped row has no request open, so each nullable member may be null.
    for member in ["archived_at_unix_ms", "turn", "last_turn", "role"] {
        let pointer = format!("/answer/body/rows/2/{member}");
        assert!(
            decode(&with(full.clone(), &pointer, Value::Null)).is_ok(),
            "{member}: null"
        );
    }
    for member in [
        "rows",
        "group",
        "role",
        "after",
        "limit",
        "include_archived",
        "title_contains",
        "if_revision",
    ] {
        let pointer = format!("/{member}");
        let null = with(fixture("request_full.json"), &pointer, Value::Null);
        assert!(request(&null).is_err(), "request {member}: null");
        let absent = without(fixture("request_full.json"), "", member);
        assert!(request(&absent).is_ok(), "request without {member}");
    }
}

/// A document that breaks exactly `rule`, with the member and row the
/// refusal names.
fn breaking(rule: SessionListRule) -> (Value, &'static str, Option<usize>) {
    let full = fixture("page_full.json");
    let per_session = fixture("page_per_session_other_thread.json");
    let unreadable = fixture("page_unreadable_row.json");
    let body = "/answer/body";
    match rule {
        SessionListRule::IncompleteWithoutUnread => (
            fixture("refused/incomplete_without_unread.json"),
            "answer.body.unread",
            None,
        ),
        SessionListRule::UnreadOnComplete => (
            adding(full, body, "unread", json!(1)),
            "answer.body.unread",
            None,
        ),
        SessionListRule::UnreadableRowOnComplete => (
            without(
                with(unreadable, "/answer/body/complete", json!(true)),
                body,
                "unread",
            ),
            "answer.body.complete",
            Some(0),
        ),
        SessionListRule::UnreadBelowUnreadableRows => (
            with(unreadable, "/answer/body/unread", json!(2)),
            "answer.body.unread",
            None,
        ),
        SessionListRule::CountAboveTotal => (
            with(full, "/answer/body/counts/ended", json!(13)),
            "answer.body.counts.ended",
            None,
        ),
        SessionListRule::CountBelowPage => (
            with(per_session, "/answer/body/counts/needs_you", json!(0)),
            "answer.body.counts.needs_you",
            None,
        ),
        SessionListRule::NextOnEmptyPage => (
            adding(
                fixture("page_empty_home.json"),
                body,
                "next",
                json!("c1.more"),
            ),
            "answer.body.next",
            None,
        ),
        SessionListRule::AttentionCountZero => (
            with(full, "/answer/body/rows/0/attention/count", json!(0)),
            "answer.body.rows[].attention.count",
            Some(0),
        ),
        SessionListRule::SubjectNotOneLine => (
            with(
                full,
                "/answer/body/rows/0/attention/subject",
                json!("Run cargo test?\nIt writes target/."),
            ),
            "answer.body.rows[].attention.subject",
            Some(0),
        ),
        SessionListRule::MixedViews => (
            without(per_session, "/answer/body/rows/1", "other_threads"),
            "answer.body.rows[].other_threads",
            Some(1),
        ),
        SessionListRule::ThreadlessRowWithThreadState => (
            with(
                full,
                "/answer/body/rows/4/last_turn",
                json!({ "ended_at_unix_ms": 1, "end": "completed" }),
            ),
            "answer.body.rows[].thread",
            Some(4),
        ),
        SessionListRule::DuplicateRow => {
            let mut value = full;
            let row = at(&mut value, "/answer/body/rows/3").clone();
            *at(&mut value, "/answer/body/rows/5") = row;
            (value, "answer.body.rows[]", Some(5))
        }
    }
}

#[test]
fn every_rule_refuses_by_name_and_names_its_member() {
    assert_eq!(SessionListRule::ALL.len(), 12);
    for rule in SessionListRule::ALL {
        let (value, member, row) = breaking(*rule);
        assert_eq!(rule_of(&value), (*rule, member, row), "{rule}");
    }
    // `complete: false` needs at least one unread session.
    let zero = adding(
        fixture("refused/incomplete_without_unread.json"),
        "/answer/body",
        "unread",
        json!(0),
    );
    assert_eq!(rule_of(&zero).0, SessionListRule::IncompleteWithoutUnread);
    // `total` covers the sessions the page itself read.
    let total = with(
        fixture("page_per_session_other_thread.json"),
        "/answer/body/counts/total",
        json!(2),
    );
    assert_eq!(
        rule_of(&total),
        (
            SessionListRule::CountBelowPage,
            "answer.body.counts.total",
            None
        )
    );
    // A session listed as not readable is listed once.
    let mut twice = fixture("page_unreadable_row.json");
    let row = at(&mut twice, "/answer/body/rows/0").clone();
    *at(&mut twice, "/answer/body/rows/2") = row;
    assert_eq!(rule_of(&twice).0, SessionListRule::DuplicateRow);
    // A per-session page lists a session once, whatever thread it shows.
    let mut again = fixture("page_per_session_other_thread.json");
    let session = at(&mut again, "/answer/body/rows/0/session").clone();
    *at(&mut again, "/answer/body/rows/1/session") = session;
    assert_eq!(
        rule_of(&again),
        (SessionListRule::DuplicateRow, "answer.body.rows[]", Some(1))
    );
    // The typed value refuses the same way as the bytes.
    let mut page = page_of("page_empty_home.json");
    page.complete = false;
    assert_eq!(
        page.validate(),
        Err(SessionListError::Rule {
            member: "answer.body.unread",
            row: None,
            rule: SessionListRule::IncompleteWithoutUnread,
        })
    );
    page.unread = Some(1);
    assert_eq!(page.validate(), Ok(()));
}

#[test]
fn the_largest_page_stays_under_the_document_bound() {
    assert_eq!(DOCUMENT_MAX_BYTES, 8 * 1024 * 1024);
    // Every text is quotation marks, which encode as two bytes each.
    let text = |bound: usize| json!("\"".repeat(bound));
    let token = |bound: usize| json!("a".repeat(bound));
    let widest = json!(u64::MAX);
    let rows: Vec<Value> = (0..ROWS_MAX)
        .map(|n| {
            json!({
                "readable": "yes",
                "session": session_id(n),
                "thread": token(THREAD_ID_MAX_BYTES),
                "title": text(TITLE_MAX_BYTES),
                "name": text(CUSTOM_NAME_MAX_BYTES),
                "created_at_unix_ms": widest,
                "last_activity_unix_ms": widest,
                "archived_at_unix_ms": widest,
                "live": "unknown",
                "turn": { "id": token(TURN_ID_MAX_BYTES), "state": "awaiting_approval" },
                "last_turn": { "ended_at_unix_ms": widest, "end": "interrupted" },
                "attention": {
                    "state": "open",
                    "kind": "permission",
                    "count": u32::MAX,
                    "oldest_opened_at_unix_ms": widest,
                    "subject": text(SUBJECT_MAX_BYTES)
                },
                "role": token(ROLE_MAX_BYTES),
                "other_threads": u32::MAX,
                "commission": token(ID_MAX_BYTES),
                "workspace_root": text(WORKSPACE_ROOT_MAX_BYTES)
            })
        })
        .collect();
    let value = json!({
        "schema": SCHEMA_ID,
        "observed_at_unix_ms": widest,
        "answer": {
            "kind": "page",
            "body": {
                "revision": token(REVISION_MAX_BYTES),
                "complete": false,
                "unread": u32::MAX,
                "counts": {
                    "needs_you": u32::MAX,
                    "working": u32::MAX,
                    "ended": u32::MAX,
                    "total": u32::MAX
                },
                "rows": rows,
                "next": token(CURSOR_MAX_BYTES)
            }
        }
    });
    let largest = decode(&value).expect("the largest page is a legal document");
    let encoded = largest.encode().expect("the largest page encodes");
    assert!(
        encoded.len() <= DOCUMENT_MAX_BYTES && encoded.len() > DOCUMENT_MAX_BYTES / 2,
        "the largest page is {} bytes",
        encoded.len()
    );
    // One byte over the bound is refused before anything is parsed.
    let over = vec![b' '; DOCUMENT_MAX_BYTES + 1];
    assert_eq!(
        SessionListDocument::decode(&over),
        Err(SessionListError::TooLarge {
            max: DOCUMENT_MAX_BYTES,
            len: DOCUMENT_MAX_BYTES + 1,
        })
    );
}

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join(schema::EXPORT_DIR)
}

/// Every file the export must hold, with its exact bytes.
fn expected() -> BTreeMap<String, String> {
    schema::documents()
        .into_iter()
        .map(|(name, document)| (name, render(&document)))
        .collect()
}

fn write_all(dir: &Path, files: &BTreeMap<String, String>) {
    fs::create_dir_all(dir).expect("create the export directory");
    for (name, text) in files {
        fs::write(dir.join(name), text).expect("write a schema file");
    }
}

/// The checked-in export is exactly what the types render: a missing, a
/// differing or a stale extra file fails. `HV_SCHEMA_BLESS=1` rewrites the
/// folder; `HV_SCHEMA_OUT=<dir>` also writes a copy under
/// `<dir>/session-list/` (a managed job's artifact).
#[test]
fn checked_in_export_matches_the_generated_documents() {
    let dir = export_dir();
    let files = expected();
    assert_eq!(files.len(), 2, "the request and the answer");
    let differed = files
        .iter()
        .any(|(name, text)| fs::read_to_string(dir.join(name)).ok().as_ref() != Some(text));
    let bless = std::env::var_os("HV_SCHEMA_BLESS").is_some();
    eprintln!(
        "session list schema export: mode={} differed={differed}",
        if bless { "bless" } else { "check" }
    );
    if bless {
        if dir.exists() {
            for entry in fs::read_dir(&dir).expect("read the export directory") {
                let path = entry.expect("entry").path();
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default();
                if !files.contains_key(name) {
                    fs::remove_file(&path).expect("remove a stale file");
                }
            }
        }
        write_all(&dir, &files);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write_all(&Path::new(&out).join(schema::EXPORT_DIR), &files);
    }

    let mut problems = Vec::new();
    for (name, text) in &files {
        match fs::read_to_string(dir.join(name)) {
            Ok(found) if found == *text => {}
            Ok(_) => problems.push(format!("{name}: differs from the generated document")),
            Err(_) => problems.push(format!("{name}: missing")),
        }
    }
    let entries = fs::read_dir(&dir).map(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>()
    });
    for name in entries.unwrap_or_default() {
        if !files.contains_key(&name) {
            problems.push(format!("{name}: stale extra file"));
        }
    }
    assert!(
        problems.is_empty(),
        "schema export drift (bless with HV_SCHEMA_BLESS=1 in a managed job):\n{}",
        problems.join("\n")
    );
}

/// The keywords the lanes2 subset allows (as `schema_subset.rs` lists them).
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
    "pattern",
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

/// What in `schema` is outside the subset, unbounded or not strict.
fn subset_problems(schema: &Value, path: &str, problems: &mut Vec<String>) {
    let Value::Object(map) = schema else {
        problems.push(format!("{path}: not an object"));
        return;
    };
    for key in map.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            problems.push(format!("{path}: keyword `{key}`"));
        }
    }
    let kind = map.get("type").and_then(Value::as_str);
    let free_text = !map.contains_key("const") && !map.contains_key("enum");
    if kind == Some("string") && free_text {
        let bytes = map.get("x-lanes-max-bytes").and_then(Value::as_u64);
        let longest = map.get("maxLength").and_then(Value::as_u64);
        let bounded = bytes.is_some_and(|bytes| bytes > 0) && longest == bytes;
        if !bounded || !map.contains_key("x-lanes-alphabet") {
            problems.push(format!("{path}: a string with no byte bound or alphabet"));
        }
    }
    if kind == Some("array") && map.get("maxItems").and_then(Value::as_u64).is_none() {
        problems.push(format!("{path}: an array with no item bound"));
    }
    if kind == Some("object") && map.get("additionalProperties") != Some(&Value::Bool(false)) {
        problems.push(format!("{path}: an object that takes unknown members"));
    }
    if let Some(Value::Object(members)) = map.get("properties") {
        for (name, member) in members {
            subset_problems(member, &format!("{path}.{name}"), problems);
        }
    }
    if let Some(Value::Array(options)) = map.get("oneOf") {
        for (index, option) in options.iter().enumerate() {
            subset_problems(option, &format!("{path}|{index}"), problems);
        }
    }
    if let Some(items) = map.get("items") {
        subset_problems(items, &format!("{path}[]"), problems);
    }
}

#[test]
fn the_export_names_its_dialect_and_bounds_every_string_list_and_object() {
    let documents = schema::documents();
    let names: Vec<&str> = documents.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "session_list_request.schema.json",
            "session_list.schema.json"
        ]
    );
    for (name, document) in &documents {
        assert_eq!(document["$id"], json!(name));
        assert_eq!(document["$schema"], json!(DIALECT));
        let mut problems = Vec::new();
        subset_problems(document, "$", &mut problems);
        assert!(problems.is_empty(), "{name}: {problems:?}");
    }
    let answer = &documents[1].1;
    assert_eq!(answer["properties"]["schema"]["const"], json!(SCHEMA_ID));
    let page = &answer["properties"]["answer"]["oneOf"][0]["properties"]["body"];
    assert_eq!(page["properties"]["rows"]["maxItems"], json!(ROWS_MAX));
    let limit = &documents[0].1["properties"]["limit"];
    assert_eq!(limit["minimum"], json!(1));
    assert_eq!(limit["maximum"], json!(500));
    // A planted unbounded string, list and open object are each caught.
    let planted = json!({
        "type": "object",
        "properties": {
            "note": { "type": "string" },
            "tags": { "type": "array", "items": { "type": "boolean" } }
        }
    });
    let mut problems = Vec::new();
    subset_problems(&planted, "$", &mut problems);
    assert_eq!(problems.len(), 3, "{problems:?}");
}

/// The first way `instance` breaks `schema`, for the keywords the export
/// uses. Lengths are bytes, as the decoder counts them.
fn schema_problem(schema: &Value, instance: &Value, path: &str) -> Option<String> {
    if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
        let matching = options
            .iter()
            .filter(|option| schema_problem(option, instance, path).is_none())
            .count();
        if matching != 1 {
            return Some(format!("{path}: {matching} alternatives match"));
        }
    }
    if let Some(constant) = schema.get("const")
        && constant != instance
    {
        return Some(format!("{path}: not the constant {constant}"));
    }
    if let Some(words) = schema.get("enum").and_then(Value::as_array)
        && !words.contains(instance)
    {
        return Some(format!("{path}: {instance} is not a word of the set"));
    }
    if let Some(kind) = schema.get("type").and_then(Value::as_str) {
        let matches = match kind {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "null" => instance.is_null(),
            "integer" => instance.is_u64(),
            _ => false,
        };
        if !matches {
            return Some(format!("{path}: not {kind}"));
        }
    }
    let bound = |keyword: &str| schema.get(keyword).and_then(Value::as_u64);
    if let Some(text) = instance.as_str() {
        let len = text.len() as u64;
        if bound("minLength").is_some_and(|min| len < min)
            || bound("maxLength").is_some_and(|max| len > max)
        {
            return Some(format!("{path}: {len} bytes"));
        }
    }
    if let Some(number) = instance.as_u64()
        && (bound("minimum").is_some_and(|min| number < min)
            || bound("maximum").is_some_and(|max| number > max))
    {
        return Some(format!("{path}: {number} is out of range"));
    }
    if let Some(items) = instance.as_array() {
        if bound("maxItems").is_some_and(|max| items.len() as u64 > max) {
            return Some(format!("{path}: {} items", items.len()));
        }
        if let Some(item_schema) = schema.get("items") {
            for (index, item) in items.iter().enumerate() {
                let problem = schema_problem(item_schema, item, &format!("{path}/{index}"));
                if problem.is_some() {
                    return problem;
                }
            }
        }
    }
    if let Some(members) = instance.as_object() {
        let required = schema.get("required").and_then(Value::as_array);
        for name in required.into_iter().flatten().filter_map(Value::as_str) {
            if !members.contains_key(name) {
                return Some(format!("{path}: no member {name}"));
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        let strict = schema.get("additionalProperties") == Some(&Value::Bool(false));
        for (name, member) in members {
            match properties.and_then(|known| known.get(name)) {
                Some(member_schema) => {
                    let problem = schema_problem(member_schema, member, &format!("{path}/{name}"));
                    if problem.is_some() {
                        return problem;
                    }
                }
                None if strict => return Some(format!("{path}: unknown member {name}")),
                None => {}
            }
        }
    }
    None
}

#[test]
fn every_recorded_document_validates_against_the_export() {
    let documents = schema::documents();
    let (request_schema, answer_schema) = (&documents[0].1, &documents[1].1);
    for name in ANSWERS {
        assert_eq!(
            schema_problem(answer_schema, &fixture(name), "$"),
            None,
            "{name}"
        );
    }
    for name in REQUESTS {
        assert_eq!(
            schema_problem(request_schema, &fixture(name), "$"),
            None,
            "{name}"
        );
    }
}

#[test]
fn the_export_refuses_what_the_decoder_refuses_by_shape() {
    let documents = schema::documents();
    let (request_schema, answer_schema) = (&documents[0].1, &documents[1].1);
    let full = fixture("page_full.json");
    let row = "/answer/body/rows/0";
    let refused = [
        fixture("refused/unknown_member.json"),
        fixture("refused/unknown_enum_word.json"),
        fixture("refused/over_long_string.json"),
        fixture("refused/null_optional_member.json"),
        page_of_rows(ROWS_MAX + 1),
        adding(full.clone(), row, "sidecar", json!(true)),
        adding(
            full.clone(),
            "/answer/body/rows/1/attention",
            "kind",
            json!("input"),
        ),
        with(full.clone(), "/answer/kind", json!("listing")),
        with(full.clone(), "/schema", json!("hv.session-list/2")),
        with(full.clone(), "/answer/body/rows/0/readable", json!("maybe")),
        with(
            full.clone(),
            "/answer/body/rows/0/turn/state",
            json!("completed"),
        ),
        with(
            full.clone(),
            "/answer/body/rows/0/attention/count",
            json!(0),
        ),
        with(
            full.clone(),
            "/answer/body/rows/0/session",
            json!("rk_short"),
        ),
        with(
            full.clone(),
            "/answer/body/rows/0/created_at_unix_ms",
            json!(-1),
        ),
        without(full.clone(), row, "thread"),
        without(full, "/answer/body", "counts"),
    ];
    for (index, value) in refused.iter().enumerate() {
        assert!(decode(value).is_err(), "case {index}: the decoder");
        assert!(
            schema_problem(answer_schema, value, "$").is_some(),
            "case {index}: the export"
        );
    }
    let requests = [
        fixture("refused/request_unknown_member.json"),
        fixture("refused/request_limit_zero.json"),
        with(fixture("request_full.json"), "/limit", json!(501)),
        with(fixture("request_full.json"), "/rows", json!("thread")),
        with(
            fixture("request_full.json"),
            "/include_archived",
            Value::Null,
        ),
    ];
    for (index, value) in requests.iter().enumerate() {
        assert!(request(value).is_err(), "request {index}: the decoder");
        assert!(
            schema_problem(request_schema, value, "$").is_some(),
            "request {index}: the export"
        );
    }
}
