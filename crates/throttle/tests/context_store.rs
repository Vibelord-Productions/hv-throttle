//! Integration tests for the context session-registry store (plan §5):
//! real SQLCipher databases in private temp dirs, driven only through the
//! public `throttle::context` surface plus deliberate raw-SQL sabotage with
//! the store's own keyfile.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use rusqlite::Connection;
use throttle::context::resolve::{resolve, Resolution, ResolveRefusal};
use throttle::context::store::{ContextStore, StoreError};
use throttle::context::types::{
    validate_native_id, EventKind, Harness, NativeObservation, ObservationOrigin,
};

const NATIVE_A: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
const NATIVE_B: &str = "6ba7b811-9dad-11d1-80b4-00c04fd430c8";

/// Fresh private (0700) scratch directory; removed by [`Scratch::drop`] on
/// success paths and left behind for inspection when a test panics.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "throttle_context_it_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod scratch dir");
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
}

/// Deterministic long-period injected randomness (xorshift64). Short-period
/// generators starve `mint_alias`'s rejection sampling, so keep this one.
fn seeded_rng(seed: u64) -> impl FnMut(&mut [u8]) {
    let mut state = seed | 1;
    move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state >> 32) as u8;
        }
    }
}

/// Unique valid event id: 26 decimal digits are 26 Crockford chars with a
/// leading `0`, so every value satisfies `validate_event_id`.
fn evt(i: u64) -> String {
    format!("{i:026}")
}

fn obs(event_id: &str, harness: Harness, native_id: &str, observed_ms: u64) -> NativeObservation {
    NativeObservation {
        event_id: event_id.to_string(),
        harness,
        native_id: native_id.to_string(),
        event_kind: EventKind::Startup,
        origin: ObservationOrigin::Hook,
        cwd: Some("/tmp/project".to_string()),
        client_version: Some("1.2.3".to_string()),
        observed_ms,
        metadata_json: None,
    }
}

/// Raw keyed connection using the store's own keyfile — the sabotage/oracle
/// side door. The double-quoted raw-key pragma form is load-bearing: single
/// quotes would derive a different (passphrase) key.
fn keyed_conn(dir: &Path) -> Connection {
    let key_hex = std::fs::read_to_string(dir.join("context.key")).expect("read keyfile");
    let conn = Connection::open(dir.join("context.sqlite")).expect("raw open");
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", key_hex.trim()))
        .expect("apply key");
    conn.execute_batch("PRAGMA busy_timeout=5000;")
        .expect("busy timeout");
    conn
}

// ===========================================================================
// (a) Concurrent observation of one identity mints exactly once
// ===========================================================================

#[test]
fn concurrent_same_identity_mints_exactly_one_session() {
    let scratch = Scratch::new("concurrent");
    let store = Arc::new(ContextStore::open(scratch.path(), 1_000).expect("open"));

    let threads = 8u64;
    let per_thread = 50u64;
    let minted_total = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::new();
    for t in 0..threads {
        let store = Arc::clone(&store);
        let minted_total = Arc::clone(&minted_total);
        handles.push(std::thread::spawn(move || {
            let mut rng = seeded_rng(0xC0FFEE + t);
            let mut outcomes = Vec::new();
            for k in 0..per_thread {
                let event = evt(1 + t * per_thread + k);
                let outcome = store
                    .observe_native(
                        &obs(&event, Harness::Claude, NATIVE_A, 500),
                        2_000 + k,
                        &mut rng,
                    )
                    .expect("observe");
                if outcome.minted {
                    minted_total.fetch_add(1, Ordering::Relaxed);
                }
                outcomes.push(outcome);
            }
            outcomes
        }));
    }
    let mut all = Vec::new();
    for h in handles {
        all.extend(h.join().expect("thread"));
    }

    assert_eq!(
        minted_total.load(Ordering::Relaxed),
        1,
        "minted exactly once"
    );
    let sessions = store.list_sessions().expect("list");
    assert_eq!(sessions.len(), 1, "exactly one session row");
    let ulid = &sessions[0].ulid;
    let alias = &sessions[0].alias;
    for outcome in &all {
        assert_eq!(&outcome.session_ulid, ulid);
        assert_eq!(&outcome.alias, alias);
    }
}

// ===========================================================================
// (b) Same native-id text across two harnesses stays two sessions
// ===========================================================================

#[test]
fn same_native_text_across_harnesses_is_two_sessions() {
    let scratch = Scratch::new("crossharness");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open");
    let mut rng = seeded_rng(7);

    let claude = store
        .observe_native(
            &obs(&evt(1), Harness::Claude, NATIVE_A, 500),
            2_000,
            &mut rng,
        )
        .expect("claude");
    let codex = store
        .observe_native(
            &obs(&evt(2), Harness::Codex, NATIVE_A, 500),
            3_000,
            &mut rng,
        )
        .expect("codex");

    assert!(claude.minted && codex.minted);
    assert_ne!(claude.session_ulid, codex.session_ulid);
    assert_ne!(claude.alias, codex.alias);
    assert_eq!(store.list_sessions().expect("list").len(), 2);

    // The shared text is reachable per harness exactly...
    let by_claude = store
        .lookup_by_native(Harness::Claude, NATIVE_A)
        .expect("claude lookup")
        .expect("hit");
    assert_eq!(by_claude.ulid, claude.session_ulid);
    // ...and refuses as ambiguous through the harness-blind resolver arm.
    match resolve(&store, NATIVE_A) {
        Err(ResolveRefusal::Ambiguous(candidates)) => {
            let mut expected = vec![claude.session_ulid.clone(), codex.session_ulid.clone()];
            expected.sort();
            assert_eq!(candidates, expected);
        }
        other => panic!("expected Ambiguous, got {other:?}"),
    }
}

// ===========================================================================
// (c) Wrong key refuses without clobbering the database
// ===========================================================================

#[test]
fn wrong_key_refuses_and_leaves_database_bytes_untouched() {
    let scratch = Scratch::new("wrongkey");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open");
    let mut rng = seeded_rng(11);
    store
        .observe_native(
            &obs(&evt(1), Harness::Claude, NATIVE_A, 500),
            2_000,
            &mut rng,
        )
        .expect("mint");
    drop(store);

    let db_path = scratch.path().join("context.sqlite");
    let before = std::fs::read(&db_path).expect("read db before");

    // Replace the keyfile with a DIFFERENT syntactically valid key.
    let keyfile = scratch.path().join("context.key");
    std::fs::write(&keyfile, format!("{}\n", "42".repeat(32))).expect("swap key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o600))
            .expect("chmod keyfile");
    }

    match ContextStore::open(scratch.path(), 3_000) {
        Err(StoreError::WrongKey) => {}
        other => panic!("expected WrongKey, got {other:?}"),
    }

    let after = std::fs::read(&db_path).expect("read db after");
    assert_eq!(
        before, after,
        "failed open must not truncate or rewrite the db"
    );
}

// ===========================================================================
// (d) A torn database file refuses without being deleted
// ===========================================================================

#[test]
fn torn_database_file_refuses_open_and_survives() {
    let scratch = Scratch::new("torn");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open");
    let mut rng = seeded_rng(13);
    store
        .observe_native(
            &obs(&evt(1), Harness::Claude, NATIVE_A, 500),
            2_000,
            &mut rng,
        )
        .expect("mint");
    drop(store);

    let db_path = scratch.path().join("context.sqlite");
    let bytes = std::fs::read(&db_path).expect("read db");
    let half = &bytes[..bytes.len() / 2];
    std::fs::write(&db_path, half).expect("truncate to half");

    assert!(
        ContextStore::open(scratch.path(), 3_000).is_err(),
        "torn file must not open"
    );
    let md = std::fs::metadata(&db_path).expect("torn file still present");
    assert_eq!(
        md.len(),
        half.len() as u64,
        "refusal must not rewrite the file"
    );
}

// ===========================================================================
// (e) Alias collision retries onto a different alias
// ===========================================================================

#[test]
fn alias_collision_retries_and_mints_a_different_alias() {
    let scratch = Scratch::new("collision");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open");

    // Both mints replay the SAME injected stream: after the 10 ULID bytes the
    // second mint's first alias attempt regenerates the first session's exact
    // word triple (a real registry collision), then the continuing stream
    // diverges and the bounded retry lands on a fresh alias.
    let mut rng = seeded_rng(99);
    let first = store
        .observe_native(
            &obs(&evt(1), Harness::Claude, NATIVE_A, 500),
            2_000,
            &mut rng,
        )
        .expect("first mint");
    let mut replay = seeded_rng(99);
    let second = store
        .observe_native(
            &obs(&evt(2), Harness::Claude, NATIVE_B, 500),
            3_000,
            &mut replay,
        )
        .expect("second mint");

    assert!(first.minted && second.minted);
    assert_ne!(second.session_ulid, first.session_ulid);
    assert_ne!(
        second.alias, first.alias,
        "collision must retry to a fresh alias"
    );
    assert_eq!(store.list_sessions().expect("list").len(), 2);
}

// ===========================================================================
// (f) Rename: custom names resolve, replaced names tombstone, alias survives
// ===========================================================================

#[test]
fn rename_resolves_tombstones_and_keeps_the_generated_alias() {
    let scratch = Scratch::new("rename");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open");
    let mut rng = seeded_rng(21);
    let minted = store
        .observe_native(
            &obs(&evt(1), Harness::Claude, NATIVE_A, 500),
            2_000,
            &mut rng,
        )
        .expect("mint");

    store
        .rename(&minted.session_ulid, "Roadmap-Q3", 3_000)
        .expect("rename");
    assert_eq!(
        resolve(&store, "roadmap-q3"),
        Ok(Resolution::Session(minted.session_ulid.clone()))
    );

    store
        .rename(&minted.session_ulid, "phase-two", 4_000)
        .expect("re-rename");
    // The replaced custom name answers as a permanent tombstone stub.
    assert_eq!(
        resolve(&store, "Roadmap-Q3"),
        Ok(Resolution::TombstonedTo {
            alias: "roadmap-q3".to_string(),
            session: minted.session_ulid.clone(),
        })
    );
    // The new name and the generated alias both still resolve.
    assert_eq!(
        resolve(&store, "phase-two"),
        Ok(Resolution::Session(minted.session_ulid.clone()))
    );
    assert_eq!(
        resolve(&store, &minted.alias),
        Ok(Resolution::Session(minted.session_ulid.clone()))
    );
}

// ===========================================================================
// (g) Resolution end-to-end over the store-backed SessionView
// ===========================================================================

#[test]
fn resolution_grammar_end_to_end_over_the_real_store() {
    let scratch = Scratch::new("resolve");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open");
    let mut rng = seeded_rng(31);
    let a = store
        .observe_native(
            &obs(&evt(1), Harness::Claude, NATIVE_A, 500),
            2_000,
            &mut rng,
        )
        .expect("a");
    let b = store
        .observe_native(
            &obs(&evt(2), Harness::Codex, NATIVE_B, 500),
            3_000,
            &mut rng,
        )
        .expect("b");
    let a_session = Ok(Resolution::Session(a.session_ulid.clone()));
    let b_session = Ok(Resolution::Session(b.session_ulid.clone()));

    // Exact alias, case-insensitively.
    assert_eq!(resolve(&store, &a.alias), a_session);
    assert_eq!(resolve(&store, &a.alias.to_uppercase()), a_session);
    // Unique single word, any position.
    let words: Vec<&str> = a.alias.split('-').collect();
    assert_eq!(words.len(), 3, "generated alias is a word triple");
    for word in &words {
        assert_eq!(resolve(&store, word), a_session, "word {word}");
    }
    // Unique alias prefix (first word plus separator is alias-only shaped).
    assert_eq!(resolve(&store, &format!("{}-", words[0])), a_session);
    // ULID, exact and prefix.
    assert_eq!(resolve(&store, &a.session_ulid), a_session);
    assert_eq!(resolve(&store, &a.session_ulid[..20]), a_session);
    // Native id reverse lookup.
    assert_eq!(resolve(&store, NATIVE_B), b_session);
    // @last and @last:<harness>.
    assert_eq!(resolve(&store, "@last"), b_session);
    assert_eq!(resolve(&store, "@last:claude"), a_session);
    assert_eq!(resolve(&store, "@last:codex"), b_session);
    // The read-only projection resolves identically.
    let read = ContextStore::open_read_only(scratch.path()).expect("read-only conn");
    let view = throttle::context::store::ReadView { conn: &read };
    assert_eq!(resolve(&view, &a.alias), a_session);
    assert_eq!(resolve(&view, "@last"), b_session);
    drop(read);
    drop(store);

    // Sabotage: force B's alias to share A's first word (minting itself
    // guarantees word freshness, so a shared word requires the side door).
    let shared = words[0].to_string();
    let conn = keyed_conn(scratch.path());
    conn.execute(
        "UPDATE sessions SET alias = ?1 WHERE ulid = ?2",
        rusqlite::params![format!("{shared}-zulu-zebra"), b.session_ulid],
    )
    .expect("force shared word");
    drop(conn);

    let store = ContextStore::open(scratch.path(), 5_000).expect("reopen");
    match resolve(&store, &shared) {
        Err(ResolveRefusal::Ambiguous(candidates)) => {
            let mut expected = vec![a.session_ulid.clone(), b.session_ulid.clone()];
            expected.sort();
            assert_eq!(candidates, expected);
        }
        other => panic!("expected Ambiguous on shared word, got {other:?}"),
    }
}

// ===========================================================================
// (h) SR0 fixture conformance: every pinned session-start ingests exactly once
// ===========================================================================

#[test]
fn sr0_session_start_fixtures_validate_and_ingest_exactly_once() {
    let fixtures: [(&str, &str, &str); 9] = [
        (
            "claude",
            "claude/session-start.startup.json",
            "/event/session_id",
        ),
        (
            "claude",
            "claude/session-start.resume.json",
            "/event/session_id",
        ),
        (
            "claude",
            "claude/session-start.fork.json",
            "/event/session_id",
        ),
        (
            "claude",
            "claude/session-start.clear.json",
            "/event/session_id",
        ),
        (
            "codex",
            "codex/session-start.startup.json",
            "/event/session_id",
        ),
        (
            "codex",
            "codex/session-start.resume.json",
            "/event/session_id",
        ),
        (
            "kimi",
            "kimi/session-start.startup.json",
            "/event/session_id",
        ),
        (
            "kimi",
            "kimi/session-start.resume.json",
            "/event/session_id",
        ),
        (
            "opencode",
            "opencode/session-created.plugin.json",
            "/event/properties/info/id",
        ),
    ];

    let scratch = Scratch::new("fixtures");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open");
    let mut rng = seeded_rng(41);
    let mut seen: std::collections::BTreeSet<(String, String)> = std::collections::BTreeSet::new();

    for (i, (harness_name, rel, pointer)) in fixtures.iter().enumerate() {
        let path = format!(
            "{}/tests/fixtures/context/{rel}",
            env!("CARGO_MANIFEST_DIR")
        );
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        let value: serde_json::Value =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"));
        let native_id = value
            .pointer(pointer)
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("{rel}: missing {pointer}"))
            .to_string();
        let harness = Harness::from_str(harness_name).expect("harness");
        validate_native_id(harness, &native_id).unwrap_or_else(|e| panic!("{rel}: {e}"));

        let event = evt(100 + i as u64);
        let first = store
            .observe_native(
                &obs(&event, harness, &native_id, 500),
                2_000 + i as u64,
                &mut rng,
            )
            .unwrap_or_else(|e| panic!("{rel}: observe: {e}"));
        let fresh_identity = seen.insert((harness_name.to_string(), native_id.clone()));
        assert_eq!(
            first.minted, fresh_identity,
            "{rel}: minted must track first sight of (harness, native_id)"
        );

        // Redelivery of the same event is idempotent: same session, no mint.
        let again = store
            .observe_native(
                &obs(&event, harness, &native_id, 500),
                3_000 + i as u64,
                &mut rng,
            )
            .unwrap_or_else(|e| panic!("{rel}: redelivery: {e}"));
        assert_eq!(again.session_ulid, first.session_ulid, "{rel}");
        assert_eq!(again.alias, first.alias, "{rel}");
        assert!(!again.minted, "{rel}: redelivery must not mint");
    }

    assert_eq!(
        store.list_sessions().expect("list").len(),
        seen.len(),
        "one session per distinct (harness, native_id)"
    );
}
