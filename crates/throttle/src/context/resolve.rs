//! Pure session-ref resolution (restore design §1, plan §8).
//!
//! Every session-taking command funnels through [`resolve`]: one ordered
//! grammar over an abstract read-only [`SessionView`], no SQL here. The order
//! is fixed: `@last` forms, exact alias/custom name, unique single word,
//! unique alias prefix, ULID exact-or-prefix, native id reverse lookup, and
//! the permanent tombstone stub answer last. Ambiguity refuses with the
//! candidate set; resolution never guesses.
//!
//! Aliases, custom names, and ULIDs are case-insensitive and stored
//! lowercase, so those arms receive the folded input. Native ids are
//! case-sensitive (opencode ids mix case), so that arm receives the input
//! verbatim.

use crate::context::types::{is_crockford, validate_native_id, Harness, MAX_ID_LEN};

/// Read-only lookup surface the registry store implements. Every method is
/// scoped to the authenticated local user by the implementation; `String`
/// values are session ULIDs.
pub trait SessionView {
    /// Exact match against active generated aliases and custom names.
    fn by_alias_or_name(&self, s: &str) -> Result<Option<String>, String>;
    /// Sessions whose alias contains `w` as one of its words, any position.
    fn by_word(&self, w: &str) -> Result<Vec<String>, String>;
    /// Sessions whose alias starts with `p`.
    fn by_alias_prefix(&self, p: &str) -> Result<Vec<String>, String>;
    /// Sessions whose ULID starts with `p` (a 26-char `p` is an exact match).
    fn by_ulid_prefix(&self, p: &str) -> Result<Vec<String>, String>;
    /// Reverse binding lookup across all harnesses for an exact native id.
    fn by_native_id(&self, s: &str) -> Result<Vec<String>, String>;
    /// Most recently active session, optionally per harness.
    fn last(&self, harness: Option<Harness>) -> Result<Option<String>, String>;
    /// Permanent tombstone lookup: where does a retired ref point now?
    fn tombstone(&self, s: &str) -> Result<Option<String>, String>;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Resolution {
    Session(String),
    /// The ref is retired; deletion/rename resolves to a dated stub naming
    /// the successor session, never silently to nothing.
    TombstonedTo {
        alias: String,
        session: String,
    },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ResolveRefusal {
    NotFound,
    /// More than one candidate in the first matching arm; sorted, deduped.
    Ambiguous(Vec<String>),
    /// Malformed input, or the view itself failed (resolution must not
    /// proceed on unknown state, and this signature has no other channel).
    Invalid(String),
}

fn view_err(e: String) -> ResolveRefusal {
    ResolveRefusal::Invalid(format!("session view error: {e}"))
}

/// Collapse a candidate list to a deterministic decision: empty means the arm
/// missed, one candidate resolves, several refuse with the sorted set.
fn decide(mut candidates: Vec<String>) -> Option<Result<Resolution, ResolveRefusal>> {
    candidates.sort();
    candidates.dedup();
    match candidates.len() {
        0 => None,
        1 => {
            let only = candidates.remove(0);
            Some(Ok(Resolution::Session(only)))
        }
        _ => Some(Err(ResolveRefusal::Ambiguous(candidates))),
    }
}

/// True iff `s` can be a ULID or ULID prefix: 1..=26 Crockford base32 chars.
fn is_ulid_prefix_shaped(s: &str) -> bool {
    !s.is_empty() && s.len() <= 26 && s.bytes().all(is_crockford)
}

/// True iff `s` matches the pinned native-id shape of at least one harness.
fn is_native_id_shaped(s: &str) -> bool {
    [
        Harness::Claude,
        Harness::Codex,
        Harness::Kimi,
        Harness::Opencode,
    ]
    .into_iter()
    .any(|h| validate_native_id(h, s).is_ok())
}

pub fn resolve(view: &dyn SessionView, input: &str) -> Result<Resolution, ResolveRefusal> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(ResolveRefusal::Invalid("empty session ref".to_string()));
    }
    if raw.len() > MAX_ID_LEN {
        return Err(ResolveRefusal::Invalid(format!(
            "session ref longer than {MAX_ID_LEN} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(ResolveRefusal::Invalid(
            "session ref contains control characters".to_string(),
        ));
    }
    let folded = raw.to_ascii_lowercase();

    // `@` forms: only `@last` and `@last:<harness>` exist; nothing else may
    // start with `@`, so an unknown form refuses instead of falling through.
    if let Some(at) = folded.strip_prefix('@') {
        let harness = match at.strip_prefix("last") {
            Some("") => None,
            Some(spec) => match spec.strip_prefix(':') {
                Some(h) => Some(h.parse::<Harness>().map_err(ResolveRefusal::Invalid)?),
                None => return Err(ResolveRefusal::Invalid(format!("unknown @-ref: {raw:?}"))),
            },
            None => return Err(ResolveRefusal::Invalid(format!("unknown @-ref: {raw:?}"))),
        };
        return match view.last(harness).map_err(view_err)? {
            Some(ulid) => Ok(Resolution::Session(ulid)),
            None => Err(ResolveRefusal::NotFound),
        };
    }

    // Exact generated alias or custom name.
    if let Some(ulid) = view.by_alias_or_name(&folded).map_err(view_err)? {
        return Ok(Resolution::Session(ulid));
    }

    // Unique single word, any position. Only single words qualify: a dashed
    // ref is an alias form and must not match one of its words.
    if !folded.contains('-') {
        if let Some(decision) = decide(view.by_word(&folded).map_err(view_err)?) {
            return decision;
        }
    }

    // Unique alias prefix.
    if let Some(decision) = decide(view.by_alias_prefix(&folded).map_err(view_err)?) {
        return decision;
    }

    // ULID, exact or prefix, gated by the Crockford charset heuristic.
    if is_ulid_prefix_shaped(&folded) {
        if let Some(decision) = decide(view.by_ulid_prefix(&folded).map_err(view_err)?) {
            return decision;
        }
    }

    // Native id reverse lookup, on the verbatim input: shape-checked against
    // every harness, and a cross-harness double hit refuses as ambiguous.
    if is_native_id_shaped(raw) {
        if let Some(decision) = decide(view.by_native_id(raw).map_err(view_err)?) {
            return decision;
        }
    }

    // Tombstone stub, strictly last: a live ref always wins over history.
    if let Some(session) = view.tombstone(&folded).map_err(view_err)? {
        return Ok(Resolution::TombstonedTo {
            alias: folded,
            session,
        });
    }

    Err(ResolveRefusal::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// HashMap-backed fake registry view, recording which arms were queried.
    #[derive(Default)]
    struct FakeView {
        aliases: HashMap<String, String>,
        names: HashMap<String, String>,
        ulids: Vec<String>,
        native: HashMap<String, Vec<String>>,
        last_any: Option<String>,
        last_per_harness: HashMap<&'static str, String>,
        tombstones: HashMap<String, String>,
        fail: bool,
        calls: RefCell<Vec<&'static str>>,
    }

    impl FakeView {
        fn check(&self, method: &'static str) -> Result<(), String> {
            self.calls.borrow_mut().push(method);
            if self.fail {
                Err("registry unavailable".to_string())
            } else {
                Ok(())
            }
        }
    }

    impl SessionView for FakeView {
        fn by_alias_or_name(&self, s: &str) -> Result<Option<String>, String> {
            self.check("by_alias_or_name")?;
            Ok(self.aliases.get(s).or_else(|| self.names.get(s)).cloned())
        }

        fn by_word(&self, w: &str) -> Result<Vec<String>, String> {
            self.check("by_word")?;
            Ok(self
                .aliases
                .iter()
                .filter(|(alias, _)| alias.split('-').any(|part| part == w))
                .map(|(_, ulid)| ulid.clone())
                .collect())
        }

        fn by_alias_prefix(&self, p: &str) -> Result<Vec<String>, String> {
            self.check("by_alias_prefix")?;
            Ok(self
                .aliases
                .iter()
                .filter(|(alias, _)| alias.starts_with(p))
                .map(|(_, ulid)| ulid.clone())
                .collect())
        }

        fn by_ulid_prefix(&self, p: &str) -> Result<Vec<String>, String> {
            self.check("by_ulid_prefix")?;
            Ok(self
                .ulids
                .iter()
                .filter(|u| u.starts_with(p))
                .cloned()
                .collect())
        }

        fn by_native_id(&self, s: &str) -> Result<Vec<String>, String> {
            self.check("by_native_id")?;
            Ok(self.native.get(s).cloned().unwrap_or_default())
        }

        fn last(&self, harness: Option<Harness>) -> Result<Option<String>, String> {
            self.check("last")?;
            Ok(match harness {
                None => self.last_any.clone(),
                Some(h) => self.last_per_harness.get(h.as_str()).cloned(),
            })
        }

        fn tombstone(&self, s: &str) -> Result<Option<String>, String> {
            self.check("tombstone")?;
            Ok(self.tombstones.get(s).cloned())
        }
    }

    const ULID_A: &str = "01arz3ndektsv4rrffq69g5fav";
    const ULID_B: &str = "01brz3ndektsv4rrffq69g5fav";
    const ULID_C: &str = "01crz3ndektsv4rrffq69g5fav";
    const ULID_DARK: &str = "dark0000000000000000000000";
    const CLAUDE_ID: &str = "208e8ce9-0ba5-4064-b52a-1eafd3c316c6";
    const KIMI_ID: &str = "session_81986afc-9d98-4e78-9d6b-70425ebf1615";
    const OPENCODE_ID: &str = "ses_ffeaa737cffeEfu7I1zYvLhy2P";

    fn view() -> FakeView {
        let mut v = FakeView::default();
        v.aliases
            .insert("gold-fish-tank".to_string(), ULID_A.to_string());
        v.aliases
            .insert("gold-eagle-cliff".to_string(), ULID_B.to_string());
        v.aliases
            .insert("dark-mango-tree".to_string(), ULID_C.to_string());
        v.names.insert("my-project".to_string(), ULID_B.to_string());
        v.ulids = vec![
            ULID_A.to_string(),
            ULID_B.to_string(),
            ULID_C.to_string(),
            ULID_DARK.to_string(),
        ];
        v.native
            .insert(CLAUDE_ID.to_string(), vec![ULID_A.to_string()]);
        v.native
            .insert(KIMI_ID.to_string(), vec![ULID_B.to_string()]);
        v.native
            .insert(OPENCODE_ID.to_string(), vec![ULID_DARK.to_string()]);
        v.last_any = Some(ULID_B.to_string());
        v.last_per_harness.insert("claude", ULID_A.to_string());
        v.tombstones
            .insert("lost-old-alias".to_string(), ULID_A.to_string());
        v
    }

    fn session(ulid: &str) -> Result<Resolution, ResolveRefusal> {
        Ok(Resolution::Session(ulid.to_string()))
    }

    // ---- @last arm ----

    #[test]
    fn at_last_resolves_most_recent() {
        assert_eq!(resolve(&view(), "@last"), session(ULID_B));
    }

    #[test]
    fn at_last_with_harness_scopes() {
        assert_eq!(resolve(&view(), "@last:claude"), session(ULID_A));
    }

    #[test]
    fn at_last_is_case_insensitive() {
        assert_eq!(resolve(&view(), "@Last:Claude"), session(ULID_A));
    }

    #[test]
    fn at_last_without_history_is_not_found() {
        assert_eq!(
            resolve(&view(), "@last:codex"),
            Err(ResolveRefusal::NotFound)
        );
        let empty = FakeView::default();
        assert_eq!(resolve(&empty, "@last"), Err(ResolveRefusal::NotFound));
    }

    #[test]
    fn unknown_at_forms_are_invalid() {
        for bad in ["@resume", "@lastclaude", "@last:", "@last:gemini", "@"] {
            match resolve(&view(), bad) {
                Err(ResolveRefusal::Invalid(_)) => {}
                other => panic!("{bad}: expected Invalid, got {other:?}"),
            }
        }
    }

    // ---- exact alias / custom name arm ----

    #[test]
    fn exact_alias_resolves() {
        assert_eq!(resolve(&view(), "gold-fish-tank"), session(ULID_A));
    }

    #[test]
    fn exact_custom_name_resolves() {
        assert_eq!(resolve(&view(), "my-project"), session(ULID_B));
    }

    #[test]
    fn alias_matching_is_case_insensitive() {
        assert_eq!(resolve(&view(), "Gold-Fish-TANK"), session(ULID_A));
    }

    // ---- single word arm ----

    #[test]
    fn unique_word_resolves_any_position() {
        assert_eq!(resolve(&view(), "fish"), session(ULID_A));
        assert_eq!(resolve(&view(), "tank"), session(ULID_A));
        assert_eq!(resolve(&view(), "cliff"), session(ULID_B));
    }

    #[test]
    fn shared_word_refuses_ambiguous() {
        match resolve(&view(), "gold") {
            Err(ResolveRefusal::Ambiguous(c)) => {
                assert_eq!(c, vec![ULID_A.to_string(), ULID_B.to_string()]);
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn word_arm_outranks_ulid_prefix() {
        // "dark" is a word of dark-mango-tree (session C) AND a prefix of
        // the unrelated ULID_DARK: the earlier word arm must win.
        assert_eq!(resolve(&view(), "dark"), session(ULID_C));
        let mut v = view();
        v.aliases.remove("dark-mango-tree");
        // Without that alias the same input falls through to the ULID arm.
        assert_eq!(resolve(&v, "dark"), session(ULID_DARK));
    }

    #[test]
    fn dashed_input_skips_the_word_arm() {
        let v = view();
        assert_eq!(resolve(&v, "fish-nothing"), Err(ResolveRefusal::NotFound));
        assert!(
            !v.calls.borrow().contains(&"by_word"),
            "dashed input must never reach the word arm"
        );
        // The same word without a dash does reach it.
        let v = view();
        assert_eq!(resolve(&v, "fish"), session(ULID_A));
        assert!(v.calls.borrow().contains(&"by_word"));
    }

    // ---- alias prefix arm ----

    #[test]
    fn unique_alias_prefix_resolves() {
        assert_eq!(resolve(&view(), "gold-f"), session(ULID_A));
        assert_eq!(resolve(&view(), "my-pro"), Err(ResolveRefusal::NotFound));
    }

    #[test]
    fn shared_alias_prefix_refuses_ambiguous() {
        match resolve(&view(), "gold-") {
            Err(ResolveRefusal::Ambiguous(c)) => {
                assert_eq!(c, vec![ULID_A.to_string(), ULID_B.to_string()]);
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
    }

    // ---- ULID arm ----

    #[test]
    fn exact_ulid_resolves() {
        assert_eq!(resolve(&view(), ULID_A), session(ULID_A));
    }

    #[test]
    fn exact_ulid_is_case_insensitive() {
        assert_eq!(resolve(&view(), &ULID_A.to_uppercase()), session(ULID_A));
    }

    #[test]
    fn unique_ulid_prefix_resolves() {
        assert_eq!(resolve(&view(), "01a"), session(ULID_A));
    }

    #[test]
    fn shared_ulid_prefix_refuses_ambiguous() {
        match resolve(&view(), "01") {
            Err(ResolveRefusal::Ambiguous(c)) => {
                assert_eq!(
                    c,
                    vec![ULID_A.to_string(), ULID_B.to_string(), ULID_C.to_string()]
                );
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn non_crockford_input_skips_the_ulid_arm() {
        // 'l' and 'o' are outside the Crockford alphabet, so these are never
        // sent to the ULID lookup even though they are short and dashless.
        assert_eq!(resolve(&view(), "0l0"), Err(ResolveRefusal::NotFound));
        assert_eq!(resolve(&view(), "0o0"), Err(ResolveRefusal::NotFound));
    }

    // ---- native id arm ----

    #[test]
    fn native_ids_resolve_for_each_shape() {
        assert_eq!(resolve(&view(), CLAUDE_ID), session(ULID_A));
        assert_eq!(resolve(&view(), KIMI_ID), session(ULID_B));
        assert_eq!(resolve(&view(), OPENCODE_ID), session(ULID_DARK));
    }

    #[test]
    fn opencode_native_id_lookup_preserves_case() {
        // Folding the mixed-case opencode id must NOT happen: the folded
        // form is a different id and resolves to nothing.
        assert_eq!(
            resolve(&view(), &OPENCODE_ID.to_ascii_lowercase()),
            Err(ResolveRefusal::NotFound)
        );
    }

    #[test]
    fn native_id_ambiguous_across_harnesses_refuses() {
        // One UUID bound by both a claude and a codex session (the shapes
        // are identical) must refuse instead of picking a harness.
        let mut v = view();
        v.native.insert(
            CLAUDE_ID.to_string(),
            vec![ULID_A.to_string(), ULID_B.to_string()],
        );
        match resolve(&v, CLAUDE_ID) {
            Err(ResolveRefusal::Ambiguous(c)) => {
                assert_eq!(c, vec![ULID_A.to_string(), ULID_B.to_string()]);
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
    }

    #[test]
    fn native_id_double_binding_of_one_session_is_not_ambiguous() {
        // The same session reached through two harness bindings dedupes to
        // a single candidate and resolves.
        let mut v = view();
        v.native.insert(
            CLAUDE_ID.to_string(),
            vec![ULID_A.to_string(), ULID_A.to_string()],
        );
        assert_eq!(resolve(&v, CLAUDE_ID), session(ULID_A));
    }

    #[test]
    fn unbound_native_id_is_not_found() {
        assert_eq!(
            resolve(&view(), "ffffffff-ffff-ffff-ffff-ffffffffffff"),
            Err(ResolveRefusal::NotFound)
        );
    }

    // ---- tombstone arm ----

    #[test]
    fn tombstoned_ref_answers_with_stub() {
        assert_eq!(
            resolve(&view(), "lost-old-alias"),
            Ok(Resolution::TombstonedTo {
                alias: "lost-old-alias".to_string(),
                session: ULID_A.to_string(),
            })
        );
    }

    #[test]
    fn live_refs_win_over_tombstones() {
        // A tombstone under a currently-active ref must never shadow it.
        let mut v = view();
        v.tombstones
            .insert("gold-fish-tank".to_string(), ULID_B.to_string());
        assert_eq!(resolve(&v, "gold-fish-tank"), session(ULID_A));
    }

    // ---- refusals ----

    #[test]
    fn unknown_ref_is_not_found() {
        assert_eq!(
            resolve(&view(), "zebra-quartz-kettle"),
            Err(ResolveRefusal::NotFound)
        );
    }

    #[test]
    fn malformed_input_is_invalid() {
        for bad in ["", "   ", "abc\u{7}def", "a\nb"] {
            match resolve(&view(), bad) {
                Err(ResolveRefusal::Invalid(_)) => {}
                other => panic!("{bad:?}: expected Invalid, got {other:?}"),
            }
        }
        let long = "a".repeat(MAX_ID_LEN + 1);
        match resolve(&view(), &long) {
            Err(ResolveRefusal::Invalid(_)) => {}
            other => panic!("oversize: expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn surrounding_whitespace_is_trimmed() {
        assert_eq!(resolve(&view(), "  gold-fish-tank  "), session(ULID_A));
    }

    #[test]
    fn view_errors_refuse_resolution() {
        let broken = FakeView {
            fail: true,
            ..FakeView::default()
        };
        for input in ["@last", "gold-fish-tank", "fish", ULID_A, CLAUDE_ID] {
            match resolve(&broken, input) {
                Err(ResolveRefusal::Invalid(msg)) => {
                    assert!(msg.contains("session view error"), "{msg}");
                }
                other => panic!("{input}: expected Invalid, got {other:?}"),
            }
        }
    }
}
