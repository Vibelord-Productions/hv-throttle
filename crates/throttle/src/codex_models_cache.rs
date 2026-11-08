//! Caller-scoped cache for the Codex catalog route
//! `GET /backend-api/codex/models` (BEY-7181, 0.6.58 WP-3 step 5).
//!
//! The pinned Codex client (rust-v0.166.0) fetches
//! `/models?client_version=<version>` once per catalog originator and keeps
//! the response's `ETag` as the catalog revision. A `/responses` answer whose
//! `X-Models-Etag` differs from that revision makes the client refetch
//! `/models` (`codex-rs/models-manager/src/manager.rs`, `refresh_if_new_etag`,
//! SOURCE-OBSERVED at `6ff1e1ca3b30fc8b914720681fcf5fe62e95f856`). A cached
//! answer that drops `ETag` therefore reads as "no revision", and every later
//! `X-Models-Etag` looks like a change.
//!
//! The predecessor kept ONE 300-second entry for the whole listener and
//! served it before authentication-bound admission: one caller's catalog,
//! fetched for one originator and client version, answered every other caller.
//! This cache instead keys every entry by
//!
//! - the **authorization scope**: the reference (`sha256:<hex>`) of the
//!   credential the listener's authentication accepted, or `anonymous` on a
//!   `local_open` listener that accepted none (those callers are one
//!   authority, because nothing authenticated them apart);
//! - the **account scope**: a digest of the listener's Codex upstream account
//!   roster (names and providers), so a catalog fetched before a roster change
//!   never answers after it;
//! - the **originator** request header (the native client partitions its
//!   catalog by it);
//! - the **client version** (`client_version` query parameter) and the exact
//!   path and query, so any other routing parameter also partitions.
//!
//! A request whose scope cannot be stated exactly (a repeated `originator`
//! header or `client_version` parameter, a non-text or oversized component)
//! is served upstream and never cached. Grant-scoped requests (an admitted
//! execution carrier or Lanes binding) are not looked up or stored by the
//! caller (`proxy.rs`), so a grant's own admission and re-check always run.
//!
//! The cached value replays the upstream body byte for byte (hidden-model
//! `visibility` flags included), its content type, and its single `ETag` and
//! `X-Models-Etag` values. Bounds: [`MAX_ENTRIES`] entries, [`MAX_ENTRY_BYTES`]
//! per body and [`MAX_TOTAL_BYTES`] in total; insertion first drops expired
//! entries, then the soonest-expiring ones. Process memory only: no durable
//! schema, no control-plane read, O(entries) under one short lock.

use std::collections::HashMap;

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, ETAG};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use sha2::{Digest, Sha256};

/// How long one cached catalog answers, unchanged from the single entry.
pub(crate) const TTL_MS: u64 = 300_000;
/// Distinct scoped entries one listener keeps.
pub(crate) const MAX_ENTRIES: usize = 32;
/// A larger catalog body is served but not cached. The pinned client's own
/// bundled catalog is 539,696 bytes.
pub(crate) const MAX_ENTRY_BYTES: usize = 4 * 1024 * 1024;
/// Total cached body bytes across entries.
pub(crate) const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// A key component longer than this makes the request uncacheable.
const MAX_COMPONENT_BYTES: usize = 512;
/// The authorization scope of a request no credential authenticated.
pub(crate) const ANONYMOUS_AUTHORIZATION: &str = "anonymous";
/// The Codex catalog revision header a `/responses` answer also carries.
pub(crate) const MODELS_ETAG_HEADER: &str = "x-models-etag";
/// Marks a response answered from this cache.
pub(crate) const CACHE_HEADER: &str = "x-throttle-cache";

/// The exact scope one cached catalog may answer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CodexModelsCacheKey {
    authorization: String,
    account_scope: String,
    originator: Option<String>,
    client_version: Option<String>,
    path_and_query: String,
}

impl CodexModelsCacheKey {
    /// The key for one request, or `None` when its scope cannot be stated
    /// exactly; such a request is served upstream and never cached.
    pub(crate) fn for_request(
        credential_ref: Option<&str>,
        account_scope: &str,
        headers: &HeaderMap,
        path_and_query: &str,
    ) -> Option<Self> {
        let authorization = credential_ref.unwrap_or(ANONYMOUS_AUTHORIZATION);
        if authorization.is_empty()
            || authorization.len() > MAX_COMPONENT_BYTES
            || account_scope.len() > MAX_COMPONENT_BYTES
            || path_and_query.len() > MAX_COMPONENT_BYTES
        {
            return None;
        }
        let originator = single_text_header(headers, "originator")?;
        let client_version = single_query_value(path_and_query, "client_version")?;
        Some(Self {
            authorization: authorization.to_owned(),
            account_scope: account_scope.to_owned(),
            originator,
            client_version,
            path_and_query: path_and_query.to_owned(),
        })
    }
}

/// `Some(None)` when the header is absent, `Some(Some(value))` for exactly one
/// bounded text value, and `None` (uncacheable) for anything else.
fn single_text_header(headers: &HeaderMap, name: &str) -> Option<Option<String>> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Some(None);
    };
    if values.next().is_some() || value.len() > MAX_COMPONENT_BYTES {
        return None;
    }
    value.to_str().ok().map(|value| Some(value.to_owned()))
}

/// `Some(None)` when `name` is absent from the query, `Some(Some(value))` for
/// exactly one occurrence, and `None` (uncacheable) when it repeats.
fn single_query_value(path_and_query: &str, name: &str) -> Option<Option<String>> {
    let Some((_, query)) = path_and_query.split_once('?') else {
        return Some(None);
    };
    let mut found = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == name {
            if found.is_some() {
                return None;
            }
            found = Some(value.into_owned());
        }
    }
    Some(found)
}

/// Digest of a listener's Codex upstream roster: the account names and
/// providers a pooled catalog request can be served by, in configuration order.
pub(crate) fn account_scope_digest<'a>(
    accounts: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"codex-models-account-scope.v1");
    for (name, provider) in accounts {
        for field in [name, provider] {
            digest.update((field.len() as u64).to_le_bytes());
            digest.update(field.as_bytes());
        }
    }
    hex::encode(digest.finalize())
}

/// One cached upstream catalog answer.
#[derive(Clone, Debug)]
pub(crate) struct CachedCatalog {
    body: Bytes,
    content_type: HeaderValue,
    etag: Option<HeaderValue>,
    models_etag: Option<HeaderValue>,
    expires_ms: u64,
}

impl CachedCatalog {
    /// Capture a 200 catalog answer, or `None` when it must not be cached: a
    /// body over [`MAX_ENTRY_BYTES`], or a repeated content type, `ETag` or
    /// `X-Models-Etag` this cache could not replay exactly.
    pub(crate) fn from_upstream(headers: &HeaderMap, body: Bytes, expires_ms: u64) -> Option<Self> {
        if body.len() > MAX_ENTRY_BYTES {
            return None;
        }
        let single = |name: &str| -> Option<Option<HeaderValue>> {
            let mut values = headers.get_all(name).iter();
            let first = values.next().cloned();
            values.next().is_none().then_some(first)
        };
        let content_type = single(CONTENT_TYPE.as_str())?
            .unwrap_or_else(|| HeaderValue::from_static("application/json"));
        Some(Self {
            body,
            content_type,
            etag: single(ETAG.as_str())?,
            models_etag: single(MODELS_ETAG_HEADER)?,
            expires_ms,
        })
    }

    /// The cached answer: the upstream body bytes, content type and catalog
    /// revisions, marked `x-throttle-cache: hit`.
    pub(crate) fn response(&self) -> Response {
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, self.content_type.clone())
            .header(CACHE_HEADER, "hit");
        if let Some(etag) = &self.etag {
            builder = builder.header(ETAG, etag.clone());
        }
        if let Some(models_etag) = &self.models_etag {
            builder = builder.header(MODELS_ETAG_HEADER, models_etag.clone());
        }
        builder
            .body(Body::from(self.body.clone()))
            .expect("cached Codex catalog response")
    }
}

/// The bounded, scoped catalog cache one Codex listener owns.
#[derive(Debug, Default)]
pub(crate) struct CodexModelsCache {
    entries: HashMap<CodexModelsCacheKey, CachedCatalog>,
}

impl CodexModelsCache {
    /// The live entry for exactly `key`; another scope's entry never answers.
    pub(crate) fn get(&self, key: &CodexModelsCacheKey, now_ms: u64) -> Option<CachedCatalog> {
        self.entries
            .get(key)
            .filter(|entry| entry.expires_ms > now_ms)
            .cloned()
    }

    /// Store `entry` for `key`, replacing that scope's previous entry, within
    /// [`MAX_ENTRIES`] and [`MAX_TOTAL_BYTES`].
    pub(crate) fn insert(&mut self, key: CodexModelsCacheKey, entry: CachedCatalog, now_ms: u64) {
        if entry.body.len() > MAX_ENTRY_BYTES {
            return;
        }
        self.entries.retain(|_, cached| cached.expires_ms > now_ms);
        self.entries.remove(&key);
        while self.entries.len() >= MAX_ENTRIES
            || self.total_bytes().saturating_add(entry.body.len()) > MAX_TOTAL_BYTES
        {
            let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, cached)| cached.expires_ms)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            self.entries.remove(&victim);
        }
        self.entries.insert(key, entry);
    }

    /// Live and expired entries currently held (test observability only).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn total_bytes(&self) -> usize {
        self.entries
            .values()
            .fold(0usize, |sum, entry| sum.saturating_add(entry.body.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: &str = "roster-a";
    const CALLER_A: &str = "sha256:aaaa";
    const CALLER_B: &str = "sha256:bbbb";
    const PATH: &str = "/backend-api/codex/models?client_version=0.166.0";

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn key(caller: Option<&str>, originator: Option<&str>, path: &str) -> CodexModelsCacheKey {
        let request = match originator {
            Some(originator) => headers(&[("originator", originator)]),
            None => HeaderMap::new(),
        };
        CodexModelsCacheKey::for_request(caller, SCOPE, &request, path).expect("cacheable")
    }

    fn catalog(body: &'static str, etag: &str) -> CachedCatalog {
        CachedCatalog::from_upstream(
            &headers(&[
                ("content-type", "application/json"),
                ("etag", etag),
                ("x-models-etag", etag),
            ]),
            Bytes::from_static(body.as_bytes()),
            10_000,
        )
        .expect("cacheable catalog")
    }

    async fn body_of(response: Response) -> Bytes {
        axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap()
    }

    /// Two authorization scopes never share an entry, and neither shares with
    /// an anonymous caller. SABOTAGE: drop `authorization` from the key and
    /// the second lookup is answered with caller A's catalog.
    #[test]
    fn two_authorization_scopes_never_share_an_entry() {
        let mut cache = CodexModelsCache::default();
        let a = key(Some(CALLER_A), Some("codex_cli_rs"), PATH);
        let b = key(Some(CALLER_B), Some("codex_cli_rs"), PATH);
        let anonymous = key(None, Some("codex_cli_rs"), PATH);
        assert_ne!(a, b);
        assert_ne!(a, anonymous);
        cache.insert(a.clone(), catalog(r#"{"models":["a"]}"#, "\"a\""), 0);
        assert!(cache.get(&a, 1).is_some());
        assert!(
            cache.get(&b, 1).is_none(),
            "caller B read caller A's catalog"
        );
        assert!(cache.get(&anonymous, 1).is_none());
        cache.insert(b.clone(), catalog(r#"{"models":["b"]}"#, "\"b\""), 0);
        assert_eq!(
            cache.get(&a, 1).unwrap().body.as_ref(),
            br#"{"models":["a"]}"#
        );
        assert_eq!(
            cache.get(&b, 1).unwrap().body.as_ref(),
            br#"{"models":["b"]}"#
        );
    }

    /// Two originators, two client versions and two account rosters never
    /// share an entry. SABOTAGE: drop any of those key fields and its pair
    /// collides.
    #[test]
    fn originators_client_versions_and_account_scopes_partition_the_cache() {
        let cli = key(Some(CALLER_A), Some("codex_cli_rs"), PATH);
        let exec = key(Some(CALLER_A), Some("codex_exec"), PATH);
        let none = key(Some(CALLER_A), None, PATH);
        let older = key(
            Some(CALLER_A),
            Some("codex_cli_rs"),
            "/backend-api/codex/models?client_version=0.163.0",
        );
        assert_eq!(cli.client_version.as_deref(), Some("0.166.0"));
        assert_eq!(older.client_version.as_deref(), Some("0.163.0"));
        let other_roster = CodexModelsCacheKey::for_request(
            Some(CALLER_A),
            "roster-b",
            &headers(&[("originator", "codex_cli_rs")]),
            PATH,
        )
        .unwrap();
        let mut cache = CodexModelsCache::default();
        cache.insert(cli.clone(), catalog(r#"{"models":[]}"#, "\"cli\""), 0);
        for other in [&exec, &none, &older, &other_roster] {
            assert_ne!(&cli, other);
            assert!(cache.get(other, 1).is_none(), "{other:?} shared {cli:?}");
        }
        assert!(cache.get(&cli, 1).is_some());
    }

    /// A scope this cache cannot state exactly is never cached: a repeated
    /// originator header, a repeated `client_version`, a non-text originator
    /// or an oversized component.
    #[test]
    fn an_ambiguous_or_oversized_scope_is_uncacheable() {
        let repeated = headers(&[("originator", "codex_cli_rs"), ("originator", "codex_exec")]);
        assert!(CodexModelsCacheKey::for_request(Some(CALLER_A), SCOPE, &repeated, PATH).is_none());
        assert!(CodexModelsCacheKey::for_request(
            Some(CALLER_A),
            SCOPE,
            &HeaderMap::new(),
            "/backend-api/codex/models?client_version=0.166.0&client_version=0.163.0",
        )
        .is_none());
        let mut opaque = HeaderMap::new();
        opaque.insert(
            "originator",
            HeaderValue::from_bytes(b"codex\xff").expect("opaque bytes are a valid value"),
        );
        assert!(CodexModelsCacheKey::for_request(Some(CALLER_A), SCOPE, &opaque, PATH).is_none());
        let long_path = format!("{PATH}&pad={}", "x".repeat(MAX_COMPONENT_BYTES));
        assert!(CodexModelsCacheKey::for_request(
            Some(CALLER_A),
            SCOPE,
            &HeaderMap::new(),
            &long_path
        )
        .is_none());
        let oversized = "o".repeat(MAX_COMPONENT_BYTES + 1);
        let long_originator = headers(&[("originator", oversized.as_str())]);
        assert!(
            CodexModelsCacheKey::for_request(Some(CALLER_A), SCOPE, &long_originator, PATH)
                .is_none()
        );
        assert!(
            CodexModelsCacheKey::for_request(Some(""), SCOPE, &HeaderMap::new(), PATH).is_none()
        );
        // Absence is a stated scope, not an ambiguous one.
        let bare = CodexModelsCacheKey::for_request(
            Some(CALLER_A),
            SCOPE,
            &HeaderMap::new(),
            "/backend-api/codex/models",
        )
        .unwrap();
        assert_eq!((bare.originator, bare.client_version), (None, None));
    }

    /// The cached answer replays the upstream body byte for byte (a hidden
    /// model's `visibility` flag included), its content type, `ETag` and
    /// `X-Models-Etag`. SABOTAGE: drop the `ETag` replay in `response()` and
    /// the pinned client reads every later `X-Models-Etag` as a new catalog.
    #[tokio::test]
    async fn the_cached_answer_round_trips_body_etag_and_models_etag() {
        const BODY: &str = r#"{"models":[{"slug":"gpt-6.1-terra","visibility":"list"},{"slug":"gpt-daybreak-blue-latest","visibility":"hide"}]}"#;
        let upstream = headers(&[
            ("content-type", "application/json; charset=utf-8"),
            ("etag", "W/\"catalog-7\""),
            ("x-models-etag", "models-7"),
            ("x-request-id", "not-replayed"),
        ]);
        let entry =
            CachedCatalog::from_upstream(&upstream, Bytes::from_static(BODY.as_bytes()), 10_000)
                .unwrap();
        let mut cache = CodexModelsCache::default();
        let scope = key(Some(CALLER_A), Some("codex_cli_rs"), PATH);
        cache.insert(scope.clone(), entry, 0);
        let response = cache.get(&scope, 1).unwrap().response();
        assert_eq!(response.status(), StatusCode::OK);
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .map(|value| value.to_str().unwrap().to_owned())
        };
        assert_eq!(header("etag").as_deref(), Some("W/\"catalog-7\""));
        assert_eq!(header("x-models-etag").as_deref(), Some("models-7"));
        assert_eq!(
            header("content-type").as_deref(),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(header("x-throttle-cache").as_deref(), Some("hit"));
        assert_eq!(header("x-request-id"), None);
        assert_eq!(body_of(response).await.as_ref(), BODY.as_bytes());

        // No upstream revision is replayed as none, never invented.
        let bare = CachedCatalog::from_upstream(&HeaderMap::new(), Bytes::from_static(b"{}"), 9)
            .unwrap()
            .response();
        assert!(bare.headers().get("etag").is_none());
        assert!(bare.headers().get("x-models-etag").is_none());
        assert_eq!(
            bare.headers().get("content-type").unwrap(),
            "application/json"
        );
    }

    /// A revision header this cache could not replay exactly makes the answer
    /// uncacheable, and so does a body over the per-entry bound.
    #[test]
    fn an_unreplayable_answer_is_not_cached() {
        let doubled = headers(&[("etag", "\"one\""), ("etag", "\"two\"")]);
        assert!(CachedCatalog::from_upstream(&doubled, Bytes::from_static(b"{}"), 9).is_none());
        let doubled = headers(&[("x-models-etag", "one"), ("x-models-etag", "two")]);
        assert!(CachedCatalog::from_upstream(&doubled, Bytes::from_static(b"{}"), 9).is_none());
        let large = Bytes::from(vec![b' '; MAX_ENTRY_BYTES + 1]);
        assert!(CachedCatalog::from_upstream(&HeaderMap::new(), large, 9).is_none());
    }

    /// An entry answers strictly before its expiry and never after it.
    #[test]
    fn an_expired_entry_never_answers() {
        let mut cache = CodexModelsCache::default();
        let scope = key(Some(CALLER_A), None, PATH);
        cache.insert(scope.clone(), catalog("{}", "\"e\""), 0);
        assert!(cache.get(&scope, 9_999).is_some());
        assert!(cache.get(&scope, 10_000).is_none());
    }

    /// However many distinct scopes arrive, the cache holds at most
    /// `MAX_ENTRIES` entries and `MAX_TOTAL_BYTES` bytes, evicting the
    /// soonest-expiring entry first.
    #[test]
    fn the_cache_is_bounded_by_entries_and_bytes() {
        let mut cache = CodexModelsCache::default();
        for index in 0..(MAX_ENTRIES * 3) {
            let scope = key(Some(format!("sha256:{index:04}").as_str()), None, PATH);
            let entry = CachedCatalog::from_upstream(
                &HeaderMap::new(),
                Bytes::from_static(b"{}"),
                1_000 + index as u64,
            )
            .unwrap();
            cache.insert(scope, entry, 0);
            assert!(cache.len() <= MAX_ENTRIES);
        }
        assert_eq!(cache.len(), MAX_ENTRIES);
        let newest = key(
            Some(format!("sha256:{:04}", MAX_ENTRIES * 3 - 1).as_str()),
            None,
            PATH,
        );
        let oldest = key(Some("sha256:0000"), None, PATH);
        assert!(cache.get(&newest, 1).is_some());
        assert!(cache.get(&oldest, 1).is_none());

        let mut cache = CodexModelsCache::default();
        let big = MAX_ENTRY_BYTES;
        for index in 0..(MAX_TOTAL_BYTES / big + 3) {
            let scope = key(Some(format!("sha256:big{index}").as_str()), None, PATH);
            let entry = CachedCatalog::from_upstream(
                &HeaderMap::new(),
                Bytes::from(vec![b' '; big]),
                1_000 + index as u64,
            )
            .unwrap();
            cache.insert(scope, entry, 0);
            assert!(cache.total_bytes() <= MAX_TOTAL_BYTES);
        }
        assert_eq!(cache.total_bytes(), MAX_TOTAL_BYTES);
    }

    /// The roster digest is length-prefixed, so adjacent fields cannot alias,
    /// and any roster change moves it.
    #[test]
    fn the_account_scope_digest_moves_with_the_roster() {
        let base = account_scope_digest([("codex/a", "OpenAI"), ("codex/b", "OpenAI")]);
        assert_eq!(base.len(), 64);
        assert_eq!(
            base,
            account_scope_digest([("codex/a", "OpenAI"), ("codex/b", "OpenAI")])
        );
        for changed in [
            account_scope_digest([("codex/a", "OpenAI")]),
            account_scope_digest([("codex/a", "OpenAI"), ("codex/c", "OpenAI")]),
            account_scope_digest([("codex/a", "OpenAI"), ("codex/b", "OpenAIApi")]),
            account_scope_digest([("codex/aOpenAI", ""), ("codex/b", "OpenAI")]),
        ] {
            assert_ne!(base, changed);
        }
    }
}
