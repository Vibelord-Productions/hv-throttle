//! Kimi per-**account** device identity — the `X-Msh-*` header set.
//!
//! Kimi Code authenticates with an OAuth device-code flow. OAuth token calls
//! and managed inference requests carry the device-identity block that the
//! vendor's own client builds in `createKimiDeviceHeaders`. Managed `/usages`
//! is the deliberate exception: the first-party request sends only OAuth
//! `Authorization` plus JSON `Accept`. The load-bearing member on device-bound
//! calls is `X-Msh-Device-Id`: the vendor binds it into the access token's
//! `device_id` JWT claim, pools quota across all of one account's devices, and
//! unbinds devices idle for 30+ days.
//!
//! # Why throttle mints its own id, and never reads `~/.kimi-code/device_id`
//!
//! That file is the **Kimi CLI's** device slot. Reusing it would make throttle
//! and the CLI present as the same device against a vendor that unbinds idle
//! devices: whichever client re-registered last would own the slot, and an
//! unbind would knock both offline together. Throttle therefore mints its own
//! UUID and stores it in **its own** credential record
//! (`OAuthCredential::kimi_device_id`), so the two clients occupy two
//! independent device slots. Throttle may reconcile its reserved provider and
//! model entries in `~/.kimi-code/config.toml`, but no Throttle path reads or
//! writes the vendor CLI's `device_id` file.
//!
//! # Why the identity is per account, not per process
//!
//! There is no process-global device id. Throttle assumes N Kimi
//! subscriptions: the id is keyed by account in the credential store, minted
//! seed-if-absent, and stable across restarts. Re-minting on every boot (or on
//! every token refresh) would burn a fresh vendor device slot each time.
//!
//! # ASCII safety
//!
//! Header values must be visible ASCII. A hostname or OS release string can be
//! neither (a non-ASCII hostname is legal on Linux and common on macOS), so
//! [`HostFacts::new`] transliterates rather than panicking or dropping the
//! header: a missing `X-Msh-Device-Name` is a different request shape from a
//! sanitised one, and the vendor sees the full block either way.

use reqwest::header::{HeaderName, HeaderValue};

#[cfg(test)]
use crate::config::CredentialsStore;
use crate::credential::Credential;

/// Throttle's explicit Kimi host identity. `kimi_code_cli` belongs to the
/// vendor CLI; Kimi's identity contract requires every host to declare its own
/// platform instead of inheriting or impersonating that first-party value.
pub const KIMI_PLATFORM: &str = "throttle";

/// Replacement character for any byte a header value cannot carry.
const SANITIZE_REPLACEMENT: char = '-';

/// Fallback when sanitising leaves nothing at all.
const UNKNOWN: &str = "unknown";

/// Reduce `s` to visible ASCII (`0x21..=0x7E` plus space): every other
/// character becomes `-`, runs of `-` collapse to one, and leading/trailing `-`
/// and whitespace are trimmed. Returns [`UNKNOWN`] when nothing survives.
///
/// Deliberately lossy and total: this runs on operator-controlled strings
/// (hostname, OS release) that throttle does not get to choose, and a panic or
/// a silently-omitted header would be a worse outcome than a transliteration.
fn sanitize_ascii(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let mapped = if ch.is_ascii_graphic() || ch == ' ' {
            ch
        } else {
            SANITIZE_REPLACEMENT
        };
        // Collapse runs of the replacement so a multi-byte sequence does not
        // expand into a wall of hyphens.
        if mapped == SANITIZE_REPLACEMENT && out.ends_with(SANITIZE_REPLACEMENT) {
            continue;
        }
        out.push(mapped);
    }
    let trimmed = out.trim().trim_matches(SANITIZE_REPLACEMENT).trim();
    if trimmed.is_empty() {
        UNKNOWN.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// The host-describing members of the device header block.
///
/// Split out from [`KimiDeviceIdentity`] so the header builder is a pure
/// function of explicit inputs: the ASCII-safety guarantee is then testable
/// against a genuinely non-ASCII hostname without mutating the process
/// environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFacts {
    device_name: String,
    device_model: String,
    os_version: String,
}

impl HostFacts {
    /// Build from raw, possibly non-ASCII strings. Every field is sanitised
    /// here, so no `HostFacts` value can ever hold a string a header cannot
    /// carry.
    pub fn new(device_name: &str, device_model: &str, os_version: &str) -> Self {
        Self {
            device_name: sanitize_ascii(device_name),
            device_model: sanitize_ascii(device_model),
            os_version: sanitize_ascii(os_version),
        }
    }

    /// Detect this host. `device_model` mirrors the vendor's
    /// `"Linux 6.8.0-106-generic x64"` shape: OS, release, arch.
    pub fn detect() -> Self {
        let hostname = hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_default();
        let release = os_release();
        let model = format!(
            "{} {} {}",
            std::env::consts::OS,
            release,
            std::env::consts::ARCH
        );
        Self::new(&hostname, &model, &release)
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }
    pub fn device_model(&self) -> &str {
        &self.device_model
    }
    pub fn os_version(&self) -> &str {
        &self.os_version
    }
}

/// Kernel/OS release string, or an empty string when it cannot be read.
/// `HostFacts::new` turns the empty case into [`UNKNOWN`].
fn os_release() -> String {
    #[cfg(unix)]
    {
        // `uname -r` equivalent without pulling in a new dependency: procfs on
        // Linux, and the sysctl-backed file is absent elsewhere, which falls
        // through to the empty string.
        if let Ok(v) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            return v.trim().to_owned();
        }
    }
    String::new()
}

/// One Kimi account's device identity.
///
/// `device_id` is the persisted per-account UUID; `version` is the throttle
/// build that is speaking, reported honestly rather than impersonating a
/// vendor client build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KimiDeviceIdentity {
    device_id: String,
    version: String,
}

impl KimiDeviceIdentity {
    /// Wrap an already-minted, already-persisted device id. Reports throttle's
    /// own crate version.
    pub fn new(device_id: impl Into<String>) -> Self {
        Self::with_version(device_id, env!("CARGO_PKG_VERSION"))
    }

    /// Wrap a device id and an explicit version string (sanitised).
    pub fn with_version(device_id: impl Into<String>, version: impl AsRef<str>) -> Self {
        Self {
            device_id: sanitize_ascii(&device_id.into()),
            version: sanitize_ascii(version.as_ref()),
        }
    }

    /// Resolve from a stored Kimi OAuth/API-key credential, or `None` when the
    /// credential carries no minted device id.
    ///
    /// The caller must pass the same live credential generation from which it
    /// takes the forwarding bearer. The device id is stable across rotations,
    /// but pairing both values from one snapshot prevents an operator
    /// replacement from exposing a successor token with predecessor identity
    /// (or the inverse) during compare-and-publish.
    pub fn for_credential(cred: &Credential) -> Option<Self> {
        cred.kimi_device_id()
            .filter(|id| !id.trim().is_empty())
            .map(|id| Self::new(id.to_owned()))
    }

    /// Resolve from an OAuth record directly.
    ///
    /// The refresh path holds an [`crate::oauth::OAuthCredential`] rather than
    /// the enclosing [`Credential`], and it needs the same identity: the vendor
    /// applies the device header block to the token endpoints, not only to the
    /// API. Sharing this accessor keeps the two paths from drifting.
    pub fn for_oauth(oauth: &crate::oauth::OAuthCredential) -> Option<Self> {
        oauth
            .kimi_device_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(Self::new)
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    /// The complete `X-Msh-*` + `User-Agent` block for this account, detected
    /// against the running host.
    pub fn headers(&self) -> Vec<(HeaderName, HeaderValue)> {
        self.headers_with(&HostFacts::detect())
    }

    /// The complete header block against explicit host facts.
    ///
    /// Every value is ASCII by construction (`HostFacts` sanitises on
    /// construction, and `device_id`/`version` are sanitised in the
    /// constructors), so `HeaderValue::from_str` cannot fail; the `filter_map`
    /// is belt-and-braces rather than a silent drop path.
    pub fn headers_with(&self, host: &HostFacts) -> Vec<(HeaderName, HeaderValue)> {
        let user_agent = format!("throttle/{}", self.version);
        let pairs: [(HeaderName, &str); 7] = [
            (HeaderName::from_static("x-msh-platform"), KIMI_PLATFORM),
            (HeaderName::from_static("x-msh-version"), &self.version),
            (
                HeaderName::from_static("x-msh-device-name"),
                host.device_name(),
            ),
            (
                HeaderName::from_static("x-msh-device-model"),
                host.device_model(),
            ),
            (
                HeaderName::from_static("x-msh-os-version"),
                host.os_version(),
            ),
            (HeaderName::from_static("x-msh-device-id"), &self.device_id),
            (HeaderName::from_static("user-agent"), &user_agent),
        ];
        pairs
            .into_iter()
            .filter_map(|(name, value)| {
                HeaderValue::from_str(value).ok().map(|value| (name, value))
            })
            .collect()
    }
}

/// Every header name this module emits, in emission order. The header-injection
/// completeness test asserts against this list rather than a hand-copied one.
pub const KIMI_DEVICE_HEADER_NAMES: &[&str] = &[
    "x-msh-platform",
    "x-msh-version",
    "x-msh-device-name",
    "x-msh-device-model",
    "x-msh-os-version",
    "x-msh-device-id",
    "user-agent",
];

/// Mint `resolved_name`'s device id if it does not already have one, returning
/// the id in force afterwards. `true` in the second slot means the store was
/// mutated and the caller must persist it.
///
/// **Seed-if-absent.** An existing id is returned untouched: re-minting would
/// hand the vendor a new device and orphan the slot the account's tokens are
/// already bound to. Returns `None` for a generic credential with no Kimi
/// device-id slot — inventing an identity that cannot be persisted would
/// produce a different id on every call.
///
/// Test oracle for the credential-store mutation used by `add-account`.
/// Production persists the id in the same transaction that publishes the new
/// credential; it never performs an independent startup mutation that could
/// desynchronize a token from the device id bound into it.
#[cfg(test)]
fn ensure_device_id_in_store(
    store: &mut CredentialsStore,
    resolved_name: &str,
) -> Option<(String, bool)> {
    let credential = store.get_mut_resolved(resolved_name)?;
    match credential {
        Credential::Oauth(oauth) => match oauth.kimi_device_id.as_deref() {
            Some(existing) if !existing.trim().is_empty() => Some((existing.to_owned(), false)),
            _ => {
                let minted = uuid::Uuid::new_v4().to_string();
                oauth.kimi_device_id = Some(minted.clone());
                Some((minted, true))
            }
        },
        Credential::KimiApiKey { device_id, .. } => {
            if device_id.trim().is_empty() {
                *device_id = uuid::Uuid::new_v4().to_string();
                Some((device_id.clone(), true))
            } else {
                Some((device_id.clone(), false))
            }
        }
        Credential::Apikey { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::OAuthCredential;

    fn oauth(device_id: Option<&str>) -> Credential {
        Credential::Oauth(OAuthCredential {
            access_token: "acc".to_owned(),
            refresh_token: "ref".to_owned(),
            expires_at: 0,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: device_id.map(str::to_owned),
        })
    }

    // -----------------------------------------------------------------------
    // ASCII safety
    // -----------------------------------------------------------------------

    #[test]
    fn test_sanitize_ascii_transliterates_rather_than_dropping() {
        assert_eq!(sanitize_ascii("plain-host"), "plain-host");
        assert_eq!(sanitize_ascii("café-höst"), "caf-h-st");
        // Runs of non-ASCII collapse to one replacement, not one each.
        assert_eq!(sanitize_ascii("a日本語b"), "a-b");
        // Leading/trailing junk is trimmed away entirely.
        assert_eq!(sanitize_ascii("日host日"), "host");
        // Nothing salvageable → the explicit fallback, never an empty value.
        assert_eq!(sanitize_ascii("日本語"), UNKNOWN);
        assert_eq!(sanitize_ascii(""), UNKNOWN);
        // Control characters (which HeaderValue also rejects) are replaced.
        assert_eq!(sanitize_ascii("a\nb\tc"), "a-b-c");
        // Interior spaces survive — the vendor's device model carries them.
        assert_eq!(sanitize_ascii("Linux 6.8.0 x86_64"), "Linux 6.8.0 x86_64");
        // A real kernel release is already header-legal and passes through.
        assert_eq!(sanitize_ascii("6.8.0-106-generic"), "6.8.0-106-generic");
    }

    #[test]
    fn test_header_set_is_complete_and_ascii_for_non_ascii_host() {
        // A hostname and OS release that a header value cannot carry verbatim.
        let host = HostFacts::new("café-höst", "Linux 6.8.0-Ω x86_64", "6.8.0-Ω-generic");
        let id = KimiDeviceIdentity::with_version("2a1f0c4e-0000-4000-8000-00000000abcd", "9.9.9");
        let headers = id.headers_with(&host);

        // Completeness: every documented header is present, exactly once.
        let names: Vec<String> = headers.iter().map(|(n, _)| n.as_str().to_owned()).collect();
        assert_eq!(
            names,
            KIMI_DEVICE_HEADER_NAMES
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<_>>(),
            "the full X-Msh-* block must be emitted, in order"
        );

        // ASCII safety: no value carries a byte outside visible ASCII.
        for (name, value) in &headers {
            let bytes = value.as_bytes();
            assert!(
                bytes.iter().all(|b| (0x20..=0x7e).contains(b)),
                "{name} carries a non-visible-ASCII byte: {value:?}"
            );
            assert!(!bytes.is_empty(), "{name} must not be empty");
        }

        // Values: fixed vendor platform, throttle's own version + user-agent,
        // the sanitised host facts, and the per-account device id verbatim.
        let get = |n: &str| -> String {
            headers
                .iter()
                .find(|(name, _)| name.as_str() == n)
                .map(|(_, v)| v.to_str().unwrap().to_owned())
                .unwrap_or_else(|| panic!("missing {n}"))
        };
        assert_eq!(get("x-msh-platform"), KIMI_PLATFORM);
        assert_eq!(get("x-msh-version"), "9.9.9");
        assert_eq!(get("user-agent"), "throttle/9.9.9");
        assert_eq!(get("x-msh-device-name"), "caf-h-st");
        assert_eq!(get("x-msh-device-model"), "Linux 6.8.0- x86_64");
        assert_eq!(get("x-msh-os-version"), "6.8.0-generic");
        assert_eq!(
            get("x-msh-device-id"),
            "2a1f0c4e-0000-4000-8000-00000000abcd"
        );
    }

    #[test]
    fn test_detected_host_facts_are_ascii_and_non_empty() {
        // The production detection path, not a fixture: whatever this host is
        // actually called must still produce header-legal values.
        let host = HostFacts::detect();
        for field in [host.device_name(), host.device_model(), host.os_version()] {
            assert!(!field.is_empty());
            assert!(
                field.bytes().all(|b| (0x20..=0x7e).contains(&b)),
                "detected host fact is not header-legal: {field:?}"
            );
            assert!(HeaderValue::from_str(field).is_ok());
        }
        // The model line follows the vendor's "<os> <release> <arch>" shape.
        assert!(host.device_model().contains(std::env::consts::OS));
        assert!(host.device_model().contains(std::env::consts::ARCH));
    }

    #[test]
    fn test_default_version_is_throttles_own_build() {
        let id = KimiDeviceIdentity::new("dev-1");
        assert_eq!(id.version(), env!("CARGO_PKG_VERSION"));
        let ua = id
            .headers_with(&HostFacts::new("h", "m", "o"))
            .into_iter()
            .find(|(n, _)| n.as_str() == "user-agent")
            .map(|(_, v)| v.to_str().unwrap().to_owned())
            .unwrap();
        assert_eq!(ua, format!("throttle/{}", env!("CARGO_PKG_VERSION")));
    }

    // -----------------------------------------------------------------------
    // Per-account minting and stability
    // -----------------------------------------------------------------------

    #[test]
    fn test_device_id_is_stable_across_reads_and_distinct_across_accounts() {
        // Two Kimi accounts in one store, neither yet minted.
        let mut store = CredentialsStore::default();
        store.insert_resolved("kimi-a".to_owned(), oauth(None));
        store.insert_resolved("kimi-b".to_owned(), oauth(None));

        let (a1, minted_a) = ensure_device_id_in_store(&mut store, "kimi-a").unwrap();
        assert!(minted_a, "first call mints");
        let (b1, minted_b) = ensure_device_id_in_store(&mut store, "kimi-b").unwrap();
        assert!(minted_b);

        // Stable: a second read of the SAME account returns the same id and
        // reports no mutation, so a restart cannot burn a new device slot.
        let (a2, minted_again) = ensure_device_id_in_store(&mut store, "kimi-a").unwrap();
        assert_eq!(a1, a2, "device id must be stable across reads");
        assert!(!minted_again, "an existing id must never be re-minted");

        // Distinct: two accounts never share a device slot.
        assert_ne!(a1, b1, "each account gets its own device id");

        // Both are UUIDs, and both are what the credential now carries.
        assert!(uuid::Uuid::parse_str(&a1).is_ok());
        assert!(uuid::Uuid::parse_str(&b1).is_ok());
        let read_back = |store: &mut CredentialsStore, name: &str| -> String {
            let cred = store.get_mut_resolved(name).unwrap().clone();
            KimiDeviceIdentity::for_credential(&cred)
                .unwrap()
                .device_id()
                .to_owned()
        };
        assert_eq!(read_back(&mut store, "kimi-a"), a1);
        assert_eq!(read_back(&mut store, "kimi-b"), b1);
    }

    #[test]
    fn test_device_id_survives_a_store_json_round_trip() {
        // "Stable across restarts" concretely: mint, serialize the store the
        // way `save()` does, reload it the way `load()` does, read it back.
        let mut store = CredentialsStore::default();
        store.insert_resolved("kimi-a".to_owned(), oauth(None));
        let (minted, _) = ensure_device_id_in_store(&mut store, "kimi-a").unwrap();

        let json = serde_json::to_string_pretty(&store).unwrap();
        let mut reloaded: CredentialsStore = serde_json::from_str(&json).unwrap();

        let (after, minted_again) = ensure_device_id_in_store(&mut reloaded, "kimi-a").unwrap();
        assert_eq!(minted, after, "the id must survive a save/load cycle");
        assert!(!minted_again, "reload must not re-mint");
    }

    /// The write path (`add-account`, via `insert(pool, name, …)`) and the read
    /// paths (the refresh loop, via `insert_resolved`/`get_mut_resolved`) must
    /// agree on where a Kimi credential lives, or the device id is written to one
    /// place and looked for in another — silently minting a fresh id, and a fresh
    /// vendor device slot, on every restart.
    ///
    /// Native Kimi writes `pools.kimi["main"]` and resolves it as `kimi/main`;
    /// predecessor legacy attachments keep their bare key. Pin both real
    /// production shapes so an arm added to `insert_resolved` but not
    /// `get_mut_resolved` cannot remain fixture-green and restart-broken.
    #[test]
    fn test_device_id_write_and_read_paths_agree_for_every_kimi_spelling() {
        for (pool, stored_name, resolved_name) in [
            (crate::config::PoolKind::Legacy, "kimi-1", "kimi-1"),
            (crate::config::PoolKind::Kimi, "kimi-1", "kimi/kimi-1"),
        ] {
            // Write the way `cmd_add_account` does.
            let mut store = CredentialsStore::default();
            store.insert(pool, stored_name.to_owned(), oauth(Some("dev-fixed")));

            // Read the way the refresh loop and the minting helper do.
            assert_eq!(
                store
                    .get(pool, stored_name)
                    .as_ref()
                    .and_then(KimiDeviceIdentity::for_credential)
                    .map(|d| d.device_id().to_owned())
                    .as_deref(),
                Some("dev-fixed"),
                "`get` must find what `insert` wrote for {resolved_name}"
            );
            let (found, minted) = ensure_device_id_in_store(&mut store, resolved_name)
                .unwrap_or_else(|| panic!("get_mut_resolved must find {resolved_name}"));
            assert_eq!(found, "dev-fixed", "resolved read must see the stored id");
            assert!(
                !minted,
                "an existing id must never be re-minted for {resolved_name} — a re-mint here is a burned \
                 vendor device slot on every restart"
            );

            // And the same after a save/load cycle, which is what a restart is.
            let json = serde_json::to_string_pretty(&store).unwrap();
            let mut reloaded: CredentialsStore = serde_json::from_str(&json).unwrap();
            let (after, minted_again) =
                ensure_device_id_in_store(&mut reloaded, resolved_name).unwrap();
            assert_eq!(after, "dev-fixed");
            assert!(!minted_again);
        }
    }

    #[test]
    fn test_only_kimi_credentials_carry_a_device_id() {
        let mut store = CredentialsStore::default();
        // Nothing stored at all.
        assert!(ensure_device_id_in_store(&mut store, "absent").is_none());
        // A generic API-key account has no durable Kimi device-id slot.
        store.insert_resolved(
            "apikey".to_owned(),
            Credential::Apikey {
                key: "k".to_owned(),
            },
        );
        assert!(ensure_device_id_in_store(&mut store, "apikey").is_none());
        assert!(KimiDeviceIdentity::for_credential(&Credential::Apikey {
            key: "k".to_owned()
        })
        .is_none());
        let kimi_key = Credential::KimiApiKey {
            key: "sk-kimi".to_owned(),
            device_id: "key-device".to_owned(),
        };
        assert_eq!(
            KimiDeviceIdentity::for_credential(&kimi_key)
                .unwrap()
                .device_id(),
            "key-device"
        );
        // An OAuth credential that has not been minted yet also yields None on
        // the read path — the serve path must not invent one.
        assert!(KimiDeviceIdentity::for_credential(&oauth(None)).is_none());
        assert_eq!(
            KimiDeviceIdentity::for_credential(&oauth(Some("dev-9")))
                .unwrap()
                .device_id(),
            "dev-9"
        );
    }

    #[test]
    fn test_module_never_names_the_kimi_cli_device_slot() {
        // Guard for the invariant this module exists to hold: throttle's device
        // id comes from its own credential store, so no code line here may name
        // the Kimi CLI's on-disk slot. Sabotage that flips it red: add
        // `std::fs::read_to_string(dirs::home_dir()...".kimi-code")` anywhere
        // below the doc block.
        let source = include_str!("kimi_device.rs");
        let cli_dir = concat!(".kimi", "-code");
        for (i, line) in source.lines().enumerate() {
            let is_prose = line.trim_start().starts_with("//");
            assert!(
                is_prose || !line.contains(cli_dir),
                "line {} reaches for the Kimi CLI's device slot: {line}",
                i + 1
            );
        }
    }
}
