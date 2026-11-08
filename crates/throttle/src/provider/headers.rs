//! Auth/protocol header injection for outbound upstream requests.

use anyhow::anyhow;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

use super::kimi_device::KimiDeviceIdentity;
use super::{AuthKind, Provider};

const ANTHROPIC_BETA: &str = "anthropic-beta";
const OAUTH_BETA_FLAG: &str = "oauth-2025-04-20";
const ANTHROPIC_VERSION: &str = "2023-06-01";

/// Build the `anthropic-beta` value from an existing header, keeping every flag
/// except the OAuth-only one and blanks. Returns `None` when nothing survives.
fn beta_without_oauth(existing: &str) -> Option<String> {
    let kept: Vec<&str> = existing
        .split(',')
        .map(str::trim)
        .filter(|flag| !flag.is_empty() && *flag != OAUTH_BETA_FLAG)
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(","))
    }
}

/// Build the `anthropic-beta` value that guarantees the OAuth flag is present,
/// merged with any flags already there (no duplicates).
fn beta_with_oauth(existing: &str) -> String {
    if existing
        .split(',')
        .any(|flag| flag.trim() == OAUTH_BETA_FLAG)
    {
        existing.to_owned()
    } else if existing.is_empty() {
        OAUTH_BETA_FLAG.to_owned()
    } else {
        format!("{existing},{OAUTH_BETA_FLAG}")
    }
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    Some(headers.get(name)?.to_str().ok()?.to_owned())
}

/// Inject provider-specific auth and protocol headers, mutating `headers` in
/// place. `token` is the already-resolved live credential; `device` is the
/// per-account Kimi device identity (required for `Provider::Kimi`, unused
/// elsewhere).
pub(super) fn inject_auth_headers(
    provider: &Provider,
    headers: &mut HeaderMap,
    token: &str,
    device: Option<&KimiDeviceIdentity>,
) -> anyhow::Result<()> {
    // Local (no auth) leaves the request untouched.
    if provider.auth_kind() == AuthKind::None {
        return Ok(());
    }

    // Anthropic API keys use the current Bearer contract, including legacy
    // workspace keys and identity-backed keys scoped to one workspace. The
    // credential type (not the header name) determines OAuth-only behavior.
    if matches!(provider, Provider::AnthropicApi) {
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| anyhow!("invalid api key"))?;
        authorization.set_sensitive(true);
        headers.remove(HeaderName::from_static("x-api-key"));
        headers.insert(HeaderName::from_static("authorization"), authorization);
        if !headers.contains_key("anthropic-version") {
            headers.insert(
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(ANTHROPIC_VERSION),
            );
        }
        headers.remove(HeaderName::from_static(
            "anthropic-dangerous-direct-browser-access",
        ));
        let beta_key = HeaderName::from_static(ANTHROPIC_BETA);
        if let Some(existing) = header_value(headers, ANTHROPIC_BETA) {
            match beta_without_oauth(&existing) {
                None => {
                    headers.remove(&beta_key);
                }
                Some(kept) => {
                    if let Ok(value) = HeaderValue::from_str(&kept) {
                        headers.insert(beta_key, value);
                    }
                }
            }
        }
        return Ok(());
    }

    // Every other authenticated provider uses a Bearer token. The value is a
    // live credential, so it is marked sensitive (redacted from `Debug`
    // renderings and kept out of HPACK indexing) exactly like the
    // `anthropic-api` arm above.
    let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| anyhow!("invalid access token"))?;
    authorization.set_sensitive(true);
    headers.insert(HeaderName::from_static("authorization"), authorization);

    match provider {
        Provider::Anthropic => {
            // OAuth (rather than API key) requires this browser-access marker.
            headers.insert(
                HeaderName::from_static("anthropic-dangerous-direct-browser-access"),
                HeaderValue::from_static("true"),
            );
            let beta_key = HeaderName::from_static(ANTHROPIC_BETA);
            let existing = header_value(headers, ANTHROPIC_BETA).unwrap_or_default();
            let merged = beta_with_oauth(&existing);
            headers.insert(beta_key, HeaderValue::from_str(&merged).unwrap());
        }
        Provider::OpenRouter => {
            headers.insert(
                HeaderName::from_static("http-referer"),
                HeaderValue::from_static("https://github.com/throttle-proxy/throttle"),
            );
        }
        Provider::Kimi => {
            // Kimi's vendor client sends a device-identity block on inference
            // calls and OAuth token calls. It is per ACCOUNT, not per process:
            // the id is bound into the access token's `device_id` claim and
            // the vendor pools quota across one account's devices. Managed
            // `/usages` is the deliberate exception: its OAuth-only actor sends
            // bearer + JSON Accept without this inference header block.
            //
            // Fail closed. Silently forwarding without the block would attach
            // this request to no device identity at all, and if the vendor
            // starts enforcing the header the failure would surface as an
            // opaque upstream rejection instead of here.
            let device = device.ok_or_else(|| {
                anyhow!(
                    "kimi: no per-account device identity resolved — refusing to forward without \
                     X-Msh-Device-Id (re-add this account with `throttle accounts add <name> \
                     --provider kimi --pool kimi`)"
                )
            })?;
            for (name, value) in device.headers() {
                headers.insert(name, value);
            }
        }
        // Both vendors speak Anthropic Messages and expect the version
        // header. A Claude client already sends it (forwarded verbatim); an
        // OpenAI chat-completions request bridged onto this wire does not, so
        // supply the stable default only when it is absent.
        Provider::MuseCode | Provider::Zai if !headers.contains_key("anthropic-version") => {
            headers.insert(
                HeaderName::from_static("anthropic-version"),
                HeaderValue::from_static(ANTHROPIC_VERSION),
            );
        }
        _ => {}
    }

    Ok(())
}
