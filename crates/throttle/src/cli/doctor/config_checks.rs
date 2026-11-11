use serde_json::{json, Value};

use crate::config::Config;
use crate::tool_gateway::OperatorRegistry;

/// Run the configuration-level doctor checks before the shared daemon fetch.
/// The returned registry is consumed by the later listener probe.
pub(crate) fn run(config: &Config, checks: &mut Vec<Value>) -> Option<OperatorRegistry> {
    let mut check = |name: &str, ok: bool, detail: String| {
        checks.push(json!({"name":name,"ok":ok,"detail":detail}));
    };

    check(
        "schema",
        config.schema_version == crate::config::CONFIG_SCHEMA_VERSION,
        format!(
            "configured v{}; supported v{}",
            config.schema_version,
            crate::config::CONFIG_SCHEMA_VERSION
        ),
    );
    let inline_credentials =
        crate::config::config_contains_inline_credentials(&config.config_file).unwrap_or(true);
    check(
        "credential-separation",
        !inline_credentials,
        if inline_credentials {
            "inline api_key detected; rerun `throttle migrate --apply`".to_owned()
        } else {
            "provider credentials are outside config.toml".to_owned()
        },
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&config.config_file)
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or(0o777);
        check(
            "config-permissions",
            mode & 0o077 == 0,
            format!("{} mode {:03o}", config.config_file.display(), mode),
        );
        if let Some(path) = config.secrets.env_file.as_deref() {
            let mode = std::fs::metadata(path)
                .map(|metadata| metadata.permissions().mode() & 0o777)
                .unwrap_or(0o777);
            // Absolute path AND not group/other accessible. `load_env_file`
            // already refuses both at CONFIG-LOAD time (so a violating file
            // never reaches this point — doctor exits before reporting); the
            // conditions are restated here so the READINESS REPORT itself
            // certifies the property rather than inheriting it silently.
            check(
                "env-permissions",
                path.is_absolute() && mode & 0o077 == 0,
                format!(
                    "{} mode {:03o} absolute={}",
                    path.display(),
                    mode,
                    path.is_absolute()
                ),
            );
        }
    }
    let tool_registry_paths =
        crate::tool_gateway::RegistryPaths::from_config_path(&config.config_file);
    let mut tool_registry_check_recorded = false;
    let tool_gateway_registry =
        match crate::tool_gateway::OperatorRegistry::load(&tool_registry_paths.operator) {
            Ok(registry) => registry,
            Err(error) => {
                check(
                    "tool-gateway-registry",
                    false,
                    format!("registry invalid; gateway disabled: {error:#}"),
                );
                tool_registry_check_recorded = true;
                None
            }
        };
    if let Some(registry) = tool_gateway_registry.as_ref() {
        let state =
            crate::tool_gateway::RegistryStateStore::new(tool_registry_paths.state.clone()).load();
        check(
            "tool-gateway-registry",
            state.is_ok(),
            match state {
                Ok(state) => format!(
                    "enabled={} listen={} definitions={} workspaces={}",
                    registry.gateway.enabled,
                    registry.gateway.listen,
                    registry.servers.len(),
                    state.workspaces.len()
                ),
                Err(error) => format!("trust/alias state invalid; gateway disabled: {error:#}"),
            },
        );
    } else if !tool_registry_check_recorded {
        check(
            "tool-gateway-registry",
            true,
            "not configured (optional listener absent)".to_owned(),
        );
    }
    for (pool, traffic) in [
        ("claude", &config.pools.claude.traffic_control),
        ("codex", &config.pools.codex.traffic_control),
    ] {
        // Sanity ceilings for the adaptive admission design (limits are
        // ceilings, not operating points — pacing is learned per account).
        let safe = traffic.queue_capacity <= 1024
            && (1_000..=600_000).contains(&traffic.queue_wait_ms)
            && traffic.max_in_flight <= 256
            && traffic.max_in_flight_per_trace <= traffic.max_in_flight
            && traffic.max_overflow_in_flight
                <= traffic
                    .max_in_flight
                    .max(crate::config::OVERFLOW_STREAMS_FLOOR)
            && traffic.max_overflow_in_flight <= 64
            && traffic.initial_account_concurrency <= traffic.max_account_concurrency
            && traffic.max_account_concurrency <= 64
            && traffic.max_rpm_per_account <= 600;
        check(
            &format!("{pool}-traffic-control"),
            safe,
            format!(
                "queue={}/{}ms attempts={} in_flight={}/trace{} overflow={} account={}..{} rpm={}..{}",
                traffic.queue_capacity,
                traffic.queue_wait_ms,
                traffic.max_upstream_attempts,
                traffic.max_in_flight,
                traffic.max_in_flight_per_trace,
                traffic.max_overflow_in_flight,
                traffic.initial_account_concurrency,
                traffic.max_account_concurrency,
                traffic.initial_rpm_per_account,
                traffic.max_rpm_per_account,
            ),
        );
    }
    // Retained generic profile/account-count advisory hook. Current
    // interactive and gateway profiles publish no consumer-specific warning.
    let claude_accounts = config
        .accounts
        .iter()
        .filter(|a| {
            matches!(
                a.provider,
                crate::provider::Provider::Anthropic | crate::provider::Provider::AnthropicApi
            )
        })
        .count();
    let codex_accounts = config
        .accounts
        .iter()
        .filter(|a| {
            matches!(
                a.provider,
                crate::provider::Provider::OpenAI | crate::provider::Provider::OpenAIApi
            )
        })
        .count();
    for (pool, traffic, accounts) in [
        (
            "claude",
            &config.pools.claude.traffic_control,
            claude_accounts,
        ),
        ("codex", &config.pools.codex.traffic_control, codex_accounts),
    ] {
        if let Some(advisory) = traffic.profile.account_count_advisory(pool, accounts) {
            check(&format!("{pool}-traffic-profile"), true, advisory);
        }
    }
    let classifier_model = config.classifier.model.as_deref().unwrap_or("");
    let classifier_account = config
        .server
        .classifier_account
        .as_deref()
        .and_then(|name| config.accounts.iter().find(|account| account.name == name));
    let classifier_account_ready = classifier_account.is_some_and(|account| {
        account.provider == crate::provider::Provider::AnthropicApi && account.credential.is_some()
    });
    let classifier_safe = config.classifier.timeout_ms <= 3_000
        && config.classifier.daily_budget_usd <= 100.0
        && config.classifier.max_concurrency <= 2
        && config.classifier.max_rpm <= 30
        && config.classifier.max_payload_bytes <= 8 * 1024
        && classifier_model.contains("sonnet-5")
        && classifier_account_ready;
    check(
        "classifier-isolation",
        !config.classifier.enabled || classifier_safe,
        format!(
            "model={} account={} account_ready={} timeout={}ms budget=${:.2} concurrency={} rpm={} payload={}B mode=advisory-only",
            classifier_model,
            config.server.classifier_account.as_deref().unwrap_or("none"),
            classifier_account_ready,
            config.classifier.timeout_ms,
            config.classifier.daily_budget_usd,
            config.classifier.max_concurrency,
            config.classifier.max_rpm,
            config.classifier.max_payload_bytes,
        ),
    );

    // N9/A2: the paid overflow lane must carry an explicit daily budget. Config
    // load already refuses an enabled lane on the silent $500 default; surface the
    // authorization state per pool here so the readiness report is honest.
    for (pool, overflow) in [
        ("claude", &config.pools.claude.overflow),
        ("codex", &config.pools.codex.overflow),
    ] {
        if !overflow.enabled {
            continue;
        }
        let err = crate::config::overflow_budget_authorization_error(pool, overflow);
        check(
            &format!("{pool}-overflow-authorization"),
            err.is_none(),
            err.unwrap_or_else(|| {
                format!(
                    "paid lane authorized: explicit daily_budget_usd = ${:.2}",
                    overflow.daily_budget_usd
                )
            }),
        );
    }

    // N1: a shared (non-loopback) control bind must present a resolvable auth
    // token, else the control plane would accept mutating + PII calls from any
    // LAN peer. Loopback always boots; a shared bind with no remote_key and no
    // managed-local token is refused fail-closed here.
    {
        let host = config.server.host.as_str();
        let has_remote_key = config.server.remote_key.is_some();
        let local_token_ok = crate::config::local_client_token("claude").is_ok();
        let safe = super::super::control_bind_is_safe(host, has_remote_key, local_token_ok);
        check(
            "control-bind-auth",
            safe,
            if safe {
                let source = if super::super::is_loopback_host(host) {
                    "loopback bind (local-only)"
                } else if has_remote_key {
                    "shared bind guarded by remote_key"
                } else {
                    "shared bind guarded by managed-local token"
                };
                format!("host={host}; control plane authenticated: {source}")
            } else {
                format!(
                    "host={host} is a shared bind with no resolvable control token — \
                     set THROTTLE_REMOTE_KEY (or run `throttle share`), or bind host = \"127.0.0.1\""
                )
            },
        );
    }

    tool_gateway_registry
}
