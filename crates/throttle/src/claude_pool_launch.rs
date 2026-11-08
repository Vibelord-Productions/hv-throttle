//! Claude Code launch attachment for the native Anthropic-wire subscription
//! pools: `throttle sessions start --claude --pool muse-code|zai` and
//! `throttle resume --claude --pool …` (plan D13, amendment I3).
//!
//! Claude Code applies the `env` block of `~/.claude/settings.json` OVER the
//! process environment, and Throttle's own setup writes
//! `ANTHROPIC_BASE_URL`/`ANTHROPIC_API_KEY` for the Claude pool there. A
//! launch-scoped process environment alone therefore reaches the Claude pool,
//! not the selected one. Claude Code's `--settings <file>` layer outranks the
//! user layer, so the launcher writes the same variables into a private
//! per-pool settings file and passes its path. The token never appears in
//! argv.
//!
//! MEASURED against Claude Code 2.1.301 in an isolated HOME (stub listeners on
//! two ports; recorded in the T3 hand-off):
//!
//! - user `settings.json` env at port A, process env at port B, no
//!   `--settings`: the request reached A (the user layer wins over the
//!   process env);
//! - the same plus `--settings <file>` at port B: the request reached B;
//! - `~/.config/claude/managed_settings.json` at port A is not read by
//!   Claude Code 2.1.301 on Linux (the request followed the process env);
//! - user `settings.json` carrying `ANTHROPIC_AUTH_TOKEN` and
//!   `CLAUDE_CODE_USE_VERTEX=1`: without blanking, no request reached any
//!   listener (Vertex route); with the [`LAUNCH_ENV_REMOVED`] names set to
//!   `""` in the `--settings` layer, the request reached B with `x-api-key`
//!   and no bearer.
//!
//! So the settings layer carries the attachment pair, the model variables,
//! AND an empty value for every removed vendor auth/route switch, and the
//! process environment additionally has those switches removed.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};

use crate::provider::Provider;

/// The vendor auth and route switches a pool launch takes off the child's
/// environment (and blanks in the settings layer). Mirrors
/// `throttle_rc::attach::claude::LAUNCH_ENV_REMOVED` (the RC app is a
/// separate crate that this one cannot import): an operator shell's
/// `CLAUDE_CODE_OAUTH_TOKEN` or `ANTHROPIC_AUTH_TOKEN` would otherwise present
/// a real vendor credential to the pool listener, and the Bedrock/Vertex
/// switches route the client around `ANTHROPIC_BASE_URL` entirely.
pub const LAUNCH_ENV_REMOVED: [&str; 6] = [
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK",
    "AWS_BEARER_TOKEN_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "GOOGLE_APPLICATION_CREDENTIALS",
];

/// The Claude Code gateway-mode switches (WP-2 step 0, BEY-7180) a pool
/// launch also takes off the child's environment and blanks in its settings
/// layer. The opt-in Claude-pool gateway attachment writes them into the user
/// layer, which Claude Code applies over the process environment; a Muse Code
/// or Z.ai launch must stay in API-key mode against its own listener (its
/// `--settings` layer also blanks `ANTHROPIC_AUTH_TOKEN`, so a gateway switch
/// carried over from the user layer would leave the client with no bearer).
/// Kept separate from [`LAUNCH_ENV_REMOVED`], which mirrors the RC crate.
pub const GATEWAY_ENV_REMOVED: [&str; 2] = [
    "CLAUDE_CODE_USE_GATEWAY",
    "CLAUDE_CODE_GATEWAY_HINT_HEADERS",
];

/// Every name a pool launch removes from the child's process environment and
/// blanks in its settings layer.
pub fn launch_env_neutralized() -> impl Iterator<Item = &'static str> {
    LAUNCH_ENV_REMOVED.into_iter().chain(GATEWAY_ENV_REMOVED)
}

/// The pools a Claude Code launch may select, in CLI value-parser order.
pub const CLAUDE_LAUNCH_POOLS: [&str; 2] = ["muse-code", "zai"];

/// The provider a launch pool name selects (`None` for every other name).
pub fn pool_provider(pool: &str) -> Option<Provider> {
    match pool {
        "muse-code" => Some(Provider::MuseCode),
        "zai" => Some(Provider::Zai),
        _ => None,
    }
}

/// One resolved pool attachment for a Claude Code launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaudePoolAttachment {
    /// Canonical pool name (`muse-code` or `zai`).
    pub pool: &'static str,
    pub provider: Provider,
    /// The configured listener port of that pool.
    pub port: u16,
    /// The managed local client token the pool listener validates.
    pub token: String,
}

impl ClaudePoolAttachment {
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// The model variables from the proxy's own tier map (plan D7), so the
    /// names Claude Code sends are the names the listener keeps: the default
    /// model and the sonnet tier are the provider default, opus and haiku
    /// take their tiers, and the small/fast model is the haiku tier.
    pub fn model_env(&self) -> [(&'static str, &'static str); 5] {
        let tier = |family: &str| crate::proxy::provider_tier_model(&self.provider, family);
        [
            ("ANTHROPIC_MODEL", tier("claude-sonnet")),
            ("ANTHROPIC_DEFAULT_OPUS_MODEL", tier("claude-opus")),
            ("ANTHROPIC_DEFAULT_SONNET_MODEL", tier("claude-sonnet")),
            ("ANTHROPIC_DEFAULT_HAIKU_MODEL", tier("claude-haiku")),
            ("ANTHROPIC_SMALL_FAST_MODEL", tier("claude-haiku")),
        ]
    }

    /// The variables the launcher sets on the child's process environment.
    pub fn process_env(&self) -> Vec<(String, String)> {
        let mut env = vec![
            ("ANTHROPIC_BASE_URL".to_owned(), self.base_url()),
            ("ANTHROPIC_API_KEY".to_owned(), self.token.clone()),
        ];
        env.extend(
            self.model_env()
                .into_iter()
                .map(|(name, model)| (name.to_owned(), model.to_owned())),
        );
        env
    }

    /// The `env` block of the `--settings` layer: [`Self::process_env`] plus
    /// an empty value for every [`launch_env_neutralized`] name, which
    /// overrides the same names in the user and project layers.
    pub fn settings_env(&self) -> Vec<(String, String)> {
        let mut env = self.process_env();
        env.extend(launch_env_neutralized().map(|name| (name.to_owned(), String::new())));
        env
    }

    /// The settings file payload (`{"env": {...}}`, pretty, newline-ended).
    pub fn settings_json(&self) -> Vec<u8> {
        let env: serde_json::Map<String, serde_json::Value> = self
            .settings_env()
            .into_iter()
            .map(|(name, value)| (name, serde_json::Value::String(value)))
            .collect();
        let mut bytes = serde_json::to_vec_pretty(&serde_json::json!({ "env": env }))
            .expect("a string map always serializes");
        bytes.push(b'\n');
        bytes
    }
}

/// `<data dir>/clients/claude-<pool>.settings.json`.
pub fn settings_path(data_dir: &Path, pool: &str) -> PathBuf {
    data_dir
        .join("clients")
        .join(format!("claude-{pool}.settings.json"))
}

/// Write the settings file atomically at 0600 inside a 0700 directory: a
/// create-new temp file in the same directory, fsync, rename, parent fsync.
/// An existing file is replaced; the bearer is never exposed under the
/// process umask.
pub fn write_settings_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;

    let parent = path
        .parent()
        .context("Claude pool settings path has no parent directory")?;
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restrict {}", parent.display()))?;
    }
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("claude-pool.settings.json");
    let temp = parent.join(format!(".{name}.{}.pending", uuid::Uuid::new_v4()));
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.with_context(|| format!("write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attachment(pool: &'static str, port: u16) -> ClaudePoolAttachment {
        ClaudePoolAttachment {
            pool,
            provider: pool_provider(pool).unwrap(),
            port,
            token: "throttle_test".to_owned(),
        }
    }

    #[test]
    fn launch_pools_map_to_their_providers_only() {
        assert_eq!(pool_provider("muse-code"), Some(Provider::MuseCode));
        assert_eq!(pool_provider("zai"), Some(Provider::Zai));
        for other in ["claude", "kimi", "codex", "deepseek", "muse", "z.ai", ""] {
            assert_eq!(pool_provider(other), None, "{other}");
        }
        for pool in CLAUDE_LAUNCH_POOLS {
            assert!(pool_provider(pool).is_some(), "{pool}");
        }
    }

    #[test]
    fn model_env_follows_the_proxy_tier_map() {
        let zai = attachment("zai", 8098);
        assert_eq!(
            zai.model_env(),
            [
                ("ANTHROPIC_MODEL", "glm-5.3"),
                ("ANTHROPIC_DEFAULT_OPUS_MODEL", "glm-5.3"),
                ("ANTHROPIC_DEFAULT_SONNET_MODEL", "glm-5.3"),
                ("ANTHROPIC_DEFAULT_HAIKU_MODEL", "glm-5.3-flash"),
                ("ANTHROPIC_SMALL_FAST_MODEL", "glm-5.3-flash"),
            ]
        );
        let muse = attachment("muse-code", 8097);
        assert_eq!(
            muse.model_env(),
            [
                ("ANTHROPIC_MODEL", "muse-spark-1.3"),
                ("ANTHROPIC_DEFAULT_OPUS_MODEL", "muse-wonder-1.0"),
                ("ANTHROPIC_DEFAULT_SONNET_MODEL", "muse-spark-1.3"),
                ("ANTHROPIC_DEFAULT_HAIKU_MODEL", "muse-spark-1.3"),
                ("ANTHROPIC_SMALL_FAST_MODEL", "muse-spark-1.3"),
            ]
        );
    }

    #[test]
    fn settings_layer_carries_the_pair_models_and_blanked_switches() {
        let zai = attachment("zai", 18098);
        let value: serde_json::Value = serde_json::from_slice(&zai.settings_json()).unwrap();
        let env = value["env"].as_object().unwrap();
        assert_eq!(value.as_object().unwrap().len(), 1, "env only");
        assert_eq!(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:18098");
        assert_eq!(env["ANTHROPIC_API_KEY"], "throttle_test");
        assert_eq!(env["ANTHROPIC_MODEL"], "glm-5.3");
        for name in LAUNCH_ENV_REMOVED {
            assert_eq!(
                env[name], "",
                "{name} must be blanked in the settings layer"
            );
        }
        // WP-2 step 0: a Claude-pool gateway attachment in the user layer
        // must not carry into a native-pool launch.
        for name in GATEWAY_ENV_REMOVED {
            assert_eq!(
                env[name], "",
                "{name} must be blanked in the settings layer"
            );
        }
        assert_eq!(
            env.len(),
            2 + 5 + LAUNCH_ENV_REMOVED.len() + GATEWAY_ENV_REMOVED.len()
        );
        let process: Vec<String> = zai.process_env().into_iter().map(|(k, _)| k).collect();
        for name in launch_env_neutralized() {
            assert!(
                !process.contains(&name.to_owned()),
                "{name} is removed, not set"
            );
        }
    }

    #[test]
    fn settings_file_is_private_and_atomically_replaced() {
        let root = std::env::temp_dir().join(format!(
            "throttle-claude-pool-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let path = settings_path(&root, "zai");
        assert_eq!(path, root.join("clients/claude-zai.settings.json"));
        write_settings_file(&path, b"{\"env\":{}}\n").unwrap();
        write_settings_file(&path, b"{\"env\":{\"A\":\"1\"}}\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"env\":{\"A\":\"1\"}}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }
        let leftovers = std::fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(leftovers, 1, "no temp file survives a successful write");
        std::fs::remove_dir_all(&root).unwrap();
    }
}
