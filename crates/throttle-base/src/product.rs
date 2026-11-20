//! Explicit product identity — the Phase 0.4 contract package.
//!
//! Until Phase 0.4 this tree carried its identity AMBIENTLY: [`APP_NAME`]
//! joined into a path helper here, a `"throttle.pid"` literal there, a
//! `"THROTTLE_"`-prefixed environment name somewhere else, port `8082` in a
//! `default_port()`, and a `comm.contains("throttle")` process matcher. That
//! is fine for exactly one product per host. It stops being fine the moment a
//! second one exists.
//!
//! Phase 0.4 reserves that second namespace. The 1.0 release candidate runs
//! as a SIBLING PRODUCT on the operator's own machine, beside the production
//! daemon, for the whole duration of the evolution
//! (`docs/v1/plans/03-release-candidate-slice.md`). Co-tenancy is only safe
//! if every identity-bearing value is *disjoint by construction* rather than
//! disjoint by everyone remembering — which is what this module makes true.
//!
//! # What is here
//!
//! [`ProductIdentity`] is the complete list of things that must differ
//! between two products sharing a host. Two are declared:
//! [`PRODUCTION_IDENTITY`] (the deployed fleet) and [`RC_IDENTITY`] (the
//! reserved candidate namespace). [`RuntimePaths`] derives every on-disk path
//! from one of them.
//!
//! # The compatibility contract
//!
//! Production bytes MUST NOT MOVE. Every historic no-arg helper in
//! `throttle_base` (`config_path()`, `pid_path()`, `local_client_token()`, …)
//! survives unchanged as a one-line [`PRODUCTION_IDENTITY`] wrapper, so no
//! call site had to change and no deployed install re-derives a different
//! path or a different token. `tests/product_identity_isolation.rs` pins that
//! with golden literals — including the token digests, because moving those
//! would invalidate every managed client credential on every host.
//!
//! # The environment-prefix hazard
//!
//! `"THROTTLE_"` is a proper PREFIX of `"THROTTLE_RC_"`. A scan over the
//! environment for names beginning `"THROTTLE"` therefore CANNOT separate the
//! two products — it sees the RC variables as production ones. No such scan
//! exists in this tree, [`ProductIdentity::env_var`] is the only supported
//! lookup, and `scripts/rc-product-isolation.sh` refuses to let one appear.
//!
//! # Where the RC values come from
//!
//! Every RC constant below is fixed by the commission and quoted, not chosen
//! here: `docs/v1/plans/03-release-candidate-slice.md` §0.4 (names, ports,
//! database, npm package) and `docs/v1/design/runtime-and-cli.md` §1/§1.1/§7
//! (port tuple including Kimi, install sidecar). Phase 0.5 and Phase 0.6
//! generate against them, so an edit here is a cross-phase interface change.

use std::path::{Path, PathBuf};

/// The default listening ports a product claims when configuration supplies
/// none. Production's values are the deployed defaults; the RC tuple is
/// reserved disjoint from every compiled production default and pinned with a
/// negative arm in `tests/rc_namespace_reservation.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultPorts {
    /// Claude-shape data listener.
    pub claude: u16,
    /// Codex-shape data listener.
    pub codex: u16,
    /// Kimi-shape data listener.
    pub kimi: u16,
    /// DeepSeek-shape data listener (OpenAI-compat chat-completions).
    ///
    /// Production 8090 is the port the provider matrix row
    /// (`src/provider/data.rs`) already claimed for DeepSeek; the RC
    /// counterpart 10090 is reserved disjoint from every compiled production
    /// default (plan `docs/plans/deepseek-integration.md` D4).
    pub deepseek: u16,
    /// Muse Code data listener (Anthropic Messages wire).
    ///
    /// Production 8097 equals the provider matrix row for `muse-code`; the RC
    /// counterpart 10097 is reserved disjoint from every compiled production
    /// default (8096/10096 stay reserved for a separately reviewed provider).
    pub muse_code: u16,
    /// Z.ai data listener (Anthropic Messages wire). Production 8098 equals the
    /// provider matrix row for `zai`; the RC counterpart is 10098.
    pub zai: u16,
    /// Control/admin listener.
    pub control: u16,
    /// Managed MCP tool-gateway loopback listener.
    ///
    /// Production `18083` is not a new number: it is the port
    /// `throttle::tool_gateway::registry::DEFAULT_LISTEN` has always
    /// interpolated into the `[gateway]` block that `throttle tools init`
    /// generates, pinned equal to it by
    /// `tests/product_identity_isolation.rs::default_ports_tool_gateway_matches_registry_default_listen`.
    /// The RC counterpart `28083` is reserved disjoint from every compiled
    /// production default (per-user-integrations W2).
    pub tool_gateway: u16,
}

impl DefaultPorts {
    /// All eight, for disjointness checks and preflight guards.
    ///
    /// The Shannon gateway port (`18082`) is deliberately NOT here: it is a
    /// configuration default for an optional container gateway, not part of
    /// the product's identity, and no RC counterpart was commissioned.
    /// Recording that as a decision rather than inventing a constant.
    ///
    /// [`DefaultPorts::tool_gateway`] IS here, and the difference is exactly
    /// the missing half above: W2 COMMISSIONED the RC counterpart (`28083`),
    /// because `throttle-rc tools init` needs an identity-derived listen
    /// default to generate — reusing the production writer would put an RC
    /// registry on `18083` — and `apps/throttle-rc/src/agent.rs::resolve`
    /// needs the production value in the collision set it refuses against.
    /// A port with a commissioned counterpart on both sides is product
    /// identity; one without is configuration.
    #[must_use]
    pub const fn all(&self) -> [u16; 8] {
        [
            self.claude,
            self.codex,
            self.kimi,
            self.deepseek,
            self.muse_code,
            self.zai,
            self.control,
            self.tool_gateway,
        ]
    }
}

/// Everything that must differ between two products sharing one host.
///
/// Values are `'static` and the type is `Copy`-free but cheap to reference;
/// call sites pass `&'static ProductIdentity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProductIdentity {
    /// On-disk directory segment under the platform config and data roots,
    /// and the Cargo/binary name. Production `"throttle"`, RC `"throttle-rc"`.
    pub app_name: &'static str,
    /// The public command that connects or reauthorizes a provider account.
    pub account_connect_command: &'static str,
    /// The EXACT process basename discovery may admit. Matching is exact by
    /// design — see [`ProductIdentity::process_comm_matches`].
    pub process_name: &'static str,
    /// Environment-variable prefix, trailing underscore included, so
    /// [`ProductIdentity::env_var`] is a plain concatenation.
    pub env_prefix: &'static str,
    /// Pidfile basename inside the product's data directory.
    pub pidfile_name: &'static str,
    /// The npm wrapper's install sidecar, read beside the executable to
    /// recover install provenance (`src/provenance.rs`).
    pub install_sidecar_name: &'static str,
    /// Published npm package name.
    pub npm_package: &'static str,
    /// Domain string hashed into managed local client tokens. This — not the
    /// visible token prefix — is what makes tokens non-transferable between
    /// products; see [`ProductIdentity::client_token_input`].
    pub client_token_domain: &'static str,
    /// PostgreSQL database name, when the product has one. Production is
    /// local-first and has none; the RC candidate carries `"throttle_rc"`
    /// for the Phase 0.6 platform substrate.
    pub postgres_database: Option<&'static str>,
    /// Default listener ports.
    pub default_ports: DefaultPorts,
}

impl ProductIdentity {
    /// Fully-qualified environment-variable name for a suffix.
    ///
    /// `PRODUCTION_IDENTITY.env_var("WEBSITE_URL") == "THROTTLE_WEBSITE_URL"`.
    /// This is the ONLY supported way to reach a product's environment: a
    /// prefix scan cannot work here, because the production prefix is a
    /// proper prefix of the RC one (module docs).
    #[must_use]
    pub fn env_var(&self, suffix: &str) -> String {
        format!("{}{}", self.env_prefix, suffix)
    }

    /// Does this `ps -o comm=` reading name THIS product's process?
    ///
    /// EXACT basename match, and exactness is the whole point (DEF-598). The
    /// discarded substring matcher (`comm.contains("throttle")`) admitted
    /// every process whose name merely CONTAINS the product name — most
    /// concretely `throttle-rc` — so production `stop --all`, the explicit
    /// whole-host escape, would have killed the sibling product's daemon.
    ///
    /// `ps` yields a bare basename on Linux and can yield a full executable
    /// path on macOS, so the path's file name is compared rather than the raw
    /// string, and surrounding whitespace from `ps` is trimmed.
    #[must_use]
    pub fn process_comm_matches(&self, comm: &str) -> bool {
        let comm = comm.trim();
        Path::new(comm)
            .file_name()
            .is_some_and(|name| name == self.process_name)
    }

    /// The exact preimage hashed into a managed local client token.
    ///
    /// Exposed because it is a byte-level compatibility contract, not an
    /// implementation detail: `tests/product_identity_isolation.rs` pins both
    /// this string and the resulting digest against golden literals. Two
    /// products deriving from the SAME install id still produce disjoint
    /// tokens, because the domain differs.
    #[must_use]
    pub fn client_token_input(&self, pool: &str, install_id: &str) -> String {
        format!("{}:{}:{}", self.client_token_domain, pool, install_id)
    }

    /// The paths this identity resolves to on this host.
    #[must_use]
    pub fn runtime_paths(&'static self) -> RuntimePaths {
        RuntimePaths::for_identity(self)
    }
}

/// The deployed production product. Every value here is what installs in the
/// field already use; changing one is a migration, not an edit.
pub const PRODUCTION_IDENTITY: ProductIdentity = ProductIdentity {
    app_name: "throttle",
    account_connect_command: "throttle add-account",
    process_name: "throttle",
    env_prefix: "THROTTLE_",
    pidfile_name: "throttle.pid",
    install_sidecar_name: "throttle-install.json",
    npm_package: "@vibelord/throttle",
    client_token_domain: "throttle-client",
    postgres_database: None,
    default_ports: DefaultPorts {
        claude: 8082,
        codex: 8083,
        kimi: 8095,
        deepseek: 8090,
        muse_code: 8097,
        zai: 8098,
        control: 19081,
        tool_gateway: 18083,
    },
};

/// The reserved 1.0 release-candidate namespace.
///
/// No binary is built under this identity until Phase 0.6; Phase 0.4 reserves
/// the namespace and proves production can never reach into it. The constants
/// are the commission's, quoted in the module docs.
pub const RC_IDENTITY: ProductIdentity = ProductIdentity {
    app_name: "throttle-rc",
    account_connect_command: "throttle add-account",
    process_name: "throttle-rc",
    env_prefix: "THROTTLE_RC_",
    pidfile_name: "throttle-rc.pid",
    install_sidecar_name: "throttle-rc-install.json",
    npm_package: "@vibelord/throttle-rc",
    client_token_domain: "throttle-rc-client",
    postgres_database: Some("throttle_rc"),
    default_ports: DefaultPorts {
        claude: 10082,
        codex: 10083,
        kimi: 10095,
        deepseek: 10090,
        muse_code: 10097,
        zai: 10098,
        control: 39081,
        tool_gateway: 28083,
    },
};

/// The production product's runtime paths.
///
/// The default for every composition that has not been handed an explicit
/// identity. Phase 0.5's boot seam threads a real identity through instead;
/// until then this is the single spelling for "the deployed product's
/// directories", replacing dozens of open-coded
/// `dirs::data_local_dir().join(APP_NAME)` derivations.
#[must_use]
pub fn production_paths() -> RuntimePaths {
    RuntimePaths::for_identity(&PRODUCTION_IDENTITY)
}

/// Every on-disk path a product owns, derived from one identity and one pair
/// of platform roots.
///
/// Splitting the roots out of the derivation is deliberate: `for_identity`
/// reads `dirs::config_dir()`/`dirs::data_local_dir()`, which vary by platform
/// and environment, while [`RuntimePaths::from_roots`] is a pure function the
/// tests can pin to golden literals without touching process environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimePaths {
    identity: &'static ProductIdentity,
    config_root: PathBuf,
    data_root: PathBuf,
}

impl RuntimePaths {
    /// Resolve against this host's platform directories.
    ///
    /// The `unwrap_or_else(|| ".".into())` fallbacks reproduce the historic
    /// behaviour of the individual path helpers exactly — a host with no
    /// resolvable home directory keeps degrading to relative paths rather
    /// than panicking.
    #[must_use]
    pub fn for_identity(identity: &'static ProductIdentity) -> Self {
        Self::from_roots(
            identity,
            dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")),
            dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(".")),
        )
    }

    /// Pure derivation from explicit roots.
    #[must_use]
    pub fn from_roots(
        identity: &'static ProductIdentity,
        config_root: PathBuf,
        data_root: PathBuf,
    ) -> Self {
        Self {
            identity,
            config_root,
            data_root,
        }
    }

    /// The identity these paths belong to.
    #[must_use]
    pub fn identity(&self) -> &'static ProductIdentity {
        self.identity
    }

    /// `<config root>/<app name>` — the product's configuration directory.
    #[must_use]
    pub fn config_dir(&self) -> PathBuf {
        self.config_root.join(self.identity.app_name)
    }

    /// `<data root>/<app name>` — the product's state directory. This is the
    /// directory the DEF-560 scoped stop resolves per daemon.
    #[must_use]
    pub fn data_dir(&self) -> PathBuf {
        self.data_root.join(self.identity.app_name)
    }

    /// The main configuration file.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir().join("config.toml")
    }

    /// Generic upstream credential custody.
    #[must_use]
    pub fn credentials_file(&self) -> PathBuf {
        self.config_dir().join("credentials.json")
    }

    /// Schema-pinned reserved upstream credential custody — deliberately a
    /// separate file from [`RuntimePaths::credentials_file`].
    #[must_use]
    pub fn reserved_credentials_file(&self) -> PathBuf {
        self.config_dir().join("reserved-credentials.json")
    }

    /// Durable actuator state.
    #[must_use]
    pub fn state_file(&self) -> PathBuf {
        self.data_dir().join("state.json")
    }

    /// Daemon log.
    #[must_use]
    pub fn log_file(&self) -> PathBuf {
        self.data_dir().join("proxy.log")
    }

    /// Notification log.
    #[must_use]
    pub fn notify_log_file(&self) -> PathBuf {
        self.data_dir().join("notify.log")
    }

    /// Per-install identity file.
    #[must_use]
    pub fn install_id_file(&self) -> PathBuf {
        self.data_dir().join("install_id")
    }

    /// Pidfile — the name is identity-bearing, so two products' pidfiles
    /// differ even if a misconfiguration ever pointed them at one directory.
    #[must_use]
    pub fn pid_file(&self) -> PathBuf {
        self.data_dir().join(self.identity.pidfile_name)
    }

    /// The invoking user's home directory, for expanding a leading `~` in
    /// OPERATOR-authored configuration (a `studio-host.toml` root, a
    /// `coder_launch_dir`). It is the one platform directory that is not a
    /// product root, so it lives here beside the roots rather than as an
    /// open-coded `dirs::home_dir()` in an attachment (the
    /// `rc-attachment-purity` gate confines every path an attachment
    /// resolves to this type). Nothing of the product's own is ever written
    /// under it directly — the product's files stay under
    /// [`RuntimePaths::config_dir`] and [`RuntimePaths::data_dir`].
    #[must_use]
    pub fn user_home() -> Option<PathBuf> {
        dirs::home_dir()
    }
}
