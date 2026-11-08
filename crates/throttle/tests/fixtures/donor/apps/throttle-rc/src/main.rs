#![cfg_attr(not(test), deny(clippy::disallowed_methods))]
//! The `throttle-rc` binary.
//!
//! One subcommand per verb, one JSON document per non-streaming `--json`, and a
//! typed exit code for every refusal. The command bodies live in
//! [`throttle_rc`]; this file is dispatch and rendering only, so nothing that
//! decides anything is hidden behind `main`.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use throttle_rc::{
    account, agent, analytics, calibration, client_token, codex, custody_ops, deepseek, doctor,
    execution_authority, exit, init, install, invite, lanes_host, login, machine_key, machine_team,
    server, session, standing, status, studio_host, sync, team, worker, world, worlds,
};

/// The `claude` harness vertical (per-user integrations W2). A BINARY module:
/// like `tools` below it is dispatch-side only — nothing in the library calls
/// it, and `cargo test --workspace --features sqlite --lib --bins` runs its
/// unit tests.
mod claude;
/// This product's own governed tool registry (per-user integrations W2).
mod tools;

#[derive(Parser)]
#[command(
    name = "throttle-rc",
    about = "Throttle 1.0 release candidate — platform server and hardened actuator agent",
    long_about = None,
    disable_version_flag = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
// clap's derive builds each subcommand's args as inline enum fields; the
// arg-rich Install variant is far larger than Server/etc., which is inherent
// to the derive (boxing a derive(Subcommand) variant is not supported).
#[allow(clippy::large_enum_variant)]
enum Command {
    /// One-time platform bring-up: generate `server.toml` (login-domain gate
    /// CLOSED, `migrate = "refuse"`), bring the database schema current (or
    /// refuse), and custody the snapshot signing seed. Idempotent — a re-run
    /// with the same inputs is a no-op; it never admits an owner and never
    /// seeds any budget. Every input also reads from the `THROTTLE_RC_*`
    /// environment (e.g. `THROTTLE_RC_DATABASE_URL`), so a credential need
    /// never reach the process argument list; a flag overrides its env value.
    Install {
        /// Explicit deployment id. Omitted: reuse an existing config's, else
        /// mint one. Env: `THROTTLE_RC_DEPLOYMENT_ID`.
        #[arg(long)]
        deployment_id: Option<String>,
        /// The deployment's public base URL. Required (flag or env).
        #[arg(long)]
        public_base_url: Option<String>,
        /// A hostname throttle must refuse to serve its public URL from — a
        /// reverse-proxy neighbour (e.g. the Coder access URL) that would
        /// otherwise swallow its traffic. Repeatable. Env:
        /// `THROTTLE_RC_RESERVED_HOSTS` (comma-separated).
        #[arg(long = "reserved-host")]
        reserved_hosts: Vec<String>,
        /// PostgreSQL connection string. Required (flag or env). Prefer the env
        /// form to keep the credential out of shell history and `ps`.
        #[arg(long)]
        database_url: Option<String>,
        /// Optional human label recorded at first bootstrap.
        #[arg(long)]
        display_name: Option<String>,
        /// OIDC issuer URL. Defaults to Google.
        #[arg(long)]
        oidc_issuer_url: Option<String>,
        /// This deployment's registered OIDC client id. Required (flag or env).
        #[arg(long)]
        oidc_client_id: Option<String>,
        /// The WEB-type OAuth client's secret (flag or env). Optional: present,
        /// it arms the browser sign-in loop at `/login/web`; absent, that loop
        /// refuses with a configuration page. Credential material.
        #[arg(long)]
        oidc_client_secret: Option<String>,
        /// The DESKTOP OAuth client id the CLI login advertises (flag or
        /// env). Optional; absent, the one configured client serves both
        /// surfaces as its type permits.
        #[arg(long)]
        oidc_desktop_client_id: Option<String>,
        /// The Resend API key that arms invitation-email delivery (flag or
        /// env). Optional: present, invitation emails are sent; absent,
        /// invitations still mint their copyable magic link but no email is
        /// dispatched. Credential material — prefer the env form.
        #[arg(long)]
        resend_api_key: Option<String>,
        /// The from-address invitation emails are sent as (flag or env).
        /// Defaults to `noreply@beyondwork.ai`.
        #[arg(long)]
        resend_from: Option<String>,
        /// Comma-separated login-domain gate. Defaults to `beyondwork.ai`. An
        /// empty resolved gate is refused (it would admit every identity).
        #[arg(long)]
        allowed_login_domains: Option<String>,
        /// Permit a plaintext loopback issuer (a labeled test-only affordance).
        #[arg(long)]
        allow_insecure_loopback_issuer: bool,
        /// Backup evidence for a data-bearing upgrade: `verified:<marker>`. A
        /// fresh database needs none; a behind-and-populated one refuses
        /// without it.
        #[arg(long)]
        backup_evidence: Option<String>,
        /// Override the signing-seed file location.
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Override the Reality Refinery execution signing-seed file location
        /// (`[platform.execution] signing_key_path`).
        #[arg(long)]
        execution_seed_file: Option<PathBuf>,
        /// Overwrite an existing `server.toml` that differs from the generated
        /// one. Without it, a differing file is a typed refusal.
        #[arg(long)]
        force: bool,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Serve the platform (deployment-chosen listen address).
    Server {
        /// Address to listen on. The candidate's fixed ports belong to the
        /// AGENT; the platform's address is a deployment choice.
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,
        /// Run a server-side duty instead of serving. Absent, `server`
        /// serves exactly as it always has — the top-level surface is
        /// unchanged (`tests/rc_cli_surface.rs`).
        #[command(subcommand)]
        action: Option<ServerAction>,
    },
    /// Run the hardened actuator under the candidate identity.
    Agent,
    /// Compose the generic worker-pod supervisor for one enrolled host
    /// (card P2.5). `worker run --host <id>` boots (recovery sweep, boundary
    /// probe, readiness document) and then drives spooled attempts through
    /// the supervisor until fenced (`--once`: one pass); `worker shim` is the
    /// in-boundary entry the launch plan invokes; `worker pin` reads a
    /// Codex CLI's pin and `worker qualify` proves it and qualifies a
    /// profile (card P2.6); `worker probe` runs the A16 boundary probes live
    /// on this host and prints the report (card P2.8b).
    #[command(subcommand)]
    Worker(WorkerCommand),
    /// In-boundary A16 probe payload (card P2.8b): the native probe the live
    /// boundary probes launch as the pod payload and as the positive
    /// control, so THIS binary can serve as the live fixture's shim. Prints
    /// one JSON `ProbeResult` line. Not for direct operator use.
    #[command(hide = true)]
    Probe {
        /// Every remaining argument, forwarded verbatim to the probe parser.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Print where this candidate stands.
    Status {
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Check that this candidate can co-exist with the deployed product.
    Doctor {
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
        /// The Studio Host config to check, when this machine was set up
        /// with `studio init --config <path>`; defaults to the path
        /// `studio init` writes.
        #[arg(long, value_name = "PATH")]
        studio_config: Option<PathBuf>,
    },
    /// Start or resume a Codex session through this candidate's edge.
    Codex {
        /// Which capacity authority pays for this session: `personal` or
        /// `team:<id>`. REQUIRED and without a default — a default would be
        /// indistinguishable from a fallback, and capacity is never spent
        /// unasked. Declared optional to clap so the refusal is this
        /// product's typed one with its own exit code, not a usage error.
        #[arg(long)]
        authority: Option<String>,
        /// Resume an exact recorded native session id.
        #[arg(long)]
        resume: Option<String>,
        /// Print the launch plan as one JSON document and do NOT start the
        /// harness. Everything up to and including the durable receipt still
        /// happens, so the printed plan describes what really landed.
        #[arg(long)]
        print_plan: bool,
        /// Run an unattended task under native-session supervision.
        #[arg(long, conflicts_with = "print_plan")]
        task: Option<String>,
    },
    /// Start or resume a Claude Code session through this candidate's edge,
    /// with this product's own tool gateway attached. The child runs under an
    /// RC-PRIVATE `CLAUDE_CONFIG_DIR`, so the operator's `~/.claude` is never
    /// read or written, and an `--mcp-config` names this binary's `tools
    /// shim` — the wire the per-user integration tools arrive over.
    Claude {
        /// Which capacity authority pays for this session: `personal` or
        /// `team:<id>`. REQUIRED and without a default — a default would be
        /// indistinguishable from a fallback, and capacity is never spent
        /// unasked. Declared optional to clap so the refusal is this
        /// product's typed one with its own exit code, not a usage error.
        #[arg(long)]
        authority: Option<String>,
        /// Resume an exact recorded native session id. A value that is not a
        /// native Claude session id is a typed refusal, never a fabricated
        /// argv that would silently start a FRESH session.
        #[arg(long)]
        resume: Option<String>,
        /// Print the launch plan as one JSON document and do NOT start the
        /// harness. Everything up to and including the durable receipt still
        /// happens, so the printed plan describes what really landed.
        #[arg(long)]
        print_plan: bool,
    },
    /// Start a DeepSeek (dsh) session through this candidate's edge.
    Deepseek {
        /// Which capacity authority pays for this session: `personal` or
        /// `team:<id>`. REQUIRED and without a default — a default would be
        /// indistinguishable from a fallback, and capacity is never spent
        /// unasked. Declared optional to clap so the refusal is this
        /// product's typed one with its own exit code, not a usage error.
        #[arg(long)]
        authority: Option<String>,
        /// Resume an exact recorded native session id. A typed refusal at
        /// the pinned dsh generation: it parses no CLI resume flag
        /// (measured), and a fabricated argv would silently start a fresh
        /// session instead.
        #[arg(long)]
        resume: Option<String>,
        /// Print the launch plan as one JSON document and do NOT start the
        /// harness. Everything up to and including the durable receipt still
        /// happens, so the printed plan describes what really landed.
        #[arg(long)]
        print_plan: bool,
    },
    /// Initialize this repository checkout: create or link its workspace on
    /// the platform, write the committed .throttle/ files, enroll this
    /// machine's binding, and run the first sync. Idempotent — a re-run
    /// verifies and repairs, and never re-mints identity.
    Init {
        /// The deployment URL. Optional when a committed manifest or exactly
        /// one stored session already names it; a conflict refuses.
        #[arg(long)]
        server: Option<String>,
        /// Link exactly this workspace (ULID or UUID) instead of resolving
        /// by repository identity.
        #[arg(long)]
        workspace: Option<String>,
        /// The requested capacity authority written into selection.toml on
        /// FIRST initialization: `personal` or `team:<word>`. Required then
        /// — there is deliberately no default — and ignored-if-identical on
        /// re-runs, which preserve the committed selection.
        #[arg(long)]
        capacity: Option<String>,
        /// Optional human label for a created workspace.
        #[arg(long)]
        display_name: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Pull this workspace's signed projections and lease into the edge
    /// cache. Pull-and-verify only: sync never pushes local mutations, and
    /// offline it fails closed with a typed refusal.
    Sync {
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Print the managed local bearer for a pool. Invoked by generated client
    /// configuration; not an Anthropic or OpenAI credential.
    ClientToken {
        /// Pool name: `claude`, `codex`, `kimi`, or `deepseek`.
        pool: String,
    },
    /// Mint a single-use invitation for a new member to join this org.
    /// Organization management (owner-authenticated).
    #[command(subcommand)]
    Org(OrgCommand),
    /// Team management (create/list/show/rename/archive/members/invitations/
    /// owners). Owner- or admin-authenticated per action; the server decides.
    #[command(subcommand)]
    Team(TeamCommand),
    /// Machine-team management (list/show/create/rename/set-dispatch;
    /// revoke a machine). Managed by the owning human team's admins.
    #[command(subcommand)]
    MachineTeam(MachineTeamCommand),
    /// Enrolled-machine management. `machine standing <grant|list|revoke>`:
    /// the ONE revocable standing an org OWNER records on an enrolled machine
    /// so it can re-mint its own session headlessly (`login --machine`) after
    /// a lapse — scoped, expiring (365 d), revoked here or by machine revoke.
    #[command(subcommand)]
    Machine(MachineCommand),
    /// Capacity subscription-account management (create-authority-for-machine-
    /// team/attach/list/show/disable). A team-kind capacity authority serves a
    /// machine team's isolated set of accounts; managed by that team's admins.
    #[command(subcommand)]
    Account(AccountCommand),
    /// World bindings (show/set/clear a team's default world, and your own).
    /// A selection pin (world_id + release + composition digest), never a
    /// world grant. Team default: the owning team's admins; user default: you.
    #[command(subcommand)]
    World(WorldCommand),
    /// Requires an existing session (an org owner or admin invites; `owner`
    /// itself is not an invitable role — it is minted only by the platform's
    /// own first-user bootstrap).
    Invite {
        /// The role the invitee receives: admin or member (owner is not
        /// invitable).
        #[arg(long)]
        role: String,
        /// Optional advisory email of who the invite is for. Not an
        /// authorization input — anyone holding the raw token can redeem it.
        #[arg(long)]
        email: Option<String>,
        /// Time-to-live in seconds (the server clamps to its own bounds).
        #[arg(long)]
        ttl_seconds: Option<i64>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Sign in to a platform deployment (browser + PKCE; identity-security.md
    /// §2.5). Stores the machine-bound session under the RC data root.
    Login {
        /// The deployment URL, e.g. https://throttle.example.com
        server: String,
        /// Accept an invitation to an existing org on this first login,
        /// instead of bootstrapping a fresh one. Ignored for a returning
        /// user. The raw token from `throttle-rc invite`.
        #[arg(long, conflicts_with = "renew")]
        invite: Option<String>,
        /// Extend the STORED session in place without a browser: a fresh
        /// possession proof under this host's machine key is the check
        /// (`POST /api/v1/auth/sessions/renew`). Rewrites the session and
        /// edge-trust files; refuses (exit 3) when no live session is stored
        /// or the platform will not renew it.
        #[arg(long)]
        renew: bool,
        /// Mint a FRESH session under this machine's standing, with nothing
        /// but the possession proof of its enrolled key (`POST
        /// /api/v1/auth/sessions/machine`): the headless resurrection of a
        /// dead session. The session id changes; the session and edge-trust
        /// files are rewritten. Refuses (exit 3) when no standing admits the
        /// key — an org owner grants one with `machine standing grant`.
        #[arg(long, conflicts_with_all = ["renew", "invite"])]
        machine: bool,
        /// Exchange a one-time unified device connection token read from a
        /// pipe. Stdin must not be a terminal; use this for CI/secret-store
        /// handoff without putting the token in argv or shell history.
        #[arg(
            long = "token-stdin",
            conflicts_with_all = ["renew", "machine", "invite", "token_file", "token"]
        )]
        token_stdin: bool,
        /// Exchange a one-time unified device connection token from a regular
        /// owner-only file (normally mode 0600). The token is never printed.
        #[arg(
            long = "token-file",
            value_name = "PATH",
            conflicts_with_all = ["renew", "machine", "invite", "token_stdin", "token"]
        )]
        token_file: Option<PathBuf>,
        /// Retired unsafe argv form. Hidden so help never advertises it; the
        /// dispatch path returns a generic refusal without echoing its value.
        #[arg(long = "token", hide = true, conflicts_with_all = ["renew", "machine", "invite", "token_stdin", "token_file"])]
        token: Option<String>,
        /// Consume a worker bootstrap token at the proof-bound RC worker
        /// endpoint and store the resulting standing session. Requires
        /// `--token-stdin` or `--token-file`; the token is never accepted in
        /// argv and never printed.
        #[arg(
            long = "worker-bootstrap",
            conflicts_with_all = ["renew", "machine", "invite", "token"]
        )]
        worker_bootstrap: bool,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Revoke and remove the stored session for a deployment.
    Logout {
        /// The deployment URL the session belongs to.
        server: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Throttle Studio: the machine-side lane host (`studio host`).
    #[command(subcommand)]
    Studio(StudioCommand),
    /// Lanes 2.0: the Lanes host (`lanes host`), one process per Lanes state
    /// root, its own unit `lanes-host.service`, no platform enrolment
    /// (final contract decision FC-R1); the owner epochs (`lanes owner`) and
    /// the per-domain cutover fence (`lanes cutover`).
    #[command(subcommand)]
    Lanes(LanesCommand),
    /// The agent attention channel (CAP-172): the hook a Claude lane's
    /// project settings run. Never blocks the agent — exits 0 on every path.
    #[command(subcommand)]
    Attention(AttentionCommand),
    /// The analytics lake (W4): export, fold and verify days of the lake by
    /// hand, or query it with SQL. For a stopped server or a maintenance
    /// window — the serving loop's step 6 is the recurring driver. Every verb
    /// prints exactly one JSON document.
    #[command(subcommand)]
    Analytics(AnalyticsCommand),
    /// The calibration runner (subscription economics E5): build or validate
    /// a pinned experiment plan, run it (refused `live_admission_pending_thr05`
    /// on every host until THR-05 builds live admission), or cancel a
    /// platform experiment. No verb sends a provider request. Every verb
    /// prints exactly one JSON document.
    #[command(subcommand)]
    Calibration(CalibrationCommand),
    /// This product's OWN governed MCP tool registry (init/status/bind/
    /// grant/shim). Every path and port is this candidate's: the registry
    /// lands beside this product's `config.toml`, the state under its data
    /// root, and the gateway on its own port — never the deployed product's.
    Tools {
        #[command(subcommand)]
        action: ToolsAction,
    },
    /// The bundled Google skills this product projects on launch
    /// (check/status), READ-ONLY. There is no `apply`: `throttle-rc codex`
    /// and `throttle-rc claude` are the applier, inside a gateway-bound
    /// workspace with one session.
    Skills {
        #[command(subcommand)]
        action: SkillsAction,
    },
}

/// `throttle-rc attention <action>`.
#[derive(Subcommand, Debug)]
enum AttentionCommand {
    /// Read one hook payload on stdin and spool an attention item or close
    /// under `<spool>/<studio>/<lane>/`. Written into a lane's project
    /// `.claude/settings.local.json` by the Studio Host for studios its
    /// `[attention]` table enables; not for hand use. Exits 0 on every path
    /// and prints nothing on stdout.
    Hook {
        /// `claude` | `codex` | `kimi` | `dsh` (only `claude` is measured;
        /// the others spool nothing).
        #[arg(long)]
        harness: String,
        /// The lane's studio id.
        #[arg(long)]
        studio: String,
        /// The lane id.
        #[arg(long)]
        lane: String,
        /// The spool root (absolute).
        #[arg(long)]
        spool: PathBuf,
    },
}

/// `throttle-rc skills <action>` — two read-only actions.
#[derive(Subcommand, Debug)]
enum SkillsAction {
    /// Compare the projected skill roots against the bundled bytes. One JSON
    /// document; exit 0 in sync, exit 3 on drift or an unmanaged directory.
    Check {
        /// Inspect this registry alias's checkout instead of the cwd's.
        #[arg(long)]
        workspace: Option<String>,
    },
    /// Inventory both skill roots (Codex worktree root, private Claude home)
    /// and the bundled digests. One JSON document; always exit 0 when it
    /// can read.
    Status {
        /// Inspect this registry alias's checkout instead of the cwd's.
        #[arg(long)]
        workspace: Option<String>,
    },
}

/// `throttle-rc calibration <verb>` (subscription economics E5, SEC-04).
#[derive(Subcommand, Debug)]
// The three plan verbs carry the flattened plan flags inline (clap's derive;
// boxing a derive(Subcommand) variant is not supported), far larger than
// `Cancel` — the same reason `Command` allows it.
#[allow(clippy::large_enum_variant)]
enum CalibrationCommand {
    /// Build one pinned experiment plan from flags and print it with its
    /// digest. Local and pure: no file, no socket, no provider.
    Plan {
        #[command(flatten)]
        plan: calibration::PlanInputs,
    },
    /// Validate a plan with the runner's own rules: a paid overflow, a
    /// fallback model or a rotation, an unsupported hard bound, or an
    /// unverifiable served model is refused (exit 3, typed reason).
    Validate {
        #[command(flatten)]
        plan: calibration::PlanInputs,
    },
    /// Start the runner under the real daemon's admission. Refused
    /// `live_admission_pending_thr05` (exit 3) on every host until THR-05
    /// (BEY-5728) builds live admission; nothing is sent.
    Run {
        #[command(flatten)]
        plan: calibration::PlanInputs,
    },
    /// Record a cancel request on a platform experiment through the stored
    /// session (needs `economics.write`).
    Cancel {
        /// The experiment id.
        #[arg(long)]
        experiment: String,
    },
}

/// `throttle-rc analytics <verb>`.
#[derive(Subcommand, Debug)]
enum AnalyticsCommand {
    /// Export one day of `usage.facts` and `usage.fleet_events` to Parquet
    /// parts with receipts (a changed day is re-exported as the next part).
    /// Refuses `standby` while a serving replica's loop holds the maintenance
    /// lock.
    Export {
        /// The UTC day, `YYYY-MM-DD`.
        #[arg(long)]
        date: String,
    },
    /// Fold one exported, verified day into `analytics.*` (one transaction).
    Fold {
        /// The UTC day, `YYYY-MM-DD`.
        #[arg(long)]
        date: String,
    },
    /// Re-hash parts against their receipts: one day, or every receipted day
    /// of a month plus the retire guard's verdict for it.
    Verify {
        /// The UTC day, `YYYY-MM-DD`.
        #[arg(long, conflicts_with = "month", required_unless_present = "month")]
        date: Option<String>,
        /// The UTC month, `YYYY-MM`.
        #[arg(long)]
        month: Option<String>,
    },
    /// Run DuckDB SQL from a file over the lake root. Opens NO database
    /// connection; the operator's evaluation workbench, outside the served
    /// read model.
    Query {
        /// The SQL file.
        #[arg(long)]
        sql: PathBuf,
    },
}

/// `throttle-rc tools <action>` — deliberately five actions, not the deployed
/// product's fifteen. See [`tools`] for why the candidate needs its own verb
/// at all rather than reusing `throttle tools`.
#[derive(Subcommand, Debug)]
enum ToolsAction {
    /// Generate this product's `tool-registry.toml` with the gateway enabled
    /// on ITS OWN port. Refuses to clobber an existing registry unless
    /// `--force` is given (exit 3; nothing is written).
    Init {
        /// Overwrite an existing tool registry instead of refusing.
        #[arg(long)]
        force: bool,
    },
    /// Show gateway configuration, workspace bindings and the effective
    /// registry as ONE JSON document.
    Status {
        #[arg(long)]
        workspace: Option<String>,
    },
    /// Bind a canonical workspace root, minting an alias when omitted.
    Bind {
        root: PathBuf,
        #[arg(long)]
        alias: Option<String>,
    },
    /// Grant or revoke a native mutation family for one bound workspace.
    Grant {
        workspace: String,
        /// The family. `integration:write` is the per-user integrations
        /// write half (W2); the read half needs no grant.
        #[arg(value_parser = tools::GRANTABLE_OPERATIONS)]
        operation: String,
        #[arg(long)]
        revoke: bool,
    },
    /// Run the machine-facing stdio↔loopback frontend a harness home's MCP
    /// entry invokes. Long-running: it serves for the life of the harness.
    Shim {
        /// The disclosure identity the gateway records calls under, e.g.
        /// `claude` or `codex`.
        #[arg(long)]
        attachment: String,
        /// Serve exactly this bound workspace alias instead of detecting one
        /// from the working directory.
        #[arg(long, conflicts_with = "global")]
        workspace: Option<String>,
        /// Serve the global (unbound) surface.
        #[arg(long)]
        global: bool,
    },
}

/// `server maintain --step <name>`: the one step to run once.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum MaintenanceStepArg {
    /// Step 1: month partitions.
    Partitions,
    /// Step 2: the hourly fold.
    FoldHourly,
    /// Step 3: the daily fold.
    FoldDaily,
    /// Step 4: the fleet step.
    FleetFold,
    /// Step 5: the outbox.
    Outbox,
    /// Step 6: one analytics lake unit (skipped without `[platform.analytics]`).
    Analytics,
    /// Step 7: one bounded economics job slice (skipped without `[platform.economics]`).
    Economics,
}

impl MaintenanceStepArg {
    fn step(self) -> throttle_platform::maintenance::MaintenanceStep {
        use throttle_platform::maintenance::MaintenanceStep;
        match self {
            Self::Partitions => MaintenanceStep::Partitions,
            Self::FoldHourly => MaintenanceStep::FoldHourly,
            Self::FoldDaily => MaintenanceStep::FoldDaily,
            Self::FleetFold => MaintenanceStep::FleetFold,
            Self::Outbox => MaintenanceStep::Outbox,
            Self::Analytics => MaintenanceStep::Analytics,
            Self::Economics => MaintenanceStep::Economics,
        }
    }
}

/// `throttle-rc server <action>` — the server-side duties that are NOT
/// serving. A nested subcommand, so the top-level surface is unchanged.
#[derive(Subcommand, Debug)]
enum ServerAction {
    /// Run the maintenance scheduler (analytics design §8): partitions,
    /// folds, the fleet step and the outbox, under `SET LOCAL ROLE
    /// throttle_rc_usage_maint`.
    ///
    /// Without `--once` this runs the loop ALONE — a dedicated maintenance
    /// replica, no listener — and a session-level advisory lock keeps it and
    /// a serving replica's loop from folding at the same time.
    Maintain {
        /// Run exactly one cycle, print its `throttle-rc.maintenance-cycle`
        /// v1 document, and exit. Exactly one JSON document on stdout, on a
        /// refusal as on success.
        #[arg(long)]
        once: bool,
        /// Run exactly ONE named step once (the other six are listed
        /// `skipped`), print its `throttle-rc.maintenance-cycle` v1 document,
        /// and exit with the same typed code as `--once`.
        #[arg(long, value_enum)]
        step: Option<MaintenanceStepArg>,
    },
    /// KEK custody maintenance (per-user integrations W6).
    #[command(subcommand)]
    Custody(CustodyAction),
    /// Per-user integration maintenance (per-user integrations W6).
    #[command(subcommand)]
    Integrations(IntegrationsAction),
    /// Enrol a Studio Host FOR its owner, from the deployment: bind the
    /// PUBLIC key a Host published (`throttle-rc studio publish-key`) to the
    /// named owner, who must hold the active org owner role. Runs against
    /// this server's database; prints the enrollment receipt on stdout for
    /// `throttle-rc studio adopt-receipt`. Idempotent for the same key and
    /// owner. Exit 3 when the owner has not signed in yet (retry on the next
    /// deploy); exit 2 when the key belongs to another owner. No bearer
    /// secret is created.
    StudioAdoptHost {
        /// The owner's sign-in email (`identity.users.email_claim`).
        #[arg(long = "owner-email", value_name = "EMAIL")]
        owner_email: String,
        /// The PUBLIC JWK file the Host wrote with `studio publish-key`.
        #[arg(long = "public-jwk-file", value_name = "PATH")]
        public_jwk_file: PathBuf,
        /// The human label for the machine.
        #[arg(long)]
        label: String,
        /// Refuse unless the key derives this machine id.
        #[arg(long = "machine-id")]
        machine_id: Option<String>,
        /// Print one JSON document.
        #[arg(long)]
        json: bool,
    },
}

/// `throttle-rc server custody <action>`.
#[derive(Subcommand, Debug)]
enum CustodyAction {
    /// Re-wrap every sealed integration secret under another configured KEK,
    /// WITHOUT decrypting one secret: only the DEK layer moves, and the
    /// ciphertext bytes are untouched.
    ///
    /// Runs under `SET LOCAL ROLE throttle_rc_custody_maint` in batches of
    /// 256. Prints `done` only when nothing is left under another key;
    /// otherwise `partial remaining=<n> deferred=<d> faults=<f>` and exit 1.
    /// Without the role grant it refuses `maintenance role unavailable`
    /// (exit 3) having mutated nothing — run
    /// `GRANT throttle_rc_custody_maint TO <rc server login role>` first and
    /// check `throttle-rc doctor`'s `integration-custody-role`.
    RotateKek {
        /// The configured `kek_id` to move every row onto. Must name a key in
        /// `[platform.integrations.custody]`.
        #[arg(long = "to")]
        to: String,
    },
}

/// `throttle-rc server integrations <action>`.
#[derive(Subcommand, Debug)]
enum IntegrationsAction {
    /// Finish the remote revocations this deployment owes — the second legs a
    /// crash, a dropped request or a provider outage left undone.
    ///
    /// Runs under `SET LOCAL ROLE throttle_rc_custody_maint`, 64 rows per
    /// pass, the provider call OUTSIDE any transaction. A row whose remote
    /// leg keeps failing is left alone for 24 hours and then wiped with the
    /// outcome recorded as `gave_up` — never as a revocation nobody
    /// performed.
    RevokeSweep {
        /// KEK-COMPROMISE RESPONSE: first mark EVERY connected account on
        /// this deployment for revocation, then sweep. Every human must
        /// reconnect afterwards. Requires `--yes`.
        #[arg(long)]
        all: bool,
        /// Confirm `--all`.
        #[arg(long)]
        yes: bool,
    },
}

/// `throttle-rc lanes <action>` (FC-R1: `Host`, `Owner` and `Cutover`; no
/// site-serve or conformance subcommand exists, FC-X31).
#[derive(Subcommand, Debug)]
enum LanesCommand {
    /// Run the Lanes host on one state root. Exits 0 after a clean shutdown
    /// (SIGTERM or SIGINT), 1 on an operational failure and 3 on a typed
    /// refusal: host_running, owner_undeclared, aggregator_required,
    /// store_schema_ahead, state_unsafe, machine_id_absent or
    /// i1_workspace_collision. Shadow and owner mode need site.conf
    /// `LANES_HOST_ROLE=owner`, aggregator mode `LANES_HOST_ROLE=aggregator`.
    Host {
        /// shadow (the candidate on `<state>/shadow/host`), owner or
        /// aggregator.
        #[arg(long, value_enum)]
        mode: lanes_host::HostMode,
        /// `$LANES_STATE`.
        #[arg(long)]
        state: PathBuf,
        /// The embedded admission profile.
        #[arg(long, value_enum, default_value = "ordinary")]
        profile: lanes_host::HostProfile,
        /// `lanes-host.toml` (its `[shadow]` table declares the candidate's
        /// test lanes).
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// The workspaces this state root's host owns (`<state>/epochs/owned`).
    #[command(subcommand)]
    Owner(LanesOwnerCommand),
    /// Drive one state domain's cutover fence (the H3 DomainFence) to a
    /// holder. Refused `owner_unbuilt` until owner mode (gate I2) composes the
    /// fence's legacy-owner and staged-store adapters.
    Cutover {
        /// The state domain (`observation`, `attention`, …).
        domain: String,
        /// The holder the domain moves to (`lanes-rs`, or a legacy owner).
        #[arg(long)]
        to: String,
        /// `$LANES_STATE`.
        #[arg(long)]
        state: PathBuf,
    },
}

/// `throttle-rc lanes owner <action>`.
#[derive(Subcommand, Debug)]
enum LanesOwnerCommand {
    /// Write a workspace's first claim (FC-R3's HostEpochFile; `lanes2-i1`
    /// under the shadow root): the one claim a host never writes itself.
    Claim {
        /// The workspace id.
        workspace: String,
        /// `$LANES_STATE`.
        #[arg(long)]
        state: PathBuf,
    },
    /// Print every owned workspace's epoch record as one JSON document.
    Show {
        /// `$LANES_STATE`.
        #[arg(long)]
        state: PathBuf,
    },
}

/// `throttle-rc studio <action>`.
#[derive(Subcommand, Debug)]
enum StudioCommand {
    /// Run the Studio Host: discover this machine's lanes, own their PTYs,
    /// and dial the platform's tunnel as an ENROLLED MACHINE. Long-running;
    /// reconnects with backoff; exits 3 on a typed refusal. Not enrolled ->
    /// run `throttle-rc studio enroll <server>`. REVOKED -> that command is
    /// refused the same way with the same key; the machine needs a NEW key
    /// (see the Rollback section of the studio-host-enrollment runbook).
    Host {
        /// Host configuration file. Default:
        /// `<config>/throttle-rc/studio-host.toml`.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Validate configuration, identity and lane sources, then exit
        /// without dialing.
        #[arg(long)]
        check: bool,
        /// Re-spawn the Host with backoff when it crashes. This is the
        /// supervisor `studio service` installs where there is no
        /// `systemd --user`; it stops on a clean exit and on a typed
        /// refusal (3), which a restart would not fix.
        #[arg(long)]
        supervise: bool,
    },
    /// Set this machine up: detect how its terminals are organised, propose
    /// a `studio-host.toml` that matches it, and end with the same checks
    /// `studio host --check` runs.
    ///
    /// Writes nothing without `--yes` or an interactive confirm, and never
    /// replaces an existing configuration without `--force` (which keeps a
    /// `.bak`).
    Init {
        /// The deployment the Host will dial, as `https://host[:port]` —
        /// scheme, host and optional port, nothing after them (anything else
        /// is refused `server_invalid` before detection runs). Defaults to
        /// the one stored session when this machine has exactly one.
        #[arg(long)]
        server: Option<String>,
        /// Also look for `.vscode/terminals.json` under this directory.
        /// Repeatable. The cwd's git worktrees are always looked at, and so
        /// are the lanes harness's board folders when `~/.lz/registry.json`
        /// names them; there is no home-wide sweep.
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Print the proposal and exit without writing.
        #[arg(long)]
        dry_run: bool,
        /// Write without an interactive confirm.
        #[arg(long)]
        yes: bool,
        /// Replace an existing configuration, keeping a `.bak`.
        #[arg(long)]
        force: bool,
        /// Write somewhere other than the default path.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Use this zellij binary for detection and, later, for views.
        ///
        /// There is no `$PATH` fallback: every zellij fact this build
        /// depends on is a property of the pinned 0.45.1. Without the pin
        /// under `$HOME`, zellij is not consulted at all — and a laptop
        /// whose only terminals are zellij sessions then had no way to
        /// complete the setup, because the one lever (`[zellij] bin`) lives
        /// in a file `init` refuses to write. This flag is that lever: it
        /// lets `init` consult zellij without a pin under `$HOME`. The path
        /// is written into the proposal as `[zellij] bin`.
        #[arg(long = "zellij-bin")]
        zellij_bin: Option<PathBuf>,
        /// Read the owner's REGISTRATION KEY from this file: `init` then
        /// ends by enrolling this machine with it, so a fresh machine is set
        /// up by ONE command. The file must be a regular file only you can
        /// access (chmod 600); a symbolic link or a group/world-accessible
        /// file is refused naming its mode. The key is never accepted as an
        /// argument and never printed. (A CI runner that guarantees its
        /// environment is never persisted may set
        /// THROTTLE_RC_REGISTRATION_KEY instead.)
        #[arg(
            long = "registration-key-file",
            value_name = "PATH",
            conflicts_with = "registration_key_stdin"
        )]
        registration_key_file: Option<PathBuf>,
        /// Read the owner's REGISTRATION KEY as one line PIPED to stdin
        /// (from a secret store). Refused when stdin is a terminal, so a key
        /// is never typed into scrollback.
        #[arg(long = "registration-key-stdin")]
        registration_key_stdin: bool,
    },
    /// Enrol THIS MACHINE as a Studio Host, once. With the owner's
    /// registration key (`--registration-key-file` or
    /// `--registration-key-stdin`) it is ONE request and no human. Without one it prints a
    /// pairing code to type into the console while signed in, then waits
    /// for approval. Either way it stores the enrollment receipt. The
    /// machine needs no browser, no loopback port and no port-forward; its
    /// own key never leaves this machine.
    Enroll {
        /// The deployment URL to enrol at.
        server: String,
        /// A human label for this machine. Default: its hostname.
        #[arg(long)]
        label: Option<String>,
        /// Use the stored SESSION to enrol this caller's own machine
        /// directly, instead of the pairing code. For an operator who is
        /// already logged in on the machine itself.
        #[arg(long)]
        with_session: bool,
        /// Accept that this enrolment enrols a DIFFERENT key from the one
        /// the stored receipt was issued for — because the key is gone (one
        /// is minted) or because the key on disk is another one (it is
        /// enrolled as it stands). Either way it is a NEW MACHINE (new
        /// machine id, new host row, new stored login session), and the old
        /// host row stays enrolled until somebody revokes it. Without this
        /// flag both states are refused rather than silently re-keyed.
        #[arg(long)]
        new_key: bool,
        /// Enrol with the owner's REGISTRATION KEY read from this file: no
        /// pairing code, no human — the machine is enrolled as the key's
        /// owner in this one command. The file must be a regular file only
        /// you can access (chmod 600); a symbolic link or a
        /// group/world-accessible file is refused naming its mode. The key
        /// is never accepted as an argument and never printed, in text or
        /// `--json`. (A CI runner that guarantees its environment is never
        /// persisted may set THROTTLE_RC_REGISTRATION_KEY instead.)
        #[arg(
            long = "registration-key-file",
            value_name = "PATH",
            conflicts_with_all = ["with_session", "registration_key_stdin"]
        )]
        registration_key_file: Option<PathBuf>,
        /// Enrol with the owner's REGISTRATION KEY read as one line PIPED to
        /// stdin (from a secret store). Refused when stdin is a terminal, so
        /// a key is never typed into scrollback.
        #[arg(long = "registration-key-stdin", conflicts_with = "with_session")]
        registration_key_stdin: bool,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Mint, list and revoke the owner's REGISTRATION KEYS — one key enrols
    /// any number of machines as its owner with no pairing code. Needs the
    /// owner's session (`throttle-rc login <server>`).
    #[command(subcommand)]
    Keys(StudioKeysAction),
    /// List the machines enrolled as Studio Hosts for the signed-in owner.
    /// Needs a session (`throttle-rc login <server>`).
    Hosts {
        /// The deployment URL to ask. Default: the enrolled server.
        #[arg(long)]
        server: Option<String>,
        /// Whose machines to list: `self` (the default) or `organization`.
        ///
        /// `organization` lists EVERY machine of the organization with its
        /// owner, and needs `studio.host.revoke` (review round 2). It is
        /// what makes the org-wide kill switch aimable: `revoke` has
        /// admitted an org owner for any host of the organization since
        /// round 1, and until this flag no surface named a colleague's host
        /// id.
        #[arg(long, default_value = "self", value_parser = ["self", "organization"])]
        scope: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Revoke an enrolled Studio Host. Closes its live tunnel within one
    /// ping. Needs the OWNER's session.
    Revoke {
        /// The host to revoke. Default: this machine's own enrollment.
        #[arg(long)]
        id: Option<String>,
        /// The deployment URL to ask. Default: the enrolled server.
        #[arg(long)]
        server: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Install, inspect or remove the supervisor that keeps the Studio Host
    /// running (a `systemd --user` unit, or the tmux-supervised
    /// `studio host --supervise` launcher where there is no user manager).
    ///
    /// Nothing is written, enabled, started or removed without `--yes`.
    #[command(subcommand)]
    Service(StudioServiceAction),
    /// Write THIS MACHINE's PUBLIC key (a JWK, mode 0644) for a deployment
    /// to adopt with `throttle-rc server studio-adopt-host`. Creates the
    /// machine key here if there is none; the private key never leaves
    /// this machine.
    PublishKey {
        /// Where to write the public JWK.
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Install the enrollment receipt `server studio-adopt-host` printed,
    /// after checking it was issued for THIS machine's key. Then `studio
    /// host --check` reports `via deploy`.
    AdoptReceipt {
        /// The receipt file.
        #[arg(long, value_name = "PATH")]
        file: PathBuf,
        /// The Host config whose `server` the receipt must name (default:
        /// the RC config dir's `studio-host.toml`, checked when it exists).
        /// A receipt from another deployment URL is refused
        /// `receipt_server_mismatch` and nothing is installed.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Replace an enrollment receipt issued for ANOTHER machine key
        /// (host co-location review round 6). Without it a receipt that
        /// would overwrite such an enrolment is refused
        /// `receipt_replaces_enrolment`, exactly as `studio enroll` refuses
        /// the same state: the old host row stays enrolled until it is
        /// revoked.
        #[arg(long)]
        new_key: bool,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Run the shared projection adapter (lanes2 E5) against ONE explicitly
    /// selected daemon and write its `throttle.source-projection.v1` file,
    /// the document `throttle-pulse --projection` and `economy_poll`
    /// (`LANES_THROTTLE_PROJECTION`) read instead of the daemon. Run it where
    /// the daemon runs: the control URL is loopback only. `--once` exits 0
    /// when the instance bound and the file was written, 1 when the written
    /// file says why it is not bound (or it could not be written), 2 on a
    /// usage refusal; `--loop` runs until signalled.
    Project {
        /// The daemon's product: `throttle` (classic) or `throttle-rc`.
        #[arg(long, value_name = "PRODUCT")]
        product: String,
        /// The daemon's control origin, `http://<loopback host>:<port>`.
        #[arg(long, value_name = "URL")]
        control: String,
        /// An absolute 0600 bearer file instead of the product's own managed
        /// local token. Another product's managed token is refused, and a
        /// file bearer cannot prove the product, so the projection records
        /// it unverified and binds nothing dependent.
        #[arg(long, value_name = "PATH")]
        token_file: Option<PathBuf>,
        /// The consumers whose routes a cycle reads: `pulse`, `economy`, or
        /// both, comma-separated.
        #[arg(long, value_delimiter = ',', required = true, value_name = "CONSUMERS")]
        scope: Vec<String>,
        /// Where the projection is written (0600, replaced whole).
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// One cycle, then exit.
        #[arg(long, conflicts_with = "run_loop")]
        once: bool,
        /// A cycle every `--interval` seconds until signalled.
        #[arg(long = "loop")]
        run_loop: bool,
        /// Seconds between two `--loop` cycles, 1 to 10.
        #[arg(long, default_value_t = 10, value_name = "SECONDS")]
        interval: u64,
    },
}

/// `throttle-rc studio keys <action>` (§8.7 "Registration keys").
#[derive(Subcommand, Debug)]
enum StudioKeysAction {
    /// Mint a registration key. It is printed ONCE — this is the only time
    /// it is shown; the platform keeps only its hash. It expires in 90 days
    /// unless `--expires-in` says otherwise; a key that never expires needs
    /// the explicit `--no-expiry`. A use bound is recommended.
    Mint {
        /// The deployment URL. Default: the enrolled server.
        #[arg(long)]
        server: Option<String>,
        /// A name for the key ("fleet", "ci runners"). Default: "registration key".
        #[arg(long)]
        label: Option<String>,
        /// Lifetime: a whole number with s, m, h or d (e.g. `30d`), at most
        /// `366d`. Default: `90d`.
        #[arg(long = "expires-in", value_name = "DURATION")]
        expires_in: Option<String>,
        /// Mint a key that NEVER expires. Explicit by design (the unified
        /// device-auth spec §6.3): a leaked key without an expiry enrols
        /// machines as you until somebody remembers to revoke it.
        #[arg(long = "no-expiry", conflicts_with = "expires_in")]
        no_expiry: bool,
        /// Admit at most this many enrolments.
        #[arg(long = "max-uses", value_name = "N")]
        max_uses: Option<i64>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// List this owner's registration keys (prefix, label, uses, expiry,
    /// revoked), every page. Never shows a key.
    List {
        /// The deployment URL. Default: the enrolled server.
        #[arg(long)]
        server: Option<String>,
        /// Whose keys to list: `self` (the default) or `organization`.
        ///
        /// `organization` lists EVERY key of the organization with its
        /// owner and without a prefix, and needs `studio.host.revoke`: it
        /// is how an org owner finds the id of a colleague's leaked key to
        /// revoke (review round 1).
        #[arg(long, default_value = "self", value_parser = ["self", "organization"])]
        scope: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a registration key: no FUTURE enrolment is admitted with it.
    /// Machines already enrolled with it stay enrolled — revoke those from
    /// the Machines list or `throttle-rc studio revoke`.
    Revoke {
        /// The key's id (from `studio keys list`).
        id: String,
        /// The deployment URL. Default: the enrolled server.
        #[arg(long)]
        server: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
}

/// `throttle-rc studio service <action>`.
#[derive(Subcommand, Debug)]
enum StudioServiceAction {
    /// Write and enable the supervisor unit.
    Install {
        /// Required before anything is enabled.
        #[arg(long)]
        yes: bool,
        /// Render both supervisor shapes — the `systemd --user` unit and
        /// the supervised launcher — and exit 0 without writing, enabling
        /// or looking for a service manager. This is how the unit is read
        /// on a machine whose user manager this process cannot see.
        #[arg(long)]
        dry_run: bool,
        /// The Host configuration the unit will name.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Report the supervisor and the stored login session.
    Status {
        /// Accepted for symmetry; `status` changes nothing either way.
        #[arg(long)]
        yes: bool,
        /// The Host configuration to read the server from.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Disable and remove the supervisor unit.
    Uninstall {
        /// Required before anything is removed.
        #[arg(long)]
        yes: bool,
        /// The Host configuration the unit names.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

impl StudioServiceAction {
    /// The action, its `--yes` and its config, in the Host's own vocabulary.
    fn split(
        self,
    ) -> (
        studio_host::setup::service::ServiceAction,
        bool,
        bool,
        Option<PathBuf>,
    ) {
        use studio_host::setup::service::ServiceAction;
        match self {
            Self::Install {
                yes,
                dry_run,
                config,
            } => (ServiceAction::Install, yes, dry_run, config),
            // `status` and `uninstall` render nothing: there is nothing to
            // preview about reading a unit, and a dry `uninstall` is what
            // omitting `--yes` already is.
            Self::Status { yes, config } => (ServiceAction::Status, yes, false, config),
            Self::Uninstall { yes, config } => (ServiceAction::Uninstall, yes, false, config),
        }
    }
}

#[derive(Subcommand, Debug)]
enum WorkerCommand {
    /// Boot this host's worker — run the reboot-recovery sweep over the
    /// durable ledger (surviving ambiguous work is marked `outcome_unknown`,
    /// never rerun; recovered containers are reaped by name), probe for an
    /// OS boundary and print a readiness document — then serve: every job
    /// document in `<data>/worker/spool/*.json` is driven through the
    /// per-attempt supervisor (descriptor, watchdog, launch record, relay,
    /// boundary, process tree, capture-before-cleanup) and acknowledged into
    /// `<data>/worker/outbox/`. A host with no OS boundary refuses to serve
    /// (exit 3). SIGTERM/SIGINT fences the attempt in flight and exits.
    Run {
        /// The enrolled host id this worker serves.
        #[arg(long)]
        host: String,
        /// Process what is spooled now, then exit (default: poll until fenced).
        #[arg(long)]
        once: bool,
        /// Seconds between spool scans when not `--once`.
        #[arg(long, default_value_t = 5)]
        poll_secs: u64,
        /// An allowlisted instrument the pod may read, `name=<absolute path>`
        /// (repeatable). Payloads reference it as `{instrument:name}`.
        #[arg(long = "instrument")]
        instruments: Vec<String>,
        /// Emit JSON (the readiness document, then one line per outcome).
        #[arg(long)]
        json: bool,
    },
    /// Read the pin of a Codex CLI on disk (card P2.6): `{path, sha256,
    /// native, size}`, streaming, nothing executed — what an operator records
    /// as the worker profile's `cli.sha256` before `worker qualify` proves
    /// it. A script or wrapper (`native: false`) is printed and REFUSED
    /// (exit 3): a wrapper can redirect to any binary and add flags, so its
    /// digest pins nothing.
    Pin {
        /// The `codex` executable (a path, or a name resolved on PATH).
        #[arg(long = "codex-bin")]
        codex_bin: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Qualify one Codex worker profile (card P2.6): prove the exact CLI pin,
    /// perform ONE real bounded request through the per-attempt relay under
    /// a qualification-class grant, and record the honest result at
    /// `POST /api/v1/execution/profiles/{id}/qualifications`. Exit 0 only
    /// when the recorded result is `pass` and admits the profile.
    Qualify {
        /// The platform profile id (UUID); the profile document lives at
        /// `<data>/worker/profiles/<id>.json`.
        #[arg(long)]
        profile: String,
        /// The native `codex` executable (a path, or a name resolved on PATH).
        #[arg(long = "codex-bin")]
        codex_bin: String,
        /// The enrolled worker host id this machine serves.
        #[arg(long)]
        host: String,
        /// The gateway (edge) base URL; defaults to the profile's
        /// `gateway_authority`.
        #[arg(long)]
        gateway: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// In-boundary entry: establish the mount boundary (namespace
    /// mechanism), bring loopback up, bridge the pod's loopback to the
    /// attempt relay and run the instrument payload (everything after `--`),
    /// exiting with its status. Invoked by the boundary launch plan INSIDE
    /// the container or namespace; not for direct operator use.
    #[command(disable_help_flag = false)]
    Shim {
        /// Every remaining argument, forwarded verbatim to the shim parser.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run the A16 boundary probes LIVE on this host (card P2.8b): select
    /// the mechanism the host offers (fail closed: none → exit 3, nothing
    /// runs), launch the real plan against a planted fixture — a sibling
    /// pod's artifact, a host credential store, this pod's own input, a
    /// write under the inputs, a host loopback listener, the bridged relay
    /// — with this binary as the shim, and print what the pod could do
    /// (`LiveProbeReport`) beside the positive controls run without the
    /// boundary. Exit 0 only when `enforced` is true: every denial observed,
    /// every control positive, the relay reachable, the policy in agreement.
    Probe {
        /// The enrolled host id this probe reports for.
        #[arg(long)]
        host: String,
        /// `container`, `namespace` or `any` (default: what the host offers,
        /// container preferred).
        #[arg(long, default_value = "any")]
        mechanism: String,
        /// The container image for the container mechanism (default: this
        /// host's own distribution and release, or `WORKER_BOUNDARY_IMAGE`).
        #[arg(long)]
        image: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
}

/// Clap's own refusal, with every registration-key shape redacted.
///
/// The retired `--registration-key <key>` argv form (the unified device-auth
/// spec §4.2/§6.3: a bootstrap token is never accepted in an argument) is
/// no longer a clap argument, so clap refuses it as unknown; this path
/// replaces clap's words with the refusal that names the custody forms, and
/// — clap's text never being printed — the value is never echoed. Exit 2.
///
/// Review round 6: `studio init srk_…` (the key pasted where no positional
/// is accepted) reached clap's "unexpected argument 'srk_…' found" verbatim.
/// A parse error whose argv carries no key shape is clap's untouched (its
/// colours and help intact); one that does is printed redacted, plain.
fn exit_on_parse_error(error: clap::Error) -> ! {
    if std::env::args_os()
        .any(|arg| studio_host::registration_key::is_retired_key_flag(&arg.to_string_lossy()))
    {
        eprintln!(
            "error: {}",
            studio_host::registration_key::retired_key_flag_refusal()
        );
        std::process::exit(exit::USAGE);
    }
    let carries_key = std::env::args_os().any(|arg| {
        arg.to_string_lossy()
            .contains(throttle_platform::studio::registration_key::KEY_TAG)
    });
    if !carries_key {
        error.exit();
    }
    let text = studio_host::registration_key::redact_key_shapes(&error.to_string());
    if error.use_stderr() {
        eprint!("{text}");
    } else {
        print!("{text}");
    }
    std::process::exit(error.exit_code());
}

fn main() -> std::process::ExitCode {
    // CAP-172: `attention hook` runs inside a human's live agent turn, and
    // Claude Code reads exit 2 from a PreToolUse hook as "block this tool
    // call" — which is exactly what a clap usage error exits. So the hook's
    // argv never reaches clap (or the token pre-check below, whose refusal
    // also exits nonzero): it is parsed by hand and ALWAYS exits 0, with
    // nothing on stdout. `attention hook --help` alone still falls through.
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = throttle_rc::attention::hook::intercept(&argv) {
        return std::process::ExitCode::from(code);
    }

    // Refuse unsafe token argv before Clap can echo a value in any conflict,
    // duplicate-option, missing-server or unknown-argument diagnostic.
    let mut token_in_argv = false;
    let mut token_json = false;
    for arg in std::env::args_os().skip(1) {
        token_in_argv |= arg == "--token" || arg.as_encoded_bytes().starts_with(b"--token=");
        token_json |= arg == "--json";
    }
    if token_in_argv {
        return std::process::ExitCode::from(run_login_token_argv_refused(token_json) as u8);
    }

    // DEF-622: publish THIS product's provider-credential custody before any
    // config load or credential read. Every downstream store read and
    // live-creds refresh-write then resolves `<config>/throttle-rc/
    // credentials.json`, never the deployed product's store. The production
    // binary needs no equivalent call — the unpublished default already
    // resolves its own store.
    throttle::config::set_active_credentials_path(&throttle_rc::rc_paths());
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => exit_on_parse_error(error),
    };
    let code = match cli.command {
        Command::Install {
            deployment_id,
            public_base_url,
            reserved_hosts,
            database_url,
            display_name,
            oidc_issuer_url,
            oidc_client_id,
            oidc_client_secret,
            oidc_desktop_client_id,
            resend_api_key,
            resend_from,
            allowed_login_domains,
            allow_insecure_loopback_issuer,
            backup_evidence,
            seed_file,
            execution_seed_file,
            force,
            json,
        } => run_install(
            install::InstallFlags {
                deployment_id,
                public_base_url,
                reserved_hosts,
                database_url,
                display_name,
                oidc_issuer_url,
                oidc_client_id,
                oidc_client_secret,
                oidc_desktop_client_id,
                resend_api_key,
                resend_from,
                allowed_login_domains,
                allow_insecure_loopback_issuer,
                backup_evidence,
                seed_file,
                execution_seed_file,
                force,
                // The compose-level `WORLD_SERVICE_URL` (no product prefix, so
                // the installer's suffix lookup cannot reach it) is the
                // fallback for `[platform.world_service] base_url`. Read here,
                // a URL and never a secret: the key's VALUE stays unread.
                world_service_url_fallback: std::env::var(install::WORLD_SERVICE_URL_FALLBACK_ENV)
                    .ok(),
                // `[platform.analytics]` / `[platform.integrations]` /
                // `[platform.world_service]` / `[platform.refinery]` inputs are
                // env-only (`THROTTLE_RC_ANALYTICS_*`, `_INTEGRATIONS_*`,
                // `_WORLD_SERVICE_*`, `_WORLD_MANIFEST_*`, `_REFINERY_*`),
                // resolved by `InstallInputs::from_flags_and_env`: no clap
                // flag, so the CLI surface is unchanged (W8 D22).
                ..Default::default()
            },
            json,
        ),
        Command::Server { listen, action } => match action {
            None => run_server(listen),
            Some(ServerAction::Maintain { once, step }) => {
                run_server_maintain(once, step.map(MaintenanceStepArg::step))
            }
            Some(ServerAction::Custody(CustodyAction::RotateKek { to })) => {
                custody_ops::rotate_kek(&throttle_rc::rc_paths(), &to)
            }
            Some(ServerAction::Integrations(IntegrationsAction::RevokeSweep { all, yes })) => {
                custody_ops::revoke_sweep(&throttle_rc::rc_paths(), all, yes)
            }
            Some(ServerAction::StudioAdoptHost {
                owner_email,
                public_jwk_file,
                label,
                machine_id,
                json,
            }) => throttle_rc::studio_adopt::run(&throttle_rc::studio_adopt::AdoptHostArgs {
                owner_email,
                public_jwk_file,
                label,
                machine_id,
                json,
            }),
        },
        Command::Agent => run_agent(),
        Command::Worker(command) => run_worker(command),
        Command::Probe { args } => worker::run_probe_payload(args),
        Command::Status { json } => run_status(json),
        Command::Doctor {
            json,
            studio_config,
        } => run_doctor(json, studio_config),
        Command::Codex {
            authority,
            resume,
            print_plan,
            task,
        } => run_codex(authority, resume, print_plan, task),
        Command::Deepseek {
            authority,
            resume,
            print_plan,
        } => run_deepseek(authority, resume, print_plan),
        Command::Init {
            server,
            workspace,
            capacity,
            display_name,
            json,
        } => run_init(server, workspace, capacity, display_name, json),
        Command::Sync { json } => run_sync(json),
        Command::ClientToken { pool } => run_client_token(&pool),
        Command::Org(OrgCommand::Rename { name, json }) => run_org_rename(name, json),
        Command::Team(command) => run_team(command),
        Command::MachineTeam(command) => run_machine_team(command),
        Command::Machine(command) => run_machine(command),
        Command::Account(command) => run_account(command),
        Command::World(command) => run_world(command),
        Command::Invite {
            role,
            email,
            ttl_seconds,
            json,
        } => run_invite(role, email, ttl_seconds, json),
        Command::Login {
            server,
            invite,
            renew,
            machine,
            token_stdin,
            token_file,
            token,
            worker_bootstrap,
            json,
        } => {
            if token.is_some() {
                run_login_token_argv_refused(json)
            } else if worker_bootstrap && token_stdin && token_file.is_some() {
                run_login_worker_bootstrap_sources_refused(json)
            } else if worker_bootstrap && token_stdin {
                run_login_worker_bootstrap_stdin(&server, json)
            } else if worker_bootstrap {
                match token_file {
                    Some(path) => run_login_worker_bootstrap_file(&server, &path, json),
                    None => run_login_worker_bootstrap_source_refused(json),
                }
            } else if token_stdin {
                run_login_device_token_stdin(&server, json)
            } else if let Some(path) = token_file {
                run_login_device_token_file(&server, &path, json)
            } else if machine {
                run_login_machine(&server, json)
            } else if renew {
                run_login_renew(&server, json)
            } else {
                run_login(&server, invite, json)
            }
        }
        Command::Logout { server, json } => run_logout(&server, json),
        Command::Studio(StudioCommand::Host {
            config,
            check,
            supervise,
        }) => studio_host::run(config, check, supervise),
        Command::Lanes(command) => run_lanes(command),
        Command::Studio(StudioCommand::Init {
            server,
            roots,
            dry_run,
            yes,
            force,
            config,
            zellij_bin,
            registration_key_file,
            registration_key_stdin,
        }) => match studio_host::registration_key::registration_key_from_invocation(
            registration_key_file.as_deref(),
            registration_key_stdin,
        ) {
            // A key that is not one is refused BEFORE anything is detected
            // or written, and the refusal never echoes it.
            Err(refusal) => render_studio_failure(false, "init", &refusal),
            // With a key, `init` ends by enrolling this machine with it, so a
            // fresh machine is set up by ONE command (§8.7).
            Ok(key) => studio_host::setup::init::run(
                &studio_host::setup::init::InitFlags {
                    server,
                    roots,
                    dry_run,
                    yes,
                    force,
                    config,
                    zellij_bin,
                },
                key.as_ref(),
            ),
        },
        Command::Studio(StudioCommand::Keys(action)) => run_studio_keys(action),
        Command::Studio(StudioCommand::Service(action)) => {
            let (action, yes, dry_run, config) = action.split();
            studio_host::setup::service::run(action, yes, dry_run, config)
        }
        Command::Studio(StudioCommand::Enroll {
            server,
            label,
            with_session,
            new_key,
            registration_key_file,
            registration_key_stdin,
            json,
        }) => match studio_host::registration_key::registration_key_from_invocation(
            registration_key_file.as_deref(),
            registration_key_stdin,
        ) {
            Err(refusal) => render_studio_failure(json, "enroll", &refusal),
            Ok(Some(_key)) if with_session => render_studio_failure(
                json,
                "enroll",
                &studio_host::enroll::EnrollRefusal::new(
                    studio_host::enroll::EnrollRefusalKind::Usage,
                    format!(
                        "a registration key (from {}) and --with-session are two different \
                         ways to enrol; choose one",
                        studio_host::registration_key::registration_key_env()
                    ),
                ),
            ),
            // The one-command enrolment (§8.7): no code, no human. A key
            // the platform refuses is a typed refusal — never a silent fall
            // back to the pairing code.
            Ok(key) => run_studio_enroll(&server, label, with_session, new_key, key, json),
        },
        Command::Studio(StudioCommand::Hosts {
            server,
            scope,
            json,
        }) => run_studio_hosts(server, &scope, json),
        Command::Studio(StudioCommand::Revoke { id, server, json }) => {
            run_studio_revoke(id, server, json)
        }
        Command::Studio(StudioCommand::PublishKey { out, json }) => {
            studio_host::deploy_receipt::run_publish_key(&out, json)
        }
        Command::Studio(StudioCommand::AdoptReceipt {
            file,
            config,
            new_key,
            json,
        }) => studio_host::deploy_receipt::run_adopt_receipt(&file, config, new_key, json),
        Command::Studio(StudioCommand::Project {
            product,
            control,
            token_file,
            scope,
            out,
            once,
            run_loop,
            interval,
        }) => {
            if once == run_loop {
                eprintln!("throttle-rc studio project: choose one of --once or --loop");
                2
            } else {
                studio_host::readers::projection::run(
                    &studio_host::readers::projection::RunnerArgs {
                        product,
                        control,
                        token_file,
                        scope,
                        out,
                        once,
                        interval_s: interval,
                    },
                )
            }
        }
        Command::Analytics(command) => run_analytics(command),
        Command::Calibration(command) => run_calibration(command),
        Command::Claude {
            authority,
            resume,
            print_plan,
        } => run_claude(authority, resume, print_plan),
        Command::Tools { action } => run_tools(action),
        Command::Skills { action } => run_skills(action),
        // Reached only if `intercept` declined (it takes every `attention
        // hook` argv but a lone `--help`, which clap answers itself); the
        // same exit-0 entry either way.
        Command::Attention(AttentionCommand::Hook {
            harness,
            studio,
            lane,
            spool,
        }) => i32::from(throttle_rc::attention::hook::main_entry(&[
            "--harness".into(),
            harness.into(),
            "--studio".into(),
            studio.into(),
            "--lane".into(),
            lane.into(),
            "--spool".into(),
            spool.into_os_string(),
        ])),
    };
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}

/// `throttle-rc lanes …` (FC-R1): the bodies live in [`lanes_host`].
fn run_lanes(command: LanesCommand) -> i32 {
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let code = match command {
        LanesCommand::Host {
            mode,
            state,
            profile,
            config,
        } => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_default();
            let args = lanes_host::HostArgs {
                mode,
                state,
                profile,
                config,
            };
            lanes_host::run_host(&args, &home, &mut err)
        }
        LanesCommand::Owner(LanesOwnerCommand::Show { state }) => {
            lanes_host::run_owner_show(&state, &mut out, &mut err)
        }
        LanesCommand::Owner(LanesOwnerCommand::Claim { workspace, state }) => {
            lanes_host::run_owner_claim(&workspace, &state, &mut out, &mut err)
        }
        LanesCommand::Cutover { .. } => lanes_host::run_owner_unbuilt("cutover", &mut err),
    };
    i32::from(code)
}

fn run_install(flags: install::InstallFlags, json: bool) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    // Resolve flags-then-env under THIS product's prefix, then run the ceremony.
    let inputs = match install::InstallInputs::from_flags_and_env(identity, flags) {
        Ok(inputs) => inputs,
        Err(refusal) => {
            eprintln!("throttle-rc install: {refusal}");
            return refusal.exit_code();
        }
    };
    match install::run(inputs, &paths) {
        Ok(report) => {
            if json {
                // ONE document, exactly as the other verbs do it. The report
                // carries no DSN by construction.
                println!(
                    "{}",
                    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("deployment  {}", report.deployment_id);
                println!("public url  {}", report.public_base_url);
                println!(
                    "config      {} ({})",
                    report.config_path.display(),
                    report.config_action
                );
                println!("migration   {}", report.migration);
                println!("signing     seed {}", report.signing_seed);
                println!("execution   seed {}", report.execution_seed);
                println!("login gate  {}", report.allowed_login_domains.join(", "));
            }
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc install: {refusal}");
            refusal.exit_code()
        }
    }
}

fn run_server(listen: SocketAddr) -> i32 {
    let paths = throttle_rc::rc_paths();
    // `run` prints its own readiness line after the bind and blocks for the
    // life of the server; returning at all means it did not serve (refusal)
    // or stopped serving (runtime failure).
    match server::run(listen, &paths) {
        Ok(()) => exit::OK,
        Err(refusal) => {
            eprintln!("throttle-rc server: {refusal}");
            // Taxonomy lives on the refusal itself: post-boot/transport
            // failures are OPERATIONAL (state may be mutated), typed
            // pre-serve refusals are REFUSED ("nothing was mutated").
            refusal.exit_code()
        }
    }
}

/// `throttle-rc server maintain [--once]`. The `--once` form's whole output
/// is its receipt document, which `server::maintain` prints on stdout before
/// this function maps the refusal to an exit code — so a refusal still leaves
/// exactly one document behind, and the refusal PROSE goes to stderr.
fn run_server_maintain(
    once: bool,
    step: Option<throttle_platform::maintenance::MaintenanceStep>,
) -> i32 {
    let paths = throttle_rc::rc_paths();
    match server::maintain(&paths, once, step) {
        Ok(()) => exit::OK,
        Err(refusal) => {
            eprintln!("throttle-rc server maintain: {refusal}");
            refusal.exit_code()
        }
    }
}

/// `throttle-rc calibration <verb>`: exactly one JSON document on stdout,
/// success or refusal; the refusal prose on stderr.
fn run_calibration(command: CalibrationCommand) -> i32 {
    match command {
        CalibrationCommand::Plan { plan } => calibration::run_plan(&plan),
        CalibrationCommand::Validate { plan } => calibration::run_validate(&plan),
        CalibrationCommand::Run { plan } => calibration::run_run(&plan),
        CalibrationCommand::Cancel { experiment } => {
            calibration::run_cancel(&throttle_rc::rc_paths(), &experiment)
        }
    }
}

/// `throttle-rc analytics <verb>`: exactly one JSON document on stdout,
/// success or refusal; the refusal prose on stderr.
fn run_analytics(command: AnalyticsCommand) -> i32 {
    let paths = throttle_rc::rc_paths();
    match command {
        AnalyticsCommand::Export { date } => {
            analytics::run_unit(&paths, analytics::UnitVerb::Export(date))
        }
        AnalyticsCommand::Fold { date } => {
            analytics::run_unit(&paths, analytics::UnitVerb::Fold(date))
        }
        AnalyticsCommand::Verify { date, month } => {
            let target = match (date, month) {
                (Some(date), _) => analytics::VerifyTarget::Date(date),
                (None, Some(month)) => analytics::VerifyTarget::Month(month),
                // clap requires one of the two.
                (None, None) => analytics::VerifyTarget::Date(String::new()),
            };
            analytics::run_unit(&paths, analytics::UnitVerb::Verify(target))
        }
        AnalyticsCommand::Query { sql } => analytics::run_query(&paths, &sql),
    }
}

fn run_agent() -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let production_ports = throttle_rc::PRODUCTION_IDENTITY.default_ports.all();
    let resolved = match agent::resolve(paths, identity, &production_ports) {
        Ok(resolved) => resolved,
        Err(refusal) => {
            eprintln!("throttle-rc agent: {refusal}");
            return exit::REFUSED;
        }
    };
    // Compose FIRST, so a refusal costs nothing: no async runtime is built,
    // no durable state is opened, nothing is created. Then hand the finished
    // boot to `agent::serve_boot`, which owns the crate's single `serve` call.
    let boot = match agent::compose_boot(resolved) {
        Ok(boot) => boot,
        Err(refusal) => {
            eprintln!("throttle-rc agent: {refusal}");
            return exit::REFUSED;
        }
    };
    // The ONE shared edge executor policy (TI INT-10): the same 64-thread
    // blocking cap, 48-thread control reserve and bounded lane-bus and ingress
    // work classes as the classic daemon, instead of Tokio's 512-thread default.
    let runtime = match throttle::executor_policy::build_edge_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("throttle-rc agent: could not start a runtime: {error}");
            return exit::REFUSED;
        }
    };
    match runtime.block_on(agent::serve_boot(boot)) {
        Ok(()) => exit::OK,
        Err(refusal) => {
            eprintln!("throttle-rc agent: {refusal}");
            exit::REFUSED
        }
    }
}

fn run_worker(command: WorkerCommand) -> i32 {
    match command {
        WorkerCommand::Run {
            host,
            once,
            poll_secs,
            instruments,
            json,
        } => run_worker_run(&host, once, poll_secs, &instruments, json),
        WorkerCommand::Pin { codex_bin, json } => run_worker_pin(&codex_bin, json),
        WorkerCommand::Qualify {
            profile,
            codex_bin,
            host,
            gateway,
            json,
        } => run_worker_qualify(
            worker::qualify::QualifyArgs {
                profile_id: profile,
                codex_bin,
                host_id: host,
                gateway,
            },
            json,
        ),
        WorkerCommand::Shim { args } => run_worker_shim(args),
        WorkerCommand::Probe {
            host,
            mechanism,
            image,
            json,
        } => run_worker_probe(&host, &mechanism, image.as_deref(), json),
    }
}

fn run_worker_probe(host: &str, mechanism: &str, image: Option<&str>, json: bool) -> i32 {
    let identity = throttle_rc::identity();
    let run = match worker::ProbeRun::resolve(host, mechanism, image) {
        Ok(run) => run,
        Err(refusal) => {
            eprintln!("throttle-rc worker probe: {refusal}");
            return exit::REFUSED;
        }
    };
    let runtime = match throttle::executor_policy::RC_COMMAND_EXECUTOR_POLICY.build_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("throttle-rc worker probe: could not start a runtime: {error}");
            return exit::REFUSED;
        }
    };
    match runtime.block_on(worker::live_probe(&run, identity)) {
        Ok(readiness) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&readiness).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                let r = &readiness.report;
                println!("host        {}", readiness.host_id);
                println!("mechanism   {}", readiness.mechanism);
                if let Some(image) = &readiness.image {
                    println!("image       {image}");
                }
                println!(
                    "docker      {} bind_mounts={} user_namespaces={}",
                    readiness.docker_server_version.as_deref().unwrap_or("-"),
                    readiness.docker_bind_mounts,
                    readiness.user_namespaces
                );
                println!("cross_pod_read_denied        {}", r.cross_pod_read_denied);
                println!(
                    "host_credential_read_denied  {}",
                    r.host_credential_read_denied
                );
                println!("own_input_readable           {}", r.own_input_readable);
                println!("inputs_write_denied          {}", r.inputs_write_denied);
                println!("direct_egress_denied         {}", r.direct_egress_denied);
                println!(
                    "relay_reachable              {} (refusals observed {})",
                    r.relay_reachable, r.relay_refusals_observed
                );
                println!("policy_agreement             {}", r.policy_agreement);
                println!(
                    "controls    sibling={} credential={} egress={}",
                    r.control_sibling_readable,
                    r.control_credential_readable,
                    r.control_egress_reached
                );
                println!("enforced    {}", readiness.enforced);
            }
            if readiness.enforced {
                exit::OK
            } else {
                eprintln!(
                    "throttle-rc worker probe: the {} boundary is NOT enforced on this host (see the report); no pod should run here",
                    readiness.mechanism
                );
                exit::REFUSED
            }
        }
        Err(refusal) => {
            eprintln!("throttle-rc worker probe: {refusal}");
            exit::REFUSED
        }
    }
}

fn run_worker_pin(codex_bin: &str, json: bool) -> i32 {
    match worker::pin_reading(codex_bin) {
        Ok(reading) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&reading).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("path        {}", reading.path.display());
                println!("sha256      {}", reading.sha256);
                println!("native      {}", reading.native);
                println!("size        {}", reading.size);
            }
            if reading.native {
                exit::OK
            } else {
                eprintln!(
                    "throttle-rc worker pin: {} is a script or wrapper, not a native image; \
                     its digest pins nothing (a wrapper can redirect to any binary and add \
                     flags), so record no pin for it",
                    reading.path.display()
                );
                exit::REFUSED
            }
        }
        Err(refusal) => {
            eprintln!("throttle-rc worker pin: {refusal}");
            exit::REFUSED
        }
    }
}

fn run_worker_qualify(args: worker::qualify::QualifyArgs, json: bool) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let runtime = match throttle::executor_policy::RC_COMMAND_EXECUTOR_POLICY.build_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("throttle-rc worker qualify: could not start a runtime: {error}");
            return exit::REFUSED;
        }
    };
    match runtime.block_on(worker::qualify::qualify(&paths, identity, &args)) {
        Ok(report) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("profile     {} ({})", report.profile_id, report.model);
                println!(
                    "cli         {} sha256:{}",
                    report.cli_version, report.cli_sha256
                );
                println!("attempt     {}", report.attempt_id);
                println!(
                    "relay       forwarded={} refused={}",
                    report.relay_forwarded, report.relay_refused
                );
                println!(
                    "exec        {} exit={:?} completed={}",
                    report.exec.stop_reason, report.exec.exit_code, report.exec.completed
                );
                match &report.receipt {
                    Some(receipt) => println!(
                        "receipt     {} generation={} terminal={:?}",
                        receipt.receipt_id, receipt.gateway_generation, receipt.terminal_state
                    ),
                    None => println!("receipt     none within the wait"),
                }
                println!(
                    "result      {} admits={} ({})",
                    report.result, report.admits, report.result_detail
                );
                println!("record      {}", report.qualification_id);
                println!("evidence    {}", report.run_root);
            }
            if report.result == "pass" && report.admits {
                exit::OK
            } else {
                exit::REFUSED
            }
        }
        Err(refusal) => {
            let doc = refusal.doc("rr-attempt/qualification");
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
                );
            }
            eprintln!("throttle-rc worker qualify: {refusal}");
            match refusal {
                worker::qualify::QualifyRefusal::Unavailable { .. } => exit::OPERATIONAL,
                worker::qualify::QualifyRefusal::Profile { .. }
                | worker::qualify::QualifyRefusal::Codex(_)
                | worker::qualify::QualifyRefusal::Unbound { .. }
                | worker::qualify::QualifyRefusal::Platform { .. }
                | worker::qualify::QualifyRefusal::Evidence { .. } => exit::REFUSED,
            }
        }
    }
}

fn run_worker_run(
    host: &str,
    once: bool,
    poll_secs: u64,
    instruments: &[String],
    json: bool,
) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let resolved = match worker::WorkerRun::resolve(&paths, identity, host) {
        Ok(resolved) => resolved,
        Err(refusal) => {
            eprintln!("throttle-rc worker: {refusal}");
            return exit::REFUSED;
        }
    };
    let instruments: Vec<_> = match instruments
        .iter()
        .map(|s| worker::parse_instrument(s))
        .collect()
    {
        Ok(instruments) => instruments,
        Err(refusal) => {
            eprintln!("throttle-rc worker: {refusal}");
            return exit::REFUSED;
        }
    };
    let runtime = match throttle::executor_policy::RC_COMMAND_EXECUTOR_POLICY.build_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("throttle-rc worker: could not start a runtime: {error}");
            return exit::REFUSED;
        }
    };
    // The P2.8b platform job source: composed from the `[execution]` table
    // BEFORE the boot, so a misconfigured bridge refuses without touching the
    // ledger. An absent table, or one naming no bridge key, keeps the spool
    // the only job source.
    let bridge = {
        let config_file = paths.config_file();
        let execution = if config_file.is_file() {
            match execution_authority::load_config(&config_file) {
                Ok(config) => config,
                Err(refusal) => {
                    eprintln!("throttle-rc worker: {refusal}");
                    return exit::REFUSED;
                }
            }
        } else {
            None
        };
        match execution
            .as_ref()
            .map(worker::bridge::BridgeSettings::from_config)
            .transpose()
        {
            Ok(settings) => match settings.flatten() {
                None => None,
                Some(settings) => {
                    match worker::bridge::PlatformBridge::compose(
                        &paths, identity, &resolved, settings,
                    ) {
                        Ok(bridge) => Some(std::sync::Arc::new(bridge)),
                        Err(refusal) => {
                            eprintln!("throttle-rc worker: platform bridge: {refusal}");
                            return exit::REFUSED;
                        }
                    }
                }
            },
            Err(refusal) => {
                eprintln!("throttle-rc worker: platform bridge: {refusal}");
                return exit::REFUSED;
            }
        }
    };
    runtime.block_on(async move {
        let (readiness, probe) = match worker::run(&resolved, identity).await {
            Ok(booted) => booted,
            Err(refusal) => {
                eprintln!("throttle-rc worker: {refusal}");
                return exit::REFUSED;
            }
        };
        if json {
            println!(
                "{}",
                serde_json::to_string(&readiness).unwrap_or_else(|_| "{}".to_owned())
            );
        } else {
            println!("host      {}", readiness.host_id);
            println!("boot      {}", readiness.boot_id);
            println!("ledger    {}", readiness.ledger_root);
            println!("boundary  {}", readiness.boundary);
            println!("hidden    {}", readiness.hidden_roots.join(" "));
            println!("spool     {}", readiness.spool_dir);
            println!("outbox    {}", readiness.outbox_dir);
            match &bridge {
                Some(bridge) => println!(
                    "bridge    platform claims every {}s as launch instance {}; worlds {}",
                    bridge.settings().claim_poll.as_secs(),
                    bridge.launch_instance_id(),
                    bridge
                        .settings()
                        .worlds_base_url
                        .as_deref()
                        .unwrap_or("not configured (platform-only)")
                ),
                None => println!("bridge    off (spool is the only job source)"),
            }
            println!("recovery  {} attempt(s)", readiness.recovery.len());
            for row in &readiness.recovery {
                println!(
                    "          {} {} rerun={}",
                    row.attempt_id, row.disposition, row.rerun
                );
            }
            for row in &readiness.reaped_containers {
                if row.gone {
                    println!("reaped    {} gone=true", row.name);
                } else {
                    println!("reaped    {} gone=false: {}", row.name, row.detail);
                }
            }
            for row in &readiness.cleanup_retries {
                println!(
                    "cleanup   {} {} -> {}{}",
                    row.attempt_id,
                    row.previous,
                    row.result,
                    row.detail
                        .as_deref()
                        .map(|d| format!(": {d}"))
                        .unwrap_or_default()
                );
            }
        }
        // SIGTERM/SIGINT fence the attempt in flight and end the loop.
        let fence = tokio_util::sync::CancellationToken::new();
        {
            let fence = fence.clone();
            tokio::spawn(async move {
                use tokio::signal::unix::{signal, SignalKind};
                let (Ok(mut term), Ok(mut int)) = (
                    signal(SignalKind::terminate()),
                    signal(SignalKind::interrupt()),
                ) else {
                    return;
                };
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
                fence.cancel();
            });
        }
        let poll = match &bridge {
            // The claim cadence is the bridge's; the spool scan rides on it.
            Some(bridge) => bridge.settings().claim_poll,
            None => std::time::Duration::from_secs(poll_secs.max(1)),
        };
        let options = worker::ServeOptions {
            once,
            poll,
            fence,
            bridge,
        };
        let report = |outcome: &worker::SpoolOutcome| {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(outcome).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                match outcome {
                    worker::SpoolOutcome::Settled {
                        entry,
                        attempt_id,
                        stop_reason,
                        capture_outcome,
                        report,
                        custody,
                        cleanup_state,
                        custody_closed,
                        custody_detail,
                        ..
                    } => println!(
                        "settled   {entry} {attempt_id} stop={stop_reason} outcome={capture_outcome} report={report} custody={custody} cleanup={cleanup_state} closed={custody_closed}{}",
                        custody_detail
                            .as_deref()
                            .map(|d| format!(" ({d})"))
                            .unwrap_or_default()
                    ),
                    worker::SpoolOutcome::Refused {
                        entry,
                        attempt_id,
                        code,
                        detail,
                    } => println!(
                        "refused   {entry} {} {code}: {detail}",
                        attempt_id.as_deref().unwrap_or("-")
                    ),
                    worker::SpoolOutcome::CleanupRetried {
                        attempt_id,
                        previous,
                        result,
                        detail,
                        ..
                    } => println!(
                        "cleanup   {attempt_id} {previous} -> {result}{}",
                        detail
                            .as_deref()
                            .map(|d| format!(": {d}"))
                            .unwrap_or_default()
                    ),
                    worker::SpoolOutcome::CaptureDrain { row } => println!(
                        "capture   {}",
                        serde_json::to_string(row).unwrap_or_default()
                    ),
                    worker::SpoolOutcome::Bridge { event } => match event {
                        worker::bridge::BridgeEvent::Spooled {
                            attempt_id,
                            epoch,
                            entry,
                            grant_id,
                            adopted_on_worlds,
                            task_id,
                            ..
                        } => println!(
                            "claimed   {attempt_id}@{epoch} grant={grant_id} task={task_id} worlds={adopted_on_worlds} -> {entry}"
                        ),
                        worker::bridge::BridgeEvent::Refused {
                            attempt_id,
                            epoch,
                            code,
                            detail,
                            worlds_settled,
                            settlement,
                        } => println!(
                            "claimed   {attempt_id}@{epoch} refused {code}: {detail}{}",
                            match settlement {
                                Some(settlement) =>
                                    format!(" [worlds settled={worlds_settled}: {settlement}]"),
                                None if *worlds_settled => " [worlds settled=true]".to_owned(),
                                None => String::new(),
                            }
                        ),
                        worker::bridge::BridgeEvent::PollFailed { code, detail } => {
                            println!("claim     failed {code}: {detail}")
                        }
                        worker::bridge::BridgeEvent::Settled {
                            attempt_id,
                            epoch,
                            stop,
                            terminal,
                            pass,
                            worlds_settled,
                            detail,
                            ..
                        } => println!(
                            "worlds    {attempt_id}@{epoch} stop={stop}{} pass={pass} settled={worlds_settled}{}",
                            if terminal.is_empty() {
                                String::new()
                            } else {
                                format!(" terminal={terminal}")
                            },
                            detail
                                .as_deref()
                                .map(|d| format!(" ({d})"))
                                .unwrap_or_default()
                        ),
                    },
                }
            }
        };
        match worker::serve(&resolved, &probe, instruments, &options, report).await {
            Ok(_) => exit::OK,
            Err(refusal) => {
                eprintln!("throttle-rc worker: {refusal}");
                exit::REFUSED
            }
        }
    })
}

fn run_worker_shim(args: Vec<String>) -> i32 {
    // The shim enforces the boundary it was launched into, runs the payload
    // and returns the payload's exit status; a refusal means no payload ran.
    match worker::run_shim(args) {
        Ok(code) => code,
        Err(refusal) => {
            eprintln!("throttle-rc worker: {refusal}");
            exit::REFUSED
        }
    }
}

fn run_status(json: bool) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let production = throttle_rc::production_paths();
    let doc = status::document(
        identity,
        &paths,
        throttle_platform::migrate::compiled_max_version(),
        doctor::read_pidfile(&paths).lock_owner,
        doctor::read_pidfile(&production).lock_owner,
    );
    if json {
        // ONE document. `to_string` then a single `println!` — never a
        // pretty-printer plus a trailer, which is how a second document gets
        // onto the stream by accident.
        println!(
            "{}",
            serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        println!("product           {}", doc.product);
        println!("config            {}", doc.config_dir);
        println!("data              {}", doc.data_dir);
        println!("reserved ports    {:?}", doc.reserved_ports);
        println!(
            "platform database {}",
            doc.platform_database.unwrap_or("(none)")
        );
        println!("schema version    {}", doc.compiled_schema_version);
        println!("agent             {}", render_state(&doc.agent));
        println!("deployed product  {}", render_state(&doc.deployed_product));
    }
    exit::OK
}

fn run_codex(
    authority: Option<String>,
    resume: Option<String>,
    print_plan: bool,
    task: Option<String>,
) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            eprintln!("throttle-rc codex: cannot resolve this executable: {error}");
            return exit::REFUSED;
        }
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let ctx = codex::LaunchContext {
        identity,
        paths: &paths,
        cwd,
        exe,
        harness_bin: None,
        sakio: None,
        now_ms,
        session_ulid: mint_session_ulid(now_ms),
    };
    let request = codex::LaunchRequest {
        authority,
        resume,
        print_plan,
    };
    let result = match task.as_deref() {
        Some(task) => codex::run_supervised(&request, &ctx, task),
        None => codex::run(&request, &ctx),
    };
    match result {
        // Reached only in `--print-plan` mode: a real launch replaces this
        // process and never returns.
        Ok(doc) => {
            if task.is_some() {
                return exit::OK;
            }
            println!(
                "{}",
                serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
            );
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc codex: {refusal}");
            exit::REFUSED
        }
    }
}

fn run_deepseek(authority: Option<String>, resume: Option<String>, print_plan: bool) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            eprintln!("throttle-rc deepseek: cannot resolve this executable: {error}");
            return exit::REFUSED;
        }
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let ctx = deepseek::LaunchContext {
        identity,
        paths: &paths,
        cwd,
        exe,
        harness_bin: None,
        now_ms,
        session_ulid: mint_session_ulid(now_ms),
    };
    let request = deepseek::LaunchRequest {
        authority,
        resume,
        print_plan,
    };
    match deepseek::run(&request, &ctx) {
        // Reached only in `--print-plan` mode: a real launch replaces this
        // process and never returns.
        Ok(doc) => {
            println!(
                "{}",
                serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
            );
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc deepseek: {refusal}");
            exit::REFUSED
        }
    }
}

/// `throttle-rc claude` — the third harness vertical. The body is
/// [`claude::run`]; this is argument marshalling and rendering only.
fn run_claude(authority: Option<String>, resume: Option<String>, print_plan: bool) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            eprintln!("throttle-rc claude: cannot resolve this executable: {error}");
            return exit::REFUSED;
        }
    };
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let ctx = claude::LaunchContext {
        identity,
        paths: &paths,
        cwd,
        exe,
        harness_bin: None,
        sakio: None,
        now_ms,
        session_ulid: mint_session_ulid(now_ms),
    };
    let request = claude::LaunchRequest {
        authority,
        resume,
        print_plan,
    };
    match claude::run(&request, &ctx) {
        // Reached only in `--print-plan` mode: a real launch replaces this
        // process and never returns.
        Ok(doc) => {
            println!(
                "{}",
                serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
            );
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc claude: {refusal}");
            exit::REFUSED
        }
    }
}

/// `throttle-rc skills <action>` — ONE JSON document, never a write.
fn run_skills(action: SkillsAction) -> i32 {
    let paths = throttle_rc::rc_paths();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let (alias, check) = match action {
        SkillsAction::Check { workspace } => (workspace, true),
        SkillsAction::Status { workspace } => (workspace, false),
    };
    let (worktree, alias) =
        match throttle_rc::skills::resolve_worktree(&paths, &cwd, alias.as_deref()) {
            Ok(resolved) => resolved,
            Err(detail) => {
                eprintln!("throttle-rc skills: {detail}");
                return exit::REFUSED;
            }
        };
    let doc = throttle_rc::skills::inventory(&paths, worktree.as_deref(), alias, &cwd);
    println!(
        "{}",
        serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
    );
    if check && !doc.in_sync {
        return exit::REFUSED;
    }
    exit::OK
}

/// `throttle-rc tools <action>` — ONE JSON document per non-streaming action,
/// and a typed exit 3 for every refusal. `shim` is the exception by nature:
/// it streams JSON-RPC frames for the life of the harness and prints no
/// document of its own.
fn run_tools(action: ToolsAction) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let outcome = match action {
        ToolsAction::Init { force } => tools::init(identity, &paths, force),
        ToolsAction::Status { workspace } => tools::status(&paths, workspace.as_deref()),
        ToolsAction::Bind { root, alias } => tools::bind(&paths, &root, alias.as_deref()),
        ToolsAction::Grant {
            workspace,
            operation,
            revoke,
        } => tools::grant(&paths, &workspace, &operation, revoke),
        ToolsAction::Shim {
            attachment,
            workspace,
            global,
        } => {
            return match tools::shim(identity, &paths, &attachment, workspace.as_deref(), global) {
                Ok(()) => exit::OK,
                Err(refusal) => {
                    eprintln!("throttle-rc tools shim: {refusal}");
                    exit::REFUSED
                }
            }
        }
    };
    match outcome {
        Ok(document) => {
            println!(
                "{}",
                serde_json::to_string(&document).unwrap_or_else(|_| "{}".to_owned())
            );
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc tools: {refusal}");
            exit::REFUSED
        }
    }
}

/// A fresh session identifier. Randomness comes from the OS at the CLI edge,
/// which is the same rule the deployed launcher follows.
fn mint_session_ulid(now_ms: u64) -> String {
    throttle::context::ulid::new_ulid(now_ms, &mut |bytes: &mut [u8]| {
        if getrandom::getrandom(bytes).is_err() {
            // A host with no usable randomness still gets a monotonic,
            // non-colliding-per-process identifier rather than a panic in a
            // launch path. It is strictly worse and deliberately visible.
            let pid = std::process::id().to_le_bytes();
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = pid[index % pid.len()] ^ (index as u8);
            }
        }
    })
}

#[allow(clippy::needless_pass_by_value)]
fn run_init(
    server: Option<String>,
    workspace: Option<String>,
    capacity: Option<String>,
    display_name: Option<String>,
    json: bool,
) -> i32 {
    let paths = throttle_rc::rc_paths();
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(error) => {
            eprintln!("throttle-rc init: cannot resolve the working directory: {error}");
            return exit::REFUSED;
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let request = init::InitRequest {
        server,
        workspace,
        capacity,
        display_name,
    };
    let ctx = init::InitContext {
        paths: &paths,
        cwd: &cwd,
        agent_version: env!("CARGO_PKG_VERSION"),
        now,
    };
    match init::run(&request, &ctx) {
        Ok(doc) => {
            if json {
                // ONE document, exactly as the other verbs do it.
                println!(
                    "{}",
                    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("server      {}", doc.server);
                println!(
                    "workspace   {} ({}, {})",
                    doc.workspace,
                    doc.workspace_ulid,
                    if doc.created_workspace {
                        "created"
                    } else if doc.linked_existing {
                        "linked existing"
                    } else {
                        "verified"
                    }
                );
                println!("machine     {}", doc.machine_id);
                println!(
                    "generation  {} (appended: {})",
                    doc.generation, doc.generation_appended
                );
                println!(
                    "committed   workspace.toml {} / selection.toml {} / lock.json {}",
                    doc.workspace_toml, doc.selection_toml, doc.lock_json
                );
                println!(
                    "first sync  watermark {} lease-expires {}",
                    doc.first_sync.watermark, doc.first_sync.lease_expires_at
                );
                println!(
                    "observatory {} ({})",
                    doc.observatory_stream.as_deref().unwrap_or("no stream"),
                    doc.observatory_roster
                );
            }
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc init: {refusal}");
            refusal.exit_code()
        }
    }
}

fn run_sync(json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(error) => {
            eprintln!("throttle-rc sync: cannot resolve the working directory: {error}");
            return exit::REFUSED;
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    match sync::run(&sync::SyncContext {
        paths: &paths,
        cwd: &cwd,
        now,
    }) {
        Ok(doc) => {
            if json {
                // ONE document, exactly as `status --json` does it.
                println!(
                    "{}",
                    serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("workspace  {}", doc.workspace_id);
                println!("watermark  {} (advanced: {})", doc.watermark, doc.advanced);
                for snapshot in &doc.snapshots {
                    println!(
                        "snapshot   {} generation {} ({})",
                        snapshot.kind, snapshot.generation, snapshot.admission
                    );
                }
                println!("lease      expires {}", doc.lease_expires_at);
            }
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc sync: {refusal}");
            exit::REFUSED
        }
    }
}

fn run_client_token(pool: &str) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    match client_token::mint(identity, &paths, pool) {
        Ok(token) => {
            println!("{token}");
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc client-token: {refusal}");
            exit::REFUSED
        }
    }
}

/// `throttle-rc org <action>`.
#[derive(Subcommand, Debug)]
enum OrgCommand {
    /// Set the organization's display name (the three-word id is the
    /// permanent handle and never changes). Owner only.
    Rename {
        /// The display name (1..=120 chars after trimming).
        name: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
}

fn run_org_rename(name: String, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match throttle_rc::org::rename(&paths, &name) {
        Ok(receipt) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "renamed: {} — display name {:?} (revision {}, event {})",
                    receipt.organization_word_id,
                    receipt.display_name,
                    receipt.revision,
                    receipt.event_id
                );
            }
            0
        }
        Err(refusal) => {
            eprintln!("org rename refused: {refusal}");
            refusal.exit_code()
        }
    }
}

/// `throttle-rc team <action>` — mirrors `OrgCommand`.
#[derive(Subcommand, Debug)]
enum TeamCommand {
    /// Create a `human` team (org-owner-authorized). The three-word id is the
    /// permanent handle; the optional name is presentation only.
    Create {
        /// Optional display name (1..=120 chars after trimming).
        name: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// List the organization's teams (newest first, one page).
    List {
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Show one team plus its members and owners.
    Show {
        /// The team's canonical id.
        team_id: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Set a team's display name (team-owner-authorized).
    Rename {
        /// The team's canonical id.
        team_id: String,
        /// The display name (1..=120 chars after trimming).
        name: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Archive a team (team-owner-authorized).
    Archive {
        /// The team's canonical id.
        team_id: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Add a member to a team at a role (`admin` or `member`).
    AddMember {
        /// The team's canonical id.
        team_id: String,
        /// The member's canonical user id.
        user_id: String,
        /// The role the member holds: admin or member.
        #[arg(long)]
        role: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Remove a member from a team (revokes the membership; never deletes).
    RemoveMember {
        /// The team's canonical id.
        team_id: String,
        /// The member's canonical user id.
        user_id: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Mint a single-use, team-scoped invitation for a new member.
    Invite {
        /// The team's canonical id.
        team_id: String,
        /// The role the invitee receives: admin or member.
        #[arg(long)]
        role: String,
        /// Optional advisory email of who the invite is for.
        #[arg(long)]
        email: Option<String>,
        /// Time-to-live in seconds (the server clamps).
        #[arg(long)]
        ttl_seconds: Option<i64>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Grant team ownership to a user (org-owner-authorized).
    GrantOwner {
        /// The team's canonical id.
        team_id: String,
        /// The user to grant team ownership to.
        user_id: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
}

fn run_team(command: TeamCommand) -> i32 {
    let paths = throttle_rc::rc_paths();
    match command {
        TeamCommand::Create { name, json } => {
            render(team::create(&paths, name.as_deref()), json, |r| {
                format!(
                    "team {} created — display name {:?} (revision {}, event {})",
                    r.team_word_id, r.display_name, r.revision, r.event_id
                )
            })
        }
        TeamCommand::List { json } => render(team::list(&paths), json, |r| {
            let mut lines = vec![format!("{} team(s):", r.teams.len())];
            for t in &r.teams {
                lines.push(format!(
                    "  {}  {}  {:?}  [{}/{}]  rev {}",
                    t.team_id, t.word_id, t.display_name, t.kind, t.status, t.revision
                ));
            }
            lines.join("\n")
        }),
        TeamCommand::Show { team_id, json } => render(team::show(&paths, &team_id), json, |r| {
            let mut lines = vec![
                format!("team      {} ({})", r.word_id, r.team_id),
                format!("name      {:?}", r.display_name),
                format!("kind      {}", r.kind),
                format!("status    {}", r.status),
                format!("revision  {}", r.revision),
                format!("members   {}", r.members.len()),
            ];
            for m in &r.members {
                lines.push(format!(
                    "  member  {}  {}  {}  ({})",
                    m.membership_id, m.user_id, m.word_id, m.role
                ));
            }
            lines.push(format!("owners    {}", r.owners.len()));
            for o in &r.owners {
                lines.push(format!("  owner   {}  {}", o.owner_user_id, o.word_id));
            }
            lines.join("\n")
        }),
        TeamCommand::Rename {
            team_id,
            name,
            json,
        } => render(team::rename(&paths, &team_id, &name), json, |r| {
            format!(
                "team {} renamed — display name {:?} (revision {}, event {})",
                r.team_word_id, r.display_name, r.revision, r.event_id
            )
        }),
        TeamCommand::Archive { team_id, json } => {
            render(team::archive(&paths, &team_id), json, |r| {
                format!(
                    "team {} archived (status {}, revision {}, event {})",
                    r.team_word_id, r.status, r.revision, r.event_id
                )
            })
        }
        TeamCommand::AddMember {
            team_id,
            user_id,
            role,
            json,
        } => render(
            team::add_member(&paths, &team_id, &user_id, &role),
            json,
            |r| {
                format!(
                    "member added (membership {}, event {})",
                    r.membership_id, r.event_id
                )
            },
        ),
        TeamCommand::RemoveMember {
            team_id,
            user_id,
            json,
        } => render(team::remove_member(&paths, &team_id, &user_id), json, |r| {
            format!(
                "member removed (membership {}, event {})",
                r.membership_id, r.event_id
            )
        }),
        TeamCommand::Invite {
            team_id,
            role,
            email,
            ttl_seconds,
            json,
        } => match team::invite(&paths, &team_id, &role, email.as_deref(), ttl_seconds) {
            Ok(receipt) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                    );
                } else {
                    println!("invitation   {}", receipt.invitation_id);
                    println!("role         {}", receipt.role_key);
                    println!("expires      {}", receipt.expires_at);
                    println!("event        {}", receipt.event_id);
                    println!("Invitation token (copy now, shown once): {}", receipt.token);
                }
                exit::OK
            }
            Err(refusal) => {
                eprintln!("throttle-rc team invite: {refusal}");
                refusal.kind.exit_code()
            }
        },
        TeamCommand::GrantOwner {
            team_id,
            user_id,
            json,
        } => render(team::grant_owner(&paths, &team_id, &user_id), json, |r| {
            format!(
                "team owner granted (assignment {}, event {})",
                r.assignment_id, r.event_id
            )
        }),
    }
}

/// Render a team receipt or its typed refusal: one `--json` document, or a
/// human line built by `human`.
#[derive(Subcommand, Debug)]
enum MachineTeamCommand {
    /// List the machine teams, grouped by their owning human team.
    List {
        #[arg(long)]
        json: bool,
    },
    /// Show one machine team and its machines.
    Show {
        machine_team_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Create a machine team under a human team (that team's admin/owner).
    Create {
        /// The owning human team id.
        #[arg(long)]
        team: String,
        /// Optional display name.
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Rename a machine team.
    Rename {
        machine_team_id: String,
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Set a machine team's dispatch mode ('managed'|'passthrough') and limits.
    SetDispatch {
        machine_team_id: String,
        mode: String,
        #[arg(long)]
        max_concurrency: Option<i32>,
        #[arg(long)]
        max_rpm: Option<i32>,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a machine from a machine team.
    RevokeMachine {
        machine_team_id: String,
        machine_id: String,
        #[arg(long)]
        json: bool,
    },
}

fn run_machine_team(command: MachineTeamCommand) -> i32 {
    let paths = throttle_rc::rc_paths();
    match command {
        MachineTeamCommand::List { json } => render(machine_team::list(&paths), json, |_| {
            "machine teams listed (use --json for detail)".to_string()
        }),
        MachineTeamCommand::Show {
            machine_team_id,
            json,
        } => render(machine_team::show(&paths, &machine_team_id), json, |_| {
            "machine team shown (use --json for detail)".to_string()
        }),
        MachineTeamCommand::Create { team, name, json } => render(
            machine_team::create(&paths, &team, name.as_deref()),
            json,
            |_| "machine team created".to_string(),
        ),
        MachineTeamCommand::Rename {
            machine_team_id,
            name,
            json,
        } => render(
            machine_team::rename(&paths, &machine_team_id, &name),
            json,
            |_| "machine team renamed".to_string(),
        ),
        MachineTeamCommand::SetDispatch {
            machine_team_id,
            mode,
            max_concurrency,
            max_rpm,
            json,
        } => render(
            machine_team::set_dispatch(&paths, &machine_team_id, &mode, max_concurrency, max_rpm),
            json,
            |_| "machine team dispatch updated".to_string(),
        ),
        MachineTeamCommand::RevokeMachine {
            machine_team_id,
            machine_id,
            json,
        } => render(
            machine_team::revoke_machine(&paths, &machine_team_id, &machine_id),
            json,
            |_| "machine revoked".to_string(),
        ),
    }
}

/// `throttle-rc machine <noun> <action>` — properties of one ENROLLED
/// machine, addressed by its key-derived id (not by the team it dispatches
/// for). One noun so far: the standing (owner-independence OI-2b).
#[derive(Subcommand, Debug)]
enum MachineCommand {
    /// The revocable standing an org OWNER records on an enrolled machine so
    /// it can re-mint its own session headlessly (`login --machine`): scoped
    /// to a closed purpose list, expiring (default 365 d), ONE live standing
    /// per machine, revoked here or by revoking the machine. Granting needs
    /// the owner's own human session; nobody grants another person's
    /// identity. There is no secret to print — a standing is ids, scopes and
    /// timestamps.
    #[command(subcommand)]
    Standing(StandingCommand),
}

/// `throttle-rc machine standing <grant|list|revoke>`.
#[derive(Subcommand, Debug)]
enum StandingCommand {
    /// Grant ONE live standing on an enrolled machine (org owner only). The
    /// standing's user is YOU — the caller's identity, read from the session.
    Grant {
        /// The enrolled machine's id (the node prints it: `login --json`
        /// `machine_id`, or its edge trust file).
        #[arg(long)]
        machine: String,
        /// A purpose the standing admits; repeat for several. Closed set:
        /// `execution` (execution API, usage facts, fleet events),
        /// `host.ops` (the refinery proxy), `console.read` (GET-only console
        /// backing routes). No scope admits identity administration.
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// Lifetime as whole days or hours (`365d`, `12h`); default and
        /// maximum 365d, minimum 1h. Clamped here and again by the server.
        #[arg(long)]
        expires: Option<String>,
        /// A note of at most 200 characters; only its LENGTH enters the
        /// audit payload.
        #[arg(long)]
        note: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// List a machine's standings, live and revoked, newest first. Without
    /// `--machine`, THIS host's own machine.
    List {
        /// The machine to list; default: this host's key-derived machine id.
        #[arg(long)]
        machine: Option<String>,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a standing (machine.revoke, or the grantor themselves). Final:
    /// every live session minted under it is revoked in the same transaction.
    Revoke {
        /// The machine the standing is on.
        #[arg(long)]
        machine: String,
        /// The standing id (from `grant` or `list`).
        #[arg(long)]
        standing: String,
        /// Emit one JSON document instead of text.
        #[arg(long)]
        json: bool,
    },
}

fn run_machine(command: MachineCommand) -> i32 {
    let paths = throttle_rc::rc_paths();
    match command {
        MachineCommand::Standing(StandingCommand::Grant {
            machine,
            scopes,
            expires,
            note,
            json,
        }) => {
            let expires_secs = match expires.as_deref().map(standing::parse_expires) {
                None => None,
                Some(Ok(secs)) => Some(secs),
                Some(Err(rule)) => {
                    eprintln!("throttle-rc machine standing grant: {rule}");
                    return exit::USAGE;
                }
            };
            render(
                standing::grant(&paths, &machine, &scopes, expires_secs, note.as_deref()),
                json,
                |receipt| {
                    format!(
                        "standing {} granted on {} ({})\nscopes    {}\nexpires   {}\nrevoke with `throttle-rc machine standing revoke --machine {} --standing {}`",
                        receipt.standing.id,
                        receipt.standing.machine_word_id,
                        receipt.standing.machine_id,
                        receipt.standing.scopes.join(" "),
                        receipt.standing.expires_at,
                        receipt.standing.machine_id,
                        receipt.standing.id,
                    )
                },
            )
        }
        MachineCommand::Standing(StandingCommand::List { machine, json }) => render(
            standing::list(&paths, machine.as_deref()),
            json,
            |receipt| {
                if receipt.standings.is_empty() {
                    return format!(
                        "no standings on machine {} (an org owner grants one with `throttle-rc machine standing grant --machine {} --scope …`)",
                        receipt.machine_id, receipt.machine_id
                    );
                }
                let mut lines = vec![format!("standings on machine {}", receipt.machine_id)];
                for standing in &receipt.standings {
                    lines.push(format!(
                        "  {}  {}  scopes [{}]  granted {}  expires {}  mints {}",
                        standing.id,
                        match &standing.revoked_at {
                            Some(at) => format!("REVOKED {at}"),
                            None => "live".to_string(),
                        },
                        standing.scopes.join(" "),
                        standing.granted_at,
                        standing.expires_at,
                        standing.mint_count,
                    ));
                }
                lines.join("\n")
            },
        ),
        MachineCommand::Standing(StandingCommand::Revoke {
            machine,
            standing: standing_id,
            json,
        }) => render(
            standing::revoke(&paths, &machine, &standing_id),
            json,
            |receipt| {
                format!(
                    "standing {} on machine {} revoked; {} live session(s) revoked with it",
                    receipt.standing_id, receipt.machine_id, receipt.sessions_revoked
                )
            },
        ),
    }
}

/// `throttle-rc account <action>` — the capacity subscription-account aggregate
/// (migration 0034). Mirrors `MachineTeamCommand`.
#[derive(Subcommand, Debug)]
enum AccountCommand {
    /// Create the team-kind capacity authority that serves a machine team's
    /// isolated set of accounts (the machine team's admin/owner). Idempotent.
    CreateAuthorityForMachineTeam {
        /// The machine team's canonical id.
        machine_team_id: String,
        /// Optional display name for the authority.
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Attach one subscription account to a capacity authority. The credential
    /// reference is a BROKER reference, never a raw secret.
    Attach {
        /// The capacity authority's id.
        authority_id: String,
        /// Provider: anthropic|openai|kimi|deepseek.
        #[arg(long)]
        provider: String,
        /// Account label (unique per authority+provider).
        #[arg(long)]
        label: String,
        /// Broker reference to the account credential (never a value).
        #[arg(long)]
        credential_ref: String,
        /// Optional plan metadata as a JSON object.
        #[arg(long)]
        plan_metadata: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List the accounts attached to a capacity authority.
    List {
        /// The capacity authority's id.
        authority_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Show one capacity account.
    Show {
        account_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Disable a capacity account (status flip; never a delete).
    Disable {
        account_id: String,
        #[arg(long)]
        json: bool,
    },
}

fn run_account(command: AccountCommand) -> i32 {
    let paths = throttle_rc::rc_paths();
    match command {
        AccountCommand::CreateAuthorityForMachineTeam {
            machine_team_id,
            name,
            json,
        } => render(
            account::create_authority_for_machine_team(&paths, &machine_team_id, name.as_deref()),
            json,
            |_| "capacity authority created for machine team".to_string(),
        ),
        AccountCommand::Attach {
            authority_id,
            provider,
            label,
            credential_ref,
            plan_metadata,
            json,
        } => render(
            account::attach(
                &paths,
                &authority_id,
                &provider,
                &label,
                &credential_ref,
                plan_metadata.as_deref(),
            ),
            json,
            |_| "account attached".to_string(),
        ),
        AccountCommand::List { authority_id, json } => {
            render(account::list(&paths, &authority_id), json, |_| {
                "accounts listed (use --json for detail)".to_string()
            })
        }
        AccountCommand::Show { account_id, json } => {
            render(account::show(&paths, &account_id), json, |_| {
                "account shown (use --json for detail)".to_string()
            })
        }
        AccountCommand::Disable { account_id, json } => {
            render(account::disable(&paths, &account_id), json, |_| {
                "account disabled".to_string()
            })
        }
    }
}

/// World bindings: a team's default world and the caller's own. A binding is a
/// SELECTION pin (world_id + release + composition digest), never a world grant.
#[derive(Subcommand, Debug)]
enum WorldCommand {
    /// Show a team's default world binding.
    ShowTeam {
        team_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Set a team's default world (the owning team's admin/owner). Reads the
    /// current revision first, then writes the exact pin.
    SetTeam {
        team_id: String,
        #[arg(long)]
        world_id: String,
        #[arg(long)]
        release: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        json: bool,
    },
    /// Clear a team's default world (the owning team's admin/owner).
    ClearTeam {
        team_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Show your own default world binding.
    ShowUser {
        #[arg(long)]
        json: bool,
    },
    /// Set your own default world (self-scoped; no permission needed).
    SetUser {
        #[arg(long)]
        world_id: String,
        #[arg(long)]
        release: String,
        #[arg(long)]
        digest: String,
        #[arg(long)]
        json: bool,
    },
    /// Clear your own default world (self-scoped).
    ClearUser {
        #[arg(long)]
        json: bool,
    },
    /// The World Service doctor: reach the live service, show its health and the
    /// host key's granted worlds + rights. Reads WORLD_SERVICE_URL/KEY.
    Service {
        #[arg(long)]
        json: bool,
    },
    /// Show a world's AUTHORIZED CLOSURE: the read-closure sections you are
    /// authorized for — each allowed (with a count) or disabled naming the
    /// right the service enforces — keyed by grant generation. A world outside
    /// your discover closure is absent (a typed refusal, not an empty view).
    /// Reads WORLD_SERVICE_URL/KEY.
    Closure {
        world_id: String,
        #[arg(long)]
        json: bool,
    },
}

fn run_world(command: WorldCommand) -> i32 {
    let paths = throttle_rc::rc_paths();
    match command {
        WorldCommand::ShowTeam { team_id, json } => {
            render(world::show_team(&paths, &team_id), json, |_| {
                "team world binding shown (use --json for detail)".to_string()
            })
        }
        WorldCommand::SetTeam {
            team_id,
            world_id,
            release,
            digest,
            json,
        } => render(
            world::set_team(&paths, &team_id, &world_id, &release, &digest),
            json,
            |_| "team world binding set".to_string(),
        ),
        WorldCommand::ClearTeam { team_id, json } => {
            render(world::clear_team(&paths, &team_id), json, |_| {
                "team world binding cleared".to_string()
            })
        }
        WorldCommand::ShowUser { json } => render(world::show_user(&paths), json, |_| {
            "your default world shown (use --json for detail)".to_string()
        }),
        WorldCommand::SetUser {
            world_id,
            release,
            digest,
            json,
        } => render(
            world::set_user(&paths, &world_id, &release, &digest),
            json,
            |_| "your default world set".to_string(),
        ),
        WorldCommand::ClearUser { json } => render(world::clear_user(&paths), json, |_| {
            "your default world cleared".to_string()
        }),
        WorldCommand::Service { json } => match worlds::doctor::run() {
            // NOT the generic `render`: the doctor computes an honest `ok` that
            // is false when a granted world's rights posture is UNKNOWN (a
            // rights/self read failed or omitted `self`). Surface that verdict
            // and exit UNHEALTHY on it — matching the sibling `doctor` — so a
            // human and an exit-code gate both see a degraded authorization
            // posture instead of a bare `healthy=true`.
            Ok(receipt) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                    );
                } else {
                    println!(
                        "world service '{}' v{} — ok={}, healthy={}, {} granted world(s)",
                        receipt.service_name,
                        receipt.service_version,
                        receipt.ok,
                        receipt.healthy,
                        receipt.granted.len()
                    );
                    let unknown: Vec<&str> = receipt
                        .granted
                        .iter()
                        .filter(|w| w.rights_error.is_some())
                        .map(|w| w.world_id.as_str())
                        .collect();
                    if !unknown.is_empty() {
                        eprintln!(
                            "throttle-rc: UNKNOWN rights posture on {} world(s): {}",
                            unknown.len(),
                            unknown.join(", ")
                        );
                    }
                }
                if receipt.ok {
                    exit::OK
                } else {
                    exit::UNHEALTHY
                }
            }
            Err(refusal) => {
                eprintln!("throttle-rc: {refusal}");
                refusal.kind.exit_code()
            }
        },
        WorldCommand::Closure { world_id, json } => match worlds::show::run(&world_id) {
            // NOT the generic `render`: an UNKNOWN rights posture (rights/self
            // 200 without `self`) is degraded, not healthy — surface it and exit
            // UNHEALTHY, matching the doctor, so no exit-code gate reads it green.
            Ok(r) => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string(&r).unwrap_or_else(|_| "{}".to_owned())
                    );
                } else {
                    // A None standing has two honest meanings: the caller lacks
                    // `read` (read-gated, not disclosed) — or it holds `read` but
                    // the read-gated inspect erred transiently (unavailable). Never
                    // blame a read-gate the caller demonstrably holds.
                    let standing = match r.standing.as_deref() {
                        Some(s) => s.to_string(),
                        // Unknown posture: read-held-ness itself is unknown, so
                        // never blame a read-gate — say so plainly.
                        None if !r.rights_known => "(unknown)".to_string(),
                        None if r.granted.iter().any(|g| g == "read") => {
                            "(unavailable)".to_string()
                        }
                        None => "(read-gated)".to_string(),
                    };
                    let mut lines = vec![format!(
                        "world '{}' — standing={}, generation={}, rights=[{}]{}",
                        r.world_id,
                        standing,
                        r.generation,
                        r.granted.join(", "),
                        if r.rights_known {
                            ""
                        } else {
                            " — RIGHTS UNKNOWN"
                        }
                    )];
                    for sect in &r.sections {
                        let detail = match (sect.state, sect.count) {
                            ("allowed", Some(c)) => {
                                format!("allowed ({c} item(s){})", if sect.more { "+" } else { "" })
                            }
                            ("disabled", _) => {
                                format!("disabled — needs `{}`", sect.required_right)
                            }
                            _ => sect.state.to_string(),
                        };
                        let note = sect
                            .note
                            .as_deref()
                            .map(|n| format!("  [{n}]"))
                            .unwrap_or_default();
                        lines.push(format!("  {:<18} {detail}{note}", sect.section));
                    }
                    println!("{}", lines.join("\n"));
                }
                if r.rights_known {
                    exit::OK
                } else {
                    eprintln!(
                        "throttle-rc: {}'s rights posture is UNKNOWN (rights/self omitted `self`)",
                        r.world_id
                    );
                    exit::UNHEALTHY
                }
            }
            Err(refusal) => {
                eprintln!("throttle-rc: {refusal}");
                refusal.kind.exit_code()
            }
        },
    }
}

fn render<T: serde::Serialize>(
    outcome: Result<T, team::TeamRefusal>,
    json: bool,
    human: impl FnOnce(&T) -> String,
) -> i32 {
    match outcome {
        Ok(receipt) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("{}", human(&receipt));
            }
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc: {refusal}");
            refusal.kind.exit_code()
        }
    }
}

fn run_invite(role: String, email: Option<String>, ttl_seconds: Option<i64>, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    let request = invite::InviteRequest {
        role,
        email,
        ttl_seconds,
    };
    match invite::run(&paths, &request) {
        Ok(receipt) => {
            if json {
                // ONE document, exactly as the other verbs do it. The raw
                // token rides in this single document and nowhere else.
                println!(
                    "{}",
                    serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("invitation   {}", receipt.invitation_id);
                println!("role         {}", receipt.role_key);
                println!("expires      {}", receipt.expires_at);
                println!("event        {}", receipt.event_id);
                println!("Invitation token (copy now, shown once): {}", receipt.token);
            }
            exit::OK
        }
        Err(refusal) => {
            eprintln!("throttle-rc invite: {refusal}");
            refusal.kind.exit_code()
        }
    }
}

/// Resolve the browser leg: the RC env override first (`THROTTLE_RC_BROWSER`,
/// derived from the product identity — never a literal prefix), then the
/// platform's conventional openers. `None` means the host has no browser
/// path, which is the typed RFC 8628 deferral, not a silent fallback.
fn browser_command() -> Option<String> {
    let identity = throttle_rc::identity();
    if let Ok(command) = std::env::var(identity.env_var("BROWSER")) {
        if !command.trim().is_empty() {
            return Some(command);
        }
    }
    for candidate in ["xdg-open", "open"] {
        let found = std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|dir| dir.join(candidate).is_file())
        });
        if found {
            return Some(candidate.to_string());
        }
    }
    None
}

fn run_login(server: &str, invite: Option<String>, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    let Some(command) = browser_command() else {
        let refusal = login::LoginRefusal {
            kind: login::LoginRefusalKind::DeviceFlowDeferred,
            message: "no usable browser was found and the RFC 8628 pairing-code fallback is \
                      deferred to a later capability wave; set THROTTLE_RC_BROWSER to an opener \
                      command to log in from this host"
                .to_string(),
        };
        return render_login_failure(json, "login", &refusal);
    };
    match login::run(&paths, server, login::Browser::Command(command), invite) {
        Ok(receipt) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("signed in to {}", receipt.server);
                println!("user          {}", receipt.user_word_id);
                println!(
                    "organization  {} ({})",
                    receipt.organization_word_id, receipt.role
                );
                println!("session until {}", receipt.session_expires_at);
                println!("session file  {}", receipt.session_file);
            }
            exit::OK
        }
        Err(refusal) => render_login_failure(json, "login", &refusal),
    }
}

fn run_login_device_token_stdin(server: &str, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match login::run_device_token_stdin(&paths, server) {
        Ok(receipt) => render_device_token_login(receipt, json),
        Err(refusal) => render_login_failure(json, "login-device-token", &refusal),
    }
}

fn run_login_device_token_file(server: &str, path: &std::path::Path, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match login::run_device_token_file(&paths, server, path) {
        Ok(receipt) => render_device_token_login(receipt, json),
        Err(refusal) => render_login_failure(json, "login-device-token", &refusal),
    }
}

fn run_login_worker_bootstrap_stdin(server: &str, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match login::run_worker_bootstrap_stdin(&paths, server) {
        Ok(receipt) => render_worker_bootstrap(receipt, json),
        Err(refusal) => render_login_failure(json, "login-worker-bootstrap", &refusal),
    }
}

fn run_login_worker_bootstrap_file(server: &str, path: &std::path::Path, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match login::run_worker_bootstrap_file(&paths, server, path) {
        Ok(receipt) => render_worker_bootstrap(receipt, json),
        Err(refusal) => render_login_failure(json, "login-worker-bootstrap", &refusal),
    }
}

fn run_login_worker_bootstrap_source_refused(json: bool) -> i32 {
    let refusal = login::LoginRefusal {
        kind: login::LoginRefusalKind::Usage,
        message: "--worker-bootstrap requires --token-stdin or --token-file <path>; the token is never accepted in argv".to_string(),
    };
    render_login_failure(json, "login-worker-bootstrap", &refusal)
}

fn run_login_worker_bootstrap_sources_refused(json: bool) -> i32 {
    let refusal = login::LoginRefusal {
        kind: login::LoginRefusalKind::Usage,
        message: "--worker-bootstrap accepts exactly one token source: --token-stdin or --token-file <path>".to_string(),
    };
    render_login_failure(json, "login-worker-bootstrap", &refusal)
}

fn render_worker_bootstrap(receipt: login::WorkerBootstrapReceipt, json: bool) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        println!("bootstrapped RC worker at {}", receipt.server);
        println!("machine       {}", receipt.machine_id);
        println!(
            "standing      {} (until {})",
            receipt.standing_id, receipt.standing_expires_at
        );
        println!("session until {}", receipt.session_expires_at);
        println!("session file  {}", receipt.session_file);
    }
    exit::OK
}

fn run_login_token_argv_refused(json: bool) -> i32 {
    let refusal = login::LoginRefusal {
        kind: login::LoginRefusalKind::Usage,
        message: "--token is not accepted: provide the device token with --token-stdin or --token-file <path>; nothing was sent".to_string(),
    };
    render_login_failure(json, "login-device-token", &refusal)
}

fn render_device_token_login(receipt: login::DeviceTokenLoginReceipt, json: bool) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        println!("signed in with device token to {}", receipt.server);
        println!("profile       {}", receipt.profile);
        println!("token         {}", receipt.token_id);
        println!("session until {}", receipt.session_expires_at);
        println!("session file  {}", receipt.session_file);
    }
    exit::OK
}

/// `login --renew`: no browser, no issuer leg — the stored session is
/// extended in place on a fresh machine proof, or the refusal names what to
/// run instead. The receipt carries no bearer, only where it was rewritten.
fn run_login_renew(server: &str, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match login::run_renew(&paths, server) {
        Ok(receipt) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!("renewed session at {}", receipt.server);
                println!("user          {}", receipt.user_word_id);
                println!(
                    "organization  {} ({})",
                    receipt.organization_word_id, receipt.role
                );
                println!(
                    "session until {} (was {})",
                    receipt.session_expires_at, receipt.previous_expires_at
                );
                println!("session file  {}", receipt.session_file);
            }
            exit::OK
        }
        Err(refusal) => render_login_failure(json, "login-renew", &refusal),
    }
}

/// `login --machine`: no browser, no issuer leg, no stored session needed —
/// a FRESH session is minted under this machine's standing on a possession
/// proof of its enrolled key, or the refusal names the owner's grant command.
/// The receipt carries no bearer, only where it was written.
fn run_login_machine(server: &str, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match login::run_machine_mint(&paths, server) {
        Ok(receipt) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "minted a {} session at {}{}",
                    receipt.method,
                    receipt.server,
                    if receipt.replaced_session {
                        " (replaced the stored session)"
                    } else {
                        ""
                    }
                );
                println!("user          {}", receipt.user_word_id);
                println!(
                    "organization  {} ({})",
                    receipt.organization_word_id, receipt.role
                );
                println!("machine       {}", receipt.machine_id);
                println!("session until {}", receipt.session_expires_at);
                println!("session file  {}", receipt.session_file);
            }
            exit::OK
        }
        Err(refusal) => render_login_failure(json, "login-machine", &refusal),
    }
}

fn run_logout(server: &str, json: bool) -> i32 {
    let paths = throttle_rc::rc_paths();
    match login::run_logout(&paths, server) {
        Ok(receipt) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&receipt).unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                println!(
                    "logged out of {} (server acknowledged: {})",
                    receipt.server, receipt.server_revoked
                );
            }
            exit::OK
        }
        Err(refusal) => render_login_failure(json, "logout", &refusal),
    }
}

/// One failure document (or one stderr line) for a `studio` identity
/// command, and the kind's exit code. The `command` discriminator carries
/// ONLY the canonical command word — never the server URL or anything
/// user-supplied — and the server's typed `code` rides beside it so a script
/// branches on a token rather than on prose.
fn render_studio_failure(
    json: bool,
    command: &str,
    refusal: &studio_host::enroll::EnrollRefusal,
) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_string(&{
                let mut document = serde_json::json!({
                    "schema": format!("throttle-rc.studio-{command}"),
                    "version": 1,
                    "ok": false,
                    "kind": refusal.kind,
                    "code": refusal.code,
                    "message": refusal.message,
                });
                // Review round 6: the DEF-1308 attribution rides as typed
                // members, never only inside the sentence.
                if let Some(attribution) = &refusal.attribution {
                    document["attribution"] = serde_json::json!(attribution);
                }
                document
            })
            .unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        eprintln!("throttle-rc studio {command}: {}", refusal.text_line());
    }
    refusal.kind.exit_code()
}

/// Store the enrollment receipt and render it.
///
/// The receipt is written BEFORE anything is printed: a machine that was
/// enrolled but whose receipt did not land is a machine that will ask to be
/// enrolled again, and the operator would have been told it was done.
///
/// `method` is the mechanism THIS command used; `via` is what the receipt
/// records as having vouched for the key — the same thing, except for a
/// registration-key enrol of a machine the platform says was ALREADY
/// enrolled, where this machine does not know how that happened and says
/// so (`unrecorded`) rather than inventing it.
fn settle_enrollment(
    paths: &throttle_base::product::RuntimePaths,
    server: &str,
    host: &studio_host::enroll::HostDoc,
    machine_jkt: &str,
    method: studio_host::credential::EnrollVia,
    via: Option<studio_host::credential::EnrollVia>,
    json: bool,
) -> i32 {
    let (credential, path) =
        match studio_host::enroll::store_receipt(paths, server, host, machine_jkt, via) {
            Ok(stored) => stored,
            Err(refusal) => return render_studio_failure(json, "enroll", &refusal),
        };
    render_enrolled(server, &credential, &path, host.created, method, json)
}

/// Render a stored enrollment receipt: one `--json` document, or the text
/// block. Never a registration key — the receipt holds none, and nothing
/// here reads one.
fn render_enrolled(
    server: &str,
    credential: &studio_host::credential::HostCredential,
    path: &std::path::Path,
    created: Option<bool>,
    method: studio_host::credential::EnrollVia,
    json: bool,
) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "schema": "throttle-rc.studio-enroll",
                "version": 1,
                "ok": true,
                "method": method.as_str(),
                "via": credential.via_word(),
                "server": credential.server,
                "machine_id": credential.machine_id,
                "host_id": credential.host_id,
                "owner_user_word_id": credential.owner_user_word_id,
                "label": credential.label,
                "enrolled_at": credential.enrolled_at,
                "created": created,
                "credential_file": path.display().to_string(),
            }))
            .unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        if created == Some(false) {
            println!("this machine was already enrolled at {server}; nothing changed");
        } else {
            println!("enrolled this machine as a Studio Host of {server}");
        }
        println!("machine     {}", credential.machine_id);
        println!("label       {}", credential.label);
        println!("owner       {}", credential.owner_user_word_id);
        println!("enrolled    {}", credential.enrolled_at);
        println!("via         {}", credential.via_word());
        println!("receipt     {}", path.display());

        println!(
            "`throttle-rc studio host` can now run without a session, indefinitely. \
             Revoke it with `throttle-rc studio revoke`."
        );
    }
    exit::OK
}

/// `throttle-rc studio keys mint|list|revoke` (§8.7 "Registration keys").
///
/// All three are the OWNER's acts: the stored session for the server plus
/// this machine's proof, exactly as `studio hosts`. Every argument is
/// validated with the platform's own bounds before anything is sent. The
/// mint's answer is the only place a key's plaintext ever exists, so
/// `keys mint` prints it ONCE and says so; `list` and `revoke` never carry
/// one.
fn run_studio_keys(action: StudioKeysAction) -> i32 {
    use studio_host::enroll::{EnrollRefusal, EnrollRefusalKind};
    use studio_host::registration_key as keys;
    studio_host::install_crypto_provider();
    let paths = throttle_rc::rc_paths();
    let (command, server, json) = match &action {
        StudioKeysAction::Mint { server, json, .. } => ("keys-mint", server.clone(), *json),
        StudioKeysAction::List { server, json, .. } => ("keys-list", server.clone(), *json),
        StudioKeysAction::Revoke { server, json, .. } => ("keys-revoke", server.clone(), *json),
    };
    // Validated BEFORE the owner context is read, so a malformed invocation
    // is a usage error on this machine whatever its session state.
    let mint = match &action {
        StudioKeysAction::Mint {
            label,
            expires_in,
            no_expiry,
            max_uses,
            ..
        } => {
            let label = label
                .as_deref()
                .map_or(keys::DEFAULT_KEY_LABEL, str::trim)
                .to_owned();
            // A finite expiry unless a human said otherwise (the unified
            // device-auth spec §6.3): 90 days by default, none only with the
            // explicit `--no-expiry` (clap refuses it beside `--expires-in`).
            let expires_in_secs = match expires_in.as_deref().map(keys::parse_expires_in) {
                Some(Err(refusal)) => return render_studio_failure(json, command, &refusal),
                Some(Ok(secs)) => Some(secs),
                None if *no_expiry => None,
                None => Some(keys::DEFAULT_EXPIRES_IN_SECS),
            };
            let max_uses = match max_uses.map(keys::validate_max_uses) {
                Some(Err(refusal)) => return render_studio_failure(json, command, &refusal),
                Some(Ok(uses)) => Some(uses),
                None => None,
            };
            if let Err(refusal) = throttle_platform::repo::studio_registration_keys::validate_mint(
                &label,
                expires_in_secs,
                *no_expiry,
                max_uses,
            ) {
                return render_studio_failure(
                    json,
                    command,
                    &EnrollRefusal::coded(
                        EnrollRefusalKind::Usage,
                        "registration_key_mint_invalid",
                        refusal.to_string(),
                    ),
                );
            }
            Some(keys::MintRequest {
                label,
                expires_in_secs,
                no_expiry: *no_expiry,
                max_uses,
            })
        }
        _ => None,
    };
    let (server, session, machine) = match studio_owner_context(
        &paths,
        server,
        "minting, listing and revoking registration keys",
    ) {
        Ok(context) => context,
        Err(refusal) => return render_studio_failure(json, command, &refusal),
    };
    let http = match studio_host::enroll::http_client() {
        Ok(http) => http,
        Err(refusal) => return render_studio_failure(json, command, &refusal),
    };
    match action {
        StudioKeysAction::Mint { .. } => {
            let Some(request) = mint else {
                return exit::OPERATIONAL;
            };
            match keys::mint_key(&http, &server, &machine, &session, &request) {
                Ok(minted) => render_minted_key(&server, &minted, json),
                Err(refusal) => render_studio_failure(json, command, &refusal),
            }
        }
        StudioKeysAction::List { scope, .. } => {
            // clap's `value_parser` refused anything else.
            let scope = if scope == "organization" {
                keys::KeysScope::Organization
            } else {
                keys::KeysScope::Own
            };
            match keys::list_keys(&http, &server, &machine, &session, scope) {
                Ok(doc) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "schema": "throttle-rc.studio-keys-list",
                                "version": 1,
                                "ok": true,
                                "server": server,
                                "scope": if scope == keys::KeysScope::Organization {
                                    "organization"
                                } else {
                                    "self"
                                },
                                "keys": doc.keys,
                                "truncated": doc.truncated,
                            }))
                            .unwrap_or_else(|_| "{}".to_owned())
                        );
                    } else {
                        print!("{}", keys::render_keys_table(&doc, &server));
                    }
                    exit::OK
                }
                Err(refusal) => render_studio_failure(json, command, &refusal),
            }
        }
        StudioKeysAction::Revoke { id, .. } => {
            match keys::revoke_key(&http, &server, &machine, &session, &id) {
                Ok(row) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string(&serde_json::json!({
                                "schema": "throttle-rc.studio-keys-revoke",
                                "version": 1,
                                "ok": true,
                                "server": server,
                                "key": row,
                            }))
                            .unwrap_or_else(|_| "{}".to_owned())
                        );
                    } else {
                        if row.already_revoked == Some(true) {
                            println!(
                                "registration key {} (\"{}\") was already revoked; the first \
                                 revocation stands",
                                row.key_prefix, row.label
                            );
                        } else {
                            println!(
                                "revoked registration key {} (\"{}\")",
                                row.key_prefix, row.label
                            );
                        }
                        println!(
                            "No FUTURE enrolment is admitted with it. Machines already enrolled \
                             with it stay enrolled — revoke those with `throttle-rc studio \
                             revoke --id <host> --server {server}` or from the console's \
                             machines list."
                        );
                    }
                    exit::OK
                }
                Err(refusal) => render_studio_failure(json, command, &refusal),
            }
        }
    }
}

/// The ONE place a registration key's plaintext is printed: `keys mint`'s
/// answer, once, with the sentence that says so.
fn render_minted_key(
    server: &str,
    minted: &studio_host::registration_key::RegistrationKeyDoc,
    json: bool,
) -> i32 {
    let key = minted.key.as_deref().unwrap_or_default();
    if json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "schema": "throttle-rc.studio-keys-mint",
                "version": 1,
                "ok": true,
                "server": server,
                "key": minted,
                "note": studio_host::registration_key::SHOWN_ONCE,
            }))
            .unwrap_or_else(|_| "{}".to_owned())
        );
        return exit::OK;
    }
    println!(
        "minted registration key {} (\"{}\") at {server}",
        minted.key_prefix, minted.label
    );
    println!(
        "uses        {}",
        minted
            .max_uses
            .map_or_else(|| "unbounded".to_owned(), |max| format!("at most {max}"))
    );
    println!(
        "expires     {}",
        minted.expires_at.as_deref().unwrap_or("never")
    );
    println!();
    println!("{key}");
    println!();
    println!("{}", studio_host::registration_key::SHOWN_ONCE);
    println!("Enrol a machine with it in one command — put the key in a file only you can read");
    println!(
        "(paste it, then Ctrl-D): {}",
        studio_host::registration_key::KEY_FILE_RECIPE
    );
    println!(
        "    throttle-rc studio init --server {server} --yes --registration-key-file \
         ~/.throttle-rc-registration-key"
    );
    println!("and remove the file once the machine is enrolled.");
    // The custody forms, and the CI-only environment path (the unified
    // device-auth spec §4.2/§6.3; review round 1: never promise the env form
    // keeps a typed key out of shell history).
    println!("{}", studio_host::registration_key::ENV_CUSTODY);
    println!(
        "Anyone holding it can enrol machines as you until it is revoked: `throttle-rc studio \
         keys revoke {} --server {server}`.",
        minted.id
    );
    exit::OK
}

/// `throttle-rc studio enroll <server> [--label <text>] [--with-session |
/// --registration-key-file <path> | --registration-key-stdin] [--new-key]`.
///
/// Default is the PAIRING code: this machine proves its own key, prints a
/// code, and waits for a human to approve it in a console. `--with-session`
/// is for the operator who is already logged in on this machine and would
/// rather not carry a code between screens; when no session is stored it
/// runs the login ceremony ONCE, inline, and then enrols.
///
/// The three paths are chosen by FLAG (or, for the registration key, by the
/// THROTTLE_RC_REGISTRATION_KEY environment form) and each says which it
/// used (`method` in `--json`, `via` in the receipt). None falls back to
/// another: a silent fall back from pairing to a session would be the
/// machine borrowing a human's authority again without anyone deciding to,
/// and a refused registration key that quietly opened a pairing would print
/// a code nobody asked for.
///
/// `new_key` is the operator saying "yes, make this a different machine" for
/// a data root whose stored receipt does not bind the key on disk — the key
/// is gone (review round 5) or it is a different key (review round 6).
/// Without it both states are refused, because this command would otherwise
/// enrol a key the receipt never named and overwrite the receipt on top of
/// it, while the surfaces that sent operators here all promised a refusal.
fn run_studio_enroll(
    server: &str,
    label: Option<String>,
    with_session: bool,
    new_key: bool,
    registration_key: Option<studio_host::registration_key::RegistrationKeySecret>,
    json: bool,
) -> i32 {
    use studio_host::enroll::{self, EnrollRefusal, EnrollRefusalKind};

    studio_host::install_crypto_provider();
    let paths = throttle_rc::rc_paths();
    let server = match enroll::validate_server(server) {
        Ok(server) => server,
        Err(refusal) => return render_studio_failure(json, "enroll", &refusal),
    };
    // The label bound is the platform's (`repo::studio_hosts::MAX_LABEL_CHARS`),
    // checked here so a too-long label is a usage error on this machine
    // rather than a round trip.
    let label = label.unwrap_or_else(studio_host::credential::default_label);
    let label = label.trim().to_owned();
    if label.is_empty() {
        eprintln!("throttle-rc studio enroll: --label must not be blank");
        return exit::USAGE;
    }
    if label.chars().count() > throttle_platform::repo::studio_hosts::MAX_LABEL_CHARS {
        eprintln!(
            "throttle-rc studio enroll: --label is {} characters; the bound is {}",
            label.chars().count(),
            throttle_platform::repo::studio_hosts::MAX_LABEL_CHARS
        );
        return exit::USAGE;
    }
    // The platform's character rule, mirrored (review round 3) so a label a
    // server would refuse is a usage error here instead of a round trip. A
    // label is read off the approver's dialog and printed into other
    // people's terminals, so a newline or an escape sequence in it forges
    // what they see.
    if label.chars().any(char::is_control)
        || label
            .chars()
            .any(|c| throttle_platform::repo::studio_hosts::BIDI_FORMAT_CHARS.contains(&c))
    {
        eprintln!(
            "throttle-rc studio enroll: --label carries a control or bidirectional format \
             character; a label is rendered in an approval dialog and in terminals, so it must \
             be plain text"
        );
        return exit::USAGE;
    }
    // A receipt whose KEY is not the key on disk is a machine whose identity
    // moved out from under it — whether the key is GONE (review round 5) or
    // merely DIFFERENT (review round 6). Both states cost the same thing:
    // the enrolment below binds whatever key `load_or_create` yields, that
    // key's `machine_id_for(deployment, jkt)` is a DIFFERENT machine, and
    // `credential::store` overwrites the receipt — so the old host row stays
    // enrolled and un-revoked under the same hostname label and, if the old
    // key still exists anywhere, still able to dial.
    //
    // Round 5 guarded only the ABSENT half (`!key_path(..).exists()`), which
    // left the mismatch arm walking straight past it, although the
    // `KeyMismatch` remedy, this flag's own help and the runbook all promise
    // the refusal for both. The question is not "is there a key file" but
    // "does the receipt bind the key on disk", which is exactly what
    // `HostCredential::binds_key` answers, so ask THAT.
    if !new_key {
        if let Ok(existing) = studio_host::credential::load(&paths, Some(&server)) {
            // `load_or_create` only when the file IS there, so asking the
            // question never mints the key the refusal is about (the same
            // order `tunnel_client::load_identity` uses).
            let on_disk = machine_key::key_path(&paths)
                .exists()
                .then(|| machine_key::MachineKey::load_or_create(&paths).ok())
                .flatten()
                .map(|key| key.jkt_b64url());
            // A version-1 receipt carries no thumbprint, so `binds_key`
            // answers `None` and the question is UNANSWERABLE offline. An
            // unanswerable binding is not a refusal: it is the state an
            // older build left behind, and refusing it would strand a
            // machine that is very probably fine. Only a measured `false`,
            // or a key that is not there at all, refuses.
            let state = match on_disk.as_deref() {
                None => Some(format!(
                    "the machine key it was issued for is GONE ({path}). Enrolling now MINTS a \
                     fresh key",
                    path = machine_key::key_path(&paths).display(),
                )),
                Some(jkt) => match existing.binds_key(jkt) {
                    Some(false) => Some(format!(
                        "the machine key on disk (thumbprint {jkt}) is NOT the key it was issued \
                         for (thumbprint {receipt}). Enrolling now enrols the key on disk",
                        receipt = existing
                            .machine_jkt
                            .as_deref()
                            .unwrap_or("unrecorded")
                            .to_owned(),
                    )),
                    Some(true) | None => None,
                },
            };
            if let Some(what) = state {
                // What the refusal SAYS about the old row is measured, not
                // assumed (review round 7). This sentence used to assert
                // "the old row stays enrolled and un-revoked" and prescribe
                // a revoke unconditionally — including on the one path the
                // product's own revoked-machine remedies send an operator
                // down, where `studio revoke` has already revoked the row
                // (and, for a self-revoke, ended the owner session that
                // prescribed revoke would need). The refusal is right; the
                // fact it stated was false and the step it named was
                // impossible.
                let host = &existing.host_id;
                let already_revoked = studio_host::measured_revoked_here(&paths, &server);
                let consequence = if already_revoked {
                    format!(
                        "and a different key is a NEW MACHINE: a new machine id, a new host row \
                         and a new stored login session. This machine has already MEASURED host \
                         {host} at {server} as revoked, so there is nothing left to revoke — run \
                         this again with `--new-key`"
                    )
                } else {
                    format!(
                        "and a different key is a NEW MACHINE: a new machine id, a new host row \
                         and a new stored login session, while the old row stays enrolled and \
                         un-revoked — and if the old key still exists anywhere it can still \
                         dial. First revoke the old row (`throttle-rc studio revoke --id {host}` \
                         from an owner session, or Revoke `{machine}` in the console), then run \
                         this again with `--new-key`",
                        machine = existing.machine_id,
                    )
                };
                return render_studio_failure(
                    json,
                    "enroll",
                    &EnrollRefusal::new(
                        EnrollRefusalKind::Refused,
                        format!(
                            "this machine holds an enrollment receipt for Studio Host {host} \
                             (machine {machine}) at {server}, and {what}, {consequence}",
                            machine = existing.machine_id,
                        ),
                    ),
                );
            }
        }
    }
    // The REGISTRATION KEY path (§8.7): one request, no code, no human. It
    // runs AFTER the receipt guard above, so a key never re-keys a machine
    // behind the operator's back any more than pairing does.
    if let Some(key) = registration_key.as_ref() {
        return match studio_host::registration_key::enroll_this_machine(
            &paths, &server, &label, key,
        ) {
            Ok(enrolled) => render_enrolled(
                &server,
                &enrolled.credential,
                &enrolled.path,
                enrolled.created,
                studio_host::credential::EnrollVia::RegistrationKey,
                json,
            ),
            Err(refusal) => render_studio_failure(json, "enroll", &refusal),
        };
    }
    // Minted on first use: for a machine that has never logged in, THIS is
    // the act that gives it an identity.
    let machine = match machine_key::MachineKey::load_or_create(&paths) {
        Ok(machine) => machine,
        Err(refusal) => {
            let kind = match refusal {
                machine_key::KeyRefusal::Io { .. } => EnrollRefusalKind::Operational,
                _ => EnrollRefusalKind::Refused,
            };
            return render_studio_failure(
                json,
                "enroll",
                &EnrollRefusal::new(kind, refusal.to_string()),
            );
        }
    };
    let http = match enroll::http_client() {
        Ok(http) => http,
        Err(refusal) => return render_studio_failure(json, "enroll", &refusal),
    };

    if with_session {
        let session = match session::load(&paths, &server) {
            Ok(session) => session,
            // The ONE-TIME login: the operator asked for the session path on
            // a machine with no session, so the ceremony runs here rather
            // than refusing with an instruction to run a command and then
            // this one again. It happens once, ever — the enrollment that
            // follows is what the daemon uses from then on.
            Err(_) => {
                let Some(command) = browser_command() else {
                    return render_studio_failure(
                        json,
                        "enroll",
                        &EnrollRefusal::new(
                            EnrollRefusalKind::Refused,
                            format!(
                                "`--with-session` needs a session for {server} and none is \
                                 stored, and no browser opener was found to make one (set \
                                 THROTTLE_RC_BROWSER); run `throttle-rc studio enroll {server}` \
                                 without the flag to pair with a code instead"
                            ),
                        ),
                    );
                };
                eprintln!(
                    "throttle-rc studio enroll: no session for {server} — signing in once so \
                     this machine can enrol itself"
                );
                if let Err(refusal) =
                    login::run(&paths, &server, login::Browser::Command(command), None)
                {
                    return render_studio_failure(
                        json,
                        "enroll",
                        &EnrollRefusal::new(
                            match refusal.kind {
                                login::LoginRefusalKind::Usage => EnrollRefusalKind::Usage,
                                login::LoginRefusalKind::Operational => {
                                    EnrollRefusalKind::Operational
                                }
                                _ => EnrollRefusalKind::Refused,
                            },
                            refusal.message,
                        ),
                    );
                }
                match session::load(&paths, &server) {
                    Ok(session) => session,
                    Err(refusal) => {
                        return render_studio_failure(
                            json,
                            "enroll",
                            &EnrollRefusal::new(
                                EnrollRefusalKind::Operational,
                                format!("the sign-in completed but stored no session: {refusal}"),
                            ),
                        )
                    }
                }
            }
        };
        return match enroll::enroll_with_session(&http, &server, &machine, &session, &label) {
            Ok(host) => settle_enrollment(
                &paths,
                &server,
                &host,
                &machine.jkt_b64url(),
                studio_host::credential::EnrollVia::Session,
                Some(studio_host::credential::EnrollVia::Session),
                json,
            ),
            Err(refusal) => render_studio_failure(json, "enroll", &refusal),
        };
    }

    let (opened, answered_by) = enroll::open_pairing(&http, &server, &machine, &label);
    let opened = match opened {
        Ok(opened) => opened,
        // A pairing for THIS key is already open (review round 3 made this
        // branch real; the token existed with no reader). The platform
        // holds one pending enrollment per key on purpose, so a second
        // `studio enroll` while the first is still waiting is not a fault
        // to retry — the code the first run printed is still the live one.
        Err(refusal) if refusal.is(enroll::REFUSAL_ENROLLMENT_PENDING) => {
            return render_studio_failure(
                json,
                "enroll",
                &EnrollRefusal::coded(
                    EnrollRefusalKind::Refused,
                    enroll::REFUSAL_ENROLLMENT_PENDING,
                    enroll::pending_sentence(&refusal.message, answered_by.as_deref()),
                ),
            )
        }
        Err(refusal) => return render_studio_failure(json, "enroll", &refusal),
    };
    // The instruction goes to stderr in BOTH modes: `--json` keeps stdout to
    // one document, and a human watching a `--json` run still needs the code.
    let path = opened
        .verification_path
        .as_deref()
        .unwrap_or("/workspaces/machines");
    eprintln!(
        "Open {server}{path} while signed in and enter the code {} (expires in {} minutes)",
        opened.user_code,
        opened.approval_window().as_secs() / 60,
    );
    let sleeper = |pause: std::time::Duration| std::thread::sleep(pause);
    let mut progress = |line: &str| eprintln!("throttle-rc studio enroll: {line}");
    match enroll::wait_for_approval(&http, &server, &machine, &opened, &sleeper, &mut progress) {
        Ok(enroll::Approval::Approved(host)) => settle_enrollment(
            &paths,
            &server,
            &host,
            &machine.jkt_b64url(),
            studio_host::credential::EnrollVia::Pairing,
            Some(studio_host::credential::EnrollVia::Pairing),
            json,
        ),
        // The platform no longer KNOWS this enrollment (review round 4). The
        // word on the wire is the no-oracle 404 `studio_enrollment_unknown`;
        // the pending store is process memory, so it covers "expired
        // unapproved", "already spent" and "forgotten by another process".
        // Since DEF-1308's attribution work the sentence also names WHICH
        // process opened the code and which answered unknown, read from the
        // platform's `x-throttle-studio-enrollment-store` header: two
        // different ids are the open and the poll reaching two processes.
        Ok(enroll::Approval::Forgotten {
            opened_by,
            answered_by,
            elapsed_s,
            lifetime_s,
        }) => {
            // Review round 6: its own kind, the platform's token as `code`
            // and the four attribution members typed — this used to render
            // as `kind: expired, code: null`, identical to an aged-out code
            // except for the prose.
            let sentence = enroll::forgotten_sentence(
                &opened.user_code,
                &server,
                opened_by.as_deref(),
                answered_by.as_deref(),
                elapsed_s,
                lifetime_s,
            );
            render_studio_failure(
                json,
                "enroll",
                &EnrollRefusal::forgotten(
                    enroll::PairingAttribution {
                        opened_by,
                        answered_by,
                        elapsed_s,
                        lifetime_s,
                    },
                    sentence,
                ),
            )
        }
        // The code reached its stated lifetime with nobody approving it —
        // the platform answered `pending` to the end of the window, or the
        // no-oracle 404 once the code had aged out (review round 3: the
        // latter is the NORMAL end, because the platform purges at the TTL
        // this window equals). This is the terminal line of every
        // unapproved pairing; "no longer knows" is reserved for an entry
        // lost INSIDE its lifetime.
        Ok(enroll::Approval::Expired) => render_studio_failure(
            json,
            "enroll",
            &EnrollRefusal::new(
                EnrollRefusalKind::Expired,
                format!(
                    "nobody approved the pairing code {} within its {}-minute window; run \
                     `throttle-rc studio enroll {server}` again for a fresh code",
                    opened.user_code,
                    opened.approval_window().as_secs() / 60,
                ),
            ),
        ),
        // A human DID approve and the platform refused (review round 3).
        // The platform's own reason and sentence, verbatim, with the remedy
        // that reason actually has — never "expired, run it again", which
        // for a revoked key or a machine owned by somebody else is a loop
        // with a false cause.
        Ok(enroll::Approval::Refused { reason, detail }) => {
            let remedy = enroll::refused_approval_remedy(&reason, &server);
            render_studio_failure(
                json,
                "enroll",
                &EnrollRefusal::coded(
                    EnrollRefusalKind::Refused,
                    reason,
                    format!(
                        "the pairing code {} was approved and the platform then refused it: \
                         {detail}. {remedy}",
                        opened.user_code
                    ),
                ),
            )
        }
        Err(refusal) => render_studio_failure(json, "enroll", &refusal),
    }
}

/// Everything the two session-authenticated commands need: the server, the
/// stored session for it, and this machine's key to sign the proof with.
fn studio_owner_context(
    paths: &throttle_base::product::RuntimePaths,
    server: Option<String>,
    act: &str,
) -> Result<
    (String, session::SessionRef, machine_key::MachineKey),
    studio_host::enroll::EnrollRefusal,
> {
    use studio_host::enroll::{EnrollRefusal, EnrollRefusalKind};
    let server = studio_host::enroll::resolve_server(paths, server.as_deref())?;
    let session = session::load(paths, &server).map_err(|refusal| {
        EnrollRefusal::new(
            EnrollRefusalKind::Refused,
            format!(
                "{refusal}; {act} is a HUMAN's act and needs a session (`throttle-rc login \
                 {server}`) — only `studio host` runs without one"
            ),
        )
    })?;
    let machine = machine_key::MachineKey::load_or_create(paths).map_err(|refusal| {
        EnrollRefusal::new(EnrollRefusalKind::Operational, refusal.to_string())
    })?;
    Ok((server, session, machine))
}

/// `throttle-rc studio hosts [--server <url>] [--scope self|organization] [--json]`.
fn run_studio_hosts(server: Option<String>, scope: &str, json: bool) -> i32 {
    use studio_host::enroll::HostsScope;
    studio_host::install_crypto_provider();
    // clap's `value_parser` already refused anything else, so this cannot
    // silently fall back to `self` — a near miss that quietly answered "your
    // own machines" would tell an org owner their organization holds only
    // the machines they enrolled, which is the one false negative a kill
    // switch cannot afford.
    let scope = if scope == "organization" {
        HostsScope::Organization
    } else {
        HostsScope::Own
    };
    let paths = throttle_rc::rc_paths();
    let (server, session, machine) =
        match studio_owner_context(&paths, server, "listing and revoking machines") {
            Ok(context) => context,
            Err(refusal) => return render_studio_failure(json, "hosts", &refusal),
        };
    let http = match studio_host::enroll::http_client() {
        Ok(http) => http,
        Err(refusal) => return render_studio_failure(json, "hosts", &refusal),
    };
    match studio_host::enroll::list_hosts(&http, &server, &machine, &session, scope) {
        Ok(page) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "schema": "throttle-rc.studio-hosts",
                        "version": 1,
                        "ok": true,
                        "server": server,
                        "scope": if scope == HostsScope::Organization { "organization" } else { "self" },
                        "hosts": page.hosts,
                        // Review round 4: the platform stamps this and the
                        // client used to discard it, so a script reading
                        // `hosts` alone took a page for the whole set.
                        "truncated": page.truncated,
                    }))
                    .unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                print!(
                    "{}",
                    studio_host::enroll::render_hosts_table(&page, &server)
                );
            }
            exit::OK
        }
        Err(refusal) => render_studio_failure(json, "hosts", &refusal),
    }
}

/// `throttle-rc studio revoke [--id <host>] [--server <url>] [--json]`.
///
/// The local receipt is deliberately KEPT on success. It holds no secret and
/// it is the only record on this machine of what this machine thought it
/// was; deleting it would leave a Host that exits 3 with no way for its
/// operator to see which host row it had been.
fn run_studio_revoke(id: Option<String>, server: Option<String>, json: bool) -> i32 {
    use studio_host::enroll::{EnrollRefusal, EnrollRefusalKind};
    studio_host::install_crypto_provider();
    let paths = throttle_rc::rc_paths();
    let (server, session, machine) =
        match studio_owner_context(&paths, server, "listing and revoking machines") {
            Ok(context) => context,
            Err(refusal) => return render_studio_failure(json, "revoke", &refusal),
        };
    // WHICH machine this revoke is about — decided by IDENTITY, not by flag
    // shape (review round 6).
    //
    // Round 2 read `id.is_none()` as "this machine", which is true of the
    // default and false of the form every remedy in this codebase prints:
    // the `KeyGone`/`KeyMismatch` remedies and the runbook both hand the
    // operator `throttle-rc studio revoke --id <host>` built from THIS
    // machine's own receipt. Down that path the success epilogue said "This
    // machine's own enrollment is untouched" about the row it had just
    // ended, and — worse — the round-5 state write was skipped, so the very
    // next `studio host --check` answered `ok: true`, `revocation: unknown
    // — not measured here` and exit 0 for a machine that can never dial
    // again. That is the invented-usable verdict round 5 existed to remove,
    // reachable through the documented flag.
    //
    // So the receipt is loaded whatever `--id` says, and the revoke is a
    // SELF revoke when the target is this machine's own row.
    let receipt = studio_host::credential::load(&paths, Some(&server)).ok();
    let mut own_receipt = None;
    let host_id = match id {
        Some(id) => {
            if receipt.as_ref().is_some_and(|c| c.host_id == id) {
                own_receipt = receipt.clone();
            }
            id
        }
        None => match receipt.clone().ok_or(()) {
            Ok(credential) => {
                let host_id = credential.host_id.clone();
                // Kept for the state write below (review round 5): a
                // successful self-revoke IS a measurement of this machine's
                // revocation, and `--check`/`doctor` read that out of the
                // Host's state file.
                own_receipt = Some(credential);
                host_id
            }
            Err(()) => {
                let refusal = studio_host::credential::load(&paths, Some(&server))
                    .err()
                    .map_or_else(|| "no receipt".to_owned(), |refusal| refusal.to_string());
                return render_studio_failure(
                    json,
                    "revoke",
                    &EnrollRefusal::new(
                        EnrollRefusalKind::Usage,
                        format!(
                            "no `--id` was given and this machine holds no enrollment receipt \
                             for {server} to revoke ({refusal}); run `throttle-rc studio hosts` \
                             to see the ids"
                        ),
                    ),
                );
            }
        },
    };
    // ONE source for both the epilogue's words and the state write: the
    // target IS this machine's row, however the caller named it.
    let self_revoke = own_receipt.is_some();
    let http = match studio_host::enroll::http_client() {
        Ok(http) => http,
        Err(refusal) => return render_studio_failure(json, "revoke", &refusal),
    };
    match studio_host::enroll::revoke_host(&http, &server, &machine, &session, &host_id) {
        Ok(host) => {
            // The measurement this CLI just made, written where `--check`
            // and `doctor` look (review round 5). Before it, the documented
            // Rollback step left `--check` answering `ok: true` / exit 0 and
            // `doctor` ok for a machine that can never dial again, because
            // only a RUNNING Host ever wrote a `refused` state. Skipped
            // when a Host holds the lock: it measures the same fact itself
            // within one ping and owns the file.
            if let Some(receipt) = own_receipt.as_ref() {
                studio_host::record_self_revocation(
                    &paths,
                    &server,
                    &receipt.host_id,
                    &receipt.owner_user_word_id,
                    &receipt.machine_id,
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "schema": "throttle-rc.studio-revoke",
                        "version": 1,
                        "ok": true,
                        "server": server,
                        "host": host,
                    }))
                    .unwrap_or_else(|_| "{}".to_owned())
                );
            } else {
                if host.already_revoked == Some(true) {
                    println!(
                        "{:?} ({}) was already revoked at {}; the first revocation stands and \
                         nothing was written",
                        host.label, host.machine_word_id, server
                    );
                } else {
                    println!(
                        "revoked {:?} ({}) at {}",
                        host.label, host.machine_word_id, server
                    );
                }
                match &host.revoked_at {
                    Some(at) => println!("revoked at  {at}"),
                    None => println!("revoked at  (the server served no timestamp)"),
                }
                // NOT "enrol it again". The platform refuses to enrol a
                // revoked Studio Host (409 `host_revoked`, "nothing was
                // changed") from either the pairing approval or the session
                // alternative, and there is no un-revoke path anywhere yet,
                // so sending an operator to the enroll command here would
                // send them to a typed refusal with no remedy.
                //
                // WHICH machine, though (review round 2). `--id` names any
                // host this caller may revoke, and the epilogue was written
                // for the self-revoke: it said "This machine's key" about a
                // machine that is not this one, and named an enroll command
                // for a server this machine is still perfectly enrolled at.
                if self_revoke {
                    println!(
                        "its tunnel closes within one ping. This machine's key cannot be \
                         enrolled again while the row is revoked: `throttle-rc studio enroll \
                         {server}` answers `host_revoked` until an un-revoke exists."
                    );
                    // The other half of the kill switch, said out loud
                    // (review round 2): `throttle-rc login` binds this
                    // machine's session to the SAME key the Host dials with,
                    // so revoking the host ends that session in the same
                    // transaction. An operator whose next command answered
                    // 401 with no warning would reasonably think something
                    // broke.
                    println!(
                        "This machine's stored login session was bound to that same key and is \
                         revoked with it: run `throttle-rc login {server}` before the next \
                         command that needs one."
                    );
                } else {
                    println!(
                        "its tunnel closes within one ping. That machine's key cannot be \
                         enrolled again while the row is revoked: running `throttle-rc studio \
                         enroll {server}` ON {:?} ({}) answers `host_revoked` until an \
                         un-revoke exists. This machine's own enrollment is untouched.",
                        host.label, host.machine_word_id,
                    );
                }
            }
            exit::OK
        }
        Err(refusal) => render_studio_failure(json, "revoke", &refusal),
    }
}

/// One failure document (or one stderr line), and the kind's exit code. The
/// `command` discriminator carries ONLY the canonical command word — never
/// the server URL or anything user-supplied.
fn render_login_failure(json: bool, command: &str, refusal: &login::LoginRefusal) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_string(&serde_json::json!({
                "schema": format!("throttle-rc.{command}"),
                "version": 1,
                "ok": false,
                "kind": refusal.kind,
                "message": refusal.message,
            }))
            .unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        eprintln!("throttle-rc {command}: {refusal}");
    }
    refusal.kind.exit_code()
}

fn render_state(state: &status::AgentState) -> String {
    match state {
        status::AgentState::Running { pid } => format!("running (pid {pid})"),
        status::AgentState::Stopped => "stopped".to_owned(),
    }
}

fn run_doctor(json: bool, studio_config: Option<PathBuf>) -> i32 {
    let identity = throttle_rc::identity();
    let paths = throttle_rc::rc_paths();
    let production = throttle_rc::production_paths();

    // The ports the candidate would actually bind: its configuration when it
    // has one, its reserved defaults otherwise. A doctor that only ever
    // compared the two constant tables could not fail.
    let configured = agent::resolve(paths.clone(), identity, &[])
        .map(|resolved| resolved.ports)
        .unwrap_or_else(|_| identity.default_ports.all().to_vec());

    let checks = vec![
        doctor::check_rc_runtime_paths(&paths, identity),
        doctor::check_port_disjointness(
            &configured,
            &throttle_rc::PRODUCTION_IDENTITY.default_ports.all(),
        ),
        doctor::check_agent_liveness(doctor::read_pidfile(&paths)),
        doctor::check_platform_contract(
            identity,
            throttle_platform::RC_DATABASE_NAME,
            throttle_platform::GRADUATED_DATABASE_NAME,
            throttle_platform::migrate::compiled_max_version(),
        ),
        doctor::check_production_coexistence(
            &paths,
            &production,
            doctor::read_pidfile(&production).lock_owner,
        ),
        doctor::check_codex_client_attachment(&throttle_rc::attach::codex::read_attachment(
            &throttle_rc::attach::codex::codex_home(&paths),
            &throttle_rc::attach::codex::provider_id(identity),
            &throttle_rc::attach::codex::profile_name(identity),
        )),
        doctor::check_deepseek_client_attachment(&throttle_rc::attach::deepseek::read_attachment(
            &throttle_rc::attach::deepseek::deepseek_home(&paths),
            &identity.env_var(throttle_rc::attach::deepseek::TOKEN_ENV_SUFFIX),
        )),
    ];

    // Phase 1.2-W: the committed `.throttle/` checks, read from the directory
    // the operator is standing in. `doctor` outside a checkout is a normal
    // thing to do, so these report inapplicability rather than a fault.
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let workspace = doctor::observe_workspace(&cwd);
    let mut checks = checks;
    checks.push(doctor::check_repository_identity(&workspace));
    checks.push(doctor::check_workspace_manifest(&workspace));
    checks.push(doctor::check_throttle_dir_ownership(&workspace));

    // Phase 1.2-E: the edge cache, verified against the pinned keys.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    checks.push(doctor::check_edge_cache(&paths, now));
    // lanes2 E4 (INT-14): the economics coverage read the agent publishes.
    checks.push(doctor::check_economics_coverage(
        &paths,
        u64::try_from(now).unwrap_or(0).saturating_mul(1_000),
    ));
    // Throttle Studio: the Host's config, this machine's §8.7 ENROLLMENT
    // receipt and key (never a session — the Host reads none), the
    // revocation word only as the Host last MEASURED it, the socket
    // allowlist, and its last state. This comment described the retired
    // eight-hour session until review round 4: round 3 rewrote the callee's
    // own doc and left the call site asserting the shape the whole wave
    // exists to remove.
    // `--studio-config` for a machine set up with `init --config <path>`:
    // without it this check read only the default path and called such a
    // machine "not configured", prescribing an `init` that writes a second
    // config (review round 7).
    let studio_host_observation = studio_host::observe(&paths, now, studio_config);
    checks.push(doctor::check_studio_host(&studio_host_observation));
    // Alignment contract A1: which lane sources resolve on this machine —
    // the lanes harness's projection, the lane contract, each terminals.json
    // root, and whether the legacy coder-launch fallback is what the Host
    // reads. Only with a loaded config; a machine without one has no
    // sources to name.
    if let Some(Ok(config)) = &studio_host_observation.config {
        checks.push(doctor::check_studio_host_sources(
            &studio_host::observe_sources(config, now),
        ));
        // Phase 4: whether this machine can answer the Side Menu's reads at
        // all. `git`, `rg` and `/proc/net/tcp` are what Changes/Diff, a
        // content Search and Services are DEFINED in terms of; a Host
        // missing one serves a tab that refuses every click, and the Host
        // will not substitute something that answers a different question.
        // Same gate as the sources check: only with a loaded config, because
        // a machine that hosts no studio serves no read.
        checks.push(doctor::check_studio_host_readers(
            &studio_host::readers::observe(),
        ));
    }
    // W1 per-user integrations: `integration-custody` (every configured KEK
    // resolves from its NAMED env and its recorded verifier opens under those
    // bytes) and `integration-google-issuer` (the login-issuer precondition
    // `google` needs). Gathered by `server::observe_integrations` — a
    // read-only probe of `integrations.kek_verifiers` on a throwaway runtime
    // — and inapplicable-with-reason when there is no `server.toml` or no
    // `[platform.integrations]` table on this host.
    // W6 adds two OPERATIONAL checks over the same observation: whether this
    // server may act as `throttle_rc_custody_maint` (operator gate O-G4,
    // without which the custody sweeps refuse) and whether the lease route
    // answers this machine at all.
    let integrations = server::observe_integrations(&paths);
    checks.push(doctor::check_integration_custody(&integrations.custody));
    checks.push(doctor::check_integration_google_issuer(
        &integrations.issuer,
    ));
    checks.push(doctor::check_integration_custody_role(
        &integrations.maint_role,
    ));
    checks.push(doctor::check_integrations_lease(&integrations.lease));
    let doc = doctor::document(identity.app_name, checks);
    if json {
        println!(
            "{}",
            serde_json::to_string(&doc).unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        for check in &doc.checks {
            println!(
                "{} {:<26} {}",
                if check.ok { "ok  " } else { "FAIL" },
                check.name,
                check.detail
            );
        }
    }
    if doc.ok {
        exit::OK
    } else {
        exit::UNHEALTHY
    }
}
