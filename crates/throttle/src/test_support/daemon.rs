//! A feature-gated in-process daemon harness for native inference tests.
//!
//! The harness owns a temporary `$HYPER_HOME` layout, starts the same local
//! native socket composition as the route tests, and keeps the SQLite custody
//! store available for independent cassette tests. It is test support only;
//! no release feature enables this module.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use hv_contracts::ident::Id;
use hv_contracts::model::Engine;
use hv_contracts::ports::inference::{CatalogDocument, CatalogRevision};
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;
use tokio_util::sync::CancellationToken;

use crate::config::{AccountConfig, Config, ServerConfig};
use crate::credential::Credential;
use crate::model_catalog::{Modality, ModelCapabilities, ModelDeclaration, ModelLimits};
use crate::native_inference::operations::NativeOperations;
use crate::native_inference::socket::NativeAdmission;
use crate::native_inference::NativeServices;
use crate::oauth::OAuthCredential;
use crate::provider::Provider;
use crate::proxy::Runtime;
use crate::reasoning_custody::{CustodyKey, CustodyLimits, ReasoningCustody, FILE_NAME};
use crate::state::StateStore;
use crate::usage_fact::{UsageFact, UsageFactSink};

const DEFAULT_UPSTREAM: &str = "http://127.0.0.1:9";
const STORED_THINKING_BLOCK: &[u8] = include_bytes!("fixtures/stored_thinking_block.json");
type ConfigTweak = Box<dyn FnOnce(&mut Config) + 'static>;

/// The bytes and custody key for the canonical thinking-block cassette.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredThinkingBlock {
    /// The canonical bytes written by the native SSE tap.
    pub bytes: Vec<u8>,
    /// The key used by the local native route for the fixture session.
    pub key: CustodyKey,
}

/// The opaque reference returned by the custody store.
pub type ReferenceId = Id;

/// Return the canonical thinking block used by the native route cassette.
pub fn stored_thinking_block_fixture() -> StoredThinkingBlock {
    StoredThinkingBlock {
        bytes: STORED_THINKING_BLOCK.to_vec(),
        key: CustodyKey {
            served_model: "claude-sonnet-4-6".to_owned(),
            engine: Engine::Native,
            scope: String::new(),
            principal: "local:1000".to_owned(),
            session: "rk_session_1".to_owned(),
        },
    }
}

/// A usage sink retained by the harness for route assertions.
#[derive(Default)]
pub struct RecordingSink(pub Mutex<Vec<UsageFact>>);

impl UsageFactSink for RecordingSink {
    fn deliver(&self, fact: UsageFact) {
        self.0.lock().unwrap().push(fact);
    }
}

impl RecordingSink {
    /// Return the number of usage facts delivered to this daemon.
    pub fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// Configuration for [`start_daemon`].
pub struct DaemonSpec {
    config_tweak: Option<ConfigTweak>,
    settled_max: Option<usize>,
    upstream: String,
}

impl Default for DaemonSpec {
    fn default() -> Self {
        Self {
            config_tweak: None,
            settled_max: None,
            upstream: DEFAULT_UPSTREAM.to_owned(),
        }
    }
}

impl DaemonSpec {
    /// Create a daemon specification with the route-test defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one mutation to the generated daemon configuration.
    pub fn with_config(mut self, tweak: impl FnOnce(&mut Config) + 'static) -> Self {
        self.config_tweak = Some(Box::new(tweak));
        self
    }

    /// Bound the in-memory settled-operation ring.
    pub fn keeping(mut self, settled_max: usize) -> Self {
        self.settled_max = Some(settled_max);
        self
    }

    /// Use a caller-owned mock upstream URL.
    pub fn upstream(mut self, url: impl Into<String>) -> Self {
        self.upstream = url.into();
        self
    }
}

/// The local native inference daemon started by [`start_daemon`].
pub struct DaemonHandle {
    home: ScratchHome,
    control_socket: PathBuf,
    data_socket: PathBuf,
    inferenced_socket: PathBuf,
    inferenced_endpoint: String,
    task: Option<tokio::task::JoinHandle<()>>,
    shutdown: CancellationToken,
    state: StateStore,
    sink: Arc<RecordingSink>,
    custody: Arc<ReasoningCustody>,
    app: Router,
    _runtime: Arc<Runtime>,
    operations: Arc<NativeOperations>,
    revision: CatalogRevision,
}

impl DaemonHandle {
    /// The temporary `$HYPER_HOME` created for this handle.
    pub fn hyper_home(&self) -> &Path {
        self.home.path()
    }

    /// The unbound control socket path reserved in the harness layout.
    pub fn control_socket(&self) -> &Path {
        &self.control_socket
    }

    /// The unbound data socket path reserved in the harness layout.
    pub fn data_socket(&self) -> &Path {
        &self.data_socket
    }

    /// The local `hv.inference/1` socket path.
    pub fn inferenced_socket(&self) -> &Path {
        &self.inferenced_socket
    }

    /// The endpoint string accepted by a native Throttle client.
    pub fn inferenced_endpoint(&self) -> &str {
        &self.inferenced_endpoint
    }

    /// Return whether the in-process socket task has finished.
    pub fn is_finished(&self) -> bool {
        self.task
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
    }

    /// This native socket uses peer credentials, so it has no bearer token.
    pub fn client_token(&self) -> Option<&str> {
        None
    }

    /// The route's durable state store for focused assertions.
    pub fn state(&self) -> &StateStore {
        &self.state
    }

    /// The route's usage sink for focused assertions.
    pub fn sink(&self) -> &RecordingSink {
        &self.sink
    }

    /// Clone the shared usage sink.
    pub fn sink_handle(&self) -> Arc<RecordingSink> {
        self.sink.clone()
    }

    /// The route's reasoning custody store.
    pub fn custody(&self) -> &ReasoningCustody {
        &self.custody
    }

    /// Clone the shared custody store.
    pub fn custody_handle(&self) -> Arc<ReasoningCustody> {
        self.custody.clone()
    }

    /// Clone the composed proxy application for route-specific probes.
    pub fn app(&self) -> Router {
        self.app.clone()
    }

    /// Clone the daemon-wide proxy runtime for pool and ingress assertions.
    pub fn runtime_handle(&self) -> Arc<Runtime> {
        self._runtime.clone()
    }

    /// The route's operation index.
    pub fn operations(&self) -> &NativeOperations {
        &self.operations
    }

    /// Clone the shared operation index.
    pub fn operations_handle(&self) -> Arc<NativeOperations> {
        self.operations.clone()
    }

    /// The catalogue revision served by the local socket.
    pub fn revision(&self) -> CatalogRevision {
        self.revision
    }

    /// Gracefully stop the socket task and wait for it to finish.
    pub async fn stop(&mut self) {
        self.shutdown.cancel();
        self.reap().await;
    }

    /// Cancel and join the in-process socket task. No OS process is spawned.
    pub async fn kill(&mut self) {
        self.shutdown.cancel();
        self.reap().await;
    }

    async fn reap(&mut self) {
        if let Some(task) = self.task.as_mut() {
            let _ = task.await;
            self.task = None;
        }
    }

    /// Kill the daemon within `bound` and assert what a killed daemon shows.
    ///
    /// When the kill returns, no descriptor of this process names the
    /// listening socket (read on Linux, from `/proc`). Then a new connection
    /// to the socket's path is refused within `bound`. The refusal is
    /// awaited, not taken from one connect: a child that another test of
    /// the same binary forked, and has not yet exec'd, holds a copy of the
    /// listener, and a copy keeps the socket accepting until the child
    /// execs or exits. That copy is another process's descriptor, so the
    /// first check never sees it. A listener this process kept open would
    /// fail the first check, and keep every connect accepted for the whole
    /// bound.
    ///
    /// A connect that finds no file at the socket's path counts as refused
    /// too: a connection reaches a listener only by its path, so with the
    /// path gone no new connection reaches this listener or any copy of it.
    pub async fn kill_and_assert_closed(&mut self, bound: Duration) {
        #[cfg(target_os = "linux")]
        let inode = listening_socket_inode(self.inferenced_socket())
            .expect("the daemon's listening socket is in /proc/net/unix before the kill");
        tokio::time::timeout(bound, self.kill())
            .await
            .expect("daemon kill must reap the socket task");
        assert!(self.is_finished());
        #[cfg(target_os = "linux")]
        {
            let holders = descriptors_naming_socket(inode);
            assert!(
                holders.is_empty(),
                "OBSERVED descriptors {holders:?} of this process naming the listening socket \
                 socket:[{inode}] after the kill returned; EXPECTED none"
            );
        }
        let deadline = tokio::time::Instant::now() + bound;
        loop {
            match tokio::time::timeout_at(
                deadline,
                tokio::net::UnixStream::connect(self.inferenced_socket()),
            )
            .await
            {
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    return
                }
                // Accepted by a copy of the listener held elsewhere, or not
                // taken at once: ask again until the bound.
                Ok(Ok(stream)) => drop(stream),
                Ok(Err(_)) | Err(_) => {}
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "a killed daemon must refuse new socket connections: no connect within {bound:?} \
                 was refused"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The flag of a listening socket in `/proc/net/unix` (`__SO_ACCEPTCON`).
#[cfg(target_os = "linux")]
const SOCKET_ACCEPTS_CONNECTIONS: u32 = 0x0001_0000;

/// The inode of the socket listening at `path`, from `/proc/net/unix`
/// (its columns: Num RefCount Protocol Flags Type St Inode Path).
#[cfg(target_os = "linux")]
fn listening_socket_inode(path: &Path) -> Option<u64> {
    let table = std::fs::read_to_string("/proc/net/unix").ok()?;
    let path = path.to_str()?;
    table.lines().skip(1).find_map(|row| {
        let columns: Vec<&str> = row.split_whitespace().collect();
        if columns.len() < 8 || columns[7] != path {
            return None;
        }
        let flags = u32::from_str_radix(columns[3], 16).ok()?;
        if flags & SOCKET_ACCEPTS_CONNECTIONS == 0 {
            return None;
        }
        columns[6].parse().ok()
    })
}

/// The descriptors of this process that name the socket `inode`.
#[cfg(target_os = "linux")]
fn descriptors_naming_socket(inode: u64) -> Vec<String> {
    let wanted = format!("socket:[{inode}]");
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd is readable")
        .filter_map(Result::ok)
        .filter(|entry| {
            std::fs::read_link(entry.path())
                .is_ok_and(|target| target.as_os_str() == wanted.as_str())
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Start a local native inference daemon from `spec`.
pub async fn start_daemon(spec: DaemonSpec) -> DaemonHandle {
    let home = ScratchHome::new();
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        home.path().join("config"),
        home.path().join("data"),
    );
    let tokens = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).unwrap();
    let state_path = std::env::var_os("HV_CP17_ROOT")
        .map(PathBuf::from)
        .map(|root| root.join("state.json"))
        .unwrap_or_else(|| home.path().join("state.json"));
    let state = StateStore::load(&state_path);
    let sink = Arc::new(RecordingSink::default());
    let shared: crate::usage_fact::SharedUsageFactSink = sink.clone();
    let runtime = Arc::new(Runtime::new());
    let mut configured = config(spec.upstream);
    if let Some(tweak) = spec.config_tweak {
        tweak(&mut configured);
    }
    let operations = Arc::new(
        spec.settled_max
            .map(NativeOperations::new)
            .unwrap_or_default(),
    );
    let app = crate::edge_runtime::test_support_app(
        configured,
        state.clone(),
        &runtime,
        &tokens,
        Some(shared),
    )
    .unwrap();
    let custody = Arc::new(
        ReasoningCustody::open(
            &home.path().join("state").join(FILE_NAME),
            CustodyLimits {
                retention_ms: 604_800_000,
                max_bytes: 268_435_456,
                max_count: 100_000,
            },
        )
        .unwrap(),
    );
    let run = home.path().join("run");
    std::fs::create_dir_all(&run).unwrap();
    let inferenced_socket = run.join("hv-inferenced.sock");
    let listener = tokio::net::UnixListener::bind(&inferenced_socket).unwrap();
    let shutdown = CancellationToken::new();
    let serve_app = app.clone();
    let serve_custody = custody.clone();
    let serve_operations = operations.clone();
    let serve_shutdown = shutdown.clone();
    let task = tokio::spawn(async move {
        let _ = crate::native_inference::socket::serve(
            listener,
            serve_app,
            Arc::new(LocalPerson),
            Arc::new(NativeServices {
                custody: Some(serve_custody),
                team_budget: None,
                trial_budget: None,
                run_budget: None,
                operations: serve_operations,
                usage: None,
                credentials: None,
            }),
            serve_shutdown,
        )
        .await;
    });
    let document = catalog(&inferenced_socket).await;
    let control_socket = run.join("hv-control.sock");
    let data_socket = run.join("hv-data.sock");
    let inferenced_endpoint = inferenced_socket.to_string_lossy().into_owned();
    DaemonHandle {
        home,
        control_socket,
        data_socket,
        inferenced_socket,
        inferenced_endpoint,
        task: Some(task),
        shutdown,
        state,
        sink,
        custody,
        app,
        _runtime: runtime,
        operations,
        revision: document.revision,
    }
}

/// Seed one fixture block in a daemon's custody store and return its reference.
pub async fn seed_thinking_block(
    handle: &DaemonHandle,
    block: &StoredThinkingBlock,
) -> ReferenceId {
    handle
        .custody
        .store(&block.key, &block.bytes, crate::state::now_ms_pub())
        .unwrap()
}

struct LocalPerson;

impl NativeAdmission for LocalPerson {
    fn admit(
        &self,
        _peer: std::os::fd::RawFd,
    ) -> Result<crate::native_inference::NativePrincipal, String> {
        Ok(crate::native_inference::NativePrincipal::local_person(1000))
    }
}

fn oauth_account(name: &str) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "max".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: "native-route-oauth-token".into(),
            refresh_token: "native-route-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

fn claude_model(id: &str, output: u64) -> ModelDeclaration {
    ModelDeclaration {
        provider_id: "anthropic".into(),
        id: id.into(),
        name: format!("Declared {id}"),
        enabled: true,
        pool: "claude".into(),
        request_model: id.into(),
        limits: ModelLimits {
            context: 200_000,
            output,
            input: None,
        },
        capabilities: ModelCapabilities {
            tools: true,
            input: vec![Modality::Text],
            output: vec![Modality::Text],
        },
    }
}

fn config(upstream_url: String) -> Config {
    let mut config = Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![oauth_account("acct-1")],
        config_file: PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 1,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    config.pools.model_catalog.automatic = false;
    config.pools.model_catalog.models = vec![
        claude_model("claude-sonnet-4-6", 64_000),
        claude_model("claude-haiku-4-5", 64_000),
        claude_model("claude-opus-4-8", 128_000),
    ];
    config
}

async fn catalog(socket: &Path) -> CatalogDocument {
    use crate::native_inference::MEDIA_TYPE;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: hv-inferenced\r\naccept: {MEDIA_TYPE}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains(MEDIA_TYPE), "{head}");
    let body = &raw[split + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(body)
    } else {
        body.to_vec()
    };
    serde_json::from_slice(&body).unwrap()
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(end) = body.windows(2).position(|pair| pair == b"\r\n") else {
            return out;
        };
        let size_text = String::from_utf8_lossy(&body[..end]);
        let size =
            usize::from_str_radix(size_text.trim().split(';').next().unwrap(), 16).unwrap_or(0);
        body = &body[end + 2..];
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

struct ScratchHome {
    path: PathBuf,
}

impl ScratchHome {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("throttle-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    const DAEMON_IO_TIMEOUT: Duration = Duration::from_secs(3);

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_support_daemon_starts_serves_and_is_killable() {
        let mut handle = tokio::time::timeout(DAEMON_IO_TIMEOUT, start_daemon(DaemonSpec::new()))
            .await
            .expect("daemon must serve its startup catalog");
        assert!(!handle.is_finished());
        let served = tokio::time::timeout(DAEMON_IO_TIMEOUT, catalog(handle.inferenced_socket()))
            .await
            .expect("daemon must answer the catalog request over its socket");
        assert_eq!(served.revision, handle.revision());
        let mut models: Vec<_> = served
            .models
            .iter()
            .map(|entry| entry.model.model.as_str())
            .collect();
        models.sort_unstable();
        assert_eq!(
            models,
            ["claude-haiku-4-5", "claude-opus-4-8", "claude-sonnet-4-6"]
        );
        let fixture = stored_thinking_block_fixture();
        let reference = seed_thinking_block(&handle, &fixture).await;
        let stored = handle
            .custody()
            .lookup(reference.as_str(), &fixture.key, crate::state::now_ms_pub())
            .expect("the seeded block is readable")
            .expect("the seeded block is held");
        assert_eq!(stored, fixture.bytes);
        handle.kill_and_assert_closed(DAEMON_IO_TIMEOUT).await;
    }

    /// A daemon whose socket path is gone takes no new connection: a connect
    /// by that path answers "not found", never "refused". The kill check
    /// counts it as closed, within one ask, and does not wait out its bound.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_killed_daemon_whose_socket_path_is_gone_is_taken_as_closed() {
        let mut handle = tokio::time::timeout(DAEMON_IO_TIMEOUT, start_daemon(DaemonSpec::new()))
            .await
            .expect("daemon must serve its startup catalog");
        std::fs::remove_file(handle.inferenced_socket())
            .expect("the daemon's socket path is removable");
        let started = tokio::time::Instant::now();
        handle.kill_and_assert_closed(DAEMON_IO_TIMEOUT).await;
        let took = started.elapsed();
        assert!(
            took < DAEMON_IO_TIMEOUT / 2,
            "OBSERVED the kill check took {took:?} for a daemon whose socket path is gone; \
             EXPECTED well inside its bound {DAEMON_IO_TIMEOUT:?}"
        );
    }
}
