//! One install identity per characterization test process (BEY-7279).
//!
//! `throttle::proxy::create_app_with_state` establishes the AMBIENT install
//! identity (`throttle_base::install_id_path()`, under the environment's data
//! root) on every call. That mutation serializes on a process-wide mutex and,
//! on Unix, on a cross-process `flock` of the identity's adjacent lock file,
//! with a 2 s bound that ends in "install-identity lock busy; retry shortly".
//! Several test apps starting at once, in this process under
//! `RUST_TEST_THREADS>1` or in sibling test processes sharing one data root
//! (the Bazel sqlite tier), exhaust that bound at fixture time. Production
//! starts one app per data root and keeps the bounded wait and refusal; the
//! tests are what changed.
//!
//! So a characterization file includes this module (`#[path]`, it is not its
//! own test crate) and builds every app through [`create_app_with_state`]
//! here: the same signature and the same construction as the production
//! constructor, with the managed-token snapshot established ONCE per process
//! under a scratch root the process owns. No app start contends on the
//! identity lock, no sibling process shares the root, and no test reads or
//! creates the environment's own install identity.
//!
//! [`detect_concurrent_app_starts`] and [`detector_child`] are the detector:
//! a child of the test binary, with its ambient data root redirected to a
//! scratch root whose identity lock the parent holds (as a sibling process
//! would), starts N apps at once through the file's own builder and requires
//! every one to start; the production constructor, the unrepaired fixture,
//! must be refused under the same held lock, so the detector cannot pass
//! vacuously and the production refusal is pinned unchanged.

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use axum::Router;
use throttle::config::Config;
use throttle::proxy::LiveCredentials;
use throttle::reserved_capacity::ReservedCapacityService;
use throttle::state::StateStore;
use throttle::telemetry::TelemetryClient;
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

/// This process's managed-token snapshot, established once under a scratch
/// root no other process names. Concurrent first callers wait on the
/// `OnceLock`, never on the install-identity lock's bound.
fn tokens() -> &'static ManagedLocalClientTokens {
    static SHARED: OnceLock<(tempfile::TempDir, ManagedLocalClientTokens)> = OnceLock::new();
    &SHARED
        .get_or_init(|| {
            let scratch = tempfile::tempdir().expect("scratch root for the test install identity");
            let paths = RuntimePaths::from_roots(
                &PRODUCTION_IDENTITY,
                scratch.path().join("config"),
                scratch.path().join("data"),
            );
            let tokens = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths)
                .unwrap_or_else(|error| {
                    panic!("establish the isolated test install identity: {error:#}")
                });
            (scratch, tokens)
        })
        .1
}

/// The managed local client token of `pool` under this process's isolated
/// identity. A test that builds its app here must derive its bearer here too:
/// `throttle_base::local_client_token` reads the AMBIENT identity, which is
/// not the one the app was built over, and the app answers 401 (BEY-7913).
#[allow(dead_code)]
pub fn managed_local_client_token(pool: &str) -> String {
    tokens()
        .for_pool(pool)
        .unwrap_or_else(|| panic!("no managed local client token for pool {pool:?}"))
        .to_owned()
}

/// VIBE-3916: a pool port serves only its own pool's managed client token, so
/// a test client presents it the way managed clients do. Every request of
/// this client carries the Claude pool's token on `x-api-key` and the Codex
/// pool's on `Authorization: Bearer`; each listener reads the one its pool
/// takes (the Claude listener takes only its own token on the bearer carrier,
/// so the Codex bearer beside it changes nothing). A request that sets either
/// header itself keeps its own value: reqwest fills a default only where the
/// request has none. A test of another pool (Kimi, DeepSeek, Z.ai, Muse Code)
/// presents that pool's token itself.
#[allow(dead_code)]
pub fn managed_client() -> reqwest::Client {
    use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-api-key",
        HeaderValue::from_str(&managed_local_client_token("claude"))
            .expect("a managed token is a header value"),
    );
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", managed_local_client_token("codex")))
            .expect("a managed token is a header value"),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .expect("a test client with the managed tokens")
}

/// `throttle::proxy::create_app_with_state` over this process's isolated
/// identity: the production constructor minus its ambient identity read.
#[allow(dead_code)] // includers that only need the reserved-capacity constructor (BEY-7913)
pub fn create_app_with_state(
    config: Config,
    state: StateStore,
    anthropic_base_url: Option<String>,
) -> anyhow::Result<(Router, LiveCredentials, Option<TelemetryClient>)> {
    throttle::proxy::create_app_with_state_and_tokens(config, state, anthropic_base_url, tokens())
}

/// `throttle::proxy::create_app_with_state_and_reserved_capacity` over this
/// process's isolated identity (BEY-7913): the same constructor minus its
/// ambient identity read.
#[allow(dead_code)]
pub fn create_app_with_state_and_reserved_capacity(
    config: Config,
    state: StateStore,
    anthropic_base_url: Option<String>,
    reserved_capacity: Option<Arc<ReservedCapacityService>>,
) -> anyhow::Result<(Router, LiveCredentials, Option<TelemetryClient>)> {
    throttle::proxy::create_app_with_state_tokens_and_reserved_capacity(
        config,
        state,
        anthropic_base_url,
        tokens(),
        reserved_capacity,
    )
}

/// Names the detector child's scratch root; unset, the child entry is a no-op.
#[cfg(target_os = "linux")]
const DETECTOR_ROOT: &str = "THROTTLE_TEST_CHARACTERIZATION_IDENTITY_ROOT";

/// The line the child prints once its body ran, so an entry that ran nothing
/// (a renamed test, an unset variable) cannot pass the parent.
#[cfg(target_os = "linux")]
const DETECTOR_MARKER: &str = "ISOLATED-IDENTITY-DETECTOR";

/// Apps the detector starts at once.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // includers that only need the constructor (BEY-7913)
pub const DETECTOR_APPS: usize = 8;

/// The ambient install identity a process resolves when its data root is
/// `<root>/data` (`XDG_DATA_HOME`).
#[cfg(target_os = "linux")]
fn ambient_install_id(root: &Path) -> PathBuf {
    RuntimePaths::from_roots(&PRODUCTION_IDENTITY, root.join("config"), root.join("data"))
        .install_id_file()
}

/// The detector's parent half. Holds the identity lock of a scratch ambient
/// root, runs `entry` (the file's [`detector_child`] test) as a child of this
/// test binary with its data root redirected there, and requires the child to
/// pass, to have run its body, and to have published no ambient identity.
/// Linux only: elsewhere `dirs` ignores `XDG_*`, so the child's ambient root
/// would be the operator's real one.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // includers that only need the constructor (BEY-7913)
pub fn detect_concurrent_app_starts(entry: &str) {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::time::{Duration, Instant};

    let root = tempfile::tempdir().expect("detector scratch root");
    let ambient = ambient_install_id(root.path());
    let data = ambient
        .parent()
        .expect("the install identity has a directory");
    std::fs::create_dir_all(data).expect("create the scratch ambient data root");
    let mut lock_name = ambient
        .file_name()
        .expect("the install identity has a file name")
        .to_os_string();
    lock_name.push(".lock");
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(data.join(lock_name))
        .expect("create the scratch ambient identity lock");
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0,
        "the detector holds the ambient install-identity lock, as a sibling process would"
    );

    let stdout_path = root.path().join("child.stdout");
    let stderr_path = root.path().join("child.stderr");
    let mut command =
        throttle_base::ordinary_child_command(std::env::current_exe().expect("this test binary"));
    command
        .args(["--exact", entry, "--nocapture", "--test-threads=1"])
        .env(DETECTOR_ROOT, root.path())
        .env("XDG_DATA_HOME", root.path().join("data"))
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env("HOME", root.path())
        .stdin(std::process::Stdio::null())
        .stdout(
            std::fs::File::create(&stdout_path)
                .expect("child stdout file")
                .into(),
        )
        .stderr(
            std::fs::File::create(&stderr_path)
                .expect("child stderr file")
                .into(),
        );
    let mut child = command.spawn().expect("spawn the detector child");
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the detector child") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the detector child did not finish within 120 s");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let stdout = std::fs::read_to_string(&stdout_path).unwrap_or_default();
    let stderr = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    assert!(
        status.success(),
        "the detector child failed ({status}):\n--- stdout\n{stdout}\n--- stderr\n{stderr}"
    );
    // libtest prints the test's name on the line where the body's output
    // starts, so the marker is found anywhere in the child's stdout.
    assert!(
        stdout.contains(DETECTOR_MARKER),
        "the detector child ran no body (is `{entry}` its exact test name?):\n{stdout}"
    );
    assert!(
        !ambient.exists(),
        "a refused establishment published no ambient install identity"
    );
    // Held until here: the child ran start to finish under it.
    drop(lock);
}

/// The detector's child half: a no-op unless [`detect_concurrent_app_starts`]
/// started this process. Starts `apps` apps at once through `build` (the
/// file's own builder) while the parent holds the ambient identity lock and
/// requires every one to start; then requires `unrepaired` (the production
/// constructor) to be refused with the production "install-identity lock
/// busy" refusal after its bounded wait. Call it inside a Tokio runtime.
#[cfg(target_os = "linux")]
#[allow(dead_code)] // includers that only need the constructor (BEY-7913)
pub fn detector_child(
    apps: usize,
    build: impl Fn() -> anyhow::Result<()> + Sync,
    unrepaired: impl FnOnce() -> anyhow::Result<()>,
) {
    let Some(root) = std::env::var_os(DETECTOR_ROOT) else {
        return;
    };
    // Refuse before any identity work unless the redirect took: this child
    // must never contend on, read or create a real install identity.
    assert_eq!(
        throttle_base::install_id_path(),
        ambient_install_id(Path::new(&root)),
        "the detector child's ambient install identity resolves under its scratch root"
    );
    let runtime = tokio::runtime::Handle::current();
    let together = std::sync::Barrier::new(apps);
    let started: Vec<anyhow::Result<()>> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..apps)
            .map(|_| {
                scope.spawn(|| {
                    let _runtime = runtime.enter();
                    together.wait();
                    build()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("an app-start thread"))
            .collect()
    });
    let refused: Vec<String> = started
        .iter()
        .filter_map(|outcome| outcome.as_ref().err())
        .map(|error| format!("{error:#}"))
        .collect();
    assert!(
        refused.is_empty(),
        "{} of {apps} concurrent app starts were refused while another process held the ambient \
         install-identity lock: {refused:#?}",
        refused.len()
    );
    let control = unrepaired().err().map(|error| format!("{error:#}"));
    assert!(
        control
            .as_deref()
            .is_some_and(|message| message.contains("install-identity lock busy")),
        "control: the production constructor must meet the held ambient lock and be refused \
         after its bounded wait, or this detector proves nothing; got {control:?}"
    );
    println!(
        "{DETECTOR_MARKER} apps={apps} started; control refused: {}",
        control.unwrap_or_default()
    );
}
