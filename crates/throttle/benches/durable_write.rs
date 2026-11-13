//! Durable-tier write-path benchmark (Phase-6 cutover gate, §5.2/§7 of
//! docs/redesign-plan-v2.md).
//!
//! Measures the cost of ONE realistic mutation — a single 429 cooldown update —
//! against a durable state that already holds many accounts plus a full
//! recent-request ring, for both durable backends:
//!
//!   * JSON — `write_to_disk`: `to_string_pretty(whole_state)` + atomic tmp-write
//!     + rename. The entire blob is re-serialized and re-written on every mutation.
//!   * redb — `RedbBackend::persist`: each logical field is serialized to its own
//!     key; only keys whose bytes changed are written. A cooldown touches `accounts`.
//!
//! The write mechanics here are byte-for-byte the same as the production
//! implementations in `src/state.rs` (same serde impls, same tmp+rename, same
//! per-key diff-against-cache commit). The payload uses the crate's real public
//! `AccountState` / `RequestLog` types, so the serialized sizes are the real
//! sizes. It models only the two heaviest persisted fields (`accounts` +
//! `recent_requests`); the real `StateData` persists 15 fields, so JSON's
//! whole-file disadvantage here is UNDERSTATED (conservative).
//!
//! Run: `cargo bench --features redb --bench durable_write`
//! Reports, per durability class, per backend and per account count: median
//! persist time, write amplification (bytes serialized-and-committed per
//! mutation), redb on-disk file growth, and heap allocations + bytes per
//! persist. The same figures follow each table as one
//! `hypervibe-bench-result/1` JSON line per class and account count (case
//! `<class>_accounts_<n>`), for the perf-lab receipt runner.
//!
//! Durability classes (throttle-runtime ruling on HV-TRR-61, BEY-7987). JSON
//! and redb are compared only within one class, never across classes:
//!
//!   * `process_loss` — survives the loss of the process, not of the machine.
//!     JSON is written exactly as production's `write_to_disk` writes it (tmp
//!     write + rename, no fsync); redb commits with `Durability::Eventual`.
//!     The JSON row is the production-shape legacy row.
//!   * `power_loss` — survives the loss of the machine. JSON syncs the tmp
//!     file, renames it, then syncs the directory; redb commits with
//!     `Durability::Immediate`, set explicitly rather than taken from redb's
//!     default.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use throttle::state::{AccountState, RequestLog, MAX_RECENT};

// --------------------------------------------------------------------------
// Allocation counter: counts only while `COUNTING` is armed, so we can isolate
// the allocations of a single persist from setup/reporting noise.
// --------------------------------------------------------------------------

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn arm() {
    ALLOC_COUNT.store(0, Ordering::Relaxed);
    ALLOC_BYTES.store(0, Ordering::Relaxed);
    COUNTING.store(true, Ordering::Relaxed);
}
fn disarm() -> (usize, u64) {
    COUNTING.store(false, Ordering::Relaxed);
    (
        ALLOC_COUNT.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
    )
}

// --------------------------------------------------------------------------
// Payload: the two heaviest persisted fields of `StateData`, built from the
// crate's real public serde types so serialized sizes match production.
// --------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Default)]
struct DurablePayload {
    accounts: HashMap<String, AccountState>,
    recent_requests: VecDeque<RequestLog>,
}

fn build_payload(num_accounts: usize) -> DurablePayload {
    let mut accounts = HashMap::new();
    for i in 0..num_accounts {
        accounts.insert(
            format!("subscription-account-{i:03}"),
            AccountState::default(),
        );
    }
    // Fill the ring to capacity, as it is under sustained multi-agent load.
    let mut recent_requests = VecDeque::with_capacity(MAX_RECENT);
    for i in 0..MAX_RECENT {
        recent_requests.push_back(RequestLog {
            ts_ms: 1_700_000_000_000 + i as u64,
            account: format!("subscription-account-{:03}", i % num_accounts.max(1)),
            model: "claude-opus-4-8-20250101".into(),
            status: 200,
            input_tokens: 4096,
            output_tokens: 1024,
            duration_ms: 3200,
            trace: "workstation/repo-worktree/session-abc123/agent-42".into(),
            requested_model: "claude-sonnet-4-5".into(),
            session_id: "a1b2c3d4-e5f6-7890-abcd-ef0123456789".into(),
            agent_id: "agent-0042".into(),
            ..Default::default()
        });
    }
    DurablePayload {
        accounts,
        recent_requests,
    }
}

/// Apply the modeled mutation: a single 429 cooldown on one account. Uses a
/// fresh deadline each call so the serialized bytes genuinely change (both
/// backends then perform a real write — redb's diff cache is not short-circuited).
fn mutate_cooldown(payload: &mut DurablePayload, iter: u64) {
    if let Some(acc) = payload.accounts.get_mut("subscription-account-000") {
        acc.cooldown_until_ms = 1_700_000_000_000 + iter;
    }
}

// --------------------------------------------------------------------------
// JSON backend — identical mechanics to `write_to_disk` in src/state.rs.
// --------------------------------------------------------------------------

fn json_persist(payload: &DurablePayload, path: &Path, class: Class) -> usize {
    let bytes = serde_json::to_string_pretty(payload).unwrap();
    let n = bytes.len();
    let tmp = path.with_extension("tmp");
    match class {
        Class::ProcessLoss => std::fs::write(&tmp, &bytes).unwrap(),
        Class::PowerLoss => {
            let mut file = std::fs::File::create(&tmp).unwrap();
            std::io::Write::write_all(&mut file, bytes.as_bytes()).unwrap();
            file.sync_all().unwrap();
        }
    }
    std::fs::rename(&tmp, path).unwrap();
    if class == Class::PowerLoss {
        // The rename is durable only once its directory is synced.
        std::fs::File::open(path.parent().unwrap())
            .unwrap()
            .sync_all()
            .unwrap();
    }
    n
}

/// The durability a persist must survive. See the module comment.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    ProcessLoss,
    PowerLoss,
}

impl Class {
    fn id(self) -> &'static str {
        match self {
            Class::ProcessLoss => "process_loss",
            Class::PowerLoss => "power_loss",
        }
    }

    fn redb(self) -> Durability {
        match self {
            Class::ProcessLoss => Durability::Eventual,
            Class::PowerLoss => Durability::Immediate,
        }
    }
}

// --------------------------------------------------------------------------
// redb backend — identical mechanics to `RedbBackend::persist` in src/state.rs:
// per-key serialize, diff against last-committed cache, commit only changed keys.
// --------------------------------------------------------------------------

use redb::{Database, Durability, TableDefinition};

const STATE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("state");

struct Redb {
    db: Database,
    cache: HashMap<&'static str, Vec<u8>>,
    durability: Durability,
}

impl Redb {
    fn open(path: &Path, class: Class) -> Self {
        Redb {
            db: Database::create(path).unwrap(),
            cache: HashMap::new(),
            durability: class.redb(),
        }
    }

    fn encode(payload: &DurablePayload) -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("accounts", serde_json::to_vec(&payload.accounts).unwrap()),
            (
                "recent_requests",
                serde_json::to_vec(&payload.recent_requests).unwrap(),
            ),
        ]
    }

    /// Returns bytes committed (sum of changed-key serialized lengths).
    fn persist(&mut self, payload: &DurablePayload) -> usize {
        let encoded = Self::encode(payload);
        let changed: Vec<(&'static str, Vec<u8>)> = encoded
            .into_iter()
            .filter(|(k, v)| self.cache.get(*k).map(|c| c != v).unwrap_or(true))
            .collect();
        if changed.is_empty() {
            return 0;
        }
        let committed: usize = changed.iter().map(|(_, v)| v.len()).sum();
        let mut txn = self.db.begin_write().unwrap();
        txn.set_durability(self.durability);
        {
            let mut table = txn.open_table(STATE_TABLE).unwrap();
            for (k, v) in &changed {
                table.insert(*k, v.as_slice()).unwrap();
            }
        }
        txn.commit().unwrap();
        for (k, v) in changed {
            self.cache.insert(k, v);
        }
        committed
    }
}

// --------------------------------------------------------------------------

fn median(v: &mut [u128]) -> u128 {
    v.sort_unstable();
    v[v.len() / 2]
}

fn bench_one(class: Class, num_accounts: usize, iters: usize) {
    let class_id = class.id();
    let dir =
        std::env::temp_dir().join(format!("throttle-durable-bench-{class_id}-{num_accounts}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let json_path = dir.join("state.json");
    let redb_path = dir.join("state.redb");

    let mut payload = build_payload(num_accounts);

    // Steady-state serialized whole-blob size (the JSON write amplification).
    let full_blob = serde_json::to_string_pretty(&payload).unwrap().len();
    let accounts_blob = serde_json::to_vec(&payload.accounts).unwrap().len();

    // ---- JSON: time + allocations ----
    json_persist(&payload, &json_path, class); // warm (create file)
    let mut json_times = Vec::with_capacity(iters);
    for i in 0..iters {
        mutate_cooldown(&mut payload, i as u64);
        let t = Instant::now();
        let _ = json_persist(&payload, &json_path, class);
        json_times.push(t.elapsed().as_nanos());
    }
    mutate_cooldown(&mut payload, 10_000);
    arm();
    let json_bytes = json_persist(&payload, &json_path, class);
    let (json_allocs, json_alloc_bytes) = disarm();

    // ---- redb: time + allocations ----
    let mut redb = Redb::open(&redb_path, class);
    redb.persist(&payload); // warm (seed all keys)
    let mut redb_times = Vec::with_capacity(iters);
    let mut redb_committed = 0usize;
    for i in 0..iters {
        mutate_cooldown(&mut payload, 20_000 + i as u64);
        let t = Instant::now();
        redb_committed = redb.persist(&payload);
        redb_times.push(t.elapsed().as_nanos());
    }
    let redb_file_before = std::fs::metadata(&redb_path).map(|m| m.len()).unwrap_or(0);
    mutate_cooldown(&mut payload, 90_000);
    arm();
    let _ = redb.persist(&payload);
    let (redb_allocs, redb_alloc_bytes) = disarm();
    let redb_file_after = std::fs::metadata(&redb_path).map(|m| m.len()).unwrap_or(0);

    let json_med = median(&mut json_times);
    let redb_med = median(&mut redb_times);

    println!(
        "\n==== {class_id}: {num_accounts} accounts + {MAX_RECENT}-entry ring, {iters} mutations ===="
    );
    println!("  whole-state JSON blob: {full_blob} B   (accounts field only: {accounts_blob} B)");
    println!("  -- write amplification (bytes serialized+committed per 429 cooldown) --");
    println!("     JSON : {json_bytes} B  (entire blob rewritten)");
    println!(
        "     redb : {redb_committed} B  (accounts key only)   => {:.1}x less written",
        json_bytes as f64 / redb_committed.max(1) as f64
    );
    println!("  -- persist latency (median of {iters}) --");
    println!(
        "     JSON : {:>8.1} us      redb : {:>8.1} us   => {:.2}x",
        json_med as f64 / 1000.0,
        redb_med as f64 / 1000.0,
        json_med as f64 / redb_med.max(1) as f64
    );
    println!("  -- heap allocations per persist --");
    println!(
        "     JSON : {json_allocs:>5} allocs / {json_alloc_bytes:>8} B      redb : {redb_allocs:>5} allocs / {redb_alloc_bytes:>8} B"
    );
    println!(
        "  -- redb on-disk file size: {redb_file_before} B -> {redb_file_after} B (grows in bounded pages, not proportional to state size) --"
    );
    // The same figures as one `hypervibe-bench-result/1` line per account
    // count (the shape of hv-terminal's conversation_paint bench), so a
    // receipt runner reads them without parsing the table. Reported, never
    // asserted.
    println!(
        "{{\"schema\":\"hypervibe-bench-result/1\",\"bench\":\"durable_write\",\"case\":\"{class_id}_accounts_{num_accounts}\",\
         \"class\":\"{class_id}\",\"accounts\":{num_accounts},\"recent_ring\":{MAX_RECENT},\"iters\":{iters},\
         \"json_persist_median_ns\":{json_med},\"redb_persist_median_ns\":{redb_med},\
         \"json_bytes_per_persist\":{json_bytes},\"redb_bytes_per_persist\":{redb_committed},\
         \"whole_blob_bytes\":{full_blob},\"accounts_blob_bytes\":{accounts_blob},\
         \"json_allocs_per_persist\":{json_allocs},\"json_alloc_bytes_per_persist\":{json_alloc_bytes},\
         \"redb_allocs_per_persist\":{redb_allocs},\"redb_alloc_bytes_per_persist\":{redb_alloc_bytes},\
         \"redb_file_bytes_before\":{redb_file_before},\"redb_file_bytes_after\":{redb_file_after}}}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn main() {
    println!("throttle durable-tier write-path benchmark");
    println!("JSON whole-file rewrite vs redb per-key write, single 429 cooldown mutation,");
    println!("compared only within a durability class (process_loss, power_loss)");
    let iters = std::env::var("BENCH_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    for class in [Class::ProcessLoss, Class::PowerLoss] {
        for n in [9usize, 48, 200] {
            bench_one(class, n, iters);
        }
    }
}
