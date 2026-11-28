#!/usr/bin/env bash
# plant-anchors: yes
# Managed crypto-init sabotage legs. Each plant has one anchor and one named
# detector; a plant that cannot find its anchor refuses to run.
# `--anchors` only counts each plant's anchor in its file (build/plant-anchors.mjs).
set -euo pipefail

# The plants, one definition: name, file, anchor, planted text. An anchor is a
# text that stands exactly once in its file, or a pattern that matches exactly
# once and whose second group is what the plant replaces. `plants plant NAME`
# puts one in; `plants anchors` only counts every anchor.
plants() {
  python3 -I - "$@" <<'PY'
import re
import sys
from pathlib import Path

MODULE = "crates/hv-sys/src/crypto_init.rs"
SQLITE = "crates/hv-inference/src/store/sqlite.rs"
SKIP = "let _ = (); // PLANT-SKIP: no crypto init"
GATE_CASES = "  // The OpenSSL gate (VIBE-3092 option A)"
PLANTS = {
    "path": (
        MODULE,
        'const PROVIDER_SEARCH_PATH_C: &CStr = c"/dev/null/hypervibe-openssl-modules";',
        'const PROVIDER_SEARCH_PATH_C: &CStr = c"/tmp/hypervibe-openssl-modules";',
    ),
    "state-true": (MODULE, "    INITIALIZED.get().is_some()", "    true"),
    "skip-hv-sys": (
        MODULE,
        '            ensure().expect("crypto initialization");',
        "            " + SKIP,
    ),
    "no-load-config": (
        MODULE,
        "const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x0000_0080;",
        "const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0;",
    ),
    "skip-inference": (
        SQLITE,
        re.compile(
            r'(    pub fn open\(path: &Path\) -> Result<Self, StoreError> \{\n)'
            r'(        ensure\(\)\.map_err\(\|error\| StoreError::Backend\(format!\("crypto_init: \{error\}"\)\)\)\?;)'
        ),
        "    " + SKIP + "\n",
    ),
    "skip-rc": (
        "apps/throttle-rc/src/edge.rs",
        '        ensure().map_err(|error| EdgeError::Storage(format!("crypto_init: {error}")))?;',
        "        " + SKIP,
    ),
    "skip-observatory": (
        "crates/throttle-observatory/src/spool.rs",
        '            ensure().map_err(|error| SpoolError::Index(format!("crypto_init: {error}")))?;',
        "            " + SKIP,
    ),
    "skip-open-in-memory": (
        SQLITE,
        '        ensure().map_err(|error| StoreError::Backend(format!("crypto_init: {error}")))?;\n'
        "        Ok(SqliteStore {\n            conn: Connection::open_in_memory()",
        "        " + SKIP + "\n        Ok(SqliteStore {\n            conn: Connection::open_in_memory()",
    ),
    "self-test-early-return": (
        "build/cargo-check.mjs",
        GATE_CASES,
        "  return { cases: 0, failures };\n" + GATE_CASES,
    ),
}


def found(text, anchor):
    if isinstance(anchor, str):
        return text.count(anchor)
    return len(anchor.findall(text))


mode = sys.argv[1]
if mode == "anchors":
    bad = []
    for name, (path, anchor, _) in PLANTS.items():
        file = Path(path)
        count = found(file.read_text(), anchor) if file.is_file() else 0
        if count != 1:
            bad.append(f"{name}: the anchor in {path} occurs {count} times, not once")
    print("; ".join(bad))
    sys.exit(1 if bad else 0)
elif mode == "plant":
    name = sys.argv[2]
    path, anchor, planted = PLANTS[name]
    file = Path(path)
    text = file.read_text()
    if found(text, anchor) != 1:
        raise SystemExit(f"{name}: expected one anchor in {path}, found {found(text, anchor)}")
    if isinstance(anchor, str):
        file.write_text(text.replace(anchor, planted, 1))
    else:
        match = anchor.search(text)
        file.write_text(text[: match.start(2)] + planted + text[match.end(2) :])
else:
    raise SystemExit(f"unknown mode {mode}")
PY
}

if [ "${1:-}" = "--anchors" ]; then
  if problems=$(plants anchors); then
    echo "ANCHORS $0 ok"
    exit 0
  fi
  echo "ANCHORS $0 cannot be planted: $problems"
  exit 1
fi

out="${BUILD_ARTIFACT_DIR:?}/crypto-init-sabotage"
# Every leg that showed its detector red and left the tree as it was.
legs=0
mkdir -p "$out"
module=crates/hv-sys/src/crypto_init.rs
inference=crates/hv-inference/src/store/sqlite.rs
rc=apps/throttle-rc/src/edge.rs
observatory=crates/throttle-observatory/src/spool.rs
module_original="$out/crypto_init.rs.original"
inference_original="$out/inference-sqlite.rs.original"
rc_original="$out/rc-edge.rs.original"
observatory_original="$out/observatory-spool.rs.original"
gate=build/cargo-check.mjs
gate_original="$out/cargo-check.mjs.original"
cp "$module" "$module_original"
cp "$inference" "$inference_original"
cp "$rc" "$rc_original"
cp "$observatory" "$observatory_original"
cp "$gate" "$gate_original"
restore_all() {
  cp "$module_original" "$module"
  cp "$inference_original" "$inference"
  cp "$rc_original" "$rc"
  cp "$observatory_original" "$observatory"
  cp "$gate_original" "$gate"
}
trap restore_all EXIT

hv_sys_detector=crypto_init::tests::initialised_is_false_before_and_true_after_success
path_detector=crypto_init::tests::provider_search_path_is_absolute_and_dev_null_is_not_a_directory
hv_sys_message='OBSERVED crypto_init state set before the hv-sys opener'
inference_detector=provider_search_path_does_not_load_planted_modules
inference_message='OBSERVED crypto_init state set before the hv-inferenced provider opener'
rc_detector=throttle_rc_edge_store_opens_with_observable_config_plant
rc_message='OBSERVED crypto_init state set before the throttle-rc opener'
observatory_detector=observatory_spool_opens_with_observable_config_plant
observatory_message='OBSERVED crypto_init state set before the throttle-observatory opener'

run_green_hv_sys() {
  local log=$1
  cargo test --locked -p hv-sys --features crypto-init --lib "$hv_sys_detector" -- --exact >"$log" 2>&1
  grep -Fq 'running 1 test' "$log"
  grep -Fq "test $hv_sys_detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_green_path() {
  local log=$1
  cargo test --locked -p hv-sys --features crypto-init --lib "$path_detector" -- --exact >"$log" 2>&1
  grep -Fq 'running 1 test' "$log"
  grep -Fq "test $path_detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_green_inference() {
  local log=$1
  cargo test --locked -p hv-inferenced --test crypto_init_unit "$inference_detector" -- --exact >"$log" 2>&1
  grep -Fq 'running 1 test' "$log"
  grep -Fq "test $inference_detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_green_inference_config() {
  local log=$1
  cargo test --locked -p hv-inferenced --test crypto_init_unit hv_inferenced_store_opens_with_observable_config_plant -- --exact >"$log" 2>&1
  grep -Fq 'running 1 test' "$log"
  grep -Fq 'test hv_inferenced_store_opens_with_observable_config_plant ... ok' "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_green_rc() {
  local log=$1
  cargo test --locked -p throttle-rc --test crypto_init "$rc_detector" -- --exact >"$log" 2>&1
  grep -Fq 'running 1 test' "$log"
  grep -Fq "test $rc_detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_green_observatory() {
  local log=$1
  cargo test --locked -p throttle-observatory --features host --test crypto_init "$observatory_detector" -- --exact >"$log" 2>&1
  grep -Fq 'running 1 test' "$log"
  grep -Fq "test $observatory_detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_red() {
  local package=$1 test_target=$2 detector=$3 message=$4 log=$5
  set +e
  cargo test --locked -p "$package" $test_target "$detector" -- --exact >"$log" 2>&1
  local status=$?
  set -e
  [ "$status" -ne 0 ]
  grep -Fq 'running 1 test' "$log"
  grep -Fq "$message" "$log"
  grep -Fq "test $detector ... FAILED" "$log"
}

run_green_hv_sys "$out/baseline-hv-sys.log"
run_green_inference "$out/baseline-hv-inferenced.log"
run_green_rc "$out/baseline-throttle-rc.log"
run_green_observatory "$out/baseline-observatory.log"
run_green_path "$out/baseline-path.log"

# Plant 0a: the C literal OpenSSL receives moved under a world-writable parent
# must red the fixed absolute path witness by its parent message. The Rust
# constant is derived from this literal, so one plant moves the path everywhere.
plants plant path
path_message="OBSERVED the provider search path's parent is not /dev/null"
set +e
cargo test --locked -p hv-sys --features crypto-init --lib "$path_detector" -- --exact >"$out/path.red.log" 2>&1
path_status=$?
set -e
if [ "$path_status" -eq 0 ] || ! grep -Fq 'running 1 test' "$out/path.red.log" \
  || ! grep -Fq "test $path_detector ... FAILED" "$out/path.red.log" \
  || ! grep -Fq "$path_message" "$out/path.red.log"; then
  echo "SABOTAGE MISSED: unsafe provider search path did not red the named unit test by its parent message"
  exit 1
fi
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_path "$out/path.restored.log"

# Plant 0b: the state read always answers true and must fail its fresh-process witness.
plants plant state-true
run_red hv-sys '--features crypto-init --lib' "$hv_sys_detector" "$hv_sys_message" "$out/state.red.log"
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_hv_sys "$out/state.restored.log"

plants plant skip-hv-sys
run_red hv-sys '--features crypto-init --lib' "$hv_sys_detector" 'OBSERVED missing crypto_init state after the hv-sys opener' "$out/skip-hv-sys.red.log"
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_hv_sys "$out/skip-hv-sys.restored.log"

# Plant-TRUE: every witness binary must reject a state that starts true.
plants plant state-true
run_red hv-sys '--features crypto-init --lib' "$hv_sys_detector" "$hv_sys_message" "$out/true-hv-sys.red.log"
run_red hv-inferenced '--test crypto_init_unit' "$inference_detector" "$inference_message" "$out/true-hv-inferenced.red.log"
run_red throttle-rc '--test crypto_init' "$rc_detector" "$rc_message" "$out/true-throttle-rc.red.log"
run_red throttle-observatory '--features host --test crypto_init' "$observatory_detector" "$observatory_message" "$out/true-observatory.red.log"
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_hv_sys "$out/true-hv-sys.restored.log"
run_green_inference "$out/true-hv-inferenced.restored.log"
run_green_rc "$out/true-throttle-rc.restored.log"
run_green_observatory "$out/true-observatory.restored.log"

# Plant-TRUE path: removing the no-load-config flag must make the applied
# provider configuration observable in the hv-inferenced witness.
plants plant no-load-config
run_red hv-inferenced '--test crypto_init_unit' hv_inferenced_store_opens_with_observable_config_plant 'crypto_init did not suppress the plant' "$out/no-config.red.log"
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_inference_config "$out/no-config.restored.log"

# Plant-SKIP: remove each opener's ensure call and require the true-after
# witness to fail by name.
plants plant skip-inference
run_red hv-inferenced '--test crypto_init_unit' "$inference_detector" 'OBSERVED missing crypto_init state after the hv-inferenced provider opener' "$out/skip-hv-inferenced.red.log"
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_inference "$out/skip-hv-inferenced.restored.log"

plants plant skip-rc
run_red throttle-rc '--test crypto_init' "$rc_detector" 'OBSERVED missing crypto_init state after the throttle-rc opener' "$out/skip-throttle-rc.red.log"
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_rc "$out/skip-throttle-rc.restored.log"

plants plant skip-observatory
run_red throttle-observatory '--features host --test crypto_init' "$observatory_detector" 'OBSERVED missing crypto_init state after the throttle-observatory opener' "$out/skip-observatory.red.log"
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_observatory "$out/skip-observatory.restored.log"

plants plant skip-open-in-memory
set +e
node build/cargo-check.mjs --crypto-init-scan >"$out/scan-memory.red.log" 2>&1
scan_status=$?
set -e
if [ "$scan_status" -eq 0 ] || ! grep -Fq 'crates/hv-inference/src/store/sqlite.rs' "$out/scan-memory.red.log"; then
  echo "SABOTAGE MISSED: scan did not name the in-memory opener without crypto_init"
  exit 1
fi
restore_all
git diff --exit-code
legs=$((legs + 1))
run_green_inference "$out/scan-memory.restored.log"
node build/cargo-check.mjs --crypto-init-scan >"$out/scan.restored.log" 2>&1
grep -Fq '0 problems' "$out/scan.restored.log"

# Self-test count pin (integration, gate-tool rule): an early return before the
# OpenSSL gate's cases must change the pinned self-test count.
# The count is read from the baseline run of this tree. A number written here
# went stale as the gate grew cases (240 here while the gate ran 429), and the
# script then stopped at its own baseline.
node build/cargo-check.mjs --self-test >"$out/self-test.baseline.log" 2>&1
self_test_cases=$(grep -o -E '[0-9]+ self-test cases, 0 failures' "$out/self-test.baseline.log" | head -1 | grep -o -E '^[0-9]+')
[ "${self_test_cases:-0}" -gt 0 ]
plants plant self-test-early-return
cmp -s "$gate_original" "$gate" && { echo "self-test plant was not applied"; exit 1; }
set +e
node build/cargo-check.mjs --self-test >"$out/self-test.red.log" 2>&1
set -e
if grep -Fq "$self_test_cases self-test cases" "$out/self-test.red.log"; then
  echo "SABOTAGE MISSED: an early return before the OpenSSL gate kept the self-test count"
  exit 1
fi
restore_all
git diff --exit-code
legs=$((legs + 1))
node build/cargo-check.mjs --self-test >"$out/self-test.restored.log" 2>&1
grep -Fq "$self_test_cases self-test cases, 0 failures" "$out/self-test.restored.log"

echo "RESTORED crypto-init sabotage legs"

# Ten legs over nine plants (the state-true plant runs twice). A leg that does
# not show its detector red ends the script above, so every counted leg was
# red: eight by a test's name and its message (the second state-true leg by
# four tests), one by the crypto-init scan naming the file, one by the gate
# self-test's changed count.
echo "SUMMARY $(basename "$0"): PLANTS $legs, RED BY NAME $legs"
test "$legs" = 10
