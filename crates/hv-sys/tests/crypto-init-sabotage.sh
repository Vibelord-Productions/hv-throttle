#!/usr/bin/env bash
# Managed crypto-init sabotage legs. Each plant has one anchor and one named
# detector; a plant that cannot find its anchor refuses to run.
set -euo pipefail

out="${BUILD_ARTIFACT_DIR:?}/crypto-init-sabotage"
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
python3 -I - <<'PY_PLANT_PATH'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = 'const PROVIDER_SEARCH_PATH_C: &CStr = c"/dev/null/hypervibe-openssl-modules";'
if s.count(needle) != 1:
    raise SystemExit("expected one provider search path anchor")
p.write_text(s.replace(needle, 'const PROVIDER_SEARCH_PATH_C: &CStr = c"/tmp/hypervibe-openssl-modules";', 1))
PY_PLANT_PATH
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
run_green_path "$out/path.restored.log"

# Plant 0b: the state read always answers true and must fail its fresh-process witness.
python3 -I - <<'PY_PLANT_STATE'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = "    INITIALIZED.get().is_some()"
if s.count(needle) != 1:
    raise SystemExit("expected one initialised cache read")
p.write_text(s.replace(needle, "    true", 1))
PY_PLANT_STATE
run_red hv-sys '--features crypto-init --lib' "$hv_sys_detector" "$hv_sys_message" "$out/state.red.log"
restore_all
git diff --exit-code
run_green_hv_sys "$out/state.restored.log"

python3 -I - <<'PY_SKIP_HV_SYS'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = '            ensure().expect("crypto initialization");'
if s.count(needle) != 1:
    raise SystemExit("expected hv-sys ensure anchor")
p.write_text(s.replace(needle, "            let _ = (); // PLANT-SKIP: no crypto init", 1))
PY_SKIP_HV_SYS
run_red hv-sys '--features crypto-init --lib' "$hv_sys_detector" 'OBSERVED missing crypto_init state after the hv-sys opener' "$out/skip-hv-sys.red.log"
restore_all
git diff --exit-code
run_green_hv_sys "$out/skip-hv-sys.restored.log"

# Plant-TRUE: every witness binary must reject a state that starts true.
python3 -I - <<'PY_PLANT_TRUE'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = "    INITIALIZED.get().is_some()"
if s.count(needle) != 1:
    raise SystemExit("expected one initialised cache read")
p.write_text(s.replace(needle, "    true", 1))
PY_PLANT_TRUE
run_red hv-sys '--features crypto-init --lib' "$hv_sys_detector" "$hv_sys_message" "$out/true-hv-sys.red.log"
run_red hv-inferenced '--test crypto_init_unit' "$inference_detector" "$inference_message" "$out/true-hv-inferenced.red.log"
run_red throttle-rc '--test crypto_init' "$rc_detector" "$rc_message" "$out/true-throttle-rc.red.log"
run_red throttle-observatory '--features host --test crypto_init' "$observatory_detector" "$observatory_message" "$out/true-observatory.red.log"
restore_all
git diff --exit-code
run_green_hv_sys "$out/true-hv-sys.restored.log"
run_green_inference "$out/true-hv-inferenced.restored.log"
run_green_rc "$out/true-throttle-rc.restored.log"
run_green_observatory "$out/true-observatory.restored.log"

# Plant-TRUE path: removing the no-load-config flag must make the applied
# provider configuration observable in the hv-inferenced witness.
python3 -I - <<'PY_PLANT_CONFIG'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = "const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x0000_0080;"
if s.count(needle) != 1:
    raise SystemExit("expected one no-load-config anchor")
p.write_text(s.replace(needle, "const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0;", 1))
PY_PLANT_CONFIG
run_red hv-inferenced '--test crypto_init_unit' hv_inferenced_store_opens_with_observable_config_plant 'crypto_init did not suppress the plant' "$out/no-config.red.log"
restore_all
git diff --exit-code
run_green_inference_config "$out/no-config.restored.log"

# Plant-SKIP: remove each opener's ensure call and require the true-after
# witness to fail by name.
python3 -I - <<'PY_SKIP_INFERENCE'
from pathlib import Path
import re
p = Path("crates/hv-inference/src/store/sqlite.rs")
s = p.read_text()
match = re.search(r'(    pub fn open\(path: &Path\) -> Result<Self, StoreError> \{\n)(        ensure\(\)\.map_err\(\|error\| StoreError::Backend\(format!\("crypto_init: \{error\}"\)\)\)\?;)', s)
if not match:
    raise SystemExit("expected hv-inference open ensure anchor")
p.write_text(s[:match.start(2)] + "    let _ = (); // PLANT-SKIP: no crypto init\n" + s[match.end(2):])
PY_SKIP_INFERENCE
run_red hv-inferenced '--test crypto_init_unit' "$inference_detector" 'OBSERVED missing crypto_init state after the hv-inferenced provider opener' "$out/skip-hv-inferenced.red.log"
restore_all
git diff --exit-code
run_green_inference "$out/skip-hv-inferenced.restored.log"

python3 -I - <<'PY_SKIP_RC'
from pathlib import Path
p = Path("apps/throttle-rc/src/edge.rs")
s = p.read_text()
needle = "        ensure().map_err(|error| EdgeError::Storage(format!(\"crypto_init: {error}\")))?;"
if s.count(needle) != 1:
    raise SystemExit("expected throttle-rc ensure anchor")
p.write_text(s.replace(needle, "        let _ = (); // PLANT-SKIP: no crypto init", 1))
PY_SKIP_RC
run_red throttle-rc '--test crypto_init' "$rc_detector" 'OBSERVED missing crypto_init state after the throttle-rc opener' "$out/skip-throttle-rc.red.log"
restore_all
git diff --exit-code
run_green_rc "$out/skip-throttle-rc.restored.log"

python3 -I - <<'PY_SKIP_OBSERVATORY'
from pathlib import Path
p = Path("crates/throttle-observatory/src/spool.rs")
s = p.read_text()
needle = "            ensure().map_err(|error| SpoolError::Index(format!(\"crypto_init: {error}\")))?;"
if s.count(needle) != 1:
    raise SystemExit("expected observatory ensure anchor")
p.write_text(s.replace(needle, "            let _ = (); // PLANT-SKIP: no crypto init", 1))
PY_SKIP_OBSERVATORY
run_red throttle-observatory '--features host --test crypto_init' "$observatory_detector" 'OBSERVED missing crypto_init state after the throttle-observatory opener' "$out/skip-observatory.red.log"
restore_all
git diff --exit-code
run_green_observatory "$out/skip-observatory.restored.log"

python3 -I - <<'PY_SKIP_SCAN'
from pathlib import Path
p = Path("crates/hv-inference/src/store/sqlite.rs")
s = p.read_text()
needle = "        ensure().map_err(|error| StoreError::Backend(format!(\"crypto_init: {error}\")))?;\n        Ok(SqliteStore {\n            conn: Connection::open_in_memory()"
if s.count(needle) != 1:
    raise SystemExit("expected open_in_memory ensure anchor")
p.write_text(s.replace(needle, "        let _ = (); // PLANT-SKIP: no crypto init\n        Ok(SqliteStore {\n            conn: Connection::open_in_memory()", 1))
PY_SKIP_SCAN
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
run_green_inference "$out/scan-memory.restored.log"
node build/cargo-check.mjs --crypto-init-scan >"$out/scan.restored.log" 2>&1
grep -Fq '0 problems' "$out/scan.restored.log"

# Self-test count pin (integration, gate-tool rule): an early return before the
# OpenSSL gate's cases must change the pinned self-test count.
self_test_cases=240
node build/cargo-check.mjs --self-test >"$out/self-test.baseline.log" 2>&1
grep -Fq "$self_test_cases self-test cases, 0 failures" "$out/self-test.baseline.log"
python3 -I - <<'PY_PLANT_SELFTEST'
from pathlib import Path
p = Path("build/cargo-check.mjs")
s = p.read_text()
needle = "  // The OpenSSL gate (VIBE-3092 option A)"
if s.count(needle) != 1:
    raise SystemExit("expected one OpenSSL gate anchor")
p.write_text(s.replace(needle, "  return { cases: 0, failures };\n" + needle, 1))
PY_PLANT_SELFTEST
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
node build/cargo-check.mjs --self-test >"$out/self-test.restored.log" 2>&1
grep -Fq "$self_test_cases self-test cases, 0 failures" "$out/self-test.restored.log"

echo "RESTORED crypto-init sabotage legs"
