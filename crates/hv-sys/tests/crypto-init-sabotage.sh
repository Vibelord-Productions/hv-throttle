#!/usr/bin/env bash
# Managed crypto-init sabotage legs. Each plant has one anchor and one named
# detector; a plant that cannot find its anchor refuses to run.
set -euo pipefail

out="${BUILD_ARTIFACT_DIR:?}/crypto-init-sabotage"
mkdir -p "$out"
module=crates/hv-sys/src/crypto_init.rs
opener=crates/hv-inference/src/store/sqlite.rs
original_module="$out/crypto_init.rs.original"
original_opener="$out/sqlite.rs.original"
cp "$module" "$original_module"
cp "$opener" "$original_opener"
restore() {
  cp "$original_module" "$module"
  cp "$original_opener" "$opener"
}
trap restore EXIT

detector=hv_inferenced_store_opens_with_observable_config_plant
run_green() {
  local log=$1
  cargo test --locked -p hv-inferenced --test crypto_init_unit "$detector" -- --exact >"$log" 2>&1
  grep -Fq "test $detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_red() {
  local log=$1
  set +e
  cargo test --locked -p hv-inferenced --test crypto_init_unit "$detector" -- --exact >"$log" 2>&1
  local status=$?
  set -e
  if [ "$status" -eq 0 ] || ! grep -Fq "test $detector ... FAILED" "$log"; then
    return 1
  fi
}

run_green "$out/baseline.log"

# Plant 0: a world-writable constant violates the fixed absolute path witness.
python3 -I - <<'PLANT'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = 'pub const PROVIDER_SEARCH_PATH: &str = "/dev/null/hypervibe-openssl-modules";'
if s.count(needle) != 1:
    raise SystemExit("expected one provider search path anchor")
p.write_text(s.replace(needle, 'pub const PROVIDER_SEARCH_PATH: &str = "/tmp/hypervibe-openssl-modules";', 1))
PLANT
set +e
cargo test --locked -p hv-sys --features crypto-init --lib provider_search_path_is_absolute_and_dev_null_is_not_a_directory -- --exact >"$out/path.red.log" 2>&1
path_status=$?
set -e
if [ "$path_status" -eq 0 ] || ! grep -Fq 'test crypto_init::tests::provider_search_path_is_absolute_and_dev_null_is_not_a_directory ... FAILED' "$out/path.red.log"; then
  echo "SABOTAGE MISSED: unsafe provider search path did not red the named unit test"
  exit 1
fi
restore
cargo test --locked -p hv-sys --features crypto-init --lib provider_search_path_is_absolute_and_dev_null_is_not_a_directory -- --exact >"$out/path.restored.log" 2>&1
grep -Fq 'test crypto_init::tests::provider_search_path_is_absolute_and_dev_null_is_not_a_directory ... ok' "$out/path.restored.log"

# Plant 0b: the state read always answers true and must fail its fresh-process witness.
python3 -I - <<'PLANT'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = "    INITIALIZED.get().is_some()"
if s.count(needle) != 1:
    raise SystemExit("expected one initialised cache read")
p.write_text(s.replace(needle, "    true", 1))
PLANT
set +e
cargo test --locked -p hv-sys --features crypto-init --lib initialised_is_false_before_and_true_after_success -- --exact >"$out/state.red.log" 2>&1
state_status=$?
set -e
if [ "$state_status" -eq 0 ] || ! grep -Fq 'test crypto_init::tests::initialised_is_false_before_and_true_after_success ... FAILED' "$out/state.red.log"; then
  echo "SABOTAGE MISSED: constant initialised state did not red the named witness"
  exit 1
fi
restore
cargo test --locked -p hv-sys --features crypto-init --lib initialised_is_false_before_and_true_after_success -- --exact >"$out/state.restored.log" 2>&1
grep -Fq 'test crypto_init::tests::initialised_is_false_before_and_true_after_success ... ok' "$out/state.restored.log"

# Plant 1: libcrypto is initialised with the default options, so the planted
# config is read.
python3 -I - <<'PLANT'
from pathlib import Path
p = Path("crates/hv-sys/src/crypto_init.rs")
s = p.read_text()
needle = "const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x0000_0080;"
if s.count(needle) != 1:
    raise SystemExit("expected one no-load-config anchor")
p.write_text(s.replace(needle, "const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0;", 1))
PLANT
if ! run_red "$out/no-config.red.log"; then
  echo "SABOTAGE MISSED: no-load-config flag removed"
  exit 1
fi
restore
run_green "$out/no-config.restored.log"

# Plant 2: the hv-inferenced store opens without the call. The scan names the
# file and the witness reads FAILED.
python3 -I - <<'PLANT'
from pathlib import Path
p = Path("crates/hv-inference/src/store/sqlite.rs")
s = p.read_text()
needle = "ensure()"
if s.count(needle) != 1:
    raise SystemExit("expected one hv-inference opener anchor")
p.write_text(s.replace(needle, "Ok(())", 1))
PLANT
set +e
node build/cargo-check.mjs --crypto-init-scan >"$out/scan.red.log" 2>&1
scan_status=$?
set -e
if [ "$scan_status" -eq 0 ] || ! grep -Fq 'crates/hv-inference/src/store/sqlite.rs' "$out/scan.red.log"; then
  echo "SABOTAGE MISSED: scan did not name the opener without crypto_init"
  exit 1
fi
if ! run_red "$out/open.red.log"; then
  echo "SABOTAGE MISSED: opener call removed"
  exit 1
fi
restore
run_green "$out/open.restored.log"
node build/cargo-check.mjs --crypto-init-scan >"$out/scan.restored.log" 2>&1

git diff --exit-code
echo "RESTORED crypto-init sabotage legs"
