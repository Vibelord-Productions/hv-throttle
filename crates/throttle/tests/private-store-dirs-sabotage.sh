#!/usr/bin/env bash
# Managed private-store directory-mode sabotage leg: one plant, one named
# detector; a plant that cannot find its anchor refuses to run.
set -euo pipefail

out="${BUILD_ARTIFACT_DIR:?}/private-store-dirs-sabotage"
mkdir -p "$out"
config=crates/throttle/src/config.rs
original="$out/config.rs.original"
cp "$config" "$original"
restore() {
  cp "$original" "$config"
}
trap restore EXIT

detector=the_store_creates_its_directories_owner_only_and_keeps_an_existing_one
run_green() {
  local log=$1
  cargo test --locked -p throttle --test private_store_dirs "$detector" -- --exact >"$log" 2>&1
  grep -Fq "test $detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}

run_green "$out/baseline.log"

# Plant: the store's own directories are created with the umask default.
python3 -I - <<'PLANT'
from pathlib import Path
p = Path("crates/throttle/src/config.rs")
s = p.read_text()
needle = "std::fs::DirBuilder::new().mode(0o700).create(candidate)"
if s.count(needle) != 1:
    raise SystemExit("expected one private-directory mode anchor")
p.write_text(s.replace(needle, "std::fs::DirBuilder::new().mode(0o755).create(candidate)", 1))
PLANT
set +e
cargo test --locked -p throttle --test private_store_dirs "$detector" -- --exact >"$out/mode.red.log" 2>&1
status=$?
set -e
if [ "$status" -eq 0 ] || ! grep -Fq "test $detector ... FAILED" "$out/mode.red.log"; then
  echo "SABOTAGE MISSED: private directory mode"
  exit 1
fi
restore
run_green "$out/mode.restored.log"

git diff --exit-code
echo "RESTORED private-store directory-mode sabotage leg"
