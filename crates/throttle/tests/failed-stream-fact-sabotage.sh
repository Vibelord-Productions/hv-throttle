#!/usr/bin/env bash
# The failed stream's usage fact (VIBE-3458): one plant, one named detector;
# a plant that cannot find its anchor refuses to run.
set -euo pipefail

out="${BUILD_ARTIFACT_DIR:?}/failed-stream-fact-sabotage"
mkdir -p "$out"
source_file=crates/throttle/src/native_inference.rs
original="$out/native_inference.rs.original"
cp "$source_file" "$original"
restore() {
  cp "$original" "$source_file"
}
trap restore EXIT

detector=native_inference::tests::a_stream_that_ends_with_its_own_failed_line_writes_one_interrupted_fact
run_green() {
  local log=$1
  cargo test --locked -p throttle --lib "$detector" -- --exact >"$log" 2>&1
  grep -Fq "test $detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}

run_green "$out/baseline.log"

# Plant: a stream that ends with its own failed line writes no fact again
# (the terminal match hands the failed line on before the fact is written).
python3 -I - <<'PLANT'
from pathlib import Path
p = Path("crates/throttle/src/native_inference.rs")
s = p.read_text()
needle = "        let terminal = match failed {\n            None if decoder.stopped() => {"
if s.count(needle) != 1:
    raise SystemExit("expected one terminal-match anchor")
planted = "        let terminal = match failed {\n            Some(failed) => failed,\n            None if decoder.stopped() => {"
p.write_text(s.replace(needle, planted, 1))
PLANT
set +e
cargo test --locked -p throttle --lib "$detector" -- --exact >"$out/no-fact.red.log" 2>&1
status=$?
set -e
if [ "$status" -eq 0 ] || ! grep -Fq "test $detector ... FAILED" "$out/no-fact.red.log"; then
  echo "SABOTAGE MISSED: the failed stream's fact"
  exit 1
fi
if ! grep -Fq "EXPECTED exactly one interrupted fact and no completed one" "$out/no-fact.red.log"; then
  echo "SABOTAGE RED FOR ANOTHER REASON: the failed stream's fact"
  exit 1
fi
restore
run_green "$out/no-fact.restored.log"

git diff --exit-code
echo "RESTORED failed-stream fact sabotage leg"
