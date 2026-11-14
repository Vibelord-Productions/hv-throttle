#!/usr/bin/env bash
# Run only in a managed job. P3 (J11 option B): one plant in the exported
# MethodName enum, watched by name, the file restored after:
# - work-method-exported: the rocket.app/1 method enum lists one Work port
#   method again (work/propose), so the dedicated MethodName agreement
#   check and the checked-in export drift test must both fail.
# Baseline green, plant, both detectors FAILED by name, restore with no diff
# left, green again.
set -euo pipefail
cd "$(dirname "$0")/../../.."

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/p3-work-methods-sabotage"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
source_file=crates/hv-contracts/src/conversation/rocket_app/schema.rs
detector_enum=every_wire_enum_agrees_with_serde_and_its_schema
detector_drift=checked_in_export_matches_the_generated_documents
cp "$source_file" "$out/schema.rs.original"
restore() { cp "$out/schema.rs.original" "$source_file"; }
trap restore EXIT

run_detectors() {
  cargo test --locked --no-fail-fast -p hv-contracts --all-features \
    --test schema_subset --test schema_drift \
    -- --exact "$detector_enum" "$detector_drift"
}

judge_green() {
  local log=$1 name=$2
  for detector in "$detector_enum" "$detector_drift"; do
    grep -Fxq "test $detector ... ok" "$log" || { cat "$log"; echo "$name: $detector did not pass" >&2; exit 1; }
  done
  [ "$(grep -c "test result: ok. 1 passed" "$log")" -eq 2 ] || { cat "$log"; echo "$name: expected one test per binary" >&2; exit 1; }
  echo "$name: $detector_enum ... ok; $detector_drift ... ok (1 test per binary)"
}

run_detectors > "$out/baseline.log" 2>&1 || true
judge_green "$out/baseline.log" baseline

python3 -I - <<'PY'
from pathlib import Path
p = Path("crates/hv-contracts/src/conversation/rocket_app/schema.rs")
s = p.read_text()
anchor = "            .filter(|method| !method.is_work_port_method())\n"
if s.count(anchor) != 1:
    raise SystemExit("the anchor must occur exactly once")
plant = "            .filter(|method| !method.is_work_port_method() || **method == MethodName::WorkPropose)\n"
p.write_text(s.replace(anchor, plant))
PY
cmp -s "$out/schema.rs.original" "$source_file" && { echo "work-method-exported: fault was not applied" >&2; exit 1; }
if run_detectors > "$out/sabotage.log" 2>&1; then
  cat "$out/sabotage.log"
  echo "work-method-exported: detectors did not fail" >&2
  exit 1
fi
for detector in "$detector_enum" "$detector_drift"; do
  grep -Fq "test $detector ... FAILED" "$out/sabotage.log" || {
    cat "$out/sabotage.log"
    echo "work-method-exported: the run failed but $detector was not reported FAILED" >&2
    exit 1
  }
done
echo "work-method-exported: detected ($detector_enum FAILED, $detector_drift FAILED)"

restore
git diff --exit-code -- "$source_file"
run_detectors > "$out/restored.log" 2>&1 || true
judge_green "$out/restored.log" restored
