#!/usr/bin/env bash
# Graph roles step 2 sabotage: skip relocation of an inheritable descriptor on a target.
set -euo pipefail
cd "$(dirname "$0")/../../.."
out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/graph-step2-sabotage-relocate"
mkdir -p "$out"
source_file=crates/hv-sys/src/process.rs
backup="$out/$(basename "$source_file").original"
cp "$source_file" "$backup"
test_name=process::tests::a_descriptor_already_on_a_target_is_relocated_not_lost
restore() { cp "$backup" "$source_file"; }
trap restore EXIT
run_detector() { cargo test --locked -p hv-sys --lib "$test_name" -- --exact --nocapture; }
run_detector > "$out/baseline.log" 2>&1
cat "$out/baseline.log"
grep -Fxq "test $test_name ... ok" "$out/baseline.log"
echo "baseline: $test_name ... ok"
python3 -I - "$source_file" <<'PY2'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text()
needle = '''        // handover-relocate-inheritable-target
        if flags & libc::FD_CLOEXEC == 0 {
'''
assert s.count(needle) == 1
p.write_text(s.replace(needle, '''        // handover-relocate-inheritable-target
        if flags & libc::FD_CLOEXEC != 0 { // sabotage: skip inheritable relocation
'''))
PY2
cmp -s "$backup" "$source_file" && { echo "graph-step2-sabotage-relocate: fault was not applied" >&2; exit 1; }
echo "plant: handover skips relocation of an inheritable target"
set +e
run_detector > "$out/sabotage.log" 2>&1
status=$?
set -e
cat "$out/sabotage.log"
grep -Fxq "test $test_name ... FAILED" "$out/sabotage.log"
echo "detector: $test_name ... FAILED"
test "$status" -ne 0
restore
git diff --exit-code -- "$source_file"
echo "restore: $source_file matches original"
run_detector > "$out/restored.log" 2>&1
cat "$out/restored.log"
grep -Fxq "test $test_name ... ok" "$out/restored.log"
echo "restored: $test_name ... ok"
