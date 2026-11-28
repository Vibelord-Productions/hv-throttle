#!/usr/bin/env bash
# plant-anchors: yes
# Lanes W22 (MA-0016 section 8.6), integration's W22-TYPE: ident::PersonLabel refuses the nine direction controls
# (U+202A to U+202E, U+2066 to U+2069) and keeps the marks U+061C, U+200E and U+200F; a stored optional label that
# fails reads as absent. Run only in a managed job. The three guards ok by name first; then one plant in
# crates/hv-contracts/src/ident.rs that lets the nine through the person-label check (the text alphabet still
# applies), and each guard red by name with its own OBSERVED line; the file put back and the guards ok again.
set -euo pipefail
cd "$(dirname "$0")/../../.."
source_file=crates/hv-contracts/src/ident.rs
refuses=ident::tests::a_person_label_refuses_the_nine_direction_controls_and_keeps_the_marks
decodes=ident::tests::a_person_label_decodes_strictly_and_encodes_as_a_label
stored=ident::tests::a_stored_person_label_with_a_direction_control_reads_as_absent
# One Python program with two modes reads one anchor: `count` only counts it (build/plant-anchors.mjs asks every
# opted-in script that, without a build); `nine-let-through` puts the fault in. The planted condition is decided
# at run time, so no code becomes dead to the compiler.
plant() {
python3 -I - "$1" "$source_file" "$0" <<'PY'
import sys
from pathlib import Path
mode, p, script = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
s = p.read_text()
anchor = 'match value.chars().find(|c| is_direction_control(*c)) {'
found = s.count(anchor)
if found != 1:
    print(f"ANCHORS {script} cannot be planted: the person-label check's find occurs {found} times, not once")
    sys.exit(1)
if mode == 'count':
    print(f'ANCHORS {script} ok')
    sys.exit(0)
if mode == 'nine-let-through':
    s = s.replace(
        anchor,
        '// sabotage: the nine direction controls let through the person-label check\n'
        '    match value.chars().find(|c| is_direction_control(*c) && std::env::var_os("HV_W22_PLANT_NEVER_SET").is_some()) {',
        1,
    )
else:
    sys.exit(f'unknown plant {mode}')
p.write_text(s)
PY
}
if [ "${1:-}" = "--anchors" ]; then
  plant count
  exit 0
fi
out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/person-label-sabotage"
mkdir -p "$out"
backup="$out/ident.rs.original"
cp "$source_file" "$backup"
restore() { cp "$backup" "$source_file"; }
trap restore EXIT
# cargo's stdout (the harness lines and the failures) apart from its stderr (the build).
run() {
  timeout 2400 cargo test --locked -p hv-contracts --lib --no-fail-fast -- --exact "$refuses" "$decodes" "$stored" \
    > "$1" 2> "$1.stderr"
}
# A red counts only when the tests ran to their assertions: no compile error in the build's stream.
reached() {
  if grep -Eq "error\[|could not compile" "$1.stderr"; then
    echo "the plant did not reach the assertions: $1.stderr" >&2
    exit 1
  fi
}
ok_by_name() {
  for unit in "$refuses" "$decodes" "$stored"; do
    grep -Fxq "test $unit ... ok" "$1" || { echo "$unit not ok by name in $1" >&2; exit 1; }
  done
}
red_by_name() {
  grep -Fxq "test $1 ... FAILED" "$3" || { echo "nine-let-through: $1 is not red by name" >&2; exit 1; }
  grep -Fq "$2" "$3" "$3.stderr" || { echo "nine-let-through: $1 is red for another reason than the plant" >&2; exit 1; }
}

set +e
run "$out/baseline.log"
status=$?
set -e
test "$status" -eq 0 || { echo "baseline: the guards did not pass" >&2; exit 1; }
ok_by_name "$out/baseline.log"
echo "baseline: the three guards ok by name"

plant nine-let-through
if cmp -s "$backup" "$source_file"; then echo "plant nine-let-through was not put in" >&2; exit 1; fi
set +e
run "$out/planted.log"
status=$?
set -e
test "$status" -ne 0 || { echo "nine-let-through: the guards passed with the plant in" >&2; exit 1; }
reached "$out/planted.log"
red_by_name "$refuses" "OBSERVED U+202A accepted in a person label" "$out/planted.log"
red_by_name "$decodes" "OBSERVED U+202A decoded into a person label" "$out/planted.log"
red_by_name "$stored" "OBSERVED U+202A read from the store as a label" "$out/planted.log"
echo "plant nine-let-through: the three guards red by name with their OBSERVED lines"

restore
git diff --exit-code -- "$source_file"
set +e
run "$out/restored.log"
status=$?
set -e
test "$status" -eq 0 || { echo "restore: the guards did not pass" >&2; exit 1; }
ok_by_name "$out/restored.log"
echo "restore: $source_file matches the original and the guards are ok again"
echo "plant person-label: one plant, three guards red by name"
