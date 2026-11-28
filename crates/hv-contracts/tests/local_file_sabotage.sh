#!/usr/bin/env bash
# plant-anchors: yes
# The local-file mention's access recheck (crates/hv-contracts/src/local_file.rs; lanes-drop, Wave 5 journey 4).
# Run only in a managed job. Every test of crates/hv-contracts/tests/local_file.rs ok first; then nine plants,
# one at a time, each red by name in the test that guards it, at an assertion (no compile error), and the file
# put back after each; every test ok again at the end:
#   no-credentials     a path in a credential place is admitted
#   folder-as-file     a credential folder guards only its own name, not its tree
#   case-unfolded      names are compared without folding their case
#   link-admitted      a link is admitted
#   fifo-admitted      a FIFO, socket or device is admitted
#   other-user         another user's file is admitted
#   other-names        a file of more than one name is admitted
#   path-unbounded     a path longer than the bound is read
#   homes-unbounded    more than four home forms are taken
set -euo pipefail
cd "$(dirname "$0")/../../.."
module=crates/hv-contracts/src/local_file.rs
plants=(no-credentials folder-as-file case-unfolded link-admitted fifo-admitted other-user other-names path-unbounded homes-unbounded)
declare -A plant_reds=(
  [no-credentials]="every_credential_place_is_refused_by_its_kind_under_each_home_form"
  [folder-as-file]="every_credential_place_is_refused_by_its_kind_under_each_home_form"
  [case-unfolded]="a_credential_place_is_matched_with_its_case_folded_as_the_guard_does"
  [link-admitted]="a_link_a_folder_or_anything_but_a_regular_file_is_refused"
  [fifo-admitted]="a_fifo_a_socket_or_a_device_is_not_a_file"
  [other-user]="another_users_file_and_a_file_of_more_than_one_name_are_refused"
  [other-names]="another_users_file_and_a_file_of_more_than_one_name_are_refused"
  [path-unbounded]="a_path_or_a_home_longer_than_the_bound_is_refused"
  [homes-unbounded]="bounds_hold_at_most_four_absolute_home_forms"
)
plant() {
python3 -I - "$1" "$module" "$0" <<'PY'
import sys
from pathlib import Path
mode, path, script = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
plants = {
    'no-credentials': ('        return Err(LocalFileRefusal::Credentials);\n',
                       '        // sabotage: a credential place is admitted\n'),
    'folder-as-file': ('    if kind == PlaceKind::File && path.components().count() != place.components().count() {\n',
                       '    // sabotage: every place is one file\n    if path.components().count() != place.components().count() {\n'),
    'case-unfolded': ('    match (folded(a), folded(b)) {\n',
                      '    // sabotage: no fold\n    let _ = folded;\n    match (None::<String>, None::<String>) {\n'),
    'link-admitted': ('        Kind::Link => return Err(LocalFileRefusal::Link),\n',
                      '        // sabotage: a link is admitted\n        Kind::Link => {}\n'),
    'fifo-admitted': ('        Kind::Other => return Err(LocalFileRefusal::NotAFile),\n',
                      '        // sabotage: a FIFO is admitted\n        Kind::Other => {}\n'),
    'other-user': ('    if facts.uid != bounds.euid {\n',
                   '    // sabotage: another user is admitted\n    if false {\n'),
    'other-names': ('    if facts.nlink > 1 {\n',
                    '    // sabotage: many names are admitted\n    if false {\n'),
    'path-unbounded': ('    if facts.physical.as_os_str().len() > PATH_MAX_BYTES {\n',
                       '    // sabotage: no path bound\n    if false {\n'),
    'homes-unbounded': ('        if home_forms.len() > HOME_FORMS_MAX {\n',
                        '        // sabotage: no home bound\n        if false {\n'),
}
text = path.read_text()
bad = [name for name, (found, _) in plants.items() if text.count(found) != 1]
if bad:
    print(f'ANCHORS {script} cannot be planted: these anchors do not occur exactly once: {", ".join(bad)}')
    sys.exit(1)
if mode == 'count':
    print(f'ANCHORS {script} ok')
    sys.exit(0)
if mode not in plants:
    sys.exit(f'unknown plant {mode}')
found, planted = plants[mode]
path.write_text(text.replace(found, planted, 1))
PY
}
if test "${1:-}" = "--anchors"; then
  plant count
  exit 0
fi
out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/local-file-sabotage"
mkdir -p "$out"
cp "$module" "$out/local_file.rs.original"
restore() { cp "$out/local_file.rs.original" "$module"; }
trap restore EXIT
run() { timeout 1800 cargo test --locked -p hv-contracts --test local_file --no-fail-fast; }
all_ok() {
  if grep -q ' \.\.\. FAILED$' "$1" || ! grep -Eq '^test result: ok\. 17 passed; 0 failed' "$1"; then
    echo "not every test ok in $1" >&2; exit 1
  fi
}
run > "$out/baseline.log" 2>&1
all_ok "$out/baseline.log"
echo "baseline: every local-file recheck test ok"
for name in "${plants[@]}"; do
  before=$(sha256sum < "$module")
  plant "$name"
  test "$(sha256sum < "$module")" != "$before" || { echo "plant $name was not put in" >&2; exit 1; }
  log="$out/planted-$name.log"
  set +e
  run > "$log" 2>&1
  status=$?
  set -e
  restore
  test "$status" -ne 0 || { echo "$name: the tests passed with the plant in" >&2; exit 1; }
  if grep -Eq 'error\[E|could not compile' "$log"; then
    echo "$name: the plant did not compile" >&2; exit 1
  fi
  grep -q 'panicked at' "$log" || { echo "$name: no assertion failed" >&2; exit 1; }
  grep -Fxq "test ${plant_reds[$name]} ... FAILED" "$log" \
    || { echo "$name: the guarding test is not red by name" >&2; exit 1; }
  echo "plant $name: \"${plant_reds[$name]}\" red by name"
done
git diff --exit-code -- "$module"
run > "$out/restored.log" 2>&1
all_ok "$out/restored.log"
echo "restore: the module matches the original and every test is ok again"
echo "plant local-file: ${#plants[@]} plants, each red by name"
