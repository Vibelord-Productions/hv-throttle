#!/usr/bin/env bash
# plant-anchors: yes
# Row 5c-18-corpus (lanes-drop): the shared upload outcomes table. Run only in a managed job. Both readers ok
# first (the contract's own decoder in crates/hv-contracts/tests/upload.rs and the Hyper page's list in
# apps/hyper-web/test/uploads.test.mjs); then four plants, one at a time, each red by name in the reader that
# guards it, and every file put back after each; both readers ok again at the end:
#   contract-digest-unchecked  the contract takes a digest that is not 64 lowercase hex digits
#   contract-stored-loose      the contract takes a stored outcome that also carries a refusal
#   page-label-unchecked       the page takes a dropped name with a control character, or past 256 bytes
#   table-case-flipped         the table says the contract takes a digest in capitals (both readers red)
set -euo pipefail
cd "$(dirname "$0")/../../.."
contract=crates/hv-contracts/src/upload.rs
page=apps/hyper-web/src/uploads.mjs
table=crates/hv-contracts/conformance/upload/outcomes.json
rust_test=every_case_of_the_shared_upload_outcomes_table_decodes_as_its_ok_says
page_test="an outcome is read by the contract's rules"
plants=(contract-digest-unchecked contract-stored-loose page-label-unchecked table-case-flipped)
declare -A plant_reader=(
  [contract-digest-unchecked]=rust
  [contract-stored-loose]=rust
  [page-label-unchecked]=page
  [table-case-flipped]=both
)
plant() {
python3 -I - "$1" "$contract" "$page" "$table" "$0" <<'PY'
import sys
from pathlib import Path
mode, contract, page, table, script = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), sys.argv[5]
FLIP_AT = '      "why": "a digest in capitals",\n'
plants = {
    'contract-digest-unchecked': (contract, '        if !sha256_hex(w.sha256.as_str()) {\n',
                                  '        // sabotage: the digest is taken unread\n        if false {\n'),
    'contract-stored-loose': (contract, '            (UploadOutcomeWord::Stored, Some(upload), None) => Ok(Self::Stored {\n',
                              '            // sabotage: a stored outcome may carry a refusal\n'
                              '            (UploadOutcomeWord::Stored, Some(upload), _) => Ok(Self::Stored {\n'),
    'page-label-unchecked': (page, '  if (!label(wire.dropped)) return no;\n',
                             '  // sabotage: the dropped name is taken unread\n  if (typeof wire.dropped !== "string") return no;\n'),
    'table-case-flipped': (table, FLIP_AT, None),
}
bad = [name for name, (path, found, _) in plants.items() if path.read_text().count(found) != 1]
if bad:
    print(f'ANCHORS {script} cannot be planted: these anchors do not occur exactly once: {", ".join(bad)}')
    sys.exit(1)
if mode == 'count':
    print(f'ANCHORS {script} ok')
    sys.exit(0)
if mode not in plants:
    sys.exit(f'unknown plant {mode}')
path, found, planted = plants[mode]
text = path.read_text()
if planted is None:
    # Flip the first `"ok": false` after the anchored case's `why`.
    at = text.index(found)
    ok_at = text.index('"ok": false', at)
    text = text[:ok_at] + '"ok": true' + text[ok_at + len('"ok": false'):]
else:
    text = text.replace(found, planted, 1)
path.write_text(text)
PY
}
if test "${1:-}" = "--anchors"; then
  plant count
  exit 0
fi
out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/upload-outcomes-sabotage"
mkdir -p "$out"
for f in "$contract" "$page" "$table"; do cp "$f" "$out/$(basename "$f").original"; done
restore() { for f in "$contract" "$page" "$table"; do cp "$out/$(basename "$f").original" "$f"; done; }
trap restore EXIT
rust_run() { timeout 1800 cargo test -p hv-contracts --locked --test upload; }
page_run() { timeout 600 node --max-old-space-size=4096 --test --test-reporter=tap apps/hyper-web/test/uploads.test.mjs; }
rust_red() { grep -Eq "^test $rust_test \.\.\. FAILED" "$1" && grep -q 'cases that disagree with their ok' "$1" && ! grep -q '^error\[E' "$1"; }
page_red() {
  grep -Eq '^ *not ok [0-9]+ - ' "$1" && grep -E '^ *not ok [0-9]+ - ' "$1" | grep -qF -- "$page_test" \
    && grep -q 'ERR_ASSERTION' "$1" && ! grep -Eq 'ERR_MODULE_NOT_FOUND|SyntaxError|ReferenceError' "$1"
}
rust_run > "$out/baseline-rust.log" 2>&1 || { echo "the contract's reader is not ok at the baseline" >&2; exit 1; }
grep -Eq "^test $rust_test \.\.\. ok" "$out/baseline-rust.log" || { echo "the table test did not run at the baseline" >&2; exit 1; }
page_run > "$out/baseline-page.log" 2>&1 || { echo "the page's reader is not ok at the baseline" >&2; exit 1; }
echo "baseline: the contract's reader and the page's reader take the table"
sums() { sha256sum "$contract" "$page" "$table"; }
for name in "${plants[@]}"; do
  before=$(sums)
  plant "$name"
  test "$(sums)" != "$before" || { echo "plant $name was not put in" >&2; exit 1; }
  reader=${plant_reader[$name]}
  if test "$reader" = rust || test "$reader" = both; then
    set +e; rust_run > "$out/planted-$name-rust.log" 2>&1; status=$?; set -e
    test "$status" -ne 0 || { restore; echo "$name: the contract's reader passed with the plant in" >&2; exit 1; }
    rust_red "$out/planted-$name-rust.log" || { restore; echo "$name: the table test is not red by name" >&2; exit 1; }
  fi
  if test "$reader" = page || test "$reader" = both; then
    set +e; page_run > "$out/planted-$name-page.log" 2>&1; status=$?; set -e
    test "$status" -ne 0 || { restore; echo "$name: the page's reader passed with the plant in" >&2; exit 1; }
    page_red "$out/planted-$name-page.log" || { restore; echo "$name: the page's outcome test is not red by name" >&2; exit 1; }
  fi
  restore
  echo "plant $name: red by name in the $reader reader"
done
git diff --exit-code -- "$contract" "$page" "$table"
rust_run > "$out/restored-rust.log" 2>&1 || { echo "the contract's reader is not ok after restore" >&2; exit 1; }
page_run > "$out/restored-page.log" 2>&1 || { echo "the page's reader is not ok after restore" >&2; exit 1; }
echo "restore: every file matches the original and both readers take the table again"
echo "plant upload outcomes: ${#plants[@]} plants, each red by name"
