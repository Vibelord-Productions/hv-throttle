#!/usr/bin/env bash
# Managed job only. VIBE-3192: three members of the Work documents are read
# under a crate-private name (ports/work/wire.rs), and the strict view reads
# the enum of a value so named as a string or as a one-member object whose
# member is a variant that holds data (conversation/rocket_app/strict.rs).
# Legs A, B, C: one member loses its name (a reply's `value`, a reply's
# `error`, `work/control`'s `control`), and its pin reds by exact name.
# Leg D: the object form is admitted for a value that is not named, and the
# nested-enum pin reds. Leg E: a value-free variant is admitted as an object,
# and its pin reds. Leg F: a second member is admitted, and its pin reds.
set -euo pipefail
# The plant receipt's own count: every plant prints the source's hash before
# and after, and the script ends with how many plants it applied and how many
# read red by exact test name.
plants=0
reds=0
changed() {
  plants=$((plants + 1))
  echo "changed: $2 $(sha256sum < "$1" | cut -c1-12) -> $(sha256sum < "$2" | cut -c1-12)"
}
cd "$(dirname "$0")/../../.."
out="${BUILD_ARTIFACT_DIR:?BUILD_ARTIFACT_DIR is required}/work-reply-object-enum"
mkdir -p "$out"
wire=crates/hv-contracts/src/ports/work/wire.rs
strict=crates/hv-contracts/src/conversation/rocket_app/strict.rs
cp "$wire" "$out/wire.rs.original"
cp "$strict" "$out/strict.rs.original"
restore() { cp "$out/wire.rs.original" "$wire"; cp "$out/strict.rs.original" "$strict"; }
trap restore EXIT
tests=conversation::rocket_app::work::tests
status="$tests::a_status_reply_reads_completed_failed_and_awaiting_input"
refusal="$tests::an_error_reply_reads_every_refusal_that_holds_data"
answer="$tests::a_control_request_reads_an_elicitation_answer"
nested="$tests::the_name_reaches_the_members_own_enum_and_no_enum_nested_inside_it"
value_free="$tests::a_value_free_variant_written_as_an_object_is_refused_in_a_named_member"
second="$tests::an_enum_object_with_a_second_member_is_refused"
# One detector run: $1 the log's stem, $2 the test, $3 "ok" or "FAILED".
detect() {
  local log="$out/$1.log" result=0
  cargo test --locked -p hv-contracts --all-features --lib "$2" -- --exact > "$log" 2>&1 || result=$?
  grep -Fxq "running 1 test" "$log" || { cat "$log"; echo "$1: the detector did not run one test" >&2; exit 1; }
  grep -Fxq "test $2 ... $3" "$log" || { cat "$log"; echo "$1: no '$2 ... $3' line" >&2; exit 1; }
  if [ "$3" = ok ]; then
    [ "$result" -eq 0 ] || { cat "$log"; echo "$1: cargo test exited $result" >&2; exit 1; }
  else
    [ "$result" -ne 0 ] || { cat "$log"; echo "$1: the detector did not fail" >&2; exit 1; }
    grep -F "OBSERVED" "$log" | head -1 | cut -c1-320 || true
  fi
  echo "$1: $2 ... $3"
}
restored() {
  restore
  cmp -s "$out/wire.rs.original" "$wire" || { echo "restore failed: $wire" >&2; exit 1; }
  cmp -s "$out/strict.rs.original" "$strict" || { echo "restore failed: $strict" >&2; exit 1; }
  git diff --exit-code -- "$wire" "$strict"
}
# $1 the leg's letter, $2 the planted file, $3 what the plant does, $4 the
# detector.
judge() {
  local original="$out/$(basename "$2").original"
  cmp -s "$original" "$2" && { echo "leg $1 plant was not applied" >&2; exit 1; }
  changed "$original" "$2"
  echo "plant (leg $1): $3"
  detect "sabotage-$1" "$4" FAILED
  reds=$((reds + 1))
  restored
  detect "restored-$1" "$4" ok
}
detect baseline-status "$status" ok
detect baseline-refusal "$refusal" ok
detect baseline-answer "$answer" ok
detect baseline-nested "$nested" ok
detect baseline-value-free "$value_free" ok
detect baseline-second "$second" ok

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/ports/work/wire.rs")
text = path.read_text()
needle = '        #[serde(deserialize_with = "object_enum")]\n        value: T,\n'
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "        value: T,\n"))
PY
judge a "$wire" "a reply's value is read without its name" "$status"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/ports/work/wire.rs")
text = path.read_text()
needle = '        #[serde(deserialize_with = "object_enum")]\n        error: WorkError,\n'
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "        error: WorkError,\n"))
PY
judge b "$wire" "a reply's error is read without its name" "$refusal"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/ports/work/wire.rs")
text = path.read_text()
needle = '    #[serde(deserialize_with = "object_enum")]\n    pub control: AttemptControl,\n'
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "    pub control: AttemptControl,\n"))
PY
judge c "$wire" "work/control's control is read without its name" "$answer"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/conversation/rocket_app/strict.rs")
text = path.read_text()
needle = "        let read = if self.object_enum {\n            let either = StrOrObject {\n"
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
planted = "        let read = if self.object_enum || true {\n            let either = StrOrObject {\n"
path.write_text(text.replace(needle, planted))
PY
judge d "$strict" "the object form is admitted for a value that is not named" "$nested"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/conversation/rocket_app/strict.rs")
text = path.read_text()
needle = "        Err(de::Error::custom(VALUE_FREE))\n"
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "        let _ = VALUE_FREE;\n        Ok(())\n"))
PY
judge e "$strict" "a value-free variant is admitted as an object" "$value_free"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/conversation/rocket_app/strict.rs")
text = path.read_text()
needle = "            Some(_) => Err(de::Error::custom(SECOND_MEMBER)),\n"
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
planted = "            Some(_) => {\n                let _ = SECOND_MEMBER;\n                Ok(value)\n            }\n"
path.write_text(text.replace(needle, planted))
PY
judge f "$strict" "a second member of an enum object is admitted" "$second"
echo "SUMMARY $(basename "$0"): plants=$plants red_by_name=$reds"
