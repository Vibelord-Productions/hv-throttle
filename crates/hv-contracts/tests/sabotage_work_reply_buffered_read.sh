#!/usr/bin/env bash
# Managed job only. VIBE-3192: the Work documents' data-holding enums are
# read through a buffered value (ports/work/wire.rs), so the session protocol
# reads what every holder writes.
# Leg A: a reply's `value` is read by the enum rule again, and the status pin
# reds by exact name. Leg B: a reply's `error` likewise, and the refusal pin
# reds. Leg C: `work/control`'s `control` likewise, and the elicitation pin
# reds. Leg D: the buffer keeps a duplicated member, and the duplicate pin
# reds.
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
out="${BUILD_ARTIFACT_DIR:?BUILD_ARTIFACT_DIR is required}/work-reply-buffered-read"
mkdir -p "$out"
wire=crates/hv-contracts/src/ports/work/wire.rs
cp "$wire" "$out/wire.rs.original"
restore() { cp "$out/wire.rs.original" "$wire"; }
trap restore EXIT
tests=conversation::rocket_app::work::tests
status="$tests::a_status_reply_reads_completed_failed_and_awaiting_input"
refusal="$tests::an_error_reply_reads_every_refusal_that_holds_data"
answer="$tests::a_control_request_reads_an_elicitation_answer"
duplicate="$tests::a_duplicated_member_inside_a_buffered_value_is_refused"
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
  git diff --exit-code -- "$wire"
}
# $1 the leg's letter, $2 what the plant does, $3 the detector.
judge() {
  cmp -s "$out/wire.rs.original" "$wire" && { echo "leg $1 plant was not applied" >&2; exit 1; }
  changed "$out/wire.rs.original" "$wire"
  echo "plant (leg $1): $2"
  detect "sabotage-$1" "$3" FAILED
  reds=$((reds + 1))
  restored
  detect "restored-$1" "$3" ok
}
detect baseline-status "$status" ok
detect baseline-refusal "$refusal" ok
detect baseline-answer "$answer" ok
detect baseline-duplicate "$duplicate" ok

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/ports/work/wire.rs")
text = path.read_text()
needle = '        #[serde(deserialize_with = "buffered")]\n        value: T,\n'
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "        value: T,\n"))
PY
judge a "a reply's value is read by the enum rule again" "$status"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/ports/work/wire.rs")
text = path.read_text()
needle = '        #[serde(deserialize_with = "buffered")]\n        error: WorkError,\n'
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "        error: WorkError,\n"))
PY
judge b "a reply's error is read by the enum rule again" "$refusal"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/ports/work/wire.rs")
text = path.read_text()
needle = '    #[serde(deserialize_with = "buffered")]\n    pub control: AttemptControl,\n'
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "    pub control: AttemptControl,\n"))
PY
judge c "work/control's control is read by the enum rule again" "$answer"

python3 -I - <<'PY'
from pathlib import Path
path = Path("crates/hv-contracts/src/ports/work/wire.rs")
text = path.read_text()
needle = "            if members.contains_key(&key) {\n"
if text.count(needle) != 1:
    raise SystemExit(f"anchor count was {text.count(needle)}, expected 1")
path.write_text(text.replace(needle, "            if false {\n"))
PY
judge d "the buffer keeps a duplicated member" "$duplicate"
echo "SUMMARY $(basename "$0"): plants=$plants red_by_name=$reds"
