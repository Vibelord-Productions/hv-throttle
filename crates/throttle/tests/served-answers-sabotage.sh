#!/usr/bin/env bash
# plant-anchors: yes
# plant-detectors: crates/throttle/src/proxy/served_answer_fixtures.rs every_served_refusal_is_the_recorded_emulator_fixture
# plant-detectors: crates/throttle/src/proxy/served_answer_fixtures.rs every_refusal_variant_has_a_fixture_and_the_token_refusal_is_terminal
#
# Managed sabotage legs for VIBE-3861's Throttle seam: the emulator fixtures
# under crates/throttle/tests/fixtures/emulator/served-answers are the
# answers a pool port serves when Throttle refuses a request, so a change to
# any served refusal, or a file no refusal writes, turns the fixture test
# red. Each plant has one anchor; a plant that cannot find its anchor refuses
# to run.
#   S1 the token refusal is no longer terminal (x-should-retry: false gone
#      from Unauthorized): red in the fixture test and the variant test.
#   S2 the Codex refusal body drops its reason: red in the fixture test.
#   S3 the pool-exhaustion words change: red in the fixture test.
#   S4 a file no refusal writes sits in the fixture folder: red in the
#      fixture test.
# Each red prints "RED BY NAME <test> (<plant>)", and the script closes on
# "PLANTS 4, RED BY NAME 5". Each plant is restored and the detectors run
# green again; the script ends on a clean tree.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
proxy=crates/throttle/src/proxy.rs
taxonomy=crates/throttle/src/refusal_taxonomy.rs
stray=crates/throttle/tests/fixtures/emulator/served-answers/stray.json
fixture_test=proxy::served_answer_fixtures::corpus::every_served_refusal_is_the_recorded_emulator_fixture
variant_test=proxy::served_answer_fixtures::corpus::every_refusal_variant_has_a_fixture_and_the_token_refusal_is_terminal

# One definition serves anchor counting and planting.
plant() {
  python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

mode, which = sys.argv[1], sys.argv[2]
PROXY = "crates/throttle/src/proxy.rs"
TAXONOMY = "crates/throttle/src/refusal_taxonomy.rs"
PLANTS = {
    "S1": (PROXY,
           "        matches!(self, Self::Unauthorized | Self::PoolAccessBlocked)\n",
           "        matches!(self, Self::PoolAccessBlocked)\n"),
    "S2": (TAXONOMY,
           "            error[\"reason\"] = serde_json::Value::from(reason.as_str());\n",
           "            let _ = reason;\n"),
    "S3": (PROXY,
           "\"message\": \"pool capacity temporarily unavailable; retry shortly\"",
           "\"message\": \"pool capacity temporarily unavailable; retry later\""),
}

if mode == "count":
    problems = []
    for label, (path, old, _) in PLANTS.items():
        count = Path(path).read_text().count(old)
        if count != 1:
            problems.append(f"{label}'s anchor in {path} occurs {count} times, not once")
    if problems:
        print("; ".join(problems))
        sys.exit(1)
elif mode == "put":
    path, old, new = PLANTS[which]
    text = Path(path).read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{which}'s anchor does not occur once")
    Path(path).write_text(text.replace(old, new, 1))
else:
    raise SystemExit("mode is count or put")
PY
}

# --anchors must not read the artifact directory. It counts and prints one line.
if [ "${1:-}" = "--anchors" ]; then
  if why=$(plant count all); then
    echo "ANCHORS $called_as ok"
    exit 0
  fi
  echo "ANCHORS $called_as cannot be planted: $why"
  exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/served-answers-sabotage"
mkdir -p "$out"
files=("$proxy" "$taxonomy")
for f in "${files[@]}"; do cp -p "$f" "$out/${f//\//_}.original"; done
# Put each file back with a NEW mtime (plain cp, never cp -p), so cargo
# rebuilds the restored source instead of keeping the planted program. S4's
# file is one named path, removed only when it is there.
restore() {
  local f
  for f in "${files[@]}"; do cp "$out/${f//\//_}.original" "$f" || return 1; done
  if [ -f "$stray" ]; then rm -- "$stray" || return 1; fi
}
restore_on_exit() {
  # Keep the status: a failed restore makes a passing run fail, and never
  # hides a failing one.
  local primary=$?
  if ! restore; then
    echo "RESTORE FAILED"
    [ "$primary" -ne 0 ] || primary=1
  fi
  exit "$primary"
}
trap restore_on_exit EXIT

# lib TEST LOG: one library test by its full path.
lib() {
  cargo test --locked -p throttle --lib "$1" -- --exact >"$2" 2>&1
}

green() {
  local tag=$1
  lib "$fixture_test" "$out/$tag-fixture.log"
  grep -Fq "test $fixture_test ... ok" "$out/$tag-fixture.log"
  lib "$variant_test" "$out/$tag-variant.log"
  grep -Fq "test $variant_test ... ok" "$out/$tag-variant.log"
}

reds=0
# expect_red PLANT TEST STATUS LOG: the planted run exits non-zero and fails
# the test by name.
expect_red() {
  local label=$1 test=$2 status=$3 log=$4
  if [ "$status" -eq 0 ] || ! grep -Fq "test $test ... FAILED" "$log"; then
    echo "SABOTAGE MISSED: $label ($test; exit $status)"
    exit 1
  fi
  reds=$((reds + 1))
  echo "RED BY NAME $test ($label)"
}

green baseline
echo "GREEN baseline: the two detectors"

plants=0
for leg in S1 S2 S3 S4; do
  if [ "$leg" = S4 ]; then
    printf '{}\n' > "$stray"
  else
    plant put "$leg"
  fi
  plants=$((plants + 1))
  status=0; lib "$fixture_test" "$out/$leg-fixture.log" || status=$?
  expect_red "$leg" "$fixture_test" "$status" "$out/$leg-fixture.log"
  if [ "$leg" = S1 ]; then
    status=0; lib "$variant_test" "$out/$leg-variant.log" || status=$?
    expect_red "$leg" "$variant_test" "$status" "$out/$leg-variant.log"
  fi
  restore
done

green restored
echo "GREEN restored: the two detectors"
# Tracked files only: a reading job runs this before the blessed fixtures
# are committed. A stray file left behind fails the restored fixture test.
if [ -n "$(git status --porcelain --untracked-files=no -- "${files[@]}" crates/throttle/tests/fixtures/emulator/served-answers)" ]; then
  echo "TREE NOT CLEAN after restore"
  exit 1
fi
echo "PLANTS $plants, RED BY NAME $reds"
echo RESTORED
