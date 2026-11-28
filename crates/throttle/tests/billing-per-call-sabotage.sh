#!/usr/bin/env bash
# plant-anchors: yes
# plant-detectors: crates/throttle/src/native_inference.rs every_account_that_holds_an_api_key_is_read_as_billed_per_call
# plant-detectors: crates/throttle/src/native_inference/run_budget.rs a_hand_written_anthropic_account_with_an_api_key_refuses_an_unpriced_call
# plant-detectors: crates/throttle/src/config.rs a_configuration_file_may_not_name_the_recorded_plan
# plant-detectors: crates/throttle/tests/native_inference_route.rs a_hand_written_key_attempt_that_breaks_before_its_head_ends_failed_and_is_sent_once
#
# Managed sabotage legs for VIBE-3851: an account that holds an API key on
# the native route bills per call, whichever way the key was written, and
# the recorded test account (whose plan no configuration file may name) is
# not counted. Each plant has one anchor; a plant that cannot find its
# anchor refuses to run.
#   P1 the credential arm removed (the shape before VIBE-3851: provider
#      anthropic-api only): red in the account test, the coordinator's
#      unpriced-call test and the handler test with a stand-in on the
#      metered lane.
#   P2 the replay-key exemption removed: the recorded test account's keys
#      read as billed per call; red in the account test.
#   P3 the recorded-plan exemption removed: red in the account test.
#   P4 the native-route guard removed: a key of a provider the native route
#      does not serve is counted; red in the account test.
#   P5 the loader's reservation of the recorded plan removed: red in the
#      loader test.
# Each red prints "RED BY NAME <test> (<plant>)", and the script closes on
# "PLANTS 5, RED BY NAME 7". Each plant is restored and the detectors run
# green again; the script ends on a clean tree.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
native=crates/throttle/src/native_inference.rs
config=crates/throttle/src/config.rs
features=(--features sqlite,test-support)
account_test=native_inference::per_call_account_tests::every_account_that_holds_an_api_key_is_read_as_billed_per_call
unpriced_test=native_inference::run_budget::tests::a_hand_written_anthropic_account_with_an_api_key_refuses_an_unpriced_call
loader_test=config::tests::a_configuration_file_may_not_name_the_recorded_plan
handler_test=a_hand_written_key_attempt_that_breaks_before_its_head_ends_failed_and_is_sent_once

# One definition serves anchor counting and planting.
plant() {
  python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

mode, which = sys.argv[1], sys.argv[2]
NATIVE = "crates/throttle/src/native_inference.rs"
CONFIG = "crates/throttle/src/config.rs"
PLANTS = {
    "P1": (NATIVE,
           "        && matches!(\n            &account.credential,\n",
           "        && false\n        && matches!(\n            &account.credential,\n"),
    "P2": (NATIVE,
           "                if !crate::credential::is_recorded_key(key)\n",
           "                if true || !crate::credential::is_recorded_key(key)\n"),
    "P3": (NATIVE,
           "    account.plan_type != crate::config::RECORDED_PLAN_TYPE\n",
           "    account.plan_type != crate::config::RECORDED_PLAN_TYPE || true\n"),
    "P4": (NATIVE,
           "    if !serves_native_route(&account.provider) {\n        return false;\n    }\n    if account.provider == Provider::AnthropicApi {\n",
           "    if false && !serves_native_route(&account.provider) {\n        return false;\n    }\n    if account.provider == Provider::AnthropicApi {\n"),
    "P5": (CONFIG,
           "        if account.plan_type.declared && account.plan_type.value == RECORDED_PLAN_TYPE {\n",
           "        if false && account.plan_type.declared && account.plan_type.value == RECORDED_PLAN_TYPE {\n"),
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/billing-per-call-sabotage"
mkdir -p "$out"
files=("$native" "$config")
for f in "${files[@]}"; do cp -p "$f" "$out/${f//\//_}.original"; done
# Put each file back with a NEW mtime (plain cp, never cp -p): the planted
# build is newer than the original's mtime, and cargo, which keys on mtime,
# would keep running the planted program (seen in reading
# …-vibe3851-billing-per-call-v3851-94a58443: the restored green ran P5).
restore() {
  local f
  for f in "${files[@]}"; do cp "$out/${f//\//_}.original" "$f" || return 1; done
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
  cargo test --locked -p throttle "${features[@]}" --lib "$1" -- --exact >"$2" 2>&1
}
# handler LOG: the handler test with a stand-in on the metered lane.
handler() {
  cargo test --locked -p throttle "${features[@]}" --test native_inference_route "$handler_test" -- --exact >"$1" 2>&1
}

green() {
  local tag=$1
  lib "$account_test" "$out/$tag-account.log"
  grep -Fq "test $account_test ... ok" "$out/$tag-account.log"
  lib "$unpriced_test" "$out/$tag-unpriced.log"
  grep -Fq "test $unpriced_test ... ok" "$out/$tag-unpriced.log"
  lib "$loader_test" "$out/$tag-loader.log"
  grep -Fq "test $loader_test ... ok" "$out/$tag-loader.log"
  handler "$out/$tag-handler.log"
  grep -Fq "test $handler_test ... ok" "$out/$tag-handler.log"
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
echo "GREEN baseline: the four detectors"

plants=0
for leg in P1 P2 P3 P4 P5; do
  plant put "$leg"
  plants=$((plants + 1))
  case "$leg" in
    P5)
      status=0; lib "$loader_test" "$out/$leg-loader.log" || status=$?
      expect_red "$leg" "$loader_test" "$status" "$out/$leg-loader.log"
      ;;
    *)
      status=0; lib "$account_test" "$out/$leg-account.log" || status=$?
      expect_red "$leg" "$account_test" "$status" "$out/$leg-account.log"
      ;;
  esac
  if [ "$leg" = P1 ]; then
    status=0; lib "$unpriced_test" "$out/$leg-unpriced.log" || status=$?
    expect_red "$leg" "$unpriced_test" "$status" "$out/$leg-unpriced.log"
    status=0; handler "$out/$leg-handler.log" || status=$?
    expect_red "$leg" "$handler_test" "$status" "$out/$leg-handler.log"
  fi
  restore
done

green restored
echo "GREEN restored: the four detectors"
if [ -n "$(git status --porcelain -- "${files[@]}")" ]; then
  echo "TREE NOT CLEAN after restore"
  exit 1
fi
echo "PLANTS $plants, RED BY NAME $reds"
echo RESTORED
