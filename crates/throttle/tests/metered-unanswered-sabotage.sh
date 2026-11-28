#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for A-METERED-ATTEMPT-SENT-AND-UNANSWERED-NEVER-ANSWERS-CAPACITY: the
# native route answers the serve loop's 429 as a failed call, never as
# capacity, after an attempt on a metered lane that was sent and never
# answered; everywhere else the capacity answer stays. Each plant puts one
# wrong rule into `unserved_answer` and one named test must go red on it:
#   M1 the attempts are not looked at (the rule before this member);
#   M2 an attempt the serve loop replaced before content does not count;
#   M3 an attempt that timed out before its head does not count;
#   M4 a key billed per call does not count as metered;
#   M5 every 429 is a failed call (the capacity answer is gone).
# And for the case's own reason word (CAD-3799), in `failed_response`:
#   W1 the word is never written (the status's word stands);
#   W2 the word is written retryable;
#   W3 the word is written for every server error, subscription calls too.
# M2, M3 and M4 change the one check both answers share
# (`metered_attempt_unanswered`).
# Not planted: the handler calling `answer_unserved` with the call's own
# attempts. No test drives a metered attempt through the handler; the
# subscription control does go through it and is M5's second detector.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
route_file=crates/throttle/src/native_inference.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PATH = "crates/throttle/src/native_inference.rs"
PLANTS = {
    "M1": (
        "    if metered_attempt_unanswered(attempts) {\n",
        "    // PLANTED: the attempts are not looked at\n"
        "    if metered_attempt_unanswered(attempts) && status != StatusCode::TOO_MANY_REQUESTS {\n",
    ),
    "M2": (
        "            && (attempt.parked\n                || matches!(\n",
        "            // PLANTED: a replaced attempt does not count\n"
        "            && (false\n                || matches!(\n",
    ),
    "M3": (
        "                    Some(\"timeout\" | \"transport\")\n                ))\n    })\n}\n",
        "                    // PLANTED: a timeout before the head does not count\n"
        "                    Some(\"transport\")\n                ))\n    })\n}\n",
    ),
    "M4": (
        "        (attempt.paid || attempt.api_key)\n",
        "        // PLANTED: a key billed per call is not metered\n"
        "        attempt.paid\n",
    ),
    "M5": (
        "    if metered_attempt_unanswered(attempts) {\n",
        "    // PLANTED: every 429 is a failed call\n"
        "    if metered_attempt_unanswered(attempts) || status == StatusCode::TOO_MANY_REQUESTS {\n",
    ),
    "W1": (
        "        None if metered_attempt_unanswered(&context.attempts()) => InferenceEvent::Failed {\n",
        "        // PLANTED: the case's word is never written\n"
        "        None if false => InferenceEvent::Failed {\n",
    ),
    "W2": (
        "                .expect(\"static reason word\"),\n            retryable: false,\n",
        "                .expect(\"static reason word\"),\n            // PLANTED: the word is retryable\n"
        "            retryable: true,\n",
    ),
    "W3": (
        "        None if metered_attempt_unanswered(&context.attempts()) => InferenceEvent::Failed {\n",
        "        // PLANTED: the word for every server error\n"
        "        None if status.is_server_error() => InferenceEvent::Failed {\n",
    ),
}

mode = sys.argv[1]
if mode == "count":
    text = Path(PATH).read_text()
    for label, (old, _) in PLANTS.items():
        count = text.count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[2]
    old, new = PLANTS[label]
    text = Path(PATH).read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{label} anchor does not occur once")
    Path(PATH).write_text(text.replace(old, new))
else:
    raise SystemExit("mode is count or put")
PY
}

if [ "${1:-}" = "--anchors" ]; then
    if why=$(plants count); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/metered-unanswered-sabotage"
mkdir -p "$out"
cp "$route_file" "$out/native_inference.rs.original"

restore_and_rebuild() {
    # The script's own status stands; a failed restore or a failed closing
    # build makes a passing run fail.
    local primary=$?
    if ! cp "$out/native_inference.rs.original" "$route_file"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features "sqlite test-support" \
            --test native_inference_route --no-run > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

METERED=a_capacity_answer_is_never_given_after_a_metered_attempt_that_was_sent_and_never_answered
STAYS=the_capacity_answer_stays_where_no_metered_attempt_was_sent_and_never_answered
HANDLER=a_subscription_attempt_that_breaks_before_its_head_still_answers_capacity
WORD=a_call_that_ends_failed_after_a_metered_attempt_sent_and_never_answered_has_its_own_word
KEEPS=a_call_that_ends_failed_with_no_metered_attempt_unanswered_keeps_its_status_word

reds=0
# run_test LABEL NAME EXPECTED: the one test by its exact name, ok or FAILED.
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label-$name.log"
    timeout 3000 cargo test --locked -p throttle --features "sqlite test-support" \
        --test native_inference_route --no-fail-fast -- "$name" --exact > "$log" 2>&1 || true
    if grep -Fq 'running 1 test' "$log" && grep -Fxq "test $name ... $expected" "$log"; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label RED AS PLANTED: $name"
        else
            echo "STATUS $label ok: $name"
        fi
        return 0
    fi
    echo "STATUS $label MISSED: $name is not $expected"
    return 1
}

restore() {
    cp "$out/native_inference.rs.original" "$route_file"
    cmp -s "$out/native_inference.rs.original" "$route_file" \
        || { echo "STATUS $1 restore_failed" >&2; exit 1; }
}

for name in "$METERED" "$STAYS" "$HANDLER" "$WORD" "$KEEPS"; do
    run_test baseline "$name" ok
done

for label in M1 M2 M3 M4; do
    plants put "$label"
    run_test "$label" "$METERED" FAILED
    restore "$label"
done

plants put M5
run_test M5 "$STAYS" FAILED
run_test M5 "$HANDLER" FAILED
# One plant, two detectors: it counts once.
reds=$((reds - 1))
restore M5

for label in W1 W2; do
    plants put "$label"
    run_test "$label" "$WORD" FAILED
    restore "$label"
done
plants put W3
run_test W3 "$KEEPS" FAILED
restore W3

for name in "$METERED" "$STAYS" "$HANDLER" "$WORD" "$KEEPS"; do
    run_test restored "$name" ok
done
git diff --exit-code -- "$route_file" > /dev/null

echo "PLANTS 8, RED BY NAME $reds"
[ "$reds" -eq 8 ]
