#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3629 bounds (the client's whole-call bound before the send,
# and the earliest limit named). Each plant puts one wrong shape back:
#   P1 the worker reads no whole-call bound: it connects and writes a call
#      whose whole-call bound has passed;
#   P2 a late pull names a passed start bound even when the idle deadline
#      passed first.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
gate_file=apps/hv-agent/src/inference/throttle/transport.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PATH = "apps/hv-agent/src/inference/throttle/transport.rs"
PLANTS = {
    "P1": (
        "    let left = |now: Instant| call_by.map(|by| by.saturating_duration_since(now));\n",
        "    let left = |_now: Instant| None::<Duration>; // PLANTED: no whole-call bound in the worker\n",
    ),
    "P2": (
        "                    (Some((at, _)), Some(idle)) if idle < at => {}\n",
        "                    (Some((at, _)), Some(idle)) if idle < at && false => {} // PLANTED: start bound first\n",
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/client-bounds-sabotage"
mkdir -p "$out"
cp "$gate_file" "$out/transport.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a failed
    # restore or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/transport.rs.original" "$gate_file"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p hv-agent --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

SEND=inference::throttle::tests::loopback_native::a_connect_that_lands_after_the_whole_call_bound_sends_nothing
EARLIEST=inference::throttle::transport::stream_bounds::a_late_pull_reports_the_idle_limit_that_passed_first
GUARD=inference::throttle::transport::stream_bounds::a_late_pull_reports_the_start_bound_when_it_passed_first

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p hv-agent --lib --no-fail-fast -- "$name" --exact \
        > "$log" 2>&1 || true
    if grep -Fq "$want" "$log"; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label=... RED AS PLANTED"
        else
            echo "STATUS $label=ok"
        fi
        return 0
    fi
    echo "STATUS $label=FAILED"
    return 1
}

restore() {
    cp "$out/transport.rs.original" "$gate_file"
    cmp -s "$out/transport.rs.original" "$gate_file" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/transport.rs.original" "$gate_file"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline_send "$SEND" ok
run_test baseline_earliest "$EARLIEST" ok
run_test baseline_guard "$GUARD" ok

planted P1
run_test P1 "$SEND" FAILED
restore P1

planted P2
run_test P2 "$EARLIEST" FAILED
run_test P2_guard "$GUARD" ok
restore P2

test "$tests" -eq 6
test "$reds" -eq 2
echo "plants=2 red_by_name=$reds"
