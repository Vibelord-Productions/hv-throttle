#!/usr/bin/env bash
# plant-anchors: yes
#
# The plants for known-red row 14: the classic daemon's drain after a SIGTERM,
# crates/throttle/tests/throughput_latency.rs
# real_daemon_sigterm_cancels_a_stalled_inbound_body_inside_supervisor_budget.
#
#   C1 (a control, expected GREEN) 1.0 s more in the shutdown tail of
#      crates/throttle/src/edge_runtime.rs, after the request drain: a tail the
#      product's own budget takes. At the 6 s horizon (2 s of headroom) the test
#      stays green; at the old 1.5 s horizon (0.5 s) it was red.
#   R1 2.5 s more in the same place: past the 2 s headroom. The test fails by
#      name on the horizon assert ("must fit the configured supervisor
#      horizon"), well inside wait_exit's 10 s bound.
#   R2 the drain deadline never fires: in crates/throttle/src/request_lifecycle.rs
#      drive_deadline waits forever instead of its grace, which every
#      listener's local deadline and the daemon's own use. The stalled body is
#      never cut, and the test fails by name.
#
# With the files restored the test passes. The test program and the daemon are
# built again from the restored files before the script ends.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
edge_file=crates/throttle/src/edge_runtime.rs
lifecycle_file=crates/throttle/src/request_lifecycle.rs
test_name=real_daemon_sigterm_cancels_a_stalled_inbound_body_inside_supervisor_budget

# One definition serves anchor counting and planting.
plant() {
    python3 -I - "$edge_file" "$lifecycle_file" "$@" <<'PY'
import sys
from pathlib import Path

edge, lifecycle, mode, which = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
TAIL = "    request_lifecycle.drain_requests().await;\n    deadline_driver.abort();\n"
GRACE = "        self.stop.cancelled().await;\n        tokio::time::sleep(self.grace).await;\n"
def tail(millis):
    return (
        "    request_lifecycle.drain_requests().await;\n"
        f"    tokio::time::sleep(std::time::Duration::from_millis({millis})).await;\n"
        "    deadline_driver.abort();\n"
    )
PLANTS = {
    "C1": (edge, TAIL, tail(1000)),
    "R1": (edge, TAIL, tail(2500)),
    "R2": (lifecycle, GRACE,
           "        self.stop.cancelled().await;\n        std::future::pending::<()>().await;\n"),
}
if mode == "count":
    problems = [f"{name}'s anchor occurs {path.read_text().count(old)} times, not once"
                for name, (path, old, _) in PLANTS.items() if path.read_text().count(old) != 1]
    if problems:
        print("; ".join(problems))
        sys.exit(1)
elif mode == "put":
    path, old, new = PLANTS[which]
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{which}'s anchor does not occur once")
    path.write_text(text.replace(old, new))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/drain-horizon-sabotage"
mkdir -p "$out"
cp "$edge_file" "$out/edge_runtime.rs.original"
cp "$lifecycle_file" "$out/request_lifecycle.rs.original"

restore_files() {
    cp "$out/edge_runtime.rs.original" "$edge_file" \
        && cp "$out/request_lifecycle.rs.original" "$lifecycle_file"
}

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! restore_files; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --all-features --test throughput_latency --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

reds=0
# run_test LABEL EXPECTED [WORDS]: EXPECTED is ok or FAILED; a red must also
# print WORDS, so it is red for the planted reason.
run_test() {
    local label="$1" expected="$2" words="${3:-}"
    local log="$out/$label.log"
    timeout 3000 cargo test --locked -p throttle --all-features --test throughput_latency \
        --no-fail-fast -- --exact "$test_name" > "$log" 2>&1 || true
    if grep -Eq "^test $test_name \.\.\. $expected\$" "$log" \
            && { [ -z "$words" ] || grep -Fq "$words" "$log"; }; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label RED AS PLANTED: $test_name"
        else
            echo "STATUS $label ok: $test_name"
        fi
        return 0
    fi
    # Said without the result words a receipt's reader filters on.
    if [ "$expected" = "FAILED" ]; then
        echo "STATUS $label DID NOT TURN RED FOR ITS REASON: $test_name"
    else
        echo "STATUS $label IS NOT GREEN: $test_name"
    fi
    grep -E "^test .* \.\.\. |could not compile|panicked at|must fit|did not exit" "$log" \
        | sed -e 's/FAILED/failed/' | head -6 | cut -c1-240
    return 1
}

planted() {
    plant put "$1" > "$out/plant-$1.log" 2>&1
    if cmp -s "$out/edge_runtime.rs.original" "$edge_file" \
            && cmp -s "$out/request_lifecycle.rs.original" "$lifecycle_file"; then
        echo "STATUS a plant that changes nothing ends the script" >&2
        exit 1
    fi
}

miss=0
run_test baseline ok || miss=1

planted C1
run_test C1 ok || miss=1
restore_files

planted R1
run_test R1 FAILED "must fit the configured supervisor horizon" || miss=1
restore_files

planted R2
run_test R2 FAILED || miss=1
restore_files

run_test restored ok || miss=1

echo "PLANTS 2 AND 1 CONTROL, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$reds" -eq 2 ]
