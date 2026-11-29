#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for the native model-service aggregate bounds (bug hunt 17, VIBE-3526).
# Each plant removes one bound and requires its named regression to fail by name.
# The source and test builds are restored before the script exits.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_socket=crates/throttle/src/native_inference/socket.rs
source_token=apps/hv-inferenced/src/custody/graphlake.rs

plants() {
    python3 -I - "$source_socket" "$source_token" "$@" <<'PY'
import sys
from pathlib import Path

socket, token = (Path(arg) for arg in sys.argv[1:3])
PLANTS = {
    "peer_permit_after_spawn": (socket, [
        ("let Ok(permit) = waiting.clone().try_acquire_owned() else {",
         "let Ok(permit) = Arc::new(Semaphore::new(limits.waiting)).try_acquire_owned() else {"),
    ]),
    "head_deadline_removed": (socket, [
        ("let head_wait = tokio::time::sleep(limits.head_within);",
         "let head_wait = tokio::time::sleep(Duration::from_secs(60));"),
    ]),
    "head_permit_not_released": (socket, [
        ("permit.release();", "std::future::pending::<()>().await;"),
    ]),
    "head_signal_not_seen": (socket, [
        ("request.extensions().get::<Arc<HeadSignal>>()",
         "request.extensions().get::<HeadSignal>()"),
    ]),
    "read_permit_dropped_early": (socket, [
        ("let _permit = permit;\n        sink.read(&scope, &operations)",
         "let _ = permit;\n        sink.read(&scope, &operations)"),
    ]),
    "token_permit_after_spawn": (token, [
        ("let Ok(permit) = capacity.try_acquire_owned() else {",
         "let Ok(permit) = Arc::new(Semaphore::new(limits.token)).try_acquire_owned() else {"),
    ]),
    "token_refused_peer_keeps_its_place": (token, [
        ("// it never took one.\n                        let Ok(refused_place)",
         "// it never took one.\n                        let _kept = capacity.clone().try_acquire_owned();\n                        let Ok(refused_place)"),
    ]),
    "token_refused_bound_removed": (token, [
        ("let Ok(refused_place) = refused.try_acquire_owned() else {\n                            // Over the refused peers' own bound",
         "let Ok(refused_place) = Arc::new(Semaphore::new(limits.refused)).try_acquire_owned() else {\n                            // Over the refused peers' own bound"),
    ]),
}

mode = sys.argv[3]
label = sys.argv[4] if len(sys.argv) > 4 else None
if mode == "count":
    for name, (target, pairs) in PLANTS.items():
        for old, _ in pairs:
            count = target.read_text().count(old)
            if count != 1:
                print(f"{name} occurs {count} times, not once")
                sys.exit(1)
elif mode == "put":
    target, pairs = PLANTS[label]
    text = target.read_text()
    for old, new in pairs:
        if text.count(old) != 1:
            raise SystemExit(f"{label}: anchor count is not one")
        text = text.replace(old, new)
    target.write_text(text)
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/native-socket-aggregate-bounds-sabotage"
mkdir -p "$out"
cp "$source_socket" "$out/socket.rs.original"
cp "$source_token" "$out/graphlake.rs.original"
restore() {
    cp "$out/socket.rs.original" "$source_socket"
    cp "$out/graphlake.rs.original" "$source_token"
}
leave_the_restored_build() {
    restore
    {
        timeout 3000 cargo test --locked -p throttle --lib --no-run
        timeout 3000 cargo test --locked -p throttle --all-features --lib --no-run
        timeout 3000 cargo test --locked -p hv-inferenced --lib --no-run
    } > "$out/closing-build.log" 2>&1 || true
}
trap leave_the_restored_build EXIT

run_socket() {
    timeout 3000 cargo test --locked -p throttle --all-features --lib --no-fail-fast -- "native_inference::socket::tests::$1"
}
run_token() {
    timeout 3000 cargo test --locked -p hv-inferenced --lib --no-fail-fast -- "custody::graphlake::tests::$1"
}

expect_ok() {
    local kind="$1" name="$2"
    local log="$out/baseline-$name.log"
    if [ "$kind" = socket ]; then run_socket "$name" > "$log" 2>&1; else run_token "$name" > "$log" 2>&1; fi
    grep -Fxq "test ${kind_name[$kind]}$name ... ok" "$log"
    echo "$name baseline ok"
}

expect_red() {
    local label="$1" kind="$2" name="$3"
    local log="$out/$label-$name.log" status=0
    if [ "$kind" = socket ]; then run_socket "$name" > "$log" 2>&1 || status=$?; else run_token "$name" > "$log" 2>&1 || status=$?; fi
    [ "$status" -ne 0 ]
    local line
    line=$(grep -E "^test .*${name} \.\.\. FAILED$" "$log" | tail -1)
    [ -n "$line" ]
    printf '%s\n' "$line" | sed 's/ \.\.\. FAILED$/ ... RED AS PLANTED/'
    reds=$((reds + 1))
}

# Keep detector names in one place. The baseline is green before any plant.
declare -A kind_name=(
    [socket]="native_inference::socket::tests::"
    [token]="custody::graphlake::tests::"
)
t1=aggregate_waiting_connections_are_closed_before_a_task_is_started
t2=a_silent_connection_expires_and_releases_its_waiting_place
t3=a_connection_with_a_request_head_does_not_hold_a_waiting_place
t4=usage_reads_hold_capacity_until_blocking_store_work_ends
t6=a_connection_that_sent_its_head_is_served_past_the_head_bound
t5=token_socket_bounds_silent_connections_and_releases_after_hello_timeout
t7=a_refused_peer_being_drained_holds_no_token_place
t8=a_refused_peer_over_the_refused_bound_is_closed_with_no_answer
expect_ok socket "$t1"
expect_ok socket "$t2"
expect_ok socket "$t3"
expect_ok socket "$t4"
expect_ok socket "$t6"
expect_ok token "$t5"
expect_ok token "$t7"
expect_ok token "$t8"

reds=0
planted=0
plant() {
    local label="$1" kind="$2" name="$3"
    plants put "$label"
    if cmp -s "$out/socket.rs.original" "$source_socket" && cmp -s "$out/graphlake.rs.original" "$source_token"; then
        echo "$label: a plant that changes nothing" >&2
        exit 1
    fi
    planted=$((planted + 1))
    expect_red "$label" "$kind" "$name"
    restore
    git diff --exit-code -- "$source_socket" "$source_token"
    echo "$label restored"
}

plant peer_permit_after_spawn socket "$t1"
plant head_deadline_removed socket "$t2"
plant head_permit_not_released socket "$t3"
plant head_signal_not_seen socket "$t6"
plant read_permit_dropped_early socket "$t4"
plant token_permit_after_spawn token "$t5"
plant token_refused_peer_keeps_its_place token "$t7"
plant token_refused_bound_removed token "$t8"

printf 'plants=%d red_by_name=%d\n' "$planted" "$reds"
[ "$planted" -eq 8 ]
[ "$reds" -eq 8 ]
