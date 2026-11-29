#!/usr/bin/env bash
# plant-anchors: yes
#
# Managed native-socket drain sabotage legs (VIBE-3082). Each plant has one
# anchor and one named detector; a plant that cannot find its anchor refuses
# to run.
#   D1 the refused peer is no longer drained before the close. The throttle
#      lib test native_inference::socket::tests::a_refused_peer_that_already_sent_its_request_reads_the_whole_refusal
#      fails by name.
#   D2 the boot harness's read error no longer names the daemon's stderr
#      tail. hv-inferenced's boot test
#      a_reset_daemon_socket_read_names_the_daemon_stderr_tail fails by name.
# Each red prints "RED BY NAME <test>" in the job's log, and the script closes
# on "PLANTS 2, RED BY NAME 2" (since 28 Nov; before, the reds were only in
# the artifact's *.red.log files). Each plant is restored and its detector
# runs green again; the script ends on a clean tree.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
socket=crates/throttle/src/native_inference/socket.rs
boot=apps/hv-inferenced/tests/boot.rs
refused_test=a_refused_peer_that_already_sent_its_request_reads_the_whole_refusal
tail_test=a_reset_daemon_socket_read_names_the_daemon_stderr_tail

# One definition serves anchor counting and planting.
plant() {
  python3 -I - "$socket" "$boot" "$@" <<'PY'
import sys
from pathlib import Path

socket, boot, mode, which = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]

PLANTS = {
    "D1": (
        socket,
        "    drain_peer(\n        &mut stream,\n        REFUSED_PEER_DRAIN_BYTES,\n        REFUSED_PEER_DRAIN_WITHIN,\n    )\n    .await;\n",
        "",
    ),
    "D2": (
        boot,
        "            daemon_stderr_tail(home, 40)\n",
        '            String::from("(tail omitted)")\n',
    ),
}

if mode == "count":
    problems = []
    for label, (path, old, _) in PLANTS.items():
        count = path.read_text().count(old)
        if count != 1:
            problems.append(f"{label}'s anchor occurs {count} times, not once")
    if problems:
        print("; ".join(problems))
        sys.exit(1)
elif mode == "put":
    path, old, new = PLANTS[which]
    text = path.read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{which}'s anchor does not occur once")
    path.write_text(text.replace(old, new, 1))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/native-socket-drain-sabotage"
mkdir -p "$out"
original_socket="$out/socket.rs.original"
original_boot="$out/boot.rs.original"
cp "$socket" "$original_socket"
cp "$boot" "$original_boot"
restore() {
  cp "$original_socket" "$socket" && cp "$original_boot" "$boot"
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

# The socket detector lives in throttle's lib tests; the harness detector in
# hv-inferenced's boot test target.
run_green_socket() {
  local log=$1
  cargo test --locked -p throttle --lib "native_inference::socket::tests::$refused_test" -- --exact >"$log" 2>&1
  grep -Fq "test native_inference::socket::tests::$refused_test ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_green_boot() {
  local log=$1
  cargo test --locked -p hv-inferenced --test boot "$tail_test" -- --exact >"$log" 2>&1
  grep -Fq "test $tail_test ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}

reds=0
# expect_red LABEL LOG NAME: the planted run must exit non-zero and fail NAME.
expect_red() {
  local label=$1 status=$2 log=$3 name=$4
  if [ "$status" -eq 0 ] || ! grep -Fq "test $name ... FAILED" "$log"; then
    echo "SABOTAGE MISSED: $label"
    exit 1
  fi
  reds=$((reds + 1))
  echo "RED BY NAME $name"
}

run_green_socket "$out/baseline-refused.log"
run_green_boot "$out/baseline-tail.log"

plant put D1
set +e
cargo test --locked -p throttle --lib "native_inference::socket::tests::$refused_test" -- --exact >"$out/refused.red.log" 2>&1
status=$?
set -e
expect_red "D1 refused-peer drain removed" "$status" "$out/refused.red.log" "native_inference::socket::tests::$refused_test"
restore
run_green_socket "$out/refused.restored.log"

plant put D2
set +e
cargo test --locked -p hv-inferenced --test boot "$tail_test" -- --exact >"$out/tail.red.log" 2>&1
status=$?
set -e
expect_red "D2 stderr tail removed" "$status" "$out/tail.red.log" "$tail_test"
restore
run_green_boot "$out/tail.restored.log"

git diff --exit-code
echo "PLANTS 2, RED BY NAME $reds"
[ "$reds" -eq 2 ]
echo "RESTORED native-socket drain sabotage legs"
