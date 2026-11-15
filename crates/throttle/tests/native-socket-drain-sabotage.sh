#!/usr/bin/env bash
# Managed native-socket drain sabotage legs. Each plant has one anchor and one
# named detector; a plant that cannot find its anchor refuses to run.
set -euo pipefail

out="${BUILD_ARTIFACT_DIR:?}/native-socket-drain-sabotage"
mkdir -p "$out"
socket=crates/throttle/src/native_inference/socket.rs
boot=apps/hv-inferenced/tests/boot.rs
original_socket="$out/socket.rs.original"
original_boot="$out/boot.rs.original"
cp "$socket" "$original_socket"
cp "$boot" "$original_boot"
restore() {
  cp "$original_socket" "$socket"
  cp "$original_boot" "$boot"
}
trap restore EXIT

# The socket detectors live in throttle's lib tests; the harness detector in
# hv-inferenced's boot test target.
run_green_socket() {
  local detector=$1
  local log=$2
  cargo test --locked -p throttle --lib "native_inference::socket::tests::$detector" -- --exact >"$log" 2>&1
  grep -Fq "test native_inference::socket::tests::$detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}
run_green_boot() {
  local detector=$1
  local log=$2
  cargo test --locked -p hv-inferenced --test boot "$detector" -- --exact >"$log" 2>&1
  grep -Fq "test $detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}

run_green_socket a_refused_peer_that_already_sent_its_request_reads_the_whole_refusal "$out/baseline-refused.log"
run_green_boot a_reset_daemon_socket_read_names_the_daemon_stderr_tail "$out/baseline-tail.log"

# Plant 1: the refused peer is no longer drained before the close.
python3 -I - <<'PY'
from pathlib import Path
p = Path("crates/throttle/src/native_inference/socket.rs")
s = p.read_text()
needle = "    drain_peer(\n        &mut stream,\n        REFUSED_PEER_DRAIN_BYTES,\n        REFUSED_PEER_DRAIN_WITHIN,\n    )\n    .await;\n"
if s.count(needle) != 1:
    raise SystemExit("expected one refused-peer drain anchor")
p.write_text(s.replace(needle, "", 1))
PY
set +e
cargo test --locked -p throttle --lib native_inference::socket::tests::a_refused_peer_that_already_sent_its_request_reads_the_whole_refusal -- --exact >"$out/refused.red.log" 2>&1
status=$?
set -e
if [ "$status" -eq 0 ] || ! grep -Fq 'test native_inference::socket::tests::a_refused_peer_that_already_sent_its_request_reads_the_whole_refusal ... FAILED' "$out/refused.red.log"; then
  echo "SABOTAGE MISSED: refused-peer drain removed"
  exit 1
fi
restore
run_green_socket a_refused_peer_that_already_sent_its_request_reads_the_whole_refusal "$out/refused.restored.log"

# Plant 2: the harness read error no longer names the daemon stderr tail.
python3 -I - <<'PY'
from pathlib import Path
p = Path("apps/hv-inferenced/tests/boot.rs")
s = p.read_text()
needle = "            daemon_stderr_tail(home, 40)\n"
if s.count(needle) != 1:
    raise SystemExit("expected one stderr-tail anchor")
p.write_text(s.replace(needle, '            String::from("(tail omitted)")\n', 1))
PY
set +e
cargo test --locked -p hv-inferenced --test boot a_reset_daemon_socket_read_names_the_daemon_stderr_tail -- --exact >"$out/tail.red.log" 2>&1
status=$?
set -e
if [ "$status" -eq 0 ] || ! grep -Fq 'test a_reset_daemon_socket_read_names_the_daemon_stderr_tail ... FAILED' "$out/tail.red.log"; then
  echo "SABOTAGE MISSED: stderr tail removed"
  exit 1
fi
restore
run_green_boot a_reset_daemon_socket_read_names_the_daemon_stderr_tail "$out/tail.restored.log"

git diff --exit-code
echo "RESTORED native-socket drain sabotage legs"
