#!/usr/bin/env bash
# Managed sabotage legs for hv_sys::local_socket::connect_within and for the
# model-service client that uses it (bug hunt 19, VIBE-3530). Each plant has
# one anchor and one named detector with its own message; a plant that cannot
# find its anchor refuses to run. After each plant the sources are restored
# and `git diff --exit-code` proves it.
set -euo pipefail

out="${BUILD_ARTIFACT_DIR:?}/connect-within-sabotage"
mkdir -p "$out"
module=crates/hv-sys/src/local_socket.rs
client=apps/hv-agent/src/inference/throttle/transport.rs
module_original="$out/local_socket.rs.original"
client_original="$out/transport.rs.original"
cp "$module" "$module_original"
cp "$client" "$client_original"
restore_all() {
  cp "$module_original" "$module"
  cp "$client_original" "$client"
}
trap restore_all EXIT

prefix=local_socket::tests
closing=calls_against_a_full_listen_queue_leave_no_thread_and_no_descriptor_and_send_nothing_later
plants=0

# run_green PACKAGE "TARGET FLAGS" TEST LOG
run_green() {
  local package=$1 target=$2 detector=$3 log=$4
  # shellcheck disable=SC2086
  timeout 3000 cargo test --locked -p "$package" $target "$detector" -- --exact >"$log" 2>&1
  grep -Fq 'running 1 test' "$log"
  grep -Fq "test $detector ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}

# run_red PACKAGE "TARGET FLAGS" TEST MESSAGE LOG: the named test must FAIL
# with its own message.
run_red() {
  local package=$1 target=$2 detector=$3 message=$4 log=$5 status
  set +e
  # shellcheck disable=SC2086
  timeout 3000 cargo test --locked -p "$package" $target "$detector" -- --exact >"$log" 2>&1
  status=$?
  set -e
  if [ "$status" -eq 0 ] || ! grep -Fq 'running 1 test' "$log" \
    || ! grep -Fq "test $detector ... FAILED" "$log" \
    || ! grep -Fq "$message" "$log"; then
    echo "SABOTAGE MISSED: $detector did not fail by its message: $message"
    exit 1
  fi
  echo "SABOTAGE CAUGHT: $detector"
  plants=$((plants + 1))
}

# plant FILE ANCHOR REPLACEMENT: exactly one anchor, replaced once.
plant() {
  python3 -I - "$1" "$2" "$3" <<'PY_PLANT'
import sys
from pathlib import Path
path, needle, replacement = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
text = path.read_text()
if text.count(needle) != 1:
    raise SystemExit(f"expected one anchor in {path}: {needle!r}; found {text.count(needle)}")
path.write_text(text.replace(needle, replacement, 1))
PY_PLANT
}

restored() {
  restore_all
  git diff --exit-code
}

for detector in a_connected_stream_carries_no_send_time_limit a_bound_of_zero_is_refused_as_invalid_input \
  a_connect_to_a_full_queue_ends_timed_out_at_its_bound a_bound_below_a_microsecond_is_still_a_bound; do
  run_green hv-sys --lib "$prefix::$detector" "$out/baseline-$detector.log"
done
run_green hv-agent '--test throttle_connect_bound' "$closing" "$out/baseline-closing.log"

# Plant 1: the send time limit stays on the stream that is returned.
plant "$module" '    set_send_time_limit(socket.as_raw_fd(), None)?;
    Ok(UnixStream::from(socket))' '    Ok(UnixStream::from(socket))'
run_red hv-sys --lib "$prefix::a_connected_stream_carries_no_send_time_limit" \
  'on the returned stream; EXPECTED none: the bound is the connect' "$out/limit-left.red.log"
restored

# Plant 2: a bound of zero is let through.
plant "$module" '    if within.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a connect bound of zero is no bound",' '    if within.is_zero() && path.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a connect bound of zero is no bound",'
run_red hv-sys --lib "$prefix::a_bound_of_zero_is_refused_as_invalid_input" \
  'EXPECTED invalid input for a bound of zero' "$out/zero-let-through.red.log"
restored

# Plant 3: the kernel's word for a queue that stayed full is handed on as it is.
plant "$module" '        return Err(if error.raw_os_error() == Some(libc::EAGAIN) {' \
  '        return Err(if error.raw_os_error() == Some(libc::EAGAIN) && path.as_os_str().is_empty() {'
run_red hv-sys --lib "$prefix::a_connect_to_a_full_queue_ends_timed_out_at_its_bound" \
  'OBSERVED Err(WouldBlock) after' "$out/kernel-word.red.log"
restored

# Plant 4: a bound below a microsecond reaches the kernel as "no limit".
plant "$module" '            value.tv_usec = 1;' '            value.tv_usec = 0;'
run_red hv-sys --lib "$prefix::a_bound_below_a_microsecond_is_still_a_bound" \
  'OBSERVED no answer in ten seconds; EXPECTED the timed-out kind' "$out/no-limit.red.log"
restored

# Plant 5: a call's worker connects with the standard library again. The
# stream keeps no connect clock of its own (MODEL-CALL-CONNECT-BOUND-STARTS-
# AFTER-THE-ENCODE): only the worker's bounded connect ends a call as
# unreachable. So with the bound gone the call against the full queue is no
# longer refused at the connect bound; the first-event bound cuts it, and the
# test fails at its first call by that message (before this member the
# stream's own clock still refused it and the counts were the first to fail).
plant "$client" '    let Ok(stream) = connect(&call.socket, connect_timeout) else {' \
  '    let _ = connect_timeout;
    let Ok(stream) = UnixStream::connect(&call.socket) else {'
run_red hv-agent '--test throttle_connect_bound' "$closing" 'EXPECTED the unreachable refusal at the connect bound' "$out/worker-unbounded.red.log"
restored

run_green hv-sys --lib "$prefix::a_connect_to_a_full_queue_ends_timed_out_at_its_bound" "$out/restored-hv-sys.log"
run_green hv-agent '--test throttle_connect_bound' "$closing" "$out/restored-closing.log"

echo "RESTORED connect-within sabotage legs: plants=$plants of 5"
[ "$plants" -eq 5 ]
