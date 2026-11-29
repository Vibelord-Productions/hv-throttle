#!/usr/bin/env bash
# plant-anchors: yes
#
# The plants for the test-support daemon's kill (the known-red name
# test_support_daemon_starts_serves_and_is_killable, seen twice on loaded
# workers). The kill and its refusal are one method,
# DaemonHandle::kill_and_assert_closed, in crates/throttle/src/test_support/daemon.rs.
#
#   K1 the refusal taken from ONE connect again, as before the mend. The
#      forked-child test fails by name:
#      a_killed_daemon_is_refused_although_a_forked_child_holds_a_copy_of_its_listener
#      ("a killed daemon must refuse new socket connections").
#   K2 the daemon's listener dropped 200 ms after its serve loop ends, by a
#      task the kill does not join (crates/throttle/src/native_inference/socket.rs).
#      Both tests fail by name on the first check: a descriptor of this process
#      still names the listening socket after the kill returned
#      ("OBSERVED descriptors").
#   K3 a connect that finds no file at the socket's path no longer counted as
#      refused (rocket-review's point, 28 Nov). The lib test
#      a_killed_daemon_whose_socket_path_is_gone_is_taken_as_closed fails by
#      name ("a killed daemon must refuse new socket connections").
#
# With the files restored both tests pass. The test programs are built again
# from the restored files before the script ends.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
daemon_file=crates/throttle/src/test_support/daemon.rs
socket_file=crates/throttle/src/native_inference/socket.rs
lib_test=test_support_daemon_starts_serves_and_is_killable
gone_test=a_killed_daemon_whose_socket_path_is_gone_is_taken_as_closed
fork_test=a_killed_daemon_is_refused_although_a_forked_child_holds_a_copy_of_its_listener

# One definition serves anchor counting and planting.
plant() {
    python3 -I - "$daemon_file" "$socket_file" "$@" <<'PY'
import sys
from pathlib import Path

daemon, socket, mode, which = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]

K1_START = (
    "        let deadline = tokio::time::Instant::now() + bound;\n"
    "        loop {\n"
)
K1_END = (
    "            tokio::time::sleep(Duration::from_millis(20)).await;\n"
    "        }\n"
)
K1_NEW = (
    "        let connection = tokio::time::timeout(\n"
    "            bound,\n"
    "            tokio::net::UnixStream::connect(self.inferenced_socket()),\n"
    "        )\n"
    "        .await\n"
    "        .expect(\"socket refusal must be observable within the stop timeout\");\n"
    "        assert!(\n"
    "            connection.is_err(),\n"
    "            \"a killed daemon must refuse new socket connections\"\n"
    "        );\n"
)
K2_OLD = "    drop(listener);\n    connections.shutdown().await;\n"
K3_OLD = "std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound\n"
K3_NEW = "std::io::ErrorKind::ConnectionRefused\n"
K2_NEW = (
    "    tokio::spawn(async move {\n"
    "        tokio::time::sleep(std::time::Duration::from_millis(200)).await;\n"
    "        drop(listener);\n"
    "    });\n"
    "    connections.shutdown().await;\n"
)

def k1(text):
    starts, ends = text.count(K1_START), text.count(K1_END)
    if starts != 1 or ends != 1:
        return None, f"K1's loop anchors occur {starts} and {ends} times, not once each"
    start = text.index(K1_START)
    end = text.index(K1_END, start) + len(K1_END)
    return text[:start] + K1_NEW + text[end:], None

def k2(text):
    count = text.count(K2_OLD)
    if count != 1:
        return None, f"K2's listener drop occurs {count} times, not once"
    return text.replace(K2_OLD, K2_NEW), None

def k3(text):
    count = text.count(K3_OLD)
    if count != 1:
        return None, f"K3's not-found arm occurs {count} times, not once"
    return text.replace(K3_OLD, K3_NEW), None

if mode == "count":
    problems = [
        why
        for why in (k1(daemon.read_text())[1], k2(socket.read_text())[1], k3(daemon.read_text())[1])
        if why
    ]
    if problems:
        print("; ".join(problems))
        sys.exit(1)
elif mode == "put":
    path, rule = {"K1": (daemon, k1), "K2": (socket, k2), "K3": (daemon, k3)}[which]
    planted, why = rule(path.read_text())
    if why:
        raise SystemExit(why)
    path.write_text(planted)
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/test-support-daemon-kill-sabotage"
mkdir -p "$out"
cp "$daemon_file" "$out/daemon.rs.original"
cp "$socket_file" "$out/socket.rs.original"

restore_files() {
    cp "$out/daemon.rs.original" "$daemon_file" && cp "$out/socket.rs.original" "$socket_file"
}

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! restore_files; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features sqlite,test-support \
            --lib --test test_support_daemon_kill --no-run > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

reds=0
# run_test LABEL WHICH EXPECTED [WORDS]: WHICH is lib, gone or fork; EXPECTED is ok
# or FAILED; a red must also print WORDS, so it is red for the planted reason.
run_test() {
    local label="$1" which="$2" expected="$3" words="${4:-}"
    local log="$out/$label-$which.log" name target
    if [ "$which" = lib ]; then
        name="$lib_test"; target=(--lib)
    elif [ "$which" = gone ]; then
        name="$gone_test"; target=(--lib)
    else
        name="$fork_test"; target=(--test test_support_daemon_kill)
    fi
    timeout 3000 cargo test --locked -p throttle --features sqlite,test-support "${target[@]}" \
        --no-fail-fast -- "$name" > "$log" 2>&1 || true
    if grep -Eq "^test ([A-Za-z0-9_]+::)*$name \.\.\. $expected\$" "$log" \
            && { [ -z "$words" ] || grep -Fq "$words" "$log"; }; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label RED AS PLANTED: $name"
        else
            echo "STATUS $label ok: $name"
        fi
        return 0
    fi
    # Said without the result words a receipt's reader filters on.
    if [ "$expected" = "FAILED" ]; then
        echo "STATUS $label DID NOT TURN RED FOR ITS REASON: $name"
    else
        echo "STATUS $label IS NOT GREEN: $name"
    fi
    grep -E "^test .* \.\.\. |could not compile|panicked at" "$log" | sed -e 's/FAILED/failed/' \
        | head -6 | cut -c1-200
    return 1
}

planted() {
    plant put "$1" > "$out/plant-$1.log" 2>&1
    if cmp -s "$out/daemon.rs.original" "$daemon_file" \
            && cmp -s "$out/socket.rs.original" "$socket_file"; then
        echo "STATUS a plant that changes nothing ends the script" >&2
        exit 1
    fi
}

miss=0
run_test baseline lib ok || miss=1
run_test baseline fork ok || miss=1
run_test baseline gone ok || miss=1

planted K1
run_test K1 fork FAILED "a killed daemon must refuse new socket connections" || miss=1
restore_files

planted K2
run_test K2 lib FAILED "OBSERVED descriptors" || miss=1
run_test K2 fork FAILED "OBSERVED descriptors" || miss=1
restore_files

planted K3
run_test K3 gone FAILED "a killed daemon must refuse new socket connections" || miss=1
restore_files

run_test restored lib ok || miss=1
run_test restored fork ok || miss=1
run_test restored gone ok || miss=1

echo "PLANTS 3, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$reds" -eq 4 ]
