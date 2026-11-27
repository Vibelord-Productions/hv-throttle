#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for FLE-438 on our crate (the twin of bw-tools'
# scripts/fle-438-codex-overload-sabotage.sh at df0aa0ab08). An in-stream
# model-level failure (server_is_overloaded, server_error) never benches a
# Codex account and is never replayed after output began. Each plant puts one
# wrong shape back in the live source, never in a test, and the forward-path
# test named beside it must go red by name:
#   P1  a committed model-level failure cools the account again;
#   P2  an uncommitted one cools the account it was met on (read by the
#       replay test, and as P2b by the leading-error test's restated assert);
#   P3  a committed one is recorded as a refusal by the account again, so it
#       can quarantine it (read as P3b by the test that it never primes the
#       quarantine for a later account-scoped refusal);
#   P4  a text delta no longer commits the stream, so a failure after it
#       would be replayed (two edits since FLE-438 member 3's twin: a
#       delta named by its event line commits at its name, so the plant
#       also holds that name);
#   P5  the admitted retry is recorded as a terminal failure, not as a parked
#       attempt (the disconnect test waits for the parked attempt's record).
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PROXY = "crates/throttle/src/proxy.rs"
RETRY = "crates/throttle/src/codex_retry.rs"
P2 = (
    PROXY,
    "                    let benches_account = code.benches_account();\n"
    "                    let cooldown_ms = if benches_account {\n",
    "                    let benches_account = code.is_overload(); // PLANTED\n"
    "                    let cooldown_ms = if benches_account {\n",
)
P3 = (
    PROXY,
    "    let capacity_flagged = if benches_account {\n"
    "        state.note_codex_refusal(&meta.account, flag_now_ms)\n"
    "    } else {\n",
    "    let capacity_flagged = if code.is_capacity() { // PLANTED\n"
    "        state.note_codex_refusal(&meta.account, flag_now_ms)\n"
    "    } else {\n",
)
PLANTS = {
    "P1": (
        PROXY,
        "    let benches_account = code.benches_account();\n"
        "    if benches_account {\n"
        "        state.set_cooldown_staggered(&meta.account, CODEX_SSE_OVERLOAD_COOLDOWN_MS);\n",
        "    let benches_account = code.benches_account();\n"
        "    if code.is_overload() { // PLANTED\n"
        "        state.set_cooldown_staggered(&meta.account, CODEX_SSE_OVERLOAD_COOLDOWN_MS);\n",
    ),
    "P2": P2,
    "P2b": P2,
    "P3": P3,
    "P3b": P3,
    "P4": [
        (
            RETRY,
            "                if !HELD_KINDS.iter().any(|held| held.as_bytes() == name) {\n",
            "                if name != b\"response.output_text.delta\" // PLANTED\n"
            "                    && !HELD_KINDS.iter().any(|held| held.as_bytes() == name)\n"
            "                {\n",
        ),
        (
            RETRY,
            "            _ => false,\n"
            "        }\n"
            "    }\n"
            "\n"
            "    fn complete(&self) -> bool {\n",
            "            \"response.output_text.delta\" => true, // PLANTED\n"
            "            _ => false,\n"
            "        }\n"
            "    }\n"
            "\n"
            "    fn complete(&self) -> bool {\n",
        ),
    ],
    "P5": (
        PROXY,
        "                                &usage,\n"
        "                                FailedBodyEmission::ParkedAttempt,\n"
        "                            );\n"
        "                            drop(response);\n"
        "                            drop(slot);\n",
        "                                &usage,\n"
        "                                FailedBodyEmission::Terminal { settlement: None }, // PLANTED\n"
        "                            );\n"
        "                            drop(response);\n"
        "                            drop(slot);\n",
    ),
}

def edits(plant):
    # A plant is one edit, or a list of edits put together.
    return plant if isinstance(plant, list) else [plant]

mode = sys.argv[1]
if mode == "count":
    for label, plant in PLANTS.items():
        for path, old, _ in edits(plant):
            count = Path(path).read_text().count(old)
            if count != 1:
                print(f"{label} anchor occurs {count} times in {path}, not once")
                sys.exit(1)
elif mode == "put":
    label = sys.argv[2]
    for path, old, new in edits(PLANTS[label]):
        text = Path(path).read_text()
        if text.count(old) != 1:
            raise SystemExit(f"{label} anchor does not occur once in {path}")
        Path(path).write_text(text.replace(old, new))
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

proxy=crates/throttle/src/proxy.rs
retry=crates/throttle/src/codex_retry.rs
out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/fle-438-codex-overload-sabotage"
mkdir -p "$out"
cp "$proxy" "$out/proxy.rs.original"
cp "$retry" "$out/codex_retry.rs.original"

restore_and_rebuild() {
    # Keep the status: the script's own status stands, and a failed restore
    # or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/proxy.rs.original" "$proxy" || ! cp "$out/codex_retry.rs.original" "$retry"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --test characterization_codex --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

COMMITTED=codex_committed_overload_reaches_the_client_as_itself_and_cools_no_account
UNCOMMITTED=codex_uncommitted_overload_is_replayed_and_cools_no_account
QUARANTINE=codex_in_stream_model_failures_never_quarantine_an_account
PRIME=codex_model_failures_never_prime_the_quarantine_for_a_later_rate_refusal
LEADING=codex_codeless_leading_error_then_capacity_failure_replays_and_rotates
DISCONNECT=codex_capacity_retry_disconnect_does_not_dispatch_again

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --test characterization_codex --no-fail-fast \
        -- "$name" --exact > "$log" 2>&1 || true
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
    cp "$out/proxy.rs.original" "$proxy"
    cp "$out/codex_retry.rs.original" "$retry"
    cmp -s "$out/proxy.rs.original" "$proxy" && cmp -s "$out/codex_retry.rs.original" "$retry" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/proxy.rs.original" "$proxy" && cmp -s "$out/codex_retry.rs.original" "$retry"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline_committed "$COMMITTED" ok
run_test baseline_uncommitted "$UNCOMMITTED" ok
run_test baseline_quarantine "$QUARANTINE" ok
run_test baseline_prime "$PRIME" ok
run_test baseline_leading "$LEADING" ok
run_test baseline_disconnect "$DISCONNECT" ok

planted P1
run_test P1 "$COMMITTED" FAILED
restore P1

planted P2
run_test P2 "$UNCOMMITTED" FAILED
restore P2

planted P2b
run_test P2b "$LEADING" FAILED
restore P2b

planted P3
run_test P3 "$QUARANTINE" FAILED
restore P3

planted P3b
run_test P3b "$PRIME" FAILED
restore P3b

planted P4
run_test P4 "$COMMITTED" FAILED
restore P4

planted P5
run_test P5 "$DISCONNECT" FAILED
restore P5

test "$tests" -eq 13
test "$reds" -eq 7
echo "fle-438-codex-overload-sabotage self-test ok: 7 plants, each red by its named test ($reds of 7)"
