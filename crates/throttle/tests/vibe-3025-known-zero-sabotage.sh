#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3025 (FLE-217) on our crate (the twin of bw-tools'
# scripts/vibe-3025-known-zero-sabotage.sh at 101cce8cd4ee). A paid attempt
# answered 5xx or 529 before any content byte settles its hold at a known
# zero. Each plant takes that settlement out of one arm of the Claude serve
# loop, the shape before the fix (the next attempt's guard replaces this one
# and Drop books the hold in full), and the real serve-loop test must go red
# by name with the GuardDrop witness in its output:
#   P1  the pre-content 5xx arm drops through;
#   P2  the 529 arm drops through.
# The test runs a 503 and a 529, so each arm alone turns it red.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
proxy=crates/throttle/src/proxy.rs

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

PROXY = "crates/throttle/src/proxy.rs"
PLANTS = {
    "P1": (
        "                        settle_known_zero_before_content(&mut budget_guard, &log_model, speed_fast);\n"
        "                        if !may_redispatch {\n"
        "                            return Ok(response);\n"
        "                        }\n",
        "                        // PLANTED: the pre-fix drop-through of the 5xx arm\n"
        "                        if !may_redispatch {\n"
        "                            return Ok(response);\n"
        "                        }\n",
    ),
    "P2": (
        "                        settle_known_zero_before_content(&mut budget_guard, &log_model, speed_fast);\n"
        "                        if let Some(info) = account.provider.parse_rate_limits(response.headers()) {\n",
        "                        // PLANTED: the pre-fix drop-through of the 529 arm\n"
        "                        if let Some(info) = account.provider.parse_rate_limits(response.headers()) {\n",
    ),
}

mode = sys.argv[1]
if mode == "count":
    text = Path(PROXY).read_text()
    for label, (old, _) in PLANTS.items():
        count = text.count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times in {PROXY}, not once")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[2]
    old, new = PLANTS[label]
    text = Path(PROXY).read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{label} anchor does not occur once in {PROXY}")
    Path(PROXY).write_text(text.replace(old, new))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/vibe-3025-known-zero-sabotage"
mkdir -p "$out"
cp "$proxy" "$out/proxy.rs.original"

restore_and_rebuild() {
    # Keep the status: the script's own status stands, and a failed restore
    # or a failed closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/proxy.rs.original" "$proxy"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

DETECTOR=proxy::tests::a_paid_503_before_content_releases_the_hold_at_a_known_zero

tests=0
reds=0
run_test() {
    local label="$1" expected="$2"
    local log="$out/$label.log"
    local want="test $DETECTOR ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --lib --no-fail-fast -- "$DETECTOR" --exact \
        > "$log" 2>&1 || true
    if ! grep -Fq "$want" "$log"; then
        echo "STATUS $label=FAILED"
        return 1
    fi
    if [ "$expected" = "FAILED" ]; then
        if ! grep -Fq "never at GuardDrop" "$log"; then
            echo "STATUS $label=red without the GuardDrop witness"
            return 1
        fi
        reds=$((reds + 1))
        echo "STATUS $label=... RED AS PLANTED (GuardDrop)"
    else
        echo "STATUS $label=ok"
    fi
}

restore() {
    cp "$out/proxy.rs.original" "$proxy"
    cmp -s "$out/proxy.rs.original" "$proxy" \
        || { echo "STATUS $1=restore_failed" >&2; exit 1; }
    echo "STATUS $1=restored"
}

planted() {
    plants put "$1" > "$out/$1.plant.log" 2>&1
    if cmp -s "$out/proxy.rs.original" "$proxy"; then
        echo "STATUS $1=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $1=planted"
}

run_test baseline ok

planted P1
run_test P1 FAILED
restore P1

planted P2
run_test P2 FAILED
restore P2

test "$tests" -eq 3
test "$reds" -eq 2
echo "vibe-3025-known-zero-sabotage self-test ok: 2 plants, each red by its named test with the GuardDrop witness ($reds of 2)"
