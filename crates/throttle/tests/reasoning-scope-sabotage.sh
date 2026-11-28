#!/usr/bin/env bash
# plant-anchors: yes
#
# Plant for VIBE-3642: a native call's reasoning scope is minted on the model
# the native route sends, the string its scope check hashes. The plant mints
# it on the resolver's target again (the provider default for an account with
# no pin), so a follow-up on any other model is refused.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/throttle/src/proxy.rs

plants() {
    python3 -I - "$source_file" "$@" <<'PY'
import sys
from pathlib import Path

PLANTS = {
    # The scope minted on the resolver's target, not the sent model.
    "P1": (
        "                    let scope = crate::native_inference::reasoning_scope_token(\n                        &model,\n",
        "                    let scope = crate::native_inference::reasoning_scope_token(\n                        &target_model,\n",
    ),
}

path = Path(sys.argv[1])
mode = sys.argv[2]
text = path.read_text()
if mode == "count":
    for label, (old, _) in PLANTS.items():
        count = text.count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[3]
    old, new = PLANTS[label]
    if text.count(old) != 1:
        raise SystemExit(f"{label} anchor does not occur once")
    path.write_text(text.replace(old, new))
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/reasoning-scope-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/proxy.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a
    # failed restore or closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/proxy.rs.original" "$source_file"; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features "sqlite test-support" --test native_inference_route --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --features "sqlite test-support" --test native_inference_route --no-fail-fast -- \
        "$name" --exact > "$log" 2>&1 || true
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

run_test baseline_table every_listed_models_first_scope_is_served_again_on_its_follow_up ok
run_test baseline_two the_default_models_scope_is_served_again_when_an_account_of_another_provider_default_serves ok

plants put P1 > "$out/P1.plant.log" 2>&1
if cmp -s "$out/proxy.rs.original" "$source_file"; then
    echo "STATUS P1=a plant that changes nothing ends the script" >&2
    exit 1
fi
echo "STATUS P1=planted"
run_test P1 every_listed_models_first_scope_is_served_again_on_its_follow_up FAILED
run_test P1b the_default_models_scope_is_served_again_when_an_account_of_another_provider_default_serves FAILED
cp "$out/proxy.rs.original" "$source_file"
cmp -s "$out/proxy.rs.original" "$source_file" || { echo "STATUS P1=restore_failed" >&2; exit 1; }
echo "STATUS P1=restored"

test "$tests" -eq 4
test "$reds" -eq 2
echo "plants=1 red_by_name=$reds"
