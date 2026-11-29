#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for the second part of VIBE-3660: the request record keeps the
# billing a claimed call was admitted under, and a claim admitted on a pool
# that holds subscription accounts only is left out of a commission's
# unsettled calls. Each plant takes one piece away and requires its own test
# to fail by name. With the files restored every test passes again.
#
#   B1 the unsettled read counts a subscription-only claim of this computer
#   B2 the unsettled read counts a subscription-only claim of an organization
#   B3 the local claim row is written with no billing
#   B4 the remote listener's request record is written with no billing
#   B5 the claim row's billing is a fixed word, not the route context's
#   B6 the prefix read counts a subscription-only claim of this computer
#   B7 the prefix read counts a subscription-only claim of an organization
#
# The exact read and the prefix read (VIBE-3831) hold the same clause, so each
# anchor takes the line after it, which tells the two statements apart.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."

plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

STORE = "crates/hv-inference/src/store/sqlite.rs"
CLAIM = "crates/throttle/src/native_inference.rs"
REMOTE = "crates/throttle/src/native_inference/remote.rs"
STORE_TEST = "a_claim_admitted_on_a_subscription_only_pool_is_left_out_of_the_unsettled_calls"
PREFIX_TEST = "unsettled_served_under_prefix_answers_the_prefixes_open_claims_and_no_row_the_exact_read_leaves_out"
STORE_RUN = "-p hv-inference --all-features --lib"
LIB_RUN = "-p throttle --features sqlite --lib"
REMOTE_RUN = "-p throttle --features sqlite --test native_inference_remote"

# label: (file, old, new, test, the cargo test arguments)
PLANTS = {
    "B1": (STORE,
           "\n                 AND dispatch_billing IS NOT 'subscription_only' \\\n"
           "                 AND json_extract(attribution, '$.commission') = ?1 \\\n",
           "\n                 AND json_extract(attribution, '$.commission') = ?1 \\\n",
           STORE_TEST, STORE_RUN),
    "B2": (STORE,
           "\n                     AND dispatch_billing IS NOT 'subscription_only' \\\n"
           "                     AND json_extract(attribution, '$.commission') = ?1 \\\n",
           "\n                     AND json_extract(attribution, '$.commission') = ?1 \\\n",
           STORE_TEST, STORE_RUN),
    "B6": (STORE,
           "\n                 AND dispatch_billing IS NOT 'subscription_only' \\\n"
           "                 AND attribution IS NOT NULL \\\n",
           "\n                 AND attribution IS NOT NULL \\\n",
           PREFIX_TEST, STORE_RUN),
    "B7": (STORE,
           "\n                     AND dispatch_billing IS NOT 'subscription_only' \\\n"
           "                     AND attribution IS NOT NULL \\\n",
           "\n                     AND attribution IS NOT NULL \\\n",
           PREFIX_TEST, STORE_RUN),
    "B3": (CLAIM,
           "        dispatch_billing: Some(billing.wire().to_owned()),\n",
           "        dispatch_billing: None,\n",
           "a_claim_row_carries_the_billing_its_call_was_admitted_under", LIB_RUN),
    "B5": (CLAIM,
           "    let billing = run_budget::PoolBilling::of(context);\n",
           "    let billing = run_budget::PoolBilling::SubscriptionOnly;\n",
           "the_claim_row_of_a_call_takes_its_billing_and_its_identity_from_the_route_context",
           LIB_RUN),
    "B4": (REMOTE,
           "            dispatch_billing: Some(\n"
           "                crate::native_inference::run_budget::PoolBilling::TeamSettled\n"
           "                    .wire()\n"
           "                    .to_owned(),\n"
           "            ),\n",
           "            dispatch_billing: None,\n",
           "an_admitted_person_is_served_with_the_credential_stripped_and_the_record_stamped",
           REMOTE_RUN),
}

mode = sys.argv[1]
if mode == "count":
    for label, (path, old, *_rest) in PLANTS.items():
        count = Path(path).read_text().count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
            sys.exit(1)
elif mode == "list":
    for label, (path, _, _, test, run) in PLANTS.items():
        print(label, path, test, run)
elif mode == "files":
    for path in sorted({plant[0] for plant in PLANTS.values()}):
        print(path)
elif mode == "put":
    path, old, new, _, _ = PLANTS[sys.argv[2]]
    text = Path(path).read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{sys.argv[2]} anchor does not occur once")
    Path(path).write_text(text.replace(old, new))
else:
    raise SystemExit("mode is count, list, files or put")
PY
}

# --anchors must not read the artifact directory. It counts and prints one line.
if [ "${1:-}" = "--anchors" ]; then
    if why=$(plants count); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/dispatch-billing-sabotage"
mkdir -p "$out/original"
mapfile -t files < <(plants files)
for file in "${files[@]}"; do
    mkdir -p "$out/original/$(dirname "$file")"
    cp "$file" "$out/original/$file"
done

restore_files() {
    local file status=0
    for file in "${files[@]}"; do
        cp "$out/original/$file" "$file" || status=1
    done
    return "$status"
}

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! restore_files; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p hv-inference --all-features --lib --no-run \
            > "$out/closing-build-store.log" 2>&1 \
        || ! timeout 3000 cargo test --locked -p throttle --features sqlite --lib \
            --test native_inference_remote --no-run > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

reds=0
planted=0
# One test by its name in its own program; the wanted word is ok or FAILED.
run_test() {
    local label="$1" name="$2" expected="$3"
    shift 3
    local log="$out/$label.$expected.log"
    timeout 3000 cargo test --locked "$@" --no-fail-fast -- "$name" > "$log" 2>&1 || true
    if grep -Eq "^test ([A-Za-z0-9_]+::)*$name \.\.\. $expected\$" "$log"; then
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
        echo "STATUS $label DID NOT TURN RED: $name"
    else
        echo "STATUS $label IS NOT GREEN: $name"
    fi
    grep -E "^test .* \.\.\. |could not compile" "$log" | sed -e 's/FAILED/failed/' | head -6 | cut -c1-200
    return 1
}

mapfile -t rows < <(plants list)
miss=0
for row in "${rows[@]}"; do
    read -r label file name run <<< "$row"
    # shellcheck disable=SC2086
    run_test "$label-baseline" "$name" ok $run || miss=1
done
for row in "${rows[@]}"; do
    read -r label file name run <<< "$row"
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/original/$file" "$file"; then
        echo "STATUS $label: a plant that changes nothing ends the script" >&2
        exit 1
    fi
    planted=$((planted + 1))
    # shellcheck disable=SC2086
    run_test "$label" "$name" FAILED $run || miss=1
    if ! restore_files || ! cmp -s "$out/original/$file" "$file"; then
        echo "STATUS $label: restore failed" >&2
        exit 1
    fi
done
for row in "${rows[@]}"; do
    read -r label file name run <<< "$row"
    # shellcheck disable=SC2086
    run_test "$label-restored" "$name" ok $run || miss=1
done

echo "PLANTS $planted, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$planted" -eq "$reds" ] && [ "$planted" -eq "${#rows[@]}" ]
