#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3752: a team usage read over a call whose cost is unknown
# answers, shows the call as an unknown line and says its sums are a lower
# bound. Each plant changes ONE rule in one product file and requires one
# named test to fail; with the file restored every test passes again.
#
#   U1 the read refuses a fact with no capacity again (the document)
#   U2 the same, asked of the route
#   U3 the read accepts every fact with no capacity
#   U4 a fact with a settlement other than unknown may lack its capacity
#   U5 a fact with an amount may lack its capacity
#   U6 the unknown call is summed as nothing: the totals read complete
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."

# One definition serves anchor counting, planting and the run's order.
plants() {
    python3 -I - "$@" <<'PY'
import sys
from pathlib import Path

READ = "crates/hv-inference/src/usage/mod.rs"
SUMS = "crates/hv-inference/src/usage/assemble.rs"
RULE = "        (fact.capacity_basis.is_none() && !states_nothing(fact))"
LOWER = "a_call_whose_cost_and_capacity_are_unknown_is_an_unknown_line_and_the_sums_are_a_lower_bound"
ROUTE = "a_call_whose_cost_is_unknown_is_an_unknown_line_and_the_read_answers_a_lower_bound"
OTHER = "a_fact_that_states_an_amount_a_basis_a_pool_or_a_settlement_still_needs_its_capacity"

# label: (file, old, new, runner, test)
PLANTS = {
    "U1": (READ, RULE, "        fact.capacity_basis.is_none()", "sl", LOWER),
    "U2": (READ, RULE, "        fact.capacity_basis.is_none()", "tu", ROUTE),
    "U3": (READ, RULE, "        (fact.capacity_basis.is_none() && false)", "sl", OTHER),
    "U4": (READ, "        && fact.settlement == Some(document::Settlement::Unknown)\n", "", "sl", OTHER),
    "U5": (READ, "        && fact.list_micros.is_none()\n        && fact.settled_micros.is_none()\n", "",
           "sl", OTHER),
    "U6": (SUMS,
           "                (None, _) => {\n"
           "                    overflow_unknown = true;\n"
           "                    self.incomplete_basis = true;\n"
           "                }\n",
           "                (None, _) => {}\n",
           "sl", LOWER),
}

mode = sys.argv[1]
if mode == "count":
    for label, (path, old, *_rest) in PLANTS.items():
        count = Path(path).read_text().count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
            sys.exit(1)
elif mode == "list":
    for label, (path, _, _, runner, test) in PLANTS.items():
        print(label, path, runner, test)
elif mode == "files":
    for path in sorted({plant[0] for plant in PLANTS.values()}):
        print(path)
elif mode == "put":
    path, old, new, *_rest = PLANTS[sys.argv[2]]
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/usage-read-unknown-line-sabotage"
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

# The cargo arguments of a runner: the package, its features and its target.
runner_args() {
    case "$1" in
        sl) echo "-p hv-inference --all-features --lib" ;;
        tu) echo "-p throttle --features sqlite --test native_inference_usage" ;;
        *) echo "unknown runner $1" >&2; return 1 ;;
    esac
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
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

reds=0
# One test by its name; the wanted word is ok or FAILED.
run_test() {
    local label="$1" runner="$2" name="$3" expected="$4"
    local log="$out/$label.$expected.log" args
    args=$(runner_args "$runner")
    # shellcheck disable=SC2086
    timeout 3000 cargo test --locked $args --no-fail-fast -- "$name" > "$log" 2>&1 || true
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
planted=0
# Every detector is green on the tree as it stands.
for row in "${rows[@]}"; do
    read -r label file runner name <<< "$row"
    run_test "$label-baseline" "$runner" "$name" ok || miss=1
done
# One plant at a time: its test must fail by name, then the file goes back.
for row in "${rows[@]}"; do
    read -r label file runner name <<< "$row"
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/original/$file" "$file"; then
        echo "STATUS $label a plant that changes nothing ends the script" >&2
        exit 1
    fi
    planted=$((planted + 1))
    run_test "$label" "$runner" "$name" FAILED || miss=1
    if ! restore_files || ! cmp -s "$out/original/$file" "$file"; then
        echo "STATUS $label: restore failed" >&2
        exit 1
    fi
done
# With every file back, every detector passes again.
for row in "${rows[@]}"; do
    read -r label file runner name <<< "$row"
    run_test "$label-restored" "$runner" "$name" ok || miss=1
done

echo "PLANTS $planted, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$reds" -eq "$planted" ] && [ "$planted" -eq "${#rows[@]}" ]
