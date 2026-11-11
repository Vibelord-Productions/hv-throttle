#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
results_dir="${RESULTS_DIR:-$PWD/target/sqlite-targets}/sqlite-targets"
mkdir -p "$results_dir"

# Materialize the plan before reading it, so inventory errors stop the job.
python3 - "$results_dir/plan.tsv" <<'PY'
import json
from pathlib import Path
import re
import sys

inventory = json.loads(Path("bazel/inventory.json").read_text())
if inventory["schema"] != "hv-bazel-inventory/1":
    raise SystemExit("unsupported Bazel inventory schema")

rows = []
for configuration in (
    "throttle_sqlite", "throttle_monitor_sqlite",
    "throttle_heavy", "throttle_calibration",
):
    units = [
        unit for unit in inventory["labels"].values()
        if unit["package"] == "throttle"
        and unit["config"] == configuration
        and "unreached" in unit["suites"]
    ]
    if any(unit["kind"] != "integration" for unit in units):
        raise SystemExit(f"unsupported test target kind: {configuration}")
    targets = sorted({unit["target"] for unit in units})
    print(f"{configuration}: {len(targets)} unreached test targets", flush=True)
    if not targets:
        continue
    shape = inventory["configurations"][configuration]["shape"]
    if (shape["packages"] != ["throttle"] or shape["all_features"]
            or shape["no_default_features"] or not shape["features"]):
        raise SystemExit(f"unsupported Cargo feature shape: {configuration}")
    if not all(re.fullmatch(r"[A-Za-z0-9_-]+", value)
               for value in targets + shape["features"]):
        raise SystemExit(f"invalid Cargo target or feature: {configuration}")
    rows.append("\t".join((configuration, ",".join(shape["features"]), " ".join(targets))))
if not rows:
    raise SystemExit("no unreached Throttle SQLite test targets; retire this script after admission")
Path(sys.argv[1]).write_text("\n".join(rows) + "\n")
PY

while IFS=$'\t' read -r configuration features targets; do
    read -r -a target_names <<< "$targets"
    args=(test --locked -p throttle --features "$features")
    for target in "${target_names[@]}"; do
        args+=(--test "$target")
    done
    printf '\n%s: cargo %s\n' "$configuration" "${args[*]}"
    log="$results_dir/$configuration.log"
    # With errexit and pipefail, a failing Cargo step stops the script.
    CARGO_TERM_COLOR=never cargo "${args[@]}" </dev/null 2>&1 | tee "$log"
    python3 - "$configuration" "$log" "${target_names[@]}" <<'PY'
from pathlib import Path
import re
import sys

configuration, log, *targets = sys.argv[1:]
counts = {}
target = None
for line in Path(log).read_text().splitlines():
    running = re.search(r"Running tests/(\S+)\.rs \(", line)
    if running:
        target = running[1]
    result = re.match(r"test result: ok\. (\d+) passed;", line)
    if result and target is not None:
        counts[target] = int(result[1])
        target = None
if sorted(counts) != sorted(targets) or any(count == 0 for count in counts.values()):
    raise SystemExit(f"{configuration}: missing or zero-test target: {counts}")
for target, count in sorted(counts.items()):
    print(f"{configuration}: {target}: {count} tests passed")
print(f"{configuration}: {sum(counts.values())} tests passed across {len(counts)} targets")
PY
done < "$results_dir/plan.tsv"
