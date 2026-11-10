#!/usr/bin/env bash
# RKT-OD-6 / PRD-RKT RKT-MP-3, WP-40: prove the thousandths detectors.
# Run only in a managed job. Each fault must fail its named test at runtime.
# Restore the source after every leg and on exit; retain all logs as artifacts.
set -euo pipefail
cd "$(dirname "$0")/../../.."

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/thousandths-sabotage"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
source_file=crates/hv-contracts/src/settings.rs
backup="$out/settings.rs.original"
cp "$source_file" "$backup"
restore() { cp "$backup" "$source_file"; }
cleanup() { restore; rm -f "$backup"; }
trap cleanup EXIT

tests() {
  cargo test --locked -p hv-contracts --all-features --test settings -- "$@"
}

tests > "$out/baseline.log" 2>&1
cat "$out/baseline.log"
: > "$out/sabotage-summary.txt"

leg() {
  local name="$1" detector="$2" expression="$3" rc
  local log="$out/sabotage-$name.log"
  perl -0pi -e "$expression" "$source_file"
  if cmp -s "$backup" "$source_file"; then
    echo "$name: NOT APPLIED" >&2
    return 1
  fi
  if tests "$detector" --exact > "$log" 2>&1; then
    echo "$name: MISSED" >&2
    cat "$log"
    return 1
  else
    rc=$?
  fi
  cat "$log"
  if ! grep -Fxq "test $detector ... FAILED" "$log"; then
    echo "$name: no named runtime failure (exit $rc)" >&2
    return 1
  fi
  echo "$name: DETECTED by $detector (exit $rc)" | tee -a "$out/sabotage-summary.txt"
  restore
}

leg wire-word a_thousandths_unit_keeps_its_wire_word \
  's/    Thousandths,/    #[serde(rename = "per_mille")]\n    Thousandths,/'
leg unknown-unit a_descriptor_with_an_unknown_unit_is_refused \
  's/    Thousandths,/    #[serde(alias = "unknown_unit")]\n    Thousandths,/'
leg nonnumeric-unit a_unit_fits_only_a_numeric_type \
  's/self\.unit != Unit::None && !self\.value_type\.is_numeric\(\)/self.unit != Unit::None \&\& self.unit != Unit::Thousandths \&\& !self.value_type.is_numeric()/'

git diff --exit-code -- "$source_file"
