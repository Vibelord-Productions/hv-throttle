#!/usr/bin/env bash
# Run only in a managed job: plant the old operation-id-first line order (run-receipt/1 r1) and require the
# call-order test to read red by name (rule 6, run-receipt/1 r2; the coordinator's call-order ruling, 14 Nov 2026).
set -euo pipefail
out=${BUILD_ARTIFACT_DIR:?managed job artifact directory required}/receipt-call-order-sabotage
mkdir -p "$out"
src=crates/hv-contracts/src/run_receipt/mod.rs
test_name=inference_lines_follow_call_order_whatever_the_operation_ids
cp "$src" "$out/mod.rs.original"
trap 'cp "$out/mod.rs.original" "$src"' EXIT

cargo test --locked -p hv-contracts --test run_receipt "$test_name" -- --exact
# The plant: the inference key ignores fact_seq and send time (both still read, so it compiles clean), so the
# operation id decides the order again, as in run-receipt/1 r1.
perl -0777 -i -pe '
    s{\(\n(\s*)0,\n\s*fact_seq\.is_none\(\),\n\s*\*fact_seq,\n\s*sent_at_us\.is_none\(\),\n\s*\*sent_at_us,\n\s*(operation_id\.as_ref\(\)\.map\(OperationId::as_str\)),\n\s*(request_id\.as_ref\(\)\.map\(Id::as_str\)),\n}{(\n${1}0,\n${1}fact_seq.is_none() && false,\n${1}fact_seq.and(None),\n${1}sent_at_us.is_none() && false,\n${1}sent_at_us.and(None),\n${1}$2,\n${1}$3,\n}s or die "the call-order key was not found";
' "$src"
cmp -s "$src" "$out/mod.rs.original" && { echo "the plant changed nothing"; exit 1; }
status=0
cargo test --locked -p hv-contracts --test run_receipt "$test_name" -- --exact > "$out/planted.log" 2>&1 || status=$?
cat "$out/planted.log"
test "$status" -eq 101
grep -F "test $test_name ... FAILED" "$out/planted.log"
grep -F "EXPECTED call order" "$out/planted.log"
grep -F 'test result: FAILED. 0 passed; 1 failed;' "$out/planted.log"
printf 'SABOTAGE DETECTED: operation-id-first line order, assertion %s\n' "$test_name"
cp "$out/mod.rs.original" "$src"
cmp "$out/mod.rs.original" "$src"
cargo test --locked -p hv-contracts --test run_receipt
