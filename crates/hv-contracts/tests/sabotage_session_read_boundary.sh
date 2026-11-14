#!/usr/bin/env bash
# Run only in a managed job: plant hv-agent's `hv.session/1` view among the
# `rocket.app/1` documents and require the boundary gate to refuse it by
# name (the view names a budget, `inference_micro_usd`, an economics word).
set -euo pipefail
out=${BUILD_ARTIFACT_DIR:?managed job artifact directory required}/session-read-boundary-sabotage
mkdir -p "$out"
schema=crates/hv-contracts/src/conversation/rocket_app/schema.rs
cp "$schema" "$out/schema.rs.original"
trap 'cp "$out/schema.rs.original" "$schema"' EXIT

cargo test --locked -p hv-contracts --all-features --test boundary 2>&1 | tee "$out/baseline.log"
grep -F 'test result: ok.' "$out/baseline.log"

anchor='        document::<Answer>(),'
test "$(grep -cF "$anchor" "$schema")" -eq 1
perl -0777 -i -pe '
    s{        document::<Answer>\(\),\n}
     {        document::<Answer>(),\n        ("commission_defaults_view".to_owned(), crate::conversation::session_read::CommissionDefaultsView::schema()),\n}
        or die "missing anchor";
' "$schema"
echo "plant: the hv.session/1 view registered as a rocket.app/1 document"
status=0
cargo test --locked -p hv-contracts --all-features --test boundary \
    no_document_names_a_lanes_surface_or_economics -- --exact > "$out/planted.log" 2>&1 || status=$?
cat "$out/planted.log"
test "$status" -eq 101
grep -F 'test no_document_names_a_lanes_surface_or_economics ... FAILED' "$out/planted.log"
grep -F 'inference_micro_usd names usd' "$out/planted.log"
grep -F 'test result: FAILED. 0 passed; 1 failed;' "$out/planted.log"
printf 'SABOTAGE DETECTED: the session read view on rocket.app/1, assertion no_document_names_a_lanes_surface_or_economics\n'

cp "$out/schema.rs.original" "$schema"
cmp "$out/schema.rs.original" "$schema"
cargo test --locked -p hv-contracts --all-features --test boundary 2>&1 | tee "$out/restored.log"
grep -F 'test result: ok.' "$out/restored.log"
