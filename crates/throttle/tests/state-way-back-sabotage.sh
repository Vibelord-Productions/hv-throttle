#!/usr/bin/env bash
# plant-anchors: yes
#
# Verify that a state written by the member can be read by the pinned line.
# The script writes JSON and SQLite fixtures with the member's own test, then
# checks both with a temporary integration test from the older checkout.
set -euo pipefail

cd "$(dirname "$0")/../../.."

source_file=crates/throttle/src/state.rs
old_test=crates/throttle/tests/pr1775_way_back_state.rs
member_detector=state::tests::state_without_declared_grant_writes_empty_credit_rows_and_current_schema
old_detector=way_back_loads_member_state_without_declared_grant
pinned_line=4870a3779e97862a502509537f74240809fdb062

if [ "${1:-}" = "--anchors" ]; then
    anchors=$(python3 -I - "$source_file" <<'PY'
import sys
from pathlib import Path

source = Path(sys.argv[1]).read_text()
checks = (
    (
        "known cooldown fixture",
        "                cooldown_until_ms: 123_456,\n",
    ),
    (
        "no-grant fixture needle",
        "        // WAY_BACK_NO_GRANT_FIXTURE_ANCHOR\n"
        "        let mut data = StateData {\n",
    ),
)
failures = [
    f"{name} occurs {source.count(needle)} times"
    for name, needle in checks
    if source.count(needle) != 1
]
print("; ".join(failures) if failures else "ok")
PY
    )
    if [ "$anchors" = "ok" ]; then
        echo "ANCHORS $0 ok"
        exit 0
    fi
    echo "ANCHORS $0 cannot be planted: $anchors"
    exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/state-way-back"
mkdir -p "$out"
# Where the run returns after each checkout of the pinned line: the branch it
# started on, or, on a detached HEAD (a managed job's checkout), the commit
# itself (since 28 Nov; before, a detached HEAD ended the run here with no
# line). Each refusal says why on one line.
starting_head=$(git rev-parse HEAD)
starting_ref=$(git symbolic-ref --quiet --short HEAD || true)
return_to=${starting_ref:-$starting_head}
if [ -n "$(git status --porcelain)" ]; then
    echo "REFUSED: the tree has changes before the run; the way-back check needs a clean checkout" >&2
    exit 1
fi
if ! git cat-file -e "$pinned_line^{commit}" 2>/dev/null; then
    echo "REFUSED: the pinned line $pinned_line is not in this checkout's objects" >&2
    exit 1
fi
echo "state way-back: starting at $starting_head (${starting_ref:-detached HEAD}); the pinned line is $pinned_line"
cp "$source_file" "$out/state.rs.original"

cleanup() {
    status=$?
    trap - EXIT
    git checkout -q "$return_to"
    git reset --hard -q "$starting_head"
    git clean -f -- "$old_test" >/dev/null 2>&1 || true
    if ! git diff --exit-code --quiet; then
        echo "state way-back sabotage left a dirty tree" >&2
        status=1
    fi
    if [ "$status" -ne 0 ]; then
        echo "state way-back: ended with status $status; its logs are in $out" >&2
    fi
    exit "$status"
}
trap cleanup EXIT

run_member_fixture() {
    timeout 3000 env THROTTLE_WAY_BACK_ARTIFACT_DIR="$out" \
        cargo test --locked -p throttle --features sqlite --lib "$member_detector" -- --exact \
        >"$out/member.stdout.log" 2>"$out/member.stderr.log"
    grep -Fq "test $member_detector ... ok" "$out/member.stdout.log"
    test -s "$out/json-state.json"
    test -s "$out/keyed-state.json"
    test -s "$out/keyed-state.sqlite"
}

run_member_fixture

cat > "$old_test" <<'RS'
use std::env;
use std::path::Path;

use throttle::state::StateStore;

fn assert_known_rows(path: &Path, label: &str) {
    let store = StateStore::load(path);
    assert_eq!(
        store.get_last_used().as_deref(),
        Some("legacy-account"),
        "{label}: the older binary keeps the known last-used row"
    );
    let account = store
        .account_states()
        .remove("legacy-account")
        .expect("the older binary keeps the known account row");
    assert_eq!(
        account.cooldown_until_ms, 123_456,
        "{label}: the older binary keeps the known cooldown"
    );
    let quota = store
        .quota_snapshot()
        .remove("legacy-account")
        .expect("the older binary keeps the known quota row");
    assert_eq!(quota.window_start_ms, 1_700_000_000_000);
    assert_eq!(quota.input_tokens, 17);
    assert_eq!(quota.output_tokens, 23);
    assert_eq!(
        store.learned_admission().get("legacy-account"),
        Some(&(3.0, 12.0)),
        "{label}: the older binary keeps the known learned-admission row"
    );
    let requests = store.recent_requests_snapshot();
    assert_eq!(requests.len(), 1, "{label}: the known request row remains");
    assert_eq!(requests[0].account, "legacy-account");
    assert_eq!(requests[0].input_tokens, 17);
    assert_eq!(requests[0].output_tokens, 23);
}

#[test]
fn way_back_loads_member_state_without_declared_grant() {
    let mode = env::var("THROTTLE_WAY_BACK_MODE").expect("way-back mode");
    let variable = match mode.as_str() {
        "json" => "THROTTLE_WAY_BACK_JSON",
        "keyed" => "THROTTLE_WAY_BACK_KEYED",
        other => panic!("unknown way-back mode {other}"),
    };
    let path = env::var(variable).expect("way-back fixture path");
    assert_known_rows(Path::new(&path), &mode);
}
RS

run_old() {
    local mode="$1" path="$2" features=()
    if [ "$mode" = "keyed" ]; then
        features=(--features sqlite)
    else
        features=(--no-default-features)
    fi
    timeout 3000 env \
        THROTTLE_WAY_BACK_MODE="$mode" \
        THROTTLE_WAY_BACK_JSON="$out/json-state.json" \
        THROTTLE_WAY_BACK_KEYED="$out/keyed-state.json" \
        cargo test --locked -p throttle "${features[@]}" --test pr1775_way_back_state "$old_detector" -- --exact \
        >"$out/old-$mode.stdout.log" 2>"$out/old-$mode.stderr.log"
    grep -Fq "test $old_detector ... ok" "$out/old-$mode.stdout.log"
}

run_old_expected_red() {
    local mode="$1" features=()
    if [ "$mode" = "keyed" ]; then
        features=(--features sqlite)
    else
        features=(--no-default-features)
    fi
    set +e
    timeout 3000 env \
        THROTTLE_WAY_BACK_MODE="$mode" \
        THROTTLE_WAY_BACK_JSON="$out/json-state.json" \
        THROTTLE_WAY_BACK_KEYED="$out/keyed-state.json" \
        cargo test --locked -p throttle "${features[@]}" --test pr1775_way_back_state "$old_detector" -- --exact \
        >"$out/old-$mode.plant.stdout.log" 2>"$out/old-$mode.plant.stderr.log"
    local status=$?
    set -e
    if [ "$status" -eq 0 ] || ! grep -Fq "test $old_detector ... FAILED" "$out/old-$mode.plant.stdout.log"; then
        echo "SABOTAGE MISSED: the old $mode way-back detector" >&2
        exit 1
    fi
    printf 'old %s way-back detector ... RED AS PLANTED\n' "$mode"
}

git checkout -q "$pinned_line"
run_old json "$out/json-state.json"
rm -f "$out/keyed-state.json"
run_old keyed "$out/keyed-state.json"
git checkout -q "$return_to"
git reset --hard -q "$starting_head"

# Plant a known-row change. The older line must read the member's new fixture
# and fail by name in both durable forms, proving the way-back test is live.
python3 -I - "$source_file" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text()
needle = "                cooldown_until_ms: 123_456,\n"
if text.count(needle) != 1:
    raise SystemExit("the known cooldown fixture is not unique")
path.write_text(text.replace(needle, "                cooldown_until_ms: 123_457,\n", 1))
PY
run_member_fixture
# The changed source is needed only while the member writes the planted
# fixtures. Restore it before checking out the older line that reads them.
cp "$out/state.rs.original" "$source_file"
git diff --exit-code -- "$source_file"
git checkout -q "$pinned_line"
run_old_expected_red json
rm -f "$out/keyed-state.json"
run_old_expected_red keyed
git checkout -q "$return_to"
git reset --hard -q "$starting_head"

# Plant an undeclared credit row. The member's no-grant detector must fail by
# name before a way-back fixture can be accepted.
python3 -I - "$source_file" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text()
needle = (
    "        // WAY_BACK_NO_GRANT_FIXTURE_ANCHOR\n"
    "        let mut data = StateData {\n"
)
replacement = needle + "        // sabotage: an undeclared grant row reaches the fixture\n"
replacement += "        credit_grant_spend: HashMap::from([(String::from(\"undeclared\"), 1)]),\n"
if text.count(needle) != 1:
    raise SystemExit("the no-grant fixture anchor is not unique")
path.write_text(text.replace(needle, replacement, 1))
PY
set +e
timeout 3000 cargo test --locked -p throttle --lib "$member_detector" -- --exact \
    >"$out/undeclared-grant.red.stdout.log" 2>"$out/undeclared-grant.red.stderr.log"
status=$?
set -e
if [ "$status" -eq 0 ] || ! grep -Fq "test $member_detector ... FAILED" "$out/undeclared-grant.red.stdout.log"; then
    echo "SABOTAGE MISSED: the no-grant state detector" >&2
    exit 1
fi
printf '%s ... RED AS PLANTED\n' "$member_detector"
cp "$out/state.rs.original" "$source_file"
git diff --exit-code -- "$source_file"
echo "state way-back JSON and keyed-store checks passed; the old-line known-row plant and undeclared-grant plant were red by name"
