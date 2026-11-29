#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3641 rows 2 to 4: the model service's loader refuses by name
# a mistyped key in a table that decides money, an unknown provider word and
# an unknown routing word. Each plant puts one silent default back:
#   P1 an account table that drops a key it does not know;
#   P2 an unknown provider word that becomes the default provider;
#   P3 an unknown routing word that becomes the default strategy;
#   P4 (follow-on 2) a misspelt server.routing_strategy from schema 2 that
#      is no longer refused;
#   P5, P6 (follow-on 3) the Website3 writers' check that lets every account
#      block through, read by the setup test (P5) and the attach test (P6).
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
source_file=crates/throttle/src/config.rs

plants() {
    python3 -I - "$source_file" "$@" <<'PY'
import sys
from pathlib import Path

PLANTS = {
    # An account table drops a key it does not know.
    "P1": (
        "// account's budget and provider decide money.\n#[serde(deny_unknown_fields)]\nstruct RawAccount {\n",
        "// account's budget and provider decide money.\nstruct RawAccount {\n",
    ),
    # An unknown provider word becomes the default provider.
    "P2": (
        "    match Provider::from_known_name(word) {\n",
        "    match Some(Provider::from_str(word)) {\n",
    ),
    # An unknown routing word becomes the default strategy.
    "P3": (
        "    match RoutingStrategy::from_str(word) {\n",
        "    match RoutingStrategy::from_str(word).or(Some(RoutingStrategy::Maximus)) {\n",
    ),
    # A misspelt server.routing_strategy from schema 2 is let through.
    "P4": (
        "        Some(word) if RoutingStrategy::from_str(word).is_none() => bail!(\n",
        "        Some(word) if RoutingStrategy::from_str(word).is_none() && word.is_empty() => bail!(\n",
    ),
    # The writers' check lets every account block through.
    "P5": (
        "    resolved_account_provider(kind, &account, schema_version).map(|_| ())\n",
        "    let _ = (kind, account, schema_version);\n    Ok(())\n",
    ),
    "P6": (
        "    resolved_account_provider(kind, &account, schema_version).map(|_| ())\n",
        "    let _ = (kind, account, schema_version);\n    Ok(())\n",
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/spend-settings-sabotage"
mkdir -p "$out"
cp "$source_file" "$out/config.rs.original"

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a
    # failed restore or closing build makes a passing run fail.
    local primary=$?
    if ! cp "$out/config.rs.original" "$source_file"; then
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

KEY=config::tests::a_mistyped_key_in_a_table_that_decides_money_is_refused_by_name
PROVIDER=config::tests::an_unknown_provider_word_is_refused_naming_the_account_and_the_word
ROUTING=config::tests::an_unknown_routing_word_is_refused_naming_the_key_and_the_word
NO_EFFECT=config::tests::a_misspelt_server_routing_word_says_the_key_has_no_effect_from_schema_2
SETUP=cli::tests::website_setup_writes_no_account_its_own_loader_refuses
ATTACH=cli::tests::website_attach_writes_no_account_its_own_loader_refuses

tests=0
reds=0
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p throttle --lib --no-fail-fast -- "$name" --exact \
        > "$log" 2>&1 || true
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

plant_one() {
    local label="$1" name="$2"
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/config.rs.original" "$source_file"; then
        echo "STATUS $label=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $label=planted"
    run_test "$label" "$name" FAILED
    cp "$out/config.rs.original" "$source_file"
    cmp -s "$out/config.rs.original" "$source_file" || { echo "STATUS $label=restore_failed" >&2; exit 1; }
    echo "STATUS $label=restored"
}

run_test baseline_key "$KEY" ok
run_test baseline_provider "$PROVIDER" ok
run_test baseline_routing "$ROUTING" ok
run_test baseline_no_effect "$NO_EFFECT" ok
run_test baseline_setup "$SETUP" ok
run_test baseline_attach "$ATTACH" ok

plant_one P1 "$KEY"
plant_one P2 "$PROVIDER"
plant_one P3 "$ROUTING"
plant_one P4 "$NO_EFFECT"
plant_one P5 "$SETUP"
plant_one P6 "$ATTACH"

test "$tests" -eq 12
test "$reds" -eq 6
echo "plants=6 red_by_name=$reds"
