#!/usr/bin/env bash
# plant-anchors: yes
# The record word of VIBE-3724 and VIBE-3726 (integration's form with its Amendments 1 to 6): each
# reader's guard turned off, one at a time, and the case of tests/record_word_answers.rs that holds it
# red by name. Run only in a managed job. The readers' test binary is ok first; then seven plants, each
# red by its named case with no compile error, and every file put back after each; ok again at the end:
#   offered-unbound      an offered set without allow_once or deny is taken
#   ceiling-narrow       an all-tools ceiling that leaves out less than every non-contained reach is taken
#   reach-refused        an unknown reach word refuses the request instead of reading as opaque
#   grant-unspecified    a request-scoped grant with no specifier is taken
#   part-on-person       a person's message names its part
#   target-empty         a tool target naming neither a path nor a host is taken
#   explainer-script     an explainer's markup may hold a script element
set -euo pipefail
cd "$(dirname "$0")/../../.."
item=crates/hv-contracts/src/conversation/rocket_app/item.rs
request=crates/hv-contracts/src/conversation/rocket_app/request.rs
model=crates/hv-contracts/src/model.rs
policy=crates/hv-contracts/src/ports/policy.rs
files=("$item" "$request" "$model" "$policy")
plants=(offered-unbound ceiling-narrow reach-refused grant-unspecified part-on-person target-empty explainer-script)
declare -A plant_case=(
  [offered-unbound]=aw_an_offered_set_out_of_its_bounds_is_refused
  [ceiling-narrow]=aw_the_all_tools_ceiling_decodes_and_names_what_it_leaves_out
  [reach-refused]=aw_the_policy_port_names_the_grant_scope_and_the_call_reach
  [grant-unspecified]=aw_the_policy_port_names_the_grant_scope_and_the_call_reach
  [part-on-person]=aw_an_assistant_message_names_its_part
  [target-empty]=aw_a_tool_carries_its_target_admission_and_refusal
  [explainer-script]=aw_an_explainer_item_decodes_and_refuses_active_markup
)
plant() {
python3 -I - "$1" "$item" "$request" "$model" "$policy" "$0" <<'PY'
import sys
from pathlib import Path
mode, item, request, model, policy, script = sys.argv[1], *map(Path, sys.argv[2:6]), sys.argv[6]
plants = {
    'offered-unbound': (request,
        '            if !has(ApprovalDecision::AllowOnce) || !has(ApprovalDecision::Deny) {\n',
        '            // sabotage: the offered set is taken unbound\n            if false && !has(ApprovalDecision::AllowOnce) {\n'),
    'ceiling-narrow': (item,
        '            return Err("an all-tools ceiling leaves out every reach but contained");\n',
        '            // sabotage: a narrow ceiling is taken\n'),
    'reach-refused': (model,
        '    Ok(word.and_then(|w| ToolReach::ALL.iter().copied().find(|r| r.wire() == w)))\n',
        '    // sabotage: an unknown reach word refuses the request\n'
        '    word.map(|w| ToolReach::ALL.iter().copied().find(|r| r.wire() == w)'
        '.ok_or_else(|| <D::Error as serde::de::Error>::custom("unknown reach"))).transpose()\n'),
    'grant-unspecified': (policy,
        '                return Err("a request-scoped grant names its specifier");\n',
        '                // sabotage: a request-scoped grant with no specifier is taken\n'),
    'part-on-person': (item,
        '        if wire.part.is_some() && wire.role != MessageRole::Assistant {\n',
        '        // sabotage: any message names its part\n        if false && wire.part.is_some() {\n'),
    'target-empty': (item,
        '        if wire.path.is_none() && wire.host.is_none() {\n',
        '        // sabotage: an empty target is taken\n        if false && wire.path.is_none() {\n'),
    'explainer-script': (item,
        '        ("<script", "a script element"),\n',
        '        // sabotage: a script element is taken\n'),
}
bad = [name for name, (path, found, _) in plants.items() if path.read_text().count(found) != 1]
if bad:
    print(f'ANCHORS {script} cannot be planted: these anchors do not occur exactly once: {", ".join(bad)}')
    sys.exit(1)
if mode == 'count':
    print(f'ANCHORS {script} ok')
    sys.exit(0)
if mode not in plants:
    sys.exit(f'unknown plant {mode}')
path, found, planted = plants[mode]
path.write_text(path.read_text().replace(found, planted, 1))
PY
}
if test "${1:-}" = "--anchors"; then
  plant count
  exit 0
fi
out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/record-word7-sabotage"
mkdir -p "$out"
for f in "${files[@]}"; do cp "$f" "$out/$(basename "$f").original"; done
restore() { for f in "${files[@]}"; do cp "$out/$(basename "$f").original" "$f"; done; }
trap restore EXIT
run() { timeout 1800 cargo test -p hv-contracts --locked --features conv-rocket-app --test record_word_answers; }
run > "$out/baseline.log" 2>&1 || { echo "the readers are not ok at the baseline" >&2; exit 1; }
for case in "${plant_case[@]}"; do
  grep -Eq "^test $case \.\.\. ok" "$out/baseline.log" || { echo "$case did not run at the baseline" >&2; exit 1; }
done
red=0
for name in "${plants[@]}"; do
  plant "$name"
  log="$out/plant-$name.log"
  if run > "$log" 2>&1; then
    echo "PLANT $name named_red=no (the readers stayed green)"
  elif grep -q '^error\[E' "$log"; then
    echo "PLANT $name named_red=no (a compile error, not an assertion)"
  elif grep -Eq "^test ${plant_case[$name]} \.\.\. FAILED" "$log"; then
    echo "PLANT $name named_red=yes case=${plant_case[$name]}"
    red=$((red + 1))
  else
    echo "PLANT $name named_red=no (${plant_case[$name]} did not fail)"
  fi
  restore
done
run > "$out/restored.log" 2>&1 || { echo "the readers are not ok after the plants" >&2; exit 1; }
test -z "$(git status --porcelain -- "${files[@]}")" || { echo "a planted file was left changed" >&2; exit 1; }
echo "SUMMARY sabotage_record_word7.sh: plants=${#plants[@]} red_by_name=$red"
test "$red" -eq "${#plants[@]}"
echo "record-word7 plant ok"
