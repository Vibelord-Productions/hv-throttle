#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for THR-CACHE-MARKS (PRD THR-FR-17). Each breaks one rule of the
# cache marks and requires the tests that hold that rule to fail by name,
# while the other named tests stay green. With the files restored every
# named test passes again at the end of the run.
#
# Usage: cache-marks-sabotage.sh [lib-a|lib-b|route|fact|all]   (default: all)
#
# Group lib-a, read in the throttle library:
#   C1  the run budget holds a prompt at the plain input rate
#   C2  the decision marks a call whose intent expects no reuse
#   C3  the decision marks a model with no price row
#   C4  the decision ignores the catalogue row's mechanism and its maximum
#   C5  the renderer marks a replayed reasoning block
# Group lib-b, read in the throttle library:
#   C6  the renderer marks a body no decision was made for
#   C7  the renderer marks the last tool beyond the marks allowed
#   C8  the marked twin is handed to an attempt on another account
#   C9  the marked twin is handed for a body the serve loop rewrote
#   M1  the stream reader counts a cache read as plain input
#   M2  a cache read is priced at the plain input rate
#   W3  the stream reader drops the provider's split of a write by lifetime
#   W4  the serving attempt's counters carry no cache write
# Group route, read in the native route's test program:
#   R1  the plant C8, read on the wire: a replay on another account is marked
#   R2  an attempt's bodies never include the marked twin
# Group fact, read in the model service's library (its usage fact writer):
#   W1  a one-hour cache write is priced at the five-minute rate
#   W2  a cache write with no stated lifetime is priced at five minutes
#   W5  the writer reads no cache write from the outcome
set -euo pipefail

called_as="$0"
group="${1:-all}"
cd "$(dirname "$0")/../../.."
pricing=crates/throttle/src/pricing.rs
decide=crates/throttle/src/native_inference/cache_marks.rs
render=crates/throttle/src/native_inference/render.rs
route_context=crates/throttle/src/native_inference.rs
stream=crates/throttle/src/native_inference/stream.rs
proxy=crates/throttle/src/proxy.rs
writer=apps/hv-inferenced/src/lib.rs
files=("$pricing" "$decide" "$render" "$route_context" "$stream" "$proxy" "$writer")

# One definition serves anchor counting and planting.
plants() {
    python3 -I - "$pricing" "$decide" "$render" "$route_context" "$stream" "$proxy" "$writer" "$@" <<'PY'
import sys
from pathlib import Path

pricing, decide, render, route_context, stream, proxy, writer = sys.argv[1:8]
TWIN = "        (first.as_str() == account && twin.plain.as_ref() == current).then(|| twin.marked.clone())\n"
PLANTS = {
    "C1": (
        pricing,
        "        TokenSpend {\n"
        "            cache_creation,\n"
        "            cache_creation_1h,\n"
        "            output,\n"
        "            ..TokenSpend::default()\n"
        "        },\n"
        "    )\n"
        "}\n"
        "\n"
        "/// Hard integer hold for one reserved-capacity provider request.\n",
        "        TokenSpend {\n"
        "            input: cache_creation + cache_creation_1h,\n"
        "            output,\n"
        "            ..TokenSpend::default()\n"
        "        },\n"
        "    )\n"
        "}\n"
        "\n"
        "/// Hard integer hold for one reserved-capacity provider request.\n",
    ),
    "C2": (
        decide,
        "    if intent.reuse_horizon == ReuseHorizon::None {\n        return None;\n    }\n",
        "    if intent.reuse_horizon == ReuseHorizon::None {\n        // planted: no reuse expected, and marked all the same\n    }\n",
    ),
    "C3": (
        decide,
        "    crate::pricing::strict_api_price_rates_at(&entry.upstream_model, false)?;\n",
        "    let _ = crate::pricing::strict_api_price_rates_at(&entry.upstream_model, false);\n",
    ),
    "C4": (
        decide,
        "    let Some(CacheMechanism::ExplicitBreakpoints { max, .. }) = &entry.cache_mechanism else {\n"
        "        return None;\n"
        "    };\n",
        "    let max = &MAX_MARKS;\n",
    ),
    "C5": (
        render,
        "        Some(_) => false,\n    }\n}\n\n/// `blocks` with its last block marked;",
        "        Some(_) => true,\n    }\n}\n\n/// `blocks` with its last block marked;",
    ),
    "C6": (
        render,
        "    let allowed = plan.cache_marks.unwrap_or(0);\n",
        "    let allowed = plan.cache_marks.unwrap_or(4);\n",
    ),
    "C7": (
        render,
        "    if marks < allowed {\n        if let Some(blocks) = with_last_marked(&tools) {\n",
        "    if true {\n        if let Some(blocks) = with_last_marked(&tools) {\n",
    ),
    "C8": (
        route_context,
        TWIN,
        "        (!first.is_empty() && twin.plain.as_ref() == current).then(|| twin.marked.clone())\n",
    ),
    "C9": (
        route_context,
        TWIN,
        "        (first.as_str() == account && !current.is_empty()).then(|| twin.marked.clone())\n",
    ),
    "M1": (
        stream,
        "            self.usage.cache_read_tokens = Some(cache_read);\n",
        "            self.usage.input_tokens = Some(self.usage.input_tokens.unwrap_or(0) + cache_read);\n",
    ),
    "M2": (
        pricing,
        "    let rates = long_context_rates(model, rates, &spend);\n"
        "    let Some(one_hour_rate) = one_hour_rate_for(rates, &spend) else {\n"
        "        return Ok(None);\n"
        "    };\n"
        "    checked_cost_micros(rates, one_hour_rate, spend).map(Some)\n",
        "    let mut rates = long_context_rates(model, rates, &spend);\n"
        "    rates.cache_read = rates.input;\n"
        "    let Some(one_hour_rate) = one_hour_rate_for(rates, &spend) else {\n"
        "        return Ok(None);\n"
        "    };\n"
        "    checked_cost_micros(rates, one_hour_rate, spend).map(Some)\n",
    ),
    "R2": (
        route_context,
        "            .marked_body_for(account, body)\n"
        "            .map(|marked| Bytes::from(self.prepare_reasoning_body(&marked, scope.clone())));\n",
        "            .marked_body_for(account, body)\n"
        "            .filter(|_| false)\n"
        "            .map(|marked| Bytes::from(self.prepare_reasoning_body(&marked, scope.clone())));\n",
    ),
}
PLANTS["R1"] = PLANTS["C8"]
PLANTS["W1"] = (
    writer,
    "            Some(3_600) => one_hour = one_hour.checked_add(bucket.tokens)?,\n",
    "            Some(3_600) => five_minute = five_minute.checked_add(bucket.tokens)?,\n",
)
PLANTS["W2"] = (
    writer,
    "            Some(3_600) => one_hour = one_hour.checked_add(bucket.tokens)?,\n"
    "            _ => return None,\n",
    "            Some(3_600) => one_hour = one_hour.checked_add(bucket.tokens)?,\n"
    "            _ => five_minute = five_minute.checked_add(bucket.tokens)?,\n",
)
PLANTS["W3"] = (
    stream,
    "            self.cache_write_split = crate::quota::cache_write_split_from_usage(usage);\n",
    "            self.cache_write_split = crate::pricing::CacheWriteSplit::Unreported;\n",
)
PLANTS["W4"] = (
    route_context,
    "            cache_write: cache_write.to_vec(),\n",
    "            cache_write: cache_write[..0].to_vec(),\n",
)
PLANTS["W5"] = (
    writer,
    "        .map_or(&[], |attempt| attempt.counters.cache_write.as_slice())\n",
    "        .map_or(&[], |attempt| &attempt.counters.cache_write[..0])\n",
)
mode = sys.argv[8]
if mode == "count":
    wrong = []
    for label, (path, old, _) in PLANTS.items():
        n = Path(path).read_text().count(old)
        if n != 1:
            wrong.append(f"{label}: {n}")
    if wrong:
        print("an anchor does not occur once: " + ", ".join(wrong))
        sys.exit(1)
elif mode == "put":
    path, old, new = PLANTS[sys.argv[9]]
    text = Path(path).read_text()
    if text.count(old) != 1:
        raise SystemExit("the anchor does not occur once")
    Path(path).write_text(text.replace(old, new))
else:
    raise SystemExit("mode is count or put")
PY
}

# --anchors must not read the artifact directory. It counts and prints one line.
if [ "$group" = "--anchors" ]; then
    if why=$(plants count); then
        echo "ANCHORS $called_as ok"
        exit 0
    fi
    echo "ANCHORS $called_as cannot be planted: $why"
    exit 1
fi

case "$group" in
    lib-a) labels=(C1 C2 C3 C4 C5) ;;
    lib-b) labels=(C6 C7 C8 C9 M1 M2 W3 W4) ;;
    route) labels=(R1 R2) ;;
    fact) labels=(W1 W2 W5) ;;
    all) labels=(C1 C2 C3 C4 C5 C6 C7 C8 C9 M1 M2 W3 W4 R1 R2 W1 W2 W5) ;;
    *)
        echo "usage: $called_as [lib-a|lib-b|route|fact|all]" >&2
        exit 2 ;;
esac

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/cache-marks-sabotage-$group"
mkdir -p "$out/original"
for file in "${files[@]}"; do
    mkdir -p "$out/original/$(dirname "$file")"
    cp "$file" "$out/original/$file"
done

unchanged() {
    local file
    for file in "${files[@]}"; do
        cmp -s "$out/original/$file" "$file" || return 1
    done
}

restore() {
    local file
    for file in "${files[@]}"; do
        cp "$out/original/$file" "$file" || return 1
    done
    unchanged
}

restore_and_rebuild() {
    # Keep the status: a failed restore or closing build makes a passing run
    # fail, and never hides a failing one.
    local primary=$?
    if ! restore; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

# The named tests of the throttle library.
m1=a_run_whose_ceiling_covers_plain_input_but_not_the_write_premium_is_refused_before_the_call
d_pos=a_call_with_an_intent_that_expects_reuse_on_a_priced_model_is_marked
d_none=a_call_with_no_intent_or_no_expected_reuse_is_not_marked
d_price=a_model_with_no_write_price_is_not_marked
d_mech=a_row_that_states_no_mechanism_of_marks_is_not_marked
d_max=the_rows_maximum_bounds_the_marks
r_pos=the_marks_stand_on_the_last_tool_the_last_system_block_and_the_conversations_last_block
r_plain=without_a_mark_decision_the_body_is_byte_for_byte_the_body_sent_before_marks_existed
r_think=a_replayed_reasoning_block_is_never_marked_and_the_mark_stands_on_the_block_before_it
r_max=no_more_marks_are_written_than_the_decision_allows
twin=the_marked_twin_goes_to_the_calls_first_account_on_the_bodys_own_bytes_and_nowhere_else
s_counts=the_providers_cache_write_cache_read_and_plain_input_counts_stay_apart
p_rates=a_cache_write_a_cache_read_and_plain_input_are_each_priced_at_their_own_rate
s_split=the_cache_writes_lifetime_is_the_providers_own_split_or_unknown
a_counters=the_serving_attempts_counters_carry_the_cache_write_by_lifetime
lib_tests=("$m1" "$d_pos" "$d_none" "$d_price" "$d_mech" "$d_max" "$r_pos" "$r_plain" "$r_think" "$r_max" "$twin" "$s_counts" "$p_rates" "$s_split" "$a_counters")
# The named tests of the native route's test program: the test of the marks
# on the wire, and beside it a test of the same program no plant touches.
wire=the_cache_marks_reach_the_calls_first_account_and_never_a_replay_on_another
wire_control=a_request_without_a_custody_session_gets_no_block_reference
route_tests=("$wire" "$wire_control")
# The named tests of the model service's library: its usage fact writer.
f_priced=an_api_key_calls_cache_write_is_priced_by_the_lifetime_the_provider_billed
f_unknown=a_cache_write_whose_lifetime_is_not_known_whole_keeps_no_amount
f_hold=a_marked_calls_fact_frees_the_runs_hold_and_one_with_no_amount_keeps_it
f_reads=the_writer_reads_the_cache_write_of_the_attempt_that_served_the_call
fact_tests=("$f_priced" "$f_unknown" "$f_hold" "$f_reads")

# The tests a label turns red. Every other named test of its group is
# expected green: that is the plant's control.
reds_of() {
    case "$1" in
        baseline* | restored*) echo "" ;;
        C1) echo "$m1" ;;
        C2) echo "$d_none" ;;
        C3) echo "$d_price" ;;
        C4) echo "$d_mech $d_max" ;;
        C5) echo "$r_think" ;;
        C6) echo "$r_plain" ;;
        C7) echo "$r_max" ;;
        C8 | C9) echo "$twin" ;;
        M1) echo "$s_counts" ;;
        M2) echo "$p_rates" ;;
        R1 | R2) echo "$wire" ;;
        W1) echo "$f_priced" ;;
        W2) echo "$f_unknown $f_hold" ;;
        W3) echo "$s_split" ;;
        W4) echo "$a_counters" ;;
        W5) echo "$f_reads" ;;
        *)
            echo "no expectation for $1" >&2
            return 1 ;;
    esac
}

# One build and one run of a group's named tests for a label; each test is
# then read by name against the result the label expects of it. A plant
# counts as red by name when every test it names failed and every other
# named test stayed green.
run_tests() {
    local label="$1" program="$2" log="$out/$1.log" missed=0 test expected reds
    local -a tests
    if [ "$program" = "route" ]; then
        tests=("${route_tests[@]}")
        timeout 3000 cargo test --locked -p throttle --features "sqlite test-support" \
            --test native_inference_route --no-fail-fast -- "${tests[@]}" > "$log" 2>&1 || true
    elif [ "$program" = "fact" ]; then
        tests=("${fact_tests[@]}")
        timeout 3000 cargo test --locked -p hv-inferenced --lib --no-fail-fast -- \
            "${tests[@]}" > "$log" 2>&1 || true
    else
        tests=("${lib_tests[@]}")
        timeout 3000 cargo test --locked -p throttle --features sqlite --lib --no-fail-fast -- \
            "${tests[@]}" > "$log" 2>&1 || true
    fi
    reds=" $(reds_of "$label") "
    for test in "${tests[@]}"; do
        expected=ok
        [[ "$reds" != *" $test "* ]] || expected=FAILED
        if grep -Eq "^test ([A-Za-z0-9_]+::)*$test \.\.\. $expected\$" "$log"; then
            if [ "$expected" = "FAILED" ]; then
                echo "STATUS $label RED AS PLANTED: $test"
            else
                echo "STATUS $label ok: $test"
            fi
            continue
        fi
        missed=1
        # Said without the result words a receipt reader filters on.
        if [ "$expected" = "FAILED" ]; then
            echo "STATUS $label DID NOT TURN RED: $test"
        else
            echo "STATUS $label IS NOT GREEN: $test"
        fi
        grep -E "^test .*$test \.\.\. |could not compile" "$log" | sed -e 's/FAILED/failed/' | head -4 | cut -c1-200
    done
    return "$missed"
}

# The program a label is read in.
program_of() {
    case "$1" in
        R*) echo route ;;
        W1 | W2 | W5) echo fact ;;
        *) echo lib ;;
    esac
}

# The programs this group reads: each has a baseline and a closing reading.
programs=()
for label in "${labels[@]}"; do
    program=$(program_of "$label")
    [[ " ${programs[*]} " == *" $program "* ]] || programs+=("$program")
done

planted=0
reds=0
miss=0
for program in "${programs[@]}"; do
    run_tests "baseline-$program" "$program" || miss=1
done
for label in "${labels[@]}"; do
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if unchanged; then
        echo "STATUS $label: a plant that changes nothing ends the script" >&2
        exit 1
    fi
    planted=$((planted + 1))
    if run_tests "$label" "$(program_of "$label")"; then
        reds=$((reds + 1))
    else
        miss=1
    fi
    if ! restore; then
        echo "STATUS $label: restore failed" >&2
        exit 1
    fi
done
for program in "${programs[@]}"; do
    run_tests "restored-$program" "$program" || miss=1
done

echo "PLANTS $planted, RED BY NAME $reds"
[ "$miss" -eq 0 ] && [ "$planted" -eq "$reds" ] && [ "$planted" -eq "${#labels[@]}" ]
