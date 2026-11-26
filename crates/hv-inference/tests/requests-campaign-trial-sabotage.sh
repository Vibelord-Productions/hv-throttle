#!/usr/bin/env bash
# plant-anchors: yes
#
# Plants for VIBE-3730's migration 0017 (`requests_campaign_trial`): the
# request record admits a campaign trial's machine stamp, and ONE row CHECK,
# `requests_trial_machine_check`, ties the method `campaign_trial` to the
# actor kind and the principal kind `machine`. Each plant puts one wrong shape
# into one dialect's file of the pair and requires that dialect's request
# record test to fail by name: the fixture's wrong pairs (a person's session
# with a machine actor, a trial with a person actor, a trial of a person
# principal, a person's session of a machine principal, a trial with no actor
# and no principal) are each a row of it.
#
#   S1, P1  the tie is not declared;
#   S2, P2  the tie compares with `=`, so a NULL kind beside `campaign_trial`
#           passes;
#   S3      the tie leaves the principal kind out;
#   S4      the method set also admits `machine_standing`.
#
# The PostgreSQL plants need a server: this script brings up the in-job
# PostgreSQL 16 through scripts/verify-pg.sh (`require_pg_server`), which
# refuses (78) rather than passes when none comes up.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
sqlite_file=crates/hv-inference/migrations/sqlite/0017_requests_campaign_trial.sql
postgres_file=crates/hv-inference/migrations/postgres/0017_requests_campaign_trial.sql
sqlite_test=store::parity::parity_sqlite_request_records_keep_the_stamp_and_refuse_by_name
postgres_test=store::parity::parity_postgres_half_matches_the_sqlite_half

# One definition serves anchor counting and planting.
plants() {
    python3 -I - "$sqlite_file" "$postgres_file" "$@" <<'PY'
import sys
from pathlib import Path

SQLITE_TIE = (
    "CHECK ((session_method IS 'campaign_trial') = (actor_kind IS 'machine')\n"
    "           AND (session_method IS 'campaign_trial') = (principal_kind IS 'machine'))"
)
POSTGRES_TIE = (
    "  CHECK ((session_method IS NOT DISTINCT FROM 'campaign_trial')\n"
    "           = (actor_kind IS NOT DISTINCT FROM 'machine')\n"
    "         AND (session_method IS NOT DISTINCT FROM 'campaign_trial')\n"
    "           = (principal_kind IS NOT DISTINCT FROM 'machine'));\n"
)
PLANTS = {
    # SQLite: the rebuilt table declares no tie.
    "S1": (
        0,
        ",\n  CONSTRAINT requests_trial_machine_check\n    " + SQLITE_TIE + "\n",
        "\n",
    ),
    # SQLite: `=` is not null-safe, so a trial with no actor passes.
    "S2": (
        0,
        SQLITE_TIE,
        "CHECK ((session_method = 'campaign_trial') = (actor_kind = 'machine')\n"
        "           AND (session_method = 'campaign_trial') = (principal_kind = 'machine'))",
    ),
    # SQLite: the tie binds the actor kind only.
    "S3": (
        0,
        SQLITE_TIE,
        "CHECK ((session_method IS 'campaign_trial') = (actor_kind IS 'machine'))",
    ),
    # SQLite: a standing machine's session method is admitted.
    "S4": (
        0,
        "'device_code', 'campaign_trial'))",
        "'device_code', 'campaign_trial', 'machine_standing'))",
    ),
    # PostgreSQL: the tie is never added.
    "P1": (
        1,
        "ALTER TABLE hv_inference.requests\n"
        "  ADD CONSTRAINT requests_trial_machine_check\n" + POSTGRES_TIE,
        "",
    ),
    # PostgreSQL: `=` is not null-safe.
    "P2": (
        1,
        POSTGRES_TIE,
        "  CHECK ((session_method = 'campaign_trial') = (actor_kind = 'machine')\n"
        "         AND (session_method = 'campaign_trial') = (principal_kind = 'machine'));\n",
    ),
}

paths = [Path(sys.argv[1]), Path(sys.argv[2])]
mode = sys.argv[3]
if mode == "count":
    for label, (which, old, _) in PLANTS.items():
        count = paths[which].read_text().count(old)
        if count != 1:
            print(f"{label} anchor occurs {count} times, not once")
            sys.exit(1)
elif mode == "put":
    label = sys.argv[4]
    which, old, new = PLANTS[label]
    text = paths[which].read_text()
    if text.count(old) != 1:
        raise SystemExit(f"{label} anchor does not occur once")
    paths[which].write_text(text.replace(old, new))
else:
    raise SystemExit("mode is count or put")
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

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/requests-campaign-trial-sabotage"
mkdir -p "$out"
cp "$sqlite_file" "$out/sqlite.original"
cp "$postgres_file" "$out/postgres.original"

restore_files() {
    cp "$out/sqlite.original" "$sqlite_file" && cp "$out/postgres.original" "$postgres_file"
}

restore_and_rebuild() {
    # VIBE-3673: keep the status. The script's own status stands; a failed
    # restore or closing build makes a passing run fail.
    local primary=$?
    if ! restore_files; then
        echo "RESTORE FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    if ! timeout 3000 cargo test --locked -p hv-inference --features pg-tests --lib --no-run \
            > "$out/closing-build.log" 2>&1; then
        echo "CLOSING_BUILD FAILED"
        [ "$primary" -ne 0 ] || primary=1
    fi
    exit "$primary"
}
trap restore_and_rebuild EXIT

# One test by its full name; the wanted word is ok or FAILED. The count file
# carries the tests run and the reds seen across the PostgreSQL subshell.
echo "0 0" > "$out/count"
run_test() {
    local label="$1" name="$2" expected="$3"
    local log="$out/$label.log"
    local want="test $name ... $expected"
    local tests reds
    read -r tests reds < "$out/count"
    tests=$((tests + 1))
    timeout 3000 cargo test --locked -p hv-inference --features pg-tests --lib --no-fail-fast -- \
        "$name" --exact --nocapture > "$log" 2>&1 || true
    if grep -Fq "$want" "$log"; then
        if [ "$expected" = "FAILED" ]; then
            reds=$((reds + 1))
            echo "STATUS $label=... RED AS PLANTED"
        else
            echo "STATUS $label=ok"
        fi
        echo "$tests $reds" > "$out/count"
        return 0
    fi
    echo "$tests $reds" > "$out/count"
    echo "STATUS $label=FAILED"
    return 1
}

plant() {
    local label="$1"
    plants put "$label" > "$out/$label.plant.log" 2>&1
    if cmp -s "$out/sqlite.original" "$sqlite_file" && cmp -s "$out/postgres.original" "$postgres_file"; then
        echo "STATUS $label=a plant that changes nothing ends the script" >&2
        exit 1
    fi
    echo "STATUS $label=planted"
}
restore() {
    if ! restore_files || ! cmp -s "$out/sqlite.original" "$sqlite_file" \
            || ! cmp -s "$out/postgres.original" "$postgres_file"; then
        echo "STATUS $1=restore_failed" >&2
        exit 1
    fi
    echo "STATUS $1=restored"
}

run_test baseline_sqlite "$sqlite_test" ok

for label in S1 S2 S3 S4; do
    plant "$label"
    run_test "$label" "$sqlite_test" FAILED
    restore "$label"
done

# The PostgreSQL half, on the in-job server. The subshell keeps the server's
# own EXIT trap (it stops and deletes the cluster) apart from this script's.
(
    # shellcheck source=../../../scripts/verify-pg.sh
    . scripts/verify-pg.sh
    require_pg_server
    export HV_INFERENCE_REQUIRE_PG=1
    run_test baseline_postgres "$postgres_test" ok
    for label in P1 P2; do
        plant "$label"
        run_test "$label" "$postgres_test" FAILED
        restore "$label"
    done
)

read -r tests reds < "$out/count"
test "$tests" -eq 8
test "$reds" -eq 6
git diff --exit-code -- "$sqlite_file" "$postgres_file" > /dev/null
echo "plants=6 red_by_name=$reds"
