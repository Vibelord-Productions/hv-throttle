#!/usr/bin/env bash
# plant-anchors: yes
# plant-detectors: crates/throttle/src/proxy.rs without_a_remote_key_every_pool_serves_only_its_managed_token
# plant-detectors: crates/throttle/tests/compat_ingress_characterization.rs a_tokenless_compat_request_is_refused_before_the_self_loopback_reentry
# plant-detectors: crates/throttle/tests/native_inference_route.rs a_request_without_a_custody_session_gets_no_block_reference
# plant-detectors: crates/throttle/src/proxy.rs every_token_check_compares_through_the_constant_time_helper
#
# Managed sabotage legs for VIBE-3916: a pool port with no remote key serves
# only the pool's own managed client token. Each plant has one anchor in
# crates/throttle/src/proxy.rs and one named detector; a plant that cannot
# find its anchor refuses to run.
#   T1 the Anthropic-wire pools admit any request (the old local_open):
#      the lib test without_a_remote_key_every_pool_serves_only_its_managed_token
#      fails by name.
#   T2 the OpenAI-shaped pools (Codex, DeepSeek) admit any request: the same
#      lib test fails by name.
#   T3 the compatibility ingress refuses a caller with no credential only
#      when a remote key is set (the old rule): its re-entry presents the
#      managed token, so a token-less request is served; the test
#      a_tokenless_compat_request_is_refused_before_the_self_loopback_reentry
#      fails by name.
#   T4 the native socket road presents the managed token only when a remote
#      key is set (the old rule): every native request is refused; the test
#      a_request_without_a_custody_session_gets_no_block_reference fails by
#      name.
#   T5 the one token helper compares with a plain `==` instead of
#      throttle_base::constant_time_token_eq (VIBE-3989): the lib test
#      every_token_check_compares_through_the_constant_time_helper fails by
#      name.
# Each red prints "RED BY NAME <test>" in the job's log; the script closes on
# "PLANTS 5, RED BY NAME 5", restores each plant, runs its detector green
# again and ends on a clean tree.
set -euo pipefail

called_as="$0"
cd "$(dirname "$0")/../../.."
proxy=crates/throttle/src/proxy.rs
dialects=proxy::tests::without_a_remote_key_every_pool_serves_only_its_managed_token
compat=a_tokenless_compat_request_is_refused_before_the_self_loopback_reentry
native=a_request_without_a_custody_session_gets_no_block_reference
constant=proxy::tests::every_token_check_compares_through_the_constant_time_helper

# One definition serves anchor counting and planting.
plant() {
  python3 -I - "$proxy" "$@" <<'PY'
import sys
from pathlib import Path

proxy, mode, which = Path(sys.argv[1]), sys.argv[2], sys.argv[3]

PLANTS = {
    "T1": (
        "        if [api_key, bearer]\n"
        "            .into_iter()\n"
        "            .flatten()\n"
        "            .any(|provided| token_matches(Some(provided), Some(local)))\n"
        "        {\n"
        "            return Ok(RequestAuthorization::credential(local));\n"
        "        }\n"
        "        Err(ProxyError::Unauthorized)\n",
        "        let _ = (api_key, bearer);\n"
        "        Ok(RequestAuthorization::credential(local))\n",
    ),
    "T2": (
        "        Some(local) if token_matches(bearer, Some(local)) => {\n",
        "        Some(local) if bearer.is_some() || bearer.is_none() => {\n",
    ),
    "T3": (
        "    if presented.is_none() {\n"
        "        warn!(\"compatibility request without an accepted credential refused\");\n",
        "    if presented.is_none() && s.config.server.remote_key.is_some() {\n"
        "        warn!(\"compatibility request without an accepted credential refused\");\n",
    ),
    "T4": (
        "    if let Some(token) = s.managed_local_tokens.for_pool(\"claude\") {\n"
        "        builder = builder.header(\"x-api-key\", token);\n"
        "    } else if let Some(key) = s.config.server.remote_key.as_deref() {\n",
        "    if let Some(token) = s\n"
        "        .managed_local_tokens\n"
        "        .for_pool(\"claude\")\n"
        "        .filter(|_| s.config.server.remote_key.is_some())\n"
        "    {\n"
        "        builder = builder.header(\"x-api-key\", token);\n"
        "    } else if let Some(key) = s.config.server.remote_key.as_deref() {\n",
    ),
    "T5": (
        "            throttle_base::constant_time_token_eq(presented.as_bytes(), expected.as_bytes())\n",
        "            presented == expected\n",
    ),
}

text = proxy.read_text()
if mode == "count":
    problems = []
    for label, (old, _) in PLANTS.items():
        count = text.count(old)
        if count != 1:
            problems.append(f"{label}'s anchor occurs {count} times, not once")
    if problems:
        print("; ".join(problems))
        sys.exit(1)
elif mode == "put":
    old, new = PLANTS[which]
    if text.count(old) != 1:
        raise SystemExit(f"{which}'s anchor does not occur once")
    proxy.write_text(text.replace(old, new, 1))
else:
    raise SystemExit("mode is count or put")
PY
}

# --anchors must not read the artifact directory. It counts and prints one line.
if [ "${1:-}" = "--anchors" ]; then
  if why=$(plant count all); then
    echo "ANCHORS $called_as ok"
    exit 0
  fi
  echo "ANCHORS $called_as cannot be planted: $why"
  exit 1
fi

out="${BUILD_ARTIFACT_DIR:?run inside a managed job}/data-port-token-sabotage"
mkdir -p "$out"
original="$out/crates_throttle_src_proxy.rs.original"
cp "$proxy" "$original"
restore() {
  cp "$original" "$proxy"
}
restore_on_exit() {
  # Keep the status: a failed restore makes a passing run fail, and never
  # hides a failing one.
  local primary=$?
  if ! restore; then
    echo "RESTORE FAILED"
    [ "$primary" -ne 0 ] || primary=1
  fi
  exit "$primary"
}
trap restore_on_exit EXIT

# detector NAME LOG: run one detector by name, exactly, on its own target.
detector() {
  local name=$1 log=$2
  case "$name" in
    "$dialects" | "$constant")
      cargo test --locked -p throttle --features sqlite --lib "$name" -- --exact >"$log" 2>&1 ;;
    "$compat")
      cargo test --locked -p throttle --test compat_ingress_characterization "$name" -- --exact >"$log" 2>&1 ;;
    "$native")
      cargo test --locked -p throttle --features sqlite,test-support --test native_inference_route "$name" -- --exact >"$log" 2>&1 ;;
  esac
}
run_green() {
  local name=$1 log=$2
  detector "$name" "$log"
  grep -Fq "test $name ... ok" "$log"
  grep -Fq '1 passed; 0 failed;' "$log"
}

reds=0
# expect_red LABEL NAME LOG: the planted run must exit non-zero and fail NAME.
expect_red() {
  local label=$1 name=$2 log=$3 status
  set +e
  detector "$name" "$log"
  status=$?
  set -e
  if [ "$status" -eq 0 ] || ! grep -Fq "test $name ... FAILED" "$log"; then
    echo "SABOTAGE MISSED: $label"
    exit 1
  fi
  reds=$((reds + 1))
  echo "RED BY NAME $name ($label)"
}

for name in "$dialects" "$compat" "$native" "$constant"; do
  run_green "$name" "$out/baseline-${name##*::}.log"
done

for leg in T1:"$dialects" T2:"$dialects" T3:"$compat" T4:"$native" T5:"$constant"; do
  label=${leg%%:*}
  name=${leg#*:}
  plant put "$label"
  expect_red "$label" "$name" "$out/$label.red.log"
  restore
  run_green "$name" "$out/$label.restored.log"
done

git diff --exit-code
echo "PLANTS 5, RED BY NAME $reds"
[ "$reds" -eq 5 ]
echo "RESTORED data-port token sabotage legs"
