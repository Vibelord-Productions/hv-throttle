#!/usr/bin/env bash
# The hv-inference parity test's PostgreSQL half, on an in-job PostgreSQL 16.
#
#   bash crates/hv-inference/scripts/pg-parity.sh
#
# Run inside a managed rust-node job (the image carries PostgreSQL 16 at
# /usr/lib/postgresql/16/bin; jobs run as uid 2001). It sources
# scripts/verify-pg.sh for require_pg_server: a throwaway cluster on a free
# 127.0.0.1 port, THROTTLE_RC_TEST_PG exported, stopped and deleted by the
# EXIT trap, and a refusal (78) rather than a green when no server comes up.
# HV_INFERENCE_REQUIRE_PG=1 then makes the half fail, never skip, if the
# variable did not reach it. --nocapture keeps the half's own report (the
# server it ran against) in the job log.
#
# Store owner's review on bwllaming/hypervibe#237, item 1. The exit status is
# cargo's.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../../scripts/verify-pg.sh
. "$here/../../../scripts/verify-pg.sh"
require_pg_server
export HV_INFERENCE_REQUIRE_PG=1
echo "pg-parity: HV_INFERENCE_REQUIRE_PG=1; validating the registered chain, including 0008 sentinel backfill and catalogue revision CHECKs" >&2
cargo test --locked -p hv-inference --features pg-tests --lib store::catalog_revision:: -- --nocapture
cargo test --locked -p hv-inference --features pg-tests --lib store::parity:: -- --nocapture
