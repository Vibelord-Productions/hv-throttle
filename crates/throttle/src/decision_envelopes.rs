//! Shared production evaluator for the D3 tier-target clamps.
//!
//! `doctor --production`, candidate validation, and the decision-register
//! integration tests all call this implementation. Keeping it outside the test
//! target prevents a fixture-only clamp from certifying values production never
//! evaluates. Startup deliberately retains source-owned structural invariants:
//! making request-path construction consume this mutable measurement output
//! would turn the register into an actuator and create a provenance
//! self-reference.

use crate::config::TierTargetsConfig;

/// Active machine-consumed decision register embedded into the binary.
pub const JSON: &str = include_str!("../docs/evidence/decision-envelopes.json");
/// Exact schema understood by the current evaluator.
pub const SCHEMA: &str = "throttle-v2/envelopes@5";
/// Repository path used in diagnostics and operator receipts.
pub const REL: &str = "docs/evidence/decision-envelopes.json";

/// The one declared terminal custody state a register enters after its
/// canonical measurement producer is retired (the reconciler proving cohort).
/// In this state freshness is unverifiable BY DESIGN — there is no source tree
/// that can re-measure it — so `doctor --production` treats the resulting
/// staleness as informational rather than a readiness blocker, while still
/// enforcing the retained D3 clamps against the live deployment. See
/// [`is_producer_retired_custody`].
pub const PRODUCER_RETIRED_EVIDENCE_SCOPE: &str =
    "historical-measurement-retained-producer-retired";

/// Successful D3 clamp disposition, including the evidence basis that must be
/// carried into an operator receipt.
#[doc(hidden)]
#[derive(Debug)]
pub struct ClampReport {
    pub d3_basis: &'static str,
    pub warnings: Vec<String>,
}

/// The REAL deployment-boundary violations: the resolved production tier targets
/// evaluated against the retained D3 clamps, plus the register's structural
/// integrity. This deliberately EXCLUDES the freshness/custody staleness (a
/// retired measurement producer) so a caller can distinguish "this deployment
/// violates a clamp" (always a readiness fault) from "the register can no longer
/// be refreshed" (a declared terminal custody state). Missing or malformed
/// inputs fail closed; values are never silently clamped.
#[doc(hidden)]
pub fn deployment_boundary_violations(
    targets: &TierTargetsConfig,
    register: &serde_json::Value,
) -> Vec<String> {
    let mut violations = Vec::new();
    if register["schema"].as_str() != Some(SCHEMA) {
        violations.push(format!(
            "D3 register schema is {:?}, expected {SCHEMA:?}",
            register["schema"].as_str()
        ));
    }
    let d3 = &register["d3_queue_first_token"];
    let client_timeout = d3["load_client_timeout_ms"]["mock_closed_loop"]
        .as_u64()
        .unwrap_or_else(|| {
            violations.push("D3 register is missing the configured load-client timeout".to_owned());
            0
        });
    let hold_max = d3["queue_hold_max_ms"].as_u64().unwrap_or_else(|| {
        violations.push("D3 register is missing queue_hold_max_ms".to_owned());
        0
    });
    let clamp1_bound = client_timeout.saturating_mul(3) / 4;

    for (name, row) in targets.rows() {
        if row.queue_target_ms > clamp1_bound {
            violations.push(format!(
                "CLAMP 1 (queue): {name}.queue_target_ms ({}) exceeds 0.75 x the \
                 configured load-client timeout ({clamp1_bound} = 0.75 x {client_timeout})",
                row.queue_target_ms
            ));
        }
        if row.queue_target_ms >= hold_max {
            violations.push(format!(
                "CLAMP 1 (queue): {name}.queue_target_ms ({}) does not sit STRICTLY \
                 inside the honest-queue hold envelope ({hold_max})",
                row.queue_target_ms
            ));
        }
        let ttfb_p95 = d3["per_tier_targets_ms"][name]["first_token_p95"]
            .as_u64()
            .unwrap_or_else(|| {
                violations.push(format!("D3 register is missing {name}.first_token_p95"));
                0
            });
        if row.first_token_target_ms > ttfb_p95 {
            violations.push(format!(
                "CLAMP 2 (first token): {name}.first_token_target_ms ({}) exceeds \
                 the measured first-token p95 ({ttfb_p95})",
                row.first_token_target_ms
            ));
        }
        if row.first_token_target_ms > clamp1_bound {
            violations.push(format!(
                "CLAMP 2 (first token): {name}.first_token_target_ms ({}) exceeds \
                 the clamp-1 bound ({clamp1_bound})",
                row.first_token_target_ms
            ));
        }
    }
    if targets.drain_deadline_ms > targets.request_deadline_ms {
        violations.push(format!(
            "CLAMP 3 (drain): drain_deadline_ms ({}) exceeds request_deadline_ms ({})",
            targets.drain_deadline_ms, targets.request_deadline_ms
        ));
    }
    if targets.autoswarm != targets.priority_sessions || targets.autoswarm != targets.best_effort {
        violations.push(
            "CLASS NEUTRALITY: legacy tier-target rows differ and would recreate workload ranks"
                .to_owned(),
        );
    }
    violations
}

/// True when the register declares the one terminal custody state that follows
/// producer retirement (see [`PRODUCER_RETIRED_EVIDENCE_SCOPE`]): the historical
/// measurement is retained for custody but can never be refreshed, so its
/// freshness/scope staleness is informational rather than a deployment fault.
/// Narrow by construction — a fresh register (`mock_measured == true`) and any
/// other scope are not custody, so normal freshness enforcement is unchanged.
#[doc(hidden)]
pub fn is_producer_retired_custody(register: &serde_json::Value) -> bool {
    register["status"]["evidence_scope"].as_str() == Some(PRODUCER_RETIRED_EVIDENCE_SCOPE)
        && register["status"]["mock_measured"].as_bool() == Some(false)
}

/// Evaluate resolved production tier targets against one parsed decision
/// register. Missing or malformed inputs fail closed; values are never silently
/// clamped. A retired measurement producer (`mock_measured` not `true`) is a
/// hard failure here — callers that accept the declared terminal custody state
/// use [`deployment_boundary_violations`] plus [`is_producer_retired_custody`].
#[doc(hidden)]
pub fn clamp_report(
    targets: &TierTargetsConfig,
    register: &serde_json::Value,
) -> Result<ClampReport, Vec<String>> {
    let mut violations = deployment_boundary_violations(targets, register);
    let Some(real_cli) = register["status"]["real_cli_measured"].as_bool() else {
        violations.push("D3 register is missing boolean status.real_cli_measured".to_owned());
        return Err(violations);
    };
    if register["status"]["mock_measured"].as_bool() != Some(true) {
        let note = register["status"]["note"]
            .as_str()
            .unwrap_or("no retirement note was recorded");
        violations.push(format!(
            "D3 register is stale and has no current measurement producer: {note}"
        ));
    }
    if !violations.is_empty() {
        return Err(violations);
    }

    if real_cli {
        Ok(ClampReport {
            d3_basis: "real_cli",
            warnings: Vec::new(),
        })
    } else {
        Ok(ClampReport {
            d3_basis: "mock",
            warnings: vec![format!(
                "D3 clamp basis is MOCK: {REL} /status/real_cli_measured is false. \
                 First-token p95 comes from the shaped-loopback mock; \
                 load_client_timeout_ms is a configured harness setting, not a measured \
                 failure boundary, and the mock client's by-construction Retry-After behavior \
                 is NOT evidence. d3_basis = \"mock\" must be recorded in any C2/D receipt; \
                 the operator-gated authenticated Claude/Codex release smoke re-evaluates this \
                 same gate before actual canary authority."
            )],
        })
    }
}

/// Parse and evaluate the active embedded register for production readiness.
pub(crate) fn active_clamp_report(targets: &TierTargetsConfig) -> Result<ClampReport, Vec<String>> {
    match serde_json::from_str::<serde_json::Value>(JSON) {
        Ok(register) => clamp_report(targets, &register),
        Err(error) => Err(vec![format!("{REL} does not parse as JSON: {error}")]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shipped_register() -> serde_json::Value {
        serde_json::from_str(JSON).expect("the embedded decision register parses")
    }

    #[test]
    fn the_shipped_register_is_in_the_producer_retired_custody_state() {
        assert!(
            is_producer_retired_custody(&shipped_register()),
            "the embedded register is the retired-producer custody artifact"
        );
    }

    #[test]
    fn a_fresh_or_other_scoped_register_is_not_custody() {
        // A fresh register (mock_measured true) is never custody, so ordinary
        // freshness enforcement is unchanged for it.
        let mut fresh = shipped_register();
        fresh["status"]["mock_measured"] = serde_json::json!(true);
        fresh["status"]["evidence_scope"] =
            serde_json::json!("mock-debug-measurement+release-profile-attestation");
        assert!(!is_producer_retired_custody(&fresh));

        // The custody scope alone, without mock_measured==false, is not enough.
        let mut scope_only = shipped_register();
        scope_only["status"]["mock_measured"] = serde_json::json!(true);
        assert!(!is_producer_retired_custody(&scope_only));
    }

    #[test]
    fn boundary_is_clean_for_the_shipped_default_deployment() {
        // The production default targets sit inside the retained clamps, so a
        // custody register raises NO real deployment-boundary violation — this
        // is what lets `doctor --production` be ready on a compliant deployment.
        let boundary =
            deployment_boundary_violations(&TierTargetsConfig::default(), &shipped_register());
        assert!(
            boundary.is_empty(),
            "compliant default deployment must have no boundary violations: {boundary:?}"
        );
    }

    #[test]
    fn boundary_still_catches_a_real_clamp_violation_without_the_custody_note() {
        // A deployment that violates a retained clamp (drain past the request
        // deadline) must STILL fail even in the custody state — the informational
        // reframe never hides a real fault. And the boundary set must not carry
        // the producer-retired custody note (proving the separation).
        let mut targets = TierTargetsConfig::default();
        targets.drain_deadline_ms = targets.request_deadline_ms + 1;
        let boundary = deployment_boundary_violations(&targets, &shipped_register());
        assert!(
            boundary.iter().any(|v| v.contains("CLAMP 3 (drain)")),
            "a drain past the request deadline must be a boundary violation: {boundary:?}"
        );
        assert!(
            !boundary
                .iter()
                .any(|v| v.contains("no current measurement producer")),
            "the boundary set must exclude the custody staleness: {boundary:?}"
        );
    }

    #[test]
    fn clamp_report_still_fails_closed_on_the_retired_register() {
        // clamp_report keeps its exact external contract: the retired register is
        // a hard Err carrying the producer-retired finding (the finding-function
        // path and its `shipped_..._fails_closed` test depend on this).
        let err = clamp_report(&TierTargetsConfig::default(), &shipped_register())
            .expect_err("a retired-producer register fails closed in clamp_report");
        assert!(
            err.iter()
                .any(|v| v.contains("no current measurement producer")),
            "clamp_report must still surface the retired-producer finding: {err:?}"
        );
    }
}
