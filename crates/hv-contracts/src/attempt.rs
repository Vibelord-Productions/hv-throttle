//! The attempt contract (HVT-WORKER-02).
//!
//! It holds only the attempt carrier header for now, moved from the attempt
//! executor's `hv-node-runtime::attempt::refusal`, which re-exports it at its
//! old path; the edge's `throttle::execution_grant` re-exports it too, so the
//! literal has one declaration. The attempt descriptor (`WorkerAttempt/2` and
//! its canonical bytes) moves here in a later change (port-architecture
//! worker.md §4); until then it stays in `hv-node-runtime::attempt::descriptor`.

/// The admitted-attempt carrier header the relay injects and the edge reads
/// at dispatch authorization (contracts §4; card P2.0's root crate
/// re-exports it as `throttle::execution_grant::ATTEMPT_CARRIER_HEADER`).
/// Never accepted from a caller.
pub const ATTEMPT_CARRIER_HEADER: &str = "x-throttle-attempt";

#[cfg(test)]
mod tests {
    /// The wire literal is the contract: the relay injects it and the edge
    /// authorizes on it, so a changed spelling cuts attempts off inference.
    #[test]
    fn the_carrier_header_keeps_its_wire_literal() {
        assert_eq!(super::ATTEMPT_CARRIER_HEADER, "x-throttle-attempt");
    }
}
