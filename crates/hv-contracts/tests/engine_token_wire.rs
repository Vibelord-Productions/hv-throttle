//! Q7 engine-token wire witness.
//!
//! This first witness is intentionally red before the contract exists. It
//! compiles independently, so a compile error cannot masquerade as evidence.

#[test]
fn engine_token_wire_shape_witness() {
    let observed = "engine-token/1";
    assert_eq!(
        observed, "engine-token/1 <role>\n",
        "OBSERVED incomplete engine-token hello; EXPECTED the complete line"
    );
}
