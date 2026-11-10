//! AR-3 (BEY-7629): `ident::OperationId` is the one definition of an
//! operation id. Lanes, the classic lane bus and the platform lane-message
//! owner re-export it, so its composition, its binary form and its wire
//! spelling must be exactly the bytes each of those owners produced before.
//!
//! The vector is the FC-D4 contract example the three donors pin
//! (`lanes_core::ident` tests, `throttle::lane_bus::lookup` tests and
//! `throttle_platform::repo::lane_messages` tests): issue time
//! 1,800,000,000,000 ms, `rand_a` 0xdef, `rand_b` 0x0123456789abcdef.

use hv_contracts::ident::{BoundError, OperationId};

/// The FC-D4 contract example.
const EXAMPLE: &str = "01a3185c-5000-7def-8123-456789abcdef";
/// Its issue time.
const EXAMPLE_MS: u64 = 1_800_000_000_000;
/// Its 16 bytes, as a PostgreSQL `uuid` column stores them.
const EXAMPLE_BYTES: [u8; 16] = [
    0x01, 0xa3, 0x18, 0x5c, 0x50, 0x00, 0x7d, 0xef, 0x81, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

#[test]
fn the_contract_example_composes_parses_and_keeps_its_bytes() {
    let composed = OperationId::from_fields(EXAMPLE_MS, 0xdef, 0x0123_4567_89ab_cdef);
    assert_eq!(composed.as_str(), EXAMPLE);
    assert_eq!(OperationId::new(EXAMPLE), Ok(composed.clone()));
    assert_eq!(composed.issued_ms(), EXAMPLE_MS);
    assert_eq!(composed.to_bytes(), EXAMPLE_BYTES);
    assert_eq!(composed.to_string(), EXAMPLE);
    assert_eq!(format!("{composed:?}"), format!("OperationId({EXAMPLE:?})"));
    // The wire spelling is the canonical text as one JSON string, the bytes
    // every donor wrote (`as_str`, `canonical` or a `WireId`).
    let wire = serde_json::to_string(&composed).expect("encode");
    assert_eq!(wire, format!("\"{EXAMPLE}\""));
    assert_eq!(
        serde_json::from_str::<OperationId>(&wire).expect("decode"),
        composed
    );
}

#[test]
fn from_fields_sets_version_and_variant_and_keeps_only_the_field_bits() {
    let low = OperationId::from_fields(0, 0, 0);
    assert_eq!(low.as_str(), "00000000-0000-7000-8000-000000000000");
    let high = OperationId::from_fields(u64::MAX, u16::MAX, u64::MAX);
    assert_eq!(high.as_str(), "ffffffff-ffff-7fff-bfff-ffffffffffff");
    assert_eq!(high.issued_ms(), (1 << 48) - 1);
    for id in [&low, &high] {
        assert_eq!(OperationId::new(id.as_str()).as_ref(), Ok(id));
    }
    assert_eq!(
        OperationId::from_fields(1 << 48, 0, 0),
        low,
        "the time field is 48 bits"
    );
}

#[test]
fn composed_ids_parse_back_and_their_text_bytes_and_time_agree() {
    // xorshift64*, a fixed seed: the same 2,000 cases on every run.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    };
    for _ in 0..2_000 {
        let ms = next() & ((1 << 48) - 1);
        let rand_a = u16::try_from(next() & 0xfff).expect("12 bits");
        let rand_b = next() >> 2;
        let id = OperationId::from_fields(ms, rand_a, rand_b);
        assert_eq!(OperationId::new(id.as_str()).as_ref(), Ok(&id));
        assert_eq!(id.issued_ms(), ms);
        let value = u128::from_be_bytes(id.to_bytes());
        let hex = format!("{value:032x}");
        assert_eq!(id.as_str().replace('-', ""), hex);
        assert_eq!(value >> 80, u128::from(ms));
        assert_eq!((value >> 76) & 0xf, 7, "version");
        assert_eq!((value >> 64) & 0xfff, u128::from(rand_a));
        assert_eq!((value >> 62) & 0b11, 0b10, "variant");
        assert_eq!(value & ((1 << 62) - 1), u128::from(rand_b));
    }
}

#[test]
fn the_check_is_the_donors_grammar() {
    // The refusals the three donors pinned, each refused here too.
    assert_eq!(OperationId::new(""), Err(BoundError::Empty));
    for refused in [
        "01A3185C-5000-7DEF-8123-456789ABCDEF",
        "01a3185c-5000-4def-8123-456789abcdef",
        "01a3185c-5000-7def-c123-456789abcdef",
        "01a3185c-5000-7def-7123-456789abcdef",
        "01a3185c50007def8123456789abcdef",
        "01a3185c-5000-7def-8123-456789abcdeg",
        "01a3185c-5000-7def-8123-456789abcde",
        "op-1",
    ] {
        assert_eq!(
            OperationId::new(refused),
            Err(BoundError::NotAnOperationId),
            "{refused}"
        );
    }
    for (refused, len) in [
        ("01a3185c-5000-7def-8123-456789abcdef0", 37),
        ("{01a3185c-5000-7def-8123-456789abcdef}", 38),
    ] {
        assert_eq!(
            OperationId::new(refused),
            Err(BoundError::TooLong { max: 36, len }),
            "{refused}"
        );
    }
}
