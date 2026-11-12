//! `hv-contracts::package`: the `RunPin` wire form, its strictness, its
//! order, the run-attempt grain it covers, and the `PackageId` rule
//! (plugins Q4; AR-3, one definition per authority type).

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::num::NonZeroU32;
use std::path::PathBuf;

use hv_contracts::ident::{BoundError, Digest, ID_MAX_BYTES, Id};
use hv_contracts::package::{PackageId, PackageIdError, RunPin};
use hv_contracts::ports::work::RunAttemptId;
use serde_json::{Value, json};

const RUN: &str = "run-0193f1c2";
const PACKAGE: &str = "ai.beyondwork";
const GENERATION: &str = "sha256:4d8cef582ca2b50eb21524869dd9c1e789f264d102767d334210db78d0451c87";
const NEXT_GENERATION: &str =
    "sha256:9802db044f82c89c5422533de77df38466913c5cf1d6545c021ae1ccd4f5181d";

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/package")
        .join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.strip_suffix('\n').unwrap_or(&text).to_owned()
}

fn pin(run: &str, package: &str, generation: &str) -> RunPin {
    RunPin::new(
        Id::new(run).expect("a run id"),
        PackageId::new(package).expect("a package id"),
        Digest::new(generation).expect("a digest"),
    )
}

fn golden() -> RunPin {
    pin(RUN, PACKAGE, GENERATION)
}

fn attempt(run: &str, number: u32) -> RunAttemptId {
    let number = NonZeroU32::new(number).expect("numbered from 1");
    RunAttemptId::new(Id::new(run).expect("a run id"), number).expect("a run attempt")
}

#[test]
fn the_golden_round_trips_byte_for_byte() {
    let json = fixture("run-pin.json");
    let decoded: RunPin = serde_json::from_str(&json).expect("decode");
    assert_eq!(decoded, golden());
    assert_eq!(decoded.run.as_str(), RUN);
    assert_eq!(decoded.package.as_str(), PACKAGE);
    assert_eq!(decoded.generation.as_str(), GENERATION);
    let again = serde_json::to_string(&decoded).expect("encode");
    assert_eq!(again, json, "the golden re-encodes byte for byte");
}

#[test]
fn the_wire_form_has_exactly_three_members_in_order() {
    let encoded = serde_json::to_string(&golden()).expect("encode");
    assert_eq!(
        encoded,
        format!(r#"{{"run":"{RUN}","package":"{PACKAGE}","generation":"{GENERATION}"}}"#)
    );
    let Value::Object(members) = serde_json::to_value(golden()).expect("encode") else {
        panic!("not an object")
    };
    let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["generation", "package", "run"]);
}

#[test]
fn an_unknown_member_is_refused() {
    // An attempt and a state are the two members a second pin would add.
    for (member, value) in [
        ("attempt", json!("run-0193f1c2#2")),
        ("state", json!("live")),
        ("transition_id", json!("t-1")),
    ] {
        let mut encoded = serde_json::to_value(golden()).expect("encode");
        encoded[member] = value;
        let error = serde_json::from_value::<RunPin>(encoded).expect_err(member);
        assert!(error.to_string().contains(member), "{member}: {error}");
    }
}

#[test]
fn a_missing_member_is_refused() {
    for missing in ["run", "package", "generation"] {
        let mut encoded = serde_json::to_value(golden()).expect("encode");
        encoded.as_object_mut().expect("object").remove(missing);
        let error = serde_json::from_value::<RunPin>(encoded).expect_err(missing);
        assert!(error.to_string().contains(missing), "{missing}: {error}");
    }
}

#[test]
fn each_member_is_checked_on_decode() {
    let refused = [
        ("run", json!("")),
        ("run", json!("run 1")),
        ("run", json!("r".repeat(ID_MAX_BYTES + 1))),
        ("package", json!("beyondwork")),
        ("package", json!("Ai.Beyondwork")),
        ("package", json!("ai.beyond_work")),
        ("package", json!("ai.beyondwork/tool")),
        ("generation", json!("sha256:ABCDEF")),
        (
            "generation",
            json!(GENERATION.replace("sha256:", "sha512:")),
        ),
        ("generation", json!(GENERATION.to_uppercase())),
        // An engine generation is a counter; a package generation is not.
        ("generation", json!(3)),
    ];
    for (member, value) in refused {
        let mut encoded = serde_json::to_value(golden()).expect("encode");
        encoded[member] = value.clone();
        assert!(
            serde_json::from_value::<RunPin>(encoded).is_err(),
            "{member} = {value} decoded"
        );
    }
}

#[test]
fn pins_order_by_run_then_package_then_generation() {
    let pins = [
        pin("run-2", "ai.beyondwork", GENERATION),
        pin("run-1", "hypervibe.bazel-recipes", GENERATION),
        pin("run-1", "ai.beyondwork", NEXT_GENERATION),
        pin("run-1", "ai.beyondwork", GENERATION),
    ];
    let sorted: Vec<RunPin> = BTreeSet::from(pins).into_iter().collect();
    assert_eq!(
        sorted,
        [
            pin("run-1", "ai.beyondwork", GENERATION),
            pin("run-1", "ai.beyondwork", NEXT_GENERATION),
            pin("run-1", "hypervibe.bazel-recipes", GENERATION),
            pin("run-2", "ai.beyondwork", GENERATION),
        ]
    );
}

#[test]
fn a_pin_keys_one_row_in_ordered_and_hashed_maps() {
    let mut ordered = BTreeSet::new();
    let mut hashed = HashSet::new();
    for _ in 0..2 {
        ordered.insert(golden());
        hashed.insert(golden());
    }
    ordered.insert(pin(RUN, PACKAGE, NEXT_GENERATION));
    hashed.insert(pin(RUN, PACKAGE, NEXT_GENERATION));
    assert_eq!(ordered.len(), 2);
    assert_eq!(hashed.len(), 2);
}

#[test]
fn a_pin_covers_every_attempt_of_its_run_and_no_other() {
    let pin = golden();
    for number in [1, 2, 3, u32::MAX] {
        assert!(pin.covers(&attempt(RUN, number)), "attempt {number}");
    }
    assert!(!pin.covers(&attempt("run-0193f1c3", 1)));
    assert!(!pin.covers(&attempt("run-0193f1c", 1)));
}

#[test]
fn a_package_id_is_reverse_domain_lowercase() {
    for accepted in [
        "ai.beyondwork",
        "hypervibe.bazel-recipes",
        "com.example.tools",
        "a.b",
        "a1.b2-c",
    ] {
        let id = PackageId::new(accepted).unwrap_or_else(|e| panic!("{accepted}: {e}"));
        assert_eq!(id.as_str(), accepted);
        assert_eq!(id.as_id().as_str(), accepted);
        assert_eq!(id.to_string(), accepted);
        let decoded: PackageId = serde_json::from_value(json!(accepted)).expect("decode");
        assert_eq!(decoded, id);
        assert_eq!(serde_json::to_value(&id).expect("encode"), json!(accepted));
    }
    for refused in [
        "beyondwork",
        "Ai.beyondwork",
        "ai.Beyondwork",
        "1ai.beyondwork",
        "ai.1beyondwork",
        "-ai.beyondwork",
        "ai..beyondwork",
        ".ai.beyondwork",
        "ai.beyondwork.",
        "ai.beyond_work",
        "ai.beyondwork/tool",
    ] {
        assert_eq!(
            PackageId::new(refused),
            Err(PackageIdError::NotReverseDomain),
            "{refused}"
        );
        assert!(
            serde_json::from_value::<PackageId>(json!(refused)).is_err(),
            "{refused} decoded"
        );
    }
}

#[test]
fn a_package_id_holds_the_identifier_bound() {
    let at_bound = format!("a.{}", "b".repeat(ID_MAX_BYTES - 2));
    assert_eq!(at_bound.len(), ID_MAX_BYTES);
    assert!(PackageId::new(&at_bound).is_ok());
    let over = format!("{at_bound}b");
    assert_eq!(
        PackageId::new(&over),
        Err(PackageIdError::Bound(BoundError::TooLong {
            max: ID_MAX_BYTES,
            len: ID_MAX_BYTES + 1,
        }))
    );
    assert_eq!(
        PackageId::new(""),
        Err(PackageIdError::Bound(BoundError::Empty))
    );
    assert!(matches!(
        PackageId::new("ai.beyond work"),
        Err(PackageIdError::Bound(BoundError::Alphabet { .. }))
    ));
    assert!(serde_json::from_value::<PackageId>(json!(over)).is_err());
}
