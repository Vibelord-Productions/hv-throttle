//! The refusals of a completed check's verdict on the Work socket
//! (VERIFY-SAYS-REFUSED, VIBE-3797): the four reason words Work answers to
//! the call that drives a check to its end ([`WorkPort::status`]), as
//! documents. `hyper run verify` names the case of each by its constant and
//! prints no store word.
//!
//! Each fixture is one line of JSON. A document round-trips byte for byte,
//! and each constant is pinned to the bytes of its fixture, so a changed
//! word fails here by name. hv-control's own tests pin the same constants to
//! Work's refusals (`work/tests/refused_verdict.rs`).
//!
//! [`WorkPort::status`]: hv_contracts::ports::work::WorkPort::status

use hv_contracts::ports::work::wire::{WorkReply, WorkStatusReply};
use hv_contracts::ports::work::{
    CANDIDATE_DISPOSED, COMMISSION_NOT_FOUND, NOT_INDEPENDENT, NOT_VERIFIER, WorkError,
};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("fixtures/ports/work/verdict/", $name))
    };
}

/// The fixture's document: its text without the file's one closing newline.
fn document(text: &'static str) -> &'static str {
    text.strip_suffix('\n')
        .expect("a fixture is one line with a closing newline")
}

#[test]
fn each_refusal_of_a_verdict_round_trips_and_carries_its_constant() {
    for (name, text, word) in [
        (
            "refused_not_verifier.json",
            fixture!("refused_not_verifier.json"),
            NOT_VERIFIER,
        ),
        (
            "refused_not_independent.json",
            fixture!("refused_not_independent.json"),
            NOT_INDEPENDENT,
        ),
        (
            "refused_candidate_disposed.json",
            fixture!("refused_candidate_disposed.json"),
            CANDIDATE_DISPOSED,
        ),
        (
            "refused_commission_not_found.json",
            fixture!("refused_commission_not_found.json"),
            COMMISSION_NOT_FOUND,
        ),
    ] {
        let text = document(text);
        let error = WorkError::Refused {
            reason: word.to_owned(),
        };
        let reply: WorkStatusReply = serde_json::from_str(text).expect("it decodes");
        assert_eq!(
            reply,
            WorkReply::from_result(Err(error.clone())),
            "OBSERVED {name} decoding to another refusal than the constant's word {word:?}"
        );
        let again = serde_json::to_string(&reply).expect("it encodes");
        assert_eq!(
            again, text,
            "OBSERVED another encoding of {error:?}; EXPECTED the bytes of {name}"
        );
    }
}
