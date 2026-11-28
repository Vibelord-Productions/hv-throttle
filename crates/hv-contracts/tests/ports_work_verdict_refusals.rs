//! The refusals of a completed check's verdict on the Work socket
//! (VERIFY-SAYS-REFUSED, VIBE-3797): what Work answers to the call that
//! drives a check to its end ([`WorkPort::status`]) when it refuses the
//! verdict, as documents. Two travel as words ([`NOT_VERIFIER`],
//! [`NOT_INDEPENDENT`]); three as typed variants. `hyper run verify` names
//! the case of each and prints no store word.
//!
//! Each fixture is one line of JSON and round-trips byte for byte.
//! hv-control's own tests encode Work's refusals through `work_error` and
//! the wire encoder and compare them with these bytes
//! (`work/tests/refused_verdict.rs`), so each document is the producer's.
//!
//! [`WorkPort::status`]: hv_contracts::ports::work::WorkPort::status

use hv_contracts::ports::work::wire::{WorkReply, WorkStatusReply};
use hv_contracts::ports::work::{
    CommissionRefusal, DispositionRefusal, NOT_INDEPENDENT, NOT_VERIFIER, WorkError,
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
fn each_refusal_of_a_verdict_round_trips_byte_for_byte() {
    for (name, text, error) in [
        (
            "refused_not_verifier.json",
            fixture!("refused_not_verifier.json"),
            WorkError::Refused {
                reason: NOT_VERIFIER.to_owned(),
            },
        ),
        (
            "refused_not_independent.json",
            fixture!("refused_not_independent.json"),
            WorkError::Refused {
                reason: NOT_INDEPENDENT.to_owned(),
            },
        ),
        (
            "refused_candidate_mismatch.json",
            fixture!("refused_candidate_mismatch.json"),
            WorkError::Disposition(DispositionRefusal::CandidateMismatch),
        ),
        (
            "refused_already_decided.json",
            fixture!("refused_already_decided.json"),
            WorkError::Disposition(DispositionRefusal::AlreadyDecided),
        ),
        (
            "refused_commission_closed.json",
            fixture!("refused_commission_closed.json"),
            WorkError::Commission(CommissionRefusal::Closed),
        ),
    ] {
        let text = document(text);
        let reply: WorkStatusReply = serde_json::from_str(text).expect("it decodes");
        assert_eq!(
            reply,
            WorkReply::from_result(Err(error.clone())),
            "OBSERVED {name} decoding to another refusal than {error:?}"
        );
        let again = serde_json::to_string(&reply).expect("it encodes");
        assert_eq!(
            again, text,
            "OBSERVED another encoding of {error:?}; EXPECTED the bytes of {name}"
        );
    }
}
