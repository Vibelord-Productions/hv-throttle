//! The offer of a verification attempt on the Work socket (VIBE-3404): the
//! request, its three answers and its refusals as documents.
//!
//! Each fixture is one line of JSON and is read by this crate and by Work's
//! own tests (`hv-control`, `work/tests/verification_offer.rs`): what Work
//! answers encodes to these bytes, and what a caller reads decodes from
//! them. A document round-trips byte for byte; a member the document does
//! not have is refused, so a request can name neither an executor nor a
//! principal.

use hv_contracts::ports::work::wire::{WorkOfferVerificationReply, WorkReply, WorkRequest};
use hv_contracts::ports::work::{
    AttemptId, EXECUTOR_NOT_REGISTERED, OFFER_CANDIDATE_MISMATCH, UnverifiableReason,
    VERIFICATION_ENDS,
    VERIFICATION_HANDED_OVER, VERIFICATION_NOT_TAKEN, VERIFICATION_PENDING, VERIFICATION_RECORDED,
    VerificationOffer, WorkError,
};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("fixtures/ports/work/offer/", $name))
    };
}

/// The fixture's document: its text without the file's one closing newline.
fn document(text: &'static str) -> &'static str {
    text.strip_suffix('\n')
        .expect("a fixture is one line with a closing newline")
}

fn attempt() -> AttemptId {
    AttemptId("attempt-0190b6e2-0000-7000-8000-000000000041".to_owned())
}

#[test]
fn the_request_round_trips_byte_for_byte() {
    let text = document(fixture!("request.json"));
    let request: WorkRequest = serde_json::from_str(text).expect("the request decodes");
    let WorkRequest::OfferVerification(body) = &request else {
        panic!("OBSERVED {request:?}; EXPECTED the offer's request");
    };
    assert_eq!(body.commission.as_str(), "commission-fixture");
    assert_eq!(body.candidate.as_str(), "a".repeat(40));
    let again = serde_json::to_string(&request).expect("the request encodes");
    assert_eq!(
        again, text,
        "OBSERVED another encoding; EXPECTED the fixture's bytes"
    );
}

#[test]
fn a_request_names_neither_an_executor_nor_a_principal_and_always_a_candidate() {
    for (text, member) in [
        (fixture!("request_names_an_executor.json"), "executor"),
        (fixture!("request_names_a_principal.json"), "principal"),
        (fixture!("request_without_a_candidate.json"), "candidate"),
    ] {
        let refused = serde_json::from_str::<WorkRequest>(document(text))
            .expect_err("the document is refused")
            .to_string();
        assert!(
            refused.contains(member),
            "OBSERVED {refused}; EXPECTED the refusal to name the member `{member}`"
        );
    }
}

#[test]
fn each_answer_round_trips_byte_for_byte() {
    for (text, answer) in [
        (
            fixture!("answer_taken.json"),
            VerificationOffer::Taken { attempt: attempt() },
        ),
        (
            fixture!("answer_in_flight.json"),
            VerificationOffer::InFlight { attempt: attempt() },
        ),
        (
            fixture!("answer_settled.json"),
            VerificationOffer::Settled { attempt: attempt() },
        ),
    ] {
        let text = document(text);
        let reply: WorkOfferVerificationReply = serde_json::from_str(text).expect("it decodes");
        assert_eq!(reply, WorkReply::from_result(Ok(answer.clone())));
        assert_eq!(answer.attempt(), &attempt());
        let again = serde_json::to_string(&reply).expect("it encodes");
        assert_eq!(
            again, text,
            "OBSERVED another encoding of {answer:?}; EXPECTED the fixture's bytes"
        );
    }
}

#[test]
fn an_answer_of_a_kind_the_contract_does_not_have_is_refused() {
    // The answer is a closed set: a take-over is not one of its three.
    let refused = serde_json::from_str::<WorkOfferVerificationReply>(document(fixture!(
        "answer_of_an_unknown_kind.json"
    )));
    assert!(
        refused.is_err(),
        "OBSERVED {refused:?}; EXPECTED an unknown kind refused"
    );
}

#[test]
fn each_refusal_round_trips_and_carries_its_closed_word() {
    for (text, error) in [
        (fixture!("refused_not_found.json"), WorkError::NotFound),
        (
            fixture!("refused_candidate_mismatch.json"),
            WorkError::Refused {
                reason: OFFER_CANDIDATE_MISMATCH.to_owned(),
            },
        ),
        (
            fixture!("refused_not_taken.json"),
            WorkError::Refused {
                reason: VERIFICATION_NOT_TAKEN.to_owned(),
            },
        ),
        (
            fixture!("refused_unverifiable.json"),
            WorkError::Refused {
                reason: UnverifiableReason::NoBaseSealed.to_string(),
            },
        ),
        (
            fixture!("refused_executor_not_registered.json"),
            WorkError::Refused {
                reason: EXECUTOR_NOT_REGISTERED.to_owned(),
            },
        ),
    ] {
        let text = document(text);
        let reply: WorkOfferVerificationReply = serde_json::from_str(text).expect("it decodes");
        assert_eq!(reply, WorkReply::from_result(Err(error.clone())));
        let again = serde_json::to_string(&reply).expect("it encodes");
        assert_eq!(
            again, text,
            "OBSERVED another encoding of {error:?}; EXPECTED the fixture's bytes"
        );
    }
}

#[test]
fn the_words_of_a_pending_verification_are_two_and_none_is_an_end() {
    assert_eq!(
        VERIFICATION_PENDING,
        [VERIFICATION_RECORDED, VERIFICATION_HANDED_OVER]
    );
    for word in VERIFICATION_PENDING {
        assert!(
            !VERIFICATION_ENDS.contains(word),
            "OBSERVED {word} among the ends; EXPECTED the two sets disjoint: a reader stops on an end and waits on these"
        );
    }
    // The offer's own refusal words are neither a pending word nor an end.
    for word in [
        OFFER_CANDIDATE_MISMATCH,
        VERIFICATION_NOT_TAKEN,
        EXECUTOR_NOT_REGISTERED,
    ] {
        assert!(!VERIFICATION_PENDING.contains(&word) && !VERIFICATION_ENDS.contains(&word));
    }
}
