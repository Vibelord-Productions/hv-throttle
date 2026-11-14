//! Q7 engine-token wire contract witnesses.

use hv_contracts::ports::engine_token::{
    EngineTokenRefusal, HELLO_PREFIX, OK_LINE, RefusalClass, SOCKET_NAME, build_hello,
};

#[test]
fn engine_token_wire_shape_witness() {
    assert_eq!(SOCKET_NAME, "hv-inferenced-engine.sock");
    assert_eq!(HELLO_PREFIX, "engine-token/1 ");
    assert_eq!(OK_LINE, "OK\n");
    assert_eq!(
        build_hello("graphlake").unwrap(),
        "engine-token/1 graphlake\n"
    );
    assert_eq!(
        EngineTokenRefusal::CredentialAbsent.class(),
        RefusalClass::Unavailable
    );
    assert_eq!(
        EngineTokenRefusal::NativePeerNotAdmitted.class(),
        RefusalClass::Configuration
    );
}

#[test]
fn engine_token_refusal_parser_keeps_unknown_word_as_configuration() {
    let known = EngineTokenRefusal::parse_err_line("ERR lease_unavailable\n").unwrap();
    assert_eq!(known.refusal, Some(EngineTokenRefusal::LeaseUnavailable));
    assert_eq!(known.class, RefusalClass::Unavailable);

    let unknown = EngineTokenRefusal::parse_err_line("ERR future_refusal\n").unwrap();
    assert_eq!(unknown.refusal, None);
    assert_eq!(unknown.class, RefusalClass::Configuration);
    assert_eq!(unknown.word, "future_refusal");
}
