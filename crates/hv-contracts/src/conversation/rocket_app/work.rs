//! The `work/*` method family as `rocket.app/1` binds it (D1 = option B).
//!
//! The documents live feature-free in [`crate::ports::work::wire`]; this
//! module holds only the session-protocol binding's tests. The method-table
//! entries are the `Work*` and `WorkspaceEnroll` arms of
//! [`super::MethodName`], [`super::Params`] and [`super::ResultBody`].

#[cfg(test)]
mod tests {
    use crate::conversation::rocket_app::{self as app, Message, Request};
    use crate::ident::{Id, OperationId};
    use crate::ports::identity::NativeSessionId;
    use crate::ports::work;
    use crate::ports::work::wire::*;
    use crate::tools::effect::IsolationMechanism;
    use crate::tools::result::{ElicitationAnswer, ElicitationValue, McpElicitationRequest};
    use crate::workspace::WorkspaceEnrollment;

    fn session() -> NativeSessionId {
        NativeSessionId::parse("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA").expect("fixture session id")
    }

    #[test]
    fn every_work_request_round_trips_without_a_principal() {
        let request = Request::new(
            7,
            app::Params::WorkLookup(WorkLookupRequest {
                scope: WorkScopeRequest { session: session() },
                operation: OperationId::from_fields(1, 1, 1),
            }),
        );
        let message = Message::Request(request);
        let bytes = app::codec::encode(&message, 64 * 1024).expect("encode");
        let decoded = app::codec::decode(&bytes, 64 * 1024).expect("decode");
        assert_eq!(decoded, message);
        assert!(
            !String::from_utf8(bytes)
                .expect("json")
                .contains("principal")
        );
    }

    #[test]
    fn principal_member_is_refused_by_name() {
        let bytes = br#"{"jsonrpc":"2.0","id":7,"method":"work/lookup","params":{"method":"work/lookup","body":{"scope":{"session":"rk_01JC3X9V8Q7M5N4P2R1T0W6YZA","principal":"local:1000"},"operation":"00000000-0000-7001-8000-000000000001"}}}"#;
        let error = app::codec::decode(bytes, 64 * 1024).expect_err("principal must be refused");
        assert!(
            matches!(error, app::codec::DecodeError::UnknownField { field, .. } if field == "principal")
        );
    }

    #[test]
    fn workspace_enroll_round_trips_and_refuses_principal() {
        let enrollment: WorkspaceEnrollment = serde_json::from_str(include_str!(
            "../../../tests/fixtures/workspace/enrollment.json"
        ))
        .expect("workspace enrollment fixture");
        let request = Message::Request(Request::new(
            8,
            app::Params::WorkspaceEnroll(WorkspaceEnrollRequest { enrollment }),
        ));
        let bytes = app::codec::encode(&request, 64 * 1024).expect("encode");
        assert_eq!(
            app::codec::decode(&bytes, 64 * 1024).expect("decode"),
            request
        );

        let answer = Message::Response(app::Response::new(
            8,
            app::ResultBody::WorkspaceEnroll(WorkspaceEnrollReply::Ok {
                value: WorkspaceEnrollAnswer {
                    created: true,
                    workspace_id: Id::new("ws-0123456789abcdef0123456789abcdef")
                        .expect("workspace id"),
                },
            }),
        ));
        let answer_bytes = app::codec::encode(&answer, 64 * 1024).expect("answer encode");
        assert_eq!(
            app::codec::decode(&answer_bytes, 64 * 1024).expect("answer decode"),
            answer
        );

        let mut principal = bytes.clone();
        let needle = b"\"enrollment\":{";
        let at = principal
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("enrollment body");
        let insert = at + needle.len();
        principal.splice(
            insert..insert,
            br#""principal":"local:1000","#.iter().copied(),
        );
        let error = app::codec::decode(&principal, 64 * 1024).expect_err("principal refused");
        assert!(
            matches!(error, app::codec::DecodeError::UnknownField { field, .. } if field == "principal")
        );
    }

    // VIBE-3192. A variant that holds data is written as a one-member
    // object (`{"failed":{...}}`), and `rocket.app/1` reads an enum from a
    // string. Three members of the Work documents are therefore read under a
    // name the strict view knows (`ports::work::wire`). The pins below write
    // each form with the protocol's writer and read it with its reader.

    const BOUND: usize = 64 * 1024;
    const VALUE: &str = "/result/body/body/value";

    fn attempt() -> work::AttemptId {
        work::AttemptId("attempt-1".to_owned())
    }

    fn completed() -> work::AttemptStatus {
        work::AttemptStatus::Completed {
            exit_code: 0,
            output: "after\n".to_owned(),
            truncated: false,
            duration_ms: 12,
            structured: None,
            artifact: None,
            preimage: None,
            postimage: None,
        }
    }

    fn failed() -> work::AttemptStatus {
        work::AttemptStatus::Failed {
            reason: "context_mismatch".to_owned(),
            code: None,
        }
    }

    fn awaiting_input() -> work::AttemptStatus {
        work::AttemptStatus::AwaitingInput(McpElicitationRequest {
            server: "tracker".to_owned(),
            message: "Which project?".to_owned(),
            fields: Vec::new(),
        })
    }

    fn admitted() -> work::Lookup {
        work::Lookup::Admitted {
            attempt: attempt(),
            receipt: work::AttemptReceipt {
                arguments_digest: Some("sha256:00".to_owned()),
                effect_digest: None,
                descriptor: None,
                isolation: IsolationMechanism::None,
                env_refs: Vec::new(),
                credential_refs: Vec::new(),
                lease_id: None,
            },
        }
    }

    fn refused(reason: &str) -> work::WorkError {
        work::WorkError::Refused {
            reason: reason.to_owned(),
        }
    }

    fn answered(result: app::ResultBody) -> Message {
        Message::Response(app::Response::new(4, result))
    }

    fn status(value: work::AttemptStatus) -> Message {
        answered(app::ResultBody::WorkStatus(WorkReply::Ok { value }))
    }

    fn lookup(value: work::Lookup) -> Message {
        answered(app::ResultBody::WorkLookup(WorkReply::Ok { value }))
    }

    fn submit_refused(error: work::WorkError) -> Message {
        answered(app::ResultBody::WorkSubmit(WorkReply::Error { error }))
    }

    fn control(control: work::AttemptControl) -> Message {
        let attempt = attempt();
        let body = WorkControlRequest { attempt, control };
        Message::Request(Request::new(9, app::Params::WorkControl(body)))
    }

    fn written(message: &Message) -> String {
        let bytes = app::codec::encode(message, BOUND).expect("encode");
        String::from_utf8(bytes).expect("json")
    }

    fn reads_as_written(message: &Message) {
        let text = written(message);
        let read = app::codec::decode(text.as_bytes(), BOUND);
        assert_eq!(
            read.as_ref().ok(),
            Some(message),
            "OBSERVED {read:?} for {text}; EXPECTED the frame read as written"
        );
    }

    /// `text` with `from` replaced once by `to`, decoded.
    fn decode_edited(text: &str, from: &str, to: &str) -> app::codec::DecodeError {
        assert_eq!(text.matches(from).count(), 1, "{from} in {text}");
        let edited = text.replacen(from, to, 1);
        app::codec::decode(edited.as_bytes(), BOUND).expect_err("the edited frame is refused")
    }

    #[test]
    fn a_status_reply_reads_completed_failed_and_awaiting_input() {
        for value in [completed(), failed(), awaiting_input()] {
            reads_as_written(&status(value));
        }
    }

    #[test]
    fn a_lookup_reply_reads_admitted_and_refused() {
        let refused = work::Lookup::Refused {
            reason: "context_mismatch".to_owned(),
        };
        for value in [admitted(), refused] {
            reads_as_written(&lookup(value));
        }
    }

    #[test]
    fn an_error_reply_reads_every_refusal_that_holds_data() {
        let disposition = work::DispositionRefusal::NotPassed;
        let commission = work::CommissionRefusal::Closed;
        for error in [
            refused(work::EXECUTOR_NOT_REGISTERED),
            work::WorkError::Disposition(disposition),
            work::WorkError::Commission(commission),
            work::WorkError::Job(work::JobRefusal::Listed),
        ] {
            reads_as_written(&submit_refused(error));
        }
    }

    #[test]
    fn a_control_request_reads_an_elicitation_answer() {
        let accept = ElicitationAnswer::Accept {
            values: vec![ElicitationValue {
                name: "project".to_owned(),
                value: "rocket".to_owned(),
            }],
        };
        for answer in [accept, ElicitationAnswer::Cancel] {
            reads_as_written(&control(work::AttemptControl::Answer(answer)));
        }
    }

    #[test]
    fn the_value_free_forms_of_the_four_enums_still_read() {
        for value in [
            work::AttemptStatus::Queued,
            work::AttemptStatus::Running,
            work::AttemptStatus::Cancelled,
            work::AttemptStatus::Unknown,
        ] {
            reads_as_written(&status(value));
        }
        for value in [
            work::Lookup::Pending,
            work::Lookup::Conflicting,
            work::Lookup::Indeterminate,
        ] {
            reads_as_written(&lookup(value));
        }
        for error in [
            work::WorkError::Unavailable,
            work::WorkError::NotFound,
            work::WorkError::Conflicting,
        ] {
            reads_as_written(&submit_refused(error));
        }
        reads_as_written(&control(work::AttemptControl::Cancel));
    }

    /// The bytes are the ones every holder has written: the read changed,
    /// the wire did not.
    #[test]
    fn the_bytes_of_the_work_documents_are_unchanged() {
        assert_eq!(
            written(&status(failed())),
            r#"{"jsonrpc":"2.0","id":4,"result":{"method":"work/status","body":{"kind":"ok","body":{"value":{"failed":{"reason":"context_mismatch","code":null}}}}}}"#
        );
        assert_eq!(
            written(&status(work::AttemptStatus::Running)),
            r#"{"jsonrpc":"2.0","id":4,"result":{"method":"work/status","body":{"kind":"ok","body":{"value":"running"}}}}"#
        );
        assert_eq!(
            written(&submit_refused(refused(work::EXECUTOR_NOT_REGISTERED))),
            r#"{"jsonrpc":"2.0","id":4,"result":{"method":"work/submit","body":{"kind":"error","body":{"error":{"refused":{"reason":"executor_not_registered"}}}}}}"#
        );
        assert_eq!(
            written(&control(work::AttemptControl::Cancel)),
            r#"{"jsonrpc":"2.0","id":9,"method":"work/control","params":{"method":"work/control","body":{"attempt":"attempt-1","control":"cancel"}}}"#
        );
    }

    #[test]
    fn an_unknown_member_inside_a_named_member_is_refused_by_name() {
        let text = written(&status(failed()));
        let error = decode_edited(&text, r#""code":null"#, r#""code":null,"extra":true"#);
        assert_eq!(
            error,
            app::codec::DecodeError::UnknownField {
                pointer: format!("{VALUE}/failed"),
                field: "extra".to_owned(),
            }
        );
    }

    #[test]
    fn a_missing_member_inside_a_named_member_is_refused_by_name() {
        let text = written(&status(failed()));
        let error = decode_edited(&text, r#""reason":"context_mismatch","#, "");
        assert_eq!(
            error,
            app::codec::DecodeError::MissingField {
                pointer: format!("{VALUE}/failed"),
                field: "reason".to_owned(),
            }
        );
    }

    #[test]
    fn a_value_over_its_bound_inside_a_named_member_is_refused() {
        let text = written(&lookup(admitted()));
        let long = format!(r#""lease_id":"{}""#, "a".repeat(129));
        let error = decode_edited(&text, r#""lease_id":null"#, &long);
        let place = format!("{VALUE}/admitted/receipt/lease_id");
        assert!(
            matches!(&error, app::codec::DecodeError::Bound { pointer, .. } if *pointer == place),
            "OBSERVED {error:?}; EXPECTED the lease id refused by its 128-byte bound at {place}"
        );
    }

    #[test]
    fn an_unknown_variant_of_a_named_member_is_refused_by_name() {
        let text = written(&status(failed()));
        let error = decode_edited(&text, r#"{"failed":{"#, r#"{"exploded":{"#);
        assert_eq!(
            error,
            app::codec::DecodeError::Enum {
                pointer: VALUE.to_owned(),
                value: "exploded".to_owned(),
            }
        );
    }

    #[test]
    fn a_duplicated_member_inside_a_named_member_is_refused() {
        let text = written(&status(failed()));
        let error = decode_edited(&text, r#""code":null"#, r#""code":null,"code":null"#);
        assert_eq!(
            error,
            app::codec::DecodeError::Invalid {
                pointer: format!("{VALUE}/failed"),
                message: "duplicate field `code`".to_owned(),
            }
        );
    }

    // The object form is for a variant that holds data, and for nothing
    // else. The four pins below are the shapes it must not admit.

    #[test]
    fn a_value_free_variant_written_as_an_object_is_refused_in_a_named_member() {
        let text = written(&status(work::AttemptStatus::Running));
        let object = r#""value":{"running":null}"#;
        let error = decode_edited(&text, r#""value":"running""#, object);
        assert_eq!(
            error,
            app::codec::DecodeError::Invalid {
                pointer: VALUE.to_owned(),
                message: "a variant without data is written as a string".to_owned(),
            }
        );
    }

    #[test]
    fn a_struct_written_as_an_array_is_refused_in_a_named_member() {
        let text = written(&status(failed()));
        let object = r#"{"reason":"context_mismatch","code":null}"#;
        let error = decode_edited(&text, object, r#"["context_mismatch",null]"#);
        let (pointer, message) = match &error {
            app::codec::DecodeError::Invalid { pointer, message } => (pointer, message),
            other => panic!("OBSERVED {other:?}; EXPECTED an invalid-value refusal"),
        };
        assert_eq!(*pointer, format!("{VALUE}/failed"));
        assert!(
            message.starts_with("invalid type: sequence"),
            "OBSERVED {message}; EXPECTED the array refused where a struct is read"
        );
    }

    #[test]
    fn an_enum_object_with_a_second_member_is_refused() {
        let text = written(&status(failed()));
        let second = r#""code":null},"running":null}"#;
        let error = decode_edited(&text, r#""code":null}}"#, second);
        let message = "an enum written as an object holds one member and this one holds more";
        assert_eq!(
            error,
            app::codec::DecodeError::Invalid {
                pointer: VALUE.to_owned(),
                message: message.to_owned(),
            }
        );
    }

    #[test]
    fn an_enum_object_with_no_member_is_refused() {
        let text = written(&status(work::AttemptStatus::Running));
        let error = decode_edited(&text, r#""value":"running""#, r#""value":{}"#);
        let message = "an enum written as an object holds one member and this one holds none";
        assert_eq!(
            error,
            app::codec::DecodeError::Invalid {
                pointer: VALUE.to_owned(),
                message: message.to_owned(),
            }
        );
    }

    /// The name reaches the member's own enum. An enum nested inside a named
    /// member is read by the enum rule, like every other enum of this wire.
    #[test]
    fn the_name_reaches_the_members_own_enum_and_no_enum_nested_inside_it() {
        #[derive(Debug, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Inner {
            status: work::AttemptStatus,
        }
        #[derive(Debug, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Outer {
            #[serde(deserialize_with = "crate::ports::work::wire::object_enum")]
            member: Inner,
        }
        let plain = br#"{"member":{"status":"running"}}"#;
        let read: Outer = app::codec::decode_document(plain, BOUND).expect("the string form");
        assert_eq!(read.member.status, work::AttemptStatus::Running);
        let nested = br#"{"member":{"status":{"failed":{"reason":"r","code":null}}}}"#;
        let error = app::codec::decode_document::<Outer>(nested, BOUND).expect_err("refused");
        assert_eq!(
            error,
            app::codec::DecodeError::Invalid {
                pointer: "/member/status".to_owned(),
                message: "invalid type: map, expected enum AttemptStatus".to_owned(),
            }
        );
    }

    /// The frame's bound is checked before any member is read.
    #[test]
    fn a_frame_over_the_bound_is_refused_before_any_member_is_read() {
        let mut value = completed();
        if let work::AttemptStatus::Completed { output, .. } = &mut value {
            *output = "x".repeat(4096);
        }
        let bytes = app::codec::encode(&status(value), BOUND).expect("encode");
        assert_eq!(
            app::codec::decode(&bytes, 1024),
            Err(app::codec::DecodeError::BodyTooLarge {
                len: bytes.len(),
                max: 1024,
            })
        );
    }
}
