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
    use crate::ports::work::wire::*;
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
}
