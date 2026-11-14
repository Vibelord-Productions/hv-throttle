use std::io::{self, Write};

use hv_contracts::command::{
    CLI_SCHEMA, CLI_VERSION, COMMANDS, CliEnvelope, CliError, CliIdentity, CliOutputError,
    CliWarning, ConflictingOutputFlags, OutputMode,
};
use hv_contracts::ident::{ID_MAX_BYTES, LIST_MAX, NAME_MAX_BYTES, TEXT_MAX_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Data {
    installed: bool,
}

const OK_DATA: &[u8] = br#"{"schema":"hyper.cli","version":1,"command":"action.setup","ok":true,"data":{"installed":true},"warnings":[],"identity":{"binary_version":"1.2.3","commit":"abc123"}}"#;
const OK_NO_DATA: &[u8] = br#"{"schema":"hyper.cli","version":1,"command":"action.setup","ok":true,"warnings":[],"identity":{"binary_version":"1.2.3","commit":null}}"#;
const ERROR_NO_DATA: &[u8] = br#"{"schema":"hyper.cli","version":1,"command":"action.setup","ok":false,"error":{"kind":"not_ready","message":"Setup needs a decision."},"warnings":[],"identity":{"binary_version":"1.2.3","commit":"abc123"}}"#;
const ERROR_DATA: &[u8] = br#"{"schema":"hyper.cli","version":1,"command":"action.setup","ok":false,"data":{"installed":false},"error":{"kind":"not_ready","message":"Setup needs a decision."},"warnings":[],"identity":{"binary_version":"1.2.3","commit":"abc123"}}"#;
const OK_WARNINGS: &[u8] = br#"{"schema":"hyper.cli","version":1,"command":"action.setup","ok":true,"data":{"installed":true},"warnings":[{"code":"manual_updates","message":"Updates need a person."}],"identity":{"binary_version":"1.2.3","commit":"abc123"}}"#;

fn identity() -> CliIdentity {
    CliIdentity::new("1.2.3", Some("abc123".to_owned())).unwrap()
}

fn failure() -> CliError {
    CliError::new("not_ready", "Setup needs a decision.").unwrap()
}

fn ok() -> CliEnvelope<Data> {
    CliEnvelope::ok("action.setup", Some(Data { installed: true }), identity()).unwrap()
}

fn error() -> CliEnvelope<Data> {
    CliEnvelope::error("action.setup", failure(), identity()).unwrap()
}

#[test]
fn golden_ok_with_data_and_empty_warnings() {
    assert_eq!(serde_json::to_vec(&ok()).unwrap(), OK_DATA);
}

#[test]
fn golden_ok_omits_absent_data() {
    let envelope = CliEnvelope::<Data>::ok(
        "action.setup",
        None,
        CliIdentity::new("1.2.3", None).unwrap(),
    )
    .unwrap();
    assert_eq!(serde_json::to_vec(&envelope).unwrap(), OK_NO_DATA);
    assert_eq!(envelope.data(), None);
}

#[test]
fn golden_error_without_data() {
    assert_eq!(serde_json::to_vec(&error()).unwrap(), ERROR_NO_DATA);
}

#[test]
fn golden_error_with_partial_data() {
    let envelope = error().with_data(Data { installed: false });
    assert_eq!(serde_json::to_vec(&envelope).unwrap(), ERROR_DATA);
    assert!(!envelope.is_ok());
    assert_eq!(envelope.error_detail(), Some(&failure()));
}

#[test]
fn golden_ok_with_warnings() {
    let warning = CliWarning::new("manual_updates", "Updates need a person.").unwrap();
    let envelope = ok().with_warnings(vec![warning.clone()]).unwrap();
    assert_eq!(serde_json::to_vec(&envelope).unwrap(), OK_WARNINGS);
    assert_eq!(envelope.warnings(), &[warning]);
}

#[test]
fn every_golden_round_trips_through_both_decoders() {
    for bytes in [OK_DATA, OK_NO_DATA, ERROR_NO_DATA, ERROR_DATA, OK_WARNINGS] {
        let envelope = CliEnvelope::<Data>::from_json(bytes).unwrap();
        let serde_envelope: CliEnvelope<Data> = serde_json::from_slice(bytes).unwrap();
        assert_eq!(envelope, serde_envelope);
        assert_eq!(serde_json::to_vec(&envelope).unwrap(), bytes);
        assert_eq!(envelope.schema(), CLI_SCHEMA);
        assert_eq!(envelope.version(), CLI_VERSION);
        assert_eq!(envelope.command(), "action.setup");
        assert_eq!(envelope.identity().binary_version(), "1.2.3");
        assert_eq!(envelope.is_ok(), envelope.error_detail().is_none());
    }
    assert_eq!(ok().identity().commit(), Some("abc123"));
    assert_eq!(failure().kind(), "not_ready");
    assert_eq!(failure().message(), "Setup needs a decision.");
}

#[test]
fn null_data_decodes_as_absent() {
    let mut wire: Value = serde_json::from_slice(OK_NO_DATA).unwrap();
    wire["data"] = Value::Null;
    let envelope: CliEnvelope<Data> = serde_json::from_value(wire).unwrap();
    assert_eq!(serde_json::to_vec(&envelope).unwrap(), OK_NO_DATA);
}

#[test]
fn wrong_schema_and_version_have_typed_errors() {
    let mut wire: Value = serde_json::from_slice(OK_DATA).unwrap();
    wire["schema"] = json!("other.cli");
    let bytes = serde_json::to_vec(&wire).unwrap();
    assert!(matches!(
        CliEnvelope::<Data>::from_json(&bytes),
        Err(CliOutputError::UnsupportedSchema(schema)) if schema == "other.cli"
    ));
    assert!(serde_json::from_slice::<CliEnvelope<Data>>(&bytes).is_err());

    wire["schema"] = json!(CLI_SCHEMA);
    wire["version"] = json!(2);
    let bytes = serde_json::to_vec(&wire).unwrap();
    assert!(matches!(
        CliEnvelope::<Data>::from_json(&bytes),
        Err(CliOutputError::UnsupportedVersion(2))
    ));
    assert!(serde_json::from_slice::<CliEnvelope<Data>>(&bytes).is_err());
}

#[test]
fn additive_fields_are_accepted_at_each_metadata_level() {
    let warning = CliWarning::new("manual_updates", "Updates need a person.").unwrap();
    let envelope = error().with_warnings(vec![warning]).unwrap();
    let mut wire = serde_json::to_value(&envelope).unwrap();
    wire["future"] = json!({"nested": [1, 2]});
    wire["error"]["future"] = json!(true);
    wire["warnings"][0]["future"] = json!(true);
    wire["identity"]["future"] = json!(true);
    assert_eq!(
        serde_json::from_value::<CliEnvelope<Data>>(wire).unwrap(),
        envelope
    );
}

#[test]
fn contradictory_outcomes_are_refused() {
    for (bytes, ok) in [(OK_DATA, false), (ERROR_NO_DATA, true)] {
        let mut wire: Value = serde_json::from_slice(bytes).unwrap();
        wire["ok"] = json!(ok);
        let bytes = serde_json::to_vec(&wire).unwrap();
        assert!(matches!(
            CliEnvelope::<Data>::from_json(&bytes),
            Err(CliOutputError::InconsistentOutcome)
        ));
        assert!(serde_json::from_slice::<CliEnvelope<Data>>(&bytes).is_err());
    }
}

#[test]
fn only_registered_action_ids_are_accepted() {
    for command in [
        "hyper setup --use personal",
        "/private/path",
        "action.unknown",
    ] {
        assert!(matches!(
            CliEnvelope::<Data>::ok(command, None, identity()),
            Err(CliOutputError::UnknownCommand(_))
        ));
        assert!(matches!(
            CliEnvelope::<Data>::error(command, failure(), identity()),
            Err(CliOutputError::UnknownCommand(_))
        ));
    }
}

#[test]
fn decoding_refuses_argv_and_paths_but_keeps_a_newer_commands_action_id() {
    for command in [
        "hyper setup --use personal",
        "/private/path",
        "setup",
        "action.",
        "action..setup",
        "action.Setup",
        "action.setup-",
        "plugin.setup",
    ] {
        let mut wire: Value = serde_json::from_slice(OK_DATA).unwrap();
        wire["command"] = json!(command);
        assert!(
            serde_json::from_value::<CliEnvelope<Data>>(wire.clone()).is_err(),
            "{command}"
        );
        let bytes = serde_json::to_vec(&wire).unwrap();
        assert!(
            matches!(
                CliEnvelope::<Data>::from_json(&bytes),
                Err(CliOutputError::InvalidCommand(_)
                    | CliOutputError::Bound(_)
                    | CliOutputError::Json(_))
            ),
            "{command}"
        );
    }
    // A command a newer registry added is an additive change under version 1.
    for command in [
        "action.unknown",
        "command.team.future-verb",
        "workflow.later",
    ] {
        let mut wire: Value = serde_json::from_slice(OK_DATA).unwrap();
        wire["command"] = json!(command);
        let decoded: CliEnvelope<Data> = serde_json::from_value(wire.clone()).expect(command);
        assert_eq!(decoded.command(), command);
        assert!(!decoded.is_registered(), "{command}");
        assert_eq!(serde_json::to_value(&decoded).unwrap(), wire, "{command}");
    }
    let registered: CliEnvelope<Data> = serde_json::from_slice(OK_DATA).unwrap();
    assert!(registered.is_registered());
}

#[test]
fn required_metadata_cannot_disappear() {
    for key in ["schema", "version", "command", "ok", "warnings", "identity"] {
        let mut wire: Value = serde_json::from_slice(OK_DATA).unwrap();
        wire.as_object_mut().unwrap().remove(key);
        assert!(
            serde_json::from_value::<CliEnvelope<Data>>(wire).is_err(),
            "{key}"
        );
    }
}

#[test]
fn output_flag_truth_table() {
    assert_eq!(OutputMode::from_flags(false, false), Ok(OutputMode::Human));
    assert_eq!(OutputMode::from_flags(false, true), Ok(OutputMode::Plain));
    assert_eq!(OutputMode::from_flags(true, false), Ok(OutputMode::Json));
    assert_eq!(
        OutputMode::from_flags(true, true),
        Err(ConflictingOutputFlags)
    );
}

#[test]
fn kind_and_code_validate_words_during_construction_and_decoding() {
    for word in ["not_ready", "io_failed_2", "a", "2", "_"] {
        let error = CliError::new(word, "A failure occurred.").unwrap();
        let warning = CliWarning::new(word, "A warning occurred.").unwrap();
        assert_eq!(error.kind(), word);
        assert_eq!(warning.code(), word);
        assert_eq!(warning.message(), "A warning occurred.");
        assert_eq!(
            serde_json::from_value::<CliError>(serde_json::to_value(&error).unwrap()).unwrap(),
            error
        );
        assert_eq!(
            serde_json::from_value::<CliWarning>(serde_json::to_value(&warning).unwrap()).unwrap(),
            warning
        );
    }
    for word in ["", "Not_ready", "not-ready", "not ready", "é", "a\n", "a.b"] {
        assert!(CliError::new(word, "A failure occurred.").is_err());
        assert!(CliWarning::new(word, "A warning occurred.").is_err());
        assert!(
            serde_json::from_value::<CliError>(json!({
                "kind": word, "message": "A failure occurred."
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<CliWarning>(json!({
                "code": word, "message": "A warning occurred."
            }))
            .is_err()
        );
    }
}

#[test]
fn metadata_bounds_accept_maximum_and_refuse_one_over() {
    let name = "a".repeat(NAME_MAX_BYTES);
    let message = "m".repeat(TEXT_MAX_BYTES);
    let commit = "c".repeat(ID_MAX_BYTES);
    let warning = CliWarning::new(&name, &message).unwrap();
    let identity = CliIdentity::new(&name, Some(commit.clone())).unwrap();
    let envelope = CliEnvelope::<Data>::error(
        "action.setup",
        CliError::new(&name, &message).unwrap(),
        identity,
    )
    .unwrap()
    .with_warnings(vec![warning.clone(); LIST_MAX])
    .unwrap();
    let bytes = serde_json::to_vec(&envelope).unwrap();
    assert_eq!(CliEnvelope::<Data>::from_json(&bytes).unwrap(), envelope);

    assert!(CliError::new(&(name.clone() + "a"), &message).is_err());
    assert!(CliWarning::new(&(name.clone() + "a"), &message).is_err());
    assert!(CliError::new(&name, &(message.clone() + "m")).is_err());
    assert!(CliWarning::new(&name, &(message.clone() + "m")).is_err());
    assert!(CliIdentity::new(&(name + "a"), None).is_err());
    assert!(CliIdentity::new("1", Some(commit + "c")).is_err());
    assert!(ok().with_warnings(vec![warning; LIST_MAX + 1]).is_err());

    for pointer in [
        "/error/kind",
        "/error/message",
        "/identity/binary_version",
        "/identity/commit",
        "/warnings/0/code",
        "/warnings/0/message",
    ] {
        let mut wire: Value = serde_json::from_slice(&bytes).unwrap();
        let value = wire.pointer_mut(pointer).unwrap();
        *value = json!(value.as_str().unwrap().to_owned() + "a");
        assert!(
            serde_json::from_value::<CliEnvelope<Data>>(wire).is_err(),
            "{pointer}"
        );
    }
    let mut wire: Value = serde_json::from_slice(&bytes).unwrap();
    let warnings = wire["warnings"].as_array_mut().unwrap();
    warnings.push(warnings[0].clone());
    assert!(serde_json::from_value::<CliEnvelope<Data>>(wire).is_err());
}

// req: EXP-FR-39
#[test]
fn write_line_is_compact_json_with_one_newline() {
    let mut out = Vec::new();
    ok().write_line(&mut out).unwrap();
    let mut expected = OK_DATA.to_vec();
    expected.push(b'\n');
    assert_eq!(out, expected);
    assert_eq!(out.iter().filter(|byte| **byte == b'\n').count(), 1);

    let envelope = CliEnvelope::<Data>::error(
        "action.setup",
        CliError::new("io_failed", "First line.\nSecond line.").unwrap(),
        identity(),
    )
    .unwrap();
    let mut out = Vec::new();
    envelope.write_line(&mut out).unwrap();
    assert_eq!(out.iter().filter(|byte| **byte == b'\n').count(), 1);
    assert_eq!(CliEnvelope::<Data>::from_json(&out).unwrap(), envelope);
}

#[test]
fn write_line_returns_writer_errors() {
    struct RefusingWriter;
    impl Write for RefusingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("write refused"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let error = ok().write_line(&mut RefusingWriter).unwrap_err();
    assert!(error.is_io());
    assert!(error.to_string().contains("write refused"));
}

#[test]
fn every_registered_command_round_trips_through_both_decoders() {
    // A registry id the decoder's ActionId shape refused would fail here.
    assert!(!COMMANDS.is_empty());
    for descriptor in COMMANDS {
        let envelope =
            CliEnvelope::<Data>::ok(descriptor.id, None, identity()).expect(descriptor.id);
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let typed = CliEnvelope::<Data>::from_json(&bytes).expect(descriptor.id);
        let serde: CliEnvelope<Data> = serde_json::from_slice(&bytes).expect(descriptor.id);
        for decoded in [typed, serde] {
            assert_eq!(decoded, envelope, "{}", descriptor.id);
            assert!(decoded.is_registered(), "{}", descriptor.id);
        }
    }
}

// req: EXP-FR-39
#[test]
fn a_refusal_kind_is_the_refusal_code_spelling() {
    use hv_contracts::refusal::RefusalCode;
    for code in [
        RefusalCode::Unauthenticated,
        RefusalCode::AuthorityForbidden,
        RefusalCode::ProfileUnqualified,
        RefusalCode::RevisionConflict,
        RefusalCode::StaleEpoch,
        RefusalCode::GrantExpired,
        RefusalCode::GrantRevoked,
        RefusalCode::CapacityWait,
        RefusalCode::BudgetExhausted,
        RefusalCode::AuthorityUnavailable,
        RefusalCode::OutcomeUnknown,
        RefusalCode::ReceiptConflict,
    ] {
        let error = CliError::refusal(code, "Nothing was changed.").unwrap();
        assert_eq!(error.kind(), code.as_str());
        assert_eq!(serde_json::to_value(code).unwrap(), json!(error.kind()));
        let envelope = CliEnvelope::<Data>::error("action.setup", error, identity()).unwrap();
        let wire = serde_json::to_value(&envelope).unwrap();
        assert_eq!(wire["error"]["kind"], json!(code.as_str()));
        assert_eq!(wire["ok"], json!(false));
    }
}
