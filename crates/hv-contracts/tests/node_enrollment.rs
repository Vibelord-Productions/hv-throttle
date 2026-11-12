//! Independent wire fixtures for the R2 C4 enrollment contract.

use std::error::Error;
use std::fmt::Debug;
use std::io::{self, Write};

use hv_contracts::ident::{ID_MAX_BYTES, NAME_MAX_BYTES, Revision};
use hv_contracts::installation::enrollment::{
    ENROLLMENT_CODE_MAX_BYTES, ENROLLMENT_CODE_MIN_BYTES, EnrollmentCode, EnrollmentEnvelope,
    EnrollmentPreview, EnrollmentPreviewRequest, EnrollmentRedeemRequest, EnrollmentRedemption,
    EnrollmentRefusal, EnrollmentRefusalCode, EnrollmentSchema, EnrollmentValueError,
    HOST_BYTES_MAX, HOST_SLOTS_MAX, HTTPS_ORIGIN_MAX_BYTES, HostBytes, HostLimits, HostSlots,
    HttpsOrigin, MachineTeamMembership, ServerIdentity, WorkerHostFacts, limits_within,
};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::store::OwnerEpoch;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

const ENVELOPE: &str = include_str!("fixtures/node_enrollment/envelope.json");
const PREVIEW_REQUEST: &str = include_str!("fixtures/node_enrollment/preview_request.json");
const PREVIEW: &str = include_str!("fixtures/node_enrollment/preview.json");
const REDEEM_REQUEST: &str = include_str!("fixtures/node_enrollment/redeem_request.json");
const REDEMPTION: &str = include_str!("fixtures/node_enrollment/redemption.json");
const CODE: &str =
    "thr_dev_12345678-abcd-4abc-8abc-123456789abc_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn round_trip<T: DeserializeOwned + Serialize>(fixture: &str) -> TestResult {
    let decoded: T = serde_json::from_str(fixture)?;
    assert_eq!(
        format!("{}\n", serde_json::to_string_pretty(&decoded)?),
        fixture
    );
    Ok(())
}

#[test]
fn every_document_round_trips_byte_for_byte() -> TestResult {
    round_trip::<EnrollmentEnvelope>(ENVELOPE)?;
    round_trip::<EnrollmentPreviewRequest>(PREVIEW_REQUEST)?;
    round_trip::<EnrollmentPreview>(PREVIEW)?;
    round_trip::<EnrollmentRedeemRequest>(REDEEM_REQUEST)?;
    round_trip::<EnrollmentRedemption>(REDEMPTION)?;
    let redeem_request: EnrollmentRedeemRequest = serde_json::from_str(REDEEM_REQUEST)?;
    let redemption: EnrollmentRedemption = serde_json::from_str(REDEMPTION)?;
    // A redemption answers its request's operation.
    assert_eq!(redemption.operation_id, redeem_request.operation_id);
    round_trip::<ServerIdentity>(include_str!("fixtures/node_enrollment/server.json"))?;
    round_trip::<MachineTeamMembership>(include_str!("fixtures/node_enrollment/membership.json"))?;
    round_trip::<WorkerHostFacts>(include_str!("fixtures/node_enrollment/worker_host.json"))?;
    for fixture in [
        include_str!("fixtures/node_enrollment/limits.json"),
        include_str!("fixtures/node_enrollment/limits_absent.json"),
        include_str!("fixtures/node_enrollment/limits_max.json"),
    ] {
        round_trip::<HostLimits>(fixture)?;
    }
    round_trip::<HttpsOrigin>(include_str!("fixtures/node_enrollment/origin.json"))?;
    round_trip::<EnrollmentCode>(include_str!("fixtures/node_enrollment/code.json"))?;
    for fixture in [
        include_str!("fixtures/node_enrollment/refusal_enrollment_expired.json"),
        include_str!("fixtures/node_enrollment/refusal_enrollment_revoked.json"),
        include_str!("fixtures/node_enrollment/refusal_enrollment_redeemed.json"),
        include_str!("fixtures/node_enrollment/refusal_limits_exceeded.json"),
        include_str!("fixtures/node_enrollment/refusal_enrollment_unknown.json"),
    ] {
        round_trip::<EnrollmentRefusal>(fixture)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalCase {
    document: String,
    rule: String,
    value: Value,
}

fn valid_fixture(document: &str) -> Result<&'static str, Box<dyn Error>> {
    match document {
        "envelope" => Ok(ENVELOPE),
        "preview_request" => Ok(PREVIEW_REQUEST),
        "preview" => Ok(PREVIEW),
        "redeem_request" => Ok(REDEEM_REQUEST),
        "redemption" => Ok(REDEMPTION),
        "server" => Ok(include_str!("fixtures/node_enrollment/server.json")),
        "membership" => Ok(include_str!("fixtures/node_enrollment/membership.json")),
        "worker_host" => Ok(include_str!("fixtures/node_enrollment/worker_host.json")),
        "limits" => Ok(include_str!("fixtures/node_enrollment/limits.json")),
        "refusal_enrollment_expired" => Ok(include_str!(
            "fixtures/node_enrollment/refusal_enrollment_expired.json"
        )),
        "origin" => Ok(include_str!("fixtures/node_enrollment/origin.json")),
        "code" => Ok(include_str!("fixtures/node_enrollment/code.json")),
        _ => Err("unknown refusal fixture document".into()),
    }
}

fn restore_single_change(current: &Value, valid: &Value) -> Option<Value> {
    if current == valid {
        return None;
    }
    match (current, valid) {
        (Value::Object(current), Value::Object(valid)) => {
            let mut differing_keys: Vec<&String> = current
                .keys()
                .filter(|key| current.get(*key) != valid.get(*key))
                .collect();
            differing_keys.extend(valid.keys().filter(|key| !current.contains_key(*key)));
            if differing_keys.len() != 1 {
                return None;
            }
            let key = differing_keys[0];
            let mut restored = current.clone();
            match (current.get(key), valid.get(key)) {
                (Some(current_value), Some(valid_value)) => {
                    let restored_value = restore_single_change(current_value, valid_value)?;
                    restored.insert(key.clone(), restored_value);
                }
                (None, Some(valid_value)) => {
                    restored.insert(key.clone(), valid_value.clone());
                }
                (Some(_), None) => {
                    restored.remove(key);
                }
                (None, None) => return None,
            }
            Some(Value::Object(restored))
        }
        (Value::Array(current), Value::Array(valid)) => {
            if current.len() != valid.len() {
                return Some(Value::Array(valid.clone()));
            }
            let differing_indices: Vec<usize> = current
                .iter()
                .zip(valid)
                .enumerate()
                .filter_map(|(index, (current_value, valid_value))| {
                    (current_value != valid_value).then_some(index)
                })
                .collect();
            if differing_indices.len() != 1 {
                return None;
            }
            let index = differing_indices[0];
            let mut restored = current.clone();
            restored[index] = restore_single_change(&current[index], &valid[index])?;
            Some(Value::Array(restored))
        }
        _ => Some(valid.clone()),
    }
}

fn decodes(document: &str, value: &Value) -> Result<bool, Box<dyn Error>> {
    Ok(match document {
        "envelope" => serde_json::from_value::<EnrollmentEnvelope>(value.clone()).is_ok(),
        "preview_request" => {
            serde_json::from_value::<EnrollmentPreviewRequest>(value.clone()).is_ok()
        }
        "preview" => serde_json::from_value::<EnrollmentPreview>(value.clone()).is_ok(),
        "redeem_request" => {
            serde_json::from_value::<EnrollmentRedeemRequest>(value.clone()).is_ok()
        }
        "redemption" => serde_json::from_value::<EnrollmentRedemption>(value.clone()).is_ok(),
        "server" => serde_json::from_value::<ServerIdentity>(value.clone()).is_ok(),
        "membership" => serde_json::from_value::<MachineTeamMembership>(value.clone()).is_ok(),
        "worker_host" => serde_json::from_value::<WorkerHostFacts>(value.clone()).is_ok(),
        "limits" => serde_json::from_value::<HostLimits>(value.clone()).is_ok(),
        "refusal_enrollment_expired" => {
            serde_json::from_value::<EnrollmentRefusal>(value.clone()).is_ok()
        }
        "origin" => serde_json::from_value::<HttpsOrigin>(value.clone()).is_ok(),
        "code" => serde_json::from_value::<EnrollmentCode>(value.clone()).is_ok(),
        _ => return Err("unknown refusal fixture document".into()),
    })
}

#[test]
fn malformed_documents_and_every_exceeded_bound_are_refused() -> TestResult {
    let cases: Vec<RefusalCase> =
        serde_json::from_str(include_str!("fixtures/node_enrollment/refused.json"))?;
    assert_eq!(cases.len(), 197);
    for case in cases {
        let valid: Value = serde_json::from_str(valid_fixture(&case.document)?)?;
        let base = restore_single_change(&case.value, &valid).ok_or_else(|| {
            format!(
                "{}: {} does not contain exactly one change",
                case.document, case.rule
            )
        })?;
        // Each valid base leaves the case's one named mutation as its refusal cause.
        if case.rule == "non-machine principal person" {
            assert_eq!(base["machine_principal"]["kind"], "machine");
        }
        assert_eq!(
            base, valid,
            "{}: {} base changed more than once",
            case.document, case.rule
        );
        assert!(
            decodes(&case.document, &base)?,
            "{}: {} base does not decode",
            case.document,
            case.rule
        );
        assert!(
            !decodes(&case.document, &case.value)?,
            "{}: {}",
            case.document,
            case.rule
        );
    }
    Ok(())
}

#[test]
fn duplicate_secret_request_members_are_refused() {
    assert_secret_error::<EnrollmentEnvelope>(include_str!(
        "fixtures/node_enrollment/envelope.duplicate.json"
    ));
    assert_secret_error::<EnrollmentPreviewRequest>(include_str!(
        "fixtures/node_enrollment/preview_request.duplicate.json"
    ));
    assert_secret_error::<EnrollmentRedeemRequest>(include_str!(
        "fixtures/node_enrollment/redeem_request.duplicate.json"
    ));
}

#[test]
fn origins_accept_dns_ipv4_ipv6_ports_and_only_root_paths() -> TestResult {
    for text in [
        "https://control.example",
        "https://control.example/",
        "https://CONTROL.example.",
        "https://control.example:0",
        "https://control.example:65535/",
        "https://xn--bcher-kva.example",
        "https://localhost",
        "https://127.0.0.1:443",
        "https://[::1]",
        "https://[2001:db8::1]:8443/",
        "https://[::ffff:192.0.2.1]/",
    ] {
        let origin = HttpsOrigin::new(text)?;
        assert_eq!(origin.as_str(), text);
        let wire = serde_json::to_string(&origin)?;
        assert_eq!(serde_json::from_str::<HttpsOrigin>(&wire)?, origin);
    }
    Ok(())
}

#[test]
fn largest_values_fit_without_truncation() -> TestResult {
    let origin = format!(
        "https://{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(56),
    );
    assert_eq!(origin.len(), HTTPS_ORIGIN_MAX_BYTES);
    let mut envelope: Value = serde_json::from_str(ENVELOPE)?;
    envelope["server"] = json!(origin);
    envelope["code"] = json!("A".repeat(ENROLLMENT_CODE_MAX_BYTES));
    let decoded: EnrollmentEnvelope = serde_json::from_value(envelope.clone())?;
    assert_eq!(serde_json::to_value(decoded)?, envelope);

    let max_id = "i".repeat(ID_MAX_BYTES);
    let max_limits = json!({
        "max_slots": HOST_SLOTS_MAX,
        "disk_limit_bytes": HOST_BYTES_MAX,
        "memory_limit_bytes": HOST_BYTES_MAX,
    });
    let mut preview: Value = serde_json::from_str(PREVIEW)?;
    for field in [
        "enrollment_id",
        "organization",
        "human_team",
        "machine_team",
    ] {
        preview[field] = json!(max_id);
    }
    preview["server"]["audience"] = json!(max_id);
    preview["server"]["public_base_url"] = json!(origin);
    preview["permitted_limits"] = max_limits.clone();
    preview["expires_at_unix_ms"] = json!(u64::MAX);
    let decoded: EnrollmentPreview = serde_json::from_value(preview.clone())?;
    assert_eq!(serde_json::to_value(decoded)?, preview);

    let mut redemption: Value = serde_json::from_str(REDEMPTION)?;
    redemption["enrollment_id"] = json!(max_id);
    redemption["standing_id"] = json!(max_id);
    redemption["machine_principal"]["id"] = json!(max_id);
    redemption["machine_principal"]["org"] = json!(max_id);
    redemption["machine_team"]["machine_team_id"] = json!(max_id);
    redemption["machine_team"]["revision"] = json!(u64::MAX);
    redemption["worker_host"]["host_id"] = json!(max_id);
    redemption["worker_host"]["limits"] = max_limits;
    redemption["executor_id"] = json!("e".repeat(NAME_MAX_BYTES));
    redemption["owner_epoch"] = json!(u64::MAX);
    let decoded: EnrollmentRedemption = serde_json::from_value(redemption.clone())?;
    assert_eq!(decoded.owner_epoch, OwnerEpoch(u64::MAX));
    assert_eq!(decoded.machine_team.revision, Revision(u64::MAX));
    assert_eq!(serde_json::to_value(decoded)?, redemption);
    Ok(())
}

#[test]
fn enrollment_code_accepts_exactly_the_declared_alphabet_and_bounds() -> TestResult {
    for length in [ENROLLMENT_CODE_MIN_BYTES, ENROLLMENT_CODE_MAX_BYTES] {
        let text = "A".repeat(length);
        let code = EnrollmentCode::new(&text)?;
        assert_eq!(serde_json::to_string(&code)?, serde_json::to_string(&text)?);
    }
    for byte in 0..=u8::MAX {
        let text = format!("AAAAAAAAAAAAAAAA{}", char::from(byte));
        let accepted = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        assert_eq!(EnrollmentCode::new(&text).is_ok(), accepted);
    }
    // The donor's prefix, UUID, and unpadded base64url secret fit unchanged.
    assert!(EnrollmentCode::new(CODE).is_ok());
    Ok(())
}

fn assert_redacted<T: DeserializeOwned + Debug>(input: &str) -> TestResult {
    let value: T = serde_json::from_str(input)?;
    let debug = format!("{value:?}");
    assert!(!debug.contains(CODE));
    assert!(debug.contains("EnrollmentCode(<redacted>)"));
    Ok(())
}

fn assert_secret_error<T: DeserializeOwned>(input: &str) {
    let result = serde_json::from_str::<T>(input);
    assert!(result.is_err());
    if let Err(error) = result {
        assert!(!error.to_string().contains(CODE));
        assert!(!format!("{error:?}").contains(CODE));
    }
}

#[test]
fn debug_and_decode_errors_never_echo_the_code() -> TestResult {
    assert_eq!(
        format!("{:?}", EnrollmentCode::new(CODE)?),
        "EnrollmentCode(<redacted>)"
    );
    assert_redacted::<EnrollmentEnvelope>(ENVELOPE)?;
    assert_redacted::<EnrollmentPreviewRequest>(PREVIEW_REQUEST)?;
    assert_redacted::<EnrollmentRedeemRequest>(REDEEM_REQUEST)?;
    for bad_code in [format!("{CODE}="), format!("{CODE}\n"), format!("{CODE}é")] {
        if let Err(error) = EnrollmentCode::new(&bad_code) {
            assert!(!error.to_string().contains(CODE));
            assert!(!format!("{error:?}").contains(CODE));
        } else {
            return Err("invalid code was accepted".into());
        }
        assert_secret_error::<EnrollmentCode>(&serde_json::to_string(&bad_code)?);
    }
    for input in [json!([CODE]), json!({CODE: CODE})] {
        assert_secret_error::<EnrollmentCode>(&serde_json::to_string(&input)?);
    }
    // Unknown member names and errors in other fields can otherwise expose
    // a pasted code through serde's detailed error messages.
    for source in [ENVELOPE, PREVIEW_REQUEST, REDEEM_REQUEST] {
        let mut input: Value = serde_json::from_str(source)?;
        input[CODE] = json!(true);
        let text = serde_json::to_string(&input)?;
        if source == ENVELOPE {
            assert_secret_error::<EnrollmentEnvelope>(&text);
        } else if source == PREVIEW_REQUEST {
            assert_secret_error::<EnrollmentPreviewRequest>(&text);
        } else {
            assert_secret_error::<EnrollmentRedeemRequest>(&text);
        }
    }
    let mut input: Value = serde_json::from_str(ENVELOPE)?;
    input["schema"] = json!(CODE);
    assert_secret_error::<EnrollmentEnvelope>(&serde_json::to_string(&input)?);
    input["schema"] = json!("hypervibe.node-enrollment/1");
    input["server"] = json!([CODE]);
    assert_secret_error::<EnrollmentEnvelope>(&serde_json::to_string(&input)?);
    for error in [EnrollmentValueError::Code, EnrollmentValueError::Origin] {
        assert!(!error.to_string().contains(CODE));
    }
    Ok(())
}

struct RefusingWriter;

impl Write for RefusingWriter {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other(CODE))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn secret_serialization_redacts_writer_errors() -> TestResult {
    let result = serde_json::to_writer(RefusingWriter, &EnrollmentCode::new(CODE)?);
    assert!(result.is_err());
    if let Err(error) = result {
        assert!(!error.to_string().contains(CODE));
        assert!(!format!("{error:?}").contains(CODE));
    }
    Ok(())
}

fn scan_no_credentials(value: &Value) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                for forbidden in [
                    "bearer",
                    "token",
                    "secret",
                    "password",
                    "credential",
                    "key",
                    "code",
                ] {
                    assert!(
                        !name.to_ascii_lowercase().contains(forbidden),
                        "field {name}"
                    );
                }
                scan_no_credentials(value);
            }
        }
        Value::Array(items) => items.iter().for_each(scan_no_credentials),
        _ => {}
    }
}

#[test]
fn redemption_carries_public_facts_and_refuses_credential_members() -> TestResult {
    let result: EnrollmentRedemption = serde_json::from_str(REDEMPTION)?;
    let value = serde_json::to_value(result)?;
    scan_no_credentials(&value);
    for forbidden in [
        "bearer",
        "token",
        "secret",
        "password",
        "credential",
        "key",
        "code",
        "key_jkt",
        "dpop",
    ] {
        let mut poisoned = value.clone();
        poisoned[forbidden] = json!(CODE);
        assert!(serde_json::from_value::<EnrollmentRedemption>(poisoned).is_err());
    }
    // Key possession belongs in the transport header; the node cannot select
    // its WorkerHost or executor binding in either request body.
    for forbidden in [
        "dpop",
        "key_jkt",
        "host_id",
        "executor_id",
        "machine_team_id",
    ] {
        let mut preview: Value = serde_json::from_str(PREVIEW_REQUEST)?;
        preview[forbidden] = json!("supplied");
        assert!(serde_json::from_value::<EnrollmentPreviewRequest>(preview).is_err());
        let mut redeem: Value = serde_json::from_str(REDEEM_REQUEST)?;
        redeem[forbidden] = json!("supplied");
        assert!(serde_json::from_value::<EnrollmentRedeemRequest>(redeem).is_err());
    }
    Ok(())
}

#[test]
fn schemas_and_refusals_are_closed_words() -> TestResult {
    assert_eq!(EnrollmentSchema::ALL, &[EnrollmentSchema::V1]);
    assert_eq!(EnrollmentSchema::V1.wire(), "hypervibe.node-enrollment/1");
    assert_eq!(EnrollmentRefusalCode::ALL.len(), 5);
    for code in EnrollmentRefusalCode::ALL {
        let refusal = EnrollmentRefusal { code: *code };
        let wire = serde_json::to_string(&refusal)?;
        assert_eq!(serde_json::from_str::<EnrollmentRefusal>(&wire)?, refusal);
        assert!(wire.contains(code.wire()));
        assert!(!wire.contains(CODE));
    }
    Ok(())
}

#[test]
fn capacity_comparison_checks_each_dimension_and_unbounded_absence() -> TestResult {
    let slots = [0, 1, HOST_SLOTS_MAX - 1, HOST_SLOTS_MAX];
    let bytes = [
        None,
        Some(0),
        Some(1),
        Some(HOST_BYTES_MAX - 1),
        Some(HOST_BYTES_MAX),
    ];
    for proposed_slots in slots {
        for permitted_slots in slots {
            for proposed_bytes in bytes {
                for permitted_bytes in bytes {
                    let proposed = HostLimits {
                        max_slots: HostSlots::new(proposed_slots)?,
                        disk_limit_bytes: proposed_bytes.map(HostBytes::new).transpose()?,
                        memory_limit_bytes: None,
                    };
                    let permitted = HostLimits {
                        max_slots: HostSlots::new(permitted_slots)?,
                        disk_limit_bytes: permitted_bytes.map(HostBytes::new).transpose()?,
                        memory_limit_bytes: None,
                    };
                    // Absence represents infinity, above the largest stored ceiling.
                    let proposed_capacity = proposed_bytes.map_or(u128::MAX, u128::from);
                    let permitted_capacity = permitted_bytes.map_or(u128::MAX, u128::from);
                    let expected = proposed_slots <= permitted_slots
                        && proposed_capacity <= permitted_capacity;
                    assert_eq!(limits_within(&proposed, &permitted), expected);
                    let proposed_memory = HostLimits {
                        disk_limit_bytes: None,
                        memory_limit_bytes: proposed.disk_limit_bytes,
                        ..proposed.clone()
                    };
                    let permitted_memory = HostLimits {
                        disk_limit_bytes: None,
                        memory_limit_bytes: permitted.disk_limit_bytes,
                        ..permitted.clone()
                    };
                    assert_eq!(limits_within(&proposed_memory, &permitted_memory), expected);
                    assert!(limits_within(&proposed, &proposed));
                }
            }
        }
    }
    assert_eq!(HostSlots::new(HOST_SLOTS_MAX)?.get(), HOST_SLOTS_MAX);
    assert_eq!(HostBytes::new(HOST_BYTES_MAX)?.get(), HOST_BYTES_MAX);
    assert!(HostSlots::new(HOST_SLOTS_MAX + 1).is_err());
    assert!(HostBytes::new(HOST_BYTES_MAX + 1).is_err());
    Ok(())
}
