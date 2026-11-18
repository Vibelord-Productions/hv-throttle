//! Independent wire fixtures and invariants for device grant decisions.

use hv_contracts::identity::device_grant::*;
use hv_contracts::model::WireEnum;
use hv_contracts::ports::device_grant::DeviceGrantReadPort;
use serde::{Serialize, de::DeserializeOwned};

const DEPLOYMENT: &str = "0b2f6c1e-5a4d-4e3b-9c2a-1f0e9d8c7b6a";
const ORGANIZATION: &str = "6f1c1a4e-2b1d-4c7a-9a5e-0d5b3f1e2a10";
const CONNECTION: &str = "0b6a4e0c-8d4f-8a1b-9c2d-3e4f5a6b7c8d";
const GRANTED: &str = include_str!("fixtures/identity/device_grant/granted.json");
const EMPTY: &str = include_str!("fixtures/identity/device_grant/empty.json");
const SERVICE_CONTRACT: &str = include_str!("../../../docs/contracts/hypervibe-service/README.md");

fn contract_grant_ids(document: &str) -> Result<Vec<&str>, &'static str> {
    let mut lines = document.lines().map(str::trim);
    lines
        .find(|line| line.starts_with("- **Device grants.**"))
        .ok_or("Device grants label not found in the service contract")?;
    let header = lines.find(|line| !line.is_empty());
    if header != Some("| Grant id | Allows | Granted by |") || lines.next() != Some("|---|---|---|")
    {
        return Err("Device grants table not found immediately after its label");
    }
    let mut ids = Vec::new();
    for line in lines.take_while(|line| line.starts_with('|')) {
        let cells: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
        if cells.len() != 3 {
            return Err("Device grants table row must have three cells");
        }
        let id = cells[0]
            .strip_prefix('`')
            .and_then(|cell| cell.strip_suffix('`'))
            .filter(|id| !id.is_empty() && !id.contains('`'))
            .ok_or("Device grants table row must start with a backticked id")?;
        ids.push(id);
    }
    if ids.is_empty() {
        return Err("Device grants table has no grant rows");
    }
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("Device grants table has duplicate grant ids");
    }
    Ok(ids)
}

fn assert_contract_grants(document: &str) {
    let found = contract_grant_ids(document).expect("read the Device grants table");
    let mut expected: Vec<_> = DeviceGrantId::ALL.iter().map(|id| id.wire()).collect();
    expected.sort_unstable();
    assert_eq!(
        found, expected,
        "Device grants table differs from DeviceGrantId::ALL"
    );
}

fn contract_withheld_reasons(document: &str) -> Result<Vec<&str>, &'static str> {
    let marker = "The reason is one of `";
    let line = document
        .lines()
        .find(|line| line.contains(marker))
        .ok_or("withheld reason vocabulary not found")?;
    let sentence = line
        .split_once(marker)
        .and_then(|(_, tail)| tail.split_once(" The reason set is closed"))
        .map(|(vocabulary, _)| vocabulary)
        .ok_or("withheld reason vocabulary sentence not found")?;
    let words = sentence.split('`').step_by(2).collect::<Vec<_>>();
    if words.is_empty() {
        return Err("withheld reason vocabulary is empty");
    }
    Ok(words)
}

#[test]
fn contract_withheld_reason_table_equals_the_closed_reason_set() {
    let found = contract_withheld_reasons(SERVICE_CONTRACT).expect("read withheld reasons");
    let mut expected: Vec<_> = DeviceGrantWithheldReason::ALL
        .iter()
        .map(|reason| reason.wire())
        .collect();
    expected.sort_unstable();
    let mut found = found;
    found.sort_unstable();
    assert_eq!(found, expected);
}

#[test]
fn contract_grant_table_equals_the_closed_grant_set() {
    assert_contract_grants(SERVICE_CONTRACT);
}

#[test]
#[should_panic(expected = "Device grants")]
fn contract_grant_table_detector_refuses_a_missing_id() {
    let missing = SERVICE_CONTRACT
        .lines()
        .filter(|line| !line.trim_start().starts_with("| `device:interactive` |"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_contract_grants(&missing);
}

#[test]
fn contract_grant_table_parser_refuses_a_missing_label_or_table() {
    assert_eq!(
        contract_grant_ids("| `device:interactive` | allowed | owner |"),
        Err("Device grants label not found in the service contract")
    );
    assert_eq!(
        contract_grant_ids("- **Device grants.**\n\n## Moved\n| Grant id | Allows | Granted by |"),
        Err("Device grants table not found immediately after its label")
    );
    let different = SERVICE_CONTRACT.replace("| `device:interactive` |", "| `device:future` |");
    assert_eq!(contract_grant_ids(&different).unwrap(), ["device:future"]);
}

#[test]
#[should_panic(expected = "Device grants table differs from DeviceGrantId::ALL")]
fn contract_grant_table_detector_refuses_a_changed_id() {
    assert_contract_grants(
        &SERVICE_CONTRACT.replace("| `device:interactive` |", "| `device:future` |"),
    );
}

fn connection() -> DeviceConnectionRef {
    DeviceConnectionRef::new(DEPLOYMENT, ORGANIZATION, CONNECTION).unwrap()
}

fn withheld_fixture(reason: DeviceGrantWithheldReason) -> &'static str {
    match reason {
        DeviceGrantWithheldReason::NotGrantedAtPairing => {
            include_str!("fixtures/identity/device_grant/withheld.not_granted_at_pairing.json")
        }
        DeviceGrantWithheldReason::PairingIncomplete => {
            include_str!("fixtures/identity/device_grant/withheld.pairing_incomplete.json")
        }
        DeviceGrantWithheldReason::TeamPolicy => {
            include_str!("fixtures/identity/device_grant/withheld.team_policy.json")
        }
        DeviceGrantWithheldReason::Revoked => {
            include_str!("fixtures/identity/device_grant/withheld.revoked.json")
        }
    }
}

fn round_trip(json: &str) -> DeviceGrantRecord {
    let record = decode(json.trim_end().as_bytes()).unwrap();
    assert_eq!(serde_json::to_string(&record).unwrap(), json.trim_end());
    assert_eq!(record.connection(), &connection());
    assert_eq!(record.revision(), 1);
    record
}

fn refused(json: &str) {
    assert_eq!(
        decode(json.as_bytes()),
        Err(DeviceGrantReadError::InvalidRecord {
            detail: "invalid record"
        })
    );
    // Direct serde decoding must also enforce all semantic invariants.
    assert!(serde_json::from_str::<DeviceGrantRecord>(json).is_err());
}

#[test]
fn granted_record_round_trips() {
    let record = round_trip(GRANTED);
    assert_eq!(record.grants(), &[DeviceGrantId::Interactive]);
    assert!(record.withheld().is_empty());
    assert_eq!(
        record,
        DeviceGrantRecord::new(connection(), 1, vec![DeviceGrantId::Interactive], vec![]).unwrap()
    );
}

#[test]
fn withheld_records_round_trip_for_every_reason() {
    for &reason in DeviceGrantWithheldReason::ALL {
        let record = round_trip(withheld_fixture(reason));
        assert!(record.grants().is_empty());
        assert_eq!(
            record.withheld(),
            &[WithheldDeviceGrant {
                grant: DeviceGrantId::Interactive,
                reason,
            }]
        );
        assert_eq!(
            record,
            DeviceGrantRecord::new(connection(), 1, vec![], record.withheld().to_vec()).unwrap()
        );
    }
}

#[test]
fn empty_record_leaves_all_grants_undecided() {
    let record = round_trip(EMPTY);
    assert!(record.grants().is_empty());
    assert!(record.withheld().is_empty());
    assert_eq!(
        record,
        DeviceGrantRecord::new(connection(), 1, vec![], vec![]).unwrap()
    );
}

fn exact_words<E: WireEnum + Serialize + DeserializeOwned + std::fmt::Debug>(expected: &[&str]) {
    let mut actual: Vec<_> = E::ALL.iter().map(|word| word.wire()).collect();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(actual, expected);
    for &word in E::ALL {
        let encoded = serde_json::to_string(&word).unwrap();
        assert_eq!(encoded, format!("\"{}\"", word.wire()));
        assert_eq!(serde_json::from_str::<E>(&encoded).unwrap(), word);
        assert_eq!(E::from_wire(word.wire()), Some(word));
    }
    assert!(serde_json::from_str::<E>("\"unknown\"").is_err());
}

#[test]
fn closed_words_have_exact_wire_spellings() {
    exact_words::<DeviceGrantId>(&["device:interactive"]);
    exact_words::<DeviceGrantWithheldReason>(&[
        "pairing_incomplete",
        "not_granted_at_pairing",
        "team_policy",
        "revoked",
    ]);
    exact_words::<DeviceGrantReadError>(&[
        "not_recorded",
        "migration_pending",
        "unavailable",
        "invalid_record",
    ]);
    assert_eq!(DEVICE_GRANT_LIST_MAX, DeviceGrantId::ALL.len());
}

#[test]
fn unknown_grant_id_refuses_the_whole_record() {
    refused(&GRANTED.replace("device:interactive", "device:future"));
    refused(
        &withheld_fixture(DeviceGrantWithheldReason::Revoked)
            .replace("device:interactive", "device:future"),
    );
    refused(&GRANTED.replace("device:interactive", "DEVICE:INTERACTIVE"));
}

#[test]
fn unknown_withheld_reason_refuses_the_whole_record() {
    refused(&withheld_fixture(DeviceGrantWithheldReason::Revoked).replace("revoked", "unknown"));
}

#[test]
fn duplicate_grants_and_withheld_entries_are_refused() {
    refused(&GRANTED.replace(
        "[\"device:interactive\"]",
        "[\"device:interactive\",\"device:interactive\"]",
    ));
    let entry = r#"{"grant":"device:interactive","reason":"revoked"}"#;
    refused(
        &withheld_fixture(DeviceGrantWithheldReason::Revoked)
            .replace(entry, &format!("{entry},{entry}")),
    );
    assert_eq!(
        DeviceGrantRecord::new(
            connection(),
            1,
            vec![DeviceGrantId::Interactive, DeviceGrantId::Interactive],
            vec![],
        ),
        Err(DeviceGrantReadError::InvalidRecord {
            detail: "invalid record"
        })
    );
    let entry = WithheldDeviceGrant {
        grant: DeviceGrantId::Interactive,
        reason: DeviceGrantWithheldReason::Revoked,
    };
    assert_eq!(
        DeviceGrantRecord::new(connection(), 1, vec![], vec![entry.clone(), entry]),
        Err(DeviceGrantReadError::InvalidRecord {
            detail: "invalid record"
        })
    );
}

#[test]
fn list_bounds_follow_the_closed_grant_set() {
    let grants = vec![DeviceGrantId::Interactive; DeviceGrantId::ALL.len() + 1];
    let withheld = vec![
        WithheldDeviceGrant {
            grant: DeviceGrantId::Interactive,
            reason: DeviceGrantWithheldReason::Revoked,
        };
        DeviceGrantId::ALL.len() + 1
    ];
    let over_grants = serde_json::to_string(&grants).unwrap();
    let over_withheld = serde_json::to_string(&withheld).unwrap();
    refused(&GRANTED.replace("[\"device:interactive\"]", &over_grants));
    refused(&EMPTY.replace("\"withheld\":[]", &format!("\"withheld\":{over_withheld}")));
    assert_eq!(
        DeviceGrantRecord::new(connection(), 1, grants, vec![]),
        Err(DeviceGrantReadError::InvalidRecord {
            detail: "invalid record"
        })
    );
    assert_eq!(
        DeviceGrantRecord::new(connection(), 1, vec![], withheld),
        Err(DeviceGrantReadError::InvalidRecord {
            detail: "invalid record"
        })
    );
}

#[test]
fn a_grant_in_both_lists_is_refused() {
    refused(&GRANTED.replace(
        "\"withheld\":[]",
        r#""withheld":[{"grant":"device:interactive","reason":"revoked"}]"#,
    ));
    assert_eq!(
        DeviceGrantRecord::new(
            connection(),
            1,
            vec![DeviceGrantId::Interactive],
            vec![WithheldDeviceGrant {
                grant: DeviceGrantId::Interactive,
                reason: DeviceGrantWithheldReason::Revoked,
            },]
        ),
        Err(DeviceGrantReadError::InvalidRecord {
            detail: "invalid record"
        })
    );
}

#[test]
fn unknown_members_are_refused_at_every_object() {
    refused(&GRANTED.replacen('{', "{\"extra\":true,", 1));
    refused(&GRANTED.replace("\"connection\":{", "\"connection\":{\"extra\":true,"));
    refused(
        &withheld_fixture(DeviceGrantWithheldReason::Revoked)
            .replace("\"reason\":", "\"extra\":true,\"reason\":"),
    );
    refused(&GRANTED.replace("\"revision\":1", "\"revision\":1,\"version\":1"));
}

#[test]
fn duplicate_json_members_are_refused_at_every_object() {
    for member in [
        r#""schema":"hypervibe.device-grants/1""#,
        r#""revision":1"#,
        r#""grants":["device:interactive"]"#,
        r#""withheld":[]"#,
        r#""deployment_id":"0b2f6c1e-5a4d-4e3b-9c2a-1f0e9d8c7b6a""#,
        r#""organization_id":"6f1c1a4e-2b1d-4c7a-9a5e-0d5b3f1e2a10""#,
        r#""connection_id":"0b6a4e0c-8d4f-8a1b-9c2d-3e4f5a6b7c8d""#,
    ] {
        refused(&GRANTED.replace(member, &format!("{member},{member}")));
    }
    let wire = serde_json::to_string(&connection()).unwrap();
    let member = format!("\"connection\":{wire}");
    refused(&GRANTED.replace(&member, &format!("{member},{member}")));
    for member in [r#""grant":"device:interactive""#, r#""reason":"revoked""#] {
        refused(
            &withheld_fixture(DeviceGrantWithheldReason::Revoked)
                .replace(member, &format!("{member},{member}")),
        );
    }
    // A map-based intermediate decoder would erase this escaped duplicate key.
    refused(&GRANTED.replace("\"revision\":1", r#""revision":1,"revis\u0069on":1"#));
}

#[test]
fn connection_uuids_require_canonical_lowercase_text() {
    for original in [DEPLOYMENT, ORGANIZATION, CONNECTION] {
        for bad in [
            original.to_uppercase(),
            original[..35].to_owned(),
            format!("{original}0"),
            original.replace('-', ""),
            original.replacen('-', "_", 1),
            original.replacen('0', "g", 1),
        ] {
            assert_eq!(
                DeviceConnectionUuid::new(&bad),
                Err(DeviceGrantReadError::InvalidRecord {
                    detail: "invalid record"
                })
            );
            refused(&GRANTED.replace(original, &bad));
        }
    }
    assert_eq!(connection().deployment_id.as_str(), DEPLOYMENT);
    assert_eq!(connection().organization_id.as_str(), ORGANIZATION);
    assert_eq!(connection().connection_id.as_str(), CONNECTION);
    assert!(
        DeviceConnectionRef::new(&DEPLOYMENT.to_uppercase(), ORGANIZATION, CONNECTION).is_err()
    );
    assert!(DeviceConnectionRef::new(DEPLOYMENT, "", CONNECTION).is_err());
    assert!(DeviceConnectionRef::new(DEPLOYMENT, ORGANIZATION, "").is_err());
}

#[test]
fn revision_requires_a_positive_signed_64_bit_value() {
    for invalid in ["0", "9223372036854775808", "-1", "1.0", "null", "\"1\""] {
        refused(&GRANTED.replace("\"revision\":1", &format!("\"revision\":{invalid}")));
    }
    for revision in [0, i64::MAX as u64 + 1, u64::MAX] {
        assert_eq!(
            DeviceGrantRecord::new(connection(), revision, vec![], vec![]),
            Err(DeviceGrantReadError::InvalidRecord {
                detail: "invalid record"
            })
        );
    }
    let maximum = GRANTED.replace("\"revision\":1", "\"revision\":9223372036854775807");
    assert_eq!(
        decode(maximum.as_bytes()).unwrap().revision(),
        i64::MAX as u64
    );
    assert!(DeviceGrantRecord::new(connection(), i64::MAX as u64, vec![], vec![]).is_ok());
}

#[test]
fn wrong_schema_and_missing_members_are_refused() {
    refused(&GRANTED.replace("hypervibe.device-grants/1", "hypervibe.device-grants/2"));
    for member in [
        r#""schema":"hypervibe.device-grants/1","#,
        r#""revision":1,"#,
        r#""grants":["device:interactive"],"#,
        r#", "withheld":[]"#,
    ] {
        // Keep the missing-member mutation meaningful even if fixture spacing changes.
        let member = member.replace(", ", ",");
        assert!(GRANTED.contains(&member));
        refused(&GRANTED.replace(&member, ""));
    }
}

#[test]
fn byte_bound_accepts_exactly_4096_and_refuses_4097() {
    assert_eq!(DEVICE_GRANT_RECORD_MAX_BYTES, 4096);
    let mut exact = GRANTED.trim_end().as_bytes().to_vec();
    exact.resize(DEVICE_GRANT_RECORD_MAX_BYTES, b' ');
    assert!(decode(&exact).is_ok());
    exact.push(b' ');
    // The JSON itself is valid: only the aggregate byte bound refuses it.
    assert!(serde_json::from_slice::<DeviceGrantRecord>(&exact).is_ok());
    let bound_error = decode(&exact).unwrap_err();
    assert_eq!(bound_error.detail(), Some("input byte bound"));
    println!("device grant bound refusal: {}", bound_error);
    // Invalid JSON also refuses before parsing on the oversized path.
    let parse_error = decode(&vec![b'x'; DEVICE_GRANT_RECORD_MAX_BYTES + 1]).unwrap_err();
    assert_eq!(parse_error.detail(), Some("input byte bound"));
    println!("device grant malformed bound refusal: {}", parse_error);
}

#[test]
fn maximum_decided_records_fit_the_aggregate_bound() {
    let granted = DeviceGrantRecord::new(
        connection(),
        i64::MAX as u64,
        DeviceGrantId::ALL.to_vec(),
        vec![],
    )
    .unwrap();
    let bytes = serde_json::to_vec(&granted).unwrap();
    assert!(bytes.len() <= DEVICE_GRANT_RECORD_MAX_BYTES);
    assert_eq!(decode(&bytes).unwrap(), granted);
    for &reason in DeviceGrantWithheldReason::ALL {
        let withheld = DeviceGrantRecord::new(
            connection(),
            i64::MAX as u64,
            vec![],
            DeviceGrantId::ALL
                .iter()
                .map(|&grant| WithheldDeviceGrant { grant, reason })
                .collect(),
        )
        .unwrap();
        let bytes = serde_json::to_vec(&withheld).unwrap();
        assert!(bytes.len() <= DEVICE_GRANT_RECORD_MAX_BYTES);
        assert_eq!(decode(&bytes).unwrap(), withheld);
    }
}

#[test]
fn malformed_json_and_non_record_values_are_refused() {
    for invalid in ["", "{", "null", "[]", "true"] {
        refused(invalid);
    }
    refused(&format!("{GRANTED}{EMPTY}"));
    refused(&GRANTED.replace("\"grants\":[\"device:interactive\"]", "\"grants\":null"));
    refused(&GRANTED.replace("\"withheld\":[]", "\"withheld\":null"));
}

#[test]
fn read_port_is_object_safe_and_preserves_typed_results() {
    struct Reader {
        expected: DeviceConnectionRef,
        answer: Result<DeviceGrantRecord, DeviceGrantReadError>,
        calls: usize,
    }
    impl DeviceGrantReadPort for Reader {
        fn read(
            &mut self,
            key: &DeviceConnectionRef,
        ) -> Result<DeviceGrantRecord, DeviceGrantReadError> {
            assert_eq!(key, &self.expected);
            self.calls += 1;
            self.answer.clone()
        }
    }
    let record = decode(GRANTED.as_bytes()).unwrap();
    let mut reader = Reader {
        expected: connection(),
        answer: Ok(record.clone()),
        calls: 0,
    };
    let port: &mut dyn DeviceGrantReadPort = &mut reader;
    assert_eq!(port.read(&connection()), Ok(record));
    for &error in DeviceGrantReadError::ALL {
        reader.answer = Err(error);
        let port: &mut dyn DeviceGrantReadPort = &mut reader;
        assert_eq!(port.read(&connection()), Err(error));
    }
    assert_eq!(reader.calls, 1 + DeviceGrantReadError::ALL.len());
}
