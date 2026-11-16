//! The service's bootstrap record, `hypervibe.service-bootstrap/1`
//! (`hv_contracts::installation::service_bootstrap`): the documented
//! examples, the form server setup writes, and the strictness of both
//! shapes.
//!
//! `fixtures/installation/service_bootstrap/setup-written.json` is the form
//! `render_bootstrap` of server setup writes (`crates/hv-node-runtime`,
//! `server_setup/config.rs`): every member that renderer names, in the byte
//! order of the names, two-space indented, with one final newline. It is a
//! copy made by hand; the renderer's own test pins the renderer.

use hv_contracts::installation::service_bootstrap::{
    self, CREDENTIAL_DATABASE_APP, CREDENTIAL_DATABASE_MIGRATOR, DecodeRefusal, Envelope,
    KNOWN_CREDENTIALS, MAX_BYTES, Present, RELATIVE_PATH, RecordRefusal, SCHEMA,
    TEAM_SERVER_PROFILE, TeamServerRecord, is_credential_id,
};
use serde_json::{Value, json};

const TEAM_EXAMPLE: &str =
    include_str!("../../../docs/operations/examples/service-bootstrap.json.example");
const PERSONAL_EXAMPLE: &str =
    include_str!("../../../docs/operations/examples/service-bootstrap-personal.json.example");
const SETUP_WRITTEN: &str =
    include_str!("fixtures/installation/service_bootstrap/setup-written.json");

fn value(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|error| panic!("the text is JSON: {error}"))
}

/// `document` with the member `surprise` added to the object at `path`.
fn with_unknown_member(document: &Value, path: &[&str]) -> String {
    let mut edited = document.clone();
    let mut at = &mut edited;
    for key in path {
        at = at
            .get_mut(*key)
            .unwrap_or_else(|| panic!("the fixture has {key}"));
    }
    at.as_object_mut()
        .unwrap_or_else(|| panic!("{path:?} is an object"))
        .insert("surprise".to_owned(), json!(1));
    edited.to_string()
}

#[test]
fn the_schema_the_path_and_the_bound_are_the_stored_ones() {
    assert_eq!(SCHEMA, "hypervibe.service-bootstrap/1");
    assert_eq!(RELATIVE_PATH, "state/hypervibe-service/bootstrap.json");
    assert_eq!(MAX_BYTES, 65_536);
    assert_eq!(TEAM_SERVER_PROFILE, "team-server");
    assert_eq!(CREDENTIAL_DATABASE_APP, "database.app");
    assert_eq!(CREDENTIAL_DATABASE_MIGRATOR, "database.migrator");
    assert_eq!(
        KNOWN_CREDENTIALS,
        [
            "database.app",
            "database.outbox",
            "database.usage_maint",
            "database.custody_maint",
            "vault.kek",
            "oidc.web_client_secret",
            "email.resend_api_key",
            "database.migrator",
        ]
    );
}

#[test]
fn the_documented_example_decodes_and_encodes_back_to_the_same_value() {
    let record = TeamServerRecord::decode(TEAM_EXAMPLE).expect("the example is a team record");
    assert_eq!(record.store.host, "127.0.0.1");
    assert_eq!(record.store.port, 5432);
    assert_eq!(record.store.database, "hypervibe_example");
    assert_eq!(record.store.tls_mode, "disable");
    assert_eq!(
        record.credentials.name(CREDENTIAL_DATABASE_MIGRATOR),
        Some("hv-db-migrator")
    );
    let encoded = record.encode().expect("a team record encodes");
    assert_eq!(
        value(&encoded),
        value(TEAM_EXAMPLE),
        "OBSERVED the encoded example differs from the example as a JSON value; EXPECTED no \
         member added, dropped or changed"
    );
    assert_eq!(
        TeamServerRecord::decode(&encoded).expect("the encoding decodes"),
        record
    );
}

#[test]
fn the_record_setup_writes_keeps_its_bytes() {
    let record = TeamServerRecord::decode(SETUP_WRITTEN).expect("the written form decodes");
    assert_eq!(
        record.store.roles.get("migrator").map(String::as_str),
        Some("throttle_rc_migrator")
    );
    let encoded = record.encode().expect("a team record encodes");
    assert_eq!(
        encoded, SETUP_WRITTEN,
        "OBSERVED the encoding differs from the stored form byte for byte; EXPECTED the bytes \
         setup writes"
    );
}

#[test]
fn the_encoding_is_the_sorted_two_space_form_with_one_newline() {
    for text in [TEAM_EXAMPLE, SETUP_WRITTEN] {
        let encoded = TeamServerRecord::decode(text)
            .expect("a team record")
            .encode()
            .expect("it encodes");
        // An untyped JSON value keeps its members in the byte order of their
        // names, which is how the writer has built the record so far.
        let sorted = serde_json::to_string_pretty(&value(&encoded)).expect("a value encodes");
        assert_eq!(
            encoded,
            format!("{sorted}\n"),
            "OBSERVED a member out of the byte order of the names; EXPECTED the stored form"
        );
    }
}

#[test]
fn a_member_that_does_not_apply_is_absent_and_never_null() {
    let mut document = value(SETUP_WRITTEN);
    document
        .as_object_mut()
        .expect("an object")
        .remove("tls")
        .expect("the fixture has tls");
    document["store"]
        .as_object_mut()
        .expect("an object")
        .remove("id")
        .expect("the fixture has store.id");
    let record = TeamServerRecord::decode(&document.to_string()).expect("both are optional");
    assert_eq!(record.tls, None);
    assert_eq!(record.store.id, None);
    assert_eq!(record.store.ca_file, None);
    let encoded = record.encode().expect("it encodes");
    assert!(
        !encoded.contains("null"),
        "OBSERVED a null member in {encoded}; EXPECTED an absent member"
    );
    assert_eq!(value(&encoded), document);
}

#[test]
fn an_unknown_member_refuses_at_each_level_of_both_shapes() {
    let document = value(SETUP_WRITTEN);
    let levels: [&[&str]; 5] = [
        &[],
        &["store"],
        &["credentials"],
        &["tls"],
        &["team_server"],
    ];
    for path in levels {
        let text = with_unknown_member(&document, path);
        let envelope = match service_bootstrap::decode(&text) {
            Err(DecodeRefusal::Unparsable { detail }) => detail,
            other => panic!(
                "OBSERVED the envelope answered {other:?} for an unknown member at {path:?}; \
                 EXPECTED Unparsable"
            ),
        };
        let record = match TeamServerRecord::decode(&text) {
            Err(RecordRefusal::Unparsable { detail }) => detail,
            other => panic!(
                "OBSERVED the team record answered {other:?} for an unknown member at \
                 {path:?}; EXPECTED Unparsable"
            ),
        };
        for (shape, detail) in [("the envelope", envelope), ("the team record", record)] {
            assert!(
                detail.contains("`surprise`"),
                "OBSERVED {shape} refused at {path:?} with {detail:?}; EXPECTED the refusal to \
                 name the unknown member"
            );
        }
    }
}

#[test]
fn the_keys_of_roles_and_names_are_data() {
    let mut document = value(SETUP_WRITTEN);
    document["store"]["roles"]["later_role"] = json!("some_role");
    document["credentials"]["names"]["later.name"] = json!("some-id");
    let record = TeamServerRecord::decode(&document.to_string())
        .expect("the maps take any key; a reader judges the names");
    assert_eq!(record.credentials.name("later.name"), Some("some-id"));
    assert!(!KNOWN_CREDENTIALS.contains(&"later.name"));
}

#[test]
fn another_schema_is_refused_by_both_decoders_and_by_the_encoder() {
    let mut document = value(SETUP_WRITTEN);
    document["schema"] = json!("hypervibe.service-bootstrap/2");
    let text = document.to_string();
    assert_eq!(
        service_bootstrap::decode(&text),
        Err(DecodeRefusal::WrongSchema {
            found: "hypervibe.service-bootstrap/2".to_owned(),
        })
    );
    let expected = RecordRefusal::WrongSchema {
        found: "hypervibe.service-bootstrap/2".to_owned(),
    };
    assert_eq!(TeamServerRecord::decode(&text), Err(expected.clone()));
    let mut record = TeamServerRecord::decode(SETUP_WRITTEN).expect("the written form decodes");
    record.schema = "hypervibe.service-bootstrap/2".to_owned();
    assert_eq!(record.encode(), Err(expected));
}

#[test]
fn the_team_record_is_a_team_server_record_only() {
    let mut document = value(SETUP_WRITTEN);
    document["deployment_profile"] = json!("integrated-local");
    let expected = RecordRefusal::NotTeamServer {
        profile: "integrated-local".to_owned(),
    };
    assert_eq!(
        TeamServerRecord::decode(&document.to_string()),
        Err(expected.clone())
    );
    let mut record = TeamServerRecord::decode(SETUP_WRITTEN).expect("the written form decodes");
    record.deployment_profile = "integrated-local".to_owned();
    assert_eq!(record.encode(), Err(expected));

    // A team record with a block missing is not a team record.
    for block in ["store", "credentials", "team_server"] {
        let mut document = value(SETUP_WRITTEN);
        document
            .as_object_mut()
            .expect("an object")
            .remove(block)
            .expect("the fixture has the block");
        match TeamServerRecord::decode(&document.to_string()) {
            Err(RecordRefusal::Unparsable { detail }) => assert!(
                detail.contains(&format!("`{block}`")),
                "OBSERVED {detail:?}; EXPECTED the refusal to name {block}"
            ),
            other => panic!("OBSERVED {other:?} without {block}; EXPECTED Unparsable"),
        }
    }

    // The "Just me" block is a member the team record does not name.
    let mut document = value(SETUP_WRITTEN);
    document["personal_installation"] = json!({});
    assert!(matches!(
        TeamServerRecord::decode(&document.to_string()),
        Err(RecordRefusal::Unparsable { .. })
    ));
}

#[test]
fn the_envelope_reads_a_just_me_record_and_only_marks_its_block() {
    let envelope = service_bootstrap::decode(PERSONAL_EXAMPLE).expect("the shape is the schema's");
    assert_eq!(envelope.deployment_profile, "integrated-local");
    assert_eq!(envelope.personal_installation, Some(Present));
    assert_eq!(envelope.team_server, None);
    assert_eq!(envelope.store, None);
    assert_eq!(envelope.credentials, None);

    // Whatever the block holds, it is only marked.
    for block in [
        json!({}),
        json!([1, 2]),
        json!("text"),
        json!(7),
        json!(false),
    ] {
        let mut document = value(PERSONAL_EXAMPLE);
        document["personal_installation"] = block.clone();
        let envelope: Envelope =
            service_bootstrap::decode(&document.to_string()).expect("any value marks it");
        assert_eq!(
            envelope.personal_installation,
            Some(Present),
            "OBSERVED the block {block} not marked; EXPECTED present"
        );
    }

    // `null` reads as absent, as an optional member does.
    let mut document = value(PERSONAL_EXAMPLE);
    document["personal_installation"] = Value::Null;
    assert_eq!(
        service_bootstrap::decode(&document.to_string())
            .expect("null is absent")
            .personal_installation,
        None
    );
}

#[test]
fn the_envelope_reads_a_team_record_with_every_block() {
    let envelope = service_bootstrap::decode(SETUP_WRITTEN).expect("the written form decodes");
    let record = TeamServerRecord::decode(SETUP_WRITTEN).expect("the written form decodes");
    assert_eq!(envelope.schema, record.schema);
    assert_eq!(envelope.authority_id, record.authority_id);
    assert_eq!(envelope.deployment_profile, record.deployment_profile);
    assert_eq!(envelope.store, Some(record.store));
    assert_eq!(envelope.credentials, Some(record.credentials));
    assert_eq!(envelope.tls, record.tls);
    assert_eq!(envelope.team_server, Some(record.team_server));
    assert_eq!(envelope.personal_installation, None);
}

#[test]
fn text_that_is_not_json_is_unparsable() {
    for text in ["", "{", "[]", "\"text\""] {
        assert!(
            matches!(
                service_bootstrap::decode(text),
                Err(DecodeRefusal::Unparsable { .. })
            ),
            "OBSERVED {text:?} accepted or refused otherwise; EXPECTED Unparsable"
        );
    }
}

#[test]
fn a_credential_id_is_a_plain_file_name() {
    for id in ["hv-db-app", "a", "A.b_c-9", &"x".repeat(64)] {
        assert!(
            is_credential_id(id),
            "OBSERVED {id:?} refused; EXPECTED an id"
        );
    }
    for id in [
        "",
        ".hidden",
        "a/b",
        "../x",
        "/etc/passwd",
        "with space",
        "tab\t",
        "caf\u{e9}",
        &"x".repeat(65),
    ] {
        assert!(
            !is_credential_id(id),
            "OBSERVED {id:?} accepted; EXPECTED not an id"
        );
    }
}
