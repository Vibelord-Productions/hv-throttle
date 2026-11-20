//! `rocket.engine-fact/1`: the recorded documents decode and encode byte for
//! byte; every refusal is held by name; the decoder's words in an error are
//! bounded; the largest legal document fits the byte bound; and the one
//! reader never reads a file it cannot read as an engine that keeps the rule.

use hv_contracts::ident::{BoundedVec, Digest, Id, Name};
use hv_contracts::installation::engine_fact::{
    DECODE_MESSAGE_MAX_BYTES, DOCUMENT_MAX_BYTES, EngineDoing, EngineFact, EngineFactError,
    EngineFactReading, EngineRule, SCHEMA_ID, SETTINGS_LAYERS_MAX, SettingsLayer, Unreadable,
    decode, encode, read,
};
use hv_contracts::ports::identity::NativeSessionId;
use serde_json::{Value, json};

const SESSION: &str = "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA";
const OTHER_SESSION: &str = "rk_01JC3X9V8Q7M5N4P2R1T0W6YZB";
const GENERATION: &str = "gen-1795044062290-4242";
const OTHER_GENERATION: &str = "gen-1795044099999-4343";
const DIGEST_ONE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const DIGEST_TWO: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

const MINIMAL: &[u8] = include_bytes!("fixtures/engine_fact/minimal.json");
const FULL: &[u8] = include_bytes!("fixtures/engine_fact/full.json");

fn session() -> NativeSessionId {
    NativeSessionId::parse(SESSION).expect("session id")
}

fn generation() -> Id {
    Id::new(GENERATION).expect("generation")
}

fn digest(text: &str) -> Digest {
    Digest::new(text).expect("digest")
}

/// The full recorded document after `edit`, encoded.
fn edited(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(FULL).expect("the recorded document is JSON");
    edit(&mut value);
    serde_json::to_vec(&value).expect("an edited document encodes")
}

/// `bytes` with spaces after it, `len` bytes long. Trailing white space is
/// legal JSON, so only the byte bound can refuse the longer form.
fn padded(bytes: &[u8], len: usize) -> Vec<u8> {
    assert!(
        bytes.len() <= len,
        "the document is longer than the padding"
    );
    let mut out = bytes.to_vec();
    out.resize(len, b' ');
    out
}

fn refused_by_the_decoder(bytes: &[u8]) -> bool {
    matches!(decode(bytes), Err(EngineFactError::Decode { .. }))
}

#[test]
fn the_recorded_documents_decode_and_encode_byte_for_byte() {
    for recorded in [MINIMAL, FULL] {
        let fact = decode(recorded).expect("a recorded document decodes");
        assert_eq!(encode(&fact).expect("it encodes"), recorded);
    }
    let full = decode(FULL).expect("the full document decodes");
    assert_eq!(full.session, session());
    assert_eq!(full.generation, generation());
    assert_eq!(
        full.release.as_ref().map(Id::as_str),
        Some("ae885a0af932-tba-build-c6")
    );
    assert_eq!(full.program_digest, digest(DIGEST_ONE));
    assert_eq!(full.settings_layers.len(), 1);
    assert_eq!(full.settings_layers[0].name.as_str(), "integrated-local");
    assert_eq!(full.settings_layers[0].digest, digest(DIGEST_TWO));
    assert_eq!(full.rule, Some(EngineRule::MarkWhileWorking));
    assert_eq!(full.doing, Some(EngineDoing::WaitingForAnswer));
    let minimal = decode(MINIMAL).expect("the minimal document decodes");
    assert_eq!(minimal.release, None);
    assert_eq!(minimal.rule, None);
    assert_eq!(minimal.doing, None);
    assert!(minimal.settings_layers.is_empty());
}

#[test]
fn a_built_fact_is_the_minimal_document() {
    let fact = EngineFact::new(session(), generation(), digest(DIGEST_ONE));
    assert_eq!(encode(&fact).expect("it encodes"), MINIMAL);
    assert!(
        std::str::from_utf8(MINIMAL)
            .expect("the recorded document is text")
            .starts_with(&format!("{{\"schema\":\"{SCHEMA_ID}\""))
    );
}

#[test]
fn an_unknown_a_missing_and_a_repeated_member_are_refused() {
    assert!(refused_by_the_decoder(&edited(|value| {
        value["pid"] = json!(4242);
    })));
    assert!(refused_by_the_decoder(&edited(|value| {
        value["settings_layers"][0]["path"] = json!("settings/integrated-local.layer.json");
    })));
    for member in [
        "schema",
        "session",
        "generation",
        "program_digest",
        "settings_layers",
    ] {
        assert!(
            refused_by_the_decoder(&edited(|value| {
                value
                    .as_object_mut()
                    .expect("an object")
                    .remove(member)
                    .expect("the member is there");
            })),
            "a document without {member} was not refused"
        );
    }
    let text = std::str::from_utf8(MINIMAL).expect("the recorded document is text");
    let twice = text.replace(
        "\"generation\"",
        &format!("\"session\":\"{SESSION}\",\"generation\""),
    );
    assert_ne!(twice, text);
    assert!(refused_by_the_decoder(twice.as_bytes()));
}

#[test]
fn a_present_null_is_refused_for_each_optional_member() {
    for member in ["release", "rule", "doing"] {
        assert!(
            refused_by_the_decoder(&edited(|value| {
                value[member] = Value::Null;
            })),
            "a null {member} was not refused"
        );
    }
}

#[test]
fn a_word_or_a_value_outside_its_form_is_refused() {
    let cases: [(&str, Value); 8] = [
        ("rule", json!("holds_always")),
        ("doing", json!("busy")),
        ("doing", json!("answer")),
        ("session", json!("rk_01jc3x9v8q7m5n4p2r1t0w6yza")),
        ("generation", json!(7)),
        ("generation", json!("")),
        ("program_digest", json!("sha256:1111")),
        ("settings_layers", json!({})),
    ];
    for (member, value) in cases {
        assert!(
            refused_by_the_decoder(&edited(|document| {
                document[member] = value.clone();
            })),
            "{member} = {value} was not refused"
        );
    }
    assert!(refused_by_the_decoder(&edited(|document| {
        document["settings_layers"][0]["digest"] = json!("md5:22");
    })));
    assert!(refused_by_the_decoder(b"["));
    assert!(refused_by_the_decoder(b"[]"));
    assert!(refused_by_the_decoder(b""));
}

#[test]
fn a_document_written_as_an_array_is_refused() {
    let array = json!([
        SCHEMA_ID,
        SESSION,
        GENERATION,
        "ae885a0af932-tba-build-c6",
        DIGEST_ONE,
        [],
        "mark_while_working",
        "turn"
    ]);
    let bytes = serde_json::to_vec(&array).expect("the array encodes");
    assert!(refused_by_the_decoder(&bytes));
    assert_eq!(
        read(Some(&bytes), &session(), &generation()),
        EngineFactReading::Unreadable {
            why: Unreadable::Malformed
        }
    );
    // An array is never read for a schema word: one that begins with a
    // later version's word, or with another schema's, is malformed.
    for word in ["rocket.engine-fact/2", "hv.session-list/1"] {
        let bytes = serde_json::to_vec(&json!([word, SESSION])).expect("the array encodes");
        assert!(
            refused_by_the_decoder(&bytes),
            "an array that begins {word:?}"
        );
        assert_eq!(
            read(Some(&bytes), &session(), &generation()),
            EngineFactReading::Unreadable {
                why: Unreadable::Malformed
            },
            "an array that begins {word:?}"
        );
    }
}

#[test]
fn sixteen_settings_layers_fit_and_a_seventeenth_is_refused() {
    let layer = json!({"name": "integrated-local", "digest": DIGEST_TWO});
    let sixteen = edited(|value| {
        value["settings_layers"] = Value::Array(vec![layer.clone(); SETTINGS_LAYERS_MAX]);
    });
    let fact = decode(&sixteen).expect("sixteen layers decode");
    assert_eq!(fact.settings_layers.len(), SETTINGS_LAYERS_MAX);
    let seventeen = edited(|value| {
        value["settings_layers"] = Value::Array(vec![layer.clone(); SETTINGS_LAYERS_MAX + 1]);
    });
    assert!(refused_by_the_decoder(&seventeen));
    let one = SettingsLayer {
        name: Name::new("integrated-local").expect("name"),
        digest: digest(DIGEST_TWO),
    };
    assert!(
        BoundedVec::<SettingsLayer, SETTINGS_LAYERS_MAX>::new(vec![one; SETTINGS_LAYERS_MAX + 1])
            .is_err()
    );
}

#[test]
fn a_document_over_the_byte_bound_is_refused_before_it_is_parsed() {
    let at_the_bound = padded(FULL, DOCUMENT_MAX_BYTES);
    assert_eq!(
        decode(&at_the_bound).expect("a document of exactly the bound decodes"),
        decode(FULL).expect("the full document decodes")
    );
    let one_over = padded(FULL, DOCUMENT_MAX_BYTES + 1);
    assert_eq!(
        decode(&one_over),
        Err(EngineFactError::TooLarge {
            max: DOCUMENT_MAX_BYTES,
            len: DOCUMENT_MAX_BYTES + 1,
        })
    );
    // Not JSON at all, and still refused for its length alone.
    let noise = vec![b'{'; DOCUMENT_MAX_BYTES * 2];
    assert_eq!(
        decode(&noise),
        Err(EngineFactError::TooLarge {
            max: DOCUMENT_MAX_BYTES,
            len: DOCUMENT_MAX_BYTES * 2,
        })
    );
}

#[test]
fn another_schema_is_refused_as_another_schema() {
    for word in [
        "hv.session-list/1",
        "rocket.engine-fact",
        "rocket.engine-fact/",
        "rocket.engine-fact/0",
        "rocket.engine-fact/01",
        "rocket.engine-fact/02",
        "rocket.engine-fact/one",
        "rocket.engine-fact/1 ",
        "",
    ] {
        assert_eq!(
            decode(&edited(|value| {
                value["schema"] = json!(word);
            })),
            Err(EngineFactError::OtherSchema),
            "schema {word:?}"
        );
    }
}

#[test]
fn a_newer_version_of_this_schema_is_refused_as_newer() {
    assert_eq!(
        decode(&edited(|value| {
            value["schema"] = json!("rocket.engine-fact/2");
        })),
        Err(EngineFactError::Newer { version: 2 })
    );
    // A newer document may hold members this build does not know: it is
    // still told apart as newer, not as malformed.
    assert_eq!(
        decode(&edited(|value| {
            value["schema"] = json!("rocket.engine-fact/17");
            value["restart_by_unix_ms"] = json!(1_795_044_062_290_u64);
        })),
        Err(EngineFactError::Newer { version: 17 })
    );
    // A version too large to count is still a later version.
    assert_eq!(
        decode(&edited(|value| {
            value["schema"] = json!("rocket.engine-fact/99999999999");
        })),
        Err(EngineFactError::Newer { version: u32::MAX })
    );
}

#[test]
fn the_decoders_words_in_an_error_are_bounded() {
    let long_name = "x".repeat(3000);
    let bytes = edited(|value| {
        value[long_name.as_str()] = json!(1);
    });
    assert!(bytes.len() <= DOCUMENT_MAX_BYTES);
    match decode(&bytes) {
        Err(EngineFactError::Decode { message }) => {
            assert!(
                message.len() <= DECODE_MESSAGE_MAX_BYTES,
                "the error carries {} bytes of the decoder's words",
                message.len()
            );
            assert!(!message.is_empty());
        }
        other => panic!("an unknown member was not refused by the decoder: {other:?}"),
    }
}

#[test]
fn the_largest_legal_document_fits_the_byte_bound() {
    let mut fact = EngineFact::new(
        session(),
        Id::new(&"g".repeat(128)).expect("the longest generation"),
        digest(DIGEST_ONE),
    );
    fact.release = Some(Id::new(&"r".repeat(128)).expect("the longest release"));
    fact.settings_layers = BoundedVec::new(vec![
        SettingsLayer {
            name: Name::new(&"n".repeat(64)).expect("the longest name"),
            digest: digest(DIGEST_TWO),
        };
        SETTINGS_LAYERS_MAX
    ])
    .expect("sixteen layers");
    fact.rule = Some(EngineRule::MarkWhileWorking);
    fact.doing = Some(EngineDoing::WaitingForAnswer);
    let bytes = encode(&fact).expect("the largest legal document encodes");
    assert!(
        bytes.len() <= DOCUMENT_MAX_BYTES,
        "the largest legal document is {} bytes",
        bytes.len()
    );
    assert_eq!(decode(&bytes).expect("it decodes"), fact);
}

#[test]
fn the_reader_tells_a_fact_with_the_rule_word_from_one_without() {
    let with = read(Some(FULL), &session(), &generation());
    assert!(matches!(with, EngineFactReading::KeepsRule { .. }));
    assert!(with.keeps_rule());
    assert_eq!(with.doing(), Some(EngineDoing::WaitingForAnswer));
    let without = read(Some(MINIMAL), &session(), &generation());
    assert!(matches!(without, EngineFactReading::WithoutRule { .. }));
    assert!(!without.keeps_rule());
    assert_eq!(without.doing(), None);
    // What the engine says it does is handed back as it stands, with or
    // without the rule word.
    let says = edited(|value| {
        value
            .as_object_mut()
            .expect("an object")
            .remove("rule")
            .expect("the rule word is there");
        value["doing"] = json!("not_working");
    });
    let reading = read(Some(&says), &session(), &generation());
    assert!(!reading.keeps_rule());
    assert_eq!(reading.doing(), Some(EngineDoing::NotWorking));
}

#[test]
fn the_reader_answers_absent_for_no_file() {
    let reading = read(None, &session(), &generation());
    assert_eq!(
        reading,
        EngineFactReading::Unreadable {
            why: Unreadable::Absent
        }
    );
    assert!(!reading.keeps_rule());
    assert_eq!(reading.doing(), None);
}

#[test]
fn the_reader_never_reads_a_file_it_cannot_read_as_keeping_the_rule() {
    let newer = edited(|value| {
        value["schema"] = json!("rocket.engine-fact/2");
    });
    let other = edited(|value| {
        value["schema"] = json!("hv.session-list/1");
    });
    let over = padded(FULL, DOCUMENT_MAX_BYTES + 1);
    let cases: [(&[u8], Unreadable); 5] = [
        (b"{", Unreadable::Malformed),
        (b"", Unreadable::Malformed),
        (&over, Unreadable::TooLarge),
        (&other, Unreadable::OtherSchema),
        (&newer, Unreadable::Newer),
    ];
    for (bytes, why) in cases {
        let reading = read(Some(bytes), &session(), &generation());
        assert_eq!(reading, EngineFactReading::Unreadable { why }, "{why:?}");
        assert!(!reading.keeps_rule());
        assert_eq!(reading.doing(), None);
    }
}

#[test]
fn a_fact_of_another_session_or_generation_is_a_dead_engines_file() {
    let other_session = NativeSessionId::parse(OTHER_SESSION).expect("session id");
    let reading = read(Some(FULL), &other_session, &generation());
    assert_eq!(
        reading,
        EngineFactReading::Unreadable {
            why: Unreadable::OtherSession
        }
    );
    assert!(!reading.keeps_rule());
    let other_generation = Id::new(OTHER_GENERATION).expect("generation");
    let reading = read(Some(FULL), &session(), &other_generation);
    assert_eq!(
        reading,
        EngineFactReading::Unreadable {
            why: Unreadable::OtherGeneration
        }
    );
    assert!(!reading.keeps_rule());
    assert_eq!(reading.doing(), None);
}
