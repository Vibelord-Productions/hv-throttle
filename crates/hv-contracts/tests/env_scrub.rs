//! The fixed default `tools.env.scrub_keys`: classes, matcher, add-only
//! settings and drift against the settings fragment and executor.

mod contract_values;

use std::collections::BTreeSet;

use hv_contracts::env_scrub::{
    SCRUB_KEYS_KEY, ScrubClass, ScrubKey, ScrubKeysError, TOOLS_ENV_SCRUB_KEYS,
    additions_from_setting, is_well_formed, matches_pattern, scrub_class, scrub_class_in,
};
use hv_contracts::model::WireEnum;

/// Names the ruling and the code base name, with the class each must get.
const SCRUBBED: &[(&str, ScrubClass)] = &[
    ("ANTHROPIC_API_KEY", ScrubClass::ProviderCredential),
    ("ANTHROPIC_BASE_URL", ScrubClass::ProviderCredential),
    ("OPENAI_API_KEY", ScrubClass::ProviderCredential),
    ("openai_api_key", ScrubClass::ProviderCredential),
    ("CLAUDE_CODE_OAUTH_TOKEN", ScrubClass::ProviderCredential),
    ("SOME_VENDOR_API_KEY", ScrubClass::ProviderCredential),
    ("AWS_SECRET_ACCESS_KEY", ScrubClass::ProviderCredential),
    (
        "GOOGLE_APPLICATION_CREDENTIALS",
        ScrubClass::ProviderCredential,
    ),
    ("THROTTLE_TOKEN", ScrubClass::ThrottleCredential),
    ("THROTTLE_CLIENT_TOKEN_REF", ScrubClass::ThrottleCredential),
    (
        "THROTTLE_WORKER_RELAY_CAPABILITY",
        ScrubClass::ThrottleCredential,
    ),
    ("LANES_THROTTLE_CONTROL", ScrubClass::ThrottleCredential),
    ("LANES_THROTTLE_TOKEN_FILE", ScrubClass::ThrottleCredential),
    ("HYPER_OWNER_ENDPOINT", ScrubClass::OwnerSocket),
    ("HYPER_BUILDCTL_OWNER_SOCKET", ScrubClass::OwnerSocket),
    ("AGENT_BUILD_SOCKET", ScrubClass::OwnerSocket),
    ("LANES_HOOK_SOCKET", ScrubClass::OwnerSocket),
    ("HYPER_SERVICE_SOCKET_PATH", ScrubClass::OwnerSocket),
    ("SSH_AUTH_SOCK", ScrubClass::OwnerSocket),
    ("DBUS_SESSION_BUS_ADDRESS", ScrubClass::OwnerSocket),
    ("HYPER_PAIRING_CODE", ScrubClass::DevicePairing),
    ("LANES_DEVICE_PAIRING_SECRET", ScrubClass::DevicePairing),
    ("HYPER_ENROLMENT_BOOTSTRAP", ScrubClass::DevicePairing),
    ("HYPER_DEVICE_KEY", ScrubClass::DevicePairing),
    ("HYPER_SESSION_GRANT", ScrubClass::GrantToken),
    ("HYPER_GRANT_TOKEN", ScrubClass::GrantToken),
    ("GITHUB_TOKEN", ScrubClass::GrantToken),
    ("HYPER_TOKEN_FILE", ScrubClass::GrantToken),
    ("HYPER_TOKEN_REF", ScrubClass::GrantToken),
    ("WORKER_RELAY_CAPABILITY", ScrubClass::GrantToken),
    ("DATABASE_PASSWORD", ScrubClass::Secret),
    ("WEBHOOK_SECRET", ScrubClass::Secret),
    ("SIGNING_PRIVATE_KEY", ScrubClass::Secret),
    ("CREDENTIALS_DIRECTORY", ScrubClass::Secret),
    ("HYPER_HOME", ScrubClass::ProductVariable),
    ("HV_AGENT_BENIGN", ScrubClass::ProductVariable),
    ("LANES_DEVICE", ScrubClass::ProductVariable),
    ("ROCKET_CONFIG", ScrubClass::ProductVariable),
    ("GITHUB_SHA", ScrubClass::ToolCredential),
    ("AWS_REGION", ScrubClass::ToolCredential),
    ("GH_HOST", ScrubClass::ToolCredential),
    ("NPM_CONFIG_USERCONFIG", ScrubClass::ToolCredential),
    ("SSH_AGENT_PID", ScrubClass::ToolCredential),
    ("GPG_TTY", ScrubClass::ToolCredential),
    ("DOPPLER_PROJECT", ScrubClass::ToolCredential),
    ("XDG_RUNTIME_DIR", ScrubClass::OwnerSocket),
    ("TOOLSOCKET_PATH_HINT", ScrubClass::OwnerSocket),
    ("GIT_AUTHOR_NAME", ScrubClass::GrantToken),
    ("GIT_AUTHOR_EMAIL", ScrubClass::GrantToken),
    ("vendor_apikey_backup", ScrubClass::ProviderCredential),
    ("vendor_api_key_backup", ScrubClass::ProviderCredential),
    ("vendor_token_backup", ScrubClass::GrantToken),
    ("vendor_auth_config", ScrubClass::GrantToken),
    ("signing_private_key_backup", ScrubClass::Secret),
    ("database_passwd", ScrubClass::Secret),
];

/// Names a child needs and must keep.
const ORDINARY: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "LANG",
    "LC_ALL",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "TMPDIR",
    "EDITOR",
    "CARGO_HOME",
    "RUST_BACKTRACE",
];

#[test]
fn the_key_is_spelled_as_the_ruling_proposes() {
    assert_eq!(SCRUB_KEYS_KEY, "tools.env.scrub_keys");
}

#[test]
fn every_word_is_well_formed_and_unique() {
    let mut seen = BTreeSet::new();
    for key in TOOLS_ENV_SCRUB_KEYS {
        assert!(is_well_formed(key.pattern), "{}", key.pattern);
        assert!(seen.insert(key.pattern), "{} is listed twice", key.pattern);
    }
    for bad in ["", "*", "**", "a_lower", "MID*DLE", "SP ACE", "DASH-ED"] {
        assert!(!is_well_formed(bad), "{bad:?} must be refused");
    }
}

#[test]
fn every_class_has_a_word() {
    assert_eq!(ScrubClass::ALL.len(), 8);
    for &class in ScrubClass::ALL {
        assert!(
            TOOLS_ENV_SCRUB_KEYS.iter().any(|key| key.class == class),
            "{} has no word",
            class.wire()
        );
    }
}

#[test]
fn classes_round_trip_and_unknown_classes_are_refused() {
    for &class in ScrubClass::ALL {
        let json = serde_json::to_string(&class).unwrap();
        assert_eq!(serde_json::from_str::<ScrubClass>(&json).unwrap(), class);
        assert_eq!(class.to_string(), class.wire());
    }
    assert!(serde_json::from_str::<ScrubClass>("\"other\"").is_err());
}

#[test]
fn specific_classes_precede_the_broad_token_catch_all() {
    assert!(matches_pattern("*TOKEN*", "THROTTLE_TOKEN"));
    assert_eq!(
        scrub_class("THROTTLE_TOKEN"),
        Some(ScrubClass::ThrottleCredential)
    );
}

#[test]
fn invalid_patterns_never_match() {
    for pattern in ["", "*", "**", "lower_*", "MID*DLE", "SP ACE"] {
        assert!(!matches_pattern(pattern, "MID*DLE"), "{pattern}");
    }
}

#[test]
fn a_setting_may_add_patterns_but_cannot_drop_any_default() {
    let defaults: Vec<String> = TOOLS_ENV_SCRUB_KEYS
        .iter()
        .map(|key| key.pattern.into())
        .collect();
    assert_eq!(additions_from_setting(&defaults), Ok(Vec::new()));
    let mut extended = defaults.clone();
    extended.push("CUSTOM_*".into());
    assert_eq!(
        additions_from_setting(&extended),
        Ok(vec!["CUSTOM_*".into()])
    );
    for omitted in TOOLS_ENV_SCRUB_KEYS {
        let reduced: Vec<String> = defaults
            .iter()
            .filter(|key| *key != omitted.pattern)
            .cloned()
            .collect();
        assert_eq!(
            additions_from_setting(&reduced),
            Err(ScrubKeysError::MissingDefault {
                pattern: omitted.pattern
            })
        );
    }
    extended.push("MID*DLE".into());
    assert_eq!(
        additions_from_setting(&extended),
        Err(ScrubKeysError::MalformedPattern)
    );
}

#[test]
fn the_ruling_s_names_are_scrubbed_with_their_class() {
    for (name, class) in SCRUBBED {
        assert_eq!(scrub_class(name), Some(*class), "{name}");
    }
}

#[test]
fn ordinary_names_pass() {
    for name in ORDINARY {
        assert_eq!(scrub_class(name), None, "{name}");
    }
}

#[test]
fn each_glob_form_binds_where_it_should_and_nowhere_else() {
    let exact = ScrubKey {
        pattern: "AWS_ACCESS_KEY_ID",
        class: ScrubClass::ProviderCredential,
    };
    assert!(exact.matches("aws_access_key_id"));
    assert!(!exact.matches("AWS_ACCESS_KEY_ID_X"));
    assert!(!exact.matches("X_AWS_ACCESS_KEY_ID"));
    let prefix = ScrubKey {
        pattern: "THROTTLE_*",
        class: ScrubClass::ThrottleCredential,
    };
    assert!(prefix.matches("THROTTLE_X"));
    assert!(!prefix.matches("NOT_THROTTLE_X"));
    let suffix = ScrubKey {
        pattern: "*_SOCK",
        class: ScrubClass::OwnerSocket,
    };
    assert!(suffix.matches("SSH_AUTH_SOCK"));
    assert!(!suffix.matches("SSH_AUTH_SOCKS_PROXY"));
    let infix = ScrubKey {
        pattern: "*GRANT*",
        class: ScrubClass::GrantToken,
    };
    assert!(infix.matches("A_GRANT_B"));
    assert!(infix.matches("GRANT"));
    assert!(!infix.matches("GRAN_T"));
}

#[test]
fn sabotage_an_empty_list_scrubs_nothing() {
    for (name, _) in SCRUBBED {
        assert_eq!(scrub_class_in(&[], name), None, "{name}");
    }
}

#[test]
fn the_pinned_registry_does_not_carry_the_proposal_yet() {
    // When a re-pinned copy carries the key, this goes red: compare the
    // registry's words with TOOLS_ENV_SCRUB_KEYS then, and retire the
    // proposal note instead of keeping two lists.
    // The amended copies are supersets of the verbatim ones, so neither the
    // registry nor this repository's amendments overlay carries the key.
    let values = contract_values::values();
    assert!(
        values.get(SCRUB_KEYS_KEY).is_none(),
        "the registry now carries {SCRUB_KEYS_KEY}"
    );
    let registry = contract_values::registry();
    assert!(
        !contract_values::all_keys(&registry).contains(SCRUB_KEYS_KEY),
        "the registry copy now carries {SCRUB_KEYS_KEY}"
    );
}

#[test]
fn the_fragment_default_and_executor_delegation_cannot_drift_from_the_contract() {
    // Read both source copies, rather than checking only donor settings copies.
    let contract = include_str!("../src/env_scrub.rs");
    let words: Vec<&str> = contract
        .lines()
        .filter_map(|line| line.trim().strip_prefix("ScrubKey::new(\""))
        .map(|line| line.split_once('"').expect("pattern end").0)
        .collect();
    let expected: Vec<&str> = TOOLS_ENV_SCRUB_KEYS.iter().map(|key| key.pattern).collect();
    assert_eq!(words, expected, "the contract source is the word set");

    let fragment: serde_json::Value = serde_json::from_str(include_str!(
        "../../hv-engine/settings/rocket-engine.settings.json"
    ))
    .unwrap();
    let entry = fragment["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["key"] == SCRUB_KEYS_KEY)
        .expect("registered default");
    assert_eq!(entry["owner"], "rocket");
    assert_eq!(entry["merge"], "set_union");
    assert_eq!(entry["default"], serde_json::json!(expected));

    let executor = include_str!("../../hv-node-runtime/src/tools/attempt.rs");
    let defaults = executor
        .split_once("pub const DEFAULT_SCRUB_KEYS:")
        .unwrap()
        .1
        .split_once("\n};")
        .unwrap()
        .0;
    assert!(
        defaults.contains("TOOLS_ENV_SCRUB_KEYS[at].pattern"),
        "derive every default"
    );
    assert!(!defaults.contains("\"*"), "no separate executor word set");
    let matcher = executor
        .split_once("pub fn scrubbed(key: &str, name: &str) -> bool {")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    assert_eq!(matcher.trim(), "matches_pattern(key, name)");
}
