//! The proposed contract prohibition `tools.env.scrub_keys` (PRD RKT-SF-8
//! "The scrub", RKT-SF-2; BEY-7555): its words are well formed, each class
//! the ruling names has words that catch real variable names, ordinary
//! variables pass, and the pinned registry copies do not carry the key yet,
//! so the proposal stays visible as one.

mod contract_values;

use std::collections::BTreeSet;

use hv_contracts::env_scrub::{
    SCRUB_KEYS_KEY, ScrubClass, ScrubKey, TOOLS_ENV_SCRUB_KEYS, is_well_formed, scrub_class,
    scrub_class_in,
};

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
];

/// Names a child needs and must keep.
const ORDINARY: &[&str] = &[
    "PATH",
    "HOME",
    "HYPER_HOME",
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
    "XDG_RUNTIME_DIR",
    "GITHUB_SHA",
    "GIT_AUTHOR_NAME",
    "CARGO_HOME",
    "RUST_BACKTRACE",
    "LANES_DEVICE",
    "HV_AGENT_BENIGN",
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
    for class in ScrubClass::ALL {
        assert!(
            TOOLS_ENV_SCRUB_KEYS.iter().any(|key| key.class == class),
            "{} has no word",
            class.as_str()
        );
    }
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
