//! The envelope vault port (`hv_contracts::ports::secrets`): the closed
//! kinds and providers against migration 0034's CHECKs, the row-identity
//! binding of custody version 1 pinned byte for byte, the scopes a value may
//! leave custody for, renderings that never carry a value, KEK sources that
//! take names and refuse inline key material (with a sabotage leg), and a
//! source scan that the port does no I/O and reads no clock (with a sabotage
//! leg). The custody rules themselves (fresh keys, AEAD, rotation without
//! opening) are proven against the implementation in `throttle-platform`'s
//! `custody` tests.

use std::fs;
use std::path::Path;

use hv_contracts::model::WireEnum;
use hv_contracts::ports::secrets::{
    AAD_PREFIX, AAD_SEPARATOR, AadLayer, BindingId, CUSTODY_VERSION, DEK_LAYER_LABEL, KekId,
    KekSource, KekSourceKind, KekSourceRefusal, NONCE_LEN, OpenScope, REDACTED, SealedSecret,
    SecretBinding, SecretKind, SecretPlaintext, SecretProvider, SecretVaultPort, VaultRefusal,
    WipedSecret, is_kek_hex,
};
use sha2::{Digest, Sha256};

fn binding(provider: SecretProvider) -> SecretBinding {
    SecretBinding {
        deployment: BindingId([0x11; 16]),
        organization: BindingId([0x22; 16]),
        connection: BindingId([0x33; 16]),
        user: BindingId([0x44; 16]),
        provider,
    }
}

/// The quoted values of `column IN (...)` inside `block`.
fn check_values(block: &str, column: &str) -> Vec<String> {
    let needle = format!("{column} IN (");
    let start = block
        .find(&needle)
        .unwrap_or_else(|| panic!("no CHECK on {column}"))
        + needle.len();
    let end = start + block[start..].find(')').expect("the CHECK closes");
    block[start..end]
        .split(',')
        .map(|value| value.trim().trim_matches('\'').to_owned())
        .collect()
}

#[test]
fn kinds_and_providers_are_the_0034_check_vocabularies() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../throttle-platform/migrations/0034_integrations.sql");
    let sql = fs::read_to_string(path).expect("read migration 0034");
    let start = sql
        .find("CREATE TABLE integrations.secrets (")
        .expect("0034 creates integrations.secrets");
    let table = &sql[start..];
    let table = &table[..table.find("\n);").expect("the table closes")];
    let kinds: Vec<String> = SecretKind::ALL
        .iter()
        .map(|kind| kind.wire().to_owned())
        .collect();
    let providers: Vec<String> = SecretProvider::ALL
        .iter()
        .map(|provider| provider.wire().to_owned())
        .collect();
    assert_eq!(kinds, check_values(table, "kind"));
    assert_eq!(providers, check_values(table, "provider"));
    let version = format!("custody_version  smallint    NOT NULL DEFAULT {CUSTODY_VERSION},");
    assert!(
        table.contains(&version),
        "every row 0034 writes is custody version {CUSTODY_VERSION}"
    );
}

#[test]
fn the_wire_spellings_are_frozen_and_an_unknown_one_is_refused() {
    for (kind, wire) in [
        (SecretKind::OauthRefreshToken, "\"oauth_refresh_token\""),
        (
            SecretKind::OauthAccessTokenLonglived,
            "\"oauth_access_token_longlived\"",
        ),
    ] {
        assert_eq!(serde_json::to_string(&kind).unwrap(), wire);
        assert_eq!(serde_json::from_str::<SecretKind>(wire).unwrap(), kind);
    }
    for (scope, wire) in [
        (OpenScope::ProviderExchange, "provider_exchange"),
        (OpenScope::ProviderRevoke, "provider_revoke"),
        (OpenScope::LeaseValue, "lease_value"),
    ] {
        assert_eq!(scope.wire(), wire);
        assert_eq!(OpenScope::from_wire(wire), Some(scope));
    }
    assert!(serde_json::from_str::<SecretKind>("\"api_key\"").is_err());
    assert!(serde_json::from_str::<SecretProvider>("\"slack\"").is_err());
    assert_eq!(SecretKind::from_wire("oauth_refresh_token "), None);
}

#[test]
fn the_binding_is_custody_version_1_byte_for_byte() {
    let google = binding(SecretProvider::Google);
    let mut dek = Vec::new();
    dek.extend_from_slice(b"throttle.integration.v1");
    dek.push(0x1f);
    for byte in [0x11, 0x22, 0x33, 0x44] {
        dek.extend_from_slice(&[byte; 16]);
    }
    dek.extend_from_slice(b"google");
    dek.push(0x1f);
    dek.extend_from_slice(b"dek");
    assert_eq!(google.aad(AadLayer::Dek), dek);
    assert_eq!(AAD_PREFIX, b"throttle.integration.v1");
    assert_eq!(AAD_SEPARATOR, 0x1f);
    assert_eq!(DEK_LAYER_LABEL, b"dek");

    // Golden digests: SHA-256 of each layer's bytes, computed outside Rust.
    let golden = [
        (
            SecretProvider::Google,
            AadLayer::Dek,
            98,
            "f023d141fa8bcfbf19091bd98d40d4d97e46374062c2ce4b3dd0fb663c40ae6e",
        ),
        (
            SecretProvider::Google,
            AadLayer::Value(SecretKind::OauthRefreshToken),
            108,
            "561d79ebc080f61a1fb3b75841be81e48d53c12c09bff0a10af8341d71dc33c8",
        ),
        (
            SecretProvider::Google,
            AadLayer::Value(SecretKind::OauthAccessTokenLonglived),
            117,
            "e9f3554e1ba92ba7ca4d73d7f13e9a160471c5fe2ee4a8174ae5468fc13d5223",
        ),
        (
            SecretProvider::Linear,
            AadLayer::Value(SecretKind::OauthRefreshToken),
            108,
            "c69e02eb968a49b6d93ef6a33e2a5e7a215921f7d1b3b4ae59bbc06d6d158ca1",
        ),
    ];
    for (provider, layer, len, digest) in golden {
        let aad = binding(provider).aad(layer);
        assert_eq!(aad.len(), len, "{provider} {layer:?}");
        assert_eq!(
            hex::encode(Sha256::digest(aad.as_slice())),
            digest,
            "{provider} {layer:?}"
        );
    }
    // The stored digest is the value layer's.
    for kind in SecretKind::ALL.iter().copied() {
        let value: [u8; 32] = Sha256::digest(google.aad(AadLayer::Value(kind))).into();
        assert_eq!(google.digest(kind), value);
    }
    assert_eq!(
        hex::encode(google.digest(SecretKind::OauthRefreshToken)),
        "561d79ebc080f61a1fb3b75841be81e48d53c12c09bff0a10af8341d71dc33c8"
    );
}

#[test]
fn every_identity_field_and_the_kind_is_bound() {
    let base = binding(SecretProvider::Google);
    let moved = [
        SecretBinding {
            deployment: BindingId([0x99; 16]),
            ..base.clone()
        },
        SecretBinding {
            organization: BindingId([0x99; 16]),
            ..base.clone()
        },
        SecretBinding {
            connection: BindingId([0x99; 16]),
            ..base.clone()
        },
        SecretBinding {
            user: BindingId([0x99; 16]),
            ..base.clone()
        },
        SecretBinding {
            provider: SecretProvider::Linear,
            ..base.clone()
        },
    ];
    for other in &moved {
        assert_ne!(other.aad(AadLayer::Dek), base.aad(AadLayer::Dek));
        for kind in SecretKind::ALL.iter().copied() {
            assert_ne!(other.digest(kind), base.digest(kind), "{other:?}");
        }
    }
    // The three layers never share bytes, and the kind changes the digest.
    let layers = [
        base.aad(AadLayer::Dek),
        base.aad(AadLayer::Value(SecretKind::OauthRefreshToken)),
        base.aad(AadLayer::Value(SecretKind::OauthAccessTokenLonglived)),
    ];
    assert_ne!(layers[0], layers[1]);
    assert_ne!(layers[0], layers[2]);
    assert_ne!(layers[1], layers[2]);
    assert_ne!(
        base.digest(SecretKind::OauthRefreshToken),
        base.digest(SecretKind::OauthAccessTokenLonglived)
    );
}

#[test]
fn a_refresh_token_never_leaves_custody_as_a_lease_value() {
    let matrix = [
        (
            OpenScope::ProviderExchange,
            SecretKind::OauthRefreshToken,
            true,
        ),
        (
            OpenScope::ProviderExchange,
            SecretKind::OauthAccessTokenLonglived,
            false,
        ),
        (
            OpenScope::ProviderRevoke,
            SecretKind::OauthRefreshToken,
            true,
        ),
        (
            OpenScope::ProviderRevoke,
            SecretKind::OauthAccessTokenLonglived,
            true,
        ),
        (OpenScope::LeaseValue, SecretKind::OauthRefreshToken, false),
        (
            OpenScope::LeaseValue,
            SecretKind::OauthAccessTokenLonglived,
            true,
        ),
    ];
    assert_eq!(
        matrix.len(),
        OpenScope::ALL.len() * SecretKind::ALL.len(),
        "the matrix covers every pair"
    );
    for (scope, kind, admitted) in matrix {
        assert_eq!(scope.admits(kind), admitted, "{scope} {kind}");
    }
}

#[test]
fn a_value_is_never_rendered() {
    const CANARY: &[u8] = b"CANARY-REFRESH-1//0gXyZ";
    let plaintext = SecretPlaintext::new(CANARY.to_vec());
    assert_eq!(format!("{plaintext:?}"), REDACTED);
    assert_eq!(plaintext.expose(), CANARY);
    assert_eq!(plaintext.byte_len(), CANARY.len());

    let sealed = SealedSecret {
        kind: SecretKind::OauthRefreshToken,
        kek_id: KekId::new("k1").unwrap(),
        dek_nonce: [7; NONCE_LEN],
        dek_wrapped: vec![0xd1; 48],
        secret_nonce: [8; NONCE_LEN],
        ciphertext: CANARY.to_vec(),
        aad_digest: [9; 32],
    };
    let rendered = format!("{sealed:?}");
    assert!(!rendered.contains("CANARY"), "{rendered}");
    assert!(
        !rendered.contains(&format!("{:?}", sealed.ciphertext)),
        "{rendered}"
    );
    assert!(
        !rendered.contains("209"),
        "the wrapped DEK bytes: {rendered}"
    );
    assert!(rendered.contains("k1") && rendered.contains("OauthRefreshToken"));

    let wiped = sealed.into_wiped();
    assert_eq!(
        wiped,
        WipedSecret {
            kind: SecretKind::OauthRefreshToken,
            kek_id: KekId::new("k1").unwrap(),
            aad_digest: [9; 32],
        }
    );
}

#[test]
fn a_kek_id_is_not_blank() {
    assert_eq!(KekId::new("k1").unwrap().as_str(), "k1");
    assert_eq!(KekId::new("k1").unwrap().to_string(), "k1");
    for blank in ["", " ", "\t\n"] {
        assert!(KekId::new(blank).is_err(), "{blank:?}");
    }
}

#[test]
fn kek_sources_take_names() {
    for name in [
        "THROTTLE_RC_INTEGRATIONS_KEK_K1",
        "RC_FIXTURE_KEK_HEX_OK_7f3a",
        "THROTTLE_RC_W6_KEK_K1_0123456789abcdef0123456789abcdef",
        "_K",
    ] {
        let source = KekSource::environment(name).unwrap();
        assert_eq!(source.kind(), KekSourceKind::Environment);
        assert_eq!(source.name(), name);
    }
    for id in [
        "integrations.kek.k1",
        "database.app",
        "oidc.web_client_secret",
        "kek-1",
    ] {
        let source = KekSource::credential(id).unwrap();
        assert_eq!(source.kind(), KekSourceKind::Credential);
        assert_eq!(source.name(), id);
    }
    let long = "K".repeat(256);
    for (name, refusal) in [
        ("", KekSourceRefusal::Blank),
        ("   ", KekSourceRefusal::Blank),
        ("1KEK", KekSourceRefusal::NotAName),
        ("MY KEK", KekSourceRefusal::NotAName),
        ("MY-KEK", KekSourceRefusal::NotAName),
        ("KEK=K1", KekSourceRefusal::NotAName),
        (" KEK", KekSourceRefusal::NotAName),
        (long.as_str(), KekSourceRefusal::NotAName),
    ] {
        assert_eq!(KekSource::environment(name), Err(refusal), "{name:?}");
    }
    for (id, refusal) in [
        ("", KekSourceRefusal::Blank),
        (".kek", KekSourceRefusal::NotAName),
        ("..", KekSourceRefusal::NotAName),
        ("a/b", KekSourceRefusal::NotAName),
        ("a b", KekSourceRefusal::NotAName),
    ] {
        assert_eq!(KekSource::credential(id), Err(refusal), "{id:?}");
    }
}

/// What a configuration might carry where a KEK's name belongs: the key's
/// own bytes in the one form a KEK takes in configuration.
fn inline_values() -> Vec<String> {
    let lower = "ab".repeat(32);
    vec![
        lower.to_uppercase(),
        format!("  {lower}\n"),
        "0".repeat(64),
        "f0".repeat(32),
        lower,
    ]
}

/// What is wrong with `parse` as a KEK-source parser: every inline value must
/// be refused as [`KekSourceRefusal::InlineKey`], and no refusal may repeat
/// the value. The problems name lengths, never the values.
fn inline_value_problems(parse: &dyn Fn(&str) -> Result<String, KekSourceRefusal>) -> Vec<String> {
    let mut problems = Vec::new();
    for value in inline_values() {
        match parse(value.as_str()) {
            Ok(_) => problems.push(format!("accepted {} bytes of key material", value.len())),
            Err(refusal) => {
                let rendered = format!("{refusal} {refusal:?}");
                if rendered.contains(value.trim()) {
                    problems.push("the refusal repeats the value".to_owned());
                }
                if refusal != KekSourceRefusal::InlineKey {
                    problems.push(format!(
                        "refused as {refusal:?}, not as inline key material"
                    ));
                }
            }
        }
    }
    problems
}

#[test]
fn an_inline_kek_value_is_refused_from_either_source() {
    let environment = |text: &str| KekSource::environment(text).map(|s| s.name().to_owned());
    let credential = |text: &str| KekSource::credential(text).map(|s| s.name().to_owned());
    assert_eq!(inline_value_problems(&environment), Vec::<String>::new());
    assert_eq!(inline_value_problems(&credential), Vec::<String>::new());
    for value in inline_values() {
        assert!(is_kek_hex(&value), "every fixture is key-shaped");
    }
    // A name that merely contains hex digits is still a name.
    assert!(!is_kek_hex(
        "THROTTLE_RC_W6_KEK_K1_0123456789abcdef0123456789abcdef"
    ));
    assert!(!is_kek_hex(&"ab".repeat(31)));
    assert!(!is_kek_hex(&"ab".repeat(33)));
}

#[test]
fn the_inline_value_detector_catches_a_parser_that_takes_values() {
    // Sabotage: a parser that accepts whatever it is given, the shape of a
    // configuration field that reads the key inline.
    let takes_values = |text: &str| -> Result<String, KekSourceRefusal> { Ok(text.to_owned()) };
    assert_eq!(
        inline_value_problems(&takes_values).len(),
        inline_values().len()
    );
    // A parser that refuses for the wrong reason is caught too.
    let wrong_reason =
        |_: &str| -> Result<String, KekSourceRefusal> { Err(KekSourceRefusal::NotAName) };
    assert_eq!(
        inline_value_problems(&wrong_reason).len(),
        inline_values().len()
    );
}

/// Names the port's source must not contain: I/O, processes, randomness and
/// clocks belong to the implementation.
const IO_OR_CLOCK: &[&str] = &[
    "std::fs",
    "std::net",
    "std::env",
    "std::process",
    "std::time",
    "std::io",
    "SystemTime",
    "Instant::",
    "tokio",
    "getrandom",
];

fn io_or_clock(source: &str) -> Vec<&'static str> {
    IO_OR_CLOCK
        .iter()
        .copied()
        .filter(|name| source.contains(name))
        .collect()
}

/// The names of the methods declared in `trait <name> { ... }` of `source`.
fn trait_methods(source: &str, name: &str) -> Vec<String> {
    let header = format!("pub trait {name} {{");
    let start = source
        .find(&header)
        .unwrap_or_else(|| panic!("no trait {name}"));
    let body = &source[start + header.len()..];
    let end = body.find("\n}").expect("the trait ends");
    body[..end]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("fn "))
        .filter_map(|rest| rest.split('(').next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_port_does_no_io_and_reads_no_clock() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ports/secrets.rs");
    let source = fs::read_to_string(path).expect("read the port source");
    assert_eq!(io_or_clock(&source), Vec::<&str>::new());
    assert_eq!(
        trait_methods(&source, "SecretVaultPort"),
        ["seal", "open", "rotate_kek", "wipe"]
    );
}

#[test]
fn the_io_detector_catches_a_planted_clock_and_file_read() {
    let planted =
        "use std::time::SystemTime;\nfn key() -> Vec<u8> { std::fs::read(\"kek\").unwrap() }\n";
    assert_eq!(io_or_clock(planted), ["std::fs", "std::time", "SystemTime"]);
}

/// A stand-in vault with no cryptography: it exercises the port's shape and
/// its provided `wipe`, and keeps the scope and binding rules the way every
/// implementation must. The real envelope is proven in `throttle-platform`.
struct Plain;

impl SecretVaultPort for Plain {
    fn seal(
        &self,
        kind: SecretKind,
        binding: &SecretBinding,
        plaintext: &SecretPlaintext,
    ) -> Result<SealedSecret, VaultRefusal> {
        Ok(SealedSecret {
            kind,
            kek_id: KekId::new("plain").unwrap(),
            dek_nonce: [0; NONCE_LEN],
            dek_wrapped: Vec::new(),
            secret_nonce: [0; NONCE_LEN],
            ciphertext: plaintext.expose().to_vec(),
            aad_digest: binding.digest(kind),
        })
    }

    fn open(
        &self,
        binding: &SecretBinding,
        sealed: &SealedSecret,
        scope: OpenScope,
    ) -> Result<SecretPlaintext, VaultRefusal> {
        if !scope.admits(sealed.kind) {
            return Err(VaultRefusal::ScopeRefused {
                kind: sealed.kind,
                scope,
            });
        }
        if sealed.aad_digest != binding.digest(sealed.kind) {
            return Err(VaultRefusal::Binding);
        }
        Ok(SecretPlaintext::new(sealed.ciphertext.clone()))
    }

    fn rotate_kek(
        &self,
        _binding: &SecretBinding,
        sealed: &SealedSecret,
        to: &KekId,
    ) -> Result<SealedSecret, VaultRefusal> {
        Ok(SealedSecret {
            kek_id: to.clone(),
            ..sealed.clone()
        })
    }
}

#[test]
fn a_vault_is_a_trait_object_and_wipes_by_default() {
    let vault: &dyn SecretVaultPort = &Plain;
    let google = binding(SecretProvider::Google);
    let sealed = vault
        .seal(
            SecretKind::OauthRefreshToken,
            &google,
            &SecretPlaintext::new(b"fixture-refresh".to_vec()),
        )
        .unwrap();
    let opened = vault
        .open(&google, &sealed, OpenScope::ProviderExchange)
        .unwrap();
    assert_eq!(opened.expose(), b"fixture-refresh");

    let refused = vault
        .open(&google, &sealed, OpenScope::LeaseValue)
        .unwrap_err();
    assert_eq!(
        refused,
        VaultRefusal::ScopeRefused {
            kind: SecretKind::OauthRefreshToken,
            scope: OpenScope::LeaseValue,
        }
    );
    assert_eq!(
        refused.to_string(),
        "oauth_refresh_token does not leave custody for lease_value"
    );
    assert_eq!(
        vault
            .open(
                &binding(SecretProvider::Linear),
                &sealed,
                OpenScope::ProviderRevoke
            )
            .unwrap_err(),
        VaultRefusal::Binding
    );

    let to = KekId::new("k2").unwrap();
    let moved = vault.rotate_kek(&google, &sealed, &to).unwrap();
    assert_eq!(moved.kek_id, to);
    let wiped = vault.wipe(moved);
    assert_eq!(wiped.kek_id, to);
    assert_eq!(
        wiped.aad_digest,
        google.digest(SecretKind::OauthRefreshToken)
    );
    assert_eq!(
        VaultRefusal::UnknownKek { kek: to }.to_string(),
        "no configured KEK is named k2"
    );
}
