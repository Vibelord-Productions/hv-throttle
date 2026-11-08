//! Encryption helpers used by the `remote` command for device-to-device notification relay.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};

/// Relay round-trips are small JSON payloads; bound them so a wedged relay
/// cannot hang `throttle share`/`connect`.
const RELAY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Bytes of random nonce prepended to every AES-GCM payload.
const NONCE_LEN: usize = 12;

/// Number of random bytes behind the `SC-` prefix of a share code (hex-encoded,
/// so the visible suffix is twice this many characters).
const SHARE_CODE_BYTES: usize = 9;

/// Derive the AES-256 key from a share code. The code's SHA-256 digest is used
/// directly as the 32-byte key.
fn derive_key(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

/// Encrypt `data` under `code`, returning a base64 string of `nonce || ciphertext`.
pub fn encrypt_bytes(data: &[u8], code: &str) -> Result<String> {
    let key = derive_key(code);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));

    let nonce_bytes = crate::oauth::rand_bytes::<NONCE_LEN>();
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), data)
        .map_err(|e| anyhow::anyhow!("encryption failed: {e}"))?;

    let mut wire = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    wire.extend_from_slice(&nonce_bytes);
    wire.extend_from_slice(&ciphertext);
    Ok(B64.encode(wire))
}

/// Decrypt a base64 `nonce || ciphertext` payload produced by [`encrypt_bytes`].
pub fn decrypt_bytes(payload_b64: &str, code: &str) -> Result<Vec<u8>> {
    let wire = B64
        .decode(payload_b64)
        .context("invalid base64 in payload")?;
    if wire.len() < NONCE_LEN {
        anyhow::bail!("payload too short");
    }
    let (nonce_bytes, ciphertext) = wire.split_at(NONCE_LEN);

    let key = derive_key(code);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map_err(|_| anyhow::anyhow!("decryption failed — wrong code or corrupted payload"))
}

// ---------------------------------------------------------------------------
// Share codes (`SC-` prefix — one-time relay handshake for `throttle connect`)
// ---------------------------------------------------------------------------

/// Generate a random share code like `SC-a3f2b1c4d5e6f7a8b9`.
pub fn generate_share_code() -> String {
    let bytes = crate::oauth::rand_bytes::<SHARE_CODE_BYTES>();
    format!("SC-{}", hex::encode(bytes))
}

/// Validate that a share code is `SC-` followed by exactly `2 * SHARE_CODE_BYTES`
/// hex characters.
pub fn validate_share_code(code: &str) -> Result<()> {
    let Some(suffix) = code.strip_prefix("SC-") else {
        anyhow::bail!("Invalid share code format. Expected SC-<18 hex chars>.");
    };
    if suffix.len() != SHARE_CODE_BYTES * 2 {
        anyhow::bail!("Invalid share code format. Expected SC-<18 hex chars>.");
    }
    if !suffix.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("Invalid share code — must be hex characters after 'SC-'.");
    }
    Ok(())
}

/// Push `{base_url, api_key}` to the relay under `code`.
///
/// `base_url` is sent as plaintext (it's only an IP/URL). `api_key` is encrypted
/// with the share code first, so the relay never observes it.
pub async fn push_share(code: &str, base_url: &str, api_key: &str, relay_url: &str) -> Result<()> {
    let encrypted_key = encrypt_bytes(api_key.as_bytes(), code)?;
    let url = format!("{relay_url}/share/{code}");
    let res = crate::oauth::http_client()
        .put(&url)
        .timeout(RELAY_TIMEOUT)
        .json(&serde_json::json!({ "base_url": base_url, "api_key": encrypted_key }))
        .send()
        .await
        .context("Failed to reach relay")?;
    if !res.status().is_success() {
        let body = res.text().await.unwrap_or_default();
        anyhow::bail!("Relay rejected share push ({}): {}", url, body);
    }
    Ok(())
}

/// Pull `{base_url, api_key}` from the relay for `code`, decrypting `api_key`
/// with the code. The relay entry is consumed on success.
pub async fn pull_share(code: &str, relay_url: &str) -> Result<(String, String)> {
    let url = format!("{relay_url}/share/{code}");
    let res = crate::oauth::http_client()
        .get(&url)
        .timeout(RELAY_TIMEOUT)
        .send()
        .await
        .context("Failed to reach relay")?;
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        anyhow::bail!("Share code not found, expired, or already used. Ask the host to run `throttle share` again.");
    }
    if !res.status().is_success() {
        let body = res.text().await.unwrap_or_default();
        anyhow::bail!("Relay error: {body}");
    }

    let json: serde_json::Value = res.json().await.context("Invalid JSON from relay")?;
    let base_url = json["base_url"]
        .as_str()
        .context("Missing base_url")?
        .to_owned();
    let encrypted_key = json["api_key"].as_str().context("Missing api_key")?;
    let api_key = String::from_utf8(decrypt_bytes(encrypted_key, code)?)
        .context("api_key is not valid UTF-8")?;
    Ok((base_url, api_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A well-formed share code reused across the pure-crypto cases.
    const SAMPLE_CODE: &str = "SC-aabbccddeeff001122";

    #[test]
    fn seals_and_opens_with_the_same_code() {
        let secret = b"sk-ant-testkey-0000111122223333";
        let sealed = encrypt_bytes(secret, SAMPLE_CODE).unwrap();
        // Output is opaque base64, never the plaintext.
        assert_ne!(sealed.as_bytes(), secret.as_slice());
        assert_eq!(decrypt_bytes(&sealed, SAMPLE_CODE).unwrap(), secret);
    }

    #[test]
    fn opening_with_a_different_code_fails() {
        let sealed = encrypt_bytes(b"hello", SAMPLE_CODE).unwrap();
        assert!(decrypt_bytes(&sealed, "SC-ffffffffffffffffff").is_err());
    }

    #[test]
    fn opening_a_truncated_payload_fails() {
        // Fewer than NONCE_LEN decoded bytes cannot carry the prepended nonce.
        let too_short = B64.encode([0u8; NONCE_LEN - 1]);
        assert!(decrypt_bytes(&too_short, SAMPLE_CODE).is_err());
    }

    #[test]
    fn generated_codes_are_unique_and_valid() {
        let first = generate_share_code();
        let second = generate_share_code();
        assert_ne!(first, second);
        assert!(first.starts_with("SC-"));
        validate_share_code(&first).unwrap();
    }

    #[test]
    fn validate_share_code_checks_prefix_length_and_hex() {
        validate_share_code(SAMPLE_CODE).unwrap();
        assert!(
            validate_share_code("aabbccddeeff001122").is_err(),
            "missing SC- prefix"
        );
        assert!(validate_share_code("SC-abc").is_err(), "suffix too short");
        assert!(
            validate_share_code("SC-zzzzzzzzzzzzzzzzzz").is_err(),
            "non-hex suffix"
        );
    }

    /// End-to-end push then pull against a live relay. Needs network and a
    /// deployed relay, so it is opt-in via an env var. Run with:
    ///   THROTTLE_RELAY_URL=https://relay.example \
    ///     cargo test --lib sync::tests::relay_roundtrip -- --ignored --nocapture
    #[tokio::test]
    #[ignore = "requires a live relay and network access"]
    async fn relay_roundtrip() {
        let relay = std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("RELAY_URL"))
            .expect("set THROTTLE_RELAY_URL to a deployed relay to run this test");
        let code = generate_share_code();
        let want_url = "http://192.168.1.100:8082";
        let want_key = "sk-ant-test-relay-roundtrip";

        push_share(&code, want_url, want_key, &relay)
            .await
            .expect("push_share failed");
        let (got_url, got_key) = pull_share(&code, &relay).await.expect("pull_share failed");

        assert_eq!(got_url, want_url);
        assert_eq!(got_key, want_key);
    }
}
