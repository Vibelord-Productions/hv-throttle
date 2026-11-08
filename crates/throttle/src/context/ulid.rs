//! Canonical ULID minting for session and observation identity.
//!
//! Clock rule: the caller supplies `now_ms`; randomness is injected so tests
//! are deterministic. Output is the 26-char Crockford base32 form, lowercased
//! for storage (aliases and ULIDs share the case-insensitive, stored-lowercase
//! doctrine of the restore design §1).

use crate::context::types::ULID_ALPHABET;

/// Mint one ULID: 48-bit big-endian millisecond timestamp over 80 injected
/// random bits. `now_ms` values beyond 48 bits (year 10889) are truncated to
/// the low 48 bits rather than panicking; the registry never needs to
/// distinguish timestamps past that horizon.
pub fn new_ulid(now_ms: u64, rng: &mut dyn FnMut(&mut [u8])) -> String {
    let mut random = [0u8; 10];
    rng(&mut random);

    let ts = (now_ms & 0xFFFF_FFFF_FFFF) as u128;
    let mut value = ts << 80;
    for (i, b) in random.iter().enumerate() {
        value |= (*b as u128) << (8 * (9 - i));
    }

    // 26 output chars carry 130 bits; the leading char holds only the top
    // 3 bits, which is why every ULID starts with 0..=7.
    let mut out = String::with_capacity(26);
    for i in 0..26 {
        let shift = 125 - 5 * i;
        let idx = ((value >> shift) & 0x1f) as usize;
        out.push(ULID_ALPHABET[idx] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::types::validate_event_id;

    fn zero_rng() -> impl FnMut(&mut [u8]) {
        |buf: &mut [u8]| buf.fill(0)
    }

    /// Deterministic byte stream: a counter-based generator, seedable.
    fn counter_rng(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut state = seed;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state = state.wrapping_mul(167).wrapping_add(13);
                *b = state;
            }
        }
    }

    #[test]
    fn spec_vector_zero_is_all_zeros() {
        let mut rng = zero_rng();
        assert_eq!(new_ulid(0, &mut rng), "00000000000000000000000000");
    }

    #[test]
    fn timestamp_encodes_into_first_ten_chars() {
        let mut rng = zero_rng();
        assert_eq!(new_ulid(1, &mut rng), "00000000010000000000000000");
        // Max 48-bit timestamp is the spec ceiling 7ZZZZZZZZZ (lowercased).
        assert_eq!(
            new_ulid((1 << 48) - 1, &mut rng),
            "7zzzzzzzzz0000000000000000"
        );
        // Overflow truncates to the low 48 bits instead of panicking.
        assert_eq!(
            new_ulid(u64::MAX, &mut rng),
            new_ulid((1 << 48) - 1, &mut rng)
        );
    }

    #[test]
    fn random_bits_encode_into_last_sixteen_chars() {
        let mut one_bit = |buf: &mut [u8]| {
            buf.fill(0);
            if let Some(last) = buf.last_mut() {
                *last = 1;
            }
        };
        assert_eq!(new_ulid(0, &mut one_bit), "00000000000000000000000001");
    }

    #[test]
    fn length_and_alphabet_hold_across_inputs() {
        let mut rng = counter_rng(7);
        for i in 0..500u64 {
            let id = new_ulid(i * 977, &mut rng);
            assert_eq!(id.len(), 26);
            validate_event_id(&id).expect("minted ULID must satisfy the shape check");
            assert!(id.bytes().all(|b| ULID_ALPHABET.contains(&b)));
        }
    }

    #[test]
    fn lexicographic_order_follows_timestamp() {
        // Random tails differ arbitrarily; strictly increasing timestamps must
        // still order the strings, because the alphabet is ASCII-ordered.
        let mut rng = counter_rng(99);
        let mut prev = new_ulid(0, &mut rng);
        for step in 1..=1000u64 {
            let next = new_ulid(step, &mut rng);
            assert!(prev < next, "{prev} !< {next}");
            prev = next;
        }
    }

    #[test]
    fn deterministic_under_injected_rng() {
        let mut a = counter_rng(42);
        let mut b = counter_rng(42);
        for ts in [0u64, 1, 1_755_000_000_000, (1 << 48) - 1] {
            assert_eq!(new_ulid(ts, &mut a), new_ulid(ts, &mut b));
        }
        // Different seeds diverge in the random tail.
        let mut c = counter_rng(1);
        let mut d = counter_rng(2);
        let x = new_ulid(5, &mut c);
        let y = new_ulid(5, &mut d);
        assert_eq!(x[..10], y[..10]);
        assert_ne!(x[10..], y[10..]);
    }
}
