//! Generated word-triple aliases (restore design §1).
//!
//! The curated list ships embedded and versioned; minting is generate-check-
//! retry against the catalog (sessions plus permanent tombstones), and every
//! constituent word must be globally fresh so that single-word resolution
//! stays unambiguous. Randomness is injected; no clock is needed.

use std::sync::OnceLock;

/// Bumped only when `wordlist.txt` changes; stored beside minted aliases so
/// old aliases survive future list revisions.
pub const WORDLIST_VERSION: u32 = 1;

const WORDLIST_RAW: &str = include_str!("wordlist.txt");

static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();

/// The parsed word list: comment (`#`) and blank lines stripped, order as
/// shipped. The list's invariants are bound by tests, not re-checked at
/// runtime.
pub fn words() -> &'static [&'static str] {
    WORDS
        .get_or_init(|| {
            WORDLIST_RAW
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect()
        })
        .as_slice()
}

/// Uniqueness authority the minter checks against. Implementations query the
/// registry (active aliases, custom names, and permanent tombstones).
pub trait AliasCatalog {
    /// Is the full `a-b-c` candidate already taken (active or tombstoned)?
    fn is_taken(&self, candidate: &str) -> Result<bool, String>;
    /// Would this single word collide with any existing alias's words,
    /// making any-word resolution ambiguous?
    fn word_conflicts(&self, word: &str) -> Result<bool, String>;
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AliasMintError {
    /// Every attempt collided; the caller decides whether to retry with a
    /// larger budget or surface the failure.
    Exhausted { attempts: u32 },
    /// The catalog itself failed; minting must not proceed on unknown state.
    Catalog(String),
}

impl std::fmt::Display for AliasMintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AliasMintError::Exhausted { attempts } => {
                write!(f, "alias minting exhausted after {attempts} attempts")
            }
            AliasMintError::Catalog(e) => write!(f, "alias catalog error: {e}"),
        }
    }
}

impl std::error::Error for AliasMintError {}

/// Draw a uniform index below `bound` by rejection sampling over the masked
/// 32-bit draw, so no modulo bias enters the alias distribution.
fn draw_index(rng: &mut dyn FnMut(&mut [u8]), bound: usize) -> usize {
    debug_assert!(bound > 0 && bound <= u32::MAX as usize);
    // For bound == 1 the mask is 0 and the single draw is always 0.
    let mask = (bound as u32).next_power_of_two().wrapping_sub(1);
    loop {
        let mut buf = [0u8; 4];
        rng(&mut buf);
        let v = u32::from_be_bytes(buf) & mask;
        if (v as usize) < bound {
            return v as usize;
        }
    }
}

/// Mint a fresh three-word alias (`gold-fish-tank` shape): three distinct
/// list words joined with `-`, accepted only when the whole alias is untaken
/// AND each word is conflict-free. Retries with fresh randomness up to
/// `max_attempts` times.
pub fn mint_alias(
    catalog: &dyn AliasCatalog,
    rng: &mut dyn FnMut(&mut [u8]),
    max_attempts: u32,
) -> Result<String, AliasMintError> {
    let list = words();
    if list.len() < 3 {
        return Err(AliasMintError::Catalog(
            "embedded wordlist has fewer than 3 words".to_string(),
        ));
    }
    for _ in 0..max_attempts {
        let mut picks: [usize; 3] = [0; 3];
        let mut chosen = 0;
        while chosen < 3 {
            let idx = draw_index(rng, list.len());
            if picks[..chosen].contains(&idx) {
                continue;
            }
            picks[chosen] = idx;
            chosen += 1;
        }
        let triple = [list[picks[0]], list[picks[1]], list[picks[2]]];
        let candidate = triple.join("-");
        let mut conflict = catalog
            .is_taken(&candidate)
            .map_err(AliasMintError::Catalog)?;
        if !conflict {
            for word in triple {
                if catalog
                    .word_conflicts(word)
                    .map_err(AliasMintError::Catalog)?
                {
                    conflict = true;
                    break;
                }
            }
        }
        if !conflict {
            return Ok(candidate);
        }
    }
    Err(AliasMintError::Exhausted {
        attempts: max_attempts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashSet;

    fn counter_rng(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut state = seed;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state = state.wrapping_mul(167).wrapping_add(13);
                *b = state;
            }
        }
    }

    /// Fake catalog over in-memory sets, recording every query.
    #[derive(Default)]
    struct FakeCatalog {
        taken: HashSet<String>,
        conflicting_words: HashSet<String>,
        fail: bool,
        queries: RefCell<u32>,
    }

    impl AliasCatalog for FakeCatalog {
        fn is_taken(&self, candidate: &str) -> Result<bool, String> {
            *self.queries.borrow_mut() += 1;
            if self.fail {
                return Err("db closed".to_string());
            }
            Ok(self.taken.contains(candidate))
        }

        fn word_conflicts(&self, word: &str) -> Result<bool, String> {
            if self.fail {
                return Err("db closed".to_string());
            }
            Ok(self.conflicting_words.contains(word))
        }
    }

    #[test]
    fn mints_three_distinct_words_joined_by_dash() {
        let catalog = FakeCatalog::default();
        let mut rng = counter_rng(3);
        let alias = mint_alias(&catalog, &mut rng, 8).unwrap();
        let parts: Vec<&str> = alias.split('-').collect();
        assert_eq!(parts.len(), 3);
        let distinct: HashSet<&&str> = parts.iter().collect();
        assert_eq!(distinct.len(), 3, "words must be distinct: {alias}");
        for p in &parts {
            assert!(words().contains(p), "{p} not in the wordlist");
        }
    }

    #[test]
    fn deterministic_under_injected_rng() {
        let catalog = FakeCatalog::default();
        let mut a = counter_rng(11);
        let mut b = counter_rng(11);
        assert_eq!(
            mint_alias(&catalog, &mut a, 8).unwrap(),
            mint_alias(&catalog, &mut b, 8).unwrap()
        );
        let mut c = counter_rng(12);
        assert_ne!(
            mint_alias(&catalog, &mut a, 8).unwrap(),
            mint_alias(&catalog, &mut c, 8).unwrap()
        );
    }

    #[test]
    fn retries_past_taken_full_alias() {
        // Learn what seed 5 mints first, then poison exactly that alias:
        // the second run must land on a different candidate.
        let empty = FakeCatalog::default();
        let mut probe = counter_rng(5);
        let first = mint_alias(&empty, &mut probe, 8).unwrap();

        let mut catalog = FakeCatalog::default();
        catalog.taken.insert(first.clone());
        let mut rng = counter_rng(5);
        let minted = mint_alias(&catalog, &mut rng, 8).unwrap();
        assert_ne!(minted, first);
        assert!(*catalog.queries.borrow() >= 2, "must have retried");
    }

    #[test]
    fn retries_past_word_conflicts() {
        let empty = FakeCatalog::default();
        let mut probe = counter_rng(9);
        let first = mint_alias(&empty, &mut probe, 8).unwrap();
        let poisoned_word = first.split('-').next().unwrap().to_string();

        let mut catalog = FakeCatalog::default();
        catalog.conflicting_words.insert(poisoned_word.clone());
        let mut rng = counter_rng(9);
        let minted = mint_alias(&catalog, &mut rng, 16).unwrap();
        assert!(
            !minted.split('-').any(|w| w == poisoned_word),
            "{minted} reuses conflicting word {poisoned_word}"
        );
    }

    #[test]
    fn exhausts_when_everything_is_taken() {
        let catalog = FakeCatalog {
            conflicting_words: words().iter().map(|w| w.to_string()).collect(),
            ..FakeCatalog::default()
        };
        let mut rng = counter_rng(1);
        assert_eq!(
            mint_alias(&catalog, &mut rng, 4),
            Err(AliasMintError::Exhausted { attempts: 4 })
        );
    }

    #[test]
    fn catalog_errors_propagate() {
        let catalog = FakeCatalog {
            fail: true,
            ..FakeCatalog::default()
        };
        let mut rng = counter_rng(1);
        assert_eq!(
            mint_alias(&catalog, &mut rng, 4),
            Err(AliasMintError::Catalog("db closed".to_string()))
        );
    }

    // ---- wordlist property tests: these BIND the shipped list contract ----

    #[test]
    fn wordlist_is_large_unique_lowercase_and_bounded() {
        let list = words();
        assert!(list.len() >= 1800, "only {} words", list.len());
        let set: HashSet<&&str> = list.iter().collect();
        assert_eq!(set.len(), list.len(), "duplicate words");
        for w in list {
            assert!(
                (3..=8).contains(&w.len()),
                "{w} violates the 3..=8 length bound"
            );
            assert!(
                w.bytes().all(|b| b.is_ascii_lowercase()),
                "{w} is not lowercase [a-z]"
            );
        }
    }

    #[test]
    fn no_word_is_another_word_plus_s() {
        let list = words();
        let set: HashSet<&str> = list.iter().copied().collect();
        for w in list {
            if let Some(stem) = w.strip_suffix('s') {
                assert!(!set.contains(stem), "{w} is the plural of list word {stem}");
            }
        }
    }

    fn levenshtein(a: &str, b: &str) -> usize {
        let b_len = b.chars().count();
        let mut prev: Vec<usize> = (0..=b_len).collect();
        for (i, ca) in a.chars().enumerate() {
            let mut cur = vec![i + 1];
            for (j, cb) in b.chars().enumerate() {
                let sub = prev[j] + usize::from(ca != cb);
                cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
            }
            prev = cur;
        }
        prev[b_len]
    }

    #[test]
    fn short_same_length_pairs_keep_edit_distance_two() {
        // Full pairwise scan over words of length <= 5: the confusability
        // floor the list was built to (the what3words lesson).
        let mut by_len: Vec<Vec<&str>> = vec![Vec::new(); 6];
        for w in words() {
            if w.len() <= 5 {
                by_len[w.len()].push(w);
            }
        }
        for group in &by_len {
            for i in 0..group.len() {
                for j in (i + 1)..group.len() {
                    let d = levenshtein(group[i], group[j]);
                    assert!(
                        d >= 2,
                        "{} and {} are edit distance {d}",
                        group[i],
                        group[j]
                    );
                }
            }
        }
    }

    #[test]
    fn wordlist_version_is_pinned() {
        assert_eq!(WORDLIST_VERSION, 1);
        // The shipped header records the same version the code pins.
        assert!(
            WORDLIST_RAW.lines().any(|l| l.trim() == "# version: 1"),
            "wordlist header must carry the pinned version"
        );
    }
}
