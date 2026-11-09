//! `usage_facts.catalog_revision`: its two stored forms and the reader that
//! accepts exactly those two (migration 0008).
//!
//! A fact records the catalogue revision its (provider, served_model) pair
//! was admitted against: hv-contracts' [`CatalogRevision`], a 52-bit digest,
//! stored as lower-case hex of its fixed width, [`CATALOG_REVISION_HEX_WIDTH`]
//! digits. A fact stored before 0008 was admitted against no catalogue and
//! carries the literal sentinel [`PRE_CATALOG`]; no revision is guessed for
//! it. `facts_catalog_revision_check` holds the column to exactly these two
//! forms in both dialects, and [`parse_catalog_revision`] is the same rule on
//! the read side: the sentinel never stands in for a malformed digest.
//!
//! The refusal at ingest of a pair the catalogue does not admit is the fact
//! writer's (the runtime lane's), not this module's.

use std::fmt;

use hv_contracts::ports::inference::CatalogRevision;

/// The sentinel of a fact stored before 0008.
pub const PRE_CATALOG: &str = "pre-catalog";

/// The bits of a [`CatalogRevision`]: the leading 52 bits of the catalogue
/// snapshot's SHA-256 (an integer JavaScript keeps exactly).
pub const CATALOG_REVISION_BITS: u32 = 52;

/// The stored width: 52 bits are exactly 13 hex digits.
pub const CATALOG_REVISION_HEX_WIDTH: usize = (CATALOG_REVISION_BITS / 4) as usize;

/// One stored `catalog_revision`, read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CatalogRevisionRef {
    /// The revision the fact's pair was admitted against.
    Revision(CatalogRevision),
    /// The fact was stored before 0008, against no catalogue.
    PreCatalog,
}

impl CatalogRevisionRef {
    /// The stored text: [`PRE_CATALOG`], or the revision as
    /// [`CATALOG_REVISION_HEX_WIDTH`] lower-case hex digits. `None` for a
    /// revision wider than [`CATALOG_REVISION_BITS`], which has no stored form.
    pub fn to_stored(self) -> Option<String> {
        match self {
            CatalogRevisionRef::PreCatalog => Some(PRE_CATALOG.to_owned()),
            CatalogRevisionRef::Revision(CatalogRevision(value)) => {
                if value >> CATALOG_REVISION_BITS != 0 {
                    return None;
                }
                Some(format!(
                    "{value:0width$x}",
                    width = CATALOG_REVISION_HEX_WIDTH
                ))
            }
        }
    }
}

/// A stored value that is neither form; the value as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Malformed(pub String);

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "catalog_revision {:?} is neither {CATALOG_REVISION_HEX_WIDTH} lower-case hex \
             digits nor {PRE_CATALOG:?}",
            self.0
        )
    }
}

impl std::error::Error for Malformed {}

/// Read a stored `catalog_revision`: exactly [`CATALOG_REVISION_HEX_WIDTH`]
/// lower-case hex digits, or exactly [`PRE_CATALOG`]. Anything else is
/// [`Malformed`]: upper case, another width, a sign, surrounding whitespace,
/// the empty string, the sentinel in another case or with anything around it.
pub fn parse_catalog_revision(stored: &str) -> Result<CatalogRevisionRef, Malformed> {
    if stored == PRE_CATALOG {
        return Ok(CatalogRevisionRef::PreCatalog);
    }
    let bytes = stored.as_bytes();
    if bytes.len() == CATALOG_REVISION_HEX_WIDTH
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        // 13 hex digits always fit 52 bits, so this cannot fail.
        if let Ok(value) = u64::from_str_radix(stored, 16) {
            return Ok(CatalogRevisionRef::Revision(CatalogRevision(value)));
        }
    }
    Err(Malformed(stored.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_width_is_the_digest_in_hex() {
        assert_eq!(CATALOG_REVISION_HEX_WIDTH, 13);
    }

    #[test]
    fn lower_case_hex_of_the_width_is_a_revision() {
        assert_eq!(
            parse_catalog_revision("0123456789abc"),
            Ok(CatalogRevisionRef::Revision(CatalogRevision(
                0x0000_1234_5678_9abc
            )))
        );
        assert_eq!(
            parse_catalog_revision("fffffffffffff"),
            Ok(CatalogRevisionRef::Revision(CatalogRevision(
                (1 << CATALOG_REVISION_BITS) - 1
            )))
        );
        assert_eq!(
            parse_catalog_revision("0000000000001"),
            Ok(CatalogRevisionRef::Revision(CatalogRevision(1)))
        );
    }

    #[test]
    fn the_sentinel_is_pre_catalog() {
        assert_eq!(
            parse_catalog_revision("pre-catalog"),
            Ok(CatalogRevisionRef::PreCatalog)
        );
    }

    #[test]
    fn upper_case_is_refused() {
        for stored in ["0123456789ABC", "0123456789abC", "FFFFFFFFFFFFF"] {
            assert_eq!(
                parse_catalog_revision(stored),
                Err(Malformed(stored.to_owned())),
                "{stored:?}"
            );
        }
    }

    #[test]
    fn another_width_is_refused() {
        for stored in [
            "",
            "0",
            "0123456789ab",
            "0123456789abcd",
            "0123456789abcdef",
            &"a".repeat(64),
        ] {
            assert_eq!(
                parse_catalog_revision(stored),
                Err(Malformed(stored.to_owned())),
                "{stored:?}"
            );
        }
    }

    #[test]
    fn whitespace_signs_and_other_characters_are_refused() {
        for stored in [
            "pre-catalog ",
            " pre-catalog",
            "pre-catalog\n",
            "PRE-CATALOG",
            "pre_catalog",
            " 0123456789ab",
            "0123456789ab ",
            "+0123456789ab",
            "-0123456789ab",
            "0123456789abg",
            "0x0123456789a",
            "0123456789abé",
            "0123456789abc\0",
            "0123456789ab\0c",
        ] {
            assert_eq!(
                parse_catalog_revision(stored),
                Err(Malformed(stored.to_owned())),
                "{stored:?}"
            );
        }
    }

    #[test]
    fn the_stored_form_round_trips() {
        for stored in [
            "0123456789abc",
            "0000000000000",
            "fffffffffffff",
            PRE_CATALOG,
        ] {
            let read = parse_catalog_revision(stored).expect("a stored form");
            assert_eq!(read.to_stored().as_deref(), Some(stored));
        }
        assert_eq!(
            CatalogRevisionRef::Revision(CatalogRevision(1 << CATALOG_REVISION_BITS)).to_stored(),
            None,
            "a revision wider than 52 bits has no stored form"
        );
    }
}
