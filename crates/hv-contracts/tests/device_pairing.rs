//! The pairing fact's one rule (hv_contracts::device_pairing), with a stand-in reader: the
//! file system is the caller's (hv-sys's read_private), never this crate's.

use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use hv_contracts::device_pairing::{
    CLAIM_OPEN_MAX_BYTES, CLAIM_OPEN_PATH, CLAIM_WINDOW_MAX_S, ClaimOpen, Liveness, NotLiveWord,
    NotOpenWord, PAIRED_MAX_BYTES, PAIRED_PATH, PairingReadFault, claim_open, claim_open_line,
    claim_open_path, liveness, paired_line, paired_path, parse_claim_open, parse_paired,
};

fn read_bytes(
    bytes: &'static [u8],
) -> impl FnOnce(&Path, &Path) -> Result<Option<Vec<u8>>, PairingReadFault> {
    move |_, _| Ok(Some(bytes.to_vec()))
}

#[test]
fn the_fact_lives_under_the_home_at_its_one_path() {
    assert_eq!(PAIRED_PATH, "state/hypervibe-service/devices/paired");
    assert_eq!(
        paired_path(Path::new("/home/p/.hyper")),
        PathBuf::from("/home/p/.hyper/state/hypervibe-service/devices/paired")
    );
    // The reader is handed the home and the relative path apart, never a joined path.
    let mut asked = None;
    let _ = liveness(Path::new("/home/p/.hyper"), |home, relative| {
        asked = Some((home.to_path_buf(), relative.to_path_buf()));
        Ok(None)
    });
    assert_eq!(
        asked,
        Some((
            PathBuf::from("/home/p/.hyper"),
            PathBuf::from("state/hypervibe-service/devices/paired")
        ))
    );
}

#[test]
fn a_live_line_reads_live_and_the_writers_line_reads_back() {
    assert_eq!(
        liveness(Path::new("/h"), read_bytes(b"paired 1 7\n")),
        Liveness::Live {
            devices: 1,
            revision: 7
        }
    );
    let two = NonZeroU64::new(2).expect("two");
    assert_eq!(paired_line(two, 0), "paired 2 0\n");
    for devices in [1, 3, u64::MAX] {
        let devices = NonZeroU64::new(devices).expect("nonzero");
        let line = paired_line(devices, u64::MAX);
        assert!(line.len() <= PAIRED_MAX_BYTES);
        assert_eq!(
            parse_paired(line.as_bytes()),
            Liveness::Live {
                devices: devices.get(),
                revision: u64::MAX
            },
            "the writer's line reads back live"
        );
    }
}

#[test]
fn absent_folder_and_unsafe_file_are_their_own_words() {
    assert_eq!(
        liveness(Path::new("/h"), |_, _| Ok(None)),
        Liveness::NotLive(NotLiveWord::Absent)
    );
    assert_eq!(
        liveness(Path::new("/h"), |_, _| Err(PairingReadFault::Folder)),
        Liveness::NotLive(NotLiveWord::Folder)
    );
    assert_eq!(
        liveness(Path::new("/h"), |_, _| Err(PairingReadFault::File)),
        Liveness::NotLive(NotLiveWord::UnsafeFile)
    );
    let words: Vec<&str> = [
        NotLiveWord::Absent,
        NotLiveWord::Folder,
        NotLiveWord::UnsafeFile,
        NotLiveWord::Form,
    ]
    .iter()
    .map(|word| word.word())
    .collect();
    assert_eq!(words, ["absent", "folder", "unsafe_file", "form"]);
}

#[test]
fn every_line_but_exactly_paired_n_revision_with_n_at_least_one_is_form() {
    let long = format!("paired 1 {}\n", "9".repeat(PAIRED_MAX_BYTES));
    for bytes in [
        &b"paired 0 7\n"[..],
        b"paired 1 7",
        b"paired 1 7\n\n",
        b"paired 1 7 \n",
        b"paired  1 7\n",
        b"paired 01 7\n",
        b"paired 1 07\n",
        b"paired +1 7\n",
        b"paired -1 7\n",
        b"paired 1\n",
        b"paired 1 7 8\n",
        b"Paired 1 7\n",
        b"paired 1 18446744073709551616\n",
        b"paired 1 7\r\n",
        b"",
        b"\xffpaired 1 7\n",
        long.as_bytes(),
    ] {
        assert_eq!(
            parse_paired(bytes),
            Liveness::NotLive(NotLiveWord::Form),
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn a_word_never_names_a_path() {
    for word in [
        NotLiveWord::Absent,
        NotLiveWord::Folder,
        NotLiveWord::UnsafeFile,
        NotLiveWord::Form,
    ] {
        let text = format!("{word} {word:?}");
        assert!(!text.contains('/'), "OBSERVED a path in {text:?}");
    }
    assert!(!Liveness::NotLive(NotLiveWord::Absent).is_live());
    assert!(
        Liveness::Live {
            devices: 1,
            revision: 1
        }
        .is_live()
    );
}

// The claim-open fact (row sd-claim-open-fact; lanes-relay's ask 6b99024e7897cc6e; integration's five points).

const NOW: u64 = 1_800_000_000;

#[test]
fn the_claim_open_fact_lives_beside_the_paired_fact_at_its_one_path() {
    assert_eq!(
        CLAIM_OPEN_PATH,
        "state/hypervibe-service/devices/claim-open"
    );
    assert_eq!(
        claim_open_path(Path::new("/home/p/.hyper")),
        PathBuf::from("/home/p/.hyper/state/hypervibe-service/devices/claim-open")
    );
    assert_eq!(CLAIM_WINDOW_MAX_S, 300);
    assert_eq!(
        CLAIM_OPEN_MAX_BYTES,
        "claim-open".len() + 1 + 20 + 1 + 20 + 1
    );
    let mut asked = None;
    let _ = claim_open(Path::new("/home/p/.hyper"), NOW, |home, relative| {
        asked = Some((home.to_path_buf(), relative.to_path_buf()));
        Ok(None)
    });
    assert_eq!(
        asked,
        Some((
            PathBuf::from("/home/p/.hyper"),
            PathBuf::from("state/hypervibe-service/devices/claim-open")
        ))
    );
}

#[test]
fn the_writers_claim_open_line_reads_back_open_within_the_window() {
    let line = claim_open_line(NOW + 120, 7);
    assert_eq!(line, format!("claim-open {} 7\n", NOW + 120));
    assert_eq!(
        parse_claim_open(line.as_bytes(), NOW),
        ClaimOpen::Open {
            expires: NOW + 120,
            revision: 7
        }
    );
}

#[test]
fn the_window_boundaries_read_expired_open_and_too_far() {
    let at = |expires: u64| parse_claim_open(claim_open_line(expires, 1).as_bytes(), NOW);
    assert_eq!(
        at(NOW),
        ClaimOpen::NotOpen(NotOpenWord::Expired),
        "now == expires"
    );
    assert_eq!(
        at(NOW - 1),
        ClaimOpen::NotOpen(NotOpenWord::Expired),
        "past"
    );
    assert_eq!(
        at(NOW + CLAIM_WINDOW_MAX_S),
        ClaimOpen::Open {
            expires: NOW + CLAIM_WINDOW_MAX_S,
            revision: 1
        },
        "expires - now == MAX"
    );
    assert_eq!(
        at(NOW + CLAIM_WINDOW_MAX_S + 1),
        ClaimOpen::NotOpen(NotOpenWord::TooFar),
        "expires - now == MAX + 1"
    );
}

#[test]
fn every_claim_open_line_but_the_exact_form_is_form() {
    let good = format!("claim-open {} 3\n", NOW + 10);
    let bad = [
        format!("claim-open 0{} 3\n", NOW + 10),
        format!("claim-open +{} 3\n", NOW + 10),
        format!("claim-open {} 3\nx", NOW + 10),
        format!("claim-open {} 3", NOW + 10),
        format!("claim-open {} 03\n", NOW + 10),
        format!("paired {} 3\n", NOW + 10),
        format!("claim-open {}  3\n", NOW + 10),
        format!("claim-open {} 3 4\n", NOW + 10),
        format!("claim-open {}\n", NOW + 10),
        "x".repeat(CLAIM_OPEN_MAX_BYTES + 1),
    ];
    assert!(matches!(
        parse_claim_open(good.as_bytes(), NOW),
        ClaimOpen::Open { .. }
    ));
    for line in bad {
        assert_eq!(
            parse_claim_open(line.as_bytes(), NOW),
            ClaimOpen::NotOpen(NotOpenWord::Form),
            "{line:?}"
        );
    }
}

#[test]
fn the_claim_open_words_are_closed_and_name_no_path() {
    let words: Vec<&str> = [
        NotOpenWord::Absent,
        NotOpenWord::Expired,
        NotOpenWord::TooFar,
        NotOpenWord::Folder,
        NotOpenWord::UnsafeFile,
        NotOpenWord::Form,
    ]
    .into_iter()
    .map(NotOpenWord::word)
    .collect();
    assert_eq!(
        words,
        [
            "absent",
            "expired",
            "too_far",
            "folder",
            "unsafe_file",
            "form"
        ]
    );
    assert_eq!(
        claim_open(Path::new("/h"), NOW, |_, _| Ok(None)),
        ClaimOpen::NotOpen(NotOpenWord::Absent)
    );
    assert_eq!(
        claim_open(Path::new("/h"), NOW, |_, _| Err(PairingReadFault::Folder)),
        ClaimOpen::NotOpen(NotOpenWord::Folder)
    );
    assert_eq!(
        claim_open(Path::new("/h"), NOW, |_, _| Err(PairingReadFault::File)),
        ClaimOpen::NotOpen(NotOpenWord::UnsafeFile)
    );
    let line = claim_open_line(NOW + 30, 9);
    assert_eq!(
        claim_open(Path::new("/h"), NOW, move |_, _| Ok(Some(
            line.into_bytes()
        ))),
        ClaimOpen::Open {
            expires: NOW + 30,
            revision: 9
        }
    );
}
