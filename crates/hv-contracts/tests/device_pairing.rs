//! The pairing fact's one rule (hv_contracts::device_pairing), with a stand-in reader: the
//! file system is the caller's (hv-sys's read_private), never this crate's.

use std::path::{Path, PathBuf};

use hv_contracts::device_pairing::{
    Liveness, NotLiveWord, PAIRED_MAX_BYTES, PAIRED_PATH, PairingReadFault, liveness, paired_line,
    paired_path, parse_paired,
};

fn read_bytes(
    bytes: &'static [u8],
) -> impl FnOnce(&Path) -> Result<Option<Vec<u8>>, PairingReadFault> {
    move |_| Ok(Some(bytes.to_vec()))
}

#[test]
fn the_fact_lives_under_the_home_at_its_one_path() {
    assert_eq!(PAIRED_PATH, "state/hypervibe-service/devices/paired");
    assert_eq!(
        paired_path(Path::new("/home/p/.hyper")),
        PathBuf::from("/home/p/.hyper/state/hypervibe-service/devices/paired")
    );
    let mut asked = None;
    let _ = liveness(Path::new("/home/p/.hyper"), |path| {
        asked = Some(path.to_path_buf());
        Ok(None)
    });
    assert_eq!(asked, Some(paired_path(Path::new("/home/p/.hyper"))));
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
    assert_eq!(paired_line(2, 0), "paired 2 0\n");
    assert_eq!(
        parse_paired(paired_line(3, u64::MAX).as_bytes()),
        Liveness::Live {
            devices: 3,
            revision: u64::MAX
        }
    );
    assert!(paired_line(3, u64::MAX).len() <= PAIRED_MAX_BYTES);
}

#[test]
fn absent_folder_and_unsafe_file_are_their_own_words() {
    assert_eq!(
        liveness(Path::new("/h"), |_| Ok(None)),
        Liveness::NotLive(NotLiveWord::Absent)
    );
    assert_eq!(
        liveness(Path::new("/h"), |_| Err(PairingReadFault::Folder)),
        Liveness::NotLive(NotLiveWord::Folder)
    );
    assert_eq!(
        liveness(Path::new("/h"), |_| Err(PairingReadFault::File)),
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
