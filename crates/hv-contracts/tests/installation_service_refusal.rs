//! `installation::service_refusal`: the one line the local service prints
//! when it refuses to start or stops serving, the closed word on it, and the
//! exit the word must stand beside. Both ends take the words, the classes
//! and the exits from that module; these tests pin them and the reading
//! rule. The line's bytes captured from the real program are the writer
//! member's fixture, not this one's.

use hv_contracts::installation::service_refusal::{
    EPOCH_MOVED_EXIT, HOLD_EXIT, LINE_MAX_BYTES, LINE_PREFIX, PROGRAM, RETRY_EXIT, RefusalClass,
    RoleExit, ServiceRefusal, ServiceRefusalWord, VERB, read,
};
use hv_contracts::model::WireEnum as _;

/// Every word with its class, as the two lanes agreed them (hypervibe-service
/// and Reactor, 26 November 2026; the four words of the page's listener, 27
/// November 2026: three are the page module's own words for its bind
/// refusals, the fourth is this record's). The list is closed: a word added
/// or moved changes this table in the same member.
const TABLE: [(&str, RefusalClass); 25] = [
    ("home", RefusalClass::Hold),
    ("record", RefusalClass::Hold),
    ("owner_not_service_user", RefusalClass::Hold),
    ("key", RefusalClass::Hold),
    ("store_missing", RefusalClass::Hold),
    ("store_not_cut_over", RefusalClass::Hold),
    ("store_not_a_file", RefusalClass::Hold),
    ("store_key", RefusalClass::Hold),
    ("store_other_build", RefusalClass::Hold),
    ("store_damaged", RefusalClass::Hold),
    ("store_mismatch", RefusalClass::Hold),
    ("installation", RefusalClass::Hold),
    ("composition", RefusalClass::Hold),
    ("web_bind_not_loopback", RefusalClass::Hold),
    ("web_port_file_not_private", RefusalClass::Hold),
    ("runtime", RefusalClass::Retry),
    ("uid", RefusalClass::Retry),
    ("store_held", RefusalClass::Retry),
    ("store_failed", RefusalClass::Retry),
    ("socket", RefusalClass::Retry),
    ("socket_occupied", RefusalClass::Retry),
    ("serve", RefusalClass::Retry),
    ("web_port_taken", RefusalClass::Retry),
    ("web_bind_failed", RefusalClass::Retry),
    ("epoch_moved", RefusalClass::EpochMoved),
];

/// A line that reads beside [`HOLD_EXIT`]: the control of every test that
/// expects no record.
const GOOD: &str = r#"hv-service serve-local refused {"code":"store_missing"}"#;

fn exited(code: i32) -> RoleExit {
    RoleExit::Code(code)
}

fn record(word: ServiceRefusalWord) -> ServiceRefusal {
    ServiceRefusal {
        word,
        class: word.class(),
    }
}

/// The control: [`GOOD`] reads beside the hold exit. A test that expects no
/// record calls it first, so a reader that reads nothing at all fails there.
fn the_good_line_reads() {
    let read_back = read(GOOD, exited(HOLD_EXIT));
    println!("OBSERVED the control line reads as {read_back:?}");
    assert_eq!(
        read_back,
        Some(record(ServiceRefusalWord::StoreMissing)),
        "OBSERVED {read_back:?}; EXPECTED the control line to read as store_missing, a hold"
    );
}

#[test]
fn the_names_and_the_exits_the_two_ends_share() {
    assert_eq!(PROGRAM, "hv-service");
    assert_eq!(VERB, "serve-local");
    assert_eq!(LINE_PREFIX, format!("{PROGRAM} {VERB} refused "));
    assert_eq!(LINE_MAX_BYTES, 256);
    assert_eq!(
        (HOLD_EXIT, RETRY_EXIT, EPOCH_MOVED_EXIT),
        (3, 1, 75),
        "the service's own exit table: refused, operational, the owner epoch moved"
    );
    assert_eq!(RefusalClass::Hold.exit_code(), HOLD_EXIT);
    assert_eq!(RefusalClass::Retry.exit_code(), RETRY_EXIT);
    assert_eq!(RefusalClass::EpochMoved.exit_code(), EPOCH_MOVED_EXIT);
}

#[test]
fn the_closed_list_is_these_words_in_these_classes() {
    let listed: Vec<(&str, RefusalClass)> = ServiceRefusalWord::ALL
        .iter()
        .map(|word| (word.wire(), word.class()))
        .collect();
    println!("OBSERVED {} words: {listed:?}", listed.len());
    assert_eq!(listed, TABLE);
    let holds = TABLE
        .iter()
        .filter(|(_, class)| *class == RefusalClass::Hold)
        .count();
    let retries = TABLE
        .iter()
        .filter(|(_, class)| *class == RefusalClass::Retry)
        .count();
    assert_eq!((holds, retries, TABLE.len()), (15, 9, 25));
    for word in ServiceRefusalWord::ALL {
        assert_eq!(word.exit_code(), word.class().exit_code());
    }
}

/// One word, one spelling: the line is the prefix and one compact object
/// with the one member `code`, and it reads back beside its class's exit.
#[test]
fn every_word_writes_one_line_and_reads_it_back_with_its_class() {
    for word in ServiceRefusalWord::ALL.iter().copied() {
        let line = word.to_line();
        let expected = format!(
            "hv-service serve-local refused {{\"code\":\"{}\"}}",
            word.wire()
        );
        assert_eq!(
            line, expected,
            "OBSERVED {line:?} for {word}; EXPECTED the prefix and the one member `code`"
        );
        assert!(line.len() <= LINE_MAX_BYTES, "{word}: {} bytes", line.len());
        assert!(!line.contains('\n'), "{word}: the line holds no line break");
        let read_back = read(&line, exited(word.exit_code()));
        assert_eq!(
            read_back,
            Some(record(word)),
            "OBSERVED {read_back:?}; EXPECTED {word} with its class {:?}",
            word.class()
        );
    }
}

/// The exit decides, and the word must agree with it: every word reads
/// beside its own class's exit and beside no other ending.
#[test]
fn a_word_reads_only_beside_the_exit_of_its_class() {
    the_good_line_reads();
    let endings = [
        exited(0),
        exited(RETRY_EXIT),
        exited(2),
        exited(HOLD_EXIT),
        exited(EPOCH_MOVED_EXIT),
        exited(78),
        exited(101),
        exited(-1),
        RoleExit::Signal,
    ];
    let mut read_count = 0;
    for word in ServiceRefusalWord::ALL.iter().copied() {
        let line = word.to_line();
        for ending in endings {
            let read_back = read(&line, ending);
            if ending == exited(word.exit_code()) {
                assert_eq!(read_back, Some(record(word)), "{word} beside {ending:?}");
                read_count += 1;
            } else {
                assert_eq!(
                    read_back,
                    None,
                    "OBSERVED {read_back:?} for {word} beside {ending:?}; EXPECTED no record: \
                     the word's class exits {}",
                    word.exit_code()
                );
            }
        }
    }
    println!("OBSERVED {read_count} words read, each beside its own exit only");
    assert_eq!(read_count, TABLE.len());
}

#[test]
fn the_line_reads_with_or_without_its_line_end() {
    for line in [GOOD.to_owned(), format!("{GOOD}\n"), format!("{GOOD}\r\n")] {
        let read_back = read(&line, exited(HOLD_EXIT));
        assert_eq!(
            read_back,
            Some(record(ServiceRefusalWord::StoreMissing)),
            "OBSERVED {read_back:?} for {line:?}"
        );
    }
}

/// Only the writer's own bytes are a record. Each of these decodes, by a
/// lenient reader, to a word or close to one.
#[test]
fn bytes_other_than_the_writers_are_no_record() {
    the_good_line_reads();
    let padded = format!(
        "hv-service serve-local refused {{\"code\":\"store_missing\"{}}}",
        " ".repeat(LINE_MAX_BYTES)
    );
    let spaced = format!("{GOOD} ");
    let tabbed = format!("{GOOD}\t");
    let twice_ended = format!("{GOOD}\n\n");
    let spaced_then_ended = format!("{GOOD} \n");
    let refused = [
        // No line, and a line of another kind.
        "",
        "hv-service: no store at /h/state/control.db",
        // Another program's prefix, and another verb's.
        r#"hv-inferenced configuration refused {"code":"store_missing"}"#,
        r#"hv-service serve refused {"code":"store_missing"}"#,
        r#"hv-service migration refused {"code":"store_missing"}"#,
        // A word this build does not know, and near spellings of a known one.
        r#"hv-service serve-local refused {"code":"store_gone"}"#,
        r#"hv-service serve-local refused {"code":"Store_Missing"}"#,
        r#"hv-service serve-local refused {"code":"store_missing "}"#,
        r#"hv-service serve-local refused {"code":""}"#,
        // A second member, a member under another name, a value that is no
        // word.
        r#"hv-service serve-local refused {"code":"store_missing","path":"/h"}"#,
        r#"hv-service serve-local refused {"code":"store_missing","code":"key"}"#,
        r#"hv-service serve-local refused {"word":"store_missing"}"#,
        r#"hv-service serve-local refused {"code":null}"#,
        r#"hv-service serve-local refused {"code":3}"#,
        r#"hv-service serve-local refused {"code":["store_missing"]}"#,
        // The same value in other bytes: spaces, an escape, text after it.
        r#"hv-service serve-local refused { "code": "store_missing" }"#,
        r#"hv-service serve-local refused {"code":"store\u005fmissing"}"#,
        r#"hv-service serve-local refused {"code":"store_missing"} and more"#,
        r#"hv-service serve-local refused "store_missing""#,
        // Text before the prefix: the record is the whole line.
        r#"hv-service: hv-service serve-local refused {"code":"store_missing"}"#,
        r#" hv-service serve-local refused {"code":"store_missing"}"#,
        // Two lines in one: the reader is given the last line only.
        "hv-service serve-local refused {\"code\":\"key\"}\nhv-service serve-local refused {\"code\":\"store_missing\"}",
        // Over the bound.
        padded.as_str(),
        // Anything but the one line end after the record: a space, a tab, a
        // second line end, a space before the line end.
        spaced.as_str(),
        tabbed.as_str(),
        twice_ended.as_str(),
        spaced_then_ended.as_str(),
    ];
    for line in refused {
        assert!(
            line != GOOD
                && line.strip_suffix('\n') != Some(GOOD)
                && line.strip_suffix("\r\n") != Some(GOOD),
            "a refused form must differ from the control line, with and without its line end"
        );
        let read_back = read(line, exited(HOLD_EXIT));
        assert_eq!(
            read_back, None,
            "OBSERVED {read_back:?} for {line:?}; EXPECTED no record"
        );
    }
    println!("OBSERVED {} refused forms, none read", refused.len());
}

/// The epoch exit stays the supervisor's own reading: the word is a second
/// witness there, and its absence is no record, not an error.
#[test]
fn the_epoch_word_reads_beside_the_epoch_exit_only() {
    let line = ServiceRefusalWord::EpochMoved.to_line();
    assert_eq!(
        read(&line, exited(EPOCH_MOVED_EXIT)),
        Some(record(ServiceRefusalWord::EpochMoved))
    );
    assert_eq!(read("", exited(EPOCH_MOVED_EXIT)), None);
    assert_eq!(read(GOOD, exited(EPOCH_MOVED_EXIT)), None);
    assert_eq!(read(&line, exited(HOLD_EXIT)), None);
    assert_eq!(read(&line, exited(RETRY_EXIT)), None);
}
