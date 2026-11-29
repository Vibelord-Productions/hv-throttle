//! `installation::config_refusal`: the one line the model service prints when
//! it refuses its configuration file. The fixture
//! `conformance/installation/config-refusal-line.txt` is two lines captured
//! from the real program at 222fa2c2a278 (a refusal with a line, then one
//! without; the path in each is the capture job's scratch home). Both ends'
//! tests read that one copy.

use std::path::Path;

use hv_contracts::installation::config_refusal::{
    ConfigRefusal, EXIT_CODE, LINE_MAX_BYTES, LINE_PREFIX, LOSSY_PATH_MAX_BYTES,
    PATH_HEX_MAX_BYTES, PROGRAM, REFUSAL_TEXT_MAX_BYTES, RefusalText, RefusalTextError,
};
use sha2::{Digest as _, Sha256};

fn fixture(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/installation")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn captured() -> String {
    fixture("config-refusal-line.txt")
}

fn text(value: &str) -> RefusalText {
    RefusalText::new(value).expect("a refusal text")
}

fn record(line: Option<u64>, path: &str, reason: &str) -> ConfigRefusal {
    record_of(line, path.as_bytes(), reason)
}

fn record_of(line: Option<u64>, path: &[u8], reason: &str) -> ConfigRefusal {
    ConfigRefusal::for_path(path, line, text(reason)).expect("a path the record takes")
}

/// A line that reads, beside each refused one: the control of every test
/// that expects `None`.
const GOOD: &str =
    r#"hv-inferenced configuration refused {"line":3,"path":"/h/c.toml","reason":"not TOML"}"#;

#[test]
fn the_names_the_two_ends_share_are_the_ones_the_line_was_built_from() {
    assert_eq!(PROGRAM, "hv-inferenced");
    assert_eq!(EXIT_CODE, 78);
    assert_eq!(LINE_PREFIX, format!("{PROGRAM} configuration refused "));
}

/// The coordinator's condition: no byte of the line changes. Each captured
/// line is read and written back, and written and read back, byte for byte.
#[test]
fn the_lines_captured_from_the_real_program_read_and_write_back_byte_for_byte() {
    let captured = captured();
    let lines: Vec<&str> = captured.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 2, "the fixture holds two captured lines");
    // The capture's own digests (throttle-runtime's job
    // 008b8ee98df64fcd973f2fde7489ffee): a hand edit of the fixture fails here.
    let digests: Vec<String> = lines
        .iter()
        .map(|line| hex::encode(Sha256::digest(line.as_bytes())))
        .collect();
    assert_eq!(
        digests,
        [
            "5811d1138bba42baed16231582d0ebe1c25d10f9d03ac312aae06f40dc81cec3",
            "7d0a5a78fad283f5ddac92d7fb0feac125a83dfcc4b7136c6a84c680fddbe48e",
        ]
    );
    for (index, line) in lines.iter().enumerate() {
        let read = ConfigRefusal::from_line(line)
            .unwrap_or_else(|| panic!("OBSERVED no record read from captured line {index}"));
        assert_eq!(
            format!("{}\n", read.to_line()),
            *line,
            "captured line {index}: read, then written"
        );
        assert_eq!(
            ConfigRefusal::from_line(&read.to_line()),
            Some(read.clone()),
            "captured line {index}: written, then read"
        );
        assert!(
            read.path_text().ends_with("/h/config/throttle/config.toml"),
            "OBSERVED the path {:?}",
            read.path_text()
        );
    }
    let with_a_line = ConfigRefusal::from_line(lines[0]).expect("the first line");
    assert_eq!(with_a_line.line, Some(6));
    assert!(
        with_a_line
            .reason
            .as_str()
            .starts_with("unknown field `daily_budget_usb`")
    );
    let without = ConfigRefusal::from_line(lines[1]).expect("the second line");
    assert_eq!(without.line, None);
}

#[test]
fn the_line_is_the_prefix_and_a_compact_record_in_the_order_line_path_reason() {
    assert_eq!(
        record(Some(3), "/h/c.toml", "unknown key `routng`").to_line(),
        r#"hv-inferenced configuration refused {"line":3,"path":"/h/c.toml","reason":"unknown key `routng`"}"#
    );
    // A refusal that is not about one line writes null: the member is never
    // left out.
    assert_eq!(
        record(None, "/h/c.toml", "not TOML").to_line(),
        r#"hv-inferenced configuration refused {"line":null,"path":"/h/c.toml","reason":"not TOML"}"#
    );
}

/// What the supervisor's own reader took before this definition, it takes
/// through it: space between the members, the members in another order, a
/// record without `line`, and the line with its newline.
#[test]
fn the_reader_takes_every_form_the_reader_before_it_took() {
    let expected = Some(record(Some(3), "/h/c.toml", "not TOML"));
    for line in [
        GOOD.to_owned(),
        format!("{GOOD}\n"),
        format!("{GOOD}\r\n"),
        r#"hv-inferenced configuration refused {"path": "/h/c.toml", "line": 3, "reason": "not TOML"}"#
            .to_owned(),
    ] {
        assert_eq!(ConfigRefusal::from_line(&line), expected, "OBSERVED for {line:?}");
    }
    assert_eq!(
        ConfigRefusal::from_line(
            r#"hv-inferenced configuration refused {"path":"/h/c.toml","reason":"not TOML"}"#
        ),
        Some(record(None, "/h/c.toml", "not TOML")),
        "a record without `line` reads as one that is not about one line"
    );
    // The reason may be empty: the reader assumes nothing of it.
    let empty = record(Some(1), "/h/c.toml", "");
    assert_eq!(ConfigRefusal::from_line(&empty.to_line()), Some(empty));
}

#[test]
fn another_line_is_no_record() {
    assert!(
        ConfigRefusal::from_line(GOOD).is_some(),
        "the control reads"
    );
    for line in [
        "",
        "hv-inferenced: cannot start the runtime: no threads",
        r#"hv-agent configuration refused {"line":3,"path":"/h/c.toml","reason":"not TOML"}"#,
        r#" hv-inferenced configuration refused {"line":3,"path":"/h/c.toml","reason":"not TOML"}"#,
        "hv-inferenced configuration refused {",
        "hv-inferenced configuration refused [3]",
        r#"hv-inferenced configuration refused {"line":"three","path":"/h/c.toml","reason":"not TOML"}"#,
        r#"hv-inferenced configuration refused {"line":3,"reason":"not TOML"}"#,
        r#"hv-inferenced configuration refused {"line":3,"path":"/h/c.toml"}"#,
    ] {
        assert_eq!(
            ConfigRefusal::from_line(line),
            None,
            "OBSERVED a record read from {line:?}"
        );
    }
}

/// A member added later is a format change, readers first: this reader
/// refuses a record with a member it does not know.
#[test]
fn a_record_with_a_member_the_reader_does_not_know_is_refused() {
    assert!(
        ConfigRefusal::from_line(GOOD).is_some(),
        "the control reads"
    );
    assert_eq!(
        ConfigRefusal::from_line(
            r#"hv-inferenced configuration refused {"line":3,"path":"/h/c.toml","reason":"not TOML","column":7}"#
        ),
        None
    );
}

#[test]
fn the_texts_are_bounded_by_bytes_and_refuse_only_a_nul() {
    let at_bound = "a".repeat(REFUSAL_TEXT_MAX_BYTES);
    let over = "a".repeat(REFUSAL_TEXT_MAX_BYTES + 1);
    assert_eq!(REFUSAL_TEXT_MAX_BYTES, 4096);
    assert!(RefusalText::new(&at_bound).is_ok());
    assert_eq!(
        RefusalText::new(&over),
        Err(RefusalTextError::TooLong {
            max: 4096,
            len: 4097
        })
    );
    assert_eq!(
        RefusalText::new("a\0b"),
        Err(RefusalTextError::Nul { at: 1 })
    );
    let line = |path: &str, reason: &str| {
        format!(
            "{LINE_PREFIX}{}",
            serde_json::json!({"line": 3, "path": path, "reason": reason})
        )
    };
    // Each bound, exactly and one over, through the reader.
    assert!(ConfigRefusal::from_line(&line(&at_bound, "r")).is_some());
    assert_eq!(ConfigRefusal::from_line(&line(&over, "r")), None);
    assert!(ConfigRefusal::from_line(&line("/p", &at_bound)).is_some());
    assert_eq!(ConfigRefusal::from_line(&line("/p", &over)), None);
    // The longest path a Linux call takes (PATH_MAX less its NUL) reads.
    let longest = format!("/{}", "d".repeat(4094));
    assert_eq!(longest.len(), 4095);
    assert_eq!(
        ConfigRefusal::from_line(&line(&longest, "r")).map(|read| read.path_text().len()),
        Some(4095)
    );
    // A NUL in either text is refused; beside it, the same line without one reads.
    assert!(ConfigRefusal::from_line(&line("/p", "r")).is_some());
    assert_eq!(ConfigRefusal::from_line(&line("/p\0", "r")), None);
    assert_eq!(ConfigRefusal::from_line(&line("/p", "r\0")), None);
}

/// A path or a loader's sentence may hold a control character (a carriage
/// return, an escape quoted from the file, a direction control): the line a
/// build prints for it reads back to the same record, on one line.
#[test]
fn a_control_character_round_trips_on_one_line() {
    let refusal = record(
        Some(2),
        "/h/con\u{1b}[31mfig\u{202e}.toml",
        "bad value \"a\rb\"\n\tat \u{7}key\u{2028}here",
    );
    let line = refusal.to_line();
    assert!(
        !line.contains('\n') && !line.contains('\r') && !line.contains('\u{1b}'),
        "OBSERVED a raw control character on the line {line:?}"
    );
    assert_eq!(ConfigRefusal::from_line(&line), Some(refusal));
}

/// The largest legal record: both texts at their bound with every byte
/// written as a six-byte escape, and the largest line number. It fits the
/// line bound and reads back; a line one byte over the bound is refused
/// unparsed.
#[test]
fn the_largest_record_fits_the_line_bound_and_a_longer_line_is_refused() {
    // The path: every byte but one a control character, six bytes each on
    // the line, and one byte that is no text, which brings `path_hex` in at
    // its bound.
    let widest = "\u{1}".repeat(REFUSAL_TEXT_MAX_BYTES);
    let mut path = vec![1_u8; REFUSAL_TEXT_MAX_BYTES - 1];
    path.push(0xff);
    let largest = record_of(Some(u64::MAX), &path, &widest);
    assert_eq!(
        largest.exact_path().map(|bytes| 2 * bytes.len()),
        Some(PATH_HEX_MAX_BYTES)
    );
    let line = largest.to_line();
    assert!(
        line.len() > 2 * 6 * (REFUSAL_TEXT_MAX_BYTES - 1) + PATH_HEX_MAX_BYTES
            && line.len() <= LINE_MAX_BYTES,
        "OBSERVED {} bytes; the bound is {LINE_MAX_BYTES}",
        line.len()
    );
    assert_eq!(ConfigRefusal::from_line(&line), Some(largest));
    // The same record with space inside it, at the bound and one over.
    let padded = |total: usize| {
        let rest = r#""line":3,"path":"/h/c.toml","reason":"not TOML"}"#;
        let fill = total - LINE_PREFIX.len() - 1 - rest.len();
        format!("{LINE_PREFIX}{{{}{rest}", " ".repeat(fill))
    };
    let at_bound = padded(LINE_MAX_BYTES);
    assert_eq!(at_bound.len(), LINE_MAX_BYTES);
    assert!(ConfigRefusal::from_line(&at_bound).is_some());
    assert_eq!(ConfigRefusal::from_line(&padded(LINE_MAX_BYTES + 1)), None);
}

/// REFUSAL-LINE-PATH-EXACT: a path that is valid text, a backslash in it
/// included, is written as that text alone, as every build before this
/// member wrote it; the record carries the path's bytes apart only where a
/// byte of the path is no text.
#[test]
fn a_path_that_is_text_prints_as_before_and_a_stray_byte_brings_the_bytes_in_hex() {
    let text_path = record(Some(6), r"/h/a\x/c.toml", "r");
    assert_eq!(
        text_path.to_line(),
        r#"hv-inferenced configuration refused {"line":6,"path":"/h/a\\x/c.toml","reason":"r"}"#,
        "a path that is text has no second member, and its backslash is JSON's own escape only"
    );
    assert_eq!(text_path.exact_path(), None);
    assert_eq!(text_path.path_bytes(), br"/h/a\x/c.toml");

    let bytes = b"/h/a\xffb/c.toml";
    let stray = record_of(Some(6), bytes, "r");
    let line = stray.to_line();
    assert_eq!(
        line,
        "hv-inferenced configuration refused {\"line\":6,\"path\":\"/h/a\u{fffd}b/c.toml\",\"path_hex\":\"2f682f61ff622f632e746f6d6c\",\"reason\":\"r\"}"
    );
    assert_eq!(stray.path_text(), "/h/a\u{fffd}b/c.toml");
    assert_eq!(stray.exact_path().as_deref(), Some(&bytes[..]));
    assert_eq!(stray.path_bytes(), bytes);
    let read = ConfigRefusal::from_line(&line).expect("the line reads back");
    assert_eq!(read, stray);
    assert_eq!(read.path_bytes(), bytes, "the path itself, byte for byte");
}

/// The exact form, as the real program is to print it for the home whose
/// folder is the bytes `h`, 0xFF, `x` (throttle-runtime's capture home): the
/// writer makes exactly the fixture line from the path's bytes, and the line
/// reads back to those bytes. throttle-runtime's boot test holds the real
/// program's last line to the same fixture.
#[test]
fn the_exact_form_line_for_a_home_with_a_stray_byte_is_the_fixture_both_ways() {
    let exact = fixture("config-refusal-line-exact-form.txt");
    let home = b"/tmp/hvcap-stray/h\xffx/config/throttle/config.toml";
    let read = ConfigRefusal::from_line(&exact).expect("the exact-form line reads");
    assert_eq!(read.path_bytes(), home);
    assert_eq!(read.line, Some(6));
    let written = record_of(read.line, home, read.reason.as_str());
    assert_eq!(format!("{}\n", written.to_line()), exact);
    assert_eq!(written, read);
}

/// VIBE-3814. Two homes whose folder names differ in one byte that is no
/// text (`h`, 0xFE, `x` and `h`, 0xFF, `x`) were ONE spelling under a writer
/// that carried only the path's text: both read as the folder with the
/// replacement mark, and a reader could not tell which file was refused.
/// The fixture holds the two lines the real program printed for them
/// (throttle-runtime's capture at c8afca2bcc51, one refused file under each
/// home). Each line reads back to its own path byte for byte and is written
/// back byte for byte; the two paths differ; and their texts are still the
/// same string, so it is the bytes beside the text that tell them apart.
#[test]
fn the_lines_for_two_names_that_differ_in_one_stray_byte_read_as_two_paths_with_one_text() {
    let two = fixture("config-refusal-line-two-names.txt");
    let lines: Vec<&str> = two.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 2, "the fixture holds two captured lines");
    let digests: Vec<String> = lines
        .iter()
        .map(|line| hex::encode(Sha256::digest(line.as_bytes())))
        .collect();
    assert_eq!(
        digests,
        [
            "c7d1201da6a8c173e3f1d01c7997a4b004e38b9ae9627ace9760626e96999d44",
            "179736d1f5e15a519595e965b6c78b4bcfa355c1d51394ea317424aa7fe22ac7",
        ]
    );
    let homes: [&[u8]; 2] = [
        b"/tmp/hvcap-names/h\xfex/config/throttle/config.toml",
        b"/tmp/hvcap-names/h\xffx/config/throttle/config.toml",
    ];
    let mut read = Vec::new();
    for (line, home) in lines.iter().zip(homes) {
        let record = ConfigRefusal::from_line(line)
            .unwrap_or_else(|| panic!("OBSERVED no record read from the captured line {line:?}"));
        assert_eq!(record.path_bytes(), home, "the path itself, byte for byte");
        assert_eq!(record.exact_path().as_deref(), Some(home));
        assert_eq!(record.line, Some(6));
        let written = record_of(record.line, home, record.reason.as_str());
        assert_eq!(
            format!("{}\n", written.to_line()),
            *line,
            "the writer makes the captured line from the path's bytes"
        );
        assert_eq!(written, record);
        read.push(record);
    }
    assert_ne!(
        read[0].path_bytes(),
        read[1].path_bytes(),
        "OBSERVED one path for two files"
    );
    assert_ne!(read[0], read[1], "OBSERVED one record for two files");
    assert_eq!(
        read[0].path_text(),
        "/tmp/hvcap-names/h\u{fffd}x/config/throttle/config.toml"
    );
    assert_eq!(
        read[0].path_text(),
        read[1].path_text(),
        "the text alone is one spelling for both; the bytes beside it differ"
    );
    assert_eq!(read[0].reason, read[1].reason);
}

/// A new reader meets an old line: three lines captured from the program as
/// the builds before this member print it (throttle-runtime's reading
/// 1deb972dcebe4969b7ec03cf6bca5fbf): a folder with a stray byte, one with a
/// backslash, a plain one. Each reads as it always did and writes back byte
/// for byte; none carries the path apart, so the stray byte's line gives the
/// text with the replacement mark, which stands for a byte that is lost.
#[test]
fn the_lines_older_programs_print_read_as_before_and_write_back_byte_for_byte() {
    let old = fixture("config-refusal-line-old-form.txt");
    let lines: Vec<&str> = old.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 3, "the fixture holds three captured lines");
    let digests: Vec<String> = lines
        .iter()
        .map(|line| hex::encode(Sha256::digest(line.as_bytes())))
        .collect();
    assert_eq!(
        digests,
        [
            "778508684ce75f0cf03dc6931a1bab5d697acb587736615c7d26bb2eca2777ab",
            "4897a64f5d06a06eec6529987c71cd2c7b1845379dfabd3bb7c71634b9d8bc8c",
            "6459612f485ce7d9207df3da5f67a9a07d9d8ec8992b55841a3b3c74c52e4fc6",
        ]
    );
    let paths = [
        "/tmp/hvcap-stray/h\u{fffd}x/config/throttle/config.toml",
        r"/tmp/hvcap-backslash/h\x/config/throttle/config.toml",
        "/tmp/hvcap-plain/hx/config/throttle/config.toml",
    ];
    for (line, path) in lines.iter().zip(paths) {
        let read = ConfigRefusal::from_line(line)
            .unwrap_or_else(|| panic!("OBSERVED no record read from the old line {line:?}"));
        assert_eq!(read.path_text(), path);
        assert_eq!(
            read.exact_path(),
            None,
            "an old line carries no bytes apart"
        );
        assert_eq!(read.path_bytes(), path.as_bytes());
        assert_eq!(format!("{}\n", read.to_line()), *line, "read, then written");
    }
}

/// One path has one spelling, and the two members that name it agree: a
/// `path_hex` that is not an even run of lower-case hex digits, one over its
/// bound, one whose bytes are valid text, and one whose bytes do not read as
/// `path` are each an unreadable record. Beside each, the record that reads.
#[test]
fn a_path_hex_that_is_not_hex_or_does_not_agree_with_the_path_is_refused() {
    let line = |path: &str, path_hex: &str| {
        format!(
            "{LINE_PREFIX}{}",
            serde_json::json!({"line": 3, "path": path, "path_hex": path_hex, "reason": "r"})
        )
    };
    let lossy = "/h/a\u{fffd}b";
    let good = "2f682f61ff62";
    assert_eq!(
        ConfigRefusal::from_line(&line(lossy, good)).map(|read| read.path_bytes()),
        Some(b"/h/a\xffb".to_vec()),
        "the control reads"
    );
    for (what, path, path_hex) in [
        ("an odd count of digits", lossy, "2f682f61ff6"),
        ("a digit that is no hex", lossy, "2f682f61fg62"),
        ("upper-case digits", lossy, "2F682F61FF62"),
        ("no digits", lossy, ""),
        ("bytes that are valid text", "/h/ab", "2f682f6162"),
        ("bytes that do not read as the path", "/h/a\u{fffd}c", good),
        ("bytes for another path", "/other/\u{fffd}", good),
    ] {
        assert_eq!(
            ConfigRefusal::from_line(&line(path, path_hex)),
            None,
            "OBSERVED a record read with {what}"
        );
    }
    // The bound is on the path's bytes: 4096 of them read, one more is refused.
    let at_bound = vec![0xff_u8; REFUSAL_TEXT_MAX_BYTES];
    let read = ConfigRefusal::from_line(&record_of(None, &at_bound, "r").to_line())
        .expect("a path of 4096 bytes that are no text reads");
    assert_eq!(read.path_bytes(), at_bound);
    assert_eq!(read.path_text().len(), LOSSY_PATH_MAX_BYTES);
    let over_hex = "ff".repeat(REFUSAL_TEXT_MAX_BYTES + 1);
    let over_text = "\u{fffd}".repeat(REFUSAL_TEXT_MAX_BYTES + 1);
    assert_eq!(ConfigRefusal::from_line(&line(&over_text, &over_hex)), None);
    // Without `path_hex` the path's own bound stays 4096 bytes of text.
    let long_text = "\u{fffd}".repeat(REFUSAL_TEXT_MAX_BYTES / 3 + 1);
    assert!(long_text.len() > REFUSAL_TEXT_MAX_BYTES);
    assert_eq!(
        ConfigRefusal::from_line(&format!(
            "{LINE_PREFIX}{}",
            serde_json::json!({"line": 3, "path": long_text, "reason": "r"})
        )),
        None
    );
}

/// What the writer gets for a path no system call can name: an error by
/// name, never a line that says another path.
#[test]
fn the_writer_is_told_of_a_path_over_its_bound_or_with_a_nul() {
    let over = vec![b'a'; REFUSAL_TEXT_MAX_BYTES + 1];
    assert_eq!(
        ConfigRefusal::for_path(&over, None, text("r")),
        Err(RefusalTextError::TooLong {
            max: 4096,
            len: 4097
        })
    );
    assert_eq!(
        ConfigRefusal::for_path(b"/h/a\0b", None, text("r")),
        Err(RefusalTextError::Nul { at: 4 })
    );
    assert!(ConfigRefusal::for_path(&over[..REFUSAL_TEXT_MAX_BYTES], None, text("r")).is_ok());
}

/// The record's own decoder refuses what the contract refuses, whoever calls
/// it and whatever holds the record (integration's hold on the member): a
/// record whose `path_hex` does not read as its `path`, one whose `path_hex`
/// is valid text, and a `path` over its bound with no bytes beside it are
/// errors of the decoder itself, not only of `from_line`. Beside them, the
/// records that agree.
#[test]
fn the_records_own_decoder_refuses_a_record_whose_members_do_not_agree() {
    let record = |path: &str, path_hex: Option<&str>| {
        let mut value = serde_json::json!({"line": 3, "path": path, "reason": "r"});
        if let Some(path_hex) = path_hex {
            value["path_hex"] = serde_json::Value::from(path_hex);
        }
        value.to_string()
    };
    let lossy = "/h/a\u{fffd}b";
    let good = "2f682f61ff62";
    let read = serde_json::from_str::<ConfigRefusal>(&record(lossy, Some(good)))
        .expect("the control: bytes that read as the path");
    assert_eq!(read.path_bytes(), b"/h/a\xffb");
    assert!(
        serde_json::from_str::<ConfigRefusal>(&record("/h/ab", None)).is_ok(),
        "the control: a path that is text, alone"
    );
    let long_text = "\u{fffd}".repeat(REFUSAL_TEXT_MAX_BYTES / 3 + 1);
    for (what, text) in [
        (
            "bytes that do not read as the path",
            record("/h/a\u{fffd}c", Some(good)),
        ),
        (
            "bytes that are valid text",
            record("/h/ab", Some("2f682f6162")),
        ),
        (
            "a path over its bound with no bytes beside it",
            record(&long_text, None),
        ),
    ] {
        assert!(
            serde_json::from_str::<ConfigRefusal>(&text).is_err(),
            "OBSERVED the decoder taking a record with {what}"
        );
        assert!(
            serde_json::from_str::<Vec<ConfigRefusal>>(&format!("[{text}]")).is_err(),
            "OBSERVED a list taking a record with {what}"
        );
    }
}
