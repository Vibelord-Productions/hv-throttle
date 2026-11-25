//! `installation::config_refusal`: the one line the model service prints when
//! it refuses its configuration file. The fixture
//! `conformance/installation/config-refusal-line.txt` is two lines captured
//! from the real program at 222fa2c2a278 (a refusal with a line, then one
//! without; the path in each is the capture job's scratch home). Both ends'
//! tests read that one copy.

use std::path::Path;

use hv_contracts::installation::config_refusal::{
    ConfigRefusal, EXIT_CODE, LINE_MAX_BYTES, LINE_PREFIX, PROGRAM, REFUSAL_TEXT_MAX_BYTES,
    RefusalText, RefusalTextError,
};
use sha2::{Digest as _, Sha256};

fn captured() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/installation/config-refusal-line.txt");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn text(value: &str) -> RefusalText {
    RefusalText::new(value).expect("a refusal text")
}

fn record(line: Option<u64>, path: &str, reason: &str) -> ConfigRefusal {
    ConfigRefusal {
        line,
        path: text(path),
        reason: text(reason),
    }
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
            read.path
                .as_str()
                .ends_with("/h/config/throttle/config.toml"),
            "OBSERVED the path {:?}",
            read.path.as_str()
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
        ConfigRefusal::from_line(&line(&longest, "r")).map(|read| read.path.as_str().len()),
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
    let widest = "\u{1}".repeat(REFUSAL_TEXT_MAX_BYTES);
    let largest = record(Some(u64::MAX), &widest, &widest);
    let line = largest.to_line();
    assert!(
        line.len() > 2 * 6 * REFUSAL_TEXT_MAX_BYTES && line.len() <= LINE_MAX_BYTES,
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
