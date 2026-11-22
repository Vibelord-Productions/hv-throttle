//! L-19's one derivation (hv_contracts::relay_socket). The digests below were computed by
//! `printf '%s' ID | sha256sum | cut -c1-16`, never typed.

use std::path::{Path, PathBuf};

use hv_contracts::relay_socket::{
    LANE_ID_MAX_BYTES, LANE_ROOT_MAX_BYTES, RelaySocketError, SOCKET_PATH_MAX_BYTES, SUFFIX_BYTES,
    h16, harness_socket_path, is_lane_id, socket_name,
};

#[test]
fn h16_is_the_first_16_lowercase_hex_digits_of_sha256_without_a_newline() {
    for (id, want) in [
        ("hypervibe--lanes-relay", "e4fd5e950c75c05d"),
        ("hello.lane", "cefe627a4409bdef"),
        ("A_b-9.z", "f64bea2120be2955"),
        ("rkt-session-0193a1c2", "c3867d39efd1dd9b"),
    ] {
        assert_eq!(h16(id), want, "h16 of {id}");
    }
    // SHA-256 of "hello.lane\n": an input with an added newline is not L-19's.
    assert_ne!(h16("hello.lane"), "a0fe7291c350a90b");
    assert_eq!(socket_name("hello.lane"), "cefe627a4409bdef.sock");
}

#[test]
fn the_path_is_the_lane_root_then_state_h_and_the_h16_socket() {
    assert_eq!(
        harness_socket_path(
            Path::new("/home/p/.hyper/run/relay"),
            "rkt-session-0193a1c2"
        ),
        Ok(PathBuf::from(
            "/home/p/.hyper/run/relay/state/h/c3867d39efd1dd9b.sock"
        ))
    );
}

#[test]
fn an_id_outside_the_lane_grammar_is_refused() {
    let longest = format!("a{}", "b".repeat(LANE_ID_MAX_BYTES - 1));
    assert!(is_lane_id(&longest));
    for id in [
        "",
        "-lead",
        ".lead",
        "a/b",
        "a b",
        "a:b",
        "ä",
        &format!("{longest}c"),
    ] {
        assert!(!is_lane_id(id), "{id:?}");
        assert_eq!(
            harness_socket_path(Path::new("/r"), id),
            Err(RelaySocketError::LaneId),
            "{id:?}"
        );
    }
}

#[test]
fn a_relative_or_dotted_lane_root_is_refused() {
    for root in [
        ".lz",
        "home/.lz",
        "/home/../tmp/.lz",
        "/home/./.lz",
        "/home//.lz",
        "/home/.lz/.",
    ] {
        assert_eq!(
            harness_socket_path(Path::new(root), "hello.lane"),
            Err(RelaySocketError::RootNotCanonical),
            "{root}"
        );
    }
    assert!(harness_socket_path(Path::new("/home/.lz/"), "hello.lane").is_ok());
}

#[test]
fn the_longest_id_fits_under_the_longest_root_and_one_byte_more_does_not() {
    assert_eq!(SUFFIX_BYTES, "/state/h/".len() + 16 + ".sock".len());
    let longest = format!("a{}", "b".repeat(LANE_ID_MAX_BYTES - 1));
    let fits = format!("/{}", "r".repeat(LANE_ROOT_MAX_BYTES - 1));
    let path = harness_socket_path(Path::new(&fits), &longest).expect("fits");
    assert_eq!(path.as_os_str().len(), SOCKET_PATH_MAX_BYTES);
    let over = format!("/{}", "r".repeat(LANE_ROOT_MAX_BYTES));
    assert_eq!(
        harness_socket_path(Path::new(&over), &longest),
        Err(RelaySocketError::PathTooLong {
            bytes: SOCKET_PATH_MAX_BYTES + 1
        })
    );
}

#[test]
fn a_refusal_names_no_root_and_no_id() {
    let id = "rkt-session-0193a1c2";
    for (root, id) in [("relative/root", id), ("/home/p", "-bad")] {
        let error = harness_socket_path(Path::new(root), id).expect_err("refused");
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains(root), "OBSERVED the root in {text:?}");
            assert!(!text.contains(id), "OBSERVED the id in {text:?}");
        }
    }
}
