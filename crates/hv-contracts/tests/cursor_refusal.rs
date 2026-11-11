//! RPC conformance: a cursor of another thread is a hard routing error.
//! Bless only in a managed job, with HV_CONFORMANCE_BLESS and HV_CONFORMANCE_OUT.
#![cfg(feature = "conv-rocket-app")]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{BODY_MAX, name, short};
use hv_contracts::conversation::rocket_app::{codec, *};

fn case_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/rocket.app-rpc/cursor_of_another_thread")
}

fn case() -> [(&'static str, Message); 2] {
    [
        (
            "request.json",
            Message::Request(Request::new(
                7,
                Params::EventsSubscribe(SubscribeParams {
                    thread: ThreadId::new("thread-a").unwrap(),
                    after: Some(Cursor::new("1.1.1.thread-b").unwrap()),
                }),
            )),
        ),
        (
            "response.json",
            Message::Error(ErrorResponse::new(
                Some(7),
                RpcError {
                    code: ROCKET_ERROR,
                    message: short("the cursor names another thread's event"),
                    data: Some(ErrorData {
                        reason: name("cursor_of_another_thread"),
                        generation: None,
                        revision: None,
                        operation_id: None,
                    }),
                },
            )),
        ),
    ]
}

#[test]
fn cursor_refusal_conformance_matches_the_builder() {
    let dir = case_dir();
    for (file, message) in case() {
        let mut bytes = codec::encode(&message, BODY_MAX).expect("encode the RPC case");
        bytes.push(b'\n');
        if std::env::var_os("HV_CONFORMANCE_BLESS").is_some() {
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(file), &bytes).unwrap();
        }
        if let Some(out) = std::env::var_os("HV_CONFORMANCE_OUT") {
            let out = Path::new(&out).join("rocket.app-rpc/cursor_of_another_thread");
            fs::create_dir_all(&out).unwrap();
            fs::write(out.join(file), &bytes).unwrap();
        }
        assert_eq!(
            fs::read(dir.join(file)).expect("the RPC fixture exists; bless in a managed job"),
            bytes,
            "{file}: RPC conformance drift"
        );
        assert_eq!(codec::decode(&bytes, BODY_MAX).unwrap(), message);
    }
}

#[test]
fn every_rocket_refusal_emission_word_is_registered() {
    let source = include_str!("../../hv-engine/src/engine.rs");
    let mut emissions = 0;
    for line in source.lines() {
        let Some((_, tail)) = line.split_once("Refusal::rocket(") else {
            continue;
        };
        let argument = tail
            .split_once(')')
            .expect("rocket refusal call has a closing parenthesis")
            .0
            .trim();
        let marker = format!("{argument}: &str = \"");
        let word = source
            .lines()
            .find_map(|definition| {
                definition
                    .split_once(&marker)
                    .map(|(_, value)| value)
                    .and_then(|value| value.strip_suffix("\";"))
            })
            .unwrap_or_else(|| panic!("{argument} has no source constant"));
        assert!(ERROR_REASONS.contains(&word), "{argument} emits {word}");
        emissions += 1;
    }
    assert!(emissions > 0, "the engine has no rocket refusal emissions");
}
