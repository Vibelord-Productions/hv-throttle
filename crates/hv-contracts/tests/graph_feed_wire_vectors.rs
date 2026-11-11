//! `hv_contracts::graph::feed::wire` against the feed protocol's own
//! vectors, `docs/contracts/wire/hv.graph.feed-1.vectors.json`
//! (`hv.graph.feed-vectors/1`): a server session reads each vector's client
//! lines through the shared A43 codec and answers exactly as the vector
//! says. The message schema and the handshake are the feed's, checked after
//! the codec.
//!
//! It also holds [`socket_path`], the one resolution of an owner socket's
//! name that the server binds with and the projector connects with: a name
//! relative to `$HYPER_HOME` and under `run/`, refused when it is absolute,
//! holds an empty segment, `.` or `..`, or leaves `run/`.

use std::path::{Path, PathBuf};

use hv_contracts::graph::feed::wire::{
    FEED_FRAME_BOUND, PROTOCOL, REACTOR_FACTS_SOCKET, REVISIONS, RefusedCode, SOCKET_DIR,
    ServerMessage, ServerSession, SocketPathError, decode, socket_path,
};
use hv_contracts::graph::feed::{FactFeed, FeedError, SnapshotCursor, SnapshotPage};
use hv_contracts::ident::ShortText;
use hv_contracts::ports::store::{OutboxCursor, OutboxPage};
use hv_contracts::wire::{FRAME_MAX_BYTES, LineDecoder};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../docs/contracts/wire/hv.graph.feed-1.vectors.json");

/// The reference feed: no facts and no cursor order.
struct NoFeed;

fn none() -> FeedError {
    FeedError::Unavailable {
        reason: ShortText::new("the vector feed holds nothing").expect("short"),
    }
}

impl FactFeed for NoFeed {
    fn read(&self, _: Option<&OutboxCursor>, _: u32) -> Result<OutboxPage, FeedError> {
        Err(none())
    }

    fn snapshot(&self, _: Option<&SnapshotCursor>, _: u32) -> Result<SnapshotPage, FeedError> {
        Err(none())
    }
}

fn base64(text: &str) -> Vec<u8> {
    fn sextet(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64: {c}"),
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|c| *c != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (index, c) in chunk.iter().enumerate() {
            acc |= sextet(*c) << (18 - 6 * index);
        }
        for index in 0..chunk.len() * 6 / 8 {
            out.push((acc >> (16 - 8 * index)) as u8);
        }
    }
    out
}

fn input(vector: &Value) -> Vec<u8> {
    if let Some(text) = vector["input"].as_str() {
        return base64(text);
    }
    let mut out = Vec::new();
    for part in vector["input_parts"].as_array().expect("input_parts") {
        if let Some(text) = part["base64"].as_str() {
            out.extend(base64(text));
        } else {
            let byte = part["repeat"]["byte"].as_u64().expect("byte") as u8;
            let count = part["repeat"]["count"].as_u64().expect("count") as usize;
            out.extend(std::iter::repeat_n(byte, count));
        }
    }
    out
}

#[derive(Debug, PartialEq)]
enum Ending {
    Accept(Vec<Value>),
    Refuse(String),
}

/// Serve `data` through one session: every answer, or the refusal that
/// ends the exchange.
fn serve(data: &[u8]) -> Ending {
    let mut decoder = LineDecoder::new(FEED_FRAME_BOUND);
    let mut session = ServerSession::new();
    let mut answers = Vec::new();
    let mut offset = 0;
    loop {
        while let Some(line) = decoder.next_line() {
            let reply = session.on_line(line, &NoFeed);
            let mut text = reply.line.clone();
            assert_eq!(text.pop(), Some(b'\n'), "one line");
            if reply.close {
                return match decode::<ServerMessage>(&text) {
                    Ok(ServerMessage::Refused { code, .. }) => {
                        Ending::Refuse(code.as_str().to_owned())
                    }
                    other => panic!("a closing reply is a refusal: {other:?}"),
                };
            }
            answers.push(serde_json::from_slice(&text).expect("an answer is JSON"));
        }
        if offset == data.len() {
            break;
        }
        offset += decoder.push(&data[offset..]);
    }
    assert!(!decoder.in_line(), "every vector ends with a whole line");
    Ending::Accept(answers)
}

#[test]
fn the_file_pins_the_protocol_and_its_codes() {
    let doc: Value = serde_json::from_str(VECTORS).expect("JSON");
    assert_eq!(doc["schema"], "hv.graph.feed-vectors/1");
    assert_eq!(doc["rules"]["protocol"], PROTOCOL);
    assert_eq!(doc["rules"]["revisions"], serde_json::json!(REVISIONS));
    assert_eq!(doc["rules"]["frame_max_bytes"], FRAME_MAX_BYTES);
    assert_eq!(FEED_FRAME_BOUND.bytes(), FRAME_MAX_BYTES);
    let codes: Vec<RefusedCode> = doc["rules"]["refused_codes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|code| serde_json::from_value(code.clone()).expect("a refused code"))
        .collect();
    for code in &codes {
        if *code == RefusedCode::PeerNotAdmitted {
            continue;
        }
        let covered = doc["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .any(|vector| vector["expect"]["refuse"] == code.as_str());
        assert!(covered, "no vector is refused {code}");
    }
}

#[test]
fn every_vector_is_answered_as_the_file_says() {
    let doc: Value = serde_json::from_str(VECTORS).expect("JSON");
    for vector in doc["vectors"].as_array().expect("vectors") {
        let name = vector["name"].as_str().expect("name");
        let expected = match vector["expect"]["accept"].as_array() {
            Some(answers) => Ending::Accept(answers.clone()),
            None => Ending::Refuse(
                vector["expect"]["refuse"]
                    .as_str()
                    .expect("accept or refuse")
                    .to_owned(),
            ),
        };
        assert_eq!(serve(&input(vector)), expected, "{name}");
    }
}

// ------------------------------------------------------------ socket names

const HOME: &str = "/home/someone/.hyper";

fn refused(name: &str) {
    assert_eq!(
        socket_path(Path::new(HOME), name),
        Err(SocketPathError {
            path: name.to_owned(),
        }),
        "{name:?}"
    );
}

#[test]
fn a_socket_name_resolves_under_the_home() {
    assert_eq!(SOCKET_DIR, "run");
    assert_eq!(REACTOR_FACTS_SOCKET, "run/reactor-facts.sock");
    assert_eq!(
        socket_path(Path::new(HOME), REACTOR_FACTS_SOCKET),
        Ok(PathBuf::from("/home/someone/.hyper/run/reactor-facts.sock"))
    );
    let relative_home = Path::new("installation");
    assert_eq!(
        socket_path(relative_home, "run/lanes-facts.sock"),
        Ok(PathBuf::from("installation/run/lanes-facts.sock"))
    );
}

#[test]
fn an_absolute_socket_name_is_refused() {
    for name in [
        "/run/reactor-facts.sock",
        "/home/someone/.hyper/run/reactor-facts.sock",
        "//run/reactor-facts.sock",
        "/",
    ] {
        refused(name);
    }
}

#[test]
fn a_socket_name_with_a_dot_dot_component_is_refused() {
    for name in [
        "run/../reactor-facts.sock",
        "../run/reactor-facts.sock",
        "run/../run/reactor-facts.sock",
        "run/owner/../../reactor-facts.sock",
        "run/..",
        "..",
    ] {
        refused(name);
    }
}

#[test]
fn a_socket_name_outside_run_is_refused() {
    for name in [
        "state/reactor-facts.sock",
        "reactor-facts.sock",
        "runs/reactor-facts.sock",
        "Run/reactor-facts.sock",
        "",
        "run",
    ] {
        refused(name);
    }
}

#[test]
fn a_socket_name_with_an_empty_or_dot_segment_is_refused() {
    for name in [
        "run/./x.sock",
        "run//x.sock",
        "run/x.sock/.",
        "run/x.sock/",
        "./run/x.sock",
        "run/",
        "run/.",
        "run/owner//x.sock",
    ] {
        refused(name);
    }
    assert_eq!(
        socket_path(Path::new(HOME), "run/reactor-facts.sock"),
        Ok(PathBuf::from("/home/someone/.hyper/run/reactor-facts.sock"))
    );
}
