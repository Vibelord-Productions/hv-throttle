//! `hv_contracts::wire` against the shared A43 vectors,
//! `docs/contracts/wire/a43-vectors.json` (`hv.wire.a43-vectors/2`): every
//! vector, fed to the line decoder whole and in small chunks, ends exactly
//! as the vector says, and the codec's closed refusal set is the file's.

use hv_contracts::wire::{
    DecodeError, EncodeError, FRAME_MAX_BYTES, FrameBound, LineDecoder, NESTING_MAX, Refusal,
    check_json, check_line, decode, encode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const VECTORS: &str = include_str!("../../../docs/contracts/wire/a43-vectors.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("the vector file is JSON")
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
        let produced = chunk.len() * 6 / 8;
        for index in 0..produced {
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
    for part in vector["input_parts"]
        .as_array()
        .expect("input or input_parts")
    {
        if let Some(text) = part["base64"].as_str() {
            out.extend(base64(text));
        } else {
            let byte = part["repeat"]["byte"].as_u64().expect("repeat byte") as u8;
            let count = part["repeat"]["count"].as_u64().expect("repeat count") as usize;
            out.extend(std::iter::repeat_n(byte, count));
        }
    }
    out
}

#[derive(Debug, PartialEq)]
enum Ending {
    Accept(Vec<Value>),
    Refuse(Refusal),
}

/// Feed `data` to a decoder `chunk` bytes at a time; check each line's
/// frame; end of input inside a line is `unterminated`.
fn run(data: &[u8], chunk: usize) -> Ending {
    let mut decoder = LineDecoder::new(FrameBound::CEILING);
    let mut values = Vec::new();
    let mut offset = 0;
    loop {
        while let Some(line) = decoder.next_line() {
            match line {
                Err(refusal) => return Ending::Refuse(refusal),
                Ok(line) => {
                    if let Err(refusal) = check_json(&line, FrameBound::CEILING) {
                        return Ending::Refuse(refusal);
                    }
                    values.push(serde_json::from_slice(&line).expect("a checked frame parses"));
                }
            }
        }
        if offset == data.len() {
            break;
        }
        let end = data.len().min(offset.saturating_add(chunk));
        let took = decoder.push(&data[offset..end]);
        assert!(
            took > 0 || decoder.is_full(),
            "the decoder made no progress"
        );
        offset += took;
    }
    if decoder.in_line() {
        return Ending::Refuse(Refusal::Unterminated);
    }
    Ending::Accept(values)
}

#[test]
fn the_file_pins_this_codecs_rules_and_closed_refusal_set() {
    let doc = vectors();
    assert_eq!(doc["schema"], "hv.wire.a43-vectors/2");
    assert_eq!(doc["rules"]["frame_max_bytes"], FRAME_MAX_BYTES);
    assert_eq!(doc["rules"]["nesting_max"], NESTING_MAX);
    let words: Vec<(&str, &str)> = doc["rules"]["refusals"]
        .as_array()
        .expect("refusals")
        .iter()
        .map(|entry| {
            (
                entry["word"].as_str().expect("word"),
                entry["layer"].as_str().expect("layer"),
            )
        })
        .collect();
    let ours: Vec<(&str, &str)> = Refusal::ALL
        .iter()
        .map(|refusal| (refusal.as_str(), layer_word(*refusal)))
        .collect();
    assert_eq!(words, ours);
    for refusal in Refusal::ALL {
        assert_eq!(Refusal::from_word(refusal.as_str()), Some(refusal));
        let covered = doc["vectors"]
            .as_array()
            .expect("vectors")
            .iter()
            .any(|vector| vector["expect"]["refuse"] == refusal.as_str());
        assert!(covered, "no vector refuses {refusal}");
    }
}

fn layer_word(refusal: Refusal) -> &'static str {
    match refusal.layer() {
        hv_contracts::wire::Layer::Line => "line",
        hv_contracts::wire::Layer::Json => "json",
    }
}

#[test]
fn every_vector_ends_as_the_file_says_whole_and_in_chunks() {
    let doc = vectors();
    for vector in doc["vectors"].as_array().expect("vectors") {
        let name = vector["name"].as_str().expect("name");
        let data = input(vector);
        let expected = if let Some(values) = vector["expect"]["accept"].as_array() {
            Ending::Accept(values.clone())
        } else {
            let word = vector["expect"]["refuse"]
                .as_str()
                .expect("accept or refuse");
            let refusal = Refusal::from_word(word).expect("a word of the closed set");
            assert_eq!(
                vector["layer"].as_str(),
                Some(layer_word(refusal)),
                "{name}: layer"
            );
            Ending::Refuse(refusal)
        };
        for chunk in [usize::MAX, 4096, 7] {
            if chunk == 7 && data.len() > 64 * 1024 {
                continue;
            }
            assert_eq!(run(&data, chunk), expected, "{name} in chunks of {chunk}");
        }
    }
}

#[test]
fn the_size_is_checked_before_the_bytes_and_bounds_are_parameters() {
    let small = FrameBound::new(16).expect("a bound under the ceiling");
    assert_eq!(FrameBound::new(0), None);
    assert_eq!(FrameBound::new(FRAME_MAX_BYTES + 1), None);
    assert_eq!(FrameBound::new(FRAME_MAX_BYTES), Some(FrameBound::CEILING));
    // Seventeen bytes, the last not UTF-8: too large, never invalid_utf8.
    let mut line = br#"{"type":"xxxxxxx"#.to_vec();
    line.push(0xff);
    assert_eq!(line.len(), 17);
    assert_eq!(check_line(&line, small), Err(Refusal::FrameTooLarge));
    // The same byte within the bound is invalid_utf8.
    let mut within = br#"{"type":"xxxxxx"#.to_vec();
    within.push(0xff);
    assert_eq!(within.len(), 16);
    assert_eq!(check_line(&within, small), Err(Refusal::InvalidUtf8));
    let mut decoder = LineDecoder::new(small);
    assert_eq!(decoder.push(&[b'x'; 40]), 17);
    assert_eq!(decoder.push(b"\n"), 0, "a full decoder takes nothing");
    assert_eq!(decoder.next_line(), Some(Err(Refusal::FrameTooLarge)));
    assert_eq!(
        decoder.next_line(),
        Some(Err(Refusal::FrameTooLarge)),
        "a refusal spends the decoder"
    );
    assert_eq!(
        encode(
            &serde_json::json!({"type": "a", "pad": "xxxxxxxxxx"}),
            small
        ),
        Err(EncodeError::FrameTooLarge)
    );
    assert_eq!(
        encode(&serde_json::json!({"type": "a"}), small).expect("fits"),
        b"{\"type\":\"a\"}\n".to_vec()
    );
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Message {
    Ping { n: u32 },
}

#[test]
fn decode_classifies_every_parse_failure() {
    let bound = FrameBound::CEILING;
    assert_eq!(
        decode::<Message>(br#"{"type":"ping","n":1}"#, bound),
        Ok(Message::Ping { n: 1 })
    );
    assert_eq!(
        decode::<Message>(br#"{"type":"ping","n":}"#, bound),
        Err(DecodeError::Refused(Refusal::InvalidJson))
    );
    // The codec judges no envelope: a missing `type` is the protocol's.
    assert!(matches!(
        decode::<Message>(br#"{"n":1}"#, bound),
        Err(DecodeError::Invalid(_))
    ));
    assert_eq!(check_json(br#"{"n":1}"#, bound), Ok(()));
    assert_eq!(
        decode::<Message>(br#"{"type":"ping","n":1}x"#, bound),
        Err(DecodeError::Refused(Refusal::SecondValue))
    );
    assert!(matches!(
        decode::<Message>(br#"{"type":"pong","n":1}"#, bound),
        Err(DecodeError::Invalid(_))
    ));
    assert!(matches!(
        decode::<Message>(br#"{"type":"ping","n":1,"extra":2}"#, bound),
        Err(DecodeError::Invalid(_))
    ));
}
