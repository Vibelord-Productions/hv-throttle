use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use bytes::Bytes;
use futures_util::StreamExt;
use hv_inference::dispatch::tap::{
    StreamFacts, StreamMarker, StreamScanner, TerminalEvent, UsageFacts,
};

use super::{SseScanner, SseSemanticTerminal, SseTerminalPolicy, UsageEvidence};

const EXPECTED_CORPUS_NAMES: &[&str] = &[
    "fixtures/provider/anthropic/sse-usage-zero.sse",
    "fixtures/provider/codex/sse-rate-limits-current.sse",
    "fixtures/provider/codex/sse-rate-limits-legacy.sse",
    "fixtures/provider/codex/sse-rate-limits-primary-only.sse",
    "fixtures/provider/codex/sse-rate-limits-relative-reset.sse",
    "fixtures/provider/codex/sse-response-failed-server-is-overloaded.sse",
    "fixtures/provider/codex/sse-response-failed-slow-down.sse",
    "fixtures/provider/codex/sse-usage-omitted.sse",
    "golden/in_anthropic_stream.sse",
    "golden/in_chatgpt_stream.sse",
    "golden/in_chatgpt_stream_done.sse",
    "golden/in_chatgpt_stream_empty.sse",
    "golden/in_openai_stream.sse",
    "golden/in_openai_stream_length.sse",
    "golden/in_openai_stream_multitool.sse",
    "golden/in_openai_stream_stop.sse",
];

#[derive(Clone, Copy)]
struct ReviewedDifference {
    corpus: &'static str,
    fact: &'static str,
    reason: &'static str,
}

const REVIEWED_DIFFERENCES: &[ReviewedDifference] = &[];

#[derive(Debug, PartialEq, Eq)]
struct LegacyFacts {
    usage: StreamUsageFacts,
    terminal_seen: bool,
    terminal_kind: TerminalKind,
    bytes: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
struct StreamUsageFacts {
    input: u64,
    output: u64,
    cache_read: u64,
    cache_creation: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum TerminalKind {
    Absent,
    StreamEnd,
    Completed,
    Incomplete,
    Failed,
}

#[derive(Debug, PartialEq, Eq)]
struct TapTerminalFacts {
    terminal_seen: bool,
    terminal_kind: TerminalKind,
}

fn corpus() -> Vec<(String, Vec<u8>)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut paths = Vec::new();
    for directory in [root.join("golden"), root.join("fixtures/provider")] {
        collect_sse_paths(&directory, &mut paths);
    }
    paths.sort();
    let names = paths
        .iter()
        .map(|path| {
            path.strip_prefix(&root)
                .expect("corpus path is under the test root")
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/")
        })
        .collect::<Vec<_>>();
    assert_eq!(
        names, EXPECTED_CORPUS_NAMES,
        "the recorded stream corpus changed; review and pin its sorted names"
    );
    paths
        .into_iter()
        .zip(names)
        .map(|(path, name)| (name, std::fs::read(path).expect("read recorded SSE stream")))
        .collect()
}

fn collect_sse_paths(directory: &Path, paths: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).expect("read recorded corpus directory") {
        let path = entry.expect("read corpus directory entry").path();
        if path.is_dir() {
            collect_sse_paths(&path, paths);
        } else if path.file_name().is_some_and(|name| name == "synthetic_one_machine_thinking.sse") {
            // This fixture exercises one-machine custody and is not a provider stream corpus input.
        } else if path.extension().is_some_and(|extension| extension == "sse") {
            paths.push(path);
        }
    }
}

fn chunks(stream: &[u8], split: Option<usize>) -> Vec<&[u8]> {
    match split {
        None => vec![stream],
        Some(offset) => vec![&stream[..offset], &stream[offset..]],
    }
}

fn policy_for(corpus_name: &str) -> SseTerminalPolicy {
    if corpus_name.contains("anthropic") {
        SseTerminalPolicy::AnthropicMessageStop
    } else if corpus_name.starts_with("fixtures/provider/codex/") {
        SseTerminalPolicy::ResponsesCompleted
    } else {
        SseTerminalPolicy::Compatible
    }
}

fn plain_marker_lines(stream: &[u8]) -> u64 {
    const MARKERS: &[&[u8]] = &[
        b"usage",
        b"message_start",
        b"message_delta",
        b"message_stop",
        b"response.completed",
        b"response.incomplete",
        b"response.failed",
        b"\"error\"",
        b"[DONE]",
    ];
    stream
        .split(|byte| *byte == b'\n')
        .filter(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.starts_with(b"event: ") {
                return false;
            }
            let payload = line.strip_prefix(b"data: ").unwrap_or(line);
            MARKERS.iter().any(|marker| {
                payload
                    .windows(marker.len())
                    .any(|window| window == *marker)
            })
        })
        .count() as u64
}

fn tap_terminal_facts(facts: &StreamFacts) -> TapTerminalFacts {
    let terminal_kind = match facts.end_event {
        Some(StreamMarker::Done) => TerminalKind::StreamEnd,
        Some(StreamMarker::MessageStop | StreamMarker::ResponseCompleted) => {
            TerminalKind::Completed
        }
        Some(StreamMarker::ResponseIncomplete) => TerminalKind::Incomplete,
        Some(StreamMarker::ResponseFailed | StreamMarker::Error) => TerminalKind::Failed,
        Some(StreamMarker::MessageStart | StreamMarker::MessageDelta) | None => {
            TerminalKind::Absent
        }
    };
    TapTerminalFacts {
        terminal_seen: matches!(facts.terminal, Some(TerminalEvent::Complete)),
        terminal_kind,
    }
}

fn tap_terminal_facts_for_policy(
    facts: &StreamFacts,
    policy: SseTerminalPolicy,
) -> TapTerminalFacts {
    let mut tap = tap_terminal_facts(facts);
    if tap.terminal_kind == TerminalKind::StreamEnd {
        tap.terminal_seen = policy == SseTerminalPolicy::Compatible;
        tap.terminal_kind = TerminalKind::Absent;
    }
    tap
}

async fn run_legacy(stream_chunks: &[&[u8]], policy: SseTerminalPolicy) -> LegacyFacts {
    let input = stream_chunks
        .iter()
        .map(|chunk| Ok::<Bytes, std::io::Error>(Bytes::copy_from_slice(chunk)))
        .collect::<Vec<_>>();
    let seen = Arc::new(Mutex::new(None));
    let seen_out = Arc::clone(&seen);
    let mut scanner = SseScanner::new(
        Body::from_stream(futures_util::stream::iter(input)).into_data_stream(),
        0,
        Arc::new(move |evidence: UsageEvidence| {
            *seen_out.lock().expect("legacy evidence lock") = Some(evidence);
        }),
        None,
        None,
        policy,
    );
    let mut forwarded = Vec::new();
    while let Some(chunk) = scanner.next().await {
        forwarded.extend_from_slice(&chunk.expect("legacy scanner forwards corpus bytes"));
    }
    let _evidence = seen
        .lock()
        .expect("legacy evidence lock")
        .clone()
        .expect("legacy scanner settles the stream");
    LegacyFacts {
        usage: StreamUsageFacts {
            input: scanner.input_tokens,
            output: scanner.output_tokens,
            cache_read: scanner.cache_read,
            cache_creation: scanner.cache_creation,
        },
        terminal_seen: scanner.terminal_seen,
        terminal_kind: match scanner.semantic_terminal {
            SseSemanticTerminal::Absent => TerminalKind::Absent,
            SseSemanticTerminal::Completed => TerminalKind::Completed,
            SseSemanticTerminal::Incomplete => TerminalKind::Incomplete,
            SseSemanticTerminal::Failed(_) => TerminalKind::Failed,
        },
        bytes: forwarded,
    }
}

fn reviewed_keys() -> BTreeSet<(String, String)> {
    let keys = REVIEWED_DIFFERENCES
        .iter()
        .map(|difference| (difference.corpus, difference.fact))
        .collect::<Vec<_>>();
    assert!(
        REVIEWED_DIFFERENCES
            .iter()
            .all(|difference| !difference.reason.is_empty()),
        "every reviewed difference needs a reason"
    );
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    assert_eq!(keys, sorted, "reviewed differences must be sorted");
    keys.into_iter()
        .map(|(corpus, fact)| (corpus.to_owned(), fact.to_owned()))
        .collect()
}

fn record_difference(
    observed: &mut BTreeSet<(String, String)>,
    corpus: &str,
    fact: &str,
    differs: bool,
) {
    if differs {
        let key = (corpus.to_owned(), fact.to_owned());
        let reviewed = REVIEWED_DIFFERENCES
            .iter()
            .find(|difference| difference.corpus == corpus && difference.fact == fact);
        assert!(
            reviewed.is_some(),
            "unreviewed parity difference: {corpus} {fact}"
        );
        observed.insert(key);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tap_usage_and_terminal_facts_match_sse_scanner_on_the_recorded_corpus() {
    let reviewed = reviewed_keys();
    let mut observed_differences = BTreeSet::new();
    for (corpus_name, stream) in corpus() {
        let expected_marked_lines = plain_marker_lines(&stream);
        let offsets = if stream.len() < 2 * 1024 {
            (0..=stream.len()).map(Some).collect::<Vec<_>>()
        } else {
            [3, 17, 41, 89]
                .into_iter()
                .filter(|offset| *offset <= stream.len())
                .map(Some)
                .collect::<Vec<_>>()
        };
        for split in std::iter::once(None).chain(offsets) {
            let stream_chunks = chunks(&stream, split);
            let mut tap = StreamScanner::new();
            let mut forwarded = Vec::new();
            for chunk in &stream_chunks {
                let output = tap.scan(chunk);
                forwarded.extend_from_slice(&output.bytes);
            }
            let tap_facts = tap.finish();
            let legacy = run_legacy(&stream_chunks, policy_for(&corpus_name)).await;

            assert_eq!(forwarded, stream, "tap changed bytes for {corpus_name}");
            assert_eq!(
                legacy.bytes, stream,
                "legacy scanner changed bytes for {corpus_name}"
            );
            assert_eq!(tap_facts.forwarded_bytes, stream.len() as u64);
            assert_eq!(tap_facts.parsed_lines, expected_marked_lines);
            assert_eq!(tap_facts.marked_lines, expected_marked_lines);

            let tap_usage = match tap_facts.usage {
                UsageFacts::Unknown => StreamUsageFacts {
                    input: 0,
                    output: 0,
                    cache_read: 0,
                    cache_creation: 0,
                },
                UsageFacts::Known {
                    input_tokens,
                    output_tokens,
                    cache_read_tokens,
                    cache_creation_tokens,
                } => StreamUsageFacts {
                    input: input_tokens,
                    output: output_tokens,
                    cache_read: cache_read_tokens.unwrap_or(0),
                    cache_creation: cache_creation_tokens.unwrap_or(0),
                },
            };
            assert_eq!(tap_usage, legacy.usage, "usage drift for {corpus_name}");

            let policy = policy_for(&corpus_name);
            let tap_terminal = tap_terminal_facts_for_policy(&tap_facts, policy);
            record_difference(
                &mut observed_differences,
                &corpus_name,
                "terminal_seen",
                tap_terminal.terminal_seen != legacy.terminal_seen,
            );
            assert_eq!(
                tap_terminal.terminal_kind, legacy.terminal_kind,
                "terminal kind drift for {corpus_name}"
            );
        }
    }
    assert_eq!(observed_differences, reviewed);
}

#[tokio::test(flavor = "current_thread")]
async fn sabotage_responses_done_as_completion_turns_parity_red() {
    let stream = b"data: [DONE]\n";
    let mut tap = StreamScanner::new();
    tap.scan(stream);
    let facts = tap.finish();
    let legacy = run_legacy(&[stream], SseTerminalPolicy::ResponsesCompleted).await;
    let mut sabotaged = tap_terminal_facts(&facts);
    sabotaged.terminal_seen = true;
    sabotaged.terminal_kind = TerminalKind::Completed;
    assert_ne!(
        (sabotaged.terminal_seen, sabotaged.terminal_kind),
        (legacy.terminal_seen, legacy.terminal_kind),
        "a tap that treats Responses [DONE] as completion must fail parity"
    );
}
