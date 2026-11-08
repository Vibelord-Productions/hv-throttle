//! INT-08 beside INT-04 (Lanes 2.0 plan lane D4, BEY-6988): a Lanes-bound
//! request is grant-scoped, so lane-bus T3 turn delivery never shapes its
//! prompt bytes — exactly as an attempt-carrier request — until a bound
//! injection path is qualified. The same lane trace, the same managed client
//! token and the same pending message ARE shaped into an unbound request on
//! the same app (the control), so the bound zero is never vacuous.
//!
//! Sabotage leg (run in the managed job, must turn this file red): the
//! Anthropic `DeliveryContext` sites pass `grant_scoped: false` again.

mod lanes2_d4_support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use lanes2_d4_support::*;
use throttle::execution_grant::LanesSpendPosture;
use throttle::lane_bus::registry::LaneRegistry;
use throttle::lane_bus::{
    install_inbox_store, Envelope, Harness, InboxError, InboxMetrics, LaneMessageStore, LaneTrace,
    MessageId, MessageMeta, MessageState, PendingBatch, QueueRequest, RegistryObservation,
};

const MARKER: &str = "d4-bound-delivery-marker";

/// A one-message in-memory inbox: every lane trace holds the same pending
/// message until it is acknowledged (never, here).
#[derive(Default)]
struct OneMessage {
    delivered: Mutex<Vec<Vec<MessageId>>>,
    pending_reads: AtomicUsize,
}

fn now_ms() -> u64 {
    now() * 1_000
}

fn envelope(to: &LaneTrace) -> Envelope {
    Envelope {
        id: MessageId(format!("{:032x}", 4)),
        from: "lanes/bw-tools/sender".to_owned(),
        to: to.as_str().to_owned(),
        text: MARKER.to_owned(),
        queued_at: now_ms().saturating_sub(1_000),
        expires_at: now_ms() + 3_600_000,
        delivered_at: None,
    }
}

impl LaneMessageStore for &'static OneMessage {
    fn queue(&self, _req: QueueRequest<'_>) -> Result<MessageMeta, InboxError> {
        Err(InboxError::Unavailable)
    }

    fn list(
        &self,
        to: &LaneTrace,
        _include_text: bool,
        _limit: usize,
        _now_ms: u64,
    ) -> Result<Vec<MessageMeta>, InboxError> {
        let message = envelope(to);
        Ok(vec![MessageMeta {
            id: message.id,
            from: message.from,
            to: message.to,
            state: MessageState::Queued,
            queued_at: message.queued_at,
            expires_at: message.expires_at,
            delivered_at: None,
            acked_at: None,
            text_bytes: MARKER.len(),
            text: None,
        }])
    }

    fn pending(
        &self,
        to: &LaneTrace,
        max_messages: usize,
        max_bytes: usize,
        _now_ms: u64,
    ) -> Result<PendingBatch, InboxError> {
        self.pending_reads.fetch_add(1, Ordering::SeqCst);
        let mut batch = PendingBatch::default();
        if max_messages > 0 && MARKER.len() <= max_bytes {
            batch.bytes = MARKER.len();
            batch.envelopes.push(envelope(to));
        }
        Ok(batch)
    }

    fn has_pending(&self, _to: &LaneTrace) -> bool {
        true
    }

    fn mark_delivered(&self, ids: &[MessageId], _now_ms: u64) -> Result<usize, InboxError> {
        self.delivered.lock().unwrap().push(ids.to_vec());
        Ok(ids.len())
    }

    fn ack(
        &self,
        _id: &MessageId,
        _caller: &LaneTrace,
        _now_ms: u64,
    ) -> Result<MessageMeta, InboxError> {
        Err(InboxError::NotFound)
    }

    fn expire(&self, _now_ms: u64) -> Result<usize, InboxError> {
        Ok(0)
    }

    fn metrics(&self) -> InboxMetrics {
        InboxMetrics::default()
    }
}

fn inbox() -> &'static OneMessage {
    static INBOX: OnceLock<&'static OneMessage> = OnceLock::new();
    INBOX.get_or_init(|| {
        let inbox: &'static OneMessage = Box::leak(Box::default());
        assert!(install_inbox_store(Box::new(inbox)), "first install wins");
        inbox
    })
}

/// A Claude Code turn whose final user message delivery can extend.
fn turn() -> serde_json::Value {
    serde_json::json!({
        "model": CLAUDE_MODEL,
        "max_tokens": 8,
        "messages": [
            {"role": "user", "content": "start"},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": [{"type": "text", "text": "next"}]}
        ]
    })
}

#[tokio::test]
async fn a_lanes_bound_request_is_never_shaped_by_turn_delivery() {
    let inbox = inbox();
    let recorder = Recorder::bind(always_ok()).await;
    let authority = authority();
    let mut config = claude_config(
        &recorder.url(),
        vec![claude_subscription(
            "claude/one",
            CLAUDE_SUB_ONE,
            &recorder.url(),
        )],
        None,
    );
    config.server.lane_messaging = true;
    let app = App::serve(config, shared(&authority)).await;
    let trace = format!("lanes/wsd4t3/lane-{}", next_ordinal());
    let lane = LaneTrace::parse(&trace).expect("a lane trace");
    // What the serve path's H1 hook records for an own-token lane request.
    LaneRegistry::global().observe(RegistryObservation {
        trace: &lane,
        pool: "claude",
        install_authority: tokens()
            .reserved_capacity_install_authority()
            .local_authority_id(),
        harness: Harness::Claude,
        model: CLAUDE_MODEL,
        address: None,
        host: None,
        now_ms: now_ms(),
    });
    let token = claude_other_token();
    let grant = sign(&bound_to(
        root_claims(LanesSpendPosture::PaidPermitted, &[CLAUDE_MODEL]),
        token,
    ));

    // Control: the unbound turn on the same trace and token is shaped.
    let response = app
        .post_headers(
            MESSAGES_PATH,
            turn(),
            &[("x-api-key", token), ("x-throttle-trace", &trace)],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    let seen = recorder.seen();
    assert_eq!(seen.len(), 1);
    assert!(
        String::from_utf8_lossy(&seen[0].body).contains(MARKER),
        "control: delivery shapes an unbound turn on this fixture: {}",
        String::from_utf8_lossy(&seen[0].body)
    );
    let reads_before = inbox.pending_reads.load(Ordering::SeqCst);

    // The Lanes-bound turn: the canonical bytes, no inbox read for a block.
    let response = app
        .post_headers(
            MESSAGES_PATH,
            turn(),
            &[
                ("x-api-key", token),
                ("x-throttle-trace", &trace),
                (throttle::execution_grant::LANES_BINDING_HEADER, &grant),
            ],
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    let seen = recorder.seen();
    assert_eq!(seen.len(), 2);
    assert!(
        !String::from_utf8_lossy(&seen[1].body).contains(MARKER),
        "a Lanes-bound turn was shaped: {}",
        String::from_utf8_lossy(&seen[1].body)
    );
    assert_eq!(
        inbox.pending_reads.load(Ordering::SeqCst),
        reads_before,
        "a grant-scoped request never reads the inbox for a block"
    );
}
