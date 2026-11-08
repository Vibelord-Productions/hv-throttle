//! Bounded monotonic request timings. These are diagnostics, never admission,
//! retry, usage or money authority. Missing boundaries stay null.
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestTimings {
    pub pool_wait_ms: Option<u64>,
    pub capacity_wait_ms: Option<u64>,
    pub retry_backoff_ms: Option<u64>,
    pub dispatch_to_headers_ms: Option<u64>,
    pub dispatch_to_first_body_ms: Option<u64>,
    pub terminal_to_body_end_ms: Option<u64>,
    pub end_to_end_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CancellationOrigin {
    Consumer,
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    Responses,
    Messages,
    Compatible,
    Translated,
}

#[derive(Clone)]
pub(crate) struct RequestTiming {
    started: Instant,
    inner: Arc<Mutex<TimingState>>,
    force: Option<tokio_util::sync::CancellationToken>,
}
#[derive(Default)]
struct TimingState {
    values: RequestTimings,
    dispatch: Option<Instant>,
    first_body: Option<Instant>,
    parser_kind: Option<ParserKind>,
}
#[derive(Clone, Copy)]
pub(crate) enum WaitKind {
    Pool,
    Capacity,
    Retry,
}
pub(crate) struct WaitSpan {
    timing: RequestTiming,
    start: Instant,
    kind: WaitKind,
}

impl RequestTiming {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::with_cancellation(None)
    }
    pub fn with_cancellation(force: Option<tokio_util::sync::CancellationToken>) -> Self {
        Self {
            started: Instant::now(),
            inner: Arc::new(Mutex::new(TimingState::default())),
            force,
        }
    }
    pub fn cancellation_origin(
        &self,
        consumer_cancelled: Option<bool>,
    ) -> Option<CancellationOrigin> {
        if self
            .force
            .as_ref()
            .is_some_and(|force| force.is_cancelled())
        {
            Some(CancellationOrigin::Shutdown)
        } else if consumer_cancelled == Some(true) {
            Some(CancellationOrigin::Consumer)
        } else {
            None
        }
    }
    pub fn deadline(&self, budget_ms: u64) -> Option<Instant> {
        self.started.checked_add(Duration::from_millis(budget_ms))
    }
    pub fn wait(&self, kind: WaitKind) -> WaitSpan {
        WaitSpan {
            timing: self.clone(),
            start: Instant::now(),
            kind,
        }
    }
    pub fn dispatch(&self) {
        let mut state = self.inner.lock();
        state.dispatch = Some(Instant::now());
        state.first_body = None;
        state.values.dispatch_to_headers_ms = None;
        state.values.dispatch_to_first_body_ms = None;
        state.parser_kind = None;
    }
    pub fn set_parser_kind(&self, kind: ParserKind) {
        self.inner.lock().parser_kind = Some(kind);
    }
    pub fn parser_kind(&self) -> Option<ParserKind> {
        self.inner.lock().parser_kind
    }
    pub fn headers(&self) {
        let mut state = self.inner.lock();
        state.values.dispatch_to_headers_ms = state.dispatch.map(|t| millis(t.elapsed()));
    }
    pub fn first_body(&self) {
        let mut state = self.inner.lock();
        if state.first_body.is_none() {
            state.first_body = Some(Instant::now());
            state.values.dispatch_to_first_body_ms = state.dispatch.map(|t| millis(t.elapsed()));
        }
    }
    pub fn finish(&self, terminal_to_body_end_ms: Option<u64>) -> RequestTimings {
        let mut result = self.inner.lock().values.clone();
        result.terminal_to_body_end_ms = terminal_to_body_end_ms;
        result.end_to_end_ms = Some(millis(self.started.elapsed()));
        result
    }
}
impl Drop for WaitSpan {
    fn drop(&mut self) {
        let elapsed = millis(self.start.elapsed());
        let mut state = self.timing.inner.lock();
        let value = match self.kind {
            WaitKind::Pool => &mut state.values.pool_wait_ms,
            WaitKind::Capacity => &mut state.values.capacity_wait_ms,
            WaitKind::Retry => &mut state.values.retry_backoff_ms,
        };
        *value = Some(value.unwrap_or(0).saturating_add(elapsed));
    }
}
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn boundaries_are_monotonic_and_missing_stays_null() {
        let timing = RequestTiming::new();
        assert!(timing.finish(None).dispatch_to_headers_ms.is_none());
        let deadline = timing.deadline(90_000).unwrap();
        {
            let _span = timing.wait(WaitKind::Pool);
            tokio::time::advance(Duration::from_secs(3)).await;
        }
        {
            let _span = timing.wait(WaitKind::Capacity);
            tokio::time::advance(Duration::from_secs(7)).await;
        }
        timing.dispatch();
        tokio::time::advance(Duration::from_millis(100)).await;
        timing.headers();
        tokio::time::advance(Duration::from_millis(50)).await;
        timing.first_body();
        let observed = timing.finish(Some(0));
        assert_eq!(observed.pool_wait_ms, Some(3000));
        assert_eq!(observed.capacity_wait_ms, Some(7000));
        assert_eq!(observed.dispatch_to_headers_ms, Some(100));
        assert_eq!(observed.dispatch_to_first_body_ms, Some(150));
        assert_eq!(observed.end_to_end_ms, Some(10_150));
        assert_eq!(
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
            79_850
        );
    }
}
