//! Observed stream metadata; the future tap forwards response bytes unchanged.

/// Known token counts only; `Unknown` must never be treated as zero usage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageFacts {
    /// No authoritative usage observation exists.
    Unknown,
    /// Provider-reported counts; an absent cache count remains unknown.
    Known {
        /// Input tokens reported by the provider.
        input_tokens: u64,
        /// Output tokens reported by the provider.
        output_tokens: u64,
        /// Cache-read input tokens, when reported.
        cache_read_tokens: Option<u64>,
        /// Cache-creation input tokens, when reported.
        cache_creation_tokens: Option<u64>,
    },
}

/// Terminal evidence only; an absent marker is not a successful completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalEvent {
    /// A provider success marker was observed.
    Complete,
    /// A provider error marker was observed.
    UpstreamError,
    /// The client cancelled.
    ClientGone,
    /// Transport ended without a definitive provider marker.
    UnexpectedEnd,
    /// The configured stream limit stopped forwarding.
    BodyLimit,
    /// The stream deadline elapsed.
    Deadline,
}

/// Stream observations contain no response content; the tap never rewrites payload bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamFacts {
    /// Bytes forwarded to the client, including committed content.
    pub forwarded_bytes: u64,
    /// Whether content crossed the replay boundary.
    pub committed: bool,
    /// Latest authoritative usage, otherwise unknown.
    pub usage: UsageFacts,
    /// Terminal evidence, if observed.
    pub terminal: Option<TerminalEvent>,
}
