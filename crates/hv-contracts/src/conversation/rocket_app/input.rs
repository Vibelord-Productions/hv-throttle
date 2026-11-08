//! Input ownership, inbox dispositions and owner states (PRD RKT-RT-2,
//! RKT-RT-14; harness model HC-3 item 8).
//!
//! The engine is the one authority over who may send input to a thread,
//! for direct and bridged clients alike. Every word here is a contract value
//! of the Rocket! settings registry (`docs/contracts/rocket/settings-registry.json`
//! at bw-tools `3f5742997d`), spelled exactly as listed there.
//! `tests/ownership.rs` checks them against a checked-in copy of those
//! contract values.

use crate::model::wire_enum;

wire_enum! {
    /// What a connection may do to a thread: the contract value
    /// `input.ownership` (PRD RKT-RT-2).
    pub enum InputOwnership {
        /// Read and subscribe only. Every input-bearing call is refused
        /// `not_input_owner` before any effect.
        ReadOnly = "read_only",
        /// Send input. Several connections may hold it at once; one approval
        /// answer still wins.
        Input = "input",
    }
}

wire_enum! {
    /// How a connection's ownership changed: the `transitions` of the
    /// contract value `input.ownership` (PRD RKT-RT-2). `expire` and
    /// `revoke` are never caused by a timer of Rocket!'s own: the host's
    /// grant or the host principal causes them.
    pub enum OwnershipTransition {
        /// The connection took input.
        Acquire = "acquire",
        /// Input moved to another connection; the sender was downgraded in
        /// the same journaled step.
        Transfer = "transfer",
        /// The grant behind the connection expired.
        Expire = "expire",
        /// The host principal revoked the grant.
        Revoke = "revoke",
        /// The connection closed.
        Close = "close",
        /// The connection is draining: its queued inputs are delivered in
        /// order, then it closes.
        Drain = "drain",
    }
}

wire_enum! {
    /// Where an input-bearing call is: the contract value
    /// `inbox.disposition` (PRD RKT-RT-2, RKT-RT-14).
    pub enum InboxDisposition {
        /// Accepted and waiting for its turn.
        Queued = "queued",
        /// Taken by the engine's step loop.
        Taken = "taken",
        /// Folded into the running turn (a steer).
        Absorbed = "absorbed",
        /// Delivered as its own turn or answer.
        Delivered = "delivered",
        /// Cancelled; a [`CancelReason`] says why.
        Cancelled = "cancelled",
        /// Put back in the queue after a take that did not commit.
        Requeued = "requeued",
    }
}

impl InboxDisposition {
    /// Whether this disposition is final: the registry's `terminal` list
    /// (`absorbed`, `delivered`, `cancelled`). Every input-bearing call ends
    /// with exactly one terminal disposition.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            InboxDisposition::Absorbed | InboxDisposition::Delivered | InboxDisposition::Cancelled
        )
    }
}

wire_enum! {
    /// Why a queued input was cancelled: the `cancel_reasons` of the
    /// contract value `inbox.disposition`.
    pub enum CancelReason {
        /// The person cancelled it.
        User = "user",
        /// The grant behind its connection expired.
        Expired = "expired",
        /// The host principal revoked that grant.
        Revoked = "revoked",
        /// Its connection closed.
        Closed = "closed",
    }
}

wire_enum! {
    /// How `connection/close` ends a connection.
    pub enum CloseMode {
        /// Close now; queued inputs end `cancelled` with reason `closed`.
        Close = "close",
        /// Deliver the queued inputs in order first, then close.
        Drain = "drain",
    }
}

wire_enum! {
    /// The state of a background owner: a delegated agent, a background
    /// PTY command or a thread served by a background engine. The contract
    /// value `background.owner_state` (PRD RKT-RT-14).
    pub enum BackgroundOwnerState {
        /// Running now.
        Running = "running",
        /// Finished and delivered its one completion.
        Completed = "completed",
        /// Stopped on request.
        Stopped = "stopped",
        /// Its owner went away; no completion is manufactured.
        Abandoned = "abandoned",
        /// Not known, for example after a restart before reconciliation.
        Unknown = "unknown",
    }
}
