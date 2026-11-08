//! Wire-only identities of `rocket.app/1`.
//!
//! Each is an opaque, engine-minted token (an [`Id`] or an [`Opaque`]) in a
//! newtype, so a thread id cannot be passed where an item id is expected.
//! Clients never parse them. They serialize as the inner token.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundError, Id, Opaque};

macro_rules! wire_id {
    ($(#[$meta:meta])* $name:ident($inner:ty)) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub $inner);

        impl $name {
            /// Validate `value` and wrap it.
            pub fn new(value: &str) -> Result<Self, BoundError> {
                <$inner>::new(value).map(Self)
            }

            /// The id's text.
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0.as_str())
            }
        }
    };
}

wire_id!(
    /// A thread.
    ThreadId(Id)
);
wire_id!(
    /// A turn of a thread.
    TurnId(Id)
);
wire_id!(
    /// An item of a thread. Items form a tree through their parents (PRD
    /// section 5B.6).
    ItemId(Id)
);
wire_id!(
    /// A server request (approval, input or elicitation). It travels with a
    /// [`crate::ident::Revision`] (PRD section 5B.12, "request id and a
    /// revision").
    RequestId(Id)
);
wire_id!(
    /// A client connection to the engine. Responses go only to the
    /// connection that asked (PRD RKT-RT-2).
    ConnectionId(Id)
);
wire_id!(
    /// A delegated agent: a task-owned child of one thread (PRD RKT-UC-9,
    /// RKT-RT-14).
    AgentId(Id)
);
wire_id!(
    /// A workflow run. Work mints it and owns every transition of the run
    /// (decision A21).
    RunId(Id)
);
wire_id!(
    /// A position in the engine's durable event log. Durable events replay
    /// from a cursor; live deltas carry none (PRD section 5B.12, "Events and
    /// resume").
    Cursor(Opaque)
);
