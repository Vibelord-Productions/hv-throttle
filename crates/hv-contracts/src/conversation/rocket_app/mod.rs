//! The `rocket.app/1` conversation protocol: Rocket!'s engine-owned body
//! protocol (PRD section 5B.12, the wire contract; section 5B.22 rule 1).
//!
//! It is strict JSON-RPC 2.0 with `jsonrpc` kept (Rocket! plan section 5,
//! "Protocol `rocket.app/1`"). The ten client methods of the first cut
//! (`initialize`, `thread/{start,resume,read}`, `item/page`,
//! `turn/{start,steer,interrupt}`, `request/answer`, `events/subscribe`) are
//! the base set. The thread methods (`thread/{fork,list,archive,page_from,
//! update}`), `turn/queue`, `input/status`, `connection/close`,
//! `review/start`, delegated agents
//! (`agent/*`), workflow runs (`workflow/*`), the model catalog
//! (`model/*`), run usage (`usage/read`) and the extension views
//! (`skills/list`, `mcp/status`, `hooks/list`) are added by name, each
//! needing a capability a client negotiates at `initialize`. Input
//! ownership is not a method: it lives on the bridge's `input_owner`, and a
//! take from another principal becomes a desk-side decision item that the
//! holder answers (architecture lock, Rocket! Q3). The `input/acquire`,
//! `input/release` and `input/transfer` methods are retired, and a frame
//! naming one is refused as an unknown method. The engine
//! sends seven server requests (`approval/command`, `approval/fileChange`,
//! `approval/permissions`, `input/request`, `mcp/elicitation`,
//! `work/result`, the [`result`] card, and `work/commission`, the commission
//! card) and streams the item log as `event`
//! notifications. Every item carries its engine, requested and served model
//! reference, request class, usage, timing and parent (PRD RKT-RT-7,
//! section 5B.6). There are eighteen item kinds,
//! and [`presentation`](mod@presentation) declares each kind's compact
//! form, body kinds, statuses, risk flags, action ids and pageable content
//! (PRD section 5B.22 rule 2). The types define the wire; the engine serves
//! only the methods its cut implements, and every other method is refused
//! `METHOD_NOT_FOUND`.
//!
//! Every message is at most the negotiated body bound, which the caller
//! passes to [`codec::decode`] and [`codec::encode`]; this module holds no
//! copy of it (PRD section 10.1; the bound is Lanes' `CONVERSATION_BODY_MAX_BYTES`,
//! negotiated as `conversation_session.max_body_bytes`, harness model HC-3
//! item 4). Every string is a bounded type ([`crate::ident`]), and content
//! larger than one chunk is read in pages with `item/page`.
//!
//! [`schema`] exports the message schemas inside the lanes2 schema subset
//! (bounded strings with `x-lanes-max-bytes` and `x-lanes-alphabet`, no
//! maps), and [`registration`] builds the `lanes.conversation-protocols/1`
//! row with the export's digest (HC-3 item 3). [`replay`] carries the
//! replay dispositions a client renders as a quiet note (architecture lock
//! L11, hyper-swift Q10). [`exec`] is the `rocket
//! exec` JSONL contract (PRD RKT-RT-8), and [`conformance`] the conformance
//! kit's expectation document (section 5B.22 rule 6).

pub mod agent;
pub mod catalog;
pub mod codec;
pub mod commission;
pub mod conformance;
pub mod exec;
pub mod extensions;
pub mod ids;
pub mod input;
pub mod item;
pub mod method;
pub mod outcome;
pub mod presentation;
pub mod registration;
pub mod replay;
pub mod request;
pub mod result;
pub mod rpc;
pub mod schema;
mod strict;
pub mod telemetry;
pub mod thread;
pub mod turn_instructions;
pub mod word10;
pub mod word12;
pub mod word4;
pub mod word5;
pub mod word6;
pub mod word7;
pub mod word8;
pub mod word9;
pub mod work;
pub mod workflow;

pub use crate::ident::*;
pub use crate::model::{Engine, ModelRef, ReasoningForm, RequestClass, RiskFlag, WireEnum};
pub use agent::*;
pub use catalog::*;
pub use commission::*;
pub use conformance::*;
pub use exec::*;
pub use extensions::*;
pub use ids::*;
pub use input::*;
pub use item::*;
pub use method::*;
pub use outcome::*;
pub use presentation::*;
pub use replay::*;
pub use request::*;
pub use result::*;
pub use rpc::*;
pub use telemetry::*;
pub use thread::*;
pub use turn_instructions::*;
pub use workflow::*;

/// The registered protocol id (harness model HC-3 item 3; PRD section 5B.12).
pub const PROTOCOL_ID: &str = "rocket.app";
/// The protocol's major version.
pub const PROTOCOL_VERSION: u32 = 1;
/// The JSON-RPC version every frame carries (Rocket! plan section 5: strict
/// JSON-RPC 2.0, `jsonrpc` kept).
pub const JSONRPC: &str = "2.0";
