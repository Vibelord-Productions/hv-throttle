//! The native tool set's contracts: typed arguments, their hand-written
//! schemas, the native descriptors, the request footprint and the typed
//! results (PRD RKT-TL-1, RKT-TL-2, RKT-CE-5, RKT-CE-6; SPEC-TOOLS decision
//! D-T1).
//!
//! The module is feature-free: the node executor and `hv-policy` decode and
//! judge typed arguments without `hv-engine` and without the
//! `conv-rocket-app` body protocol (decision A24, O-HC5 option (c)).
//! Nothing here decodes into `serde_json::Value`: arguments are checked
//! against the tool's schema by a small reader and then decoded into the
//! argument structs, which refuse unknown fields.
//!
//! * [`native`] names the native tools and holds one argument struct per
//!   tool, the bounds the decoder enforces and the decoder itself;
//! * [`schema`] builds the model-facing JSON Schema of each tool from the
//!   same bounds, so the schema and the decoder cannot drift, and reads the
//!   top-level keys of an argument text without building a JSON tree;
//! * [`descriptors`] builds the native descriptors of the engine's pack in
//!   the fixed pack order, from supplied bounds and supplied texts;
//! * [`footprint`] is what one call touches, derived from its typed
//!   arguments;
//! * [`effect`] is the resolved effect a decision covers and its digest,
//!   the second canonical digest beside the arguments digest;
//! * [`secret`] is how a call names a secret: a typed [`secret::SecretRef`]
//!   to a record under Throttle's custody, never a value, and the place for
//!   the id of the lease Throttle grants at dispatch;
//! * [`result`] holds the typed results, artifact references and MCP
//!   elicitation values an executor or a connector returns.
//!
//! Every bound, pack name and model-facing text is a parameter (PRD section
//! 10.1): the composition root fills them from the settings.

pub mod descriptors;
pub mod effect;
pub mod footprint;
pub mod native;
pub mod result;
pub mod schema;
pub mod secret;

mod reader;
