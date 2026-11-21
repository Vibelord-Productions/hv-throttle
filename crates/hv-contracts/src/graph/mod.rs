//! The GraphLake contracts (`hv-contracts::graph`): the closed graph
//! vocabulary, the fact envelope every owner outbox carries, the feed port
//! the projector reads, the projection seal, and the derived-read envelope
//! and v1 products (L23, HV-47; SPEC-GL `docs/architecture/graphlake.md`).
//!
//! GraphLake is a derived read model. Every durable fact keeps one owner;
//! the graph holds metadata, digests, extents and references, never content,
//! and every state-changing action returns to the owner with the expected
//! revision. These modules are types and pure checks only:
//!
//! * [`vocab`], the closed vocabulary: [`vocab::FactKind`],
//!   [`vocab::NodeKind`], [`vocab::EdgeKind`], [`vocab::RecordFamily`] and the
//!   one table [`vocab::FACT_KINDS`] giving each kind its owner lane, record
//!   family, sequence rule, required identities and node and edge upserts;
//! * [`fact`], the [`fact::GraphFact`] envelope (the typed body of a store
//!   port [`crate::ports::store::OutboxFact`]), its canonical `fact_id`, its
//!   structural check and its validation, which quarantines a fact missing a
//!   required identity instead of guessing one, and the
//!   [`fact::ObservedFact`] a projector reads it as;
//! * [`spelling`], the one canonical spelling of each typed identity as the
//!   owner-issued id of the record it keys
//!   ([`spelling::CanonicalSubject`]), shared by producers' subject ids and
//!   the projector's edge endpoints;
//! * [`feed`], the [`feed::FactFeed`] port: one owner store's outbox tail as
//!   the store port's [`crate::ports::store::OutboxPage`], the snapshot an
//!   owner generates from its records for a rebuild, and the owner's cursor
//!   order ([`feed::FactFeed::cursor_order`]), and the wire of the
//!   owner-socket transport that carries it, `hv.graph.feed/1`
//!   ([`feed::wire`]: messages and protocol steps, no I/O);
//! * [`journal_encoding`], the projector journal's encodings and the one
//!   reader of the document's `encoding` member that the projector and the
//!   supervisor share;
//! * [`seal`], the [`seal::ProjectionSeal`]: the watermark vector, content
//!   versions, revisions, read basis and digest of one projection, and
//!   whether it covers a required cut ([`seal::ProjectionSeal::cut_coverage`]);
//! * [`read`], the [`read::DerivedReadRequest`] and
//!   [`read::DerivedReadResult`] envelope with its bounds;
//! * [`products`], the parameters and rows of `graph.work.explain`,
//!   `graph.cost.explain` and `graph.context.discover`;
//! * [`store`], the backend-neutral `GraphStore` protocol of the workspace
//!   context observatory: the [`store::GraphStore`] and
//!   [`store::GraphStoreTx`] traits, their batch, read and token types, the
//!   in-memory [`store::mem::MemGraphStore`] and, with the cargo feature
//!   `conformance`, the 15-case conformance suite. It moved here from
//!   `throttle-observatory` in C2 (BEY-7715), and `throttle-observatory`
//!   re-exports it.
//!
//! `fact_id` does not include the store, its incarnation or the cursor: the
//! subject's authority namespace already scopes the owner-issued id, and a
//! restore or a new incarnation of the store must keep the same fact identity
//! so that a replayed fact deduplicates against the one already projected.
//!
//! The store identity, outbox cursor, owner epoch, outbox fact and page are
//! the store port's ([`crate::ports::store`]); this module reuses them and
//! defines none of its own. The GraphLake engine client, the projector, the
//! facade and the products' handlers belong to `hv-capabilities::graph`. No
//! socket, database or async runtime enters this module: [`feed::wire`] is
//! the transport's messages and steps only, and its two ends live in
//! `hv-node-runtime::feed_socket` and `hv-capabilities::graph::owner_socket`.

pub mod fact;
pub mod feed;
pub mod journal_encoding;
pub mod products;
pub mod projector_settings;
pub mod read;
pub mod seal;
pub mod spelling;
pub mod store;
pub mod vocab;
