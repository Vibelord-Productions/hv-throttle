//! Hypervibe shared contracts (`hv-contracts`).
//!
//! The planned crate holds the shared wire, schema and descriptor types that
//! every other Hypervibe crate may depend on; it depends on no other Hypervibe
//! crate (`docs/architecture/cargo/dependency-map.json`). It holds these
//! modules:
//!
//! * [`settings`], the one settings descriptor model of decision R10, whose
//!   only writer will be `hv-control::profile` (HVT-DUP-02);
//! * [`command`], the typed command descriptors generated from the registry
//!   and the handler port that connects an ActionId to its owner (A03);
//! * [`contribution`], what an extension package may contribute to the
//!   Rocket! engine by tier, as types only (PRD section 5B.13);
//! * [`effect`], the one effect vocabulary and the one exposure vocabulary
//!   (A47), with their projections to the engine's effect and visibility
//!   classes, the gateway's effect word and the command registry's effect
//!   words;
//! * [`package`], the package identities: the [`package::PackageId`] a
//!   manifest declares, and [`package::RunPin`], the one identity of the
//!   package generation a run pins for every attempt of the run (AR-3,
//!   plugins Q4). Rocket!'s adoption journal record is its source fact, and
//!   the registry's `registry.adoptions` row is a projection of it, never a
//!   second pin;
//! * [`money`], the money types and arithmetic over supplied integer rates
//!   (HVT-EDGE-03), whose rate source is the inference domain's price table;
//! * [`workspace`], the workspace enrollment record
//!   (`hypervibe.workspace-enrollment/1`) that `hyper workspace add` answers,
//!   with its dirty-input digest and workspace id rules (HV-01, GOAL-05);
//! * [`usage`], the `QuotaObservation` v1 usage observation types: the raw
//!   provider-meter evidence record, its closed labels and its schema version
//!   (HVT-EDGE-03), whose capture point and sink stay in the inference domain;
//! * [`account_identity`], the physical-account keys and their rank that a
//!   usage observation names (HVT-EDGE-03), whose evidence classifiers stay
//!   with the credential owner;
//! * [`refusal`], the contracts §8 refusal codes and document (HVT-WORKER-02):
//!   one taxonomy for the worker, with the edge's `DispatchRefusal` delta pinned
//!   beside it in `throttle` until it unifies;
//! * [`attempt`], the admitted-attempt carrier header the relay injects and the
//!   edge reads (contracts §4), where the attempt descriptor arrives later;
//! * [`ident`], bounded wire strings, lists and the identities every contract
//!   shares (the lanes2 bounds and alphabets), and [`ident::SqlIdent`], the
//!   one reviewed SQL identifier helper (decision L25.6 (b), BEY-7873);
//! * [`registry`], the pure capability registry snapshot and projection
//!   contract used by package, skill, tool and completion listings (A46,
//!   PLG-FR-20 and PLG-FR-41);
//! * [`identity`], the [`identity::PrincipalRef`] that names a person,
//!   device, machine or lane agent acting inside one organization, as the
//!   service's `identity` module records it, the [`identity::GrantSubject`]
//!   a grant is for: a principal, a team or a workspace (hypervibe-service),
//!   the [`identity::TeamRef`] a record names for its team scope,
//!   the person's [`identity::MembershipRole`], and the session-introspection
//!   documents `hypervibe.session-introspection/1` in
//!   [`identity::introspection`] (S2, BEY-7637);
//! * [`model`], model references, engine kinds, request classes and the other
//!   contract enums the ports and protocols name;
//! * [`mention`], typed mention references, their origins, reserved prefixes,
//!   and refusals (RKT-UX-26, A36), with labels excluded from identity;
//! * [`eval`], the evaluation contracts for one candidate: the
//!   [`eval::EvalCase`] pinned before the check, the [`eval::EvalRun`] that
//!   executed it and the independent [`eval::Verdict`] bound to the candidate
//!   digest and the base, with the pure checks that refuse a mismatched
//!   source revision, a rewritten candidate and a self-verifying producer
//!   (BEY-7593; Reactor owns them since 8 November 2026), the bounded
//!   reason a rejection carries ([`eval::RejectReason`], C-10), and the one
//!   definition of the receiver's [`eval::Disposition`] (ruling C-10), which
//!   the service records;
//! * [`installation`], the installation contracts (HV-INST-01): release set,
//!   trust policy, installation policy, local installation, bootstrap
//!   bindings, activation receipt, `doctor/1` and the setup outcome, plus
//!   the owner migration contract (`hypervibe.migration/1`, installer
//!   gate 3) in [`installation::migration`], and the service's bootstrap
//!   record (`hypervibe.service-bootstrap/1`) in
//!   [`installation::service_bootstrap`];
//! * [`run_receipt`], the run receipt `hypervibe.run-receipt/1`: one
//!   commissioned run's full cost, joined from the service store,
//!   hv-inference's usage store and Reactor's job receipts by a pure
//!   [`run_receipt::assemble`], where an unknown cost is never zero (HV-06,
//!   BEY-7611);
//! * [`ports`], the small transport-neutral ports the Rocket! engine drives,
//!   each a trait plus the plain values that cross it (A21, Rocket! plan
//!   section 4): work, inference and the model catalog, policy,
//!   capabilities, hooks, the generic inbox, session identity, the context
//!   store, settings reads and writes, instruction documents, the checkout
//!   owner, the control store and Throttle's envelope vault for credential
//!   values; the inference port carries message parts with inline attachments,
//!   opaque reasoning by reference, request controls with their receipt and
//!   typed inference refusals, and its one catalogue read port serves the
//!   catalogue document; beside the Work port, the body
//!   `hv.work-unresolved/1` names the act a person owes for an outcome that
//!   `hyper work reconcile` did not confirm ([`ports::work::unresolved`]);
//! * [`build`], the finite build job contracts (HV-REACTOR-03, BEY-7489):
//!   validated ids, the full BuildCTL job state union, the custody identity,
//!   the store/epoch/sequence cursor with the event page, the cancel and
//!   priority receipts and the worker's admission refusal, where no state
//!   collapses into a generic finished flag and the worker receipt keeps
//!   unknown additive keys in an explicit `extra` map;
//! * [`tools`], the native tool set's typed arguments, hand-written
//!   schemas, native descriptors, request footprint, resolved effect,
//!   secret references and typed results (PRD RKT-TL-1), feature-free so
//!   the node executor and `hv-policy` read them without the body protocol;
//! * [`graph`], the GraphLake contracts (L23, HV-47): the closed graph
//!   vocabulary and its kind table, the `GraphFact` envelope every owner
//!   outbox carries, the `FactFeed` port, the `ProjectionSeal`, and the
//!   derived-read envelope with the v1 products `graph.work.explain`,
//!   `graph.cost.explain` and `graph.context.discover`, and the observatory's
//!   backend-neutral `GraphStore` protocol in [`graph::store`] (C2,
//!   BEY-7715), whose 15-case conformance suite the cargo feature
//!   `conformance` compiles;
//! * [`device_pairing`], the pairing fact's one rule: whether a personal
//!   install holds a live device pairing, judged by every wall of the phone's
//!   relay road with the reader handed in (LNS-FR-46);
//! * [`device_socket`], the device road on `hv-device.sock` (HVS-FR-06 and
//!   FR-07): a pairing offer and claim, the binding a paired phone acts by,
//!   a connection's one-time reference and the closed words it is refused with;
//! * [`env_scrub`], the fixed contract default `tools.env.scrub_keys`:
//!   the variable names (provider and Throttle credentials, socket paths,
//!   device-pairing material, grant tokens and other secrets) no process an
//!   agent starts may receive, with the one matcher every executor shares
//!   (PRD RKT-SF-8, RKT-SF-2; BEY-7555);
//! * [`conversation`]: the Lanes-owned decision members that grow outside
//!   the frozen `lanes-protocol::envelope` (the routing block and its
//!   `lanes.routing/1` sibling, the `command.inbox.reassign` payload and
//!   the single home of the lane identity, `LaneIdentity`;
//!   LNS-FR-15, LNS-FR-18, LNS-FR-58), the decisions-index row with its
//!   publisher contract (LNS-FR-16), and the Rocket!-owned `rocket.app/1`
//!   body protocol, compiled only with the cargo feature `conv-rocket-app`
//!   (PRD section 5B.22 rule 1, O-HC5 option (c)), and the feature-free
//!   `hv.session-list/1` document that `hyper session list` answers
//!   ([`conversation::session_list`]);
//! * [`operations`]: Operations' readings on the wire,
//!   `hypervibe.operations-readings/1`, as `command.operations.readings`
//!   answers them: per item a value (figure, state or table) or one of nine
//!   closed absent codes, bounded and closed (VIBE-3445; the design
//!   system's `OperationsReading`).
//! * [`projection_facts`]: the common facts every added projection carries,
//!   `hypervibe.projection-facts/1` (VIBE-3861 section 4): source and its
//!   revision, who attests it, freshness, coverage, and each action's
//!   availability with one closed reason vocabulary.
//! * [`local_file`]: the access recheck of a local-file mention (Wave 5,
//!   journey 4): a pure check that only narrows the read tool's path guard,
//!   and the one list of credential places in a person's home.
//! * [`upload`]: a file a person dropped (row 5c-18): a reference to the
//!   stored copy, never its bytes; one outcome per file with a closed
//!   refusal word; the attachment facts as one closed word.
//!
//! The crate does no I/O and starts no process. Its root denies
//! `clippy::disallowed_methods`, as every production crate root does.
#![deny(clippy::disallowed_methods)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
#![forbid(unsafe_code)]

pub mod account_identity;
pub mod attempt;
pub mod build;
pub mod command;
pub mod contribution;
pub mod control;
pub mod conversation;
pub mod device_pairing;
pub mod device_socket;
pub mod effect;
pub mod env_scrub;
pub mod eval;
pub mod graph;
pub mod ident;
pub mod identity;
pub mod installation;
pub mod installation_record;
pub mod key_seen_open;
pub mod local_file;
pub mod mention;
pub mod model;
pub mod money;
pub mod operations;
pub mod package;
pub mod ports;
pub mod projection_facts;
pub mod refusal;
pub mod registry;
pub mod relay_documents;
pub mod relay_socket;
pub mod run_receipt;
pub mod schema;
pub mod settings;
pub mod tools;
pub mod upload;
pub mod usage;
pub mod web_launcher;
pub mod web_module;
pub mod web_place;
pub mod wire;
pub mod workspace;
