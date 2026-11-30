//! Lane address registry (Lanes W15 T1): the registered address of every lane
//! is its trace, and this registry is Throttle's.
//!
//! **Serve path.** `run_pipeline` calls [`LaneRegistry::observe`] once per
//! admitted request whose `x-throttle-trace` is EXACTLY `lanes/<ws>/<id>`
//! ([`LaneTrace::parse`]) AND whose presented credential is this listener's
//! managed local client token (`proxy::lane_observation_client`); every
//! other request — token-less, another pool's token, `server.remote_key` — is
//! served unchanged and registers nothing. The observation is in-memory, amortized
//! O(log n), takes the caller's clock sample (A11), performs no I/O and never
//! fails. `x-throttle-lane-address` / `x-throttle-lane-host` are display
//! metadata: validated, stored on the row, never identity — two traces that
//! stamp the same address stay two rows.
//!
//! **Recipe metadata (T1 recipe contract, BEY-6870).** A Lanes recipe stamps
//! `x-throttle-lane-address: @<board>.<slug>` and `x-throttle-lane-host:
//! <host>` beside its trace. The observation stores each value that passes
//! `display_value` (one leading `@` dropped from the address; ≤ 64 bytes of
//! the Lanes `IDENT` grammar, kept whole, never truncated). A header that is
//! present but invalid (an over-long manifest alias, an empty value) is a
//! stamp of `null` and clears the stored value; a request without the header
//! leaves it as it was. Nothing here derives an address from the trace: a
//! lane that never stamps a valid one reads `null` on the wire, in the
//! durable copy (SQL NULL) and after a restart. Carrying them changes no
//! bound below. The carrier differs per harness: Claude Code reads
//! `Name: value` lines from `ANTHROPIC_CUSTOM_HEADERS`; Kimi Code and Muse
//! Code are inferred to read their variables the same way (only a single
//! trace line is measured, BEY-7017); Codex sends a custom header only from
//! the managed `env_http_headers` table Throttle writes, which maps
//! [`CODEX_LANE_METADATA_ENV`] beside the trace (the release candidate's
//! Codex home has no such entry yet, BEY-7018). Tests in
//! `tests/lane_bus_registry.rs`: through the real serve path and control
//! route, `recipe_stamped_address_and_host_reach_get_v1_lanes_addresses`
//! (Claude listener), `codex_env_mapped_lane_metadata_reaches_get_v1_lanes_addresses`
//! (Codex listener) and the wire halves of
//! `a_lane_that_stamps_no_address_or_host_stays_null_on_the_wire_and_across_a_restart`
//! and `a_present_but_invalid_stamp_clears_the_stored_address_and_host`; on a
//! private registry over the real state engine, the restart halves of the
//! last two and `address_and_host_metadata_leave_the_registry_bounds_unchanged`.
//! The Lanes half (the recipes exporting the headers and variables) is open
//! (BEY-7017).
//!
//! **Identity.** Each row remembers every client (`<pool>@<install>`) that
//! served its trace, each with its own last sighting, at most
//! [`MAX_SERVING_CLIENTS`]. [`LaneRegistry::serves`] — the inbox sender rule
//! — admits exactly those clients within [`REGISTRY_TTL_MS`], each judged by
//! its OWN sighting (the primary's sighting is persisted, so a restart never
//! extends it). `server.remote_key` is never a serving client (plan
//! condition 2: the sender is the install-derived client token of the
//! requesting harness): an observation naming it is ignored, `serves` refuses
//! it, and the boot load deletes a durable row that names it. The wire `client_id` is the FIRST client that served
//! the trace and the wire `harness` the first known classification; a later
//! client (another pool's client stamping the same trace) joins the set but
//! never moves either, so it can neither take a lane over nor lock its real
//! client out. A Codex bridge child of a lane is not such a client: it runs
//! with `<parent trace>/bridge` (lane C's `bridge::bridge_child_trace`,
//! BEY-6850), which is not a lane trace, so it registers nothing. Lanes of
//! one harness on one install still share one pool token (BEY-6852).
//!
//! **Roles.** [`LaneRoles`] is the operator's role authority (plan L2b):
//! `[server] lane_fleet_admin` names the fleet admin's trace and `[server.
//! lane_coordinators]` maps each board to its designated coordinator's trace
//! (any lane, as Lanes' `boards.<board>.coordinator`). Each value is the
//! lane's trace `lanes/<board>/<board>--<slug>`, not its `@<board>.<slug>`
//! address. [`LaneRegistry::set_roles`] installs it: at boot from those
//! `[server]` keys ([`install_boot_roles`], called by `edge_runtime::serve`),
//! and — once `[server.lane_roles]` names a trust anchor (lanes2 D3) — only
//! through `roles::RoleAuthority`, which replaces the keys with the roles of
//! the verified projection read from `projection_path` at boot or delivered
//! at runtime by `PUT /v1/lanes/roles`, or with no role at all until one
//! loads; [`install_boot_roles`] runs the two in that order, so the keys are
//! never served over a verified projection. The projection carries each
//! row's `role` from whichever authority is installed; every change of it
//! moves the generation, so a `304` never hides a new role, and a role is
//! metadata on a row the serve path created: it never adds a row and never
//! shields one from LRU eviction, whichever authority installed it (the
//! generation and the bounds are pinned on a private registry by
//! `installed_role_changes_move_the_address_etag_and_leave_the_registry_bounds_unchanged`;
//! the wire rows through the real routes by
//! `a_role_projection_delivered_at_runtime_reaches_get_v1_lanes_addresses_rows`;
//! the boot order by
//! `boot_with_a_trust_anchor_installs_the_projection_on_disk_over_conflicting_server_keys`).
//! [`LaneRegistry::routing_refusal`] is the
//! ingress rule the inbox applies to `POST /v1/lanes/messages`: a message to
//! the fleet admin is accepted only from a coordinator, the fleet admin
//! itself, a lane on the fleet admin's own board, or a lane of a board whose
//! coordinator is the fleet admin — Lanes' `lane_core.routing_check` over
//! the same authority; any other sender gets `403 lane_use_coordinator`
//! naming its board's coordinator. With no fleet admin configured Throttle
//! knows no role and refuses no route. A grammatical value no lane stamps is
//! not refused (Lanes may not have started the lane yet) but is loud: the
//! boot warns on a value whose `<id>` lacks the `<ws>--` board prefix
//! ([`LaneRoles::shape_warnings`]) and on a role with no registry row, and
//! `lanes_registry_roles_unobserved` counts configured roles no lane has
//! carried within the TTL. The rule holds for a sender that uses its own
//! trace only: every lane of one harness on one install presents the same
//! pool token, so it already serves its coordinator's trace (BEY-6852).
//!
//! **Resident projection.** `GET /v1/lanes/addresses` ([`addresses_handler`])
//! answers from [`LaneRegistry::snapshot`], which walks the resident
//! `(last_seen, trace)` order under one `parking_lot` mutex and never touches
//! SQLite (invariant I3; pinned by `scripts/i3-route-gate.sh` and by the
//! route-level zero-VM-step detector in this module's tests). Its weak ETag
//! carries a per-process boot nonce (a tag from a previous daemon never
//! matches) and is scoped to the exact query (`since`, `limit`, `after`) and
//! to a registry generation that advances only when a wire-visible field
//! changes (first sight, address, harness, primary client, host, roles),
//! when a row leaves (LRU eviction / TTL expiry), and once per
//! [`REPUBLISH_DRIFT_MS`] of pure time passage while the registry is
//! non-empty — so neither `last_seen`, `since`-window membership nor
//! `last_model` is ever stale by more than 60 s behind a 304, and N active
//! lanes still move the tag at most once a minute. A lane's own `last_seen`
//! drift of [`REPUBLISH_DRIFT_MS`] re-dirties its row for the write-behind
//! but does not publish.
//!
//! **Bounds.** At most [`REGISTRY_CAP`] rows; a new trace at the cap evicts
//! the least recently seen row (`lanes_registry_evicted`). Rows unseen for
//! [`REGISTRY_TTL_MS`] expire (`lanes_registry_expired`). The `(last_seen,
//! trace)` order index IS the recency order: `last_seen` is per-entry
//! monotone (an observation never moves it backwards), so its first key is
//! the LRU victim and no second intrusive list is needed. `requests_24h` is
//! a two-bucket (current / previous UTC day) sliding-window estimate; no
//! per-request history is kept.
//!
//! **Durability (sqlite builds with an attached engine).** The registry is
//! the authority; the engine-migration-5 `lane_addresses` table is its
//! write-behind copy, and the registry accounts for every durable row
//! exactly: an entry is `persisted` once an upsert of it committed (or the
//! boot load read it), and a durable row whose trace left the registry is a
//! pending delete — so pending deletes are a subset of the durable rows.
//! [`LaneRegistry::flush_dirty`] runs on the engine maintenance thread (one
//! bounded transaction per 1 s tick: at most [`super::REGISTRY_FLUSH_PAGE`]
//! deletes, then at most [`super::REGISTRY_FLUSH_PAGE`] upserts taken in
//! first-dirtied order) and inserts a NEW row only while the durable count
//! after that tick's deletes is below [`REGISTRY_CAP`]; updates of existing
//! rows are never held back. The table therefore never holds more than
//! [`REGISTRY_CAP`] rows, at any tick, however fast new traces arrive.
//! [`LaneRegistry::load`] first probes and repairs the lane-bus schema
//! (`StateEngineStore::ensure_lane_bus_schema`: the idempotent migration-5
//! DDL plus a prepare of every lane-bus indexed statement — the lane-bus
//! indexes are deliberately NOT on the engine's fail-closed open probe, so a
//! lane-bus index fault can never detach the actuator engine), then restores
//! the newest [`REGISTRY_CAP`] rows and deletes the expired, over-cap and
//! unparsable ones. Both use
//! `EngineHost::with_store_unlatched`: an error is counted in
//! `lanes_registry_flush_errors`, the page is re-queued, and the engine fault
//! latch is never set; the maintenance driver keeps flushing while the
//! engine's own latch is set. A failed boot load leaves the durable rows
//! unaccounted, so the write-behind is suspended and the registry runs
//! resident-only until the next start. Without an engine (gateway build,
//! `SchemaAhead`, attach failure) the registry is resident-only and rebuilds
//! from traffic after a restart (BEY-6866).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::ops::Bound;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use axum::response::IntoResponse;
use parking_lot::Mutex as ParkingMutex;

use super::{
    refuse, AddressRow, AddressesOutcome, AddressesPage, AddressesQuery, Harness, LaneBusCaller,
    LaneRole, LaneTrace, RefusalSite, RegistryMetrics, RegistryObservation, TurnDelivery,
    ADDRESSES_DEFAULT_LIMIT, ADDRESSES_DEFAULT_SINCE_S, ADDRESSES_MAX_LIMIT, ADDRESSES_MAX_SINCE_S,
    LANE_ADDRESS_MAX_BYTES, REGISTRY_CAP, REGISTRY_TTL_MS, REMOTE_KEY_CLIENT,
};

pub const QUERY_INVALID: RefusalSite = RefusalSite {
    status: 400,
    code: "lane_query_invalid",
    file: "src/lane_bus/registry.rs",
};

/// The coordinator → fleet-admin ingress rule (plan L2b and its ingress
/// correction): a non-coordinator lane may not message the fleet admin
/// directly. Emitted only by [`LaneRegistry::routing_refusal`], which the
/// inbox's `POST /v1/lanes/messages` applies after the sender rule.
pub const USE_COORDINATOR: RefusalSite = RefusalSite {
    status: 403,
    code: "lane_use_coordinator",
    file: "src/lane_bus/registry.rs",
};

pub const REFUSALS: &[RefusalSite] = &[QUERY_INVALID, USE_COORDINATOR];

/// Pure time passage that re-publishes (generation bump, at most once per
/// window while the registry is non-empty), and the per-entry `last_seen`
/// drift that re-dirties a row for the write-behind.
pub const REPUBLISH_DRIFT_MS: u64 = 60_000;

/// Longest `x-throttle-lane-host` kept (hostname charset).
pub const LANE_HOST_MAX_BYTES: usize = 64;

/// Longest requested model id kept as `last_model`.
pub const LANE_MODEL_MAX_BYTES: usize = 128;

/// The Codex carrier of the T1 recipe metadata (BEY-6870): `(header,
/// environment variable)` entries the managed Codex provider's
/// `env_http_headers` maps beside `x-throttle-trace` = `THROTTLE_TRACE`
/// (`cli::install_client_configs_into`). Codex sends a custom header only
/// from that table, adds an entry only when its variable is set and not
/// blank (`ModelProviderInfo::build_header_map`, read at the pinned
/// `vendors/codex@4ef836f8`), and Throttle's writer replaces the whole
/// table, so a Codex lane carries its address and host only through these
/// entries. The names follow `THROTTLE_TRACE`; `LANES_HOST` already names
/// the Lanes server's SSH alias in `lanes-launch`. The Lanes recipe exports
/// them; until it does, no header is sent and the row reads `null`.
pub const CODEX_LANE_METADATA_ENV: &[(&str, &str)] = &[
    ("x-throttle-lane-address", "THROTTLE_LANE_ADDRESS"),
    ("x-throttle-lane-host", "THROTTLE_LANE_HOST"),
];

/// Distinct clients remembered per trace: the six managed pools, with two
/// slots of headroom (the remote key is never a client). At the bound the
/// least recently seen non-primary client gives way.
pub const MAX_SERVING_CLIENTS: usize = 8;

/// TTL expiries an observation may perform opportunistically (amortized).
const OBSERVE_EXPIRE_BUDGET: usize = 2;

const DAY_MS: u64 = 86_400_000;

/// Whether a `client_id` names the `server.remote_key` caller, which is never
/// a lane identity.
fn is_remote_key_client(client_id: &str) -> bool {
    client_id
        .split_once('@')
        .is_some_and(|(client, _)| client == REMOTE_KEY_CLIENT)
}

/// The operator's lane role authority (plan L2b): the fleet admin's trace and
/// each board's designated coordinator. Throttle has no other source of
/// roles; an empty authority knows no role and refuses no route.
///
/// Every value is a lane's TRACE, `lanes/<ws>/<lane id>`, never its Lanes
/// address. Lanes stamps `lanes/<ws>/<board>--<slug>` (`lane_core.lane_trace`
/// over a `<board>--<slug>` lane id, `ws` = the board), so the lane Lanes
/// addresses as `@<board>.<slug>` carries the trace
/// `lanes/<board>/<board>--<slug>`: `@fleet-management.fleet-management` is
/// `lanes/fleet-management/fleet-management--fleet-management`. A value whose
/// `<id>` does not start with `<ws>--` is grammatical but names a trace no
/// board lane stamps; [`LaneRoles::shape_warnings`] reports it at boot and
/// `lanes_registry_roles_unobserved` counts every configured role no lane has
/// carried within the TTL.
///
/// The coordinator map is keyed by board, exactly as Lanes' workspace
/// manifest `boards.<board>.coordinator` (`lane_core.coordinator_of`): a
/// board may name any lane — its own, or one on another board such as the
/// fleet admin — as its coordinator, and a lane is a coordinator when any
/// board names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LaneRoles {
    fleet_admin: Option<LaneTrace>,
    /// Board (`<ws>`) → that board's coordinator.
    coordinators: BTreeMap<String, LaneTrace>,
    /// Every trace some board names as its coordinator.
    coordinating: BTreeSet<LaneTrace>,
}

impl LaneRoles {
    /// Validate the configured spellings: every key a Lanes board
    /// identifier, every value an exact lane trace. The config loader
    /// refuses a config this rejects.
    pub fn parse(
        fleet_admin: Option<&str>,
        coordinators: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let fleet_admin = match fleet_admin {
            None => None,
            Some(raw) => Some(LaneTrace::parse(raw).ok_or_else(|| {
                format!(
                    "lane_fleet_admin {raw:?} is not an exact lanes/<ws>/<lane id> trace \
                     (the lane @<board>.<slug> stamps lanes/<board>/<board>--<slug>)"
                )
            })?),
        };
        let mut by_board = BTreeMap::new();
        let mut coordinating = BTreeSet::new();
        for (board, raw) in coordinators {
            if !super::valid_segment(board) {
                return Err(format!(
                    "lane_coordinators key {board:?} is not a Lanes board identifier"
                ));
            }
            let trace = LaneTrace::parse(raw).ok_or_else(|| {
                format!(
                    "lane_coordinators.{board} {raw:?} is not an exact lanes/<ws>/<lane id> \
                     trace (the lane @<board>.<slug> stamps lanes/<board>/<board>--<slug>)"
                )
            })?;
            coordinating.insert(trace.clone());
            by_board.insert(board.clone(), trace);
        }
        Ok(Self {
            fleet_admin,
            coordinators: by_board,
            coordinating,
        })
    }

    /// The validated `[server]` keys. A config the loader validated always
    /// parses; a hand-built one that does not knows no role.
    pub fn from_server(server: &crate::config::ServerConfig) -> Self {
        Self::parse(
            server.lane_fleet_admin.as_deref(),
            &server.lane_coordinators,
        )
        .unwrap_or_default()
    }

    pub fn fleet_admin(&self) -> Option<&LaneTrace> {
        self.fleet_admin.as_ref()
    }

    /// The coordinator of board `workspace`, if one is configured.
    pub fn coordinator_of(&self, workspace: &str) -> Option<&LaneTrace> {
        self.coordinators.get(workspace)
    }

    /// Every configured role trace (the fleet admin, then each distinct
    /// coordinator), each once.
    pub fn traces(&self) -> Vec<&LaneTrace> {
        let mut traces: Vec<&LaneTrace> = self.fleet_admin.iter().collect();
        traces.extend(
            self.coordinating
                .iter()
                .filter(|trace| self.fleet_admin.as_ref() != Some(*trace)),
        );
        traces
    }

    /// One sentence per configured value whose `<id>` does not start with
    /// `<ws>--`: grammatical, so the config loads, but not the
    /// `lanes/<board>/<board>--<slug>` trace a Lanes board lane stamps, so
    /// the role (and, for the fleet admin, the whole ingress rule) silently
    /// never matches a real lane. The boot logs each one.
    pub fn shape_warnings(&self) -> Vec<String> {
        let off_shape = |trace: &LaneTrace| {
            let prefix = format!("{}--", trace.workspace());
            !(trace.id().starts_with(&prefix) && trace.id().len() > prefix.len())
        };
        let hint = |trace: &LaneTrace| {
            format!(
                "Lanes stamps lanes/<board>/<board>--<slug> (the lane @{ws}.{id} carries \
                 lanes/{ws}/{ws}--{id})",
                ws = trace.workspace(),
                id = trace.id()
            )
        };
        let mut warnings = Vec::new();
        if let Some(admin) = self.fleet_admin.as_ref().filter(|trace| off_shape(trace)) {
            warnings.push(format!(
                "[server] lane_fleet_admin {:?} names no Lanes board lane: {}; until a lane \
                 carries this trace no message to the real fleet admin is ever refused",
                admin.as_str(),
                hint(admin)
            ));
        }
        for (board, trace) in &self.coordinators {
            if off_shape(trace) {
                warnings.push(format!(
                    "[server] lane_coordinators.{board} {:?} names no Lanes board lane: {}",
                    trace.as_str(),
                    hint(trace)
                ));
            }
        }
        warnings
    }

    /// Whether board `workspace` has a designated coordinator.
    pub fn has_coordinator(&self, workspace: &str) -> bool {
        self.coordinators.contains_key(workspace)
    }

    /// Whether `trace` holds a role (the fleet admin, or a lane some board
    /// names as its coordinator). The single role predicate every lane-bus
    /// consumer uses (the inbox's role-primary rule, the delivery envelope's
    /// `role=`): no second role authority exists.
    pub fn is_role(&self, trace: &LaneTrace) -> bool {
        self.role_of(trace).is_some()
    }

    /// `FleetAdmin` wins when the fleet admin also coordinates a board.
    pub fn role_of(&self, trace: &LaneTrace) -> Option<LaneRole> {
        if self.fleet_admin.as_ref() == Some(trace) {
            return Some(LaneRole::FleetAdmin);
        }
        self.coordinating
            .contains(trace)
            .then_some(LaneRole::Coordinator)
    }

    /// The ingress routing rule, Lanes' `lane_core.routing_check` over the
    /// same authority: `Ok` unless `to` is the fleet admin and `from` is
    /// neither the fleet admin, a coordinator (of any board), a lane on the
    /// fleet admin's own board, nor a lane of a board whose designated
    /// coordinator IS the fleet admin. A lane's board is its trace's `<ws>`.
    /// The error carries the sender board's coordinator, if one is
    /// configured.
    pub fn check_route(&self, from: &LaneTrace, to: &LaneTrace) -> Result<(), Option<LaneTrace>> {
        let Some(fleet_admin) = self.fleet_admin.as_ref() else {
            return Ok(());
        };
        let board = from.workspace();
        let board_coordinator = self.coordinators.get(board);
        if to != fleet_admin
            || from == fleet_admin
            || self.role_of(from).is_some()
            || board == fleet_admin.workspace()
            || board_coordinator == Some(fleet_admin)
        {
            return Ok(());
        }
        Err(board_coordinator.cloned())
    }
}

/// What [`install_boot_roles`] leaves for the boot log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootRoleNotes {
    /// `[server]` role values that load but name no Lanes board lane
    /// ([`LaneRoles::shape_warnings`]).
    pub shape_warnings: Vec<String>,
    /// The role projection authority's boot notes
    /// (`roles::configure_from_server`).
    pub projection_notes: Vec<String>,
}

/// The bus's boot role wiring, called once by `edge_runtime::serve` before
/// any listener binds, on the process-wide registry and role authority. The
/// ORDER is the contract (lanes2 D3, INT-03): first the validated `[server]
/// lane_fleet_admin` / `[server.lane_coordinators]` keys are installed, then
/// `roles::configure_from_server` runs, which — once `[server.lane_roles]`
/// names a trust anchor — REPLACES them with the verified projection read
/// from `projection_path`, or with no role at all, and never falls back to
/// the keys. Installing the keys after it would serve them over a verified
/// projection on every boot (pinned by
/// `boot_with_a_trust_anchor_installs_the_projection_on_disk_over_conflicting_server_keys`).
/// Without an anchor the keys stay the authority.
pub fn install_boot_roles(server: &crate::config::ServerConfig, now_ms: u64) -> BootRoleNotes {
    let lane_roles = LaneRoles::from_server(server);
    let shape_warnings = lane_roles.shape_warnings();
    LaneRegistry::global().set_roles(lane_roles);
    let projection_notes = super::roles::configure_from_server(server, now_ms);
    BootRoleNotes {
        shape_warnings,
        projection_notes,
    }
}

/// One client that served a trace, with its own last sighting.
#[derive(Clone, Debug)]
struct Server {
    client_id: String,
    last_seen: u64,
}

/// One resident registry entry. The trace is the map key.
#[derive(Clone, Debug)]
struct Entry {
    address: Option<String>,
    /// The first known classification; never moved by a later client.
    harness: Harness,
    /// Wire and durable `client_id`: the first client that served the
    /// trace, kept while its own membership in `servers` is live.
    client_id: String,
    /// Every client that served the trace (≤ [`MAX_SERVING_CLIENTS`]): the
    /// set the inbox sender rule admits.
    servers: Vec<Server>,
    host: Option<String>,
    first_seen: u64,
    last_seen: u64,
    last_model: Option<String>,
    /// UTC day index (`ms / 86 400 000`) of `day_count`.
    day: u64,
    day_count: u64,
    prev_day_count: u64,
    /// `last_seen` at this entry's most recent publication.
    published_at: u64,
    /// A durable row exists for this trace.
    persisted: bool,
    /// Position in the first-dirtied order while a write-behind is owed.
    dirty_seq: Option<u64>,
    /// Turn-delivery reach of the PRIMARY client's pool, as last reported by
    /// the serve path ([`LaneRegistry::note_turn_delivery`]); `None` until
    /// the primary client's first request since this process started (the
    /// value is config-derived, never persisted).
    turn_delivery: Option<TurnDelivery>,
}

impl Entry {
    fn count_request(&mut self, now_ms: u64) {
        let today = now_ms / DAY_MS;
        if today > self.day {
            self.prev_day_count = if today == self.day.saturating_add(1) {
                self.day_count
            } else {
                0
            };
            self.day_count = 0;
            self.day = today;
        }
        self.day_count = self.day_count.saturating_add(1);
    }

    /// Requests in the trailing 24 h: the current UTC day's count plus the
    /// previous day's count pro-rated by the part of that day still inside
    /// the window.
    fn requests_24h(&self, now_ms: u64) -> u64 {
        let today = now_ms / DAY_MS;
        let (current, previous) = if self.day >= today {
            (self.day_count, self.prev_day_count)
        } else if self.day.saturating_add(1) == today {
            (0, self.day_count)
        } else {
            (0, 0)
        };
        let remaining_of_previous = u128::from(DAY_MS - now_ms % DAY_MS);
        let carried = u128::from(previous) * remaining_of_previous / u128::from(DAY_MS);
        current.saturating_add(u64::try_from(carried).unwrap_or(u64::MAX))
    }

    /// Record that `client` served this trace at `now_ms`. Returns whether
    /// the wire `client_id` moved — only when the primary's own membership
    /// has lapsed (unseen for `REGISTRY_TTL_MS`) and the most recently seen
    /// live client takes its place.
    fn note_server(&mut self, client: &str, now_ms: u64) -> bool {
        let floor = now_ms.saturating_sub(REGISTRY_TTL_MS);
        self.servers
            .retain(|server| server.last_seen >= floor || server.client_id == client);
        if let Some(server) = self
            .servers
            .iter_mut()
            .find(|server| server.client_id == client)
        {
            server.last_seen = server.last_seen.max(now_ms);
        } else {
            if self.servers.len() >= MAX_SERVING_CLIENTS {
                let primary = self.client_id.as_str();
                if let Some(index) = self
                    .servers
                    .iter()
                    .enumerate()
                    .filter(|(_, server)| server.client_id != primary)
                    .min_by_key(|(_, server)| server.last_seen)
                    .map(|(index, _)| index)
                {
                    self.servers.remove(index);
                }
            }
            self.servers.push(Server {
                client_id: client.to_owned(),
                last_seen: now_ms,
            });
        }
        if self
            .servers
            .iter()
            .any(|server| server.client_id == self.client_id)
        {
            return false;
        }
        match self.servers.iter().max_by_key(|server| server.last_seen) {
            Some(next) => {
                self.client_id = next.client_id.clone();
                true
            }
            None => false,
        }
    }

    /// The sender rule over this row: `client` served the trace, and both
    /// the row and that client's own sighting are inside the TTL.
    fn serves(&self, client: &str, now_ms: u64) -> bool {
        let floor = now_ms.saturating_sub(REGISTRY_TTL_MS);
        self.last_seen >= floor
            && self
                .servers
                .iter()
                .any(|server| server.client_id == client && server.last_seen >= floor)
    }

    fn row(&self, trace: &LaneTrace, now_ms: u64, roles: &LaneRoles) -> AddressRow {
        AddressRow {
            trace: trace.as_str().to_owned(),
            address: self.address.clone(),
            harness: self.harness,
            client_id: self.client_id.clone(),
            host: self.host.clone(),
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            last_model: self.last_model.clone(),
            requests_24h: self.requests_24h(now_ms),
            role: roles.role_of(trace),
            turn_delivery: self.turn_delivery,
        }
    }

    /// The primary client's own last sighting (0 when it is not in the
    /// serving set), persisted beside the row so a restart restores the
    /// primary's membership with its real age.
    #[cfg(feature = "sqlite")]
    fn primary_last_seen(&self) -> u64 {
        self.servers
            .iter()
            .find(|server| server.client_id == self.client_id)
            .map_or(0, |server| server.last_seen)
    }
}

#[derive(Default)]
struct Inner {
    entries: HashMap<LaneTrace, Entry>,
    /// `(last_seen, trace)` ascending: the recency (LRU) order and the
    /// projection's walk order.
    by_last_seen: BTreeSet<(u64, LaneTrace)>,
    /// Dirty entries that already have a durable row (an UPDATE), in
    /// first-dirtied order `(dirty_seq, trace)`.
    dirty_persisted: BTreeSet<(u64, LaneTrace)>,
    /// Dirty entries with no durable row yet (an INSERT), in first-dirtied
    /// order. Held back while the table is at `REGISTRY_CAP`.
    dirty_new: BTreeSet<(u64, LaneTrace)>,
    next_dirty_seq: u64,
    /// Durable rows whose trace is no longer resident (evicted, expired, or
    /// skipped by the boot load): each is owed a DELETE. Always a subset of
    /// the durable rows, so never more than `REGISTRY_CAP`.
    pending_deletes: HashSet<LaneTrace>,
    /// Resident entries with `persisted` set. `persisted_resident +
    /// pending_deletes.len()` is the exact durable row count.
    persisted_resident: usize,
    /// Clock sample of the last generation change.
    last_publish_ms: u64,
    /// The boot load failed: durable rows are unaccounted, so the
    /// write-behind is suspended until the next start (BEY-6866).
    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    flush_suspended: bool,
    /// The operator's role authority ([`LaneRegistry::set_roles`]).
    roles: LaneRoles,
    /// Resident rows per board (a trace's `<ws>`). Maintained at every
    /// insert and removal, so the board set is O(1) to consult.
    boards: HashMap<String, usize>,
    /// Boards in [`Self::boards`] with no coordinator in [`Self::roles`]:
    /// maintained incrementally (and recounted only when the roles change),
    /// so the `/metrics` gauge is O(1) per poll (invariant I3).
    boards_without_coordinator: usize,
}

impl Inner {
    /// A resident row of board `workspace` appeared.
    fn board_joined(&mut self, workspace: &str) {
        let count = self.boards.entry(workspace.to_owned()).or_insert(0);
        *count += 1;
        if *count == 1 && !self.roles.has_coordinator(workspace) {
            self.boards_without_coordinator += 1;
        }
    }

    /// A resident row of board `workspace` left.
    fn board_left(&mut self, workspace: &str) {
        let Some(count) = self.boards.get_mut(workspace) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.boards.remove(workspace);
            if !self.roles.has_coordinator(workspace) {
                self.boards_without_coordinator = self.boards_without_coordinator.saturating_sub(1);
            }
        }
    }

    /// Recount after a role change: O(boards), at boot only.
    fn recount_boards_without_coordinator(&mut self) {
        self.boards_without_coordinator = self
            .boards
            .keys()
            .filter(|board| !self.roles.has_coordinator(board))
            .count();
    }

    fn dirty_len(&self) -> usize {
        self.dirty_persisted.len() + self.dirty_new.len()
    }

    /// Owe a write-behind for `trace`. An entry already owed keeps its
    /// original (older) position, so a row re-dirtied every tick can never
    /// starve the rest of the queue.
    fn mark_dirty(&mut self, trace: &LaneTrace) {
        let Inner {
            entries,
            dirty_persisted,
            dirty_new,
            next_dirty_seq,
            ..
        } = self;
        let Some(entry) = entries.get_mut(trace) else {
            return;
        };
        if entry.dirty_seq.is_some() {
            return;
        }
        let seq = *next_dirty_seq;
        *next_dirty_seq += 1;
        entry.dirty_seq = Some(seq);
        let queue = if entry.persisted {
            dirty_persisted
        } else {
            dirty_new
        };
        queue.insert((seq, trace.clone()));
    }

    /// Re-queue a write-behind that failed at its original position.
    #[cfg(feature = "sqlite")]
    fn requeue_dirty(&mut self, trace: &LaneTrace, seq: u64) {
        let Inner {
            entries,
            dirty_persisted,
            dirty_new,
            ..
        } = self;
        let Some(entry) = entries.get_mut(trace) else {
            return;
        };
        let queue = if entry.persisted {
            dirty_persisted
        } else {
            dirty_new
        };
        match entry.dirty_seq {
            Some(current) if current <= seq => {}
            Some(current) => {
                queue.remove(&(current, trace.clone()));
                queue.insert((seq, trace.clone()));
                entry.dirty_seq = Some(seq);
            }
            None => {
                queue.insert((seq, trace.clone()));
                entry.dirty_seq = Some(seq);
            }
        }
    }

    /// A durable row now exists for the resident `trace`.
    #[cfg(feature = "sqlite")]
    fn set_persisted(&mut self, trace: &LaneTrace) {
        let Inner {
            entries,
            dirty_persisted,
            dirty_new,
            persisted_resident,
            ..
        } = self;
        let Some(entry) = entries.get_mut(trace) else {
            return;
        };
        if entry.persisted {
            return;
        }
        entry.persisted = true;
        *persisted_resident += 1;
        if let Some(seq) = entry.dirty_seq {
            let key = (seq, trace.clone());
            dirty_new.remove(&key);
            dirty_persisted.insert(key);
        }
    }

    fn remove_oldest(&mut self) -> bool {
        let Some((_, trace)) = self.by_last_seen.pop_first() else {
            return false;
        };
        if let Some(entry) = self.entries.remove(&trace) {
            self.board_left(trace.workspace());
            if let Some(seq) = entry.dirty_seq {
                let key = (seq, trace.clone());
                self.dirty_persisted.remove(&key);
                self.dirty_new.remove(&key);
            }
            if entry.persisted {
                self.persisted_resident = self.persisted_resident.saturating_sub(1);
                self.pending_deletes.insert(trace);
            }
        }
        true
    }

    /// Expire at most `budget` rows unseen since `cutoff_ms`.
    fn expire(&mut self, cutoff_ms: u64, budget: usize) -> u64 {
        let mut expired = 0;
        while (expired as usize) < budget {
            match self.by_last_seen.first() {
                Some((seen, _)) if *seen < cutoff_ms => {
                    self.remove_oldest();
                    expired += 1;
                }
                _ => break,
            }
        }
        expired
    }

    /// Pure time passage re-publishes once per drift window while non-empty.
    fn time_passed(&self, now_ms: u64) -> bool {
        !self.entries.is_empty()
            && now_ms >= self.last_publish_ms.saturating_add(REPUBLISH_DRIFT_MS)
    }
}

/// Statement work the registry has executed against SQLite (cumulative). The
/// projection never adds to it; load/flush do. `vm_steps`/`fullscan_steps`
/// are `sqlite3_stmt_status` counters of the executed statements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreWork {
    pub statements: u64,
    pub vm_steps: u64,
    pub fullscan_steps: u64,
}

impl StoreWork {
    #[cfg(feature = "sqlite")]
    fn add(&mut self, statement: &rusqlite::Statement<'_>) {
        use rusqlite::StatementStatus;
        let status = |kind| u64::try_from(statement.get_status(kind)).unwrap_or(0);
        self.statements = self.statements.saturating_add(1);
        self.vm_steps = self
            .vm_steps
            .saturating_add(status(StatementStatus::VmStep));
        self.fullscan_steps = self
            .fullscan_steps
            .saturating_add(status(StatementStatus::FullscanStep));
    }

    #[cfg(feature = "sqlite")]
    fn merge(&mut self, other: StoreWork) {
        self.statements = self.statements.saturating_add(other.statements);
        self.vm_steps = self.vm_steps.saturating_add(other.vm_steps);
        self.fullscan_steps = self.fullscan_steps.saturating_add(other.fullscan_steps);
    }
}

#[derive(Default)]
struct Counters {
    observed: AtomicU64,
    evicted: AtomicU64,
    expired: AtomicU64,
    flush_errors: AtomicU64,
}

pub struct LaneRegistry {
    inner: ParkingMutex<Inner>,
    /// Per-registry (per-process) nonce in every ETag: 16 lowercase hex
    /// minted at construction, so a poller's tag from a previous daemon can
    /// never match this one's generation.
    boot: String,
    generation: AtomicU64,
    counters: Counters,
    store_work: ParkingMutex<StoreWork>,
}

impl Default for LaneRegistry {
    fn default() -> Self {
        Self::new()
    }
}

static GLOBAL: OnceLock<LaneRegistry> = OnceLock::new();

/// Display metadata. An address drops one optional leading `@` (Lanes
/// stamps `@<board>.<slug>`, plan D2) and, like a host, keeps 1..=`max`
/// bytes of the Lanes identifier grammar: `[A-Za-z0-9._-]` with a first byte
/// of `[A-Za-z0-9_]` (no `/`, no leading `.` or `-`). Anything else is
/// dropped, never refused.
fn display_value(raw: Option<&str>, max: usize, address: bool) -> Option<String> {
    let raw = raw?.trim();
    let value = if address {
        raw.strip_prefix('@').unwrap_or(raw)
    } else {
        raw
    };
    super::valid_segment(value)
        .then_some(value)
        .filter(|value| value.len() <= max)
        .map(str::to_owned)
}

/// What one request says about a display field: `None` when the header is
/// absent (the stored value stays), `Some(None)` when it is present but not
/// a valid [`display_value`] (a stamp of `null`: an over-long Lanes alias,
/// an empty value, a bad byte), `Some(Some(v))` for a valid value.
fn display_stamp(raw: Option<&str>, max: usize, address: bool) -> Option<Option<String>> {
    raw.map(|raw| display_value(Some(raw), max, address))
}

/// Applies a [`display_stamp`] to a stored field; `true` when it changed.
fn apply_stamp(slot: &mut Option<String>, stamp: Option<Option<String>>) -> bool {
    match stamp {
        Some(value) if *slot != value => {
            *slot = value;
            true
        }
        _ => false,
    }
}

fn model_value(raw: &str) -> Option<String> {
    let raw = raw.trim();
    (!raw.is_empty()
        && raw.len() <= LANE_MODEL_MAX_BYTES
        && raw.bytes().all(|byte| byte.is_ascii_graphic()))
    .then(|| raw.to_owned())
}

fn client_id(pool: &str, install_authority: &str) -> String {
    format!("{pool}@{install_authority}")
}

fn etag_for(boot: &str, generation: u64) -> String {
    format!("W/\"{boot}-{generation}\"")
}

/// The response ETag: the boot nonce and registry generation scoped to the
/// exact effective query, so a tag is only ever valid for the process and
/// the query that produced it. The default query (`since` 86 400, `limit`
/// 500, no `after`) keeps the bare [`LaneRegistry::etag`] form.
fn page_etag(
    boot: &str,
    generation: u64,
    since_s: u64,
    limit: usize,
    after: Option<&str>,
) -> String {
    match after {
        None if since_s == ADDRESSES_DEFAULT_SINCE_S && limit == ADDRESSES_DEFAULT_LIMIT => {
            etag_for(boot, generation)
        }
        None => format!("W/\"{boot}-{generation}-{since_s}-{limit}\""),
        // `after` is an exact lane trace (ETag-safe charset) or the literal
        // marker for one that never parsed.
        Some(after) => {
            let after = if LaneTrace::parse(after).is_some() {
                after
            } else {
                "invalid"
            };
            format!("W/\"{boot}-{generation}-{since_s}-{limit}-{after}\"")
        }
    }
}

/// Weak comparison (RFC 9110 §8.8.3.2) over an `If-None-Match` list.
fn etag_matches(if_none_match: &str, etag: &str) -> bool {
    let opaque = |tag: &str| tag.trim().trim_start_matches("W/").to_owned();
    let current = opaque(etag);
    if_none_match
        .split(',')
        .map(str::trim)
        .any(|candidate| candidate == "*" || opaque(candidate) == current)
}

impl LaneRegistry {
    /// A private registry (tests and embedders); the daemon uses [`Self::global`].
    pub fn new() -> Self {
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        Self {
            inner: ParkingMutex::new(Inner::default()),
            boot: nonce[..16].to_owned(),
            generation: AtomicU64::new(0),
            counters: Counters::default(),
            store_work: ParkingMutex::new(StoreWork::default()),
        }
    }

    pub fn global() -> &'static LaneRegistry {
        GLOBAL.get_or_init(LaneRegistry::new)
    }

    /// Amortized O(log n), no I/O, no clock, never panics, never fails. Bumps generation only when a
    /// wire-visible field changes (first-seen, address, first harness, primary client, host), when a
    /// row leaves, or once per 60 s of time passage; `last_seen`/`last_model` ride that time-passage
    /// republish. A lane's own 60 s `last_seen` drift re-dirties its row for the write-behind only.
    /// An observation naming the `server.remote_key` client is ignored (never a lane identity).
    /// A present `address`/`host` replaces the stored value, an invalid one with `None`; an absent
    /// one leaves it.
    pub fn observe(&self, obs: RegistryObservation<'_>) {
        let now = obs.now_ms;
        // `now_ms_pub` reports an unevaluable clock as u64::MAX: such a
        // sample must never become a row's recency.
        if now == 0 || now == u64::MAX || obs.pool == REMOTE_KEY_CLIENT {
            return;
        }
        let address = display_stamp(obs.address, LANE_ADDRESS_MAX_BYTES, true);
        let host = display_stamp(obs.host, LANE_HOST_MAX_BYTES, false);
        let model = model_value(obs.model);
        let client = client_id(obs.pool, obs.install_authority);

        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        self.counters.observed.fetch_add(1, Ordering::Relaxed);
        let mut publish = inner.time_passed(now);

        if let Some(entry) = inner.entries.get_mut(obs.trace) {
            if now > entry.last_seen {
                let key = (entry.last_seen, obs.trace.clone());
                inner.by_last_seen.remove(&key);
                inner.by_last_seen.insert((now, key.1));
                entry.last_seen = now;
            }
            entry.count_request(now);
            // A present header replaces the stored value, an invalid one
            // with `null` (the lane said something this registry cannot
            // show, so the old value is no longer its own); an absent header
            // never clears.
            let mut changed = apply_stamp(&mut entry.address, address);
            if entry.harness == Harness::Unknown && obs.harness != Harness::Unknown {
                entry.harness = obs.harness;
                changed = true;
            }
            if entry.note_server(&client, now) {
                changed = true;
            }
            if apply_stamp(&mut entry.host, host) {
                changed = true;
            }
            // `last_model` is not an immediate trigger: a lane alternating
            // models would otherwise republish (and re-dirty) on most
            // requests. The drift write-behind and the time-passage
            // republish carry it.
            if let Some(model) = model {
                if entry.last_model.as_deref() != Some(model.as_str()) {
                    entry.last_model = Some(model);
                }
            }
            let drifted = entry.last_seen.saturating_sub(entry.published_at) >= REPUBLISH_DRIFT_MS;
            if changed || drifted {
                entry.published_at = entry.last_seen;
                inner.mark_dirty(obs.trace);
            }
            // Only a wire-visible change publishes here. A drift alone does
            // not: with N active lanes it would move the generation ~N times
            // a minute and defeat every conditional poll, while the
            // time-passage republish above already bounds `last_seen` /
            // `last_model` staleness to one drift window.
            publish |= changed;
        } else {
            while inner.entries.len() >= REGISTRY_CAP && inner.remove_oldest() {
                self.counters.evicted.fetch_add(1, Ordering::Relaxed);
            }
            // A durable row still owed a delete is simply kept: the new
            // entry adopts it (the next upsert overwrites it).
            let persisted = inner.pending_deletes.remove(obs.trace);
            if persisted {
                inner.persisted_resident += 1;
            }
            let mut entry = Entry {
                address: address.flatten(),
                harness: obs.harness,
                client_id: client.clone(),
                servers: vec![Server {
                    client_id: client,
                    last_seen: now,
                }],
                host: host.flatten(),
                first_seen: now,
                last_seen: now,
                last_model: model,
                day: now / DAY_MS,
                day_count: 0,
                prev_day_count: 0,
                published_at: now,
                persisted,
                dirty_seq: None,
                turn_delivery: None,
            };
            entry.count_request(now);
            inner.by_last_seen.insert((now, obs.trace.clone()));
            inner.entries.insert(obs.trace.clone(), entry);
            inner.board_joined(obs.trace.workspace());
            inner.mark_dirty(obs.trace);
            publish = true;
        }

        let expired = inner.expire(now.saturating_sub(REGISTRY_TTL_MS), OBSERVE_EXPIRE_BUDGET);
        if expired > 0 {
            self.counters.expired.fetch_add(expired, Ordering::Relaxed);
            publish = true;
        }
        if publish {
            inner.last_publish_ms = now;
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Resident projection: 304 when if_none_match matches the query-scoped etag; else walks
    /// by_last_seen desc from `after`, filters last_seen >= now - since, stops at `limit`. Never
    /// touches SQLite.
    pub fn snapshot(&self, q: &AddressesQuery, now_ms: u64) -> AddressesOutcome {
        let since_s = q.since_s.clamp(1, ADDRESSES_MAX_SINCE_S);
        let limit = q.limit.clamp(1, ADDRESSES_MAX_LIMIT);
        let mut guard = self.inner.lock();
        if guard.time_passed(now_ms) {
            guard.last_publish_ms = now_ms;
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        let etag = page_etag(
            &self.boot,
            self.generation.load(Ordering::Acquire),
            since_s,
            limit,
            q.after.as_deref(),
        );
        if q.if_none_match
            .as_deref()
            .is_some_and(|candidate| etag_matches(candidate, &etag))
        {
            return AddressesOutcome::NotModified { etag };
        }
        let inner = &*guard;
        let cutoff = now_ms.saturating_sub(since_s.saturating_mul(1_000));
        let mut addresses = Vec::with_capacity(limit.min(inner.entries.len()));
        let mut has_more = false;
        let cursor = match q.after.as_deref() {
            None => None,
            Some(after) => match LaneTrace::parse(after).and_then(|trace| {
                inner
                    .entries
                    .get(&trace)
                    .map(|entry| (entry.last_seen, trace))
            }) {
                Some(key) => Some(key),
                // An unknown cursor (evicted/expired between pages, or never
                // seen) yields an empty final page rather than restarting.
                None => {
                    return AddressesOutcome::Page(AddressesPage {
                        v: 1,
                        at: now_ms,
                        since: since_s,
                        addresses,
                        next_after: None,
                        etag,
                    })
                }
            },
        };
        // Strictly below the cursor's current `(last_seen, trace)` key.
        let upper = match cursor {
            None => Bound::Unbounded,
            Some(key) => Bound::Excluded(key),
        };
        for (seen, trace) in inner.by_last_seen.range((Bound::Unbounded, upper)).rev() {
            if *seen < cutoff {
                break;
            }
            if addresses.len() == limit {
                has_more = true;
                break;
            }
            if let Some(entry) = inner.entries.get(trace) {
                addresses.push(entry.row(trace, now_ms, &inner.roles));
            }
        }
        let next_after = if has_more {
            addresses.last().map(|row| row.trace.clone())
        } else {
            None
        };
        AddressesOutcome::Page(AddressesPage {
            v: 1,
            at: now_ms,
            since: since_s,
            addresses,
            next_after,
            etag,
        })
    }

    /// `W/"<boot>-<generation>"`: the response ETag of the default query
    /// (`since` 86 400, `limit` 500, no `after`); any other query's tag also
    /// carries its parameters.
    pub fn etag(&self) -> String {
        etag_for(&self.boot, self.generation.load(Ordering::Acquire))
    }

    /// O(1) point read of one row (`requests_24h` evaluated at the row's own
    /// `last_seen`). Never touches SQLite.
    pub fn get(&self, trace: &LaneTrace) -> Option<AddressRow> {
        let inner = self.inner.lock();
        inner
            .entries
            .get(trace)
            .map(|entry| entry.row(trace, entry.last_seen, &inner.roles))
    }

    /// The inbox sender rule (`inbox::caller_serves`): `client_id` (a
    /// `LaneBusCaller::client_id()`) served `trace` — the row was seen and
    /// that client presented its credential on a request carrying the trace,
    /// both within `REGISTRY_TTL_MS` of `now_ms`. The `server.remote_key`
    /// client never serves any trace. O(1) plus at most
    /// [`MAX_SERVING_CLIENTS`] comparisons; never touches SQLite.
    pub fn serves(&self, trace: &LaneTrace, client_id: &str, now_ms: u64) -> bool {
        if is_remote_key_client(client_id) {
            return false;
        }
        let inner = self.inner.lock();
        inner
            .entries
            .get(trace)
            .is_some_and(|entry| entry.serves(client_id, now_ms))
    }

    /// Install the operator's role authority (boot: [`install_boot_roles`]
    /// from `[server] lane_fleet_admin` / `lane_coordinators`; with a
    /// `[server.lane_roles]` trust anchor, `roles::RoleAuthority::configure`
    /// at boot and `RoleAuthority::apply` on `PUT /v1/lanes/roles` replace
    /// them with a verified projection's roles, or with none). A change is
    /// wire-visible (`role`), so it moves the generation.
    pub fn set_roles(&self, roles: LaneRoles) {
        let mut inner = self.inner.lock();
        if inner.roles != roles {
            inner.roles = roles;
            inner.recount_boards_without_coordinator();
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// The boards with at least one resident row (a lane seen within
    /// [`REGISTRY_TTL_MS`]) and no designated coordinator in the role
    /// authority, sorted. Under a configured fleet admin, a lane of such a
    /// board (other than the admin's own board) can never reach the fleet
    /// admin. O(boards) under the registry mutex; the boot log reads it,
    /// `/metrics` reads only its O(1) count
    /// (`lanes_registry_boards_without_coordinator`).
    pub fn boards_without_coordinator(&self) -> Vec<String> {
        let inner = self.inner.lock();
        let mut boards: Vec<String> = inner
            .boards
            .keys()
            .filter(|board| !inner.roles.has_coordinator(board))
            .cloned()
            .collect();
        boards.sort();
        boards
    }

    /// Record the turn-delivery reach the serve path computed for one
    /// admitted lane-trace request (H1, right after [`Self::observe`], from
    /// `delivery::lane_turn_delivery` over the request's pool and the live
    /// config). Only the trace's PRIMARY client's value is kept — turn
    /// delivery reads the inbox for the primary client only — so a second
    /// client stamping the trace never changes it. A change is wire-visible
    /// (`turn_delivery`) and moves the generation. O(1) under the registry
    /// mutex, no I/O, no clock.
    pub fn note_turn_delivery(
        &self,
        trace: &LaneTrace,
        pool: &str,
        install_authority: &str,
        reach: TurnDelivery,
    ) {
        let client = client_id(pool, install_authority);
        let mut inner = self.inner.lock();
        let Some(entry) = inner.entries.get_mut(trace) else {
            return;
        };
        if entry.client_id != client || entry.turn_delivery == Some(reach) {
            return;
        }
        entry.turn_delivery = Some(reach);
        self.generation.fetch_add(1, Ordering::AcqRel);
    }

    /// The installed role authority.
    pub fn roles(&self) -> LaneRoles {
        self.inner.lock().roles.clone()
    }

    /// Whether `trace` holds a role in the installed authority
    /// ([`LaneRoles::is_role`]) — the inbox's role-primary rule reads it
    /// without cloning the authority. O(log roles) under the registry
    /// mutex; never touches SQLite.
    pub fn is_role(&self, trace: &LaneTrace) -> bool {
        self.inner.lock().roles.is_role(trace)
    }

    /// The configured role traces with no resident row: a fleet admin or
    /// coordinator no lane has carried within [`REGISTRY_TTL_MS`] (or since a
    /// resident-only restart). A mis-spelled but grammatical role shows up
    /// here instead of silently disabling the rule. O(roles · log n) under
    /// the registry mutex; never touches SQLite.
    pub fn unobserved_roles(&self) -> Vec<LaneTrace> {
        let inner = self.inner.lock();
        inner
            .roles
            .traces()
            .into_iter()
            .filter(|trace| !inner.entries.contains_key(*trace))
            .cloned()
            .collect()
    }

    /// `(configured, unobserved)` role traces and the boards without a
    /// coordinator, for the metrics render: O(roles · log n + 1).
    fn role_counts(&self) -> (u64, u64, u64) {
        let inner = self.inner.lock();
        let traces = inner.roles.traces();
        let unobserved = traces
            .iter()
            .filter(|trace| !inner.entries.contains_key(**trace))
            .count();
        (
            traces.len() as u64,
            unobserved as u64,
            inner.boards_without_coordinator as u64,
        )
    }

    /// The coordinator → fleet-admin ingress rule for one message (plan L2b
    /// and its ingress correction "Coordinator/fleet policy must also hold at
    /// direct bus ingress"). `None` admits the route; `Some` is the `403
    /// lane_use_coordinator` refusal, naming the sender board's coordinator
    /// (its trace, and its display address when the registry has seen it).
    /// The inbox applies it to `POST /v1/lanes/messages` after the sender
    /// rule, so `from` is a trace the caller's own client token served.
    /// O(log n) under the registry mutex; never touches SQLite.
    pub fn routing_refusal(
        &self,
        from: &LaneTrace,
        to: &LaneTrace,
    ) -> Option<axum::response::Response> {
        let message = {
            let inner = self.inner.lock();
            let coordinator = inner.roles.check_route(from, to).err()?;
            match coordinator {
                Some(coordinator) => {
                    let address = inner
                        .entries
                        .get(&coordinator)
                        .and_then(|entry| entry.address.as_deref())
                        .map(|address| format!(" (@{address})"))
                        .unwrap_or_default();
                    format!(
                        "messages to the fleet admin go through your board's coordinator: send \
                         this to {}{address}",
                        coordinator.as_str()
                    )
                }
                None => format!(
                    "messages to the fleet admin go through a board coordinator, and board \
                     {:?} has none configured ([server.lane_coordinators])",
                    from.workspace()
                ),
            }
        };
        Some(refuse(USE_COORDINATOR, message))
    }

    /// Boot: probe and repair the lane-bus schema (`ensure_lane_bus_schema`), delete TTL-expired
    /// rows, `SELECT .. ORDER BY last_seen_ms DESC, trace DESC LIMIT REGISTRY_CAP + 1` through the
    /// recency index, delete the over-cap and unparsable rows; the loaded rows are clean
    /// (persisted, not dirty) and each primary client keeps its OWN persisted sighting. An error
    /// suspends the write-behind (BEY-6866) and never latches the engine.
    #[cfg(feature = "sqlite")]
    pub fn load(
        &self,
        host: &crate::state_engine::host::EngineHost,
        now_ms: u64,
    ) -> Result<usize, String> {
        use rusqlite::params;

        struct RawRow {
            trace: String,
            address: Option<String>,
            harness: String,
            client_id: String,
            host: Option<String>,
            first_seen_ms: i64,
            last_seen_ms: i64,
            last_model: Option<String>,
            requests_24h: i64,
            client_last_seen_ms: i64,
        }

        struct Loaded {
            trace: LaneTrace,
            address: Option<String>,
            harness: String,
            client_id: String,
            host: Option<String>,
            first_seen: u64,
            last_seen: u64,
            last_model: Option<String>,
            requests_24h: i64,
            client_last_seen: u64,
        }

        let cutoff = now_ms.saturating_sub(REGISTRY_TTL_MS);
        let cutoff_param = i64::try_from(cutoff).unwrap_or(i64::MAX);
        let fetch = i64::try_from(REGISTRY_CAP + 1).unwrap_or(i64::MAX);
        let outcome = host.with_store_unlatched(|store| {
            // The lane-bus indexes are not on the engine's fail-closed open
            // probe (a lane-bus fault must never detach the actuator
            // engine), so they are probed and repaired here, unlatched.
            store.ensure_lane_bus_schema()?;
            let tx = store.connection().transaction()?;
            let mut work = StoreWork::default();
            {
                let mut expired = tx.prepare(
                    "DELETE FROM lane_addresses INDEXED BY lane_addresses_last_seen
                      WHERE last_seen_ms < ?1",
                )?;
                expired.execute(params![cutoff_param])?;
                work.add(&expired);
            }
            let mut raw: Vec<RawRow> = {
                let mut newest = tx.prepare(
                    "SELECT trace, address, harness, client_id, host, first_seen_ms,
                            last_seen_ms, last_model, requests_24h, client_last_seen_ms
                       FROM lane_addresses INDEXED BY lane_addresses_last_seen
                      ORDER BY last_seen_ms DESC, trace DESC LIMIT ?1",
                )?;
                let rows = newest
                    .query_map(params![fetch], |row| {
                        Ok(RawRow {
                            trace: row.get(0)?,
                            address: row.get(1)?,
                            harness: row.get(2)?,
                            client_id: row.get(3)?,
                            host: row.get(4)?,
                            first_seen_ms: row.get(5)?,
                            last_seen_ms: row.get(6)?,
                            last_model: row.get(7)?,
                            requests_24h: row.get(8)?,
                            client_last_seen_ms: row.get(9)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                work.add(&newest);
                rows
            };
            if raw.len() > REGISTRY_CAP {
                // Over cap (a previous binary with a larger cap): keep
                // exactly the newest REGISTRY_CAP rows in the
                // (last_seen_ms DESC, trace DESC) order just read.
                let floor_ms = raw[REGISTRY_CAP - 1].last_seen_ms;
                let floor_trace = raw[REGISTRY_CAP - 1].trace.clone();
                let mut over_cap = tx.prepare(
                    "DELETE FROM lane_addresses INDEXED BY lane_addresses_last_seen
                      WHERE last_seen_ms <= ?1 AND (last_seen_ms < ?1 OR trace < ?2)",
                )?;
                over_cap.execute(params![floor_ms, floor_trace])?;
                work.add(&over_cap);
                raw.truncate(REGISTRY_CAP);
            }
            // A row no current reader can represent (an unparsable trace,
            // impossible times, an empty client, or the `server.remote_key`
            // client, which is never a lane identity) is deleted, never
            // loaded.
            let mut loaded = Vec::with_capacity(raw.len());
            let mut unusable = Vec::new();
            for row in raw {
                let parsed = LaneTrace::parse(&row.trace);
                match (
                    parsed,
                    u64::try_from(row.first_seen_ms),
                    u64::try_from(row.last_seen_ms),
                    u64::try_from(row.client_last_seen_ms),
                ) {
                    (Some(lane), Ok(first_seen), Ok(last_seen), Ok(client_last_seen))
                        if !row.client_id.is_empty() && !is_remote_key_client(&row.client_id) =>
                    {
                        loaded.push(Loaded {
                            trace: lane,
                            address: row.address,
                            harness: row.harness,
                            client_id: row.client_id,
                            host: row.host,
                            first_seen,
                            last_seen,
                            last_model: row.last_model,
                            requests_24h: row.requests_24h,
                            client_last_seen,
                        });
                    }
                    _ => unusable.push(row.trace),
                }
            }
            if !unusable.is_empty() {
                let mut delete = tx.prepare("DELETE FROM lane_addresses WHERE trace = ?1")?;
                for trace in &unusable {
                    delete.execute(params![trace])?;
                }
                work.add(&delete);
            }
            tx.commit()?;
            Ok((loaded, work))
        });
        let (rows, work) = match outcome {
            Ok(done) => done,
            Err(error) => {
                self.counters.flush_errors.fetch_add(1, Ordering::Relaxed);
                self.inner.lock().flush_suspended = true;
                return Err(error.to_string());
            }
        };
        self.store_work.lock().merge(work);

        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        inner.flush_suspended = false;
        let mut loaded = 0usize;
        for row in rows {
            if inner.entries.contains_key(&row.trace) {
                // Live traffic beat the boot load: keep the live row, which
                // now owns this durable row; the durable first sighting is
                // older.
                if let Some(existing) = inner.entries.get_mut(&row.trace) {
                    existing.first_seen = existing.first_seen.min(row.first_seen);
                }
                inner.set_persisted(&row.trace);
                continue;
            }
            if inner.entries.len() >= REGISTRY_CAP {
                // Durable but not resident (live traffic filled the
                // registry first): owed a delete.
                inner.pending_deletes.insert(row.trace);
                continue;
            }
            let last_seen = row.last_seen;
            let entry = Entry {
                address: display_value(row.address.as_deref(), LANE_ADDRESS_MAX_BYTES, true),
                harness: Harness::from_wire(&row.harness),
                client_id: row.client_id.clone(),
                // The primary's OWN persisted sighting, never the row's
                // trace-level `last_seen` (which another client may have kept
                // alive): a restart must not extend its membership past its
                // own `REGISTRY_TTL_MS`.
                servers: vec![Server {
                    client_id: row.client_id,
                    last_seen: row.client_last_seen.min(last_seen),
                }],
                host: display_value(row.host.as_deref(), LANE_HOST_MAX_BYTES, false),
                first_seen: row.first_seen.min(last_seen),
                last_seen,
                last_model: row.last_model.as_deref().and_then(model_value),
                day: last_seen / DAY_MS,
                day_count: u64::try_from(row.requests_24h).unwrap_or(0),
                prev_day_count: 0,
                published_at: last_seen,
                persisted: true,
                dirty_seq: None,
                turn_delivery: None,
            };
            inner.pending_deletes.remove(&row.trace);
            inner.by_last_seen.insert((last_seen, row.trace.clone()));
            inner.board_joined(row.trace.workspace());
            inner.entries.insert(row.trace, entry);
            inner.persisted_resident += 1;
            loaded += 1;
        }
        if loaded > 0 {
            inner.last_publish_ms = now_ms;
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        Ok(loaded)
    }

    /// ≤ REGISTRY_FLUSH_PAGE deletes + ≤ REGISTRY_FLUSH_PAGE upserts (first-dirtied first; a NEW row
    /// only while the table stays ≤ REGISTRY_CAP); errors counted, never latch the engine.
    #[cfg(feature = "sqlite")]
    pub fn flush_dirty(
        &self,
        host: &crate::state_engine::host::EngineHost,
        now_ms: u64,
    ) -> Result<usize, String> {
        use rusqlite::params;

        struct Persist {
            trace: LaneTrace,
            seq: u64,
            address: Option<String>,
            harness: &'static str,
            client_id: String,
            host: Option<String>,
            first_seen_ms: i64,
            last_seen_ms: i64,
            last_model: Option<String>,
            requests_24h: i64,
            client_last_seen_ms: i64,
        }

        if now_ms == 0 || now_ms == u64::MAX {
            return Ok(0);
        }
        let as_i64 = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        let (deletes, upserts) = {
            let mut guard = self.inner.lock();
            let inner = &mut *guard;
            if inner.flush_suspended {
                return Ok(0);
            }
            let expired = inner.expire(
                now_ms.saturating_sub(REGISTRY_TTL_MS),
                super::REGISTRY_FLUSH_PAGE,
            );
            if expired > 0 {
                self.counters.expired.fetch_add(expired, Ordering::Relaxed);
                inner.last_publish_ms = now_ms;
                self.generation.fetch_add(1, Ordering::AcqRel);
            }
            let deletes: Vec<LaneTrace> = inner
                .pending_deletes
                .iter()
                .take(super::REGISTRY_FLUSH_PAGE)
                .cloned()
                .collect();
            for trace in &deletes {
                inner.pending_deletes.remove(trace);
            }
            // Durable rows once this tick's deletes commit; a NEW row may be
            // inserted only into the room left under the cap.
            let durable_after_deletes = inner.persisted_resident + inner.pending_deletes.len();
            let mut insert_room = REGISTRY_CAP.saturating_sub(durable_after_deletes);
            let mut upserts = Vec::new();
            while upserts.len() < super::REGISTRY_FLUSH_PAGE {
                let update = inner.dirty_persisted.first().cloned();
                let insert = if insert_room > 0 {
                    inner.dirty_new.first().cloned()
                } else {
                    None
                };
                let (key, is_new) = match (update, insert) {
                    (Some(update), Some(insert)) if insert.0 < update.0 => (insert, true),
                    (Some(update), _) => (update, false),
                    (None, Some(insert)) => (insert, true),
                    (None, None) => break,
                };
                if is_new {
                    inner.dirty_new.remove(&key);
                    insert_room -= 1;
                } else {
                    inner.dirty_persisted.remove(&key);
                }
                let (seq, trace) = key;
                if let Some(entry) = inner.entries.get_mut(&trace) {
                    entry.dirty_seq = None;
                    upserts.push(Persist {
                        seq,
                        address: entry.address.clone(),
                        harness: entry.harness.as_str(),
                        client_id: entry.client_id.clone(),
                        host: entry.host.clone(),
                        first_seen_ms: as_i64(entry.first_seen),
                        last_seen_ms: as_i64(entry.last_seen),
                        last_model: entry.last_model.clone(),
                        requests_24h: as_i64(entry.requests_24h(now_ms)),
                        client_last_seen_ms: as_i64(entry.primary_last_seen()),
                        trace,
                    });
                }
            }
            (deletes, upserts)
        };
        if deletes.is_empty() && upserts.is_empty() {
            return Ok(0);
        }

        let outcome = host.with_store_unlatched(|store| {
            let tx = store.connection().transaction()?;
            let mut work = StoreWork::default();
            if !deletes.is_empty() {
                let mut delete = tx.prepare("DELETE FROM lane_addresses WHERE trace = ?1")?;
                for trace in &deletes {
                    delete.execute(params![trace.as_str()])?;
                }
                work.add(&delete);
            }
            if !upserts.is_empty() {
                let mut upsert = tx.prepare(
                    "INSERT OR REPLACE INTO lane_addresses
                         (trace, address, harness, client_id, host, first_seen_ms,
                          last_seen_ms, last_model, requests_24h, client_last_seen_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?;
                for row in &upserts {
                    upsert.execute(params![
                        row.trace.as_str(),
                        row.address,
                        row.harness,
                        row.client_id,
                        row.host,
                        row.first_seen_ms,
                        row.last_seen_ms,
                        row.last_model,
                        row.requests_24h,
                        row.client_last_seen_ms,
                    ])?;
                }
                work.add(&upsert);
            }
            tx.commit()?;
            Ok(work)
        });
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        match outcome {
            Ok(work) => {
                self.store_work.lock().merge(work);
                // Each upserted row now exists. A trace evicted while the
                // page was in flight left no delete behind (it had no row
                // then), so it is owed one now.
                for row in &upserts {
                    if inner.entries.contains_key(&row.trace) {
                        inner.set_persisted(&row.trace);
                    } else {
                        inner.pending_deletes.insert(row.trace.clone());
                    }
                }
                Ok(deletes.len() + upserts.len())
            }
            Err(error) => {
                self.counters.flush_errors.fetch_add(1, Ordering::Relaxed);
                // Nothing is lost: the transaction rolled back, so every
                // deleted row still exists and every upsert is still owed,
                // each at its original queue position.
                for trace in deletes {
                    if inner.entries.contains_key(&trace) {
                        inner.set_persisted(&trace);
                    } else {
                        inner.pending_deletes.insert(trace);
                    }
                }
                for row in upserts {
                    inner.requeue_dirty(&row.trace, row.seq);
                }
                Err(error.to_string())
            }
        }
    }

    pub fn metrics(&self) -> RegistryMetrics {
        let rows = self.inner.lock().entries.len() as u64;
        RegistryMetrics {
            observed: self.counters.observed.load(Ordering::Relaxed),
            evicted: self.counters.evicted.load(Ordering::Relaxed),
            expired: self.counters.expired.load(Ordering::Relaxed),
            flush_errors: self.counters.flush_errors.load(Ordering::Relaxed),
            rows,
        }
    }

    /// Cumulative SQLite statement work executed by `load`/`flush_dirty`.
    /// The resident projection never adds to it.
    pub fn store_work(&self) -> StoreWork {
        *self.store_work.lock()
    }

    /// Rows still waiting for a write-behind flush (dirty upserts, deletes).
    pub fn pending_writes(&self) -> (usize, usize) {
        let inner = self.inner.lock();
        (inner.dirty_len(), inner.pending_deletes.len())
    }

    /// The durable `lane_addresses` row count this registry accounts for
    /// (persisted resident entries plus owed deletes). Exact while the
    /// write-behind is not suspended; never more than `REGISTRY_CAP`.
    pub fn durable_rows(&self) -> usize {
        let inner = self.inner.lock();
        inner.persisted_resident + inner.pending_deletes.len()
    }

    pub fn render(include_help: bool) -> String {
        Self::global().render_metrics(include_help)
    }

    fn render_metrics(&self, include_help: bool) -> String {
        let metrics = self.metrics();
        let (roles_configured, roles_unobserved, boards_without_coordinator) = self.role_counts();
        let mut out = String::new();
        for (name, kind, help, value) in [
            (
                "lanes_registry_observed",
                "counter",
                "Lane-trace observations admitted to the address registry.",
                metrics.observed,
            ),
            (
                "lanes_registry_evicted",
                "counter",
                "Registry rows evicted at the cap, least recently seen first.",
                metrics.evicted,
            ),
            (
                "lanes_registry_expired",
                "counter",
                "Registry rows expired after the TTL without an observation.",
                metrics.expired,
            ),
            (
                "lanes_registry_flush_errors",
                "counter",
                "Registry store errors (boot load or write-behind flush); never latch the engine.",
                metrics.flush_errors,
            ),
            (
                "lanes_registry_rows",
                "gauge",
                "Resident lane address registry rows.",
                metrics.rows,
            ),
            (
                "lanes_registry_roles_configured",
                "gauge",
                "Configured lane role traces ([server] lane_fleet_admin plus distinct [server.lane_coordinators] values).",
                roles_configured,
            ),
            (
                "lanes_registry_roles_unobserved",
                "gauge",
                "Configured lane role traces with no registry row: no lane has carried them within the TTL.",
                roles_unobserved,
            ),
            (
                "lanes_registry_boards_without_coordinator",
                "gauge",
                "Boards with a lane seen within the TTL and no [server.lane_coordinators] entry.",
                boards_without_coordinator,
            ),
        ] {
            if include_help {
                let _ = writeln!(out, "# HELP {name} {help}");
                let _ = writeln!(out, "# TYPE {name} {kind}");
            }
            let _ = writeln!(out, "{name} {value}");
        }
        out
    }
}

fn parse_decimal(name: &str, value: &str) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{name} must be a non-negative decimal integer"));
    }
    value
        .parse::<u64>()
        .map_err(|_| format!("{name} is out of range"))
}

/// Parse `since`/`limit`/`after` (form-urlencoded). Unknown parameters are
/// ignored (additive evolution); a repeated or unparsable known parameter is
/// a refusal. `since` clamps to `[1, ADDRESSES_MAX_SINCE_S]`, `limit` to
/// `[1, ADDRESSES_MAX_LIMIT]`; `after` must be an exact lane trace.
pub fn parse_addresses_query(raw: Option<&str>) -> Result<AddressesQuery, String> {
    let mut since: Option<u64> = None;
    let mut limit: Option<u64> = None;
    let mut after: Option<String> = None;
    for (key, value) in url::form_urlencoded::parse(raw.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "since" => {
                if since.replace(parse_decimal("since", &value)?).is_some() {
                    return Err("since given more than once".into());
                }
            }
            "limit" => {
                if limit.replace(parse_decimal("limit", &value)?).is_some() {
                    return Err("limit given more than once".into());
                }
            }
            "after" => {
                if LaneTrace::parse(&value).is_none() {
                    return Err("after must be an exact lanes/<ws>/<id> trace".into());
                }
                if after.replace(value.into_owned()).is_some() {
                    return Err("after given more than once".into());
                }
            }
            _ => {}
        }
    }
    let limit = limit.map_or(ADDRESSES_DEFAULT_LIMIT, |value| {
        usize::try_from(value).unwrap_or(usize::MAX)
    });
    Ok(AddressesQuery {
        since_s: since
            .unwrap_or(ADDRESSES_DEFAULT_SINCE_S)
            .clamp(1, ADDRESSES_MAX_SINCE_S),
        limit: limit.clamp(1, ADDRESSES_MAX_LIMIT),
        after,
        if_none_match: None,
    })
}

/// `GET /v1/lanes/addresses` on the control listener (behind the lane-bus
/// auth layer). On the daemon every caller holding one of this install's
/// managed client tokens — or the operator's `server.remote_key`, which
/// reads this route and no other lane-bus route — reads the whole install's
/// registry. The platform twin of T1 (an org/team-scoped registry on the
/// platform) is not built (BEY-6868).
pub async fn addresses_handler(
    axum::Extension(_caller): axum::Extension<LaneBusCaller>,
    axum::extract::RawQuery(q): axum::extract::RawQuery,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let mut query = match parse_addresses_query(q.as_deref()) {
        Ok(query) => query,
        Err(message) => return refuse(QUERY_INVALID, message),
    };
    query.if_none_match = headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let registry = LaneRegistry::global();
    if let Some(after) = query.after.as_deref().and_then(LaneTrace::parse) {
        if registry.get(&after).is_none() {
            return refuse(
                QUERY_INVALID,
                "after names a trace that is not in the registry (evicted or expired); \
                 restart paging without after",
            );
        }
    }
    let now_ms = crate::state::now_ms_pub();
    match registry.snapshot(&query, now_ms) {
        AddressesOutcome::NotModified { etag } => (
            axum::http::StatusCode::NOT_MODIFIED,
            [
                (axum::http::header::ETAG, etag),
                (axum::http::header::CACHE_CONTROL, "no-cache".to_owned()),
            ],
        )
            .into_response(),
        AddressesOutcome::Page(page) => (
            [
                (axum::http::header::ETAG, page.etag.clone()),
                (axum::http::header::CACHE_CONTROL, "no-cache".to_owned()),
            ],
            axum::Json(page),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    const INSTALL: &str = "local-install:00112233445566778899aabbccddeeff";
    /// 2026-10-25T00:00:00Z, a UTC-day boundary (1 792 886 400 s).
    const DAY0: u64 = 1_792_886_400_000;
    /// The fixed future clock (2027-01-15T08:00Z) at which the inbox tests
    /// of this binary seed the PROCESS-WIDE registry (`inbox::tests::NOW`,
    /// private to that module). Every such seed expires the rows older than
    /// `INBOX_TESTS_NOW - REGISTRY_TTL_MS`. A test here that observes into
    /// [`LaneRegistry::global`] holds `crate::lane_bus::hold_global_registry`
    /// for its whole body, so no seed runs while it does (BEY-7361);
    /// `inbox_sender_rule_reads_identity_from_the_registry` still takes
    /// `max(real clock, INBOX_TESTS_NOW)` for its one clock sample.
    const INBOX_TESTS_NOW: u64 = 1_800_000_000_000;

    fn trace(id: &str) -> LaneTrace {
        LaneTrace::parse(&format!("lanes/ws/{id}")).unwrap()
    }

    fn observe(registry: &LaneRegistry, lane: &LaneTrace, now_ms: u64) {
        registry.observe(RegistryObservation {
            trace: lane,
            pool: "claude",
            install_authority: INSTALL,
            harness: Harness::Claude,
            model: "claude-opus-5",
            address: None,
            host: None,
            now_ms,
        });
    }

    /// These HTTP fixtures use the real clock and the process-wide registry.
    /// Inbox tests in this binary seed that same registry at `INBOX_TESTS_NOW`,
    /// which can expire a route's cursor between requests (BEY-7361). Execute
    /// each complete route detector in a fresh process with no sibling tests;
    /// keep the real router, clock, global registry and every assertion.
    fn route_ran_in_child(entry: &str) -> bool {
        const CHILD: &str = "THROTTLE_TEST_REGISTRY_ROUTE_CHILD";
        if std::env::var(CHILD).as_deref() == Ok(entry) {
            return false;
        }
        let dir = tempfile::tempdir().expect("route child output directory");
        let stdout_path = dir.path().join("stdout");
        let stderr_path = dir.path().join("stderr");
        let mut child = throttle_base::ordinary_child_command(
            std::env::current_exe().expect("this test binary"),
        )
        .args(["--exact", entry, "--nocapture", "--test-threads=1"])
        .env(CHILD, entry)
        .stdin(std::process::Stdio::null())
        .stdout(
            std::fs::File::create(&stdout_path)
                .expect("route child stdout")
                .into(),
        )
        .stderr(
            std::fs::File::create(&stderr_path)
                .expect("route child stderr")
                .into(),
        )
        .spawn()
        .expect("spawn isolated registry route test");
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(status) = child.try_wait().expect("poll registry route child") {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("registry route child {entry} did not finish within 120 s");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let stdout = std::fs::read_to_string(stdout_path).expect("read route child stdout");
        let stderr = std::fs::read_to_string(stderr_path).expect("read route child stderr");
        assert!(
            status.success(),
            "registry route child {entry} failed ({status}):\n{stdout}\n{stderr}"
        );
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed;"),
            "registry route child {entry} did not execute exactly one passing test:\n{stdout}"
        );
        true
    }

    fn query(since_s: u64, limit: usize, after: Option<&str>) -> AddressesQuery {
        AddressesQuery {
            since_s,
            limit,
            after: after.map(str::to_owned),
            if_none_match: None,
        }
    }

    fn page(outcome: AddressesOutcome) -> AddressesPage {
        match outcome {
            AddressesOutcome::Page(page) => page,
            AddressesOutcome::NotModified { etag } => panic!("unexpected 304 ({etag})"),
        }
    }

    fn traces(page: &AddressesPage) -> Vec<String> {
        page.addresses.iter().map(|row| row.trace.clone()).collect()
    }

    #[test]
    fn lane_trace_parse_accepts_only_the_exact_two_segment_form() {
        // The shape Lanes stamps for the lane `@bw-tools.throttle-service`.
        let lane = LaneTrace::parse("lanes/bw-tools/bw-tools--throttle-service").unwrap();
        assert_eq!(lane.as_str(), "lanes/bw-tools/bw-tools--throttle-service");
        assert_eq!(lane.workspace(), "bw-tools");
        assert_eq!(lane.id(), "bw-tools--throttle-service");
        assert!(LaneTrace::parse("lanes/a.b_c-1/X.y_z-9").is_some());
        assert!(LaneTrace::parse("lanes/_a/9b..c").is_some());
        let max = format!("lanes/{}/{}", "w".repeat(64), "i".repeat(64));
        assert!(LaneTrace::parse(&max).is_some());
        for refused in [
            "lanes/a",
            "lanes/a/",
            "lanes//b",
            "lanes/a/b/c",
            "lanes/a/b/",
            "Lanes/a/b",
            "lane/a/b",
            "/lanes/a/b",
            "xlanes/a/b",
            "cc-session/abc",
            "lanes/a@x/b",
            "lanes/a/b@c",
            "lanes/a b/c",
            "lanes/a/b\n",
            "",
            // Lanes IDENT first byte: no dot-only, leading-dot or
            // leading-dash segment (path-traversal shapes).
            "lanes/../..",
            "lanes/./a",
            "lanes/./x",
            "lanes/a/..",
            "lanes/a/.",
            "lanes/-a/b",
            "lanes/a/-b",
            "lanes/.hidden/b",
            "lanes/a/.b",
        ] {
            assert!(LaneTrace::parse(refused).is_none(), "{refused:?} admitted");
        }
        let long_segment = format!("lanes/{}/b", "w".repeat(65));
        assert!(LaneTrace::parse(&long_segment).is_none());
        let too_long = format!("lanes/a/{}", "i".repeat(251));
        assert_eq!(too_long.len(), 259);
        assert!(LaneTrace::parse(&too_long).is_none());
        let exactly_257 = format!("lanes/{}/{}", "w".repeat(125), "i".repeat(125));
        assert_eq!(exactly_257.len(), 257);
        assert!(LaneTrace::parse(&exactly_257).is_none());
    }

    #[test]
    fn observe_is_lru_capped_and_counts_evictions() {
        let registry = LaneRegistry::new();
        for index in 0..=REGISTRY_CAP {
            observe(
                &registry,
                &trace(&format!("lane-{index}")),
                DAY0 + index as u64,
            );
        }
        let metrics = registry.metrics();
        assert_eq!(metrics.rows, REGISTRY_CAP as u64);
        assert_eq!(metrics.evicted, 1);
        assert_eq!(metrics.observed, REGISTRY_CAP as u64 + 1);
        assert!(registry.get(&trace("lane-0")).is_none(), "oldest evicted");
        assert!(registry.get(&trace("lane-1")).is_some());
        assert!(registry
            .get(&trace(&format!("lane-{REGISTRY_CAP}")))
            .is_some());
        // The evicted trace was never written behind, so no durable row
        // exists and no delete is owed (a persisted eviction IS owed one:
        // `persisted_expiry_and_eviction_owe_deletes_and_readoption_cancels_them`);
        // the dirty queue never holds an evicted trace.
        let (dirty, deletes) = registry.pending_writes();
        assert_eq!(deletes, 0);
        assert_eq!(dirty, REGISTRY_CAP);
        assert_eq!(registry.durable_rows(), 0);

        // Re-observing a resident trace refreshes its recency, so the NEXT
        // newcomer evicts lane-2, not lane-1.
        observe(&registry, &trace("lane-1"), DAY0 + 20_000);
        observe(&registry, &trace("newcomer"), DAY0 + 20_001);
        assert!(registry.get(&trace("lane-1")).is_some());
        assert!(registry.get(&trace("lane-2")).is_none());
        assert_eq!(registry.metrics().evicted, 2);
        assert_eq!(registry.metrics().rows, REGISTRY_CAP as u64);
    }

    #[test]
    fn snapshot_orders_by_last_seen_desc_and_pages_with_after_cursor() {
        let registry = LaneRegistry::new();
        for (index, id) in ["a", "b", "c", "d", "e"].iter().enumerate() {
            observe(&registry, &trace(id), DAY0 + 1_000 * index as u64);
        }
        // Re-observe "b": it becomes the newest.
        observe(&registry, &trace("b"), DAY0 + 10_000);
        let now = DAY0 + 11_000;
        let first = page(registry.snapshot(&query(3_600, 2, None), now));
        assert_eq!(traces(&first), ["lanes/ws/b", "lanes/ws/e"]);
        assert_eq!(first.next_after.as_deref(), Some("lanes/ws/e"));
        let second = page(registry.snapshot(&query(3_600, 2, first.next_after.as_deref()), now));
        assert_eq!(traces(&second), ["lanes/ws/d", "lanes/ws/c"]);
        let third = page(registry.snapshot(&query(3_600, 2, second.next_after.as_deref()), now));
        assert_eq!(traces(&third), ["lanes/ws/a"]);
        assert_eq!(third.next_after, None, "exhausted walk has no cursor");
        // A limit that exactly fits leaves no cursor either.
        let exact = page(registry.snapshot(&query(3_600, 5, None), now));
        assert_eq!(exact.addresses.len(), 5);
        assert_eq!(exact.next_after, None);
        // An unknown cursor is an empty final page, never a restart.
        let unknown = page(registry.snapshot(&query(3_600, 2, Some("lanes/ws/zz")), now));
        assert!(unknown.addresses.is_empty() && unknown.next_after.is_none());
        // Wire shape.
        let body = serde_json::to_value(&first).unwrap();
        assert_eq!(body["v"], 1);
        assert_eq!(body["at"], now);
        assert_eq!(body["since"], 3_600);
        assert!(body.get("etag").is_none(), "the etag travels as a header");
        let row = &body["addresses"][0];
        assert_eq!(
            row.as_object().unwrap().keys().cloned().collect::<Vec<_>>(),
            [
                "address",
                "client_id",
                "first_seen",
                "harness",
                "host",
                "last_model",
                "last_seen",
                "requests_24h",
                "role",
                "trace",
                "turn_delivery"
            ]
        );
        assert_eq!(row["harness"], "claude");
        assert_eq!(row["client_id"], format!("claude@{INSTALL}"));
        assert_eq!(row["first_seen"], DAY0 + 1_000);
        assert_eq!(row["last_seen"], DAY0 + 10_000);
        assert_eq!(row["last_model"], "claude-opus-5");
        assert_eq!(row["requests_24h"], 2);
        assert!(row["address"].is_null() && row["host"].is_null());
        assert!(row["role"].is_null(), "no role authority installed");
        assert!(
            row["turn_delivery"].is_null(),
            "no serve-path reach reported yet"
        );
    }

    #[test]
    fn snapshot_filters_since_and_clamps_since_and_limit() {
        let registry = LaneRegistry::new();
        let now = DAY0 + 8 * DAY_MS;
        observe(&registry, &trace("fresh"), now - 10_000);
        observe(&registry, &trace("hour"), now - 3_600_000 - 1);
        observe(
            &registry,
            &trace("week"),
            now - (ADDRESSES_MAX_SINCE_S - 10) * 1_000,
        );
        // since filters on last_seen >= now - since.
        let recent = page(registry.snapshot(&query(60, 10, None), now));
        assert_eq!(traces(&recent), ["lanes/ws/fresh"]);
        let hour = page(registry.snapshot(&query(3_601, 10, None), now));
        assert_eq!(traces(&hour), ["lanes/ws/fresh", "lanes/ws/hour"]);
        // since clamps to [1, ADDRESSES_MAX_SINCE_S].
        let huge = page(registry.snapshot(&query(u64::MAX, 10, None), now));
        assert_eq!(huge.since, ADDRESSES_MAX_SINCE_S);
        assert_eq!(huge.addresses.len(), 3);
        let zero = page(registry.snapshot(&query(0, 10, None), now));
        assert_eq!(zero.since, 1);
        assert!(zero.addresses.is_empty());
        // limit clamps to [1, ADDRESSES_MAX_LIMIT].
        let none = page(registry.snapshot(&query(ADDRESSES_MAX_SINCE_S, 0, None), now));
        assert_eq!(none.addresses.len(), 1);
        assert_eq!(none.next_after.as_deref(), Some("lanes/ws/fresh"));
        let many = page(registry.snapshot(&query(ADDRESSES_MAX_SINCE_S, usize::MAX, None), now));
        assert_eq!(many.addresses.len(), 3);

        // The HTTP query parser: defaults, clamps and refusals.
        let parsed = parse_addresses_query(None).unwrap();
        assert_eq!(parsed.since_s, ADDRESSES_DEFAULT_SINCE_S);
        assert_eq!(parsed.limit, ADDRESSES_DEFAULT_LIMIT);
        assert_eq!(parsed.after, None);
        let parsed =
            parse_addresses_query(Some("since=0&limit=999999&after=lanes%2Fws%2Ffresh&x=1"))
                .unwrap();
        assert_eq!(parsed.since_s, 1);
        assert_eq!(parsed.limit, ADDRESSES_MAX_LIMIT);
        assert_eq!(parsed.after.as_deref(), Some("lanes/ws/fresh"));
        let parsed = parse_addresses_query(Some("since=9999999")).unwrap();
        assert_eq!(parsed.since_s, ADDRESSES_MAX_SINCE_S);
        for refused in [
            "since=",
            "since=-1",
            "since=1h",
            "since=99999999999999999999999",
            "limit=abc",
            "limit=1.5",
            "since=1&since=2",
            "limit=1&limit=1",
            "after=cc-session%2Fabc",
            "after=lanes%2Fa%2Fb%2Fc",
            "after=lanes/ws/a&after=lanes/ws/b",
        ] {
            assert!(
                parse_addresses_query(Some(refused)).is_err(),
                "{refused} accepted"
            );
        }
    }

    #[test]
    fn if_none_match_matching_etag_is_304_and_generation_only_moves_on_wire_visible_change() {
        let registry = LaneRegistry::new();
        let lane = trace("etag");
        let etag_0 = registry.etag();
        observe(&registry, &lane, DAY0);
        let etag_1 = registry.etag();
        assert_ne!(etag_0, etag_1, "first sight is wire-visible");
        assert!(etag_1.starts_with("W/\"") && etag_1.ends_with('"'));

        // The default query's tag is the bare generation tag.
        let default_query = query(ADDRESSES_DEFAULT_SINCE_S, ADDRESSES_DEFAULT_LIMIT, None);
        assert_eq!(
            page(registry.snapshot(&default_query, DAY0 + 1_000)).etag,
            etag_1
        );

        let tag_of = |registry: &LaneRegistry, q: &AddressesQuery, now: u64| {
            page(registry.snapshot(q, now)).etag
        };
        let mut conditional = query(3_600, 10, None);
        let tag_1 = tag_of(&registry, &conditional, DAY0 + 1_000);
        conditional.if_none_match = Some(tag_1.clone());
        match registry.snapshot(&conditional, DAY0 + 1_000) {
            AddressesOutcome::NotModified { etag } => assert_eq!(etag, tag_1),
            AddressesOutcome::Page(_) => panic!("matching If-None-Match must be 304"),
        }
        // Weak/strong forms and lists match; a stale tag does not.
        for candidate in [
            tag_1.trim_start_matches("W/").to_owned(),
            format!("W/\"999999\", {tag_1}"),
            "*".to_owned(),
        ] {
            conditional.if_none_match = Some(candidate.clone());
            assert!(
                matches!(
                    registry.snapshot(&conditional, DAY0 + 1_000),
                    AddressesOutcome::NotModified { .. }
                ),
                "{candidate}"
            );
        }
        conditional.if_none_match = Some(etag_0.clone());
        let full = page(registry.snapshot(&conditional, DAY0 + 1_000));
        assert_eq!(full.etag, tag_1);

        // Same fields, last_seen drift below 60 s: no generation move.
        for offset in [1_000u64, 20_000, 59_000] {
            observe(&registry, &lane, DAY0 + offset);
        }
        assert_eq!(registry.etag(), etag_1, "non-wire drift moved the etag");
        assert_eq!(registry.get(&lane).unwrap().last_seen, DAY0 + 59_000);
        assert_eq!(registry.pending_writes().0, 1, "still the first-sight mark");

        // ≥ 60 s of drift re-publishes once.
        observe(&registry, &lane, DAY0 + 60_000);
        let etag_2 = registry.etag();
        assert_ne!(etag_2, etag_1);

        // Each wire-visible field moves it: address, host.
        let mut previous = etag_2;
        let changes = [
            (Some("@ws.etag"), None),
            (Some("@ws.etag"), Some("rd-work")),
        ];
        for (step, (address, host)) in changes.into_iter().enumerate() {
            registry.observe(RegistryObservation {
                trace: &lane,
                pool: "claude",
                install_authority: INSTALL,
                harness: Harness::Claude,
                model: "claude-opus-5",
                address,
                host,
                now_ms: DAY0 + 60_001 + step as u64,
            });
            let current = registry.etag();
            assert_ne!(current, previous, "change {step} must move the etag");
            previous = current;
        }
        // Neither a model change (it rides the time-passage republish), nor a
        // second client stamping the same trace (it joins the serving set
        // but never moves the primary client or the first harness), nor a
        // repeat / Unknown harness / absent headers moves it.
        for (pool, harness, model) in [
            ("claude", Harness::Claude, "claude-sonnet-5"),
            ("codex", Harness::Codex, "gpt-5.5"),
            ("codex", Harness::Unknown, "gpt-5.5"),
            ("claude", Harness::Unknown, "claude-sonnet-5"),
        ] {
            registry.observe(RegistryObservation {
                trace: &lane,
                pool,
                install_authority: INSTALL,
                harness,
                model,
                address: None,
                host: None,
                now_ms: DAY0 + 70_000,
            });
            assert_eq!(registry.etag(), previous, "{pool} {harness:?} {model}");
        }
        let row = registry.get(&lane).unwrap();
        assert_eq!(row.harness, Harness::Claude, "first harness is sticky");
        assert_eq!(
            row.client_id,
            format!("claude@{INSTALL}"),
            "primary is sticky"
        );
        assert_eq!(row.address.as_deref(), Some("ws.etag"));
        assert_eq!(row.host.as_deref(), Some("rd-work"));
        assert_eq!(row.last_model.as_deref(), Some("claude-sonnet-5"));
        // The model change is carried by the next time-passage republish
        // (here coinciding with the lane's own drift point).
        let republish = DAY0 + 60_002 + REPUBLISH_DRIFT_MS;
        registry.observe(RegistryObservation {
            trace: &lane,
            pool: "claude",
            install_authority: INSTALL,
            harness: Harness::Claude,
            model: "claude-sonnet-5",
            address: None,
            host: None,
            now_ms: republish,
        });
        assert_ne!(
            registry.etag(),
            previous,
            "the time-passage republish carries the model"
        );

        // Pure time passage (since-window membership) re-publishes at most
        // once per drift window while the registry is non-empty.
        let before_tick = tag_of(&registry, &query(3_600, 10, None), republish + 1);
        let tick = republish + REPUBLISH_DRIFT_MS;
        let mut conditional = query(3_600, 10, None);
        conditional.if_none_match = Some(before_tick.clone());
        let after_tick = page(registry.snapshot(&conditional, tick));
        assert_ne!(after_tick.etag, before_tick);
        conditional.if_none_match = Some(after_tick.etag.clone());
        assert!(matches!(
            registry.snapshot(&conditional, tick + 1_000),
            AddressesOutcome::NotModified { .. }
        ));
        // An empty registry never ticks.
        let empty = LaneRegistry::new();
        let quiet = empty.etag();
        let _ = empty.snapshot(&query(60, 1, None), u64::MAX / 2);
        assert_eq!(empty.etag(), quiet);
    }

    #[test]
    fn etag_is_scoped_to_the_exact_query() {
        let registry = LaneRegistry::new();
        for index in 0..5u64 {
            observe(&registry, &trace(&format!("scope-{index}")), DAY0 + index);
        }
        let now = DAY0 + 1_000;
        let first = page(registry.snapshot(&query(3_600, 2, None), now));
        let cursor = first.next_after.clone().expect("a second page exists");
        // A client paging with the first page's tag must still get page two.
        let mut second = query(3_600, 2, Some(&cursor));
        second.if_none_match = Some(first.etag.clone());
        let page_two = page(registry.snapshot(&second, now));
        assert_eq!(page_two.addresses.len(), 2);
        assert_ne!(page_two.etag, first.etag);
        // Every query parameter is part of the tag; the same query matches.
        let mut variants = vec![
            query(3_600, 3, None),
            query(3_601, 2, None),
            query(ADDRESSES_DEFAULT_SINCE_S, ADDRESSES_DEFAULT_LIMIT, None),
        ];
        for variant in &mut variants {
            variant.if_none_match = Some(first.etag.clone());
            assert!(
                matches!(registry.snapshot(variant, now), AddressesOutcome::Page(_)),
                "since={} limit={} matched another query's tag",
                variant.since_s,
                variant.limit
            );
        }
        let mut same = query(3_600, 2, None);
        same.if_none_match = Some(first.etag.clone());
        assert!(matches!(
            registry.snapshot(&same, now),
            AddressesOutcome::NotModified { .. }
        ));
        let mut same_page_two = query(3_600, 2, Some(&cursor));
        same_page_two.if_none_match = Some(page_two.etag.clone());
        assert!(matches!(
            registry.snapshot(&same_page_two, now),
            AddressesOutcome::NotModified { .. }
        ));
    }

    #[test]
    fn serving_clients_join_but_never_move_the_primary_or_lock_it_out() {
        let registry = LaneRegistry::new();
        let lane = trace("serving");
        let claude = format!("claude@{INSTALL}");
        let codex = format!("codex@{INSTALL}");
        let kimi = format!("kimi@{INSTALL}");
        let at = |pool: &str, harness: Harness, now: u64| {
            registry.observe(RegistryObservation {
                trace: &lane,
                pool,
                install_authority: INSTALL,
                harness,
                model: "m",
                address: None,
                host: None,
                now_ms: now,
            });
        };
        // A Claude lane, then a Codex client stamping the same trace (a bridge
        // child no longer does: it runs with `<trace>/bridge`), interleaved:
        // both clients serve, the Claude binding never moves.
        for step in 0..6u64 {
            if step % 2 == 0 {
                at("claude", Harness::Claude, DAY0 + step);
            } else {
                at("codex", Harness::Codex, DAY0 + step);
            }
            let row = registry.get(&lane).unwrap();
            assert_eq!(row.client_id, claude, "step {step}");
            assert_eq!(row.harness, Harness::Claude, "step {step}");
            assert!(registry.serves(&lane, &claude, DAY0 + step));
        }
        assert!(registry.serves(&lane, &codex, DAY0 + 10));
        assert!(!registry.serves(&lane, &kimi, DAY0 + 10), "never served");
        assert!(!registry.serves(&trace("never-served-7c2e"), &claude, DAY0 + 10));

        // Each client's membership has its own TTL: Codex unseen for 7 d
        // lapses while Claude keeps the trace alive.
        let late = DAY0 + REGISTRY_TTL_MS + 100;
        at("claude", Harness::Claude, late);
        assert!(registry.serves(&lane, &claude, late));
        assert!(!registry.serves(&lane, &codex, late), "lapsed membership");
        // The primary is promoted only when its OWN membership lapsed.
        let later = late + REGISTRY_TTL_MS + 100;
        at("kimi", Harness::Kimi, later);
        let row = registry.get(&lane).unwrap();
        assert_eq!(
            row.client_id, kimi,
            "lapsed primary replaced by the live client"
        );
        assert_eq!(row.harness, Harness::Claude, "the first harness stays");
        assert!(!registry.serves(&lane, &claude, later));

        // The serving set is bounded; the primary is never the one dropped.
        let bounded = trace("bounded");
        for index in 0..(MAX_SERVING_CLIENTS + 5) {
            registry.observe(RegistryObservation {
                trace: &bounded,
                pool: &format!("pool{index}"),
                install_authority: INSTALL,
                harness: Harness::Unknown,
                model: "m",
                address: None,
                host: None,
                now_ms: DAY0 + index as u64,
            });
        }
        let first = format!("pool0@{INSTALL}");
        assert_eq!(registry.get(&bounded).unwrap().client_id, first);
        assert!(registry.serves(&bounded, &first, DAY0 + 100));
        let newest = format!("pool{}@{INSTALL}", MAX_SERVING_CLIENTS + 4);
        assert!(registry.serves(&bounded, &newest, DAY0 + 100));
        let dropped = format!("pool1@{INSTALL}");
        assert!(!registry.serves(&bounded, &dropped, DAY0 + 100));
        assert!(std::mem::size_of::<Entry>() < 256);
    }

    #[test]
    fn address_header_is_display_metadata_never_identity() {
        let registry = LaneRegistry::new();
        let (one, two) = (trace("one"), trace("two"));
        for (lane, now) in [(&one, DAY0), (&two, DAY0 + 1)] {
            registry.observe(RegistryObservation {
                trace: lane,
                pool: "claude",
                install_authority: INSTALL,
                harness: Harness::Claude,
                model: "claude-opus-5",
                address: Some("@shared.alias"),
                host: Some("rd-work"),
                now_ms: now,
            });
        }
        assert_eq!(registry.metrics().rows, 2, "same address, two traces");
        assert_eq!(
            registry.get(&one).unwrap().address.as_deref(),
            Some("shared.alias")
        );
        assert_eq!(
            registry.get(&two).unwrap().address.as_deref(),
            Some("shared.alias")
        );
        // Invalid display values are dropped, never stored, never refused.
        let long = "a".repeat(LANE_ADDRESS_MAX_BYTES + 1);
        let exact = "a".repeat(LANE_ADDRESS_MAX_BYTES);
        let long_host = "h".repeat(LANE_HOST_MAX_BYTES + 1);
        for (index, (address, host, model)) in [
            (Some(long.as_str()), Some(long_host.as_str()), "m"),
            (
                Some("has space"),
                Some("host/with/slash"),
                "x".repeat(200).as_str(),
            ),
            (Some("@"), Some(""), ""),
            (Some("ünïcode"), Some("rd work"), "model\twith\ttab"),
            // The Lanes IDENT grammar: no '/', no leading '.' or '-'.
            (Some("../x"), Some(".host"), ""),
            (Some("@a/b"), Some("-host"), ""),
            (Some("@.."), Some(".."), ""),
            (Some("-x"), Some("_ok_but_model_empty/"), ""),
        ]
        .into_iter()
        .enumerate()
        {
            let lane = trace(&format!("invalid-{index}"));
            registry.observe(RegistryObservation {
                trace: &lane,
                pool: "claude",
                install_authority: INSTALL,
                harness: Harness::Unknown,
                model,
                address,
                host,
                now_ms: DAY0 + 10 + index as u64,
            });
            let row = registry.get(&lane).unwrap();
            assert_eq!(row.address, None, "case {index}");
            assert_eq!(row.host, None, "case {index}");
            if index > 0 {
                assert_eq!(row.last_model, None, "case {index}");
            }
            assert_eq!(row.harness, Harness::Unknown);
        }
        let lane = trace("exact");
        registry.observe(RegistryObservation {
            trace: &lane,
            pool: "kimi",
            install_authority: INSTALL,
            harness: Harness::Kimi,
            model: "kimi-for-coding",
            address: Some(&exact),
            host: Some("rd-work.local"),
            now_ms: DAY0 + 100,
        });
        let row = registry.get(&lane).unwrap();
        assert_eq!(row.address.as_deref(), Some(exact.as_str()));
        assert_eq!(row.host.as_deref(), Some("rd-work.local"));
        assert_eq!(row.client_id, format!("kimi@{INSTALL}"));
        // An unevaluable clock sample never becomes a row.
        observe(&registry, &trace("no-clock"), u64::MAX);
        observe(&registry, &trace("zero-clock"), 0);
        assert!(registry.get(&trace("no-clock")).is_none());
        assert!(registry.get(&trace("zero-clock")).is_none());
    }

    #[test]
    fn harness_classify_matrix() {
        use axum::http::{HeaderMap, HeaderValue};
        let with = |pairs: &[(&'static str, &'static str)]| {
            let mut headers = HeaderMap::new();
            for &(name, value) in pairs {
                headers.insert(name, HeaderValue::from_static(value));
            }
            headers
        };
        let claude_code = with(&[("x-claude-code-session-id", "abc")]);
        let codex_session = with(&[("session-id", "019a")]);
        let empty = HeaderMap::new();
        for (pool, headers, expected) in [
            ("kimi", &claude_code, Harness::Kimi),
            ("muse-code", &claude_code, Harness::MuseCode),
            ("zai", &codex_session, Harness::Zai),
            ("deepseek", &empty, Harness::Deepseek),
            ("codex", &claude_code, Harness::Codex),
            ("codex", &empty, Harness::Codex),
            ("claude", &claude_code, Harness::Claude),
            ("claude", &codex_session, Harness::Codex),
            ("claude", &with(&[("thread-id", "t")]), Harness::Codex),
            ("claude", &with(&[("session_id", "s")]), Harness::Codex),
            ("claude", &with(&[("conversation_id", "c")]), Harness::Codex),
            ("claude", &with(&[("conversation-id", "c")]), Harness::Codex),
            (
                "claude",
                &with(&[("x-claude-code-session-id", " ")]),
                Harness::Unknown,
            ),
            ("claude", &empty, Harness::Unknown),
            ("anything-else", &empty, Harness::Unknown),
            (
                "claude",
                &with(&[("x-claude-code-session-id", "a"), ("session-id", "b")]),
                Harness::Claude,
            ),
        ] {
            assert_eq!(Harness::classify(pool, headers), expected, "{pool}");
        }
        for harness in [
            Harness::Claude,
            Harness::Codex,
            Harness::Kimi,
            Harness::MuseCode,
            Harness::Zai,
            Harness::Deepseek,
            Harness::Unknown,
        ] {
            assert_eq!(Harness::from_wire(harness.as_str()), harness);
            assert_eq!(
                serde_json::to_value(harness).unwrap(),
                serde_json::Value::String(harness.as_str().to_owned())
            );
        }
        assert_eq!(Harness::from_wire("grok"), Harness::Unknown);
    }

    #[test]
    fn requests_24h_rolls_over_utc_day_without_history() {
        let registry = LaneRegistry::new();
        let lane = trace("rate");
        let hour = 3_600_000;
        for minute in 0..10 {
            observe(&registry, &lane, DAY0 + 10 * hour + minute * 60_000);
        }
        let at = |now: u64| match registry.snapshot(&query(ADDRESSES_MAX_SINCE_S, 1, None), now) {
            AddressesOutcome::Page(page) => page.addresses[0].requests_24h,
            AddressesOutcome::NotModified { .. } => unreachable!(),
        };
        assert_eq!(at(DAY0 + 23 * hour), 10, "same UTC day: exact");
        // Next UTC day at 06:00: 4 new + 10 × 18/24 of yesterday = 4 + 7.
        for minute in 0..4 {
            observe(&registry, &lane, DAY0 + DAY_MS + 6 * hour + minute);
        }
        assert_eq!(at(DAY0 + DAY_MS + 6 * hour), 11);
        assert_eq!(at(DAY0 + DAY_MS + 12 * hour), 9, "4 + 10 × 12/24");
        assert_eq!(at(DAY0 + 2 * DAY_MS - 1), 4, "yesterday fully aged out");
        assert_eq!(
            at(DAY0 + 2 * DAY_MS),
            4,
            "midnight: today's 4 carried in full"
        );
        assert_eq!(at(DAY0 + 2 * DAY_MS + 18 * hour), 1, "4 × 6/24");
        assert_eq!(at(DAY0 + 3 * DAY_MS), 0, "two days later nothing remains");
        // A gap of more than a day resets both buckets on the next request.
        observe(&registry, &lane, DAY0 + 5 * DAY_MS);
        assert_eq!(at(DAY0 + 5 * DAY_MS), 1);
        // Two scalar buckets only: the entry's footprint never grows with
        // the request count.
        assert!(std::mem::size_of::<Entry>() < 256);
    }

    #[test]
    fn ttl_expiry_drops_silent_lanes_and_owes_no_delete_for_an_unwritten_row() {
        let registry = LaneRegistry::new();
        observe(&registry, &trace("silent"), DAY0);
        observe(&registry, &trace("busy"), DAY0 + DAY_MS);
        let before = registry.etag();
        observe(&registry, &trace("busy"), DAY0 + REGISTRY_TTL_MS + 1);
        assert!(registry.get(&trace("silent")).is_none());
        assert_eq!(registry.metrics().expired, 1);
        // Never written behind: nothing durable, so nothing owed.
        assert_eq!(registry.pending_writes(), (1, 0));
        assert_ne!(registry.etag(), before);
        observe(&registry, &trace("silent"), DAY0 + REGISTRY_TTL_MS + 2);
        assert_eq!(registry.pending_writes(), (2, 0));
        assert_eq!(registry.durable_rows(), 0);
    }

    /// The per-poll I3 detector at 10× rows: SQLite's progress callback sits
    /// on the connection of the very host this registry restores from and
    /// flushes to, so a projection that reached that store by ANY path (a
    /// stored host handle, a lazy restore, a raw statement) advances it;
    /// `store_work` could not see such a path, because only `load` and
    /// `flush_dirty` add to it. 100 polls per size (plain and conditional,
    /// so both the 200 and the 304 paths run) must execute zero VM steps;
    /// the positive control is one write-behind flush through the same host
    /// right after, which the same callback must see.
    #[cfg(feature = "sqlite")]
    #[test]
    fn snapshot_polls_execute_zero_vm_steps_on_the_hosts_connection_as_rows_grow_10x() {
        use std::sync::atomic::AtomicUsize;

        for resident in [256usize, 2_560] {
            let dir = tempfile::tempdir().unwrap();
            let host = crate::state_engine::host::EngineHost::open(
                dir.path(),
                HashMap::new(),
                format!("inc-lane-bus-poll-{resident}"),
                "test".into(),
                DAY0,
                0,
            )
            .unwrap();
            let registry = LaneRegistry::new();
            assert_eq!(registry.load(&host, DAY0).unwrap(), 0);
            for index in 0..resident {
                observe(
                    &registry,
                    &trace(&format!("poll-{resident}-{index}")),
                    DAY0 + index as u64,
                );
            }
            let tick = DAY0 + resident as u64 + 1;
            let mut flushed = 0;
            while flushed < resident {
                let written = registry.flush_dirty(&host, tick).unwrap();
                assert!(written > 0, "the write-behind stalled at {flushed}");
                flushed += written;
            }
            assert_eq!(registry.durable_rows(), resident);

            let steps = Arc::new(AtomicUsize::new(0));
            let counted = steps.clone();
            host.with_store_unlatched(|store| {
                store.connection().progress_handler(
                    1,
                    Some(move || {
                        counted.fetch_add(1, Ordering::SeqCst);
                        false
                    }),
                )
            })
            .unwrap();

            let mut tag: Option<String> = None;
            let mut not_modified = 0;
            for poll in 0..100u64 {
                let outcome = registry.snapshot(
                    &AddressesQuery {
                        since_s: ADDRESSES_MAX_SINCE_S,
                        limit: ADDRESSES_MAX_LIMIT,
                        after: None,
                        if_none_match: if poll % 2 == 1 { tag.clone() } else { None },
                    },
                    tick + poll,
                );
                match outcome {
                    AddressesOutcome::Page(page) => {
                        assert_eq!(page.addresses.len(), resident.min(ADDRESSES_MAX_LIMIT));
                        tag = Some(page.etag);
                    }
                    AddressesOutcome::NotModified { .. } => not_modified += 1,
                }
            }
            assert!(not_modified > 0, "the conditional (304) path was exercised");
            assert_eq!(
                steps.load(Ordering::SeqCst),
                0,
                "a poll over {resident} rows executed SQLite work on the registry's host"
            );

            // Positive control: the same callback sees a flush through the host.
            observe(
                &registry,
                &trace(&format!("poll-{resident}-control")),
                tick + 200,
            );
            assert_eq!(registry.flush_dirty(&host, tick + 201).unwrap(), 1);
            assert!(
                steps.load(Ordering::SeqCst) > 0,
                "the step observer is live"
            );
            assert!(!host.faulted());
        }
    }

    /// Exactly the durable rows are owed deletes: a persisted row that
    /// expires or is evicted queues one; a re-observation before the flush
    /// adopts the row instead (no delete, the next upsert overwrites it).
    #[cfg(feature = "sqlite")]
    #[test]
    fn persisted_expiry_and_eviction_owe_deletes_and_readoption_cancels_them() {
        let dir = tempfile::tempdir().unwrap();
        let host = crate::state_engine::host::EngineHost::open(
            dir.path(),
            HashMap::new(),
            "inc-lane-bus-owed".into(),
            "test".into(),
            DAY0,
            0,
        )
        .unwrap();
        let registry = LaneRegistry::new();
        observe(&registry, &trace("silent"), DAY0);
        observe(&registry, &trace("busy"), DAY0 + DAY_MS);
        assert_eq!(registry.flush_dirty(&host, DAY0 + DAY_MS).unwrap(), 2);
        assert_eq!(registry.durable_rows(), 2);
        observe(&registry, &trace("busy"), DAY0 + REGISTRY_TTL_MS + 1);
        assert!(registry.get(&trace("silent")).is_none());
        assert_eq!(registry.pending_writes().1, 1, "durable delete owed");
        assert_eq!(registry.durable_rows(), 2, "the row still exists");
        // Re-observed before the flush: the row is adopted, not deleted.
        observe(&registry, &trace("silent"), DAY0 + REGISTRY_TTL_MS + 2);
        assert_eq!(registry.pending_writes().1, 0);
        assert_eq!(registry.durable_rows(), 2);
        // The adopted entry is an UPDATE: the flush writes both rows and the
        // table still holds exactly two.
        assert_eq!(
            registry
                .flush_dirty(&host, DAY0 + REGISTRY_TTL_MS + 3)
                .unwrap(),
            2
        );
        assert_eq!(registry.durable_rows(), 2);
        assert_eq!(registry.pending_writes(), (0, 0));
        assert!(!host.faulted());
    }

    #[test]
    fn registry_metrics_render_once_with_help_and_type() {
        let registry = LaneRegistry::new();
        observe(&registry, &trace("m"), DAY0);
        let with_help = registry.render_metrics(true);
        for name in [
            "lanes_registry_observed",
            "lanes_registry_evicted",
            "lanes_registry_expired",
            "lanes_registry_flush_errors",
            "lanes_registry_rows",
            "lanes_registry_roles_configured",
            "lanes_registry_roles_unobserved",
            "lanes_registry_boards_without_coordinator",
        ] {
            assert_eq!(with_help.matches(&format!("# HELP {name} ")).count(), 1);
            assert_eq!(with_help.matches(&format!("# TYPE {name} ")).count(), 1);
        }
        assert!(with_help.contains("\nlanes_registry_observed 1\n"));
        assert!(with_help.contains("# TYPE lanes_registry_rows gauge\nlanes_registry_rows 1\n"));
        let bare = registry.render_metrics(false);
        assert!(!bare.contains('#'));
        assert_eq!(bare.lines().count(), 8);
        // The one resident board has no coordinator (no role authority).
        assert!(bare.contains("\nlanes_registry_boards_without_coordinator 1\n"));
        assert!(
            !with_help.contains('{'),
            "process-wide series carry no labels"
        );
    }

    // ── Router shapes (H4) ──────────────────────────────────────────────

    fn test_tokens() -> (tempfile::TempDir, throttle_base::ManagedLocalClientTokens) {
        let scratch = tempfile::tempdir().unwrap();
        let paths = throttle_base::product::RuntimePaths::from_roots(
            &throttle_base::product::PRODUCTION_IDENTITY,
            scratch.path().join("config"),
            scratch.path().join("data"),
        );
        let tokens = throttle_base::ManagedLocalClientTokens::establish_for(
            &throttle_base::product::PRODUCTION_IDENTITY,
            &paths,
        )
        .unwrap();
        (scratch, tokens)
    }

    fn test_account(
        name: &str,
        provider: crate::provider::Provider,
        upstream: &str,
    ) -> crate::config::AccountConfig {
        crate::config::AccountConfig {
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            name: name.to_owned(),
            plan_type: "subscription".to_owned(),
            provider,
            credential: Some(crate::credential::Credential::Apikey {
                key: format!("{name}-upstream-secret"),
            }),
            broker_lease: None,
            upstream_url: Some(upstream.to_owned()),
            model: None,
            team_id: None,
        }
    }

    fn test_config(accounts: Vec<crate::config::AccountConfig>) -> crate::config::Config {
        let mut config = crate::config::Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: Default::default(),
            accounts,
            config_file: "/dev/null".into(),
            model_mapping: Default::default(),
            api_overflow: Default::default(),
            pools: Default::default(),
            secrets: Default::default(),
            classifier: Default::default(),
            bridge: Default::default(),
            capacity: Default::default(),
            budgets: Default::default(),
            context: Default::default(),
            tier_targets: Default::default(),
        };
        config.server.upstream_url = "http://127.0.0.1:9".into();
        config.server.telemetry = false;
        config
    }

    async fn serve(
        app: axum::Router,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        (addr, stop, handle)
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap()
    }

    async fn get_status(
        client: &reqwest::Client,
        url: &str,
        api_key: Option<&str>,
        bearer: Option<&str>,
    ) -> (u16, serde_json::Value) {
        let mut request = client.get(url);
        if let Some(api_key) = api_key {
            request = request.header("x-api-key", api_key);
        }
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let body = response.json().await.unwrap_or(serde_json::Value::Null);
        (status, body)
    }

    #[tokio::test]
    async fn both_production_router_shapes_require_lane_bus_auth_with_header_precedence() {
        let (_scratch, tokens) = test_tokens();
        let client = client();
        let claude = tokens.for_pool("claude").unwrap().to_owned();
        for combined in [false, true] {
            for remote_key in [None, Some("lane-bus-remote-secret".to_owned())] {
                let mut config = test_config(vec![test_account(
                    "lane-bus-account",
                    crate::provider::Provider::Anthropic,
                    "http://127.0.0.1:9",
                )]);
                // Loopback bind: since VIBE-3916 the combined app keeps no
                // token-less exemption for its legacy routes either.
                config.server.host = "127.0.0.1".into();
                config.server.remote_key = remote_key.clone();
                let app = if combined {
                    crate::proxy::create_app_with_state_and_tokens(
                        config,
                        crate::state::StateStore::new_empty(),
                        None,
                        &tokens,
                    )
                    .unwrap()
                    .0
                } else {
                    crate::proxy::create_control_app_with_tokens(
                        config,
                        crate::state::StateStore::new_empty(),
                        &Arc::new(crate::proxy::Runtime::new()),
                        &tokens,
                    )
                    .unwrap()
                };
                let (addr, stop, handle) = serve(app).await;
                let url = format!("http://{addr}/v1/lanes/addresses");
                let cases = [
                    (None, None, 401),
                    (None, Some("wrong-token"), 401),
                    (Some(""), None, 401),
                    (None, Some(claude.as_str()), 200),
                    (Some(claude.as_str()), Some("wrong-token"), 200),
                    (Some("wrong-token"), Some(claude.as_str()), 401),
                    (None, Some(tokens.bridge()), 401),
                    (None, Some(tokens.tool_gateway()), 401),
                    (None, Some(tokens.shannon()), 401),
                ];
                for (api_key, bearer, expected) in cases {
                    let (status, body) = get_status(&client, &url, api_key, bearer).await;
                    assert_eq!(
                        status,
                        expected,
                        "combined={combined} remote_key={} api_key={} bearer={}",
                        remote_key.is_some(),
                        api_key.is_some(),
                        bearer.is_some()
                    );
                    if expected == 401 {
                        assert_eq!(body["error"]["type"], "lane_bus");
                        assert_eq!(body["error"]["code"], "lane_auth_required");
                    } else {
                        assert_eq!(body["v"], 1);
                        assert!(body["addresses"].is_array());
                    }
                }
                // ANY managed pool token is a lane-bus caller (unlike the
                // Claude-token-only control auth).
                for pool in ["codex", "kimi", "deepseek", "muse-code", "zai"] {
                    let (status, _) = get_status(&client, &url, None, tokens.for_pool(pool)).await;
                    assert_eq!(status, 200, "pool {pool} combined={combined}");
                    let (status, _) = get_status(&client, &url, tokens.for_pool(pool), None).await;
                    assert_eq!(status, 200, "pool {pool} as x-api-key");
                }
                if let Some(remote_key) = remote_key.as_deref() {
                    // The remote key is a read-only registry credential...
                    assert_eq!(
                        get_status(&client, &url, Some(remote_key), None).await.0,
                        200
                    );
                    assert_eq!(
                        get_status(&client, &url, None, Some(remote_key)).await.0,
                        200
                    );
                    // ...never a sender (plan condition 2): every message
                    // route answers it 401, whichever header carries it.
                    for path in ["/v1/lanes/messages", "/v1/lanes/messages/abc/ack"] {
                        for as_api_key in [true, false] {
                            let mut request = client
                                .post(format!("http://{addr}{path}"))
                                .body(r#"{"to":"lanes/ws/x","from":"lanes/ws/y","text":"t"}"#);
                            request = if as_api_key {
                                request.header("x-api-key", remote_key)
                            } else {
                                request.bearer_auth(remote_key)
                            };
                            let response = request.send().await.unwrap();
                            assert_eq!(response.status().as_u16(), 401, "remote key {path}");
                            let body: serde_json::Value = response.json().await.unwrap();
                            assert_eq!(body["error"]["code"], "lane_auth_required");
                            assert!(body["error"]["message"]
                                .as_str()
                                .unwrap()
                                .contains("addresses only"));
                        }
                    }
                    let (status, _) = get_status(
                        &client,
                        &format!("http://{addr}/v1/lanes/messages?to=lanes/ws/x"),
                        Some(remote_key),
                        None,
                    )
                    .await;
                    assert_eq!(status, 401, "remote key GET messages");
                } else if combined {
                    // VIBE-3916: the legacy guarded routes take control auth on
                    // this loopback bind too (before, a token-less exemption
                    // served them here); the managed token opens them, and the
                    // lane bus keeps its own layer (asserted above).
                    let legacy = format!("http://{addr}/throughput");
                    let (status, _) = get_status(&client, &legacy, None, None).await;
                    assert_eq!(status, 401, "no legacy loopback exemption");
                    let (status, _) =
                        get_status(&client, &legacy, Some(claude.as_str()), None).await;
                    assert_ne!(status, 401, "the managed token opens the legacy route");
                }
                // The same layer guards every lane-bus route; a managed token
                // passes it (the inbox then answers its own refusal).
                for path in ["/v1/lanes/messages", "/v1/lanes/messages/abc/ack"] {
                    let response = client
                        .post(format!("http://{addr}{path}"))
                        .body("{}")
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(response.status().as_u16(), 401, "{path}");
                    let response = client
                        .post(format!("http://{addr}{path}"))
                        .header("x-api-key", &claude)
                        .body("{}")
                        .send()
                        .await
                        .unwrap();
                    assert_ne!(response.status().as_u16(), 401, "managed token {path}");
                }
                let (status, _) = get_status(
                    &client,
                    &format!("http://{addr}/v1/lanes/messages?to=lanes/ws/x"),
                    None,
                    None,
                )
                .await;
                assert_eq!(status, 401);
                let _ = stop.send(());
                handle.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn addresses_route_serves_etag_304_and_typed_400() {
        if route_ran_in_child(
            "lane_bus::registry::tests::addresses_route_serves_etag_304_and_typed_400",
        ) {
            return;
        }
        // Preserve the accepted process boundary and the shared-lock protocol
        // while composing the broader fixture repair (BEY-7361).
        let _registry = crate::lane_bus::hold_global_registry().await;
        let (_scratch, tokens) = test_tokens();
        let client = client();
        let claude = tokens.for_pool("claude").unwrap().to_owned();
        let app = crate::proxy::create_control_app_with_tokens(
            test_config(vec![test_account(
                "lane-bus-route-account",
                crate::provider::Provider::Anthropic,
                "http://127.0.0.1:9",
            )]),
            crate::state::StateStore::new_empty(),
            &Arc::new(crate::proxy::Runtime::new()),
            &tokens,
        )
        .unwrap();
        let (addr, stop, handle) = serve(app).await;
        let lane = trace(&format!("route-{}", uuid::Uuid::new_v4().simple()));
        observe(
            LaneRegistry::global(),
            &lane,
            crate::state::now_ms_pub() - 1_000,
        );
        let url = format!("http://{addr}/v1/lanes/addresses?since=600&limit=2000");
        let response = client.get(&url).bearer_auth(&claude).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let etag = response.headers()["etag"].to_str().unwrap().to_owned();
        assert_eq!(response.headers()["cache-control"], "no-cache");
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["since"], 600);
        assert!(body["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["trace"] == lane.as_str()));
        // A conditional poll is 304 with an empty body until something
        // wire-visible changes (the once-a-minute time-passage republish can
        // still move the generation between the two polls, so a 200 here
        // must carry a different etag).
        let response = client
            .get(&url)
            .bearer_auth(&claude)
            .header("if-none-match", &etag)
            .send()
            .await
            .unwrap();
        match response.status().as_u16() {
            304 => {
                assert_eq!(response.headers()["etag"], etag.as_str());
                assert!(response.bytes().await.unwrap().is_empty());
            }
            200 => assert_ne!(response.headers()["etag"], etag.as_str()),
            other => panic!("conditional poll answered {other}"),
        }
        for bad in [
            "since=abc",
            "limit=-1",
            "after=not-a-lane",
            "after=lanes%2Fws%2Fnever-seen-0d1f",
        ] {
            let response = client
                .get(format!("http://{addr}/v1/lanes/addresses?{bad}"))
                .bearer_auth(&claude)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 400, "{bad}");
            let body: serde_json::Value = response.json().await.unwrap();
            assert_eq!(body["error"]["code"], "lane_query_invalid", "{bad}");
            assert_eq!(body["error"]["type"], "lane_bus");
        }
        // The control-plane aggregate metrics carry the registry series once.
        let metrics = client
            .get(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(
            metrics
                .matches("# TYPE lanes_registry_observed counter")
                .count(),
            1
        );
        assert_eq!(metrics.matches("\nlanes_registry_rows ").count(), 1);
        let _ = stop.send(());
        handle.await.unwrap();
    }

    /// BEY-7361 prove-the-detector pair for the process-registry test lock
    /// (`crate::lane_bus::hold_global_registry`). The route fixtures observe
    /// a lane into [`LaneRegistry::global`] at the wall clock and page
    /// `after=` it. A sibling test's observation at a clock past that lane's
    /// TTL (the inbox fixtures' `seed` at `INBOX_TESTS_NOW`) expires it, and
    /// the cursor check answers `400 lane_query_invalid`: the measured
    /// failure. Here the sibling is a real concurrent thread that follows
    /// the protocol of every process-registry test. While this test holds
    /// the lock, the sibling cannot take it and cannot write, so the route
    /// answers `200` and lists the lane; once the lock is released, the
    /// sibling's write lands and the same request through the same route
    /// answers the pre-fix `400`. The expiring clock is explicit (`seen +
    /// REGISTRY_TTL_MS + 1`), not a calendar date, so the interference is
    /// real on any day. Drop this test's lock (or give each caller its own
    /// mutex) and nothing excludes the sibling: the first assertion reds
    /// whenever no other test holds the lock at that instant, and the
    /// sibling's write is free to land before the polls.
    #[tokio::test]
    async fn a_sibling_write_cannot_expire_a_route_cursor_while_the_registry_lock_is_held() {
        let registry_lock = crate::lane_bus::hold_global_registry().await;
        let (_scratch, tokens) = test_tokens();
        let client = client();
        let claude = tokens.for_pool("claude").unwrap().to_owned();
        let app = crate::proxy::create_control_app_with_tokens(
            test_config(vec![test_account(
                "lane-bus-isolation-account",
                crate::provider::Provider::Anthropic,
                "http://127.0.0.1:9",
            )]),
            crate::state::StateStore::new_empty(),
            &Arc::new(crate::proxy::Runtime::new()),
            &tokens,
        )
        .unwrap();
        let (addr, stop, handle) = serve(app).await;
        let lane = trace(&format!("isolation-{}", uuid::Uuid::new_v4().simple()));
        let seen = crate::state::now_ms_pub() - 1_000;
        observe(LaneRegistry::global(), &lane, seen);
        let paged = format!(
            "http://{addr}/v1/lanes/addresses?since=600&after={}",
            lane.as_str()
        );
        let listing = format!("http://{addr}/v1/lanes/addresses?since=600&limit=2000");

        let (excluded_tx, excluded_rx) = std::sync::mpsc::channel();
        let sibling_lane = lane.clone();
        let sibling = std::thread::spawn(move || {
            // A sibling process-registry test takes the lock first.
            excluded_tx
                .send(crate::lane_bus::try_hold_global_registry().is_none())
                .unwrap();
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            // Then the inbox fixtures' write: a process-registry observation
            // at a clock past the lane's TTL. One observation expires at most
            // two rows seen at or before `seen`, oldest first, so it repeats
            // while the lane is resident (bounded by the registry cap).
            let past_ttl = seen + REGISTRY_TTL_MS + 1;
            let writer = trace(&format!(
                "isolation-sibling-{}",
                uuid::Uuid::new_v4().simple()
            ));
            let mut writes = 0;
            while LaneRegistry::global().get(&sibling_lane).is_some() {
                assert!(writes <= REGISTRY_CAP, "the sibling never expired the lane");
                observe(LaneRegistry::global(), &writer, past_ttl);
                writes += 1;
            }
        });
        assert!(
            excluded_rx.recv().unwrap(),
            "a sibling took the process-registry lock while a route test held it"
        );
        for _ in 0..5 {
            let response = client
                .get(&paged)
                .header("x-api-key", &claude)
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status().as_u16(),
                200,
                "the cursor expired while the sibling waited for the lock"
            );
        }
        let response = client
            .get(&listing)
            .header("x-api-key", &claude)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(body["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["trace"] == lane.as_str()));
        assert!(
            !sibling.is_finished(),
            "the sibling wrote while the lock was held"
        );

        // Release: the sibling's write lands (or an earlier-queued real
        // sibling's does), and the same request is the pre-fix 400.
        drop(registry_lock);
        sibling.join().unwrap();
        let _registry = crate::lane_bus::hold_global_registry().await;
        assert!(LaneRegistry::global().get(&lane).is_none());
        let response = client
            .get(&paged)
            .header("x-api-key", &claude)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400, "the expired cursor");
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], "lane_query_invalid");
        let response = client
            .get(&listing)
            .header("x-api-key", &claude)
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = response.json().await.unwrap();
        assert!(!body["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["trace"] == lane.as_str()));
        let _ = stop.send(());
        handle.await.unwrap();
    }

    #[test]
    fn inbox_sender_rule_reads_identity_from_the_registry() {
        let _registry = crate::lane_bus::hold_global_registry_blocking();
        let lane = trace(&format!("sender-{}", uuid::Uuid::new_v4().simple()));
        // No seed at the inbox tests' fixed clock runs while the lock is held
        // (see `INBOX_TESTS_NOW`); every check below passes this same `now`.
        let now = crate::state::now_ms_pub().max(INBOX_TESTS_NOW);
        let observe_as = |lane: &LaneTrace, pool: &str, harness: Harness| {
            LaneRegistry::global().observe(RegistryObservation {
                trace: lane,
                pool,
                install_authority: INSTALL,
                harness,
                model: "gpt-5.5",
                address: None,
                host: None,
                now_ms: now,
            });
        };
        observe_as(&lane, "codex", Harness::Codex);
        let caller = |pool: Option<&str>, via_remote_key: bool| LaneBusCaller {
            pool: pool.map(str::to_owned),
            install_authority: INSTALL.to_owned(),
            via_remote_key,
        };
        let serves = |caller: &LaneBusCaller, lane: &LaneTrace, now: u64| {
            super::super::inbox::caller_serves(caller, lane, now)
        };
        assert!(serves(&caller(Some("codex"), false), &lane, now));
        assert!(!serves(&caller(Some("claude"), false), &lane, now));
        // No bearer-only sender, and the remote key is never a sender.
        assert!(!serves(&caller(None, true), &lane, now));
        assert!(!serves(
            &caller(None, true),
            &trace("never-served-7c2e"),
            now
        ));
        assert!(!serves(
            &caller(Some("codex"), false),
            &lane,
            now + REGISTRY_TTL_MS + 1
        ));
        assert!(!serves(
            &caller(Some("codex"), false),
            &trace("never-served-7c2e"),
            now
        ));
        // Plan condition 2: the sender is the install-derived client token
        // of the requesting harness. An observation naming the remote-key
        // client is ignored — it joins no serving set and registers no new
        // trace — and `serves` refuses that client id outright.
        observe_as(&lane, crate::lane_bus::REMOTE_KEY_CLIENT, Harness::Unknown);
        assert!(!serves(&caller(None, true), &lane, now));
        assert!(!LaneRegistry::global().serves(
            &lane,
            &format!("{}@{INSTALL}", crate::lane_bus::REMOTE_KEY_CLIENT),
            now
        ));
        assert!(serves(&caller(Some("codex"), false), &lane, now));
        assert_eq!(
            LaneRegistry::global().get(&lane).unwrap().client_id,
            format!("codex@{INSTALL}")
        );
        let remote_only = trace(&format!("sender-remote-{}", uuid::Uuid::new_v4().simple()));
        observe_as(
            &remote_only,
            crate::lane_bus::REMOTE_KEY_CLIENT,
            Harness::Unknown,
        );
        assert!(
            LaneRegistry::global().get(&remote_only).is_none(),
            "a remote-key observation registered a trace"
        );
        // Even a remote-key caller presenting as a pool (never minted by the
        // auth layer) is refused by the caller rule.
        observe_as(&remote_only, "codex", Harness::Codex);
        assert!(!serves(&caller(Some("codex"), true), &remote_only, now));
        assert!(serves(&caller(Some("codex"), false), &remote_only, now));
    }

    #[test]
    fn lane_roles_parse_project_and_route_coordinator_to_fleet_admin() {
        // Every trace below has the shape Lanes stamps: the lane
        // `@<board>.<slug>` carries `lanes/<board>/<board>--<slug>`.
        let admin = "lanes/fleet-management/fleet-management--fleet-management";
        let boards = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(board, trace)| ((*board).to_owned(), (*trace).to_owned()))
                .collect()
        };
        let roles = LaneRoles::parse(
            Some(admin),
            &boards(&[
                ("granite", "lanes/granite/granite--granite"),
                ("code", "lanes/code/code--coordinator"),
                ("fleet-management", admin),
                // A board whose manifest names the fleet admin as its
                // coordinator (Lanes allows any lane id there).
                ("ops", admin),
                // A board coordinated by a lane of ANOTHER board.
                ("docs", "lanes/code/code--coordinator"),
            ]),
        )
        .unwrap();
        assert!(
            roles.shape_warnings().is_empty(),
            "{:?}",
            roles.shape_warnings()
        );
        let t = |raw: &str| LaneTrace::parse(raw).unwrap();
        let fleet = t(admin);
        assert_eq!(roles.role_of(&fleet), Some(LaneRole::FleetAdmin));
        assert_eq!(
            roles.role_of(&t("lanes/granite/granite--granite")),
            Some(LaneRole::Coordinator)
        );
        assert_eq!(roles.role_of(&t("lanes/granite/granite--worker")), None);
        assert_eq!(
            roles.traces().len(),
            3,
            "the admin once, each distinct coordinator once"
        );
        // The ingress rule (plan L2b): only coordinators reach the admin.
        assert_eq!(
            roles.check_route(&t("lanes/granite/granite--granite"), &fleet),
            Ok(())
        );
        assert_eq!(
            roles.check_route(&t("lanes/code/code--coordinator"), &fleet),
            Ok(())
        );
        assert_eq!(
            roles.check_route(&t("lanes/granite/granite--worker"), &fleet),
            Err(Some(t("lanes/granite/granite--granite"))),
            "a worker is told its own board's coordinator"
        );
        assert_eq!(
            roles.check_route(&t("lanes/no-coordinator/no-coordinator--worker"), &fleet),
            Err(None),
            "a board with no coordinator cannot reach the admin"
        );
        // A board sibling of the admin: allowed (Lanes' routing_check).
        assert_eq!(
            roles.check_route(&t("lanes/fleet-management/fleet-management--infra"), &fleet),
            Ok(())
        );
        assert_eq!(roles.check_route(&fleet, &fleet), Ok(()));
        // Lanes' `coordinator_of(export, board) == admin` arm: a lane of a
        // board whose designated coordinator IS the fleet admin reaches it.
        assert_eq!(
            roles.check_route(&t("lanes/ops/ops--worker"), &fleet),
            Ok(())
        );
        // A cross-board coordinator is a coordinator: it reaches the admin,
        // and the board it coordinates names it to its workers.
        assert_eq!(
            roles.check_route(&t("lanes/docs/docs--writer"), &fleet),
            Err(Some(t("lanes/code/code--coordinator")))
        );
        // Every other route is untouched (lane → own coordinator, lane →
        // any lane of any board).
        assert_eq!(
            roles.check_route(
                &t("lanes/granite/granite--worker"),
                &t("lanes/granite/granite--granite")
            ),
            Ok(())
        );
        assert_eq!(
            roles.check_route(
                &t("lanes/granite/granite--worker"),
                &t("lanes/code/code--other")
            ),
            Ok(())
        );
        // No fleet admin configured: no role authority, no refusal.
        let none = LaneRoles::parse(
            None,
            &boards(&[("granite", "lanes/granite/granite--granite")]),
        )
        .unwrap();
        assert_eq!(
            none.check_route(&t("lanes/granite/granite--worker"), &fleet),
            Ok(())
        );
        assert_eq!(
            LaneRoles::default().check_route(&t("lanes/a/a--b"), &fleet),
            Ok(())
        );
        // Validation: exact traces, Lanes board keys.
        assert!(
            LaneRoles::parse(Some("@fleet-management.fleet-management"), &BTreeMap::new()).is_err()
        );
        assert!(LaneRoles::parse(None, &boards(&[("x", "lanes/x")])).is_err());
        assert!(LaneRoles::parse(None, &boards(&[("..", "lanes/x/x--a")])).is_err());
        // The pre-correction example shape is grammatical, so it loads, but
        // it is no trace a board lane stamps: the boot warns, naming the
        // trace Lanes would carry, and the gauge counts it as unobserved.
        let wrong = LaneRoles::parse(
            Some("lanes/fleet-management/fleet-management"),
            &boards(&[("granite", "lanes/granite/granite")]),
        )
        .unwrap();
        let warnings = wrong.shape_warnings();
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("lanes/fleet-management/fleet-management--fleet-management"));
        assert!(warnings[1].contains("lanes/granite/granite--granite"));
        // ... and with that shape the real admin's trace is never protected:
        // the documented failure the warning exists for.
        assert_eq!(
            wrong.check_route(&t("lanes/granite/granite--worker"), &fleet),
            Ok(())
        );

        // The registry projects `role`, a role change is wire-visible, and
        // the refusal names the sender board's coordinator and its address.
        let registry = LaneRegistry::new();
        for (trace, address) in [
            ("lanes/granite/granite--granite", Some("@granite.granite")),
            ("lanes/granite/granite--worker", None),
        ] {
            registry.observe(RegistryObservation {
                trace: &t(trace),
                pool: "claude",
                install_authority: INSTALL,
                harness: Harness::Claude,
                model: "m",
                address,
                host: None,
                now_ms: DAY0,
            });
        }
        assert_eq!(
            registry
                .get(&t("lanes/granite/granite--granite"))
                .unwrap()
                .role,
            None
        );
        let before = registry.etag();
        registry.set_roles(roles.clone());
        assert_ne!(registry.etag(), before, "a role change is wire-visible");
        let unchanged = registry.etag();
        registry.set_roles(roles.clone());
        assert_eq!(registry.etag(), unchanged, "re-installing the same roles");
        assert_eq!(registry.roles(), roles);
        // Configured roles no lane has carried are visible: the admin and
        // the code coordinator have no row yet; the granite coordinator does.
        assert_eq!(
            registry.unobserved_roles(),
            vec![fleet.clone(), t("lanes/code/code--coordinator")]
        );
        let metrics = registry.render_metrics(false);
        assert!(
            metrics.contains("lanes_registry_roles_configured 3\n"),
            "{metrics}"
        );
        assert!(
            metrics.contains("lanes_registry_roles_unobserved 2\n"),
            "{metrics}"
        );
        let rows = page(registry.snapshot(&query(3_600, 10, None), DAY0 + 1));
        let role_of = |trace: &str| {
            rows.addresses
                .iter()
                .find(|row| row.trace == trace)
                .map(|row| row.role)
        };
        assert_eq!(
            role_of("lanes/granite/granite--granite"),
            Some(Some(LaneRole::Coordinator))
        );
        assert_eq!(role_of("lanes/granite/granite--worker"), Some(None));
        let wire = serde_json::to_value(&rows.addresses).unwrap();
        assert!(wire
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["role"] == "coordinator"));
        assert!(wire
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["role"].is_null()));
        assert!(registry
            .routing_refusal(&t("lanes/granite/granite--granite"), &fleet)
            .is_none());
        let refusal = registry
            .routing_refusal(&t("lanes/granite/granite--worker"), &fleet)
            .expect("a worker is refused");
        assert_eq!(refusal.status().as_u16(), 403);
        let body = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(axum::body::to_bytes(refusal.into_body(), 4_096))
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["type"], "lane_bus");
        assert_eq!(body["error"]["code"], "lane_use_coordinator");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("lanes/granite/granite--granite")
                && message.contains("@granite.granite"),
            "{message}"
        );
        // Once the admin carries its trace it is no longer unobserved.
        registry.observe(RegistryObservation {
            trace: &fleet,
            pool: "claude",
            install_authority: INSTALL,
            harness: Harness::Claude,
            model: "m",
            address: Some("@fleet-management.fleet-management"),
            host: None,
            now_ms: DAY0 + 2,
        });
        assert_eq!(
            registry.unobserved_roles(),
            vec![t("lanes/code/code--coordinator")]
        );
    }

    /// The gauge the operator reads for "which boards cannot reach the fleet
    /// admin": boards with a resident lane and no designated coordinator.
    /// Maintained at every insert and removal (O(1) per `/metrics` poll),
    /// recounted when the roles change, and equal to the O(boards) list.
    #[test]
    fn boards_without_a_coordinator_are_counted_and_listed() {
        let t = |raw: &str| LaneTrace::parse(raw).unwrap();
        let gauge = |registry: &LaneRegistry| {
            let metrics = registry.render_metrics(false);
            let line = metrics
                .lines()
                .find(|line| line.starts_with("lanes_registry_boards_without_coordinator "))
                .unwrap_or_else(|| panic!("gauge missing: {metrics}"))
                .to_owned();
            line.rsplit(' ').next().unwrap().parse::<u64>().unwrap()
        };
        let registry = LaneRegistry::new();
        assert_eq!(gauge(&registry), 0);
        for (offset, lane) in [
            "lanes/granite/granite--granite",
            "lanes/granite/granite--worker",
            "lanes/code/code--a",
            "lanes/docs/docs--writer",
        ]
        .into_iter()
        .enumerate()
        {
            observe(&registry, &t(lane), DAY0 + offset as u64);
        }
        // No role authority: every board seen is coordinator-less.
        assert_eq!(gauge(&registry), 3);
        assert_eq!(
            registry.boards_without_coordinator(),
            ["code", "docs", "granite"]
        );
        let mut coordinators = BTreeMap::new();
        coordinators.insert(
            "granite".to_owned(),
            "lanes/granite/granite--granite".to_owned(),
        );
        // A cross-board coordinator still gives its board a coordinator.
        coordinators.insert("docs".to_owned(), "lanes/code/code--a".to_owned());
        registry.set_roles(
            LaneRoles::parse(
                Some("lanes/fleet-management/fleet-management--fleet-management"),
                &coordinators,
            )
            .unwrap(),
        );
        assert_eq!(gauge(&registry), 1);
        assert_eq!(registry.boards_without_coordinator(), ["code"]);
        // A new board appears coordinator-less; a second lane of a counted
        // board does not count twice.
        observe(&registry, &t("lanes/ops/ops--one"), DAY0 + 10);
        observe(&registry, &t("lanes/ops/ops--two"), DAY0 + 11);
        assert_eq!(gauge(&registry), 2);
        // The board leaves only with its LAST row: TTL expiry drains the
        // older rows (granite, code, docs) in two-row observe budgets.
        let later = DAY0 + REGISTRY_TTL_MS + 5;
        observe(&registry, &t("lanes/ops/ops--one"), later);
        observe(&registry, &t("lanes/ops/ops--two"), later + 1);
        observe(&registry, &t("lanes/ops/ops--two"), later + 2);
        assert!(registry.get(&t("lanes/code/code--a")).is_none());
        assert!(registry.get(&t("lanes/granite/granite--granite")).is_none());
        assert_eq!(registry.boards_without_coordinator(), ["ops"]);
        assert_eq!(gauge(&registry), 1);
        // LRU eviction keeps the count exact too: a board whose only row is
        // the least recently seen leaves with it.
        let full = LaneRegistry::new();
        observe(&full, &t("lanes/solo/solo--x"), DAY0);
        for index in 1..REGISTRY_CAP {
            observe(
                &full,
                &t(&format!("lanes/bulk/bulk--{index}")),
                DAY0 + index as u64,
            );
        }
        assert_eq!(full.boards_without_coordinator(), ["bulk", "solo"]);
        observe(
            &full,
            &t("lanes/fresh/fresh--x"),
            DAY0 + REGISTRY_CAP as u64,
        );
        assert!(full.get(&t("lanes/solo/solo--x")).is_none(), "evicted");
        assert_eq!(full.boards_without_coordinator(), ["bulk", "fresh"]);
        assert_eq!(gauge(&full), 2);
    }

    /// `turn_delivery` is the PRIMARY client's reach, reported by the serve
    /// path after each observation: a second client stamping the trace never
    /// changes it, a change is wire-visible, and it projects as the wire
    /// spelling (`on`, `measure`, `none`).
    #[test]
    fn turn_delivery_is_the_primary_clients_reach_and_wire_visible() {
        let registry = LaneRegistry::new();
        let lane = trace("ws--reach");
        observe(&registry, &lane, DAY0);
        assert_eq!(registry.get(&lane).unwrap().turn_delivery, None);
        // A trace the registry has never seen is ignored.
        registry.note_turn_delivery(&trace("ws--ghost"), "claude", INSTALL, TurnDelivery::On);
        assert!(registry.get(&trace("ws--ghost")).is_none());
        let before = registry.etag();
        registry.note_turn_delivery(&lane, "claude", INSTALL, TurnDelivery::On);
        assert_ne!(registry.etag(), before, "a reach change is wire-visible");
        let unchanged = registry.etag();
        registry.note_turn_delivery(&lane, "claude", INSTALL, TurnDelivery::On);
        assert_eq!(
            registry.etag(),
            unchanged,
            "the same reach does not publish"
        );
        // A second client (Kimi stamping the same trace) joins the serving
        // set but never moves the primary's reach.
        registry.observe(RegistryObservation {
            trace: &lane,
            pool: "kimi",
            install_authority: INSTALL,
            harness: Harness::Kimi,
            model: "kimi-k3",
            address: None,
            host: None,
            now_ms: DAY0 + 1,
        });
        registry.note_turn_delivery(&lane, "kimi", INSTALL, TurnDelivery::None);
        assert_eq!(
            registry.get(&lane).unwrap().turn_delivery,
            Some(TurnDelivery::On)
        );
        registry.note_turn_delivery(&lane, "claude", INSTALL, TurnDelivery::Measure);
        let rows = page(registry.snapshot(&query(3_600, 10, None), DAY0 + 2));
        let wire = serde_json::to_value(&rows.addresses).unwrap();
        assert_eq!(wire[0]["turn_delivery"], "measure");
        registry.note_turn_delivery(&lane, "claude", INSTALL, TurnDelivery::None);
        let rows = page(registry.snapshot(&query(3_600, 10, None), DAY0 + 3));
        let wire = serde_json::to_value(&rows.addresses).unwrap();
        assert_eq!(wire[0]["turn_delivery"], "none");
        assert_eq!(
            serde_json::to_value(TurnDelivery::On).unwrap(),
            serde_json::json!("on")
        );
    }

    #[test]
    fn etag_carries_a_boot_nonce_so_a_restarted_registry_never_matches() {
        let first = LaneRegistry::new();
        let second = LaneRegistry::new();
        let lane = trace("boot-nonce");
        observe(&first, &lane, DAY0);
        observe(&second, &lane, DAY0);
        assert_eq!(
            first.generation.load(Ordering::Acquire),
            second.generation.load(Ordering::Acquire),
            "same generation on both"
        );
        assert_ne!(first.etag(), second.etag());
        let q = query(3_600, 10, Some(lane.as_str()));
        let tag = page(first.snapshot(&q, DAY0 + 1)).etag;
        let mut conditional = query(3_600, 10, Some(lane.as_str()));
        conditional.if_none_match = Some(tag.clone());
        assert!(matches!(
            first.snapshot(&conditional, DAY0 + 1),
            AddressesOutcome::NotModified { .. }
        ));
        assert!(
            matches!(
                second.snapshot(&conditional, DAY0 + 1),
                AddressesOutcome::Page(_)
            ),
            "a previous process's tag matched"
        );
        let boot = first.etag();
        assert!(boot.starts_with(&format!("W/\"{}-", first.boot)), "{boot}");
        assert_eq!(first.boot.len(), 16);
    }

    /// N active lanes whose drift points are staggered must not move the
    /// generation N times a minute: the tag moves at most once per
    /// `REPUBLISH_DRIFT_MS` (the time-passage republish), so a 3 s poller
    /// actually gets 304s on a busy board.
    #[test]
    fn staggered_lane_drift_moves_the_etag_at_most_once_per_drift_window() {
        let registry = LaneRegistry::new();
        let lanes: Vec<LaneTrace> = (0..8)
            .map(|index| trace(&format!("stagger-{index}")))
            .collect();
        for (index, lane) in lanes.iter().enumerate() {
            observe(&registry, lane, DAY0 + index as u64 * 7_000);
        }
        let mut now = DAY0 + 50_000;
        let mut tag = registry.etag();
        let mut last_change: Option<u64> = None;
        let mut changes = 0;
        while now < DAY0 + 50_000 + 10 * REPUBLISH_DRIFT_MS {
            now += 1_000;
            // Each lane is seen every 8 s, so each one drifts past 60 s at its
            // own, staggered moment.
            observe(&registry, &lanes[((now / 1_000) % 8) as usize], now);
            let current = registry.etag();
            if current != tag {
                if let Some(previous) = last_change {
                    assert!(
                        now - previous >= REPUBLISH_DRIFT_MS,
                        "the etag moved twice within {} ms",
                        now - previous
                    );
                }
                last_change = Some(now);
                changes += 1;
                tag = current;
            }
        }
        assert!(
            changes >= 9,
            "time passage must still republish about once a minute ({changes})"
        );
        assert!(registry.get(&lanes[0]).unwrap().last_seen > DAY0 + 50_000);
    }

    /// The route-level I3 detector: `GET /v1/lanes/addresses` through the
    /// REAL control router whose state has the REAL state engine attached,
    /// with SQLite's progress callback on that engine's own connection. Any
    /// handler that reached the attached store (a `load`, a `flush_dirty`, a
    /// raw statement) would advance it. The positive control is a
    /// write-behind flush through the same host.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn addresses_route_executes_zero_vm_steps_on_the_attached_engine_connection() {
        if route_ran_in_child(
            "lane_bus::registry::tests::addresses_route_executes_zero_vm_steps_on_the_attached_engine_connection",
        ) {
            return;
        }
        use std::sync::atomic::AtomicUsize;

        // The `after=` cursor below stays resident only while no other
        // process-registry test writes (BEY-7361; the detector is
        // `a_sibling_write_cannot_expire_a_route_cursor_while_the_registry_lock_is_held`).
        let _registry = crate::lane_bus::hold_global_registry().await;
        let dir = tempfile::tempdir().unwrap();
        let now = crate::state::now_ms_pub();
        let mut state = crate::state::StateStore::load(&dir.path().join("state.json"));
        state
            .attach_state_engine(
                dir.path(),
                HashMap::new(),
                "inc-lane-bus-route".into(),
                "test".into(),
                now,
                0,
            )
            .unwrap();
        let host = state.engine_host().expect("engine attached");
        let steps = Arc::new(AtomicUsize::new(0));
        let counted = steps.clone();
        host.with_store_unlatched(|store| {
            store.connection().progress_handler(
                1,
                Some(move || {
                    counted.fetch_add(1, Ordering::SeqCst);
                    false
                }),
            )
        })
        .unwrap();

        let (_scratch, tokens) = test_tokens();
        let claude = tokens.for_pool("claude").unwrap().to_owned();
        let app = crate::proxy::create_control_app_with_tokens(
            test_config(vec![test_account(
                "lane-bus-vm-account",
                crate::provider::Provider::Anthropic,
                "http://127.0.0.1:9",
            )]),
            state,
            &Arc::new(crate::proxy::Runtime::new()),
            &tokens,
        )
        .unwrap();
        let (addr, stop, handle) = serve(app).await;
        let client = client();
        let lane = trace(&format!("vm-route-{}", uuid::Uuid::new_v4().simple()));
        observe(LaneRegistry::global(), &lane, now - 1_000);
        let before = steps.load(Ordering::SeqCst);
        let url = format!("http://{addr}/v1/lanes/addresses?since=600&limit=2000");
        let mut etag = String::new();
        for poll in 0..25 {
            let mut request = client.get(&url).header("x-api-key", &claude);
            if poll % 2 == 1 {
                request = request.header("if-none-match", &etag);
            }
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            assert!(status == 200 || status == 304, "poll {poll}: {status}");
            etag = response.headers()["etag"].to_str().unwrap().to_owned();
            if status == 200 {
                let body: serde_json::Value = response.json().await.unwrap();
                assert!(body["addresses"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty()));
            }
        }
        // The paged poll (`after=` reaches `LaneRegistry::get` for the
        // cursor check) and the stale-cursor 400 are policed too.
        for (paged, expected) in [
            (format!("after={}", lane.as_str()), 200),
            ("after=lanes/ws/never-seen-vm-0d1f".to_owned(), 400),
        ] {
            for _ in 0..5 {
                let response = client
                    .get(format!(
                        "http://{addr}/v1/lanes/addresses?since=600&{paged}"
                    ))
                    .header("x-api-key", &claude)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status().as_u16(), expected, "{paged}");
            }
        }
        assert_eq!(
            steps.load(Ordering::SeqCst),
            before,
            "a GET /v1/lanes/addresses poll executed SQLite work on the attached engine"
        );
        // Positive control: the same observer sees a flush through the host.
        let private = LaneRegistry::new();
        observe(&private, &trace("vm-route-control"), now);
        assert_eq!(private.flush_dirty(&host, now).unwrap(), 1);
        assert!(
            steps.load(Ordering::SeqCst) > before,
            "the observer is live"
        );
        assert!(!host.faulted());
        let _ = stop.send(());
        handle.await.unwrap();
    }
}
