//! Lane-bus runtime identity (Lanes 2.0 Round 1 D1; TI §4 INT-01, witness
//! QI-01; BEY-6988; data model DM-LANES2-D1-RUNTIME-BINDING).
//!
//! A Lanes host must know WHICH Throttle runtime it is talking to before it
//! sends dependent traffic. Port discovery cannot tell it: the classic daemon
//! and the release candidate are separate products with separate install
//! identities, credentials and state roots, either can be configured onto any
//! port, and a restarted daemon answers on the same port with a fresh boot.
//! **A port is a discovery hint, never identity.** This module publishes the
//! identity facts a client binds to and refuses a client whose declared
//! binding does not match.
//!
//! * [`RuntimeBinding`] — minted ONCE per boot by `edge_runtime::serve`, the
//!   one composition both products run (classic through
//!   `EdgeBoot::establish_production`, the RC through its own `EdgeBoot`
//!   literal with `RC_IDENTITY`), from the boot's DECLARED product identity
//!   and product version — never from a listener port. `serve` threads it
//!   explicitly into the control app it builds ([`bind_control_app`]); there
//!   is no process global, so two compositions in one process each publish
//!   their own boot, and an app no boot composed is unbound.
//! * Wire shape. The `binding` object is EXACTLY the Day-0 frozen contract
//!   (`lanes-protocol` `contracts::runtime::RuntimeBinding`,
//!   `docs/contracts/lanes2/schema/runtime_binding.schema.json`, PR #626;
//!   `additionalProperties: false`, no port field): `{v, product,
//!   product_version, install_id, edge{endpoint_id, authenticated_identity},
//!   machine_id, host_id, boot_id, session_id, credential_source{kind,
//!   reference}, schema_epoch, capability_epoch, negotiated_operations}`.
//!   `product` is `throttle_classic` or `throttle_rc`; `install_id` the
//!   `local-install:<32 hex>` authority (a one-way digest of the install id);
//!   `edge` this product's control endpoint, authenticated under that
//!   install; `machine_id`/`host_id` observed once per boot ([`HostFacts`]);
//!   `boot_id` 32 lowercase hex minted per boot; `session_id` the boot id
//!   (Throttle runs one runtime session per boot); `credential_source` the
//!   CALLER's credential by reference (`install_token` + `<pool>@<install>`,
//!   or `remote_key`), never its bytes. Discovery hints — the configured
//!   control port, the npm package and the boot time — travel BESIDE the
//!   binding in `discovery`, never inside it. The lane-bus operations travel
//!   beside it too (`operations`, `negotiated`, `unavailable`): the Day-0
//!   capability vocabulary has no lane-bus operation (`lanes.messages.create`
//!   ...), so `negotiated_operations` is `[]` until the I1/I4 pairing with Z3
//!   adds them — this module invents no second contract vocabulary.
//! * `POST /v1/lanes/runtime/challenge {product, schema_epoch, credential,
//!   nonce}` is the ONE lane-bus route outside the auth layer, so a client
//!   learns which product answers and authenticates the edge BEFORE it sends
//!   any bearer (TI §4: never try tokens against several plausible
//!   services). Another product is `409 lane_runtime_product_mismatch`
//!   naming only this listener's product. This product answers `edge_proof`
//!   = HMAC-SHA256 keyed by the named credential (a managed pool token of
//!   this install, or `server.remote_key`) over the client's nonce, the
//!   product, the schema epoch and the credential name ([`edge_proof`]), and
//!   `binding_proof` = the same key over the nonce and this boot's
//!   [`RuntimeBinding::binding_digest`] ([`binding_proof`]). The client checks
//!   `edge_proof` with the credential it holds — a listener that does not
//!   hold it (another install, another product, a port squatter) cannot
//!   answer it — and only then sends the bearer; after `GET
//!   /v1/lanes/runtime` it recomputes the served binding's digest
//!   ([`served_binding_digest`]) and checks `binding_proof`, which ties that
//!   binding to the challenged edge. The answer names no install and no
//!   boot. `edge.authenticated_identity` is `challenge-v1:<install_id>`:
//!   authenticated for a client that verified both proofs under one of this
//!   install's pool tokens, an unverified claim for one that did not.
//! * The lane-bus auth layer answers a request it cannot authenticate that
//!   DECLARES another product (the `x-throttle-runtime-product` header on any
//!   lane-bus route, or the handshake body's `product`) with that same `409
//!   lane_runtime_product_mismatch` instead of the generic `401`
//!   ([`foreign_product_refusal`]): a client misconnected to the other
//!   product holds only that product's token, which never authenticates here
//!   (tokens are product-domain hashed), and still learns explicitly that it
//!   reached the wrong daemon. Its own product with a wrong token stays `401`.
//! * `GET /v1/lanes/runtime` publishes the binding with the operations this
//!   runtime offers now; `POST /v1/lanes/runtime/handshake` verifies a
//!   client's declared product, (optionally) expected install, schema epoch
//!   and (on a reconnect) expected boot, in that order, and answers the
//!   negotiated operation set: the client's request ∩ what this runtime
//!   offers ∩ what the caller's credential authorizes (`server.remote_key` is
//!   a read-only registry credential, so it never negotiates a message
//!   operation).
//! * Dependent routes (`/v1/lanes/addresses`, `/v1/lanes/messages*`) carry
//!   [`bound_route_middleware`] INSIDE the lane-bus auth layer. A binding is
//!   declared ALL OR NONE: a request with none of the four headers
//!   (`x-throttle-runtime-product`, `-install`, `-schema`, `-boot`) is a
//!   wire-v1 client and is served exactly as before (compatibility until
//!   Lanes flips its flag); one to three of them is `400
//!   lane_runtime_binding_invalid`; all four must match this boot or the
//!   request is refused (`409 lane_runtime_{product,install,schema,boot}_mismatch`)
//!   before the handler runs.
//!
//! What this unit does NOT enforce (stated, not implied): the server records
//! no handshake (nor any challenge) and does not gate a dependent request on
//! the negotiated set.
//! Authority is enforced on EVERY request by the lane-bus auth layer (the
//! credential decides what a caller may do, whatever it negotiated) and
//! capability by the handlers (no inbox => `503 lane_bus_unavailable`). A
//! stale boot or another install is refused, and those refusals do not name
//! the current boot or install, so a client re-reads the binding (`GET
//! /v1/lanes/runtime`, or a handshake with `expected_install`) to rebind.
//! The challenge proves possession of the credential, not the transport: it
//! does not bind the TCP connection, so a relay that can itself reach the
//! real edge can forward a challenge and its answer (channel binding is
//! open); and a `remote_key` proof shows only possession of a key every
//! install configured with it shares, so a remote client also compares the
//! served `install_id` with the install it expects.
//!
//! Every refusal here is a registered [`RefusalSite`] in [`REFUSALS`]
//! (the module gate `lane_bus::refusals` and the root registry
//! `refusal_taxonomy::REGISTERED_LANE_BUS_REFUSALS`). No refusal is a 429.
//!
//! Cost: the binding is one immutable `Arc` per boot carried as a request
//! extension, its digest computed once at mint; verification is a few string
//! compares on the request's own headers; a challenge is two HMAC-SHA256 over
//! its own (≤ [`CHALLENGE_MAX_BODY_BYTES`]) body and the per-boot digest; the
//! auth layer's product check reads one header or, on the handshake only, a
//! body already bounded by [`HANDSHAKE_MAX_BODY_BYTES`]. No table, no queue,
//! no spawn, no lock, no clock read (the boot time is sampled by the caller
//! of [`RuntimeBinding::mint`]); [`HostFacts`] reads the host name and
//! machine id once per boot, before any listener.
//!
//! Not in this unit (open, TI §3): the platform endpoint identity (optional
//! in the contract, absent here), channel binding of the challenge (above),
//! and AdapterCapability qualification.

use std::sync::Arc;

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use throttle_base::product::{ProductIdentity, PRODUCTION_IDENTITY, RC_IDENTITY};

use super::{refuse, LaneBusCaller, RefusalSite};

pub const BINDING_INVALID: RefusalSite = RefusalSite {
    status: 400,
    code: "lane_runtime_binding_invalid",
    file: "src/lane_bus/identity.rs",
};

pub const PRODUCT_MISMATCH: RefusalSite = RefusalSite {
    status: 409,
    code: "lane_runtime_product_mismatch",
    file: "src/lane_bus/identity.rs",
};

pub const INSTALL_MISMATCH: RefusalSite = RefusalSite {
    status: 409,
    code: "lane_runtime_install_mismatch",
    file: "src/lane_bus/identity.rs",
};

pub const SCHEMA_MISMATCH: RefusalSite = RefusalSite {
    status: 409,
    code: "lane_runtime_schema_mismatch",
    file: "src/lane_bus/identity.rs",
};

pub const BOOT_MISMATCH: RefusalSite = RefusalSite {
    status: 409,
    code: "lane_runtime_boot_mismatch",
    file: "src/lane_bus/identity.rs",
};

pub const UNBOUND: RefusalSite = RefusalSite {
    status: 503,
    code: "lane_runtime_unbound",
    file: "src/lane_bus/identity.rs",
};

pub const REFUSALS: &[RefusalSite] = &[
    BINDING_INVALID,
    PRODUCT_MISMATCH,
    INSTALL_MISMATCH,
    SCHEMA_MISMATCH,
    BOOT_MISMATCH,
    UNBOUND,
];

/// The contract envelope version (`"v": 1` on the binding object).
pub const BINDING_VERSION: u8 = 1;
/// The lane-bus wire schema this runtime speaks (`"v":1` on every lane-bus
/// body). A client declaring any other epoch is refused, never served a
/// shape it did not negotiate.
pub const SCHEMA_EPOCH: u64 = 1;
/// Every schema epoch this runtime accepts from a client.
pub const SUPPORTED_SCHEMA_EPOCHS: &[u64] = &[SCHEMA_EPOCH];
/// The operation vocabulary's epoch. Bumped whenever [`OPERATIONS`] changes
/// (pinned by `capability_epoch_pins_the_operation_vocabulary`).
pub const CAPABILITY_EPOCH: u64 = 1;

/// The contract's product spellings (Day-0 `ProductKind`).
pub const PRODUCT_CLASSIC: &str = "throttle_classic";
pub const PRODUCT_RC: &str = "throttle_rc";

/// Request headers by which a bound client declares its binding on a
/// dependent route: all four, or none.
pub const PRODUCT_HEADER: &str = "x-throttle-runtime-product";
pub const INSTALL_HEADER: &str = "x-throttle-runtime-install";
pub const SCHEMA_HEADER: &str = "x-throttle-runtime-schema";
pub const BOOT_HEADER: &str = "x-throttle-runtime-boot";
pub const BINDING_HEADERS: [&str; 4] = [PRODUCT_HEADER, INSTALL_HEADER, SCHEMA_HEADER, BOOT_HEADER];

/// The handshake body bound (a few short strings and at most
/// [`MAX_REQUESTED_OPERATIONS`] operation names).
pub const HANDSHAKE_MAX_BODY_BYTES: usize = 4_096;
pub const MAX_REQUESTED_OPERATIONS: usize = 32;
/// The challenge body bound (four short strings).
pub const CHALLENGE_MAX_BODY_BYTES: usize = 1_024;
/// A challenge nonce: 32 to 128 lowercase hex characters (≥ 128 bits).
const NONCE_MIN_HEX: usize = 32;
const NONCE_MAX_HEX: usize = 128;
/// A managed pool name in a challenge (`claude`, `muse-code`, ...).
const CREDENTIAL_NAME_MAX_BYTES: usize = 32;
/// The challenge `credential` naming `server.remote_key`.
pub const REMOTE_KEY_CREDENTIAL: &str = "remote_key";
/// `edge.authenticated_identity` is this scheme followed by the install
/// authority: the identity the edge proves through the challenge.
pub const AUTHENTICATED_IDENTITY_SCHEME: &str = "challenge-v1:";
/// Domain tags of the challenge proofs and the binding digest (each
/// preimage is the tag and its fields joined by the ASCII unit separator
/// 0x1f, which no field can contain).
pub const EDGE_PROOF_DOMAIN: &str = "throttle.lane-runtime.edge-proof.v1";
pub const BINDING_PROOF_DOMAIN: &str = "throttle.lane-runtime.binding-proof.v1";
pub const BINDING_DIGEST_DOMAIN: &str = "throttle.lane-runtime.binding.v1";
const NAME_MAX_BYTES: usize = 64;
/// The contract's `WireId` bound (`maxLength` 128, token alphabet).
const WIRE_ID_MAX_BYTES: usize = 128;
const BOOT_ID_HEX_LEN: usize = 32;
const INSTALL_PREFIX: &str = "local-install:";
const INSTALL_HEX_LEN: usize = 32;

/// The negotiated contract operations: always empty here, because the Day-0
/// capability vocabulary cannot express a lane-bus operation (open I1/I4
/// pairing with Z3); the lane-bus set travels beside the binding.
const NO_CONTRACT_OPERATIONS: &[&str] = &[];

/// One lane-bus operation a client can negotiate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operation {
    pub name: &'static str,
    /// `server.remote_key` (the read-only registry credential) may use it.
    pub remote_key: bool,
    /// Offered only while the durable inbox is installed.
    pub needs_inbox: bool,
}

/// The operation vocabulary, in canonical (negotiated-output) order.
pub const OPERATIONS: &[Operation] = &[
    Operation {
        name: "lanes.runtime.read",
        remote_key: true,
        needs_inbox: false,
    },
    Operation {
        name: "lanes.runtime.handshake",
        remote_key: true,
        needs_inbox: false,
    },
    Operation {
        name: "lanes.addresses.read",
        remote_key: true,
        needs_inbox: false,
    },
    Operation {
        name: "lanes.messages.create",
        remote_key: false,
        needs_inbox: true,
    },
    Operation {
        name: "lanes.messages.list",
        remote_key: false,
        needs_inbox: true,
    },
    Operation {
        name: "lanes.messages.ack",
        remote_key: false,
        needs_inbox: true,
    },
];

/// The contract product spelling of a boot's declared identity; `None` for
/// an identity whose product is neither.
///
/// The spelling is a property of the PRODUCT the boot embodies, which
/// `ProductIdentity::app_name` names, never of the process: a root that runs
/// the classic edge runtime under its own process name, environment prefix,
/// pidfile, token domain and ports (hv-inferenced, `apps/hv-inferenced`) is
/// still the classic product on the lane bus. Whole-identity equality here
/// refused every such boot before it bound a listener (BEY-8418).
pub fn product_kind(identity: &ProductIdentity) -> Option<&'static str> {
    if identity.app_name == PRODUCTION_IDENTITY.app_name {
        Some(PRODUCT_CLASSIC)
    } else if identity.app_name == RC_IDENTITY.app_name {
        Some(PRODUCT_RC)
    } else {
        None
    }
}

/// Whether `byte` is in the contract's token alphabet: visible ASCII except
/// `"` and `\` (`x-lanes-alphabet: token`).
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() && byte != b'"' && byte != b'\\'
}

/// The machine and host this boot runs on, observed once per boot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFacts {
    /// `machine-<32 hex>`: a domain-separated one-way digest of the OS
    /// machine id (`/etc/machine-id`, else `/var/lib/dbus/machine-id`), or of
    /// the host name where the OS publishes no machine id.
    pub machine_id: String,
    /// `host-<host name>`, restricted to the token alphabet and the 128-byte
    /// bound; `host-unknown` when the OS names no host.
    pub host_id: String,
}

impl HostFacts {
    /// Observe this host (two small reads, once per boot, before any
    /// listener binds).
    pub fn observe() -> Self {
        let host_name = hostname::get()
            .ok()
            .and_then(|name| name.into_string().ok());
        let machine = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
            .iter()
            .find_map(|path| {
                std::fs::read_to_string(path)
                    .ok()
                    .map(|text| text.trim().to_owned())
                    .filter(|text| !text.is_empty())
            });
        Self::derive(machine.as_deref(), host_name.as_deref())
    }

    /// The facts for a given OS machine id and host name (pure).
    pub fn derive(machine: Option<&str>, host_name: Option<&str>) -> Self {
        use sha2::{Digest, Sha256};
        let (domain, input) = match machine {
            Some(machine) => ("throttle.lane-runtime.machine-id.v1", machine),
            None => (
                "throttle.lane-runtime.machine-host.v1",
                host_name.unwrap_or_default(),
            ),
        };
        let mut hasher = Sha256::new();
        hasher.update(domain.as_bytes());
        hasher.update([0x1f]);
        hasher.update(input.as_bytes());
        let digest = hasher.finalize();
        let machine_id = format!("machine-{}", hex::encode(&digest[..16]));
        let prefix = "host-";
        let name: String = host_name
            .unwrap_or_default()
            .bytes()
            .filter(|byte| is_token_byte(*byte))
            .take(WIRE_ID_MAX_BYTES - prefix.len())
            .map(char::from)
            .collect();
        let host_id = if name.is_empty() {
            "host-unknown".to_owned()
        } else {
            format!("{prefix}{name}")
        };
        Self {
            machine_id,
            host_id,
        }
    }
}

/// Discovery and diagnostic hints published BESIDE the binding, never part
/// of identity.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Discovery {
    /// The control port this boot was configured with.
    pub control_port_hint: u16,
    pub npm_package: &'static str,
    /// Unix epoch milliseconds the boot was minted at.
    pub booted_at: u64,
}

/// The identity facts of one daemon boot. Immutable once minted; served
/// through [`RuntimeBinding::contract_view`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeBinding {
    /// `throttle_classic` or `throttle_rc`, from the boot's declared identity.
    pub product: &'static str,
    /// The booted product's own version (`EdgeBoot::product_version`).
    pub product_version: &'static str,
    /// `local-install:<32 hex>` — a one-way digest of the install id.
    pub install_id: String,
    /// This product's control endpoint (`<app_name>-control`).
    pub edge_endpoint_id: String,
    /// `challenge-v1:<install_id>`: the identity the edge proves through
    /// `POST /v1/lanes/runtime/challenge` under this install's pool tokens.
    pub authenticated_identity: String,
    pub machine_id: String,
    pub host_id: String,
    /// 32 lowercase hex, minted when the daemon starts.
    pub boot_id: String,
    pub schema_epoch: u64,
    pub capability_epoch: u64,
    /// SHA-256 (lowercase hex) over the served binding's caller-independent
    /// fields ([`served_binding_digest`] recomputes it from the wire), the
    /// value `binding_proof` covers. Computed once at mint.
    pub binding_digest: String,
    pub discovery: Discovery,
}

/// The contract's `EndpointIdentity`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct EndpointView<'a> {
    pub endpoint_id: &'a str,
    pub authenticated_identity: &'a str,
}

/// The contract's `CredentialSourceRef`: a reference, never credential bytes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct CredentialSourceView {
    pub kind: &'static str,
    pub reference: String,
}

/// The served `binding` object: exactly the Day-0 frozen RuntimeBinding.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ContractBinding<'a> {
    pub v: u8,
    pub product: &'a str,
    pub product_version: &'a str,
    pub install_id: &'a str,
    pub edge: EndpointView<'a>,
    pub machine_id: &'a str,
    pub host_id: &'a str,
    pub boot_id: &'a str,
    pub session_id: &'a str,
    pub credential_source: CredentialSourceView,
    pub schema_epoch: u64,
    pub capability_epoch: u64,
    pub negotiated_operations: &'a [&'a str],
}

impl RuntimeBinding {
    /// Mint the binding for one boot. `identity` and `product_version` are
    /// the boot's declared product (`EdgeBoot::identity`,
    /// `EdgeBoot::product_version`); the port is recorded as a discovery
    /// hint only and never selects the product.
    pub fn mint(
        identity: &'static ProductIdentity,
        product_version: &'static str,
        tokens: &throttle_base::ManagedLocalClientTokens,
        host: &HostFacts,
        control_port: u16,
        now_ms: u64,
    ) -> anyhow::Result<Self> {
        let product = product_kind(identity).ok_or_else(|| {
            anyhow::anyhow!(
                "lane-bus runtime identity: boot identity `{}` is neither the classic nor the \
                 RC product, so it has no RuntimeBinding product spelling",
                identity.app_name
            )
        })?;
        if !valid_wire_id(product_version, NAME_MAX_BYTES) {
            anyhow::bail!(
                "lane-bus runtime identity: product version {product_version:?} is not a \
                 contract name"
            );
        }
        let install_id = tokens
            .reserved_capacity_install_authority()
            .local_authority_id()
            .to_owned();
        let mut binding = Self {
            product,
            product_version,
            authenticated_identity: format!("{AUTHENTICATED_IDENTITY_SCHEME}{install_id}"),
            install_id,
            edge_endpoint_id: format!("{}-control", identity.app_name),
            machine_id: host.machine_id.clone(),
            host_id: host.host_id.clone(),
            boot_id: uuid::Uuid::new_v4().simple().to_string(),
            schema_epoch: SCHEMA_EPOCH,
            capability_epoch: CAPABILITY_EPOCH,
            binding_digest: String::new(),
            discovery: Discovery {
                control_port_hint: control_port,
                npm_package: identity.npm_package,
                booted_at: now_ms,
            },
        };
        binding.binding_digest = binding_digest_of(&[
            binding.product,
            binding.product_version,
            &binding.install_id,
            &binding.edge_endpoint_id,
            &binding.authenticated_identity,
            &binding.machine_id,
            &binding.host_id,
            &binding.boot_id,
            // `session_id` is the boot id (one runtime session per boot).
            &binding.boot_id,
            &binding.schema_epoch.to_string(),
            &binding.capability_epoch.to_string(),
        ]);
        Ok(binding)
    }

    /// The contract object served to `caller` (whose credential source it
    /// names by reference).
    pub fn contract_view(&self, caller: Option<&LaneBusCaller>) -> ContractBinding<'_> {
        ContractBinding {
            v: BINDING_VERSION,
            product: self.product,
            product_version: self.product_version,
            install_id: &self.install_id,
            edge: EndpointView {
                endpoint_id: &self.edge_endpoint_id,
                // Proven only through the challenge (module docs).
                authenticated_identity: &self.authenticated_identity,
            },
            machine_id: &self.machine_id,
            host_id: &self.host_id,
            boot_id: &self.boot_id,
            // One runtime session per boot.
            session_id: &self.boot_id,
            credential_source: credential_source(caller),
            schema_epoch: self.schema_epoch,
            capability_epoch: self.capability_epoch,
            negotiated_operations: NO_CONTRACT_OPERATIONS,
        }
    }

    /// Check a client's declarations against this boot: product first (the
    /// wrong service entirely), then install (another install of the same
    /// product), then the schema epoch, then the boot id. An absent
    /// declaration is not checked: that is the handshake's optional
    /// `expected_*`; a dependent route only verifies a COMPLETE declaration
    /// ([`Declared::from_headers`]).
    pub fn verify(&self, declared: &Declared) -> Result<(), Mismatch> {
        if let Some(product) = declared.product.as_deref() {
            if product != self.product {
                return Err(Mismatch::Product {
                    declared: product.to_owned(),
                });
            }
        }
        if let Some(install) = declared.install.as_deref() {
            if install != self.install_id {
                return Err(Mismatch::Install {
                    declared: install.to_owned(),
                });
            }
        }
        if let Some(epoch) = declared.schema_epoch {
            if !SUPPORTED_SCHEMA_EPOCHS.contains(&epoch) {
                return Err(Mismatch::Schema { declared: epoch });
            }
        }
        if let Some(boot) = declared.boot_id.as_deref() {
            if boot != self.boot_id {
                return Err(Mismatch::Boot {
                    declared: boot.to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// The preimage `<domain> 0x1f <part> 0x1f <part> ...`: every part is in the
/// token alphabet or lowercase hex, so none contains the separator and the
/// encoding is unambiguous.
fn feed_separated(domain: &str, parts: &[&str], mut update: impl FnMut(&[u8])) {
    update(domain.as_bytes());
    for part in parts {
        update(&[0x1f]);
        update(part.as_bytes());
    }
}

/// SHA-256 (lowercase hex) over the binding's caller-independent fields, in
/// wire order: product, product_version, install_id, edge.endpoint_id,
/// edge.authenticated_identity, machine_id, host_id, boot_id, session_id,
/// schema_epoch, capability_epoch (the epochs in decimal).
fn binding_digest_of(fields: &[&str]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    feed_separated(BINDING_DIGEST_DOMAIN, fields, |chunk| hasher.update(chunk));
    hex::encode(hasher.finalize())
}

/// HMAC-SHA256 (lowercase hex) keyed by `key` over the separated preimage.
fn keyed_proof(key: &[u8], domain: &str, parts: &[&str]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key)
        .expect("HMAC-SHA256 accepts keys of every length");
    feed_separated(domain, parts, |chunk| mac.update(chunk));
    hex::encode(mac.finalize().into_bytes())
}

/// The challenge's `edge_proof`: HMAC-SHA256 keyed by the credential's bytes
/// over `EDGE_PROOF_DOMAIN, nonce, product, schema_epoch, credential`. A
/// client computes it with the credential it holds and compares it (in
/// constant time, [`proof_matches`]) BEFORE sending that credential.
pub fn edge_proof(
    key: &[u8],
    nonce: &str,
    product: &str,
    schema_epoch: u64,
    credential: &str,
) -> String {
    keyed_proof(
        key,
        EDGE_PROOF_DOMAIN,
        &[nonce, product, &schema_epoch.to_string(), credential],
    )
}

/// The challenge's `binding_proof`: the same key over `BINDING_PROOF_DOMAIN,
/// nonce, binding_digest`. It ties the binding a client later reads to the
/// edge that answered its challenge.
pub fn binding_proof(key: &[u8], nonce: &str, binding_digest: &str) -> String {
    keyed_proof(key, BINDING_PROOF_DOMAIN, &[nonce, binding_digest])
}

/// The client side of [`RuntimeBinding::binding_digest`]: the digest of a
/// served `binding` object, `None` when a field it covers is missing or of
/// the wrong type.
pub fn served_binding_digest(binding: &serde_json::Value) -> Option<String> {
    use serde_json::Value;
    let text = |pointer: &str| binding.pointer(pointer).and_then(Value::as_str);
    let epoch = |key: &str| Some(binding.get(key)?.as_u64()?.to_string());
    let schema_epoch = epoch("schema_epoch")?;
    let capability_epoch = epoch("capability_epoch")?;
    Some(binding_digest_of(&[
        text("/product")?,
        text("/product_version")?,
        text("/install_id")?,
        text("/edge/endpoint_id")?,
        text("/edge/authenticated_identity")?,
        text("/machine_id")?,
        text("/host_id")?,
        text("/boot_id")?,
        text("/session_id")?,
        &schema_epoch,
        &capability_epoch,
    ]))
}

/// Constant-time comparison of a computed proof with a presented one.
pub fn proof_matches(expected: &str, presented: &str) -> bool {
    throttle_base::constant_time_token_eq(expected.as_bytes(), presented.as_bytes())
}

/// The caller's credential by reference: `install_token` named by the
/// registry's `<pool>@<install>` client id, or `remote_key`.
fn credential_source(caller: Option<&LaneBusCaller>) -> CredentialSourceView {
    match caller {
        Some(caller) if caller.pool.is_some() && !caller.via_remote_key => CredentialSourceView {
            kind: "install_token",
            reference: caller.client_id(),
        },
        Some(caller) => CredentialSourceView {
            kind: "remote_key",
            reference: caller.client_id(),
        },
        // Never the case behind the lane-bus auth layer.
        None => CredentialSourceView {
            kind: "none",
            reference: "unauthenticated".to_owned(),
        },
    }
}

/// What a client declares about the runtime it bound to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    pub product: Option<String>,
    pub install: Option<String>,
    pub schema_epoch: Option<u64>,
    pub boot_id: Option<String>,
}

impl Declared {
    /// The binding headers of a dependent-route request, ALL OR NONE.
    /// `Ok(None)`: no binding header at all (a wire-v1 client).
    /// `Ok(Some(_))`: all four, each well formed and present once.
    /// `Err(_)`: a malformed or repeated header, or a partial declaration.
    pub fn from_headers(headers: &axum::http::HeaderMap) -> Result<Option<Self>, String> {
        let single = |name: &str| -> Result<Option<String>, String> {
            let mut values = headers.get_all(name).iter();
            let Some(value) = values.next() else {
                return Ok(None);
            };
            if values.next().is_some() {
                return Err(format!("{name} appears more than once"));
            }
            value
                .to_str()
                .map(|value| Some(value.to_owned()))
                .map_err(|_| format!("{name} is not visible ASCII"))
        };
        let product = single(PRODUCT_HEADER)?;
        let install = single(INSTALL_HEADER)?;
        let schema = single(SCHEMA_HEADER)?;
        let boot = single(BOOT_HEADER)?;
        let present = [
            product.is_some(),
            install.is_some(),
            schema.is_some(),
            boot.is_some(),
        ];
        if !present.contains(&true) {
            return Ok(None);
        }
        let (Some(product), Some(install), Some(schema), Some(boot)) =
            (product, install, schema, boot)
        else {
            let missing: Vec<&str> = BINDING_HEADERS
                .iter()
                .zip(present)
                .filter(|(_, present)| !present)
                .map(|(name, _)| *name)
                .collect();
            return Err(format!(
                "a runtime binding is declared with all four of {BINDING_HEADERS:?} or none; \
                 missing {missing:?}"
            ));
        };
        if !valid_product(&product) {
            return Err(format!(
                "{PRODUCT_HEADER} is not a product name ({PRODUCT_CLASSIC}|{PRODUCT_RC})"
            ));
        }
        if !valid_install(&install) {
            return Err(format!(
                "{INSTALL_HEADER} is not `{INSTALL_PREFIX}<32 lowercase hex>`"
            ));
        }
        let schema_epoch =
            parse_epoch(&schema).ok_or_else(|| format!("{SCHEMA_HEADER} is not a schema epoch"))?;
        if !valid_boot_id(&boot) {
            return Err(format!("{BOOT_HEADER} is not 32 lowercase hex"));
        }
        Ok(Some(Self {
            product: Some(product),
            install: Some(install),
            schema_epoch: Some(schema_epoch),
            boot_id: Some(boot),
        }))
    }
}

/// Why a declaration does not match this boot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mismatch {
    Product { declared: String },
    Install { declared: String },
    Schema { declared: u64 },
    Boot { declared: String },
}

impl Mismatch {
    /// The registered refusal for this mismatch, rendered only behind the
    /// lane-bus auth layer. It never names the current install or boot: a
    /// client rebinds by re-reading the binding through the runtime routes.
    pub fn refusal(&self, binding: &RuntimeBinding) -> Response {
        match self {
            Mismatch::Product { declared } => refuse(
                PRODUCT_MISMATCH,
                format!(
                    "this control listener serves product `{}`; the client declared \
                     `{declared}`. A port is a discovery hint, not identity: select the runtime \
                     explicitly and never retry another product's credential here",
                    binding.product
                ),
            ),
            Mismatch::Install { declared } => refuse(
                INSTALL_MISMATCH,
                format!(
                    "the client is bound to install {declared}, but this control listener serves \
                     another install of `{}`. A port is a discovery hint, not identity: select \
                     the runtime explicitly; never rebind to a different install",
                    binding.product
                ),
            ),
            Mismatch::Schema { declared } => refuse(
                SCHEMA_MISMATCH,
                format!(
                    "this runtime speaks lane-bus schema epoch(s) {SUPPORTED_SCHEMA_EPOCHS:?}; the \
                     client declared {declared}"
                ),
            ),
            Mismatch::Boot { declared } => refuse(
                BOOT_MISMATCH,
                format!(
                    "the client is bound to boot {declared}, which is not the current boot of \
                     `{}`: the daemon restarted. Re-read the binding (GET /v1/lanes/runtime, or \
                     POST /v1/lanes/runtime/handshake with expected_install) before any \
                     dependent request",
                    binding.product
                ),
            ),
        }
    }
}

/// Whether the durable inbox is installed in this process.
fn installed_inbox() -> bool {
    super::inbox_store().is_some()
}

/// The binding a composition threaded into its app, carried as a request
/// extension. Absent (or `unbound`) for an app no boot composed (a test or
/// embedding app): such an app answers `503 lane_runtime_unbound` to a
/// binding query and refuses a bound client, because it cannot verify
/// identity.
#[derive(Clone, Debug)]
pub struct RuntimeBindingSlot {
    binding: Option<Arc<RuntimeBinding>>,
    inbox: fn() -> bool,
}

impl Default for RuntimeBindingSlot {
    fn default() -> Self {
        Self::unbound()
    }
}

impl RuntimeBindingSlot {
    pub fn bound(binding: Arc<RuntimeBinding>) -> Self {
        Self {
            binding: Some(binding),
            inbox: installed_inbox,
        }
    }

    pub fn unbound() -> Self {
        Self {
            binding: None,
            inbox: installed_inbox,
        }
    }

    pub fn binding(&self) -> Option<&RuntimeBinding> {
        self.binding.as_deref()
    }

    /// Whether the inbox operations are offered now.
    pub fn inbox_available(&self) -> bool {
        (self.inbox)()
    }

    /// A slot whose inbox availability comes from `probe` instead of the
    /// process inbox (an embedding app with its own inbox; the lib tests,
    /// which share one process whose inbox other tests need absent).
    pub fn with_inbox_probe(mut self, probe: fn() -> bool) -> Self {
        self.inbox = probe;
        self
    }
}

/// Thread one boot's binding into an app that boot composed: every lane-bus
/// route of `app` then publishes and verifies exactly this binding.
/// `edge_runtime::serve` calls this on the control app it builds.
pub fn bind_control_app(app: axum::Router, binding: Arc<RuntimeBinding>) -> axum::Router {
    app.layer(axum::Extension(RuntimeBindingSlot::bound(binding)))
}

/// The operations this runtime offers now: an inbox operation only while the
/// durable inbox is installed.
pub fn offered(inbox_available: bool) -> Vec<&'static str> {
    OPERATIONS
        .iter()
        .filter(|operation| inbox_available || !operation.needs_inbox)
        .map(|operation| operation.name)
        .collect()
}

/// Why a requested operation was not negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    /// Not in this runtime's vocabulary.
    Unknown,
    /// The caller's credential does not authorize it.
    NotAuthorized,
    /// Known and authorized, but not offered by this runtime now.
    NotOffered,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Unavailable {
    pub operation: String,
    pub reason: UnavailableReason,
}

/// The negotiated set: `requested` (every operation when `None`) ∩ offered
/// ∩ authorized for the caller, in canonical order; and the requested
/// operations that were not negotiated, each with its reason, in request
/// order without duplicates.
pub fn negotiate(
    requested: Option<&[String]>,
    inbox_available: bool,
    via_remote_key: bool,
) -> (Vec<&'static str>, Vec<Unavailable>) {
    let usable = |operation: &Operation| {
        (inbox_available || !operation.needs_inbox) && (!via_remote_key || operation.remote_key)
    };
    let Some(requested) = requested else {
        let negotiated = OPERATIONS
            .iter()
            .filter(|operation| usable(operation))
            .map(|operation| operation.name)
            .collect();
        return (negotiated, Vec::new());
    };
    let negotiated = OPERATIONS
        .iter()
        .filter(|operation| {
            usable(operation) && requested.iter().any(|name| name.as_str() == operation.name)
        })
        .map(|operation| operation.name)
        .collect();
    let mut unavailable: Vec<Unavailable> = Vec::new();
    for name in requested {
        if unavailable.iter().any(|seen| &seen.operation == name) {
            continue;
        }
        let reason = match OPERATIONS
            .iter()
            .find(|operation| operation.name == name.as_str())
        {
            None => Some(UnavailableReason::Unknown),
            Some(operation) if via_remote_key && !operation.remote_key => {
                Some(UnavailableReason::NotAuthorized)
            }
            Some(operation) if operation.needs_inbox && !inbox_available => {
                Some(UnavailableReason::NotOffered)
            }
            Some(_) => None,
        };
        if let Some(reason) = reason {
            unavailable.push(Unavailable {
                operation: name.clone(),
                reason,
            });
        }
    }
    (negotiated, unavailable)
}

#[derive(serde::Serialize)]
struct RuntimeView<'a> {
    v: u8,
    binding: ContractBinding<'a>,
    discovery: &'a Discovery,
    operations: Vec<&'static str>,
}

#[derive(serde::Serialize)]
struct HandshakeView<'a> {
    v: u8,
    binding: ContractBinding<'a>,
    discovery: &'a Discovery,
    operations: Vec<&'static str>,
    negotiated: Vec<&'static str>,
    unavailable: Vec<Unavailable>,
}

/// `POST /v1/lanes/runtime/handshake` body. Strict: an unknown field is
/// refused, never ignored (the handshake is itself the negotiation, so a
/// newer client moves to a new schema epoch instead of adding fields).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeBody {
    product: String,
    schema_epoch: u64,
    #[serde(default)]
    expected_install: Option<String>,
    #[serde(default)]
    expected_boot_id: Option<String>,
    #[serde(default)]
    operations: Option<Vec<String>>,
}

/// A product name in the contract grammar (`throttle_classic`,
/// `throttle_rc`, or a future product's snake-case spelling).
fn valid_product(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= NAME_MAX_BYTES
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn valid_install(value: &str) -> bool {
    value.strip_prefix(INSTALL_PREFIX).is_some_and(|hex| {
        hex.len() == INSTALL_HEX_LEN
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn valid_boot_id(value: &str) -> bool {
    value.len() == BOOT_ID_HEX_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_wire_id(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(is_token_byte)
}

fn valid_operation_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= NAME_MAX_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'_'
        })
}

fn parse_epoch(value: &str) -> Option<u64> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn parse_handshake(
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<(Declared, Option<Vec<String>>), String> {
    let body = body.map_err(|_| {
        format!(
            "the handshake body must be a JSON object of at most {HANDSHAKE_MAX_BODY_BYTES} bytes"
        )
    })?;
    let parsed: HandshakeBody = serde_json::from_slice(&body).map_err(|error| {
        format!(
            "the handshake body must be {{\"product\",\"schema_epoch\",\"expected_install\"?,\
             \"expected_boot_id\"?,\"operations\"?}}: {error}"
        )
    })?;
    if !valid_product(&parsed.product) {
        return Err(format!(
            "`product` is not a product name ({PRODUCT_CLASSIC}|{PRODUCT_RC})"
        ));
    }
    if let Some(install) = parsed.expected_install.as_deref() {
        if !valid_install(install) {
            return Err(format!(
                "`expected_install` is not `{INSTALL_PREFIX}<32 lowercase hex>`"
            ));
        }
    }
    if let Some(boot) = parsed.expected_boot_id.as_deref() {
        if !valid_boot_id(boot) {
            return Err("`expected_boot_id` is not 32 lowercase hex".to_owned());
        }
    }
    if let Some(operations) = parsed.operations.as_deref() {
        if operations.len() > MAX_REQUESTED_OPERATIONS {
            return Err(format!(
                "`operations` lists more than {MAX_REQUESTED_OPERATIONS} operations"
            ));
        }
        if let Some(bad) = operations.iter().find(|name| !valid_operation_name(name)) {
            return Err(format!(
                "`operations` entry {bad:?} is not an operation name"
            ));
        }
    }
    Ok((
        Declared {
            product: Some(parsed.product),
            install: parsed.expected_install,
            schema_epoch: Some(parsed.schema_epoch),
            boot_id: parsed.expected_boot_id,
        },
        parsed.operations,
    ))
}

fn unbound_refusal() -> Response {
    refuse(
        UNBOUND,
        "this app was not composed by the daemon boot, so it has no runtime binding and cannot \
         verify a client's declared product, install or boot",
    )
}

/// `GET /v1/lanes/runtime` -> `200 {v, binding, discovery, operations}`.
pub async fn runtime_handler(
    slot: Option<axum::Extension<RuntimeBindingSlot>>,
    caller: Option<axum::Extension<LaneBusCaller>>,
) -> Response {
    let slot = slot.map(|axum::Extension(slot)| slot).unwrap_or_default();
    let Some(binding) = slot.binding() else {
        return unbound_refusal();
    };
    let caller = caller.map(|axum::Extension(caller)| caller);
    axum::Json(RuntimeView {
        v: 1,
        binding: binding.contract_view(caller.as_ref()),
        discovery: &binding.discovery,
        operations: offered(slot.inbox_available()),
    })
    .into_response()
}

/// `POST /v1/lanes/runtime/handshake {product, schema_epoch,
/// expected_install?, expected_boot_id?, operations?}` -> `200 {v, binding,
/// discovery, operations, negotiated, unavailable}`, or the registered
/// refusal for a malformed body (400), an unbound app (503) or a product /
/// install / schema / boot mismatch (409).
pub async fn handshake_handler(
    slot: Option<axum::Extension<RuntimeBindingSlot>>,
    caller: Option<axum::Extension<LaneBusCaller>>,
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let (declared, requested) = match parse_handshake(body) {
        Ok(parsed) => parsed,
        Err(why) => return refuse(BINDING_INVALID, why),
    };
    let slot = slot.map(|axum::Extension(slot)| slot).unwrap_or_default();
    let Some(binding) = slot.binding() else {
        return unbound_refusal();
    };
    if let Err(mismatch) = binding.verify(&declared) {
        return mismatch.refusal(binding);
    }
    let caller = caller.map(|axum::Extension(caller)| caller);
    // Least authority when no caller was attached (never the case behind
    // the lane-bus auth layer): the read-only registry credential's set.
    let via_remote_key = match caller.as_ref() {
        Some(caller) => caller.via_remote_key,
        None => true,
    };
    let inbox_available = slot.inbox_available();
    let (negotiated, unavailable) =
        negotiate(requested.as_deref(), inbox_available, via_remote_key);
    axum::Json(HandshakeView {
        v: 1,
        binding: binding.contract_view(caller.as_ref()),
        discovery: &binding.discovery,
        operations: offered(inbox_available),
        negotiated,
        unavailable,
    })
    .into_response()
}

/// The credentials this listener can prove it holds to an unauthenticated
/// challenger: this install's managed pool tokens and the operator's
/// `server.remote_key`, captured once when the lane-bus routes are built
/// (the same snapshot the lane-bus auth layer compares against).
#[derive(Clone)]
pub struct ChallengeKeys {
    tokens: throttle_base::ManagedLocalClientTokens,
    remote_key: Option<String>,
}

impl ChallengeKeys {
    pub fn new(
        tokens: throttle_base::ManagedLocalClientTokens,
        remote_key: Option<String>,
    ) -> Self {
        Self { tokens, remote_key }
    }

    /// The key bytes of the named credential: a managed pool's token, or the
    /// remote key (`None` when none is configured, as the auth layer treats
    /// an empty one).
    fn key_for(&self, credential: &str) -> Option<&[u8]> {
        if credential == REMOTE_KEY_CREDENTIAL {
            return self
                .remote_key
                .as_deref()
                .filter(|key| !key.is_empty())
                .map(str::as_bytes);
        }
        self.tokens.for_pool(credential).map(str::as_bytes)
    }
}

/// `POST /v1/lanes/runtime/challenge` body. Strict like the handshake.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeBody {
    product: String,
    schema_epoch: u64,
    credential: String,
    nonce: String,
}

#[derive(serde::Serialize)]
struct ChallengeView<'a> {
    v: u8,
    product: &'a str,
    schema_epochs: &'static [u64],
    credential: &'a str,
    nonce: &'a str,
    edge_proof: String,
    binding_proof: String,
}

fn valid_credential_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= CREDENTIAL_NAME_MAX_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

fn valid_nonce(value: &str) -> bool {
    (NONCE_MIN_HEX..=NONCE_MAX_HEX).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn parse_challenge(
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<ChallengeBody, String> {
    let body = body.map_err(|_| {
        format!(
            "the challenge body must be a JSON object of at most {CHALLENGE_MAX_BODY_BYTES} bytes"
        )
    })?;
    let parsed: ChallengeBody = serde_json::from_slice(&body).map_err(|error| {
        format!(
            "the challenge body must be {{\"product\",\"schema_epoch\",\"credential\",\"nonce\"}}: \
             {error}"
        )
    })?;
    if !valid_product(&parsed.product) {
        return Err(format!(
            "`product` is not a product name ({PRODUCT_CLASSIC}|{PRODUCT_RC})"
        ));
    }
    if !valid_credential_name(&parsed.credential) {
        return Err(format!(
            "`credential` is not a managed pool name or `{REMOTE_KEY_CREDENTIAL}`"
        ));
    }
    if !valid_nonce(&parsed.nonce) {
        return Err(format!(
            "`nonce` is not {NONCE_MIN_HEX} to {NONCE_MAX_HEX} lowercase hex characters"
        ));
    }
    Ok(parsed)
}

/// `POST /v1/lanes/runtime/challenge {product, schema_epoch, credential,
/// nonce}` -> `200 {v, product, schema_epochs, credential, nonce, edge_proof,
/// binding_proof}`, outside the lane-bus auth layer: the client sends no
/// credential. Refusals: a malformed body or a credential this listener does
/// not hold (400), an unbound app (503), another product (409
/// product_mismatch, naming only this listener's product) or schema epoch
/// (409). The answer names no install and no boot.
pub async fn challenge_handler(
    axum::extract::State(keys): axum::extract::State<ChallengeKeys>,
    slot: Option<axum::Extension<RuntimeBindingSlot>>,
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let challenge = match parse_challenge(body) {
        Ok(challenge) => challenge,
        Err(why) => return refuse(BINDING_INVALID, why),
    };
    let slot = slot.map(|axum::Extension(slot)| slot).unwrap_or_default();
    let Some(binding) = slot.binding() else {
        return unbound_refusal();
    };
    let declared = Declared {
        product: Some(challenge.product.clone()),
        schema_epoch: Some(challenge.schema_epoch),
        ..Declared::default()
    };
    if let Err(mismatch) = binding.verify(&declared) {
        return mismatch.refusal(binding);
    }
    let Some(key) = keys.key_for(&challenge.credential) else {
        return refuse(
            BINDING_INVALID,
            format!(
                "`credential` names no credential this listener holds: a managed pool name \
                 (claude, codex, kimi, deepseek, muse-code, zai) or `{REMOTE_KEY_CREDENTIAL}` \
                 when server.remote_key is configured"
            ),
        );
    };
    axum::Json(ChallengeView {
        v: 1,
        product: binding.product,
        schema_epochs: SUPPORTED_SCHEMA_EPOCHS,
        credential: &challenge.credential,
        nonce: &challenge.nonce,
        edge_proof: edge_proof(
            key,
            &challenge.nonce,
            binding.product,
            challenge.schema_epoch,
            &challenge.credential,
        ),
        binding_proof: binding_proof(key, &challenge.nonce, &binding.binding_digest),
    })
    .into_response()
}

/// Only the `product` of a handshake body (unknown fields ignored: the
/// handshake handler stays the strict parser).
#[derive(serde::Deserialize)]
struct DeclaredProduct {
    product: String,
}

/// The lane-bus auth layer's answer to a request it could NOT authenticate:
/// when the request declares a well-formed product that this listener is
/// not, the explicit `409 lane_runtime_product_mismatch` naming only this
/// listener's product (a client misconnected to the other product holds only
/// that product's token, which never authenticates here). `None` — the
/// caller answers its generic `401` — for no declaration, a malformed or
/// repeated one, this listener's own product (a wrong or stale token), or an
/// app no boot composed. The declaration is the `x-throttle-runtime-product`
/// header on any lane-bus route, else, on the handshake route, the body's
/// `product`, read within [`HANDSHAKE_MAX_BODY_BYTES`].
pub async fn foreign_product_refusal(req: Request) -> Option<Response> {
    let slot = req.extensions().get::<RuntimeBindingSlot>().cloned()?;
    let binding = slot.binding()?;
    let header = {
        let mut values = req.headers().get_all(PRODUCT_HEADER).iter();
        match (values.next(), values.next()) {
            (Some(value), None) => Some(value.to_str().ok()?.to_owned()),
            (Some(_), Some(_)) => return None,
            (None, _) => None,
        }
    };
    let declared = match header {
        Some(declared) => declared,
        None => {
            if req.method() != axum::http::Method::POST
                || req.uri().path() != "/v1/lanes/runtime/handshake"
            {
                return None;
            }
            let body = axum::body::to_bytes(req.into_body(), HANDSHAKE_MAX_BODY_BYTES)
                .await
                .ok()?;
            serde_json::from_slice::<DeclaredProduct>(&body)
                .ok()?
                .product
        }
    };
    if !valid_product(&declared) || declared == binding.product {
        return None;
    }
    Some(Mismatch::Product { declared }.refusal(binding))
}

/// Route layer for every dependent lane-bus route, INSIDE the lane-bus auth
/// layer (an unauthenticated caller learns nothing about the boot). No
/// binding header: a wire-v1 client, passed unchanged. One to three: `400`.
/// All four: they must match the binding the composition threaded into this
/// app, or the request is refused before the handler runs.
pub async fn bound_route_middleware(
    slot: Option<axum::Extension<RuntimeBindingSlot>>,
    req: Request,
    next: Next,
) -> Response {
    let declared = match Declared::from_headers(req.headers()) {
        Ok(Some(declared)) => declared,
        Ok(None) => return next.run(req).await,
        Err(why) => return refuse(BINDING_INVALID, why),
    };
    let slot = slot.map(|axum::Extension(slot)| slot).unwrap_or_default();
    let Some(binding) = slot.binding() else {
        return unbound_refusal();
    };
    if let Err(mismatch) = binding.verify(&declared) {
        return mismatch.refusal(binding);
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    //! Every QI-01 witness for this unit runs here, in the library test
    //! binary that CI's `verify.sh unit` executes (`--lib`): the HTTP-level
    //! detectors drive the real lane-bus routes over loopback, both
    //! production router shapes, and the `serve` threading.

    use std::net::SocketAddr;
    use std::sync::{Arc, OnceLock};

    use reqwest::Method;
    use serde_json::{json, Value};
    use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY, RC_IDENTITY};
    use throttle_base::ManagedLocalClientTokens;

    use super::*;

    const NOW: u64 = 1_800_000_000_000;
    const VERSION: &str = "9.8.7-test.1";
    const REMOTE_KEY: &str = "lane-identity-remote-secret";
    const STALE_BOOT: &str = "0123456789abcdef0123456789abcdef";
    const MACHINE: &str = "4d3c2b1a4d3c2b1a4d3c2b1a4d3c2b1a";

    /// The Day-0 frozen RuntimeBinding schema (PR #626, Day-0 fan-in): the
    /// contract file itself, so the binding and the schema cannot drift
    /// (I1 pairing, made where Day 0 and D1 compose in the D+E train; the
    /// former vendored copy is deleted).
    const FROZEN_RUNTIME_BINDING_SCHEMA: &str = include_str!(
        "../../tests/fixtures/donor/docs/contracts/lanes2/schema/runtime_binding.schema.json"
    );

    /// Day-0's accepted `runtime_binding/classic.json` fixture.
    const DAY0_CLASSIC_FIXTURE: &str = r#"{"v":1,"product":"throttle_classic","product_version":"0.6.57","install_id":"inst-ceobox-classic","edge":{"endpoint_id":"edge-ceobox","authenticated_identity":"install-ceobox"},"machine_id":"mach-ceobox","host_id":"host-ceobox","boot_id":"boot-0b2c","session_id":"sess-1","credential_source":{"kind":"install_token","reference":"tok-ref-ceobox"},"schema_epoch":1,"capability_epoch":1,"negotiated_operations":[]}"#;

    type Install = (tempfile::TempDir, ManagedLocalClientTokens);

    /// Binding headers, the expected status and the expected refusal code.
    type HeaderRow = (Vec<(&'static str, String)>, u16, Option<&'static str>);

    fn establish(identity: &'static ProductIdentity) -> Install {
        let scratch = tempfile::tempdir().unwrap();
        let paths = RuntimePaths::from_roots(
            identity,
            scratch.path().join("config"),
            scratch.path().join("data"),
        );
        let mut attempts = 0;
        loop {
            match ManagedLocalClientTokens::establish_for(identity, &paths) {
                Ok(tokens) => return (scratch, tokens),
                Err(error) if attempts < 20 && format!("{error:#}").contains("lock busy") => {
                    attempts += 1;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(error) => panic!("establish the test install identity: {error:#}"),
            }
        }
    }

    /// One install per product for the whole test process (the
    /// install-identity lock is process-wide; a bounded retry absorbs its
    /// one transient refusal).
    fn tokens(identity: &'static ProductIdentity) -> ManagedLocalClientTokens {
        static CLASSIC: OnceLock<Install> = OnceLock::new();
        static RC: OnceLock<Install> = OnceLock::new();
        let cell = if *identity == RC_IDENTITY {
            &RC
        } else {
            &CLASSIC
        };
        cell.get_or_init(|| establish(identity)).1.clone()
    }

    /// A SECOND classic install: another daemon of the same product.
    fn second_classic_install() -> ManagedLocalClientTokens {
        static OTHER: OnceLock<Install> = OnceLock::new();
        OTHER
            .get_or_init(|| establish(&PRODUCTION_IDENTITY))
            .1
            .clone()
    }

    fn install_of(tokens: &ManagedLocalClientTokens) -> String {
        tokens
            .reserved_capacity_install_authority()
            .local_authority_id()
            .to_owned()
    }

    fn claude(tokens: &ManagedLocalClientTokens) -> String {
        tokens.for_pool("claude").unwrap().to_owned()
    }

    fn host() -> HostFacts {
        HostFacts::derive(Some(MACHINE), Some("lane-identity-test-host"))
    }

    fn mint(
        identity: &'static ProductIdentity,
        tokens: &ManagedLocalClientTokens,
        port: u16,
    ) -> RuntimeBinding {
        RuntimeBinding::mint(identity, VERSION, tokens, &host(), port, NOW).unwrap()
    }

    fn no_inbox() -> bool {
        false
    }

    fn inbox_installed() -> bool {
        true
    }

    /// A lane-bus router bound to a freshly minted boot of `tokens`' install,
    /// whose control port was configured as `port`.
    fn app_for(
        identity: &'static ProductIdentity,
        tokens: ManagedLocalClientTokens,
        port: u16,
        inbox: fn() -> bool,
    ) -> (axum::Router, Arc<RuntimeBinding>) {
        let binding = Arc::new(mint(identity, &tokens, port));
        let app = crate::lane_bus::http::routes_bound::<()>(
            tokens,
            Some(REMOTE_KEY.to_owned()),
            RuntimeBindingSlot::bound(binding.clone()).with_inbox_probe(inbox),
        );
        (app, binding)
    }

    fn bound_app(
        identity: &'static ProductIdentity,
        port: u16,
    ) -> (axum::Router, Arc<RuntimeBinding>) {
        app_for(identity, tokens(identity), port, no_inbox)
    }

    async fn serve(app: axum::Router) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await;
        });
        (addr, stop)
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap()
    }

    #[derive(Debug)]
    struct Answer {
        status: u16,
        code: Option<String>,
        body: Value,
    }

    impl Answer {
        fn message(&self) -> String {
            self.body["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        }
    }

    /// One request; every `lane_runtime_*` code that comes back must be a
    /// registered identity refusal answering its registered status.
    async fn send(
        method: Method,
        url: String,
        token: Option<&str>,
        headers: &[(&'static str, String)],
        body: Option<String>,
    ) -> Answer {
        let mut request = client().request(method, url);
        if let Some(token) = token {
            request = request.header("x-api-key", token);
        }
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        let code = body["error"]["code"].as_str().map(str::to_owned);
        if let Some(code) = code.as_deref() {
            if code.starts_with("lane_runtime_") {
                let site = REFUSALS
                    .iter()
                    .find(|site| site.code == code)
                    .unwrap_or_else(|| panic!("unregistered identity refusal {code}"));
                assert_eq!(site.status, status, "{code} answers its registered status");
                assert_eq!(body["error"]["type"], "lane_bus");
            }
        }
        Answer { status, code, body }
    }

    async fn handshake(addr: SocketAddr, token: &str, body: Value) -> Answer {
        send(
            Method::POST,
            format!("http://{addr}/v1/lanes/runtime/handshake"),
            Some(token),
            &[],
            Some(body.to_string()),
        )
        .await
    }

    /// A fresh challenge nonce (32 lowercase hex).
    fn nonce() -> String {
        uuid::Uuid::new_v4().simple().to_string()
    }

    /// An unauthenticated challenge: no credential is sent.
    async fn challenge(addr: SocketAddr, body: Value) -> Answer {
        send(
            Method::POST,
            format!("http://{addr}/v1/lanes/runtime/challenge"),
            None,
            &[],
            Some(body.to_string()),
        )
        .await
    }

    /// The other product's default control port: a port that would make a
    /// port-inferring client guess the wrong product.
    fn other_default_port(identity: &'static ProductIdentity) -> u16 {
        if *identity == RC_IDENTITY {
            PRODUCTION_IDENTITY.default_ports.control
        } else {
            RC_IDENTITY.default_ports.control
        }
    }

    async fn read_runtime(addr: SocketAddr, token: &str) -> Answer {
        send(
            Method::GET,
            format!("http://{addr}/v1/lanes/runtime"),
            Some(token),
            &[],
            None,
        )
        .await
    }

    /// The four binding headers that exactly match `binding`.
    fn exact_headers(binding: &RuntimeBinding) -> Vec<(&'static str, String)> {
        vec![
            (PRODUCT_HEADER, binding.product.to_owned()),
            (INSTALL_HEADER, binding.install_id.clone()),
            (SCHEMA_HEADER, binding.schema_epoch.to_string()),
            (BOOT_HEADER, binding.boot_id.clone()),
        ]
    }

    /// `exact_headers` with the header at `index` replaced by `value`.
    fn with_header(
        binding: &RuntimeBinding,
        index: usize,
        value: &str,
    ) -> Vec<(&'static str, String)> {
        let mut headers = exact_headers(binding);
        headers[index].1 = value.to_owned();
        headers
    }

    /// The dependent routes, each with a body its handler would accept the
    /// shape of.
    fn dependent_routes(addr: SocketAddr) -> Vec<(Method, String, Option<String>)> {
        let message = r#"{"to":"lanes/ws/r","from":"lanes/ws/s","text":"hi"}"#;
        vec![
            (
                Method::GET,
                format!("http://{addr}/v1/lanes/addresses"),
                None,
            ),
            (
                Method::GET,
                format!("http://{addr}/v1/lanes/messages?to=lanes/ws/r"),
                None,
            ),
            (
                Method::POST,
                format!("http://{addr}/v1/lanes/messages"),
                Some(message.to_owned()),
            ),
            (
                Method::POST,
                format!("http://{addr}/v1/lanes/messages/{STALE_BOOT}/ack"),
                Some(r#"{"to":"lanes/ws/r"}"#.to_owned()),
            ),
        ]
    }

    /// The JSON Schema subset the Day-0 export uses (the keywords
    /// `lanes-protocol`'s `schema::validator` enforces on this document); an
    /// unknown keyword is a violation, never ignored.
    fn schema_violations(schema: &Value, instance: &Value, path: &str, out: &mut Vec<String>) {
        let Some(map) = schema.as_object() else {
            out.push(format!("{path}: schema is not an object"));
            return;
        };
        for key in map.keys() {
            if !matches!(
                key.as_str(),
                "$schema"
                    | "$id"
                    | "title"
                    | "description"
                    | "type"
                    | "properties"
                    | "required"
                    | "additionalProperties"
                    | "enum"
                    | "const"
                    | "minLength"
                    | "maxLength"
                    | "minimum"
                    | "maximum"
                    | "maxItems"
                    | "items"
                    | "x-lanes-alphabet"
            ) {
                out.push(format!("{path}: unsupported schema keyword {key}"));
            }
        }
        if let Some(kind) = map.get("type").and_then(Value::as_str) {
            let matches = match kind {
                "object" => instance.is_object(),
                "array" => instance.is_array(),
                "string" => instance.is_string(),
                "integer" => instance.is_u64() || instance.is_i64(),
                "boolean" => instance.is_boolean(),
                _ => false,
            };
            if !matches {
                out.push(format!("{path}: expected {kind}, found {instance}"));
                return;
            }
        }
        if let Some(constant) = map.get("const") {
            if constant != instance {
                out.push(format!("{path}: expected the constant {constant}"));
            }
        }
        if let Some(Value::Array(options)) = map.get("enum") {
            if !options.contains(instance) {
                out.push(format!("{path}: {instance} is not an enumerated value"));
            }
        }
        if let Some(text) = instance.as_str() {
            let length = text.chars().count();
            if let Some(min) = map.get("minLength").and_then(Value::as_u64) {
                if (length as u64) < min {
                    out.push(format!("{path}: shorter than {min}"));
                }
            }
            if let Some(max) = map.get("maxLength").and_then(Value::as_u64) {
                if length as u64 > max {
                    out.push(format!("{path}: longer than {max}"));
                }
            }
            match map.get("x-lanes-alphabet").and_then(Value::as_str) {
                None => {}
                Some("token") => {
                    if !text.bytes().all(is_token_byte) {
                        out.push(format!("{path}: {text:?} is outside the token alphabet"));
                    }
                }
                Some(other) => out.push(format!("{path}: unsupported alphabet {other}")),
            }
        }
        if let Some(number) = instance.as_u64() {
            if let Some(min) = map.get("minimum").and_then(Value::as_u64) {
                if number < min {
                    out.push(format!("{path}: below {min}"));
                }
            }
            if let Some(max) = map.get("maximum").and_then(Value::as_u64) {
                if number > max {
                    out.push(format!("{path}: above {max}"));
                }
            }
        }
        if let Some(object) = instance.as_object() {
            let properties = map.get("properties").and_then(Value::as_object);
            if let Some(Value::Array(required)) = map.get("required") {
                for name in required.iter().filter_map(Value::as_str) {
                    if !object.contains_key(name) {
                        out.push(format!("{path}: missing required property {name}"));
                    }
                }
            }
            for (name, value) in object {
                match properties.and_then(|properties| properties.get(name)) {
                    Some(sub) => schema_violations(sub, value, &format!("{path}/{name}"), out),
                    None => {
                        if map.get("additionalProperties") == Some(&Value::Bool(false)) {
                            out.push(format!("{path}: unknown property {name}"));
                        }
                    }
                }
            }
        }
        if let Some(items) = instance.as_array() {
            if let Some(max) = map.get("maxItems").and_then(Value::as_u64) {
                if items.len() as u64 > max {
                    out.push(format!("{path}: more than {max} items"));
                }
            }
            if let Some(item_schema) = map.get("items") {
                for (index, item) in items.iter().enumerate() {
                    schema_violations(item_schema, item, &format!("{path}/{index}"), out);
                }
            }
        }
    }

    /// Validate a served `binding` object against the frozen schema.
    fn validate_binding(served: &Value) -> Result<(), Vec<String>> {
        let schema: Value = serde_json::from_str(FROZEN_RUNTIME_BINDING_SCHEMA).unwrap();
        let mut out = Vec::new();
        schema_violations(&schema, served, "", &mut out);
        if out.is_empty() {
            Ok(())
        } else {
            Err(out)
        }
    }

    fn compact(source: &str) -> String {
        source.split_whitespace().collect()
    }

    fn test_account(name: &str) -> crate::config::AccountConfig {
        crate::config::AccountConfig {
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            name: name.to_owned(),
            plan_type: "subscription".to_owned(),
            provider: crate::provider::Provider::Anthropic,
            credential: Some(crate::credential::Credential::Apikey {
                key: format!("{name}-upstream-secret"),
            }),
            broker_lease: None,
            upstream_url: Some("http://127.0.0.1:9".to_owned()),
            model: None,
            team_id: None,
        }
    }

    fn test_config() -> crate::config::Config {
        let mut config = crate::config::Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: Default::default(),
            accounts: vec![test_account("lane-identity-account")],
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

    // ── Pure units ──────────────────────────────────────────────────────

    /// A new operation (or a removed one) must move the capability epoch:
    /// this golden pair fails until both are edited together.
    #[test]
    fn capability_epoch_pins_the_operation_vocabulary() {
        let names: Vec<&str> = OPERATIONS.iter().map(|operation| operation.name).collect();
        assert_eq!(
            (CAPABILITY_EPOCH, names),
            (
                1,
                vec![
                    "lanes.runtime.read",
                    "lanes.runtime.handshake",
                    "lanes.addresses.read",
                    "lanes.messages.create",
                    "lanes.messages.list",
                    "lanes.messages.ack",
                ]
            )
        );
        assert_eq!(SUPPORTED_SCHEMA_EPOCHS, &[1]);
    }

    #[test]
    fn product_kinds_are_the_frozen_contract_spellings() {
        assert_eq!(product_kind(&PRODUCTION_IDENTITY), Some("throttle_classic"));
        assert_eq!(product_kind(&RC_IDENTITY), Some("throttle_rc"));
    }

    /// BEY-8418: a root that embodies the classic product under its own
    /// process identity (hv-inferenced's shape: the classic `app_name`, every
    /// other field its own) binds as `throttle_classic`; an identity whose
    /// product is neither still has no spelling.
    #[test]
    fn product_kind_follows_the_product_not_the_process() {
        let own_process = ProductIdentity {
            process_name: "hv-inferenced",
            env_prefix: "HV_INFERENCED_",
            pidfile_name: "hv-inferenced.pid",
            client_token_domain: "hv-inferenced-client",
            ..PRODUCTION_IDENTITY
        };
        assert_ne!(own_process, PRODUCTION_IDENTITY);
        assert_eq!(product_kind(&own_process), Some("throttle_classic"));
        let rc_own_process = ProductIdentity {
            process_name: "hv-inferenced-rc",
            ..RC_IDENTITY
        };
        assert_eq!(product_kind(&rc_own_process), Some("throttle_rc"));
        let neither = ProductIdentity {
            app_name: "not-a-product",
            ..PRODUCTION_IDENTITY
        };
        assert_eq!(product_kind(&neither), None);
        assert_eq!(
            (PRODUCT_CLASSIC, PRODUCT_RC),
            ("throttle_classic", "throttle_rc")
        );
    }

    /// The product is the boot's declared identity on ANY port, and the
    /// contract object carries no port at all (it is a `discovery` hint).
    /// The proof and digest preimages a Lanes client implements, pinned by
    /// golden values (computed independently with Python's `hmac`/`hashlib`)
    /// and by every covered field changing the result.
    #[test]
    fn challenge_proofs_and_the_binding_digest_are_keyed_pinned_and_cover_every_field() {
        let n = "00112233445566778899aabbccddeeff";
        assert_eq!(
            edge_proof(b"key", n, PRODUCT_CLASSIC, 1, "claude"),
            "590d44dd8ea4eedda9870320d1c80414ebd49c3457d62c3f2400dd0b50dbe726"
        );
        let digest = "ab".repeat(32);
        assert_eq!(
            binding_proof(b"key", n, &digest),
            "8b365cfad98f5d960f9e9912478f6c9233d875679501a36642bf77123c257e34"
        );
        let install = format!("local-install:{}", "0".repeat(32));
        let boot = "2".repeat(32);
        let served = json!({
            "v": 1,
            "product": PRODUCT_CLASSIC,
            "product_version": VERSION,
            "install_id": install.as_str(),
            "edge": {
                "endpoint_id": "throttle-control",
                "authenticated_identity": format!("challenge-v1:{install}"),
            },
            "machine_id": format!("machine-{}", "1".repeat(32)),
            "host_id": "host-h",
            "boot_id": boot.as_str(),
            "session_id": boot.as_str(),
            "credential_source": {"kind": "install_token", "reference": "claude@x"},
            "schema_epoch": 1,
            "capability_epoch": 1,
            "negotiated_operations": [],
        });
        assert_eq!(
            served_binding_digest(&served).as_deref(),
            Some("0372fdf63bc599ebd2591906c4e0190d44b6363d6f97d76131e1e0a4d863d782")
        );
        // The caller-specific credential reference is not covered.
        let mut other_caller = served.clone();
        other_caller["credential_source"] = json!({"kind": "remote_key", "reference": "y"});
        assert_eq!(
            served_binding_digest(&other_caller),
            served_binding_digest(&served)
        );
        // Every covered field moves the digest; a missing one yields none.
        for pointer in [
            "/product",
            "/product_version",
            "/install_id",
            "/edge/endpoint_id",
            "/edge/authenticated_identity",
            "/machine_id",
            "/host_id",
            "/boot_id",
            "/session_id",
        ] {
            let mut changed = served.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("changed");
            assert_ne!(
                served_binding_digest(&changed),
                served_binding_digest(&served),
                "{pointer}"
            );
        }
        for key in ["schema_epoch", "capability_epoch"] {
            let mut changed = served.clone();
            changed[key] = json!(2);
            assert_ne!(
                served_binding_digest(&changed),
                served_binding_digest(&served),
                "{key}"
            );
            changed.as_object_mut().unwrap().remove(key);
            assert_eq!(served_binding_digest(&changed), None, "{key}");
        }
        let base = edge_proof(b"key", n, PRODUCT_CLASSIC, 1, "claude");
        for variant in [
            edge_proof(b"other-key", n, PRODUCT_CLASSIC, 1, "claude"),
            edge_proof(b"key", &"f".repeat(32), PRODUCT_CLASSIC, 1, "claude"),
            edge_proof(b"key", n, PRODUCT_RC, 1, "claude"),
            edge_proof(b"key", n, PRODUCT_CLASSIC, 2, "claude"),
            edge_proof(b"key", n, PRODUCT_CLASSIC, 1, "codex"),
        ] {
            assert_ne!(variant, base);
        }
        assert_ne!(
            binding_proof(b"key", n, &"cd".repeat(32)),
            binding_proof(b"key", n, &digest)
        );
        assert!(proof_matches(&base, &base));
        assert!(!proof_matches(&base, &base[..63]));
    }

    #[test]
    fn a_port_is_a_hint_never_identity() {
        let classic = tokens(&PRODUCTION_IDENTITY);
        let rc = tokens(&RC_IDENTITY);
        let rc_port = RC_IDENTITY.default_ports.control;
        let classic_port = PRODUCTION_IDENTITY.default_ports.control;

        let classic_on_rc_port = mint(&PRODUCTION_IDENTITY, &classic, rc_port);
        assert_eq!(classic_on_rc_port.product, PRODUCT_CLASSIC);
        assert_eq!(classic_on_rc_port.discovery.control_port_hint, rc_port);
        assert_eq!(
            classic_on_rc_port.verify(&Declared {
                product: Some(PRODUCT_RC.into()),
                ..Declared::default()
            }),
            Err(Mismatch::Product {
                declared: PRODUCT_RC.into()
            })
        );
        for port in [classic_port, 0, 45_123] {
            let rc_binding = mint(&RC_IDENTITY, &rc, port);
            assert_eq!(rc_binding.product, PRODUCT_RC, "port {port}");
            assert_eq!(rc_binding.discovery.npm_package, "@vibelord/throttle-rc");
            let served = serde_json::to_value(rc_binding.contract_view(None)).unwrap();
            assert!(
                !served.to_string().contains("port"),
                "the contract object names no port: {served}"
            );
        }
        // The two installs never share an install authority.
        assert_ne!(
            classic_on_rc_port.install_id,
            mint(&RC_IDENTITY, &rc, rc_port).install_id
        );
    }

    #[test]
    fn verify_checks_product_then_install_then_schema_then_boot() {
        let binding = mint(&PRODUCTION_IDENTITY, &tokens(&PRODUCTION_IDENTITY), 19_081);
        let other_install = install_of(&second_classic_install());
        let declared = |product: &str, install: &str, schema: u64, boot: &str| Declared {
            product: Some(product.to_owned()),
            install: Some(install.to_owned()),
            schema_epoch: Some(schema),
            boot_id: Some(boot.to_owned()),
        };
        let exact = declared(PRODUCT_CLASSIC, &binding.install_id, 1, &binding.boot_id);
        assert_eq!(binding.verify(&exact), Ok(()));
        assert_eq!(binding.verify(&Declared::default()), Ok(()));
        assert!(matches!(
            binding.verify(&declared(PRODUCT_RC, &other_install, 2, STALE_BOOT)),
            Err(Mismatch::Product { .. })
        ));
        assert!(matches!(
            binding.verify(&declared(PRODUCT_CLASSIC, &other_install, 2, STALE_BOOT)),
            Err(Mismatch::Install { .. })
        ));
        assert_eq!(
            binding.verify(&declared(
                PRODUCT_CLASSIC,
                &binding.install_id,
                2,
                STALE_BOOT
            )),
            Err(Mismatch::Schema { declared: 2 })
        );
        assert_eq!(
            binding.verify(&declared(
                PRODUCT_CLASSIC,
                &binding.install_id,
                1,
                STALE_BOOT
            )),
            Err(Mismatch::Boot {
                declared: STALE_BOOT.into()
            })
        );
    }

    #[test]
    fn boot_ids_are_fresh_32_hex_per_mint() {
        let tokens = tokens(&PRODUCTION_IDENTITY);
        let first = mint(&PRODUCTION_IDENTITY, &tokens, 19_081);
        let second = mint(&PRODUCTION_IDENTITY, &tokens, 19_081);
        assert!(valid_boot_id(&first.boot_id));
        assert!(valid_boot_id(&second.boot_id));
        assert_ne!(first.boot_id, second.boot_id, "a restart is a new boot");
        assert_eq!(first.install_id, second.install_id, "the same install");
        assert!(valid_install(&first.install_id));
    }

    #[test]
    fn mint_refuses_a_version_outside_the_contract_alphabet() {
        let tokens = tokens(&PRODUCTION_IDENTITY);
        for bad in ["", "1.0 beta", "1.0\"x"] {
            assert!(
                RuntimeBinding::mint(&PRODUCTION_IDENTITY, bad, &tokens, &host(), 1, NOW).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn host_facts_are_token_safe_bounded_and_one_way() {
        let facts = HostFacts::derive(Some(MACHINE), Some("my host\"name\\x"));
        assert_eq!(facts.host_id, "host-myhostnamex");
        assert!(facts.machine_id.starts_with("machine-"));
        assert_eq!(facts.machine_id.len(), "machine-".len() + 32);
        assert!(!facts.machine_id.contains(MACHINE), "one-way");
        let long = "h".repeat(400);
        let bounded = HostFacts::derive(None, Some(long.as_str()));
        assert_eq!(bounded.host_id.len(), WIRE_ID_MAX_BYTES);
        assert_eq!(HostFacts::derive(None, None).host_id, "host-unknown");
        // A different machine is a different id; the host-name fallback is
        // domain-separated from the machine-id derivation.
        assert_ne!(
            HostFacts::derive(Some("aaaa"), Some("x")).machine_id,
            HostFacts::derive(Some("bbbb"), Some("x")).machine_id
        );
        assert_ne!(
            HostFacts::derive(Some("x"), Some("x")).machine_id,
            HostFacts::derive(None, Some("x")).machine_id
        );
        let observed = HostFacts::observe();
        assert!(valid_wire_id(&observed.machine_id, WIRE_ID_MAX_BYTES));
        assert!(valid_wire_id(&observed.host_id, WIRE_ID_MAX_BYTES));
    }

    #[test]
    fn header_declarations_are_all_or_none_and_strict() {
        use axum::http::{HeaderMap, HeaderName, HeaderValue};
        fn parse(pairs: &[(&'static str, String)]) -> Result<Option<Declared>, String> {
            let mut headers = HeaderMap::new();
            for (name, value) in pairs {
                headers.append(
                    HeaderName::from_static(name),
                    HeaderValue::from_str(value).unwrap(),
                );
            }
            Declared::from_headers(&headers)
        }
        let binding = mint(&RC_IDENTITY, &tokens(&RC_IDENTITY), 39_081);
        let exact = exact_headers(&binding);
        assert_eq!(parse(&[]), Ok(None));
        assert_eq!(
            parse(&exact),
            Ok(Some(Declared {
                product: Some(PRODUCT_RC.into()),
                install: Some(binding.install_id.clone()),
                schema_epoch: Some(1),
                boot_id: Some(binding.boot_id.clone()),
            }))
        );
        // Every proper, non-empty subset is a partial declaration.
        for mask in 1u8..15 {
            let subset: Vec<(&'static str, String)> = exact
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1u8 << index) != 0)
                .map(|(_, header)| header.clone())
                .collect();
            assert!(parse(&subset).is_err(), "{subset:?}");
        }
        for (index, bad) in [
            (0, "throttle-rc"),
            (0, "Throttle_rc"),
            (1, "local-install:XYZ"),
            (1, "install-a"),
            (2, "one"),
            (2, "99999999999"),
            (2, ""),
            (3, "0123456789ABCDEF0123456789ABCDEF"),
            (3, "0123"),
        ] {
            assert!(
                parse(&with_header(&binding, index, bad)).is_err(),
                "{index} {bad:?}"
            );
        }
        let mut repeated = exact.clone();
        repeated.push((PRODUCT_HEADER, PRODUCT_CLASSIC.to_owned()));
        assert!(parse(&repeated).is_err());
    }

    #[test]
    fn negotiation_intersects_requested_offered_and_authorized() {
        let (all, none) = negotiate(None, true, false);
        assert_eq!(all, offered(true));
        assert!(none.is_empty());
        let (remote, _) = negotiate(None, true, true);
        assert_eq!(
            remote,
            vec![
                "lanes.runtime.read",
                "lanes.runtime.handshake",
                "lanes.addresses.read"
            ]
        );
        let asked: Vec<String> = [
            "lanes.messages.create",
            "bogus.op",
            "lanes.addresses.read",
            "lanes.messages.create",
        ]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
        let (negotiated, unavailable) = negotiate(Some(asked.as_slice()), false, false);
        assert_eq!(negotiated, vec!["lanes.addresses.read"]);
        assert_eq!(
            unavailable,
            vec![
                Unavailable {
                    operation: "lanes.messages.create".into(),
                    reason: UnavailableReason::NotOffered
                },
                Unavailable {
                    operation: "bogus.op".into(),
                    reason: UnavailableReason::Unknown
                },
            ]
        );
        let (negotiated, unavailable) = negotiate(Some(asked.as_slice()), true, true);
        assert_eq!(negotiated, vec!["lanes.addresses.read"]);
        assert_eq!(unavailable[0].reason, UnavailableReason::NotAuthorized);
        let (negotiated, unavailable) = negotiate(Some(asked.as_slice()), true, false);
        assert_eq!(
            negotiated,
            vec!["lanes.addresses.read", "lanes.messages.create"]
        );
        assert_eq!(unavailable.len(), 1);
        assert_eq!(offered(false).len(), 3);
    }

    #[test]
    fn handshake_body_is_strict_and_bounded() {
        let parse = |body: &str| parse_handshake(Ok(bytes::Bytes::from(body.to_owned())));
        assert!(parse(r#"{"product":"throttle_classic","schema_epoch":1}"#).is_ok());
        assert!(parse(
            r#"{"product":"throttle_rc","schema_epoch":1,"expected_install":"local-install:0123456789abcdef0123456789abcdef"}"#
        )
        .is_ok());
        for bad in [
            r#"{"product":"throttle_classic"}"#,
            r#"{"product":"throttle_classic","schema_epoch":1,"role":"fleet-admin"}"#,
            r#"{"product":"throttle-rc","schema_epoch":1}"#,
            r#"{"product":"Throttle","schema_epoch":1}"#,
            r#"{"product":"throttle_classic","schema_epoch":1,"expected_boot_id":"xyz"}"#,
            r#"{"product":"throttle_classic","schema_epoch":1,"expected_install":"install-a"}"#,
            r#"{"product":"throttle_classic","schema_epoch":1,"operations":["Bad Op"]}"#,
            "not json",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let many: Vec<String> = (0..=MAX_REQUESTED_OPERATIONS)
            .map(|index| format!("\"op.{index}\""))
            .collect();
        let body = format!(
            r#"{{"product":"throttle_classic","schema_epoch":1,"operations":[{}]}}"#,
            many.join(",")
        );
        assert!(parse(body.as_str()).is_err());
    }

    /// Prove the detector: the frozen-schema check accepts Day-0's own
    /// classic fixture and refuses a port (Day-0's refused `port.json`
    /// shape), the pre-contract `control_port_hint`, a pre-contract product
    /// spelling, a missing required field and a non-token reference.
    #[test]
    fn the_frozen_schema_detector_refuses_what_the_contract_refuses() {
        let schema: Value = serde_json::from_str(FROZEN_RUNTIME_BINDING_SCHEMA).unwrap();
        assert_eq!(schema["additionalProperties"], json!(false));
        let classic: Value = serde_json::from_str(DAY0_CLASSIC_FIXTURE).unwrap();
        assert_eq!(validate_binding(&classic), Ok(()));
        let mut refused = Vec::new();
        let mut port = classic.clone();
        port["port"] = json!(8182);
        refused.push(port);
        let mut hint = classic.clone();
        hint["control_port_hint"] = json!(19_081);
        refused.push(hint);
        let mut product = classic.clone();
        product["product"] = json!("throttle");
        refused.push(product);
        let mut missing = classic.clone();
        missing.as_object_mut().unwrap().remove("session_id");
        refused.push(missing);
        let mut reference = classic.clone();
        reference["credential_source"]["reference"] = json!("has space");
        refused.push(reference);
        let mut operation = classic;
        operation["negotiated_operations"] = json!([{
            "capability": "lanes.messages.create", "version": 1, "initiator": "client"
        }]);
        refused.push(operation);
        for instance in refused {
            assert!(validate_binding(&instance).is_err(), "{instance}");
        }
    }

    // ── HTTP-level witnesses (QI-01) ────────────────────────────────────

    /// INT-01 single encoding boundary: the `binding` both runtime routes
    /// serve validates against the Day-0 frozen schema for classic and RC
    /// and for both credential kinds, carries no port, and names the
    /// caller's credential by reference; the port is a `discovery` hint.
    #[tokio::test]
    async fn the_served_binding_is_the_frozen_day0_runtime_binding_contract() {
        for (identity, product) in [
            (&PRODUCTION_IDENTITY, PRODUCT_CLASSIC),
            (&RC_IDENTITY, PRODUCT_RC),
        ] {
            let tokens = tokens(identity);
            let install = install_of(&tokens);
            let (app, binding) = bound_app(identity, 45_123);
            let (addr, _stop) = serve(app).await;
            let edge = format!("{}-control", identity.app_name);
            for (credential, kind, reference) in [
                (
                    claude(&tokens),
                    "install_token",
                    format!("claude@{install}"),
                ),
                (
                    REMOTE_KEY.to_owned(),
                    "remote_key",
                    format!("remote-key@{install}"),
                ),
            ] {
                let read = read_runtime(addr, &credential).await;
                assert_eq!(read.status, 200, "{read:?}");
                let shake = handshake(
                    addr,
                    &credential,
                    json!({"product": product, "schema_epoch": 1}),
                )
                .await;
                assert_eq!(shake.status, 200, "{shake:?}");
                for answer in [&read, &shake] {
                    let served = &answer.body["binding"];
                    if let Err(violations) = validate_binding(served) {
                        panic!("{product} via {kind}: {violations:?} in {served}");
                    }
                    assert_eq!(served["v"], 1);
                    assert_eq!(served["product"], product);
                    assert_eq!(served["product_version"], VERSION);
                    assert_eq!(served["install_id"], install.as_str());
                    assert_eq!(
                        served["edge"],
                        json!({
                            "endpoint_id": edge.as_str(),
                            "authenticated_identity": format!("challenge-v1:{install}"),
                        })
                    );
                    // The digest the challenge's binding_proof covers is
                    // recomputable from the wire, whoever the caller is.
                    assert_eq!(
                        served_binding_digest(served).as_deref(),
                        Some(binding.binding_digest.as_str())
                    );
                    assert_eq!(served["machine_id"], host().machine_id.as_str());
                    assert_eq!(served["host_id"], "host-lane-identity-test-host");
                    assert_eq!(served["boot_id"], binding.boot_id.as_str());
                    assert_eq!(served["session_id"], binding.boot_id.as_str());
                    assert_eq!(
                        served["credential_source"],
                        json!({"kind": kind, "reference": reference.as_str()})
                    );
                    assert_eq!(served["schema_epoch"], 1);
                    assert_eq!(served["capability_epoch"], 1);
                    assert_eq!(served["negotiated_operations"], json!([]));
                    assert!(served.get("platform").is_none());
                    assert_eq!(
                        answer.body["discovery"],
                        json!({
                            "control_port_hint": 45_123,
                            "npm_package": identity.npm_package,
                            "booted_at": NOW,
                        })
                    );
                    assert!(answer.body["operations"].is_array());
                }
            }
        }
    }

    /// QI-01 / sabotage "accept a port as identity": the classic daemon
    /// configured onto the RC's default control port is still
    /// `throttle_classic`, the RC on the classic default (or any port) is
    /// still `throttle_rc`, and a client that inferred the product from the
    /// port is refused.
    #[tokio::test]
    async fn classic_and_rc_each_publish_their_own_product_whatever_the_port() {
        let cases: [(&'static ProductIdentity, u16, &str, &str); 3] = [
            (
                &PRODUCTION_IDENTITY,
                RC_IDENTITY.default_ports.control,
                PRODUCT_CLASSIC,
                PRODUCT_RC,
            ),
            (
                &RC_IDENTITY,
                PRODUCTION_IDENTITY.default_ports.control,
                PRODUCT_RC,
                PRODUCT_CLASSIC,
            ),
            (&RC_IDENTITY, 45_123, PRODUCT_RC, PRODUCT_CLASSIC),
        ];
        for (identity, port, product, other) in cases {
            let (app, binding) = bound_app(identity, port);
            let (addr, _stop) = serve(app).await;
            let token = claude(&tokens(identity));
            let answer = read_runtime(addr, &token).await;
            assert_eq!(answer.status, 200, "{answer:?}");
            assert_eq!(answer.body["v"], 1);
            assert_eq!(answer.body["binding"]["product"], product, "port {port}");
            assert_eq!(answer.body["binding"]["boot_id"], binding.boot_id.as_str());
            assert_eq!(answer.body["discovery"]["control_port_hint"], port);
            let operations: Vec<&str> = answer.body["operations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|op| op.as_str().unwrap())
                .collect();
            assert_eq!(operations, offered(false));
            let refused =
                handshake(addr, &token, json!({"product": other, "schema_epoch": 1})).await;
            assert_eq!(refused.status, 409, "{refused:?}");
            assert_eq!(
                refused.code.as_deref(),
                Some("lane_runtime_product_mismatch")
            );
            assert!(refused.message().contains("hint, not identity"));
        }
    }

    #[tokio::test]
    async fn wrong_product_install_schema_or_boot_is_refused_at_the_handshake() {
        let (app, binding) = bound_app(&PRODUCTION_IDENTITY, 19_081);
        let (addr, _stop) = serve(app).await;
        let token = claude(&tokens(&PRODUCTION_IDENTITY));
        let other_install = install_of(&second_classic_install());

        let exact = handshake(
            addr,
            &token,
            json!({
                "product": PRODUCT_CLASSIC,
                "schema_epoch": 1,
                "expected_install": binding.install_id.as_str(),
                "expected_boot_id": binding.boot_id.as_str(),
            }),
        )
        .await;
        assert_eq!(exact.status, 200, "{exact:?}");
        assert_eq!(exact.body["binding"]["boot_id"], binding.boot_id.as_str());

        for (body, code) in [
            (
                json!({"product": PRODUCT_RC, "schema_epoch": 1}),
                "lane_runtime_product_mismatch",
            ),
            // The pre-contract spelling names no product this runtime is.
            (
                json!({"product": "throttle", "schema_epoch": 1}),
                "lane_runtime_product_mismatch",
            ),
            (
                json!({"product": "throttle-rc", "schema_epoch": 1}),
                "lane_runtime_binding_invalid",
            ),
            (
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "expected_install": other_install.as_str()}),
                "lane_runtime_install_mismatch",
            ),
            (
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 2}),
                "lane_runtime_schema_mismatch",
            ),
            (
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "expected_boot_id": STALE_BOOT}),
                "lane_runtime_boot_mismatch",
            ),
            // Order: product, then install, then schema, then boot.
            (
                json!({"product": PRODUCT_RC, "schema_epoch": 2, "expected_install": other_install.as_str(), "expected_boot_id": STALE_BOOT}),
                "lane_runtime_product_mismatch",
            ),
            (
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 2, "expected_install": other_install.as_str(), "expected_boot_id": STALE_BOOT}),
                "lane_runtime_install_mismatch",
            ),
            (
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "role": "fleet-admin"}),
                "lane_runtime_binding_invalid",
            ),
            (
                json!({"product": PRODUCT_CLASSIC}),
                "lane_runtime_binding_invalid",
            ),
            (
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "expected_boot_id": "BOOT"}),
                "lane_runtime_binding_invalid",
            ),
            (
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "expected_install": "install-a"}),
                "lane_runtime_binding_invalid",
            ),
        ] {
            let answer = handshake(addr, &token, body.clone()).await;
            assert_eq!(answer.code.as_deref(), Some(code), "{body} -> {answer:?}");
        }
        // A body past the bound is the typed 400, never axum's untyped answer.
        let oversized = json!({
            "product": PRODUCT_CLASSIC,
            "schema_epoch": 1,
            "operations": ["x".repeat(HANDSHAKE_MAX_BODY_BYTES)],
        });
        let answer = handshake(addr, &token, oversized).await;
        assert_eq!(answer.status, 400, "{answer:?}");
        assert_eq!(answer.code.as_deref(), Some("lane_runtime_binding_invalid"));

        // The RC refuses a client that declared the classic product.
        let (rc_app, _rc_binding) = bound_app(&RC_IDENTITY, 39_081);
        let (rc_addr, _rc_stop) = serve(rc_app).await;
        let answer = handshake(
            rc_addr,
            &claude(&tokens(&RC_IDENTITY)),
            json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1}),
        )
        .await;
        assert_eq!(
            answer.code.as_deref(),
            Some("lane_runtime_product_mismatch")
        );
    }

    /// INT-01 "connection to the wrong classic/RC product fails explicitly",
    /// with the credential a misconnected client actually holds: its own
    /// product's managed token, which never authenticates on the other
    /// product (TI §4: never copy a classic token into RC). Without a
    /// declaration that is the generic 401; declaring the product it expected
    /// (handshake body, or the binding headers it carries for ITS runtime, on
    /// every dependent route, with or without a token) is the explicit `409
    /// lane_runtime_product_mismatch`, naming only this listener's product
    /// and nothing of its install or boot. Declaring THIS product with the
    /// other product's token is just a wrong credential (401). Sabotage:
    /// drop the auth layer's wrong-product arm.
    #[tokio::test]
    async fn misconnected_client_with_its_own_products_token_is_told_the_wrong_product() {
        let (classic_app, classic_binding) = bound_app(&PRODUCTION_IDENTITY, 19_081);
        let (rc_app, rc_binding) = bound_app(&RC_IDENTITY, 39_081);
        let (classic_addr, _classic_stop) = serve(classic_app).await;
        let (rc_addr, _rc_stop) = serve(rc_app).await;
        for (addr, served, foreign, foreign_binding, here, expected) in [
            (
                classic_addr,
                &classic_binding,
                claude(&tokens(&RC_IDENTITY)),
                &rc_binding,
                PRODUCT_CLASSIC,
                PRODUCT_RC,
            ),
            (
                rc_addr,
                &rc_binding,
                claude(&tokens(&PRODUCTION_IDENTITY)),
                &classic_binding,
                PRODUCT_RC,
                PRODUCT_CLASSIC,
            ),
        ] {
            let names_only_this_product = |answer: &Answer| {
                assert_eq!(answer.status, 409, "{answer:?}");
                assert_eq!(
                    answer.code.as_deref(),
                    Some("lane_runtime_product_mismatch"),
                    "{answer:?}"
                );
                assert!(
                    answer
                        .message()
                        .contains(&format!("serves product `{here}`")),
                    "{answer:?}"
                );
                let text = answer.body.to_string();
                assert!(
                    !text.contains(&served.install_id) && !text.contains(&served.boot_id),
                    "the refusal names no install or boot: {answer:?}"
                );
                assert!(answer.body.get("binding").is_none(), "{answer:?}");
            };
            // No declaration: the foreign token is simply not a credential.
            let read = read_runtime(addr, &foreign).await;
            assert_eq!(read.status, 401, "{read:?}");
            assert_eq!(read.code.as_deref(), Some("lane_auth_required"));
            // The handshake body declares the product the client expected.
            let bind = handshake(
                addr,
                &foreign,
                json!({"product": expected, "schema_epoch": 1}),
            )
            .await;
            names_only_this_product(&bind);
            // The binding headers of the client's own runtime, every
            // dependent route, with its token and with none.
            for (method, url, body) in dependent_routes(addr) {
                for token in [Some(foreign.as_str()), None] {
                    let answer = send(
                        method.clone(),
                        url.clone(),
                        token,
                        &exact_headers(foreign_binding),
                        body.clone(),
                    )
                    .await;
                    names_only_this_product(&answer);
                }
            }
            // THIS product declared with the other product's token, or a
            // malformed declaration: a wrong credential, the generic 401.
            for body in [
                json!({"product": here, "schema_epoch": 1}),
                json!({"product": "Throttle RC", "schema_epoch": 1}),
            ] {
                let answer = handshake(addr, &foreign, body.clone()).await;
                assert_eq!(answer.status, 401, "{body}: {answer:?}");
                assert_eq!(answer.code.as_deref(), Some("lane_auth_required"));
            }
            let own_product_headers = send(
                Method::GET,
                format!("http://{addr}/v1/lanes/addresses"),
                Some(&foreign),
                &exact_headers(served),
                None,
            )
            .await;
            assert_eq!(own_product_headers.status, 401, "{own_product_headers:?}");
        }
    }

    /// The explicit product refusal is available BEFORE any credential
    /// leaves the client: the unauthenticated challenge names the wrong
    /// product (only this listener's), and on the right product its
    /// `edge_proof` verifies only under the credential this listener holds,
    /// so a client that guessed the product from the other product's default
    /// port finds out without sending a token. Sabotage: skip the product
    /// check in the challenge handler.
    #[tokio::test]
    async fn a_misconnected_client_learns_the_wrong_product_before_it_sends_any_credential() {
        for (identity, other_identity, product, other) in [
            (
                &PRODUCTION_IDENTITY,
                &RC_IDENTITY,
                PRODUCT_CLASSIC,
                PRODUCT_RC,
            ),
            (
                &RC_IDENTITY,
                &PRODUCTION_IDENTITY,
                PRODUCT_RC,
                PRODUCT_CLASSIC,
            ),
        ] {
            let (app, binding) = bound_app(identity, other_default_port(identity));
            let (addr, _stop) = serve(app).await;
            for declared in [other, "throttle"] {
                let refused = challenge(
                    addr,
                    json!({"product": declared, "schema_epoch": 1, "credential": "claude", "nonce": nonce()}),
                )
                .await;
                assert_eq!(refused.status, 409, "{declared}: {refused:?}");
                assert_eq!(
                    refused.code.as_deref(),
                    Some("lane_runtime_product_mismatch")
                );
                assert!(
                    refused
                        .message()
                        .contains(&format!("serves product `{product}`")),
                    "{refused:?}"
                );
                let text = refused.body.to_string();
                assert!(
                    !text.contains(&binding.install_id) && !text.contains(&binding.boot_id),
                    "{refused:?}"
                );
            }
            let n = nonce();
            let right = challenge(
                addr,
                json!({"product": product, "schema_epoch": 1, "credential": "claude", "nonce": n.as_str()}),
            )
            .await;
            assert_eq!(right.status, 200, "{right:?}");
            assert_eq!(right.body["v"], 1);
            assert_eq!(right.body["product"], product);
            assert_eq!(right.body["schema_epochs"], json!([1]));
            assert_eq!(right.body["credential"], "claude");
            assert_eq!(right.body["nonce"], n.as_str());
            let text = right.body.to_string();
            assert!(
                !text.contains(&binding.install_id) && !text.contains(&binding.boot_id),
                "the challenge answer names no install or boot: {right:?}"
            );
            let presented = right.body["edge_proof"].as_str().unwrap();
            let own = claude(&tokens(identity));
            let theirs = claude(&tokens(other_identity));
            assert!(proof_matches(
                &edge_proof(own.as_bytes(), &n, product, 1, "claude"),
                presented
            ));
            assert!(
                !proof_matches(
                    &edge_proof(theirs.as_bytes(), &n, product, 1, "claude"),
                    presented
                ),
                "a client holding the other product's token cannot verify this edge"
            );
        }
    }

    /// INT-01 "verify authenticated product/install": the challenge
    /// authenticates the edge under the client's own install token BEFORE a
    /// bearer is sent (another install of the same product cannot answer it),
    /// and its `binding_proof` ties the binding read afterwards to that edge
    /// and boot (a restarted boot's binding does not match an earlier proof).
    /// The shared remote key proves only possession of that key, so a remote
    /// client also checks the served install. Sabotage: drop the nonce from
    /// the proofs (a replayed answer would verify).
    #[tokio::test]
    async fn the_challenge_authenticates_the_edge_and_its_binding_before_any_credential_is_sent() {
        let a_tokens = tokens(&PRODUCTION_IDENTITY);
        let b_tokens = second_classic_install();
        let a_token = claude(&a_tokens);
        let (app_a, binding_a) = app_for(&PRODUCTION_IDENTITY, a_tokens.clone(), 19_081, no_inbox);
        let (app_b, binding_b) = app_for(&PRODUCTION_IDENTITY, b_tokens, 19_081, no_inbox);
        let (addr_a, stop_a) = serve(app_a).await;
        let (addr_b, _stop_b) = serve(app_b).await;
        let ask = |n: &str, credential: &str| json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "credential": credential, "nonce": n});

        // Install A: the edge proof verifies under A's token; only then the
        // bearer goes out, and the binding read is the challenged boot's.
        let n = nonce();
        let proven = challenge(addr_a, ask(&n, "claude")).await;
        assert_eq!(proven.status, 200, "{proven:?}");
        assert!(proof_matches(
            &edge_proof(a_token.as_bytes(), &n, PRODUCT_CLASSIC, 1, "claude"),
            proven.body["edge_proof"].as_str().unwrap()
        ));
        // The proof is bound to the nonce: another nonce's proof differs.
        assert!(!proof_matches(
            &edge_proof(a_token.as_bytes(), &nonce(), PRODUCT_CLASSIC, 1, "claude"),
            proven.body["edge_proof"].as_str().unwrap()
        ));
        let read = read_runtime(addr_a, &a_token).await;
        assert_eq!(read.status, 200, "{read:?}");
        let digest = served_binding_digest(&read.body["binding"]).unwrap();
        assert_eq!(digest, binding_a.binding_digest);
        assert!(proof_matches(
            &binding_proof(a_token.as_bytes(), &n, &digest),
            proven.body["binding_proof"].as_str().unwrap()
        ));
        assert_eq!(
            read.body["binding"]["edge"]["authenticated_identity"],
            format!("challenge-v1:{}", binding_a.install_id)
        );

        // Install B of the same product (same port hint): A's client cannot
        // verify it, so A's token never leaves the client.
        let n = nonce();
        let other = challenge(addr_b, ask(&n, "claude")).await;
        assert_eq!(other.status, 200, "{other:?}");
        assert!(!proof_matches(
            &edge_proof(a_token.as_bytes(), &n, PRODUCT_CLASSIC, 1, "claude"),
            other.body["edge_proof"].as_str().unwrap()
        ));

        // The remote key is shared: both installs prove it, so a remote
        // client compares the served install with the one it expects.
        for (addr, binding) in [(addr_a, &binding_a), (addr_b, &binding_b)] {
            let n = nonce();
            let remote = challenge(addr, ask(&n, REMOTE_KEY_CREDENTIAL)).await;
            assert_eq!(remote.status, 200, "{remote:?}");
            assert!(proof_matches(
                &edge_proof(
                    REMOTE_KEY.as_bytes(),
                    &n,
                    PRODUCT_CLASSIC,
                    1,
                    REMOTE_KEY_CREDENTIAL
                ),
                remote.body["edge_proof"].as_str().unwrap()
            ));
            let read = read_runtime(addr, REMOTE_KEY).await;
            assert_eq!(
                read.body["binding"]["install_id"],
                binding.install_id.as_str()
            );
            assert!(proof_matches(
                &binding_proof(
                    REMOTE_KEY.as_bytes(),
                    &n,
                    &served_binding_digest(&read.body["binding"]).unwrap()
                ),
                remote.body["binding_proof"].as_str().unwrap()
            ));
        }
        assert_ne!(binding_a.install_id, binding_b.install_id);

        // A restart: the new boot's binding does not match a proof the old
        // boot gave, and the new boot proves its own.
        let n = nonce();
        let before = challenge(addr_a, ask(&n, "claude")).await;
        let _ = stop_a.send(());
        let (app_a2, binding_a2) = app_for(&PRODUCTION_IDENTITY, a_tokens, 19_081, no_inbox);
        let (addr_a2, _stop_a2) = serve(app_a2).await;
        let read = read_runtime(addr_a2, &a_token).await;
        let digest = served_binding_digest(&read.body["binding"]).unwrap();
        assert_eq!(digest, binding_a2.binding_digest);
        assert_ne!(digest, binding_a.binding_digest);
        assert!(!proof_matches(
            &binding_proof(a_token.as_bytes(), &n, &digest),
            before.body["binding_proof"].as_str().unwrap()
        ));
        let after = challenge(addr_a2, ask(&n, "claude")).await;
        assert!(proof_matches(
            &binding_proof(a_token.as_bytes(), &n, &digest),
            after.body["binding_proof"].as_str().unwrap()
        ));
    }

    /// The challenge takes no credential and stays strict and bounded:
    /// malformed bodies, unknown fields, a credential this listener does not
    /// hold (a non-pool token, or the remote key where none is configured)
    /// and an oversized body are the typed 400; another schema epoch is 409;
    /// product is checked before schema; an app no boot composed is 503.
    #[tokio::test]
    async fn the_challenge_is_strict_bounded_and_needs_no_credential() {
        let tokens = tokens(&PRODUCTION_IDENTITY);
        let binding = Arc::new(mint(&PRODUCTION_IDENTITY, &tokens, 19_081));
        let no_remote_key = crate::lane_bus::http::routes_bound::<()>(
            tokens.clone(),
            None,
            RuntimeBindingSlot::bound(binding).with_inbox_probe(no_inbox),
        );
        let (addr, _stop) = serve(no_remote_key).await;
        let n = nonce();
        let base = json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "credential": "claude", "nonce": n.as_str()});
        let ok = challenge(addr, base.clone()).await;
        assert_eq!(ok.status, 200, "{ok:?}");
        let with = |key: &str, value: Value| {
            let mut body = base.clone();
            body[key] = value;
            body
        };
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove("nonce");
        for (body, status, code) in [
            (missing, 400, "lane_runtime_binding_invalid"),
            (
                with("nonce", json!("abc")),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("nonce", json!(n.to_uppercase())),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("nonce", json!("a".repeat(130))),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("role", json!("fleet-admin")),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("product", json!("throttle-rc")),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("credential", json!("Claude")),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("credential", json!("bridge")),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("credential", json!("tool-gateway")),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("credential", json!(REMOTE_KEY_CREDENTIAL)),
                400,
                "lane_runtime_binding_invalid",
            ),
            (
                with("schema_epoch", json!(2)),
                409,
                "lane_runtime_schema_mismatch",
            ),
            // Product before schema.
            (
                json!({"product": PRODUCT_RC, "schema_epoch": 2, "credential": "claude", "nonce": n.as_str()}),
                409,
                "lane_runtime_product_mismatch",
            ),
            (
                with("operations", json!(["x".repeat(CHALLENGE_MAX_BODY_BYTES)])),
                400,
                "lane_runtime_binding_invalid",
            ),
        ] {
            let answer = challenge(addr, body.clone()).await;
            assert_eq!(answer.status, status, "{body} -> {answer:?}");
            assert_eq!(answer.code.as_deref(), Some(code), "{body}");
        }
        let not_json = send(
            Method::POST,
            format!("http://{addr}/v1/lanes/runtime/challenge"),
            None,
            &[],
            Some("product=throttle_classic".to_owned()),
        )
        .await;
        assert_eq!(
            not_json.code.as_deref(),
            Some("lane_runtime_binding_invalid")
        );
        // An app no boot composed cannot answer for a runtime.
        let (bare, _bare_stop) = serve(crate::lane_bus::http::routes::<()>(tokens, None)).await;
        let unbound = challenge(bare, base).await;
        assert_eq!(unbound.code.as_deref(), Some("lane_runtime_unbound"));
    }

    /// The `401` a remote-key caller gets on a message route is true: it
    /// names exactly the routes the remote key reads, and each of them does
    /// answer the remote key. Sabotage: restore the pre-D1 text ("reads GET
    /// /v1/lanes/addresses only").
    #[tokio::test]
    async fn the_remote_key_refusal_names_exactly_the_routes_it_reads() {
        let (app, _binding) = bound_app(&PRODUCTION_IDENTITY, 19_081);
        let (addr, _stop) = serve(app).await;
        let text = crate::lane_bus::http::REMOTE_KEY_READ_ONLY;
        for route in [
            "GET /v1/lanes/runtime,",
            "POST /v1/lanes/runtime/handshake",
            "GET /v1/lanes/addresses only",
        ] {
            assert!(text.contains(route), "{route} in {text:?}");
        }
        for (method, url, body) in [
            (Method::GET, format!("http://{addr}/v1/lanes/runtime"), None),
            (
                Method::POST,
                format!("http://{addr}/v1/lanes/runtime/handshake"),
                Some(json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1}).to_string()),
            ),
            (
                Method::GET,
                format!("http://{addr}/v1/lanes/addresses"),
                None,
            ),
        ] {
            let read = send(method.clone(), url.clone(), Some(REMOTE_KEY), &[], body).await;
            assert_eq!(read.status, 200, "{method} {url}: {read:?}");
        }
        for (method, url, body) in dependent_routes(addr).into_iter().skip(1) {
            let refused = send(method.clone(), url.clone(), Some(REMOTE_KEY), &[], body).await;
            assert_eq!(refused.status, 401, "{method} {url}: {refused:?}");
            assert_eq!(refused.code.as_deref(), Some("lane_auth_required"));
            assert_eq!(refused.message(), text, "{method} {url}");
        }
    }

    /// QI-01 "reconnect rebinds before operations": a client bound to boot A
    /// gets no answer from any dependent route of boot B while it declares
    /// boot A — and the refusal does not hand it boot B — until it re-reads
    /// the binding (a handshake that keeps `expected_install`) and declares
    /// boot B.
    #[tokio::test]
    async fn a_restart_refuses_the_stale_boot_on_every_dependent_route_until_the_client_rebinds() {
        let tokens = tokens(&PRODUCTION_IDENTITY);
        let token = claude(&tokens);
        let (first_app, first) = app_for(&PRODUCTION_IDENTITY, tokens.clone(), 19_081, no_inbox);
        let (first_addr, first_stop) = serve(first_app).await;
        let bound = handshake(
            first_addr,
            &token,
            json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1, "operations": ["lanes.addresses.read"]}),
        )
        .await;
        assert_eq!(bound.status, 200, "{bound:?}");
        assert_eq!(bound.body["binding"]["boot_id"], first.boot_id.as_str());
        assert_eq!(bound.body["negotiated"], json!(["lanes.addresses.read"]));
        let answered = send(
            Method::GET,
            format!("http://{first_addr}/v1/lanes/addresses"),
            Some(&token),
            &exact_headers(&first),
            None,
        )
        .await;
        assert_eq!(answered.status, 200, "{answered:?}");

        // The daemon restarts: same install, same port hint, a new boot.
        let _ = first_stop.send(());
        let (second_app, second) = app_for(&PRODUCTION_IDENTITY, tokens, 19_081, no_inbox);
        assert_ne!(second.boot_id, first.boot_id);
        assert_eq!(second.install_id, first.install_id);
        let (addr, _stop) = serve(second_app).await;

        for (method, url, body) in dependent_routes(addr) {
            let stale = send(
                method.clone(),
                url.clone(),
                Some(&token),
                &exact_headers(&first),
                body.clone(),
            )
            .await;
            assert_eq!(stale.status, 409, "{method} {url}: {stale:?}");
            assert_eq!(
                stale.code.as_deref(),
                Some("lane_runtime_boot_mismatch"),
                "{method} {url}"
            );
            assert!(
                !stale.body.to_string().contains(&second.boot_id),
                "the refusal hands out no current boot: {stale:?}"
            );
        }
        // Reconnecting with the old boot is refused too.
        let reconnect = handshake(
            addr,
            &token,
            json!({
                "product": PRODUCT_CLASSIC,
                "schema_epoch": 1,
                "expected_install": first.install_id.as_str(),
                "expected_boot_id": first.boot_id.as_str(),
            }),
        )
        .await;
        assert_eq!(
            reconnect.code.as_deref(),
            Some("lane_runtime_boot_mismatch")
        );
        // Re-reading the binding (same install, no expected boot) rebinds.
        let rebound = handshake(
            addr,
            &token,
            json!({
                "product": PRODUCT_CLASSIC,
                "schema_epoch": 1,
                "expected_install": first.install_id.as_str(),
            }),
        )
        .await;
        assert_eq!(rebound.status, 200, "{rebound:?}");
        assert_eq!(rebound.body["binding"]["boot_id"], second.boot_id.as_str());
        for (method, url, body) in dependent_routes(addr) {
            let reached = send(
                method.clone(),
                url.clone(),
                Some(&token),
                &exact_headers(&second),
                body,
            )
            .await;
            assert!(
                !reached
                    .code
                    .as_deref()
                    .is_some_and(|code| code.starts_with("lane_runtime_")),
                "{method} {url}: {reached:?}"
            );
        }
    }

    /// INT-01 "verify authenticated product/install": a client bound to
    /// install A that discovery points at install B of the SAME product (one
    /// shared `server.remote_key`, the same port hint) is refused on every
    /// dependent route and at the handshake, and the refusal names no
    /// install of B.
    #[tokio::test]
    async fn another_install_of_the_same_product_is_refused_even_through_the_remote_key() {
        let a_tokens = tokens(&PRODUCTION_IDENTITY);
        let b_tokens = second_classic_install();
        assert_ne!(install_of(&a_tokens), install_of(&b_tokens));
        let (app_a, binding_a) = app_for(&PRODUCTION_IDENTITY, a_tokens, 19_081, no_inbox);
        let (app_b, binding_b) = app_for(&PRODUCTION_IDENTITY, b_tokens, 19_081, no_inbox);
        let (addr_a, _stop_a) = serve(app_a).await;
        let (addr_b, _stop_b) = serve(app_b).await;

        let bound = handshake(
            addr_a,
            REMOTE_KEY,
            json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1}),
        )
        .await;
        assert_eq!(bound.status, 200, "{bound:?}");
        assert_eq!(
            bound.body["binding"]["install_id"],
            binding_a.install_id.as_str()
        );

        for (method, url, body) in dependent_routes(addr_b) {
            let token = if url.ends_with("/v1/lanes/addresses") {
                REMOTE_KEY.to_owned()
            } else {
                claude(&second_classic_install())
            };
            let refused = send(
                method.clone(),
                url.clone(),
                Some(&token),
                &exact_headers(&binding_a),
                body,
            )
            .await;
            assert_eq!(
                refused.code.as_deref(),
                Some("lane_runtime_install_mismatch"),
                "{method} {url}: {refused:?}"
            );
            assert!(
                !refused.body.to_string().contains(&binding_b.install_id),
                "{refused:?}"
            );
        }
        let rebind = handshake(
            addr_b,
            REMOTE_KEY,
            json!({
                "product": PRODUCT_CLASSIC,
                "schema_epoch": 1,
                "expected_install": binding_a.install_id.as_str(),
            }),
        )
        .await;
        assert_eq!(rebind.status, 409, "{rebind:?}");
        assert_eq!(
            rebind.code.as_deref(),
            Some("lane_runtime_install_mismatch")
        );
    }

    /// D06 "effect bound to generation": a binding is declared with all four
    /// headers or none. Every partial declaration is refused, so a bound
    /// client that lost one header is never served by a boot it did not
    /// verify; four exact headers and none (wire v1) are served.
    #[tokio::test]
    async fn dependent_routes_take_all_four_binding_headers_or_none() {
        let token = claude(&tokens(&PRODUCTION_IDENTITY));
        let (app, binding) = bound_app(&PRODUCTION_IDENTITY, 19_081);
        let (addr, _stop) = serve(app).await;
        let url = format!("http://{addr}/v1/lanes/addresses");
        let exact = exact_headers(&binding);
        let other_install = install_of(&second_classic_install());

        for mask in 1u8..15 {
            let subset: Vec<(&'static str, String)> = exact
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1u8 << index) != 0)
                .map(|(_, header)| header.clone())
                .collect();
            let answer = send(Method::GET, url.clone(), Some(&token), &subset, None).await;
            assert_eq!(answer.status, 400, "{subset:?}: {answer:?}");
            assert_eq!(
                answer.code.as_deref(),
                Some("lane_runtime_binding_invalid"),
                "{subset:?}"
            );
        }
        let mut repeated = exact.clone();
        repeated.push((BOOT_HEADER, binding.boot_id.clone()));
        let mut rows: Vec<HeaderRow> = vec![
            (exact.clone(), 200, None),
            // A wire-v1 client declares nothing and is served as before.
            (Vec::new(), 200, None),
            (repeated, 400, Some("lane_runtime_binding_invalid")),
            (
                with_header(&binding, 0, PRODUCT_RC),
                409,
                Some("lane_runtime_product_mismatch"),
            ),
            (
                with_header(&binding, 1, &other_install),
                409,
                Some("lane_runtime_install_mismatch"),
            ),
            (
                with_header(&binding, 2, "7"),
                409,
                Some("lane_runtime_schema_mismatch"),
            ),
            (
                with_header(&binding, 3, STALE_BOOT),
                409,
                Some("lane_runtime_boot_mismatch"),
            ),
        ];
        for (index, bad) in [
            (0, "throttle-rc"),
            (1, "local-install:XYZ"),
            (2, "one"),
            (3, "not-a-boot"),
        ] {
            rows.push((
                with_header(&binding, index, bad),
                400,
                Some("lane_runtime_binding_invalid"),
            ));
        }
        for (headers, status, code) in rows {
            let answer = send(Method::GET, url.clone(), Some(&token), &headers, None).await;
            assert_eq!(answer.status, status, "{headers:?}: {answer:?}");
            assert_eq!(answer.code.as_deref(), code, "{headers:?}");
        }
    }

    /// The identity layer sits INSIDE the auth layer: an unauthenticated
    /// caller with a stale binding learns nothing about the boot.
    #[tokio::test]
    async fn identity_checks_run_inside_the_auth_layer() {
        let (app, binding) = bound_app(&PRODUCTION_IDENTITY, 19_081);
        let (addr, _stop) = serve(app).await;
        let other_install = install_of(&second_classic_install());
        // THIS product (the auth layer's explicit wrong-product answer does
        // not apply) with a stale boot, and with another install: identity
        // would refuse each 409, so only the layer order decides the answer.
        // Sabotage: put the identity layer outside the auth layer.
        let mut both = with_header(&binding, 3, STALE_BOOT);
        both[1].1 = other_install.clone();
        for stale in [
            with_header(&binding, 3, STALE_BOOT),
            with_header(&binding, 1, &other_install),
            both,
        ] {
            for (method, url, body) in dependent_routes(addr) {
                for token in [None, Some("wrong-token")] {
                    let answer =
                        send(method.clone(), url.clone(), token, &stale, body.clone()).await;
                    assert_eq!(answer.status, 401, "{method} {url}: {answer:?}");
                    assert_eq!(answer.code.as_deref(), Some("lane_auth_required"));
                    let text = answer.body.to_string();
                    assert!(!text.contains("boot"), "{answer:?}");
                    assert!(
                        !text.contains(&binding.install_id) && !text.contains(&binding.boot_id),
                        "{answer:?}"
                    );
                }
            }
        }
    }

    /// An app no boot composed (no slot at all, or an explicit unbound one)
    /// cannot verify identity: it refuses binding queries and bound clients,
    /// still refuses a partial declaration, and serves wire v1.
    #[tokio::test]
    async fn an_unbound_app_refuses_binding_queries_and_bound_clients() {
        let tokens = tokens(&PRODUCTION_IDENTITY);
        let token = claude(&tokens);
        let binding = mint(&PRODUCTION_IDENTITY, &tokens, 19_081);
        let apps = [
            crate::lane_bus::http::routes::<()>(tokens.clone(), None),
            crate::lane_bus::http::routes_bound::<()>(
                tokens.clone(),
                None,
                RuntimeBindingSlot::unbound(),
            ),
        ];
        for app in apps {
            let (addr, _stop) = serve(app).await;
            let read = read_runtime(addr, &token).await;
            assert_eq!(read.code.as_deref(), Some("lane_runtime_unbound"));
            let bind = handshake(
                addr,
                &token,
                json!({"product": PRODUCT_CLASSIC, "schema_epoch": 1}),
            )
            .await;
            assert_eq!(bind.code.as_deref(), Some("lane_runtime_unbound"));
            let url = format!("http://{addr}/v1/lanes/addresses");
            let bound = send(
                Method::GET,
                url.clone(),
                Some(&token),
                &exact_headers(&binding),
                None,
            )
            .await;
            assert_eq!(bound.code.as_deref(), Some("lane_runtime_unbound"));
            let partial = send(
                Method::GET,
                url.clone(),
                Some(&token),
                &exact_headers(&binding)[..1],
                None,
            )
            .await;
            assert_eq!(
                partial.code.as_deref(),
                Some("lane_runtime_binding_invalid")
            );
            let wire_v1 = send(Method::GET, url, Some(&token), &[], None).await;
            assert_eq!(wire_v1.status, 200, "{wire_v1:?}");
        }
    }

    /// Negotiation = requested ∩ offered ∩ authorized, through the real
    /// handlers: the read-only registry credential never negotiates a
    /// message operation, an unknown operation is named as such, and the
    /// message operations are offered exactly while an inbox is installed
    /// (sabotage: hard-code `inbox_available = false` in a handler).
    #[tokio::test]
    async fn negotiation_reflects_the_callers_authority_and_the_installed_inbox() {
        let tokens = tokens(&PRODUCTION_IDENTITY);
        let pool_token = claude(&tokens);
        let asked = json!({
            "product": PRODUCT_CLASSIC,
            "schema_epoch": 1,
            "operations": ["lanes.addresses.read", "lanes.messages.create", "bogus.op"],
        });
        for (probe, inbox) in [(inbox_installed as fn() -> bool, true), (no_inbox, false)] {
            let (app, _) = app_for(&PRODUCTION_IDENTITY, tokens.clone(), 19_081, probe);
            let (addr, _stop) = serve(app).await;
            let pool = handshake(addr, &pool_token, asked.clone()).await;
            assert_eq!(pool.status, 200, "{pool:?}");
            let remote = handshake(addr, REMOTE_KEY, asked.clone()).await;
            assert_eq!(remote.status, 200, "{remote:?}");
            assert_eq!(remote.body["negotiated"], json!(["lanes.addresses.read"]));
            assert_eq!(
                remote.body["unavailable"],
                json!([
                    {"operation": "lanes.messages.create", "reason": "not_authorized"},
                    {"operation": "bogus.op", "reason": "unknown"},
                ])
            );
            if inbox {
                assert_eq!(
                    pool.body["negotiated"],
                    json!(["lanes.addresses.read", "lanes.messages.create"])
                );
                assert_eq!(
                    pool.body["unavailable"],
                    json!([{"operation": "bogus.op", "reason": "unknown"}])
                );
            } else {
                assert_eq!(pool.body["negotiated"], json!(["lanes.addresses.read"]));
                assert_eq!(
                    pool.body["unavailable"],
                    json!([
                        {"operation": "lanes.messages.create", "reason": "not_offered"},
                        {"operation": "bogus.op", "reason": "unknown"},
                    ])
                );
            }
            for answer in [&pool, &remote] {
                assert_eq!(answer.body["operations"], json!(offered(inbox)));
            }
            // The remote key reads the binding too (a read-only credential).
            let read = read_runtime(addr, REMOTE_KEY).await;
            assert_eq!(read.status, 200, "{read:?}");
            assert_eq!(read.body["operations"], json!(offered(inbox)));
        }
    }

    /// Both production router shapes publish and verify exactly the binding
    /// their composition threads in (`bind_control_app`), two compositions
    /// in one process each keep their own boot (no process global), and the
    /// same constructors without a threaded binding are unbound.
    #[tokio::test]
    async fn both_production_router_shapes_serve_the_binding_their_composition_threads_in() {
        let rc = tokens(&RC_IDENTITY);
        let token = claude(&rc);
        let first = Arc::new(mint(&RC_IDENTITY, &rc, 39_081));
        let second = Arc::new(mint(&RC_IDENTITY, &rc, 39_081));
        assert_ne!(first.boot_id, second.boot_id);
        let control = || {
            crate::proxy::create_control_app_with_tokens(
                test_config(),
                crate::state::StateStore::new_empty(),
                &Arc::new(crate::proxy::Runtime::new()),
                &rc,
            )
            .unwrap()
        };
        let combined = crate::proxy::create_app_with_state_and_tokens(
            test_config(),
            crate::state::StateStore::new_empty(),
            None,
            &rc,
        )
        .unwrap()
        .0;
        let (control_addr, _control_stop) = serve(bind_control_app(control(), first.clone())).await;
        let (combined_addr, _combined_stop) =
            serve(bind_control_app(combined, second.clone())).await;
        for (addr, binding) in [(control_addr, &first), (combined_addr, &second)] {
            // The unauthenticated challenge is routed in both shapes and
            // proves this composition's boot.
            let n = nonce();
            let proven = challenge(
                addr,
                json!({"product": PRODUCT_RC, "schema_epoch": 1, "credential": "claude", "nonce": n.as_str()}),
            )
            .await;
            assert_eq!(proven.status, 200, "{proven:?}");
            assert!(proof_matches(
                &edge_proof(token.as_bytes(), &n, PRODUCT_RC, 1, "claude"),
                proven.body["edge_proof"].as_str().unwrap()
            ));
            assert!(proof_matches(
                &binding_proof(token.as_bytes(), &n, &binding.binding_digest),
                proven.body["binding_proof"].as_str().unwrap()
            ));
            let read = read_runtime(addr, &token).await;
            assert_eq!(read.status, 200, "{read:?}");
            assert_eq!(read.body["binding"]["product"], PRODUCT_RC);
            assert_eq!(read.body["binding"]["boot_id"], binding.boot_id.as_str());
            let url = format!("http://{addr}/v1/lanes/addresses");
            let stale = send(
                Method::GET,
                url.clone(),
                Some(&token),
                &with_header(binding, 3, STALE_BOOT),
                None,
            )
            .await;
            assert_eq!(stale.code.as_deref(), Some("lane_runtime_boot_mismatch"));
            let exact = send(
                Method::GET,
                url,
                Some(&token),
                &exact_headers(binding),
                None,
            )
            .await;
            assert_eq!(exact.status, 200, "{exact:?}");
        }
        let (bare_addr, _bare_stop) = serve(control()).await;
        let bare = read_runtime(bare_addr, &token).await;
        assert_eq!(bare.code.as_deref(), Some("lane_runtime_unbound"));
    }

    /// `edge_runtime::serve` — the one composition classic and RC both run —
    /// mints the binding from the boot's DECLARED identity and version (not
    /// a port, not a constant product) as a local, and threads it into the
    /// control app it builds before that app is served; no production code
    /// keeps a process-wide binding.
    #[test]
    fn serve_threads_its_own_binding_into_the_control_app_it_builds() {
        let edge = include_str!("../edge_runtime.rs");
        let serve_body = compact(
            edge.split_once("pub async fn serve(boot: EdgeBoot)")
                .expect("serve exists")
                .1,
        );
        let mint = "letruntime_binding=std::sync::Arc::new(crate::lane_bus::identity::RuntimeBinding::mint(identity,product_version,&managed_local_tokens,&crate::lane_bus::identity::HostFacts::observe(),control_port,";
        let minted = serve_body
            .find(mint)
            .expect("serve mints a local binding from the boot identity and version");
        // The mint is fallible: it runs before any owner exists, so a refusal
        // never strands the Reserved Capacity authority or its worker outside
        // the DEF-321 ordered cleanup (sabotage: move it below the worker).
        let reserved = serve_body
            .find("open_reserved_capacity_for_serve(")
            .expect("serve opens the Reserved Capacity authority");
        let worker = serve_body
            .find("ReservedCapacityMaintenanceWorker::start(")
            .expect("serve starts the Reserved Capacity worker");
        assert!(
            minted < reserved && reserved < worker,
            "mint ({minted}) < reserved open ({reserved}) < worker ({worker})"
        );
        let built = serve_body
            .find("create_control_app_with_tokens(")
            .expect("serve builds the control app");
        let bound = serve_body
            .find("letcontrol_app=crate::lane_bus::identity::bind_control_app(control_app,runtime_binding);")
            .expect("serve threads its binding into the control app");
        let served = serve_body
            .find("request_lifecycle::serve(control_listener,control_app,")
            .expect("serve serves the control app");
        assert!(
            minted < built && built < bound && bound < served,
            "mint ({minted}) < build ({built}) < bind ({bound}) < serve ({served})"
        );
        assert_eq!(serve_body.matches("RuntimeBinding::mint(").count(), 1);
        assert_eq!(serve_body.matches("bind_control_app(").count(), 1);
        let production = include_str!("identity.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        for line in production.lines().map(str::trim_start) {
            assert!(
                !line.starts_with("static ") && !line.starts_with("pub static "),
                "a process-global binding slot is back: {line}"
            );
        }
    }

    /// Every identity refusal is a registered, non-429 lane-bus refusal in
    /// the ROOT registry (`src/refusal_taxonomy.rs`), not only in the module
    /// table.
    #[test]
    fn every_identity_refusal_is_registered_in_the_root_registry() {
        // rustfmt may split a row over several lines with a trailing comma;
        // compare the tuple's three fields, not its layout.
        let registry = compact(include_str!("../refusal_taxonomy.rs")).replace(",)", ")");
        let codes: Vec<&str> = REFUSALS.iter().map(|site| site.code).collect();
        assert_eq!(
            codes,
            vec![
                "lane_runtime_binding_invalid",
                "lane_runtime_product_mismatch",
                "lane_runtime_install_mismatch",
                "lane_runtime_schema_mismatch",
                "lane_runtime_boot_mismatch",
                "lane_runtime_unbound",
            ]
        );
        for site in REFUSALS {
            assert_ne!(site.status, 429, "{site:?}");
            assert_eq!(site.file, "src/lane_bus/identity.rs");
            let row = format!("({},\"{}\",\"{}\")", site.status, site.code, site.file);
            assert!(
                registry.contains(&row),
                "{row} is not in REGISTERED_LANE_BUS_REFUSALS"
            );
        }
    }
}
