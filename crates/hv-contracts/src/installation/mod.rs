//! Installation contracts (HV-INST-01).
//!
//! The documents the installer, the activation adapter and `hyper doctor`
//! exchange, as pure types: the signed release catalog ([`ReleaseSet`]), the
//! protected trust policy ([`TrustPolicy`]), control-owned desired state for
//! enrolled machines ([`InstallationPolicy`]), local desired state for
//! unenrolled installs ([`LocalInstallation`]), the bootstrap bindings
//! ([`Bootstrap`], [`NodeBootstrap`]), the host-owned activation record
//! ([`ActivationReceipt`]), the doctor report ([`DoctorReport`], `doctor/1`)
//! and what `hyper setup` reports ([`SetupOutcome`]). The owner migration
//! contract (`hypervibe.migration/1`, installer gate 3) is in [`migration`].
//! The service's bootstrap record (`hypervibe.service-bootstrap/1`), which
//! server setup writes and the service and the inference migration read, is
//! in [`service_bootstrap`].
//! What a serving engine states about itself for the installer
//! (`rocket.engine-fact/1`), which the engine writes beside its run record
//! and an update reads before it stages anything, is in [`engine_fact`].
//!
//! Sources: `docs/operations/setup-and-profiles.md`,
//! `docs/operations/installation-experience.md` and the examples under
//! `docs/operations/examples/`, which the tests parse.
//!
//! Rules the types carry:
//!
//! - Every document names its schema; another schema is refused.
//! - The proposals still hold placeholders containing [`UNRESOLVED`]. A
//!   document with any placeholder parses and passes its structural
//!   [`Document::check`], but [`Document::check_resolved`] refuses it, and
//!   with it activation and any claim of usable state. An example is not a
//!   published release.
//! - Unknown fields are refused, so a misspelt safety field never parses as
//!   absent.
//! - The structural checks hold the safety model:
//!   - one fenced activation owner per root, with its journal and recovery
//!     outside the replaced generation;
//!   - no upgrade of unrequested roles (A18);
//!   - disconnection never creates authority (A02);
//!   - local desired state is written only by `hyper setup` (D4);
//!   - artifact state declarations use the installed path vocabulary (L24 A01);
//!     gate 3 checks them against the set's state owners.
//!
//! OD-65 selects Minisign signatures and root-certified release keys. The types
//! hold certificate payloads and signatures; the runtime verifies cryptography.
//! An internal release set can remain unsigned. Every signing field then holds
//! [`UNSIGNED`], and it carries no [`Publication`] envelope.
//! [`ReleaseSet::check_unsigned`] checks that route
//! (`docs/operations/release-packaging.md`). The crate does no I/O.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

pub mod config_refusal;
pub mod engine_fact;
pub mod engine_run;
pub mod enrollment;
pub mod home;
pub mod migration;
pub mod readiness;
pub mod service_bootstrap;
pub mod service_refusal;
pub mod version;

use migration::MigrationResultKind;

use crate::identity::SigningPurpose;
use crate::model::WireEnum as _;

/// The marker every open proposal value contains.
pub const UNRESOLVED: &str = "UNRESOLVED";

/// What every [`ReleaseSigning`] field holds in an unsigned release set. It
/// records that no signature exists and is never one: a signature-verifying
/// installer refuses it, and an unsigned set is trusted only through a
/// manifest digest pinned out of band (`docs/operations/release-packaging.md`).
pub const UNSIGNED: &str = NONE;

/// States an absence and is never a placeholder. [`UNSIGNED`] is the same
/// word, so every stated absence has one spelling.
pub const NONE: &str = "none";

/// The prefix of an artifact digest: `sha256:` and 64 lowercase hex digits.
pub const SHA256_DIGEST_PREFIX: &str = "sha256:";

pub const RELEASE_SET_SCHEMA: &str = "hypervibe.release-set/1";
pub const TRUST_POLICY_SCHEMA: &str = "hypervibe.trust-policy/1";
pub const INSTALLATION_POLICY_SCHEMA: &str = "hypervibe.installation-policy/1";
pub const LOCAL_INSTALLATION_SCHEMA: &str = "hypervibe.local-installation/1";
pub const BOOTSTRAP_SCHEMA: &str = "hypervibe.bootstrap/1";
pub const NODE_BOOTSTRAP_SCHEMA: &str = "hypervibe.node-bootstrap/1";
pub const ACTIVATION_RECEIPT_SCHEMA: &str = "hypervibe.activation-receipt/1";
pub const DOCTOR_SCHEMA: &str = "hypervibe.doctor/1";

/// The only writer of [`LocalInstallation`] (decision D4).
pub const LOCAL_INSTALLATION_WRITER: &str = "hyper setup";

/// Why a document is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContractError {
    #[error("{document}: schema is {found:?}, expected {expected}")]
    Schema {
        document: &'static str,
        expected: &'static str,
        found: String,
    },
    #[error("{document}: {} unresolved values block it (first at {})", .paths.len(), .paths.first().map_or("", String::as_str))]
    Unresolved {
        document: &'static str,
        /// JSON-pointer paths of unresolved values or required evidence stated absent.
        paths: Vec<String>,
    },
    #[error("{document}: {detail}")]
    Invalid {
        document: &'static str,
        detail: String,
    },
}

/// A versioned installation document.
pub trait Document: Serialize {
    /// The document's name in errors.
    const NAME: &'static str;
    /// The schema it must name.
    const SCHEMA: &'static str;

    fn schema(&self) -> &str;

    /// Rules that hold even for a proposal with open values.
    fn check_structure(&self) -> Result<(), ContractError> {
        Ok(())
    }

    /// The schema, then [`check_structure`](Self::check_structure).
    fn check(&self) -> Result<(), ContractError> {
        if self.schema() != Self::SCHEMA {
            return Err(ContractError::Schema {
                document: Self::NAME,
                expected: Self::SCHEMA,
                found: self.schema().to_owned(),
            });
        }
        self.check_structure()
    }

    /// Every JSON-pointer path whose string value holds [`UNRESOLVED`].
    fn unresolved(&self) -> Vec<String> {
        let mut paths = Vec::new();
        match serde_json::to_value(self) {
            Ok(value) => collect_unresolved(&value, String::new(), &mut paths),
            Err(_) => paths.push(String::new()),
        }
        paths
    }

    /// [`check`](Self::check), and no open value anywhere: what activation,
    /// publication and a usable claim require.
    fn check_resolved(&self) -> Result<(), ContractError> {
        self.check()?;
        let paths = self.unresolved();
        if paths.is_empty() {
            Ok(())
        } else {
            Err(ContractError::Unresolved {
                document: Self::NAME,
                paths,
            })
        }
    }
}

fn collect_unresolved(value: &Value, path: String, out: &mut Vec<String>) {
    match value {
        Value::String(text) if text.contains(UNRESOLVED) => out.push(path),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_unresolved(item, format!("{path}/{index}"), out);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                let key = key.replace('~', "~0").replace('/', "~1");
                collect_unresolved(item, format!("{path}/{key}"), out);
            }
        }
        _ => {}
    }
}

fn invalid(document: &'static str, detail: impl Into<String>) -> ContractError {
    ContractError::Invalid {
        document,
        detail: detail.into(),
    }
}

fn unique<'a>(
    document: &'static str,
    what: &str,
    keys: impl IntoIterator<Item = &'a str>,
) -> Result<(), ContractError> {
    let mut seen = BTreeSet::new();
    for key in keys {
        if !seen.insert(key) {
            return Err(invalid(document, format!("{what} {key:?} appears twice")));
        }
    }
    Ok(())
}

/// Where an installation lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallationScope {
    User,
    System,
}

// ---------------------------------------------------------------- ReleaseSet

/// The immutable release catalog (`hypervibe.release-set/1`). Its signature
/// is checked only on the signed route; the v1 internal route takes an
/// unsigned set (`check_unsigned`, decision D1 open). It binds
/// exact artifact digests, build features, platforms, dependency contracts,
/// migrations and qualification references. A catalog never requires every
/// listed role to run on every installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSet {
    pub schema: String,
    pub id: String,
    pub provenance: String,
    pub qualification: String,
    pub deployment_profiles: Vec<String>,
    pub signing: ReleaseSigning,
    /// The detached envelope. It is excluded from the signed payload
    /// ([`ReleaseSet::signed_payload`]); a manifest never hashes its own digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication: Option<Publication>,
    pub compatibility: Compatibility,
    #[serde(default)]
    pub peer_contracts: Vec<PeerContract>,
    /// The exact artifact closure selected for each offered deployment profile.
    #[serde(default)]
    pub closures: Vec<Closure>,
    /// External artifacts are described here before a concrete row is offered.
    /// The first J13 set keeps this list empty while the GraphLake licence is held.
    #[serde(default)]
    pub external_artifacts: Vec<ExternalArtifact>,
    pub artifacts: Vec<Artifact>,
    #[serde(default)]
    pub state_owners: Vec<StateOwner>,
    /// The product settings layer each listed profile's processes read
    /// (`hypervibe.release-set/1` revision 3, S6). Omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settings_layers: Vec<SettingsLayer>,
    /// What the program that installs this set must know how to do, each by
    /// one word (`hypervibe.release-set/1` revision 5). Omitted when empty.
    ///
    /// A set names a word when installing it takes a step that an older
    /// installing program does not have. A program from before this member
    /// refuses the set, because the document denies unknown members. A
    /// program that knows the member refuses a word it does not know
    /// ([`ReleaseSet::installer_needs_unknown`]) before it stages anything.
    /// The words carry no order and are no version: each names one ability.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installer_needs: Vec<String>,
}

/// The installer need of a set whose activation moves a store from one
/// owner to another by a cutover step ([`ReleaseSet::installer_needs`]).
pub const INSTALLER_NEED_STORE_CUTOVER: &str = "store-cutover";

/// The most bytes of an installer need's word.
pub const INSTALLER_NEED_MAX_BYTES: usize = 64;

/// Whether `word` has the form of an installer need: lower-case letters,
/// digits and single hyphens between them, at most
/// [`INSTALLER_NEED_MAX_BYTES`] bytes. The form says nothing of whether a
/// program knows the word.
pub fn is_installer_need(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= INSTALLER_NEED_MAX_BYTES
        && word.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// The folder, beside a release manifest and inside a generation, that holds
/// the shipped settings layers.
pub const SETTINGS_LAYER_DIR: &str = "settings";

/// The schema of a shipped settings layer document.
pub const SETTINGS_LAYER_SCHEMA: &str = "hypervibe.settings-layer/1";

/// One shipped product settings layer of a release set (revision 3, S6). Setup
/// stages the installed profile's file into its generation, where Rocket!'s
/// loader reads it as `current/settings/<deployment_profile>.layer.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsLayer {
    /// One of the set's `deployment_profiles`, listed once.
    pub deployment_profile: String,
    /// Relative to the manifest's folder: exactly
    /// [`SettingsLayer::file_for`] of the profile.
    pub file: String,
    /// `sha256:` and 64 lowercase hex digits of the file's bytes.
    pub digest: String,
}

impl SettingsLayer {
    /// The one file name a profile's layer may have.
    pub fn file_for(deployment_profile: &str) -> String {
        format!("{SETTINGS_LAYER_DIR}/{deployment_profile}.layer.json")
    }
}

/// A shipped settings layer document (`hypervibe.settings-layer/1`): the
/// envelope the release check and Rocket!'s loader read. `values` maps a
/// setting key to its plain JSON value; whether a key is registered, allowed
/// at the product scope and in range is the loader's settings book's check,
/// not this type's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsLayerDocument {
    pub schema: String,
    pub scope: String,
    pub subject: String,
    pub revision: u64,
    pub values: BTreeMap<String, Value>,
}

impl SettingsLayerDocument {
    /// The envelope of `deployment_profile`'s shipped product layer: the
    /// schema, scope `product`, the profile as its subject, a revision of at
    /// least 1, and keys in the setting-key grammar.
    pub fn check_for(&self, deployment_profile: &str) -> Result<(), String> {
        if self.schema != SETTINGS_LAYER_SCHEMA {
            return Err(format!(
                "settings layer schema {:?} is not {SETTINGS_LAYER_SCHEMA:?}",
                self.schema
            ));
        }
        if self.scope != "product" {
            return Err(format!(
                "settings layer scope {:?} is not \"product\"",
                self.scope
            ));
        }
        if self.subject != deployment_profile {
            return Err(format!(
                "settings layer subject {:?} is not the profile {deployment_profile:?}",
                self.subject
            ));
        }
        if self.revision == 0 {
            return Err(
                "settings layer revision 0 is not a revision; a layer's revisions start at 1"
                    .to_owned(),
            );
        }
        for key in self.values.keys() {
            crate::settings::SettingKey::parse(key)
                .map_err(|e| format!("settings layer key {key:?} is not a setting key: {e}"))?;
        }
        Ok(())
    }
}

/// `bytes`' sha256 in the manifest's spelling: `sha256:` and 64 lowercase hex
/// digits.
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!(
        "{SHA256_DIGEST_PREFIX}{}",
        hex::encode(Sha256::digest(bytes))
    )
}

/// Check a shipped layer's `bytes` against its entry: they match `layer`'s
/// digest and decode as the profile's layer envelope. Pure (the crate does
/// no I/O): the release recipe (`release_set_check`) and the stager read the
/// file beside the manifest and pass its bytes, so a malformed layer fails at
/// the cut, not at install.
pub fn check_settings_layer(
    layer: &SettingsLayer,
    bytes: &[u8],
) -> Result<SettingsLayerDocument, String> {
    let digest = sha256_digest(bytes);
    if digest != layer.digest {
        return Err(format!(
            "{}: digest {digest} is not the pinned {}",
            layer.file, layer.digest
        ));
    }
    let document: SettingsLayerDocument =
        serde_json::from_slice(bytes).map_err(|e| format!("{}: {e}", layer.file))?;
    document
        .check_for(&layer.deployment_profile)
        .map_err(|e| format!("{}: {e}", layer.file))?;
    Ok(document)
}

/// Signed fields that name the signer and validity window. A key reference
/// cannot trust itself: trust comes from the installation's [`TrustPolicy`].
/// An unsigned set holds [`UNSIGNED`] in every field
/// ([`ReleaseSigning::unsigned`]); a partly unsigned table is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSigning {
    pub signer_key: String,
    pub format: String,
    pub canonicalization: String,
    pub issued_at: String,
    pub expires_at: String,
    /// Compared with [`TrustPolicy::minimum_security_generation`]; an old
    /// valid signature below the floor is refused.
    pub security_generation: String,
}

impl ReleaseSigning {
    /// The signing table of an unsigned release set: every field [`UNSIGNED`].
    pub fn unsigned() -> Self {
        ReleaseSigning {
            signer_key: UNSIGNED.to_owned(),
            format: UNSIGNED.to_owned(),
            canonicalization: UNSIGNED.to_owned(),
            issued_at: UNSIGNED.to_owned(),
            expires_at: UNSIGNED.to_owned(),
            security_generation: UNSIGNED.to_owned(),
        }
    }

    /// Whether every field holds [`UNSIGNED`].
    pub fn is_unsigned(&self) -> bool {
        self.fields().iter().all(|field| *field == UNSIGNED)
    }

    fn fields(&self) -> [&str; 6] {
        [
            &self.signer_key,
            &self.format,
            &self.canonicalization,
            &self.issued_at,
            &self.expires_at,
            &self.security_generation,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub payload_digest: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compatibility {
    pub qualified_peer_matrix: String,
    pub dependency_contracts: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerContract {
    pub caller_role: String,
    pub callee_role: String,
    pub protocol: String,
    pub caller_versions: String,
    pub callee_versions: String,
    #[serde(default)]
    pub required_capabilities: Vec<String>,
    pub qualification: String,
}

/// The artifacts a deployment profile stages together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Closure {
    pub deployment_profile: String,
    pub artifacts: Vec<String>,
    pub basis: String,
}

/// One entry a reader found in a published artifact folder
/// (`RELEASE_LOCATION/<release id>/artifacts/`), as it measured it. The crate
/// does no I/O: `release_set_check --published` lists the folder and passes
/// every entry to [`ReleaseSet::check_published_folder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderEntry {
    /// The entry's own name, with no folder part.
    pub name: String,
    /// The byte length and the `sha256:<hex>` digest of a regular file's
    /// bytes. `None` for an entry that is no regular file (a folder, a link).
    pub file: Option<(u64, String)>,
}

/// The name an artifact with `digest` is published and staged under
/// (`sha256-<hex>`), or `None` when the digest lacks its prefix.
pub fn artifact_file_name(digest: &str) -> Option<String> {
    digest
        .strip_prefix(SHA256_DIGEST_PREFIX)
        .map(|hex| format!("sha256-{hex}"))
}

/// Shape of an external artifact carried by a release set.
///
/// J13 records the shape in `/1`; the first set leaves the list empty until
/// the GraphLake licence and published artifact are available.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalArtifact {
    pub id: String,
    pub source_repository: String,
    pub client: String,
    pub protocol: String,
    pub provider: String,
    pub schema_revision: String,
    pub projector_revision: String,
    pub resource_profile: String,
    pub retention_profile: String,
}

/// One built unit, identified by its exact digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub id: String,
    pub component: String,
    /// The executable a person runs (`hyper`), when the artifact has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_executable: Option<String>,
    /// The runtime role the artifact serves (`hv-node`), when it serves one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// A helper executable a root runs from `$HYPER_HOME/libexec/`, such as
    /// `throttle-rc` (A43), when the artifact is one. An artifact names at
    /// most one of `public_executable`, `role` and `helper`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helper: Option<String>,
    pub target: String,
    pub digest: String,
    /// The byte length of the artifact, when recorded by a release producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub source_revision: String,
    #[serde(default)]
    pub build_features: Vec<String>,
    pub platform_requirements: String,
    pub provenance: String,
    /// The purposes Throttle's local signer admits this executable for
    /// (decision A48): the signer identifies a caller by its executable's
    /// digest and admits a purpose only when the artifact with that digest
    /// lists it. Empty, the default, admits the artifact for none. Each
    /// purpose appears once, and only an executable (one with a
    /// `public_executable`, a `role` or a `helper`) may list any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signer_purposes: Vec<SigningPurpose>,
    /// Whether the artifact keeps state of its own. A stateful artifact's
    /// stores are named in the set's `state_owners`; an empty `state_owners`
    /// list is valid only when every artifact is stateless (L24 A01). The
    /// release job (J13) declares it. Absent on sets built before the
    /// declaration: a rollback refuses them, as it refuses a stateful
    /// artifact that no `state_owners` entry names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ArtifactState>,
}

impl Artifact {
    /// The name the artifact is staged under in a generation's `bin/`: its
    /// public executable, else its role.
    pub fn staged_name(&self) -> Option<&str> {
        self.public_executable.as_deref().or(self.role.as_deref())
    }
}

/// One artifact a generation staged, as its pinned manifest declares it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedArtifact {
    /// The artifact's id in the set.
    pub id: String,
    /// The runtime role it serves, when it serves one.
    pub role: Option<String>,
    /// `sha256:<64 lowercase hex>`: staging refuses a copy whose bytes do
    /// not hash to it, so it is the digest of the file in `bin/`.
    pub digest: String,
}

/// The artifacts a generation staged: those of `profile`'s closure in the
/// generation's pinned manifest ([`ReleaseSet::closure_artifacts`]) whose
/// staged name is among `bin_files`. No I/O: the caller reads the manifest's
/// bytes and lists the regular files of the generation's `bin/` (by
/// `symlink_metadata`, so a symbolic link is never listed). A `bin/` file no
/// artifact of the closure names is never in the answer. The installation
/// inventory and the device socket's relay admission both read a generation
/// through this, so they cannot disagree.
///
/// # Errors
///
/// Why the bytes are not a release set.
pub fn staged_artifacts(
    manifest: &[u8],
    profile: Option<&str>,
    bin_files: &BTreeSet<String>,
) -> Result<Vec<StagedArtifact>, String> {
    let set: ReleaseSet = serde_json::from_slice(manifest)
        .map_err(|error| format!("the generation's manifest is not a release set: {error}"))?;
    Ok(set
        .closure_artifacts(profile)
        .filter(|artifact| {
            artifact
                .staged_name()
                .is_some_and(|name| bin_files.contains(name))
        })
        .map(|artifact| StagedArtifact {
            id: artifact.id.clone(),
            role: artifact.role.clone(),
            digest: artifact.digest.clone(),
        })
        .collect())
}

/// Whether an artifact keeps state of its own ([`Artifact::state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactState {
    /// It owns a store, which a `state_owners` entry names.
    Stateful,
    /// It keeps no state across runs.
    Stateless,
}

crate::model::wire_enum! {
    /// How rollback treats a store. Unknown wire values are refused.
    #[derive(Default)]
    pub enum StoreClass {
        /// Ask the owner's compatibility contract and fence its writer.
        #[default]
        Authoritative = "authoritative",
        /// Discard the projection. The owner rebuilds it within its bound.
        Derived = "derived",
        /// Discard the store. The owner records the loss on next use.
        Disposable = "disposable",
    }
}

/// A store and the migration that moves it to this release. Only the owning
/// role mutates its store; the installer never writes owner SQL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateOwner {
    pub owner: String,
    pub store: String,
    pub reader_schema_range: String,
    /// Whether this release's reader also reads the store ahead of its range
    /// by `expand` steps only. The activation owner passes it to the owner's
    /// `migration compat` (`ReaderRange`). Absent is false.
    #[serde(default)]
    pub reader_tolerates_expand_ahead: bool,
    /// The highest migration version of this store's chain that this
    /// release's writer applies, as a decimal number.
    pub writer_schema: String,
    pub migration: String,
    pub migration_digest: String,
    pub preconditions: String,
    pub recovery_reader: String,
    pub rollback_contract: String,
    /// Absent declarations keep the authoritative compatibility and fencing rules.
    #[serde(default)]
    pub store_class: StoreClass,
    /// The migration introducing the owner's epoch record. Additive to /1.
    /// Absence means unknown. A present null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub owner_epoch_schema: Option<u64>,
    /// The state directory under the managed machine root. Rocket!'s local
    /// stores use `rocket`, even when the owner id is `hv-agent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
    /// The deployment profiles whose installs hold this store
    /// (`hypervibe.release-set/1` revision 2, BEY-8427). Absence means every
    /// profile, the meaning every earlier row keeps. When present it is a
    /// non-empty list of distinct profiles, each one of the set's own
    /// `deployment_profiles`. A present null is refused. Setup's owner
    /// composer and rollback's gate 3 ask a row only when the installed
    /// profile is in it ([`StateOwner::applies_to`]).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub deployment_profiles: Option<Vec<String>>,
}

impl StateOwner {
    /// Whether an install of `profile` holds this owner's store: true when
    /// the row names no profiles, or names `profile`.
    pub fn applies_to(&self, profile: &str) -> bool {
        self.deployment_profiles
            .as_ref()
            .is_none_or(|profiles| profiles.iter().any(|p| p == profile))
    }
}

impl ReleaseSet {
    /// The content the signature covers: everything except the detached
    /// [`Publication`] envelope. Its canonical byte form is decision D1.
    pub fn signed_payload(&self) -> ReleaseSet {
        ReleaseSet {
            publication: None,
            ..self.clone()
        }
    }

    /// The installer needs of this set that are not in `known`, in the
    /// set's order: what an installing program that knows `known` cannot do
    /// for this set. Empty means the program can install it.
    pub fn installer_needs_unknown<'a>(&'a self, known: &[&str]) -> Vec<&'a str> {
        self.installer_needs
            .iter()
            .map(String::as_str)
            .filter(|need| !known.contains(need))
            .collect()
    }

    /// The artifacts `profile`'s closure installs: the set's closure for the
    /// profile, or every artifact when the profile is unknown or the set has
    /// no closure for it (the stager's fail-closed fallback).
    pub fn closure_artifacts<'a>(
        &'a self,
        profile: Option<&str>,
    ) -> impl Iterator<Item = &'a Artifact> + 'a {
        let closure = profile.and_then(|name| self.closure(name));
        self.artifacts.iter().filter(move |artifact| {
            closure.is_none_or(|closure| closure.artifacts.contains(&artifact.id))
        })
    }

    /// Return the closure selected for `deployment_profile`, if one is
    /// declared by this set.
    pub fn closure(&self, deployment_profile: &str) -> Option<&Closure> {
        self.closures
            .iter()
            .find(|closure| closure.deployment_profile == deployment_profile)
    }

    /// Digest the closure's sorted `<artifact id> <digest>` lines.
    pub fn closure_digest(&self, deployment_profile: &str) -> Option<String> {
        let closure = self.closure(deployment_profile)?;
        let by_id = self
            .artifacts
            .iter()
            .map(|artifact| (artifact.id.as_str(), artifact.digest.as_str()))
            .collect::<BTreeMap<_, _>>();
        let mut lines = closure
            .artifacts
            .iter()
            .map(|id| by_id.get(id.as_str()).map(|digest| (id.as_str(), *digest)))
            .collect::<Option<Vec<_>>>()?;
        lines.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let bytes = lines
            .into_iter()
            .map(|(id, digest)| format!("{id} {digest}\n"))
            .collect::<String>();
        Some(format!(
            "{SHA256_DIGEST_PREFIX}{}",
            hex::encode(Sha256::digest(bytes))
        ))
    }

    /// The rule for an artifact folder published for ONE deployment profile
    /// (`docs/operations/release-packaging.md`, "Publication"). A set is
    /// written once with every closure; the publishing step leaves out the
    /// files the offered profile's closure does not name. `entries` is the
    /// folder's whole listing. The folder is accepted, with the number of
    /// files the closure names, when every artifact of the closure has its
    /// file there, a regular file of the manifest's size and digest, and the
    /// folder holds nothing else. It is refused by name otherwise: a closure
    /// file that is missing or differs, the file of an artifact outside the
    /// closure, an entry no artifact of the set names, an entry that is no
    /// regular file, a name listed twice. Two artifacts with one digest share
    /// a file, which is outside the closure only when no artifact of the
    /// closure names it. The rule reads what it is given: the caller runs
    /// [`check_unsigned`](Self::check_unsigned) first.
    pub fn check_published_folder(
        &self,
        deployment_profile: &str,
        entries: &[FolderEntry],
    ) -> Result<usize, String> {
        let closure = self.closure(deployment_profile).ok_or_else(|| {
            format!(
                "the set declares no closure for {deployment_profile}: nothing is published for it"
            )
        })?;
        let mut found = BTreeMap::new();
        for entry in entries {
            if found.insert(entry.name.as_str(), entry).is_some() {
                return Err(format!(
                    "{}: the folder's listing names it twice",
                    entry.name
                ));
            }
        }
        for id in &closure.artifacts {
            if !self.artifacts.iter().any(|artifact| &artifact.id == id) {
                return Err(format!(
                    "{id}: {deployment_profile}'s closure names it and the set carries no such artifact"
                ));
            }
        }
        let mut wanted = BTreeSet::new();
        for artifact in self
            .artifacts
            .iter()
            .filter(|artifact| closure.artifacts.contains(&artifact.id))
        {
            let name = artifact_file_name(&artifact.digest)
                .ok_or_else(|| format!("{}: digest without its prefix", artifact.id))?;
            let entry = found
                .get(name.as_str())
                .ok_or_else(|| format!("{}: its file {name} is not in the folder", artifact.id))?;
            let Some((size, digest)) = &entry.file else {
                return Err(format!(
                    "{}: {name} is in the folder and is no regular file",
                    artifact.id
                ));
            };
            if let Some(named) = artifact.size
                && *size != named
            {
                return Err(format!(
                    "{}: {name} is {size} bytes, the manifest names {named}",
                    artifact.id
                ));
            }
            if *digest != artifact.digest {
                return Err(format!(
                    "{}: {name} has the digest {digest}, the manifest names {}",
                    artifact.id, artifact.digest
                ));
            }
            wanted.insert(name);
        }
        for name in found.keys() {
            if wanted.contains(*name) {
                continue;
            }
            let outside = self
                .artifacts
                .iter()
                .find(|artifact| artifact_file_name(&artifact.digest).as_deref() == Some(*name));
            return Err(match outside {
                Some(artifact) => format!(
                    "{}: its file {name} is in the folder and the artifact is outside {deployment_profile}'s closure",
                    artifact.id
                ),
                None => format!("{name}: it is in the folder and no artifact of the set names it"),
            });
        }
        Ok(wanted.len())
    }

    /// The check for an unsigned release set, which v1 installs only through
    /// a manifest digest pinned out of band (`docs/operations/release-packaging.md`):
    /// [`check_resolved`](Document::check_resolved), every signing field
    /// [`UNSIGNED`], and every artifact naming a sha256 digest and a full Git
    /// commit. Passing it is not trust. A signature-verifying installer still
    /// refuses every unsigned set.
    pub fn check_unsigned(&self) -> Result<(), ContractError> {
        self.check_resolved()?;
        if !self.signing.is_unsigned() {
            return Err(invalid(
                Self::NAME,
                format!(
                    "its signing table is not unsigned (every field {UNSIGNED:?}); a signed set is verified against the trust policy instead"
                ),
            ));
        }
        for artifact in &self.artifacts {
            if !is_sha256_digest(&artifact.digest) {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "artifact {:?}: digest {:?} is not {SHA256_DIGEST_PREFIX} and 64 lowercase hex digits",
                        artifact.id, artifact.digest
                    ),
                ));
            }
            if !is_git_commit(&artifact.source_revision) {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "artifact {:?}: source revision {:?} is not a full Git commit id",
                        artifact.id, artifact.source_revision
                    ),
                ));
            }
        }
        for layer in &self.settings_layers {
            if !is_sha256_digest(&layer.digest) {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "settings layer of {}: digest {:?} is not {SHA256_DIGEST_PREFIX} and 64 lowercase hex digits",
                        layer.deployment_profile, layer.digest
                    ),
                ));
            }
        }
        Ok(())
    }
}

fn is_lower_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `sha256:` and 64 lowercase hex digits.
fn is_sha256_digest(text: &str) -> bool {
    text.strip_prefix(SHA256_DIGEST_PREFIX)
        .is_some_and(|hex| is_lower_hex(hex, 64))
}

/// A full SHA-1 (40) or SHA-256 (64) Git object id in lowercase hex.
fn is_git_commit(text: &str) -> bool {
    is_lower_hex(text, 40) || is_lower_hex(text, 64)
}

impl Document for ReleaseSet {
    const NAME: &'static str = "release set";
    const SCHEMA: &'static str = RELEASE_SET_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        if self.artifacts.is_empty() {
            return Err(invalid(Self::NAME, "it names no artifact"));
        }
        if self.deployment_profiles.is_empty() {
            return Err(invalid(Self::NAME, "it names no deployment profile"));
        }
        // Unsigned is all or nothing, and an unsigned set holds no signature.
        let fields = self.signing.fields();
        if fields.contains(&UNSIGNED) {
            if !self.signing.is_unsigned() {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "an unsigned release set holds {UNSIGNED:?} in every signing field, not some"
                    ),
                ));
            }
            if self.publication.is_some() {
                return Err(invalid(
                    Self::NAME,
                    "an unsigned release set carries no publication envelope",
                ));
            }
        }
        unique(
            Self::NAME,
            "artifact id",
            self.artifacts.iter().map(|a| a.id.as_str()),
        )?;
        unique(
            Self::NAME,
            "closure deployment profile",
            self.closures
                .iter()
                .map(|closure| closure.deployment_profile.as_str()),
        )?;
        let artifact_ids = self
            .artifacts
            .iter()
            .map(|artifact| artifact.id.as_str())
            .collect::<BTreeSet<_>>();
        for closure in &self.closures {
            if !self
                .deployment_profiles
                .iter()
                .any(|profile| profile == &closure.deployment_profile)
            {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "closure {} is not for an offered deployment profile",
                        closure.deployment_profile
                    ),
                ));
            }
            if closure.artifacts.is_empty() {
                return Err(invalid(
                    Self::NAME,
                    format!("closure {} names no artifact", closure.deployment_profile),
                ));
            }
            unique(
                Self::NAME,
                &format!("artifact in closure {}", closure.deployment_profile),
                closure.artifacts.iter().map(String::as_str),
            )?;
            let mut names = BTreeSet::new();
            for id in &closure.artifacts {
                if !artifact_ids.contains(id.as_str()) {
                    return Err(invalid(
                        Self::NAME,
                        format!(
                            "closure {} names artifact {} that is not in the set",
                            closure.deployment_profile, id
                        ),
                    ));
                }
                let artifact = self
                    .artifacts
                    .iter()
                    .find(|artifact| artifact.id == *id)
                    .expect("artifact id checked above");
                let name = artifact
                    .public_executable
                    .as_deref()
                    .or(artifact.role.as_deref())
                    .or(artifact.helper.as_deref());
                if let Some(name) = name
                    && !names.insert(name)
                {
                    return Err(invalid(
                        Self::NAME,
                        format!(
                            "closure {} names more than one artifact for executable {}",
                            closure.deployment_profile, name
                        ),
                    ));
                }
            }
        }
        unique(
            Self::NAME,
            "external artifact id",
            self.external_artifacts
                .iter()
                .map(|artifact| artifact.id.as_str()),
        )?;
        for artifact in &self.artifacts {
            let kinds = [
                artifact.public_executable.is_some(),
                artifact.role.is_some(),
                artifact.helper.is_some(),
            ]
            .into_iter()
            .filter(|named| *named)
            .count();
            if kinds > 1 {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "artifact {} names more than one of public_executable, role and helper",
                        artifact.id
                    ),
                ));
            }
            if artifact.signer_purposes.is_empty() {
                continue;
            }
            if kinds == 0 {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "artifact {} lists signer purposes but is no executable (no public_executable, role or helper)",
                        artifact.id
                    ),
                ));
            }
            let words: Vec<&str> = artifact
                .signer_purposes
                .iter()
                .map(|purpose| purpose.wire())
                .collect();
            unique(
                Self::NAME,
                &format!("signer purpose of artifact {}", artifact.id),
                words,
            )?;
        }
        let stores: Vec<String> = self
            .state_owners
            .iter()
            .map(|s| format!("{}/{}", s.owner, s.store))
            .collect();
        unique(Self::NAME, "state owner", stores.iter().map(String::as_str))?;
        for owner in &self.state_owners {
            let Some(profiles) = &owner.deployment_profiles else {
                continue;
            };
            if profiles.is_empty() {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "state owner {}/{}: deployment_profiles is empty; omit it to mean every profile",
                        owner.owner, owner.store
                    ),
                ));
            }
            if let Some(unknown) = profiles
                .iter()
                .find(|profile| !self.deployment_profiles.contains(profile))
            {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "state owner {}/{}: deployment profile {unknown:?} is not one of the set's deployment_profiles",
                        owner.owner, owner.store
                    ),
                ));
            }
            unique(
                Self::NAME,
                &format!(
                    "deployment profile of state owner {}/{}",
                    owner.owner, owner.store
                ),
                profiles.iter().map(String::as_str),
            )?;
        }
        for layer in &self.settings_layers {
            if !self.deployment_profiles.contains(&layer.deployment_profile) {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "settings layer: deployment profile {:?} is not one of the set's deployment_profiles",
                        layer.deployment_profile
                    ),
                ));
            }
            let expected = SettingsLayer::file_for(&layer.deployment_profile);
            if layer.file != expected {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "settings layer of {}: file {:?} is not {expected:?}",
                        layer.deployment_profile, layer.file
                    ),
                ));
            }
        }
        unique(
            Self::NAME,
            "settings layer profile",
            self.settings_layers
                .iter()
                .map(|layer| layer.deployment_profile.as_str()),
        )?;
        // The form only: whether a word is known is the installing
        // program's own refusal, with its own sentence.
        if let Some(word) = self
            .installer_needs
            .iter()
            .find(|word| !is_installer_need(word))
        {
            return Err(invalid(
                Self::NAME,
                format!(
                    "installer need {word:?} is not lower-case letters, digits and single hyphens, at most {INSTALLER_NEED_MAX_BYTES} bytes"
                ),
            ));
        }
        unique(
            Self::NAME,
            "installer need",
            self.installer_needs.iter().map(String::as_str),
        )?;
        Ok(())
    }
}

// --------------------------------------------------------------- TrustPolicy

/// The installation's protected trust policy (`hypervibe.trust-policy/1`):
/// which publisher keys it accepts, the minimum security generation, and where
/// revocations come from. A release cannot claim to trust itself.
///
/// OD-65 uses an offline root to certify release and revocation keys.
/// V1 permits one level of certification. Roots may also sign revocation lists.
/// Certificates bind `schema`, `key_id`, `algorithm`, `public_key`,
/// `certified_by`, `purpose`, and optional `not_after`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicy {
    pub schema: String,
    pub id: String,
    pub revision: u64,
    pub publishers: Vec<PublisherKey>,
    /// A release below this generation is refused even with a valid signature.
    pub minimum_security_generation: u64,
    pub revocation: RevocationSource,
    #[serde(default)]
    pub channels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublisherKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key: String,
    /// The root key that certified this key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_by: Option<String>,
    /// A certified key's purpose, signed by its root inside the certificate.
    /// A root key carries none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<KeyPurpose>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<KeyCertificate>,
    /// The last second this key is valid, inclusive. The trust documents'
    /// one exception to the RFC 3339 time convention: Unix seconds as a
    /// decimal string of 1 to 12 ASCII digits (`^[0-9]{1,12}$`), so the
    /// signed certificate bytes are the same from every producer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

/// The payload role that a root authorizes for a certified key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyPurpose {
    Release,
    Revocation,
}

impl KeyPurpose {
    pub fn wire(&self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Revocation => "revocation",
        }
    }
}

/// Whether `value` is a trust-document `not_after`: 1 to 12 ASCII digits.
pub fn is_unix_seconds_text(value: &str) -> bool {
    (1..=12).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `value` may appear in a certificate payload: printable ASCII
/// only, so every producer (Node's `JSON.stringify`, serde_json) renders the
/// same bytes.
pub fn is_certificate_text(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// The schema of a root-signed publisher certificate.
pub const KEY_CERTIFICATE_SCHEMA: &str = "hypervibe.key-certificate/1";
/// Maximum UTF-8 bytes in either certificate field.
pub const KEY_CERTIFICATE_MAX_BYTES: usize = crate::ident::TEXT_MAX_BYTES;

/// A Minisign detached signature over the exact canonical JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyCertificate {
    #[serde(deserialize_with = "certificate_text")]
    pub payload: String,
    #[serde(deserialize_with = "certificate_text")]
    pub signature: String,
}

fn certificate_text<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let text = crate::ident::ShortText::deserialize(d)?;
    Ok(text.as_str().to_owned())
}

impl PublisherKey {
    /// Compact JSON with lexicographically sorted fields and no trailing newline.
    /// Strings use serde_json escaping and UTF-8. An absent expiry is omitted.
    /// `not_after` is a string containing Unix seconds, inclusive of that second.
    /// Fields are `schema`, `key_id`, `algorithm`, `public_key`, `certified_by`,
    /// `purpose` when present, and optional `not_after`.
    pub fn certificate_payload(&self) -> Option<String> {
        let parent = self.certified_by.as_deref()?;
        let mut fields = BTreeMap::from([
            ("schema", KEY_CERTIFICATE_SCHEMA),
            ("key_id", self.key_id.as_str()),
            ("algorithm", self.algorithm.as_str()),
            ("public_key", self.public_key.as_str()),
            ("certified_by", parent),
        ]);
        if let Some(purpose) = &self.purpose {
            fields.insert("purpose", purpose.wire());
        }
        if let Some(not_after) = &self.not_after {
            fields.insert("not_after", not_after.as_str());
        }
        Some(serde_json::to_string(&fields).expect("string fields serialize"))
    }
}

/// Where the signed revocation list comes from and how old it may be at
/// staging and at activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationSource {
    pub list_ref: String,
    pub max_age_seconds: u64,
}

impl Document for TrustPolicy {
    const NAME: &'static str = "trust policy";
    const SCHEMA: &'static str = TRUST_POLICY_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        if self.publishers.is_empty() {
            return Err(invalid(Self::NAME, "it trusts no publisher key"));
        }
        unique(
            Self::NAME,
            "publisher key",
            self.publishers.iter().map(|k| k.key_id.as_str()),
        )?;
        let known: BTreeMap<&str, &PublisherKey> = self
            .publishers
            .iter()
            .map(|k| (k.key_id.as_str(), k))
            .collect();
        for key in &self.publishers {
            if let Some(not_after) = &key.not_after
                && !is_unix_seconds_text(not_after)
            {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "key {:?} not_after must be Unix seconds as 1 to 12 ASCII digits",
                        key.key_id
                    ),
                ));
            }
            if let Some(parent) = &key.certified_by {
                if key.purpose.is_none() {
                    return Err(invalid(Self::NAME, "a certified key must carry a purpose"));
                }
                let values = [
                    key.key_id.as_str(),
                    key.algorithm.as_str(),
                    key.public_key.as_str(),
                    parent.as_str(),
                ];
                if !values.iter().all(|v| is_certificate_text(v)) {
                    return Err(invalid(
                        Self::NAME,
                        format!(
                            "certified key {:?} has a certificate value outside printable ASCII",
                            key.key_id
                        ),
                    ));
                }
                if parent == &key.key_id {
                    return Err(invalid(
                        Self::NAME,
                        format!("key {:?} certifies itself", key.key_id),
                    ));
                }
                if !known.contains_key(parent.as_str()) {
                    return Err(invalid(
                        Self::NAME,
                        format!(
                            "key {:?} is certified by {parent:?}, which the policy does not hold",
                            key.key_id
                        ),
                    ));
                }
                if known[parent.as_str()].certified_by.is_some() {
                    return Err(invalid(
                        Self::NAME,
                        "a certifying key must be a root; v1 permits one level of certification",
                    ));
                }
                let certificate = key.certificate.as_ref().ok_or_else(|| {
                    invalid(
                        Self::NAME,
                        format!("certified key {:?} has no certificate", key.key_id),
                    )
                })?;
                if certificate.payload.len() > KEY_CERTIFICATE_MAX_BYTES
                    || certificate.signature.is_empty()
                    || certificate.signature.len() > KEY_CERTIFICATE_MAX_BYTES
                {
                    return Err(invalid(
                        Self::NAME,
                        "certificate fields must be nonempty and within the byte limit",
                    ));
                }
                if Some(&certificate.payload) != key.certificate_payload().as_ref() {
                    return Err(invalid(
                        Self::NAME,
                        format!(
                            "certificate payload for {:?} must equal the key entry's canonical JSON",
                            key.key_id
                        ),
                    ));
                }
            } else if key.purpose.is_some() {
                return Err(invalid(Self::NAME, "a root key must carry no purpose"));
            } else if key.certificate.is_some() {
                return Err(invalid(Self::NAME, "a root key must carry no certificate"));
            }
        }
        if self.revocation.max_age_seconds == 0 {
            return Err(invalid(
                Self::NAME,
                "the revocation list's maximum age must be positive",
            ));
        }
        Ok(())
    }
}

// -------------------------------------------------------- InstallationPolicy

/// Control-owned desired installation policy for enrolled machines
/// (`hypervibe.installation-policy/1`). It is not a local override:
/// `hyper installation apply` checks the expected revision and central
/// standing, and installation grants no credentials (A11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationPolicy {
    pub schema: String,
    pub id: String,
    pub revision: String,
    pub authority_id: String,
    pub node_selector: String,
    pub installation_scope: InstallationScope,
    pub release_set: String,
    pub deployment_profile: String,
    pub release_trust_policy: String,
    pub channel: String,
    pub roles_requested: Vec<String>,
    #[serde(default)]
    pub dependency_bindings: Vec<DependencyBinding>,
    pub activation: ActivationPolicy,
    pub rollout: RolloutPolicy,
    pub repair: RepairPolicy,
    pub rollback: RollbackPolicy,
    pub recovery: RecoveryPolicy,
}

/// A required contract bound to a placement. A missing or incompatible binding
/// blocks affected activation; a substitute authority is never discovered from
/// the ambient environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyBinding {
    pub contract: String,
    pub placement: String,
    pub authority_id: String,
    pub endpoint_ref: String,
    pub required_peer_versions: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationPolicy {
    pub owner: String,
    pub require_expected_desired_generation: bool,
    pub require_installation_fence: bool,
    pub require_selected_closure_digest: bool,
    pub allow_qualified_mixed_artifact_versions: bool,
    pub upgrade_unrequested_roles: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutPolicy {
    pub wave: String,
    pub max_unavailable_requested: u32,
    pub preserve_active_work: bool,
    pub handoff_contract: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairPolicy {
    pub retry_budget_requested: u32,
    pub backoff_policy: String,
    pub quarantine_after_budget: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackPolicy {
    pub require_state_compatibility: bool,
    pub retain_previous_activation: bool,
    pub require_current_authority: bool,
    pub respect_release_revocations: bool,
    pub forward_repair_if_state_incompatible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPolicy {
    pub entrypoint: String,
    pub checkpoint_policy: String,
    pub outside_replaced_workspace: bool,
    pub outside_active_role_generation: bool,
}

impl Document for InstallationPolicy {
    const NAME: &'static str = "installation policy";
    const SCHEMA: &'static str = INSTALLATION_POLICY_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        let a = &self.activation;
        let rules = [
            (
                a.require_installation_fence,
                "activation must require the installation fence (one writer per root)",
            ),
            (
                a.require_expected_desired_generation,
                "activation must require the expected desired generation",
            ),
            (
                !a.upgrade_unrequested_roles,
                "activation may not upgrade unrequested roles (A18)",
            ),
            (
                self.rollback.require_state_compatibility,
                "rollback must require state compatibility",
            ),
            (
                self.rollback.respect_release_revocations,
                "rollback must respect release revocations",
            ),
            (
                self.recovery.outside_replaced_workspace
                    && self.recovery.outside_active_role_generation,
                "recovery must live outside the replaced workspace and the active generation",
            ),
            (
                self.rollout.preserve_active_work,
                "rollout must preserve active work (drain or wait, never kill)",
            ),
        ];
        for (holds, rule) in rules {
            if !holds {
                return Err(invalid(Self::NAME, rule));
            }
        }
        if self.roles_requested.is_empty() {
            return Err(invalid(Self::NAME, "it requests no role"));
        }
        Ok(())
    }
}

// --------------------------------------------------------- LocalInstallation

/// Local desired state of an unenrolled installation
/// (`hypervibe.local-installation/1`), decision D4. It lives in the activation
/// journal's recovery area under the installation root and only `hyper setup`
/// writes it. It is scoped to one installation identity and root and grants no
/// shared Work, tenant, machine or provider authority. An enrolled machine
/// takes desired state from its control plane instead, and its local writer is
/// fenced: disconnection never restores local authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalInstallation {
    pub schema: String,
    pub installation_id: String,
    pub installation_root: String,
    pub installation_scope: InstallationScope,
    /// Raised by every accepted change; a writer must name the revision it read.
    pub revision: u64,
    pub deployment_profile: String,
    pub channel: String,
    pub release_set: String,
    pub trust_policy: String,
    pub written_by: String,
}

impl Document for LocalInstallation {
    const NAME: &'static str = "local installation";
    const SCHEMA: &'static str = LOCAL_INSTALLATION_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        if self.written_by != LOCAL_INSTALLATION_WRITER {
            return Err(invalid(
                Self::NAME,
                format!(
                    "written by {:?}; only {LOCAL_INSTALLATION_WRITER:?} writes local desired state",
                    self.written_by
                ),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------- Bootstrap bindings

/// A remote client's selection of existing contexts (`hypervibe.bootstrap/1`).
/// Selecting a context creates no authority, and an unreachable endpoint never
/// falls back to isolated local mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub schema: String,
    pub mode: String,
    pub current_context: String,
    pub contexts: BTreeMap<String, BootstrapContext>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapContext {
    pub authority_id: String,
    pub endpoint: String,
}

impl Document for Bootstrap {
    const NAME: &'static str = "bootstrap";
    const SCHEMA: &'static str = BOOTSTRAP_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        if !self.contexts.contains_key(&self.current_context) {
            return Err(invalid(
                Self::NAME,
                format!(
                    "current context {:?} is not one of its contexts",
                    self.current_context
                ),
            ));
        }
        Ok(())
    }
}

/// An enrolled node's generated binding (`hypervibe.node-bootstrap/1`). It is
/// not authority to enrol a machine, and the node never creates a fallback
/// owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeBootstrap {
    pub schema: String,
    pub mode: String,
    pub authority_id: String,
    pub endpoint: String,
    pub node_id: String,
    pub workload_identity_ref: String,
    pub installation_policy: String,
    pub local_state: NodeLocalState,
    pub disconnection: Disconnection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeLocalState {
    pub durable_root: String,
    pub runtime_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disconnection {
    pub new_authority_allowed: bool,
    pub ambient_credential_fallback: bool,
}

impl Document for NodeBootstrap {
    const NAME: &'static str = "node bootstrap";
    const SCHEMA: &'static str = NODE_BOOTSTRAP_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        if self.mode != "enrolled-node" {
            return Err(invalid(
                Self::NAME,
                format!("mode is {:?}, expected \"enrolled-node\"", self.mode),
            ));
        }
        if self.disconnection.new_authority_allowed
            || self.disconnection.ambient_credential_fallback
        {
            return Err(invalid(
                Self::NAME,
                "disconnection may not create authority or fall back to ambient credentials (A02)",
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------- ActivationReceipt

/// The host-owned activation record (`hypervibe.activation-receipt/1`).
/// Desired, installed, active and usable state stay distinct: the receipt
/// supports a usable claim only through [`ActivationReceipt::usable_claim`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationReceipt {
    pub schema: String,
    pub operation_id: String,
    /// Absent for an unenrolled installation, which has no authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,
    /// Absent for an unenrolled installation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// The WorkerHost id. Absent for non-node installs.
    /// Absent on receipts written before this field. A present null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub worker_host: Option<crate::ident::Id>,
    /// Machine-team membership evidence. Absent for non-node installs.
    /// Absent on receipts written before this field. A present null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub machine_team: Option<enrollment::MachineTeamMembership>,
    pub installation_id: String,
    pub installation_scope: InstallationScope,
    pub desired_generation: String,
    pub installer_fence: String,
    pub boot_id: String,
    /// The control-owned [`InstallationPolicy`], or for an unenrolled install
    /// the [`LocalInstallation`] revision it applied.
    pub installation_policy: String,
    pub from_activation: String,
    pub to_activation: String,
    pub target_release_set: String,
    pub selected_closure_digest: String,
    pub resolved_bindings_digest: String,
    /// See [`ActivationState`]; kept as text so a newer state still parses.
    pub state: String,
    pub preflight: Preflight,
    /// Per-role evidence and typed readiness, in step order.
    #[serde(default)]
    pub role_steps: Vec<RoleStep>,
    /// The configuration files this installation's writers manage, each with
    /// the digest of the bytes they left when the receipt was written (HV-10,
    /// Gate 01 record item 10). Absent on receipts written before this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_files: Vec<ManagedFile>,
    pub outcome: ActivationOutcome,
}

/// One managed configuration file and the digest of its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedFile {
    /// The file's path as the writer wrote it.
    pub path: String,
    /// `sha256:<hex>` of the file's bytes.
    pub digest: String,
}

/// The activation states the receipt distinguishes. A transition is never
/// inferred from desired state alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActivationState {
    Staged,
    Preflight,
    Draining,
    Activating,
    Probing,
    Usable,
    Held,
    Recovering,
}

impl ActivationState {
    pub fn parse(text: &str) -> Option<Self> {
        serde_json::from_value(Value::String(text.to_owned())).ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preflight {
    pub publisher_verification: String,
    pub active_peer_compatibility: String,
    pub dependency_readiness: String,
    pub checkpoint: String,
    pub checkpoint_watermark: String,
    pub handoff_or_drain: String,
}

crate::model::wire_enum! {
    /// The readiness result of one role's activation probe.
    pub enum ReadinessResult {
        /// The role passed its readiness probe.
        Ready = "ready",
        /// The role failed its readiness probe.
        Failed = "failed",
        /// The run ended before the role's readiness probe.
        NotProbed = "not_probed",
    }
}

/// One role's step, with readiness evidence and a typed result.
/// An artifact that declares state with a named owner is refused until the owner's
/// migration step is composed into activation, so no role step ever carries an
/// unobserved schema; the PR that first adds artifact `state` must also compose that migration step.
/// A retry observes and reconciles this same
/// `step_operation_id` before dispatching another effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleStep {
    pub role: String,
    pub from_artifact: String,
    pub to_artifact: String,
    pub step_operation_id: String,
    pub observed_process_generation: String,
    pub observed_artifact_digest: String,
    pub state_owner: String,
    pub migration: String,
    /// The store's writer schema before the step; 0 is an absent store.
    pub from_schema: u64,
    pub to_schema: u64,
    /// What the owner's `apply` answered (`hypervibe.migration/1`).
    pub migration_result: MigrationResultKind,
    /// The probe's evidence text, retained independently of its typed result.
    pub readiness: String,
    /// Absent on receipts written before this field. A present null is refused.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::ident::present"
    )]
    pub readiness_result: Option<ReadinessResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivationOutcome {
    pub observed_active_closure_digest: String,
    pub usable_evidence: String,
    pub rollback_or_forward_repair: String,
    #[serde(default)]
    pub retained_recovery_readers: Vec<String>,
}

impl ActivationReceipt {
    /// Roles whose probes failed, in step order. Older untyped steps are omitted.
    pub fn failed_roles(&self) -> impl Iterator<Item = &str> {
        self.role_steps
            .iter()
            .filter(|step| step.readiness_result == Some(ReadinessResult::Failed))
            .map(|step| step.role.as_str())
    }

    /// The receipt's state, when it is one this contract knows.
    pub fn activation_state(&self) -> Option<ActivationState> {
        ActivationState::parse(&self.state)
    }

    /// Whether the receipt supports a claim of usable state: it is resolved
    /// throughout and its state is `usable`. A held or unknown step retains
    /// custody and evidence; it is never reported as success.
    pub fn usable_claim(&self) -> Result<(), ContractError> {
        self.check_resolved()?;
        let paths: Vec<String> = [
            (
                "/selected_closure_digest",
                self.selected_closure_digest.as_str(),
            ),
            (
                "/resolved_bindings_digest",
                self.resolved_bindings_digest.as_str(),
            ),
            (
                "/preflight/publisher_verification",
                self.preflight.publisher_verification.as_str(),
            ),
            (
                "/preflight/active_peer_compatibility",
                self.preflight.active_peer_compatibility.as_str(),
            ),
            (
                "/preflight/dependency_readiness",
                self.preflight.dependency_readiness.as_str(),
            ),
            ("/preflight/checkpoint", self.preflight.checkpoint.as_str()),
            (
                "/preflight/checkpoint_watermark",
                self.preflight.checkpoint_watermark.as_str(),
            ),
        ]
        .into_iter()
        .filter(|(_, value)| *value == NONE)
        .map(|(path, _)| path.to_owned())
        .collect();
        if !paths.is_empty() {
            return Err(ContractError::Unresolved {
                document: Self::NAME,
                paths,
            });
        }
        match self.activation_state() {
            Some(ActivationState::Usable) => Ok(()),
            _ => Err(invalid(
                Self::NAME,
                format!("state is {:?}, not usable", self.state),
            )),
        }
    }
}

impl Document for ActivationReceipt {
    const NAME: &'static str = "activation receipt";
    const SCHEMA: &'static str = ACTIVATION_RECEIPT_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        if self.authority_id.is_some() != self.node_id.is_some() {
            return Err(invalid(
                Self::NAME,
                "an enrolled receipt names both its authority and its node; an unenrolled one names neither",
            ));
        }
        unique(
            Self::NAME,
            "role step operation",
            self.role_steps.iter().map(|s| s.step_operation_id.as_str()),
        )?;
        for file in &self.managed_files {
            if file.path.is_empty() {
                return Err(invalid(Self::NAME, "a managed file has no path"));
            }
            if !is_sha256_digest(&file.digest) {
                return Err(invalid(
                    Self::NAME,
                    format!(
                        "managed file {:?} has digest {:?}, not sha256:<64 lowercase hex>",
                        file.path, file.digest
                    ),
                ));
            }
        }
        unique(
            Self::NAME,
            "managed file",
            self.managed_files.iter().map(|f| f.path.as_str()),
        )
    }
}

// ------------------------------------------------------------------ doctor/1

/// `hyper doctor`'s report (`hypervibe.doctor/1`). It compares desired,
/// installed, observed and usable state, applies nothing and proposes repairs
/// as plans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    pub schema: String,
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_id: Option<String>,
    pub installation_id: String,
    pub generated_at: String,
    pub rows: Vec<DoctorRow>,
    pub exit: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorRow {
    pub id: String,
    pub section: String,
    pub state: DoctorState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<DoctorNext>,
}

/// A row's state. Remote rows read offline are `stale` with their age.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorState {
    Ok,
    Degraded,
    Blocked,
    Stale,
    Unknown,
}

impl DoctorState {
    /// Only `ok` is green. Unknown is never green.
    pub fn is_green(self) -> bool {
        self == Self::Ok
    }
}

/// A proposed repair: the action to run, never one the doctor applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorNext {
    pub action_id: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_ref: Option<String>,
}

impl Document for DoctorReport {
    const NAME: &'static str = "doctor report";
    const SCHEMA: &'static str = DOCTOR_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn check_structure(&self) -> Result<(), ContractError> {
        unique(Self::NAME, "row", self.rows.iter().map(|r| r.id.as_str()))
    }
}

// --------------------------------------------------------------- SetupOutcome

/// How `hyper setup`, `hyper setup status` and `hyper uninstall` end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SetupResult {
    /// Installed and the installed-path doctor says usable.
    Ready,
    /// The command line itself was wrong; nothing was attempted.
    Usage,
    /// Refused. Exit 3 only when nothing changed.
    Refused,
    /// The last step could not be confirmed; `hyper setup status` reconciles
    /// it under the same operation before anything changes.
    Unknown,
    /// The person must decide before the operation can continue.
    NeedsDecision,
    /// Accepted but not ready yet: it finishes or repairs on its own (live
    /// work holds the activation, or a held target is being repaired
    /// forward), and `hyper setup status` reports when it has.
    NotReady,
    /// `hyper setup status` found no installation record in the root: a
    /// known state, not an unknown one, and `hyper setup` is the fix. It
    /// exits 4, the registered `command.setup.status` exit for nothing
    /// installed; the CLI error kind is `not_installed` (owner Reactor,
    /// class `profile_unqualified`).
    NotInstalled,
}

/// One effect the operation made, so a report never claims "nothing changed"
/// when something did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub kind: ChangeKind,
    /// The path or reference the change touched.
    pub target: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    ConfigWritten,
    ArtifactsStaged,
    ActivationSwitched,
    MigrationApplied,
    ServiceRegistered,
}

/// What a setup command reports: its result and every effect it made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupOutcome {
    pub result: SetupResult,
    pub operation_id: String,
    #[serde(default)]
    pub changes: Vec<Change>,
}

impl SetupOutcome {
    pub const EXIT_READY: u8 = 0;
    /// The hyper-wide usage exit (`Exit::USAGE`).
    pub const EXIT_USAGE: u8 = 2;
    pub const EXIT_REFUSED_UNCHANGED: u8 = 3;
    pub const EXIT_UNKNOWN: u8 = 4;
    pub const EXIT_NEEDS_DECISION: u8 = 5;
    pub const EXIT_NOT_READY: u8 = 6;
    pub const EXIT_REFUSED_CHANGED: u8 = 7;

    /// The process exit code, as decision A32 rules it: "`hyper setup --yes`
    /// exits 0 when ready, 2 on a usage error (as every `hyper` command
    /// does), 3 when refused with nothing changed, 4 when the outcome is
    /// unknown, 5 when it needs a decision, 6 when it is not ready yet
    /// (accepted, and it finishes or repairs on its own; a script waits on
    /// `hyper setup status`) and 7 when it was refused after a change (the
    /// receipt lists what changed; a script stops)."
    ///
    /// A refusal is 3 only when [`changes`](Self::changes) is empty; with any
    /// recorded change it is 7, never 3 or 5. [`SetupResult::NotInstalled`]
    /// exits 4: `command.setup.status` is registered to exit "4 when nothing
    /// is installed (run hyper setup)".
    pub fn exit_code(&self) -> u8 {
        match self.result {
            SetupResult::Ready => Self::EXIT_READY,
            SetupResult::Usage => Self::EXIT_USAGE,
            SetupResult::Refused if self.changes.is_empty() => Self::EXIT_REFUSED_UNCHANGED,
            SetupResult::Refused => Self::EXIT_REFUSED_CHANGED,
            SetupResult::Unknown => Self::EXIT_UNKNOWN,
            SetupResult::NeedsDecision => Self::EXIT_NEEDS_DECISION,
            SetupResult::NotReady => Self::EXIT_NOT_READY,
            SetupResult::NotInstalled => Self::EXIT_UNKNOWN,
        }
    }

    /// True only when the operation recorded no effect.
    pub fn nothing_changed(&self) -> bool {
        self.changes.is_empty()
    }
}
