//! The BuildCTL recipe contract, `.buildctl/recipe.toml`, and the documents of
//! affected-target selection (gate-contract-v1; BEY-7489, package
//! HV-REACTOR-05).
//!
//! A repository names its build recipes in `.buildctl/recipe.toml`: for each,
//! the engine, the BuildCTL profile, the complete command and the files that
//! define it. The optional `[gates]` table names the recipes a Fleet CI gate
//! requires and the rules of affected-target selection. This module holds:
//!
//! * the contract as typed values ([`RecipeContract`], [`Recipe`], [`Gates`]),
//!   validated from a decoded document ([`ContractValue`]) by
//!   [`RecipeContract::load`] with the oracle's checks, in the oracle's order
//!   and with its messages;
//! * the gate's changed-files [`Manifest`];
//! * the selection [`Decision`] that `buildctl affected` prints, the
//!   [`DecisionSummary`] a job appends to its decision file and the
//!   [`AffectedRecord`] a worker copies into the job receipt;
//! * the typed [`Refusal`] every refused input yields.
//!
//! The decision itself, a pure function over these values, is
//! `hv_work::build::affected`.
//!
//! The oracle is BuildCTL at bw-tools `e39a0c18`, imported at
//! `tools/buildctl`: `agent_build/contracts.py` (`load`, `gates`,
//! `unknown_gates_keys`, `unknown_recipe_keys`) and the document shapes of
//! `agent_build/affected.py` and `agent_build/worker.py`.
//! `crates/hv-work/tests/affected_parity.rs` holds the two to identical
//! results.
//!
//! # Unknown keys
//!
//! The oracle refuses no unknown key, so no type here denies unknown fields:
//! a key that a later BuildCTL revision adds must not refuse every build in
//! the repository. An unknown key of `[gates]` or of a recipe table is kept in
//! that table's `unknown_keys`, because it may be a misspelled safety rule
//! (`[gates.path]` for `[gates.paths]`, `require_submodule` for
//! `require_submodules`): selection then runs every recipe, or that recipe,
//! completely. An unknown top-level key is kept as well and, as in the
//! oracle, changes nothing.
//!
//! # Lists and bounds
//!
//! The reserved built-in recipe names and the forwardable build settings are
//! lists a BuildCTL revision spells, so they are parameters
//! ([`ContractRules`]); [`ContractRules::oracle`] returns the oracle's lists.
//! The key names, engines, tiers and head kinds are the contract's wire
//! vocabulary and stay constants.
//!
//! # Preserved oracle behaviour
//!
//! These follow the oracle exactly, including where it surprises:
//!
//! * `schema` is compared with Python's `==`, so `1`, `1.0` and `true` all
//!   pass;
//! * an `engine` that is an array or a table is not a contract error: the
//!   oracle's set membership raises `TypeError` (unhashable), which
//!   `buildctl affected` does not catch, so the command exits 1, not 125
//!   ([`RefusalKind::Unhashable`]);
//! * a contract file that is a symlink loop raises `RuntimeError` from
//!   `Path.resolve` on Python 3.12, also uncaught
//!   ([`RefusalKind::SymlinkLoop`]); Python 3.13 reports it as missing;
//! * a TOML datetime is never a string, a table or an array.
//!
//! Python's `repr()` appears in several messages; [`py::repr`] reproduces it
//! for ASCII and for the non-printable characters it lists.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// The capability string a BuildCTL revision that reads `[gates]` advertises.
pub const CAPABILITY: &str = "gate-contract-v1";

/// The contract's path, relative to the worktree root.
pub const CONTRACT_PATH: &str = ".buildctl/recipe.toml";

/// The `[gates.paths]` key whose globs force every recipe to run completely.
pub const GATES_FULL: &str = "full";

/// The `[gates]` keys this revision reads.
pub const GATES_KEYS: &[&str] = &[
    "required",
    "branches",
    "pull_requests",
    "merge_queue",
    "affected",
    "env",
    "export_testlogs",
    "secrets",
    "paths",
];

/// The `[recipes.<name>]` keys this revision reads.
pub const RECIPE_KEYS: &[&str] = &[
    "engine",
    "profile",
    "command",
    "verifiers",
    "graph_inputs",
    "lock_inputs",
    "tier",
    "timeout",
    "require_submodules",
];

/// The top-level keys this revision reads.
pub const TOP_KEYS: &[&str] = &["schema", "repository", "recipes", "gates"];

/// The pattern a contract recipe name must match, as the oracle's message
/// spells it: an ASCII letter or digit, then up to 63 of letters, digits,
/// `_`, `.` and `-`.
pub const RECIPE_NAME_PATTERN: &str = "[A-Za-z0-9][A-Za-z0-9_.-]{0,63}";

/// The pattern a `[gates].secrets` name must match.
pub const SECRET_NAME_PATTERN: &str = "[a-z][a-z0-9-]{0,63}";

/// The field name under which the `toml` crate's deserializer hands over a
/// datetime as a one-entry map.
const TOML_DATETIME_FIELD: &str = "$__toml_private_datetime";

/// A recipe's engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// `cargo`.
    Cargo,
    /// `bazel`: the one engine that narrows inside its job.
    Bazel,
    /// `go`.
    Go,
    /// `node`.
    Node,
    /// `other`.
    Other,
}

impl Engine {
    /// Every engine, in the order the wire names them.
    pub const ALL: [Engine; 5] = [
        Engine::Cargo,
        Engine::Bazel,
        Engine::Go,
        Engine::Node,
        Engine::Other,
    ];

    /// The wire spelling.
    pub fn wire(self) -> &'static str {
        match self {
            Engine::Cargo => "cargo",
            Engine::Bazel => "bazel",
            Engine::Go => "go",
            Engine::Node => "node",
            Engine::Other => "other",
        }
    }

    /// The engine a wire spelling names.
    pub fn from_wire(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|engine| engine.wire() == text)
    }
}

/// A recipe's gate tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    /// `fast`.
    Fast,
    /// `full`, the default.
    Full,
}

impl Tier {
    /// The tier a wire spelling names.
    pub fn from_wire(text: &str) -> Option<Self> {
        match text {
            "fast" => Some(Tier::Fast),
            "full" => Some(Tier::Full),
            _ => None,
        }
    }
}

/// The kind of head a gate submits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HeadKind {
    /// A pull-request head: the only kind selection may narrow.
    Pr,
    /// A branch head.
    Branch,
    /// A merge-queue head.
    Queue,
}

impl HeadKind {
    /// Every head kind, in the order the oracle's messages list them.
    pub const ALL: [HeadKind; 3] = [HeadKind::Pr, HeadKind::Branch, HeadKind::Queue];

    /// The wire spelling.
    pub fn wire(self) -> &'static str {
        match self {
            HeadKind::Pr => "pr",
            HeadKind::Branch => "branch",
            HeadKind::Queue => "queue",
        }
    }

    /// The head kind a wire spelling names.
    pub fn from_wire(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.wire() == text)
    }
}

/// The lists a BuildCTL revision spells, which the contract checks read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractRules {
    /// Built-in recipe names. A contract that declares one, or spells one
    /// differently, is refused.
    pub builtin_recipes: Vec<String>,
    /// Built-in names that have always read their command from the contract:
    /// a contract may declare these, but not spell them differently.
    pub contract_builtins: Vec<String>,
    /// The build settings `[gates].env` may name. It includes the gate's own
    /// head settings, which a second check then refuses.
    pub build_env: Vec<String>,
    /// The gate's own head settings, which `[gates].env` may never set.
    pub gate_env: Vec<String>,
}

impl ContractRules {
    /// The oracle's lists at bw-tools `e39a0c18`: `contracts.BUILTIN_RECIPES`,
    /// `contracts.CONTRACT_BUILTINS`, `common.BUILD_ENV` and `common.GATE_ENV`.
    pub fn oracle() -> Self {
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let gate_env = [
            "FLEET_GATE_BASE_SHA",
            "FLEET_GATE_HEAD_KIND",
            "FLEET_GATE_CHANGED_FILES",
        ];
        let mut build_env: Vec<String> = owned(&[
            "CARGO_BUILD_JOBS",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_TARGET",
            "CARGO_INCREMENTAL",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUST_TEST_THREADS",
            "RUSTFLAGS",
            "RUSTDOCFLAGS",
            "RUSTUP_TOOLCHAIN",
            "RUSTC_BOOTSTRAP",
            "RUST_BACKTRACE",
            "CI",
            "GOMAXPROCS",
            "GOFLAGS",
            "NODE_OPTIONS",
            "TZ",
            "LANG",
            "LC_ALL",
            "XLSX_WASM_REQUIRED",
            "USE_BAZEL_VERSION",
            "CUDA_VISIBLE_DEVICES",
            "HF_HOME",
            "HF_HUB_OFFLINE",
            "TRANSFORMERS_OFFLINE",
            "TORCH_HOME",
            "TOKENIZERS_PARALLELISM",
            "OMP_NUM_THREADS",
        ]);
        build_env.extend(gate_env.iter().map(|name| (*name).to_owned()));
        ContractRules {
            builtin_recipes: owned(&[
                "runtime-floor",
                "bw-verify",
                "worlds-go",
                "code-bazel",
                "ensemble-native",
                "ensemble-wasm",
                "ensemble-layer",
                "llm-train",
                "laya-train",
                "systemone-batch",
                "ml-classic",
                "ml-canary",
                "semantic-embed",
                "semantic-rerank",
            ]),
            contract_builtins: owned(&["bw-bazel", "sakio-bazel"]),
            build_env,
            gate_env: owned(&gate_env),
        }
    }
}

/// A decoded contract document, in document order.
///
/// It deserializes from any self-describing serde format; a caller reads
/// `.buildctl/recipe.toml` with a TOML deserializer. Tables keep their keys in
/// document order, because the oracle reports the first invalid recipe, and
/// the first invalid `[gates.paths]` entry, in that order.
#[derive(Debug, Clone, PartialEq)]
pub enum ContractValue {
    /// A boolean.
    Bool(bool),
    /// An integer.
    Integer(i64),
    /// A float.
    Float(f64),
    /// A string.
    String(String),
    /// A TOML datetime, in its TOML spelling.
    Datetime(String),
    /// An array.
    Array(Vec<ContractValue>),
    /// A table, in document order.
    Table(Vec<(String, ContractValue)>),
}

impl ContractValue {
    /// The name of the Python type the oracle sees for this value.
    pub fn python_type(&self) -> &'static str {
        match self {
            ContractValue::Bool(_) => "bool",
            ContractValue::Integer(_) => "int",
            ContractValue::Float(_) => "float",
            ContractValue::String(_) => "str",
            ContractValue::Datetime(_) => "datetime",
            ContractValue::Array(_) => "list",
            ContractValue::Table(_) => "dict",
        }
    }

    /// The value at `key` of a table; `None` for a missing key or a non-table.
    pub fn get(&self, key: &str) -> Option<&ContractValue> {
        match self {
            ContractValue::Table(entries) => lookup(entries, key),
            _ => None,
        }
    }
}

fn lookup<'a>(entries: &'a [(String, ContractValue)], key: &str) -> Option<&'a ContractValue> {
    entries
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

impl<'de> Deserialize<'de> for ContractValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(ContractValueVisitor)
    }
}

struct ContractValueVisitor;

impl<'de> Visitor<'de> for ContractValueVisitor {
    type Value = ContractValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a contract value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<ContractValue, E> {
        Ok(ContractValue::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<ContractValue, E> {
        Ok(ContractValue::Integer(value))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<ContractValue, E> {
        i64::try_from(value)
            .map(ContractValue::Integer)
            .map_err(|_| E::custom("integer out of range"))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<ContractValue, E> {
        Ok(ContractValue::Float(value))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<ContractValue, E> {
        Ok(ContractValue::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<ContractValue, E> {
        Ok(ContractValue::String(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ContractValue, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<ContractValue>()? {
            items.push(item);
        }
        Ok(ContractValue::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<ContractValue, A::Error> {
        let mut entries: Vec<(String, ContractValue)> = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if key == TOML_DATETIME_FIELD && entries.is_empty() {
                let text = map.next_value::<String>()?;
                return Ok(ContractValue::Datetime(text));
            }
            let value = map.next_value::<ContractValue>()?;
            match entries.iter_mut().find(|(name, _)| *name == key) {
                Some(slot) => slot.1 = value,
                None => entries.push((key, value)),
            }
        }
        Ok(ContractValue::Table(entries))
    }
}

/// What a caller found at `.buildctl/recipe.toml`.
#[derive(Debug, Clone, PartialEq)]
pub enum ContractSource {
    /// The decoded document.
    Document(ContractValue),
    /// A file that does not decode; `detail` is the decoder's message.
    Unparsable {
        /// The decoder's message.
        detail: String,
    },
    /// No regular file: absent, a directory or a dangling link.
    Missing,
    /// A symlink that resolves outside the worktree.
    OutsideWorktree,
    /// A symlink loop. `resolved` is the path the oracle names in its
    /// message, the contract path joined to the worktree root.
    SymlinkLoop {
        /// The path as the oracle prints it.
        resolved: String,
    },
}

/// Why an input was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalKind {
    /// The contract is invalid (the oracle's `ContractError`; exit 125).
    Contract,
    /// The changed-files manifest is invalid or unreadable (`ValueError`;
    /// exit 125).
    Manifest,
    /// A one-recipe decision names a recipe the contract does not declare
    /// (`ValueError`; exit 125).
    UndefinedRecipe,
    /// The oracle raises an uncaught `TypeError` (unhashable value), so its
    /// command exits 1.
    Unhashable,
    /// The oracle raises an uncaught `RuntimeError` (symlink loop), so its
    /// command exits 1.
    SymlinkLoop,
}

impl RefusalKind {
    /// The Python exception the oracle raises.
    pub fn oracle_exception(self) -> &'static str {
        match self {
            RefusalKind::Contract => "ContractError",
            RefusalKind::Manifest | RefusalKind::UndefinedRecipe => "ValueError",
            RefusalKind::Unhashable => "TypeError",
            RefusalKind::SymlinkLoop => "RuntimeError",
        }
    }

    /// Whether the oracle's command fails with an uncaught exception (exit 1)
    /// rather than its typed refusal (exit 125).
    pub fn is_crash(self) -> bool {
        matches!(self, RefusalKind::Unhashable | RefusalKind::SymlinkLoop)
    }
}

/// A refused input: nothing narrows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    /// Why.
    pub kind: RefusalKind,
    /// The oracle's message.
    pub message: String,
    /// The Python exception of a lower-level error that the message embeds
    /// (a JSON or TOML decoder, a file read). Its text is the decoder's own,
    /// so only the part of `message` before it is the oracle's wording.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<String>,
}

impl Refusal {
    /// A refusal without a lower-level cause.
    pub fn new(kind: RefusalKind, message: impl Into<String>) -> Self {
        Refusal {
            kind,
            message: message.into(),
            cause: None,
        }
    }

    /// A refusal that embeds a lower-level error.
    pub fn caused(kind: RefusalKind, message: impl Into<String>, cause: impl Into<String>) -> Self {
        Refusal {
            kind,
            message: message.into(),
            cause: Some(cause.into()),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for Refusal {}

fn contract_error(message: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::Contract, message)
}

/// A validated contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecipeContract {
    /// Always 1.
    pub schema: u32,
    /// The repository identity.
    pub repository: String,
    /// The recipes by name.
    pub recipes: BTreeMap<String, Recipe>,
    /// The normalized `[gates]` table, when the contract has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gates: Option<Gates>,
    /// Top-level keys this revision does not read, sorted. They change
    /// nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
}

/// One validated `[recipes.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Recipe {
    /// The engine.
    pub engine: Engine,
    /// The BuildCTL profile.
    pub profile: String,
    /// The complete command.
    pub command: Vec<String>,
    /// The verifier names.
    pub verifiers: Vec<String>,
    /// The files that define the build graph.
    pub graph_inputs: Vec<String>,
    /// The lock files.
    pub lock_inputs: Vec<String>,
    /// The gate tier, when given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    /// The timeout in seconds, when given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<i64>,
    /// The submodules the recipe requires, as git lists them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_submodules: Option<Vec<String>>,
    /// Keys this revision does not read, sorted. Any one makes selection run
    /// this recipe completely.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
}

impl Recipe {
    /// The required submodules; empty when none are declared.
    pub fn submodules(&self) -> &[String] {
        self.require_submodules.as_deref().unwrap_or(&[])
    }
}

/// Which required recipes are subject to affected-target selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AffectedRecipes {
    /// `affected = false`, or no `affected` key: none.
    Off,
    /// `affected = true`: every required recipe.
    Required,
    /// `affected = [...]`: the named recipes.
    Named(Vec<String>),
}

impl Serialize for AffectedRecipes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            AffectedRecipes::Off => serializer.serialize_bool(false),
            AffectedRecipes::Required => serializer.serialize_bool(true),
            AffectedRecipes::Named(names) => names.serialize(serializer),
        }
    }
}

/// The normalized `[gates]` table (the oracle's `contracts.gates`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Gates {
    /// The recipes the gate requires, in contract order.
    pub required: Vec<String>,
    /// The gated branches.
    pub branches: Vec<String>,
    /// Whether pull-request heads are gated (default true).
    pub pull_requests: bool,
    /// Whether merge-queue heads are gated (default false).
    pub merge_queue: bool,
    /// Which recipes selection may narrow (default none).
    pub affected: AffectedRecipes,
    /// The gate's submission environment.
    pub env: BTreeMap<String, String>,
    /// Whether test logs are exported (default false).
    pub export_testlogs: bool,
    /// Profile secret names the gate requests.
    pub secrets: Vec<String>,
    /// Globs per recipe name, and under [`GATES_FULL`] the globs that force
    /// every recipe to run completely.
    pub paths: BTreeMap<String, Vec<String>>,
    /// Keys this revision does not read, sorted. Any one makes selection run
    /// every recipe completely.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown_keys: Vec<String>,
}

impl Gates {
    /// The recipes subject to affected-target selection (the oracle's
    /// `contracts.affected_recipes`).
    pub fn subject(&self) -> Vec<&str> {
        match &self.affected {
            AffectedRecipes::Off => Vec::new(),
            AffectedRecipes::Required => self.required.iter().map(String::as_str).collect(),
            AffectedRecipes::Named(names) => names.iter().map(String::as_str).collect(),
        }
    }
}

impl RecipeContract {
    /// Load a contract the way the oracle's `contracts.load` does: the
    /// file's own state first, then every check of [`RecipeContract::from_value`].
    pub fn load(source: &ContractSource, rules: &ContractRules) -> Result<Self, Refusal> {
        match source {
            ContractSource::Document(value) => Self::from_value(value, rules),
            ContractSource::Unparsable { detail } => Err(Refusal::caused(
                RefusalKind::Contract,
                format!("invalid buildctl contract: {detail}"),
                "TOMLDecodeError",
            )),
            ContractSource::Missing => Err(contract_error(format!("missing {CONTRACT_PATH}"))),
            ContractSource::OutsideWorktree => Err(contract_error(format!(
                "recipe input resolves outside the worktree: {}",
                py::repr(CONTRACT_PATH)
            ))),
            ContractSource::SymlinkLoop { resolved } => Err(Refusal::new(
                RefusalKind::SymlinkLoop,
                format!("Symlink loop from {}", py::repr(resolved)),
            )),
        }
    }

    /// Validate a decoded contract: schema, repository, each recipe in
    /// document order, then `[gates]`. The first failing check refuses with
    /// the oracle's message.
    pub fn from_value(value: &ContractValue, rules: &ContractRules) -> Result<Self, Refusal> {
        let top: &[(String, ContractValue)] = match value {
            ContractValue::Table(entries) => entries,
            _ => &[],
        };
        let schema_is_one = match lookup(top, "schema") {
            Some(ContractValue::Integer(1)) | Some(ContractValue::Bool(true)) => true,
            Some(ContractValue::Float(number)) => number.to_bits() == 1.0f64.to_bits(),
            _ => false,
        };
        if !schema_is_one {
            return Err(contract_error("buildctl contract schema must be 1"));
        }
        let repository = match lookup(top, "repository") {
            Some(ContractValue::String(text)) if !text.is_empty() => text.clone(),
            _ => {
                return Err(contract_error(
                    "buildctl contract needs a repository identity",
                ));
            }
        };
        let declared = match lookup(top, "recipes") {
            Some(ContractValue::Table(entries)) if !entries.is_empty() => entries,
            _ => {
                return Err(contract_error(
                    "buildctl contract needs at least one recipe",
                ));
            }
        };
        let mut recipes = BTreeMap::new();
        for (name, body) in declared {
            recipes.insert(name.clone(), validate_recipe(name, body, rules)?);
        }
        let gates = match lookup(top, "gates") {
            Some(table) => Some(validate_gates(table, &recipes, rules)?),
            None => None,
        };
        Ok(RecipeContract {
            schema: 1,
            repository,
            recipes,
            gates,
            unknown_keys: unknown_keys(top, TOP_KEYS),
        })
    }
}

impl<'de> Deserialize<'de> for RecipeContract {
    /// Decode and validate with [`ContractRules::oracle`]; a refusal becomes
    /// the deserializer's error.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = ContractValue::deserialize(deserializer)?;
        RecipeContract::from_value(&value, &ContractRules::oracle()).map_err(de::Error::custom)
    }
}

fn unknown_keys(entries: &[(String, ContractValue)], known: &[&str]) -> Vec<String> {
    let mut keys: Vec<String> = entries
        .iter()
        .map(|(key, _)| key.clone())
        .filter(|key| !known.contains(&key.as_str()))
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

fn strings(items: &[ContractValue]) -> Option<Vec<String>> {
    items
        .iter()
        .map(|item| match item {
            ContractValue::String(text) => Some(text.clone()),
            _ => None,
        })
        .collect()
}

fn has_duplicates(names: &[String]) -> bool {
    let mut sorted: Vec<&String> = names.iter().collect();
    sorted.sort();
    sorted.windows(2).any(|pair| pair[0] == pair[1])
}

/// Whether `name` matches [`RECIPE_NAME_PATTERN`].
pub fn recipe_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && name.chars().count() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// Whether `name` matches [`SECRET_NAME_PATTERN`].
pub fn secret_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && name.chars().count() <= 64
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Whether `text` is a 40-hex commit sha in lowercase.
pub fn sha_ok(text: &str) -> bool {
    text.len() == 40
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The built-in name that `name` spells differently (case, `_` or `.` for
/// `-`), if any.
pub fn look_alike<'r>(name: &str, rules: &'r ContractRules) -> Option<&'r str> {
    let key: String = name
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            '_' | '.' => '-',
            other => other,
        })
        .collect();
    rules
        .builtin_recipes
        .iter()
        .chain(&rules.contract_builtins)
        .find(|reserved| **reserved == key && name != reserved.as_str())
        .map(String::as_str)
}

/// The oracle's `_relative_input`: a non-empty relative path with parts that
/// never name a parent or `.git`.
fn relative_input(value: &str) -> Result<(), Refusal> {
    if value.is_empty() || py::unsafe_relative(value) {
        return Err(contract_error(format!(
            "recipe input must be a safe relative path: {}",
            py::repr(value)
        )));
    }
    Ok(())
}

fn validate_recipe(
    name: &str,
    body: &ContractValue,
    rules: &ContractRules,
) -> Result<Recipe, Refusal> {
    if rules.builtin_recipes.iter().any(|builtin| builtin == name) {
        return Err(contract_error(format!(
            "recipe {name} is built in and its name is reserved; the contract declares \
             [recipes.{name}]: rename the contract recipe"
        )));
    }
    if !recipe_name_ok(name) {
        return Err(contract_error(format!(
            "contract recipe name {} must match {RECIPE_NAME_PATTERN}",
            py::repr(name)
        )));
    }
    if let Some(reserved) = look_alike(name, rules) {
        return Err(contract_error(format!(
            "recipe {name} spells the built-in name {reserved} differently and is reserved \
             with it; rename the contract recipe"
        )));
    }
    let ContractValue::Table(table) = body else {
        return Err(contract_error(format!("recipe {name} must be a table")));
    };
    let engine = match lookup(table, "engine") {
        Some(ContractValue::String(text)) => Engine::from_wire(text),
        Some(value @ (ContractValue::Array(_) | ContractValue::Table(_))) => {
            return Err(Refusal::new(
                RefusalKind::Unhashable,
                format!("unhashable type: '{}'", value.python_type()),
            ));
        }
        _ => None,
    }
    .ok_or_else(|| contract_error(format!("recipe {name} has an unsupported engine")))?;
    let profile = match lookup(table, "profile") {
        Some(ContractValue::String(text)) if !text.is_empty() => text.clone(),
        _ => {
            return Err(contract_error(format!(
                "recipe {name} needs a buildctl profile"
            )));
        }
    };
    let command = match lookup(table, "command") {
        Some(ContractValue::Array(items)) if !items.is_empty() => strings(items),
        _ => None,
    }
    .ok_or_else(|| contract_error(format!("recipe {name} needs a complete command array")))?;
    let verifiers = match lookup(table, "verifiers") {
        None => Some(Vec::new()),
        Some(ContractValue::Array(items)) => strings(items),
        Some(_) => None,
    }
    .ok_or_else(|| contract_error(format!("recipe {name} verifiers must be strings")))?;
    let mut inputs = Vec::with_capacity(2);
    for field in ["graph_inputs", "lock_inputs"] {
        let paths = match lookup(table, field) {
            None => None,
            Some(ContractValue::Array(items)) => strings(items),
            Some(_) => None,
        }
        .filter(|paths| !paths.is_empty() && paths.iter().all(|path| !path.is_empty()))
        .ok_or_else(|| contract_error(format!("recipe {name} {field} must contain paths")))?;
        for path in &paths {
            relative_input(path)?;
        }
        inputs.push(paths);
    }
    let lock_inputs = inputs.pop().unwrap_or_default();
    let graph_inputs = inputs.pop().unwrap_or_default();
    let tier = match lookup(table, "tier") {
        None => None,
        Some(value) => Some(
            match value {
                ContractValue::String(text) => Tier::from_wire(text),
                _ => None,
            }
            .ok_or_else(|| {
                contract_error(format!("recipe {name} tier must be one of: fast, full"))
            })?,
        ),
    };
    let timeout = match lookup(table, "timeout") {
        None => None,
        Some(ContractValue::Integer(seconds)) if *seconds >= 10 => Some(*seconds),
        Some(_) => {
            return Err(contract_error(format!(
                "recipe {name} timeout must be an integer number of seconds (at least 10)"
            )));
        }
    };
    let require_submodules = match lookup(table, "require_submodules") {
        None => None,
        Some(value) => {
            let paths = match value {
                ContractValue::Array(items) => strings(items),
                _ => None,
            }
            .filter(|paths| paths.iter().all(|path| !path.is_empty()))
            .ok_or_else(|| {
                contract_error(format!(
                    "recipe {name} require_submodules must be a list of submodule paths"
                ))
            })?;
            for path in &paths {
                relative_input(path)?;
                if py::normalize(path) != *path {
                    return Err(contract_error(format!(
                        "recipe {name} require_submodules entries must be plain submodule paths \
                         as git lists them (no trailing slash, ./ or //): {}",
                        py::repr(path)
                    )));
                }
            }
            Some(paths)
        }
    };
    Ok(Recipe {
        engine,
        profile,
        command,
        verifiers,
        graph_inputs,
        lock_inputs,
        tier,
        timeout,
        require_submodules,
        unknown_keys: unknown_keys(table, RECIPE_KEYS),
    })
}

fn validate_gates(
    value: &ContractValue,
    recipes: &BTreeMap<String, Recipe>,
    rules: &ContractRules,
) -> Result<Gates, Refusal> {
    let ContractValue::Table(table) = value else {
        return Err(contract_error("gates must be a table"));
    };
    let declared = recipes.keys().cloned().collect::<Vec<_>>().join(", ");
    let recipe_list = |key: &str| -> Result<Vec<String>, Refusal> {
        let names = match lookup(table, key) {
            Some(ContractValue::Array(items)) if !items.is_empty() => strings(items),
            _ => None,
        }
        .filter(|names| names.iter().all(|name| !name.is_empty()))
        .ok_or_else(|| {
            contract_error(format!(
                "gates.{key} must be a non-empty list of recipe names"
            ))
        })?;
        if has_duplicates(&names) {
            return Err(contract_error(format!("gates.{key} lists a recipe twice")));
        }
        if let Some(name) = names
            .iter()
            .find(|name| !recipes.contains_key(name.as_str()))
        {
            return Err(contract_error(format!(
                "gates.{key} names an undeclared recipe: {name}; declared: {declared}"
            )));
        }
        Ok(names)
    };
    let required = match lookup(table, "required") {
        Some(_) => Some(recipe_list("required")?),
        None => None,
    };
    let branches = match lookup(table, "branches") {
        None => Vec::new(),
        Some(value) => {
            let branches = match value {
                ContractValue::Array(items) => strings(items),
                _ => None,
            }
            .filter(|branches| {
                branches.iter().all(|branch| {
                    !branch.is_empty()
                        && !branch.starts_with('-')
                        && !branch.contains("..")
                        && !branch.contains(' ')
                })
            })
            .ok_or_else(|| contract_error("gates.branches must be a list of branch names"))?;
            if has_duplicates(&branches) {
                return Err(contract_error("gates.branches lists a branch twice"));
            }
            branches
        }
    };
    let flag = |key: &str, default: bool| -> Result<bool, Refusal> {
        match lookup(table, key) {
            None => Ok(default),
            Some(ContractValue::Bool(value)) => Ok(*value),
            Some(_) => Err(contract_error(format!("gates.{key} must be true or false"))),
        }
    };
    let pull_requests = flag("pull_requests", true)?;
    let merge_queue = flag("merge_queue", false)?;
    let export_testlogs = flag("export_testlogs", false)?;
    let affected = match lookup(table, "affected") {
        None | Some(ContractValue::Bool(false)) => AffectedRecipes::Off,
        Some(ContractValue::Bool(true)) => AffectedRecipes::Required,
        Some(ContractValue::Array(_)) => AffectedRecipes::Named(recipe_list("affected")?),
        Some(_) => {
            return Err(contract_error(
                "gates.affected must be true, false or a list of recipe names",
            ));
        }
    };
    let env = match lookup(table, "env") {
        None => BTreeMap::new(),
        Some(value) => {
            let entries = match value {
                ContractValue::Table(entries) => entries
                    .iter()
                    .map(|(name, value)| match value {
                        ContractValue::String(text) => Some((name.clone(), text.clone())),
                        _ => None,
                    })
                    .collect::<Option<BTreeMap<String, String>>>(),
                _ => None,
            }
            .ok_or_else(|| {
                contract_error("gates.env must be a table of NAME = \"value\" strings")
            })?;
            let unsupported: Vec<&str> = entries
                .keys()
                .map(String::as_str)
                .filter(|name| !rules.build_env.iter().any(|known| known == name))
                .collect();
            if !unsupported.is_empty() {
                return Err(contract_error(format!(
                    "gates.env names are limited to buildctl's forwardable build settings; \
                     not forwardable: {}",
                    unsupported.join(", ")
                )));
            }
            let named: Vec<&str> = entries
                .keys()
                .map(String::as_str)
                .filter(|name| rules.gate_env.iter().any(|gate| gate == name))
                .collect();
            if !named.is_empty() {
                return Err(contract_error(format!(
                    "gates.env cannot set the gate's own head settings (the gate alone names \
                     its head): {}",
                    named.join(", ")
                )));
            }
            entries
        }
    };
    let secrets = match lookup(table, "secrets") {
        None => Vec::new(),
        Some(value) => {
            let secrets = match value {
                ContractValue::Array(items) => strings(items),
                _ => None,
            }
            .filter(|names| names.iter().all(|name| secret_name_ok(name)))
            .ok_or_else(|| {
                contract_error(format!(
                    "gates.secrets must be a list of profile secret names \
                     ({SECRET_NAME_PATTERN}); values never appear in a contract"
                ))
            })?;
            if has_duplicates(&secrets) {
                return Err(contract_error("gates.secrets lists a name twice"));
            }
            secrets
        }
    };
    let paths = match lookup(table, "paths") {
        None => BTreeMap::new(),
        Some(ContractValue::Table(entries)) => validate_paths(entries, recipes, &declared)?,
        Some(_) => {
            return Err(contract_error(
                "gates.paths must be a table of recipe name (or full) = [globs]",
            ));
        }
    };
    let Some(required) = required else {
        return Err(contract_error(
            "gates.required is missing: a [gates] table must name the recipes it requires",
        ));
    };
    Ok(Gates {
        required,
        branches,
        pull_requests,
        merge_queue,
        affected,
        env,
        export_testlogs,
        secrets,
        paths,
        unknown_keys: unknown_keys(table, GATES_KEYS),
    })
}

fn validate_paths(
    entries: &[(String, ContractValue)],
    recipes: &BTreeMap<String, Recipe>,
    declared: &str,
) -> Result<BTreeMap<String, Vec<String>>, Refusal> {
    if recipes.contains_key(GATES_FULL) && lookup(entries, GATES_FULL).is_some() {
        return Err(contract_error(format!(
            "gates.paths.{GATES_FULL} is reserved for globs that force every recipe; rename \
             the recipe called {GATES_FULL}"
        )));
    }
    let mut paths = BTreeMap::new();
    for (owner, globs) in entries {
        if owner != GATES_FULL && !recipes.contains_key(owner) {
            return Err(contract_error(format!(
                "gates.paths names an undeclared recipe: {owner}; declared: {declared} (or \
                 {GATES_FULL})"
            )));
        }
        let malformed = || {
            contract_error(format!(
                "gates.paths.{owner} must be a list of non-empty glob patterns"
            ))
        };
        let items = match globs {
            ContractValue::Array(items) if !items.is_empty() => items,
            _ => return Err(malformed()),
        };
        let mut patterns = Vec::with_capacity(items.len());
        for item in items {
            let ContractValue::String(pattern) = item else {
                return Err(malformed());
            };
            let stripped = pattern.trim_end_matches('/');
            if stripped.is_empty() {
                return Err(malformed());
            }
            relative_input(stripped)?;
            patterns.push(pattern.clone());
        }
        paths.insert(owner.clone(), patterns);
    }
    Ok(paths)
}

/// The gate's changed-files manifest, as the oracle's `load_manifest`
/// returns it: the changed files sorted and without duplicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// The merge base.
    pub base_sha: String,
    /// The head.
    pub head_sha: String,
    /// The head's kind.
    pub kind: HeadKind,
    /// The changed paths, relative to the worktree.
    pub changed_files: Vec<String>,
}

/// The selection decision `buildctl affected` prints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Always [`CAPABILITY`].
    pub capability: String,
    /// The manifest's head kind.
    pub kind: HeadKind,
    /// The manifest's merge base.
    pub base_sha: String,
    /// The manifest's head.
    pub head_sha: String,
    /// How many changed files the manifest lists.
    pub changed: u64,
    /// What to run.
    #[serde(flatten)]
    pub selection: Selection,
}

/// What a [`Decision`] selects, tagged by `mode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum Selection {
    /// Run every recipe (or the one recipe) completely.
    Full {
        /// Why.
        reason: String,
        /// The recipe of a one-recipe decision.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipe: Option<String>,
    },
    /// Run some recipes and skip others. The gate's view carries `narrowed`
    /// and `reasons`; a one-recipe decision carries `recipe` and `reason`.
    Recipes {
        /// The recipe of a one-recipe decision.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recipe: Option<String>,
        /// The recipes to run.
        run: Vec<String>,
        /// The recipes to skip.
        skipped: Vec<String>,
        /// The Bazel recipes that are submitted and narrow inside their job.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        narrowed: Option<Vec<String>>,
        /// Why, per recipe.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reasons: Option<BTreeMap<String, String>>,
        /// Why, for a one-recipe decision.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Run only these Bazel tests: a candidate list, which a consumer
    /// intersects with the tests the complete recipe runs.
    Targets {
        /// The recipe.
        recipe: String,
        /// The affected test labels.
        tests: Vec<String>,
        /// The source labels of the changed files.
        files: Vec<String>,
    },
}

impl Decision {
    /// The wire spelling of the decision's mode.
    pub fn mode(&self) -> &'static str {
        match self.selection {
            Selection::Full { .. } => "full",
            Selection::Recipes { .. } => "recipes",
            Selection::Targets { .. } => "targets",
        }
    }

    /// The recipe of a one-recipe decision.
    pub fn recipe(&self) -> Option<&str> {
        match &self.selection {
            Selection::Full { recipe, .. } | Selection::Recipes { recipe, .. } => recipe.as_deref(),
            Selection::Targets { recipe, .. } => Some(recipe),
        }
    }

    /// Whether acting on the decision runs less than the complete recipe (the
    /// oracle's `affected.narrowed`): Bazel targets, or a skipped recipe.
    pub fn narrowed(&self) -> bool {
        match &self.selection {
            Selection::Full { .. } => false,
            Selection::Recipes { skipped, .. } => !skipped.is_empty(),
            Selection::Targets { .. } => true,
        }
    }
}

/// The line a job appends to its decision file for one in-job decision
/// (the oracle's `affected.summary`): counts and digests, never the labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionSummary {
    /// Always [`CAPABILITY`].
    pub capability: String,
    /// The decision's recipe.
    pub recipe: Option<String>,
    /// The decision's mode.
    pub mode: String,
    /// The decision's reason; none for Bazel targets.
    pub reason: Option<String>,
    /// The head kind.
    pub kind: HeadKind,
    /// The merge base.
    pub base_sha: String,
    /// The head.
    pub head_sha: String,
    /// How many changed files the manifest lists.
    pub changed: u64,
    /// How many tests the decision names.
    pub tests: u64,
    /// The SHA-256 of the test labels joined by newlines; none without tests.
    pub tests_sha256: Option<String>,
    /// The recipes run; none for a full or targets decision.
    pub run: Option<Vec<String>>,
    /// The recipes skipped; none for a full or targets decision.
    pub skipped: Option<Vec<String>>,
    /// The SHA-256 of the manifest file the job was given.
    pub manifest_sha256: String,
    /// Whether the decision runs less than the complete recipe.
    pub narrowed: bool,
}

impl DecisionSummary {
    /// The summary of `decision` for a manifest whose bytes hash to
    /// `manifest_sha256`.
    pub fn of(decision: &Decision, manifest_sha256: &str) -> Self {
        let (reason, tests, run, skipped) = match &decision.selection {
            Selection::Full { reason, .. } => (Some(reason.clone()), &[][..], None, None),
            Selection::Recipes {
                reason,
                run,
                skipped,
                ..
            } => (
                reason.clone(),
                &[][..],
                Some(run.clone()),
                Some(skipped.clone()),
            ),
            Selection::Targets { tests, .. } => (None, tests.as_slice(), None, None),
        };
        DecisionSummary {
            capability: CAPABILITY.to_owned(),
            recipe: decision.recipe().map(str::to_owned),
            mode: decision.mode().to_owned(),
            reason,
            kind: decision.kind,
            base_sha: decision.base_sha.clone(),
            head_sha: decision.head_sha.clone(),
            changed: decision.changed,
            tests: tests.len() as u64,
            tests_sha256: (!tests.is_empty()).then(|| sha256_hex(tests.join("\n").as_bytes())),
            run,
            skipped,
            manifest_sha256: manifest_sha256.to_owned(),
            narrowed: decision.narrowed(),
        }
    }
}

/// What a worker records in the job receipt from the job's decision file
/// (the oracle's `worker.affected_receipt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedRecord {
    /// The decisions read, bounded.
    pub decisions: Vec<DecisionEntry>,
    /// Whether any decision ran less than the complete recipe. Unreadable or
    /// unexpected content counts as narrowed, so no verifier pass is recorded.
    pub narrowed: bool,
    /// The Python exception that stopped the read, when one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The number of decisions read, when more than the bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisions_total: Option<u64>,
}

/// One decision as a receipt keeps it: bounded text, bounded counts and up
/// to a bounded number of skipped names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEntry {
    /// The recipe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipe: Option<String>,
    /// The mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The head kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The merge base.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_sha: Option<String>,
    /// The head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_sha: Option<String>,
    /// The digest of the test labels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests_sha256: Option<String>,
    /// The digest of the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    /// The changed-file count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed: Option<u64>,
    /// The test count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tests: Option<u64>,
    /// The skipped names, as Python's `str()` spells each value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<String>>,
}

/// The lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub mod py {
    //! The Python text rules the oracle's messages and checks depend on.

    use std::fmt::Write as _;

    /// Python's `repr()` of a string.
    ///
    /// Exact for ASCII. A non-ASCII character is escaped when
    /// [`is_printable`] says Python would; for an unassigned code point the
    /// two can differ, which changes only the message text.
    pub fn repr(text: &str) -> String {
        let quote = if text.contains('\'') && !text.contains('"') {
            '"'
        } else {
            '\''
        };
        let mut out = String::with_capacity(text.len() + 2);
        out.push(quote);
        for c in text.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                c if c == quote => {
                    out.push('\\');
                    out.push(c);
                }
                c if is_printable(c) => out.push(c),
                c => {
                    let code = u32::from(c);
                    let _ = if code <= 0xff {
                        write!(out, "\\x{code:02x}")
                    } else if code <= 0xffff {
                        write!(out, "\\u{code:04x}")
                    } else {
                        write!(out, "\\U{code:08x}")
                    };
                }
            }
        }
        out.push(quote);
        out
    }

    /// Python's `str.isprintable` for one character, for ASCII and for the
    /// assigned non-printable characters: controls, separators other than
    /// the space, format characters and private use.
    pub fn is_printable(c: char) -> bool {
        let code = u32::from(c);
        if code < 0x7f {
            return code >= 0x20;
        }
        !matches!(
            code,
            0x7f..=0xa0
                | 0xad
                | 0x600..=0x605
                | 0x61c
                | 0x6dd
                | 0x70f
                | 0x890..=0x891
                | 0x8e2
                | 0x1680
                | 0x180e
                | 0x2000..=0x200f
                | 0x2028..=0x202f
                | 0x205f..=0x2064
                | 0x2066..=0x206f
                | 0x3000
                | 0xe000..=0xf8ff
                | 0xfdd0..=0xfdef
                | 0xfeff
                | 0xfff9..=0xfffb
                | 0xfffe..=0xffff
                | 0x110bd
                | 0x110cd
                | 0x13430..=0x1343f
                | 0x1bca0..=0x1bca3
                | 0x1d173..=0x1d17a
                | 0xe0001
                | 0xe0020..=0xe007f
                | 0xf0000..=0x10ffff
        )
    }

    /// Python's `str.isspace` for one character: Unicode white space and the
    /// four information separators U+001C to U+001F.
    pub fn is_space(c: char) -> bool {
        c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
    }

    /// Python's `str.strip()` without arguments.
    pub fn strip(text: &str) -> &str {
        text.trim_matches(is_space)
    }

    /// Python's `str.splitlines()`: every line boundary Python knows, with
    /// `\r\n` as one boundary, and no empty last line after a final boundary.
    pub fn splitlines(text: &str) -> Vec<&str> {
        let mut lines = Vec::new();
        let mut start = 0;
        let mut chars = text.char_indices().peekable();
        while let Some((at, c)) = chars.next() {
            if matches!(
                c,
                '\n' | '\r'
                    | '\u{0b}'
                    | '\u{0c}'
                    | '\u{1c}'
                    | '\u{1d}'
                    | '\u{1e}'
                    | '\u{85}'
                    | '\u{2028}'
                    | '\u{2029}'
            ) {
                lines.push(&text[start..at]);
                let mut end = at + c.len_utf8();
                if c == '\r' && matches!(chars.peek(), Some((_, '\n'))) {
                    chars.next();
                    end += 1;
                }
                start = end;
            }
        }
        if start < text.len() {
            lines.push(&text[start..]);
        }
        lines
    }

    /// The parts of a POSIX `pathlib` path: separators collapse and `.`
    /// components drop.
    pub fn parts(path: &str) -> Vec<&str> {
        path.split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect()
    }

    /// `str(PurePosixPath(path))` for a relative path.
    pub fn normalize(path: &str) -> String {
        let parts = parts(path);
        if parts.is_empty() {
            ".".to_owned()
        } else {
            parts.join("/")
        }
    }

    /// `PurePosixPath(path).name`: the last part, or empty.
    pub fn name(path: &str) -> &str {
        parts(path).last().copied().unwrap_or("")
    }

    /// The oracle's `common.relative` refusal: an absolute path, no parts, or
    /// a part that is `..` or `.git`.
    pub fn unsafe_relative(path: &str) -> bool {
        let parts = parts(path);
        path.starts_with('/')
            || parts.is_empty()
            || parts.iter().any(|p| matches!(*p, ".." | ".git"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repr_follows_python() {
        assert_eq!(py::repr("a b"), "'a b'");
        assert_eq!(py::repr("q'u"), "\"q'u\"");
        assert_eq!(py::repr("q'\"u"), "'q\\'\"u'");
        assert_eq!(
            py::repr("a\tb\x1c\u{a0}\u{2028}é😀"),
            "'a\\tb\\x1c\\xa0\\u2028é😀'"
        );
    }

    #[test]
    fn splitlines_and_strip_follow_python() {
        assert_eq!(
            py::splitlines("a\r\nb\rc\n\nd\u{0b}e\n"),
            ["a", "b", "c", "", "d", "e"]
        );
        assert!(py::splitlines("").is_empty());
        assert_eq!(py::strip("\u{1f} x \u{3000}"), "x");
    }

    #[test]
    fn paths_follow_pathlib() {
        assert_eq!(py::normalize("vendor//x/./y/"), "vendor/x/y");
        assert!(py::unsafe_relative("."));
        assert!(py::unsafe_relative("a/../b"));
        assert!(py::unsafe_relative("a/.git/x"));
        assert!(!py::unsafe_relative("a/.gitx"));
        assert_eq!(py::name("x/BUILD.bazel/"), "BUILD.bazel");
    }

    #[test]
    fn names_follow_the_oracle_patterns() {
        assert!(recipe_name_ok(&"x".repeat(64)));
        assert!(!recipe_name_ok(&"x".repeat(65)));
        assert!(!recipe_name_ok("-lead"));
        assert!(secret_name_ok("fleet-bazel-cache"));
        assert!(!secret_name_ok("Fleet"));
        let rules = ContractRules::oracle();
        assert_eq!(look_alike("Bw_Bazel", &rules), Some("bw-bazel"));
        assert_eq!(look_alike("bw-bazel", &rules), None);
        assert_eq!(look_alike("ensemble-native-gate", &rules), None);
    }

    #[test]
    fn a_summary_digests_the_tests() {
        let decision = Decision {
            capability: CAPABILITY.to_owned(),
            kind: HeadKind::Pr,
            base_sha: "a".repeat(40),
            head_sha: "b".repeat(40),
            changed: 1,
            selection: Selection::Targets {
                recipe: "bazel-gate".to_owned(),
                tests: vec!["//a:t".to_owned(), "//b:t".to_owned()],
                files: vec!["//a:x".to_owned()],
            },
        };
        let summary = DecisionSummary::of(&decision, "m");
        assert_eq!(summary.tests, 2);
        assert_eq!(summary.tests_sha256, Some(sha256_hex(b"//a:t\n//b:t")));
        assert!(summary.narrowed);
        assert_eq!(summary.reason, None);
    }
}
