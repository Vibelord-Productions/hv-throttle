//! Exact, maintained metadata. Membership and metadata are independent evidence:
//! a name in this registry is not proof that an account can use it.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use super::{validate_metadata, validate_model_id, validate_name, ModelCapabilities, ModelLimits};

use crate::pricing::strict_api_price_rates_at;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ModelMetadata {
    pub id: String,
    pub name: String,
    pub limits: ModelLimits,
    pub capabilities: ModelCapabilities,
}

impl ModelMetadata {
    pub fn validate(&self) -> Result<()> {
        validate_model_id(&self.id, "inventory model id")?;
        validate_name(&self.name)?;
        validate_metadata(&self.limits, &self.capabilities)
    }

    /// Multiple accounts may disagree about limits. Advertise their conservative
    /// common capability, never a union that promises an unsupported modality.
    pub fn intersect(&mut self, other: &Self) -> Result<()> {
        self.limits.context = self.limits.context.min(other.limits.context);
        self.limits.output = self.limits.output.min(other.limits.output);
        self.limits.input = match (self.limits.input, other.limits.input) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(input) = self.limits.input.as_mut() {
            *input = (*input).min(self.limits.context);
        }
        self.capabilities.tools &= other.capabilities.tools;
        self.capabilities
            .input
            .retain(|value| other.capabilities.input.contains(value));
        self.capabilities
            .output
            .retain(|value| other.capabilities.output.contains(value));
        self.validate()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    schema: String,
    revision: String,
    retrieved_at: String,
    source_url: String,
    models: Vec<Record>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    surface: String,
    provider_id: String,
    id: String,
    name: String,
    limits: ModelLimits,
    capabilities: ModelCapabilities,
}

type Index = BTreeMap<String, BTreeMap<String, ModelMetadata>>;

// Registry text modalities and positive "output" values are not sufficient
// evidence of text generation: these exact provider records describe embedding
// endpoints/dimensions. Keep this semantic guard separate from shape validation.
const NON_GENERATIVE: &[(&str, &str)] = &[
    ("gemini", "gemini-embedding-001"),
    ("gemini", "gemini-embedding-2"),
    ("mistral", "mistral-embed"),
    ("openai-api", "text-embedding-3-large"),
    ("openai-api", "text-embedding-3-small"),
    ("openai-api", "text-embedding-ada-002"),
];

// Metadata lookup is not active serving-surface membership. These lifecycle/
// endpoint qualifications are sourced separately in METADATA.md: native Codex
// retirement does not remove the still-valid public API metadata for that ID.
const AUTOMATIC_EXCLUSIONS: &[(&str, &str)] = &[
    ("codex", "gpt-5.2"),
    ("codex", "gpt-5.4"),
    ("codex", "gpt-5.4-mini"),
    ("codex", "gpt-5.5"),
    ("codex", "gpt-daybreak-blue-latest"),
    ("codex", "gpt-daybreak-red-latest"),
    ("openai-api", "gpt-daybreak-blue-latest"),
    ("openai-api", "gpt-daybreak-red-latest"),
    ("openai-api", "gpt-realtime-2.1"),
    ("openai-api", "gpt-5.3-codex-spark"),
];

// Policy marker folded into the membership digest. The `claude` surface is
// served by a pool whose paid API overflow refuses any id without an exact
// strict price row (DEF-1216 / DEF-1380 class: an unpriced id silently loses
// its overflow lane while the subscription pool cools). Automatic membership on
// that surface therefore also requires `pricing::strict_api_price_rates_at`.
// Explicit `[[model_catalog.models]]` declarations are operator overrides and
// are not filtered by this predicate. The bundle itself is held to the same
// price evidence by the BEY-6298 price gate in this module's tests: every
// bundled id on a paid-overflow surface has a strict price row or a reviewed
// `KNOWN_UNPRICED_IDS` entry citing the Linear issue that owns it.
const CLAUDE_STRICT_PRICE_GATE: &str = "claude-automatic-membership-requires-strict-api-price:v1";

/// Bundled-metadata surfaces whose ids can reach a pool's paid API overflow
/// lane. That lane prices with `pricing::strict_api_price_rates_at` and refuses
/// an id without an exact row (`OverflowBudget::Unpriced` in `src/proxy.rs`).
/// `claude` spills to the Anthropic API overflow and `codex` to the OpenAI API
/// overflow. `openai-api` is that OpenAI API account's own surface: the account
/// is an ordinary inventory source in the `codex` pool, so without a complete
/// live inventory `fallback("openai-api")` is projected as automatic `codex`
/// rows, and every dispatch to it reserves paid overflow budget (BEY-6298). The
/// BEY-6298 price gate in this module's tests checks every bundled id on these
/// surfaces.
pub(super) const PAID_OVERFLOW_SURFACES: [&str; 3] = ["claude", "codex", "openai-api"];

/// Whether `id` is a bundled, not automatically excluded id on a paid-overflow
/// surface with no strict price row. The BEY-6298 price gate holds this set
/// equal to the reviewed `KNOWN_UNPRICED_IDS` allowlist, so it is fixed and
/// bounded; the `overflow_unpriced` refusal counter (BEY-6298) always keeps
/// these ids as their own labels. An unreadable bundle admits none.
pub(super) fn bundled_unpriced_on_paid_overflow_surface(id: &str) -> bool {
    strict_api_price_rates_at(id, false).is_none()
        && PAID_OVERFLOW_SURFACES.iter().any(|&surface| {
            !AUTOMATIC_EXCLUSIONS.contains(&(surface, id))
                && matches!(exact(surface, id), Ok(Some(_)))
        })
}

pub(super) fn automatic_eligible(surface: &str, id: &str) -> bool {
    !NON_GENERATIVE.contains(&(surface, id))
        && !AUTOMATIC_EXCLUSIONS.contains(&(surface, id))
        && (surface != "claude" || strict_api_price_rates_at(id, false).is_some())
}

pub(super) fn membership_policy_revision() -> &'static str {
    static REVISION: OnceLock<String> = OnceLock::new();
    use sha2::{Digest, Sha256};
    REVISION.get_or_init(|| {
        let policy = (
            NON_GENERATIVE,
            AUTOMATIC_EXCLUSIONS,
            CLAUDE_STRICT_PRICE_GATE,
        );
        hex::encode(Sha256::digest(
            serde_json::to_vec(&policy).expect("static qualification tuples serialize"),
        ))
    })
}

fn parse_registry(text: &str) -> Result<Index> {
    let registry: Registry = serde_json::from_str(text)?;
    if registry.schema != "throttle.model-metadata.v1"
        || registry.revision.len() != 64
        || !registry
            .revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        || registry.retrieved_at != RETRIEVED_AT
        || registry.source_url != "https://models.dev/api.json"
    {
        bail!("incompatible maintained model metadata");
    }
    let mut index = Index::new();
    for record in registry.models {
        if NON_GENERATIVE.contains(&(record.surface.as_str(), record.id.as_str())) {
            bail!("non-generative model cannot supply generation metadata");
        }
        super::validate_identifier(&record.surface, "metadata surface")?;
        super::validate_identifier(&record.provider_id, "metadata provider")?;
        // Native logical ids are not provider enum spellings. Validate the
        // frozen mapping without invoking Provider::from_str's default arm.
        let provider_id = match record.surface.as_str() {
            "claude" => "anthropic",
            "codex" | "openai-api" => "openai",
            "zai" => super::ZAI_PROVIDER_ID,
            other => other,
        };
        if record.provider_id != provider_id {
            bail!("maintained model metadata has a foreign logical provider");
        }
        let mut model = ModelMetadata {
            id: record.id,
            name: record.name,
            limits: record.limits,
            capabilities: record.capabilities,
        };
        model.validate()?;
        model.capabilities.input.sort();
        model.capabilities.output.sort();
        if index
            .entry(record.surface)
            .or_default()
            .insert(model.id.clone(), model)
            .is_some()
        {
            bail!("duplicate maintained model metadata");
        }
    }
    Ok(index)
}

/// When the maintained metadata was read from its source (`source_url`),
/// `YYYY-MM-DD`. The registry is refused unless it says exactly this.
pub(super) const RETRIEVED_AT: &str = "2026-10-16";

/// The maintained metadata's pin revision, 64 lowercase hex digits: the
/// `revision` the registry carries, read only once the registry itself has
/// validated. A catalogue entry's limits cite it (`hv_inference::catalog::
/// controls::LimitsSource::Inventory`).
pub(super) fn pinned_revision() -> Result<&'static str> {
    #[derive(Deserialize)]
    struct Pin {
        revision: String,
    }
    static PIN: OnceLock<std::result::Result<String, String>> = OnceLock::new();
    registry()?;
    PIN.get_or_init(|| {
        serde_json::from_str::<Pin>(include_str!("metadata.json"))
            .map(|pin| pin.revision)
            .map_err(|_| "invalid maintained model metadata".to_owned())
    })
    .as_deref()
    .map_err(|error| anyhow::anyhow!("{error}"))
}

fn registry() -> Result<&'static Index> {
    static INDEX: OnceLock<std::result::Result<Index, String>> = OnceLock::new();
    // The data is maintained in a separate file lane. No OpenCode installation,
    // ambient catalog or model-prefix heuristic participates in this index.
    INDEX
        .get_or_init(|| {
            parse_registry(include_str!("metadata.json"))
                .map_err(|_| "invalid maintained model metadata".to_owned())
        })
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error}"))
}

pub(super) fn exact(surface: &str, id: &str) -> Result<Option<ModelMetadata>> {
    Ok(registry()?
        .get(surface)
        .and_then(|models| models.get(id))
        .cloned())
}

pub(super) fn fallback(surface: &str) -> Result<Vec<ModelMetadata>> {
    Ok(registry()?
        .get(surface)
        .map(|models| {
            models
                .values()
                .filter(|row| automatic_eligible(surface, &row.id))
                .cloned()
                .collect()
        })
        .unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::pricing::{is_openai_price_row, ApiPriceRates};

    #[test]
    fn maintained_metadata_is_exact_complete_and_not_a_prefix_or_installed_catalog() {
        let registry = registry().unwrap();
        for surface in ["claude", "codex", "kimi", "deepseek", "zai"] {
            let rows = registry.get(surface).expect("native metadata surface");
            assert!(
                !rows.is_empty(),
                "native fallback needs real maintained records"
            );
            for row in rows.values() {
                row.validate().unwrap();
                assert_eq!(exact(surface, &row.id).unwrap().as_ref(), Some(row));
                assert!(exact(surface, &format!("{}-future-unlisted", row.id))
                    .unwrap()
                    .is_none());
            }
        }
        assert!(exact("deepseek", "deepseek-chat").unwrap().is_none());
        assert!(exact("deepseek", "deepseek-reasoner").unwrap().is_none());
        assert!(exact("codex", "unknown-future-model").unwrap().is_none());
    }

    #[test]
    fn native_supported_context_is_exact_and_keeps_retired_and_public_api_surfaces_separate() {
        for id in [
            "gpt-5.6-luna",
            "gpt-5.6-sol",
            "gpt-5.6-terra",
            "gpt-6-astra",
            "gpt-6-luna",
            "gpt-6-sol",
            "gpt-6.1-sol",
            "gpt-6.1-terra",
        ] {
            let native = exact("codex", id).unwrap().unwrap();
            assert_eq!(
                native.limits,
                ModelLimits {
                    context: 872_000,
                    input: Some(872_000),
                    output: 128_000
                }
            );
            let public = exact("openai-api", id).unwrap().unwrap();
            assert_eq!(
                public.limits,
                ModelLimits {
                    context: 1_050_000,
                    input: Some(922_000),
                    output: 128_000
                }
            );
            assert!(!native
                .capabilities
                .input
                .contains(&super::super::Modality::Pdf));
            assert!(public
                .capabilities
                .input
                .contains(&super::super::Modality::Pdf));
        }
        assert_eq!(
            exact("codex", "gpt-5.5").unwrap().unwrap().limits.context,
            272_000,
            "a seven-model correction must not extrapolate to unrelated retired metadata"
        );
        assert!(exact("codex", "gpt-6.1-sol-future").unwrap().is_none());
        assert_eq!(
            fallback("codex").unwrap().len(),
            8,
            "the seven corrected GPTs plus GPT-6.1 Terra (BEY-7181); nothing else moved"
        );
    }

    #[test]
    fn embeddings_are_not_generators_even_with_text_modalities_and_positive_output_dimensions() {
        let clean: serde_json::Value = serde_json::from_str(include_str!("metadata.json")).unwrap();
        for &(surface, id) in NON_GENERATIVE {
            assert!(
                exact(surface, id).unwrap().is_none(),
                "{surface}/{id} is not a generation endpoint"
            );
            let mut poisoned = clean.clone();
            let mut model = poisoned["models"][0].clone();
            model["surface"] = surface.into();
            model["provider_id"] = (if surface == "openai-api" {
                "openai"
            } else {
                surface
            })
            .into();
            model["id"] = id.into();
            model["capabilities"]["tools"] = false.into();
            poisoned["models"].as_array_mut().unwrap().push(model);
            let error = parse_registry(&poisoned.to_string()).unwrap_err();
            assert!(
                error.to_string().contains("non-generative"),
                "wrong semantic detector: {error}"
            );
        }
        assert!(
            !exact("groq", "allam-2-7b")
                .unwrap()
                .unwrap()
                .capabilities
                .tools,
            "a legitimate tools=false generator must remain available"
        );
    }

    #[test]
    fn serving_surface_qualification_is_separate_from_exact_metadata_and_false_tools() {
        for &(surface, id) in AUTOMATIC_EXCLUSIONS {
            assert!(
                exact(surface, id).unwrap().is_some(),
                "retain historical/other-surface metadata for {surface}/{id}"
            );
            assert!(!automatic_eligible(surface, id));
            assert!(fallback(surface).unwrap().iter().all(|row| row.id != id));
        }
        assert!(
            automatic_eligible("openai-api", "gpt-5.4"),
            "native retirement is not public API retirement"
        );
        assert!(fallback("openai-api")
            .unwrap()
            .iter()
            .any(|row| row.id == "gpt-5.4"));
        assert!(fallback("groq")
            .unwrap()
            .iter()
            .any(|row| row.id == "allam-2-7b" && !row.capabilities.tools));
        // 30 + GPT-6.1 Terra and 7 + GPT-6.1 Terra (BEY-7181).
        assert_eq!(fallback("openai-api").unwrap().len(), 31);
        assert_eq!(fallback("codex").unwrap().len(), 8);
        assert_eq!(membership_policy_revision().len(), 64);
    }

    /// The pinned Codex 0.166.0 bundle (`codex-rs/models-manager/models.json`
    /// at `6ff1e1ca3b30fc8b914720681fcf5fe62e95f856`, SHA-256 `1384625c…`)
    /// marks these bundled ids `visibility: "hide"` (BEY-7181). A hidden native
    /// id keeps its exact lookup metadata but is never advertised as automatic
    /// membership, whatever else qualifies it (the Daybreak aliases are also
    /// deprecated). The bundle's third hidden id, `codex-auto-review`, has no
    /// complete registry record and stays absent instead of gaining invented
    /// facts.
    const PINNED_HIDDEN_NATIVE: &[(&str, &str)] = &[
        ("codex", "gpt-daybreak-blue-latest"),
        ("codex", "gpt-daybreak-red-latest"),
    ];

    /// Every way the bundle or `exclusions` would lose a pinned hidden flag,
    /// one line each. Pure over its inputs so the detector can plant a
    /// violation in memory.
    fn hidden_flag_findings(
        index: &Index,
        exclusions: &[(&'static str, &'static str)],
    ) -> Vec<String> {
        let mut findings = Vec::new();
        for &(surface, id) in PINNED_HIDDEN_NATIVE {
            if index.get(surface).and_then(|rows| rows.get(id)).is_none() {
                findings.push(format!(
                    "{surface}/{id}: pinned hidden id lost its exact lookup metadata"
                ));
            }
            if !exclusions.contains(&(surface, id)) {
                findings.push(format!(
                    "{surface}/{id}: pinned hidden id is not an automatic exclusion; it would be \
                     advertised although the native client hides it"
                ));
            }
        }
        findings
    }

    /// BEY-7181 hidden-model flags and source-pinned Daybreak limits. The two
    /// deprecated aliases are not native-ceiling records, so they keep the
    /// pinned bundle's default `context_window` (272,000 and 372,000), never its
    /// larger `max_context_window` or the public API's 1,050,000.
    #[test]
    fn pinned_hidden_codex_models_keep_lookup_metadata_and_never_enter_membership() {
        let index = registry().unwrap();
        let findings = hidden_flag_findings(index, AUTOMATIC_EXCLUSIONS);
        assert!(findings.is_empty(), "{findings:#?}");
        for &(surface, id) in PINNED_HIDDEN_NATIVE {
            assert!(!automatic_eligible(surface, id), "{surface}/{id}");
            assert!(fallback(surface).unwrap().iter().all(|row| row.id != id));
        }
        assert_eq!(
            exact("codex", "gpt-daybreak-blue-latest")
                .unwrap()
                .unwrap()
                .limits,
            ModelLimits {
                context: 272_000,
                input: Some(272_000),
                output: 128_000
            }
        );
        assert_eq!(
            exact("codex", "gpt-daybreak-red-latest")
                .unwrap()
                .unwrap()
                .limits,
            ModelLimits {
                context: 372_000,
                input: Some(272_000),
                output: 128_000
            }
        );
        assert!(exact("codex", "codex-auto-review").unwrap().is_none());
        // Prove the detector: dropping a hidden id's exclusion is reported.
        for &(surface, id) in PINNED_HIDDEN_NATIVE {
            let remaining: Vec<(&'static str, &'static str)> = AUTOMATIC_EXCLUSIONS
                .iter()
                .copied()
                .filter(|entry| *entry != (surface, id))
                .collect();
            let findings = hidden_flag_findings(index, &remaining);
            assert_eq!(findings.len(), 1, "{findings:#?}");
            assert!(
                findings[0].starts_with(&format!(
                    "{surface}/{id}: pinned hidden id is not an automatic exclusion"
                )),
                "{findings:#?}"
            );
        }
    }

    /// BEY-7181: GPT-6.1 Terra joins the bundle from the pinned 0.166.0 Codex
    /// bundle (`context_window` 500,000, `max_context_window` 872,000, text and
    /// image) and the exact models.dev record (1,050,000 context, 922,000
    /// input, 128,000 output, tools). The native row takes the supported
    /// 872,000 ceiling like the seven corrected GPTs; the public row keeps the
    /// registry tuple and PDF input. It has a strict price row, so it is
    /// automatic on both surfaces and outside the unpriced allowlist.
    #[test]
    fn gpt_6_1_terra_is_a_priced_automatic_native_and_public_row() {
        use super::super::Modality;
        let native = exact("codex", "gpt-6.1-terra").unwrap().unwrap();
        assert_eq!(native.name, "GPT-6.1 Terra");
        assert_eq!(
            native.limits,
            ModelLimits {
                context: 872_000,
                input: Some(872_000),
                output: 128_000
            }
        );
        assert!(native.capabilities.tools);
        assert_eq!(native.capabilities.input.len(), 2);
        assert!(native.capabilities.input.contains(&Modality::Text));
        assert!(native.capabilities.input.contains(&Modality::Image));
        let public = exact("openai-api", "gpt-6.1-terra").unwrap().unwrap();
        assert_eq!(
            public.limits,
            ModelLimits {
                context: 1_050_000,
                input: Some(922_000),
                output: 128_000
            }
        );
        assert!(public.capabilities.input.contains(&Modality::Pdf));
        assert!(strict_api_price_rates_at("gpt-6.1-terra", false).is_some());
        assert!(!bundled_unpriced_on_paid_overflow_surface("gpt-6.1-terra"));
        for surface in ["codex", "openai-api"] {
            assert!(automatic_eligible(surface, "gpt-6.1-terra"), "{surface}");
            assert!(
                fallback(surface)
                    .unwrap()
                    .iter()
                    .any(|row| row.id == "gpt-6.1-terra"),
                "{surface}"
            );
        }
    }

    /// NEW-HAIKU detector: an automatic `claude` row without a strict API
    /// price would be refused by the paid overflow gate as "unpriced model"
    /// whenever the subscription pool cools. Membership is gated on pricing;
    /// exact lookup metadata is retained. Haiku 5.5, the first instance, is
    /// readmitted by its sourced price row (BEY-6298); the dated Opus 4.5
    /// snapshot is the remaining bundled unpriced Claude id.
    #[test]
    fn claude_automatic_membership_requires_a_strict_api_price_row() {
        let unpriced = "claude-opus-4-5-20251101";
        assert!(
            exact("claude", unpriced).unwrap().is_some(),
            "lookup metadata for the unpriced id is retained"
        );
        assert!(
            strict_api_price_rates_at(unpriced, false).is_none(),
            "{unpriced} has no recorded rate"
        );
        assert!(!automatic_eligible("claude", unpriced));
        let priced = [
            "claude-fable-5-2",
            "claude-mythos-5-2",
            "claude-sonnet-5-5",
            "claude-opus-5-5",
            "claude-haiku-5-5",
        ];
        for id in priced {
            assert!(automatic_eligible("claude", id), "{id} is priced");
        }
        let rows = fallback("claude").unwrap();
        assert!(rows.iter().all(|row| row.id != unpriced));
        for id in priced {
            assert!(rows.iter().any(|row| row.id == id), "{id} must survive");
        }
        for row in &rows {
            assert!(
                strict_api_price_rates_at(&row.id, false).is_some(),
                "automatic claude row {} is unpriced",
                row.id
            );
        }
        let all = registry().unwrap()["claude"].len();
        // The base's 17 records plus Fable 5.2 and Mythos 5.2 (BEY-7887).
        assert_eq!(all, 19, "all maintained Claude records remain available");
        assert_eq!(
            rows.len(),
            all - 1,
            "exactly the one unpriced record (opus-4-5-20251101) leaves membership"
        );
        // The gate is surface-scoped: other surfaces do not consult Claude prices.
        assert!(automatic_eligible("openai-api", "gpt-5.4"));
        assert!(automatic_eligible("deepseek", "deepseek-flash"));
    }

    /// AN AMENDMENT OF THIS TREE (THR-PRICE-ROWS and MODEL-CAPS-NEWEST,
    /// 2026-11-25). The gate above makes a price row the key to automatic
    /// membership, so the three price rows THR-PRICE-ROWS adds also let a
    /// `claude` pool take these ids from a provider listing that reports
    /// them. The bundled list holds Fable 5.2 and Mythos 5.2, the donor's two
    /// supplements (BEY-7887), and still no Mythos 5.1: a pool that reads only
    /// the bundled list offers the two and not the third.
    #[test]
    fn the_three_newly_priced_claude_models_are_eligible_and_two_of_them_are_bundled() {
        let bundled = fallback("claude").unwrap();
        for id in ["claude-fable-5-2", "claude-mythos-5-1", "claude-mythos-5-2"] {
            assert!(
                automatic_eligible("claude", id),
                "{id} has a price row, so a listing that reports it is taken"
            );
        }
        for id in ["claude-fable-5-2", "claude-mythos-5-2"] {
            assert!(
                exact("claude", id).unwrap().is_some(),
                "{id} is in the bundled metadata"
            );
            assert!(
                bundled.iter().any(|row| row.id == id),
                "{id} is in the bundled list"
            );
        }
        let absent = "claude-mythos-5-1";
        assert!(
            exact("claude", absent).unwrap().is_none(),
            "{absent} is not in the bundled metadata"
        );
        assert!(
            bundled.iter().all(|row| row.id != absent),
            "{absent} is not in the bundled list"
        );
    }

    #[test]
    fn membership_policy_digest_covers_the_claude_price_gate() {
        use sha2::{Digest, Sha256};
        let legacy = (NON_GENERATIVE, AUTOMATIC_EXCLUSIONS);
        let without = hex::encode(Sha256::digest(serde_json::to_vec(&legacy).unwrap()));
        assert_ne!(
            membership_policy_revision(),
            without,
            "pool scope must change so clients cannot preserve pre-gate rows"
        );
    }

    // ------------------------------------------------------------------
    // BEY-6298 price gate (the DEF-680 / DEF-1380 / DEF-2099 class): a model
    // id reached the bundle or production traffic without a strict paid-
    // overflow price row, worked on the subscription pool and failed exactly
    // when that pool cooled. Every bundled id on `PAID_OVERFLOW_SURFACES`
    // (including `openai-api`, which the Codex pool's API account projects as
    // automatic `codex` rows) must carry an exact
    // `pricing::strict_api_price_rates_at` row or a reviewed
    // `KNOWN_UNPRICED_IDS` entry citing the tracker issue (`TEAM-<n>`) that owns
    // pricing or retiring it. The frozen defect ledger is not read: its id
    // space is closed (docs/governance/linear-migration-2026-10-25.md) and an
    // issue's state lives in Linear, so the gate checks the key's shape only.
    // `AUTOMATIC_EXCLUSIONS` rows are never advertised and are skipped; an
    // exclusion on `claude` (filtered by strict price instead) is a finding.
    // ------------------------------------------------------------------

    /// One reviewed bundled id with no exact strict paid-overflow price row.
    #[derive(Clone, Copy)]
    struct KnownUnpriced {
        surface: &'static str,
        id: &'static str,
        /// The tracker issue (`TEAM-<n>`) that owns pricing or retiring this id.
        issue: &'static str,
        reason: &'static str,
    }

    const NO_OPENAI_API_ROW: &str =
        "no sourced OpenAI API price row; the Codex paid lane refuses it as overflow_unpriced";
    const PROJECTED_UNPRICED: &str =
        "no sourced OpenAI API price row; projected as a codex row, refused as overflow_unpriced";

    const fn codex(id: &'static str) -> KnownUnpriced {
        KnownUnpriced {
            surface: "codex",
            id,
            issue: "BEY-6298",
            reason: NO_OPENAI_API_ROW,
        }
    }

    const fn api(id: &'static str) -> KnownUnpriced {
        KnownUnpriced {
            surface: "openai-api",
            id,
            issue: "BEY-6298",
            reason: PROJECTED_UNPRICED,
        }
    }

    /// The reviewed allowlist. A new `metadata.json` id on a paid-overflow
    /// surface needs a sourced row in `src/pricing.rs` (as `claude-opus-5-5`
    /// and `claude-haiku-5-5` were added) or an entry here citing the Linear
    /// issue that owns it. An entry whose id gains a price row, leaves the
    /// bundle or becomes an automatic exclusion is stale and fails the gate.
    const KNOWN_UNPRICED_IDS: &[KnownUnpriced] = &[
        KnownUnpriced {
            surface: "claude",
            id: "claude-opus-4-5-20251101",
            issue: "BEY-6298",
            reason: "dated snapshot; only the undated claude-opus-4-5 carries a price row",
        },
        codex("gpt-5.6-luna"),
        codex("gpt-5.6-terra"),
        codex("gpt-6.1-sol"),
        api("gpt-4.1"),
        api("gpt-4.1-mini"),
        api("gpt-4o-2024-08-06"),
        api("gpt-4o-2024-11-20"),
        api("gpt-5-mini"),
        api("gpt-5-nano"),
        api("gpt-5-pro"),
        api("gpt-5.1"),
        api("gpt-5.2"),
        api("gpt-5.2-pro"),
        api("gpt-5.3-codex"),
        api("gpt-5.4-mini"),
        api("gpt-5.4-nano"),
        api("gpt-5.4-pro"),
        api("gpt-5.5-pro"),
        api("gpt-5.6"),
        api("gpt-5.6-luna"),
        api("gpt-5.6-terra"),
        api("gpt-6.1-sol"),
    ];

    /// A tracker issue key: an uppercase team prefix and a positive number.
    fn is_linear_key(value: &str) -> bool {
        let Some((team, digits)) = value.split_once('-') else {
            return false;
        };
        !team.is_empty()
            && team.as_bytes()[0].is_ascii_uppercase()
            && team
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
            && !digits.is_empty()
            && !digits.starts_with('0')
            && digits.bytes().all(|byte| byte.is_ascii_digit())
    }

    #[test]
    fn tracker_key_shape_accepts_generic_uppercase_teams_and_rejects_malformed_ids() {
        assert!(is_linear_key("BEY-12"));
        assert!(is_linear_key("VIBE-7"));
        assert!(!is_linear_key("bey-12"));
        assert!(!is_linear_key("BEY-0"));
        assert!(!is_linear_key("BEY-"));
    }

    /// Every violation of the price gate for `index` under `allowlist` and
    /// `exclusions`, one line each. Pure over its inputs so the self-test can
    /// plant violations in memory without touching any compiled source.
    fn price_gate_findings(
        index: &Index,
        allowlist: &[KnownUnpriced],
        exclusions: &[(&'static str, &'static str)],
    ) -> Vec<String> {
        let mut findings = Vec::new();
        for &(surface, id) in exclusions {
            if surface == "claude" {
                findings.push(format!(
                    "{surface}/{id}: automatic exclusion on the claude surface, which is \
                     filtered by strict price; an exclusion would skip this gate with no \
                     tracking issue"
                ));
            }
        }
        let mut seen = BTreeSet::new();
        for entry in allowlist {
            let label = format!("{}/{}", entry.surface, entry.id);
            if !seen.insert((entry.surface, entry.id)) {
                findings.push(format!("{label}: duplicate KNOWN_UNPRICED_IDS entry"));
            }
            if !PAID_OVERFLOW_SURFACES.contains(&entry.surface) {
                findings.push(format!("{label}: surface is outside the price gate"));
            }
            if !is_linear_key(entry.issue) || entry.reason.trim().is_empty() {
                findings.push(format!(
                    "{label}: an entry must cite an uppercase TEAM-<n> issue and a reason"
                ));
            }
            if index
                .get(entry.surface)
                .and_then(|rows| rows.get(entry.id))
                .is_none()
            {
                findings.push(format!("{label}: stale entry, not a bundled metadata id"));
            }
            if exclusions.contains(&(entry.surface, entry.id)) {
                findings.push(format!(
                    "{label}: stale entry, already an automatic exclusion"
                ));
            }
            if strict_api_price_rates_at(entry.id, false).is_some() {
                findings.push(format!(
                    "{label}: stale entry, the id is now priced; remove it and update {}",
                    entry.issue
                ));
            }
        }
        for surface in PAID_OVERFLOW_SURFACES {
            let Some(rows) = index.get(surface) else {
                findings.push(format!(
                    "{surface}: paid-overflow surface absent from the bundle"
                ));
                continue;
            };
            for id in rows.keys() {
                if exclusions.contains(&(surface, id.as_str()))
                    || strict_api_price_rates_at(id, false).is_some()
                    || allowlist
                        .iter()
                        .any(|entry| entry.surface == surface && entry.id == id)
                {
                    continue;
                }
                findings.push(format!(
                    "{surface}/{id}: bundled id has no exact pricing::strict_api_price_rates_at \
                     row and no KNOWN_UNPRICED_IDS entry; its paid overflow would refuse it once \
                     the subscription pool cools. Add a sourced price row or a reviewed entry \
                     citing its Linear issue (BEY-<n>)."
                ));
            }
        }
        findings
    }

    /// BEY-6298 detector: the shipped bundle and allowlist satisfy the gate,
    /// and the gate examines a non-empty, partly priced set on each surface.
    #[test]
    fn every_paid_overflow_surface_id_has_a_strict_price_row_or_a_reviewed_known_unpriced_entry() {
        let index = registry().unwrap();
        let findings = price_gate_findings(index, KNOWN_UNPRICED_IDS, AUTOMATIC_EXCLUSIONS);
        assert!(
            findings.is_empty(),
            "paid-overflow price gate (BEY-6298):\n{}",
            findings.join("\n")
        );
        for surface in PAID_OVERFLOW_SURFACES {
            let rows = &index[surface];
            assert!(
                rows.keys()
                    .any(|id| strict_api_price_rates_at(id, false).is_some()),
                "{surface}: the gate must examine priced ids, not only allowlisted ones"
            );
        }
        let known_claude = KNOWN_UNPRICED_IDS
            .iter()
            .filter(|entry| entry.surface == "claude")
            .count();
        assert_eq!(
            fallback("claude").unwrap().len(),
            index["claude"].len() - known_claude,
            "exactly the reviewed unpriced Claude ids leave automatic membership"
        );
    }

    /// BEY-6298 label admission is the reviewed allowlist: the bundled unpriced
    /// paid-overflow ids are exactly the distinct `KNOWN_UNPRICED_IDS` ids, so
    /// the refusal counter's always-kept labels are fixed and reviewed.
    #[test]
    fn always_labelled_unpriced_ids_are_exactly_the_reviewed_allowlist() {
        let index = registry().unwrap();
        let admitted: BTreeSet<&str> = PAID_OVERFLOW_SURFACES
            .iter()
            .filter_map(|surface| index.get(*surface))
            .flat_map(|rows| rows.keys())
            .map(String::as_str)
            .filter(|id| bundled_unpriced_on_paid_overflow_surface(id))
            .collect();
        let reviewed: BTreeSet<&str> = KNOWN_UNPRICED_IDS.iter().map(|entry| entry.id).collect();
        assert_eq!(admitted, reviewed);
        assert_eq!(
            reviewed.len(),
            20,
            "distinct reviewed unpriced ids: the 2026-10-25 pin's 22 less gpt-6-sol and \
             gpt-6-luna, priced by BEY-7223 (refusal_taxonomy docs)"
        );
        for id in [
            "claude-sonnet-5-5",
            "gpt-6-astra",
            "gpt-6.1-terra",
            "gpt-6-sol",
            "gpt-6-luna",
            "gpt-daybreak-red-latest",
            "gpt-9.9-unbundled-fixture",
        ] {
            assert!(!bundled_unpriced_on_paid_overflow_surface(id), "{id}");
        }
    }

    // ------------------------------------------------------------------
    // BEY-7223 priority gate. OpenAI bills `service_tier: "priority"` (Codex
    // Fast) at exactly 2x every class, and the Codex paid lane forwards it, so
    // every priced id on the `codex` and `openai-api` surfaces must be an
    // OpenAI row (`pricing::is_openai_price_row`) whose `fast` row is exactly
    // twice its Standard row. The ids come from the bundle itself, not a
    // hand-picked list, and automatic exclusions are examined too: an
    // explicit request can still name one. An unpriced id is the BEY-6298
    // gate's concern and is skipped here.
    // ------------------------------------------------------------------

    /// The bundled surfaces whose ids reach the Codex paid OpenAI API lane.
    const OPENAI_PAID_OVERFLOW_SURFACES: [&str; 2] = ["codex", "openai-api"];

    /// Every violation of the priority rule for `index` under the price
    /// function `rates` and the OpenAI-row predicate `is_openai`, one line
    /// each, plus the `surface/id` labels examined. Pure over its inputs so
    /// the self-test can plant a row that forgot its priority arm without
    /// touching compiled source.
    fn openai_priority_findings(
        index: &Index,
        rates: impl Fn(&str, bool) -> Option<ApiPriceRates>,
        is_openai: impl Fn(&str) -> bool,
    ) -> (Vec<String>, Vec<String>) {
        let mut findings = Vec::new();
        let mut examined = Vec::new();
        for surface in OPENAI_PAID_OVERFLOW_SURFACES {
            let Some(rows) = index.get(surface) else {
                findings.push(format!(
                    "{surface}: OpenAI paid-overflow surface absent from the bundle"
                ));
                continue;
            };
            for id in rows.keys().map(String::as_str) {
                let Some(standard) = rates(id, false) else {
                    continue;
                };
                let label = format!("{surface}/{id}");
                if !is_openai(id) {
                    findings.push(format!(
                        "{label}: priced outside the OpenAI row table \
                         (pricing::openai_standard_rates), so its priority row is not derived"
                    ));
                }
                let doubled = ApiPriceRates {
                    input: standard.input * 2,
                    cache_read: standard.cache_read * 2,
                    cache_creation: standard.cache_creation * 2,
                    cache_creation_1h: None,
                    output: standard.output * 2,
                };
                match rates(id, true) {
                    Some(priority) if priority == doubled => {}
                    Some(priority) => findings.push(format!(
                        "{label}: priority row {priority:?} is not exactly 2x the Standard row \
                         {standard:?} (no one-hour write); a Codex Fast request would hold and \
                         settle at the wrong price"
                    )),
                    None => findings.push(format!(
                        "{label}: a Standard row with no priority row; a Codex Fast request \
                         would be refused or mispriced"
                    )),
                }
                examined.push(label);
            }
        }
        (findings, examined)
    }

    /// BEY-7223 detector: every priced bundled `codex` and `openai-api` id is
    /// an OpenAI row that prices priority at exactly twice Standard, and the
    /// gate examines the priced GPT-6 rows and a flat-tier row on both
    /// surfaces.
    #[test]
    fn every_priced_openai_metadata_id_prices_priority_at_exactly_twice_standard() {
        let index = registry().unwrap();
        let (findings, examined) =
            openai_priority_findings(index, strict_api_price_rates_at, is_openai_price_row);
        assert!(
            findings.is_empty(),
            "OpenAI priority gate (BEY-7223):\n{}",
            findings.join("\n")
        );
        for surface in OPENAI_PAID_OVERFLOW_SURFACES {
            for id in [
                "gpt-6-astra",
                "gpt-6.1-terra",
                "gpt-6-sol",
                "gpt-6-luna",
                "gpt-5.4",
            ] {
                let label = format!("{surface}/{id}");
                assert!(
                    examined.contains(&label),
                    "{label}: the gate must examine the priced bundled rows"
                );
            }
        }
    }

    /// Prove the priority detector. A new OpenAI row priced the pre-BEY-7223
    /// way, a Standard row whose `fast` arm returns the same row, written
    /// outside `openai_standard_rates`, is reported on both surfaces for a
    /// bundled id that is unpriced today. A table whose priority row equals
    /// Standard reds every examined id. No compiled source is mutated
    /// (AGENTS.md section 5.4).
    #[test]
    fn openai_priority_gate_reports_a_planted_row_without_a_priority_arm() {
        let index = registry().unwrap();
        let planted = "gpt-5.6-terra";
        assert!(
            strict_api_price_rates_at(planted, false).is_none(),
            "{planted} must be unpriced for the plant to be new"
        );
        let row = ApiPriceRates {
            input: 1_000_000,
            cache_read: 100_000,
            cache_creation: 1_250_000,
            cache_creation_1h: None,
            output: 5_000_000,
        };
        let (findings, examined) = openai_priority_findings(
            index,
            |id: &str, fast: bool| {
                if id == planted {
                    Some(row)
                } else {
                    strict_api_price_rates_at(id, fast)
                }
            },
            is_openai_price_row,
        );
        for surface in OPENAI_PAID_OVERFLOW_SURFACES {
            let label = format!("{surface}/{planted}");
            assert!(examined.contains(&label), "{label} was not examined");
            let prefix = format!("{label}:");
            for needle in ["priced outside the OpenAI row table", "not exactly 2x"] {
                assert!(
                    findings
                        .iter()
                        .any(|finding| finding.starts_with(&prefix) && finding.contains(needle)),
                    "{label}: {needle:?} not reported in {findings:#?}"
                );
            }
        }
        assert_eq!(findings.len(), 4, "only the planted id reds: {findings:#?}");

        let (findings, examined) = openai_priority_findings(
            index,
            |id: &str, _fast: bool| strict_api_price_rates_at(id, false),
            is_openai_price_row,
        );
        assert!(!examined.is_empty());
        assert_eq!(
            findings.len(),
            examined.len(),
            "a priority row equal to Standard reds every examined id: {findings:#?}"
        );
        assert!(findings
            .iter()
            .all(|finding| finding.contains("not exactly 2x")));
    }

    /// Prove the detector: each violation planted in an in-memory copy of the
    /// bundle, the allowlist or the exclusions is reported by name. No
    /// compiled source is mutated (AGENTS.md section 5.4).
    #[test]
    fn paid_overflow_price_gate_reports_every_planted_violation() {
        let gate = |index: &Index, allowlist: &[KnownUnpriced]| {
            price_gate_findings(index, allowlist, AUTOMATIC_EXCLUSIONS)
        };
        let index = registry().unwrap();
        assert!(
            gate(index, KNOWN_UNPRICED_IDS).is_empty(),
            "the clean inputs pass"
        );

        let clean: serde_json::Value = serde_json::from_str(include_str!("metadata.json")).unwrap();
        // A new unpriced id lands in the bundle on each surface.
        for (surface, id) in [
            ("claude", "claude-sonnet-9-9-unpriced-fixture"),
            ("codex", "gpt-9.9-unpriced-fixture"),
            ("openai-api", "gpt-9.9-api-unpriced-fixture"),
        ] {
            let mut poisoned = clean.clone();
            let mut model = poisoned["models"]
                .as_array()
                .unwrap()
                .iter()
                .find(|model| model["surface"] == surface)
                .unwrap()
                .clone();
            model["id"] = id.into();
            poisoned["models"].as_array_mut().unwrap().push(model);
            let poisoned = parse_registry(&poisoned.to_string()).unwrap();
            let findings = gate(&poisoned, KNOWN_UNPRICED_IDS);
            assert_eq!(findings.len(), 1, "{findings:#?}");
            assert!(
                findings[0].starts_with(&format!("{surface}/{id}: bundled id has no exact")),
                "{findings:#?}"
            );
        }

        let with = |extra: KnownUnpriced| -> Vec<KnownUnpriced> {
            KNOWN_UNPRICED_IDS.iter().copied().chain([extra]).collect()
        };
        let planted = [
            (
                KnownUnpriced {
                    surface: "claude",
                    id: "claude-haiku-5-5",
                    issue: "BEY-6298",
                    reason: "priced since BEY-6298",
                },
                "stale entry, the id is now priced",
            ),
            (
                KnownUnpriced {
                    surface: "claude",
                    id: "claude-unbundled-fixture",
                    issue: "BEY-6298",
                    reason: "typo",
                },
                "stale entry, not a bundled metadata id",
            ),
            (
                KnownUnpriced {
                    surface: "codex",
                    id: "gpt-5.2",
                    issue: "BEY-6298",
                    reason: "retired",
                },
                "stale entry, already an automatic exclusion",
            ),
            (
                KnownUnpriced {
                    surface: "gemini",
                    id: "gemini-2.5-pro",
                    issue: "BEY-6298",
                    reason: "foreign surface",
                },
                "surface is outside the price gate",
            ),
            (
                KnownUnpriced {
                    issue: "6298",
                    ..KNOWN_UNPRICED_IDS[1]
                },
                "duplicate KNOWN_UNPRICED_IDS entry",
            ),
            (
                KnownUnpriced {
                    surface: "codex",
                    id: "gpt-6-astra",
                    issue: "BEY-x",
                    reason: "",
                },
                "an entry must cite an uppercase TEAM-<n> issue and a reason",
            ),
            (
                // A frozen-ledger id is not a Linear key: the closed `DEF-`
                // id space cannot own a new entry.
                KnownUnpriced {
                    surface: "codex",
                    id: "gpt-6-astra",
                    issue: "def-2099",
                    reason: "a malformed tracker key",
                },
                "an entry must cite an uppercase TEAM-<n> issue and a reason",
            ),
        ];
        for (extra, expected) in planted {
            let findings = gate(index, &with(extra));
            let label = format!("{}/{}: {expected}", extra.surface, extra.id);
            assert!(
                findings.iter().any(|finding| finding.starts_with(&label)),
                "planted {label:?} was not reported: {findings:#?}"
            );
        }

        // An automatic exclusion on the claude surface would skip the gate.
        let exclusions: Vec<(&'static str, &'static str)> = AUTOMATIC_EXCLUSIONS
            .iter()
            .copied()
            .chain([("claude", "claude-sonnet-5-5")])
            .collect();
        let findings = price_gate_findings(index, KNOWN_UNPRICED_IDS, &exclusions);
        let label = "claude/claude-sonnet-5-5: automatic exclusion on the claude surface";
        assert!(
            findings.iter().any(|finding| finding.starts_with(label)),
            "{findings:#?}"
        );

        // Removing a needed entry reports the (surface, id) it covered, even
        // when the same id stays allowlisted on another surface.
        for removed in KNOWN_UNPRICED_IDS {
            let remaining: Vec<KnownUnpriced> = KNOWN_UNPRICED_IDS
                .iter()
                .copied()
                .filter(|entry| (entry.surface, entry.id) != (removed.surface, removed.id))
                .collect();
            let findings = gate(index, &remaining);
            let expected = format!("{}/{}: bundled id", removed.surface, removed.id);
            assert_eq!(findings.len(), 1, "{findings:#?}");
            assert!(findings[0].starts_with(&expected), "{findings:#?}");
        }
    }
}
