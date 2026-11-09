//! No strip without a receipt (BEY-7522 wave 1 PR 3, plan decision 4).
//!
//! Throttle withholds a request control from the provider at a closed set of
//! sites in the Anthropic serve loop: the simple-model parameter and beta
//! strips, the 1M-context beta strip, the fast-mode beta strip, the
//! capability sanitizer, the two self-heals (1M context and fast mode) and
//! the operator fallback rewrite. Every one of them now reports through
//! [`recorded`]: the process-wide counter of its [`StripSite`] always moves,
//! and, for a request on the native route (`hv.inference/1`), the request's
//! [`StripLedger`] gains an entry that becomes a
//! [`StrippedControl`](hv_contracts::ports::inference::StrippedControl) of the
//! outcome's controls receipt. A strip that leaves no entry is a defect:
//! [`tests::every_production_strip_call_reports_through_the_ledger`] scans the
//! serve loop and goes red on one, and its sabotage twin proves the scan can
//! fail.
//!
//! The counters are exported per site and per
//! [`StripReason`](hv_contracts::ports::inference::StripReason) on `/status`
//! (`request_outcomes.strip_receipts`) and on the aggregate `/metrics`
//! (`throttle_strip_receipts_total{site,reason}`), process-wide and
//! label-bounded like the lane-bus families.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use hv_contracts::ident::Name;
use hv_contracts::ports::inference::{Control, StripReason, StrippedControl};
use parking_lot::Mutex;

/// One place in the serve loop that withholds a control from the provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StripSite {
    /// `strip_unsupported_params_for_simple_model`: thinking, effort and
    /// context management removed for a simple model (Haiku).
    SimpleModelParams,
    /// `strip_beta_header_for_simple_model`: thinking and effort betas
    /// removed from `anthropic-beta` for a simple model.
    SimpleModelBetas,
    /// `strip_long_context_beta` before dispatch: the 1M beta removed for a
    /// model without a 1M window.
    LongContextBeta,
    /// The fast-mode beta removed for a model that does not take fast mode.
    FastModeBeta,
    /// `sanitize_body_for_model`: the capability table's final word removed
    /// an illegal (model, thinking, effort, speed) combination.
    CapabilitySanitize,
    /// The 1M self-heal: the provider refused the 1M beta for this account;
    /// the beta is removed and the attempt retried.
    LongContextSelfHeal,
    /// The fast-mode self-heal: the provider refused `speed`; it and the
    /// fast-mode beta are removed and the attempt retried.
    SpeedSelfHeal,
    /// The operator fallback rewrite (`[server].fallback_model` or its
    /// runtime override) served a cheaper model. Never on the native route.
    FallbackRewrite,
}

impl StripSite {
    /// Every site, in the order the counters export them.
    pub const ALL: [StripSite; 8] = [
        StripSite::SimpleModelParams,
        StripSite::SimpleModelBetas,
        StripSite::LongContextBeta,
        StripSite::FastModeBeta,
        StripSite::CapabilitySanitize,
        StripSite::LongContextSelfHeal,
        StripSite::SpeedSelfHeal,
        StripSite::FallbackRewrite,
    ];

    /// Number of sites.
    pub const COUNT: usize = Self::ALL.len();

    /// The site's label on `/status` and `/metrics`.
    pub const fn as_str(self) -> &'static str {
        match self {
            StripSite::SimpleModelParams => "simple_model_params",
            StripSite::SimpleModelBetas => "simple_model_betas",
            StripSite::LongContextBeta => "long_context_beta",
            StripSite::FastModeBeta => "fast_mode_beta",
            StripSite::CapabilitySanitize => "capability_sanitize",
            StripSite::LongContextSelfHeal => "long_context_self_heal",
            StripSite::SpeedSelfHeal => "speed_self_heal",
            StripSite::FallbackRewrite => "fallback_rewrite",
        }
    }

    /// Why the site withholds: the model does not take the control, except
    /// the operator fallback, which is local policy.
    pub const fn reason(self) -> StripReason {
        match self {
            StripSite::FallbackRewrite => StripReason::LocalPolicy,
            _ => StripReason::UnsupportedByModel,
        }
    }

    /// The control the site withholds, as the receipt names it.
    pub const fn control(self) -> Control {
        match self {
            StripSite::SimpleModelParams | StripSite::CapabilitySanitize => Control::Effort,
            StripSite::SimpleModelBetas
            | StripSite::LongContextBeta
            | StripSite::FastModeBeta
            | StripSite::LongContextSelfHeal => Control::Betas,
            StripSite::SpeedSelfHeal => Control::ServiceTier,
            // The rewrite replaces the model the controls were validated
            // for; the receipt names the effort ladder it left behind.
            StripSite::FallbackRewrite => Control::Effort,
        }
    }

    /// The local flag or table row that withholds, as the receipt's
    /// `policy` names it.
    pub const fn policy(self) -> &'static str {
        match self {
            StripSite::SimpleModelParams => "proxy.simple_model_params",
            StripSite::SimpleModelBetas => "proxy.simple_model_betas",
            StripSite::LongContextBeta => "proxy.long_context_beta",
            StripSite::FastModeBeta => "model_caps.supports_fast",
            StripSite::CapabilitySanitize => "model_caps.sanitize",
            StripSite::LongContextSelfHeal => "proxy.long_context_self_heal",
            StripSite::SpeedSelfHeal => "proxy.speed_self_heal",
            StripSite::FallbackRewrite => "server.fallback_model",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|site| *site == self)
            .unwrap_or_default()
    }
}

/// One strip a request saw: the site and, for a list control, the item
/// withheld (a beta token).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripEntry {
    /// Where.
    pub site: StripSite,
    /// The beta withheld, when the site withholds one item of a list.
    pub item: Option<String>,
}

/// The strips one native-route request saw, in order. Cheap to clone: every
/// clone shares one list.
#[derive(Clone, Debug, Default)]
pub struct StripLedger {
    entries: Arc<Mutex<Vec<StripEntry>>>,
}

impl StripLedger {
    /// An empty ledger.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one strip.
    pub fn push(&self, site: StripSite, item: Option<&str>) {
        self.entries.lock().push(StripEntry {
            site,
            item: item.map(str::to_owned),
        });
    }

    /// The strips so far, in order.
    pub fn entries(&self) -> Vec<StripEntry> {
        self.entries.lock().clone()
    }

    /// The strips as receipt entries, one per (control, item, site), in the
    /// order they first happened. A strip repeated on a retry is one entry.
    pub fn stripped_controls(&self) -> Vec<StrippedControl> {
        let mut out: Vec<StrippedControl> = Vec::new();
        for entry in self.entries() {
            let item = entry.item.as_deref().and_then(|item| Name::new(item).ok());
            let Ok(policy) = Name::new(entry.site.policy()) else {
                continue;
            };
            let stripped = StrippedControl {
                control: entry.site.control(),
                item,
                reason: entry.site.reason(),
                policy,
            };
            if !out.contains(&stripped) {
                out.push(stripped);
            }
        }
        out
    }
}

static COUNTERS: [AtomicU64; StripSite::COUNT] = [const { AtomicU64::new(0) }; StripSite::COUNT];

/// Report one strip: the site's counter moves, and `ledger`, when the
/// request is on the native route, gains an entry.
pub fn record(ledger: Option<&StripLedger>, site: StripSite, item: Option<&str>) {
    COUNTERS[site.index()].fetch_add(1, Ordering::Relaxed);
    if let Some(ledger) = ledger {
        ledger.push(site, item);
    }
}

/// Report a strip a site function already performed: `stripped` is that
/// function's answer, returned unchanged, and is recorded only when true.
/// Every production strip call is written through this function so the
/// receipt cannot miss it.
pub fn recorded(
    ledger: Option<&StripLedger>,
    site: StripSite,
    item: Option<&str>,
    stripped: bool,
) -> bool {
    if stripped {
        record(ledger, site, item);
    }
    stripped
}

/// The counters, per site.
pub fn snapshot() -> [(StripSite, u64); StripSite::COUNT] {
    let mut out = [(StripSite::SimpleModelParams, 0u64); StripSite::COUNT];
    for (slot, site) in out.iter_mut().zip(StripSite::ALL) {
        *slot = (site, COUNTERS[site.index()].load(Ordering::Relaxed));
    }
    out
}

/// The counters as the `/status` `request_outcomes.strip_receipts` object:
/// `{"by_site": {...}, "by_reason": {...}}`.
pub fn status_json() -> serde_json::Value {
    let mut by_site = serde_json::Map::new();
    let mut by_reason: std::collections::BTreeMap<&'static str, u64> =
        std::collections::BTreeMap::new();
    for reason in [
        StripReason::UnsupportedByModel,
        StripReason::UnsupportedByRoute,
        StripReason::LocalPolicy,
        StripReason::CatalogueUnknown,
    ] {
        by_reason.insert(hv_contracts::model::WireEnum::wire(reason), 0);
    }
    for (site, count) in snapshot() {
        by_site.insert(site.as_str().to_owned(), serde_json::Value::from(count));
        *by_reason
            .entry(hv_contracts::model::WireEnum::wire(site.reason()))
            .or_insert(0) += count;
    }
    let by_reason: serde_json::Map<String, serde_json::Value> = by_reason
        .into_iter()
        .map(|(reason, count)| (reason.to_owned(), serde_json::Value::from(count)))
        .collect();
    serde_json::json!({ "by_site": by_site, "by_reason": by_reason })
}

/// The counters as Prometheus text, process-wide, appended once to the
/// aggregate `/metrics`.
pub fn render_metrics(include_help: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    if include_help {
        out.push_str(
            "# HELP throttle_strip_receipts_total Controls the serve loop withheld from the provider, per strip site and reason (each also recorded on the native-route receipt).\n",
        );
        out.push_str("# TYPE throttle_strip_receipts_total counter\n");
    }
    for (site, count) in snapshot() {
        let _ = writeln!(
            out,
            "throttle_strip_receipts_total{{site=\"{}\",reason=\"{}\"}} {count}",
            site.as_str(),
            hv_contracts::model::WireEnum::wire(site.reason()),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The strip functions of the serve loop. A production call of any of
    /// them must be written through [`recorded`].
    const STRIP_FUNCTIONS: [&str; 5] = [
        "strip_unsupported_params_for_simple_model(",
        "strip_beta_header_for_simple_model(",
        "strip_long_context_beta(",
        "sanitize_body_for_model(",
        "strip_beta_flag(",
    ];

    /// Every production call of a strip function in `source` that is not
    /// written through [`recorded`]: the call line, or a line above it in the
    /// same statement (no line between them ends a statement or opens or
    /// closes a block), must carry `strip_ledger::recorded(`. Definitions,
    /// comments and the `#[cfg(test)] mod tests` tail are skipped.
    fn unrecorded_strips(source: &str) -> Vec<String> {
        let production = match source.find("\n#[cfg(test)]\nmod tests {") {
            Some(end) => &source[..end],
            None => source,
        };
        let lines: Vec<&str> = production.lines().collect();
        let mut findings = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") || trimmed.starts_with("fn ") || trimmed.contains(" fn ") {
                continue;
            }
            if !STRIP_FUNCTIONS.iter().any(|needle| line.contains(needle)) {
                continue;
            }
            if !inside_recorded_call(&lines, index) {
                findings.push(format!("line {}: {}", index + 1, trimmed));
            }
        }
        findings
    }

    /// Whether line `index` belongs to a statement that starts with a
    /// `strip_ledger::recorded(` call: walk up while no line ends a
    /// statement or opens or closes a block.
    fn inside_recorded_call(lines: &[&str], index: usize) -> bool {
        let mut at = index;
        loop {
            if lines[at].contains("strip_ledger::recorded(") {
                return true;
            }
            if at == 0 || index - at >= 8 {
                return false;
            }
            at -= 1;
            let above = lines[at].trim_end();
            if above.ends_with(';') || above.ends_with('{') || above.ends_with('}') {
                return false;
            }
        }
    }

    fn proxy_source() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/proxy.rs");
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn every_production_strip_call_reports_through_the_ledger() {
        let findings = unrecorded_strips(&proxy_source());
        assert!(
            findings.is_empty(),
            "a strip that leaves no ledger entry (write it through \
             crate::strip_ledger::recorded): {findings:#?}"
        );
    }

    #[test]
    fn every_strip_site_is_reached_from_the_serve_loop() {
        let source = proxy_source();
        for site in StripSite::ALL {
            let spelled = format!("StripSite::{site:?}");
            assert!(
                source.contains(&spelled),
                "{spelled} is never recorded in src/proxy.rs"
            );
        }
    }

    /// Prove the detector: an unwrapped call goes red, a wrapped one and a
    /// definition do not.
    #[test]
    fn the_strip_detector_goes_red_on_an_unwrapped_call() {
        let planted = "fn serve() {\n    strip_long_context_beta(&mut headers);\n}\n";
        assert_eq!(unrecorded_strips(planted).len(), 1);
        let wrapped = "fn serve() {\n    crate::strip_ledger::recorded(\n        ledger,\n        StripSite::LongContextBeta,\n        strip_long_context_beta(&mut headers),\n    );\n}\n";
        assert!(unrecorded_strips(wrapped).is_empty());
        let inline = "fn serve() {\n    if crate::strip_ledger::recorded(l, s, None, strip_long_context_beta(&mut h)) {}\n}\n";
        assert!(unrecorded_strips(inline).is_empty());
        // A recorded call in the statement before does not cover this one.
        let previous = "fn serve() {\n    crate::strip_ledger::recorded(l, s, None, x);\n    strip_long_context_beta(&mut headers);\n}\n";
        assert_eq!(unrecorded_strips(previous).len(), 1);
        let definition = "fn strip_long_context_beta(headers: &mut HeaderMap) -> bool {\n}\n";
        assert!(unrecorded_strips(definition).is_empty());
        let test_tail =
            "fn a() {}\n#[cfg(test)]\nmod tests {\n    strip_long_context_beta(&mut h);\n}\n";
        assert!(unrecorded_strips(test_tail).is_empty());
    }

    #[test]
    fn a_strip_moves_the_counter_and_fills_only_a_present_ledger() {
        let before = snapshot();
        let ledger = StripLedger::new();
        assert!(recorded(
            Some(&ledger),
            StripSite::LongContextBeta,
            Some("context-1m-2025-08-07"),
            true
        ));
        assert!(!recorded(
            Some(&ledger),
            StripSite::FastModeBeta,
            None,
            false
        ));
        record(None, StripSite::SpeedSelfHeal, None);
        let after = snapshot();
        let delta = |site: StripSite| after[site.index()].1 - before[site.index()].1;
        assert!(delta(StripSite::LongContextBeta) >= 1);
        assert!(delta(StripSite::SpeedSelfHeal) >= 1);
        assert_eq!(
            ledger.entries(),
            vec![StripEntry {
                site: StripSite::LongContextBeta,
                item: Some("context-1m-2025-08-07".to_owned()),
            }]
        );
        let receipt = ledger.stripped_controls();
        assert_eq!(receipt.len(), 1);
        assert_eq!(receipt[0].control, Control::Betas);
        assert_eq!(receipt[0].reason, StripReason::UnsupportedByModel);
        assert_eq!(receipt[0].policy.as_str(), "proxy.long_context_beta");
        assert_eq!(
            receipt[0].item.as_ref().map(Name::as_str),
            Some("context-1m-2025-08-07")
        );
    }

    #[test]
    fn a_strip_repeated_on_a_retry_is_one_receipt_entry() {
        let ledger = StripLedger::new();
        ledger.push(StripSite::CapabilitySanitize, None);
        ledger.push(StripSite::CapabilitySanitize, None);
        assert_eq!(ledger.entries().len(), 2);
        assert_eq!(ledger.stripped_controls().len(), 1);
    }

    #[test]
    fn status_and_metrics_name_every_site_and_reason() {
        let status = status_json();
        for site in StripSite::ALL {
            assert!(status["by_site"][site.as_str()].is_u64(), "{site:?}");
        }
        for reason in [
            "unsupported_by_model",
            "unsupported_by_route",
            "local_policy",
            "catalogue_unknown",
        ] {
            assert!(status["by_reason"][reason].is_u64(), "{reason}");
        }
        let metrics = render_metrics(true);
        assert!(metrics.contains("# TYPE throttle_strip_receipts_total counter"));
        for site in StripSite::ALL {
            assert!(
                metrics.contains(&format!("site=\"{}\"", site.as_str())),
                "{site:?}"
            );
        }
        assert!(!render_metrics(false).contains("# HELP"));
    }
}
