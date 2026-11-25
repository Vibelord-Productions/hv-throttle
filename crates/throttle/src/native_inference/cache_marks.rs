//! Which requests the Anthropic-native route marks for the provider's prompt
//! cache (PRD THR-FR-17; wave row 5b-11, THR-CACHE-MARKS).
//!
//! The engine sends its cache intent on every main call
//! (`InferenceRequest::cache_intent`): intent only. Throttle realizes it.
//! This module decides WHETHER a request's body is marked, and with how many
//! marks at most; the renderer places them (`render`).
//!
//! A request is marked only when every one of these holds:
//!
//! 1. it carries a cache intent whose `reuse_horizon` is not `none`: with no
//!    intent, or an intent that expects no reuse, a cache write would be paid
//!    for and never read;
//! 2. the catalogue serves the model and its row states the mechanism
//!    "marks in the request": the route marks nothing for a model it cannot
//!    cite, and never more marks than the row allows;
//! 3. the price table has a cache-write rate for the model the provider is
//!    called with: the run budget reserves a call's prompt at that rate, so a
//!    model with no write price is never marked.
//!
//! In every other case the body is byte for byte the body the route sent
//! before it knew of marks.

use hv_contracts::ident::BoundedVec;
use hv_contracts::ports::inference::{CacheMechanism, InferenceRequest, ReuseHorizon};

use super::catalog::Entry;

/// The most `cache_control` marks one request may carry: the provider's
/// documented maximum ("up to 4 cache breakpoints"; its prompt caching page
/// as read on 2026-11-25).
pub const MAX_MARKS: u32 = 4;

/// The cache lifetimes a mark may ask the provider for, in seconds: five
/// minutes (the default, the one this route writes) and one hour (the same
/// page, the same day).
pub const LIFETIMES_SECS: [u64; 2] = [300, 3600];

/// The cache mechanism of an Anthropic model, as the served catalogue row
/// and the native route's entry state it: marks in the request, at most
/// [`MAX_MARKS`], with the lifetimes of [`LIFETIMES_SECS`].
pub fn mechanism() -> CacheMechanism {
    CacheMechanism::ExplicitBreakpoints {
        max: MAX_MARKS,
        ttls: BoundedVec::new(LIFETIMES_SECS.to_vec()).unwrap_or_else(|_| BoundedVec::empty()),
    }
}

/// The most marks the renderer may write into the body of `request`, served
/// by the catalogue `entry`; `None` when the body carries none.
pub fn decide(request: &InferenceRequest, entry: Option<&Entry>) -> Option<u32> {
    let intent = request.cache_intent.as_ref()?;
    if intent.reuse_horizon == ReuseHorizon::None {
        return None;
    }
    let entry = entry?;
    // Only a row that states marks in the request is marked, and with no
    // more marks than it allows.
    let Some(CacheMechanism::ExplicitBreakpoints { max, .. }) = &entry.cache_mechanism else {
        return None;
    };
    // The run budget reserves a call's prompt at this rate before the call
    // is sent; a model the price table cannot price a write for is not marked.
    crate::pricing::strict_api_price_rates_at(&entry.upstream_model, false)?;
    Some((*max).min(MAX_MARKS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ports::inference::{
        CacheIntent, CacheScope, RetentionCeiling, StabilityClass,
    };

    fn intent(reuse_horizon: ReuseHorizon) -> CacheIntent {
        CacheIntent {
            segment_ids: vec![
                "tools@d1".to_owned(),
                "history@t1".to_owned(),
                "turn@u1".to_owned(),
            ],
            segment_revisions: vec![1, 2, 1],
            block_boundaries: vec![0, 1],
            stability_class: vec![
                StabilityClass::Frozen,
                StabilityClass::Session,
                StabilityClass::Turn,
            ],
            reuse_horizon,
            remaining_reuse: None,
            scope: CacheScope::Session,
            retention_ceiling: RetentionCeiling::InheritStrictest,
            deadline: None,
            permitted_profile: None,
        }
    }

    fn request(cache_intent: Option<CacheIntent>) -> InferenceRequest {
        let mut request: InferenceRequest = serde_json::from_value(serde_json::json!({
            "operation_id": "018f6b1e-7c3a-7d4e-9f00-0123456789ab",
            "request_class": "main",
            "model": {"pool": "claude", "model": "claude-sonnet-4-6", "effort": null},
            "messages": [{"role": "user", "text": "go"}],
            "tools": [],
            "controls": {"effort": null, "thinking_budget": null, "reasoning_summary": null,
                "verbosity": null, "temperature_milli": null, "top_p_milli": null, "top_k": null,
                "max_output_tokens": null, "stop": [], "tool_choice": null,
                "parallel_tool_calls": null, "response_format": null, "service_tier": null,
                "betas": [], "family_options": []},
            "catalog_revision": 0,
            "session": null
        }))
        .unwrap();
        request.cache_intent = cache_intent;
        request
    }

    fn served() -> Entry {
        crate::native_inference::catalog::tests::built("claude-sonnet-4-6", 64_000)
    }

    /// The control of every "is not marked" pin below: the same request, on
    /// the same served and priced model, with an intent that expects reuse,
    /// IS marked, with the provider's maximum.
    // req: THR-FR-17
    #[test]
    fn a_call_with_an_intent_that_expects_reuse_on_a_priced_model_is_marked() {
        for horizon in [
            ReuseHorizon::Turn,
            ReuseHorizon::Task,
            ReuseHorizon::Session,
        ] {
            let decided = decide(&request(Some(intent(horizon))), Some(&served()));
            assert_eq!(
                decided,
                Some(MAX_MARKS),
                "OBSERVED {decided:?} for the horizon {horizon:?}; EXPECTED the provider's maximum"
            );
        }
    }

    /// m3: no intent, or an intent that expects no reuse, writes no mark: a
    /// cache write nobody reads costs more than plain input.
    // req: THR-FR-17
    #[test]
    fn a_call_with_no_intent_or_no_expected_reuse_is_not_marked() {
        let no_intent = decide(&request(None), Some(&served()));
        assert_eq!(no_intent, None, "OBSERVED {no_intent:?} with no intent");
        let no_reuse = decide(&request(Some(intent(ReuseHorizon::None))), Some(&served()));
        assert_eq!(
            no_reuse, None,
            "OBSERVED {no_reuse:?} with the horizon none"
        );
    }

    /// A model the catalogue does not serve is never marked.
    // req: THR-FR-17
    #[test]
    fn a_model_the_catalogue_does_not_serve_is_not_marked() {
        let decided = decide(&request(Some(intent(ReuseHorizon::Turn))), None);
        assert_eq!(decided, None, "OBSERVED {decided:?} with no entry");
    }

    /// m5: a row that states no cache mechanism, or another mechanism than
    /// marks in the request, is never marked.
    // req: THR-FR-17
    #[test]
    fn a_row_that_states_no_mechanism_of_marks_is_not_marked() {
        let request = request(Some(intent(ReuseHorizon::Turn)));
        let unstated = Entry {
            cache_mechanism: None,
            ..served()
        };
        let decided = decide(&request, Some(&unstated));
        assert_eq!(
            decided, None,
            "OBSERVED {decided:?} for a row with no cache mechanism"
        );
        let automatic = Entry {
            cache_mechanism: Some(CacheMechanism::AutomaticPrefix),
            ..served()
        };
        let decided = decide(&request, Some(&automatic));
        assert_eq!(
            decided, None,
            "OBSERVED {decided:?} for a row whose provider caches by itself"
        );
    }

    /// The row's own maximum bounds the marks: a row that allows fewer than
    /// the provider's four gets no more than it allows.
    // req: THR-FR-17
    #[test]
    fn the_rows_maximum_bounds_the_marks() {
        let request = request(Some(intent(ReuseHorizon::Turn)));
        let two = Entry {
            cache_mechanism: Some(CacheMechanism::ExplicitBreakpoints {
                max: 2,
                ttls: BoundedVec::new(vec![300]).unwrap(),
            }),
            ..served()
        };
        let decided = decide(&request, Some(&two));
        assert_eq!(
            decided,
            Some(2),
            "OBSERVED {decided:?} for a row that allows 2"
        );
    }

    /// m1: the run budget reserves a call's prompt at the model's cache-write
    /// rate, so a model the price table has no write rate for is never
    /// marked, even when the catalogue serves it and the intent expects
    /// reuse.
    // req: THR-FR-17
    #[test]
    fn a_model_with_no_write_price_is_not_marked() {
        let unpriced = Entry {
            upstream_model: "claude-model-the-price-table-does-not-know".to_owned(),
            ..served()
        };
        assert!(
            crate::pricing::strict_api_price_rates_at(&unpriced.upstream_model, false).is_none(),
            "the fixture's model must have no price row"
        );
        let decided = decide(&request(Some(intent(ReuseHorizon::Turn))), Some(&unpriced));
        assert_eq!(
            decided, None,
            "OBSERVED {decided:?} for a model with no write price"
        );
    }
}
