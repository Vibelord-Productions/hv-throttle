//! The allocated-fee basis (team wave spec section 4; the coordinator's
//! rulings on the allocation key and the shared interval).
//!
//! A fee period's subscription fee is allocated to members in proportion to
//! their share of the **measured quota-meter movement** in that period,
//! never in proportion to served tokens:
//!
//! 1. The meter's readings inside the period, in time order, make
//!    intervals. An interval's movement is the later reading minus the
//!    earlier one, in parts per million of the window; it is unknown when
//!    either reading has no utilisation, or when the meter went down (a
//!    window reset between the readings).
//! 2. Each subscription use (a served subscription fact) falls in the
//!    interval that ends at or after it. A use outside every interval has no
//!    meter reading, so its member's share is unknown, never estimated from
//!    tokens.
//! 3. An interval served by one member gives that member its whole movement.
//!    An interval served by several splits its movement by each member's
//!    estimated quota consumption under the interval calibration
//!    estimator's coefficients (`throttle.economics.interval-estimator.v1`,
//!    published per segment in `economics.calibration_results`): the sum over
//!    token classes of the coefficient times the member's tokens. Where a
//!    class some member used has no identified coefficient for the interval
//!    (no covering segment, or a publication word that publishes no bound),
//!    or a member's count of a class is unknown, those members' shares are
//!    unknown.
//! 4. The denominator is the period's measured movement: every interval of
//!    known movement, served or not. Movement no member was served in is
//!    measured and stays unallocated, so the members' shares sum to at most
//!    one.
//! 5. A member's share is their allocated movement over the denominator, and
//!    their `micros` the fee times that share. Any unknown part makes the
//!    whole share unknown: `{"fee_period": …, "unknown": true}`.
//!
//! The fee and its period come from Throttle's economics ledger; until a fee
//! is entered (or when its currency is not USD), every member's share is
//! unknown. This is a derived view labelled as such, never a debit.

use std::collections::{BTreeMap, BTreeSet};

use hv_contracts::identity::PrincipalRef;

use super::document::AllocatedFee;
use super::query::format_rfc3339;

/// Tokens per unit of a coefficient: coefficients are meter units per
/// million tokens (the estimator's `TOKENS_PER_UNIT`).
pub const TOKENS_PER_UNIT: f64 = 1_000_000.0;

/// The estimator version whose results the split reads.
pub const ESTIMATOR_VERSION: &str = "throttle.economics.interval-estimator.v1";

/// One fee period of the subscription.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeePeriod {
    /// The period's start, microseconds since the epoch.
    pub from_us: i64,
    /// The period's end, exclusive.
    pub to_us: i64,
    /// The period's fee in micro-dollars: the signed sum of its fee
    /// components. `None` when no component is entered, or when the period's
    /// currency is not USD (no conversion is invented).
    pub fee_micros: Option<i64>,
}

impl FeePeriod {
    /// The period as an RFC 3339 interval, `<from>/<to>`.
    pub fn label(&self) -> String {
        format!(
            "{}/{}",
            format_rfc3339(self.from_us),
            format_rfc3339(self.to_us)
        )
    }
}

/// One quota-meter reading of the subscription's allocation meter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeterReading {
    /// When it was observed, microseconds since the epoch.
    pub observed_at_us: i64,
    /// The window's utilisation in parts per million; `None` when the
    /// observation carried none.
    pub utilisation_ppm: Option<u32>,
}

/// A use's tokens by the estimator's four classes; `None` is unmeasured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClassTokens {
    /// Input tokens.
    pub input: Option<u64>,
    /// Cache-read tokens.
    pub cache_read: Option<u64>,
    /// Cache-write (creation) tokens.
    pub cache_write: Option<u64>,
    /// Output tokens.
    pub output: Option<u64>,
}

impl ClassTokens {
    fn classes(&self) -> [Option<u64>; 4] {
        [self.input, self.cache_read, self.cache_write, self.output]
    }
}

/// One served subscription fact of the period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionUse {
    /// The member, as introspection stamped the request.
    pub principal: PrincipalRef,
    /// When the fact occurred, microseconds since the epoch.
    pub occurred_at_us: i64,
    /// Its tokens.
    pub tokens: ClassTokens,
}

/// The coefficients one calibration segment published, per token class
/// (input, cache read, cache write, output). `None` is a class with no
/// identified coefficient: `unidentifiable`, `unstable`, `contaminated`,
/// `unsupported`, or no result.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CalibratedSegment {
    /// The segment's span, microseconds since the epoch.
    pub from_us: i64,
    /// Its exclusive end.
    pub to_us: i64,
    /// The coefficients, meter units per million tokens.
    pub coefficients: [Option<f64>; 4],
}

impl CalibratedSegment {
    /// The point a published result gives: the estimate when `calibrated`,
    /// the middle of the bounds when `bounded` or `below_resolution`, and no
    /// coefficient for every other word (the estimator identified none).
    pub fn coefficient(
        publication_state: &str,
        estimate: Option<f64>,
        lower: Option<f64>,
        upper: Option<f64>,
    ) -> Option<f64> {
        let point = match publication_state {
            "calibrated" => estimate.or(match (lower, upper) {
                (Some(lower), Some(upper)) => Some((lower + upper) / 2.0),
                _ => None,
            }),
            "bounded" | "below_resolution" => match (lower, upper) {
                (Some(lower), Some(upper)) => Some((lower + upper) / 2.0),
                _ => None,
            },
            _ => None,
        };
        point.filter(|value| value.is_finite() && *value >= 0.0)
    }
}

/// Everything one allocation reads.
#[derive(Clone, Copy, Debug)]
pub struct AllocationInputs<'a> {
    /// The fee period the window falls in; `None` when none is entered.
    pub period: Option<&'a FeePeriod>,
    /// The allocation meter's readings.
    pub readings: &'a [MeterReading],
    /// The period's subscription uses.
    pub uses: &'a [SubscriptionUse],
    /// The calibration segments covering the period.
    pub segments: &'a [CalibratedSegment],
}

/// One member's allocation: their movement, or unknown.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Part {
    Known(f64),
    Unknown,
}

impl Part {
    fn add(self, more: Part) -> Part {
        match (self, more) {
            (Part::Known(a), Part::Known(b)) => Part::Known(a + b),
            _ => Part::Unknown,
        }
    }
}

/// The allocation of every member that used the subscription in the
/// period, keyed by principal. A member absent from the map used none of it.
#[derive(Clone, Debug, PartialEq)]
pub struct Allocation {
    /// The period's label, when a period is entered.
    pub fee_period: Option<String>,
    /// Whether a member with no use reads a measured zero share: a fee is
    /// entered and the period's measured movement is positive.
    pub zero_is_known: bool,
    /// Each member's share.
    pub members: BTreeMap<PrincipalRef, AllocatedFee>,
}

impl Allocation {
    /// The share of `principal`: their entry, else a measured zero when the
    /// period is fully known, else unknown.
    pub fn share_of(&self, principal: &PrincipalRef) -> AllocatedFee {
        match self.members.get(principal) {
            Some(fee) => fee.clone(),
            None if self.zero_is_known => match &self.fee_period {
                Some(period) => AllocatedFee::known(period.clone(), 0.0, 0),
                None => AllocatedFee::unknown(None),
            },
            None => AllocatedFee::unknown(self.fee_period.clone()),
        }
    }

    /// The team's total: the sum of the members' shares when every one is
    /// known, else unknown. Never the fee itself: movement no member was
    /// served in stays unallocated.
    pub fn total(&self) -> AllocatedFee {
        let Some(period) = &self.fee_period else {
            return AllocatedFee::unknown(None);
        };
        if !self.zero_is_known && self.members.is_empty() {
            return AllocatedFee::unknown(Some(period.clone()));
        }
        let mut share = 0.0;
        let mut micros = 0_i64;
        for fee in self.members.values() {
            match (fee.unknown, fee.meter_share, fee.micros) {
                (false, Some(member_share), Some(member_micros)) => {
                    share += member_share;
                    micros = micros.saturating_add(member_micros);
                }
                _ => return AllocatedFee::unknown(Some(period.clone())),
            }
        }
        AllocatedFee::known(period.clone(), round_share(share), micros)
    }
}

fn round_share(share: f64) -> f64 {
    (share * 1_000_000.0).round() / 1_000_000.0
}

/// Allocate the period's fee by measured meter movement.
pub fn allocate(inputs: AllocationInputs<'_>) -> Allocation {
    let Some(period) = inputs.period else {
        return Allocation {
            fee_period: None,
            zero_is_known: false,
            members: inputs
                .uses
                .iter()
                .map(|use_| (use_.principal.clone(), AllocatedFee::unknown(None)))
                .collect(),
        };
    };
    let label = period.label();
    let mut readings: Vec<MeterReading> = inputs
        .readings
        .iter()
        .copied()
        .filter(|reading| {
            reading.observed_at_us >= period.from_us && reading.observed_at_us <= period.to_us
        })
        .collect();
    readings.sort_by_key(|reading| reading.observed_at_us);
    readings.dedup_by_key(|reading| reading.observed_at_us);

    // Each interval's movement, known or not.
    let movements: Vec<Option<f64>> = readings
        .windows(2)
        .map(
            |pair| match (pair[0].utilisation_ppm, pair[1].utilisation_ppm) {
                (Some(before), Some(after)) if after >= before => Some(f64::from(after - before)),
                _ => None,
            },
        )
        .collect();
    let denominator: f64 = movements.iter().flatten().sum();

    // The uses of each interval; a use outside every interval has no reading.
    let mut parts: BTreeMap<PrincipalRef, Part> = BTreeMap::new();
    let mut by_interval: BTreeMap<usize, Vec<&SubscriptionUse>> = BTreeMap::new();
    for use_ in inputs
        .uses
        .iter()
        .filter(|use_| use_.occurred_at_us >= period.from_us && use_.occurred_at_us < period.to_us)
    {
        let interval = readings.windows(2).position(|pair| {
            pair[0].observed_at_us < use_.occurred_at_us
                && use_.occurred_at_us <= pair[1].observed_at_us
        });
        match interval {
            Some(index) => by_interval.entry(index).or_default().push(use_),
            None => {
                parts.insert(use_.principal.clone(), Part::Unknown);
            }
        }
    }

    for (index, uses) in by_interval {
        let start = readings[index].observed_at_us;
        let end = readings[index + 1].observed_at_us;
        let members: BTreeSet<&PrincipalRef> = uses.iter().map(|use_| &use_.principal).collect();
        let split: Vec<(&PrincipalRef, Part)> = match movements[index] {
            None => members
                .iter()
                .map(|member| (*member, Part::Unknown))
                .collect(),
            Some(movement) if members.len() == 1 => members
                .iter()
                .map(|member| (*member, Part::Known(movement)))
                .collect(),
            Some(movement) => split_shared(movement, start, end, &members, &uses, inputs.segments),
        };
        for (member, part) in split {
            let entry = parts.entry(member.clone()).or_insert(Part::Known(0.0));
            *entry = entry.add(part);
        }
    }

    let fee = period.fee_micros;
    let zero_is_known = fee.is_some() && denominator > 0.0;
    let members = parts
        .into_iter()
        .map(|(principal, part)| {
            let fee = match (fee, part) {
                (Some(fee), Part::Known(movement)) if denominator > 0.0 => {
                    let share = movement / denominator;
                    let micros = (fee as f64 * share).round() as i64;
                    AllocatedFee::known(label.clone(), round_share(share), micros)
                }
                _ => AllocatedFee::unknown(Some(label.clone())),
            };
            (principal, fee)
        })
        .collect();
    Allocation {
        fee_period: Some(label),
        zero_is_known,
        members,
    }
}

/// Split a shared interval's `movement` by each member's estimated
/// consumption under the coefficients of a segment covering `[start, end]`.
fn split_shared<'p>(
    movement: f64,
    start: i64,
    end: i64,
    members: &BTreeSet<&'p PrincipalRef>,
    uses: &[&SubscriptionUse],
    segments: &[CalibratedSegment],
) -> Vec<(&'p PrincipalRef, Part)> {
    let unknown = || -> Vec<(&'p PrincipalRef, Part)> {
        members
            .iter()
            .map(|member| (*member, Part::Unknown))
            .collect()
    };
    let Some(segment) = segments
        .iter()
        .find(|segment| segment.from_us <= start && end <= segment.to_us)
    else {
        return unknown();
    };
    let mut estimates: BTreeMap<&PrincipalRef, f64> = BTreeMap::new();
    for use_ in uses {
        let mut estimate = 0.0;
        for (tokens, coefficient) in use_.tokens.classes().into_iter().zip(segment.coefficients) {
            match (tokens, coefficient) {
                (None, _) => return unknown(),
                (Some(0), _) => {}
                (Some(_), None) => return unknown(),
                (Some(tokens), Some(coefficient)) => {
                    estimate += coefficient * tokens as f64 / TOKENS_PER_UNIT;
                }
            }
        }
        *estimates.entry(&use_.principal).or_insert(0.0) += estimate;
    }
    let total: f64 = estimates.values().sum();
    if !(total > 0.0 && total.is_finite()) {
        return unknown();
    }
    members
        .iter()
        .map(|member| {
            let estimate = estimates.get(*member).copied().unwrap_or(0.0);
            (*member, Part::Known(movement * estimate / total))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hv_contracts::ident::Id;
    use hv_contracts::identity::PrincipalKind;

    const ORG: &str = "00000000-0000-4000-8000-0000000000a1";
    const HOUR: i64 = 3_600_000_000;

    fn person(id: &str) -> PrincipalRef {
        PrincipalRef {
            kind: PrincipalKind::Person,
            id: Id::new(id).unwrap(),
            org: Id::new(ORG).unwrap(),
        }
    }

    fn period(fee: Option<i64>) -> FeePeriod {
        FeePeriod {
            from_us: 0,
            to_us: 100 * HOUR,
            fee_micros: fee,
        }
    }

    fn reading(hour: i64, ppm: Option<u32>) -> MeterReading {
        MeterReading {
            observed_at_us: hour * HOUR,
            utilisation_ppm: ppm,
        }
    }

    fn tokens(input: u64, output: u64) -> ClassTokens {
        ClassTokens {
            input: Some(input),
            cache_read: Some(0),
            cache_write: Some(0),
            output: Some(output),
        }
    }

    fn use_at(who: &str, hour_tenths: i64, input: u64, output: u64) -> SubscriptionUse {
        SubscriptionUse {
            principal: person(who),
            occurred_at_us: hour_tenths * HOUR / 10,
            tokens: tokens(input, output),
        }
    }

    type Allocator = fn(AllocationInputs<'_>) -> Allocation;

    /// Ana moves the meter by 300,000 ppm with few tokens; Ben moves it by
    /// 100,000 with many. A token split would give Ben the larger share.
    fn check_meter_allocation(allocator: Allocator) -> Result<(), String> {
        let period = period(Some(200_000_000));
        let readings = [
            reading(1, Some(100_000)),
            reading(2, Some(400_000)),
            reading(3, Some(500_000)),
        ];
        let uses = [
            use_at("oidc-ana", 15, 1_000, 100),
            use_at("oidc-ben", 25, 90_000, 9_000),
        ];
        let allocation = allocator(AllocationInputs {
            period: Some(&period),
            readings: &readings,
            uses: &uses,
            segments: &[],
        });
        let ana = allocation.share_of(&person("oidc-ana"));
        let ben = allocation.share_of(&person("oidc-ben"));
        if ana.meter_share != Some(0.75) || ana.micros != Some(150_000_000) {
            return Err(format!("ana: {ana:?}"));
        }
        if ben.meter_share != Some(0.25) || ben.micros != Some(50_000_000) {
            return Err(format!("ben: {ben:?}"));
        }
        Ok(())
    }

    #[test]
    fn the_allocated_fee_follows_each_member_s_share_of_quota_meter_movement() {
        check_meter_allocation(allocate).unwrap();
    }

    /// The sabotage twin: an allocator that splits the fee by served tokens
    /// fails the same check.
    #[test]
    fn sabotage_allocating_by_served_tokens_turns_the_allocation_test_red() {
        fn by_tokens(inputs: AllocationInputs<'_>) -> Allocation {
            let period = inputs.period.unwrap();
            let total: u64 = inputs
                .uses
                .iter()
                .map(|use_| use_.tokens.input.unwrap() + use_.tokens.output.unwrap())
                .sum();
            let members = inputs
                .uses
                .iter()
                .map(|use_| {
                    let share = (use_.tokens.input.unwrap() + use_.tokens.output.unwrap()) as f64
                        / total as f64;
                    let micros = (period.fee_micros.unwrap() as f64 * share) as i64;
                    (
                        use_.principal.clone(),
                        AllocatedFee::known(period.label(), round_share(share), micros),
                    )
                })
                .collect();
            Allocation {
                fee_period: Some(period.label()),
                zero_is_known: true,
                members,
            }
        }
        assert!(check_meter_allocation(by_tokens).is_err());
    }

    #[test]
    fn a_member_with_no_meter_reading_has_an_unknown_allocated_fee_never_a_token_estimate() {
        let period = period(Some(200_000_000));
        let readings = [reading(1, Some(100_000)), reading(2, Some(400_000))];
        // Ben's use is after the last reading: no reading covers it.
        let uses = [
            use_at("oidc-ana", 15, 10, 10),
            use_at("oidc-ben", 50, 10, 10),
        ];
        let allocation = allocate(AllocationInputs {
            period: Some(&period),
            readings: &readings,
            uses: &uses,
            segments: &[],
        });
        let ben = allocation.share_of(&person("oidc-ben"));
        assert!(ben.unknown);
        assert_eq!((ben.meter_share, ben.micros), (None, None));
        assert_eq!(ben.fee_period, Some(period.label()));
        let json = serde_json::to_value(&ben).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"fee_period": period.label(), "unknown": true})
        );
        // Ana's share is measured: all of the measured movement.
        let ana = allocation.share_of(&person("oidc-ana"));
        assert_eq!(ana.meter_share, Some(1.0));
        // The total is unknown while any member's share is.
        assert!(allocation.total().unknown);
    }

    fn shared_interval(segment_coefficients: [Option<f64>; 4]) -> Allocation {
        let period = period(Some(100_000_000));
        let readings = [reading(1, Some(0)), reading(2, Some(400_000))];
        // Both in one interval: Ana's estimated consumption is three times
        // Ben's under the coefficients below.
        let uses = [
            use_at("oidc-ana", 15, 3_000_000, 0),
            use_at("oidc-ben", 16, 1_000_000, 0),
        ];
        let segments = [CalibratedSegment {
            from_us: 0,
            to_us: 10 * HOUR,
            coefficients: segment_coefficients,
        }];
        allocate(AllocationInputs {
            period: Some(&period),
            readings: &readings,
            uses: &uses,
            segments: &segments,
        })
    }

    fn check_shared_split(allocation: &Allocation) -> Result<(), String> {
        let ana = allocation.share_of(&person("oidc-ana"));
        let ben = allocation.share_of(&person("oidc-ben"));
        if ana.meter_share != Some(0.75) || ben.meter_share != Some(0.25) {
            return Err(format!("ana {ana:?} ben {ben:?}"));
        }
        if ana.micros != Some(75_000_000) || ben.micros != Some(25_000_000) {
            return Err(format!("ana {ana:?} ben {ben:?}"));
        }
        Ok(())
    }

    #[test]
    fn a_shared_interval_splits_movement_by_calibrated_estimated_consumption() {
        let allocation = shared_interval([Some(0.1), Some(0.01), Some(0.2), Some(0.5)]);
        check_shared_split(&allocation).unwrap();
    }

    /// The sabotage twin: an even split of the shared interval fails the
    /// same check.
    #[test]
    fn sabotage_splitting_a_shared_interval_evenly_turns_the_split_test_red() {
        let mut even = shared_interval([Some(0.1), Some(0.01), Some(0.2), Some(0.5)]);
        for fee in even.members.values_mut() {
            *fee = AllocatedFee::known(fee.fee_period.clone().unwrap(), 0.5, 50_000_000);
        }
        assert!(check_shared_split(&even).is_err());
    }

    #[test]
    fn unidentified_coefficients_leave_those_members_shares_unknown() {
        // Input has no identified coefficient, and both members used input.
        let allocation = shared_interval([None, Some(0.01), Some(0.2), Some(0.5)]);
        assert!(allocation.share_of(&person("oidc-ana")).unknown);
        assert!(allocation.share_of(&person("oidc-ben")).unknown);
        // A class nobody used needs no coefficient.
        let allocation = shared_interval([Some(0.1), None, None, None]);
        check_shared_split(&allocation).unwrap();
        // No covering segment is no coefficient.
        let period = period(Some(1));
        let readings = [reading(1, Some(0)), reading(2, Some(10))];
        let uses = [use_at("oidc-ana", 15, 1, 0), use_at("oidc-ben", 16, 1, 0)];
        let allocation = allocate(AllocationInputs {
            period: Some(&period),
            readings: &readings,
            uses: &uses,
            segments: &[],
        });
        assert!(allocation.share_of(&person("oidc-ana")).unknown);
    }

    #[test]
    fn an_unentered_fee_reads_unknown_for_every_member() {
        let readings = [reading(1, Some(0)), reading(2, Some(10))];
        let uses = [use_at("oidc-ana", 15, 1, 0)];
        let unentered = allocate(AllocationInputs {
            period: None,
            readings: &readings,
            uses: &uses,
            segments: &[],
        });
        assert!(unentered.share_of(&person("oidc-ana")).unknown);
        assert!(unentered.share_of(&person("oidc-ben")).unknown);
        assert_eq!(unentered.share_of(&person("oidc-ana")).fee_period, None);
        assert!(unentered.total().unknown);
        // A period with no fee component entered is unknown too.
        let period = period(None);
        let no_fee = allocate(AllocationInputs {
            period: Some(&period),
            readings: &readings,
            uses: &uses,
            segments: &[],
        });
        assert!(no_fee.share_of(&person("oidc-ana")).unknown);
        assert!(no_fee.share_of(&person("oidc-ben")).unknown);
    }

    #[test]
    fn a_reset_or_an_unread_utilisation_is_unknown_movement_never_zero() {
        let period = period(Some(1_000));
        // The meter goes down between hour 1 and 2: a window reset.
        let readings = [
            reading(1, Some(500_000)),
            reading(2, Some(100_000)),
            reading(3, Some(200_000)),
        ];
        let uses = [use_at("oidc-ana", 15, 1, 0), use_at("oidc-ben", 25, 1, 0)];
        let allocation = allocate(AllocationInputs {
            period: Some(&period),
            readings: &readings,
            uses: &uses,
            segments: &[],
        });
        assert!(allocation.share_of(&person("oidc-ana")).unknown);
        let ben = allocation.share_of(&person("oidc-ben"));
        assert_eq!((ben.meter_share, ben.micros), (Some(1.0), Some(1_000)));
        // A member with no use reads a measured zero once the period is known.
        let carla = allocation.share_of(&person("oidc-carla"));
        assert_eq!(
            (carla.meter_share, carla.micros, carla.unknown),
            (Some(0.0), Some(0), false)
        );
    }

    #[test]
    fn coefficients_come_only_from_identified_publication_words() {
        assert_eq!(
            CalibratedSegment::coefficient("calibrated", Some(0.2), Some(0.1), Some(0.3)),
            Some(0.2)
        );
        assert_eq!(
            CalibratedSegment::coefficient("bounded", None, Some(0.1), Some(0.3)),
            Some(0.2)
        );
        for word in [
            "unidentifiable",
            "unstable",
            "contaminated",
            "unsupported",
            "other",
        ] {
            assert_eq!(
                CalibratedSegment::coefficient(word, Some(0.2), Some(0.1), Some(0.3)),
                None
            );
        }
    }
}
