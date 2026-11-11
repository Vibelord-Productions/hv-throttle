//! Lanes 2.0 INT-06: ONE aggregate authority per project paid ceiling (TI §5,
//! QI-04; plan lane D5; Linear BEY-6988).
//!
//! A project paid ceiling is a single authority. [`PaidCeilingAuthority`] keeps,
//! per project, a validated [`CeilingPolicy`] that divides the ceiling into
//! NON-OVERLAPPING envelopes for the two existing spend owners, the legacy
//! overflow lane ([`SpendOwner::Overflow`], `src/state.rs`) and Reserved
//! Capacity ([`SpendOwner::Reserved`], `src/reserved_capacity`), plus a durable
//! book of what each owner has committed against its envelope. The book is
//! keyed by the PROJECT ([`ProjectRef::of_binding`]), never by a grant,
//! binding, lane or child, so every parent, child, retry and replacement of a
//! project draws from the same envelope; the ceiling is never granted to each
//! child independently.
//!
//! Money rules (skill `throttle-money-safety`):
//!
//! * Amounts are currency-qualified integer micros ([`Currency::Usd`], the only
//!   currency either owner uses), ≤ `i64::MAX`, with checked arithmetic. The
//!   legacy overflow owner's floating-point USD crosses into the book through
//!   [`usd_charge_to_micros`] (exact over the binary value, rounded UP for a
//!   hold or a charge) and a legacy cap through [`usd_cap_to_micros`] (rounded
//!   DOWN, never upward). Every hold stores its rounded authorized amount, its
//!   rounding and its source, and every receipt reports the stored values.
//! * Open holds (admitted and possibly effected, including attempts whose
//!   outcome is unknown) and consumed amounts all count against both the
//!   owner's envelope and the project ceiling.
//! * The draw precedes the owner's effect wherever the owner's effect cannot
//!   be undone by the ceiling. A Reserved booking draws an INTENT hold keyed by
//!   its create command before Reserved is asked to book; the hold is re-keyed
//!   to the booking once it exists, withdrawn only on Reserved's definitive
//!   refusal (nothing booked), and kept in full when the outcome is unknown or
//!   the process dies — so no failure prefix leaves a live booking uncounted.
//!   An overflow reservation is undispatched until the draw succeeds, so the
//!   overflow owner admits first and a ceiling refusal removes it uncharged.
//! * The book reclaims only liability its owner has POSITIVELY released: the
//!   overflow owner's definitive priced settlement
//!   ([`PaidCeilingAuthority::settle_overflow`], which never touches a Reserved
//!   hold) or Reserved's own `released_micros`, read from Reserved's store by
//!   booking id ([`PaidCeilingAuthority::reconcile_reserved_booking`]; no
//!   caller-supplied booking evidence is accepted). Missing evidence consumes
//!   the full hold; there is no other release path.
//! * Restart cannot refill. The book is a dedicated, fail-closed file (never
//!   `state.json`, `state.sqlite` or `reserved-capacity.sqlite`) with exactly
//!   one owner: [`PaidCeilingAuthority::open`] takes an exclusive lock on
//!   `<book>.lock` before it reads, and a second opener fails closed. An
//!   unreadable or unknown book refuses rather than starting empty; an
//!   overflow hold whose process died is consumed at its full amount on reopen
//!   (the overflow owner books its own orphan the same way in
//!   `StateStore::load`), and so is one older than the owner's reservation TTL
//!   while the process lives; a Reserved intent survives until
//!   [`PaidCeilingAuthority::resolve_reserved_intents`] finds Reserved's answer.
//! * Policy change cannot refill. A newer revision may move the ceiling or the
//!   envelopes, but the consumed and open amounts stay; a project's authority,
//!   currency and key never change and a policy is never removed (lower its
//!   ceiling to zero instead).
//! * Owners stay non-fungible: an owner draws only its own envelope, the book
//!   never moves money between owners or stores, and Reserved never learns of
//!   this module. One owner reference (an overflow reservation, a booking)
//!   draws on exactly one project.
//!
//! Live posture: [`hard_cap_enforcement`] is [`HardCapEnforcement::Exact`].
//! Both serve loops take a strict per-attempt draw alongside the realistic
//! daily-budget hold. The emergency ceiling sums strict in-flight liability;
//! settlement releases both holds to actual cost, or keeps both for an unknown
//! charge. The I4 pairing tests cover both loops and the project book.
//! The emergency ceiling defaults to absent. Without it or a project ceiling,
//! the soft daily budget supplies no hard bound on a settlement overshoot.
//! A production run-policy feed for project ceilings remains uncomposed (E3).
//! A commission's run ceiling (BEY-7850) and hv_inference reservation rows
//! after migration 0010 remain separate work.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::execution_grant::{
    DispatchRefusal, DispatchRefusalDoc, LanesDispatchBinding, LanesSpendPosture,
};
use crate::reserved_capacity::{
    validate_idempotency_key, BookingResource, BookingState, CreateBooking, ErrorCode,
    RequestDigest, ReservedCapacityService, ReservedError,
};

/// Capped overflow refusals use registered native rows and never invite a retry.
#[derive(Clone, Copy, Debug)]
pub(crate) enum OverflowRefusal {
    UnsupportedInput,
    AdmissionRefused,
}

pub(crate) const OVERFLOW_REFUSALS: &[crate::native_inference::NativeRefusalRow] = &[
    crate::native_inference::NativeRefusalRow {
        status: 400,
        code: "hard_cap_unsupported_input",
        file: "src/paid_ceiling.rs",
        retryability: crate::native_inference::NativeRetryability::Final,
    },
    crate::native_inference::NativeRefusalRow {
        status: 403,
        code: "hard_cap_admission_refused",
        file: "src/paid_ceiling.rs",
        retryability: crate::native_inference::NativeRetryability::Final,
    },
];

impl OverflowRefusal {
    pub(crate) fn response(self, detail: &str) -> axum::response::Response {
        use axum::response::IntoResponse;
        let row = match self {
            Self::UnsupportedInput => OVERFLOW_REFUSALS[0],
            Self::AdmissionRefused => OVERFLOW_REFUSALS[1],
        };
        (
            axum::http::StatusCode::from_u16(row.status).expect("registered status"),
            axum::Json(serde_json::json!({
                "error": {"type": row.code, "code": row.code, "message": detail},
                "retryability": "final"
            })),
        )
            .into_response()
    }
}

/// OpenAI auto uses the project's configured tier, which may cost more than Standard.
/// Capped overflow pins only implicit tiers; an explicit priority tier stays priced as such.
///
/// Anthropic bodies remain unchanged because Throttle prices no Anthropic priority tier.
/// Regardless of `service_tier`, the strict hold prices every prompt byte at the highest
/// applicable cache-write tariff and reserves the authorized output maximum.
/// Throttle must not rewrite an Anthropic body that it only forwards.
pub(crate) fn pin_default_service_tier(value: &mut serde_json::Value) {
    if let Some(object) = value.as_object_mut() {
        if object
            .get("service_tier")
            .is_none_or(|tier| tier.is_null() || tier.as_str() == Some("auto"))
        {
            object.insert("service_tier".to_owned(), serde_json::json!("default"));
        }
    }
}

/// Schema name written into every book file.
pub const PAID_CEILING_SCHEMA: &str = "throttle.paid-ceiling";
/// Book file version. Adding, removing or re-typing a field is a bump; an
/// unknown version refuses to open. (Version 1 is an unpublished candidate:
/// its shape may still change before it ships.)
pub const PAID_CEILING_VERSION: u32 = 1;
/// Upper bound on projects one book holds. Reaching it refuses a new policy.
pub const MAX_CEILING_PROJECTS: usize = 128;
/// Upper bound on open holds per project. Reaching it refuses a new draw.
pub const MAX_OPEN_HOLDS_PER_PROJECT: usize = 128;
/// Upper bound on identifier length (authority, workspace, project, owner
/// refs): the LanesGrant/1 grammar's own bound, so every project a binding can
/// name can also be given a ceiling (the character sets are identical).
pub const MAX_CEILING_IDENTIFIER_LEN: usize = crate::execution_grant::MAX_IDENTIFIER_LEN;
/// Largest amount any durable money column may carry: the signed SQLite
/// INTEGER bound the Reserved store and `pricing::usd_to_micros` share.
pub const MAX_MICROS: u64 = i64::MAX as u64;
/// An overflow hold older than this is consumed at its full amount: the
/// overflow owner's own reservation TTL (`state::RESERVATION_TTL_MS`), past
/// which its reservation is always a leaked one and is settled at its hold.
pub const OVERFLOW_HOLD_TTL_MS: u64 = crate::state::RESERVATION_TTL_MS;
/// Prefix of the owner reference a Reserved intent hold carries until its
/// booking exists.
const RESERVED_INTENT_PREFIX: &str = "reserved-intent:";

/// Reason used by compositions without strict per-attempt enforcement.
pub const HARD_CAP_UNAVAILABLE: &str =
    "hard-cap execution is unavailable: this composition has no strict per-attempt ceiling draw";

/// The one currency both existing owners account in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Currency {
    #[serde(rename = "USD")]
    Usd,
}

impl Currency {
    pub fn code(self) -> &'static str {
        match self {
            Self::Usd => "USD",
        }
    }
}

/// The existing spend owners a project ceiling allocates envelopes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendOwner {
    /// The legacy overflow lane (`StateStore::reserve_budget`).
    Overflow,
    /// Reserved Capacity bookings (`ReservedCapacityService::create_booking`).
    Reserved,
}

impl SpendOwner {
    pub const ALL: [Self; 2] = [Self::Overflow, Self::Reserved];

    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Overflow => "overflow",
            Self::Reserved => "reserved",
        }
    }
}

// ---------------------------------------------------------------------------
// Checked decimal conversion at the legacy floating-point boundary
// ---------------------------------------------------------------------------

/// How a converted amount relates to the exact value it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rounding {
    Exact,
    Up,
    Down,
}

/// An integer-micros amount plus the rounding that produced it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvertedMicros {
    pub micros: u64,
    pub rounding: Rounding,
}

impl ConvertedMicros {
    pub const fn exact(micros: u64) -> Self {
        Self {
            micros,
            rounding: Rounding::Exact,
        }
    }
}

/// A floating-point USD amount that cannot become integer micros.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MicrosConversionError {
    NotFinite,
    Negative,
    /// Above [`MAX_MICROS`].
    OutOfRange,
}

impl std::fmt::Display for MicrosConversionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotFinite => "the USD amount is not finite",
            Self::Negative => "the USD amount is negative",
            Self::OutOfRange => "the USD amount exceeds the integer micros range",
        })
    }
}

/// A hold or a charge: `ceil(usd × 10⁶)` over the EXACT binary value of
/// `usd`, so the integer amount is never below the money it stands for.
pub fn usd_charge_to_micros(usd: f64) -> Result<ConvertedMicros, MicrosConversionError> {
    exact_usd_micros(usd, true)
}

/// A cap or ceiling: `floor(usd × 10⁶)` over the EXACT binary value, so a
/// legacy cap is never rounded upward.
pub fn usd_cap_to_micros(usd: f64) -> Result<ConvertedMicros, MicrosConversionError> {
    exact_usd_micros(usd, false)
}

/// `usd = mantissa × 2^exponent` exactly, so `usd × 10⁶` is the rational
/// `mantissa × 10⁶ × 2^exponent`; its floor/ceil is computed in `u128` without
/// any floating-point multiplication.
fn exact_usd_micros(usd: f64, upward: bool) -> Result<ConvertedMicros, MicrosConversionError> {
    if !usd.is_finite() {
        return Err(MicrosConversionError::NotFinite);
    }
    if usd == 0.0 {
        return Ok(ConvertedMicros::exact(0));
    }
    if usd < 0.0 {
        return Err(MicrosConversionError::Negative);
    }
    let bits = usd.to_bits();
    let biased =
        i64::try_from((bits >> 52) & 0x7ff).map_err(|_| MicrosConversionError::OutOfRange)?;
    let fraction = bits & ((1_u64 << 52) - 1);
    let (mantissa, exponent) = if biased == 0 {
        (fraction, -1074_i64)
    } else {
        (fraction | (1_u64 << 52), biased - 1075)
    };
    let scaled = u128::from(mantissa) * 1_000_000_u128;
    let (whole, inexact) = if exponent >= 0 {
        let shift = u32::try_from(exponent).map_err(|_| MicrosConversionError::OutOfRange)?;
        if shift >= scaled.leading_zeros() {
            return Err(MicrosConversionError::OutOfRange);
        }
        (scaled << shift, false)
    } else {
        match u32::try_from(exponent.unsigned_abs()) {
            Ok(shift) if shift < 128 => (scaled >> shift, scaled & ((1_u128 << shift) - 1) != 0),
            // `scaled < 2^73`, so any shift of 128 or more leaves only a
            // nonzero remainder.
            _ => (0, true),
        }
    };
    let micros = if upward && inexact {
        whole
            .checked_add(1)
            .ok_or(MicrosConversionError::OutOfRange)?
    } else {
        whole
    };
    if micros > u128::from(MAX_MICROS) {
        return Err(MicrosConversionError::OutOfRange);
    }
    let rounding = match (inexact, upward) {
        (false, _) => Rounding::Exact,
        (true, true) => Rounding::Up,
        (true, false) => Rounding::Down,
    };
    Ok(ConvertedMicros {
        micros: u64::try_from(micros).map_err(|_| MicrosConversionError::OutOfRange)?,
        rounding,
    })
}

/// The strict integer hold an overflow attempt must draw before a project
/// ceiling can be enforced exactly: one prompt token per request-body byte,
/// every prompt token at the most expensive prompt class, and the full output
/// cap the overflow lane clamps the forwarded request to. Overflow also covers
/// one-hour cache writes, which Reserved refuses. An unpriced model has no
/// strict hold and must never draw.
pub fn strict_overflow_hold_micros(
    model: &str,
    fast: bool,
    body_bytes: u64,
    max_output_tokens: u64,
) -> Option<u64> {
    // Overflow permits one-hour writes, unlike Reserved. Hold every prompt
    // byte at the most expensive supported prompt tariff, including long context.
    crate::pricing::strict_overflow_request_hold_micros(model, fast, body_bytes, max_output_tokens)
        .ok()
        .flatten()
        .map(|micros| micros.0)
        .filter(|micros| *micros <= MAX_MICROS)
}

/// The inputs of an overflow attempt's strict hold
/// ([`strict_overflow_hold_micros`]). The overflow owner's ceiling draw takes
/// these, never a precomputed amount, so a caller without a strict hold (an
/// unpriced model) cannot draw a bare estimate labelled as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrictHoldInputs<'a> {
    pub model: &'a str,
    pub fast: bool,
    pub body_bytes: u64,
    pub max_output_tokens: u64,
}

impl StrictHoldInputs<'_> {
    /// The strict hold, or `None` for an unpriced model or a zero hold.
    pub fn strict_hold_micros(&self) -> Option<u64> {
        strict_overflow_hold_micros(
            self.model,
            self.fast,
            self.body_bytes,
            self.max_output_tokens,
        )
        .filter(|micros| *micros > 0)
    }
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// The project a ceiling belongs to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectRef {
    pub workspace_id: String,
    pub project_id: String,
}

impl ProjectRef {
    pub fn new(workspace_id: impl Into<String>, project_id: impl Into<String>) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            project_id: project_id.into(),
        }
    }

    /// The one key every binding of a project resolves to: the parent, each
    /// child (whose workspace and project the verifier pins to its parent's),
    /// a retry and a replacement session alike.
    pub fn of_binding(binding: &LanesDispatchBinding) -> Self {
        Self::new(&binding.workspace_id, &binding.project_id)
    }
}

/// One revision of a project's paid ceiling and its owner envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CeilingPolicy {
    /// The aggregate authority's name; a LanesGrant/1 `spend_authority_ref`
    /// names it. Fixed for the project's lifetime.
    pub authority_ref: String,
    pub project: ProjectRef,
    /// Monotonic run-policy revision.
    pub revision: u64,
    pub currency: Currency,
    pub ceiling_micros: u64,
    pub overflow_envelope_micros: u64,
    pub reserved_envelope_micros: u64,
}

impl CeilingPolicy {
    pub fn envelope(&self, owner: SpendOwner) -> u64 {
        match owner {
            SpendOwner::Overflow => self.overflow_envelope_micros,
            SpendOwner::Reserved => self.reserved_envelope_micros,
        }
    }

    pub fn validate(&self) -> Result<(), CeilingError> {
        for value in [
            &self.authority_ref,
            &self.project.workspace_id,
            &self.project.project_id,
        ] {
            if !safe_identifier(value) {
                return Err(CeilingError::Invalid(
                    "authority, workspace and project must be safe identifiers",
                ));
            }
        }
        if self.revision == 0 {
            return Err(CeilingError::Invalid("policy revision must be nonzero"));
        }
        if self.ceiling_micros > MAX_MICROS {
            return Err(CeilingError::Invalid(
                "the ceiling exceeds the integer micros range",
            ));
        }
        let allocated = self
            .overflow_envelope_micros
            .checked_add(self.reserved_envelope_micros)
            .ok_or(CeilingError::Invalid(
                "the envelopes exceed the integer micros range",
            ))?;
        if allocated > self.ceiling_micros {
            return Err(CeilingError::Invalid(
                "the owner envelopes overlap: their sum exceeds the project ceiling",
            ));
        }
        Ok(())
    }
}

/// The LanesGrant/1 identifier grammar (`execution_grant::safe_identifier`):
/// the same characters and the same bound.
fn safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CEILING_IDENTIFIER_LEN
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'@' | b'/' | b'-')
        })
}

// ---------------------------------------------------------------------------
// Errors, receipts and snapshots
// ---------------------------------------------------------------------------

/// Why the aggregate authority refused or could not record a transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CeilingError {
    /// The book could not be opened or has another owner; every paid
    /// admission refuses.
    FailedClosed(String),
    /// The book could not be read or written.
    Store(String),
    /// No policy is registered for the project.
    NoPolicy,
    /// A structurally invalid policy or amount.
    Invalid(&'static str),
    /// A change that would refill, re-key or fork the authority.
    Conflict(&'static str),
    /// The owner reference already draws on another project.
    Exclusive(&'static str),
    /// A bounded table is full; fail closed.
    Capacity(&'static str),
    EnvelopeExhausted {
        owner: SpendOwner,
        committed_micros: u64,
        envelope_micros: u64,
        requested_micros: u64,
    },
    CeilingExhausted {
        committed_micros: u64,
        ceiling_micros: u64,
        requested_micros: u64,
    },
}

impl std::fmt::Display for CeilingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FailedClosed(reason) => {
                write!(formatter, "the paid-ceiling book failed closed: {reason}")
            }
            Self::Store(reason) => write!(formatter, "the paid-ceiling book store failed: {reason}"),
            Self::NoPolicy => formatter.write_str("no paid ceiling is registered for the project"),
            Self::Invalid(reason) | Self::Conflict(reason) | Self::Exclusive(reason) => {
                formatter.write_str(reason)
            }
            Self::Capacity(reason) => write!(formatter, "the paid-ceiling book is full: {reason}"),
            Self::EnvelopeExhausted {
                owner,
                committed_micros,
                envelope_micros,
                requested_micros,
            } => write!(
                formatter,
                "the project's {} envelope is committed: {committed_micros} of {envelope_micros} USD micros, {requested_micros} requested",
                owner.wire_name()
            ),
            Self::CeilingExhausted {
                committed_micros,
                ceiling_micros,
                requested_micros,
            } => write!(
                formatter,
                "the project paid ceiling is committed: {committed_micros} of {ceiling_micros} USD micros, {requested_micros} requested"
            ),
        }
    }
}

impl std::error::Error for CeilingError {}

/// Where a hold's authorized amount came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AmountSource {
    /// The owner's own integer micros (a Reserved booking's requested hold).
    IntegerMicros,
    /// The overflow owner: the strict integer hold, never below the legacy
    /// floating-point estimate converted upward. `legacy_estimate_usd` is the
    /// float exactly as the owner reserved it (shortest round-trip form).
    OverflowStrictHold {
        strict_micros: u64,
        legacy_estimate_usd: String,
        legacy_estimate_micros: u64,
    },
}

/// The receipt of one draw on a project envelope. Every field describing the
/// authorization is the hold's STORED value, so a replay reports the original
/// draw, never the caller's new inputs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldReceipt {
    pub hold_id: String,
    pub authority_ref: String,
    pub project: ProjectRef,
    pub owner: SpendOwner,
    pub owner_ref: String,
    pub currency: Currency,
    /// The rounded amount the book authorized and counts.
    pub authorized_micros: u64,
    pub rounding: Rounding,
    pub source: AmountSource,
    pub policy_revision: u64,
    pub envelope_micros: u64,
    pub ceiling_micros: u64,
    /// The owner's committed amount after this draw.
    pub owner_committed_micros: u64,
    /// The project's committed amount after this draw.
    pub project_committed_micros: u64,
    /// Counted without headroom because the owner's booking already existed
    /// and its intent draw was gone (never expected; see
    /// `PaidCeilingAuthority::count_booking`). The committed amount may then
    /// exceed the ceiling: the liability is real either way.
    pub forced: bool,
}

/// The overflow owner's definitive settlement of one reservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverflowCharge {
    /// A provider-complete priced charge, converted upward;
    /// `legacy_cost_usd` is the owner's float exactly as it settled.
    Priced {
        amount: ConvertedMicros,
        legacy_cost_usd: String,
    },
    /// No provider-complete amount: the full hold is consumed.
    Unknown,
}

/// Where a closed hold's consumed amount came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConsumedSource {
    /// The overflow owner's priced settlement (shortest round-trip form of
    /// the float it settled, converted upward into `consumed_micros`).
    OverflowSettlement { legacy_cost_usd: String },
    /// No provider-complete amount: the full hold.
    FullHold,
}

/// The receipt of closing an overflow hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleReceipt {
    pub hold_id: String,
    pub owner_ref: String,
    pub currency: Currency,
    pub held_micros: u64,
    /// The hold's authorization as drawn (stored rounding and source).
    pub hold_rounding: Rounding,
    pub hold_source: AmountSource,
    pub consumed_micros: u64,
    pub consumed_rounding: Rounding,
    pub consumed_source: ConsumedSource,
    /// Positively released by the owner's definitive settlement.
    pub released_micros: u64,
    /// The owner reported no provider-complete amount: the full hold counts.
    pub consumed_full_hold: bool,
    /// The owner's actual exceeded the hold; the actual is recorded as is.
    pub exceeded_hold: bool,
}

/// The receipt of reconciling a Reserved booking, read from Reserved's own
/// store, against its hold. All amounts are Reserved's integer micros: no
/// conversion and no rounding happens at this boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReceipt {
    pub hold_id: String,
    pub booking_id: String,
    pub authority_id: String,
    pub pool_generation: u64,
    pub booking_state: BookingState,
    /// Released by Reserved's own `released_micros` in this reconciliation.
    pub released_micros: u64,
    /// Still counted (open, or consumed when the booking is terminal).
    pub liability_micros: u64,
    pub closed: bool,
}

/// What one [`PaidCeilingAuthority::resolve_reserved_intents`] pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntentResolution {
    /// Intents re-keyed to the booking Reserved committed for them.
    pub bound: usize,
    /// Intents closed with nothing counted: Reserved holds no booking for the
    /// command, or the booking already counts under another hold.
    pub withdrawn: usize,
    /// Intents left open (counted in full): Reserved could not answer.
    pub unresolved: usize,
    /// Intents skipped because their create call is still running.
    pub in_flight: usize,
}

/// What an applied policy changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyOutcome {
    Registered,
    Unchanged,
    Revised { previous_revision: u64 },
}

/// One owner's view of a project envelope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerUsage {
    pub envelope_micros: u64,
    pub consumed_micros: u64,
    pub outstanding_micros: u64,
    pub committed_micros: u64,
    pub headroom_micros: u64,
}

/// A project's ceiling, as the hook and status surfaces read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeilingSnapshot {
    pub policy: CeilingPolicy,
    pub overflow: OwnerUsage,
    pub reserved: OwnerUsage,
    pub committed_micros: u64,
    pub headroom_micros: u64,
    pub open_holds: usize,
    /// `exact` or `unavailable` (INT-06: never present an estimate as a cap).
    pub hard_cap: String,
}

// ---------------------------------------------------------------------------
// The durable book
// ---------------------------------------------------------------------------

/// The identity of one Reserved create command: its idempotency key and the
/// digest of its exact bytes, the pair Reserved replays by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentKey {
    idempotency_key: String,
    /// `RequestDigest::canonical_header` form.
    request_digest: String,
}

impl IntentKey {
    fn of(command: &CreateBooking) -> Self {
        Self {
            idempotency_key: command.idempotency_key().to_owned(),
            request_digest: command.digest().canonical_header(),
        }
    }

    fn valid(&self) -> bool {
        validate_idempotency_key(&self.idempotency_key).is_ok()
            && RequestDigest::from_canonical_header(&self.request_digest).is_ok()
    }
}

/// The Reserved booking a hold counts, as Reserved identified it when the
/// hold was bound; reconciliation requires Reserved's current record to match.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BookingBinding {
    authority_id: String,
    pool_generation: u64,
    intent: IntentKey,
}

/// The phase of a Reserved hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReservedHold {
    /// Drawn before Reserved was asked to book; `owner_ref` is a
    /// `reserved-intent:` reference.
    Intent(IntentKey),
    /// Counting Reserved's booking; `owner_ref` is the booking id.
    Booking(BookingBinding),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenHold {
    hold_id: String,
    owner: SpendOwner,
    owner_ref: String,
    /// What the draw authorized.
    drawn_micros: u64,
    /// What still counts (≤ drawn; only an owner's positive release lowers it).
    micros: u64,
    policy_revision: u64,
    /// The authorization as drawn: kept so a replay and a post-restart reader
    /// see how the amount was authorized.
    rounding: Rounding,
    source: AmountSource,
    /// The draw's wall-clock time (the overflow TTL sweep).
    created_ms: u64,
    /// See [`HoldReceipt::forced`].
    forced: bool,
    /// `Some` exactly for a Reserved hold.
    reserved: Option<ReservedHold>,
}

impl OpenHold {
    fn intent(&self) -> Option<&IntentKey> {
        match &self.reserved {
            Some(ReservedHold::Intent(key)) => Some(key),
            _ => None,
        }
    }

    fn consistent(&self, next_hold: u64) -> bool {
        let shape = match (self.owner, &self.reserved) {
            (SpendOwner::Overflow, None) => !self.forced,
            (SpendOwner::Reserved, Some(ReservedHold::Intent(key))) => {
                !self.forced
                    && self.owner_ref.starts_with(RESERVED_INTENT_PREFIX)
                    && self.source == AmountSource::IntegerMicros
                    && key.valid()
            }
            (SpendOwner::Reserved, Some(ReservedHold::Booking(binding))) => {
                !self.owner_ref.starts_with(RESERVED_INTENT_PREFIX)
                    && self.source == AmountSource::IntegerMicros
                    && safe_identifier(&binding.authority_id)
                    && binding.intent.valid()
            }
            _ => false,
        };
        shape
            && hold_ordinal(&self.hold_id).is_some_and(|ordinal| ordinal < next_hold)
            && self.micros <= self.drawn_micros
            && self.drawn_micros <= MAX_MICROS
            && safe_identifier(&self.owner_ref)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectBook {
    policy: CeilingPolicy,
    consumed_overflow_micros: u64,
    consumed_reserved_micros: u64,
    /// Evidence only: micros the owners positively released.
    released_micros: u64,
    holds: Vec<OpenHold>,
}

impl ProjectBook {
    fn new(policy: CeilingPolicy) -> Self {
        Self {
            policy,
            consumed_overflow_micros: 0,
            consumed_reserved_micros: 0,
            released_micros: 0,
            holds: Vec::new(),
        }
    }

    fn consumed(&self, owner: SpendOwner) -> u64 {
        match owner {
            SpendOwner::Overflow => self.consumed_overflow_micros,
            SpendOwner::Reserved => self.consumed_reserved_micros,
        }
    }

    fn consumed_mut(&mut self, owner: SpendOwner) -> &mut u64 {
        match owner {
            SpendOwner::Overflow => &mut self.consumed_overflow_micros,
            SpendOwner::Reserved => &mut self.consumed_reserved_micros,
        }
    }

    fn outstanding(&self, owner: SpendOwner) -> Result<u64, CeilingError> {
        self.holds
            .iter()
            .filter(|hold| hold.owner == owner)
            .try_fold(0_u64, |sum, hold| sum.checked_add(hold.micros))
            .ok_or(CeilingError::Invalid("open holds exceed the integer range"))
    }

    fn owner_committed(&self, owner: SpendOwner) -> Result<u64, CeilingError> {
        self.consumed(owner)
            .checked_add(self.outstanding(owner)?)
            .ok_or(CeilingError::Invalid("committed exceeds the integer range"))
    }

    fn project_committed(&self) -> Result<u64, CeilingError> {
        SpendOwner::ALL
            .into_iter()
            .try_fold(0_u64, |sum, owner| {
                self.owner_committed(owner)
                    .ok()
                    .and_then(|committed| sum.checked_add(committed))
            })
            .ok_or(CeilingError::Invalid("committed exceeds the integer range"))
    }

    fn usage(&self, owner: SpendOwner) -> Result<OwnerUsage, CeilingError> {
        let envelope_micros = self.policy.envelope(owner);
        let consumed_micros = self.consumed(owner);
        let outstanding_micros = self.outstanding(owner)?;
        let committed_micros = self.owner_committed(owner)?;
        Ok(OwnerUsage {
            envelope_micros,
            consumed_micros,
            outstanding_micros,
            committed_micros,
            headroom_micros: envelope_micros.saturating_sub(committed_micros),
        })
    }

    fn hold_index(&self, owner: SpendOwner, owner_ref: &str) -> Option<usize> {
        self.holds
            .iter()
            .position(|hold| hold.owner == owner && hold.owner_ref == owner_ref)
    }

    /// Close a hold, consuming `consumed_micros` and recording the rest as
    /// positively released evidence. Returns the removed hold.
    fn close(
        &mut self,
        index: usize,
        consumed_micros: u64,
        released_micros: u64,
    ) -> Result<OpenHold, CeilingError> {
        let owner = self.holds[index].owner;
        let total = self.consumed_mut(owner);
        *total = total
            .checked_add(consumed_micros)
            .ok_or(CeilingError::Invalid("consumed exceeds the integer range"))?;
        self.released_micros = self.released_micros.saturating_add(released_micros);
        Ok(self.holds.remove(index))
    }

    /// Consume every overflow hold drawn before `now_ms - OVERFLOW_HOLD_TTL_MS`
    /// at its full amount: the overflow owner has already settled such a
    /// reservation at its hold, so nothing is released. O(open holds of the
    /// project), bounded by [`MAX_OPEN_HOLDS_PER_PROJECT`].
    fn sweep_expired_overflow(&mut self, now_ms: u64) -> Result<usize, CeilingError> {
        let cutoff = now_ms.saturating_sub(OVERFLOW_HOLD_TTL_MS);
        let mut swept = 0_usize;
        while let Some(index) = self
            .holds
            .iter()
            .position(|hold| hold.owner == SpendOwner::Overflow && hold.created_ms < cutoff)
        {
            let micros = self.holds[index].micros;
            self.close(index, micros, 0)?;
            swept += 1;
        }
        Ok(swept)
    }

    /// Apply Reserved's current record of the booking hold at `index`. Only
    /// Reserved's own `released_micros` lowers the hold (a positive release by
    /// the owning authority); provisional and committed amounts keep counting.
    /// A terminal booking closes the hold at its remaining liability. A stale
    /// record can never raise a hold back up.
    fn apply_booking(
        &mut self,
        index: usize,
        booking: &BookingResource,
    ) -> Result<AppliedBooking, CeilingError> {
        let liability = booking
            .original_hold_micros
            .checked_sub(booking.released_micros)
            .ok_or(CeilingError::Invalid(
                "the booking releases more than it held",
            ))?;
        let held = self.holds[index].micros;
        let open = held.min(liability);
        let released_micros = held - open;
        let closed = booking.state.is_terminal();
        let hold = if closed {
            self.close(index, open, released_micros)?
        } else {
            self.released_micros = self.released_micros.saturating_add(released_micros);
            self.holds[index].micros = open;
            self.holds[index].clone()
        };
        Ok(AppliedBooking {
            hold,
            released_micros,
            liability_micros: open,
            closed,
        })
    }
}

struct AppliedBooking {
    hold: OpenHold,
    released_micros: u64,
    liability_micros: u64,
    closed: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Book {
    next_hold: u64,
    projects: BTreeMap<ProjectRef, ProjectBook>,
}

/// A draw to make.
struct NewHold<'a> {
    owner: SpendOwner,
    owner_ref: &'a str,
    amount: ConvertedMicros,
    source: AmountSource,
    now_ms: u64,
    reserved: Option<ReservedHold>,
    /// Count it even beyond the envelope and the ceiling (an existing booking
    /// whose intent draw was gone). The table bound still applies.
    forced: bool,
}

impl Book {
    fn project_of_authority(&self, authority_ref: &str) -> Option<&ProjectRef> {
        self.projects
            .iter()
            .find(|(_, book)| book.policy.authority_ref == authority_ref)
            .map(|(project, _)| project)
    }

    fn owner_ref_in_use(&self, owner: SpendOwner, owner_ref: &str) -> Option<&ProjectRef> {
        self.projects
            .iter()
            .find(|(_, book)| book.hold_index(owner, owner_ref).is_some())
            .map(|(project, _)| project)
    }

    /// The first open intent of `key` (its project and owner reference).
    fn intent_of(&self, key: &IntentKey) -> Option<(ProjectRef, String)> {
        self.projects.iter().find_map(|(project, entry)| {
            entry
                .holds
                .iter()
                .find(|hold| hold.intent() == Some(key))
                .map(|hold| (project.clone(), hold.owner_ref.clone()))
        })
    }

    /// Every open intent, with its project.
    fn open_intents(&self) -> Vec<(ProjectRef, String, IntentKey)> {
        self.projects
            .iter()
            .flat_map(|(project, entry)| {
                entry.holds.iter().filter_map(move |hold| {
                    hold.intent()
                        .map(|key| (project.clone(), hold.owner_ref.clone(), key.clone()))
                })
            })
            .collect()
    }

    /// Close every open intent of `key` with nothing counted: the command's
    /// booking is counted by its own hold, so each intent only duplicates it.
    fn withdraw_intents_of(&mut self, key: &IntentKey) -> usize {
        let mut withdrawn = 0;
        for entry in self.projects.values_mut() {
            let before = entry.holds.len();
            entry.holds.retain(|hold| hold.intent() != Some(key));
            withdrawn += before - entry.holds.len();
        }
        withdrawn
    }

    /// Draw a new hold on `project`. Refused when the owner reference already
    /// draws (here or elsewhere), the table is full, or — unless forced — the
    /// owner's envelope or the project ceiling would be exceeded.
    fn draw(&mut self, project: &ProjectRef, new: NewHold<'_>) -> Result<OpenHold, CeilingError> {
        if let Some(other) = self.owner_ref_in_use(new.owner, new.owner_ref) {
            return Err(if other == project {
                CeilingError::Conflict("the owner reference already holds a draw")
            } else {
                CeilingError::Exclusive("the owner reference already draws on another project")
            });
        }
        let hold_id = format!("ceiling-hold-{}", self.next_hold);
        let entry = self
            .projects
            .get_mut(project)
            .ok_or(CeilingError::NoPolicy)?;
        if entry.holds.len() >= MAX_OPEN_HOLDS_PER_PROJECT {
            return Err(CeilingError::Capacity(
                "the project's open-hold table is full",
            ));
        }
        if !new.forced {
            let envelope_micros = entry.policy.envelope(new.owner);
            let owner_committed = entry.owner_committed(new.owner)?;
            owner_committed
                .checked_add(new.amount.micros)
                .filter(|after| *after <= envelope_micros)
                .ok_or(CeilingError::EnvelopeExhausted {
                    owner: new.owner,
                    committed_micros: owner_committed,
                    envelope_micros,
                    requested_micros: new.amount.micros,
                })?;
            let project_committed = entry.project_committed()?;
            project_committed
                .checked_add(new.amount.micros)
                .filter(|after| *after <= entry.policy.ceiling_micros)
                .ok_or(CeilingError::CeilingExhausted {
                    committed_micros: project_committed,
                    ceiling_micros: entry.policy.ceiling_micros,
                    requested_micros: new.amount.micros,
                })?;
        }
        let hold = OpenHold {
            hold_id,
            owner: new.owner,
            owner_ref: new.owner_ref.to_owned(),
            drawn_micros: new.amount.micros,
            micros: new.amount.micros,
            policy_revision: entry.policy.revision,
            rounding: new.amount.rounding,
            source: new.source,
            created_ms: new.now_ms,
            forced: new.forced,
            reserved: new.reserved,
        };
        entry.holds.push(hold.clone());
        self.next_hold = self
            .next_hold
            .checked_add(1)
            .ok_or(CeilingError::Capacity("hold ids are exhausted"))?;
        Ok(hold)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BookFile {
    schema: String,
    version: u32,
    next_hold: u64,
    projects: Vec<ProjectBook>,
}

fn hold_ordinal(hold_id: &str) -> Option<u64> {
    hold_id.strip_prefix("ceiling-hold-")?.parse().ok()
}

/// Strict decode: every invariant the book relies on is re-proved, and any
/// violation refuses to open (it never becomes an empty, refilled book).
fn decode_book(bytes: &[u8]) -> Result<Book, CeilingError> {
    let file: BookFile = serde_json::from_slice(bytes)
        .map_err(|error| CeilingError::Store(format!("the book does not decode: {error}")))?;
    if file.schema != PAID_CEILING_SCHEMA || file.version != PAID_CEILING_VERSION {
        return Err(CeilingError::Store(
            "the book has an unknown schema or version".to_owned(),
        ));
    }
    if file.projects.len() > MAX_CEILING_PROJECTS {
        return Err(CeilingError::Store(
            "the book holds too many projects".to_owned(),
        ));
    }
    let mut book = Book {
        next_hold: file.next_hold,
        projects: BTreeMap::new(),
    };
    let mut hold_ids = BTreeSet::new();
    let mut owner_refs = BTreeSet::new();
    for project in file.projects {
        project
            .policy
            .validate()
            .map_err(|error| CeilingError::Store(format!("a stored policy is invalid: {error}")))?;
        if project.holds.len() > MAX_OPEN_HOLDS_PER_PROJECT {
            return Err(CeilingError::Store(
                "a project holds too many open holds".to_owned(),
            ));
        }
        for hold in &project.holds {
            if !hold.consistent(book.next_hold) {
                return Err(CeilingError::Store(
                    "a stored hold is inconsistent".to_owned(),
                ));
            }
            if !hold_ids.insert(hold.hold_id.clone())
                || !owner_refs.insert((hold.owner, hold.owner_ref.clone()))
            {
                return Err(CeilingError::Store(
                    "a hold or owner reference appears twice".to_owned(),
                ));
            }
        }
        project
            .project_committed()
            .map_err(|_| CeilingError::Store("stored amounts overflow".to_owned()))?;
        if book
            .project_of_authority(&project.policy.authority_ref)
            .is_some()
        {
            return Err(CeilingError::Store(
                "one authority names more than one project".to_owned(),
            ));
        }
        let key = project.policy.project.clone();
        if book.projects.insert(key, project).is_some() {
            return Err(CeilingError::Store("a project appears twice".to_owned()));
        }
    }
    Ok(book)
}

fn encode_book(book: &Book) -> Result<Vec<u8>, CeilingError> {
    let file = BookFile {
        schema: PAID_CEILING_SCHEMA.to_owned(),
        version: PAID_CEILING_VERSION,
        next_hold: book.next_hold,
        projects: book.projects.values().cloned().collect(),
    };
    serde_json::to_vec(&file).map_err(|error| CeilingError::Store(error.to_string()))
}

/// `<book file name><suffix>` beside the book.
fn sibling(path: &Path, suffix: &str) -> Result<PathBuf, CeilingError> {
    let file_name = path
        .file_name()
        .ok_or_else(|| CeilingError::Store("the book path names no file".to_owned()))?;
    let mut name = file_name.to_os_string();
    name.push(suffix);
    Ok(path.with_file_name(name))
}

/// The writer half: serializes durable writes and names each temporary file
/// uniquely (process, authority instance, write ordinal).
struct Writer {
    instance: String,
    writes: u64,
}

impl Writer {
    fn new() -> Self {
        Self {
            instance: uuid::Uuid::new_v4().simple().to_string(),
            writes: 0,
        }
    }
}

/// Atomic replace: write a uniquely named sibling temporary file, fsync it,
/// rename it over the book and fsync the directory. A crash leaves the
/// previous or the new book, never a torn one.
fn write_book(path: &Path, book: &Book, writer: &mut Writer) -> Result<(), CeilingError> {
    let bytes = encode_book(book)?;
    writer.writes = writer.writes.wrapping_add(1);
    let temporary = sibling(
        path,
        &format!(
            ".tmp-{}-{}-{}",
            std::process::id(),
            writer.instance,
            writer.writes
        ),
    )?;
    let store_error = |error: std::io::Error| CeilingError::Store(error.to_string());
    {
        let mut file = std::fs::File::create(&temporary).map_err(store_error)?;
        file.write_all(&bytes).map_err(store_error)?;
        file.sync_all().map_err(store_error)?;
    }
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(store_error(error));
    }
    #[cfg(unix)]
    {
        let directory = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::File::open(directory)
            .and_then(|handle| handle.sync_all())
            .map_err(store_error)?;
    }
    Ok(())
}

/// The book's single-owner lock: an exclusive `flock` on `<book>.lock`, held
/// for the authority's lifetime. The book itself is replaced by rename, so the
/// lock lives on a sibling that is never replaced or deleted.
struct OwnerLock {
    #[cfg(unix)]
    _file: std::fs::File,
}

impl OwnerLock {
    #[cfg(unix)]
    fn acquire(book: &Path) -> Result<Self, CeilingError> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let path = sibling(book, ".lock")?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|error| {
                CeilingError::Store(format!("the book's owner lock cannot be opened: {error}"))
            })?;
        // SAFETY: `file` is an open descriptor this function owns for the
        // whole call; `flock` only takes an advisory lock on it.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            return Err(if error.kind() == std::io::ErrorKind::WouldBlock {
                CeilingError::FailedClosed("the paid-ceiling book already has an owner".to_owned())
            } else {
                CeilingError::Store(format!("the book's owner lock cannot be taken: {error}"))
            });
        }
        Ok(Self { _file: file })
    }

    #[cfg(not(unix))]
    fn acquire(_book: &Path) -> Result<Self, CeilingError> {
        Err(CeilingError::FailedClosed(
            "the paid-ceiling book needs an exclusive owner lock this platform does not provide"
                .to_owned(),
        ))
    }
}

/// Marks a Reserved intent whose create call is running, so
/// [`PaidCeilingAuthority::resolve_reserved_intents`] leaves it alone.
struct InFlight<'a> {
    set: &'a Mutex<BTreeSet<String>>,
    intent_ref: String,
}

impl<'a> InFlight<'a> {
    fn enter(set: &'a Mutex<BTreeSet<String>>, intent_ref: &str) -> Self {
        set.lock().insert(intent_ref.to_owned());
        Self {
            set,
            intent_ref: intent_ref.to_owned(),
        }
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.set.lock().remove(&self.intent_ref);
    }
}

/// Reserved's answers this module relies on: the committed create for a
/// command, a create, and the current record of a booking. Implemented by the
/// real service; a test may wrap the real service to inject a lost response.
trait ReservedOwner {
    fn committed(
        &self,
        idempotency_key: &str,
        digest: &RequestDigest,
    ) -> Result<Option<BookingResource>, ReservedError>;
    fn create(&self, command: CreateBooking, now_ms: u64)
        -> Result<BookingResource, ReservedError>;
    fn current(&self, booking_id: &str, now_ms: u64) -> Result<BookingResource, ReservedError>;
}

impl ReservedOwner for ReservedCapacityService {
    fn committed(
        &self,
        idempotency_key: &str,
        digest: &RequestDigest,
    ) -> Result<Option<BookingResource>, ReservedError> {
        self.committed_booking_for(idempotency_key, digest)
    }

    fn create(
        &self,
        command: CreateBooking,
        now_ms: u64,
    ) -> Result<BookingResource, ReservedError> {
        self.create_booking(command, now_ms)
    }

    fn current(&self, booking_id: &str, now_ms: u64) -> Result<BookingResource, ReservedError> {
        self.get_booking(booking_id, now_ms)
    }
}

/// A create refusal that proves nothing was booked: every code Reserved's
/// create returns before its transaction commits. A store or integrity
/// failure (including a failed commit) may hide a committed booking, and any
/// code not listed here is treated the same way, so the intent stays counted.
fn definitive_create_refusal(error: &ReservedError) -> bool {
    matches!(
        error.code,
        ErrorCode::Unauthenticated
            | ErrorCode::Forbidden
            | ErrorCode::InvalidRequest
            | ErrorCode::InvalidDigest
            | ErrorCode::IdempotencyConflict
            | ErrorCode::UnsupportedRoute
            | ErrorCode::UnsupportedProvider
            | ErrorCode::UnsupportedModel
            | ErrorCode::WindowUnaligned
            | ErrorCode::WindowExpired
            | ErrorCode::WindowTooFar
            | ErrorCode::WindowCrossesDay
            | ErrorCode::MoneyUnavailable
            | ErrorCode::SlotsUnavailable
            | ErrorCode::StartsUnavailable
            | ErrorCode::CredentialDegraded
            | ErrorCode::NotCompiled
    )
}

/// What [`PaidCeilingAuthority::count_booking`] does when no intent of the
/// command is open and the booking holds no draw.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WithoutIntent {
    /// An intent was drawn for this command and is gone (never expected):
    /// the booking exists, so it is counted regardless of headroom.
    Force,
    /// A replayed command whose booking was never counted: draw it with the
    /// usual checks; a terminal booking draws nothing.
    Adopt,
}

/// The aggregate project paid-ceiling authority (INT-06). Exactly one per book
/// file, enforced by an exclusive lock on `<book>.lock`. Every transition is
/// durable before it is published; a refused change or a failed write
/// publishes nothing.
///
/// Readers (the async prologue's [`Self::snapshot`]) clone the published book
/// under a short in-memory lock and never wait on a write: writers serialize
/// on a separate lock, prepare and fsync a copy, and only then swap the
/// published pointer.
pub struct PaidCeilingAuthority {
    path: PathBuf,
    failed: Option<String>,
    published: RwLock<Arc<Book>>,
    writer: Mutex<Writer>,
    in_flight: Mutex<BTreeSet<String>>,
    _owner: Option<OwnerLock>,
}

impl std::fmt::Debug for PaidCeilingAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PaidCeilingAuthority")
            .field("path", &self.path)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl PaidCeilingAuthority {
    /// Open the book at `path` as its only owner. The owner lock is taken
    /// before anything is read; another live owner fails closed. A genuinely
    /// absent file is an empty book; an unreadable, undecodable or
    /// inconsistent one refuses. Overflow holds left open by a previous
    /// process are consumed at their full amount and that is durable before
    /// the authority is returned; Reserved holds stay open because their
    /// bookings survive in `reserved-capacity.sqlite` (a booking hold
    /// reconciles by booking id, an intent through
    /// [`Self::resolve_reserved_intents`]).
    pub fn open(path: &Path) -> Result<Self, CeilingError> {
        let owner = OwnerLock::acquire(path)?;
        let mut book = match std::fs::read(path) {
            Ok(bytes) => decode_book(&bytes)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Book::default(),
            Err(error) => return Err(CeilingError::Store(error.to_string())),
        };
        let mut writer = Writer::new();
        let mut orphaned = 0_usize;
        for project in book.projects.values_mut() {
            while let Some(index) = project
                .holds
                .iter()
                .position(|hold| hold.owner == SpendOwner::Overflow)
            {
                let micros = project.holds[index].micros;
                project
                    .close(index, micros, 0)
                    .map_err(|_| CeilingError::Store("stored amounts overflow".to_owned()))?;
                orphaned += 1;
            }
        }
        if orphaned > 0 {
            write_book(path, &book, &mut writer)?;
            tracing::warn!(
                count = orphaned,
                "paid ceiling: overflow holds orphaned by restart consumed at their full amount"
            );
        }
        Ok(Self {
            path: path.to_owned(),
            failed: None,
            published: RwLock::new(Arc::new(book)),
            writer: Mutex::new(writer),
            in_flight: Mutex::new(BTreeSet::new()),
            _owner: Some(owner),
        })
    }

    /// [`Self::open`], or an authority that refuses every paid admission and
    /// every draw when the book cannot be opened or already has an owner: a
    /// damaged book never becomes an empty one.
    pub fn open_or_fail_closed(path: &Path) -> Self {
        match Self::open(path) {
            Ok(authority) => authority,
            Err(error) => {
                tracing::warn!(%error, "paid ceiling book failed closed");
                Self {
                    path: path.to_owned(),
                    failed: Some(error.to_string()),
                    published: RwLock::new(Arc::new(Book::default())),
                    writer: Mutex::new(Writer::new()),
                    in_flight: Mutex::new(BTreeSet::new()),
                    _owner: None,
                }
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The reason the authority failed closed, if it did.
    pub fn failed_closed(&self) -> Option<String> {
        self.failed.clone()
    }

    fn read<T>(
        &self,
        apply: impl FnOnce(&Book) -> Result<T, CeilingError>,
    ) -> Result<T, CeilingError> {
        if let Some(reason) = &self.failed {
            return Err(CeilingError::FailedClosed(reason.clone()));
        }
        let book = Arc::clone(&self.published.read());
        apply(&book)
    }

    /// Apply `change` to a copy of the published book, make the copy durable,
    /// then publish it. A refused change or a failed write publishes nothing;
    /// an unchanged copy is not rewritten.
    fn mutate<T>(
        &self,
        change: impl FnOnce(&mut Book) -> Result<T, CeilingError>,
    ) -> Result<T, CeilingError> {
        if let Some(reason) = &self.failed {
            return Err(CeilingError::FailedClosed(reason.clone()));
        }
        let mut writer = self.writer.lock();
        let current = Arc::clone(&self.published.read());
        let mut next = Book::clone(&current);
        let outcome = change(&mut next)?;
        if next != *current {
            write_book(&self.path, &next, &mut writer)?;
            *self.published.write() = Arc::new(next);
        }
        Ok(outcome)
    }

    /// Register or revise a project's ceiling. A newer revision replaces the
    /// policy only: consumed and open amounts are kept, so no change refills.
    pub fn apply_policy(&self, policy: CeilingPolicy) -> Result<PolicyOutcome, CeilingError> {
        policy.validate()?;
        self.mutate(|book| {
            if book
                .projects
                .get(&policy.project)
                .is_some_and(|existing| existing.policy == policy)
            {
                return Ok(PolicyOutcome::Unchanged);
            }
            if let Some(owner) = book.project_of_authority(&policy.authority_ref) {
                if owner != &policy.project {
                    return Err(CeilingError::Exclusive(
                        "the spend authority already governs another project",
                    ));
                }
            }
            match book.projects.get_mut(&policy.project) {
                Some(existing) => {
                    if existing.policy.authority_ref != policy.authority_ref {
                        return Err(CeilingError::Conflict(
                            "a project has exactly one aggregate authority; replacing it would refill the ceiling",
                        ));
                    }
                    if existing.policy.currency != policy.currency {
                        return Err(CeilingError::Conflict(
                            "a ceiling never changes currency; amounts in different currencies are never summed",
                        ));
                    }
                    if policy.revision <= existing.policy.revision {
                        return Err(CeilingError::Conflict(
                            "a policy revision must advance; a stale or reused revision is refused",
                        ));
                    }
                    let previous_revision = existing.policy.revision;
                    existing.policy = policy;
                    Ok(PolicyOutcome::Revised { previous_revision })
                }
                None => {
                    if book.projects.len() >= MAX_CEILING_PROJECTS {
                        return Err(CeilingError::Capacity("the project table is full"));
                    }
                    book.projects
                        .insert(policy.project.clone(), ProjectBook::new(policy));
                    Ok(PolicyOutcome::Registered)
                }
            }
        })
    }

    /// The registered policy for `project`, if any.
    pub fn policy_for(&self, project: &ProjectRef) -> Result<Option<CeilingPolicy>, CeilingError> {
        self.read(|book| Ok(book.projects.get(project).map(|entry| entry.policy.clone())))
    }

    /// The project a spend authority governs, if any.
    pub fn project_of_authority(
        &self,
        authority_ref: &str,
    ) -> Result<Option<ProjectRef>, CeilingError> {
        self.read(|book| Ok(book.project_of_authority(authority_ref).cloned()))
    }

    /// The project's ceiling and per-owner usage. O(open holds of the
    /// project), bounded by [`MAX_OPEN_HOLDS_PER_PROJECT`]; never waits on a
    /// durable write.
    pub fn snapshot(&self, project: &ProjectRef) -> Result<Option<CeilingSnapshot>, CeilingError> {
        self.read(|book| {
            let Some(entry) = book.projects.get(project) else {
                return Ok(None);
            };
            let committed_micros = entry.project_committed()?;
            Ok(Some(CeilingSnapshot {
                policy: entry.policy.clone(),
                overflow: entry.usage(SpendOwner::Overflow)?,
                reserved: entry.usage(SpendOwner::Reserved)?,
                committed_micros,
                headroom_micros: entry.policy.ceiling_micros.saturating_sub(committed_micros),
                open_holds: entry.holds.len(),
                hard_cap: hard_cap_enforcement().wire_name().to_owned(),
            }))
        })
    }

    // -- the overflow owner -------------------------------------------------

    /// Draw `amount` on the overflow envelope of `project` for the overflow
    /// owner's reservation `owner_ref`, admitted but not yet dispatched (the
    /// hold counts in full from here on). Overflow holds of the project older
    /// than [`OVERFLOW_HOLD_TTL_MS`] are consumed at their full amount first,
    /// so leaked reservations cannot wedge the project. Refused when the
    /// envelope or the project ceiling would be exceeded; a reservation draws
    /// on exactly one project, and an identical repeat (same amount, rounding
    /// and source) returns the existing hold's stored receipt.
    pub fn reserve_overflow(
        &self,
        project: &ProjectRef,
        owner_ref: &str,
        amount: ConvertedMicros,
        source: AmountSource,
        now_ms: u64,
    ) -> Result<HoldReceipt, CeilingError> {
        if !safe_identifier(owner_ref) || owner_ref.starts_with(RESERVED_INTENT_PREFIX) {
            return Err(CeilingError::Invalid(
                "the owner reference is not a safe identifier",
            ));
        }
        if amount.micros == 0 || amount.micros > MAX_MICROS {
            return Err(CeilingError::Invalid(
                "a hold must be positive and inside the integer micros range",
            ));
        }
        self.mutate(|book| {
            if let Some(other) = book.owner_ref_in_use(SpendOwner::Overflow, owner_ref) {
                if other != project {
                    return Err(CeilingError::Exclusive(
                        "the owner reference already draws on another project",
                    ));
                }
            }
            let entry = book
                .projects
                .get_mut(project)
                .ok_or(CeilingError::NoPolicy)?;
            let swept = entry.sweep_expired_overflow(now_ms)?;
            if swept > 0 {
                tracing::warn!(
                    count = swept,
                    "paid ceiling: overflow holds past the owner's reservation TTL consumed at their full amount"
                );
            }
            if let Some(index) = entry.hold_index(SpendOwner::Overflow, owner_ref) {
                let existing = entry.holds[index].clone();
                if existing.drawn_micros != amount.micros
                    || existing.rounding != amount.rounding
                    || existing.source != source
                {
                    return Err(CeilingError::Conflict(
                        "the owner reference already holds a different authorization",
                    ));
                }
                return receipt_for(entry, &existing);
            }
            let hold = book.draw(
                project,
                NewHold {
                    owner: SpendOwner::Overflow,
                    owner_ref,
                    amount,
                    source,
                    now_ms,
                    reserved: None,
                    forced: false,
                },
            )?;
            receipt_for(
                book.projects.get(project).ok_or(CeilingError::NoPolicy)?,
                &hold,
            )
        })
    }

    /// Close the overflow hold `owner_ref` with the overflow owner's
    /// definitive settlement: a priced charge (the rest of the hold is then
    /// positively released by that settlement) or [`OverflowCharge::Unknown`]
    /// (the full hold is consumed). Only an OVERFLOW hold can be settled here:
    /// a Reserved hold closes only on Reserved's own record
    /// ([`Self::reconcile_reserved_booking`]). An unknown or already-closed
    /// reference returns `Ok(None)`: no credit and no second charge.
    pub fn settle_overflow(
        &self,
        project: &ProjectRef,
        owner_ref: &str,
        charge: OverflowCharge,
    ) -> Result<Option<SettleReceipt>, CeilingError> {
        if let OverflowCharge::Priced { amount, .. } = &charge {
            if amount.micros > MAX_MICROS {
                return Err(CeilingError::Invalid(
                    "a charge must be inside the integer micros range",
                ));
            }
        }
        self.mutate(|book| {
            let Some(entry) = book.projects.get_mut(project) else {
                return Ok(None);
            };
            let Some(index) = entry.hold_index(SpendOwner::Overflow, owner_ref) else {
                return Ok(None);
            };
            let held_micros = entry.holds[index].micros;
            let (consumed_micros, consumed_rounding, consumed_source, consumed_full_hold) =
                match charge {
                    OverflowCharge::Priced {
                        amount,
                        legacy_cost_usd,
                    } => (
                        amount.micros,
                        amount.rounding,
                        ConsumedSource::OverflowSettlement { legacy_cost_usd },
                        false,
                    ),
                    OverflowCharge::Unknown => {
                        (held_micros, Rounding::Exact, ConsumedSource::FullHold, true)
                    }
                };
            let released_micros = held_micros.saturating_sub(consumed_micros);
            let hold = entry.close(index, consumed_micros, released_micros)?;
            Ok(Some(SettleReceipt {
                hold_id: hold.hold_id,
                owner_ref: hold.owner_ref,
                currency: entry.policy.currency,
                held_micros,
                hold_rounding: hold.rounding,
                hold_source: hold.source,
                consumed_micros,
                consumed_rounding,
                consumed_source,
                released_micros,
                consumed_full_hold,
                exceeded_hold: consumed_micros > held_micros,
            }))
        })
    }

    // -- the Reserved owner -------------------------------------------------

    /// Reserved owner composition, draw first: the booking's requested hold
    /// is drawn on the project's Reserved envelope as an INTENT (durable)
    /// before Reserved is asked to book, so a refusal never touches Reserved
    /// and no failure prefix leaves a live booking uncounted.
    ///
    /// * A command Reserved already committed (an idempotent replay) books
    ///   nothing new: its booking keeps the draw it has (a booking drawing on
    ///   another project is refused, never released), a pending intent of the
    ///   same command is bound to it, a terminal booking draws nothing, and a
    ///   live booking that never drew is drawn with the usual checks.
    /// * Otherwise the intent is drawn, Reserved creates the booking and the
    ///   intent is re-keyed to the booking id. Reserved's definitive refusal
    ///   (nothing booked) withdraws the intent; an unknown outcome keeps it
    ///   counted in full until a replay or
    ///   [`Self::resolve_reserved_intents`] finds Reserved's answer.
    pub fn book_reserved_within_ceiling(
        &self,
        project: &ProjectRef,
        service: &ReservedCapacityService,
        command: CreateBooking,
        now_ms: u64,
    ) -> Result<(BookingResource, HoldReceipt), ReservedCeilingRefusal> {
        self.book_reserved_with(project, service, command, now_ms)
    }

    fn book_reserved_with<O: ReservedOwner>(
        &self,
        project: &ProjectRef,
        owner: &O,
        command: CreateBooking,
        now_ms: u64,
    ) -> Result<(BookingResource, HoldReceipt), ReservedCeilingRefusal> {
        let key = IntentKey::of(&command);
        let hold_micros = command.request().hold_micros;
        let ceiling =
            |error: CeilingError, booking_id: Option<&str>| ReservedCeilingRefusal::Ceiling {
                error,
                booking_id: booking_id.map(str::to_owned),
            };
        let replayed = owner
            .committed(&key.idempotency_key, command.digest())
            .map_err(|error| ReservedCeilingRefusal::Owner {
                error,
                intent_open: false,
            })?;
        if let Some(stale) = replayed {
            let current = owner.current(&stale.booking_id, now_ms).map_err(|error| {
                ReservedCeilingRefusal::Owner {
                    error,
                    intent_open: false,
                }
            })?;
            return match self.mutate(|book| {
                count_booking(
                    book,
                    project,
                    &key,
                    None,
                    &current,
                    now_ms,
                    WithoutIntent::Adopt,
                )
            }) {
                Ok(Ok(receipt)) => Ok((current, receipt)),
                Ok(Err(error)) | Err(error) => {
                    Err(ceiling(error, Some(current.booking_id.as_str())))
                }
            };
        }
        if hold_micros == 0 || hold_micros > MAX_MICROS {
            return Err(ceiling(
                CeilingError::Invalid(
                    "a hold must be positive and inside the integer micros range",
                ),
                None,
            ));
        }
        let intent_ref = format!("{RESERVED_INTENT_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let _in_flight = InFlight::enter(&self.in_flight, &intent_ref);
        self.mutate(|book| {
            book.draw(
                project,
                NewHold {
                    owner: SpendOwner::Reserved,
                    owner_ref: &intent_ref,
                    amount: ConvertedMicros::exact(hold_micros),
                    source: AmountSource::IntegerMicros,
                    now_ms,
                    reserved: Some(ReservedHold::Intent(key.clone())),
                    forced: false,
                },
            )
        })
        .map_err(|error| ceiling(error, None))?;
        match owner.create(command, now_ms) {
            Ok(booking) => match self.mutate(|book| {
                count_booking(
                    book,
                    project,
                    &key,
                    Some(&intent_ref),
                    &booking,
                    now_ms,
                    WithoutIntent::Force,
                )
            }) {
                Ok(Ok(receipt)) => Ok((booking, receipt)),
                // The intent (when the write failed) or the booking's own
                // hold (an exclusive refusal) keeps counting it.
                Ok(Err(error)) | Err(error) => {
                    Err(ceiling(error, Some(booking.booking_id.as_str())))
                }
            },
            Err(error) if definitive_create_refusal(&error) => {
                let withdrawn = self.mutate(|book| {
                    if let Some(entry) = book.projects.get_mut(project) {
                        entry
                            .holds
                            .retain(|hold| hold.owner_ref != intent_ref || hold.intent().is_none());
                    }
                    Ok(())
                });
                if let Err(write) = &withdrawn {
                    tracing::warn!(%write, "paid ceiling: a refused booking's intent stays counted until it is resolved");
                }
                Err(ReservedCeilingRefusal::Owner {
                    error,
                    intent_open: withdrawn.is_err(),
                })
            }
            Err(error) => {
                tracing::warn!(%error, intent = %intent_ref, "paid ceiling: the Reserved booking outcome is unknown; its intent stays counted in full");
                Err(ReservedCeilingRefusal::Owner {
                    error,
                    intent_open: true,
                })
            }
        }
    }

    /// Reconcile a booking's hold with Reserved's own current record, read by
    /// booking id from `service`. Only Reserved's `released_micros` lowers the
    /// hold; a terminal booking closes it at its remaining liability. The
    /// record must be the booking the hold drew (authority, pool generation,
    /// original hold); there is no way to supply booking evidence directly.
    pub fn reconcile_reserved_booking(
        &self,
        project: &ProjectRef,
        service: &ReservedCapacityService,
        booking_id: &str,
        now_ms: u64,
    ) -> Result<Option<ReconcileReceipt>, ReservedCeilingRefusal> {
        self.reconcile_with(project, service, booking_id, now_ms)
    }

    fn reconcile_with<O: ReservedOwner>(
        &self,
        project: &ProjectRef,
        owner: &O,
        booking_id: &str,
        now_ms: u64,
    ) -> Result<Option<ReconcileReceipt>, ReservedCeilingRefusal> {
        let current =
            owner
                .current(booking_id, now_ms)
                .map_err(|error| ReservedCeilingRefusal::Owner {
                    error,
                    intent_open: false,
                })?;
        self.mutate(|book| {
            let Some(entry) = book.projects.get_mut(project) else {
                return Ok(None);
            };
            let Some(index) = entry.hold_index(SpendOwner::Reserved, booking_id) else {
                return Ok(None);
            };
            let hold = &entry.holds[index];
            let Some(ReservedHold::Booking(binding)) = &hold.reserved else {
                return Err(CeilingError::Store(
                    "a Reserved hold has no booking binding".to_owned(),
                ));
            };
            if current.booking_id != booking_id
                || binding.authority_id != current.authority_id
                || binding.pool_generation != current.pool_generation
                || hold.drawn_micros != current.original_hold_micros
            {
                return Err(CeilingError::Conflict(
                    "Reserved's record is not the booking this hold drew",
                ));
            }
            let binding = binding.clone();
            let applied = entry.apply_booking(index, &current)?;
            Ok(Some(ReconcileReceipt {
                hold_id: applied.hold.hold_id,
                booking_id: booking_id.to_owned(),
                authority_id: binding.authority_id,
                pool_generation: binding.pool_generation,
                booking_state: current.state,
                released_micros: applied.released_micros,
                liability_micros: applied.liability_micros,
                closed: applied.closed,
            }))
        })
        .map_err(|error| ReservedCeilingRefusal::Ceiling {
            error,
            booking_id: Some(booking_id.to_owned()),
        })
    }

    /// Resolve open Reserved intents whose create call is not running (after
    /// a restart: all of them) against Reserved's own store. A command
    /// Reserved committed binds its intent to the booking (or withdraws it when
    /// the booking already counts); a command Reserved holds no booking for
    /// (none under the key, or the key bound to another body) withdraws it;
    /// an unanswered lookup leaves it counted in full. The composition calls
    /// this after [`Self::open`] and before admitting paid work.
    pub fn resolve_reserved_intents(
        &self,
        service: &ReservedCapacityService,
        now_ms: u64,
    ) -> Result<IntentResolution, CeilingError> {
        self.resolve_with(service, now_ms)
    }

    fn resolve_with<O: ReservedOwner>(
        &self,
        owner: &O,
        now_ms: u64,
    ) -> Result<IntentResolution, CeilingError> {
        let intents = self.read(|book| Ok(book.open_intents()))?;
        let in_flight = self.in_flight.lock().clone();
        let mut report = IntentResolution::default();
        for (project, intent_ref, key) in intents {
            if in_flight.contains(&intent_ref) {
                report.in_flight += 1;
                continue;
            }
            let Ok(digest) = RequestDigest::from_canonical_header(&key.request_digest) else {
                report.unresolved += 1;
                continue;
            };
            let committed = match owner.committed(&key.idempotency_key, &digest) {
                Ok(committed) => committed,
                Err(error) if error.code == ErrorCode::IdempotencyConflict => None,
                Err(_) => {
                    report.unresolved += 1;
                    continue;
                }
            };
            let Some(stale) = committed else {
                let withdrawn = self.mutate(|book| {
                    let Some(entry) = book.projects.get_mut(&project) else {
                        return Ok(false);
                    };
                    let before = entry.holds.len();
                    entry.holds.retain(|hold| hold.owner_ref != intent_ref);
                    Ok(entry.holds.len() < before)
                })?;
                report.withdrawn += usize::from(withdrawn);
                continue;
            };
            let Ok(current) = owner.current(&stale.booking_id, now_ms) else {
                report.unresolved += 1;
                continue;
            };
            let outcome = self.mutate(|book| {
                let present = book.projects.get(&project).is_some_and(|entry| {
                    entry
                        .hold_index(SpendOwner::Reserved, &intent_ref)
                        .is_some()
                });
                if !present {
                    return Ok(None);
                }
                let already_counted = book
                    .owner_ref_in_use(SpendOwner::Reserved, &current.booking_id)
                    .is_some();
                count_booking(
                    book,
                    &project,
                    &key,
                    Some(&intent_ref),
                    &current,
                    now_ms,
                    WithoutIntent::Force,
                )
                .map(|counted| Some((already_counted, counted)))
            });
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(error) => {
                    tracing::warn!(%error, intent = %intent_ref, "paid ceiling: an intent could not be bound; it stays counted in full");
                    report.unresolved += 1;
                    continue;
                }
            };
            match outcome {
                Some((false, Ok(_))) => report.bound += 1,
                Some((_, Err(error))) => {
                    tracing::warn!(%error, intent = %intent_ref, "paid ceiling: an intent's booking draws elsewhere; the intent is withdrawn");
                    report.withdrawn += 1;
                }
                Some((true, Ok(_))) => report.withdrawn += 1,
                None => {}
            }
        }
        Ok(report)
    }
}

/// Count Reserved's `booking` (fresh from a create, or Reserved's current
/// record) on `project` for the command `key`. In order:
///
/// 1. The booking already holds a draw: every open intent of the command is
///    withdrawn (each only duplicates it); a draw on another project is an
///    exclusive refusal and nothing about the booking changes.
/// 2. An open intent of the command (`intent_ref` when given, else any) is
///    re-keyed to the booking id; an intent on another project is an
///    exclusive refusal and stays open.
/// 3. Otherwise per `without`.
///
/// Reserved's current record is then applied (a terminal booking closes the
/// hold at its liability). The outer error discards the change; the inner one
/// is a refusal whose change (intents withdrawn) is kept.
fn count_booking(
    book: &mut Book,
    project: &ProjectRef,
    key: &IntentKey,
    intent_ref: Option<&str>,
    booking: &BookingResource,
    now_ms: u64,
    without: WithoutIntent,
) -> Result<Result<HoldReceipt, CeilingError>, CeilingError> {
    let booking_id = booking.booking_id.as_str();
    if let Some(other) = book
        .owner_ref_in_use(SpendOwner::Reserved, booking_id)
        .cloned()
    {
        book.withdraw_intents_of(key);
        if other != *project {
            return Ok(Err(CeilingError::Exclusive(
                "the booking already draws on another project",
            )));
        }
        let entry = book.projects.get(project).ok_or(CeilingError::NoPolicy)?;
        let index = entry
            .hold_index(SpendOwner::Reserved, booking_id)
            .ok_or(CeilingError::NoPolicy)?;
        return receipt_for(entry, &entry.holds[index]).map(Ok);
    }
    let binding = BookingBinding {
        authority_id: booking.authority_id.clone(),
        pool_generation: booking.pool_generation,
        intent: key.clone(),
    };
    let intent = match intent_ref {
        Some(reference) => book
            .projects
            .get(project)
            .and_then(|entry| entry.hold_index(SpendOwner::Reserved, reference))
            .map(|_| (project.clone(), reference.to_owned())),
        None => book.intent_of(key),
    };
    let hold_id = match intent {
        Some((other, _)) if other != *project => {
            return Ok(Err(CeilingError::Exclusive(
                "the command's intent draws on another project",
            )));
        }
        Some((_, reference)) => {
            let entry = book
                .projects
                .get_mut(project)
                .ok_or(CeilingError::NoPolicy)?;
            let index = entry
                .hold_index(SpendOwner::Reserved, &reference)
                .ok_or(CeilingError::NoPolicy)?;
            if entry.holds[index].drawn_micros != booking.original_hold_micros {
                return Err(CeilingError::Conflict(
                    "the booking's hold differs from the amount its intent drew",
                ));
            }
            let hold = &mut entry.holds[index];
            hold.owner_ref = booking_id.to_owned();
            hold.reserved = Some(ReservedHold::Booking(binding));
            hold.hold_id.clone()
        }
        None => {
            if without == WithoutIntent::Adopt && booking.state.is_terminal() {
                return Ok(Err(CeilingError::Conflict(
                    "the booking is terminal: a replay draws nothing",
                )));
            }
            let forced = without == WithoutIntent::Force;
            if forced {
                tracing::error!(
                    booking = booking_id,
                    "paid ceiling: a booking's intent draw was gone; the booking is counted regardless of headroom"
                );
            }
            let drawn = book.draw(
                project,
                NewHold {
                    owner: SpendOwner::Reserved,
                    owner_ref: booking_id,
                    amount: ConvertedMicros::exact(booking.original_hold_micros),
                    source: AmountSource::IntegerMicros,
                    now_ms,
                    reserved: Some(ReservedHold::Booking(binding)),
                    forced,
                },
            );
            match drawn {
                Ok(hold) => hold.hold_id,
                Err(error) => return Ok(Err(error)),
            }
        }
    };
    book.withdraw_intents_of(key);
    let entry = book
        .projects
        .get_mut(project)
        .ok_or(CeilingError::NoPolicy)?;
    let index = entry
        .holds
        .iter()
        .position(|hold| hold.hold_id == hold_id)
        .ok_or(CeilingError::NoPolicy)?;
    let applied = entry.apply_booking(index, booking)?;
    receipt_for(entry, &applied.hold).map(Ok)
}

/// Why a Reserved booking did not draw on the project ceiling.
#[derive(Debug)]
pub enum ReservedCeilingRefusal {
    /// Reserved refused or could not answer. `intent_open`: the intent draw
    /// still counts in full because Reserved's outcome is unknown (or the
    /// withdrawal could not be recorded); otherwise nothing was drawn.
    Owner {
        error: ReservedError,
        intent_open: bool,
    },
    /// The ceiling refused or could not record. `booking_id` names the
    /// booking the request concerns (`None`: Reserved was never asked, so
    /// nothing was booked). A refused booking is never released by the
    /// ceiling: it keeps whatever draw counts it.
    Ceiling {
        error: CeilingError,
        booking_id: Option<String>,
    },
}

fn receipt_for(entry: &ProjectBook, hold: &OpenHold) -> Result<HoldReceipt, CeilingError> {
    Ok(HoldReceipt {
        hold_id: hold.hold_id.clone(),
        authority_ref: entry.policy.authority_ref.clone(),
        project: entry.policy.project.clone(),
        owner: hold.owner,
        owner_ref: hold.owner_ref.clone(),
        currency: entry.policy.currency,
        authorized_micros: hold.drawn_micros,
        rounding: hold.rounding,
        source: hold.source.clone(),
        policy_revision: hold.policy_revision,
        envelope_micros: entry.policy.envelope(hold.owner),
        ceiling_micros: entry.policy.ceiling_micros,
        owner_committed_micros: entry.owner_committed(hold.owner)?,
        project_committed_micros: entry.project_committed()?,
        forced: hold.forced,
    })
}

// ---------------------------------------------------------------------------
// The prologue judgement (the D5 hook in `proxy::run_pipeline_charged`)
// ---------------------------------------------------------------------------

/// Whether this edge can enforce a project paid ceiling exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardCapEnforcement {
    /// Every paid attempt of a capped project draws a strict hold through the
    /// book before its upstream handoff.
    Exact,
    /// No exact conservative enforcement exists; the reason is shown.
    Unavailable(&'static str),
}

impl HardCapEnforcement {
    pub fn wire_name(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Unavailable(_) => "unavailable",
        }
    }
}

/// Both serve loops draw strict liability before dispatch (CP16, I4 pairing).
pub const fn hard_cap_enforcement() -> HardCapEnforcement {
    HardCapEnforcement::Exact
}

/// The D5 prologue judgement for one admitted Lanes binding (INT-06):
///
/// * `included_only`: admitted; no paid handoff can follow (the attempt gate).
/// * `paid_permitted` for a project with a registered ceiling: a named
///   authority must be that project's (`403 authority_forbidden`). Under
///   [`HardCapEnforcement::Unavailable`] every such binding is refused `503
///   authority_unavailable` with the project's committed figures — a fully
///   committed envelope is not presented as an enforced cap, and no policy
///   change could admit it on this edge. Under [`HardCapEnforcement::Exact`]
///   a fully committed envelope or ceiling is `429 budget_exhausted` (held;
///   an authorized policy change is required) and anything else is admitted.
///   The registration binds every binding of the project whatever its claim,
///   so omitting the reference never escapes the ceiling.
/// * `paid_permitted` naming an authority this edge does not hold, or a
///   failed-closed book: `503 authority_unavailable` (hard cap unavailable).
/// * a `paid_permitted` CHILD naming no authority: `503 authority_unavailable`.
///   The verifier lets a child omit its parent's reference and the binding
///   does not carry the ancestors' claims, so the edge cannot tell an
///   uncapped run from a dropped cap; lineage cannot drop a hard cap.
/// * a `paid_permitted` root naming no authority for an uncapped project:
///   admitted; the existing owners' own admission applies and no hard cap
///   is claimed.
pub fn admit_lanes_binding(
    binding: &LanesDispatchBinding,
    authority: Option<&PaidCeilingAuthority>,
    enforcement: HardCapEnforcement,
) -> Result<(), DispatchRefusalDoc> {
    match binding.spend {
        LanesSpendPosture::IncludedOnly => return Ok(()),
        LanesSpendPosture::PaidPermitted => {}
    }
    let project = ProjectRef::of_binding(binding);
    let named = binding.spend_authority_ref.as_deref();
    let unavailable = |detail: String| -> Result<(), DispatchRefusalDoc> {
        Err(DispatchRefusalDoc::new(
            DispatchRefusal::AuthorityUnavailable,
            detail,
        ))
    };
    let snapshot = match authority.map(|authority| authority.snapshot(&project)) {
        None | Some(Ok(None)) => None,
        Some(Ok(Some(snapshot))) => Some(snapshot),
        Some(Err(error)) => {
            return unavailable(format!(
                "hard-cap execution is unavailable: {error}; paid execution under a project ceiling is refused"
            ))
        }
    };
    let Some(snapshot) = snapshot else {
        if let Some(reference) = named {
            let governs_another = authority
                .and_then(|authority| authority.project_of_authority(reference).ok())
                .flatten()
                .is_some();
            if governs_another {
                return Err(DispatchRefusalDoc::new(
                    DispatchRefusal::AuthorityForbidden,
                    "the Lanes binding names a spend authority that governs another project",
                ));
            }
            return unavailable(format!(
                "hard-cap execution is unavailable: this edge holds no aggregate paid ceiling for spend authority {reference}"
            ));
        }
        if !binding.lineage.is_empty() {
            return unavailable(
                "hard-cap execution is unavailable: a paid child must name its project's spend authority; lineage cannot drop a hard cap"
                    .to_owned(),
            );
        }
        return Ok(());
    };
    if named.is_some_and(|reference| reference != snapshot.policy.authority_ref) {
        return Err(DispatchRefusalDoc::new(
            DispatchRefusal::AuthorityForbidden,
            "the Lanes binding names a spend authority other than its project's paid ceiling",
        ));
    }
    let figures = format!(
        "the project paid ceiling has {} of {} USD micros committed; overflow envelope {} of {}",
        snapshot.committed_micros,
        snapshot.policy.ceiling_micros,
        snapshot.overflow.committed_micros,
        snapshot.overflow.envelope_micros
    );
    match enforcement {
        HardCapEnforcement::Unavailable(reason) => unavailable(format!("{reason}; {figures}")),
        HardCapEnforcement::Exact
            if snapshot.overflow.headroom_micros == 0 || snapshot.headroom_micros == 0 =>
        {
            Err(DispatchRefusalDoc::new(
                DispatchRefusal::BudgetExhausted,
                format!("held: {figures}; an authorized policy change is required"),
            ))
        }
        HardCapEnforcement::Exact => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent oracle: the exact decimal expansion of the binary value
    /// (Rust prints exact digits at a fixed precision), cut at six places.
    fn oracle(usd: f64) -> (u128, bool) {
        let text = format!("{usd:.1100}");
        let (whole, fraction) = text.split_once('.').expect("fixed precision has a point");
        let micros_fraction: u128 = fraction[..6].parse().expect("digits");
        let whole: u128 = whole.parse().expect("digits");
        let inexact = fraction[6..].bytes().any(|byte| byte != b'0');
        (whole * 1_000_000 + micros_fraction, inexact)
    }

    #[test]
    fn conversion_matches_the_exact_decimal_oracle_and_never_rounds_a_cap_up() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut values = vec![
            0.1,
            0.3,
            1.5,
            1e-7,
            4.9e-324,
            2.5e-6,
            0.000_001,
            0.000_000_5,
            123.456_789_1,
        ];
        for _ in 0..4_000 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let exponent = u32::try_from((seed >> 40) & 0x1f).expect("five bits");
            let magnitude = f64::from(exponent) - 18.0;
            let unit = f64::from(u32::try_from(seed >> 32).expect("32 bits")) / f64::from(u32::MAX);
            values.push(unit * 10_f64.powf(magnitude));
        }
        let max = u128::from(MAX_MICROS);
        for usd in values {
            let (floor, inexact) = oracle(usd);
            let ceil = floor + u128::from(inexact);
            match usd_cap_to_micros(usd) {
                Ok(cap) => {
                    assert_eq!(u128::from(cap.micros), floor, "{usd:e} cap");
                    assert_ne!(cap.rounding, Rounding::Up, "{usd:e}: a cap never rounds up");
                    assert_eq!(cap.rounding == Rounding::Exact, !inexact, "{usd:e}");
                }
                Err(error) => {
                    assert_eq!(error, MicrosConversionError::OutOfRange, "{usd:e}");
                    assert!(floor > max, "{usd:e} was in range");
                }
            }
            match usd_charge_to_micros(usd) {
                Ok(charge) => {
                    assert_eq!(u128::from(charge.micros), ceil, "{usd:e} charge");
                    assert_ne!(
                        charge.rounding,
                        Rounding::Down,
                        "{usd:e}: a charge never rounds down"
                    );
                }
                Err(error) => {
                    assert_eq!(error, MicrosConversionError::OutOfRange, "{usd:e}");
                    assert!(ceil > max, "{usd:e} was in range");
                }
            }
        }
    }

    #[test]
    fn conversion_pins_known_values_and_refuses_degenerate_inputs() {
        let cases: [(f64, u64, Rounding, u64, Rounding); 6] = [
            (0.1, 100_000, Rounding::Down, 100_001, Rounding::Up),
            (0.3, 299_999, Rounding::Down, 300_000, Rounding::Up),
            (1.5, 1_500_000, Rounding::Exact, 1_500_000, Rounding::Exact),
            (1e-7, 0, Rounding::Down, 1, Rounding::Up),
            (0.0, 0, Rounding::Exact, 0, Rounding::Exact),
            (-0.0, 0, Rounding::Exact, 0, Rounding::Exact),
        ];
        for (usd, cap, cap_rounding, charge, charge_rounding) in cases {
            assert_eq!(
                usd_cap_to_micros(usd),
                Ok(ConvertedMicros {
                    micros: cap,
                    rounding: cap_rounding
                }),
                "{usd}"
            );
            assert_eq!(
                usd_charge_to_micros(usd),
                Ok(ConvertedMicros {
                    micros: charge,
                    rounding: charge_rounding
                }),
                "{usd}"
            );
        }
        assert_eq!(
            usd_cap_to_micros(9.0e12).map(|amount| amount.micros),
            Ok(9_000_000_000_000_000_000)
        );
        assert_eq!(
            usd_cap_to_micros(1.0e13),
            Err(MicrosConversionError::OutOfRange)
        );
        assert_eq!(
            usd_charge_to_micros(-0.01),
            Err(MicrosConversionError::Negative)
        );
        assert_eq!(
            usd_charge_to_micros(f64::NAN),
            Err(MicrosConversionError::NotFinite)
        );
        assert_eq!(
            usd_charge_to_micros(f64::INFINITY),
            Err(MicrosConversionError::NotFinite)
        );
    }

    fn policy(revision: u64) -> CeilingPolicy {
        CeilingPolicy {
            authority_ref: "ceiling-unit".to_owned(),
            project: ProjectRef::new("ws-unit", "project-unit"),
            revision,
            currency: Currency::Usd,
            ceiling_micros: 1_000,
            overflow_envelope_micros: 600,
            reserved_envelope_micros: 300,
        }
    }

    #[test]
    fn overlapping_envelopes_and_invalid_policies_are_refused() {
        policy(1).validate().expect("valid");
        let mut overlap = policy(1);
        overlap.reserved_envelope_micros = 401;
        assert!(matches!(overlap.validate(), Err(CeilingError::Invalid(_))));
        let mut wraps = policy(1);
        wraps.overflow_envelope_micros = u64::MAX;
        wraps.reserved_envelope_micros = 1;
        assert!(matches!(wraps.validate(), Err(CeilingError::Invalid(_))));
        let mut huge = policy(1);
        huge.ceiling_micros = MAX_MICROS + 1;
        assert!(matches!(huge.validate(), Err(CeilingError::Invalid(_))));
        assert!(matches!(
            policy(0).validate(),
            Err(CeilingError::Invalid(_))
        ));
        let mut unsafe_ref = policy(1);
        unsafe_ref.authority_ref = "a b".to_owned();
        assert!(matches!(
            unsafe_ref.validate(),
            Err(CeilingError::Invalid(_))
        ));
    }

    const NOW: u64 = 1_754_827_500_000;

    fn intent_key(idempotency_key: &str) -> IntentKey {
        IntentKey {
            idempotency_key: idempotency_key.to_owned(),
            request_digest: RequestDigest::from_exact_body(b"{}").canonical_header(),
        }
    }

    fn open_unit(dir: &Path) -> PaidCeilingAuthority {
        let authority = PaidCeilingAuthority::open(&dir.join("book.json")).expect("open");
        authority.apply_policy(policy(1)).expect("register");
        authority
    }

    fn committed(authority: &PaidCeilingAuthority, project: &ProjectRef) -> u64 {
        authority
            .snapshot(project)
            .expect("snapshot")
            .expect("registered")
            .committed_micros
    }

    /// A Reserved booking hold drawn directly (the bound phase), for the
    /// owner-separation checks.
    fn reserved_booking_draw(
        authority: &PaidCeilingAuthority,
        project: &ProjectRef,
        booking_id: &str,
        micros: u64,
    ) -> Result<OpenHold, CeilingError> {
        authority.mutate(|book| {
            book.draw(
                project,
                NewHold {
                    owner: SpendOwner::Reserved,
                    owner_ref: booking_id,
                    amount: ConvertedMicros::exact(micros),
                    source: AmountSource::IntegerMicros,
                    now_ms: NOW,
                    reserved: Some(ReservedHold::Booking(BookingBinding {
                        authority_id: "local-install:unit".to_owned(),
                        pool_generation: 1,
                        intent: intent_key("unit-booking-key-0001"),
                    })),
                    forced: false,
                },
            )
        })
    }

    #[test]
    fn owners_are_non_fungible_and_one_reference_draws_one_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let authority = open_unit(dir.path());
        let project = policy(1).project;
        authority
            .reserve_overflow(
                &project,
                "ov-1",
                ConvertedMicros::exact(600),
                AmountSource::IntegerMicros,
                NOW,
            )
            .expect("overflow fills its envelope");
        // Reserved headroom is untouched by overflow and vice versa.
        assert!(matches!(
            authority.reserve_overflow(
                &project,
                "ov-2",
                ConvertedMicros::exact(1),
                AmountSource::IntegerMicros,
                NOW
            ),
            Err(CeilingError::EnvelopeExhausted {
                owner: SpendOwner::Overflow,
                ..
            })
        ));
        reserved_booking_draw(&authority, &project, "bk-1", 300)
            .expect("reserved draws its own envelope");
        // An identical repeat is the same hold; a different amount conflicts.
        let again = authority
            .reserve_overflow(
                &project,
                "ov-1",
                ConvertedMicros::exact(600),
                AmountSource::IntegerMicros,
                NOW,
            )
            .expect("idempotent");
        assert_eq!(again.project_committed_micros, 900);
        assert!(matches!(
            authority.reserve_overflow(
                &project,
                "ov-1",
                ConvertedMicros::exact(599),
                AmountSource::IntegerMicros,
                NOW
            ),
            Err(CeilingError::Conflict(_))
        ));
        let mut other = policy(1);
        other.authority_ref = "ceiling-other".to_owned();
        other.project = ProjectRef::new("ws-unit", "project-other");
        authority
            .apply_policy(other.clone())
            .expect("second project");
        assert!(matches!(
            authority.reserve_overflow(
                &other.project,
                "ov-1",
                ConvertedMicros::exact(10),
                AmountSource::IntegerMicros,
                NOW
            ),
            Err(CeilingError::Exclusive(_))
        ));
        // The overflow settlement path cannot close a Reserved hold: a
        // "settlement" of the booking at zero credits nothing (INT-06: only
        // Reserved's own release reclaims Reserved liability).
        assert_eq!(
            authority.settle_overflow(
                &project,
                "bk-1",
                OverflowCharge::Priced {
                    amount: ConvertedMicros::exact(0),
                    legacy_cost_usd: "0".to_owned(),
                }
            ),
            Ok(None)
        );
        assert_eq!(
            authority.settle_overflow(&project, "never-drawn", OverflowCharge::Unknown),
            Ok(None)
        );
        assert_eq!(committed(&authority, &project), 900);
        let snapshot = authority
            .snapshot(&project)
            .expect("snapshot")
            .expect("registered");
        assert_eq!(snapshot.reserved.outstanding_micros, 300);
    }

    #[test]
    fn holds_keep_their_authorization_across_replay_restart_and_settlement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let project = policy(1).project;
        let source = AmountSource::OverflowStrictHold {
            strict_micros: 100,
            legacy_estimate_usd: "0.0001".to_owned(),
            legacy_estimate_micros: 101,
        };
        let amount = ConvertedMicros {
            micros: 101,
            rounding: Rounding::Up,
        };
        {
            let authority = open_unit(dir.path());
            let first = authority
                .reserve_overflow(&project, "ov-auth", amount, source.clone(), NOW)
                .expect("draw");
            assert_eq!(
                (first.rounding, &first.source),
                (Rounding::Up, &source),
                "the receipt carries the rounded amount's rounding and source"
            );
            // A replay with different inputs for the same amount never
            // rewrites the receipt: it is refused.
            let mut other_source = source.clone();
            if let AmountSource::OverflowStrictHold {
                legacy_estimate_usd,
                ..
            } = &mut other_source
            {
                *legacy_estimate_usd = "0.00010".to_owned();
            }
            assert!(matches!(
                authority.reserve_overflow(&project, "ov-auth", amount, other_source, NOW),
                Err(CeilingError::Conflict(_))
            ));
            assert!(matches!(
                authority.reserve_overflow(
                    &project,
                    "ov-auth",
                    ConvertedMicros::exact(101),
                    source.clone(),
                    NOW
                ),
                Err(CeilingError::Conflict(_))
            ));
            // The overflow owner's priced settlement records how its charge
            // was converted.
            authority
                .reserve_overflow(
                    &project,
                    "ov-priced",
                    ConvertedMicros::exact(200),
                    AmountSource::IntegerMicros,
                    NOW,
                )
                .expect("second draw");
            let priced = authority
                .settle_overflow(
                    &project,
                    "ov-priced",
                    OverflowCharge::Priced {
                        amount: ConvertedMicros {
                            micros: 151,
                            rounding: Rounding::Up,
                        },
                        legacy_cost_usd: "0.00015".to_owned(),
                    },
                )
                .expect("settle")
                .expect("open");
            assert_eq!(priced.consumed_micros, 151);
            assert_eq!(priced.consumed_rounding, Rounding::Up);
            assert_eq!(
                priced.consumed_source,
                ConsumedSource::OverflowSettlement {
                    legacy_cost_usd: "0.00015".to_owned()
                }
            );
            assert_eq!(priced.released_micros, 49);
            assert_eq!(priced.hold_source, AmountSource::IntegerMicros);
        }
        // The process died with "ov-auth" open: it is consumed in full on
        // reopen, and the replay after the restart draws afresh (the owner
        // settled its own orphan the same way) under its own receipt.
        let authority = PaidCeilingAuthority::open(&dir.path().join("book.json")).expect("reopen");
        assert_eq!(committed(&authority, &project), 101 + 151);
        let replay = authority
            .reserve_overflow(&project, "ov-auth", amount, source.clone(), NOW)
            .expect("a fresh draw after the restart");
        assert_eq!((replay.rounding, replay.source), (Rounding::Up, source));
        let unknown = authority
            .settle_overflow(&project, "ov-auth", OverflowCharge::Unknown)
            .expect("settle")
            .expect("open");
        assert_eq!(
            (
                unknown.consumed_micros,
                unknown.consumed_rounding,
                unknown.consumed_source,
                unknown.hold_rounding
            ),
            (101, Rounding::Exact, ConsumedSource::FullHold, Rounding::Up)
        );
    }

    #[test]
    fn a_reader_never_waits_on_a_durable_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let authority = open_unit(dir.path());
        let project = policy(1).project;
        let authority = &authority;
        let (sender, receiver) = std::sync::mpsc::channel();
        // Hold the writer lock as a write in progress (an fsync) would; a
        // snapshot from another thread must still answer.
        let outcome = std::thread::scope(|scope| {
            let writing = authority.writer.lock();
            let project = project.clone();
            scope.spawn(move || {
                let _ = sender.send(authority.snapshot(&project));
            });
            let outcome = receiver.recv_timeout(std::time::Duration::from_secs(10));
            drop(writing);
            outcome
        });
        assert!(
            matches!(outcome, Ok(Ok(Some(_)))),
            "the snapshot waited on the writer: {outcome:?}"
        );
    }

    /// A Reserved record built for the count path (never a provider fixture).
    fn booking_record(booking_id: &str, original: u64, state: BookingState) -> BookingResource {
        BookingResource {
            schema: crate::reserved_capacity::BOOKING_SCHEMA_V1.to_owned(),
            version: 1,
            server_utc: "2025-08-10T12:05:00.000Z".to_owned(),
            request_id: "unit".to_owned(),
            commitment_kind: "unit".to_owned(),
            booking_id: booking_id.to_owned(),
            authority_id: "local-install:unit".to_owned(),
            pool_id: "anthropic".to_owned(),
            pool_generation: 1,
            provider: crate::reserved_capacity::ReservedProvider::Anthropic,
            model: "claude-sonnet-5".to_owned(),
            day_key: "2025-08-10".to_owned(),
            epoch_start: "2025-08-10T12:00:00.000Z".to_owned(),
            end_at: "2025-08-10T13:00:00.000Z".to_owned(),
            original_hold_micros: original,
            remaining_micros: original,
            active_dispatch_holds_micros: 0,
            committed_final_micros: 0,
            provisional_consumed_micros: 0,
            released_micros: 0,
            concurrency_slots: 1,
            starts_reserved: 1,
            starts_held: 0,
            starts_consumed: 0,
            active_dispatches: 0,
            state,
            resource_version: 1,
            epoch_closed: false,
            conditions: Vec::new(),
            created_at: "2025-08-10T12:05:00.000Z".to_owned(),
            updated_at: "2025-08-10T12:05:00.000Z".to_owned(),
            terminal_at: None,
        }
    }

    #[test]
    fn an_existing_booking_whose_intent_vanished_is_counted_beyond_headroom() {
        let dir = tempfile::tempdir().expect("tempdir");
        let authority = open_unit(dir.path());
        let project = policy(1).project;
        let key = intent_key("unit-vanished-key-0001");
        // Adopting a never-counted live booking keeps the usual checks.
        let large = booking_record("bk-large", 500, BookingState::Active);
        let adopted = authority
            .mutate(|book| {
                count_booking(
                    book,
                    &project,
                    &key,
                    None,
                    &large,
                    NOW,
                    WithoutIntent::Adopt,
                )
            })
            .expect("recorded");
        assert!(matches!(
            adopted,
            Err(CeilingError::EnvelopeExhausted {
                owner: SpendOwner::Reserved,
                ..
            })
        ));
        // A terminal booking never draws on a replay.
        let ended = booking_record("bk-ended", 100, BookingState::Released);
        assert!(matches!(
            authority
                .mutate(|book| count_booking(
                    book,
                    &project,
                    &key,
                    None,
                    &ended,
                    NOW,
                    WithoutIntent::Adopt
                ))
                .expect("recorded"),
            Err(CeilingError::Conflict(_))
        ));
        assert_eq!(committed(&authority, &project), 0);
        // A booking created for a drawn intent that is gone still counts: the
        // liability exists whatever the headroom says.
        let forced = authority
            .mutate(|book| {
                count_booking(
                    book,
                    &project,
                    &key,
                    Some("reserved-intent:gone"),
                    &large,
                    NOW,
                    WithoutIntent::Force,
                )
            })
            .expect("recorded")
            .expect("counted");
        assert!(forced.forced);
        assert_eq!(forced.authorized_micros, 500);
        assert_eq!(forced.project_committed_micros, 500);
        drop(authority);
        let reopened = PaidCeilingAuthority::open(&dir.path().join("book.json")).expect("reopen");
        assert_eq!(
            committed(&reopened, &project),
            500,
            "a forced hold survives"
        );
    }

    #[test]
    fn paid_ceiling_actual_above_strict_hold_records_exceeded_hold_without_clamping() {
        let dir = tempfile::tempdir().unwrap();
        let authority = open_unit(dir.path());
        let project = policy(1).project;
        authority
            .reserve_overflow(
                &project,
                "overflow-exceeded",
                ConvertedMicros::exact(500),
                AmountSource::IntegerMicros,
                NOW,
            )
            .unwrap();
        let receipt = authority
            .settle_overflow(
                &project,
                "overflow-exceeded",
                OverflowCharge::Priced {
                    amount: ConvertedMicros::exact(750),
                    legacy_cost_usd: "0.00075".to_owned(),
                },
            )
            .unwrap()
            .unwrap();
        assert!(receipt.exceeded_hold);
        assert!(!receipt.consumed_full_hold);
        assert_eq!(receipt.consumed_micros, 750);
        assert_eq!(receipt.released_micros, 0);
        assert_eq!(committed(&authority, &project), 750);
        assert!(authority
            .settle_overflow(&project, "overflow-exceeded", OverflowCharge::Unknown)
            .unwrap()
            .is_none());
        assert!(matches!(
            authority.reserve_overflow(
                &project,
                "overflow-next",
                ConvertedMicros::exact(1),
                AmountSource::IntegerMicros,
                NOW,
            ),
            Err(CeilingError::EnvelopeExhausted { .. })
        ));
    }

    #[test]
    fn the_enforcement_of_this_build_is_exact() {
        assert_eq!(hard_cap_enforcement(), HardCapEnforcement::Exact);
        assert_eq!(hard_cap_enforcement().wire_name(), "exact");
    }

    /// Fault prefixes of the Reserved composition over the REAL SQLite
    /// service: the wrapper only loses or replaces Reserved's answer, it never
    /// invents a booking.
    #[cfg(feature = "sqlite")]
    mod reserved_faults {
        use super::*;
        use crate::reserved_capacity::{
            CreateBookingRequest, ProjectionLimits, ReleaseBooking, ReservedCapacityPolicy,
            ReservedCredentials, ReservedPoolPolicy, ReservedProvider, BOOKING_SCHEMA_V1,
        };
        use std::ffi::OsString;

        const EPOCH_START: &str = "2025-08-10T12:00:00.000Z";
        const HOLD: u64 = 40_000;

        fn pool(provider: ReservedProvider) -> ReservedPoolPolicy {
            ReservedPoolPolicy {
                provider,
                enabled: true,
                generation: 7,
                daily_authorized_micros: 10_000_000,
                concurrency_slots: 64,
                starts_per_epoch: 64,
                max_output_tokens: 64,
                allowed_models: BTreeSet::from([match provider {
                    ReservedProvider::Anthropic => "claude-sonnet-5".to_owned(),
                    ReservedProvider::OpenAi => "gpt-5.4".to_owned(),
                }]),
            }
        }

        fn service(dir: &Path) -> ReservedCapacityService {
            std::fs::create_dir_all(dir).expect("reserved dir");
            let policy = ReservedCapacityPolicy {
                enabled: true,
                booking_epoch_secs: 3_600,
                max_future_epochs: 24,
                projection: ProjectionLimits {
                    booking_table_limit: 2,
                    event_limit: 4,
                    burn_bucket_secs: 300,
                    burn_bucket_limit: 2,
                },
                anthropic: pool(ReservedProvider::Anthropic),
                openai: pool(ReservedProvider::OpenAi),
            };
            let credentials =
                ReservedCredentials::from_lookup(b"paid-ceiling-unit-key", |name| match name {
                    "ANTHROPIC_API_KEY2" => Some(OsString::from("anthropic-ceiling-unit-value")),
                    "OPENAI_API_KEY" => Some(OsString::from("openai-ceiling-unit-value")),
                    _ => None,
                })
                .expect("fixture credentials");
            ReservedCapacityService::open_with_credentials(
                dir,
                policy,
                credentials,
                "local-install:paid-ceiling-unit".to_owned(),
                NOW,
            )
            .expect("open the Reserved service")
        }

        fn create(idempotency_key: &str) -> CreateBooking {
            let request = CreateBookingRequest {
                schema: BOOKING_SCHEMA_V1.to_owned(),
                provider: ReservedProvider::Anthropic,
                model: "claude-sonnet-5".to_owned(),
                epoch_start: EPOCH_START.to_owned(),
                hold_micros: HOLD,
                concurrency_slots: 1,
                starts: 1,
            };
            let body = serde_json::to_vec(&request).expect("serialize");
            let digest = RequestDigest::from_exact_body(&body).canonical_header();
            CreateBooking::from_exact_body(idempotency_key, &digest, &body).expect("command")
        }

        fn release(booking_id: &str) -> ReleaseBooking {
            let body = b"{}";
            let digest = RequestDigest::from_exact_body(body).canonical_header();
            ReleaseBooking::verify(booking_id, "paid-ceiling-unit-release", &digest, body)
                .expect("release")
        }

        enum Fault {
            /// Reserved commits the booking, then the answer is lost (a dead
            /// connection or a crash between the commit and the bind).
            LoseCreateResponse,
            /// Reserved is never reached; the call fails with this code.
            RefuseCreate(ErrorCode),
        }

        struct Faulty<'a> {
            real: &'a ReservedCapacityService,
            fault: Fault,
        }

        impl ReservedOwner for Faulty<'_> {
            fn committed(
                &self,
                idempotency_key: &str,
                digest: &RequestDigest,
            ) -> Result<Option<BookingResource>, ReservedError> {
                self.real.committed_booking_for(idempotency_key, digest)
            }

            fn create(
                &self,
                command: CreateBooking,
                now_ms: u64,
            ) -> Result<BookingResource, ReservedError> {
                match &self.fault {
                    Fault::LoseCreateResponse => {
                        self.real.create_booking(command, now_ms)?;
                        Err(ReservedError::new(
                            ErrorCode::StoreUnavailable,
                            "the response was lost after the commit",
                        ))
                    }
                    Fault::RefuseCreate(code) => Err(ReservedError::new(code.clone(), "injected")),
                }
            }

            fn current(
                &self,
                booking_id: &str,
                now_ms: u64,
            ) -> Result<BookingResource, ReservedError> {
                self.real.get_booking(booking_id, now_ms)
            }
        }

        fn ceiling_policy() -> CeilingPolicy {
            CeilingPolicy {
                authority_ref: "ceiling-faults".to_owned(),
                project: ProjectRef::new("ws-faults", "project-faults"),
                revision: 1,
                currency: Currency::Usd,
                ceiling_micros: 200_000,
                overflow_envelope_micros: 100_000,
                reserved_envelope_micros: 100_000,
            }
        }

        #[test]
        fn a_booking_committed_before_a_lost_answer_or_a_crash_stays_counted() {
            let dir = tempfile::tempdir().expect("tempdir");
            let reserved = service(&dir.path().join("reserved"));
            let book = dir.path().join("book.json");
            let project = ceiling_policy().project;
            let command = create("paid-ceiling-fault-0001");
            let key = IntentKey::of(&command);
            {
                let authority = PaidCeilingAuthority::open(&book).expect("open");
                authority.apply_policy(ceiling_policy()).expect("register");
                let lost = Faulty {
                    real: &reserved,
                    fault: Fault::LoseCreateResponse,
                };
                match authority.book_reserved_with(&project, &lost, command.clone(), NOW) {
                    Err(ReservedCeilingRefusal::Owner { error, intent_open }) => {
                        assert_eq!(error.code, ErrorCode::StoreUnavailable);
                        assert!(intent_open, "an unknown outcome keeps the intent");
                    }
                    other => panic!("unexpected {other:?}"),
                }
                assert_eq!(committed(&authority, &project), HOLD);
                // Reserved did book it.
                assert!(reserved
                    .committed_booking_for(&key.idempotency_key, command.digest())
                    .expect("lookup")
                    .is_some());
                // The process dies here, between Reserved's commit and the bind.
            }
            let authority = PaidCeilingAuthority::open(&book).expect("reopen");
            let snapshot = authority
                .snapshot(&project)
                .expect("snapshot")
                .expect("registered");
            assert_eq!(
                (
                    snapshot.committed_micros,
                    snapshot.reserved.outstanding_micros
                ),
                (HOLD, HOLD),
                "the intent survives the restart in full"
            );
            let report = authority
                .resolve_reserved_intents(&reserved, NOW)
                .expect("resolve");
            assert_eq!(
                report,
                IntentResolution {
                    bound: 1,
                    ..IntentResolution::default()
                }
            );
            assert_eq!(committed(&authority, &project), HOLD);
            let booking_id = reserved
                .committed_booking_for(&key.idempotency_key, command.digest())
                .expect("lookup")
                .expect("booked")
                .booking_id;
            let active = authority
                .reconcile_reserved_booking(&project, &reserved, &booking_id, NOW)
                .expect("reconcile")
                .expect("the booking holds the draw");
            assert_eq!((active.released_micros, active.closed), (0, false));
            // A client retry of the same command returns the same hold.
            let (replayed, receipt) = authority
                .book_reserved_within_ceiling(&project, &reserved, command, NOW)
                .expect("replay");
            assert_eq!(replayed.booking_id, booking_id);
            assert_eq!(receipt.project_committed_micros, HOLD);
            // Only Reserved's own release reclaims it.
            reserved
                .release_booking(release(&booking_id), NOW + 1)
                .expect("release");
            let released = authority
                .reconcile_reserved_booking(&project, &reserved, &booking_id, NOW + 1)
                .expect("reconcile")
                .expect("open");
            assert_eq!((released.released_micros, released.closed), (HOLD, true));
            assert_eq!(committed(&authority, &project), 0);
        }

        #[test]
        fn a_lost_answer_resolves_on_the_client_retry_without_a_second_draw() {
            let dir = tempfile::tempdir().expect("tempdir");
            let reserved = service(&dir.path().join("reserved"));
            let authority =
                PaidCeilingAuthority::open(&dir.path().join("book.json")).expect("open");
            authority.apply_policy(ceiling_policy()).expect("register");
            let project = ceiling_policy().project;
            let command = create("paid-ceiling-fault-0002");
            let lost = Faulty {
                real: &reserved,
                fault: Fault::LoseCreateResponse,
            };
            assert!(authority
                .book_reserved_with(&project, &lost, command.clone(), NOW)
                .is_err());
            let (booking, receipt) = authority
                .book_reserved_within_ceiling(&project, &reserved, command, NOW)
                .expect("the retry binds the pending intent");
            assert_eq!(receipt.owner_ref, booking.booking_id);
            assert!(!receipt.forced);
            assert_eq!(committed(&authority, &project), HOLD, "drawn once");
            let snapshot = authority
                .snapshot(&project)
                .expect("snapshot")
                .expect("registered");
            assert_eq!(snapshot.open_holds, 1);
        }

        #[test]
        fn a_definitive_refusal_withdraws_the_intent_and_an_unknown_one_keeps_it() {
            let dir = tempfile::tempdir().expect("tempdir");
            let reserved = service(&dir.path().join("reserved"));
            let authority =
                PaidCeilingAuthority::open(&dir.path().join("book.json")).expect("open");
            authority.apply_policy(ceiling_policy()).expect("register");
            let project = ceiling_policy().project;
            let refused = Faulty {
                real: &reserved,
                fault: Fault::RefuseCreate(ErrorCode::MoneyUnavailable),
            };
            match authority.book_reserved_with(
                &project,
                &refused,
                create("paid-ceiling-fault-0003"),
                NOW,
            ) {
                Err(ReservedCeilingRefusal::Owner { intent_open, .. }) => assert!(!intent_open),
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(committed(&authority, &project), 0, "nothing was booked");
            let unknown = Faulty {
                real: &reserved,
                fault: Fault::RefuseCreate(ErrorCode::StoreUnavailable),
            };
            match authority.book_reserved_with(
                &project,
                &unknown,
                create("paid-ceiling-fault-0004"),
                NOW,
            ) {
                Err(ReservedCeilingRefusal::Owner { intent_open, .. }) => assert!(intent_open),
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(committed(&authority, &project), HOLD);
            // A running create is never resolved under it.
            let pending = authority
                .read(|book| Ok(book.open_intents()))
                .expect("intents");
            assert_eq!(pending.len(), 1);
            authority.in_flight.lock().insert(pending[0].1.clone());
            assert_eq!(
                authority
                    .resolve_reserved_intents(&reserved, NOW)
                    .expect("resolve"),
                IntentResolution {
                    in_flight: 1,
                    ..IntentResolution::default()
                }
            );
            assert_eq!(committed(&authority, &project), HOLD);
            authority.in_flight.lock().clear();
            // Reserved holds no booking for the command: the intent closes.
            assert_eq!(
                authority
                    .resolve_reserved_intents(&reserved, NOW)
                    .expect("resolve"),
                IntentResolution {
                    withdrawn: 1,
                    ..IntentResolution::default()
                }
            );
            assert_eq!(committed(&authority, &project), 0);
        }
    }
}
