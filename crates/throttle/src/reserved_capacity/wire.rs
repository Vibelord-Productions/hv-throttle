//! Versioned wire values and stable errors for reserved capacity v1.

use std::fmt;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const BOOKING_SCHEMA_V1: &str = "throttle.capacity-booking.v1";
pub const SNAPSHOT_SCHEMA_V1: &str = "throttle.reserved-capacity.v1";
pub const CAPABILITIES_SCHEMA_V1: &str = "throttle.reserved-capacity-capabilities.v1";
pub const COMMITMENT_KIND_V1: &str = "api_budget_slot_v1";
pub const PROJECTION_VERSION_V1: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReservedProvider {
    Anthropic,
    OpenAi,
}

impl ReservedProvider {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::OpenAi => "openai",
        }
    }

    pub const fn pool_id(self) -> &'static str {
        match self {
            Self::Anthropic => super::config::RESERVED_ANTHROPIC_POOL_ID,
            Self::OpenAi => super::config::RESERVED_OPENAI_POOL_ID,
        }
    }

    pub const fn credential_env(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY2",
            Self::OpenAi => "OPENAI_API_KEY",
        }
    }
}

impl fmt::Display for ReservedProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ReservedProvider {
    type Err = ReservedError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "anthropic" => Ok(Self::Anthropic),
            "openai" => Ok(Self::OpenAi),
            _ => Err(ReservedError::new(
                ErrorCode::UnsupportedProvider,
                "unsupported reserved-capacity provider",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BookingState {
    Reserved,
    Active,
    Exhausted,
    Released,
    Expired,
}

impl BookingState {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::Reserved => "RESERVED",
            Self::Active => "ACTIVE",
            Self::Exhausted => "EXHAUSTED",
            Self::Released => "RELEASED",
            Self::Expired => "EXPIRED",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "RESERVED" => Some(Self::Reserved),
            "ACTIVE" => Some(Self::Active),
            "EXHAUSTED" => Some(Self::Exhausted),
            "RELEASED" => Some(Self::Released),
            "EXPIRED" => Some(Self::Expired),
            _ => None,
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Released | Self::Expired)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DispatchState {
    Acquired,
    Submitting,
    Final,
    Provisional,
    RecoveredAcquired,
    Corrected,
}

impl DispatchState {
    pub const fn as_db(self) -> &'static str {
        match self {
            Self::Acquired => "ACQUIRED",
            Self::Submitting => "SUBMITTING",
            Self::Final => "FINAL",
            Self::Provisional => "PROVISIONAL",
            Self::RecoveredAcquired => "RECOVERED_ACQUIRED",
            Self::Corrected => "CORRECTED",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "ACQUIRED" => Some(Self::Acquired),
            "SUBMITTING" => Some(Self::Submitting),
            "FINAL" => Some(Self::Final),
            "PROVISIONAL" => Some(Self::Provisional),
            "RECOVERED_ACQUIRED" => Some(Self::RecoveredAcquired),
            "CORRECTED" => Some(Self::Corrected),
            _ => None,
        }
    }

    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Acquired | Self::Submitting)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    NotCompiled,
    Disabled,
    StoreUnavailable,
    CredentialMissing,
    CredentialGenerationMismatch,
    PolicyMismatch,
    Ready,
    Degraded,
}

impl CapabilityStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotCompiled => "not_compiled",
            Self::Disabled => "disabled",
            Self::StoreUnavailable => "store_unavailable",
            Self::CredentialMissing => "credential_missing",
            Self::CredentialGenerationMismatch => "credential_generation_mismatch",
            Self::PolicyMismatch => "policy_mismatch",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthenticated,
    Forbidden,
    InvalidRequest,
    InvalidDigest,
    IdempotencyConflict,
    UnsupportedRoute,
    UnsupportedProvider,
    UnsupportedModel,
    WindowUnaligned,
    WindowExpired,
    WindowTooFar,
    WindowCrossesDay,
    MoneyUnavailable,
    SlotsUnavailable,
    StartsUnavailable,
    BookingNotFound,
    BookingActive,
    BookingExhausted,
    BookingExpired,
    BookingGenerationStale,
    CredentialDegraded,
    ProviderRateLimited,
    ProviderUnavailable,
    DuplicateDispatch,
    DispatchOutcomeUnknown,
    AccountingProvisional,
    ActualExceededHold,
    StoreUnavailable,
    NotCompiled,
    IntegrityViolation,
}

impl ErrorCode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unauthenticated => "unauthenticated",
            Self::Forbidden => "forbidden",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidDigest => "invalid_digest",
            Self::IdempotencyConflict => "idempotency_conflict",
            Self::UnsupportedRoute => "unsupported_route",
            Self::UnsupportedProvider => "unsupported_provider",
            Self::UnsupportedModel => "unsupported_model",
            Self::WindowUnaligned => "window_unaligned",
            Self::WindowExpired => "window_expired",
            Self::WindowTooFar => "window_too_far",
            Self::WindowCrossesDay => "window_crosses_day",
            Self::MoneyUnavailable => "money_unavailable",
            Self::SlotsUnavailable => "slots_unavailable",
            Self::StartsUnavailable => "starts_unavailable",
            Self::BookingNotFound => "booking_not_found",
            Self::BookingActive => "booking_active",
            Self::BookingExhausted => "booking_exhausted",
            Self::BookingExpired => "booking_expired",
            Self::BookingGenerationStale => "booking_generation_stale",
            Self::CredentialDegraded => "credential_degraded",
            Self::ProviderRateLimited => "provider_rate_limited",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::DuplicateDispatch => "duplicate_dispatch",
            Self::DispatchOutcomeUnknown => "dispatch_outcome_unknown",
            Self::AccountingProvisional => "accounting_provisional",
            Self::ActualExceededHold => "actual_exceeded_hold",
            Self::StoreUnavailable => "store_unavailable",
            Self::NotCompiled => "not_compiled",
            Self::IntegrityViolation => "integrity_violation",
        }
    }

    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::Forbidden => 403,
            Self::BookingNotFound => 404,
            Self::ProviderRateLimited => 429,
            Self::CredentialDegraded
            | Self::ProviderUnavailable
            | Self::StoreUnavailable
            | Self::NotCompiled => 503,
            Self::ActualExceededHold | Self::IntegrityViolation => 500,
            Self::IdempotencyConflict
            | Self::BookingActive
            | Self::BookingExhausted
            | Self::BookingExpired
            | Self::BookingGenerationStale
            | Self::DuplicateDispatch
            | Self::DispatchOutcomeUnknown
            | Self::AccountingProvisional => 409,
            Self::MoneyUnavailable | Self::SlotsUnavailable | Self::StartsUnavailable => 409,
            _ => 400,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservedError {
    pub schema: String,
    pub code: ErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
}

impl ReservedError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            schema: BOOKING_SCHEMA_V1.to_owned(),
            code,
            message: message.into(),
            resource_id: None,
        }
    }

    pub fn for_resource(mut self, resource_id: impl Into<String>) -> Self {
        self.resource_id = Some(resource_id.into());
        self
    }

    pub const fn http_status(&self) -> u16 {
        self.code.http_status()
    }
}

impl fmt::Display for ReservedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for ReservedError {}

/// A SHA-256 digest already verified against exact inbound body bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestDigest([u8; 32]);

impl RequestDigest {
    pub fn verify(content_digest: &str, exact_body: &[u8]) -> Result<Self, ReservedError> {
        let encoded = parse_content_digest(content_digest)?;
        let supplied = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| ReservedError::new(ErrorCode::InvalidDigest, "invalid Content-Digest"))?;
        if supplied.len() != 32 {
            return Err(ReservedError::new(
                ErrorCode::InvalidDigest,
                "Content-Digest SHA-256 value has the wrong length",
            ));
        }
        let computed = Sha256::digest(exact_body);
        let different = supplied
            .iter()
            .zip(computed.iter())
            .fold(0u8, |difference, (left, right)| difference | (left ^ right));
        if different != 0 {
            return Err(ReservedError::new(
                ErrorCode::InvalidDigest,
                "Content-Digest does not match the request body",
            ));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&supplied);
        Ok(Self(bytes))
    }

    pub fn from_exact_body(exact_body: &[u8]) -> Self {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&Sha256::digest(exact_body));
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parse a digest this module rendered with [`Self::canonical_header`]
    /// (one RFC 9530 `sha-256` value). For looking up a request whose digest
    /// was already verified against its exact bytes and recorded; it verifies
    /// nothing against a body.
    pub fn from_canonical_header(value: &str) -> Result<Self, ReservedError> {
        let supplied = base64::engine::general_purpose::STANDARD
            .decode(parse_content_digest(value)?)
            .map_err(|_| ReservedError::new(ErrorCode::InvalidDigest, "invalid Content-Digest"))?;
        let bytes: [u8; 32] = supplied.try_into().map_err(|_| {
            ReservedError::new(
                ErrorCode::InvalidDigest,
                "Content-Digest SHA-256 value has the wrong length",
            )
        })?;
        Ok(Self(bytes))
    }

    pub fn canonical_header(&self) -> String {
        format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(self.0)
        )
    }
}

impl fmt::Debug for RequestDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RequestDigest")
            .field(&hex::encode(&self.0[..8]))
            .finish()
    }
}

fn parse_content_digest(value: &str) -> Result<&str, ReservedError> {
    let value = value.trim();
    let Some(encoded) = value
        .strip_prefix("sha-256=:")
        .and_then(|value| value.strip_suffix(':'))
    else {
        return Err(ReservedError::new(
            ErrorCode::InvalidDigest,
            "Content-Digest must contain exactly one RFC 9530 sha-256 value",
        ));
    };
    if encoded.is_empty() || encoded.contains(',') || encoded.contains(':') {
        return Err(ReservedError::new(
            ErrorCode::InvalidDigest,
            "Content-Digest must contain exactly one RFC 9530 sha-256 value",
        ));
    }
    Ok(encoded)
}

pub fn validate_idempotency_key(value: &str) -> Result<(), ReservedError> {
    let valid = (16..=128).contains(&value.len())
        && value.is_ascii()
        && value
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b',' && byte != b';');
    if !valid {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            "Idempotency-Key must be 16-128 opaque visible ASCII characters",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBookingRequest {
    pub schema: String,
    pub provider: ReservedProvider,
    pub model: String,
    pub epoch_start: String,
    pub hold_micros: u64,
    pub concurrency_slots: u64,
    pub starts: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BookingResource {
    pub schema: String,
    pub version: u32,
    pub server_utc: String,
    pub request_id: String,
    pub commitment_kind: String,
    pub booking_id: String,
    pub authority_id: String,
    pub pool_id: String,
    pub pool_generation: u64,
    pub provider: ReservedProvider,
    pub model: String,
    pub day_key: String,
    pub epoch_start: String,
    pub end_at: String,
    pub original_hold_micros: u64,
    pub remaining_micros: u64,
    pub active_dispatch_holds_micros: u64,
    pub committed_final_micros: u64,
    pub provisional_consumed_micros: u64,
    pub released_micros: u64,
    pub concurrency_slots: u64,
    pub starts_reserved: u64,
    pub starts_held: u64,
    pub starts_consumed: u64,
    pub active_dispatches: u64,
    pub state: BookingState,
    pub resource_version: u64,
    pub epoch_closed: bool,
    pub conditions: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchResource {
    pub schema: String,
    pub version: u32,
    pub dispatch_id: String,
    pub booking_id: String,
    pub state: DispatchState,
    pub held_micros: u64,
    pub final_micros: u64,
    pub provisional_micros: u64,
    pub start_held: bool,
    pub start_consumed: bool,
    pub acquired_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_handoff_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage_completeness: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolCapability {
    pub pool_id: String,
    pub provider: ReservedProvider,
    pub status: CapabilityStatus,
    pub generation: Option<u64>,
    pub allowed_models: Vec<String>,
    pub commitment_kind: String,
    pub fulfillment: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesResponse {
    pub schema: String,
    pub version: u32,
    pub server_utc: String,
    pub request_id: String,
    pub pools: Vec<PoolCapability>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSnapshot {
    pub pool_id: String,
    pub provider: ReservedProvider,
    pub status: CapabilityStatus,
    pub generation: u64,
    pub allowed_models: Vec<String>,
    pub day_key: String,
    pub epoch_start: String,
    pub authorized_micros: u64,
    pub unbooked_available_micros: u64,
    pub booking_remaining_micros: u64,
    pub active_holds_micros: u64,
    pub committed_final_micros: u64,
    pub provisional_micros: u64,
    pub released_history_micros: u64,
    pub concurrency_ceiling: u64,
    pub booked_slots: u64,
    pub starts_ceiling: u64,
    pub booked_starts: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnBucket {
    pub pool_id: String,
    pub day_key: String,
    pub bucket_start: String,
    #[serde(default)]
    pub bucket_start_ms: u64,
    pub unbooked_available_micros: u64,
    pub booking_remaining_micros: u64,
    pub active_holds_micros: u64,
    pub committed_final_micros: u64,
    pub provisional_micros: u64,
    pub released_history_micros: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityEvent {
    pub seq: u64,
    pub booking_id: Option<String>,
    pub pool_id: Option<String>,
    pub kind: String,
    pub resource_version: Option<u64>,
    pub payload: serde_json::Value,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityAlert {
    pub code: String,
    pub pool_id: Option<String>,
    pub booking_id: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservedCapacitySnapshot {
    pub schema: String,
    pub projection_version: u32,
    pub generation: u64,
    pub generated_at: String,
    pub source_updated_at: String,
    pub stale_ms: u64,
    pub event_cursor: u64,
    pub events_truncated: bool,
    #[serde(default)]
    pub burn_bucket_secs: u64,
    pub pools: Vec<PoolSnapshot>,
    pub bookings: Vec<BookingResource>,
    pub burn: Vec<BurnBucket>,
    pub events: Vec<CapacityEvent>,
    pub alerts: Vec<CapacityAlert>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConservationViolation {
    pub scope: String,
    pub resource_id: String,
    pub equation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConservationReport {
    pub ok: bool,
    pub checked_bookings: u64,
    pub checked_pool_days: u64,
    pub checked_pool_epochs: u64,
    pub violations: Vec<ConservationViolation>,
}

pub fn unix_ms_to_rfc3339(ms: u64) -> String {
    let seconds = ms / 1_000;
    let millis = ms % 1_000;
    let days = seconds / 86_400;
    let second_of_day = seconds % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    let hour = second_of_day / 3_600;
    let minute = (second_of_day % 3_600) / 60;
    let second = second_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

pub fn unix_ms_to_day_key(ms: u64) -> String {
    let (year, month, day) = civil_from_days((ms / 86_400_000) as i64);
    format!("{year:04}-{month:02}-{day:02}")
}

pub fn parse_rfc3339_utc_ms(value: &str) -> Result<u64, ReservedError> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
        || bytes.last() != Some(&b'Z')
    {
        return Err(invalid_time());
    }
    let year = parse_digits(bytes, 0, 4)? as i64;
    let month = parse_digits(bytes, 5, 2)? as u32;
    let day = parse_digits(bytes, 8, 2)? as u32;
    let hour = parse_digits(bytes, 11, 2)?;
    let minute = parse_digits(bytes, 14, 2)?;
    let second = parse_digits(bytes, 17, 2)?;
    if year < 1970
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid_time());
    }
    let millis = match &bytes[19..bytes.len() - 1] {
        [] => 0,
        fraction if fraction.first() == Some(&b'.') && fraction.len() >= 2 => {
            let digits = &fraction[1..];
            if digits.len() > 9 || !digits.iter().all(u8::is_ascii_digit) {
                return Err(invalid_time());
            }
            let mut millis = 0u64;
            for index in 0..3 {
                millis *= 10;
                if let Some(digit) = digits.get(index) {
                    millis += u64::from(*digit - b'0');
                }
            }
            if digits
                .get(3..)
                .is_some_and(|tail| tail.iter().any(|digit| *digit != b'0'))
            {
                return Err(invalid_time());
            }
            millis
        }
        _ => return Err(invalid_time()),
    };
    let days = days_from_civil(year, month, day).ok_or_else(invalid_time)?;
    let seconds = u64::try_from(days)
        .ok()
        .and_then(|days| days.checked_mul(86_400))
        .and_then(|base| base.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or_else(invalid_time)?;
    seconds
        .checked_mul(1_000)
        .and_then(|base| base.checked_add(millis))
        .ok_or_else(invalid_time)
}

fn invalid_time() -> ReservedError {
    ReservedError::new(
        ErrorCode::InvalidRequest,
        "epoch_start must be a representable RFC3339 UTC timestamp",
    )
}

fn parse_digits(bytes: &[u8], start: usize, len: usize) -> Result<u64, ReservedError> {
    let digits = bytes.get(start..start + len).ok_or_else(invalid_time)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(invalid_time());
    }
    Ok(digits
        .iter()
        .fold(0u64, |value, digit| value * 10 + u64::from(*digit - b'0')))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let adjusted_year = year - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let yoe = adjusted_year - era * 400;
    let shifted_month = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * shifted_month + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe).checked_sub(719_468)
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHARED_SETA_DIGEST_FIXTURE: &str =
        include_str!("../../tests/fixtures/reserved_capacity/request_digest_rfc9530_v1.json");
    const SHARED_EXACT_BOOKING_BODY: &[u8] = br#"{"schema":"throttle.capacity-booking.v1","provider":"anthropic","model":"claude-sonnet-5","epoch_start":"2025-08-10T12:00:00.000Z","hold_micros":1000,"concurrency_slots":1,"starts":2}"#;

    #[test]
    fn content_digest_is_exact_and_rfc9530_shaped() {
        let body = br#"{"schema":"throttle.capacity-booking.v1"}"#;
        let digest = RequestDigest::from_exact_body(body);
        assert_eq!(
            RequestDigest::verify(&digest.canonical_header(), body),
            Ok(digest)
        );
        assert_eq!(
            RequestDigest::verify(&digest.canonical_header(), b"different")
                .unwrap_err()
                .code,
            ErrorCode::InvalidDigest
        );
        assert!(RequestDigest::verify("sha256=deadbeef", body).is_err());
    }

    #[test]
    fn shared_seta_request_digest_fixture_matches_exact_rfc9530_bytes() {
        let fixture: serde_json::Value = serde_json::from_str(SHARED_SETA_DIGEST_FIXTURE).unwrap();
        assert_eq!(
            fixture["schema_version"],
            "seta.throttle-request-digest-fixture/v1"
        );
        assert_eq!(fixture["operation"], "create_capacity_booking");
        assert_eq!(fixture["request_schema"], BOOKING_SCHEMA_V1);
        assert_eq!(fixture["algorithm"], "sha-256");

        let exact_body = base64::engine::general_purpose::STANDARD
            .decode(fixture["exact_body_base64"].as_str().unwrap())
            .unwrap();
        assert_eq!(exact_body, SHARED_EXACT_BOOKING_BODY);
        assert_eq!(
            exact_body.len() as u64,
            fixture["exact_body_length"].as_u64().unwrap()
        );

        let digest = RequestDigest::from_exact_body(&exact_body);
        assert_eq!(hex::encode(digest.as_bytes()), fixture["sha256_hex"]);
        assert_eq!(digest.canonical_header(), fixture["content_digest"]);
        assert_eq!(
            RequestDigest::verify(fixture["content_digest"].as_str().unwrap(), &exact_body),
            Ok(digest)
        );
    }

    #[test]
    fn rfc3339_utc_round_trips_epoch_milliseconds() {
        for ms in [0, 1, 999, 1_000, 1_700_000_000_000, 4_102_444_799_000] {
            let encoded = unix_ms_to_rfc3339(ms);
            assert_eq!(parse_rfc3339_utc_ms(&encoded).unwrap(), ms);
        }
    }

    #[test]
    fn rfc3339_parser_rejects_non_utc_and_unrepresentable_precision() {
        assert!(parse_rfc3339_utc_ms("2026-08-10T00:00:00+00:00").is_err());
        assert!(parse_rfc3339_utc_ms("2026-08-10T00:00:00.0001Z").is_err());
        assert!(parse_rfc3339_utc_ms("2026-02-30T00:00:00Z").is_err());
    }
}
