//! Validated, storage-facing policy for the two fixed local pools.
//!
//! The TOML representation lives in `crate::config`.  Keeping this narrow
//! value independent of that representation prevents the authority from
//! acquiring configuration IO or defaulting behaviour of its own.

use std::collections::BTreeSet;

use super::wire::{ErrorCode, ReservedError, ReservedProvider};

pub const RESERVED_ANTHROPIC_POOL_ID: &str = "reserved-anthropic-api";
pub const RESERVED_OPENAI_POOL_ID: &str = "reserved-openai-api";

const MAX_SQLITE_INTEGER: u64 = i64::MAX as u64;
const MAX_EPOCH_SECS: u64 = 86_400;
const MAX_FUTURE_EPOCHS: u64 = 31 * 24;
const MAX_PROJECTION_ROWS: usize = 10_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionLimits {
    pub booking_table_limit: usize,
    pub event_limit: usize,
    pub burn_bucket_secs: u64,
    pub burn_bucket_limit: usize,
}

impl ProjectionLimits {
    pub fn validate(&self) -> Result<(), ReservedError> {
        if self.booking_table_limit == 0
            || self.booking_table_limit > MAX_PROJECTION_ROWS
            || self.event_limit == 0
            || self.event_limit > MAX_PROJECTION_ROWS
            || self.burn_bucket_secs == 0
            || self.burn_bucket_secs > 86_400
            || self.burn_bucket_limit == 0
            || self.burn_bucket_limit > MAX_PROJECTION_ROWS
        {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity projection limits are out of range",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservedPoolPolicy {
    pub provider: ReservedProvider,
    pub enabled: bool,
    pub generation: u64,
    pub daily_authorized_micros: u64,
    pub concurrency_slots: u64,
    pub starts_per_epoch: u64,
    pub max_output_tokens: u64,
    pub allowed_models: BTreeSet<String>,
}

impl ReservedPoolPolicy {
    pub fn pool_id(&self) -> &'static str {
        self.provider.pool_id()
    }

    pub fn validate(&self) -> Result<(), ReservedError> {
        let positive = self.generation > 0
            && self.daily_authorized_micros > 0
            && self.concurrency_slots > 0
            && self.starts_per_epoch > 0
            && self.max_output_tokens > 0;
        let sqlite_safe = self.generation <= MAX_SQLITE_INTEGER
            && self.daily_authorized_micros <= MAX_SQLITE_INTEGER
            && self.concurrency_slots <= MAX_SQLITE_INTEGER
            && self.starts_per_epoch <= MAX_SQLITE_INTEGER
            && self.max_output_tokens <= MAX_SQLITE_INTEGER;
        let models_valid = !self.allowed_models.is_empty()
            && self.allowed_models.iter().all(|model| {
                !model.is_empty()
                    && model.len() <= 256
                    && model.is_ascii()
                    && !model.contains('*')
                    && model.trim() == model
            });
        if !positive || !sqlite_safe || !models_valid {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity pool policy is invalid",
            ));
        }
        Ok(())
    }

    pub fn permits_model(&self, model: &str) -> bool {
        self.allowed_models.contains(model)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservedCapacityPolicy {
    pub enabled: bool,
    pub booking_epoch_secs: u64,
    pub max_future_epochs: u64,
    pub projection: ProjectionLimits,
    pub anthropic: ReservedPoolPolicy,
    pub openai: ReservedPoolPolicy,
}

impl ReservedCapacityPolicy {
    pub fn validate(&self) -> Result<(), ReservedError> {
        if self.anthropic.provider != ReservedProvider::Anthropic
            || self.openai.provider != ReservedProvider::OpenAi
        {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity policy is invalid",
            ));
        }
        // The config loader represents an absent subtree as an all-zero
        // disabled sentinel. It creates no authority and therefore needs no
        // invented monetary/query defaults.
        if !self.enabled {
            return Ok(());
        }
        if self.booking_epoch_secs == 0
            || self.booking_epoch_secs > MAX_EPOCH_SECS
            || self.booking_epoch_secs > MAX_SQLITE_INTEGER / 1_000
            || self.max_future_epochs == 0
            || self.max_future_epochs > MAX_FUTURE_EPOCHS
        {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity policy is invalid",
            ));
        }
        self.projection.validate()?;
        if self.anthropic.enabled {
            self.anthropic.validate()?;
        }
        if self.openai.enabled {
            self.openai.validate()?;
        }
        Ok(())
    }

    pub fn pool(&self, provider: ReservedProvider) -> &ReservedPoolPolicy {
        match provider {
            ReservedProvider::Anthropic => &self.anthropic,
            ReservedProvider::OpenAi => &self.openai,
        }
    }

    pub fn pools(&self) -> [&ReservedPoolPolicy; 2] {
        [&self.anthropic, &self.openai]
    }
}

impl TryFrom<&crate::config::ReservedCapacityConfig> for ReservedCapacityPolicy {
    type Error = ReservedError;

    fn try_from(value: &crate::config::ReservedCapacityConfig) -> Result<Self, Self::Error> {
        let policy = Self {
            enabled: value.enabled,
            booking_epoch_secs: value.booking_epoch_secs,
            max_future_epochs: value.max_future_epochs,
            projection: ProjectionLimits {
                booking_table_limit: usize::try_from(value.booking_table_limit).map_err(|_| {
                    ReservedError::new(
                        ErrorCode::InvalidRequest,
                        "booking table limit is not representable",
                    )
                })?,
                event_limit: usize::try_from(value.event_limit).map_err(|_| {
                    ReservedError::new(
                        ErrorCode::InvalidRequest,
                        "event limit is not representable",
                    )
                })?,
                burn_bucket_secs: value.burn_bucket_secs,
                burn_bucket_limit: usize::try_from(value.burn_bucket_limit).map_err(|_| {
                    ReservedError::new(
                        ErrorCode::InvalidRequest,
                        "burn bucket limit is not representable",
                    )
                })?,
            },
            anthropic: pool_from_config(ReservedProvider::Anthropic, &value.anthropic),
            openai: pool_from_config(ReservedProvider::OpenAi, &value.openai),
        };
        policy.validate()?;
        Ok(policy)
    }
}

fn pool_from_config(
    provider: ReservedProvider,
    value: &crate::config::ReservedCapacityPoolConfig,
) -> ReservedPoolPolicy {
    ReservedPoolPolicy {
        provider,
        enabled: value.enabled,
        generation: value.generation,
        daily_authorized_micros: value.daily_authorized_micros,
        concurrency_slots: value.concurrency_slots,
        starts_per_epoch: value.starts_per_epoch,
        max_output_tokens: value.max_output_tokens,
        allowed_models: value.allowed_models.clone(),
    }
}
