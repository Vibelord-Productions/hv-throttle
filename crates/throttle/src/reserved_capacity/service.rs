//! Arc-safe service facade over the reserved-capacity authority.

#[cfg(feature = "sqlite")]
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(feature = "sqlite")]
use parking_lot::Mutex;
#[cfg(all(feature = "sqlite", test))]
use std::sync::atomic::{AtomicUsize, Ordering};

use super::config::{ReservedCapacityPolicy, ReservedPoolPolicy};
use super::credentials::{ReservedCredential, ReservedCredentials};
use super::projection::SnapshotQuery;
use super::wire::{
    parse_rfc3339_utc_ms, unix_ms_to_day_key, validate_idempotency_key, BookingResource,
    CapabilitiesResponse, CapabilityStatus, ConservationReport, CreateBookingRequest,
    DispatchResource, ErrorCode, PoolCapability, RequestDigest, ReservedCapacitySnapshot,
    ReservedError, ReservedProvider, CAPABILITIES_SCHEMA_V1, COMMITMENT_KIND_V1,
};

#[cfg(feature = "sqlite")]
use super::store::{
    AcquireInput, CorrectionInput, CreateInput, DefinitiveInput, ProvisionalInput, RecoveryReport,
    ReleaseInput, Store,
};

#[derive(Clone, Debug)]
pub struct CreateBooking {
    request: CreateBookingRequest,
    idempotency_key: String,
    digest: RequestDigest,
}

impl CreateBooking {
    /// Parse and digest the exact bytes that will be governed by idempotency.
    pub fn from_exact_body(
        idempotency_key: impl Into<String>,
        content_digest: &str,
        exact_body: &[u8],
    ) -> Result<Self, ReservedError> {
        let idempotency_key = idempotency_key.into();
        validate_idempotency_key(&idempotency_key)?;
        let digest = RequestDigest::verify(content_digest, exact_body)?;
        let request = serde_json::from_slice::<CreateBookingRequest>(exact_body).map_err(|_| {
            ReservedError::new(
                ErrorCode::InvalidRequest,
                "capacity-booking request is not valid v1 JSON",
            )
        })?;
        Ok(Self {
            request,
            idempotency_key,
            digest,
        })
    }

    pub fn request(&self) -> &CreateBookingRequest {
        &self.request
    }

    /// The idempotency key that governs this create.
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// The verified digest of the exact request bytes.
    pub fn digest(&self) -> &RequestDigest {
        &self.digest
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub struct ReleaseBooking {
    booking_id: String,
    idempotency_key: String,
    digest: RequestDigest,
}

impl ReleaseBooking {
    pub fn verify(
        booking_id: impl Into<String>,
        idempotency_key: impl Into<String>,
        content_digest: &str,
        exact_body: &[u8],
    ) -> Result<Self, ReservedError> {
        let booking_id = booking_id.into();
        let idempotency_key = idempotency_key.into();
        validate_resource_id(&booking_id, "booking id")?;
        validate_idempotency_key(&idempotency_key)?;
        let digest = RequestDigest::verify(content_digest, exact_body)?;
        Ok(Self {
            booking_id,
            idempotency_key,
            digest,
        })
    }
}

#[derive(Clone, Debug)]
pub struct AcquireDispatch {
    pub booking_id: String,
    pub idempotency_key: String,
    pub digest: RequestDigest,
    pub provider: ReservedProvider,
    pub model: String,
    pub held_micros: u64,
    pub pricing_version: String,
}

impl AcquireDispatch {
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        booking_id: impl Into<String>,
        idempotency_key: impl Into<String>,
        content_digest: &str,
        exact_inbound_body: &[u8],
        provider: ReservedProvider,
        model: impl Into<String>,
        held_micros: u64,
        pricing_version: impl Into<String>,
    ) -> Result<Self, ReservedError> {
        let booking_id = booking_id.into();
        let idempotency_key = idempotency_key.into();
        let model = model.into();
        let pricing_version = pricing_version.into();
        validate_resource_id(&booking_id, "booking id")?;
        validate_idempotency_key(&idempotency_key)?;
        if model.is_empty()
            || model.len() > 256
            || held_micros == 0
            || held_micros > i64::MAX as u64
            || pricing_version.is_empty()
            || pricing_version.len() > 128
        {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved dispatch binding is invalid",
            ));
        }
        let digest = RequestDigest::verify(content_digest, exact_inbound_body)?;
        Ok(Self {
            booking_id,
            idempotency_key,
            digest,
            provider,
            model,
            held_micros,
            pricing_version,
        })
    }
}

#[derive(Clone, Debug)]
pub struct DefinitiveSettlement {
    pub dispatch_id: String,
    pub actual_micros: u64,
    /// Serialized four-class token evidence. It is bounded before persistence.
    pub token_spend_json: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisionalReason {
    Absent,
    Malformed,
    Partial,
    StreamError,
    Dropped,
    TransportError,
    Timeout,
    NonSuccess,
    ClientDisconnect,
}

impl ProvisionalReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Malformed => "malformed",
            Self::Partial => "partial",
            Self::StreamError => "stream_error",
            Self::Dropped => "dropped",
            Self::TransportError => "transport_error",
            Self::Timeout => "timeout",
            Self::NonSuccess => "non_success",
            Self::ClientDisconnect => "client_disconnect",
        }
    }

    /// Map every non-definitive production parser outcome to conservative
    /// full-hold accounting. `None` is the only definitive arm.
    pub fn from_usage_completeness(completeness: crate::quota::UsageCompleteness) -> Option<Self> {
        match completeness {
            crate::quota::UsageCompleteness::Definitive => None,
            crate::quota::UsageCompleteness::Absent => Some(Self::Absent),
            crate::quota::UsageCompleteness::Malformed => Some(Self::Malformed),
            crate::quota::UsageCompleteness::Partial => Some(Self::Partial),
            crate::quota::UsageCompleteness::StreamError => Some(Self::StreamError),
            crate::quota::UsageCompleteness::Dropped => Some(Self::Dropped),
        }
    }
}

#[derive(Clone, Debug)]
pub enum TerminalSettlement {
    Definitive(DefinitiveSettlement),
    Provisional {
        dispatch_id: String,
        reason: ProvisionalReason,
        terminal_kind: String,
    },
}

#[derive(Clone, Debug)]
pub struct CorrectProvisional {
    pub dispatch_id: String,
    pub actual_micros: u64,
    pub token_spend_json: Option<String>,
}

#[derive(Clone, Debug)]
pub enum DispatchAcquireOutcome {
    /// This transaction minted the dispatch; it has not crossed handoff yet.
    Acquired(DispatchResource),
    /// The idempotency key already exists. The provider must not be called.
    Replay(DispatchResource),
}

#[derive(Clone, Debug)]
pub enum MarkSubmittingOutcome {
    /// The first durable `SUBMITTING` transition. Exactly this arm may call
    /// `RequestBuilder::send` once.
    SendOnce(DispatchResource),
    /// A replay or recovered/terminal dispatch. Never call the provider.
    DoNotSend(DispatchResource),
}

#[derive(Clone, Debug)]
pub struct SettlementOutcome {
    pub dispatch: DispatchResource,
    pub integrity_error: Option<ErrorCode>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoverySummary {
    pub recovered_acquired: u64,
    pub recovered_submitting: u64,
    pub expired: u64,
    pub epoch_closed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolMetadata {
    pub pool_id: &'static str,
    pub provider: ReservedProvider,
    pub generation: u64,
    pub booking_epoch_secs: u64,
    pub max_output_tokens: u64,
    pub allowed_models: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct ReservedProviderBinding {
    pub(crate) metadata: PoolMetadata,
    pub(crate) credential: ReservedCredential,
    /// The other configured fixed key, if present. The selected credential is
    /// already retained separately; together these are the complete bounded
    /// reverse-header redaction set and copy no raw key bytes.
    pub(crate) additional_response_credential: Option<Arc<crate::credential::Credential>>,
}

#[derive(Debug)]
pub enum ServiceOpenError {
    NotCompiled,
    InvalidPolicy(ReservedError),
    Credential(ReservedError),
    Store(ReservedError),
}

impl ServiceOpenError {
    pub fn as_reserved_error(&self) -> ReservedError {
        match self {
            Self::NotCompiled => ReservedError::new(
                ErrorCode::NotCompiled,
                "reserved capacity requires a SQLite-enabled build",
            ),
            Self::InvalidPolicy(error) | Self::Credential(error) | Self::Store(error) => {
                error.clone()
            }
        }
    }
}

impl fmt::Display for ServiceOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_reserved_error().fmt(f)
    }
}

impl std::error::Error for ServiceOpenError {}

#[derive(Clone)]
pub struct ReservedCapacityService {
    inner: Arc<ServiceInner>,
}

enum ServiceInner {
    Disabled {
        policy: ReservedCapacityPolicy,
    },
    #[cfg(not(feature = "sqlite"))]
    NotCompiled {
        policy: ReservedCapacityPolicy,
    },
    #[cfg(feature = "sqlite")]
    Enabled {
        authority_id: String,
        policy: ReservedCapacityPolicy,
        // Two optional credential wrappers carry fixed collision tags and
        // zeroizing Arc owners. Box them so this rarely constructed enum arm
        // does not inflate every disabled/not-compiled service value.
        credentials: Box<ReservedCredentials>,
        store: Store,
        // The cached projection contains several bounded vectors. Keep it
        // behind its own allocation so the disabled/not-compiled enum arms do
        // not inherit the full resident snapshot size.
        snapshot_cache: Box<Mutex<Option<CachedSnapshot>>>,
        #[cfg(test)]
        snapshot_build_count: AtomicUsize,
    },
}

#[cfg(feature = "sqlite")]
struct CachedSnapshot {
    built_ms: u64,
    snapshot: ReservedCapacitySnapshot,
}

impl ReservedCapacityService {
    /// Open the authority for a policy that carries no credential authority.
    /// Disabled policy creates neither an install identity nor a database, and
    /// a non-SQLite build retains only the validated policy so capabilities
    /// can report `not_compiled` for enabled pools. An enabled SQLite policy
    /// refuses here: no environment read exists anywhere in the service, so
    /// enabled reserved capacity requires composition-root credential
    /// injection through [`Self::open_with_credentials`].
    pub fn open_without_credentials(
        state_directory: &Path,
        policy: ReservedCapacityPolicy,
        now_ms: u64,
    ) -> Result<Self, ServiceOpenError> {
        policy.validate().map_err(ServiceOpenError::InvalidPolicy)?;
        if !policy.enabled {
            return Ok(Self {
                inner: Arc::new(ServiceInner::Disabled { policy }),
            });
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (state_directory, now_ms);
            Ok(Self {
                inner: Arc::new(ServiceInner::NotCompiled { policy }),
            })
        }
        #[cfg(feature = "sqlite")]
        {
            let _ = (state_directory, now_ms);
            Err(ServiceOpenError::Credential(ReservedError::new(
                ErrorCode::CredentialDegraded,
                "enabled reserved capacity requires composition-root credential injection",
            )))
        }
    }

    /// Injection boundary for deterministic tests and composition roots that
    /// already loaded the exact credentials once.
    pub fn open_with_credentials(
        state_directory: &Path,
        policy: ReservedCapacityPolicy,
        credentials: ReservedCredentials,
        authority_id: String,
        now_ms: u64,
    ) -> Result<Self, ServiceOpenError> {
        policy.validate().map_err(ServiceOpenError::InvalidPolicy)?;
        if !policy.enabled {
            return Ok(Self {
                inner: Arc::new(ServiceInner::Disabled { policy }),
            });
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (state_directory, credentials, authority_id, now_ms);
            Ok(Self {
                inner: Arc::new(ServiceInner::NotCompiled { policy }),
            })
        }
        #[cfg(feature = "sqlite")]
        {
            validate_authority_id(&authority_id).map_err(ServiceOpenError::Credential)?;
            let store = Store::open(state_directory, policy.projection.clone(), now_ms)
                .map_err(ServiceOpenError::Store)?;
            for pool in policy.pools() {
                let fingerprint = credentials
                    .for_provider(pool.provider)
                    .map(ReservedCredential::fingerprint);
                store
                    .adopt_pool(pool, policy.booking_epoch_secs, fingerprint, now_ms)
                    .map_err(ServiceOpenError::Store)?;
            }
            Ok(Self {
                inner: Arc::new(ServiceInner::Enabled {
                    authority_id,
                    policy,
                    credentials: Box::new(credentials),
                    store,
                    snapshot_cache: Box::new(Mutex::new(None)),
                    #[cfg(test)]
                    snapshot_build_count: AtomicUsize::new(0),
                }),
            })
        }
    }

    pub fn capabilities(&self, now_ms: u64) -> CapabilitiesResponse {
        let request_id = uuid::Uuid::new_v4().to_string();
        let policy = self.policy();
        let pools = policy
            .pools()
            .into_iter()
            .map(|pool| PoolCapability {
                pool_id: pool.pool_id().to_owned(),
                provider: pool.provider,
                status: self.capability_status(pool.provider),
                generation: (pool.generation > 0).then_some(pool.generation),
                allowed_models: pool.allowed_models.iter().cloned().collect(),
                commitment_kind: COMMITMENT_KIND_V1.to_owned(),
                fulfillment: "provider-best-effort; no rate-limit, throughput, latency, availability, queue-position, or SLA guarantee".to_owned(),
            })
            .collect();
        CapabilitiesResponse {
            schema: CAPABILITIES_SCHEMA_V1.to_owned(),
            version: 1,
            server_utc: super::wire::unix_ms_to_rfc3339(now_ms),
            request_id,
            pools,
        }
    }

    pub fn capability_status(&self, provider: ReservedProvider) -> CapabilityStatus {
        let pool = self.policy().pool(provider);
        if !self.policy().enabled || !pool.enabled {
            return CapabilityStatus::Disabled;
        }
        match &*self.inner {
            ServiceInner::Disabled { .. } => CapabilityStatus::Disabled,
            #[cfg(not(feature = "sqlite"))]
            ServiceInner::NotCompiled { .. } => CapabilityStatus::NotCompiled,
            #[cfg(feature = "sqlite")]
            ServiceInner::Enabled {
                credentials, store, ..
            } => store
                .pool_status(pool.pool_id(), credentials.has_provider(provider))
                .unwrap_or(CapabilityStatus::StoreUnavailable),
        }
    }

    fn pool_metadata(&self, provider: ReservedProvider) -> Result<PoolMetadata, ReservedError> {
        self.require_ready(provider)?;
        let pool = self.policy().pool(provider);
        Ok(PoolMetadata {
            pool_id: pool.pool_id(),
            provider,
            generation: pool.generation,
            booking_epoch_secs: self.policy().booking_epoch_secs,
            max_output_tokens: pool.max_output_tokens,
            allowed_models: pool.allowed_models.iter().cloned().collect(),
        })
    }

    /// Clone a redacted wrapper whose raw key remains Arc-owned and zeroized
    /// when the final service/request reference drops.
    fn credential(&self, provider: ReservedProvider) -> Result<ReservedCredential, ReservedError> {
        self.require_ready(provider)?;
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            ServiceInner::Enabled { credentials, .. } => credentials
                .for_provider(provider)
                .cloned()
                .ok_or_else(credential_degraded),
            _ => Err(credential_degraded()),
        }
    }

    pub(crate) fn provider_binding(
        &self,
        provider: ReservedProvider,
    ) -> Result<ReservedProviderBinding, ReservedError> {
        let additional_response_credential = {
            #[cfg(feature = "sqlite")]
            {
                let additional_provider = match provider {
                    ReservedProvider::Anthropic => ReservedProvider::OpenAi,
                    ReservedProvider::OpenAi => ReservedProvider::Anthropic,
                };
                match &*self.inner {
                    ServiceInner::Enabled { credentials, .. } => credentials
                        .for_provider(additional_provider)
                        .map(ReservedCredential::as_provider_credential),
                    _ => None,
                }
            }
            #[cfg(not(feature = "sqlite"))]
            {
                None
            }
        };
        Ok(ReservedProviderBinding {
            metadata: self.pool_metadata(provider)?,
            credential: self.credential(provider)?,
            additional_response_credential,
        })
    }

    pub fn create_booking(
        &self,
        command: CreateBooking,
        now_ms: u64,
    ) -> Result<BookingResource, ReservedError> {
        // An accepted idempotency key is durable authority. Mutable pool
        // readiness, policy, credential presence, and wall time cannot revoke
        // the response already committed for byte-identical request bytes.
        // The store repeats this check under BEGIN IMMEDIATE before a new
        // booking is allowed to commit, so a miss here grants no create
        // authority and introduces no TOCTOU window.
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            if let Some(replay) = store.probe_create_booking_replay(
                authority_id,
                &command.idempotency_key,
                &command.digest,
            )? {
                return Ok(replay);
            }
        }
        self.require_ready(command.request.provider)?;
        if command.request.schema != super::wire::BOOKING_SCHEMA_V1 {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "unsupported capacity-booking schema",
            ));
        }
        let pool = self.policy().pool(command.request.provider);
        validate_create_request(&command.request, pool)?;
        let epoch_start_ms = parse_rfc3339_utc_ms(&command.request.epoch_start)?;
        let epoch_ms = checked_mul(self.policy().booking_epoch_secs, 1_000)?;
        if epoch_start_ms % epoch_ms != 0 {
            return Err(ReservedError::new(
                ErrorCode::WindowUnaligned,
                "capacity-booking epoch is not aligned",
            ));
        }
        let end_ms = epoch_start_ms.checked_add(epoch_ms).ok_or_else(|| {
            ReservedError::new(
                ErrorCode::InvalidRequest,
                "capacity-booking epoch overflowed",
            )
        })?;
        if end_ms <= now_ms {
            return Err(ReservedError::new(
                ErrorCode::WindowExpired,
                "capacity-booking epoch has already ended",
            ));
        }
        let horizon = checked_mul(epoch_ms, self.policy().max_future_epochs)?;
        let latest = now_ms.checked_add(horizon).ok_or_else(|| {
            ReservedError::new(
                ErrorCode::InvalidRequest,
                "capacity-booking horizon overflowed",
            )
        })?;
        if epoch_start_ms > latest {
            return Err(ReservedError::new(
                ErrorCode::WindowTooFar,
                "capacity-booking epoch is beyond the configured horizon",
            ));
        }
        let day_key = unix_ms_to_day_key(epoch_start_ms);
        if unix_ms_to_day_key(end_ms - 1) != day_key {
            return Err(ReservedError::new(
                ErrorCode::WindowCrossesDay,
                "capacity-booking epoch crosses a UTC day",
            ));
        }
        #[cfg(feature = "sqlite")]
        let request_id = uuid::Uuid::new_v4().to_string();
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            return store.create_booking(CreateInput {
                authority_id: authority_id.clone(),
                idempotency_key: command.idempotency_key,
                digest: command.digest,
                provider: command.request.provider,
                model: command.request.model,
                epoch_start_ms,
                end_ms,
                day_key,
                hold_micros: command.request.hold_micros,
                concurrency_slots: command.request.concurrency_slots,
                starts: command.request.starts,
                now_ms,
                request_id,
            });
        }
        Err(not_available())
    }

    /// The booking an earlier create committed for exactly this idempotency
    /// key and body digest, as the store recorded its response (`None`: no
    /// create under the key has committed). A key used with another body is
    /// `idempotency_conflict`. Read-only: it books, releases and refreshes
    /// nothing, so the returned resource may be stale; read the current state
    /// with [`Self::get_booking`].
    pub fn committed_booking_for(
        &self,
        idempotency_key: &str,
        digest: &RequestDigest,
    ) -> Result<Option<BookingResource>, ReservedError> {
        validate_idempotency_key(idempotency_key)?;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            return store.probe_create_booking_replay(authority_id, idempotency_key, digest);
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = digest;
        Err(not_available())
    }

    pub fn get_booking(
        &self,
        booking_id: &str,
        now_ms: u64,
    ) -> Result<BookingResource, ReservedError> {
        validate_resource_id(booking_id, "booking id")?;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            return store.get_booking(
                authority_id,
                booking_id,
                now_ms,
                uuid::Uuid::new_v4().to_string(),
            );
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = now_ms;
        Err(not_available())
    }

    pub fn release_booking(
        &self,
        command: ReleaseBooking,
        now_ms: u64,
    ) -> Result<BookingResource, ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            return store.release_booking(ReleaseInput {
                authority_id: authority_id.clone(),
                booking_id: command.booking_id,
                idempotency_key: command.idempotency_key,
                digest: command.digest,
                now_ms,
                request_id: uuid::Uuid::new_v4().to_string(),
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = (command, now_ms);
        Err(not_available())
    }

    pub fn claim_dispatch(
        &self,
        command: AcquireDispatch,
        now_ms: u64,
    ) -> Result<DispatchAcquireOutcome, ReservedError> {
        // At-most-once transport authority survives later credential loss,
        // degradation, generation changes, and epoch closure. Replays prove
        // their immutable authority/booking/route/model/digest binding before
        // skipping those mutable checks. `Store::claim_dispatch` performs the
        // same probe again inside the write transaction.
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            if let Some(dispatch) = store.probe_dispatch_replay(
                authority_id,
                &command.booking_id,
                &command.idempotency_key,
                &command.digest,
                command.provider,
                &command.model,
            )? {
                return Ok(DispatchAcquireOutcome::Replay(dispatch));
            }
        }
        self.require_ready(command.provider)?;
        let pool = self.policy().pool(command.provider);
        if !pool.permits_model(&command.model) {
            return Err(ReservedError::new(
                ErrorCode::UnsupportedModel,
                "model is not allowed by the reserved-capacity pool",
            ));
        }
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            let result = store.claim_dispatch(AcquireInput {
                authority_id: authority_id.clone(),
                booking_id: command.booking_id,
                idempotency_key: command.idempotency_key,
                digest: command.digest,
                provider: command.provider,
                model: command.model,
                held_micros: command.held_micros,
                pricing_version: command.pricing_version,
                now_ms,
            })?;
            return Ok(if result.replay {
                DispatchAcquireOutcome::Replay(result.dispatch)
            } else {
                DispatchAcquireOutcome::Acquired(result.dispatch)
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = now_ms;
        Err(not_available())
    }

    /// Probe the immutable dispatch identity before the proxy obtains current
    /// pool metadata or clones a provider credential. This is the production
    /// entry point that lets an exact replay return its durable no-send
    /// resource even after the credential or pool becomes unavailable.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn probe_dispatch_replay(
        &self,
        booking_id: &str,
        idempotency_key: &str,
        content_digest: &str,
        exact_inbound_body: &[u8],
        provider: ReservedProvider,
        model: &str,
    ) -> Result<Option<DispatchResource>, ReservedError> {
        validate_resource_id(booking_id, "booking id")?;
        validate_idempotency_key(idempotency_key)?;
        if model.is_empty() || model.len() > 256 {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved dispatch binding is invalid",
            ));
        }
        let digest = RequestDigest::verify(content_digest, exact_inbound_body)?;
        #[cfg(not(feature = "sqlite"))]
        let _ = digest;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            authority_id,
            store,
            ..
        } = &*self.inner
        {
            return store.probe_dispatch_replay(
                authority_id,
                booking_id,
                idempotency_key,
                &digest,
                provider,
                model,
            );
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = provider;
        Ok(None)
    }

    /// Persist the conservative point of no return. The caller may invoke the
    /// provider only for `SendOnce`, immediately after this method returns.
    pub fn mark_submitting(
        &self,
        dispatch_id: &str,
        now_ms: u64,
    ) -> Result<MarkSubmittingOutcome, ReservedError> {
        validate_resource_id(dispatch_id, "dispatch id")?;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let result = store.mark_submitting(dispatch_id, now_ms)?;
            return Ok(if result.send_once {
                MarkSubmittingOutcome::SendOnce(result.dispatch)
            } else {
                MarkSubmittingOutcome::DoNotSend(result.dispatch)
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = now_ms;
        Err(not_available())
    }

    pub fn complete_dispatch(
        &self,
        settlement: TerminalSettlement,
        now_ms: u64,
    ) -> Result<SettlementOutcome, ReservedError> {
        match settlement {
            TerminalSettlement::Definitive(definitive) => {
                self.complete_definitive(definitive, now_ms)
            }
            TerminalSettlement::Provisional {
                dispatch_id,
                reason,
                terminal_kind,
            } => self.complete_provisional(&dispatch_id, reason, terminal_kind, now_ms),
        }
    }

    pub fn complete_definitive(
        &self,
        settlement: DefinitiveSettlement,
        now_ms: u64,
    ) -> Result<SettlementOutcome, ReservedError> {
        validate_resource_id(&settlement.dispatch_id, "dispatch id")?;
        // Provider usage and integer pricing are unsigned. The store compares
        // the reported amount with the signed durable hold before converting
        // anything for SQLite: every value above i64::MAX necessarily takes
        // the `actual_exceeded_hold` integrity path, which consumes only the
        // hold while retaining the full reported amount in JSON evidence.
        validate_token_json(settlement.token_spend_json.as_deref())?;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let result = store.complete_definitive(DefinitiveInput {
                dispatch_id: settlement.dispatch_id,
                actual_micros: settlement.actual_micros,
                token_spend_json: settlement.token_spend_json,
                now_ms,
            })?;
            return Ok(SettlementOutcome {
                dispatch: result.dispatch,
                integrity_error: result.integrity_error,
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = now_ms;
        Err(not_available())
    }

    pub fn complete_provisional(
        &self,
        dispatch_id: &str,
        reason: ProvisionalReason,
        terminal_kind: impl Into<String>,
        now_ms: u64,
    ) -> Result<SettlementOutcome, ReservedError> {
        validate_resource_id(dispatch_id, "dispatch id")?;
        let terminal_kind = terminal_kind.into();
        if terminal_kind.is_empty() || terminal_kind.len() > 128 {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "provisional terminal kind is invalid",
            ));
        }
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let result = store.complete_provisional(ProvisionalInput {
                dispatch_id: dispatch_id.to_owned(),
                terminal_kind,
                usage_completeness: reason.as_str().to_owned(),
                now_ms,
            })?;
            return Ok(SettlementOutcome {
                dispatch: result.dispatch,
                integrity_error: result.integrity_error,
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = (reason, now_ms);
        Err(not_available())
    }

    /// Apply later definitive usage to one provisional dispatch as an
    /// append-only supersession inside the dedicated authority.
    ///
    /// Local v1 deliberately ships no HTTP, CLI, monitor, maintenance, or
    /// provider-reconciliation caller for this seam. It remains public so the
    /// integration suite can prove the transaction and rollover invariants;
    /// exposing an authorized operator workflow is post-v1 work.
    pub fn correct_provisional(
        &self,
        correction: CorrectProvisional,
        now_ms: u64,
    ) -> Result<SettlementOutcome, ReservedError> {
        validate_resource_id(&correction.dispatch_id, "dispatch id")?;
        if correction.actual_micros > i64::MAX as u64 {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "usage correction is outside the integer range",
            ));
        }
        validate_token_json(correction.token_spend_json.as_deref())?;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let result = store.correct_provisional(CorrectionInput {
                dispatch_id: correction.dispatch_id,
                actual_micros: correction.actual_micros,
                token_spend_json: correction.token_spend_json,
                now_ms,
            })?;
            return Ok(SettlementOutcome {
                dispatch: result.dispatch,
                integrity_error: result.integrity_error,
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = now_ms;
        Err(not_available())
    }

    /// Reclaim a dispatch only while the durable authority still proves that
    /// no transport handoff occurred. Later states are returned unchanged.
    pub fn recover_acquired_dispatch(
        &self,
        dispatch_id: &str,
        now_ms: u64,
    ) -> Result<DispatchResource, ReservedError> {
        validate_resource_id(dispatch_id, "dispatch id")?;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            return store.recover_acquired_dispatch(dispatch_id, now_ms);
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = now_ms;
        Err(not_available())
    }

    /// Direct recovery entry kept `pub` for integration tests
    /// (`tests/reserved_capacity_service_v1.rs`); the production caller is the
    /// maintenance twin `recover_restart_maintenance` in
    /// `src/reserved_capacity/lifecycle.rs` (eligibility-liveness gate
    /// classification, 0.3.1-C).
    pub fn recover_restart(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<RecoverySummary, ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let report = store.recover_incomplete(now_ms, limit)?;
            return Ok(recovery_summary(report));
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = (now_ms, limit);
        Err(not_available())
    }

    pub(crate) fn recover_restart_maintenance(
        &self,
        now_ms: u64,
        limit: usize,
        cancellation: &super::MaintenanceCancellation,
    ) -> Result<RecoverySummary, ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let report = store.recover_incomplete_maintenance(now_ms, limit, cancellation)?;
            return Ok(recovery_summary(report));
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = (now_ms, limit, cancellation);
        Err(not_available())
    }

    pub fn close_expired_bookings(
        &self,
        now_ms: u64,
        limit: usize,
    ) -> Result<RecoverySummary, ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let (expired, epoch_closed) = store.close_expired_bookings(now_ms, limit)?;
            return Ok(RecoverySummary {
                expired,
                epoch_closed,
                ..RecoverySummary::default()
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = (now_ms, limit);
        Err(not_available())
    }

    pub(crate) fn close_expired_bookings_maintenance(
        &self,
        now_ms: u64,
        limit: usize,
        cancellation: &super::MaintenanceCancellation,
    ) -> Result<RecoverySummary, ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            let (expired, epoch_closed) =
                store.close_expired_bookings_maintenance(now_ms, limit, cancellation)?;
            return Ok(RecoverySummary {
                expired,
                epoch_closed,
                ..RecoverySummary::default()
            });
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = (now_ms, limit, cancellation);
        Err(not_available())
    }

    pub fn snapshot(
        &self,
        now_ms: u64,
        events_after: u64,
        event_limit: Option<usize>,
    ) -> Result<ReservedCapacitySnapshot, ReservedError> {
        let query = SnapshotQuery::bounded(events_after, event_limit, &self.policy().projection)?;
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled {
            store,
            snapshot_cache,
            ..
        } = &*self.inner
        {
            // The monitor client owns last-good retention. Once the authority
            // fail-latches, serving a formerly green server-side cache entry
            // would hide the failure and prevent the client from marking its
            // retained projection stale.
            if !store.ready() {
                return Err(ReservedError::new(
                    ErrorCode::StoreUnavailable,
                    "reserved-capacity store is unavailable",
                ));
            }
            let statuses = BTreeMap::from([
                (
                    ReservedProvider::Anthropic,
                    self.capability_status(ReservedProvider::Anthropic),
                ),
                (
                    ReservedProvider::OpenAi,
                    self.capability_status(ReservedProvider::OpenAi),
                ),
            ]);
            // One cursor-agnostic cache entry coalesces every poller. The lock
            // is intentionally held while a stale entry is rebuilt, making the
            // synchronous SQLite read single-flight. Cursor filtering below is
            // over the already bounded latest event tail.
            let base = {
                let mut cache = snapshot_cache.lock();
                if !store.ready() {
                    return Err(ReservedError::new(
                        ErrorCode::StoreUnavailable,
                        "reserved-capacity store is unavailable",
                    ));
                }
                if let Some(cached) = cache
                    .as_ref()
                    .filter(|cached| now_ms >= cached.built_ms && now_ms - cached.built_ms <= 1_000)
                {
                    cached.snapshot.clone()
                } else {
                    #[cfg(test)]
                    if let ServiceInner::Enabled {
                        snapshot_build_count,
                        ..
                    } = &*self.inner
                    {
                        snapshot_build_count.fetch_add(1, Ordering::SeqCst);
                    }
                    let snapshot = store.snapshot_latest(
                        now_ms,
                        uuid::Uuid::new_v4().to_string(),
                        &statuses,
                    )?;
                    *cache = Some(CachedSnapshot {
                        built_ms: now_ms,
                        snapshot: snapshot.clone(),
                    });
                    snapshot
                }
            };
            return Ok(filter_snapshot_events(base, query));
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = query;
        #[cfg(not(feature = "sqlite"))]
        let _ = now_ms;
        Err(not_available())
    }

    /// Direct audit entry kept `pub` for integration tests
    /// (`tests/reserved_capacity_service_v1.rs`); the production caller is the
    /// maintenance twin `conservation_audit_maintenance` in
    /// `src/reserved_capacity/lifecycle.rs` (eligibility-liveness gate
    /// classification, 0.3.1-C).
    pub fn conservation_audit(&self) -> Result<ConservationReport, ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            return store.audit();
        }
        Err(not_available())
    }

    pub(crate) fn conservation_audit_maintenance(
        &self,
        cancellation: &super::MaintenanceCancellation,
    ) -> Result<ConservationReport, ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            return store.audit_maintenance(cancellation);
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = cancellation;
        Err(not_available())
    }

    pub(crate) fn checkpoint_maintenance(
        &self,
        cancellation: &super::MaintenanceCancellation,
    ) -> Result<(), ReservedError> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            return store.checkpoint_maintenance(cancellation);
        }
        #[cfg(not(feature = "sqlite"))]
        let _ = cancellation;
        Err(not_available())
    }

    pub(crate) fn interrupt_maintenance(&self) {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            store.interrupt_maintenance();
        }
    }

    #[cfg(all(test, feature = "sqlite"))]
    pub(crate) fn interruptible_maintenance_probe(
        &self,
        cancellation: &super::MaintenanceCancellation,
        started: tokio::sync::oneshot::Sender<()>,
        interrupted: &std::sync::atomic::AtomicBool,
    ) -> Result<(), ReservedError> {
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            return store.interruptible_maintenance_probe(cancellation, started, interrupted);
        }
        Err(not_available())
    }

    #[cfg(all(test, feature = "sqlite"))]
    pub(crate) fn uninterruptible_maintenance_writer_probe(
        &self,
        started: std::sync::mpsc::SyncSender<()>,
    ) -> ! {
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            store.uninterruptible_maintenance_writer_probe(started);
        }
        panic!("uninterruptible maintenance probe requires an enabled SQLite authority")
    }

    pub fn database_path(&self) -> Option<PathBuf> {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            return Some(store.db_path().to_path_buf());
        }
        None
    }

    pub(crate) fn fail_closed(&self) {
        #[cfg(feature = "sqlite")]
        if let ServiceInner::Enabled { store, .. } = &*self.inner {
            store.fail_closed();
        }
    }

    fn policy(&self) -> &ReservedCapacityPolicy {
        match &*self.inner {
            ServiceInner::Disabled { policy } => policy,
            #[cfg(not(feature = "sqlite"))]
            ServiceInner::NotCompiled { policy } => policy,
            #[cfg(feature = "sqlite")]
            ServiceInner::Enabled { policy, .. } => policy,
        }
    }

    fn require_ready(&self, provider: ReservedProvider) -> Result<(), ReservedError> {
        match self.capability_status(provider) {
            CapabilityStatus::Ready => Ok(()),
            CapabilityStatus::NotCompiled => Err(ReservedError::new(
                ErrorCode::NotCompiled,
                "reserved capacity requires a SQLite-enabled build",
            )),
            CapabilityStatus::Disabled => Err(ReservedError::new(
                ErrorCode::CredentialDegraded,
                "reserved-capacity pool is disabled",
            )),
            CapabilityStatus::StoreUnavailable => Err(ReservedError::new(
                ErrorCode::StoreUnavailable,
                "reserved-capacity store is unavailable",
            )),
            _ => Err(credential_degraded()),
        }
    }
}

#[cfg(feature = "sqlite")]
fn filter_snapshot_events(
    mut snapshot: ReservedCapacitySnapshot,
    query: SnapshotQuery,
) -> ReservedCapacitySnapshot {
    let source_cursor = snapshot.event_cursor;
    let missed_floor = snapshot
        .events
        .first()
        .is_some_and(|event| query.events_after.saturating_add(1) < event.seq);
    snapshot
        .events
        .retain(|event| event.seq > query.events_after);
    let request_truncated = snapshot.events.len() > query.event_limit;
    snapshot.events.truncate(query.event_limit);
    snapshot.events_truncated |= missed_floor || request_truncated;
    snapshot.event_cursor = snapshot
        .events
        .last()
        .map(|event| event.seq)
        .unwrap_or_else(|| query.events_after.min(source_cursor));
    snapshot
}

#[cfg(feature = "sqlite")]
fn recovery_summary(report: RecoveryReport) -> RecoverySummary {
    RecoverySummary {
        recovered_acquired: report.recovered_acquired,
        recovered_submitting: report.recovered_submitting,
        expired: report.expired,
        epoch_closed: report.epoch_closed,
    }
}

fn validate_create_request(
    request: &CreateBookingRequest,
    pool: &ReservedPoolPolicy,
) -> Result<(), ReservedError> {
    if !pool.permits_model(&request.model) {
        return Err(ReservedError::new(
            ErrorCode::UnsupportedModel,
            "model is not allowed by the reserved-capacity pool",
        ));
    }
    let values = [
        request.hold_micros,
        request.concurrency_slots,
        request.starts,
    ];
    if values
        .iter()
        .any(|value| *value == 0 || *value > i64::MAX as u64)
    {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            "capacity-booking resources must be positive SQLite-safe integers",
        ));
    }
    if request.concurrency_slots > pool.concurrency_slots {
        return Err(ReservedError::new(
            ErrorCode::SlotsUnavailable,
            "capacity-booking slot request exceeds the pool ceiling",
        ));
    }
    if request.starts > pool.starts_per_epoch {
        return Err(ReservedError::new(
            ErrorCode::StartsUnavailable,
            "capacity-booking start request exceeds the pool ceiling",
        ));
    }
    Ok(())
}

fn validate_token_json(value: Option<&str>) -> Result<(), ReservedError> {
    if let Some(value) = value {
        if value.len() > 16 * 1024 || serde_json::from_str::<serde_json::Value>(value).is_err() {
            return Err(ReservedError::new(
                ErrorCode::InvalidRequest,
                "token-spend evidence must be bounded valid JSON",
            ));
        }
    }
    Ok(())
}

fn validate_resource_id(value: &str, name: &str) -> Result<(), ReservedError> {
    if value.is_empty()
        || value.len() > 128
        || !value.is_ascii()
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(ReservedError::new(
            ErrorCode::InvalidRequest,
            format!("reserved-capacity {name} is invalid"),
        ));
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
fn validate_authority_id(value: &str) -> Result<(), ReservedError> {
    if value.is_empty() || value.len() > 256 || !value.is_ascii() {
        return Err(ReservedError::new(
            ErrorCode::CredentialDegraded,
            "reserved-capacity local authority is invalid",
        ));
    }
    Ok(())
}

fn checked_mul(left: u64, right: u64) -> Result<u64, ReservedError> {
    left.checked_mul(right)
        .filter(|value| *value <= i64::MAX as u64)
        .ok_or_else(|| {
            ReservedError::new(
                ErrorCode::InvalidRequest,
                "reserved-capacity integer multiplication overflowed",
            )
        })
}

fn credential_degraded() -> ReservedError {
    ReservedError::new(
        ErrorCode::CredentialDegraded,
        "reserved-capacity provider credential or policy is degraded",
    )
}

fn not_available() -> ReservedError {
    ReservedError::new(
        ErrorCode::StoreUnavailable,
        "reserved-capacity service is unavailable",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sqlite")]
    use super::super::wire::DispatchState;
    use std::collections::BTreeSet;
    #[cfg(feature = "sqlite")]
    use std::collections::HashMap;
    #[cfg(feature = "sqlite")]
    use std::ffi::OsString;

    #[test]
    fn create_command_verifies_the_bytes_it_parses() {
        let body = br#"{"schema":"throttle.capacity-booking.v1","provider":"anthropic","model":"claude-sonnet-5","epoch_start":"2026-08-10T12:00:00Z","hold_micros":10,"concurrency_slots":1,"starts":1}"#;
        let digest = RequestDigest::from_exact_body(body).canonical_header();
        let command = CreateBooking::from_exact_body("0123456789abcdef", &digest, body).unwrap();
        assert_eq!(command.request.provider, ReservedProvider::Anthropic);
        assert!(CreateBooking::from_exact_body("0123456789abcdef", &digest, b"{}").is_err());
    }

    #[test]
    fn provisional_reason_matches_quota_completeness_spellings() {
        assert_eq!(ProvisionalReason::Absent.as_str(), "absent");
        assert_eq!(ProvisionalReason::Malformed.as_str(), "malformed");
        assert_eq!(ProvisionalReason::Partial.as_str(), "partial");
        assert_eq!(ProvisionalReason::StreamError.as_str(), "stream_error");
        assert_eq!(ProvisionalReason::Dropped.as_str(), "dropped");
    }

    fn test_policy() -> ReservedCapacityPolicy {
        let pool = |provider| ReservedPoolPolicy {
            provider,
            enabled: true,
            generation: 1,
            daily_authorized_micros: 10_000,
            concurrency_slots: 2,
            starts_per_epoch: 4,
            max_output_tokens: 1_024,
            allowed_models: BTreeSet::from([match provider {
                ReservedProvider::Anthropic => "claude-sonnet-5".to_owned(),
                ReservedProvider::OpenAi => "gpt-5.4".to_owned(),
            }]),
        };
        ReservedCapacityPolicy {
            enabled: true,
            booking_epoch_secs: 3_600,
            max_future_epochs: 24,
            projection: super::super::config::ProjectionLimits {
                booking_table_limit: 20,
                event_limit: 20,
                burn_bucket_secs: 300,
                burn_bucket_limit: 20,
            },
            anthropic: pool(ReservedProvider::Anthropic),
            openai: pool(ReservedProvider::OpenAi),
        }
    }

    #[cfg(feature = "sqlite")]
    fn snapshot_build_count(service: &ReservedCapacityService) -> usize {
        match &*service.inner {
            ServiceInner::Enabled {
                snapshot_build_count,
                ..
            } => snapshot_build_count.load(Ordering::SeqCst),
            ServiceInner::Disabled { .. } => 0,
        }
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn thirty_two_mixed_cursor_snapshots_share_one_bounded_build_per_ttl() {
        const CLIENTS: usize = 32;

        let directory = temp_dir();
        let open_at = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let snapshot_at = parse_rfc3339_utc_ms("2026-08-10T12:01:00Z").unwrap();
        let mut bounded_policy = test_policy();
        bounded_policy.projection.booking_table_limit = 2;
        bounded_policy.projection.event_limit = 4;
        bounded_policy.projection.burn_bucket_limit = 2;
        bounded_policy.anthropic.concurrency_slots = 8;
        bounded_policy.anthropic.starts_per_epoch = 8;
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            bounded_policy,
            test_credentials(),
            "local-install:test".to_owned(),
            open_at,
        )
        .unwrap();
        for index in 0..6 {
            service
                .create_booking(
                    create_command_at(
                        "2026-08-10T12:00:00Z",
                        1,
                        1,
                        1,
                        &format!("cache-seed-booking-{index:02}"),
                    ),
                    open_at + index,
                )
                .unwrap();
        }
        assert_eq!(snapshot_build_count(&service), 0);

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(CLIENTS));
        let handles = (0..CLIENTS)
            .map(|index| {
                let service = service.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let cursor = index as u64;
                    barrier.wait();
                    (cursor, service.snapshot(snapshot_at, cursor, None).unwrap())
                })
            })
            .collect::<Vec<_>>();
        let snapshots = handles
            .into_iter()
            .map(|handle| handle.join().expect("mixed-cursor poller panicked"))
            .collect::<Vec<_>>();

        assert_eq!(
            snapshot_build_count(&service),
            1,
            "32 simultaneous cursors must share the one locked bounded build"
        );
        let canonical = &snapshots
            .iter()
            .find(|(cursor, _)| *cursor == 0)
            .expect("cursor-zero control")
            .1;
        assert_eq!(canonical.pools.len(), 2);
        assert_eq!(canonical.bookings.len(), 2);
        assert_eq!(canonical.events.len(), 4);
        assert!(canonical.events_truncated);
        assert!(canonical.burn.len() <= 4);
        let canonical_event_seqs = canonical
            .events
            .iter()
            .map(|event| event.seq)
            .collect::<Vec<_>>();
        let distinct_event_views = snapshots
            .iter()
            .map(|(_, snapshot)| {
                snapshot
                    .events
                    .iter()
                    .map(|event| event.seq)
                    .collect::<Vec<_>>()
            })
            .collect::<BTreeSet<_>>();
        assert!(
            distinct_event_views.len() > 1,
            "mixed cursors must produce distinct filtered views"
        );
        for (cursor, snapshot) in &snapshots {
            let expected = canonical_event_seqs
                .iter()
                .copied()
                .filter(|seq| seq > cursor)
                .collect::<Vec<_>>();
            let actual = snapshot
                .events
                .iter()
                .map(|event| event.seq)
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "cursor {cursor}");
            assert_eq!(snapshot.event_cursor, canonical.event_cursor);
            assert!(snapshot.bookings.len() <= 2);
            assert!(snapshot.events.len() <= 4);
            assert!(snapshot.burn.len() <= 4);
        }

        let within_ttl = service.snapshot(snapshot_at + 500, u64::MAX, None).unwrap();
        assert!(within_ttl.events.is_empty());
        assert_eq!(within_ttl.event_cursor, canonical.event_cursor);
        assert_eq!(snapshot_build_count(&service), 1);

        service.snapshot(snapshot_at + 1_001, 0, None).unwrap();
        assert_eq!(
            snapshot_build_count(&service),
            2,
            "TTL expiry must prove the counter and rebuild path are live"
        );

        // Sabotage argument: add `&& query.events_after == 0` to the cache-hit
        // predicate in `snapshot`. The 31 nonzero cursors then rebuild under
        // the lock and make the exact one-build assertion red.
        drop(service);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(not(feature = "sqlite"))]
    #[test]
    fn no_sqlite_service_retains_enabled_policy_for_capabilities() {
        let mut policy = test_policy();
        policy.openai.enabled = false;
        let service = ReservedCapacityService::open_without_credentials(
            Path::new("not-opened-without-sqlite"),
            policy.clone(),
            0,
        )
        .expect("a non-SQLite build must retain enabled configuration for capabilities");
        let capabilities = service.capabilities(0);

        assert_eq!(capabilities.pools.len(), 2);
        assert_eq!(
            service.capability_status(ReservedProvider::Anthropic),
            CapabilityStatus::NotCompiled,
            "an enabled pool must publish the build limitation"
        );
        assert_eq!(
            service.capability_status(ReservedProvider::OpenAi),
            CapabilityStatus::Disabled,
            "a pool explicitly switched off must remain disabled"
        );
        assert!(capabilities.pools.iter().any(|pool| {
            pool.provider == ReservedProvider::Anthropic
                && pool.status == CapabilityStatus::NotCompiled
        }));
        assert!(capabilities.pools.iter().any(|pool| {
            pool.provider == ReservedProvider::OpenAi && pool.status == CapabilityStatus::Disabled
        }));

        policy.enabled = false;
        let disabled = ReservedCapacityService::open_without_credentials(
            Path::new("not-opened-while-disabled"),
            policy,
            0,
        )
        .expect("disabled semantics must stay available without SQLite");
        assert!(disabled
            .capabilities(0)
            .pools
            .iter()
            .all(|pool| pool.status == CapabilityStatus::Disabled));
    }

    #[cfg(feature = "sqlite")]
    fn test_credentials() -> ReservedCredentials {
        let values = HashMap::from([
            ("ANTHROPIC_API_KEY2", "anthropic-test-secret"),
            ("OPENAI_API_KEY", "openai-test-secret"),
        ]);
        ReservedCredentials::from_lookup(b"test-install-key", move |name| {
            values.get(name).map(OsString::from)
        })
        .unwrap()
    }

    #[cfg(feature = "sqlite")]
    fn temp_dir() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "throttle-reserved-capacity-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[cfg(feature = "sqlite")]
    fn create_command(hold_micros: u64, idempotency_key: &str) -> CreateBooking {
        create_command_at("2026-08-10T12:00:00Z", hold_micros, 2, 4, idempotency_key)
    }

    #[cfg(feature = "sqlite")]
    fn create_command_at(
        epoch_start: &str,
        hold_micros: u64,
        concurrency_slots: u64,
        starts: u64,
        idempotency_key: &str,
    ) -> CreateBooking {
        let request = CreateBookingRequest {
            schema: super::super::wire::BOOKING_SCHEMA_V1.to_owned(),
            provider: ReservedProvider::Anthropic,
            model: "claude-sonnet-5".to_owned(),
            epoch_start: epoch_start.to_owned(),
            hold_micros,
            concurrency_slots,
            starts,
        };
        let body = serde_json::to_vec(&request).unwrap();
        let digest = RequestDigest::from_exact_body(&body).canonical_header();
        CreateBooking::from_exact_body(idempotency_key, &digest, &body).unwrap()
    }

    #[cfg(feature = "sqlite")]
    fn acquire_command(booking_id: &str, key: &str, hold: u64) -> AcquireDispatch {
        let body = br#"{"model":"claude-sonnet-5","max_tokens":1024}"#;
        let digest = RequestDigest::from_exact_body(body).canonical_header();
        AcquireDispatch::verify(
            booking_id,
            key,
            &digest,
            body,
            ReservedProvider::Anthropic,
            "claude-sonnet-5",
            hold,
            "pricing-v1",
        )
        .unwrap()
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn booking_dispatch_and_release_are_idempotent_and_conserved() {
        let directory = temp_dir();
        let now = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let dispatch_at = parse_rfc3339_utc_ms("2026-08-10T12:00:00Z").unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();

        let booking = service
            .create_booking(create_command(1_000, "booking-key-0001"), now)
            .unwrap();
        let replay = service
            .create_booking(create_command(1_000, "booking-key-0001"), now + 1)
            .unwrap();
        assert_eq!(booking, replay);
        let conflict = service
            .create_booking(create_command(999, "booking-key-0001"), now)
            .unwrap_err();
        assert_eq!(conflict.code, ErrorCode::IdempotencyConflict);

        let dispatch = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "dispatch-key-001", 200),
                dispatch_at,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => panic!("first acquire replayed"),
        };
        assert!(matches!(
            service
                .claim_dispatch(
                    acquire_command(&booking.booking_id, "dispatch-key-001", 200),
                    dispatch_at + 1,
                )
                .unwrap(),
            DispatchAcquireOutcome::Replay(_)
        ));
        assert!(matches!(
            service
                .mark_submitting(&dispatch.dispatch_id, dispatch_at + 2)
                .unwrap(),
            MarkSubmittingOutcome::SendOnce(_)
        ));
        assert!(matches!(
            service
                .mark_submitting(&dispatch.dispatch_id, dispatch_at + 3)
                .unwrap(),
            MarkSubmittingOutcome::DoNotSend(_)
        ));
        service
            .complete_definitive(
                DefinitiveSettlement {
                    dispatch_id: dispatch.dispatch_id,
                    actual_micros: 75,
                    token_spend_json: Some(
                        serde_json::json!({
                            "uncached_input": 1,
                            "cache_read": 2,
                            "cache_creation": 3,
                            "output": 4
                        })
                        .to_string(),
                    ),
                },
                dispatch_at + 4,
            )
            .unwrap();
        let release_body = b"{}";
        let release_digest = RequestDigest::from_exact_body(release_body).canonical_header();
        service
            .release_booking(
                ReleaseBooking::verify(
                    &booking.booking_id,
                    "release-key-0001",
                    &release_digest,
                    release_body,
                )
                .unwrap(),
                dispatch_at + 5,
            )
            .unwrap();
        assert!(service.conservation_audit().unwrap().ok);

        drop(service);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn targeted_acquired_recovery_is_exact_and_never_refunds_submitting() {
        let directory = temp_dir();
        let now = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let dispatch_at = parse_rfc3339_utc_ms("2026-08-10T12:00:00Z").unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        let binding = service
            .provider_binding(ReservedProvider::Anthropic)
            .unwrap();
        let fingerprint = binding.credential.fingerprint().to_owned();
        assert!(
            fingerprint.starts_with("hmac-sha256:"),
            "the Debug negative assertion must observe a real durable fingerprint"
        );
        let rendered = format!("{binding:?}");
        assert!(
            !rendered.contains(&fingerprint),
            "provider binding Debug exposed the durable equality-only fingerprint: {rendered}"
        );
        drop(binding);
        let booking = service
            .create_booking(create_command(1_000, "booking-targeted-recovery"), now)
            .unwrap();
        let claimed = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "dispatch-targeted-recovery", 200),
                dispatch_at,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        let recovered = service
            .recover_acquired_dispatch(&claimed.dispatch_id, dispatch_at + 1)
            .unwrap();
        assert_eq!(recovered.state, DispatchState::RecoveredAcquired);
        assert_eq!(
            service
                .recover_acquired_dispatch(&claimed.dispatch_id, dispatch_at + 2)
                .unwrap(),
            recovered,
            "targeted recovery must be idempotent"
        );
        let after = service
            .get_booking(&booking.booking_id, dispatch_at + 3)
            .unwrap();
        assert_eq!(after.remaining_micros, 1_000);
        assert_eq!(after.active_dispatch_holds_micros, 0);
        assert_eq!(after.starts_held, 0);
        assert_eq!(after.active_dispatches, 0);

        let submitting = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "dispatch-submitting-no-refund", 250),
                dispatch_at + 4,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        service
            .mark_submitting(&submitting.dispatch_id, dispatch_at + 5)
            .unwrap();
        let unchanged = service
            .recover_acquired_dispatch(&submitting.dispatch_id, dispatch_at + 6)
            .unwrap();
        assert_eq!(unchanged.state, DispatchState::Submitting);
        let after_submitting = service
            .get_booking(&booking.booking_id, dispatch_at + 7)
            .unwrap();
        assert_eq!(after_submitting.active_dispatch_holds_micros, 250);
        assert_eq!(after_submitting.starts_consumed, 1);
        assert_eq!(after_submitting.active_dispatches, 1);

        drop(service);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn generation_lowering_reconciles_every_nonended_epoch_and_refuses_overlap() {
        let directory = temp_dir();
        let now = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let mut initial = test_policy();
        initial.anthropic.concurrency_slots = 4;
        initial.anthropic.starts_per_epoch = 8;
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            initial,
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        service
            .create_booking(
                create_command_at(
                    "2026-08-10T12:00:00Z",
                    100,
                    1,
                    1,
                    "generation-current-original",
                ),
                now,
            )
            .unwrap();
        service
            .create_booking(
                create_command_at(
                    "2026-08-10T13:00:00Z",
                    100,
                    1,
                    1,
                    "generation-future-original",
                ),
                now,
            )
            .unwrap();
        drop(service);

        let mut lowered = test_policy();
        lowered.anthropic.generation = 2;
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            lowered,
            test_credentials(),
            "local-install:test".to_owned(),
            now + 1,
        )
        .unwrap();
        for (epoch, prefix) in [
            ("2026-08-10T12:00:00Z", "generation-current"),
            ("2026-08-10T13:00:00Z", "generation-future"),
        ] {
            service
                .create_booking(
                    create_command_at(epoch, 100, 1, 1, &format!("{prefix}-second")),
                    now + 2,
                )
                .unwrap();
            let error = service
                .create_booking(
                    create_command_at(epoch, 100, 1, 1, &format!("{prefix}-third")),
                    now + 3,
                )
                .unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::SlotsUnavailable,
                "generation lowering failed to clamp epoch {epoch}"
            );
        }
        drop(service);

        let mut incompatible = test_policy();
        incompatible.anthropic.generation = 3;
        incompatible.booking_epoch_secs = 1_800;
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            incompatible,
            test_credentials(),
            "local-install:test".to_owned(),
            now + 4,
        )
        .unwrap();
        assert_eq!(
            service.capability_status(ReservedProvider::Anthropic),
            CapabilityStatus::PolicyMismatch,
            "changing epoch duration over committed future capacity must fail closed"
        );

        drop(service);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn generation_lowering_reconciles_seeded_future_days_and_degrades_below_commitment() {
        let directory = temp_dir();
        let now = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        service
            .create_booking(
                create_command_at(
                    "2026-08-11T00:00:00Z",
                    3_000,
                    1,
                    1,
                    "future-day-safe-lowering",
                ),
                now,
            )
            .unwrap();
        drop(service);

        let mut lowered = test_policy();
        lowered.anthropic.generation = 2;
        lowered.anthropic.daily_authorized_micros = 5_000;
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            lowered,
            test_credentials(),
            "local-install:test".to_owned(),
            now + 1,
        )
        .unwrap();
        let conn = rusqlite::Connection::open(service.database_path().unwrap()).unwrap();
        let future_day = conn
            .query_row(
                "SELECT authorized_micros,unbooked_available_micros
                 FROM reserved_pool_days WHERE pool_id=?1 AND day_key='2026-08-11'",
                rusqlite::params![super::super::config::RESERVED_ANTHROPIC_POOL_ID],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap();
        assert_eq!(
            future_day,
            (5_000, 2_000),
            "generation lowering left future-day authorization at the old ceiling"
        );
        let projected_available = conn
            .query_row(
                "SELECT unbooked_available_micros FROM capacity_burn_buckets
                 WHERE pool_id=?1 AND day_key='2026-08-11'
                 ORDER BY bucket_start_ms DESC LIMIT 1",
                rusqlite::params![super::super::config::RESERVED_ANTHROPIC_POOL_ID],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(
            projected_available, 2_000,
            "future-day materialized availability diverged from authority lowering"
        );
        drop((conn, service));
        std::fs::remove_dir_all(directory).unwrap();

        let directory = temp_dir();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        service
            .create_booking(
                create_command_at(
                    "2026-08-11T00:00:00Z",
                    8_000,
                    1,
                    1,
                    "future-day-unsafe-lowering",
                ),
                now,
            )
            .unwrap();
        drop(service);
        let mut below_committed = test_policy();
        below_committed.anthropic.generation = 2;
        below_committed.anthropic.daily_authorized_micros = 5_000;
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            below_committed,
            test_credentials(),
            "local-install:test".to_owned(),
            now + 1,
        )
        .unwrap();
        assert_eq!(
            service.capability_status(ReservedProvider::Anthropic),
            CapabilityStatus::Degraded,
            "a future-day commitment above the new ceiling must fail closed"
        );
        drop(service);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn generation_increase_preserves_current_authority_and_raises_seeded_future_authority() {
        let directory = temp_dir();
        let now = parse_rfc3339_utc_ms("2026-08-10T12:01:00Z").unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        let current = service
            .create_booking(
                create_command_at(
                    "2026-08-10T12:00:00Z",
                    1_000,
                    1,
                    1,
                    "generation-raise-current",
                ),
                now,
            )
            .unwrap();
        let future_epoch = service
            .create_booking(
                create_command_at(
                    "2026-08-10T13:00:00Z",
                    1_000,
                    1,
                    1,
                    "generation-raise-future-epoch",
                ),
                now,
            )
            .unwrap();
        let future_day = service
            .create_booking(
                create_command_at(
                    "2026-08-11T00:00:00Z",
                    3_000,
                    1,
                    1,
                    "generation-raise-future-day",
                ),
                now,
            )
            .unwrap();
        drop(service);

        let mut raised = test_policy();
        raised.anthropic.generation = 2;
        raised.anthropic.daily_authorized_micros = 20_000;
        raised.anthropic.concurrency_slots = 4;
        raised.anthropic.starts_per_epoch = 8;
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            raised,
            test_credentials(),
            "local-install:test".to_owned(),
            now + 1,
        )
        .unwrap();
        let conn = rusqlite::Connection::open(service.database_path().unwrap()).unwrap();
        let day_authority = |day_key: &str| {
            conn.query_row(
                "SELECT authorized_micros,unbooked_available_micros
                 FROM reserved_pool_days WHERE pool_id=?1 AND day_key=?2",
                rusqlite::params![super::super::config::RESERVED_ANTHROPIC_POOL_ID, day_key],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap()
        };
        assert_eq!(
            day_authority("2026-08-10"),
            (10_000, 8_000),
            "a generation increase must not refill the current UTC day"
        );
        assert_eq!(
            day_authority("2026-08-11"),
            (20_000, 17_000),
            "already-seeded future authority must adopt the new generation"
        );

        let epoch_authority = |epoch: &str| {
            let epoch_start = i64::try_from(parse_rfc3339_utc_ms(epoch).unwrap()).unwrap();
            conn.query_row(
                "SELECT slot_ceiling,start_ceiling,booked_slots,booked_starts
                 FROM reserved_pool_epochs WHERE pool_id=?1 AND epoch_start_ms=?2",
                rusqlite::params![
                    super::super::config::RESERVED_ANTHROPIC_POOL_ID,
                    epoch_start
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .unwrap()
        };
        assert_eq!(
            epoch_authority("2026-08-10T12:00:00Z"),
            (2, 4, 1, 1),
            "a generation increase must not refill the active epoch"
        );
        for epoch in ["2026-08-10T13:00:00Z", "2026-08-11T00:00:00Z"] {
            assert_eq!(
                epoch_authority(epoch),
                (4, 8, 1, 1),
                "future epoch {epoch} did not adopt the new generation"
            );
        }

        for booking in [current, future_epoch, future_day] {
            let after = service.get_booking(&booking.booking_id, now + 2).unwrap();
            assert_eq!(after.original_hold_micros, booking.original_hold_micros);
            assert_eq!(after.remaining_micros, booking.remaining_micros);
            assert_eq!(after.concurrency_slots, booking.concurrency_slots);
            assert_eq!(after.starts_reserved, booking.starts_reserved);
        }
        assert!(service.conservation_audit().unwrap().ok);

        drop((conn, service));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn closed_active_booking_cannot_starve_the_expiry_batch() {
        let directory = temp_dir();
        let now = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let dispatch_at = parse_rfc3339_utc_ms("2026-08-10T12:00:00Z").unwrap();
        let end = parse_rfc3339_utc_ms("2026-08-10T13:00:00Z").unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        let mut booking_ids = Vec::new();
        for index in 0..2 {
            let booking = service
                .create_booking(
                    create_command_at(
                        "2026-08-10T12:00:00Z",
                        500,
                        1,
                        1,
                        &format!("expiry-starvation-booking-{index}"),
                    ),
                    now,
                )
                .unwrap();
            let dispatch = match service
                .claim_dispatch(
                    acquire_command(
                        &booking.booking_id,
                        &format!("expiry-starvation-dispatch-{index}"),
                        100,
                    ),
                    dispatch_at + index,
                )
                .unwrap()
            {
                DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
                DispatchAcquireOutcome::Replay(_) => unreachable!(),
            };
            service
                .mark_submitting(&dispatch.dispatch_id, dispatch_at + 2 + index)
                .unwrap();
            booking_ids.push(booking.booking_id);
        }
        assert_eq!(
            service.close_expired_bookings(end, 1).unwrap().epoch_closed,
            1
        );
        assert_eq!(
            service
                .close_expired_bookings(end + 1, 1)
                .unwrap()
                .epoch_closed,
            1,
            "the already-closed active row filled the next bounded batch"
        );
        assert!(booking_ids.into_iter().all(|booking_id| service
            .get_booking(&booking_id, end + 2)
            .unwrap()
            .epoch_closed));

        drop(service);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn bounded_snapshot_emits_each_durable_current_condition_alert() {
        let directory = temp_dir();
        let open_at = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let epoch_start = parse_rfc3339_utc_ms("2026-08-10T12:00:00Z").unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            open_at,
        )
        .unwrap();
        let booking = service
            .create_booking(
                create_command_at(
                    "2026-08-10T12:00:00Z",
                    9_900,
                    1,
                    3,
                    "alert-exhaustion-booking",
                ),
                open_at,
            )
            .unwrap();
        let exhaustion_booking = service
            .create_booking(
                create_command_at("2026-08-10T12:00:00Z", 100, 1, 1, "alert-booking-exhausted"),
                open_at + 1,
            )
            .unwrap();
        let submitting = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "alert-orphan-dispatch", 100),
                epoch_start,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        let exhausted_dispatch = match service
            .claim_dispatch(
                acquire_command(
                    &exhaustion_booking.booking_id,
                    "alert-booking-exhausted-dispatch",
                    100,
                ),
                epoch_start + 1,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        service
            .mark_submitting(&exhausted_dispatch.dispatch_id, epoch_start + 2)
            .unwrap();
        service
            .complete_definitive(
                DefinitiveSettlement {
                    dispatch_id: exhausted_dispatch.dispatch_id,
                    actual_micros: 100,
                    token_spend_json: None,
                },
                epoch_start + 3,
            )
            .unwrap();

        let snapshot = service.snapshot(epoch_start + 60_000, 0, None).unwrap();
        for code in [
            ErrorCode::MoneyUnavailable.as_str(),
            ErrorCode::SlotsUnavailable.as_str(),
            ErrorCode::StartsUnavailable.as_str(),
            ErrorCode::BookingExhausted.as_str(),
            "orphan_hold",
        ] {
            assert!(
                snapshot.alerts.iter().any(|alert| alert.code == code),
                "missing bounded current-condition alert {code}: {:?}",
                snapshot.alerts
            );
        }

        service
            .mark_submitting(&submitting.dispatch_id, epoch_start + 60_001)
            .unwrap();
        drop(service);
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            epoch_start + 60_002,
        )
        .unwrap();
        let recovery = service.recover_restart(epoch_start + 60_003, 20).unwrap();
        assert_eq!(recovery.recovered_submitting, 1);
        let snapshot = service.snapshot(epoch_start + 60_004, 0, None).unwrap();
        for code in [
            "recovered_submitting",
            ErrorCode::AccountingProvisional.as_str(),
        ] {
            assert!(
                snapshot.alerts.iter().any(|alert| alert.code == code),
                "missing recovery alert {code}: {:?}",
                snapshot.alerts
            );
        }

        let integrity = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "alert-integrity-dispatch", 100),
                epoch_start + 60_005,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        service
            .mark_submitting(&integrity.dispatch_id, epoch_start + 60_006)
            .unwrap();
        let outcome = service
            .complete_definitive(
                DefinitiveSettlement {
                    dispatch_id: integrity.dispatch_id,
                    actual_micros: 101,
                    token_spend_json: None,
                },
                epoch_start + 60_007,
            )
            .unwrap();
        assert_eq!(outcome.integrity_error, Some(ErrorCode::ActualExceededHold));
        let snapshot = service.snapshot(epoch_start + 62_007, 0, None).unwrap();
        assert!(snapshot
            .alerts
            .iter()
            .any(|alert| alert.code == ErrorCode::ActualExceededHold.as_str()));

        service
            .close_expired_bookings(epoch_start + 3_600_000, 20)
            .unwrap();
        let snapshot = service.snapshot(epoch_start + 3_602_000, 0, None).unwrap();
        assert!(snapshot
            .alerts
            .iter()
            .any(|alert| alert.code == ErrorCode::BookingExpired.as_str()));

        drop(service);
        std::fs::remove_dir_all(directory).unwrap();

        let degraded_directory = temp_dir();
        let credentials = ReservedCredentials::from_lookup(b"test-install-key", |name| {
            (name == "OPENAI_API_KEY").then_some(OsString::from("openai-test-secret"))
        })
        .unwrap();
        let degraded = ReservedCapacityService::open_with_credentials(
            &degraded_directory,
            test_policy(),
            credentials,
            "local-install:test".to_owned(),
            open_at,
        )
        .unwrap();
        let snapshot = degraded.snapshot(open_at, 0, None).unwrap();
        let anthropic_pool = snapshot
            .pools
            .iter()
            .find(|pool| pool.provider == ReservedProvider::Anthropic)
            .unwrap();
        assert_eq!(anthropic_pool.status, CapabilityStatus::CredentialMissing);
        assert!(snapshot.alerts.iter().any(|alert| {
            alert.code == ErrorCode::CredentialDegraded.as_str()
                && alert.pool_id.as_deref() == Some(anthropic_pool.pool_id.as_str())
        }));
        assert!(!snapshot
            .alerts
            .iter()
            .any(|alert| alert.code == CapabilityStatus::CredentialMissing.as_str()));

        drop(degraded);
        std::fs::remove_dir_all(degraded_directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn restart_recovery_is_conservative_and_audit_detector_can_go_red() {
        let directory = temp_dir();
        let now = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let dispatch_at = parse_rfc3339_utc_ms("2026-08-10T12:00:00Z").unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        let booking = service
            .create_booking(create_command(1_000, "booking-key-0002"), now)
            .unwrap();
        let acquired = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "dispatch-key-002", 100),
                dispatch_at,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        let submitting = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "dispatch-key-003", 150),
                dispatch_at + 1,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        service
            .mark_submitting(&submitting.dispatch_id, dispatch_at + 2)
            .unwrap();
        let db_path = service.database_path().unwrap();
        drop((service, acquired));

        let reopened = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            dispatch_at + 3,
        )
        .unwrap();
        let recovery = reopened.recover_restart(dispatch_at + 4, 10).unwrap();
        assert_eq!(recovery.recovered_acquired, 1);
        assert_eq!(recovery.recovered_submitting, 1);
        assert!(reopened.conservation_audit().unwrap().ok);
        reopened.snapshot(dispatch_at + 4, 0, None).unwrap();

        let sabotage = rusqlite::Connection::open(&db_path).unwrap();
        sabotage
            .execute(
                "UPDATE reserved_pool_days
                 SET authorized_micros=authorized_micros+1
                 WHERE pool_id=?1",
                rusqlite::params![super::super::config::RESERVED_ANTHROPIC_POOL_ID],
            )
            .unwrap();
        assert!(!reopened.conservation_audit().unwrap().ok);
        assert_eq!(
            reopened.capability_status(ReservedProvider::Anthropic),
            CapabilityStatus::StoreUnavailable,
            "a failed conservation audit must latch admission unavailable"
        );
        assert_eq!(
            reopened.snapshot(now + 5, 0, None).unwrap_err().code,
            ErrorCode::StoreUnavailable,
            "a pre-latch snapshot cache must not hide authority failure"
        );
        assert_eq!(
            reopened
                .create_booking(
                    create_command(100, "booking-after-red-audit"),
                    dispatch_at + 5,
                )
                .unwrap_err()
                .code,
            ErrorCode::StoreUnavailable,
            "a later successful-looking transaction must not clear the audit latch"
        );

        drop((sabotage, reopened));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn conservation_audit_detects_missing_usage_evidence_and_foreign_key_orphans() {
        let now = parse_rfc3339_utc_ms("2026-08-10T11:59:00Z").unwrap();
        let dispatch_at = parse_rfc3339_utc_ms("2026-08-10T12:00:00Z").unwrap();
        let directory = temp_dir();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        let booking = service
            .create_booking(create_command(1_000, "audit-usage-booking"), now)
            .unwrap();
        let dispatch = match service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "audit-usage-dispatch", 100),
                dispatch_at,
            )
            .unwrap()
        {
            DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
            DispatchAcquireOutcome::Replay(_) => unreachable!(),
        };
        service
            .mark_submitting(&dispatch.dispatch_id, dispatch_at + 1)
            .unwrap();
        service
            .complete_definitive(
                DefinitiveSettlement {
                    dispatch_id: dispatch.dispatch_id.clone(),
                    actual_micros: 50,
                    token_spend_json: None,
                },
                dispatch_at + 2,
            )
            .unwrap();
        let sabotage = rusqlite::Connection::open(service.database_path().unwrap()).unwrap();
        sabotage
            .execute(
                "DELETE FROM capacity_usage_entries WHERE dispatch_id=?1",
                rusqlite::params![dispatch.dispatch_id],
            )
            .unwrap();
        let report = service.conservation_audit().unwrap();
        assert!(report
            .violations
            .iter()
            .any(|violation| violation.scope == "usage_entries"));
        drop((sabotage, service));
        std::fs::remove_dir_all(directory).unwrap();

        let directory = temp_dir();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:test".to_owned(),
            now,
        )
        .unwrap();
        let booking = service
            .create_booking(create_command(1_000, "audit-orphan-booking"), now)
            .unwrap();
        service
            .claim_dispatch(
                acquire_command(&booking.booking_id, "audit-orphan-dispatch", 100),
                dispatch_at,
            )
            .unwrap();
        let sabotage = rusqlite::Connection::open(service.database_path().unwrap()).unwrap();
        assert!(sabotage.is_autocommit());
        sabotage.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        sabotage
            .execute(
                "DELETE FROM capacity_bookings WHERE booking_id=?1",
                rusqlite::params![booking.booking_id],
            )
            .unwrap();
        assert!(
            sabotage.is_autocommit(),
            "foreign-key sabotage must not leave an open transaction"
        );
        sabotage.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        let foreign_keys: i64 = sabotage
            .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(foreign_keys, 1, "foreign-key enforcement must be restored");
        let report = service.conservation_audit().unwrap();
        assert!(report
            .violations
            .iter()
            .any(|violation| violation.scope == "foreign_key"));

        drop((sabotage, service));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
