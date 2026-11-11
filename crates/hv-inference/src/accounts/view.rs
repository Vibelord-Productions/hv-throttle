//! Immutable routing snapshots, published through `Arc` by the future writer.

use std::sync::Arc;

use crate::admission::owner::core::{AccountRef, ModelFamily, Tick};

/// Custody-issued lookup identity only; it is never credential material or dispatch authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialHandle(pub u64);

/// One observed quota window; unknown remaining capacity stays unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaWindow {
    /// End of the observed window in the owner's monotonic time domain.
    pub resets_at: Tick,
    /// Remaining capacity in the provider's normalized units, when known.
    pub remaining: Option<u64>,
}

/// One account's routing facts; no credential value or authoritative money balance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountView {
    /// Opaque physical-account reference.
    pub account: AccountRef,
    /// Identity to resolve within credential custody at dispatch time.
    pub credential: CredentialHandle,
    /// Eligible families, never inferred from a prompt.
    pub families: Arc<[ModelFamily]>,
    /// Account cooldown; absence means no published cooldown.
    pub cooldown_until: Option<Tick>,
    /// Family-specific cooldowns; account eligibility also applies.
    pub family_cooldowns: Arc<[(ModelFamily, Tick)]>,
    /// Quota observations for routing, never budget authorization.
    pub quota_windows: Arc<[QuotaWindow]>,
}

/// One immutable published revision; readers clone its `Arc` and take no store lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountsView {
    /// Writer-assigned revision, increasing when routing facts change.
    pub revision: u64,
    /// Snapshot rows with unique account references.
    pub accounts: Arc<[AccountView]>,
}
