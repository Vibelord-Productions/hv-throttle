//! Declared store requirements and their qualification (L16 widened).
//!
//! These values describe an adapter, not a store instance's identity. The
//! store name matches `StateOwner.store` when a release declares that store.
//! Qualification is independent of the adapter's declared failure model.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ident::{BoundedVec, Id, LABEL_MAX_BYTES, LIST_MAX, Name, Token};
use crate::installation::migration::BackupMethod;

use super::{DurabilityCovers, StoreError};

/// The maximum number of external-effect record classes in one profile.
pub const EFFECT_CLASSES_MAX: usize = LIST_MAX;
/// The maximum number of additional settings in one profile.
pub const PROFILE_SETTINGS_MAX: usize = LIST_MAX;
/// A bounded, fully qualified test name, including its test target.
pub type QualificationTest = Token<LABEL_MAX_BYTES>;

/// Required commit synchronization. SQLite uses off, normal, full, or extra;
/// PostgreSQL uses off, local, remote_write, on, or remote_apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncLevel {
    /// No storage synchronization exists (an in-memory store).
    None,
    /// Synchronization is disabled.
    Off,
    /// SQLite NORMAL.
    Normal,
    /// SQLite FULL.
    Full,
    /// SQLite EXTRA.
    Extra,
    /// PostgreSQL local flush without synchronous replication acknowledgment.
    Local,
    /// PostgreSQL waits for synchronous replicas to write.
    RemoteWrite,
    /// PostgreSQL synchronous_commit=on.
    On,
    /// PostgreSQL waits for synchronous replicas to apply.
    RemoteApply,
    /// No requirement has been established.
    Unknown,
}

/// How the adapter obtains a backup, in the migration contract's method
/// vocabulary ([`BackupMethod`]). A method does not qualify storage loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupSupport {
    /// No backup method exists.
    None,
    /// The adapter takes its copy by this method. The owner's restore check
    /// runs on every copy and is reported in the copy's backup evidence.
    Method(BackupMethod),
    /// The deployment or owner has not established the method.
    Unknown,
}

/// Evidence for one loss class. Unqualified never means a tested guarantee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CoverQualification {
    /// A named test proves this cover.
    Qualified {
        /// The test target and test name.
        test: QualificationTest,
    },
    /// No qualifying test exists.
    Unqualified,
}

impl fmt::Display for CoverQualification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Qualified { test } => write!(f, "qualified ({test})"),
            Self::Unqualified => f.write_str("unqualified"),
        }
    }
}

/// Declared covers with a separate qualification for every loss class.
/// The booleans preserve the witness contract; receipts print qualifications.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedCovers {
    /// The adapter's declared failure model, not measured evidence.
    pub covers: DurabilityCovers,
    /// Evidence for loss of the writing process.
    pub process_loss: CoverQualification,
    /// Evidence for loss of host power.
    pub power_loss: CoverQualification,
    /// Evidence for loss of the storage device.
    pub storage_loss: CoverQualification,
}

/// When an external-effect record reaches its store's commit point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitBeforeEffect {
    /// A fallible commit completes before the external effect starts.
    Committed,
    /// The writer runs after or independently of the external effect.
    WriteBehind,
    /// The record exists only in memory.
    Memory,
    /// The ordering has not been established.
    Unknown,
}

/// One class of records that admits or records an external effect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectClassProfile {
    /// The stable record class, normally its collection name.
    pub class: Id,
    /// The relationship between its commit and the external effect.
    pub commit_before_effect: CommitBeforeEffect,
}

/// Settings that the SQL adapters verify when opening a writing connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreSetting {
    /// SQLite PRAGMA synchronous.
    Synchronous,
    /// SQLite PRAGMA journal_mode.
    JournalMode,
    /// SQLite PRAGMA fullfsync (effective on macOS).
    Fullfsync,
    /// SQLite PRAGMA checkpoint_fullfsync (effective on macOS).
    CheckpointFullfsync,
    /// SQLite PRAGMA foreign_keys.
    ForeignKeys,
    /// PostgreSQL synchronous_commit.
    SynchronousCommit,
    /// PostgreSQL fsync.
    Fsync,
    /// PostgreSQL full_page_writes.
    FullPageWrites,
}

impl fmt::Display for StoreSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Synchronous => "synchronous",
            Self::JournalMode => "journal_mode",
            Self::Fullfsync => "fullfsync",
            Self::CheckpointFullfsync => "checkpoint_fullfsync",
            Self::ForeignKeys => "foreign_keys",
            Self::SynchronousCommit => "synchronous_commit",
            Self::Fsync => "fsync",
            Self::FullPageWrites => "full_page_writes",
        })
    }
}

/// An additional setting enforced at open, beside the synchronous level.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSetting {
    /// The setting to read back.
    pub setting: StoreSetting,
    /// The required value in the adapter's spelling.
    pub required: Name,
}

/// An adapter's requirements, backup method, evidence, and effect ordering.
/// All fields are required; null is refused. Unknown values are explicit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurabilityProfile {
    /// The migration contract's store name, when that contract exists.
    pub store: Id,
    /// The synchronous level required at open.
    pub synchronous: SyncLevel,
    /// The backup method, independently of storage-loss qualification.
    pub backup: BackupSupport,
    /// Declared covers and their qualification.
    pub covers: QualifiedCovers,
    /// Each external-effect record class served by this adapter.
    pub effects: BoundedVec<EffectClassProfile, EFFECT_CLASSES_MAX>,
    /// Additional settings required at open. Synchronization belongs only
    /// to `synchronous`, never to this list.
    #[serde(deserialize_with = "deserialize_profile_settings")]
    pub settings: BoundedVec<ProfileSetting, PROFILE_SETTINGS_MAX>,
}

fn deserialize_profile_settings<'de, D>(
    deserializer: D,
) -> Result<BoundedVec<ProfileSetting, PROFILE_SETTINGS_MAX>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let settings = BoundedVec::<ProfileSetting, PROFILE_SETTINGS_MAX>::deserialize(deserializer)?;
    if settings.iter().any(|setting| {
        matches!(
            setting.setting,
            StoreSetting::Synchronous | StoreSetting::SynchronousCommit
        )
    }) {
        return Err(serde::de::Error::custom(
            "synchronization belongs only to the synchronous field",
        ));
    }
    Ok(settings)
}

impl DurabilityProfile {
    /// Print a receipt with qualification words and migration registration.
    /// Missing registration is informational and never refuses a profile.
    pub fn report(&self, state_owners: &[crate::installation::StateOwner]) -> String {
        let migration = if state_owners
            .iter()
            .any(|owner| owner.store == self.store.as_str())
        {
            "migration contract declared"
        } else {
            "no migration contract yet"
        };
        format!("{self}\n{migration}")
    }
}

impl fmt::Display for DurabilityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "store: {}", self.store)?;
        writeln!(f, "synchronous: {}", self.synchronous)?;
        writeln!(f, "backup: {}", self.backup)?;
        writeln!(f, "process_loss: {}", self.covers.process_loss)?;
        writeln!(f, "power_loss: {}", self.covers.power_loss)?;
        write!(f, "storage_loss: {}", self.covers.storage_loss)?;
        for setting in self.settings.iter() {
            write!(f, "\n{}: {}", setting.setting, setting.required)?;
        }
        for effect in self.effects.iter() {
            write!(f, "\n{}: {}", effect.class, effect.commit_before_effect)?;
        }
        Ok(())
    }
}

impl fmt::Display for SyncLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Off => "off",
            Self::Normal => "normal",
            Self::Full => "full",
            Self::Extra => "extra",
            Self::Local => "local",
            Self::RemoteWrite => "remote_write",
            Self::On => "on",
            Self::RemoteApply => "remote_apply",
            Self::Unknown => "unknown",
        })
    }
}

impl fmt::Display for BackupSupport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Method(BackupMethod::FileCopyAfterTruncate { .. }) => "file-copy-after-truncate",
            Self::Method(BackupMethod::SqliteBackupApi {}) => "sqlite-backup-api",
            Self::Method(BackupMethod::PgDump {}) => "pg-dump",
            Self::Method(BackupMethod::ProviderSnapshot {}) => "provider-snapshot",
            Self::Unknown => "unknown",
        })
    }
}

impl fmt::Display for CommitBeforeEffect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Committed => "committed",
            Self::WriteBehind => "write_behind",
            Self::Memory => "memory",
            Self::Unknown => "unknown",
        })
    }
}

/// Check release registrations in one direction: every owner needs a profile.
/// Profiles without an owner remain usable and report that registration is absent.
pub fn check_state_owner_profiles(
    state_owners: &[crate::installation::StateOwner],
    profiles: &[DurabilityProfile],
) -> Result<(), Vec<String>> {
    let missing: Vec<_> = state_owners
        .iter()
        .filter(|owner| {
            !profiles
                .iter()
                .any(|profile| profile.store.as_str() == owner.store)
        })
        .map(|owner| owner.store.clone())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// Construct a bounded typed refusal without copying arbitrary connection text.
pub fn below_profile(setting: StoreSetting, required: &str, found: &str) -> StoreError {
    StoreError::BelowProfile {
        setting,
        required: profile_value_name(required),
        found: profile_value_name(found),
    }
}

/// Keep profile values within the Name grammar without retaining arbitrary text.
fn profile_value_name(value: &str) -> Name {
    Name::new(value).unwrap_or_else(|_| Name::new("unknown").expect("a token"))
}
