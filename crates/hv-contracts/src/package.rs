//! Package identities: the [`PackageId`] a manifest declares, and the
//! [`RunPin`], the one identity of what a run pins (AR-3, one definition per
//! authority type).
//!
//! A [`RunPin`] names one package generation for one run: the run, as Work
//! names it, the package, and the generation's package revision digest. It
//! is keyed by the run, not by an attempt, and it covers every attempt of
//! the run (architecture lock, plugins Q4; the R5 run-attempt grain).
//! [`RunPin::covers`] answers for each [`RunAttemptId`].
//!
//! # The source fact and its projection
//!
//! The source fact is Rocket!'s journal record `AdoptionRecorded`: one fact
//! per adoption of a dependency-closed revision vector (RKT-PL-8). It
//! carries the transition id, every pin of the vector as a `RunPin`, the run
//! attempt, the settled boundary and the publication receipt. The engine
//! journal is the source for every engine-driven run, interactive or
//! `hyper exec`. A Work-only job adopts nothing, so it has no pin. The record
//! was agreed with Rocket! and the service for the capability qualification
//! contract (hypervibe #511); the engine does not record it yet, and its
//! type will be the engine's, not this crate's.
//!
//! The registry's `registry.adoptions` family is a projection of that fact:
//! one row per pin, keyed by the `RunPin`, derived through hv-agent's outbox
//! and idempotent by the transition id and the package. A row is the same
//! pin, never a second one. Nothing records a pin that no adoption fact
//! holds.
//!
//! This module holds only the identity. The pure state machine around a pin
//! (switching, finishing, the attempt rule and revocations, PLG-FR-15)
//! belongs to the lifecycle in `hv-extension-sdk`, which carries this
//! identity.

use std::fmt;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};

use crate::ident::{BoundError, Digest, Id};
use crate::ports::work::RunAttemptId;

/// Why a text is not a [`PackageId`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PackageIdError {
    /// The text is not a bounded identifier: empty, longer than
    /// [`crate::ident::ID_MAX_BYTES`], or outside the token alphabet.
    #[error("package id: {0}")]
    Bound(BoundError),
    /// The text is not reverse-domain: two or more segments joined by `.`,
    /// each a lowercase letter followed by lowercase letters, digits or `-`.
    #[error("package id: not reverse-domain lowercase segments, such as ai.beyondwork")]
    NotReverseDomain,
}

/// A package id: the manifest's `id`, reverse-domain and lowercase, such as
/// `ai.beyondwork` or `hypervibe.bazel-recipes`.
///
/// It follows the `package_id` pattern of `hypervibe.extension/1`,
/// `^[a-z][a-z0-9-]*(\.[a-z][a-z0-9-]*)+$`, and it is a bounded [`Id`] of at
/// most [`crate::ident::ID_MAX_BYTES`] bytes. Construction and decoding
/// refuse anything else. It names a package across all its versions; a
/// [`RunPin`] adds the generation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageId(Id);

impl PackageId {
    /// Validate and wrap `value`.
    pub fn new(value: &str) -> Result<Self, PackageIdError> {
        Self::from_id(Id::new(value).map_err(PackageIdError::Bound)?)
    }

    /// Check that an identifier is reverse-domain and wrap it.
    pub fn from_id(id: Id) -> Result<Self, PackageIdError> {
        let reverse_domain =
            id.as_str().split('.').count() >= 2 && id.as_str().split('.').all(is_package_segment);
        if reverse_domain {
            Ok(Self(id))
        } else {
            Err(PackageIdError::NotReverseDomain)
        }
    }

    /// The validated text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The package id as a bounded identifier.
    pub fn as_id(&self) -> &Id {
        &self.0
    }
}

/// One segment of a package id: a lowercase letter, then lowercase letters,
/// digits or `-`.
fn is_package_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

impl fmt::Display for PackageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for PackageId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PackageId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let id = Id::deserialize(deserializer)?;
        Self::from_id(id).map_err(de::Error::custom)
    }
}

/// One package generation that one run pins: the one identity of a pin
/// (AR-3). The module documentation states its source fact and its
/// projection.
///
/// The wire form is `{"run": …, "package": …, "generation": …}`, members
/// in that order, and unknown members are refused. It has no attempt member:
/// a pin covers every attempt of its run. It has no state member either:
/// where a pinned run stands belongs to the lifecycle that holds the pin.
///
/// Pins order by run, then package, then generation, so the pins of one run
/// sort together. A pin can key a row in an ordered or a hashed map.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPin {
    /// The run, as Work names it: the same identity as
    /// [`RunAttemptId::run`], never an attempt.
    pub run: Id,
    /// The package.
    pub package: PackageId,
    /// The generation: the package revision digest that names the one
    /// revision of `package` the run pins. It is not an engine
    /// [`Generation`](crate::ident::Generation), which counts engine
    /// restarts.
    pub generation: Digest,
}

impl RunPin {
    /// The pin of `generation` of `package` for `run`.
    pub fn new(run: Id, package: PackageId, generation: Digest) -> Self {
        Self {
            run,
            package,
            generation,
        }
    }

    /// Whether `attempt` is an attempt of this pin's run. The first attempt
    /// and every retry are covered by the same pin; an attempt of another
    /// run is not.
    pub fn covers(&self, attempt: &RunAttemptId) -> bool {
        attempt.run() == &self.run
    }
}
