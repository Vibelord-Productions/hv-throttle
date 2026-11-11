//! Record classes for one store writer; no persistence behavior is installed.

/// A record's durability rule; only acknowledged Money or Claim commits permit effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DurabilityClass {
    /// Atomic liability group; FULL commit and acknowledgement precede dispatch.
    Money,
    /// Changed routing state is written behind on the writer tick.
    State,
    /// Batched display projection with no admission or recovery authority.
    Log,
    /// Request identity commits in its own FULL transaction before dispatch.
    Claim,
    /// Schema and commit metadata accompany every commit; not an effect class.
    Meta,
}
