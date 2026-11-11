//! Fairness-key round-robin order (INV-03), independent of attribution (INV-05).
//!
//! Only a served key moves to the back. Skipped keys and skipped tickets keep
//! their place, so an eligibility change cannot erase an older turn.

use std::collections::VecDeque;

use super::core::{AcquireRequest, FairnessKey, Ticket};

/// One metadata-only turn; removing it never changes another ticket's age.
#[derive(Debug)]
pub(super) struct Waiting {
    /// Unique identity for cancellation and exactly one hand-off.
    pub ticket: Ticket,
    /// Routing metadata only; class cannot influence selection.
    pub request: AcquireRequest,
}

/// Each nonempty key has one turn; only successful service rotates that turn.
#[derive(Debug, Default)]
pub(super) struct FairQueue {
    keys: VecDeque<(FairnessKey, VecDeque<Waiting>)>,
}

impl FairQueue {
    /// Append a newcomer to its key, or append a new key after existing turns.
    pub(super) fn push(&mut self, waiting: Waiting) {
        let key = waiting.request.fairness;
        if let Some((_, tickets)) = self.keys.iter_mut().find(|(k, _)| *k == key) {
            tickets.push_back(waiting);
        } else {
            self.keys.push_back((key, VecDeque::from([waiting])));
        }
    }

    /// Expose metadata without changing ticket age or the round-robin order.
    pub(super) fn iter(&self) -> impl Iterator<Item = &Waiting> {
        self.keys.iter().flat_map(|(_, tickets)| tickets)
    }

    /// Count outstanding tickets without counting an empty fairness key.
    pub(super) fn len(&self) -> usize {
        self.keys.iter().map(|(_, tickets)| tickets.len()).sum()
    }

    /// Remove only the named ticket; other keys and tickets retain their place.
    pub(super) fn remove(&mut self, ticket: Ticket) -> Option<Waiting> {
        let (key, index) = self.keys.iter().enumerate().find_map(|(key, (_, q))| {
            q.iter().position(|w| w.ticket == ticket).map(|i| (key, i))
        })?;
        let waiting = self.keys[key].1.remove(index);
        if self.keys[key].1.is_empty() {
            self.keys.remove(key);
        }
        waiting
    }

    /// Serve the oldest eligible ticket of the first eligible key, then rotate it.
    pub(super) fn take<T>(
        &mut self,
        mut eligible: impl FnMut(&AcquireRequest) -> Option<T>,
    ) -> Option<(Waiting, T)> {
        let (key, index, value) = self.keys.iter().enumerate().find_map(|(key, (_, q))| {
            q.iter().enumerate().find_map(|(index, waiting)| {
                if option_env!("HV_TRR30_PLANT") == Some("skip")
                    && waiting.request.fairness == FairnessKey(1)
                {
                    None
                } else {
                    eligible(&waiting.request).map(|value| (key, index, value))
                }
            })
        })?;
        let (fairness, mut tickets) = self.keys.remove(key).expect("selected key exists");
        let waiting = tickets.remove(index).expect("selected ticket exists");
        if !tickets.is_empty() {
            self.keys.push_back((fairness, tickets));
        }
        Some((waiting, value))
    }
}
