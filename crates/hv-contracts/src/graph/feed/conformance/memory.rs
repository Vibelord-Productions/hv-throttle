use std::cell::{Cell, RefCell};

use super::{Harness, encode};
use crate::graph::fact::{
    AccessDomain, DomainScope, FactIds, FactPayload, GraphFact, ResourceGenerationPayload,
    Sequence, Subject, fact_id,
};
use crate::graph::feed::{FactFeed, FeedError, SnapshotCursor, SnapshotPage};
use crate::graph::spelling::CanonicalSubject;
=======
use crate::graph::spelling::principal_spelling;
use crate::graph::vocab::{FactKind, GRAPH_VOCAB_REVISION, RecordFamily};
use crate::ident::{BoundedVec, Id};
use crate::identity::{PrincipalKind, PrincipalRef};
use crate::ports::store::{
    Generation, OUTBOX_PAGE_MAX_FACTS, OutboxCursor, OutboxFact, OutboxPage, OwnerEpoch, Revision,
    StoreError, StoreId, StoreIdentity,
};

// These are reference-harness bounds, not production retention policy.
const MAX_FACTS: usize = 128;

struct Snapshot {
    serial: u64,
    facts: Vec<OutboxFact>,
    resume_after: OutboxCursor,
    store: StoreIdentity,
}

/// A bounded, pure in-memory feed and producer harness. No persistence is
/// claimed. It retains up to 128 distinct facts and one frozen snapshot.
/// Starting another snapshot releases the previous read point. A restore
/// preserves records and fact-id receipts but clears the tail and snapshot.
pub struct MemFactFeed {
    store: StoreIdentity,
    head: u64,
    floor: u64,
    outbox: Vec<OutboxFact>,
    // All immutable observations and only the latest revision of each record.
    records: Vec<GraphFact>,
    // Idempotency receipts survive tail pruning and restore.
    committed: Vec<GraphFact>,
    snapshot_serial: Cell<u64>,
    snapshot: RefCell<Option<Snapshot>>,
}

impl Default for MemFactFeed {
    fn default() -> Self {
        Self::new(StoreId::new("fact-feed-reference").expect("reference store id"))
    }
}

impl MemFactFeed {
    /// Create an empty feed with the given stable store identity.
    pub fn new(store_id: StoreId) -> Self {
        Self {
            store: StoreIdentity {
                store_id,
                incarnation: Generation::FIRST,
                owner_epoch: OwnerEpoch::FIRST,
            },
            head: 0,
            floor: 0,
            outbox: Vec::new(),
            records: Vec::new(),
            committed: Vec::new(),
            snapshot_serial: Cell::new(0),
            snapshot: RefCell::new(None),
        }
    }

    fn cursor(&self, position: u64) -> OutboxCursor {
        OutboxCursor::new(&format!(
            "{}:{}:{position}",
            self.store.store_id, self.store.incarnation.0
        ))
        .expect("bounded reference cursor")
    }

    fn position(&self, cursor: &OutboxCursor) -> Option<u64> {
        let (prefix, position) = cursor.as_str().rsplit_once(':')?;
        let (store, incarnation) = prefix.rsplit_once(':')?;
        if store != self.store.store_id.as_str()
            || incarnation.parse::<u64>().ok()? != self.store.incarnation.0
        {
            return None;
        }
        let position = position.parse::<u64>().ok()?;
        (self.cursor(position) == *cursor).then_some(position)
    }

    fn check_limit(limit: u32) -> Result<usize, FeedError> {
        if limit == 0 || u64::from(limit) > OUTBOX_PAGE_MAX_FACTS as u64 {
            return Err(FeedError::InvalidLimit { limit });
        }
        Ok(limit as usize)
    }

    fn snapshot_cursor(&self, serial: u64, position: usize) -> SnapshotCursor {
        SnapshotCursor::new(&format!(
            "{}:{}:{serial}:{position}",
            self.store.store_id, self.store.incarnation.0
        ))
        .expect("bounded reference snapshot cursor")
    }
}

impl FactFeed for MemFactFeed {
    fn read(&self, after: Option<&OutboxCursor>, limit: u32) -> Result<OutboxPage, FeedError> {
        let limit = Self::check_limit(limit)?;
        let position = after.map_or(Some(self.floor), |cursor| self.position(cursor));
        let resync_required =
            position.is_none_or(|position| position < self.floor || position > self.head);
        let facts = if resync_required {
            Vec::new()
        } else {
            self.outbox
                .iter()
                .filter(|fact| fact.commit.0 > position.expect("checked position"))
                .take(limit)
                .cloned()
                .collect::<Vec<_>>()
        };
        let next = if resync_required {
            self.cursor(self.floor)
        } else {
            facts
                .last()
                .map(|fact| fact.cursor.clone())
                .unwrap_or_else(|| self.cursor(position.expect("checked position")))
        };
        Ok(OutboxPage {
            facts: BoundedVec::new(facts).expect("page is limited"),
            next,
            head: self.cursor(self.head),
            store: self.store.clone(),
            resync_required,
        })
    }

    fn snapshot(
        &self,
        after: Option<&SnapshotCursor>,
        limit: u32,
    ) -> Result<SnapshotPage, FeedError> {
        let limit = Self::check_limit(limit)?;
        let mut held = self.snapshot.borrow_mut();
        let position = if let Some(cursor) = after {
            let snapshot = held.as_ref().ok_or(FeedError::SnapshotRestart)?;
            let position = cursor
                .as_str()
                .rsplit_once(':')
                .and_then(|(_, position)| position.parse::<usize>().ok())
                .ok_or(FeedError::SnapshotRestart)?;
            if position >= snapshot.facts.len()
                || self.snapshot_cursor(snapshot.serial, position) != *cursor
            {
                return Err(FeedError::SnapshotRestart);
            }
            position
        } else {
            let serial = self
                .snapshot_serial
                .get()
                .checked_add(1)
                .ok_or(FeedError::SnapshotRestart)?;
            self.snapshot_serial.set(serial);
            let resume_after = self.cursor(self.head);
            let facts = self
                .records
                .iter()
                .map(|fact| OutboxFact {
                    fact_id: fact.fact_id.clone(),
                    cursor: resume_after.clone(),
                    commit: Revision(self.head),
                    body: encode(fact).expect("committed checked fact"),
                })
                .collect();
            *held = Some(Snapshot {
                serial,
                facts,
                resume_after,
                store: self.store.clone(),
            });
            0
        };
        let snapshot = held.as_ref().expect("snapshot initialized");
        let end = position.saturating_add(limit).min(snapshot.facts.len());
        let complete = end == snapshot.facts.len();
        Ok(SnapshotPage {
            facts: BoundedVec::new(snapshot.facts[position..end].to_vec())
                .expect("page is limited"),
            next: (!complete).then(|| self.snapshot_cursor(snapshot.serial, end)),
            complete,
            resume_after: snapshot.resume_after.clone(),
            store: snapshot.store.clone(),
        })
    }
}

impl Harness for MemFactFeed {
    type Feed = Self;

    fn feed(&self) -> &Self {
        self
    }

    fn fixture(&self, record: u32, sequence: Sequence) -> GraphFact {
        // A principal subject is keyed by its PrincipalRef: its id is the
        // canonical spelling (C4), never a free-form record name.
        let (kind, family, payload, ids, subject_id) = match sequence {
            Sequence::Revision(_) => {
                let principal = PrincipalRef::new(
                    PrincipalKind::Person,
                    &format!("person-{record}"),
                    "conformance",
                )
                .expect("fixture principal");
                let spelling = principal
                    .canonical_subject()
                    .expect("a short principal spelling")
                    .as_str()
                    .to_owned();
                (
                    FactKind::PrincipalUpdated,
                    RecordFamily::Principal,
                    FactPayload::None {},
                    FactIds {
                        principal: Some(principal),
                        ..FactIds::default()
                    },
                    spelling,
                )
            }
            Sequence::Occurrence(occurrence) => (
                FactKind::ResourceGenerationObserved,
                RecordFamily::ResourceGeneration,
                FactPayload::ResourceGeneration(ResourceGenerationPayload {
                    observed: crate::ident::Generation(occurrence),
                    desired: None,
                }),
                FactIds::default(),
                format!("record-{record}"),
            ),
        };
        let subject = Subject::new(family, &subject_id).expect("fixture subject");
        GraphFact {
            vocab: GRAPH_VOCAB_REVISION,
            kind,
            fact_id: fact_id(kind, &subject, sequence),
            subject,
            sequence,
            refs: BoundedVec::default(),
            ids,
            source_at_unix_ms: 1,
            domain: AccessDomain {
                scope: DomainScope::Personal,
                id: Id::new("conformance").expect("fixture domain"),
            },
            payload,
        }
    }

    fn append(&mut self, fact: &GraphFact) -> Result<(), StoreError> {
        let body = encode(fact).map_err(|error| StoreError::Invalid {
            reason: error.to_string(),
        })?;
        if let Some(previous) = self
            .committed
            .iter()
            .find(|previous| previous.fact_id == fact.fact_id)
        {
            return if previous == fact {
                Ok(())
            } else {
                Err(StoreError::FactConflict {
                    fact_id: fact.fact_id.clone(),
                })
            };
        }
        if !fact.validate().is_valid() {
            return Err(StoreError::Invalid {
                reason: "fact does not satisfy its vocabulary".into(),
            });
        }
        if self.committed.len() == MAX_FACTS {
            return Err(StoreError::too_large(
                "reference.fact_count",
                MAX_FACTS,
                MAX_FACTS + 1,
            ));
        }
        let previous = self.records.iter().position(|previous| {
            previous.subject == fact.subject && matches!(previous.sequence, Sequence::Revision(_))
        });
        if let (Sequence::Revision(revision), Some(index)) = (fact.sequence, previous) {
            if let Sequence::Revision(current) = self.records[index].sequence
                && revision <= current
            {
                return Err(StoreError::Invalid {
                    reason: "record revision must increase".into(),
                });
            }
            self.records[index] = fact.clone();
        } else {
            self.records.push(fact.clone());
        }
        self.head += 1;
        self.outbox.push(OutboxFact {
            fact_id: fact.fact_id.clone(),
            cursor: self.cursor(self.head),
            commit: Revision(self.head),
            body,
        });
        self.committed.push(fact.clone());
        Ok(())
    }

    fn prune(&mut self, floor: &OutboxCursor) -> Result<(), StoreError> {
        let position = self
            .position(floor)
            .filter(|position| *position >= self.floor && *position <= self.head)
            .ok_or_else(|| StoreError::Invalid {
                reason: "invalid reference retention floor".into(),
            })?;
        self.outbox.retain(|fact| fact.commit.0 > position);
        self.floor = position;
        Ok(())
    }

    fn restore(&mut self) -> Result<(), StoreError> {
        self.store.incarnation = self.store.incarnation.successor();
        self.store.owner_epoch = self.store.owner_epoch.successor();
        self.head = 0;
        self.floor = 0;
        self.outbox.clear();
        *self.snapshot.get_mut() = None;
        Ok(())
    }
}
