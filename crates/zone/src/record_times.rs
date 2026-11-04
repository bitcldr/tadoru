//! What a change does to the time that each record of a zone last changed (ADR-307,
//! `09-authoritative-zones/07-zone-types.md`, "The time a record last changed").
//!
//! A record is its identity: its owner in any case, its type and its canonical data, as
//! [`record_key`] gives it, or an ANAME line by its owner and its target. Its time moves where it
//! is added, where its lifetime changes, and where it is turned off or on. This module says which
//! identities a change sets and which it deletes, with the digest that `state::record_times` keys
//! them by. The times themselves, and their range, are the caller's (`config`).

use std::collections::{HashMap, HashSet};

use dns_proto::{Name, Record, Ttl};

use crate::digest::{ANAME_MARK, write_lowercase};
use crate::journal::{Kind, Transaction};
use crate::{RecordKey, Zone, key_of, record_key};

/// The tag that the digest of an identity starts with. It names the version of the encoding, and
/// the schema version of `record_times.sqlite` names the same version, so a new encoding is a new
/// tag and a new schema (ADR-307 point 3).
pub const RECORD_IDENTITY_TAG: &[u8] = b"tadoru/record-times/1";

/// The digest of the identity of one record: `blake3` over [`RECORD_IDENTITY_TAG`], then the key
/// of the owner, the type and the canonical data, each after its length as four bytes in network
/// order. The type is its two bytes in network order. An ANAME line, which has no type number,
/// takes the reserved type 65535, which no record of a zone has, and its target in canonical form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordIdentity([u8; 32]);

impl RecordIdentity {
    /// The identity of `record`. Its lifetime is no part of it, and neither is the case of its
    /// owner, nor of a name in its data where the type folds it (RFC 4034 section 6.2).
    pub fn of(record: &Record<'_>) -> Self {
        Self::of_key(&record_key(record))
    }

    /// The identity of the ANAME line of `owner` that names `target`.
    pub fn of_aname(owner: &Name<'_>, target: &Name<'_>) -> Self {
        let mut data = Vec::with_capacity(target.wire_len());
        write_lowercase(target, &mut data);
        Self(digest(&key_of(owner), ANAME_MARK, &data))
    }

    pub(crate) fn of_key((owner, rtype, data): &RecordKey) -> Self {
        Self(digest(owner, rtype.value(), data))
    }

    /// The 32 octets of the digest, as `state::record_times` keys a row by them.
    pub const fn octets(self) -> [u8; 32] {
        self.0
    }
}

impl core::fmt::Debug for RecordIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The bytes that the digest of an identity reads.
pub(crate) fn encoded(owner: &[u8], rtype: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(RECORD_IDENTITY_TAG.len() + 14 + owner.len() + data.len());
    bytes.extend_from_slice(RECORD_IDENTITY_TAG);
    for part in [owner, &rtype.to_be_bytes(), data] {
        // A name is 255 bytes at most and data 65535, so a length always fits four bytes.
        let length = u32::try_from(part.len()).unwrap_or(u32::MAX);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes
}

fn digest(owner: &[u8], rtype: u16, data: &[u8]) -> [u8; 32] {
    *blake3::hash(&encoded(owner, rtype, data)).as_bytes()
}

/// A row that a change sets: the identity, and the lifetime and the off flag that it has after the
/// change. The time is the caller's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordTimesSet {
    pub identity: RecordIdentity,
    pub ttl: Ttl,
    pub off: bool,
}

/// What a change does to the rows of a zone: the identities whose time it moves, and those that it
/// removes. Built by [`RecordTimesChange::new`], so each list is sorted by identity, holds each
/// identity once, and no identity is in both.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordTimesChange {
    set: Vec<RecordTimesSet>,
    deleted: Vec<RecordIdentity>,
}

impl RecordTimesChange {
    /// The change of `set` and `deleted`, each sorted by identity and each identity once. An
    /// identity in both is set: the change leaves its record.
    pub fn new(mut set: Vec<RecordTimesSet>, mut deleted: Vec<RecordIdentity>) -> Self {
        set.sort_unstable_by_key(|set| set.identity);
        set.dedup_by_key(|set| set.identity);
        deleted.sort_unstable();
        deleted.dedup();
        deleted.retain(|identity| {
            set.binary_search_by_key(identity, |set| set.identity)
                .is_err()
        });
        Self { set, deleted }
    }

    /// The identities whose time the change moves, with their lifetime and off flag after it.
    pub fn set(&self) -> &[RecordTimesSet] {
        &self.set
    }

    /// The identities whose records the change removes.
    pub fn deleted(&self) -> &[RecordIdentity] {
        &self.deleted
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.deleted.is_empty()
    }

    /// The change from the state of each identity before to its state after: a lifetime and an
    /// off flag, or absent.
    fn between(
        identities: impl IntoIterator<Item = RecordIdentity>,
        before: &HashMap<RecordIdentity, (Ttl, bool)>,
        after: &HashMap<RecordIdentity, (Ttl, bool)>,
    ) -> Self {
        let (mut set, mut deleted) = (Vec::new(), Vec::new());
        for identity in identities {
            match (before.get(&identity), after.get(&identity)) {
                (Some(was), Some(is)) if was == is => {}
                (_, Some(&(ttl, off))) => set.push(RecordTimesSet { identity, ttl, off }),
                (Some(_), None) => deleted.push(identity),
                (None, None) => {}
            }
        }
        Self::new(set, deleted)
    }
}

/// Why a frame has no rows of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordTimesError {
    /// A thaw or a base: the generation that it belongs to takes one diff of the zone before the
    /// generation and after the frame (ADR-307 Decision 5).
    #[error("a {0} frame changes the times as one diff with its generation")]
    NotAChange(Kind),
}

impl Zone {
    /// What `frame` does to the times of the records, with `self` the zone before it and `after`
    /// the zone that it gave, from the replay or from the change that wrote it. So only a frame
    /// that applied has rows.
    ///
    /// Each identity that the lists of the frame name is judged by its state in the zone before and
    /// in the zone after, never by the store (ADR-307 Decision 5). The rules of the replay decide
    /// that state, in the order of the lists: an add of a record held off changes nothing, and a
    /// removal and an add of one identity give the state of the add. So a refresh alone, or a pair
    /// with the same lifetime and off flag, gives no row; a new lifetime, a turn off and a turn on
    /// set the row; a removal deletes it. A freeze changes no record. A thaw and a base are
    /// [`RecordTimesError::NotAChange`].
    pub fn record_times_change(
        &self,
        after: &Zone,
        frame: &Transaction,
    ) -> Result<RecordTimesChange, RecordTimesError> {
        match frame.kind {
            Kind::Change => {}
            Kind::Freeze => return Ok(RecordTimesChange::default()),
            kind @ (Kind::Thaw | Kind::Base) => return Err(RecordTimesError::NotAChange(kind)),
        }
        let keys: HashSet<RecordKey> = frame
            .removed
            .iter()
            .map(|removed| &removed.record)
            .chain(frame.added.iter().map(|added| &added.record))
            .map(record_key)
            .collect();
        let before = self.states_of(&keys, frame);
        let after_states = after.states_of(&keys, frame);
        Ok(RecordTimesChange::between(
            keys.iter().map(RecordIdentity::of_key),
            &before,
            &after_states,
        ))
    }

    /// What the zone `after` changed in the times of the records, against `self`, as
    /// [`Zone::difference`] compares two versions: every identity whose lifetime or off flag
    /// differs is set, and every identity that `after` does not hold is deleted. Each served
    /// record, each record turned off and each ANAME line counts.
    pub fn record_times_difference(&self, after: &Zone) -> RecordTimesChange {
        let before = self.identity_states();
        let after = after.identity_states();
        RecordTimesChange::between(before.keys().chain(after.keys()).copied(), &before, &after)
    }

    /// The rows of the zone as a whole, as for a zone that is new: every identity set.
    pub fn record_times_whole(&self) -> RecordTimesChange {
        let states = self.identity_states();
        RecordTimesChange::between(states.keys().copied(), &HashMap::new(), &states)
    }

    /// The state of every identity of the zone. An ANAME line has the lifetime of the ANAME set of
    /// its owner, the smallest lifetime of its lines, as the zone keeps it.
    fn identity_states(&self) -> HashMap<RecordIdentity, (Ttl, bool)> {
        let served = self.holds().map(|record| (record, false));
        let off = self.off.iter().map(|record| (record, true));
        let mut states: HashMap<RecordIdentity, (Ttl, bool)> = served
            .chain(off)
            .map(|(record, off)| (RecordIdentity::of(record), (record.ttl, off)))
            .collect();
        for owner in self.anames() {
            for target in owner.targets() {
                states.insert(
                    RecordIdentity::of_aname(owner.name(), target),
                    (owner.ttl(), false),
                );
            }
        }
        states
    }

    /// The state of each identity of `keys` in the zone, read once for each owner that `frame`
    /// names and once over the records turned off, so the work is the records at those owners and
    /// the list of records turned off, not that for each key.
    fn states_of(
        &self,
        keys: &HashSet<RecordKey>,
        frame: &Transaction,
    ) -> HashMap<RecordIdentity, (Ttl, bool)> {
        let mut owners: HashMap<Vec<u8>, &Name<'static>> = HashMap::new();
        for record in frame
            .removed
            .iter()
            .map(|removed| &removed.record)
            .chain(frame.added.iter().map(|added| &added.record))
        {
            owners.entry(key_of(&record.name)).or_insert(&record.name);
        }
        let mut states = HashMap::new();
        for name in owners.values() {
            for record in self.held_at(name) {
                let key = record_key(record);
                if keys.contains(&key) {
                    states.insert(RecordIdentity::of_key(&key), (record.ttl, false));
                }
            }
        }
        for record in &self.off {
            if !owners.contains_key(&key_of(&record.name)) {
                continue;
            }
            let key = record_key(record);
            if keys.contains(&key) {
                states.insert(RecordIdentity::of_key(&key), (record.ttl, true));
            }
        }
        states
    }
}

#[cfg(test)]
mod tests;
