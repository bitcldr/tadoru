//! The difference of two versions of a zone: the records that one holds and the other does not, as
//! one difference sequence of RFC 1995 section 4.
//!
//! The walk compares the records of [`Zone::transferable`] owner by owner, by their exact forms:
//! the owner and every name of the data in their case, the class, the type, the lifetime and the
//! data. So a new lifetime, or a new case of a name, is a deletion and an addition, as a transfer
//! keeps the case of a name (RFC 5936 section 3.4). What a transfer leaves out is in no
//! difference: a record turned off, an ANAME and the time of aging of a record.
//!
//! The walk is bounded by `limit`. It charges the octets of each record of the difference, and the
//! octets of the index of the records of one owner while it holds one. It counts first, and keeps
//! the records only where they fit, so a large edit costs the walk up to the bound, and no more.
//! Beside the bound, it holds two buffers that a comparison writes the data of two records into: a
//! fixed 128 KiB at most, whatever the zone, because the data of a record is at most 65,535 octets.
//! A walk of `Owners::Of` also holds the key of each owner that it is given, outside `limit`: at
//! most 254 octets each, so about the octets of the owners given, some 25 MiB for 100,000 owners.
//! The change of a journal command holds those owners already.

use std::cmp::Ordering;
use std::collections::HashMap;

use dns_proto::transfer::{Difference, SequenceError};
use dns_proto::{Name, Record, RecordType};

use crate::{KEY, Zone, key_in, key_of};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod property;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

#[cfg(test)]
thread_local! {
    /// How many compares of owner keys this thread made in walks of `Owners::Of`, the dedup of the
    /// keys and the walk of each key in both passes, so a test counts the work of the owners rather
    /// than timing it.
    pub(crate) static OWNER_WORK: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Count one compare of owner keys, or one key walked, in a test.
fn owner_work() {
    #[cfg(test)]
    OWNER_WORK.with(|count| count.set(count.get() + 1));
}

/// The owners that the two passes of a walk compare.
enum Walked {
    /// Every owner of both versions.
    All,
    /// The keys of the owners of `Owners::Of`, each once, sorted, and the key of the apex last.
    Of(Vec<Vec<u8>>),
}

impl Walked {
    /// The owners of `owners` in a zone at `apex`. The keys of `Owners::Of` are built once, for
    /// both passes: one key for each owner, then a sort and a dedup, so a change of n owners costs
    /// n keys and O(n log n) compares. The first build scanned the owners before each one, and a
    /// change of 1,000 owners cost a million compares under the lock of the applier. The keys are
    /// at most 254 octets each, one for each owner of a change, which holds each of those owners
    /// already, and `limit` does not charge them (see the module).
    fn of(apex: &Name<'_>, owners: Owners<'_>) -> Self {
        let Owners::Of(names) = owners else {
            return Self::All;
        };
        let apex = key_of(apex);
        let mut keys: Vec<Vec<u8>> = names
            .iter()
            .map(key_of)
            .filter(|key| {
                owner_work();
                *key != apex
            })
            .collect();
        keys.sort_unstable_by(|one, other| {
            owner_work();
            one.cmp(other)
        });
        keys.dedup_by(|one, other| {
            owner_work();
            one == other
        });
        keys.push(apex);
        Self::Of(keys)
    }
}

/// The owners that [`Zone::difference`] walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owners<'a> {
    /// Every owner of both versions.
    All,
    /// Only these owners, in any case, and the apex. A record changes nowhere else in a zone that
    /// is not signed. The publish of
    /// a journal command names the owners of the records of its frames: a change of records
    /// moves the records of a zone only at those owners, because the compile of a zone refuses a
    /// record below a cut that is no glue and drops none.
    Of(&'a [Name<'static>]),
}

/// Why [`Zone::difference`] gave no difference. The variants come in the order of the checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DifferenceError {
    /// The two versions have other apexes.
    #[error("the two versions of a zone have other apexes")]
    OtherApex,
    /// One of the versions is stopped, and holds no record, not even its SOA.
    #[error("a version of the zone is stopped, and holds no record")]
    Stopped,
    /// The serial of the version after is not ahead of the serial of this one (RFC 1982).
    #[error("the serial of the version after is not ahead of the version before")]
    NotAhead,
    /// The difference, or the index of the records of one owner beside it, passed the limit of
    /// octets, and the walk stopped there.
    #[error("the difference passed its limit of octets")]
    TooLarge,
    /// `Difference::new` refused the parts. No two versions that compiled reach it: each set of a
    /// zone holds each record once, every record is of class IN and at or below the apex, and no
    /// type of a zone is one that holds no data.
    #[error("the difference breaks a rule of a difference sequence: {0}")]
    Sequence(SequenceError),
}

impl Zone {
    /// The change from this version to `after`, at `owners`, of `limit` octets at most. Where
    /// either version is signed, every owner is compared whatever `owners` names.
    ///
    /// The checks run in this order: the same apex (`OtherApex`), an SOA record in both
    /// (`Stopped`), the serial of `after` ahead of this one (`NotAhead`), the walk within `limit`
    /// (`TooLarge`), and the rules of a difference sequence (`Sequence`).
    ///
    /// `limit` counts the octets of [`Difference::wire_len`]: the two SOA records and each record
    /// of both lists, every name in full. So a difference of exactly `limit` octets is given. The
    /// one exception is an owner whose records differ on both sides in more than 32 places that
    /// no common start or end covers: the walk charges 8 octets for each such record in an index,
    /// before it builds the index and beside each record that it finds there, and gives the charge
    /// back after that owner.
    ///
    /// The walk makes two passes. The first counts the records and their octets and keeps none.
    /// Only where the difference fits does the second keep them, in lists of exactly their counts,
    /// which then sort in place. So a walk that stops with `TooLarge` holds at most one index, and
    /// one that gives a difference holds the difference, the index of one owner, and the check of
    /// [`Difference::new`], which keeps the identity of each record while it runs. Beside those, it
    /// holds two buffers of the longest data that it compared, at most 128 KiB together, which it
    /// does not charge: their size depends on no count of the zone.
    ///
    /// The older and the newer SOA are the SOA records that the two versions send in a transfer,
    /// in the case of their files ([`Zone::transfer_order`]). Each list holds no SOA record and is
    /// in canonical DNS order (RFC 4034 section 6.1), so two walks of one pair give one
    /// difference, whatever the order of the maps of the zones.
    pub fn difference(
        &self,
        after: &Zone,
        owners: Owners<'_>,
        limit: usize,
    ) -> Result<Difference, DifferenceError> {
        if self.apex != after.apex {
            return Err(DifferenceError::OtherApex);
        }
        let (Some(older), Some(newer)) = (self.soa_record(), after.soa_record()) else {
            return Err(DifferenceError::Stopped);
        };
        if !after
            .served_soa()
            .serial
            .is_ahead_of(self.served_soa().serial)
        {
            return Err(DifferenceError::NotAhead);
        }
        let spent = older.wire_len().saturating_add(newer.wire_len());
        if spent > limit {
            return Err(DifferenceError::TooLarge);
        }
        // The first pass counts the records and their octets, and keeps none. Only a difference
        // that fits the limit is walked again, into lists of exactly its counts.
        let owners = match self.compares_whole_with(after) {
            true => Owners::All,
            false => owners,
        };
        let owners = Walked::of(&self.apex, owners);
        let shown = (Shown::of(self), Shown::of(after));
        crate::counts::walked();
        let mut count = Walk::new(limit, spent, None);
        each_owner(shown, &owners, |one, other| count.owner(one, other))?;
        let lists = (
            Vec::with_capacity(count.counts.0),
            Vec::with_capacity(count.counts.1),
        );
        let mut walk = Walk::new(limit, spent, Some(lists));
        walk.left = count.left;
        walk.right = count.right;
        each_owner(shown, &owners, |one, other| walk.owner(one, other))?;
        let (mut deleted, mut added) = walk.lists.unwrap_or_default();
        canonical_sort(&mut deleted, &mut walk.left, &mut walk.right);
        canonical_sort(&mut added, &mut walk.left, &mut walk.right);
        Difference::new(older.clone(), newer.clone(), deleted, added)
            .map_err(DifferenceError::Sequence)
    }

    /// The SOA record that a transfer of the zone sends at both ends: the served SOA of a signed
    /// zone, and else the first SOA that the zone holds at its apex, in the case of its file. `None` for a stopped zone, which holds no
    /// record.
    pub(crate) fn soa_record(&self) -> Option<&Record<'static>> {
        let held = self
            .names
            .get(key_in(&self.apex, &mut [0; KEY]))
            .and_then(|held| held.of(RecordType::SOA).first())?;
        Some(self.signed.as_deref().map_or(held, |signed| &signed.soa))
    }

    /// The records at the owner of `key`, as [`Zone::held_at`] gives them, in the places that the
    /// zone keeps them. With `soa` false, the SOA records of the owner are left out: a difference
    /// holds them apart.
    pub(crate) fn parts_at(&self, key: &[u8], soa: bool) -> Parts<'_> {
        let held = self
            .names
            .get(key)
            .map(|held| held.records.as_slice())
            .unwrap_or_default();
        // The records of a name are sorted by type, so its SOA records are one run.
        let (head, tail) = match soa {
            true => (held, &[][..]),
            false => {
                let soa = RecordType::SOA.value();
                let from = held.partition_point(|record| record.record_type().value() < soa);
                let to = held.partition_point(|record| record.record_type().value() <= soa);
                (
                    held.get(..from).unwrap_or_default(),
                    held.get(to..).unwrap_or_default(),
                )
            }
        };
        let cut = self.cuts.get(key);
        let glue = self.glue.get(key).map(|set| &set[..]);
        Parts([
            head,
            tail,
            cut.map(|cut| cut.ns.as_slice()).unwrap_or_default(),
            cut.map(|cut| cut.ds.as_slice()).unwrap_or_default(),
            glue.unwrap_or_default(),
            &[],
        ])
    }

    /// Whether any record of the zone sits at the owner of `key`.
    fn holds_key(&self, key: &[u8]) -> bool {
        self.names.contains_key(key) || self.cuts.contains_key(key) || self.glue.contains_key(key)
    }
}

/// The records at one owner, in the places that a zone keeps them: its names (in two parts,
/// around the SOA records that a difference leaves out), the NS and the DS set of a cut, and the
/// glue. The last place is for the signatures and keys of a signed zone, which are apart from its
/// names. Read as one sequence, with no copy.
#[derive(Clone, Copy)]
pub(crate) struct Parts<'z>([&'z [Record<'static>]; 6]);

impl<'z> Parts<'z> {
    const EMPTY: Self = Self([&[], &[], &[], &[], &[], &[]]);

    /// These parts with `records` of the overlay of a signed zone.
    pub(crate) fn with_signed(mut self, records: &'z [Record<'static>]) -> Self {
        let [.., last] = &mut self.0;
        *last = records;
        self
    }

    fn len(&self) -> usize {
        self.0.iter().map(|part| part.len()).sum()
    }

    /// The record at `at` of the sequence.
    fn get(&self, mut at: usize) -> Option<&'z Record<'static>> {
        for part in self.0 {
            match part.get(at) {
                Some(record) => return Some(record),
                None => at -= part.len(),
            }
        }
        None
    }

    pub(crate) fn iter(self) -> impl Iterator<Item = &'z Record<'static>> + 'z {
        self.0.into_iter().flatten()
    }
}

/// What a version serves, but its SOA: the records of its source, with those of an overlay.
#[derive(Clone, Copy)]
pub(crate) struct Shown<'z> {
    source: &'z Zone,
    overlay: Option<&'z HashMap<Vec<u8>, Vec<Record<'static>>>>,
}

impl<'z> Shown<'z> {
    pub(crate) fn of(zone: &'z Zone) -> Self {
        Self::new(zone, zone.signed().map(|signed| &signed.owners))
    }

    /// `source` with an overlay that it does not hold itself. The records of one owner can be in
    /// any order there.
    pub(crate) fn new(
        source: &'z Zone,
        overlay: Option<&'z HashMap<Vec<u8>, Vec<Record<'static>>>>,
    ) -> Self {
        Self { source, overlay }
    }

    fn parts_at(self, key: &[u8]) -> Parts<'z> {
        let signed = self.overlay.and_then(|overlay| overlay.get(key));
        self.source
            .parts_at(key, false)
            .with_signed(signed.map(Vec::as_slice).unwrap_or_default())
    }

    /// The key of each owner, once. The names hold no key of a cut or of glue, which the compile
    /// takes out of them, and a cut that names itself as its server is a key of the glue too. An
    /// owner can be in the overlay alone.
    fn keys(self) -> impl Iterator<Item = &'z Vec<u8>> {
        let zone = self.source;
        let glue = zone.glue.keys().filter(|key| !zone.cuts.contains_key(*key));
        let signed = self
            .overlay
            .into_iter()
            .flat_map(HashMap::keys)
            .filter(|key| !zone.holds_key(key));
        zone.names
            .keys()
            .chain(zone.cuts.keys())
            .chain(glue)
            .chain(signed)
    }

    fn holds_key(self, key: &[u8]) -> bool {
        self.source.holds_key(key)
            || self
                .overlay
                .is_some_and(|overlay| overlay.contains_key(key))
    }
}

/// Give `visit` the records of each owner that `owners` names in the two versions, each owner
/// once.
fn each_owner<E>(
    (before, after): (Shown<'_>, Shown<'_>),
    owners: &Walked,
    mut visit: impl FnMut(Parts<'_>, Parts<'_>) -> Result<(), E>,
) -> Result<(), E> {
    match owners {
        Walked::All => {
            for key in before.keys() {
                visit(before.parts_at(key), after.parts_at(key))?;
            }
            for key in after.keys().filter(|key| !before.holds_key(key)) {
                visit(Parts::EMPTY, after.parts_at(key))?;
            }
        }
        Walked::Of(keys) => {
            // Each owner once, compared in any case as the keys of a zone are, the apex last.
            for key in keys {
                owner_work();
                visit(before.parts_at(key), after.parts_at(key))?;
            }
        }
    }
    Ok(())
}

/// Whether two versions serve the same records but the SOA, by their exact forms. The walk ends at
/// the first owner that differs. It asks `stop` before each owner, and `None` says that it stopped.
///
/// The index of one large owner is charged to no limit here: it is 8 octets for each record there.
pub(crate) fn same_records(
    before: Shown<'_>,
    after: Shown<'_>,
    stop: &dyn Fn() -> bool,
) -> Option<bool> {
    let mut walk = Walk::new(usize::MAX, 0, None);
    let ended = each_owner((before, after), &Walked::All, |one, other| {
        if stop() {
            return Err(None);
        }
        match walk.owner(one, other) {
            Ok(()) if walk.counts == (0, 0) => Ok(()),
            _ => Err(Some(false)),
        }
    });
    match ended {
        Ok(()) => Some(true),
        Err(answer) => answer,
    }
}

/// The most records on each side of the middle of one owner that the walk compares with no index.
/// A middle that small costs at most 1,024 comparisons, and an index would cost an allocation.
const SMALL: usize = 32;

/// The state of one pass of a walk: the octets spent, the records found or their counts, and two
/// buffers that a comparison writes the data of two records into, kept for the whole walk. Each
/// buffer grows to the longest data that it held, at most 65,535 octets.
struct Walk {
    limit: usize,
    spent: usize,
    /// The deleted and the added records, in the pass that keeps them. `None` in the pass that
    /// counts them.
    lists: Option<(Vec<Record<'static>>, Vec<Record<'static>>)>,
    /// How many records each list holds, or will.
    counts: (usize, usize),
    /// The octets of the index of the owner that the walk compares now, which every record that it
    /// finds there is charged beside.
    held: usize,
    left: Vec<u8>,
    right: Vec<u8>,
}

impl Walk {
    fn new(
        limit: usize,
        spent: usize,
        lists: Option<(Vec<Record<'static>>, Vec<Record<'static>>)>,
    ) -> Self {
        Self {
            limit,
            spent,
            lists,
            counts: (0, 0),
            held: 0,
            left: Vec::new(),
            right: Vec::new(),
        }
    }

    /// Compare the records of one owner in the two versions.
    ///
    /// The records that both start with, and both end with, in one exact form are the same, and
    /// cost no allocation: one change in a large set leaves a middle of one record. Where one side
    /// of the middle is empty, the other side is wholly added or deleted. Where both sides are
    /// small, each record is looked for on the other side. Else the middle of each side goes into
    /// an index, charged first, sorted by exact form and merged.
    fn owner(&mut self, before: Parts<'_>, after: Parts<'_>) -> Result<(), DifferenceError> {
        let (mut from, mut to_before, mut to_after) = (0, before.len(), after.len());
        while from < to_before && from < to_after {
            match (before.get(from), after.get(from)) {
                (Some(one), Some(other)) if self.same(one, other) => from += 1,
                _ => break,
            }
        }
        while to_before > from && to_after > from {
            match (before.get(to_before - 1), after.get(to_after - 1)) {
                (Some(one), Some(other)) if self.same(one, other) => {
                    to_before -= 1;
                    to_after -= 1;
                }
                _ => break,
            }
        }
        let mut deleted = (from..to_before).filter_map(|at| before.get(at));
        let mut added = (from..to_after).filter_map(|at| after.get(at));
        if to_before == from {
            return added.try_for_each(|record| self.push(record, Side::Added));
        }
        if to_after == from {
            return deleted.try_for_each(|record| self.push(record, Side::Deleted));
        }
        if to_before - from <= SMALL && to_after - from <= SMALL {
            // Few records on each side: each is looked for on the other side, with no index.
            for at in from..to_before {
                let Some(record) = before.get(at) else {
                    continue;
                };
                let kept = (from..to_after)
                    .filter_map(|other| after.get(other))
                    .any(|other| self.same(record, other));
                if !kept {
                    self.push(record, Side::Deleted)?;
                }
            }
            for at in from..to_after {
                let Some(record) = after.get(at) else {
                    continue;
                };
                let held = (from..to_before)
                    .filter_map(|other| before.get(other))
                    .any(|other| self.same(record, other));
                if !held {
                    self.push(record, Side::Added)?;
                }
            }
            return Ok(());
        }
        let (one_len, other_len) = (to_before - from, to_after - from);
        let index = one_len
            .saturating_add(other_len)
            .saturating_mul(size_of::<&Record<'static>>());
        if self.spent.saturating_add(index) > self.limit {
            return Err(DifferenceError::TooLarge);
        }
        // Each index holds exactly its records, and sorts in place: no two records of one side
        // have one exact form, so an unstable sort gives the one order.
        let mut one: Vec<&Record<'static>> = Vec::with_capacity(one_len);
        one.extend(deleted);
        let mut other: Vec<&Record<'static>> = Vec::with_capacity(other_len);
        other.extend(added);
        one.sort_unstable_by(|left, right| self.order(left, right));
        other.sort_unstable_by(|left, right| self.order(left, right));
        self.held = index;
        let merged = self.merge(&one, &other);
        self.held = 0;
        merged
    }

    /// Find the records of two sorted indexes of one owner that only one of them holds.
    fn merge(
        &mut self,
        one: &[&Record<'static>],
        other: &[&Record<'static>],
    ) -> Result<(), DifferenceError> {
        let (mut at_one, mut at_other) = (0, 0);
        while at_one < one.len() || at_other < other.len() {
            let side = match (one.get(at_one), other.get(at_other)) {
                (Some(left), Some(right)) => match self.order(left, right) {
                    Ordering::Equal => {
                        at_one += 1;
                        at_other += 1;
                        continue;
                    }
                    Ordering::Less => Side::Deleted,
                    Ordering::Greater => Side::Added,
                },
                (Some(_), None) => Side::Deleted,
                _ => Side::Added,
            };
            let record = match side {
                Side::Deleted => one.get(at_one),
                Side::Added => other.get(at_other),
            };
            if let Some(record) = record {
                self.push(record, side)?;
            }
            match side {
                Side::Deleted => at_one += 1,
                Side::Added => at_other += 1,
            }
        }
        Ok(())
    }

    /// Charge the octets of `record`, and count it in its list, or keep it in the pass that keeps
    /// the records.
    fn push(&mut self, record: &Record<'static>, side: Side) -> Result<(), DifferenceError> {
        self.spent = self.spent.saturating_add(record.wire_len());
        if self.spent.saturating_add(self.held) > self.limit {
            return Err(DifferenceError::TooLarge);
        }
        let (count, list) = match (side, &mut self.lists) {
            (Side::Deleted, lists) => {
                (&mut self.counts.0, lists.as_mut().map(|lists| &mut lists.0))
            }
            (Side::Added, lists) => (&mut self.counts.1, lists.as_mut().map(|lists| &mut lists.1)),
        };
        *count += 1;
        if let Some(list) = list {
            list.push(record.clone());
        }
        Ok(())
    }

    /// Whether two records have one exact form.
    fn same(&mut self, one: &Record<'_>, other: &Record<'_>) -> bool {
        self.order(one, other) == Ordering::Equal
    }

    /// The order of the exact forms of two records: the owner as its octets in their case, the
    /// type, the class, the lifetime, the length of the data, then the data as it is written.
    /// Equal only where the two write the same octets.
    ///
    /// The data of two records of one length goes into the two buffers of the walk, which keep
    /// their room for the next comparison. So beside what the walk charges, it holds two buffers
    /// of the longest data that it compared: at most 65,535 octets each, the most that a record
    /// holds, so at most 128 KiB for the whole walk, whatever the zone.
    fn order(&mut self, one: &Record<'_>, other: &Record<'_>) -> Ordering {
        let head = one
            .name
            .wire()
            .cmp(other.name.wire())
            .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
            .then_with(|| one.class.value().cmp(&other.class.value()))
            .then_with(|| one.ttl.cmp(&other.ttl))
            .then_with(|| one.rdata.wire_len().cmp(&other.rdata.wire_len()));
        if head != Ordering::Equal {
            return head;
        }
        self.left.clear();
        one.rdata.write(&mut self.left);
        self.right.clear();
        other.rdata.write(&mut self.right);
        self.left.cmp(&self.right)
    }
}

#[derive(Clone, Copy)]
enum Side {
    Deleted,
    Added,
}

/// Sort `records` in place in canonical DNS order: the owner by [`Name::canonical_cmp`], the type,
/// then the canonical data, written into the two buffers of the walk. Each list of a difference
/// holds each record once by that order, because it is a part of one version, whose sets hold each
/// record once by it, so an unstable sort gives the one order.
fn canonical_sort(records: &mut [Record<'static>], left: &mut Vec<u8>, right: &mut Vec<u8>) {
    let canonical = |record: &Record<'_>, out: &mut Vec<u8>| {
        out.clear();
        if record.rdata.write_canonical(out).is_err() {
            out.clear();
            record.rdata.write(out);
        }
    };
    records.sort_unstable_by(|one, other| {
        one.name
            .canonical_cmp(&other.name)
            .then_with(|| one.record_type().value().cmp(&other.record_type().value()))
            .then_with(|| {
                canonical(one, left);
                canonical(other, right);
                left.cmp(&right)
            })
    });
}
