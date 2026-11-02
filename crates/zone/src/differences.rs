//! The differences that a zone can send in an IXFR answer, oldest first, within the bounds of one
//! list (`docs/12-zone-replication/03-ixfr.md`, "The differences of a zone" and "The bounds",
//! ADR-195 Decision 5).
//!
//! A list ends at the SOA of its zone and carries its digest and the octets of a whole answer of
//! it. It keeps the newest differences that fit three bounds: at most [`MAX_DIFFERENCES`]; twice
//! the SOA and every difference within the octets of a whole answer (RFC 1995 section 5); and the
//! serials of the list on an arc shorter than half the circle, so the order of [`Differences::since`]
//! is total (RFC 1982). Each difference sits behind an `Arc`, so a new list copies pointers and
//! no record.

use std::collections::HashMap;
use std::sync::Arc;

use dns_proto::Record;
use dns_proto::transfer::Difference;

use crate::digest::wire_form;
use crate::footprint::sum;
use crate::{ContentDigest, Zone, ZoneId};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The most differences that the list of one zone keeps: the count of transactions of a
/// checkpoint (ADR-070). A secondary that missed more changes takes the whole zone.
pub const MAX_DIFFERENCES: usize = 1_000;

/// Half the circle of serials (RFC 1982). The steps of one list add up to less.
const HALF: u64 = 1 << 31;

/// The differences that a zone can send, oldest first, the last one ending at [`Differences::soa`].
/// Each starts where the one before it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Differences {
    soa: Record<'static>,
    digest: ContentDigest,
    whole_octets: usize,
    octets: usize,
    /// The sum of the steps of the list, each from the older serial to the newer one.
    span: u64,
    heap: usize,
    list: Box<[Arc<Difference>]>,
}

/// Why [`Differences::with_difference`] gave no list that holds the new difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "`Zones::with_published` reads it, from task 7a2")
)]
pub(crate) enum Unfit {
    /// The difference does not start at the SOA of the list, in its exact form.
    Unchained,
    /// The difference alone passes the octets of a whole answer of the zone after it, which are
    /// these.
    Bound { whole_octets: usize },
}

impl Differences {
    /// The empty list of `zone`, whose digest is `digest`: one pass over its records for the
    /// octets of a whole answer. `None` for a stopped zone, which holds no SOA record.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "`Zones::with_published` calls it, from task 7a2")
    )]
    pub(crate) fn empty(zone: &Zone, digest: ContentDigest) -> Option<Self> {
        let soa = zone.soa_record()?;
        // The SOA twice, and every other record once: the SOA once more than the records hold it.
        let whole_octets =
            sum(std::iter::once(soa.wire_len()).chain(zone.holds().map(Record::wire_len)));
        Some(Self::empty_at(soa.clone(), digest, whole_octets))
    }

    /// The empty list at `soa`, of a zone whose digest is `digest` and whose whole answer is
    /// `whole_octets`.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "`Zones::with_published` calls it, from task 7a2")
    )]
    pub(crate) fn empty_at(
        soa: Record<'static>,
        digest: ContentDigest,
        whole_octets: usize,
    ) -> Self {
        Self::built(soa, digest, whole_octets, Vec::new())
    }

    /// This list with `difference` after it, at the SOA where the difference ends, of a zone whose
    /// digest is `digest`. The oldest differences go while a bound breaks: more than
    /// [`MAX_DIFFERENCES`], twice the SOA and every difference past the octets of a whole answer,
    /// or the steps of the list at half the circle or more.
    ///
    /// The octets of a whole answer move by the deleted and the added records, and by the change of
    /// the SOA, which a whole answer sends twice. A difference that alone passes them is
    /// [`Unfit::Bound`], with the octets, so the caller starts an empty list with no pass over the
    /// zone. A difference that does not start at the SOA of the list, in its exact form, is
    /// [`Unfit::Unchained`].
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "`Zones::with_published` calls it, from task 7a2")
    )]
    pub(crate) fn with_difference(
        &self,
        difference: Difference,
        digest: ContentDigest,
    ) -> Result<Self, Unfit> {
        if wire_form(difference.older()) != wire_form(&self.soa) {
            return Err(Unfit::Unchained);
        }
        let octets = |records: &[Record<'static>]| sum(records.iter().map(Record::wire_len));
        let (older, newer) = (difference.older().wire_len(), difference.newer().wire_len());
        let whole_octets = sum([
            self.whole_octets,
            octets(difference.added()),
            newer.saturating_mul(2),
        ])
        .saturating_sub(octets(difference.deleted()))
        .saturating_sub(older.saturating_mul(2));
        let soa = difference.newer().clone();
        if sum([soa.wire_len().saturating_mul(2), difference.wire_len()]) > whole_octets {
            return Err(Unfit::Bound { whole_octets });
        }
        let mut list: Vec<Arc<Difference>> = self.list.to_vec();
        list.push(Arc::new(difference));
        let (mut octets, mut span) = (sum(list.iter().map(|one| one.wire_len())), steps(&list));
        let room = whole_octets.saturating_sub(soa.wire_len().saturating_mul(2));
        let mut from = 0;
        while let Some(oldest) = list.get(from)
            && (list.len() - from > MAX_DIFFERENCES || octets > room || span >= HALF)
        {
            octets = octets.saturating_sub(oldest.wire_len());
            span = span.saturating_sub(step(oldest));
            from += 1;
        }
        let kept = list.split_off(from);
        Ok(Self::built(soa, digest, whole_octets, kept))
    }

    fn built(
        soa: Record<'static>,
        digest: ContentDigest,
        whole_octets: usize,
        list: Vec<Arc<Difference>>,
    ) -> Self {
        let list = list.into_boxed_slice();
        let heap = sum([
            size_of::<Self>(),
            // The block of the `Arc` that a set of zones holds the list in.
            2 * size_of::<usize>(),
            soa.name.wire_len(),
            soa.rdata.heap_size(),
            list.len().saturating_mul(size_of::<Arc<Difference>>()),
            sum(list
                .iter()
                .map(|one| sum([2 * size_of::<usize>(), one.heap_size()]))),
        ]);
        Self {
            octets: sum(list.iter().map(|one| one.wire_len())),
            span: steps(&list),
            soa,
            digest,
            whole_octets,
            heap,
            list,
        }
    }

    /// The SOA record of the zone, as a transfer sends it. The last difference ends at it.
    pub fn soa(&self) -> &Record<'static> {
        &self.soa
    }

    /// The digest of the zone that the list ends at (`01-serial-witness.md`).
    pub fn digest(&self) -> ContentDigest {
        self.digest
    }

    /// The octets of the records of a whole answer of the zone: the SOA twice and every other
    /// record once, each with every name in full.
    pub fn whole_octets(&self) -> usize {
        self.whole_octets
    }

    /// The octets of every difference of the list, each by [`Difference::wire_len`].
    pub fn octets(&self) -> usize {
        self.octets
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The memory that the list holds, by the rule of the cache: its own size and the block of its
    /// `Arc`, the name and the data of its SOA, a pointer for each difference, and for each the
    /// block of its `Arc` and [`Difference::heap_size`].
    pub fn heap_size(&self) -> usize {
        self.heap
    }

    /// The differences, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Difference>> {
        self.list.iter()
    }

    /// The differences from the one that starts at `serial` to the end, or `None` where none
    /// starts there: the list is empty, `serial` is the serial of the zone, or this list never held
    /// it. The older serials climb from the first on an arc shorter than half the circle, so a
    /// binary search by the distance from the first finds it.
    pub fn since(&self, serial: u32) -> Option<&[Arc<Difference>]> {
        let first = self.list.first()?.older_serial();
        let distance = |at: u32| at.wrapping_sub(first);
        let at = self
            .list
            .partition_point(|one| distance(one.older_serial()) < distance(serial));
        let found = self.list.get(at)?;
        (found.older_serial() == serial).then(|| self.list.get(at..).unwrap_or_default())
    }
}

/// The step of `one`, from its older serial to its newer one round the circle.
fn step(one: &Difference) -> u64 {
    u64::from(one.newer_serial().wrapping_sub(one.older_serial()))
}

/// The sum of the steps of `list`.
fn steps(list: &[Arc<Difference>]) -> u64 {
    list.iter().map(|one| step(one)).sum()
}

/// The lists of the zones of one set, by the id of each zone (`Zones`). Each list matches its zone:
/// it sits only beside an operator's zone that serves, and ends at its SOA record. Every setter of
/// a set that replaces or stops a zone drops its list, and only `Zones::with_published` sets one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lists {
    by_zone: HashMap<ZoneId, Arc<Differences>>,
}

impl Lists {
    pub(crate) fn get(&self, id: &ZoneId) -> Option<&Arc<Differences>> {
        self.by_zone.get(id)
    }

    /// Put `list` beside the zone `id`, in place of the one there.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "`Zones::with_published` calls it, from task 7a2")
    )]
    pub(crate) fn set(&mut self, id: ZoneId, list: Arc<Differences>) {
        self.by_zone.insert(id, list);
    }

    /// These lists without the list of each zone that `dropped` names.
    pub(crate) fn without(&self, dropped: impl Fn(&ZoneId) -> bool) -> Self {
        Self {
            by_zone: self
                .by_zone
                .iter()
                .filter(|(id, _)| !dropped(id))
                .map(|(id, list)| (id.clone(), Arc::clone(list)))
                .collect(),
        }
    }
}
