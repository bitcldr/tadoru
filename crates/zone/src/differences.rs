//! The differences that a zone can send in an IXFR answer, oldest first, within the bounds of one
//! list.
//!
//! A list ends at the SOA of its zone and carries its digest and the octets of a whole answer of
//! it. It keeps the newest differences that fit three bounds: at most [`MAX_DIFFERENCES`]; twice
//! the SOA and every difference within the octets of a whole answer (RFC 1995 section 5); and the
//! serials of the list on an arc shorter than half the circle, so the order of [`Differences::since`]
//! is total (RFC 1982). Each difference sits behind an `Arc`, so a new list copies pointers and
//! no record.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use dns_proto::transfer::Difference;
use dns_proto::{Record, Serial, heap_block};

use crate::digest::wire_form;
use crate::footprint::{sum, table};
use crate::{ContentDigest, Emptied, Zone, ZoneId};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

/// The most differences that the list of one zone keeps: the count of transactions of a
/// checkpoint. A secondary that missed more changes takes the whole zone.
pub const MAX_DIFFERENCES: usize = 1_000;

/// The memory that the lists of every zone of a set hold together, by [`Differences::heap_size`]
/// and the tables that index them. Past it, the oldest differences of the
/// largest list go first.
pub const DIFFERENCES_BUDGET: usize = 64 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    /// How many times this thread built a list again without its oldest differences, so a test
    /// counts the rebuilds of an eviction.
    pub(crate) static REBUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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
    /// Why the list last started empty. It stays while the list gains differences, so a reader
    /// of an empty list can name the reason.
    started: Emptied,
}

/// Why [`Differences::with_difference`] gave no list that holds the new difference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub(crate) fn empty(zone: &Zone, digest: ContentDigest) -> Option<Self> {
        let whole_octets = whole_octets_of(zone)?;
        Some(Self::empty_at(
            zone.soa_record()?.clone(),
            digest,
            whole_octets,
        ))
    }

    /// The empty list at `soa`, of a zone whose digest is `digest` and whose whole answer is
    /// `whole_octets`.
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
    pub(crate) fn with_difference(
        &self,
        difference: Difference,
        digest: ContentDigest,
    ) -> Result<Self, Unfit> {
        let octets = |records: &[Record<'static>]| sum(records.iter().map(Record::wire_len));
        let (older, newer) = (difference.older().wire_len(), difference.newer().wire_len());
        let whole_octets = sum([
            self.whole_octets,
            octets(difference.added()),
            newer.saturating_mul(2),
        ])
        .saturating_sub(octets(difference.deleted()))
        .saturating_sub(older.saturating_mul(2));
        self.with_measured(Arc::new(difference), digest, whole_octets)
    }

    /// [`Differences::with_difference`] where the caller knows `whole_octets`, the octets of a whole
    /// answer of the zone after. It reads no record of the difference.
    pub(crate) fn with_measured(
        &self,
        difference: Arc<Difference>,
        digest: ContentDigest,
        whole_octets: usize,
    ) -> Result<Self, Unfit> {
        if wire_form(difference.older()) != wire_form(&self.soa) {
            return Err(Unfit::Unchained);
        }
        let soa = difference.newer().clone();
        if sum([soa.wire_len().saturating_mul(2), difference.wire_len()]) > whole_octets {
            return Err(Unfit::Bound { whole_octets });
        }
        let mut list: Vec<Arc<Difference>> = self.list.to_vec();
        list.push(difference);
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
        let list = Self::built(soa, digest, whole_octets, kept);
        Ok(list.started_for(self.started))
    }

    /// This list, which started empty for `reason`.
    pub(crate) fn started_for(self, reason: Emptied) -> Self {
        Self {
            started: reason,
            ..self
        }
    }

    /// Why the list last started empty: the reason of the publish that emptied it, or `Budget`
    /// where an eviction took its last difference. A reader reads it where the list is empty, so
    /// an IXFR into a whole-zone time names it.
    pub fn started(&self) -> Emptied {
        self.started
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
            sum(list.iter().map(|one| Self::cost(one))),
        ]);
        Self {
            octets: sum(list.iter().map(|one| one.wire_len())),
            span: steps(&list),
            soa,
            digest,
            whole_octets,
            heap,
            list,
            started: Emptied::Start,
        }
    }

    /// This list without its `count` oldest differences, at the same SOA, digest and whole answer.
    fn without_oldest(&self, count: usize) -> Self {
        #[cfg(test)]
        REBUILDS.with(|rebuilds| rebuilds.set(rebuilds.get() + 1));
        let kept = self.list.get(count..).unwrap_or_default().to_vec();
        let started = match kept.is_empty() {
            true => Emptied::Budget,
            false => self.started,
        };
        Self::built(self.soa.clone(), self.digest, self.whole_octets, kept).started_for(started)
    }

    /// What one difference of a list holds there, as [`Differences::heap_size`] counts it: its
    /// pointer, the two counts of its `Arc`, and its memory. A list that drops it holds that less.
    pub(crate) fn cost(one: &Difference) -> usize {
        sum([
            size_of::<Arc<Difference>>(),
            2 * size_of::<usize>(),
            one.heap_size(),
        ])
    }

    /// The SOA record of the zone, as a transfer sends it. The last difference ends at it.
    pub fn soa(&self) -> &Record<'static> {
        &self.soa
    }

    /// Whether the list ends at `zone`: its SOA is the SOA record of `zone` in exact form, the case
    /// of each name and the TTL included. A list that does not end at its zone reads as empty, with
    /// the reason `stale`. The digest is not
    /// computed again here: [`Zones::with_published`](crate::Zones::with_published) computed it from
    /// this very zone when it set the list, and [`Zones::differences`](crate::Zones::differences)
    /// gives a list only for that zone.
    pub fn ends_at(&self, zone: &Zone) -> bool {
        zone.soa_record()
            .is_some_and(|soa| wire_form(soa) == wire_form(&self.soa))
    }

    /// The digest of the zone that the list ends at.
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
    pub fn since(&self, serial: Serial) -> Option<&[Arc<Difference>]> {
        let first = self.list.first()?.older_serial();
        let at = self.list.partition_point(|one| {
            one.older_serial().distance_from(first) < serial.distance_from(first)
        });
        let found = self.list.get(at)?;
        (found.older_serial() == serial).then(|| self.list.get(at..).unwrap_or_default())
    }
}

/// The octets of the records of a whole answer of `zone`: the SOA twice, and every other record
/// once, each with every name in full. One pass over the zone, which allocates nothing. `None` for
/// a stopped zone, which holds no SOA record.
pub(crate) fn whole_octets_of(zone: &Zone) -> Option<usize> {
    crate::counts::walked();
    let soa = zone.soa_record()?;
    // The SOA once more than the records hold it.
    Some(sum(
        std::iter::once(soa.wire_len()).chain(zone.served_records().map(Record::wire_len))
    ))
}

/// The step of `one`, from its older serial to its newer one round the circle.
fn step(one: &Difference) -> u64 {
    u64::from(one.newer_serial().distance_from(one.older_serial()))
}

/// The sum of the steps of `list`.
fn steps(list: &[Arc<Difference>]) -> u64 {
    list.iter().map(|one| step(one)).sum()
}

/// The lists of the zones of one set, by the id of each zone (`Zones`). Each list matches its zone:
/// it sits only beside an operator's zone that serves, and ends at its SOA record. Every setter of
/// a set that replaces or stops a zone drops its list, and only `Zones::with_published` sets one.
///
/// Beside the lists, an ordered set of their sizes, each the [`Differences::heap_size`] of a list
/// and its zone, finds the largest list in O(log z) for z lists, and a running total sums them.
/// Every change of a list keeps both in step.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lists {
    by_zone: HashMap<ZoneId, Arc<Differences>>,
    sizes: BTreeSet<(usize, ZoneId)>,
    total: usize,
}

impl Lists {
    pub(crate) fn get(&self, id: &ZoneId) -> Option<&Arc<Differences>> {
        self.by_zone.get(id)
    }

    /// Put `list` beside the zone `id`, in place of the one there.
    pub(crate) fn set(&mut self, id: ZoneId, list: Arc<Differences>) {
        self.remove(&id);
        self.sizes.insert((list.heap_size(), id.clone()));
        self.total = self.total.saturating_add(list.heap_size());
        self.by_zone.insert(id, list);
    }

    /// Take the list beside the zone `id` away.
    pub(crate) fn remove(&mut self, id: &ZoneId) {
        if let Some(list) = self.by_zone.remove(id) {
            self.sizes.remove(&(list.heap_size(), id.clone()));
            self.total = self.total.saturating_sub(list.heap_size());
        }
    }

    /// These lists without the list of each zone that `dropped` names.
    pub(crate) fn without(&self, dropped: impl Fn(&ZoneId) -> bool) -> Self {
        let mut kept = Self::default();
        for (id, list) in &self.by_zone {
            if !dropped(id) {
                kept.set(id.clone(), Arc::clone(list));
            }
        }
        kept
    }

    /// How many differences the lists hold.
    pub(crate) fn count(&self) -> usize {
        self.by_zone.values().map(|list| list.len()).sum()
    }

    /// The memory that the lists hold: each list by [`Differences::heap_size`], and the tables that
    /// index them, by the rule of [`crate::Zone::footprint`]: the buckets of the map, two blocks of
    /// each id, one in the map and one in the ordered set, and the nodes of the ordered set. A node
    /// of the set holds at most 11 entries and at least 5, but the root, and each counts at the
    /// size of an inner node, with its 12 edges.
    pub(crate) fn heap_size(&self) -> usize {
        let ids = |id: &ZoneId| heap_block(id.0.capacity());
        let node = 16 + 11 * size_of::<(usize, ZoneId)>() + 12 * size_of::<usize>();
        let nodes = self.sizes.len().div_ceil(5).saturating_add(1);
        sum([
            self.total,
            table::<(ZoneId, Arc<Differences>)>(self.by_zone.capacity()),
            sum(self.by_zone.keys().map(ids)),
            sum(self.sizes.iter().map(|(_, id)| ids(id))),
            match self.sizes.is_empty() {
                true => 0,
                false => nodes.saturating_mul(heap_block(node)),
            },
        ])
    }

    /// Drop the oldest differences of the largest list while the lists pass `budget`, and give the
    /// zone of each list that lost every difference. The drops are planned first, on a copy of the
    /// ordered set: one at a time, the oldest difference of the largest list, which then counts
    /// that much less. Then each list that loses any is built again once, without them. A list that
    /// loses every difference stays, empty at its SOA. Of two lists of one size, the one of the
    /// larger id is the larger. An empty list still holds its SOA, so a budget below the empty
    /// lists ends with every list empty. The tables that index the lists do not change while they
    /// lose differences, so they count once.
    pub(crate) fn evict(&mut self, budget: usize) -> Vec<ZoneId> {
        let mut over = self.heap_size().saturating_sub(budget);
        if over == 0 {
            return Vec::new();
        }
        let mut sizes = self.sizes.clone();
        let mut drops: HashMap<ZoneId, usize> = HashMap::new();
        while over > 0 {
            let Some((heap, id)) = sizes.pop_last() else {
                break;
            };
            let dropped = drops.get(&id).copied().unwrap_or_default();
            let Some(oldest) = self
                .by_zone
                .get(&id)
                .and_then(|list| list.list.get(dropped))
            else {
                // The largest list holds no difference more, so every list is empty.
                break;
            };
            let cost = Differences::cost(oldest);
            over = over.saturating_sub(cost);
            sizes.insert((heap.saturating_sub(cost), id.clone()));
            drops.insert(id, dropped + 1);
        }
        let mut emptied = Vec::new();
        let mut planned: Vec<(ZoneId, usize)> = drops.into_iter().collect();
        planned.sort();
        for (id, count) in planned {
            let Some(list) = self.by_zone.get(&id).cloned() else {
                continue;
            };
            let kept = list.without_oldest(count);
            if kept.is_empty() {
                emptied.push(id.clone());
            }
            self.set(id, Arc::new(kept));
        }
        emptied
    }

    /// Whether the ordered set and the total are in step with the lists, for the tests that hold
    /// them so.
    #[cfg(test)]
    pub(crate) fn in_step(&self) -> bool {
        let sizes: BTreeSet<(usize, ZoneId)> = self
            .by_zone
            .iter()
            .map(|(id, list)| (list.heap_size(), id.clone()))
            .collect();
        sizes == self.sizes && self.total == sizes.iter().map(|(heap, _)| heap).sum::<usize>()
    }
}
