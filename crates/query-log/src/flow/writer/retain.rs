//! The retention of the writer: its account, the floor of coverage, the segments that it can
//! delete, and the turn of the prune.
//!
//! The floor lives here, apart from the rollups, so it lives on where the rollups stop in a run: it
//! then stays where the durable seals put it. It comes from the seals of the month files at the
//! start, and from each close that committed a seal in the run, by the rule of the start of the
//! rollups: a frame of hour H is covered once the seal of hour H + 2 is on the disk.

use std::sync::Arc;

use crate::HOUR_MS;
use crate::durable::{BackupsOut, Tree};
use crate::frame::Position;
use crate::index::{SegmentEntry, Uncounted};
use crate::reads::Reads;
use crate::retention::{self, Account, Ask, Bound, Pruned, Retained};
use crate::rollup::Found;
use crate::segment::{self, DAMAGED_INPUT, Kept, Known, OpenSegment, Place, Shape};

/// The target of the events here. It is fixed, so that a move of the module keeps it, and the
/// tests of the targets hold it to the path of this file.
const TARGET: &str = "state::telemetry::flow::writer::retain";

/// What the writer keeps for retention.
pub(crate) struct Retain {
    pub(crate) account: Arc<Account>,
    days: u32,
    /// The segments of the log but the open one, in its order, those with no number last.
    segments: Vec<Known>,
    /// The floor of coverage: the last position that the durable seals cover for a start.
    floor: Option<Position>,
    /// The seals that are not in the floor yet: the hour after the hours of each, and the position
    /// that it covers.
    ends: Vec<(i64, Option<Position>)>,
    /// The last bound that took a segment in the run.
    last: Option<Bound>,
    /// The reads of the run, whose catalog each change of `segments` changes too, from
    /// [`Self::feed`] on.
    reads: Option<Arc<Reads>>,
    /// The segments of `segments` that a count of rows does not read in full, kept at each change
    /// of `segments`: counted again at the feed and at a prune that deleted, and moved by one at
    /// a seal, a delete of a redaction and a rewrite. So a turn of the writer reads no segment for
    /// it, and a job of many segments counts no segment twice.
    not_in_full: usize,
    /// The parts that step 4 of a redaction wrote of a segment that one trailer cannot hold,
    /// before that segment is written again as its first part. Their rows are in that segment
    /// too, so they stay out of `segments`, of the catalog, of the prune and of the rollups, and
    /// each counts as a file that a count of rows does not read in full.
    staged: Vec<Known>,
    /// The splits that hold their source and their parts against the prune: each by its source,
    /// with the range of the numbers of its parts. A split holds from the rename of its first part
    /// until the job moves its cursor past the source. At a start, each split of the job whose
    /// places are named holds, as its first part can stand already.
    held: Vec<(u64, (u64, u64))>,
    /// The job of the splits of `held` stalled: no turn of it moves a cursor in this run. Each
    /// split is then one unit for the prune, so no prune waits on a job that has no turn and none
    /// takes a source without its parts: the source goes as any segment does, and its parts go
    /// with it. Before a stall, a split stops the walk of the prune.
    units: bool,
}

impl Retain {
    /// The retention of a run whose month files are `found`.
    pub(crate) fn new(account: Arc<Account>, days: u32, found: &Found) -> Self {
        let mut retain = Self {
            account,
            days,
            segments: Vec::new(),
            floor: None,
            ends: found.seal_ends(),
            last: None,
            reads: None,
            not_in_full: 0,
            staged: Vec::new(),
            held: Vec::new(),
            units: false,
        };
        retain.settle_floor();
        retain
    }

    /// Move each seal whose hours end before the hour before the open hour into the floor.
    fn settle_floor(&mut self) {
        let Some(open) = self.ends.iter().map(|(end, _)| *end).max() else {
            return;
        };
        let floor = Found::floor_rule(self.ends.iter().copied(), open);
        self.floor = self.floor.max(floor);
        self.ends
            .retain(|(end, _)| *end >= open.saturating_sub(HOUR_MS));
    }

    /// The segments of the log after the start, the open one left out.
    pub(crate) fn started(&mut self, segments: Vec<Known>) {
        self.segments = segments;
    }

    /// The parts of the splits of the job of a start, each of the numbers `first ..= last` of a
    /// range of `reserves`: each segment that holds one leaves `segments` for the staged parts,
    /// before the feed of the catalog.
    pub(crate) fn stage(&mut self, reserves: &[(u64, u64)]) {
        let reserved = |number: Option<u64>| {
            number.is_some_and(|n| reserves.iter().any(|(a, b)| (*a..=*b).contains(&n)))
        };
        let (staged, kept): (Vec<Known>, Vec<Known>) = std::mem::take(&mut self.segments)
            .into_iter()
            .partition(|known| reserved(known.number));
        self.segments = kept;
        self.staged.extend(staged);
    }

    /// The splits of the job of a start whose places are named hold their sources and their parts
    /// against the prune: the first part of such a split can stand already, and its parts with it.
    pub(crate) fn hold_named(&mut self, job: &crate::frame::Job) {
        self.held = job
            .split
            .iter()
            .filter(|split| split.slots.first().is_some_and(Option::is_some))
            .map(|split| (split.segment, (split.first, split.last())))
            .collect();
    }

    /// The first part of `split` stands: its source and its parts hold against the prune until the
    /// job moves its cursor past the source.
    pub(crate) fn hold(&mut self, split: &crate::frame::Split) {
        self.held.retain(|(source, _)| *source != split.segment);
        self.held.push((split.segment, (split.first, split.last())));
    }

    /// The job moved its cursor past the source `segment`, or gave its split up: it holds no more.
    pub(crate) fn release(&mut self, segment: u64) {
        self.held.retain(|(source, _)| *source != segment);
    }

    /// The job stalls: each split that holds is one unit for the prune from now on in the run.
    pub(crate) fn stalled(&mut self) {
        self.units = true;
    }

    /// Step 4 wrote the part of `known`: it is staged until its segment is written again.
    pub(crate) fn stage_part(&mut self, known: Known) {
        self.staged.retain(|other| other.number != known.number);
        self.staged.push(known);
    }

    /// The place of the staged part `number`, where one stands.
    pub(crate) fn staged_place(&self, number: u64) -> Option<Place> {
        self.staged
            .iter()
            .find(|known| known.number == Some(number))
            .map(|known| known.place)
    }

    /// The staged part `number` went by a delete of step 4.
    pub(crate) fn unstage(&mut self, number: u64) {
        self.staged.retain(|known| known.number != Some(number));
    }

    /// Step 4 wrote the segment of `first` again as its first part: it takes the place of the old
    /// summary, and each staged part of the numbers `parts` joins the segments, in one change of
    /// the catalog.
    pub(crate) fn split(&mut self, first: Known, parts: std::ops::RangeInclusive<u64>) {
        let (joined, staged): (Vec<Known>, Vec<Known>) = std::mem::take(&mut self.staged)
            .into_iter()
            .partition(|known| known.number.is_some_and(|number| parts.contains(&number)));
        self.staged = staged;
        let mut entries: Vec<SegmentEntry> = SegmentEntry::of_known(&first).into_iter().collect();
        match self
            .segments
            .iter_mut()
            .find(|other| other.place == first.place)
        {
            Some(old) => {
                let was = usize::from(!counted_in_full(old));
                self.not_in_full =
                    self.not_in_full.saturating_sub(was) + usize::from(!counted_in_full(&first));
                *old = first;
            }
            None => {
                self.not_in_full += usize::from(!counted_in_full(&first));
                self.insert(first);
            }
        }
        for known in joined {
            entries.extend(SegmentEntry::of_known(&known));
            self.not_in_full += usize::from(!counted_in_full(&known));
            self.insert(known);
        }
        if let Some(reads) = &self.reads {
            reads.replace_all(entries);
        }
    }

    /// The floor of coverage: the last position that the durable seals cover for a start.
    pub(crate) const fn floor(&self) -> Option<Position> {
        self.floor
    }

    /// Each segment past the bounds of an index, of a number past `after` and up to `through`,
    /// in the order of the numbers, with its place: those that the reserve of a split clears.
    pub(crate) fn past_bounds(&self, after: u64, through: u64) -> Vec<(Place, u64)> {
        self.segments
            .iter()
            .filter(|known| known.shape == Shape::Kept(Kept::Bounds))
            .filter_map(|known| Some((known.place, known.number?)))
            .filter(|(_, number)| (after + 1..=through).contains(number))
            .collect()
    }

    /// Each segment of a number past `number` that is a part of a split of it that no job owns any
    /// more, as a job file that did not read leaves one, with its path: its head holds no bound
    /// and the time of the open of `number`, `opened_at`, it is in the folder of the day of
    /// `number`, `day`, and its rows lie inside the ids `least ..= most` of `number`. Its rows are
    /// in the segment `number` too.
    pub(crate) fn orphans(
        &self,
        number: u64,
        (opened_at, day): (i64, &str),
        (least, most): (u64, u64),
    ) -> Vec<(String, u64)> {
        self.segments
            .iter()
            .filter(|known| orphan_of(known, number, (opened_at, day), (least, most)))
            .filter_map(|known| Some((known.place.path(), known.number?)))
            .collect()
    }

    /// Feed the catalog of `reads` from now on: each segment that retention knows with a number
    /// goes into it now, and each later change of the segments changes it too.
    pub(crate) fn feed(&mut self, reads: Arc<Reads>) {
        for entry in self.segments.iter().filter_map(SegmentEntry::of_known) {
            reads.catalog().put(entry);
        }
        self.reads = Some(reads);
        self.recount();
    }

    /// Count again the segments that a count of rows does not read in full.
    fn recount(&mut self) {
        self.not_in_full = not_in_full(&self.segments);
    }

    /// The segments of the log but the open one, for a test that compares them with the catalog.
    #[cfg(test)]
    pub(crate) fn segments(&self) -> &[Known] {
        &self.segments
    }

    /// The segment `number` went: the catalog forgets it, with its index.
    fn forget(&self, number: u64) {
        if let Some(reads) = &self.reads {
            reads.forget(number);
        }
    }

    /// Give the catalog the files of the log that a count of rows does not read in full: the
    /// segments that retention cannot count in full, each file of `set-aside/`, and the open
    /// segment where `open_untiled`, as one that the start took up with damaged bytes.
    pub(crate) fn feed_uncounted(&self, open_untiled: bool) {
        if let Some(reads) = &self.reads {
            let files = self.not_in_full + self.staged.len();
            let counted = uncounted(files, Some(&self.account), open_untiled);
            reads.catalog().set_uncounted(counted);
        }
    }

    /// The paths of the segments that no build can clear, for step 1 of a redaction: those of a
    /// later version, those whose input is not known in full, and those with no number. Each with
    /// its number, where it has one.
    pub(crate) fn unclearable(&self) -> Vec<(String, Option<u64>)> {
        self.segments
            .iter()
            .filter(|known| !known.input_known || known.number.is_none())
            .map(|known| (known.place.path(), known.number))
            .collect()
    }

    /// The segments that the start knows, with a number, as the rollups read them: the open one
    /// left out.
    pub(crate) fn numbered(&self) -> Vec<crate::rollup::Segment> {
        self.segments
            .iter()
            .filter_map(|known| {
                known.number.map(|number| crate::rollup::Segment {
                    number,
                    path: known.place.path(),
                })
            })
            .collect()
    }

    /// The place of the segment `number`, where retention knows it.
    pub(crate) fn place_of(&self, number: u64) -> Option<Place> {
        self.segments
            .iter()
            .find(|known| known.number == Some(number))
            .map(|known| known.place)
    }

    /// The segment with the least number past `after` and up to `through`, for step 4 of a
    /// redaction: its place and its number.
    pub(crate) fn next_segment(&self, after: Option<u64>, through: u64) -> Option<(Place, u64)> {
        self.segments
            .iter()
            .filter_map(|known| known.number.map(|number| (known.place, number)))
            .filter(|(_, number)| *number <= through && after.is_none_or(|after| *number > after))
            .min_by_key(|(_, number)| *number)
    }

    /// A step of a redaction deleted the segment at `path`.
    pub(crate) fn deleted(&mut self, path: &str) {
        let (mut gone, mut uncounted) = (Vec::new(), 0);
        self.segments.retain(|known| {
            let stays = known.place.path() != path;
            if !stays {
                gone.extend(known.number);
                uncounted += usize::from(!counted_in_full(known));
            }
            stays
        });
        self.not_in_full = self.not_in_full.saturating_sub(uncounted);
        for number in gone {
            self.forget(number);
        }
    }

    /// Step 4 of a redaction wrote the segment of `known` again at its place: its summary takes
    /// the place of the old one, and its entry that of the old entry in one change of the catalog.
    pub(crate) fn rewritten(&mut self, known: Known) {
        let entry = SegmentEntry::of_known(&known);
        let uncounted = usize::from(!counted_in_full(&known));
        match self
            .segments
            .iter_mut()
            .find(|other| other.place == known.place)
        {
            Some(old) => {
                let was = usize::from(!counted_in_full(old));
                self.not_in_full = self.not_in_full.saturating_sub(was) + uncounted;
                *old = known;
            }
            None => {
                self.not_in_full += uncounted;
                self.insert(known);
            }
        }
        if let (Some(reads), Some(entry)) = (&self.reads, entry) {
            reads.replace(entry);
        }
    }

    /// After a close: the seals that the rollups committed, each the hour after its hours and the
    /// position that it covers, as a start reads them from the month files. A close through a
    /// later hour commits a seal for the hours with questions and one for each run of empty hours,
    /// so the floor moves here as far as a start would move it.
    pub(crate) fn closed(&mut self, committed: Vec<(i64, Option<Position>)>) {
        if committed.is_empty() {
            return;
        }
        self.ends.extend(committed);
        self.settle_floor();
    }

    /// A segment that the writer sealed: it goes into the catalog before the next one opens.
    pub(crate) fn sealed(&mut self, known: Known) {
        if let (Some(reads), Some(entry)) = (&self.reads, SegmentEntry::of_known(&known)) {
            reads.catalog().put(entry);
        }
        self.not_in_full += usize::from(!counted_in_full(&known));
        self.insert(known);
    }

    /// Put `known` into the segments, in the order of the log.
    fn insert(&mut self, known: Known) {
        let at = self
            .segments
            .iter()
            .position(|other| other.number.is_none() || other.number > known.number)
            .unwrap_or(self.segments.len());
        self.segments.insert(at, known);
    }

    /// Whether one more segment needs a slot of the count.
    pub(crate) fn needs_slot(&self) -> bool {
        self.account.usage().segments >= self.account.policy().max_segments
    }

    /// Whether the log is above its target, so a start prunes before it grows.
    pub(crate) fn above_target(&self) -> bool {
        self.account.usage().bytes > self.account.policy().target || self.needs_slot()
    }

    /// One turn of the prune at `now`, with the open segment `open`, where no backup holds the
    /// lock. With `carry`, where the run can still write a head with a bound, the newest one stands
    /// against the target. The numbers of the segments that went, those with no number left out.
    pub(crate) fn turn(
        &mut self,
        tree: &Tree,
        job: Option<&BackupsOut>,
        now: i64,
        (open, carry): (Option<&OpenSegment>, bool),
        (slots, source): (u64, Option<u64>),
    ) -> Vec<u64> {
        let keep = carry
            .then(|| retention::carrier(&self.segments, open.map(OpenSegment::bound)))
            .flatten();
        let open = open.map(OpenSegment::place);
        let out = match super::redact::hold(job, tree) {
            Ok(Some(out)) => out,
            Ok(None) => return Vec::new(),
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the hold of the backups for the prune failed");
                return Vec::new();
            }
        };
        let ask = Ask {
            now,
            days: self.days,
            floor: self.floor,
            open,
            keep_newest: false,
            keep,
            slots,
            source,
        };
        mark_held(&self.held, self.units, &mut self.segments);
        let mut pruned = retention::prune(tree, &out, &self.account, &mut self.segments, &ask);
        if self.units {
            self.drop_units(tree, &out, open, &mut pruned);
        }
        if let Err(error) = segment::remove_empty_folders(tree, &out, open) {
            tracing::warn!(target: TARGET, %error, "an empty folder of the query log was not removed, and goes at the next prune");
        }
        self.after(&pruned)
    }

    /// The prune before a start: a survey of the segments, read with no write, and the prune of
    /// what it found, the newest kept for the start. Each descriptor of the survey is closed first.
    /// What retention did, for the health, where the prune deleted anything.
    pub(crate) fn before_start(&mut self, tree: &Tree, now: i64) -> Option<Retained> {
        let mut surveyed = match segment::survey(tree) {
            Ok(surveyed) => surveyed,
            Err(error) => {
                tracing::warn!(target: TARGET, %error, "the survey of the query log before its start failed");
                return None;
            }
        };
        let Ok(Some(out)) = tree.backups_out() else {
            return None;
        };
        let ask = Ask {
            now,
            days: self.days,
            floor: self.floor,
            open: None,
            keep_newest: true,
            keep: retention::carrier(&surveyed, None),
            slots: u64::from(self.needs_slot()),
            source: None,
        };
        mark_held(&self.held, false, &mut surveyed);
        let pruned = retention::prune(tree, &out, &self.account, &mut surveyed, &ask);
        let _ = segment::remove_empty_folders(tree, &out, None);
        self.after(&pruned);
        (!pruned.deleted.is_empty())
            .then(|| self.retained(&surveyed, None))
            .flatten()
    }

    /// The prune of a start that waits for room with the log `segments` and `open` in hand: the
    /// prune takes each segment that went out of `segments`, so the start names none of them. What
    /// retention did, for the health, where the prune deleted anything.
    pub(crate) fn prune_kept(
        &mut self,
        tree: &Tree,
        now: i64,
        segments: &mut Vec<Known>,
        open: &OpenSegment,
    ) -> Option<Retained> {
        let Ok(Some(out)) = tree.backups_out() else {
            return None;
        };
        let place = open.place();
        let ask = Ask {
            now,
            days: self.days,
            floor: self.floor,
            open: Some(place),
            keep_newest: false,
            keep: retention::carrier(segments, Some(open.bound())),
            slots: u64::from(self.needs_slot()),
            source: None,
        };
        mark_held(&self.held, false, segments);
        let pruned = retention::prune(tree, &out, &self.account, segments, &ask);
        let _ = segment::remove_empty_folders(tree, &out, Some(place));
        self.after(&pruned);
        (!pruned.deleted.is_empty())
            .then(|| self.retained(segments, open.least_at()))
            .flatten()
    }

    /// The parts of each split of a stalled job whose source is gone, by this prune or by an
    /// earlier one: they go too, from `segments` or from the staged parts, each with the bound of
    /// the last delete, and the split holds no more once each went. A delete that fails holds its
    /// split, and the next prune tries it again.
    fn drop_units(
        &mut self,
        tree: &Tree,
        out: &BackupsOut,
        open: Option<Place>,
        pruned: &mut Pruned,
    ) {
        let bound = pruned
            .deleted
            .last()
            .map_or(Bound::Size, |&(_, _, bound)| bound);
        let gone: Vec<(u64, (u64, u64))> = self
            .held
            .iter()
            .filter(|(source, _)| {
                !self
                    .segments
                    .iter()
                    .any(|known| known.number == Some(*source))
            })
            .copied()
            .collect();
        for (source, (from, to)) in gone {
            let parts: Vec<(Place, u64, bool)> = self
                .segments
                .iter()
                .map(|known| (known, false))
                .chain(self.staged.iter().map(|known| (known, true)))
                .filter_map(|(known, staged)| Some((known.place, known.number?, staged)))
                .filter(|(_, number, _)| (from..=to).contains(number))
                .collect();
            let mut whole = true;
            for (place, number, staged) in parts {
                match segment::remove_segment(tree, out, place, open) {
                    Ok(()) => {
                        tracing::info!(target: TARGET, segment = %place.path(), source, "a part of a split of a stalled redaction went with its segment");
                        match staged {
                            true => self.unstage(number),
                            false => self.segments.retain(|known| known.number != Some(number)),
                        }
                        pruned.deleted.push((place, Some(number), bound));
                    }
                    Err(error) => {
                        tracing::warn!(target: TARGET, segment = %place.path(), %error, "a part of a split of a stalled redaction did not go with its segment, and goes at the next prune");
                        whole = false;
                        break;
                    }
                }
            }
            if whole {
                self.release(source);
            }
        }
    }

    fn after(&mut self, pruned: &Pruned) -> Vec<u64> {
        if let Some(&(_, _, bound)) = pruned.deleted.last() {
            self.last = Some(bound);
        }
        let deleted: Vec<u64> = pruned
            .deleted
            .iter()
            .filter_map(|(_, number, _)| *number)
            .collect();
        for number in &deleted {
            self.forget(*number);
        }
        if !pruned.deleted.is_empty() {
            self.recount();
        }
        deleted
    }

    /// What retention did in the run, for the health, with `open_at` the least time of the rows of
    /// the open segment: none before the first delete.
    pub(crate) fn health(&self, open_at: Option<i64>) -> Option<Retained> {
        self.retained(&self.segments, open_at)
    }

    /// What retention did, with `segments` and the least time `open_at` of the rows of the open
    /// segment as what the log still holds.
    fn retained(&self, segments: &[Known], open_at: Option<i64>) -> Option<Retained> {
        self.last.map(|bound| Retained {
            bound,
            oldest_at: segments
                .iter()
                .filter_map(|known| known.min_at)
                .chain(open_at)
                .min(),
        })
    }
}

/// Whether `known` is a part of a split of the segment `number` that no job owns any more: its
/// number is past `number`, it holds rows, all inside the ids `least ..= most` of `number`, its head
/// holds no bound and the time of the open of `number`, `opened_at`, and it is in the folder of
/// the day of `number`, `day`.
pub(crate) fn orphan_of(
    known: &Known,
    number: u64,
    (opened_at, day): (i64, &str),
    (least, most): (u64, u64),
) -> bool {
    known.number.is_some_and(|other| other > number)
        && known.opened_at == Some(opened_at)
        && known.bound == Some(crate::frame::HeadBound::Unknown)
        && known.place.folder() == day
        && known.first_id.is_some_and(|first| first >= least)
        && known.last_id.is_some_and(|last| last <= most)
}

/// Mark each of `segments` whose number a split of `held` holds, its source or a part, and no
/// other. With `units`, a split is one unit: its source is no mark, and its parts go with it.
fn mark_held(held: &[(u64, (u64, u64))], units: bool, segments: &mut [Known]) {
    for known in segments {
        known.held = known.number.is_some_and(|number| {
            held.iter().any(|(source, (from, to))| {
                (!units && number == *source) || (*from..=*to).contains(&number)
            })
        });
    }
}

/// The segments of `segments` that a count of rows does not read in full.
pub(crate) fn not_in_full(segments: &[Known]) -> usize {
    segments
        .iter()
        .filter(|known| !counted_in_full(known))
        .count()
}

/// The files of the log that a count of rows does not read in full: `segments` segments, each
/// file of `set-aside/` that `account` holds, and the open segment where `open_untiled`. Where
/// `set-aside/` did not list, or no account is bound, the count of its files is not known.
pub(crate) fn uncounted(
    segments: usize,
    account: Option<&Account>,
    open_untiled: bool,
) -> Uncounted {
    let aside = account.and_then(Account::aside_names);
    Uncounted {
        files: segments + aside.unwrap_or(0) + usize::from(open_untiled),
        unlisted: aside.is_none(),
    }
}

/// Whether a count of rows reads every row of the segment of `known` from its summary: its head
/// names its number, the scan reached the end of its input, its frames fit the bounds of an index,
/// and it holds no damaged bytes, which can be rows of any count.
fn counted_in_full(known: &Known) -> bool {
    // A file of no byte holds no row.
    if known.shape == Shape::Kept(Kept::Empty) {
        return true;
    }
    known.number.is_some()
        && known.input_known
        && !matches!(
            known.shape,
            Shape::Kept(Kept::Later | Kept::Unknown | Kept::NoHead | Kept::Bounds)
        )
        && known.last_input != Some(DAMAGED_INPUT)
        && known.damaged.is_empty()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    /// A part of a split that no job owns: each condition of `orphan_of` alone keeps a segment.
    /// Breaks: each condition left out, one at a time.
    #[test]
    fn an_orphan_meets_each_condition_and_no_other_segment_is_one() {
        let root = tempfile::tempdir().unwrap();
        let tree = Tree::make(root.path(), "telemetry", crate::flow::testing::free()).unwrap();
        let at = NOW - 2 * HOUR;
        let write = |number: u64,
                     (day, slot): (i64, u32),
                     opened_at: i64,
                     bound: HeadBound,
                     ids: &[u64]| {
            let place = segment::Place::of_day(day, slot).unwrap();
            tree.make_folders(&place.folder()).unwrap();
            let mut open = segment::OpenSegment::open_with(
                &tree,
                place,
                number,
                [7; 16],
                (opened_at, segment::ROOM_STEP),
                bound,
            )
            .unwrap();
            for id in ids {
                let row = crate::reads::testing::row(*id, opened_at + 1, 1);
                open.append(&crate::frame::Body::Rows(vec![row])).unwrap();
            }
            open.sync().unwrap();
            open.seal(Rule::Size).unwrap();
        };
        write(10, (at, 1), at, HeadBound::Unknown, &[5, 6]);
        write(
            11,
            (at, 2),
            at,
            HeadBound::Open {
                hour: NOW - HOUR,
                policy: false,
            },
            &[5, 6],
        );
        write(12, (at, 3), at + 1, HeadBound::Unknown, &[5, 6]);
        write(13, (at, 4), at, HeadBound::Unknown, &[5, 99]);
        write(14, (at, 5), at, HeadBound::Unknown, &[]);
        write(15, (at + 24 * HOUR, 1), at, HeadBound::Unknown, &[5, 6]);
        write(3, (at, 6), at, HeadBound::Unknown, &[5, 6]);
        let known = segment::survey(&tree).unwrap();
        let day = segment::Place::of_day(at, 1).unwrap().folder();
        let orphans: Vec<u64> = known
            .iter()
            .filter(|known| super::orphan_of(known, 9, (at, &day), (1, 50)))
            .filter_map(|known| known.number)
            .collect();
        // 11: a bound; 12: another time of open; 13: ids past the range; 14: no row, so no ids;
        // 15: another folder; 3: a number before the segment.
        assert_eq!(orphans, [10]);
    }

    use super::Retain;
    use crate::durable::Tree;
    use crate::flow::testing::{HOUR, NOW, free};
    use crate::frame::{HeadBound, Position};
    use crate::retention::{self, Policy};
    use crate::segment::{self, Kept, Rule, Shape};

    /// Segment `number`, opened at `at` with `bound` in its head and sealed.
    fn sealed(tree: &Tree, at: i64, number: u64, bound: HeadBound) {
        let place = segment::Place::of_day(at, u32::try_from(number).unwrap()).unwrap();
        tree.make_folders(&place.folder()).unwrap();
        let open = segment::OpenSegment::open_with(
            tree,
            place,
            number,
            [7; 16],
            (at, segment::ROOM_STEP),
            bound,
        )
        .unwrap();
        open.seal(Rule::Size).unwrap();
    }

    /// The numbers of the segments of `tree` on the disk.
    fn numbers(tree: &Tree) -> Vec<u64> {
        let mut numbers: Vec<u64> = segment::survey(tree)
            .unwrap()
            .iter()
            .filter_map(|known| known.number)
            .collect();
        numbers.sort_unstable();
        numbers
    }

    /// The prunes of a start keep the carrier against the target: segment 1 with `Open`, and
    /// segment 2, the newest, with `Unknown`, each sealed and covered, with no target. The prune
    /// before a start keeps segment 2 for the start, and segment 1 as the newest head with a bound.
    /// The prune of a start that waits for room holds an open segment 3 of `Unknown`. It stops at
    /// segment 1, so segment 2 after it stays too. Where the open head holds a bound, both go.
    /// Breaks: each of the two prunes asks to keep no carrier.
    #[test]
    fn the_prunes_of_a_start_keep_the_carrier() {
        let root = tempfile::tempdir().unwrap();
        let tree = Tree::make(root.path(), "telemetry", free()).unwrap();
        let open_hour = HeadBound::Open {
            hour: NOW,
            policy: false,
        };
        let policy = Policy {
            limit: 1 << 30,
            target: 0,
            max_segments: 8,
        };
        retention::bind(&tree, policy).unwrap();
        sealed(&tree, NOW, 1, open_hour);
        sealed(&tree, NOW + 1, 2, HeadBound::Unknown);
        let found = crate::rollup::Found::read(&tree).unwrap();
        let fresh = |tree: &Tree| {
            let account = retention::bind(tree, policy).unwrap();
            let mut retain = Retain::new(account, 30, &found);
            retain.floor = Some(Position {
                segment: 2,
                frame: u32::MAX,
            });
            retain
        };
        assert!(fresh(&tree).before_start(&tree, NOW + HOUR).is_none());
        assert_eq!(numbers(&tree), [1, 2], "the prune before a start");

        for (bound, kept) in [(HeadBound::Unknown, vec![1, 2, 3]), (open_hour, vec![3])] {
            let copy = tempfile::tempdir().unwrap();
            let tree = Tree::make(copy.path(), "telemetry", free()).unwrap();
            retention::bind(&tree, policy).unwrap();
            sealed(&tree, NOW, 1, open_hour);
            sealed(&tree, NOW + 1, 2, HeadBound::Unknown);
            let place = segment::Place::of_day(NOW + 2, 3).unwrap();
            let open = segment::OpenSegment::open_with(
                &tree,
                place,
                3,
                [7; 16],
                (NOW + 2, segment::ROOM_STEP),
                bound,
            )
            .unwrap();
            let mut segments = segment::survey(&tree).unwrap();
            segments.retain(|known| known.number != Some(3));
            let mut retain = fresh(&tree);
            let retained = retain.prune_kept(&tree, NOW + HOUR, &mut segments, &open);
            assert_eq!(numbers(&tree), kept, "an open head of {bound:?}");
            assert_eq!(retained.is_some(), kept.len() < 3, "{bound:?}");
        }
    }

    /// A file of no byte that a start kept, as a cut head whose delete a backup held back, holds
    /// no row: the count of the files that a count does not read in full leaves it out, where a
    /// file whose head does not read counts. Break: count an empty file as a file with no head.
    #[test]
    fn an_empty_file_is_no_file_that_a_count_does_not_read_in_full() {
        let root = tempfile::tempdir().unwrap();
        let tree = crate::durable::Tree::make(root.path(), "telemetry", free()).unwrap();
        let place = segment::Place::of_day(NOW, 1).unwrap();
        tree.make_folders(&place.folder()).unwrap();
        drop(tree.create(&place.path()).unwrap());
        let segments = segment::survey(&tree).unwrap();
        assert_eq!(segments.len(), 1, "{segments:?}");
        assert_eq!(segments[0].shape, Shape::Kept(Kept::Empty));
        assert!(segments[0].covered(None), "{segments:?}");
        assert_eq!(super::not_in_full(&segments), 0);
        let mut no_head = segments[0].clone();
        no_head.shape = Shape::Kept(Kept::NoHead);
        no_head.input_known = false;
        assert_eq!(super::not_in_full(&[no_head]), 1);
    }

    /// Step 1 of a redaction takes each segment whose input is not known in full or that has no
    /// number, whatever its shape, with its number where it has one: a kept segment past a
    /// bound whose scan ends at a torn tail, a later version, and one with no head. A sealed
    /// segment whose input is known, and a kept one past a bound with no torn tail, stay for the
    /// rewrite. Break: take only a later version, a scan out of its budget and no head.
    #[test]
    fn the_unclearable_segments_are_those_whose_input_is_not_known_or_with_no_number() {
        let root = tempfile::tempdir().unwrap();
        let tree = crate::durable::Tree::make(root.path(), "telemetry", free()).unwrap();
        let account = retention::bind(
            &tree,
            Policy {
                limit: 1 << 30,
                target: 1 << 30,
                max_segments: 8,
            },
        )
        .unwrap();
        let place = segment::Place::of_day(NOW, 1).unwrap();
        tree.make_folders(&place.folder()).unwrap();
        drop(
            segment::OpenSegment::open(&tree, place, 1, [7; 16], NOW, segment::ROOM_STEP).unwrap(),
        );
        let base = segment::survey(&tree).unwrap().pop().unwrap();
        let with = |number: u64, shape: Shape, input_known: bool| {
            let mut known = base.clone();
            known.place.number = u32::try_from(number).unwrap();
            known.number = Some(number);
            known.shape = shape;
            known.input_known = input_known;
            known
        };
        let mut no_head = with(9, Shape::Kept(Kept::NoHead), false);
        no_head.number = None;
        let segments = vec![
            with(1, Shape::Sealed, true),
            with(2, Shape::Kept(Kept::Bounds), false),
            with(3, Shape::Kept(Kept::Bounds), true),
            with(4, Shape::Kept(Kept::Later), false),
            with(5, Shape::Kept(Kept::Covered), true),
            no_head,
        ];
        let paths: Vec<(String, Option<u64>)> = segments
            .iter()
            .map(|known| (known.place.path(), known.number))
            .collect();
        let found = crate::rollup::Found::read(&tree).unwrap();
        let mut retain = Retain::new(account, 30, &found);
        retain.started(segments);
        let taken = retain.unclearable();
        assert_eq!(
            taken,
            vec![paths[1].clone(), paths[3].clone(), paths[5].clone()]
        );
    }
}
