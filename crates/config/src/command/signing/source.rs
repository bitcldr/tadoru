//! Whether the records that a decided change makes its zone from are there, and the append of the
//! frame that they still need.
//!
//! The files of a thaw are thawed before its frame is in the journal, so the frame cannot be
//! replayed onto the zone. The proof makes the journal as it will be, in memory: the octets of the
//! file up to the frame before ours, and then ours. The reader of a start replays these octets. So
//! one reader judges a thaw, and a zone whose journal needs nothing, before the append and after it.

use std::sync::Arc;

use state::{Frames, FramesOf, JournalEnd, JournalPlace, SigningTarget};
use tadoru_core::Revision;
use zone::ZoneId;
use zone::journal::{End, Outline};
use zone_store::journal::held::{self, Unread};
use zone_store::journal::{Before, Journal, JournalFileError};

use super::walk::Waits;
use crate::command::ConfigManager;
use crate::command::journal::updates::{
    Head, OneReplay, ReadFor, Stop, ZoneRecord, history_of, history_step, thaw_pending,
};
use crate::generation::{ConfigGeneration, ThawRecord};

/// What [`ConfigManager::target_source`] does where the records are there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum How {
    /// Nothing more. A frame of the change that is not in the journal yet is as good as there.
    Prove,
    /// Nothing more, and the journal on the disk has to hold the frame of the change.
    OnDisk,
    /// It writes the frame of the change to the journal and syncs it. Where the change has none, it
    /// proves the journal, and cuts a short frame at its end.
    Append,
}

/// Why the records of a target are not there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NoSource {
    /// The source is another one. `journal`: the journal is another one, damaged or lost, so the one
    /// of before ends this.
    Wrong { problem: String, journal: bool },
    /// A read or a write that did not work, so nothing is known.
    Unknown(String),
}

/// A zone that was read again.
pub(super) struct Again {
    pub(super) zone: Arc<zone::Zone>,
    /// Its place in its journal, where a transaction after the files was replayed.
    pub(super) head: Option<Head>,
}

impl NoSource {
    fn damaged(problem: &str) -> Self {
        Self::Wrong {
            problem: format!("its journal is damaged or lost: {problem}"),
            journal: true,
        }
    }
}

fn wrong<T>(why: &str) -> Result<T, NoSource> {
    let problem = String::from(why);
    Err(NoSource::Wrong {
        problem,
        journal: false,
    })
}

fn another<T>(why: impl Into<String>) -> Result<T, NoSource> {
    Err(NoSource::Wrong {
        problem: why.into(),
        journal: true,
    })
}

impl From<Stop> for NoSource {
    fn from(stop: Stop) -> Self {
        let problem = stop.to_string();
        match stop {
            Stop::Journal(_) | Stop::Differs(_) => Self::damaged(&problem),
            Stop::Unread(_) | Stop::Failed(_) => Self::Unknown(problem),
        }
    }
}

impl From<JournalFileError> for NoSource {
    fn from(error: JournalFileError) -> Self {
        let problem = error.to_string();
        match error {
            JournalFileError::Header { .. } | JournalFileError::OtherZone { .. } => {
                Self::damaged(&problem)
            }
            JournalFileError::Place { unread } => match unread {
                Unread::Link(_)
                | Unread::NotRegular(_)
                | Unread::DirectoryLink(_)
                | Unread::NotDirectory(_) => Self::damaged(&problem),
                Unread::Changed(_) | Unread::NoRoom { .. } | Unread::Io { .. } => {
                    Self::Unknown(problem)
                }
            },
            _ => Self::Unknown(problem),
        }
    }
}

/// The checksum of the transaction `sequence` in the journal of `reading`, or of its base.
fn checksum_at(reading: &Outline, sequence: u64) -> Option<[u8; 32]> {
    if sequence == reading.header.base {
        return Some(reading.header.base_checksum);
    }
    let place = |frame: &&zone::journal::Summary| frame.sequence == sequence;
    reading
        .frames
        .iter()
        .find(place)
        .map(|frame| frame.checksum)
}

/// The last frame of the journal of `reading`, or its base where it has none.
fn end_of(reading: &Outline) -> Option<JournalEnd> {
    let sequence = reading.sequence();
    Some(JournalEnd {
        journal: reading.header.id.octets(),
        sequence,
        checksum: checksum_at(reading, sequence)?,
    })
}

/// The journal of a zone as the change leaves it.
struct Whole {
    /// The place of the frame before the one of the change, or of the last one where it has none.
    before: Before,
    octets: Vec<u8>,
    /// The digest of the journal, and the base of its header.
    history: [u8; 32],
    header_base: u64,
}

/// The journal that a target is bound to, and its end once the change is made.
struct Bound<'a> {
    journal: [u8; 16],
    /// The sequence and the checksum of the last frame.
    end: (u64, [u8; 32]),
    adds: Adds<'a>,
}

/// The frames that a change adds to a journal, with their octets.
enum Adds<'a> {
    None,
    Thaw(&'a ThawRecord, Vec<u8>),
    /// Those that move the serial of a zone whose signing ends, from the sequence of the first one.
    Serials(u64, &'a [u8]),
}

impl Adds<'_> {
    fn octets(&self) -> &[u8] {
        match self {
            Self::None => &[],
            Self::Thaw(_, octets) => octets,
            Self::Serials(_, octets) => octets,
        }
    }

    /// The sequence of the first frame.
    fn first(&self) -> Option<u64> {
        match self {
            Self::None => None,
            Self::Thaw(thaw, _) => Some(thaw.sequence),
            Self::Serials(first, _) => Some(*first),
        }
    }
}

impl<'a> Bound<'a> {
    /// The journal of a target with the frames `frames`, from what its revision records. `None`
    /// where the revision marks no journal of the zone.
    fn of(
        frames: Option<&'a Frames>,
        end: Option<&JournalEnd>,
        recorded: ZoneRecord<'a>,
    ) -> Result<Option<Self>, NoSource> {
        let Some(frames) = frames else {
            if recorded.thaw.is_some() {
                return wrong("the revision thaws the zone, and the change does not say so");
            }
            // A change that went on after the transactions of another writer names a later end than its
            // revision.
            let marked = recorded.marks.map(|marks| {
                let head = &marks.head;
                (head.journal, (head.sequence, head.checksum))
            });
            let own = end.map(|end| (end.journal, (end.sequence, end.checksum)));
            return Ok(own.or(marked).map(|(journal, end)| Self {
                journal,
                end,
                adds: Adds::None,
            }));
        };
        let checksum = match &frames.what {
            FramesOf::Checksum(checksum) => checksum,
            FramesOf::Octets(octets) => {
                let end = end.filter(|end| end.journal == frames.journal);
                let (Some(end), None) = (end, recorded.thaw) else {
                    return wrong("the change does not say where its transactions end");
                };
                return Ok(Some(Self {
                    journal: frames.journal,
                    end: (end.sequence, end.checksum),
                    adds: Adds::Serials(frames.first_sequence, octets),
                }));
            }
        };
        let Some(thaw) = recorded.thaw else {
            return wrong("the revision does not thaw the zone, and the change does");
        };
        let mut octets = Vec::new();
        let made = thaw.transaction().write(&mut octets);
        if thaw.sequence != frames.first_sequence || made.ok() != Some(*checksum) {
            return wrong("the thaw of the revision is not the one of the change");
        }
        Ok(Some(Self {
            journal: frames.journal,
            end: (thaw.sequence, *checksum),
            adds: Adds::Thaw(thaw, octets),
        }))
    }

    /// The journal as it will be, where `octets` are the ones of the file and `reading` reads them,
    /// with the place of the frame before ours. A frame that is not ours at our place or after it
    /// is none to write over. For [`How::OnDisk`], ours has to be in `octets`.
    fn whole(
        &self,
        recorded: ZoneRecord<'_>,
        (octets, mut reading): (&[u8], Outline),
        how: How,
    ) -> Result<Whole, NoSource> {
        if reading.header.id.octets() != self.journal {
            return another("its journal is another one than the one of the change");
        }
        // A short frame is left out: it is a torn append, or its place says that it is lost.
        let to = match reading.end {
            End::Whole => octets.len(),
            End::Short { offset } => offset,
            End::Damaged { offset, .. } => {
                return another(format!("its journal is damaged at octet {offset}"));
            }
        };
        let last = match self.adds.first() {
            Some(first) => first.checked_sub(1),
            None => Some(self.end.0),
        };
        let Some(before) = last.and_then(|last| Before::at(&reading, last)) else {
            return another(
                "its journal does not hold the transaction before the ones of the change",
            );
        };
        let from = usize::try_from(before.end()).unwrap_or(usize::MAX);
        let (Some(held), Some(after)) = (octets.get(..from), octets.get(from..to)) else {
            return another("its journal ends before the transactions of the change");
        };
        let group = self.adds.octets();
        // A cut can leave the first ones of several, each of them whole.
        let is_part = match self.adds {
            Adds::Serials(..) => group.starts_with(after),
            Adds::None | Adds::Thaw(..) => after.is_empty() || after == group,
        };
        if !is_part {
            return another("its journal holds another transaction in the place of the change");
        }
        if how == How::OnDisk && after != group {
            return another("its journal does not hold the transaction of the change");
        }
        let mut history = None;
        if let (Adds::Thaw(thaw, _), Some(marks)) = (&self.adds, recorded.marks) {
            reading
                .frames
                .retain(|frame| frame.sequence < thaw.sequence);
            if !thaw_pending(&reading, marks, thaw) {
                return another("its journal does not end in the freeze that the thaw follows");
            }
        } else if let Adds::Thaw(..) = self.adds {
            return wrong("the revision marks no journal of the zone that it thaws");
        } else if let Adds::Serials(..) = self.adds {
            // Its octets are the ones of the file with those of the record, so its reading is the one
            // of a start.
            let whole = [held, group].concat();
            let read = zone::journal::outline(&whole).ok();
            let read = read.filter(|read| {
                read.end == End::Whole
                    && read.sequence() == self.end.0
                    && checksum_at(read, self.end.0) == Some(self.end.1)
            });
            let Some(read) = read else {
                return wrong("the transactions of the change do not follow its journal");
            };
            history = Some(history_of(&read));
        } else if checksum_at(&reading, self.end.0) != Some(self.end.1) {
            return another("its journal holds another transaction at the end of the change");
        }
        let history = history.unwrap_or_else(|| {
            let history = history_of(&reading);
            match self.adds {
                Adds::Thaw(..) => history_step(history, self.end.0, &self.end.1),
                Adds::None | Adds::Serials(..) => history,
            }
        });
        Ok(Whole {
            before,
            octets: [held, group].concat(),
            history,
            header_base: reading.header.base,
        })
    }
}

/// How the records that a target makes its zone from are proven.
#[derive(Clone, Copy)]
pub(super) enum Records<'a> {
    /// From the zone at its files, with the journal replayed over it.
    Read(&'a zone::Zone),
    /// The save made the target in this hold of the lock from the same files and the same journal, so
    /// no record is read. The journal is compared by its frames, and by its history up to the end that
    /// the save replayed. Where the save replayed no transaction, it has no history at hand, and none
    /// is compared: each frame is at the base that the revision marks or before it, so it gives the
    /// zone no record, and the whole reading takes such a journal too.
    Judged(Option<(JournalPlace, [u8; 32])>),
}

impl ConfigManager {
    /// Whether the zone of `target` has a journal only where `generation` marks one. Without a mark
    /// nothing but the whole reading says what a journal there means.
    pub(super) fn journal_is_marked(
        &self,
        target: &SigningTarget,
        generation: &ConfigGeneration,
    ) -> bool {
        let Some(Ok(id)) = target.zone_id.as_deref().map(ZoneId::new) else {
            return false;
        };
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        ZoneRecord::in_generation(generation, &id).marks.is_some()
            || matches!(Journal::open_octets(&zones, &id), Ok(None))
    }

    /// Whether the records of the zone `id` of `target` are there, where `recorded` is what `revision`
    /// records of its journal, and `records` says how much of the zone is read for it.
    ///
    /// [`How::Append`] first takes back what an earlier try wrote, because the cache can hold a
    /// frame that the disk does not. Nobody saw it: the row of the target moves after this. It opens
    /// the file once and writes to no other one.
    pub(super) fn target_source(
        &self,
        target: &SigningTarget,
        (id, records): (&ZoneId, Records<'_>),
        (recorded, revision): (ZoneRecord<'_>, Revision),
        how: How,
    ) -> Result<(), NoSource> {
        let gives = |octets| match records {
            Records::Read(files) => self.gives(target, files, (recorded, revision), octets),
            Records::Judged(_) => Ok(()),
        };
        let Some(bound) = Bound::of(target.frames.as_ref(), target.end.as_ref(), recorded)? else {
            return gives(None);
        };
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let Some((mut journal, octets, reading)) = Journal::open_octets(&zones, id)? else {
            return Err(NoSource::damaged("no file is at its place"));
        };
        let whole = bound.whole(recorded, (&octets, reading), how)?;
        drop(octets);
        // Another journal with the same end is no proof, and it stops nothing by itself. So the walk
        // waits, and the next one reads all of it. At the look of the publication the row has moved, and
        // the clients get the records that the save judged, so a wait gives nothing. The log says it,
        // because the next update or the next revision refuses that journal.
        if let Records::Judged(Some((judged, history))) = records
            && (judged.journal, judged.sequence) == (bound.journal, bound.end.0)
            && history != whole.history
        {
            let changed = "its journal changed after the save judged it";
            if how != How::OnDisk {
                return Err(NoSource::Unknown(String::from(changed)));
            }
            tracing::error!(zone = %id, "{changed}");
        }
        let octets = Some((bound.journal, whole.octets.as_slice()));
        gives(octets)?;
        if how != How::Append {
            return Ok(());
        }
        let place = |sequence| JournalPlace {
            journal: bound.journal,
            sequence,
        };
        let is_moved = target.end.is_some() || bound.adds.first().is_some();
        if is_moved {
            let first = bound.adds.first();
            let before = first.map_or(bound.end.0, |first| first.saturating_sub(1));
            self.head_waits(id, place(before));
        }
        journal.retract(&whole.before)?;
        match &bound.adds {
            Adds::None => {}
            Adds::Thaw(thaw, _) => {
                journal.append(&thaw.transaction())?;
            }
            Adds::Serials(first, _) => {
                let decoded = zone::journal::decode(&whole.octets);
                let decoded = decoded.map_err(|error| NoSource::Unknown(error.to_string()))?;
                let ours = decoded
                    .frames()
                    .filter(|(frame, _)| frame.sequence >= *first);
                let ours: Vec<_> = ours.map(|(_, transaction)| transaction.clone()).collect();
                let group = journal.encode(&ours)?;
                journal.append_encoded(group)?;
            }
        }
        if journal.octets_again(&zones, id)? != whole.octets {
            let changed = "its journal changed while the transaction of the change was written";
            return Err(NoSource::Unknown(String::from(changed)));
        }
        let end = place(bound.end.0);
        if is_moved {
            let head = Head::At {
                place: end,
                history: whole.history,
                revision: revision.value(),
                header_base: whole.header_base,
            };
            self.head_moves(id, head);
        }
        if let Err(error) = self.control.record_highest(end) {
            // The next start raises it from the journal.
            tracing::warn!(zone = %id, %error, "the ledger did not take the place of a change");
        }
        Ok(())
    }

    /// Whether a start over the journal `octets`, or over none, gives the records of `target`.
    fn gives(
        &self,
        target: &SigningTarget,
        files: &zone::Zone,
        (recorded, revision): (ZoneRecord<'_>, Revision),
        octets: Option<([u8; 16], &[u8])>,
    ) -> Result<(), NoSource> {
        super::run::hooks::read("source");
        let read = self.read_source(files, recorded, revision, octets.map(|(_, octets)| octets))?;
        let is_bound = match octets {
            Some((journal, _)) => !read.is_at_files() && read.read_journal() == Some(journal),
            None => read.is_at_files() || read.read_journal().is_none(),
        };
        if !is_bound {
            return another("its files and its journal do not belong together");
        }
        let replayed = read.into_replayed();
        let digest = replayed.as_ref().unwrap_or(files).digest().octets();
        match target.source == Some(digest) {
            true => Ok(()),
            false => wrong("its records are not the ones of the change"),
        }
    }

    /// The zone `files` of `revision` with its journal as it is, by the rules of a start, and the end of
    /// that journal. A freeze that stands is in the zone. Nothing is written.
    ///
    /// # Errors
    ///
    /// A journal that is lost or damaged, or that the marks of `recorded` do not reach.
    pub(super) fn source_there(
        &self,
        files: &zone::Zone,
        (recorded, revision): (ZoneRecord<'_>, Revision),
    ) -> Result<(zone::Zone, JournalEnd), NoSource> {
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let Some((_, mut octets, reading)) = Journal::open_octets(&zones, files.id())? else {
            return Err(NoSource::damaged("no file is at its place"));
        };
        match reading.end {
            End::Whole => {}
            // The append takes it back.
            End::Short { offset } => octets.truncate(offset),
            End::Damaged { offset, .. } => {
                return another(format!("its journal is damaged at octet {offset}"));
            }
        }
        let read = self.read_source(files, recorded, revision, Some(&octets))?;
        let is_placed = recorded.marks.is_some() && !read.is_at_files();
        let end = end_of(&reading)
            .filter(|end| is_placed && read.read_journal() == Some(end.journal))
            .ok_or_else(|| NoSource::Wrong {
                problem: String::from("nothing places its journal against its files"),
                journal: true,
            })?;
        let frozen = read.frozen();
        let zone = read.into_replayed().unwrap_or_else(|| files.clone());
        Ok((zone.with_frozen(frozen), end))
    }

    /// The zone `id` with its records, as the next start gives it: the files of the revision that the
    /// pointer names, and its journal. For a zone that this process stopped, whose records are in no
    /// memory.
    pub(super) fn source_again(&self, id: &ZoneId) -> Result<Again, NoSource> {
        self.again_with(id, None)
    }

    /// [`Self::source_again`], and the last frame of the journal in that same read, where the zone has a
    /// place in it.
    pub(super) fn source_with_end(
        &self,
        id: &ZoneId,
    ) -> Result<(Again, Option<JournalEnd>), NoSource> {
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        // A plain read: a sync of a directory that fails says nothing of the records.
        let octets =
            held::read_in(&zones, id).map_err(|unread| JournalFileError::Place { unread })?;
        let again = self.again_with(id, octets.as_deref())?;
        let reading = octets.and_then(|octets| zone::journal::outline(&octets).ok());
        let end = reading.as_ref().and_then(end_of);
        let end = end.filter(|_| again.head.is_some());
        Ok((again, end))
    }

    /// [`Self::source_again`], where `octets` is the journal if it is there.
    fn again_with(&self, id: &ZoneId, octets: Option<&[u8]>) -> Result<Again, NoSource> {
        let unknown = |Waits(problem)| NoSource::Unknown(format!("zone {id}: {problem}"));
        let active = self.generations.current();
        let active = active.map_err(|error| unknown(error.into()))?;
        let gone = || {
            unknown(Waits(String::from(
                "the running generation does not give it",
            )))
        };
        let active = active.ok_or_else(gone)?;
        let unserved = self
            .snapshot_of(active)
            .map_err(|error| unknown(error.into()))?;
        let mut zones = unserved.zones.iter();
        let files = zones.find(|zone| zone.id() == id).ok_or_else(gone)?;
        let recorded = self
            .recorded_generation(active)
            .map_err(|error| unknown(error.into()))?;
        let recorded = recorded.ok_or_else(gone)?;
        let recorded = ZoneRecord::in_generation(&recorded, id);
        let read = self.read_source(files, recorded, active, octets)?;
        let frozen = read.frozen();
        let (zone, head) = match read.into_headed() {
            Some((zone, head)) => (zone, Some(head)),
            None => (files.clone(), None),
        };
        Ok(Again {
            zone: Arc::new(zone.with_frozen(frozen)),
            head,
        })
    }

    /// The zone `files` of `revision` as a start reads it, with nothing written. Where `octets` is
    /// there, it is the journal, and the file is not read.
    fn read_source(
        &self,
        files: &zone::Zone,
        recorded: ZoneRecord<'_>,
        revision: Revision,
        octets: Option<&[u8]>,
    ) -> Result<OneReplay, Stop> {
        let zones = self.roots.state.path.join(crate::ZONES_DIR);
        let reader = (ReadFor::Target, octets);
        self.replay_octets(&zones, files, recorded, revision.value(), reader)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
