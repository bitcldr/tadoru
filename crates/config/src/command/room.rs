//! The room that the checkpoint of each zone needs, which every writer of a zone counts before it
//! appends (ADR-094, `09-authoritative-zones/05-dynamic-updates.md`).
//!
//! A checkpoint writes the zone at its head as `records.zone` in a generation, and the generation
//! holds one master file to [`crate::MAX_ZONE_FILE_BYTES`] and the whole configuration to
//! [`super::MAX_TOTAL_BYTES`]. A change of records makes no generation, so nothing else holds it
//! to either. [`zone::Zone::text_bound`] bounds the export of a zone. A checkpoint writes the
//! export, or a kept text that fits the room that the other zones leave. So a change that leaves
//! every zone within the file and the set within the whole leaves every checkpoint writable.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::updates::Head;
use super::{ConfigManager, UpdateFailed};
use crate::generation::{ConfigGeneration, FileEntry};

/// The caps of the room: one master file, and the whole configuration. A test sets smaller ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Caps {
    pub(super) file: u64,
    pub(super) set: u64,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            file: crate::MAX_ZONE_FILE_BYTES,
            set: super::MAX_TOTAL_BYTES,
        }
    }
}

/// What the bound of a zone was counted for: the place of its head with the digest of the journal
/// up to it, or none at its files, and the digests of its `records.zone` and its `zone.toml`. The
/// zone served is a function of these, so a revision that changes none of them keeps the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BoundKey {
    place: Option<(state::JournalPlace, [u8; 32])>,
    records: [u8; 32],
    meta: [u8; 32],
}

/// [`zone::Zone::text_bound`] of a zone as this process served it, under the key it was counted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TextBound {
    key: BoundKey,
    octets: u64,
}

/// The bound of a zone after a change, with the files it was counted for, which the place of the
/// append completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Carried {
    key: BoundKey,
    octets: u64,
}

/// Why a change leaves no room for a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum NoRoom {
    /// The zone after passes one master file. Only an edit of the zone makes room.
    File(String),
    /// The set after passes the whole configuration. A checkpoint of a zone in `due` makes room.
    Set {
        reason: String,
        due: Vec<(zone::ZoneId, state::JournalPlace)>,
    },
}

/// The files of a running revision and the zones of its snapshot, by path and by id, read once
/// for one count.
struct Index<'a> {
    files: HashMap<&'a Path, &'a FileEntry>,
    total: u64,
    record: &'a ConfigGeneration,
    zones: HashMap<&'a zone::ZoneId, &'a zone::Zone>,
}

impl<'a> Index<'a> {
    fn of(record: &'a ConfigGeneration, published: &'a crate::live::Snapshot) -> Self {
        let files: HashMap<&Path, &FileEntry> = record
            .manifest
            .iter()
            .map(|entry| (entry.path.as_path(), entry))
            .collect();
        let total = record
            .manifest
            .iter()
            .fold(0u64, |total, entry| total.saturating_add(entry.bytes));
        let zones = published
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .map(|zone| (zone.id(), zone))
            .collect();
        Self {
            files,
            total,
            record,
            zones,
        }
    }

    fn entry(&self, zone: &zone::ZoneId, name: &str) -> Option<&FileEntry> {
        let path: PathBuf = Path::new(crate::zones::DIR).join(zone.as_str()).join(name);
        self.files.get(path.as_path()).copied()
    }

    /// The size of the `records.zone` of `zone`, or 0 where the revision holds none.
    fn file(&self, zone: &zone::ZoneId) -> u64 {
        self.entry(zone, crate::zones::RECORDS)
            .map_or(0, |entry| entry.bytes)
    }

    fn key(&self, zone: &zone::ZoneId, place: Option<(state::JournalPlace, [u8; 32])>) -> BoundKey {
        let digest = |name: &str| self.entry(zone, name).map_or([0; 32], |entry| entry.digest);
        BoundKey {
            place,
            records: digest(crate::zones::RECORDS),
            meta: digest(crate::zones::META),
        }
    }

    /// Whether the journal of `zone` holds a transaction past the base that the revision marks,
    /// where this process holds its head at `place`. A zone that it does not mark has none at its
    /// base.
    fn past_base(&self, zone: &zone::ZoneId, place: state::JournalPlace) -> bool {
        self.record
            .journals
            .iter()
            .find(|marks| marks.zone == zone.as_str())
            .is_none_or(|marks| {
                marks.base.journal != place.journal || marks.base.sequence != place.sequence
            })
    }
}

/// The room past its file that a zone takes, with a text of `text` octets: never less than none.
fn past_file(text: u64, file: u64) -> u64 {
    text.max(file) - file
}

impl ConfigManager {
    /// The caps of the room.
    pub(super) fn room_caps(&self) -> Caps {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .caps
    }

    /// Make the caps of the room `file` and `set`, for a test whose zones hold a few records.
    #[cfg(test)]
    pub(super) fn set_room_for_tests(&self, file: u64, set: u64) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .caps = Caps { file, set };
    }

    /// [`zone::Zone::text_bound`] of `served`, the zone `id` as the snapshot serves it, which the
    /// files and the place of `key` give. Counted record by record once, and kept for that key.
    fn text_bound_of(&self, id: &zone::ZoneId, served: &zone::Zone, key: BoundKey) -> u64 {
        if let Some(kept) = self.kept(id, key) {
            return kept;
        }
        #[cfg(test)]
        TEXT_COUNTS.with(|counts| counts.set(counts.get() + 1));
        let octets = served.text_bound();
        self.note_text_bound(id, key, octets);
        octets
    }

    fn kept(&self, id: &zone::ZoneId, key: BoundKey) -> Option<u64> {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .get(id)
            .filter(|kept| kept.key == key)
            .map(|kept| kept.octets)
    }

    /// The bound of the text of zone `id` that this process keeps, for a test.
    #[cfg(test)]
    pub(super) fn kept_text_bound(&self, id: &zone::ZoneId) -> Option<u64> {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .get(id)
            .map(|kept| kept.octets)
    }

    /// The digest of the journal in the key of the bound of `id` that this process keeps, for a
    /// test.
    #[cfg(test)]
    pub(super) fn kept_history(&self, id: &zone::ZoneId) -> Option<[u8; 32]> {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .get(id)
            .and_then(|kept| kept.key.place)
            .map(|(_, history)| history)
    }

    /// Keep `octets` as the bound of `id` at its head and its files, for a test that makes the
    /// kept bound drift.
    #[cfg(test)]
    pub(super) fn set_text_bound_for_tests(&self, id: &zone::ZoneId, octets: u64) {
        if let Some(kept) = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .get_mut(id)
        {
            kept.octets = octets;
        }
    }

    /// Keep that the zone `id` served under `key` has the bound `octets`.
    fn note_text_bound(&self, id: &zone::ZoneId, key: BoundKey, octets: u64) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .texts
            .insert(id.clone(), TextBound { key, octets });
    }

    /// Keep the bound that `carried` holds for the zone `id` after its append at `place`, where the
    /// journal up to it has the digest `history`.
    pub(super) fn note_carried(
        &self,
        id: &zone::ZoneId,
        carried: Carried,
        (place, history): (state::JournalPlace, [u8; 32]),
    ) {
        let key = BoundKey {
            place: Some((place, history)),
            ..carried.key
        };
        self.note_text_bound(id, key, carried.octets);
    }

    /// Keep the bound `octets` of the zone `id` that a checkpoint at `place` writes as `records`,
    /// with its `zone.toml` as `meta`, so the next revision does not count it again.
    pub(super) fn note_checkpointed_bound(
        &self,
        id: &zone::ZoneId,
        place: (state::JournalPlace, [u8; 32]),
        (records, meta): (&[u8], &[u8]),
        octets: u64,
    ) {
        use sha2::Digest as _;
        let key = BoundKey {
            place: Some(place),
            records: sha2::Sha256::digest(records).into(),
            meta: sha2::Sha256::digest(meta).into(),
        };
        self.note_text_bound(id, key, octets);
    }

    fn record_of(&self, revision: u64) -> Result<ConfigGeneration, UpdateFailed> {
        self.recorded_generation(revision)
            .map_err(UpdateFailed::from)?
            .ok_or_else(|| {
                UpdateFailed::failed(format!(
                    "the record of revision {revision} cannot be read, so nothing says how large \
                     its files are"
                ))
            })
    }

    /// The room of the set without the zone `id`: every file of the running revision but the
    /// `records.zone` of `id`, and the room past its file of every other zone with a transaction
    /// past its base. Each such zone that the snapshot serves whole counts its bound. A zone held
    /// stopped or at its files, one whose head did not settle, and one that the snapshot does not
    /// serve can lack part of its journal in the zone served, so it counts one whole master file.
    /// With it, the zones that a checkpoint can free.
    fn others_room(
        &self,
        id: &zone::ZoneId,
        index: &Index<'_>,
        caps: Caps,
    ) -> Result<(u64, Vec<(zone::ZoneId, state::JournalPlace)>), UpdateFailed> {
        let mut others = index.total.checked_sub(index.file(id)).ok_or_else(|| {
            UpdateFailed::failed(format!(
                "the files of zone {id} are larger than the files of the revision"
            ))
        })?;
        let heads: Vec<(zone::ZoneId, Head)> = self
            .heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(zone, head)| (zone.clone(), *head))
            .collect();
        let mut held_back: std::collections::BTreeSet<zone::ZoneId> = self
            .stopped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        held_back.extend(
            self.at_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .cloned(),
        );
        // A zone that the running revision lists as unmarked serves its files, which an older
        // head does not show, so its journal can hold what the zone served lacks.
        held_back.extend(
            index
                .record
                .unmarked
                .iter()
                .filter_map(|listed| zone::ZoneId::new(listed).ok()),
        );
        let mut due = Vec::new();
        for (zone, head) in &heads {
            if zone == id || held_back.contains(zone) {
                continue;
            }
            let file = index.file(zone);
            let room = match *head {
                Head::Unsettled { .. } => past_file(caps.file, file),
                Head::At { place, history, .. } if index.past_base(zone, place) => {
                    due.push((zone.clone(), place));
                    match index
                        .zones
                        .get(zone)
                        .filter(|served| served.stopped().is_none())
                    {
                        Some(served) => {
                            let key = index.key(zone, Some((place, history)));
                            past_file(self.text_bound_of(zone, served, key), file)
                        }
                        None => past_file(caps.file, file),
                    }
                }
                Head::At { .. } => 0,
            };
            others = others.saturating_add(room);
        }
        for zone in held_back.iter().filter(|zone| *zone != id) {
            others = others.saturating_add(past_file(caps.file, index.file(zone)));
        }
        Ok((others, due))
    }

    /// The bound of the text of zone `id` after `change`, and why the change leaves no room for a
    /// checkpoint, where it does not. `before` is the zone that the snapshot `published` serves,
    /// and `after` the zone that the change gives.
    ///
    /// The zone after must fit one master file, and the configuration must fit the whole once
    /// every zone with a transaction past its base is checkpointed. Where it does not, only a
    /// change whose zone after writes a shorter export passes, so a zone past a cap can shrink.
    /// A bound that does not hold the change is a drift, which refuses the change and drops the
    /// bound, so the next update counts it again.
    pub(super) fn room_after(
        &self,
        id: &zone::ZoneId,
        (before, after): (&zone::Zone, &zone::Zone),
        change: &zone::Change,
        published: &crate::live::Snapshot,
    ) -> Result<(Carried, Option<NoRoom>), UpdateFailed> {
        let record = self.record_of(published.revision)?;
        let index = Index::of(&record, published);
        let place = match self.head(id) {
            Some(Head::At { place, history, .. }) => Some((place, history)),
            _ => None,
        };
        let bound_before = self.text_bound_of(id, before, index.key(id, place));
        let Some(bound_after) = change.text_bound_after(bound_before) else {
            self.checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .texts
                .remove(id);
            return Err(UpdateFailed::failed(format!(
                "the bound of the text of zone {id} ({bound_before} octets) is less than the \
                 records that the update removes, so it is counted again at the next update"
            )));
        };
        let caps = self.room_caps();
        let (others, due) = self.others_room(id, &index, caps)?;
        let set = others.saturating_add(bound_after.max(index.file(id)));
        let no_room = if bound_after > caps.file {
            Some(NoRoom::File(format!(
                "zone {id} needs up to {bound_after} octets of text at its checkpoint after this \
                 update, and one zone file holds {}. Remove records, or move a subtree of names \
                 into a zone of its own",
                caps.file
            )))
        } else if set > caps.set {
            Some(NoRoom::Set {
                reason: format!(
                    "the configuration needs up to {set} octets once each zone with updates is \
                     checkpointed, after this update of zone {id}, and a whole configuration \
                     holds {}. Remove records, or make the configuration smaller",
                    caps.set
                ),
                due,
            })
        } else {
            None
        };
        let carried = Carried {
            key: index.key(id, None),
            octets: bound_after,
        };
        // A zone past a cap by its bound takes a change that shortens its text, where the export
        // after, which a checkpoint falls back to, fits one file and the set. A zone past a cap by
        // its export takes none, and an edit of its files makes room.
        if no_room.is_some() {
            let length = |zone: &zone::Zone| u64::try_from(zone.export().len()).unwrap_or(u64::MAX);
            let export = length(after);
            if export < length(before)
                && export <= caps.file
                && others.saturating_add(export) <= caps.set
            {
                return Ok((carried, None));
            }
        }
        Ok((carried, no_room))
    }

    /// The most octets that the checkpoint of `id` keeps as its text: one master file, and what
    /// the whole configuration leaves once every other zone with updates is checkpointed. Zero
    /// where the others leave nothing, so the checkpoint writes the export.
    pub(super) fn checkpoint_room(
        &self,
        id: &zone::ZoneId,
        published: &crate::live::Snapshot,
    ) -> Result<u64, UpdateFailed> {
        let record = self.record_of(published.revision)?;
        let index = Index::of(&record, published);
        let caps = self.room_caps();
        let (others, _) = self.others_room(id, &index, caps)?;
        // Where the others take the whole set already, the kept text has no room, and the
        // checkpoint writes the export, which their count leaves space for.
        Ok(match caps.set.checked_sub(others) {
            Some(left) => left.min(caps.file),
            None => 0,
        })
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread counted the bound of a zone record by record.
    pub(super) static TEXT_COUNTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
