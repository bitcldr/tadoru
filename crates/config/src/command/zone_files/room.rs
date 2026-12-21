//! The room that the checkpoint of each zone needs, which every writer of a zone counts before it
//! appends.
//!
//! A checkpoint writes the zone at its head as `records.zone` in a generation, and the generation
//! holds one master file to [`settings::MAX_ZONE_FILE_BYTES`] and the whole configuration to
//! [`crate::command::MAX_TOTAL_BYTES`]. A change of records makes no generation, so nothing else holds it
//! to either. [`zone::Zone::text_bound`] bounds the export of a zone. A checkpoint writes the
//! export, or a kept text that fits the room that the other zones leave. So a change that leaves
//! every zone within the file and the set within the whole leaves every checkpoint writable.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tadoru_core::Revision;

use crate::command::journal::updates::Head;
use crate::command::{ConfigManager, UpdateFailed};
use crate::generation::{ConfigGeneration, FileEntry, FileSet};

/// The caps of the room: one master file, and the whole configuration. A test sets smaller ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Caps {
    pub(in crate::command) file: u64,
    pub(in crate::command) set: u64,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            file: settings::MAX_ZONE_FILE_BYTES,
            set: crate::command::MAX_TOTAL_BYTES,
        }
    }
}

/// What the bound of a zone was counted for: the place of its head with the digest of the journal
/// up to it, or none at its files, and the digests of its `records.zone` and its `zone.toml`. The
/// zone served is a function of these, so a revision that changes none of them keeps the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct BoundKey {
    place: Option<(state::JournalPlace, [u8; 32])>,
    records: [u8; 32],
    meta: [u8; 32],
}

/// [`zone::Zone::text_bound`] of a zone as this process served it, under the key it was counted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct TextBound {
    key: BoundKey,
    octets: u64,
}

/// The bound of a zone after a change, with the files it was counted for, which the place of the
/// append completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::command) struct Carried {
    key: BoundKey,
    octets: u64,
}

impl Carried {
    /// The bound that the change carries, for a test.
    #[cfg(test)]
    pub(in crate::command) fn octets(&self) -> u64 {
        self.octets
    }
}

/// Why a change leaves no room for a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::command) enum NoRoom {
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
    fn of(record: &'a ConfigGeneration, published: &'a settings::live::Snapshot) -> Self {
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
        let path: PathBuf = Path::new(crate::ZONES_DIR).join(zone.as_str()).join(name);
        self.files.get(path.as_path()).copied()
    }

    /// The size of the `records.zone` of `zone`, or 0 where the revision holds none.
    fn file(&self, zone: &zone::ZoneId) -> u64 {
        self.entry(zone, settings::zones::RECORDS)
            .map_or(0, |entry| entry.bytes)
    }

    fn key(&self, zone: &zone::ZoneId, place: Option<(state::JournalPlace, [u8; 32])>) -> BoundKey {
        let digest = |name: &str| self.entry(zone, name).map_or([0; 32], |entry| entry.digest);
        BoundKey {
            place,
            records: digest(settings::zones::RECORDS),
            meta: digest(settings::zones::META),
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

/// [`zone::Zone::text_bound`] of `zone`, counted record by record, which a test counts.
fn counted(zone: &zone::Zone) -> u64 {
    #[cfg(test)]
    TEXT_COUNTS.with(|counts| counts.set(counts.get() + 1));
    zone.text_bound()
}

/// The running revision of a generation, and whether the generation leaves a zone as that revision
/// holds it.
pub(in crate::command) type Running<'a> = (
    Option<&'a ConfigGeneration>,
    &'a dyn Fn(&zone::ZoneId) -> bool,
);

/// Who asks for the count of the room of a generation: the write path with the payload of the
/// command, the recovery of a staged revision, whose payload no row keeps, or a dry run.
pub(in crate::command) enum Check<'a> {
    Write(&'a crate::command::Payload),
    Recovery,
    /// A dry run of a hand edit: refused as `Write` is, and
    /// it notes no zone due for room and keeps no bound of a text, so the next save finds the
    /// state that it would have found with no dry run.
    Dry,
}

/// The room of the set of a generation, as [`ConfigManager::generation_set`] counts it.
struct GenerationCount {
    total: u64,
    /// The zones with updates past their base, which a checkpoint of the tick frees.
    due: Vec<(zone::ZoneId, state::JournalPlace)>,
    /// The zones with updates past their base that are frozen, whose room waits for their thaw.
    frozen: Vec<zone::ZoneId>,
    /// The zones that count one whole master file, for which no checkpoint comes on its own.
    held: Vec<zone::ZoneId>,
    /// A lower bound of the count of the running revision, where the generation names it.
    parent_floor: Option<u64>,
}

/// What a refusal or a warning of the room of the set says: the count, the cap, `then`, and the
/// zones that free room and how. It promises a checkpoint only for the zones that the tick takes.
fn room_problem(count: &GenerationCount, caps: Caps, then: &str) -> String {
    let names = |zones: &mut dyn Iterator<Item = &zone::ZoneId>| {
        zones
            .map(zone::ZoneId::as_str)
            .collect::<Vec<&str>>()
            .join(", ")
    };
    let mut problem = format!(
        "the configuration needs up to {} octets once each zone with updates is checkpointed, and \
         a whole configuration holds {}. {then}",
        count.total, caps.set
    );
    if !count.due.is_empty() {
        problem.push_str(&format!(
            " These zones are noted due, and each checkpoint gives back the room past its file: {}.",
            names(&mut count.due.iter().map(|(zone, _)| zone))
        ));
    }
    if !count.frozen.is_empty() {
        problem.push_str(&format!(
            " These zones are frozen, and their room comes back with the checkpoint after their \
             thaw: {}.",
            names(&mut count.frozen.iter())
        ));
    }
    if !count.held.is_empty() {
        problem.push_str(&format!(
            " These zones count one whole master file, and no checkpoint comes for them on its own: \
             {}. Each gives its room back once its journal binds to its files again. \
             `tadoru zone checkpoint <zone-id>` binds a zone listed as unmarked whose journal is \
             whole. `tadoru zone journal cut <zone-id>` binds a zone that the server stops for a \
             damaged journal, where the ledger anchors the journal, and keeps its whole updates. \
             `tadoru zone journal remake <zone-id>` binds a zone that the server stops for its \
             journal or that serves its files, and drops the updates past its files. A zone whose \
             last update did not settle binds at the next start.",
            names(&mut count.held.iter())
        ));
    }
    problem
}

/// The room past its file that a zone takes, with a text of `text` octets: never less than none.
fn past_file(text: u64, file: u64) -> u64 {
    text.max(file) - file
}

impl ConfigManager {
    /// The caps of the room.
    pub(in crate::command) fn room_caps(&self) -> Caps {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .caps
    }

    /// Make the caps of the room `file` and `set`, for a test whose zones hold a few records.
    #[cfg(test)]
    pub(in crate::command) fn set_room_for_tests(&self, file: u64, set: u64) {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .caps = Caps { file, set };
    }

    /// [`zone::Zone::text_bound`] of `served`, the zone `id` as the snapshot serves it, which the
    /// files and the place of `key` give. Counted record by record once, and kept for that key where `keep` says so.
    fn text_bound_of(
        &self,
        id: &zone::ZoneId,
        served: &zone::Zone,
        key: BoundKey,
        keep: bool,
    ) -> u64 {
        if let Some(kept) = self.noted_text_bound(id, key) {
            return kept;
        }
        let octets = counted(served);
        if keep {
            self.note_text_bound(id, key, octets);
        }
        octets
    }

    /// The bound that [`ConfigManager::note_text_bound`] kept for zone `id` and `key`.
    fn noted_text_bound(&self, id: &zone::ZoneId, key: BoundKey) -> Option<u64> {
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
    pub(in crate::command) fn kept_text_bound(&self, id: &zone::ZoneId) -> Option<u64> {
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
    pub(in crate::command) fn kept_history(&self, id: &zone::ZoneId) -> Option<[u8; 32]> {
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
    pub(in crate::command) fn set_text_bound_for_tests(&self, id: &zone::ZoneId, octets: u64) {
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

    /// Move the key of the cached text bound of zone `id` at `place` from the history `old` to
    /// `new`, as the prune of its journal moves its head. A bound under another key stays as it is.
    pub(in crate::command) fn move_text_bound(
        &self,
        id: &zone::ZoneId,
        place: state::JournalPlace,
        old: [u8; 32],
        new: [u8; 32],
    ) {
        let mut checkpoints = self
            .checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(kept) = checkpoints.texts.get_mut(id)
            && kept.key.place == Some((place, old))
        {
            kept.key.place = Some((place, new));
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
    pub(in crate::command) fn note_carried(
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
    pub(in crate::command) fn note_checkpointed_bound(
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
        self.recorded_generation(Revision::new(revision))
            .map_err(UpdateFailed::from)?
            .ok_or_else(|| {
                UpdateFailed::failed(format!(
                    "the record of revision {revision} cannot be read, so nothing says how large \
                     its files are"
                ))
            })
    }
}

impl crate::command::Locked<'_> {
    /// The room of the set without the zone `id`: every file of the running revision but the
    /// `records.zone` of `id`, and the room past its file of every other zone with a transaction
    /// past its base. With no `id`, the room of the whole set. Each such zone that the snapshot serves whole counts its bound. A zone held
    /// stopped or at its files, one whose head did not settle, and one that the snapshot does not
    /// serve can lack part of its journal in the zone served, so it counts one whole master file.
    /// With it, the zones by how their room comes back, as [`room_problem`] names them: the zones
    /// that a checkpoint of the tick frees, the frozen ones, which wait for their thaw, and the
    /// ones held back or with a head that did not settle, for which no checkpoint comes. A bound
    /// counted here is kept for the next count only with `keep`.
    fn others_room(
        &self,
        id: Option<&zone::ZoneId>,
        index: &Index<'_>,
        caps: Caps,
        keep: bool,
    ) -> Result<GenerationCount, UpdateFailed> {
        let own = id.map_or(0, |id| index.file(id));
        let mut others = index.total.checked_sub(own).ok_or_else(|| {
            UpdateFailed::failed(
                "the files of a zone are larger than the files of the revision".to_string(),
            )
        })?;
        let heads: Vec<(zone::ZoneId, Head)> = self
            .heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(zone, head)| (zone.clone(), *head))
            .collect();
        let mut held_back: std::collections::BTreeSet<zone::ZoneId> =
            self.zone_book().stopped_ids().into_iter().collect();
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
        let (mut due, mut frozen, mut held) = (Vec::new(), Vec::new(), Vec::new());
        for (zone, head) in &heads {
            if Some(zone) == id || held_back.contains(zone) {
                continue;
            }
            let file = index.file(zone);
            let room = match *head {
                Head::Unsettled { .. } => {
                    held.push(zone.clone());
                    past_file(caps.file, file)
                }
                Head::At { place, history, .. } if index.past_base(zone, place) => {
                    // The tick checkpoints no frozen zone, so its room waits for its thaw.
                    let is_frozen = index
                        .zones
                        .get(zone)
                        .is_some_and(|served| served.frozen().is_some());
                    match is_frozen {
                        true => frozen.push(zone.clone()),
                        false => due.push((zone.clone(), place)),
                    }
                    match index
                        .zones
                        .get(zone)
                        .filter(|served| served.stopped().is_none())
                    {
                        Some(served) => {
                            let key = index.key(zone, Some((place, history)));
                            past_file(self.text_bound_of(zone, served, key, keep), file)
                        }
                        None => past_file(caps.file, file),
                    }
                }
                Head::At { .. } => 0,
            };
            others = others.saturating_add(room);
        }
        for zone in held_back.iter().filter(|zone| Some(*zone) != id) {
            others = others.saturating_add(past_file(caps.file, index.file(zone)));
            held.push(zone.clone());
        }
        held.sort();
        Ok(GenerationCount {
            total: others,
            due,
            frozen,
            held,
            parent_floor: None,
        })
    }
}

impl crate::command::Locked<'_> {
    /// The bound of the text of zone `id` after `change`, and why the change leaves no room for a
    /// checkpoint, where it does not. `before` is the zone that the snapshot `published` serves,
    /// and `after` the zone that the change gives.
    ///
    /// The zone after must fit one master file, and the configuration must fit the whole once
    /// every zone with a transaction past its base is checkpointed. Where it does not, only a
    /// change whose zone after writes a shorter export passes, so a zone past a cap can shrink.
    /// A bound that does not hold the change is a drift, which refuses the change and drops the
    /// bound, so the next update counts it again.
    pub(in crate::command) fn room_after(
        &self,
        id: &zone::ZoneId,
        (before, after): (&zone::Zone, &zone::Zone),
        change: &zone::Change,
        published: &settings::live::Snapshot,
    ) -> Result<(Carried, Option<NoRoom>), UpdateFailed> {
        let record = self.record_of(published.revision.value())?;
        let index = Index::of(&record, published);
        let place = match self.head(id) {
            Some(Head::At { place, history, .. }) => Some((place, history)),
            _ => None,
        };
        let bound_before = self.text_bound_of(id, before, index.key(id, place), true);
        let Some(bound_after) = change.text_bound_after(before, bound_before) else {
            self.checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .texts
                .remove(id);
            return Err(UpdateFailed::failed(format!(
                "the bound of the text of zone {id} ({bound_before} octets) is less than the \
                 records that the change removes, so it is counted again at the next change"
            )));
        };
        let caps = self.room_caps();
        let count = self.others_room(Some(id), &index, caps, true)?;
        let others = count.total;
        let set = others.saturating_add(bound_after.max(index.file(id)));
        let no_room = if bound_after > caps.file {
            Some(NoRoom::File(format!(
                "zone {id} needs up to {bound_after} octets of text at its checkpoint after this \
                 change, and one zone file holds {}. Remove records, or move a subtree of names \
                 into a zone of its own",
                caps.file
            )))
        } else if set > caps.set {
            // The zones that free room, and how, so the refusal promises a checkpoint only for
            // the zones that the tick takes. Review found the checkpoints promised where none
            // was due.
            let count = GenerationCount {
                total: set,
                ..count
            };
            let then = format!(
                "This change of zone {id} needs that room. Remove records, or make the \
                 configuration smaller."
            );
            Some(NoRoom::Set {
                reason: room_problem(&count, caps, &then)
                    .trim_end_matches('.')
                    .to_string(),
                due: count.due,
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
        // its export takes none, and an edit of its files makes room. A change of times alone that
        // does not grow the bound, a new time or a clear, also passes where its export is no
        // longer: a refresh of a zone past a cap writes a mark of the same length. Its export must
        // still fit, so a zone past a cap by its export takes no refresh either. Review found a
        // refresh that passed every cap planned.
        if no_room.is_some() {
            let length = |zone: &zone::Zone| u64::try_from(zone.export().len()).unwrap_or(u64::MAX);
            let export = length(after);
            let times_alone = bound_after <= bound_before && change.changes_times_alone(before);
            let no_longer = match times_alone {
                true => export <= length(before),
                false => export < length(before),
            };
            if no_longer && export <= caps.file && others.saturating_add(export) <= caps.set {
                return Ok((carried, None));
            }
        }
        Ok((carried, no_room))
    }
}

impl crate::command::Locked<'_> {
    /// The most octets that the checkpoint of `id` keeps as its text: one master file, and what
    /// the whole configuration leaves once every other zone with updates is checkpointed. Zero
    /// where the others leave nothing, so the checkpoint writes the export.
    pub(in crate::command) fn checkpoint_room(
        &self,
        id: &zone::ZoneId,
        published: &settings::live::Snapshot,
    ) -> Result<u64, UpdateFailed> {
        let record = self.record_of(published.revision.value())?;
        let index = Index::of(&record, published);
        let caps = self.room_caps();
        let others = self.others_room(Some(id), &index, caps, true)?.total;
        // Where the others take the whole set already, the kept text has no room, and the
        // checkpoint writes the export, which their count leaves space for.
        Ok(match caps.set.checked_sub(others) {
            Some(left) => left.min(caps.file),
            None => 0,
        })
    }
}

impl crate::command::Locked<'_> {
    /// The room of the set of a generation before it is staged, and the zones that a checkpoint
    /// can free in it. It is every file of `files`, and the room past its file of each zone that
    /// `marks` records with a transaction past its base, as the writers count it
    /// ([`ConfigManager::others_room`]). Each such zone that `snapshot` serves whole counts its
    /// bound. A zone that the snapshot serves stopped, one that `marks` lists as unmarked, one that
    /// this process holds stopped or at its files, and one whose head did not settle count one
    /// whole master file. The bound of a zone that `unchanged` says the generation leaves as the
    /// running revision `parent` holds it takes the digest of its records from `parent`, so the
    /// bound that the writers carry needs no count. Its `zone.toml` is always hashed as staged:
    /// `record_expiry` changes how the records read, and so their bound, while the journal still
    /// replays. Any other zone hashes its two files. A bound counted here is kept for the next
    /// count only with `keep`, which a dry run does not give.
    fn generation_set(
        &self,
        keep: bool,
        (files, marks): (&FileSet, &crate::generation::Marks),
        (snapshot, replay): (
            &settings::live::Snapshot,
            &crate::command::journal::updates::GenerationReplay,
        ),
        (parent, unchanged): Running<'_>,
    ) -> GenerationCount {
        use sha2::Digest as _;
        let caps = self.room_caps();
        let path_of = |zone: &zone::ZoneId, name: &str| {
            Path::new(crate::ZONES_DIR).join(zone.as_str()).join(name)
        };
        let length = |bytes: &[u8]| u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let file = |zone: &zone::ZoneId| {
            files
                .get(&path_of(zone, settings::zones::RECORDS))
                .map_or(0, |(bytes, _)| length(bytes))
        };
        let recorded = parent.map(|parent| {
            parent
                .manifest
                .iter()
                .map(|entry| (entry.path.as_path(), entry.digest))
                .collect::<HashMap<&Path, [u8; 32]>>()
        });
        let staged = |path: &Path| -> [u8; 32] {
            files
                .get(path)
                .map_or([0; 32], |(bytes, _)| sha2::Sha256::digest(bytes).into())
        };
        let digest = |zone: &zone::ZoneId, name: &str| {
            let path = path_of(zone, name);
            if unchanged(zone)
                && name != settings::zones::META
                && let Some(digest) = recorded
                    .as_ref()
                    .and_then(|recorded| recorded.get(path.as_path()))
            {
                return *digest;
            }
            staged(&path)
        };
        // Whether the generation reads the records of `zone` as `parent` does: unchanged, and with
        // the same `zone.toml`, whose `record_expiry` decides how a mark reads.
        let same_reading = |zone: &zone::ZoneId| {
            let meta = path_of(zone, settings::zones::META);
            unchanged(zone)
                && recorded
                    .as_ref()
                    .and_then(|recorded| recorded.get(meta.as_path()))
                    .is_some_and(|digest| *digest == staged(&meta))
        };
        let mut total = files.values().fold(0u64, |total, (bytes, _)| {
            total.saturating_add(length(bytes))
        });
        // A lower bound of the count of the running revision, which needs no live snapshot: its
        // files, and the term of each zone that this generation leaves as it was, with the same
        // base and the same reading, which is the same term in both counts. A zone that the generation changes counts
        // nothing in it, so it never passes the true count of the running revision.
        let mut parent_floor = parent.map(|parent| {
            parent
                .manifest
                .iter()
                .fold(0u64, |total, entry| total.saturating_add(entry.bytes))
        });
        let parent_base = |zone: &zone::ZoneId| {
            parent.and_then(|parent| {
                parent
                    .journals
                    .iter()
                    .find(|marks| marks.zone == zone.as_str())
                    .map(|marks| marks.base)
            })
        };
        let listed_in_parent = |zone: &zone::ZoneId| {
            parent
                .is_some_and(|parent| parent.unmarked.iter().any(|listed| listed == zone.as_str()))
        };
        let served: HashMap<&zone::ZoneId, &zone::Zone> = snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == zone::Origin::Operator)
            .map(|zone| (zone.id(), zone))
            .collect();
        let mut held_back: std::collections::BTreeSet<zone::ZoneId> =
            self.zone_book().stopped_ids().into_iter().collect();
        held_back.extend(
            self.at_files
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .cloned(),
        );
        held_back.extend(
            marks
                .unmarked
                .iter()
                .filter_map(|listed| zone::ZoneId::new(listed).ok()),
        );
        held_back.extend(
            served
                .iter()
                .filter(|(_, zone)| zone.stopped().is_some())
                .map(|(id, _)| (*id).clone()),
        );
        held_back.extend(
            self.heads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|(_, head)| matches!(head, Head::Unsettled { .. }))
                .map(|(zone, _)| zone.clone()),
        );
        // Only the zones that this generation serves: a zone that it deletes takes no room. A
        // secondary keeps no journal, so its stop holds back no journal to come: a secondary with
        // no copy yet, or with an expired copy, takes no room of a held zone.
        held_back.retain(|zone| served.contains_key(zone) && !snapshot.secondaries.contains(zone));
        // The zones held back by this process, which hold back the running revision as much.
        let held_by_process: std::collections::BTreeSet<zone::ZoneId> = {
            self.zone_book().with_stopped(|stopped| {
                let at_files = self
                    .at_files
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let heads = self
                    .heads
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                held_back
                    .iter()
                    .filter(|zone| {
                        stopped.contains_key(*zone)
                            || at_files.contains_key(*zone)
                            || matches!(heads.get(*zone), Some(Head::Unsettled { .. }))
                    })
                    .cloned()
                    .collect()
            })
        };
        let frozen: std::collections::BTreeSet<zone::ZoneId> = self
            .frozen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect();
        let mut frozen_zones = Vec::new();
        let mut due = Vec::new();
        for marked in &marks.zones {
            let Ok(zone) = zone::ZoneId::new(&marked.zone) else {
                continue;
            };
            if held_back.contains(&zone)
                || (marked.base.journal == marked.head.journal
                    && marked.base.sequence == marked.head.sequence)
            {
                continue;
            }
            let place = state::JournalPlace {
                journal: marked.head.journal,
                sequence: marked.head.sequence,
            };
            // The tick never checkpoints a frozen zone, so its room waits for its thaw.
            if frozen.contains(&zone) {
                frozen_zones.push(zone.clone());
            } else {
                due.push((zone.clone(), place));
            }
            let room = match served.get(&zone) {
                Some(zone_served) => {
                    // The digest of the journal up to the head, where the replay of this
                    // generation or a head of this process at the same place gives it. Without
                    // it, the bound is counted and not kept.
                    let history =
                        replay
                            .head_of(&zone)
                            .or_else(|| self.head(&zone))
                            .and_then(|head| match head {
                                Head::At {
                                    place: at, history, ..
                                } if at == place => Some(history),
                                _ => None,
                            });
                    let bound = match history {
                        Some(history) => {
                            let key = BoundKey {
                                place: Some((place, history)),
                                records: digest(&zone, settings::zones::RECORDS),
                                meta: digest(&zone, settings::zones::META),
                            };
                            self.text_bound_of(&zone, zone_served, key, keep)
                        }
                        None => counted(zone_served),
                    };
                    past_file(bound, file(&zone))
                }
                None => past_file(caps.file, file(&zone)),
            };
            total = total.saturating_add(room);
            if same_reading(&zone) && parent_base(&zone) == Some(marked.base) {
                parent_floor = parent_floor.map(|floor| floor.saturating_add(room));
            }
        }
        for zone in &held_back {
            let room = past_file(caps.file, file(zone));
            total = total.saturating_add(room);
            if unchanged(zone)
                && (held_by_process.contains(zone)
                    || (listed_in_parent(zone)
                        && marks.unmarked.iter().any(|listed| listed == zone.as_str())))
            {
                parent_floor = parent_floor.map(|floor| floor.saturating_add(room));
            }
        }
        GenerationCount {
            total,
            due,
            frozen: frozen_zones,
            held: held_back.into_iter().collect(),
            parent_floor,
        }
    }
}

impl crate::command::Locked<'_> {
    /// The room of the whole set of the running revision `parent`, as the writers count it, where
    /// the live snapshot serves that revision. A bound counted here is kept only with `keep`.
    pub(in crate::command) fn running_set(
        &self,
        parent: &ConfigGeneration,
        keep: bool,
    ) -> Option<u64> {
        let live = self.live.as_ref()?.snapshot();
        if live.revision != parent.revision {
            return None;
        }
        let index = Index::of(parent, &live);
        self.others_room(None, &index, self.room_caps(), keep)
            .ok()
            .map(|count| count.total)
    }
}

impl crate::command::Locked<'_> {
    /// Refuse a generation of an operator, or a thaw, that raises the room of the set past the
    /// whole configuration. A generation that does not raise it passes, even past the cap, so an
    /// operator can always make the configuration smaller. A refusal notes the zones with updates
    /// due for room, and names the zones that count a whole file, for which no checkpoint comes on
    /// its own.
    ///
    /// A rollback and an adoption, which a restore and a start submit, are the ways out of a bad
    /// revision, so they warn instead and activate, as they pass the refusals that read the
    /// clock. So does the recovery of a staged revision, which a build before this check can have
    /// staged. The zones with updates are noted due for room all the same, and `room_after`
    /// refuses each update that grows a zone until there is room again. A checkpoint is not
    /// counted at all. It never leaves the count past the whole configuration: it keeps a text
    /// only where it fits what the others leave, and otherwise writes the export, which its bound
    /// holds.
    pub(in crate::command) fn check_generation_room(
        &self,
        check: Check<'_>,
        set: (&FileSet, &crate::generation::Marks),
        served: (
            &settings::live::Snapshot,
            &crate::command::journal::updates::GenerationReplay,
        ),
        running: Running<'_>,
    ) -> Result<(), crate::command::CommandError> {
        let warn_only = match check {
            Check::Write(crate::command::Payload::Checkpoint { .. }) => return Ok(()),
            Check::Write(
                crate::command::Payload::Rollback { .. } | crate::command::Payload::Adopt,
            )
            | Check::Recovery => true,
            Check::Write(_) | Check::Dry => false,
        };
        let dry = matches!(check, Check::Dry);
        let caps = self.room_caps();
        let count = self.generation_set(!dry, set, served, running);
        let total = count.total;
        if total <= caps.set {
            return Ok(());
        }
        // The count of the running revision: from the live snapshot where it serves that revision,
        // and else, as in the command line or at the reconcile of a start, the lower bound of the
        // count. The larger of the two is still no more than the true count.
        let before = running
            .0
            .and_then(|parent| self.running_set(parent, !dry))
            .max(count.parent_floor);
        // The escape keeps an operator able to make the configuration smaller. A way out of a bad
        // revision is never refused, so it warns whenever the count passes the whole.
        if !warn_only && before.is_some_and(|before| total <= before) {
            return Ok(());
        }
        let now = std::time::Instant::now();
        for (zone, place) in count.due.iter().filter(|_| !dry) {
            self.note_room(zone, *place, now);
        }
        if warn_only {
            let problem = room_problem(
                &count,
                caps,
                "A rollback, a restore or the recovery of a staged revision activates all the \
                 same, and each update that grows a zone is refused until there is room again.",
            );
            tracing::warn!(needs = total, holds = caps.set, "{problem}");
            #[cfg(test)]
            ROOM_WARNINGS.with(|warnings| warnings.set(warnings.get() + 1));
            return Ok(());
        }
        Err(crate::command::CommandError::Invalid(
            settings::ConfigError::invalid(
                &self.roots.config.path,
                "configuration",
                room_problem(&count, caps, "Make the configuration smaller."),
            ),
        ))
    }
}

#[cfg(test)]
thread_local! {
    /// How many times this thread counted the bound of a zone record by record.
    pub(in crate::command) static TEXT_COUNTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// How many times this thread warned that a rollback or a restore passes the room of the set.
    pub(in crate::command) static ROOM_WARNINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
