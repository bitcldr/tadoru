//! The state of each zone, published beside the live snapshot.
//!
//! A reader of the zones takes no lock of the applier. It loads one pointer, a [`ZoneView`], that
//! holds a snapshot and the state of each zone in it, published together. So a reader gets the
//! view before a writer or the view after it, each whole, and never half of a change.
//!
//! As the applier lets its lock go, it builds the view of what the writer left and publishes it
//! ([`ConfigManager::publish_view`]). Until then a reader gets the view before. The query path
//! switches inside the writer, before the view is published, so for that moment a reader can see
//! the zones before while the query path already serves the zones after.
//!
//! A writer that panics under the lock leaves a view whose states do not read
//! ([`ConfigManager::lose_view`]): what it changed is not known. The next writer builds the view
//! again.
//!
//! The states are not in `Live`, because one swap of `Live` cannot carry them. The heads and the
//! reasons at the files settle after the swap: a hook that panics must leave them as they were.
//!
//! A writer that changed nothing builds no view. A view keeps what it was built from: the
//! snapshot, and how many times the heads and the zones at their files were taken to change
//! ([`Counted`]).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LockResult, Mutex, MutexGuard, PoisonError};
use tadoru_core::Revision;

use sha2::Digest as _;
use state::JournalPlace;
use zone::Origin;

use super::ConfigManager;
use crate::command::ZonesHandle;
#[cfg(test)]
use crate::command::journal::updates::tests as updates_tests;
use crate::command::journal::updates::{AtFiles, Head, MarkedAtHead, ZoneState, marked_at_head};

/// The zones of one moment: the live snapshot, and the state of each zone of an operator in it.
#[derive(Debug)]
pub struct ZoneView {
    /// The snapshot that the states belong to.
    pub snapshot: Arc<settings::live::Snapshot>,
    zones: Result<BTreeMap<zone::ZoneId, ZoneStatus>, ZonesUnread>,
    /// The zones that the record of a revision lists at their files, from a read that worked.
    /// Kept for the next view of the same revision, so an update reads no record again. A read
    /// that failed is not kept, and the next writer reads the record again.
    listed: Option<Listed>,
    /// What the states were built from, or `None` where a writer panicked under the lock. The
    /// next writer then builds the view again, whatever changed.
    built: Option<Built>,
    /// What names the record of the revision of the snapshot. `None` where the record
    /// does not read.
    identity: Option<[u8; 32]>,
    /// What the version of the records of each zone with a head `At` names of the head
    /// ([`ZoneView::records_version`]).
    heads: BTreeMap<zone::ZoneId, VersionHead>,
    /// The times of the records of each zone whose times this process knows, with the point of
    /// each. A change makes a new map for its zone alone.
    times: BTreeMap<zone::ZoneId, Arc<super::record_times::KnownTimes>>,
}

/// What the version of the records of a zone names of a head `At`: the
/// zone at its files, where the snapshot serves them, or the journal that it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionHead {
    /// The snapshot serves the files of the zone, though this process holds a head of its
    /// journal: the revision lists the zone with no anchor, the head is of an older revision, or
    /// the files hold the head, as after a checkpoint or a thaw. A start then finds no transaction
    /// to replay, so the version after it is the same. A reason at the files that a writer of
    /// this process notes, such as a missing journal, is none of these: the snapshot still serves
    /// the zone that the head names.
    Files,
    /// The journal up to `place`, after `base`: the base of the marks of the revision where they
    /// name the journal, else the base in its header. `history` is the digest of the journal up to
    /// `place`.
    Journal {
        place: JournalPlace,
        base: u64,
        history: [u8; 32],
    },
}

/// The inputs of the version of the records of one zone in the record of a revision: the files of
/// its directory with their digests, in the order of the paths, and the journal and the base that
/// the marks name.
#[derive(Debug, Clone, Default)]
struct Inputs {
    files: Vec<(std::path::PathBuf, [u8; 32])>,
    marked: Option<([u8; 16], u64)>,
}

/// The zones at their files that one read of the record of `revision` gave.
#[derive(Debug, Clone)]
struct Listed {
    revision: u64,
    /// The count of changes of the zones at their files at the read. A remake that passes its
    /// check takes that map to change it, and can anchor a listed zone, so the record is read
    /// again.
    at_files: u64,
    zones: Arc<AtFiles>,
    /// The zones that the record of `revision` marks at one place as base and head
    /// ([`marked_at_head`]).
    at_head: Arc<MarkedAtHead>,
    /// What names the record of `revision` ([`crate::ConfigGeneration::identity`]).
    identity: [u8; 32],
    /// The inputs of the version of the records of each zone in the record of `revision`.
    inputs: Arc<BTreeMap<zone::ZoneId, Inputs>>,
}

/// The counts of changes that a view was built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Built {
    heads: u64,
    at_files: u64,
    /// The changes of the times of the records, so a write, a failed write and the judgment of the
    /// start each build a new view.
    times: u64,
    /// The zones with an update whose result is not known.
    uncertain: u64,
}

/// The inputs of the version of the records of each zone in `record`: the files under `zones/` by
/// the directory of their zone, and the marks of each zone.
fn inputs_of(record: &crate::ConfigGeneration) -> BTreeMap<zone::ZoneId, Inputs> {
    let mut inputs: BTreeMap<zone::ZoneId, Inputs> = BTreeMap::new();
    for entry in &record.manifest {
        let mut parts = entry.path.components();
        let (Some(first), Some(dir)) = (parts.next(), parts.next()) else {
            continue;
        };
        if first.as_os_str() != crate::ZONES_DIR {
            continue;
        }
        let Some(id) = dir
            .as_os_str()
            .to_str()
            .and_then(|name| zone::ZoneId::new(name).ok())
        else {
            continue;
        };
        inputs
            .entry(id)
            .or_default()
            .files
            .push((entry.path.clone(), entry.digest));
    }
    for marks in &record.journals {
        if let Ok(id) = zone::ZoneId::new(&marks.zone) {
            inputs.entry(id).or_default().marked = Some((marks.base.journal, marks.base.sequence));
        }
    }
    for zone in inputs.values_mut() {
        zone.files.sort();
    }
    inputs
}

/// What the version of the records of zone `id` names of its head `head`, a head `At`, under the
/// running revision `revision` and the record `listed` of it, as
/// [`ConfigManager::version_heads`] says. `None` for a head that is not `At`.
fn version_head(
    revision: u64,
    listed: &Listed,
    id: &zone::ZoneId,
    head: Head,
) -> Option<VersionHead> {
    let Head::At {
        place,
        history,
        revision: at,
        header_base,
    } = head
    else {
        return None;
    };
    let listed_here = listed.zones.iter().any(|(listed, _)| listed == id);
    Some(match at < revision {
        true => VersionHead::Files,
        false => head_in(
            listed.inputs.get(id),
            listed_here,
            place,
            history,
            header_base,
        ),
    })
}

/// What the version of the records of a zone names of a head at `place` of its revision, with the
/// history `history` of its journal up to `place` and the base `header_base` of the header of that
/// journal, where the record of the revision gives the zone `inputs` and `listed` says whether it
/// lists the zone at its files with no anchor: the files where it lists it, or where its marks are
/// at the head, and else the journal after the base of the marks where they name the journal, or
/// after the header base. The view and the recovery of a start read one rule.
fn head_in(
    inputs: Option<&Inputs>,
    listed: bool,
    place: JournalPlace,
    history: [u8; 32],
    header_base: u64,
) -> VersionHead {
    let marked = inputs
        .and_then(|inputs| inputs.marked)
        .filter(|(journal, _)| *journal == place.journal)
        .map(|(_, base)| base);
    match listed || marked == Some(place.sequence) {
        true => VersionHead::Files,
        false => VersionHead::Journal {
            place,
            base: marked.unwrap_or(header_base),
            history,
        },
    }
}

/// The version of the records of zone `id` that the record `record` of a revision gives, were its
/// head the place `place` of that revision with the history `history` of its journal and the header
/// base `header_base`: the version that the view of that revision gives once the head is there.
/// `listed` says whether the record lists the zone at its files with no anchor. `None` where the
/// record holds no file of the zone. The recovery of a start builds the answer of a change from it,
/// with the files of the revision of its row.
pub(super) fn version_in_record(
    record: &crate::ConfigGeneration,
    id: &zone::ZoneId,
    listed: bool,
    (place, history, header_base): (JournalPlace, [u8; 32], u64),
) -> Option<String> {
    let inputs = inputs_of(record);
    let zone = inputs.get(id)?;
    let head = head_in(Some(zone), listed, place, history, header_base);
    Some(version_with(id, &zone.files, head))
}

/// The files of the directory of each zone in `record`, with their digests, in the order of the
/// paths, as the view reads them for the version of the records and the point of the times. The
/// judgment of the start reads a record once for every zone.
pub(super) fn zone_files_of(
    record: &crate::ConfigGeneration,
) -> BTreeMap<zone::ZoneId, Vec<(std::path::PathBuf, [u8; 32])>> {
    inputs_of(record)
        .into_iter()
        .map(|(id, inputs)| (id, inputs.files))
        .collect()
}

#[cfg(test)]
thread_local! {
    /// How many views this thread built, for a test of one build per change.
    pub(super) static VIEWS_BUILT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Why the states of the zones of a view do not read. A reader answers it as a failure of the
/// server, never as a healthy zone, and puts the words of the cause in its answer.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ZonesUnread {
    /// A writer of the configuration panicked while it held the zones.
    #[error(
        "a writer of the configuration failed while it held the zones, so their state is not \
         known until the next writer builds it again"
    )]
    Lost,
    /// No record of the revision reads.
    #[error("revision {revision} has no record that reads, so the state of its zones is not known")]
    NoRecord { revision: Revision },
    /// The record of the revision does not read, for this cause. The `Arc` keeps the view `Clone`.
    #[error("the record of revision {revision} does not read: {cause}")]
    Record {
        revision: Revision,
        #[source]
        cause: Arc<super::CommandError>,
    },
}

impl ZoneView {
    /// The state of each zone of an operator in [`ZoneView::snapshot`], by id, or why the states
    /// do not read: a writer panicked under the lock, or the record of the revision is
    /// missing, names another revision, or does not read. A reader answers that as a failure of
    /// the server, never as a healthy zone.
    pub fn zones(&self) -> Result<&BTreeMap<zone::ZoneId, ZoneStatus>, &ZonesUnread> {
        self.zones.as_ref()
    }

    /// What names the record of the revision of [`ZoneView::snapshot`], or `None` where the record
    /// does not read.
    pub(super) fn identity(&self) -> Option<[u8; 32]> {
        self.identity
    }

    /// The version of the inputs of the records of zone `id` in this view,
    /// opaque to a client, or `None` where the records that the zone serves are not known: the
    /// states do not read, the snapshot holds the zone stopped for its journal, an append or a
    /// publish did not finish, or the view lacks an input. A zone stopped for its journal has none
    /// whatever its state says: a zone that `zone.toml` also turns off is named
    /// [`ZoneState::Off`], and the snapshot holds an empty zone in its place.
    ///
    /// It names what the records of the zone are made from, and nothing else: the zone, each file
    /// of its directory in the running revision with the digest of the manifest, and the head. The
    /// head is the zone at its files wherever the snapshot serves them, or the journal, the base,
    /// the place and the digest of the journal up to the place. So two equal versions of one zone
    /// name the same records, across a restart, a rollback and a restore, and a change of another
    /// zone or of another file moves no version. An edit of the directory that changes no record
    /// moves it too. It reads no file.
    pub fn records_version(&self, id: &zone::ZoneId) -> Option<String> {
        self.version_of(id, self.head_of_version(id)?)
    }

    /// What the version of the records of zone `id` names of its head in this view, where it has
    /// a version ([`ZoneView::records_version`]).
    fn head_of_version(&self, id: &zone::ZoneId) -> Option<VersionHead> {
        let status = self.zones.as_ref().ok()?.get(id)?;
        if status.stopped {
            return None;
        }
        Some(match status.head {
            ZoneHead::Files => VersionHead::Files,
            ZoneHead::At(place) => match self.heads.get(id)? {
                VersionHead::Journal { place: at, .. } if *at != place => return None,
                head => *head,
            },
            ZoneHead::Unsettled => return None,
        })
    }

    /// This view with `times` as its maps of the times, counted `changed`, for the drain, which
    /// changes the maps alone after it built the view. `None` for a view that a writer lost.
    pub(super) fn with_times(
        &self,
        times: BTreeMap<zone::ZoneId, Arc<super::record_times::KnownTimes>>,
        changed: u64,
    ) -> Option<ZoneView> {
        let built = Built {
            times: changed,
            ..self.built?
        };
        Some(ZoneView {
            snapshot: Arc::clone(&self.snapshot),
            zones: self.zones.clone(),
            listed: self.listed.clone(),
            built: Some(built),
            identity: self.identity,
            heads: self.heads.clone(),
            times,
        })
    }

    /// The times of the records of zone `id`, where they are the times of the records of this
    /// view: the version of their point is the version of the zone here.
    /// The page reads a time of a record from it where the lifetime and the off flag of the row
    /// are those of the record.
    pub fn times_of(&self, id: &zone::ZoneId) -> Option<&super::record_times::KnownTimes> {
        let times = self.times.get(id)?;
        let point = times.point.as_ref()?;
        let head = self.head_of_version(id)?;
        let files = &self.listed.as_ref()?.inputs.get(id)?.files;
        (point.version == version_octets(id, files, head)).then_some(times.as_ref())
    }

    /// The point of the times of zone `id` in this view: the version of its
    /// records, the revision and the identity of its record, the digest of its files and its head.
    /// The head is the head that the version names, so a checkpoint, which puts the head in the
    /// files, gives the same point before a restart and after it. `None` where
    /// the zone has no version, or the record of the revision does not read.
    pub(super) fn times_point(&self, id: &zone::ZoneId) -> Option<state::record_times::TimesPoint> {
        let head = self.head_of_version(id)?;
        let files = &self.listed.as_ref()?.inputs.get(id)?.files;
        Some(state::record_times::TimesPoint {
            version: version_octets(id, files, head),
            revision: self.snapshot.revision,
            record: self.identity?,
            files: super::record_times::files_digest(id, files),
            head: match head {
                VersionHead::Files => state::record_times::TimesHead::Files,
                VersionHead::Journal { place, .. } => state::record_times::TimesHead::Journal {
                    id: place.journal,
                    sequence: place.sequence,
                },
            },
        })
    }

    /// The version of the records of zone `id` in this view, were its head `head`, a head `At`
    /// under the revision of the snapshot: the version that [`ZoneView::records_version`] gives
    /// once the head is `head`. It sets no head, so a try of a change with no version known reads
    /// the version before the ledger takes it, and no reader sees it until then. `None` where the
    /// states do not read, the snapshot holds the zone stopped, the head is of another revision or
    /// is not `At`, or the view lacks an input.
    pub(super) fn records_version_at(&self, id: &zone::ZoneId, head: Head) -> Option<String> {
        let status = self.zones.as_ref().ok()?.get(id)?;
        if status.stopped {
            return None;
        }
        let Head::At { revision, .. } = head else {
            return None;
        };
        if revision != self.snapshot.revision {
            return None;
        }
        let version_head = version_head(
            self.snapshot.revision.value(),
            self.listed.as_ref()?,
            id,
            head,
        )?;
        self.version_of(id, version_head)
    }

    /// The version of the records of zone `id`, with the files of its directory in the running
    /// revision and `head`.
    fn version_of(&self, id: &zone::ZoneId, head: VersionHead) -> Option<String> {
        let files = &self.listed.as_ref()?.inputs.get(id)?.files;
        Some(version_with(id, files, head))
    }
}

/// The version of the records of zone `id` with the files `files` of its directory, each with its
/// digest, in the order of the paths, and `head`.
fn version_with(
    id: &zone::ZoneId,
    files: &[(std::path::PathBuf, [u8; 32])],
    head: VersionHead,
) -> String {
    version_octets(id, files, head)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// [`version_with`] as its 16 octets, as the point of the times keeps it.
fn version_octets(
    id: &zone::ZoneId,
    files: &[(std::path::PathBuf, [u8; 32])],
    head: VersionHead,
) -> [u8; 16] {
    let field = |hasher: &mut sha2::Sha256, bytes: &[u8]| {
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(bytes);
    };
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/records-version/3");
    field(&mut hasher, id.as_str().as_bytes());
    hasher.update(u64::try_from(files.len()).unwrap_or(u64::MAX).to_le_bytes());
    for (path, digest) in files {
        field(&mut hasher, path.as_os_str().as_encoded_bytes());
        hasher.update(digest);
    }
    match head {
        VersionHead::Files => hasher.update([0]),
        VersionHead::Journal {
            place,
            base,
            history,
        } => {
            hasher.update([1]);
            hasher.update(place.journal);
            hasher.update(base.to_le_bytes());
            hasher.update(place.sequence.to_le_bytes());
            hasher.update(history);
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let mut octets = [0; 16];
    octets.copy_from_slice(&digest[..16]);
    octets
}

/// The state of one zone of an operator at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneStatus {
    /// What the zone answers where it is not served as usual, and why.
    pub serving: Option<(ZoneState, Arc<str>)>,
    /// Whether the snapshot holds the zone stopped for its journal, whatever `serving` names. A
    /// zone that `zone.toml` turns off is named [`ZoneState::Off`] though the start stops it.
    pub stopped: bool,
    /// The place in the journal of the zone that its records follow.
    pub head: ZoneHead,
}

/// Where the records of a zone stand against its journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneHead {
    /// No transaction of this process or of the replay of the start: the zone serves its files.
    Files,
    /// The zone serves its journal up to this place.
    At(JournalPlace),
    /// An append to the journal, or the publish after it, did not finish, so the records that the
    /// zone serves are not known until the next start.
    Unsettled,
}

impl ZonesHandle<'_> {
    /// The last [`ZoneView`] that the applier published, with no lock. `None` before the applier
    /// first let its lock go with a live snapshot.
    pub fn zone_view(self) -> Option<Arc<ZoneView>> {
        self.manager.view.load_full()
    }

    /// What names the record of `revision`, from the last zone view alone, with no read: `None`
    /// where the view is of another revision or its record did not read. For an async caller,
    /// which reads the ledger on a blocking thread where this gives nothing.
    pub fn viewed_identity(self, revision: Revision) -> Option<[u8; 32]> {
        let view = self.manager.view.load();
        let view = view.as_ref()?;
        (view.snapshot.revision == revision)
            .then(|| view.identity())
            .flatten()
    }
}

impl crate::command::Locked<'_> {
    /// Put in place of the last view one whose states do not read. The applier calls it where a
    /// writer panics under the lock, so a reader never takes the view before as the zones served:
    /// what the writer changed is not known. It keeps the last read of the record of the revision,
    /// and it does not panic.
    pub(super) fn lose_view(&self) {
        // A view that a writer built and did not publish goes too, so no later writer takes it up.
        self.zone_book().forget_prepared();
        let Some(last) = self.view.load_full() else {
            return;
        };
        if last.built.is_none() {
            return;
        }
        self.view.store(Some(Arc::new(ZoneView {
            snapshot: Arc::clone(&last.snapshot),
            zones: Err(ZonesUnread::Lost),
            listed: last.listed.clone(),
            built: None,
            identity: None,
            heads: BTreeMap::new(),
            times: BTreeMap::new(),
        })));
    }

    /// Build the [`ZoneView`] of the live snapshot and publish it. The applier calls it as it lets
    /// its lock go, so every change of the zones, of the heads and of the reasons at the files is
    /// in the view before the next writer starts.
    ///
    /// It builds nothing where the last view reads and was built from the same snapshot, heads and
    /// zones at their files: a refused update leaves the view that it found. A view of the same
    /// revision as the last keeps what the last read of the record of the revision gave, where
    /// that read worked. A read that failed is tried again by the next writer.
    ///
    /// A view that is new sets the gauges of the serial witness: the zones that it stops, from the
    /// zones of the view, and its rows. So they follow each change of the zones that a reader can
    /// see, and they reach a recorder that the publish of a start or of a reload installed after
    /// the witness was read.
    pub(super) fn publish_view(&self) {
        if let Some(view) = self.built_view() {
            let last = self.view.load();
            if !last.as_ref().is_some_and(|last| Arc::ptr_eq(last, &view)) {
                self.set_witness_gauges(&view.snapshot.zones);
            }
            self.view.store(Some(view));
        }
        // The view of this lock is published, or none was built: the next writer starts from the
        // published one alone.
        self.zone_book().forget_prepared();
    }

    /// The view of the zones as they stand now, built where something moved since the last one,
    /// and else the last one, but not stored. A writer under the lock reads it for the version
    /// after its change. `None` where no live pointer is published.
    pub(super) fn built_view(&self) -> Option<Arc<ZoneView>> {
        let live = self.live()?;
        let snapshot = live.snapshot();
        // Counted before the maps are read, so a change after the count builds again next time.
        let built = Built {
            heads: self.heads.changes(),
            at_files: self.at_files.changes(),
            times: self.zone_book().times_maps_changed(),
            uncertain: self.renewal_marks.uncertain_changes(),
        };
        let last = self.view.load_full();
        // The view published last, or the one a writer of this lock built and has not published
        // yet, such as the view of the drain of the times, where nothing moved since: one build for
        // each change. The publish forgets the one it did not take.
        let fresh = |view: &Arc<ZoneView>| {
            view.built == Some(built)
                && view.zones.is_ok()
                && Arc::ptr_eq(&view.snapshot, &snapshot)
        };
        if let Some(last) = &last
            && fresh(last)
        {
            return Some(Arc::clone(last));
        }
        if let Some(prepared) = self.zone_book().prepared()
            && fresh(&prepared)
        {
            return Some(prepared);
        }
        #[cfg(test)]
        VIEWS_BUILT.with(|built| built.set(built.get() + 1));
        let listed = match last.as_ref().and_then(|last| last.listed.clone()) {
            Some(listed)
                if listed.revision == snapshot.revision && listed.at_files == built.at_files =>
            {
                Ok(listed)
            }
            _ => self.read_listed(snapshot.revision.value(), built.at_files),
        };
        let zones = listed
            .as_ref()
            .map(|listed| self.statuses(&snapshot, &listed.zones, &listed.at_head))
            .map_err(ZonesUnread::clone);
        let identity = listed.as_ref().ok().map(|listed| listed.identity);
        let heads = match &listed {
            Ok(listed) => self.version_heads(snapshot.revision.value(), listed),
            Err(_) => BTreeMap::new(),
        };
        let times = self.zone_book().times_maps();
        let view = Arc::new(ZoneView {
            snapshot,
            zones,
            listed: listed.ok(),
            built: Some(built),
            identity,
            heads,
            times,
        });
        self.zone_book().prepare(Arc::clone(&view));
        Some(view)
    }
}

impl ConfigManager {
    /// The zones that the record of `revision` lists at their files, or why it does not read. The
    /// record is read once, for the listing, the marks at the heads, the identity and the inputs.
    fn read_listed(&self, revision: u64, at_files: u64) -> Result<Listed, ZonesUnread> {
        let read = self
            .recorded_with_bytes(Revision::new(revision))
            .and_then(|read| {
                read.map(|(record, bytes)| {
                    let zones = self.listed_in(&record, revision, true)?;
                    Ok((zones, record, bytes))
                })
                .transpose()
            });
        match read {
            Ok(Some((zones, record, bytes))) => Ok(Listed {
                revision,
                at_files,
                zones: Arc::new(zones),
                at_head: Arc::new(marked_at_head(&record)),
                identity: record.identity(&bytes),
                inputs: Arc::new(inputs_of(&record)),
            }),
            Ok(None) => Err(ZonesUnread::NoRecord {
                revision: Revision::new(revision),
            }),
            Err(error) => Err(ZonesUnread::Record {
                revision: Revision::new(revision),
                cause: Arc::new(error),
            }),
        }
    }

    /// What the version of the records of each zone with a head `At` names of it, under the
    /// running revision `revision` and the record `listed` of it. The zone is at its files where
    /// the snapshot serves them: listed with no anchor, with a head of an older revision, or with
    /// the marks of the revision at the head. A zone that the start serves at its files has no
    /// head `At`, and a reason at the files that a writer notes moves no snapshot. Otherwise
    /// the base is the base of the marks where they name the journal of the head. Where they do
    /// not, as for a journal that `made_journal` made under this revision, it is the base in the
    /// header that the head keeps, which the next generation marks. So that generation moves no
    /// version. It reads no file.
    fn version_heads(&self, revision: u64, listed: &Listed) -> BTreeMap<zone::ZoneId, VersionHead> {
        let heads = self.heads.lock().unwrap_or_else(PoisonError::into_inner);
        heads
            .iter()
            .filter_map(|(id, head)| Some((id.clone(), version_head(revision, listed, id, *head)?)))
            .collect()
    }

    /// The state of each zone of an operator in `snapshot`, by id, with `listed` as the zones at
    /// their files that the record of its revision lists, and `at_head` as the zones that it marks
    /// at one place as base and head. Each zone is found by its key, never by a scan.
    fn statuses(
        &self,
        snapshot: &settings::live::Snapshot,
        listed: &[(zone::ZoneId, Arc<str>)],
        at_head: &MarkedAtHead,
    ) -> BTreeMap<zone::ZoneId, ZoneStatus> {
        let mut serving: BTreeMap<zone::ZoneId, (ZoneState, Arc<str>)> = self
            .states_of(snapshot, listed, at_head)
            .into_iter()
            .map(|(id, state, reason)| (id, (state, reason)))
            .collect();
        let heads = self.heads.lock().unwrap_or_else(PoisonError::into_inner);
        snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(|zone| {
                let head = match heads.get(zone.id()) {
                    None => ZoneHead::Files,
                    Some(Head::At { place, .. }) => ZoneHead::At(*place),
                    Some(Head::Unsettled { .. }) => ZoneHead::Unsettled,
                };
                let serving = serving.remove(zone.id());
                let stopped = zone.stopped().is_some();
                (
                    zone.id().clone(),
                    ZoneStatus {
                        serving,
                        head,
                        stopped,
                    },
                )
            })
            .collect()
    }
}

impl ZoneView {
    /// A view of `snapshot` with `zones`, for the tests of a reader: a zone that is unsettled or
    /// stopped, or states that do not read. The inputs of the versions of the records are those of
    /// `inputs_of`, so a zone has a version only where that view gives it its inputs. With no
    /// view, no zone has a version. The next writer builds the view again.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn for_tests(
        snapshot: Arc<settings::live::Snapshot>,
        zones: Result<BTreeMap<zone::ZoneId, ZoneStatus>, ZonesUnread>,
        inputs_of: Option<&ZoneView>,
    ) -> Self {
        Self {
            snapshot,
            zones,
            listed: inputs_of.and_then(|view| view.listed.clone()),
            built: None,
            identity: Some([0; 32]),
            heads: inputs_of.map(|view| view.heads.clone()).unwrap_or_default(),
            times: inputs_of.map(|view| view.times.clone()).unwrap_or_default(),
        }
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a build
    /// fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn for_tests() {}

    /// This view with `times` as the map of the times of zone `id`, or no map where `times` is
    /// `None`, for the tests of a reader: a point of another version, or a row that drifted from
    /// its record. The next writer builds the view again.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn with_times_for_tests(
        &self,
        id: &zone::ZoneId,
        times: Option<super::record_times::KnownTimes>,
    ) -> Self {
        let mut all = self.times.clone();
        match times {
            Some(times) => all.insert(id.clone(), Arc::new(times)),
            None => all.remove(id),
        };
        Self {
            snapshot: Arc::clone(&self.snapshot),
            zones: self.zones.clone(),
            listed: self.listed.clone(),
            built: None,
            identity: self.identity,
            heads: self.heads.clone(),
            times: all,
        }
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a build
    /// fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn with_times_for_tests() {}
}

/// A value behind a lock that counts each time a writer takes it to change it, so the applier
/// builds the view again only after a change ([`ConfigManager::publish_view`]).
///
/// It counts each mutable borrow, whether or not the value then changes. So a count that stays
/// the same means that nothing changed, and a count that moved means that something may have.
/// [`Counted::lock`] gives what [`Mutex::lock`] gives, so a caller reads the poison the same way.
#[derive(Debug, Default)]
pub(super) struct Counted<T> {
    value: Mutex<T>,
    changes: AtomicU64,
}

impl<T> Counted<T> {
    pub(super) fn lock(&self) -> LockResult<CountedGuard<'_, T>> {
        let counted = |guard| CountedGuard {
            guard,
            changes: &self.changes,
        };
        self.value
            .lock()
            .map(counted)
            .map_err(|poisoned| PoisonError::new(counted(poisoned.into_inner())))
    }

    /// How many times a writer took the value to change it.
    pub(super) fn changes(&self) -> u64 {
        self.changes.load(Ordering::Acquire)
    }
}

/// The lock of a [`Counted`], held.
pub(super) struct CountedGuard<'a, T> {
    guard: MutexGuard<'a, T>,
    changes: &'a AtomicU64,
}

impl<T> std::ops::Deref for CountedGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> std::ops::DerefMut for CountedGuard<'_, T> {
    /// Counted before the change, with the lock held, so a reader that counts and then takes the
    /// lock either sees the change or counts it the next time.
    fn deref_mut(&mut self) -> &mut T {
        self.changes.fetch_add(1, Ordering::AcqRel);
        &mut self.guard
    }
}

#[cfg(test)]
mod tests;
