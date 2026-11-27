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

use sha2::Digest as _;
use state::JournalPlace;
use zone::Origin;

use super::ConfigManager;
#[cfg(test)]
use crate::command::journal::updates::tests as updates_tests;
use crate::command::journal::updates::{AtFiles, Head, MarkedAtHead, ZoneState, marked_at_head};

/// The zones of one moment: the live snapshot, and the state of each zone of an operator in it.
#[derive(Debug)]
pub struct ZoneView {
    /// The snapshot that the states belong to.
    pub snapshot: Arc<crate::live::Snapshot>,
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
        if first.as_os_str() != crate::zones::DIR {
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
    NoRecord { revision: u64 },
    /// The record of the revision does not read, for this cause. The `Arc` keeps the view `Clone`.
    #[error("the record of revision {revision} does not read: {cause}")]
    Record {
        revision: u64,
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
        let version_head = version_head(self.snapshot.revision, self.listed.as_ref()?, id, head)?;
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

impl ConfigManager {
    /// The last [`ZoneView`] that the applier published, with no lock. `None` before the applier
    /// first let its lock go with a live snapshot.
    pub fn zone_view(&self) -> Option<Arc<ZoneView>> {
        self.view.load_full()
    }
}

impl crate::command::Locked<'_> {
    /// Put in place of the last view one whose states do not read. The applier calls it where a
    /// writer panics under the lock, so a reader never takes the view before as the zones served:
    /// what the writer changed is not known. It keeps the last read of the record of the revision,
    /// and it does not panic.
    pub(super) fn lose_view(&self) {
        // A view that a writer built and did not publish goes too, so no later writer takes it up.
        self.zone_book().view_prepared.store(None);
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
        self.zone_book().view_prepared.store(None);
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
            times: self
                .zone_book()
                .times
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .maps_changed,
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
        if let Some(prepared) = self.zone_book().view_prepared.load_full()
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
            _ => self.read_listed(snapshot.revision, built.at_files),
        };
        let zones = listed
            .as_ref()
            .map(|listed| self.statuses(&snapshot, &listed.zones, &listed.at_head))
            .map_err(ZonesUnread::clone);
        let identity = listed.as_ref().ok().map(|listed| listed.identity);
        let heads = match &listed {
            Ok(listed) => self.version_heads(snapshot.revision, listed),
            Err(_) => BTreeMap::new(),
        };
        let times = self
            .zone_book()
            .times
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .maps();
        let view = Arc::new(ZoneView {
            snapshot,
            zones,
            listed: listed.ok(),
            built: Some(built),
            identity,
            heads,
            times,
        });
        self.zone_book()
            .view_prepared
            .store(Some(Arc::clone(&view)));
        Some(view)
    }
}

impl ConfigManager {
    /// The zones that the record of `revision` lists at their files, or why it does not read. The
    /// record is read once, for the listing, the marks at the heads, the identity and the inputs.
    fn read_listed(&self, revision: u64, at_files: u64) -> Result<Listed, ZonesUnread> {
        let read = self.recorded_with_bytes(revision).and_then(|read| {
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
            Ok(None) => Err(ZonesUnread::NoRecord { revision }),
            Err(error) => Err(ZonesUnread::Record {
                revision,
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
        snapshot: &crate::live::Snapshot,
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

    /// Publish `view` in place of the one the applier built, for the tests of a reader. The next
    /// writer builds its own again.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn publish_view_for_tests(&self, view: ZoneView) {
        self.view.store(Some(Arc::new(view)));
    }

    /// A build without debug assertions holds no hook above. A twin of its name makes such a build
    /// fail to compile where the gate is lost.
    #[cfg(all(not(test), not(debug_assertions), feature = "test-support"))]
    #[allow(dead_code)]
    fn publish_view_for_tests(&self) {}
}

impl ZoneView {
    /// A view of `snapshot` with `zones`, for the tests of a reader: a zone that is unsettled or
    /// stopped, or states that do not read. The inputs of the versions of the records are those of
    /// `inputs_of`, so a zone has a version only where that view gives it its inputs. With no
    /// view, no zone has a version. The next writer builds the view again.
    #[cfg(any(test, all(debug_assertions, feature = "test-support")))]
    pub fn for_tests(
        snapshot: Arc<crate::live::Snapshot>,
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

#[cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::command::journal::updates::tests::{add, command, restarted, sent_by, stranger};
    use crate::command::tests::{ZONE_META, ZONE_RECORDS, id, manager};
    use crate::live::Live;
    use crate::{ChangeOrigin, Command, Payload};

    /// The command that adds `example-test` from its two files.
    fn add_zone() -> Command {
        let files = |name: &str, content: &str| Payload::CreateFile {
            path: std::path::PathBuf::from(format!("zones/example-test/{name}")),
            content: content.into(),
        };
        Command {
            id: id("add-zone"),
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Batch(vec![
                files("zone.toml", ZONE_META),
                files("records.zone", ZONE_RECORDS),
            ]),
        }
    }

    /// A command that sets `max_retries` to `value`, which changes no zone.
    fn set_retries(name: &str, value: &str) -> Command {
        Command {
            id: id(name),
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::Set {
                path: std::path::PathBuf::from("server.toml"),
                setting: String::from("max_retries"),
                value: String::from(value),
            },
        }
    }

    /// A manager with a live snapshot that serves `example-test`.
    fn serving() -> (tempfile::TempDir, ConfigManager) {
        let (dir, manager) = manager();
        let manager = manager.with_live(Arc::new(Live::starting()));
        manager.submit(add_zone(), 100).unwrap();
        (dir, manager)
    }

    fn example_test() -> zone::ZoneId {
        zone::ZoneId::new("example-test").unwrap()
    }

    /// The applier publishes a view as it lets its lock go: the view of a revision holds the
    /// snapshot of that revision and the state of each zone of an operator in it.
    #[test]
    fn a_command_publishes_the_view_of_its_revision() {
        let (_dir, manager) = serving();
        let view = manager.zone_view().expect("a view");
        let revision = manager.generations.current().unwrap().unwrap();
        assert_eq!(view.snapshot.revision, revision);
        let zones = view.zones().unwrap();
        let status = zones.get(&example_test()).expect("the zone");
        assert_eq!(status.serving, None);
        assert_eq!(status.head, ZoneHead::Files);
        assert!(view.records_version(&example_test()).is_some());
    }

    /// The version of the records of `example-test` in a view built again now.
    fn version_now(manager: &ConfigManager) -> String {
        manager.view.store(None);
        manager.locked_for_tests(|locked| locked.publish_view());
        manager
            .zone_view()
            .unwrap()
            .records_version(&example_test())
            .expect("a version")
    }

    /// The records of `example-test` that the live snapshot serves, as text.
    fn served_text(manager: &ConfigManager) -> String {
        let snapshot = manager.live().unwrap().snapshot();
        let zone = snapshot
            .zones
            .iter()
            .find(|zone| zone.origin() == Origin::Operator && zone.id() == &example_test())
            .unwrap();
        zone.export()
    }

    /// The version names what the records of a zone are made from. The same
    /// view gives the same version. A record of the same revision with another nonce, as after a
    /// restore that brings the revision number back, gives the same version where the files and
    /// the journal are the same. A zone that the view does not hold has none.
    #[cfg(debug_assertions)]
    #[test]
    fn the_version_names_the_inputs_of_the_zone() {
        let (_dir, manager) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let first = version_now(&manager);
        assert_eq!(version_now(&manager), first, "the same inputs");
        let mut record = manager.recorded_generation(revision).unwrap().unwrap();
        record.nonce = Some([0x5a; 16]);
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        assert_eq!(
            version_now(&manager),
            first,
            "another nonce, the same records"
        );
        let view = manager.zone_view().unwrap();
        assert_eq!(
            view.records_version(&zone::ZoneId::new("no-such-zone").unwrap()),
            None
        );
    }

    /// The version moves with a change of its zone alone. A revision that changes another file,
    /// and an update and a checkpoint of another zone, leave it. An update of the zone, an edit of
    /// a file of its directory, and a checkpoint of the zone move it. A first journal that an
    /// update makes under a revision, and the next revision that marks it, leave it as the update
    /// left it. Two states with one version serve the same records.
    #[test]
    fn the_version_moves_with_a_change_of_its_zone_alone() {
        let (_dir, manager) = serving();
        updates_tests::add_room_zone(&manager);
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut note = |manager: &ConfigManager| {
            let version = version_now(manager);
            seen.push((version.clone(), served_text(manager)));
            version
        };
        let start = note(&manager);
        manager.submit(set_retries("r1", "4"), 200).unwrap();
        assert_eq!(note(&manager), start, "another file");
        manager
            .submit_update(updates_tests::other_command("o1", 1), 210)
            .unwrap();
        assert_eq!(note(&manager), start, "an update of another zone");
        manager
            .checkpoint(
                &zone::ZoneId::new("other-test").unwrap(),
                crate::command::tests::by_hand(),
                220,
            )
            .unwrap();
        assert_eq!(note(&manager), start, "a checkpoint of another zone");

        manager
            .submit_update(command("u1", add("h1", 1)), 230)
            .unwrap();
        let updated = note(&manager);
        assert_ne!(updated, start, "an update of the zone");
        // The first journal of the zone is not in the marks of the running revision. The next
        // revision marks it at the base of its header, and the version stays.
        manager.submit(set_retries("r2", "5"), 240).unwrap();
        assert_eq!(
            note(&manager),
            updated,
            "the revision that marks the first journal"
        );
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 250)
            .unwrap();
        let checkpointed = note(&manager);
        assert_ne!(checkpointed, updated, "a checkpoint of the zone");
        manager
            .submit(
                Command {
                    id: id("meta"),
                    origin: ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::ReplaceFile {
                        path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                        content: format!("{ZONE_META}# a comment\n"),
                    },
                },
                260,
            )
            .unwrap();
        assert_ne!(
            note(&manager),
            checkpointed,
            "an edit of a file of its directory"
        );

        for (version, text) in &seen {
            for (other, other_text) in &seen {
                if version == other {
                    assert_eq!(text, other_text, "one version, one set of records");
                }
            }
        }
    }

    /// The version and the records that the snapshot holds of `example-test`, where it has a
    /// version. A zone stopped for its journal or unsettled has none, and a zone turned off has
    /// one, with the records that its files and its journal give.
    fn read_now(manager: &ConfigManager) -> Option<(String, String)> {
        manager.view.store(None);
        manager.locked_for_tests(|locked| locked.publish_view());
        let version = manager.zone_view()?.records_version(&example_test())?;
        Some((version, served_text(manager)))
    }

    /// A zone that the start stops for its journal is named [`ZoneState::Stopped`], is held
    /// stopped, and has no version, as the snapshot holds an empty zone in its place. The zone has
    /// no head of the journal after the start, so nothing but the stop keeps it from the version of
    /// its files.
    #[test]
    fn a_zone_stopped_for_its_journal_has_no_version() {
        let (dir, manager) = serving();
        for (name, label, last) in [("u1", "h1", 1), ("u2", "h2", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        drop(manager);
        let path = updates_tests::journal(&dir);
        let mut bytes = std::fs::read(&path).unwrap();
        let middle = bytes.len() - 20;
        bytes[middle] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let (manager, _live, _) = restarted(&dir);
        manager.view.store(None);
        manager.locked_for_tests(|locked| locked.publish_view());
        let view = manager.zone_view().unwrap();
        let status = view.zones().unwrap().get(&example_test()).unwrap().clone();
        assert!(
            matches!(status.serving, Some((ZoneState::Stopped, _))),
            "{:?}",
            status.serving
        );
        assert!(status.stopped);
        assert_eq!(status.head, ZoneHead::Files, "the start keeps no head");
        assert_eq!(view.records_version(&example_test()), None);
    }

    /// A zone that `zone.toml` turns off and that the start stops for its journal is named
    /// [`ZoneState::Off`] in its state, with the reason of the switch, as a zone turned off is.
    /// The snapshot holds an empty zone in its place, so it has no version. A
    /// zone turned off whose journal reads keeps its version, and so does the same zone after a
    /// start.
    #[test]
    fn a_zone_turned_off_and_stopped_has_no_version() {
        let (dir, manager) = serving();
        for (name, label, last) in [("u1", "h1", 1), ("u2", "h2", 2)] {
            manager
                .submit_update(command(name, add(label, last)), 200)
                .unwrap();
        }
        let off = Command {
            id: id("off"),
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload: Payload::ReplaceFile {
                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                content: meta_of(true, 0),
            },
        };
        manager.submit(off, 300).unwrap();
        let state = |manager: &ConfigManager| {
            manager.view.store(None);
            manager.locked_for_tests(|locked| locked.publish_view());
            let view = manager.zone_view().unwrap();
            let status = view.zones().unwrap().get(&example_test()).unwrap().clone();
            (status, view.records_version(&example_test()))
        };
        let (status, version) = state(&manager);
        assert!(matches!(status.serving, Some((ZoneState::Off, _))));
        assert!(!status.stopped);
        let version = version.expect("a zone turned off has a version");
        drop(manager);
        let (manager, _live, _) = restarted(&dir);
        let (status, again) = state(&manager);
        assert!(!status.stopped);
        assert_eq!(again.as_deref(), Some(version.as_str()), "a start");
        drop(manager);

        let path = updates_tests::journal(&dir);
        let mut bytes = std::fs::read(&path).unwrap();
        let middle = bytes.len() - 20;
        bytes[middle] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        let (manager, _live, _) = restarted(&dir);
        let (status, version) = state(&manager);
        assert!(status.stopped, "the start stops the zone for its journal");
        assert!(
            matches!(&status.serving, Some((ZoneState::Off, reason)) if reason.contains("turns the zone off")),
            "{:?}",
            status.serving
        );
        assert_eq!(version, None);
        assert_eq!(read_now(&manager), None);
    }

    /// A checkpoint and a thaw write the head into the files, so a start finds no transaction to
    /// replay. The version after the start is the version before it, with the same records. Review
    /// found the version of the head kept until the start, and another version after it.
    #[test]
    fn a_start_after_a_checkpoint_or_a_thaw_keeps_the_version() {
        let (dir, manager) = serving();
        manager
            .submit_update(command("u1", add("h1", 1)), 200)
            .unwrap();
        manager
            .checkpoint(&example_test(), crate::command::tests::by_hand(), 210)
            .unwrap();
        let checkpointed = read_now(&manager).expect("a version");
        drop(manager);
        let (manager, _live, _) = restarted(&dir);
        assert_eq!(read_now(&manager).unwrap(), checkpointed, "a checkpoint");

        manager
            .submit_update(command("u2", add("h2", 2)), 300)
            .unwrap();
        let by_hand = crate::command::tests::by_hand();
        manager
            .freeze(&example_test(), id("freeze-1"), by_hand.clone(), 310)
            .unwrap();
        manager
            .thaw(
                &example_test(),
                id("thaw-1"),
                by_hand,
                320,
                crate::ThawSerial::AsWritten,
            )
            .unwrap();
        let thawed = read_now(&manager).expect("a version");
        assert_ne!(thawed, checkpointed);
        drop(manager);
        let (manager, _live, _) = restarted(&dir);
        assert_eq!(read_now(&manager).unwrap(), thawed, "a thaw");
    }

    /// A rollback to the files of a revision before an update serves those files, with the serial
    /// moved forward. The version is another than the version of the update, though this process
    /// keeps a head of the journal, and a start keeps it. Review found the version of the update
    /// kept over the files.
    #[test]
    fn a_rollback_to_the_files_gives_the_version_of_the_files() {
        let (dir, manager) = serving();
        let at_files = read_now(&manager).expect("a version");
        manager
            .submit_update(command("u1", add("h1", 1)), 200)
            .unwrap();
        let updated = read_now(&manager).expect("a version");
        assert_ne!(updated, at_files);
        manager.submit(set_retries("r1", "4"), 210).unwrap();
        assert_eq!(
            read_now(&manager).unwrap(),
            updated,
            "a revision that marks"
        );
        manager
            .submit(
                Command {
                    id: id("back"),
                    origin: ChangeOrigin::Filesystem,
                    revision: None,
                    payload: Payload::Rollback { to: 1 },
                },
                220,
            )
            .unwrap();
        let rolled = read_now(&manager).expect("a version");
        assert_ne!(rolled.0, updated.0, "the rollback");
        assert!(!rolled.1.contains("h1"), "{}", rolled.1);
        assert_ne!(rolled, at_files, "the serial moved");
        drop(manager);
        let (manager, _live, _) = restarted(&dir);
        assert_eq!(read_now(&manager).unwrap(), rolled, "the start");
    }

    /// The view reads no journal. The version of a zone whose first journal the marks do not name
    /// yet stays while that journal cannot be read, through an update of another zone. Review found
    /// a header read at each view, under the lock, whose failure gave another version.
    #[test]
    fn a_journal_that_does_not_read_moves_no_version() {
        let (dir, manager) = serving();
        updates_tests::add_room_zone(&manager);
        manager
            .submit_update(command("u1", add("h1", 1)), 200)
            .unwrap();
        let before = version_now(&manager);
        let path = updates_tests::journal(&dir);
        let aside = path.with_extension("aside");
        std::fs::rename(&path, &aside).unwrap();
        manager
            .submit_update(updates_tests::other_command("o1", 1), 210)
            .unwrap();
        assert_eq!(version_now(&manager), before);
        std::fs::rename(&aside, &path).unwrap();
    }

    /// A view for the tests gives a version only with the inputs of a view, and a head that the
    /// inputs do not hold gives none.
    #[test]
    fn a_view_for_tests_gives_a_version_with_its_inputs_alone() {
        let (_dir, manager) = serving();
        let view = manager.zone_view().unwrap();
        let version = view.records_version(&example_test()).unwrap();
        let zones = view.zones().unwrap().clone();
        let bare = ZoneView::for_tests(Arc::clone(&view.snapshot), Ok(zones.clone()), None);
        assert_eq!(bare.records_version(&example_test()), None);
        let with = ZoneView::for_tests(Arc::clone(&view.snapshot), Ok(zones.clone()), Some(&view));
        assert_eq!(with.records_version(&example_test()), Some(version));
        let mut at = zones;
        at.get_mut(&example_test()).unwrap().head = ZoneHead::At(JournalPlace {
            journal: [7; 16],
            sequence: 1,
        });
        let unknown = ZoneView::for_tests(Arc::clone(&view.snapshot), Ok(at), Some(&view));
        assert_eq!(unknown.records_version(&example_test()), None);
    }

    /// Each part of a head `At` moves the version: the journal, the place, the history, and the
    /// base of its header where the marks of the revision do not name the journal. The head is
    /// set alone, and the snapshot stays, so this holds the inputs of the hash and nothing that the
    /// zone serves.
    #[cfg(debug_assertions)]
    #[test]
    fn each_part_of_a_head_moves_the_version() {
        let (_dir, manager) = serving();
        manager
            .submit_update(command("u1", add("h1", 1)), 200)
            .unwrap();
        manager.submit(set_retries("r1", "4"), 210).unwrap();
        let revision = manager.generations.current().unwrap().unwrap();
        let Some(
            head @ Head::At {
                place,
                history,
                header_base,
                ..
            },
        ) = manager.head(&example_test())
        else {
            panic!("the update leaves a head");
        };
        let journal = version_now(&manager);
        let with = |head: Head| {
            manager.set_head(&example_test(), head);
            version_now(&manager)
        };
        let at = |place: JournalPlace, history, header_base| Head::At {
            place,
            history,
            revision,
            header_base,
        };
        let other_journal = JournalPlace {
            journal: [7; 16],
            ..place
        };
        let other_place = JournalPlace {
            sequence: place.sequence + 1,
            ..place
        };
        for (part, moved) in [
            ("the journal", at(other_journal, history, header_base)),
            ("the place", at(other_place, history, header_base)),
            ("the history", at(place, [9; 32], header_base)),
        ] {
            assert_ne!(with(moved), journal, "{part}");
        }
        // The marks of the revision name the journal at its base, so the base of the header does
        // not count. With the marks gone, it does.
        assert_eq!(with(at(place, history, header_base + 1)), journal);
        let mut record = manager.recorded_generation(revision).unwrap().unwrap();
        record.journals.clear();
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        assert_eq!(with(head), journal, "the base of the header is the base");
        assert_ne!(
            with(at(place, history, header_base + 1)),
            journal,
            "the base"
        );
    }

    /// A journal that goes missing under a running server gives the zone a reason at its files,
    /// and refuses the next update, but the snapshot still serves the zone of the head. So the
    /// version stays the version of the head, with the same records. Review found the version of
    /// the files given to the records of the head.
    #[test]
    fn a_journal_that_goes_missing_keeps_the_version_of_its_head() {
        let (dir, manager) = serving();
        manager
            .submit_update(command("u1", add("h1", 1)), 200)
            .unwrap();
        manager.submit(set_retries("r1", "4"), 210).unwrap();
        let before = read_now(&manager).expect("a version");
        assert!(before.1.contains("h1"), "{}", before.1);
        std::fs::remove_file(updates_tests::journal(&dir)).unwrap();
        assert!(
            manager
                .submit_update(command("u2", add("h2", 2)), 220)
                .is_err()
        );
        assert!(
            manager
                .at_files
                .lock()
                .unwrap()
                .contains_key(&example_test()),
            "a reason at the files"
        );
        assert_eq!(read_now(&manager).unwrap(), before);
    }

    /// A generator of the property test, xorshift, so each seed gives one run.
    struct Draws(u64);

    impl Draws {
        fn below(&mut self, bound: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % bound
        }
    }

    /// The text of `zone.toml` of `example-test`: on or off, with `edits` comments.
    fn meta_of(off: bool, edits: u64) -> String {
        let switch = if off { "enabled = false\n" } else { "" };
        let comments: String = (0..edits).map(|edit| format!("# edit {edit}\n")).collect();
        format!("{switch}{ZONE_META}{comments}")
    }

    /// A journal command of the command line, as `tadoru zone journal` records it.
    fn journal_command<'a>(
        id: &'a tadoru_core::CommandId,
        origin: &'a ChangeOrigin,
        summary: &'a str,
    ) -> state::JournalCommand<'a> {
        state::JournalCommand {
            id,
            origin,
            summary,
            now: 500,
        }
    }

    /// The kinds of step of [`one_version_names_one_set_of_records`], by the number it draws.
    const STEPS: [&str; 11] = [
        "an update",
        "an update of another zone",
        "a revision of another file",
        "an edit of zone.toml",
        "a checkpoint",
        "a rollback",
        "a freeze and a thaw",
        "turning the zone off or on",
        "a start",
        "a cut and a start",
        "a remake and a start",
    ];

    /// Two states of one zone with one version serve the same records, over
    /// random runs of every change that the version names or passes over: an update of the zone
    /// and of another zone, a revision of another file, an edit of `zone.toml`, a checkpoint, a
    /// rollback, a start, a freeze and a thaw, turning the zone off and on, and a cut and a remake
    /// with the server stopped. A start that serves the same records keeps the version. Each kind
    /// of step lands at least once, so a run of refusals cannot pass.
    #[test]
    fn one_version_names_one_set_of_records() {
        // How many steps of each kind landed, the starts that compared a version, and the pairs of
        // states with one version.
        let mut landed = [0usize; STEPS.len()];
        let (mut starts, mut pairs) = (0, 0);
        for seed in 1..=16u64 {
            let mut draws = Draws(0x9e37_79b9_7f4a_7c15 ^ seed);
            let (dir, first) = serving();
            updates_tests::add_room_zone(&first);
            let mut seen: Vec<(String, String, String)> = Vec::new();
            seen.extend(
                read_now(&first)
                    .map(|(version, text)| (version, text, format!("seed {seed} at first"))),
            );
            let mut manager = Some(first);
            let (mut off, mut edits) = (false, 0);
            for step in 0..16u64 {
                let now = 1_000 + i64::try_from(step).unwrap() * 10;
                let name = |kind: &str| format!("{kind}-{seed}-{step}");
                let last = u8::try_from(step + 1).unwrap();
                let running = manager.as_ref().unwrap();
                let before = read_now(running);
                let kind = usize::try_from(draws.below(11)).unwrap();
                let done = match kind {
                    0 => running
                        .submit_update(command(&name("u"), add(&name("h"), last)), now)
                        .is_ok(),
                    1 => {
                        let other = updates_tests::other_command(&name("o"), last);
                        running.submit_update(other, now).is_ok()
                    }
                    2 => running
                        .submit(set_retries(&name("r"), &step.to_string()), now)
                        .is_ok(),
                    3 | 7 => {
                        let (now_off, now_edits) = match kind {
                            3 => (off, edits + 1),
                            _ => (!off, edits),
                        };
                        let meta = Command {
                            id: id(&name("meta")),
                            origin: ChangeOrigin::Filesystem,
                            revision: None,
                            payload: Payload::ReplaceFile {
                                path: std::path::PathBuf::from("zones/example-test/zone.toml"),
                                content: meta_of(now_off, now_edits),
                            },
                        };
                        let done = running.submit(meta, now).is_ok();
                        if done {
                            (off, edits) = (now_off, now_edits);
                        }
                        done
                    }
                    4 => matches!(
                        running.checkpoint(&example_test(), crate::command::tests::by_hand(), now),
                        Ok(crate::Checkpointed::Made(_))
                    ),
                    5 => {
                        let current = running.generations.current().unwrap().unwrap();
                        let to = 1 + draws.below(current);
                        let back = Command {
                            id: id(&name("back")),
                            origin: ChangeOrigin::Filesystem,
                            revision: None,
                            payload: Payload::Rollback { to },
                        };
                        let done = running.submit(back, now).is_ok();
                        if done {
                            // The zone.toml put back is not known here, so the next edit of it
                            // writes the whole text again.
                            (off, edits) = (false, 0);
                        }
                        done
                    }
                    6 => {
                        let by_hand = crate::command::tests::by_hand();
                        let frozen = running
                            .freeze(&example_test(), id(&name("f")), by_hand.clone(), now)
                            .is_ok();
                        let thawed = running
                            .thaw(
                                &example_test(),
                                id(&name("t")),
                                by_hand,
                                now + 1,
                                crate::ThawSerial::AsWritten,
                            )
                            .is_ok();
                        frozen && thawed
                    }
                    _ => {
                        // A start, alone or after a cut or a remake with the server stopped.
                        drop(manager.take());
                        let path = updates_tests::journal(&dir);
                        let stopped =
                            ConfigManager::open(&crate::command::tests::roots_of(&dir)).unwrap();
                        let origin = crate::command::tests::by_hand();
                        let command_id = id(&name("journal"));
                        let mut done = kind == 8;
                        if kind == 9 && path.exists() {
                            let mut bytes = std::fs::read(&path).unwrap();
                            *bytes.last_mut().unwrap() ^= 1;
                            std::fs::write(&path, &bytes).unwrap();
                            if let Ok(crate::CutDecision::Cut(cut)) =
                                stopped.decide_cut(&example_test(), None)
                            {
                                let command = journal_command(&command_id, &origin, "cut");
                                done = stopped.make_cut(cut, &command).is_ok();
                            }
                        }
                        if kind == 10 && path.exists() {
                            std::fs::remove_file(&path).unwrap();
                            if let Ok(crate::RemakeDecision::Remake(remake)) =
                                stopped.decide_remake(&example_test())
                            {
                                let command = journal_command(&command_id, &origin, "remake");
                                done = stopped.make_remake(remake, &command).is_ok();
                            }
                        }
                        drop(stopped);
                        let (restarted, _live, _) = restarted(&dir);
                        let after = read_now(&restarted);
                        if kind == 8
                            && let (Some(before), Some(after)) = (&before, &after)
                            && before.1 == after.1
                        {
                            assert_eq!(before.0, after.0, "seed {seed} step {step}: a start");
                            starts += 1;
                        }
                        manager = Some(restarted);
                        done
                    }
                };
                landed[kind] += usize::from(done);
                if let Some((version, text)) = read_now(manager.as_ref().unwrap()) {
                    let at = format!("seed {seed} step {step}: {}", STEPS[kind]);
                    seen.push((version, text, at));
                }
            }
            for (index, (version, text, at)) in seen.iter().enumerate() {
                for (other, other_text, other_at) in &seen[index + 1..] {
                    if version == other {
                        assert_eq!(text, other_text, "{at} and {other_at}: one version");
                        pairs += 1;
                    }
                }
            }
        }
        let report: Vec<String> = STEPS
            .iter()
            .zip(landed)
            .map(|(step, count)| format!("{step}: {count}"))
            .collect();
        assert!(
            landed.iter().all(|count| *count > 0) && starts > 0 && pairs > 0,
            "{report:?}, starts compared {starts}, pairs {pairs}"
        );
    }

    /// The identity of the record of the running revision comes from the view, and it is the one
    /// that the ledger gives. A record that changed under the view, which no code writes, is read
    /// again only by a view built again. A revision with no record has none.
    #[cfg(debug_assertions)]
    #[test]
    fn the_identity_of_a_record_comes_from_the_view_or_the_ledger() {
        let (_dir, manager) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        manager.view.store(None);
        manager.locked_for_tests(|locked| locked.publish_view());
        let ledger = manager
            .recorded_identity(revision)
            .unwrap()
            .expect("a record");
        assert_eq!(manager.record_identity(revision).unwrap(), Some(ledger));

        let mut record = manager.recorded_generation(revision).unwrap().unwrap();
        record.nonce = Some([0x5a; 16]);
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        assert_eq!(
            manager.record_identity(revision).unwrap(),
            Some(ledger),
            "the view answers for its revision"
        );
        manager.view.store(None);
        assert_ne!(
            manager.record_identity(revision).unwrap(),
            Some(ledger),
            "with no view, the ledger answers"
        );
        manager.locked_for_tests(|locked| locked.publish_view());
        assert!(manager.zone_view().is_some());
        assert_eq!(
            manager.record_identity(revision + 1).unwrap(),
            None,
            "the view answers for its own revision alone"
        );
    }

    /// Point the generation of the record of `revision` at `generation`, or at nothing.
    #[cfg(debug_assertions)]
    fn set_record(manager: &ConfigManager, revision: u64, generation: Option<Vec<u8>>) {
        manager
            .control
            .lock_for_tests()
            .execute(
                "UPDATE commands SET generation = ?1 WHERE revision = ?2",
                (generation, i64::try_from(revision).unwrap()),
            )
            .unwrap();
    }

    /// A record of the live revision that is missing, that names another revision, or that does
    /// not read gives a view whose states do not read, rather than a zone that reads as healthy.
    /// The first two have no record of the revision, and the third names why the record does not
    /// read. Break: answer every case as a record that does not read.
    #[cfg(debug_assertions)]
    #[test]
    fn a_record_that_is_missing_or_names_another_revision_gives_no_states() {
        for case in ["missing", "another revision", "unreadable"] {
            let (_dir, manager) = serving();
            let revision = manager.generations.current().unwrap().unwrap();
            let mut before = manager.recorded_generation(revision).unwrap().unwrap();
            before.revision = revision + 7;
            let generation = match case {
                "missing" => None,
                "unreadable" => Some(b"not a record".to_vec()),
                _ => Some(before.to_bytes().unwrap()),
            };
            set_record(&manager, revision, generation);
            // A view of a new revision reads the record again.
            manager.view.store(None);
            manager.locked_for_tests(|locked| locked.publish_view());
            let view = manager.zone_view().unwrap();
            let refused = view.zones().unwrap_err();
            match case {
                "unreadable" => assert!(
                    matches!(refused, ZonesUnread::Record { revision: at, .. } if *at == revision),
                    "{case}: {refused:?}"
                ),
                _ => {
                    let no_record = matches!(
                        refused,
                        ZonesUnread::NoRecord { revision: at } if *at == revision
                    );
                    assert!(no_record, "{case}: {refused:?}");
                    assert_eq!(
                        refused.to_string(),
                        format!(
                            "revision {revision} has no record that reads, so the state of its \
                             zones is not known"
                        )
                    );
                }
            }
        }
    }

    /// Each cause of states that do not read gives the words that a reader puts in its answer, and
    /// nothing else. Break: put the name of the variant in front of the words.
    #[test]
    fn states_that_do_not_read_say_their_cause_in_words() {
        assert_eq!(
            ZonesUnread::Lost.to_string(),
            "a writer of the configuration failed while it held the zones, so their state is not \
             known until the next writer builds it again"
        );
        assert_eq!(
            ZonesUnread::NoRecord { revision: 3 }.to_string(),
            "revision 3 has no record that reads, so the state of its zones is not known"
        );
        let moved = ZonesUnread::Record {
            revision: 3,
            cause: Arc::new(crate::command::CommandError::Moved { base: 2 }),
        };
        assert_eq!(
            moved.to_string(),
            "the record of revision 3 does not read: the configuration moved past revision 2 \
             while the change was checked, and nothing was recorded. Send it again"
        );
    }

    /// A read of the record that failed once is not kept: the next writer of the same revision
    /// reads it again, even one that changes nothing, and its view reads. Review found one failed
    /// read kept for every view of the revision.
    #[cfg(debug_assertions)]
    #[test]
    fn a_record_that_failed_to_read_once_reads_again_at_the_next_writer() {
        let (_dir, manager) = serving();
        let revision = manager.generations.current().unwrap().unwrap();
        let record = manager.recorded_generation(revision).unwrap().unwrap();
        set_record(&manager, revision, None);
        // A first view of the revision reads the record.
        manager.view.store(None);
        manager.locked_for_tests(|locked| locked.publish_view());
        assert!(manager.zone_view().unwrap().zones().is_err());
        set_record(&manager, revision, Some(record.to_bytes().unwrap()));
        let refused = sent_by(
            command("r1", add("a", 1)),
            stranger(),
            tadoru_core::Transport::Tcp,
        );
        assert!(manager.submit_update(refused, 200).is_err());
        let view = manager.zone_view().unwrap();
        assert_eq!(view.snapshot.revision, revision);
        assert!(view.zones().unwrap().contains_key(&example_test()));
    }

    /// A refused update changes no snapshot, no head and no zone at its files, so the applier
    /// builds no view: the reader finds the same view after it. An update that lands builds the
    /// view of its head. Review found every writer building the view again.
    #[test]
    fn a_refused_update_builds_no_view() {
        let (_dir, manager) = serving();
        let before = manager.zone_view().unwrap();
        for name in ["r1", "r2"] {
            let refused = sent_by(
                command(name, add("a", 1)),
                stranger(),
                tadoru_core::Transport::Tcp,
            );
            assert!(manager.submit_update(refused, 200).is_err());
        }
        // The prerequisite "new.example.test has an A record" fails, after the update is bound to
        // its journal.
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        bytes.extend_from_slice(
            b"\x03new\x07example\x04test\x00\x00\x01\x00\xff\x00\x00\x00\x00\x00\x00",
        );
        let failing = dns_proto::Update::parse(&bytes).unwrap().into_owned();
        let error = manager
            .submit_update(command("r3", failing), 250)
            .expect_err("the prerequisite fails");
        assert_eq!(error.rcode(), dns_proto::Rcode::NXRRSET, "{error}");
        assert!(Arc::ptr_eq(&before, &manager.zone_view().unwrap()));
        manager
            .submit_update(command("u1", add("a", 1)), 300)
            .unwrap();
        let after = manager.zone_view().unwrap();
        assert!(!Arc::ptr_eq(&before, &after));
        let status = &after.zones().unwrap()[&example_test()];
        assert!(matches!(status.head, ZoneHead::At(_)), "{status:?}");
    }

    /// A hook of the query path that stalls the writer once armed: it says that it stalled, and
    /// waits until the test lets it go.
    #[derive(Default)]
    struct Stall {
        armed: AtomicBool,
        /// Whether the hook stalled, and whether the test let it go.
        state: Mutex<(bool, bool)>,
        changed: std::sync::Condvar,
    }

    impl Stall {
        fn hold(&self) {
            if !self.armed.load(Ordering::SeqCst) {
                return;
            }
            let mut state = self.state.lock().unwrap();
            state.0 = true;
            self.changed.notify_all();
            while !state.1 {
                state = self.changed.wait(state).unwrap();
            }
        }

        fn stalled(&self) {
            let mut state = self.state.lock().unwrap();
            while !state.0 {
                state = self.changed.wait(state).unwrap();
            }
        }

        fn release(&self) {
            self.state.lock().unwrap().1 = true;
            self.changed.notify_all();
        }
    }

    /// Whether `view` reads, as a GET of the zones answers 200, and is whole: its states name each
    /// zone of an operator of its snapshot, and no other.
    fn whole(view: &ZoneView) -> bool {
        let Ok(zones) = view.zones() else {
            return false;
        };
        let held: std::collections::BTreeSet<&zone::ZoneId> = view
            .snapshot
            .zones
            .iter()
            .filter(|zone| zone.origin() == Origin::Operator)
            .map(zone::Zone::id)
            .collect();
        zones.keys().collect::<std::collections::BTreeSet<_>>() == held
    }

    /// Every view that a reader loads while a writer stalls in the hook of the query path, and
    /// while it finishes, reads and is whole, and it is the view before or the view after. A
    /// generation that changes no zone and an update are each stalled. During the stall the
    /// reader gets the view before. Review found every GET of the zones a 503 for the whole of a
    /// writer, with a view that said the zones were changing.
    #[test]
    fn a_reader_gets_the_view_before_or_after_a_writer_whole() {
        for update in [false, true] {
            let stall = Arc::new(Stall::default());
            let (_dir, manager) = manager();
            let manager = manager
                .with_live(Arc::new(Live::starting()))
                .with_commit(Box::new({
                    let stall = Arc::clone(&stall);
                    move |_: &crate::Snapshot| stall.hold()
                }))
                .with_zones_commit(Box::new({
                    let stall = Arc::clone(&stall);
                    move |_: &Arc<zone::Zones>| stall.hold()
                }));
            manager.submit(add_zone(), 100).unwrap();
            let before = manager.zone_view().unwrap();
            stall.armed.store(true, Ordering::SeqCst);
            let done = AtomicBool::new(false);
            let (during, mut seen) = std::thread::scope(|scope| {
                let writer = scope.spawn(|| match update {
                    true => {
                        manager
                            .submit_update(command("u1", add("a", 1)), 300)
                            .unwrap();
                    }
                    false => {
                        manager.submit(set_retries("set", "4"), 200).unwrap();
                    }
                });
                // Each view that the reader loads, kept once while the pointer holds it.
                let reader = scope.spawn(|| {
                    let mut seen: Vec<Arc<ZoneView>> = Vec::new();
                    while !done.load(Ordering::SeqCst) {
                        let view = manager.zone_view().unwrap();
                        if !seen.last().is_some_and(|last| Arc::ptr_eq(last, &view)) {
                            seen.push(view);
                        }
                    }
                    seen
                });
                stall.stalled();
                let during: Vec<Arc<ZoneView>> =
                    (0..100).map(|_| manager.zone_view().unwrap()).collect();
                stall.release();
                writer.join().unwrap();
                done.store(true, Ordering::SeqCst);
                (during, reader.join().unwrap())
            });
            let after = manager.zone_view().unwrap();
            assert!(!Arc::ptr_eq(&before.snapshot, &after.snapshot), "{update}");
            assert!(
                during
                    .iter()
                    .all(|view| Arc::ptr_eq(&view.snapshot, &before.snapshot)),
                "{update}"
            );
            seen.extend(during);
            let head = |view: &ZoneView| view.zones().unwrap()[&example_test()].head;
            for view in &seen {
                assert!(whole(view), "{update}: {view:?}");
                let like = if Arc::ptr_eq(&view.snapshot, &before.snapshot) {
                    &before
                } else {
                    assert!(Arc::ptr_eq(&view.snapshot, &after.snapshot), "{update}");
                    &after
                };
                assert_eq!(head(view), head(like), "{update}");
            }
            assert_eq!(matches!(head(&after), ZoneHead::At(_)), update);
        }
    }

    /// A writer whose hook panics leaves a view that does not read, a 503 of the routes, never
    /// the view before it as healthy. The next writer builds the view again, with the zone
    /// unsettled. Review found the healthy view before kept after a panic.
    #[test]
    fn a_writer_that_panics_leaves_a_view_that_does_not_read() {
        let (_dir, manager) = manager();
        let manager = manager
            .with_live(Arc::new(Live::starting()))
            .with_zones_commit(Box::new(|_: &std::sync::Arc<zone::Zones>| {
                panic!("a zones hook that fails")
            }));
        manager.submit(add_zone(), 100).unwrap();
        assert!(manager.zone_view().unwrap().zones().is_ok());
        let update = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            manager.submit_update(command("u1", add("a", 1)), 200)
        }));
        assert!(update.is_err());
        assert!(manager.zone_view().unwrap().zones().is_err());
        manager.submit(set_retries("set", "4"), 300).unwrap();
        let view = manager.zone_view().unwrap();
        let status = &view.zones().unwrap()[&example_test()];
        assert_eq!(status.head, ZoneHead::Unsettled);
    }

    /// A writer that panics anywhere under the lock leaves a view that does not read, though it
    /// changed nothing that the view shows: what it changed is not known.
    #[test]
    fn a_panic_under_the_lock_leaves_a_view_that_does_not_read() {
        let (_dir, manager) = serving();
        assert!(manager.zone_view().unwrap().zones().is_ok());
        let panicked = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _applying = manager.hold_applying().unwrap();
                    panic!("a writer that fails");
                })
                .join()
        });
        assert!(panicked.is_err());
        assert!(manager.zone_view().unwrap().zones().is_err());
    }

    /// A slow read of the view holds no lock of the applier: a command lands while a reader
    /// keeps a view, and the reader then sees the view it loaded, whole.
    #[test]
    fn a_reader_of_the_view_holds_no_lock() {
        let (_dir, manager) = serving();
        let held = manager.zone_view().unwrap();
        let before = held.snapshot.revision;
        manager.submit(set_retries("set", "4"), 200).unwrap();
        assert_eq!(held.snapshot.revision, before);
        assert!(manager.zone_view().unwrap().snapshot.revision > before);
    }

    /// A head that changes with no new snapshot, as after an append that failed, builds the view
    /// again: the count of the heads moved.
    #[test]
    fn a_head_that_changes_alone_builds_the_view_again() {
        let (_dir, manager) = serving();
        let known = JournalPlace {
            journal: [7; 16],
            sequence: 1,
        };
        let applying = manager.hold_applying().unwrap();
        manager.set_head(&example_test(), Head::Unsettled { known });
        drop(applying);
        let view = manager.zone_view().unwrap();
        assert_eq!(
            view.zones().unwrap()[&example_test()].head,
            ZoneHead::Unsettled
        );
    }

    /// A count moves at each mutable borrow and at no shared one, poisoned or not.
    #[test]
    fn a_count_moves_at_each_change_alone() {
        let counted: Counted<Vec<u8>> = Counted::default();
        assert!(counted.lock().unwrap().is_empty());
        assert_eq!(counted.changes(), 0);
        counted.lock().unwrap().push(1);
        assert_eq!(counted.changes(), 1);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = counted.lock().unwrap();
            panic!("a holder that fails");
        }));
        assert_eq!(counted.changes(), 1);
        counted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(2);
        assert_eq!(counted.changes(), 2);
        assert_eq!(
            *counted.lock().unwrap_or_else(PoisonError::into_inner),
            [1, 2]
        );
    }
}
